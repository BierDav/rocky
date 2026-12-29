use super::*;
use crate::tests::tip_schemas::source_validation::reseal;
use crate::wire::{Chain, Opened, RowPayload};
use rocky_core::Commitment;
use rocky_credentials::SignedCapability;

const PUBLIC_KEY: [u8; 32] = [11; 32];
const PRIVATE_KEY: [u8; 32] = [22; 32];
const AHEAD_OF_THE_READERS_CLOCK: u64 = 2 * 60 * 60;
const APPLIED: u8 = 1;
const WAITS: u8 = 2;
const UNFINISHED: &str = "SELECT count(*) FROM secure_operations WHERE status='pending'";

struct LeftLine {
    f: Fixture,
    dir: Scratch,
    author_key: PrivateKey,
    author: Replica,
    reader_key: PrivateKey,
    genesis: TipId,
}

impl LeftLine {
    async fn followed_by_its_author() -> Self {
        let f = Fixture::new();
        let dir = Scratch::new().await;
        let author_key = PrivateKey::new();
        let config = f.config(&author_key, f.full(), &[f.public, f.private]);
        let author = EncryptedReplica::open(dir.path().join("author.db"), f.app(), config);
        let author = author.await.unwrap();
        main(&f, &author).await;
        let genesis = author.followed_tip().await;
        advance(&f, &author).await;
        Self {
            f,
            dir,
            author_key,
            author,
            reader_key: PrivateKey::new(),
            genesis,
        }
    }
    async fn reader(&self, reads: &[ResourceScope]) -> Replica {
        let relays = |scope| grant(scope, &[Right::Custody], &[]);
        let grants = self.f.full().into_iter().map(|full| {
            let scope = full.scope;
            if reads.contains(&scope) {
                full
            } else {
                relays(scope)
            }
        });
        let config = self.f.config(&self.reader_key, grants.collect(), reads);
        let path = self.dir.path().join("reader.db");
        EncryptedReplica::open(path, self.f.app(), config)
            .await
            .unwrap()
    }
    async fn follows_the_line(&self, reader: &Replica) {
        main(&self.f, reader).await;
        let statements = self.author.tip_statements(None, 32).await.unwrap();
        reader.receive_tip_statements(&statements).await.unwrap();
        assert_eq!(
            reader.followed_tip().await,
            self.author.followed_tip().await
        );
    }
    async fn leaves_the_line(&self, reader: &Replica) {
        let from = reader.followed_tip().await;
        let signed = seal(&self.f, reader).await;
        let back = bookmark(&self.f, "main", Some(from), Some(self.genesis));
        let left = [TipStatement::Seal(signed), back];
        reader.receive_tip_statements(&left).await.unwrap();
        assert_eq!(reader.followed_tip().await, self.genesis);
    }
    fn without_the_right_to_insert(&self, frame: &EncryptedFrame) -> EncryptedFrame {
        let extensions = &frame.operation_ref().unwrap().header.extensions;
        let key = if extensions.scope == self.f.public {
            PUBLIC_KEY
        } else {
            PRIVATE_KEY
        };
        let opened = Opened::open(&key, extensions, frame.body_bytes()).unwrap();
        let payload = RowPayload::decode_test(&opened.payload, frame, &self.f.app()).unwrap();
        let mut credentials = frame.chain().unwrap().credentials().clone();
        let mut person = credentials.0[0].capability.clone();
        for grant in &mut person.grants {
            assert!(grant.rights.remove(&Right::Insert));
        }
        credentials.0[0] = SignedCapability::sign(person, &self.f.publisher).unwrap();
        let chain = Chain::new(credentials).unwrap();
        let writes = payload.writes().to_vec();
        reseal(frame, &self.author_key, &key, chain, writes, &payload)
    }
    async fn held_rows(&self, reader: &Replica) -> Vec<(ResourceScope, Commitment)> {
        let held = reader.held_changes().await.unwrap();
        let rows = held.iter().flat_map(|change| &change.rows);
        rows.map(|row| (row.scope, row.row)).collect()
    }
}

#[tokio::test]
async fn a_waiting_row_write_leaves_a_line_only_with_the_right_to_make_it() {
    for permitted in [true, false] {
        let line = LeftLine::followed_by_its_author().await;
        let public = line.f.public;
        let reader = line.reader(&[public]).await;
        line.follows_the_line(&reader).await;
        let applied = insert(&line.f, &line.author, APPLIED, "Applied").await;
        let status = reader.receive(applied).await.unwrap();
        assert_eq!(status, ReceiveStatus::Applied);
        crate::CLOCK_SKEW.with(|skew| skew.set(AHEAD_OF_THE_READERS_CLOCK));
        let mut waits = insert(&line.f, &line.author, WAITS, "Waits").await;
        crate::CLOCK_SKEW.with(|skew| skew.set(0));
        if !permitted {
            waits = line.without_the_right_to_insert(&waits);
        }
        let status = reader.receive(waits).await.unwrap();
        assert_eq!(status, ReceiveStatus::PendingDependencies);

        line.leaves_the_line(&reader).await;
        assert_eq!(line.held_rows(&reader).await, [(public, [APPLIED; 32])]);
        assert_eq!(scalar(&reader, UNFINISHED).await, 1);

        crate::CLOCK_SKEW.with(|skew| skew.set(AHEAD_OF_THE_READERS_CLOCK));
        reader.settle().await.unwrap();
        crate::CLOCK_SKEW.with(|skew| skew.set(0));
        let mut expected = vec![(public, [APPLIED; 32])];
        expected.extend(permitted.then_some((public, [WAITS; 32])));
        let mut held = line.held_rows(&reader).await;
        held.sort_unstable();
        assert_eq!(held, expected);
        assert_eq!(scalar(&reader, UNFINISHED).await, 0);
    }
}

#[tokio::test]
async fn the_applied_half_of_a_transaction_leaves_a_line_without_a_half_that_had_no_right() {
    for permitted in [true, false] {
        let line = LeftLine::followed_by_its_author().await;
        let (public, private) = (line.f.public, line.f.private);
        let salary = |row| change(private, row, None, Some(line.f.app().salary("1")));
        let never_arrives = line.author.author([1; 32], vec![salary(3)], vec![]);
        never_arrives.await.unwrap();
        let name = change(public, APPLIED, None, Some(line.f.app().name("Applied")));
        let both = [name, salary(WAITS)].map(RowWrite::changed).to_vec();
        let frames = line.author.author_bundle([2; 32], both, vec![]);
        let frames = frames.await.unwrap();
        let of = |scope| {
            let mut found = frames.iter();
            found.find(|frame| frame.scope().unwrap() == scope).unwrap()
        };
        let reader = line.reader(&[public]).await;
        line.follows_the_line(&reader).await;
        let status = reader.receive(of(public).clone()).await.unwrap();
        assert_eq!(status, ReceiveStatus::Applied);
        let waits = match permitted {
            true => of(private).clone(),
            false => line.without_the_right_to_insert(of(private)),
        };
        reader.receive(waits).await.unwrap();
        drop(reader);
        let reader = line.reader(&[public, private]).await;
        assert_eq!(scalar(&reader, UNFINISHED).await, 1);

        line.leaves_the_line(&reader).await;
        reader.settle().await.unwrap();
        let mut expected = vec![(public, [APPLIED; 32])];
        expected.extend(permitted.then_some((private, [WAITS; 32])));
        expected.sort_unstable();
        let mut held = line.held_rows(&reader).await;
        held.sort_unstable();
        assert_eq!(held, expected);
        assert_eq!(scalar(&reader, UNFINISHED).await, 0);
    }
}
