mod elsewhere;

use super::super::compaction::{follow_main, scalar, titles};
use super::*;

pub(super) const LOST_A_VERSION: usize = 0;
pub(super) const NEVER_KNEW_IT: usize = 1;
const ALSO_LOST_IT: usize = 2;
const BOTH: [usize; 2] = [LOST_A_VERSION, NEVER_KNEW_IT];
pub(super) const SHARED: u32 = 2;
pub(super) const LOST: u32 = 3;
const ALSO_LOST: u32 = 4;
const PAIRS: u8 = 64;
pub(super) const TABLES: [&str; 2] = ["items", "tags"];
const SMALL_PAGE: usize = 4096;
const FEW_PAGES_ABOVE_THE_BUDGET_FLOOR: usize =
    2 * crate::MAX_SECURE_FRAME + 64 * 1024 + 3 * SMALL_PAGE;

pub(super) fn fixed_key(pair: u8, device: usize) -> PrivateKey {
    let of_the_device = [pair, u8::try_from(device).unwrap()];
    PrivateKey::from_bytes(&rocky_core::commitment("fixture.key", &of_the_device))
}

const fn the_other(device: usize) -> usize {
    BOTH[1 - device]
}

pub(super) struct UnknownVersion {
    pub(super) lineage: Lineage,
    dir: Scratch,
    pair: u8,
    pub(super) keys: Vec<PrivateKey>,
    pub(super) devices: Vec<EncryptedReplica<TypedRows>>,
    late_item: Vec<EncryptedFrame>,
}

impl UnknownVersion {
    async fn set_aside_in_each_table(writes: usize) -> Self {
        let both = async |apart: &Self, number| {
            apart.write_to_both_tables(LOST_A_VERSION, number).await;
        };
        let apart = Self::set_aside(writes, both).await;
        let held = apart.held(LOST_A_VERSION).await;
        assert_eq!(held, TABLES.len() * writes);
        apart
    }
    pub(super) async fn set_aside(writes: usize, write: impl AsyncFn(&Self, usize)) -> Self {
        for pair in 0..PAIRS {
            let mut apart = Self::opened(pair).await;
            let fork = apart.devices[NEVER_KNEW_IT].followed_tip().await;
            let kept = apart.publish(NEVER_KNEW_IT, SHARED, fork).await;
            let lost = apart.publish(LOST_A_VERSION, LOST, fork).await;
            if lost < kept {
                continue;
            }
            for number in 0..writes {
                write(&apart, number).await;
            }
            apart.late_item = apart.item_of_the_other_device_on_the_lost_line().await;
            apart.meet_and_follow(SHARED).await;
            let lost = apart.lineage.definition(LOST).hash();
            let known = apart.devices[NEVER_KNEW_IT].tip_schema(lost).await;
            assert!(known.unwrap().is_none());
            return apart;
        }
        unreachable!("half of all pairs rank either way");
    }
    async fn opened(pair: u8) -> Self {
        Self::opened_with_links(pair, false).await
    }
    async fn opened_with_links(pair: u8, linked: bool) -> Self {
        let mut lineage = Lineage::pinned(pair);
        lineage.linked = linked;
        let mut apart = Self {
            lineage,
            dir: Scratch::new().await,
            pair,
            keys: Vec::new(),
            devices: Vec::new(),
            late_item: Vec::new(),
        };
        for device in [LOST_A_VERSION, NEVER_KNEW_IT, ALSO_LOST_IT] {
            assert_eq!(apart.open_another().await, device);
        }
        apart
    }
    pub(super) async fn open_another(&mut self) -> usize {
        let device = self.devices.len();
        let path = self.dir.path().join(format!("{device}.db"));
        let key = fixed_key(self.pair, device);
        let opened = self.lineage.open(&path, &key, SHARED, None).await.unwrap();
        follow_main(&self.lineage, &opened).await;
        self.keys.push(key);
        self.devices.push(opened);
        device
    }
    async fn a_new_device_joins_the_line_of(&mut self, sponsor: usize) -> usize {
        let device = self.devices.len();
        let path = self.dir.path().join(format!("{device}.db"));
        let key = fixed_key(self.pair, device);
        let (lineage, sponsor) = (&self.lineage, &self.devices[sponsor]);
        let graph = sponsor.tip_graph(lineage.domain).await.unwrap();
        let (app, config) = (lineage.app(SHARED), lineage.config(SHARED, &key));
        let main = Some("main".into());
        let joins = EncryptedReplica::open_following(path, app, config, graph, main);
        let joins = joins.await.unwrap();
        let (schema, domain, readers) = lineage.projection(SHARED);
        joins.install_tables(schema, domain, readers).await.unwrap();
        self.keys.push(key);
        self.devices.push(joins);
        device
    }
    async fn publish(&self, device: usize, version: u32, fork: rocky_core::TipId) -> Commitment {
        let replica = &self.devices[device];
        self.lineage.publish(replica, version).await.unwrap();
        self.follow(device, version).await;
        let graph = replica.tip_graph(self.lineage.domain).await.unwrap();
        graph.seal(fork).unwrap().unwrap().id().unwrap()
    }
    pub(super) async fn follow(&self, device: usize, version: u32) {
        let replica = &self.devices[device];
        if replica.pending_schema().await.unwrap().is_some() {
            let config = self.lineage.config(version, &self.keys[device]);
            let followed = self.lineage.follow(replica, config, version, &[]).await;
            assert!(followed.unwrap());
        }
        replica.finalize_path(self.lineage.domain).await.unwrap();
    }
    pub(super) async fn meet_and_follow(&self, version: u32) {
        let [one, other] = BOTH.map(|device| &self.devices[device]);
        crate::tests::exchange_graphs(one, other, self.lineage.domain).await;
        crate::tests::exchange_graphs(other, one, self.lineage.domain).await;
        for device in BOTH {
            self.follow(device, version).await;
        }
    }
    pub(super) async fn write_to_both_tables(&self, device: usize, number: usize) {
        for insert in [
            "INSERT INTO items(key,title) VALUES(?,'title')",
            "INSERT INTO tags(key,label) VALUES(?,'label')",
        ] {
            let key = text(&format!("{number}"));
            let session = session(&self.devices[device]).await;
            identity_insert(&session, insert, vec![key]).await.unwrap();
        }
    }
    async fn item_of_the_other_device_on_the_lost_line(&self) -> Vec<EncryptedFrame> {
        let (lost, also) = (&self.devices[LOST_A_VERSION], &self.devices[ALSO_LOST_IT]);
        crate::tests::exchange_graphs(lost, also, self.lineage.domain).await;
        self.follow(ALSO_LOST_IT, LOST).await;
        self.frames_of_an_item(ALSO_LOST_IT).await
    }
    async fn item_on_a_lost_line_of(&mut self, version: u32) -> Vec<EncryptedFrame> {
        for _ in 0..PAIRS {
            let device = self.open_another().await;
            let fork = self.devices[device].followed_tip().await;
            let peer = &self.devices[NEVER_KNEW_IT];
            let graph = peer.tip_graph(self.lineage.domain).await.unwrap();
            let kept = graph.seal(fork).unwrap().unwrap().id().unwrap();
            let gives_every_try_another_seal = 0;
            self.write_to_both_tables(device, gives_every_try_another_seal)
                .await;
            if self.publish(device, version, fork).await < kept {
                continue;
            }
            let frames = self.frames_of_an_item(device).await;
            crate::tests::exchange_graphs(&self.devices[device], peer, self.lineage.domain).await;
            return frames;
        }
        unreachable!("half of all lines lose");
    }
    async fn reopen(&mut self, device: usize, version: u32) {
        drop(self.devices.remove(device));
        let (path, key) = (
            self.dir.path().join(format!("{device}.db")),
            &self.keys[device],
        );
        let reopened = self.lineage.reopen(&path, key, SHARED, version).await;
        self.devices.insert(device, reopened.unwrap());
    }
    async fn gets_a_new_line_node(&self, device: usize) {
        let node = self.lineage.next_line_node(SHARED, &self.keys[device]);
        let registered = self.devices[device].register_line_node(node).await;
        registered.unwrap();
    }
    async fn frames_of_an_item(&self, device: usize) -> Vec<EncryptedFrame> {
        let insert = "INSERT INTO items(key,title) VALUES('late','title')";
        let session = session(&self.devices[device]).await;
        let written = identity_insert(&session, insert, vec![]).await.unwrap();
        written.committed.unwrap().frames
    }
    async fn transaction_in_both_tables(&self, device: usize) -> Vec<EncryptedFrame> {
        let session = session(&self.devices[device]).await;
        session.run("BEGIN", vec![]).await.unwrap();
        for insert in [
            "INSERT INTO items(key,title) VALUES('late','title')",
            "INSERT INTO tags(key,label) VALUES('late','label')",
        ] {
            identity_insert(&session, insert, vec![]).await.unwrap();
        }
        let written = session.run("COMMIT", vec![]).await.unwrap();
        written.committed.unwrap().frames
    }
    async fn held_in(&self, device: usize, table: &str) -> usize {
        let scope = self.lineage.scope(table);
        let held = self.devices[device].held_changes().await.unwrap();
        let of_the_table = |change: &&crate::HeldChange| change.intents[0].scope == scope;
        held.iter().filter(of_the_table).count()
    }
    pub(super) async fn held(&self, device: usize) -> usize {
        self.devices[device].held_changes().await.unwrap().len()
    }
    pub(super) async fn offered_to_the_peer(&self, table: &str) -> Vec<EncryptedFrame> {
        let key = &self.keys[NEVER_KNEW_IT];
        let credentials = self.lineage.credentials(SHARED, key);
        let (peer, scope) = (key.public_key(), self.lineage.scope(table));
        let holder = &self.devices[LOST_A_VERSION];
        let page = holder.held_frame_page(peer, &credentials, scope, None, crate::MAX_SECURE_FRAME);
        page.await.unwrap().0
    }
    pub(super) async fn sessions(
        &self,
        client: usize,
        server: usize,
    ) -> (crate::network::NativeSession, crate::network::NativeSession) {
        let [client, server] = [client, server].map(|device| {
            let key = &self.keys[device];
            let credentials = self.lineage.credentials(SHARED, key);
            (&self.devices[device], key.clone(), credentials)
        });
        let sessions = crate::network::link::testing::sessions(client, server).await;
        sessions.unwrap()
    }
    async fn small_session_leaves_changes_for_the_next(&self, client: usize) -> bool {
        let server = the_other(client);
        let (session, mut serving) = self.sessions(client, server).await;
        let mut session = session.with_budget(FEW_PAGES_ABOVE_THE_BUDGET_FLOOR);
        let scopes = TABLES.map(|table| self.lineage.scope(table));
        let (served, unfinished) =
            tokio::join!(serving.serve_to_end(&self.devices[server]), async {
                let replica = &self.devices[client];
                let unfinished = session.sync_held_changes(replica, &scopes, SMALL_PAGE);
                let unfinished = unfinished.await.unwrap();
                session.close().await.unwrap();
                unfinished
            });
        served.unwrap();
        unfinished
    }
    async fn small_sessions_until_nothing_is_left(&self, client: usize) -> usize {
        let every_write = self.held(LOST_A_VERSION).await;
        let mut sessions = 1;
        while self.small_session_leaves_changes_for_the_next(client).await {
            sessions += 1;
            assert!(
                sessions <= every_write,
                "the writes passed over by a peer are walked again and again"
            );
        }
        sessions
    }
    pub(super) async fn exchange_rows(&self, client: usize, server: usize) {
        let (mut session, mut serving) = self.sessions(client, server).await;
        let (served, ()) = tokio::join!(serving.serve_to_end(&self.devices[server]), async {
            let (replica, quota) = (&self.devices[client], crate::MAX_SECURE_FRAME / 2);
            let scopes = TABLES.map(|table| self.lineage.scope(table));
            let unfinished = session.sync_held_changes(replica, &scopes, quota).await;
            assert!(!unfinished.unwrap());
            for scope in scopes {
                session.trade(replica, scope, quota).await.unwrap();
                session.push(replica, scope, quota).await.unwrap();
            }
            session.close().await.unwrap();
        });
        served.unwrap();
    }
    async fn catches_up(&self, client: usize, server: usize) {
        let (mut session, mut serving) = self.sessions(client, server).await;
        let (served, ()) = tokio::join!(serving.serve_to_end(&self.devices[server]), async {
            let (replica, quota) = (&self.devices[client], crate::MAX_SECURE_FRAME / 2);
            session.rebootstrap_at_seals(replica).await.unwrap();
            for table in TABLES {
                let scope = self.lineage.scope(table);
                session.sync_scope(replica, scope, quota).await.unwrap();
                session.push(replica, scope, quota).await.unwrap();
            }
            session.close().await.unwrap();
        });
        served.unwrap();
    }
}

#[tokio::test]
async fn rows_get_their_turn_after_more_writes_of_an_unknown_version_than_a_session_carries() {
    const WRITES: usize = 24;
    for client in BOTH {
        let apart = UnknownVersion::set_aside_in_each_table(WRITES).await;
        let sessions = apart.small_sessions_until_nothing_is_left(client).await;
        assert!(
            sessions > TABLES.len(),
            "each table's writes need more than one session"
        );
        assert_eq!(apart.held(LOST_A_VERSION).await, TABLES.len() * WRITES);
        assert_eq!(apart.held(NEVER_KNEW_IT).await, TABLES.len() * WRITES);

        apart.write_to_both_tables(NEVER_KNEW_IT, WRITES).await;
        apart.exchange_rows(client, the_other(client)).await;
        let rows = titles(&apart.devices[NEVER_KNEW_IT]).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(titles(&apart.devices[LOST_A_VERSION]).await, rows);
    }
}

#[tokio::test]
async fn a_write_set_aside_in_a_walked_table_while_the_next_is_walked_still_arrives() {
    const WRITES: usize = 8;
    const WALKS_PER_TABLE: usize = 3;
    for client in BOTH {
        let apart = UnknownVersion::set_aside_in_each_table(WRITES).await;
        let mut late = Some(apart.late_item.clone());
        let mut sessions = 0;
        while apart
            .small_session_leaves_changes_for_the_next(client)
            .await
        {
            sessions += 1;
            assert!(sessions <= WALKS_PER_TABLE * TABLES.len() * WRITES);
            let walked = apart.held_in(NEVER_KNEW_IT, "items").await;
            let next = apart.held_in(NEVER_KNEW_IT, "tags").await;
            if walked == WRITES
                && (1..WRITES).contains(&next)
                && let Some(late) = late.take()
            {
                let holder = &apart.devices[LOST_A_VERSION];
                holder.receive_held_frames(late).await.unwrap();
            }
        }
        assert!(
            late.is_none(),
            "the second table is walked in several sessions"
        );
        assert_eq!(apart.held_in(NEVER_KNEW_IT, "items").await, WRITES + 1);
        assert_eq!(apart.held_in(NEVER_KNEW_IT, "tags").await, WRITES);
    }
}

#[tokio::test]
async fn a_page_with_sql_of_two_versions_keeps_both_and_deduplicates_an_unknown_one() {
    let mut apart = UnknownVersion::set_aside_in_each_table(1).await;
    let peer = &apart.devices[NEVER_KNEW_IT];
    apart.lineage.publish(peer, LOST).await.unwrap();
    apart.meet_and_follow(LOST).await;
    let known = apart.late_item.clone();
    let unknown = apart.item_on_a_lost_line_of(ALSO_LOST).await;
    let peer = &apart.devices[NEVER_KNEW_IT];
    let also_lost = apart.lineage.definition(ALSO_LOST).hash();
    assert!(peer.tip_schema(also_lost).await.unwrap().is_none());

    let page = [unknown.clone(), known, unknown].concat();
    peer.receive_held_frames(page).await.unwrap();
    let held = peer.held_changes().await.unwrap();
    assert_eq!(held.len(), 2);
    assert!(
        held.iter()
            .all(|change| change.intents[0].scope == apart.lineage.scope("items"))
    );
}

const WAITING: &str = "SELECT COUNT(*) FROM secure_operations WHERE status='pending'";

struct Skipped {
    apart: UnknownVersion,
    late: Vec<EncryptedFrame>,
}

impl Skipped {
    const WRITER: usize = LOST_A_VERSION;
    const WINNER: usize = NEVER_KNEW_IT;
    const READER: usize = 3;

    async fn losing_line(linked: bool) -> UnknownVersion {
        for pair in 0..PAIRS {
            let apart = UnknownVersion::opened_with_links(pair, linked).await;
            let fork = apart.devices[Self::WRITER].followed_tip().await;
            let lost = apart.publish(Self::WRITER, LOST, fork).await;
            let kept = apart.publish(Self::WINNER, SHARED, fork).await;
            if kept < lost {
                return apart;
            }
        }
        unreachable!("half of all pairs rank either way");
    }
    async fn a_transaction_waits_for_the_version_its_reader_skipped() -> Self {
        Self::written_on_the_skipped_version(Self::losing_line(false).await).await
    }
    async fn written_on_the_skipped_version(mut apart: UnknownVersion) -> Self {
        let late = apart.transaction_in_both_tables(Self::WRITER).await;
        let writes = &apart.devices[Self::WRITER];
        apart.lineage.publish(writes, SHARED).await.unwrap();
        let joined = apart.a_new_device_joins_the_line_of(Self::WRITER).await;
        assert_eq!(joined, Self::READER);
        let reads = &apart.devices[Self::READER];
        let skipped = apart.lineage.definition(LOST).hash();
        assert!(reads.tip_schema(skipped).await.unwrap().is_none());
        for received in reads.receive_all(late.clone()).await {
            assert_eq!(received.unwrap(), crate::ReceiveStatus::PendingDependencies);
        }
        apart.write_to_both_tables(Self::READER, 0).await;
        Self { apart, late }
    }
    fn reader(&self) -> &EncryptedReplica<TypedRows> {
        &self.apart.devices[Self::READER]
    }
    async fn moves_to_the_winning_line(&self, device: usize) {
        let [winner, moves] = [Self::WINNER, device].map(|device| &self.apart.devices[device]);
        crate::tests::exchange_graphs(winner, moves, self.apart.lineage.domain).await;
        self.apart.follow(device, SHARED).await;
    }
    async fn assert_held_without_the_version(&self) {
        let version = self.apart.lineage.definition(LOST).hash();
        let reads = self.reader();
        assert!(reads.tip_schema(version).await.unwrap().is_none());
        assert_eq!(scalar(reads, WAITING).await, 0);
        let held = reads.held_changes().await.unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].intents.len(), TABLES.len());
        let required = reads.required_schemas().await.unwrap();
        assert!(required.iter().any(|(_, hash)| *hash == version));
        assert!(
            !reads
                .missing_live_schemas()
                .await
                .unwrap()
                .contains(&version)
        );
    }
}

#[tokio::test]
async fn a_skipped_transaction_is_held_and_forwarded_before_either_reader_knows_the_version() {
    let skipped = Skipped::a_transaction_waits_for_the_version_its_reader_skipped().await;
    let (lineage, reads) = (&skipped.apart.lineage, skipped.reader());
    skipped.moves_to_the_winning_line(Skipped::READER).await;
    skipped.assert_held_without_the_version().await;
    let held = reads.held_changes().await.unwrap();
    let peer = &skipped.apart.devices[Skipped::WINNER];
    crate::tests::exchange_graphs(reads, peer, lineage.domain).await;
    let key = &skipped.apart.keys[Skipped::WINNER];
    let credentials = lineage.credentials(SHARED, key);
    for table in TABLES {
        let page = reads
            .held_frame_page(
                key.public_key(),
                &credentials,
                lineage.scope(table),
                None,
                crate::MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        assert!(!page.0.is_empty());
        peer.receive_held_frames(page.0).await.unwrap();
    }
    assert!(
        peer.tip_schema(lineage.definition(LOST).hash())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(peer.held_changes().await.unwrap(), held);
    peer.receive_held_frames(skipped.late.clone())
        .await
        .unwrap();
    lineage.install_required(reads).await;
    lineage.install_required(peer).await;
    assert_eq!(peer.held_changes().await.unwrap(), held);
    assert_eq!(reads.held_changes().await.unwrap(), held);
}

#[tokio::test]
async fn a_linked_table_can_be_rederived_without_the_held_writes_version() {
    let apart = Skipped::losing_line(true).await;
    let skipped = Skipped::written_on_the_skipped_version(apart).await;
    skipped.moves_to_the_winning_line(Skipped::READER).await;
    let reads = skipped.reader();
    let before = titles(reads).await;
    assert!(!before.is_empty());
    let scope = skipped.apart.lineage.scope("items");
    reads.mark_rederive_for_test(scope).await.unwrap();
    reads.rederive().await.unwrap();
    assert_eq!(
        scalar(reads, "SELECT COUNT(*) FROM secure_replayed_rederive").await,
        0
    );
    assert_eq!(titles(reads).await, before);
    skipped.assert_held_without_the_version().await;
}

#[tokio::test]
async fn a_transaction_whose_version_never_arrives_holds_up_no_later_write_of_its_author() {
    let (reader, writer) = (Skipped::READER, Skipped::WRITER);
    let mut skipped = Skipped::a_transaction_waits_for_the_version_its_reader_skipped().await;
    for device in [reader, writer] {
        skipped.moves_to_the_winning_line(device).await;
    }
    let on_the_shared_version = vec![text("0"), text("title")];
    assert_eq!(
        titles(skipped.reader()).await,
        std::slice::from_ref(&on_the_shared_version)
    );
    skipped.apart.gets_a_new_line_node(writer).await;
    let (seals_and_compacts, restarts) = (2, 3);
    for number in 1..=4 {
        if number == restarts {
            skipped.apart.reopen(reader, SHARED).await;
        }
        let (lineage, writes) = (&skipped.apart.lineage, &skipped.apart.devices[writer]);
        skipped.apart.write_to_both_tables(writer, number).await;
        if number == seals_and_compacts {
            lineage.publish(writes, SHARED).await.unwrap();
            writes.finalize_path(lineage.domain).await.unwrap();
            let compacted = writes.compact(lineage.domain, 0).await.unwrap();
            assert!(compacted.compacted.is_some());
        }
        crate::tests::exchange_graphs(writes, skipped.reader(), lineage.domain).await;
        skipped.apart.catches_up(reader, writer).await;
        let reads = skipped.reader();
        reads.finalize_path(lineage.domain).await.unwrap();
        let rows = titles(writes).await;
        assert_eq!(rows.len(), number + 1);
        assert_eq!(rows[0], on_the_shared_version);
        assert_eq!(titles(reads).await, rows);
        skipped.assert_held_without_the_version().await;
    }
}

#[tokio::test]
async fn a_new_device_keeps_a_write_of_a_version_it_never_installed_when_its_line_is_lost() {
    let mut apart = UnknownVersion::set_aside_in_each_table(1).await;
    let losing = &apart.devices[ALSO_LOST_IT];
    apart.lineage.publish(losing, SHARED).await.unwrap();
    let joined = apart.a_new_device_joins_the_line_of(ALSO_LOST_IT).await;
    let (lineage, joins) = (&apart.lineage, &apart.devices[joined]);
    let missing = joins.missing_live_schemas().await.unwrap();
    assert!(missing.contains(&lineage.definition(LOST).hash()));
    for received in joins.receive_all(apart.late_item.clone()).await {
        assert_eq!(received.unwrap(), crate::ReceiveStatus::PendingDependencies);
    }
    let waiting = scalar(joins, WAITING).await;
    assert!(waiting > 0);

    let winner = &apart.devices[NEVER_KNEW_IT];
    let won = crate::tests::all_tip_statements(winner).await;
    joins.receive_tip_statements(&won).await.unwrap();
    assert_eq!(joins.followed_tip().await, winner.followed_tip().await);
    assert_eq!(joins.held_changes().await.unwrap().len(), 1);
    assert_eq!(scalar(joins, WAITING).await, 0);
    assert!(
        joins
            .tip_schema(lineage.definition(LOST).hash())
            .await
            .unwrap()
            .is_none()
    );

    let next = lineage.publish(winner, LOST).await.unwrap();
    joins.receive_tip_statements(&next).await.unwrap();
    lineage.install_required(joins).await;
    let again = joins.receive_held_frames(apart.late_item.clone()).await;
    again.unwrap();
    assert_eq!(joins.held_changes().await.unwrap().len(), 1);
    assert_eq!(scalar(joins, WAITING).await, 0);
}

#[tokio::test]
async fn the_reader_missing_a_lost_version_can_write_seal_finalize_and_compact() {
    let (reader, writer) = (Skipped::READER, Skipped::WRITER);
    let skipped = Skipped::a_transaction_waits_for_the_version_its_reader_skipped().await;
    for device in [reader, writer] {
        skipped.moves_to_the_winning_line(device).await;
    }
    let apart = &skipped.apart;
    let (reads, lineage) = (skipped.reader(), &apart.lineage);
    if reads.line_node_needed().await {
        apart.gets_a_new_line_node(reader).await;
    }
    apart.write_to_both_tables(reader, 7).await;
    let before = titles(reads).await;
    assert!(before.contains(&vec![text("7"), text("title")]));
    skipped.assert_held_without_the_version().await;
    let tip = reads.followed_tip().await;
    let seal = reads
        .seal_contents(lineage.domain, tip, false)
        .await
        .unwrap();
    assert!(!seal.advances.is_empty());
    lineage.publish(reads, SHARED).await.unwrap();
    let graph = reads.tip_graph(lineage.domain).await.unwrap();
    let expected = graph.seal(tip).unwrap().unwrap().id().unwrap();
    reads.finalize_path(lineage.domain).await.unwrap();
    let status = reads.compaction_status(lineage.domain).await.unwrap();
    assert_eq!((status.finalized, status.waiting), (Some(expected), None));
    let report = reads.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(expected), "{report:?}");
    assert_eq!(report.waiting, None);
    assert_eq!(titles(reads).await, before);
    skipped.assert_held_without_the_version().await;
}

async fn same_signer_after_held_writes(known: bool, count: usize) -> UnknownVersion {
    let (writer, winner) = (Skipped::WRITER, Skipped::WINNER);
    let mut apart = Skipped::losing_line(false).await;
    let writes = &apart.devices[writer];
    let mut first = Vec::new();
    for number in 0..count {
        let insert = identity_insert(
            &session(writes).await,
            "INSERT INTO items(key,title) VALUES(?,'title')",
            vec![text(&format!("early-{number}"))],
        )
        .await
        .unwrap();
        first.extend(insert.committed.unwrap().frames);
    }
    let lost = writes.followed_tip().await;
    apart.lineage.publish(writes, SHARED).await.unwrap();
    apart.follow(writer, SHARED).await;
    let reader = apart.a_new_device_joins_the_line_of(writer).await;
    let later = identity_insert(
        &session(&apart.devices[writer]).await,
        "INSERT INTO items(key,title) VALUES('later','on the shared version')",
        vec![],
    )
    .await
    .unwrap();
    let later = later.committed.unwrap().frames;
    let operation = later[0].operation_ref().unwrap();
    assert_eq!(
        operation.header.backlink,
        Some(first.last().unwrap().id().unwrap())
    );
    assert_eq!(
        operation.header.public_key,
        first[0].operation_ref().unwrap().header.public_key
    );
    let reads = &apart.devices[reader];
    let version = apart.lineage.definition(LOST);
    if known {
        reads
            .install_tip_schema(lost, version.clone(), b"checked".to_vec())
            .await
            .unwrap();
    }
    assert_eq!(
        reads.tip_schema(version.hash()).await.unwrap().is_some(),
        known
    );
    for received in reads.receive_all(first).await {
        received.unwrap();
    }
    crate::tests::exchange_graphs(&apart.devices[winner], reads, apart.lineage.domain).await;
    apart.follow(reader, SHARED).await;
    let statuses = reads.receive_all(later).await;
    assert_eq!(
        apart.held(reader).await,
        count,
        "known={known} {statuses:?}"
    );
    for received in statuses {
        assert_eq!(
            received.unwrap(),
            crate::ReceiveStatus::Applied,
            "known={known}"
        );
    }
    assert_eq!(
        titles(reads).await,
        [vec![text("later"), text("on the shared version")]]
    );
    apart
}
#[tokio::test]
async fn a_live_backlink_to_a_held_write_of_an_installed_version_can_apply() {
    same_signer_after_held_writes(true, 1).await;
}
#[tokio::test]
async fn a_live_backlink_to_a_held_write_of_a_skipped_version_can_apply() {
    same_signer_after_held_writes(false, 1).await;
}

#[tokio::test]
async fn a_third_device_receives_the_live_write_after_the_held_one_by_sync() {
    for (known, count) in [(true, 1), (false, 1), (false, 40)] {
        let apart = same_signer_after_held_writes(known, count).await;
        let (source, target) = (Skipped::READER, Skipped::WINNER);
        let (offers, pulls) = (&apart.devices[source], &apart.devices[target]);
        crate::tests::exchange_graphs(offers, pulls, apart.lineage.domain).await;
        apart.follow(target, SHARED).await;
        for _ in 0..3 {
            apart.catches_up(target, source).await;
        }
        let items = apart.lineage.scope("items");
        let sender = offers.frontier(items).await.unwrap();
        let receiver = pulls.frontier(items).await.unwrap();
        assert_eq!(apart.held(target).await, count);
        assert_eq!(
            titles(pulls).await,
            titles(offers).await,
            "known={known} {sender:?} {receiver:?}"
        );
        assert_eq!(sender, receiver);
        assert_eq!(sender.logs.len(), 1);
        assert_eq!(sender.logs[0].held, count as u64 + 1);
        assert_eq!(sender.logs[0].applied, sender.logs[0].held);
    }
}

#[tokio::test]
async fn one_pull_from_a_relay_includes_the_visible_suffix_of_a_held_log() {
    for visible in [1, 70] {
        let apart = same_signer_after_held_writes(false, 1).await;
        let (source, target) = (Skipped::READER, Skipped::WINNER);
        let (relay, reader) = (&apart.devices[source], &apart.devices[target]);
        let writer = session(&apart.devices[Skipped::WRITER]).await;
        let items = apart.lineage.scope("items");
        let author = relay.frontier(items).await.unwrap().logs[0].author;
        for n in 1..visible {
            let inserted = identity_insert(
                &writer,
                "INSERT INTO items(key,title) VALUES(?,'visible')",
                vec![text(&format!("suffix-{n}"))],
            )
            .await
            .unwrap();
            for frame in inserted.committed.unwrap().frames {
                assert_eq!(frame.operation_ref().unwrap().header.public_key, author);
                assert_eq!(
                    relay.receive(frame).await.unwrap(),
                    crate::ReceiveStatus::Applied
                );
            }
        }
        assert_eq!(apart.held(source).await, 1);
        assert_eq!(titles(relay).await.len(), visible);
        crate::tests::exchange_graphs(relay, reader, apart.lineage.domain).await;
        apart.follow(target, SHARED).await;
        let (mut client, mut server) = apart.sessions(target, source).await;
        let (served, ()) = tokio::join!(server.serve_to_end(relay), async {
            let report = client
                .sync_scope(reader, items, crate::MAX_SECURE_FRAME / 2)
                .await
                .unwrap();
            assert!(report.rebootstrap.is_none());
            assert!(!report.catch_up.exhausted);
            assert_eq!(report.catch_up.pages, (visible + 1).div_ceil(32));
            assert_eq!(client.sent_counts.ranges, 1);
            client.close().await.unwrap();
        });
        served.unwrap();
        assert_eq!(titles(reader).await, titles(relay).await);
        assert_eq!(apart.held(target).await, 1);
        assert_eq!(
            reader.frontier(items).await.unwrap(),
            relay.frontier(items).await.unwrap()
        );
    }
}

#[tokio::test]
async fn a_visible_suffix_cannot_acknowledge_an_absent_or_partly_held_prefix() {
    let apart = same_signer_after_held_writes(false, 2).await;
    let (source, target) = (Skipped::READER, Skipped::WINNER);
    let (offers, pulls) = (&apart.devices[source], &apart.devices[target]);
    crate::tests::exchange_graphs(offers, pulls, apart.lineage.domain).await;
    apart.follow(target, SHARED).await;
    let items = apart.lineage.scope("items");
    let mut frames = crate::tests::stored_frames(
        offers,
        "SELECT header,body FROM secure_operations ORDER BY sequence",
    )
    .await;
    let last = frames.pop().unwrap();
    assert_eq!(last.operation_ref().unwrap().header.seq_num, 2);
    pulls.receive(last).await.unwrap();
    assert_eq!(
        scalar(pulls, "SELECT count(*) FROM secure_operations").await,
        1
    );
    assert!(pulls.frontier(items).await.unwrap().logs.is_empty());
    pulls
        .receive_held_frames(vec![frames.remove(0)])
        .await
        .unwrap();
    assert_eq!(apart.held(target).await, 1);
    assert!(pulls.frontier(items).await.unwrap().logs.is_empty());
    pulls.receive_held_frames(frames).await.unwrap();
    assert_eq!(apart.held(target).await, 2);
    assert_eq!(pulls.frontier(items).await.unwrap().logs[0].held, 3);
}

#[tokio::test]
async fn installing_the_current_key_retries_a_live_suffix_behind_an_excluded_pending_write() {
    let (apart, excluded) = missing_old_key(1).await;
    let reads = &apart.devices[Skipped::READER];
    let items = apart.lineage.scope("items");
    let visible = titles(reads).await;
    reads
        .install_key_epoch(KeyMaterial::new(items, 1, [40; 32]))
        .await
        .unwrap();
    assert_eq!(
        reads.receipt_status(excluded).await.unwrap(),
        crate::ReceiveStatus::Held
    );
    assert_eq!(titles(reads).await, visible);
}

async fn missing_old_key(count: usize) -> (UnknownVersion, p2panda_core::Hash) {
    let (writer, winner) = (Skipped::WRITER, Skipped::WINNER);
    let mut apart = Skipped::losing_line(false).await;
    let mut first = apart.frames_of_an_item(writer).await;
    for number in 1..count {
        let written = identity_insert(
            &session(&apart.devices[writer]).await,
            "INSERT INTO items(key,title) VALUES(?,'early')",
            vec![text(&number.to_string())],
        )
        .await
        .unwrap();
        first.extend(written.committed.unwrap().frames);
    }
    let lost = apart.devices[writer].followed_tip().await;
    apart
        .lineage
        .publish(&apart.devices[writer], SHARED)
        .await
        .unwrap();
    apart.follow(writer, SHARED).await;
    let reader = apart.a_new_device_joins_the_line_of(writer).await;
    let items = apart.lineage.scope("items");
    let current = || KeyMaterial::new(items, 2, [7; 32]);
    let writes = &apart.devices[writer];
    writes.install_key_epoch(current()).await.unwrap();
    let later = identity_insert(
        &session(writes).await,
        "INSERT INTO items(key,title) VALUES('later','on the shared version')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap()
    .frames;
    let live = later[0].id().unwrap();
    let excluded = first.last().unwrap().id().unwrap();
    assert_eq!(
        later[0].operation_ref().unwrap().header.backlink,
        Some(excluded)
    );
    let reads = &apart.devices[reader];
    reads
        .install_tip_schema(lost, apart.lineage.definition(LOST), b"checked".to_vec())
        .await
        .unwrap();
    crate::tests::exchange_graphs(&apart.devices[winner], reads, apart.lineage.domain).await;
    apart.follow(reader, SHARED).await;
    reads.logout().await;
    first.extend(later);
    for result in reads.receive_all(first).await {
        assert_eq!(result.unwrap(), crate::ReceiveStatus::MissingKey);
    }
    reads.install_key_epoch(current()).await.unwrap();
    assert_eq!(
        reads.receipt_status(excluded).await.unwrap(),
        crate::ReceiveStatus::MissingKey
    );
    assert_eq!(
        reads.receipt_status(live).await.unwrap(),
        crate::ReceiveStatus::Applied
    );
    let visible = titles(reads).await;
    assert_eq!(
        visible,
        [vec![text("later"), text("on the shared version")]]
    );
    (apart, excluded)
}
#[tokio::test]
async fn a_forwarded_half_is_held_before_its_sibling_and_survives_rederive() {
    let apart = Skipped::losing_line(true).await;
    let skipped = Skipped::written_on_the_skipped_version(apart).await;
    skipped.moves_to_the_winning_line(Skipped::READER).await;
    let (apart, sender) = (&skipped.apart, skipped.reader());
    let (lineage, peer) = (&apart.lineage, &apart.devices[Skipped::WINNER]);
    let key = &apart.keys[Skipped::WINNER];
    let chain = lineage.credentials(SHARED, key);
    crate::tests::exchange_graphs(sender, peer, lineage.domain).await;
    apart.write_to_both_tables(Skipped::WINNER, 1).await;
    let expected = sender.held_changes().await.unwrap();
    for (index, table) in TABLES.into_iter().enumerate() {
        let scope = lineage.scope(table);
        let page = sender
            .held_frame_page(
                key.public_key(),
                &chain,
                scope,
                None,
                crate::MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        peer.receive_held_frames(page.0).await.unwrap();
        let held = peer.held_changes().await.unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].id, expected[0].id);
        assert_eq!(held[0].intents.len(), index + 1);
        assert_eq!(scalar(peer, WAITING).await, 0);
        peer.mark_rederive_for_test(scope).await.unwrap();
        peer.rederive().await.unwrap();
        assert_eq!(peer.held_changes().await.unwrap(), held);
    }
    assert_eq!(peer.held_changes().await.unwrap(), expected);
}

#[tokio::test]
async fn a_missing_key_epoch_skips_a_held_write_before_and_after_installing_its_version() {
    let apart = UnknownVersion::set_aside(1, async |apart, _| {
        let next = KeyMaterial::new(apart.lineage.scope("items"), 2, [7; 32]);
        let writes = &apart.devices[LOST_A_VERSION];
        writes.install_key_epoch(next).await.unwrap();
        apart.frames_of_an_item(LOST_A_VERSION).await;
    })
    .await;
    let peer = &apart.devices[NEVER_KNEW_IT];
    let frames = apart.offered_to_the_peer("items").await;
    assert_eq!(frames.len(), 1);
    for knows in [false, true] {
        if knows {
            apart.lineage.publish(peer, LOST).await.unwrap();
            apart.follow(NEVER_KNEW_IT, LOST).await;
        }
        peer.receive_held_frames(frames.clone()).await.unwrap();
        assert_eq!(scalar(peer, WAITING).await, 0);
        assert_eq!(apart.held(NEVER_KNEW_IT).await, 0);
    }
}

#[cfg(not(target_family = "wasm"))]
mod slow_pages {
    use super::*;
    use crate::network::{NativeSession, link::channels::tests::pace_fragments};
    use std::time::Duration;

    const PER_FRAGMENT: Duration = Duration::from_secs(9);

    async fn large_write(apart: &UnknownVersion) {
        identity_insert(
            &session(&apart.devices[LOST_A_VERSION]).await,
            "INSERT INTO items(key,title) VALUES('large',?)",
            vec![text(&"x".repeat(113 * 1024))],
        )
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_queued_upload_outlives_slow_fragments_in_both_receive_windows() {
        use crate::network::link::testing;

        let apart = UnknownVersion::opened(0).await;
        let (source, target) = (
            &apart.devices[LOST_A_VERSION],
            &apart.devices[NEVER_KNEW_IT],
        );
        let sql = session(source).await;
        for key in ["a", "b"] {
            for statement in [
                "INSERT INTO items(key,title) VALUES(?,?)",
                "INSERT INTO tags(key,label) VALUES(?,?)",
            ] {
                identity_insert(
                    &sql,
                    statement,
                    vec![text(key), text(&"x".repeat(113 * 1024))],
                )
                .await
                .unwrap();
            }
        }
        let [caller, peer] = BOTH.map(|device| {
            let key = &apart.keys[device];
            (
                &apart.devices[device],
                key.clone(),
                apart.lineage.credentials(SHARED, key),
            )
        });
        let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME);
        let (dialed, accepted) = testing::links(near, far, caller, peer).await;
        let (near, far) = testing::greeted((dialed.unwrap(), source), (accepted.unwrap(), target))
            .await
            .unwrap();
        let handle = near.channels.handle.clone();
        let (served, mut incoming) = tokio::sync::mpsc::channel(4);
        let outbound = rocky_platform::task::spawn(near.drive(tokio::sync::mpsc::channel(1).0));
        let inbound = rocky_platform::task::spawn(far.drive(served));
        let mut open = async || {
            let client = handle.open_announced().await.unwrap();
            let server = incoming.recv().await.unwrap();
            (client, server)
        };
        let (first, second, third) = (open().await, open().await, open().await);
        let push = async |(mut client, mut server): (NativeSession, NativeSession), table, slow| {
            let scope = apart.lineage.scope(table);
            let lower = target.frontier(scope).await.unwrap();
            if slow {
                pace_fragments(&mut client, PER_FRAGMENT);
            } else {
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
            tokio::select! {
                result = client.push_beyond(source, scope, Some(lower), MAX_SECURE_FRAME / 2) => result.unwrap(),
                result = server.serve(target) => panic!("serving ended: {result:?}"),
            }
        };
        let (items, tags, queued) = tokio::join!(
            push(first, "items", true),
            push(second, "tags", true),
            push(third, "items", false)
        );
        assert_eq!((items.frames, tags.frames), (2, 2));
        assert!(!queued.exhausted && !queued.behind);
        for table in TABLES {
            let scope = apart.lineage.scope(table);
            assert_eq!(
                source.frontier(scope).await.unwrap(),
                target.frontier(scope).await.unwrap()
            );
        }
        outbound.abort();
        inbound.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_single_page_push_outlives_one_request_with_fragment_progress() {
        let apart = UnknownVersion::opened(0).await;
        large_write(&apart).await;
        let (source, target) = (
            &apart.devices[LOST_A_VERSION],
            &apart.devices[NEVER_KNEW_IT],
        );
        let scope = apart.lineage.scope("items");
        let (mut client, mut server) = apart.sessions(LOST_A_VERSION, NEVER_KNEW_IT).await;
        let lower = target.frontier(scope).await.unwrap();
        pace_fragments(&mut client, PER_FRAGMENT);
        let start = tokio::time::Instant::now();
        let pushed = tokio::select! {
            result = client.push_beyond(source, scope, Some(lower), MAX_SECURE_FRAME / 2) => result.unwrap(),
            result = server.serve(target) => panic!("serving ended: {result:?}"),
        };
        assert_eq!(pushed.frames, 1);
        assert_eq!(server.sent_counts.ranges, 0);
        assert!(start.elapsed() > Duration::from_secs(120));
        assert_eq!(titles(source).await, titles(target).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_push_outlives_one_request_with_fragment_progress() {
        held_page(LOST_A_VERSION).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_pull_outlives_one_request_with_fragment_progress() {
        held_page(NEVER_KNEW_IT).await;
    }

    async fn held_page(caller: usize) {
        let apart = UnknownVersion::set_aside(1, async |apart, _| large_write(apart).await).await;
        let scope = apart.lineage.scope("items");
        let peer = the_other(caller);
        let (mut client, mut server) = apart.sessions(caller, peer).await;
        let push = caller == LOST_A_VERSION;
        pace_fragments(if push { &mut client } else { &mut server }, PER_FRAGMENT);
        let start = tokio::time::Instant::now();
        let page = async {
            let replica = &apart.devices[caller];
            if push {
                client
                    .push_held_page(replica, scope, None, MAX_SECURE_FRAME)
                    .await
            } else {
                client
                    .pull_held_page(replica, scope, None, MAX_SECURE_FRAME)
                    .await
            }
        };
        let moved = tokio::select! {
            result = page => result.unwrap(),
            result = server.serve(&apart.devices[peer]) => panic!("serving ended: {result:?}"),
        };
        assert_eq!(moved, (1, None));
        assert!(start.elapsed() > Duration::from_secs(120));
        assert_eq!(apart.held(NEVER_KNEW_IT).await, 1);
        assert_eq!(apart.held(LOST_A_VERSION).await, 1);
    }
}
