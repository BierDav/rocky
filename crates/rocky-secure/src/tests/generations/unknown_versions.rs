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
        let mut apart = Self {
            lineage: Lineage::pinned(pair),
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
        assert_eq!(apart.held(NEVER_KNEW_IT).await, 0);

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
        apart.small_sessions_until_nothing_is_left(client).await;
        assert_eq!(apart.held(NEVER_KNEW_IT).await, 0);

        let learns = &apart.devices[NEVER_KNEW_IT];
        apart.lineage.publish(learns, LOST).await.unwrap();
        apart.meet_and_follow(LOST).await;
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
async fn a_page_with_writes_of_a_known_and_an_unknown_version_leaves_the_known_ones() {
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
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].intents[0].scope, apart.lineage.scope("items"));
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

    async fn a_transaction_waits_for_the_version_its_reader_skipped() -> Self {
        for pair in 0..PAIRS {
            let apart = UnknownVersion::opened(pair).await;
            let fork = apart.devices[Self::WRITER].followed_tip().await;
            let lost = apart.publish(Self::WRITER, LOST, fork).await;
            let kept = apart.publish(Self::WINNER, SHARED, fork).await;
            if kept < lost {
                return Self::written_on_the_skipped_version(apart).await;
            }
        }
        unreachable!("half of all pairs rank either way");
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
    async fn assert_the_transaction_waits_and_is_reported(&self) {
        let skipped = self.apart.lineage.definition(LOST).hash();
        assert!(self.reader().tip_schema(skipped).await.unwrap().is_none());
        let waiting = scalar(self.reader(), WAITING).await;
        assert_eq!(usize::try_from(waiting).unwrap(), self.late.len());
        let blockers = self.reader().blockers().await.unwrap();
        for table in TABLES {
            let label = rocky_core::scope_label(&self.apart.lineage.scope(table));
            let reported = blockers.iter().any(|blocker| {
                blocker.scope == label
                    && matches!(blocker.kind, rocky_core::BlockerKind::PendingFrames { .. })
            });
            assert!(reported, "{table} is missing in {blockers:?}");
        }
    }
}

#[tokio::test]
async fn a_transaction_that_waits_for_a_skipped_version_is_set_aside_once_the_version_arrives() {
    let skipped = Skipped::a_transaction_waits_for_the_version_its_reader_skipped().await;
    let (lineage, reads) = (&skipped.apart.lineage, skipped.reader());
    let before = reads.held_changes().await.unwrap();
    skipped.moves_to_the_winning_line(Skipped::READER).await;
    skipped.assert_the_transaction_waits_and_is_reported().await;
    let left = reads.held_changes().await.unwrap();
    assert!(before.iter().all(|change| left.contains(change)));

    lineage.publish(reads, LOST).await.unwrap();
    skipped.apart.follow(Skipped::READER, LOST).await;
    assert_eq!(scalar(reads, WAITING).await, 0);
    let mut set_aside = reads.held_changes().await.unwrap();
    set_aside.retain(|change| !left.contains(change));

    let gets_it_late = &skipped.apart.devices[Skipped::WINNER];
    crate::tests::exchange_graphs(reads, gets_it_late, lineage.domain).await;
    skipped.apart.follow(Skipped::WINNER, LOST).await;
    for received in gets_it_late.receive_all(skipped.late.clone()).await {
        received.unwrap();
    }
    assert_eq!(set_aside.len(), 1);
    assert_eq!(set_aside[0].intents.len(), TABLES.len());
    assert_eq!(gets_it_late.held_changes().await.unwrap(), set_aside);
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
        skipped.assert_the_transaction_waits_and_is_reported().await;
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
    assert_eq!(joins.held_changes().await.unwrap(), []);
    assert_eq!(scalar(joins, WAITING).await, waiting);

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
    skipped.assert_the_transaction_waits_and_is_reported().await;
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
    skipped.assert_the_transaction_waits_and_is_reported().await;
}
