use super::super::compaction::{
    follow_main, import_checkpoint_with, revoked_signers::node_revocation, scalar, titles,
};
use super::unknown_versions::fixed_key;
use super::*;
use std::collections::BTreeSet;

const LOSES: usize = 0;
const WINS: usize = 1;
const READS: usize = 2;
const EVERYONE: [usize; 3] = [LOSES, WINS, READS];
const WITHOUT_TAGS: u32 = 1;
const ADDS_TAGS: u32 = 2;
const ADDS_A_FIELD: u32 = 3;
const PAIRS: u8 = 64;

type Writes<'a> = &'a [(&'a str, &'a str)];

const ONLY_THE_ADDED_TABLE: Writes = &[("only tags", "INSERT INTO tags(key,label) VALUES(?,'t')")];
const BOTH_TABLES: Writes = &[
    (
        "both items",
        "INSERT INTO items(key,title) VALUES(?,'beside a tag')",
    ),
    ("both tags", "INSERT INTO tags(key,label) VALUES(?,'t')"),
];

struct LostTable {
    lineage: Lineage,
    dir: Scratch,
    keys: Vec<PrivateKey>,
    devices: Vec<EncryptedReplica<TypedRows>>,
    unread: Option<(usize, &'static str)>,
    shared: u32,
}

impl LostTable {
    async fn opened() -> Self {
        Self::opened_at(WITHOUT_TAGS, None).await
    }
    async fn opened_unread(device: usize, table: &'static str) -> Self {
        Self::opened_at(WITHOUT_TAGS, Some((device, table))).await
    }
    async fn opened_at(shared: u32, unread: Option<(usize, &'static str)>) -> Self {
        for pair in 0..PAIRS {
            let mut line = Self {
                lineage: Lineage::pinned(pair),
                dir: Scratch::new().await,
                keys: EVERYONE.map(|device| fixed_key(pair, device)).into(),
                devices: Vec::new(),
                unread,
                shared,
            };
            for device in EVERYONE {
                let config = line.config(device, shared);
                let path = line.path(device);
                let opened = line.lineage.open_with(&path, config, shared, None);
                let opened = opened.await;
                let opened = opened.unwrap();
                follow_main(&line.lineage, &opened).await;
                line.devices.push(opened);
            }
            line.write(WINS, &[("common", BOTH_TABLES[0].1)]).await;
            for device in [LOSES, READS] {
                line.pull(WINS, device, &["items"]).await;
            }
            let fork = line.devices[WINS].followed_tip().await;
            line.write(WINS, &[("on the winning line", BOTH_TABLES[0].1)])
                .await;
            line.publish(WINS, shared).await;
            line.publish(LOSES, shared + 1).await;
            if line.seal_after(WINS, fork).await < line.seal_after(LOSES, fork).await {
                return line;
            }
        }
        unreachable!("half of all pairs rank either way");
    }
    fn config(&self, device: usize, version: u32) -> SecureConfig {
        let mut config = self.lineage.config(version, &self.keys[device]);
        for (_, table) in self.unread.iter().filter(|(unread, _)| *unread == device) {
            let unread = self.lineage.scope(table);
            config.keys.retain(|key| key.scope != unread);
        }
        config
    }
    fn loses_was_removed(&self) -> RevocationSet {
        let key = &self.keys[LOSES];
        let lost = rocky_credentials::RevocationMode::Lost;
        node_revocation(&self.lineage, key, lost, Vec::new())
    }
    fn path(&self, device: usize) -> std::path::PathBuf {
        self.dir.path().join(format!("{device}.db"))
    }
    async fn version(&self, device: usize) -> u32 {
        let replica = &self.devices[device];
        let graph = replica.tip_graph(self.lineage.domain).await.unwrap();
        let schema = graph.schema_any(replica.followed_tip().await).unwrap();
        self.version_of(schema)
    }
    fn version_of(&self, schema: Commitment) -> u32 {
        let mut known = [WITHOUT_TAGS, ADDS_TAGS, ADDS_A_FIELD].into_iter();
        known
            .find(|version| self.lineage.definition(*version).hash() == schema)
            .unwrap()
    }
    async fn seal_after(&self, device: usize, fork: rocky_core::TipId) -> Commitment {
        let graph = self.devices[device].tip_graph(self.lineage.domain).await;
        graph.unwrap().seal(fork).unwrap().unwrap().id().unwrap()
    }
    async fn write(&self, device: usize, statements: Writes<'_>) -> Vec<EncryptedFrame> {
        let session = session(&self.devices[device]).await;
        session.run("BEGIN", vec![]).await.unwrap();
        for (key, statement) in statements {
            let inserted = identity_insert(&session, statement, vec![text(key)]).await;
            inserted.unwrap();
        }
        let written = session.run("COMMIT", vec![]).await.unwrap();
        written.committed.unwrap().frames
    }
    async fn publish(&self, device: usize, version: u32) {
        let replica = &self.devices[device];
        self.lineage.publish(replica, version).await.unwrap();
        self.follow(device).await;
        replica.finalize_path(self.lineage.domain).await.unwrap();
    }
    async fn follow(&self, device: usize) {
        let config = |version| self.config(device, version);
        self.try_follow(device, config).await.unwrap();
    }
    async fn try_follow(
        &self,
        device: usize,
        config: impl Fn(u32) -> SecureConfig,
    ) -> Result<(), Error> {
        let replica = &self.devices[device];
        if replica.pending_schema().await?.is_none() {
            return Ok(());
        }
        let graph = replica.tip_graph(self.lineage.domain).await?;
        let target = graph.bookmark("main").unwrap().unwrap();
        let version = self.version_of(graph.schema(target).unwrap());
        let followed = self
            .lineage
            .follow(replica, config(version), version, &[])
            .await?;
        assert!(followed);
        if replica.line_node_needed().await {
            let node = self.lineage.next_line_node(version, &self.keys[device]);
            replica.register_line_node(node).await?;
        }
        Ok(())
    }
    async fn learn_the_tips(&self, from: usize, to: usize) {
        let (from, to) = (&self.devices[from], &self.devices[to]);
        crate::tests::exchange_graphs(from, to, self.lineage.domain).await;
    }
    async fn pull(&self, source: usize, target: usize, tables: &[&str]) {
        let (from, to) = (&self.devices[source], &self.devices[target]);
        let key = &self.keys[target];
        let credentials = self.lineage.credentials(self.version(target).await, key);
        let admitted = from.admit_peer(key.public_key(), &credentials, to.followed_tip().await);
        admitted.await.unwrap();
        for table in tables {
            let frontier = to.frontier(self.lineage.scope(table)).await.unwrap();
            let page = from.range_page(
                key.public_key(),
                &credentials,
                &frontier,
                None,
                crate::MAX_SECURE_FRAME,
            );
            for received in to.receive_all(page.await.unwrap().frames).await {
                assert!(
                    matches!(received, Ok(_) | Err(Error::Rejected(_))),
                    "{received:?}"
                );
            }
        }
        to.finalize_path(self.lineage.domain).await.unwrap();
        for table in tables {
            let frontier = to.frontier(self.lineage.scope(table)).await.unwrap();
            let told = from.acknowledge_frontier(key.public_key(), &credentials, &frontier);
            told.await.unwrap();
        }
    }
    async fn knows_the_lost_schema(&self, device: usize) -> bool {
        let lost = self.lineage.definition(self.shared + 1).hash();
        let known = self.devices[device].tip_schema(lost).await;
        known.unwrap().is_some()
    }
    async fn pass_on_what_was_set_aside(&self, source: usize, target: usize, tables: &[&str]) {
        let key = &self.keys[target];
        let credentials = self.lineage.credentials(self.version(target).await, key);
        for table in tables {
            let (peer, scope) = (key.public_key(), self.lineage.scope(table));
            let quota = crate::MAX_SECURE_FRAME;
            let page = self.devices[source].held_frame_page(peer, &credentials, scope, None, quota);
            let (frames, rest) = page.await.unwrap();
            assert_eq!(rest, None);
            let to = &self.devices[target];
            self.lineage.install_required(to).await;
            let received = to.receive_held_frames(frames).await;
            received.unwrap();
        }
    }
    async fn everyone_meets(&self) {
        for _ in ["the seal that wins", "and what it covers"] {
            for source in EVERYONE {
                for target in EVERYONE.into_iter().filter(|target| *target != source) {
                    self.learn_the_tips(source, target).await;
                    self.follow(source).await;
                    self.follow(target).await;
                    let older = self.version(source).await.min(self.version(target).await);
                    let tables: &[&str] = match older {
                        WITHOUT_TAGS => &["items"],
                        _ => &["items", "tags"],
                    };
                    self.pull(source, target, tables).await;
                    if self.knows_the_lost_schema(target).await {
                        self.pass_on_what_was_set_aside(source, target, tables)
                            .await;
                    }
                }
            }
        }
    }
    async fn reopen(&mut self, device: usize) {
        let version = self.version(device).await;
        drop(self.devices.remove(device));
        let (path, key) = (self.path(device), &self.keys[device]);
        let reopened = self.lineage.reopen(&path, key, self.shared, version).await;
        self.devices.insert(device, reopened.unwrap());
    }
    async fn held(&self, device: usize) -> Vec<crate::HeldChange> {
        self.devices[device].held_changes().await.unwrap()
    }
    async fn assert_holds_one_change_to(&self, device: usize, tables: &[&str]) {
        let held = self.held(device).await;
        assert_eq!(held.len(), 1, "device {device}");
        let scopes: BTreeSet<_> = held[0].intents.iter().map(|intent| intent.scope).collect();
        let expected = tables.iter().map(|table| self.lineage.scope(table));
        assert_eq!(scopes, expected.collect(), "{tables:?}");
    }
    async fn assert_everyone_agrees_at(&self, version: u32) {
        let rows = titles(&self.devices[WINS]).await;
        for device in EVERYONE {
            let replica = &self.devices[device];
            assert_eq!(self.version(device).await, version, "device {device}");
            assert_eq!(titles(replica).await, rows, "device {device}");
            assert_eq!(replica.blockers().await.unwrap(), [], "device {device}");
        }
    }
    async fn half_a_transaction_arrives(&self, table: &str) {
        self.half_a_transaction_arrives_before_the_winner(table)
            .await;
        self.learn_the_tips(WINS, READS).await;
    }
    async fn half_a_transaction_arrives_before_the_winner(&self, table: &str) {
        self.learn_the_tips(LOSES, READS).await;
        self.follow(READS).await;
        self.write(LOSES, BOTH_TABLES).await;
        self.pull(LOSES, READS, &[table]).await;
    }
}

#[tokio::test]
async fn a_write_to_a_table_that_only_a_lost_line_has_is_held_as_a_whole() {
    for (statements, tables) in [
        (ONLY_THE_ADDED_TABLE, &["tags"][..]),
        (BOTH_TABLES, &["items", "tags"]),
    ] {
        let line = LostTable::opened().await;
        line.write(LOSES, statements).await;
        line.everyone_meets().await;
        line.assert_everyone_agrees_at(WITHOUT_TAGS).await;
        assert_eq!(titles(&line.devices[LOSES]).await.len(), 2);
        line.assert_holds_one_change_to(LOSES, tables).await;
    }
}

#[tokio::test]
async fn a_switch_that_fails_to_finish_sets_nothing_aside_until_it_does() {
    for reopens in [false, true] {
        let mut line = LostTable::opened().await;
        line.write(LOSES, BOTH_TABLES).await;
        line.learn_the_tips(WINS, LOSES).await;
        let before = titles(&line.devices[LOSES]).await;
        line.devices[LOSES]
            .refuse_next_switch_as_incompatible()
            .await;
        let config = |version| line.config(LOSES, version);
        let failed = line.try_follow(LOSES, config).await;
        assert!(matches!(failed, Err(Error::Incompatible(_))), "{failed:?}");
        if reopens {
            line.reopen(LOSES).await;
        }
        assert_eq!(line.version(LOSES).await, ADDS_TAGS);
        assert_eq!(titles(&line.devices[LOSES]).await, before);
        assert_eq!(line.held(LOSES).await.len(), 0);

        line.everyone_meets().await;
        line.assert_everyone_agrees_at(WITHOUT_TAGS).await;
        line.assert_holds_one_change_to(LOSES, &["items", "tags"])
            .await;
    }
}

#[tokio::test]
async fn a_write_set_aside_stays_aside_when_the_winning_line_adds_its_table() {
    for drops in [false, true] {
        let line = LostTable::opened().await;
        line.write(LOSES, ONLY_THE_ADDED_TABLE).await;
        line.everyone_meets().await;
        let held = line.held(LOSES).await;
        assert_eq!(held.len(), 1);
        if drops {
            line.devices[LOSES].drop_held(held[0].id).await.unwrap();
        }
        line.publish(WINS, ADDS_TAGS).await;
        line.everyone_meets().await;
        line.assert_everyone_agrees_at(ADDS_TAGS).await;
        for replica in &line.devices {
            assert_eq!(scalar(replica, "SELECT COUNT(*) FROM tags").await, 0);
        }
        assert_eq!(line.held(LOSES).await.len(), usize::from(!drops));
    }
}

#[tokio::test]
async fn half_a_transaction_is_set_aside_until_the_rest_arrives() {
    for (first, late) in [("items", "tags"), ("tags", "items")] {
        for reopens in [false, true] {
            let mut line = LostTable::opened().await;
            line.half_a_transaction_arrives(first).await;
            line.follow(READS).await;
            line.assert_holds_one_change_to(READS, &[first]).await;
            if reopens {
                line.reopen(READS).await;
            }
            line.write(WINS, &[("meanwhile", BOTH_TABLES[0].1)]).await;
            line.publish(WINS, WITHOUT_TAGS).await;
            line.learn_the_tips(WINS, READS).await;
            line.pull(WINS, READS, &["items"]).await;
            let [status, sealed] = [READS, WINS]
                .map(|device| line.devices[device].compaction_status(line.lineage.domain));
            let status = status.await.unwrap();
            assert_eq!(status.waiting, None);
            assert_eq!(status.finalized, sealed.await.unwrap().finalized);
            let rows = titles(&line.devices[WINS]).await;
            assert_eq!(titles(&line.devices[READS]).await, rows);
            line.assert_holds_one_change_to(READS, &[first]).await;

            line.everyone_meets().await;
            line.publish(WINS, ADDS_TAGS).await;
            line.everyone_meets().await;
            line.assert_holds_one_change_to(READS, &[first, late]).await;
            line.assert_everyone_agrees_at(ADDS_TAGS).await;
        }
    }
}

#[tokio::test]
async fn a_waiting_write_whose_author_was_removed_is_not_set_aside() {
    let line = LostTable::opened().await;
    line.half_a_transaction_arrives("items").await;
    let reads = &line.devices[READS];
    let unfinished = "SELECT COUNT(*) FROM secure_operations WHERE status IN ('pending','held')";
    assert!(scalar(reads, unfinished).await > 0);
    let followed = line.try_follow(READS, |version| SecureConfig {
        revocations: line.loses_was_removed(),
        ..line.config(READS, version)
    });
    followed.await.unwrap();
    assert_eq!(line.held(READS).await.len(), 0);
    assert_eq!(scalar(reads, unfinished).await, 0);
}

#[tokio::test]
async fn a_half_that_arrives_after_the_other_was_dropped_is_listed() {
    let line = LostTable::opened_at(ADDS_TAGS, None).await;
    line.half_a_transaction_arrives("items").await;
    line.follow(READS).await;
    line.assert_holds_one_change_to(READS, &["items"]).await;
    let half = line.held(READS).await[0].id;
    line.devices[READS].drop_held(half).await.unwrap();
    line.everyone_meets().await;
    line.assert_holds_one_change_to(READS, &["items", "tags"])
        .await;
    line.devices[READS].drop_held(half).await.unwrap();
    line.everyone_meets().await;
    assert_eq!(line.held(READS).await.len(), 0);
}

#[tokio::test]
async fn an_applied_half_leaves_the_lost_line_although_the_other_was_refused() {
    let mut line = LostTable::opened_unread(READS, "items").await;
    line.half_a_transaction_arrives("tags").await;
    let reads = &line.devices[READS];
    assert_eq!(scalar(reads, "SELECT COUNT(*) FROM tags").await, 1);
    line.pull(LOSES, READS, &["items"]).await;
    let revocations = line.loses_was_removed();
    reads.learn_revocations(&revocations).await.unwrap();
    line.unread = None;
    for key in line.config(READS, WITHOUT_TAGS).keys {
        line.devices[READS].install_key(key).await.unwrap();
    }
    let reads = &line.devices[READS];
    let refused = "SELECT COUNT(*) FROM secure_operations WHERE status='rejected'";
    assert!(scalar(reads, refused).await > 0);

    let followed = line.try_follow(READS, |version| SecureConfig {
        revocations: revocations.clone(),
        ..line.config(READS, version)
    });
    followed.await.unwrap();
    line.assert_holds_one_change_to(READS, &["tags"]).await;
}

#[tokio::test]
async fn a_half_put_back_by_a_checkpoint_leaves_the_lost_line_although_the_other_was_refused() {
    checkpoint_before_removal(false, false).await;
}
#[tokio::test]
async fn a_removal_before_the_switch_cannot_reject_a_half_applied_before_a_checkpoint() {
    checkpoint_before_removal(true, false).await;
}
#[tokio::test]
async fn a_removal_before_the_switch_cannot_reject_a_half_applied_before_a_restart() {
    checkpoint_before_removal(true, true).await;
}
async fn checkpoint_before_removal(before_switch: bool, restart: bool) {
    let line = applied_half_returned_to_pending(PendingOrder::Either, restart).await;
    line.learn_the_tips(WINS, READS).await;
    if before_switch {
        let reads = &line.devices[READS];
        assert!(reads.pending_schema().await.unwrap().is_some());
        reads
            .learn_revocations(&line.loses_was_removed())
            .await
            .unwrap();
        reads.settle().await.unwrap();
    }
    let followed = line.try_follow(READS, |version| SecureConfig {
        revocations: line.loses_was_removed(),
        ..line.config(READS, version)
    });
    followed.await.unwrap();
    line.assert_holds_one_change_to(READS, &["tags"]).await;
}

#[tokio::test]
async fn an_applied_half_leaves_the_lost_line_although_the_other_was_pruned() {
    let line = LostTable::opened_unread(READS, "tags").await;
    line.half_a_transaction_arrives_before_the_winner("items")
        .await;
    line.pull(LOSES, READS, &["tags"]).await;
    line.publish(READS, ADDS_TAGS).await;
    line.learn_the_tips(READS, LOSES).await;
    line.pull(READS, LOSES, &["items"]).await;
    let loses = &line.devices[LOSES];
    let (domain, items) = (line.lineage.domain, line.lineage.scope("items"));
    let policy = crate::RetentionPolicy::default();
    loses.set_retention_policy(items, policy).await.unwrap();
    loses.finalize_path(domain).await.unwrap();
    let compacted = loses.compact(domain, 0).await.unwrap();
    assert!(compacted.pruned > 0, "{compacted:?}");

    line.learn_the_tips(WINS, LOSES).await;
    line.follow(LOSES).await;
    line.assert_holds_one_change_to(LOSES, &["tags"]).await;
}

#[tokio::test]
async fn a_write_that_waits_for_good_holds_up_nothing_else() {
    let line = LostTable::opened().await;
    line.learn_the_tips(LOSES, READS).await;
    line.follow(READS).await;
    let newer = KeyMaterial::new(line.lineage.scope("tags"), 2, [7; 32]);
    let rotated = line.devices[LOSES].install_key_epoch(newer).await;
    rotated.unwrap();
    line.write(LOSES, ONLY_THE_ADDED_TABLE).await;
    line.pull(LOSES, READS, &["tags"]).await;
    line.learn_the_tips(WINS, READS).await;
    line.follow(READS).await;
    let reads = &line.devices[READS];
    let waiting = "SELECT COUNT(*) FROM secure_operations WHERE status='pending'";
    assert_eq!(scalar(reads, waiting).await, 1);
    assert_eq!(line.held(READS).await.len(), 0);

    line.everyone_meets().await;
    line.write(LOSES, &[("later", BOTH_TABLES[0].1)]).await;
    line.everyone_meets().await;
    line.publish(WINS, WITHOUT_TAGS).await;
    line.everyone_meets().await;
    let [status, sealed] =
        [READS, WINS].map(|device| line.devices[device].compaction_status(line.lineage.domain));
    let status = status.await.unwrap();
    assert_eq!(status.waiting, None);
    assert_eq!(status.finalized, sealed.await.unwrap().finalized);
    let rows = titles(&line.devices[WINS]).await;
    assert_eq!(rows.len(), 3);
    assert_eq!(titles(reads).await, rows);
    let blockers = reads.blockers().await.unwrap();
    assert!(
        matches!(
            blockers.as_slice(),
            [crate::Blocker {
                kind: crate::BlockerKind::PendingFrames { count: 1, .. },
                ..
            }]
        ),
        "{blockers:?}"
    );
}

#[tokio::test]
async fn a_held_sql_write_learns_the_table_name_when_its_schema_arrives() {
    let line = LostTable::opened().await;
    let late = line.write(LOSES, ONLY_THE_ADDED_TABLE).await;
    line.learn_the_tips(LOSES, WINS).await;
    let reads = &line.devices[WINS];
    let tags = line.lineage.scope("tags");
    let config = line.config(WINS, ADDS_TAGS);
    reads.renew_credentials(config.credentials).await.unwrap();
    for key in config.keys.into_iter().filter(|key| key.scope == tags) {
        reads.install_key(key).await.unwrap();
    }
    let schema = line.lineage.definition(ADDS_TAGS).hash();
    assert!(reads.tip_schema(schema).await.unwrap().is_none());
    reads.receive_held_frames(late).await.unwrap();
    let before = line.held(WINS).await;
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].intents[0].scope, tags);
    assert_ne!(before[0].intents[0].table, "tags");
    line.lineage.install_required(reads).await;
    let after = line.held(WINS).await;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id, before[0].id);
    assert_eq!(after[0].intents[0].table, "tags");
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PendingOrder {
    AppliedFirst,
    UnappliedFirst,
    Missing,
    Either,
}

async fn applied_half_returned_to_pending(order: PendingOrder, restart: bool) -> LostTable {
    let mut line = LostTable::opened_unread(READS, "items").await;
    line.learn_the_tips(LOSES, READS).await;
    line.follow(READS).await;
    line.write(LOSES, ONLY_THE_ADDED_TABLE).await;
    if order == PendingOrder::UnappliedFirst {
        line.write(LOSES, &[("earlier tag", BOTH_TABLES[1].1)])
            .await;
    }
    line.publish(LOSES, ADDS_TAGS).await;
    line.learn_the_tips(LOSES, READS).await;
    line.follow(READS).await;
    line.pull(LOSES, READS, &["tags"]).await;
    let compacted = line.devices[LOSES].compact(line.lineage.domain, 0).await;
    assert!(compacted.unwrap().compacted.is_some());

    let never_arrives = [("never arrives", BOTH_TABLES[0].1)];
    line.write(LOSES, &never_arrives).await;
    if order == PendingOrder::AppliedFirst {
        line.write(LOSES, &[("another gap", BOTH_TABLES[0].1)])
            .await;
    }
    let mut waits = line.write(LOSES, BOTH_TABLES).await;
    line.pull(LOSES, READS, &["tags"]).await;
    let reads = &line.devices[READS];
    let tags_before = scalar(reads, "SELECT COUNT(*) FROM tags").await;
    assert_eq!(
        tags_before,
        2 + i64::from(order == PendingOrder::UnappliedFirst)
    );
    line.unread = None;
    let [items, tags] = ["items", "tags"].map(|table| line.lineage.scope(table));
    let mut keys = line.config(READS, ADDS_TAGS).keys;
    keys.retain(|key| key.scope == items);
    for key in keys {
        line.devices[READS].install_key(key).await.unwrap();
    }
    let reads = &line.devices[READS];
    let tag = waits
        .iter()
        .find(|frame| frame.scope().unwrap() == tags)
        .unwrap();
    let applied = tag.id().unwrap();
    let tag_sequence = tag.operation_ref().unwrap().header.seq_num;
    waits.retain(|frame| frame.scope().unwrap() == items);
    let item_sequence = waits[0].operation_ref().unwrap().header.seq_num;
    match order {
        PendingOrder::AppliedFirst => assert!(tag_sequence < item_sequence),
        PendingOrder::UnappliedFirst => assert!(item_sequence < tag_sequence),
        PendingOrder::Missing => waits.clear(),
        PendingOrder::Either => {}
    }
    for received in reads.receive_all(waits).await {
        assert_eq!(received.unwrap(), crate::ReceiveStatus::PendingDependencies);
    }
    let put_back = "SELECT COUNT(*) FROM secure_applied_before";
    assert_eq!(scalar(reads, put_back).await, 0);
    let credentials = line.lineage.credentials(ADDS_TAGS, &line.keys[READS]);
    let (loses, key) = (&line.devices[LOSES], &line.keys[READS]);
    let import = import_checkpoint_with(credentials, loses, reads, key, tags);
    crate::replica::DEFER_FRAME.scope(applied, import).await;
    assert!(scalar(reads, put_back).await > 0);
    if restart {
        crate::replica::DEFER_FRAME
            .scope(applied, line.reopen(READS))
            .await;
    }
    let reads = &line.devices[READS];
    let marked = format!(
        "SELECT COUNT(*) FROM secure_applied_before WHERE hash=x'{}'",
        applied.to_hex()
    );
    assert_eq!(scalar(reads, &marked).await, 1);
    line
}

#[tokio::test]
async fn an_applied_half_survives_removal_before_the_graph_in_either_pending_order() {
    for order in [PendingOrder::AppliedFirst, PendingOrder::UnappliedFirst] {
        for restart in [false, true] {
            let line = applied_half_returned_to_pending(order, restart).await;
            let reads = &line.devices[READS];
            assert!(reads.pending_schema().await.unwrap().is_none());
            reads
                .learn_revocations(&line.loses_was_removed())
                .await
                .unwrap();
            let query = "SELECT COUNT(*) FROM tags WHERE key='both tags'";
            assert_eq!(
                scalar(reads, query).await,
                1,
                "{order:?}, restart={restart}"
            );
            assert_eq!(
                scalar(reads, "SELECT COUNT(*) FROM secure_applied_before").await,
                0
            );
            line.learn_the_tips(WINS, READS).await;
            line.try_follow(READS, |version| SecureConfig {
                revocations: line.loses_was_removed(),
                ..line.config(READS, version)
            })
            .await
            .unwrap();
            line.assert_holds_one_change_to(READS, &["tags"]).await;
        }
    }
}

#[tokio::test]
async fn an_applied_half_replays_while_its_sibling_is_missing_or_waiting() {
    for order in [PendingOrder::Missing, PendingOrder::Either] {
        let line = applied_half_returned_to_pending(order, false).await;
        let reads = &line.devices[READS];
        reads.settle().await.unwrap();
        let query = "SELECT COUNT(*) FROM tags WHERE key='both tags'";
        assert_eq!(scalar(reads, query).await, 1, "{order:?}");
        assert_eq!(
            scalar(reads, "SELECT COUNT(*) FROM secure_applied_before").await,
            0
        );
    }
}

#[tokio::test]
async fn leaving_a_line_and_refreshing_wait_for_a_future_clock() {
    let line = LostTable::opened_at(ADDS_TAGS, None).await;
    line.learn_the_tips(LOSES, READS).await;
    line.follow(READS).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(3600));
    let frames = line.write(LOSES, ONLY_THE_ADDED_TABLE).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    let reads = &line.devices[READS];
    let [frame] = frames.as_slice() else {
        panic!("one tag");
    };
    assert_eq!(
        reads.receive(frame.clone()).await.unwrap(),
        crate::ReceiveStatus::PendingDependencies
    );
    line.learn_the_tips(WINS, READS).await;
    line.follow(READS).await;
    let pending = "SELECT COUNT(*) FROM secure_operations WHERE status='pending'";
    assert_eq!(scalar(reads, pending).await, 1);
    assert!(line.held(READS).await.is_empty());
    assert_eq!(scalar(reads, pending).await, 1);
    crate::CLOCK_SKEW.with(|skew| skew.set(3600));
    reads.settle().await.unwrap();
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    line.assert_holds_one_change_to(READS, &["tags"]).await;
    assert_eq!(scalar(reads, pending).await, 0);
}

#[tokio::test]
async fn a_restored_key_completes_the_reopened_listing_after_a_late_sibling() {
    let mut line = LostTable::opened_at(ADDS_TAGS, None).await;
    line.half_a_transaction_arrives("items").await;
    line.follow(READS).await;
    let id = line.held(READS).await[0].id;
    line.devices[READS].drop_held(id).await.unwrap();
    drop(line.devices.remove(READS));
    let mut config = line.config(READS, ADDS_TAGS);
    let at = config
        .keys
        .iter()
        .position(|key| key.scope == line.lineage.scope("items"))
        .unwrap();
    let missing = config.keys.remove(at);
    let reopened = EncryptedReplica::open(&line.path(READS), line.lineage.app(ADDS_TAGS), config)
        .await
        .unwrap();
    line.devices.insert(READS, reopened);
    let sibling = crate::tests::stored_frames(
        &line.devices[LOSES],
        "SELECT header,body FROM secure_operations",
    )
    .await
    .into_iter()
    .find(|frame| frame.scope().unwrap() == line.lineage.scope("tags"))
    .unwrap();
    line.devices[READS]
        .receive_held_frames(vec![sibling])
        .await
        .unwrap();
    line.assert_holds_one_change_to(READS, &["tags"]).await;
    let authority = line.devices[READS].observe_authority().await;
    line.devices[READS].install_key(missing).await.unwrap();
    assert!(authority.has_changed().unwrap());
    line.assert_holds_one_change_to(READS, &["items", "tags"])
        .await;
    line.reopen(READS).await;
    line.assert_holds_one_change_to(READS, &["items", "tags"])
        .await;
    line.devices[READS].drop_held(id).await.unwrap();
    assert!(line.held(READS).await.is_empty());
}

#[tokio::test]
async fn a_refresh_retries_an_elapsed_clock_wait_without_settling() {
    let line = LostTable::opened_at(ADDS_TAGS, None).await;
    line.learn_the_tips(LOSES, READS).await;
    line.follow(READS).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(3600));
    let frame = line.write(LOSES, ONLY_THE_ADDED_TABLE).await.remove(0);
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    line.devices[READS].receive(frame).await.unwrap();
    line.learn_the_tips(WINS, READS).await;
    line.follow(READS).await;
    assert!(line.held(READS).await.is_empty());
    crate::CLOCK_SKEW.with(|skew| skew.set(3600));
    let held = line.held(READS).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    assert_eq!(held.len(), 1);
}
