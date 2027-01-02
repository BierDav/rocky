use super::super::blockers::{assert_named, refused};
use super::super::generations::{identity_insert, select, session};
use super::*;

async fn insert_tag(replica: &Replica, key: &str) -> Result<crate::SecureRows, Error> {
    identity_insert(
        &session(replica).await,
        "INSERT INTO tags(key,label) VALUES(?,'label')",
        vec![text(key)],
    )
    .await
}
fn rebootstrap(kind: &crate::BlockerKind) -> bool {
    matches!(kind, crate::BlockerKind::SealRebootstrap { .. })
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_scope_awaiting_a_seal_rebootstrap_holds_back_only_itself() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "one", "one").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    import_checkpoint(&lineage, &a, &b, &keys[1], lineage.scope("items")).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    let needs = b.seal_rebootstraps(lineage.domain).await.unwrap();
    assert_eq!(
        needs.iter().map(|need| need.scope).collect::<Vec<_>>(),
        vec![tags],
        "only `tags`, with no verified base at the seal, needs a rebootstrap"
    );
    assert_eq!(
        b.compaction_status(lineage.domain)
            .await
            .unwrap()
            .rebootstrap,
        None
    );

    insert(&b, "two", "two").await;
    assert_eq!(
        titles(&b).await,
        vec![
            vec![text("one"), text("one")],
            vec![text("two"), text("two")]
        ],
        "the verified scope writes and reads"
    );

    let label = crate::scope_label(&tags);
    let refusal = refused(insert_tag(&b, "t").await);
    assert_named(&refusal, &label, rebootstrap, crate::ClearsBy::AnyPeer);
    assert!(
        refusal.iter().all(|blocker| blocker.scope == label),
        "the waiting scope refuses with its own blocker only: {refusal:?}"
    );
    let read = session(&b)
        .await
        .run("SELECT label FROM tags", vec![])
        .await;
    assert_named(
        &refused(read),
        &label,
        rebootstrap,
        crate::ClearsBy::AnyPeer,
    );

    import_checkpoint(&lineage, &a, &b, &keys[1], tags).await;
    insert_tag(&b, "t")
        .await
        .expect("once its base is imported the waiting scope writes too");
    assert_eq!(
        select(&b, "SELECT label FROM tags").await,
        vec![vec![text("label")]]
    );
    b.audit(items).await.unwrap();
    b.audit(tags).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_lost_compaction_holds_back_every_scope_of_its_domain() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "keep", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "a", "first").await;
    insert_tag(&replica, "t").await.unwrap();
    churn(&replica, RIVAL_CHURN, "c").await;
    let sealed = rivalled_seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let (_, statements) = rival(&lineage, &sealed);
    replica.receive_tip_statements(&statements).await.unwrap();
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    replica.replay_at_seals(tags, false).await.unwrap();
    let needs = replica.seal_rebootstraps(lineage.domain).await.unwrap();
    assert_eq!(
        needs.iter().map(|need| need.scope).collect::<Vec<_>>(),
        vec![items]
    );
    let lost = |kind: &crate::BlockerKind| *kind == crate::BlockerKind::LostCompaction;
    let domain = rocky_core::domain_label(&lineage.domain);
    let refusal = refused(insert_tag(&replica, "u").await);
    assert_named(&refusal, &domain, lost, crate::ClearsBy::AnyPeer);
    replica.replay_at_seals(items, true).await.unwrap();
    insert_tag(&replica, "u").await.unwrap();
    insert(&replica, "b", "after").await;
    replica.audit(items).await.unwrap();
    replica.audit(tags).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_idle_finalization_pass_publishes_nothing() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "one", "one").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    import_checkpoint(&lineage, &a, &b, &keys[1], lineage.scope("items")).await;
    b.finalize_arrived(lineage.domain).await.unwrap();
    let mut revision = b.observe_revision();
    revision.borrow_and_update();
    for _ in 0..3 {
        assert_eq!(b.finalize_arrived(lineage.domain).await.unwrap(), 0);
    }
    assert!(!revision.has_changed().unwrap());
}

async fn seal_base(replica: &Replica, scope: ResourceScope) -> Option<Commitment> {
    replica
        .checkpoint_status(scope)
        .await
        .unwrap()
        .checkpoint
        .and_then(|signed| signed.statement.seal)
}

fn own_mark(seal: &SignedSeal) -> u64 {
    seal.statement.advances.last().unwrap().sequence
}

async fn tags_seal_rivalled_above(lineage: &Lineage, replica: &Replica, floor: u64) -> SignedSeal {
    for attempt in 0.. {
        insert_tag(replica, &format!("r{attempt}")).await.unwrap();
        let tip = replica.followed_tip().await;
        let frontier = replica.seal_frontier(lineage.domain, false).await.unwrap();
        let seal = sign_seal(lineage, tip, frontier);
        if lower_rival(lineage, &seal).is_some_and(|rival| own_mark(&rival) > floor) {
            return publish_seal(lineage, replica, seal).await;
        }
    }
    unreachable!()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_base_signed_after_a_lost_compaction_holds_only_what_the_winning_seal_covers() {
    let lineage = Lineage::pinned(141);
    let dir = Scratch::new().await;
    let key = PrivateKey::from_bytes(&[142; 32]);
    let replica = open(&lineage, &dir, "keep", &key).await;
    follow_main(&lineage, &replica).await;
    let losing = tags_seal_rivalled_above(&lineage, &replica, 0).await;
    let written = own_mark(&losing) + 1;
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(losing.id().unwrap()));
    let (winner, statements) = rival(&lineage, &losing);
    let covered = own_mark(&winner) + 1;
    assert!(covered < written);
    replica.receive_tip_statements(&statements).await.unwrap();
    for need in replica.seal_rebootstraps(lineage.domain).await.unwrap() {
        replica.replay_at_seals(need.scope, false).await.unwrap();
    }
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(winner.id().unwrap()));
    let tags = lineage.scope("tags");
    let base = replica
        .checkpoint_status(tags)
        .await
        .unwrap()
        .checkpoint
        .unwrap()
        .statement;
    assert_eq!(base.seal, Some(winner.id().unwrap()));
    assert_eq!(base.operations, covered);
    assert_eq!(
        base.rows.count, covered,
        "a write only the losing seal covered stays out of the base"
    );
    let held = select(&replica, "SELECT key FROM tags").await;
    assert_eq!(held.len() as u64, written, "the write itself is kept");
    replica.audit(tags).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn own_frames_pruned_on_a_losing_seal_still_let_an_older_base_finalize_the_winner() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let admin = open(&lineage, &dir, "admin", &keys[0]).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &admin).await;
    insert(&admin, "a", "first").await;
    let first_tag = insert_tag(&admin, "t").await.unwrap().committed.unwrap();
    let first_seal = seal(&lineage, &admin).await;
    let first = first_seal.id().unwrap();
    admin.compact(lineage.domain, 0).await.unwrap();
    let losing = tags_seal_rivalled_above(&lineage, &admin, own_mark(&first_seal)).await;

    let peer = open(&lineage, &dir, "peer", &keys[1]).await;
    crate::tests::exchange_graphs(&admin, &peer, lineage.domain).await;
    peer.follow_bookmark(lineage.domain, "main").await.unwrap();
    super::sync_scope(&lineage, &admin, &peer, &keys[1], items).await;
    super::sync_scope(&lineage, &admin, &peer, &keys[1], tags).await;

    admin
        .set_retention_policy(
            tags,
            crate::RetentionPolicy {
                copies: 0,
                ..crate::RetentionPolicy::default()
            },
        )
        .await
        .unwrap();
    let report = admin.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(losing.id().unwrap()));
    assert!(report.pruned > 0, "{report:?}");
    assert_eq!(seal_base(&admin, items).await, Some(first));

    let (winner, statements) = rival(&lineage, &losing);
    let winner_id = winner.id().unwrap();
    admin.receive_tip_statements(&statements).await.unwrap();
    peer.receive_tip_statements(&statements).await.unwrap();
    peer.compact(lineage.domain, 0).await.unwrap();
    let listed = list_checkpoints(&lineage, &peer).await;
    admin.receive_tip_statements(&listed).await.unwrap();
    import_checkpoint(&lineage, &peer, &admin, &keys[0], tags).await;
    super::sync_scope(&lineage, &peer, &admin, &keys[0], tags).await;
    admin.finish_seal_rebootstrap(lineage.domain).await.unwrap();
    assert_eq!(seal_base(&admin, tags).await, Some(winner_id));
    assert_eq!(seal_base(&admin, items).await, Some(first));

    admin.finalize_path(lineage.domain).await.unwrap();
    let status = admin.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(
        (status.finalized, status.waiting),
        (Some(winner_id), None),
        "own tags frames pruned under the losing seal still fill their positions"
    );
    assert_eq!(
        admin
            .transaction_outcome(admin.transaction_of(first_tag.handle))
            .await
            .unwrap(),
        Some(rocky_core::replay::TransactionOutcome::Applied { sealed: true }),
        "the winner's base seals the device's own earlier write again"
    );
    insert_tag(&admin, "after").await.unwrap();
    insert(&admin, "b", "after").await;
    assert_eq!(admin.blockers().await.unwrap(), Vec::new());
    admin.audit(items).await.unwrap();
    admin.audit(tags).await.unwrap();
}

fn waits_for_its_log(kind: &crate::BlockerKind) -> bool {
    matches!(kind, crate::BlockerKind::OwnLogBehind { .. })
}

struct SecondKey {
    lineage: Lineage,
    dir: Scratch,
    keys: [PrivateKey; 2],
    node: crate::LineNode,
    device: Replica,
}

impl SecondKey {
    async fn new() -> Self {
        let lineage = Lineage::new();
        let dir = Scratch::new().await;
        let keys = [PrivateKey::new(), PrivateKey::new()];
        let device = open(&lineage, &dir, "device", &keys[0]).await;
        follow_main(&lineage, &device).await;
        let node = lineage.next_line_node(3, &keys[0]);
        device.register_line_node(node.clone()).await.unwrap();
        Self {
            lineage,
            dir,
            keys,
            node,
            device,
        }
    }
    fn tags(&self) -> ResourceScope {
        self.lineage.scope("tags")
    }
    async fn held_by(&self, replica: &Replica) -> u64 {
        let frontier = replica.frontier(self.tags()).await.unwrap();
        frontier
            .log(self.node.key.public_key())
            .map_or(0, |log| log.held)
    }
    async fn hears_of(&self, positions: u64) {
        let author = self.node.key.public_key();
        let peer = &self.keys[1];
        let report = crate::ScopeFrontier {
            scope: self.tags(),
            logs: vec![(author, positions, positions).into()],
        };
        self.device
            .acknowledge_frontier(
                peer.public_key(),
                &self.lineage.credentials(3, peer),
                &report,
            )
            .await
            .unwrap();
    }
    async fn retired(&self) -> Vec<(u64, u64)> {
        let alerts = self.device.lane_alerts().await.unwrap();
        let positions = alerts
            .superseded
            .iter()
            .map(|store| (store.held, store.reported));
        positions.collect()
    }
    async fn needs_its_log_to_write(&self) {
        let refusal = refused(insert_tag(&self.device, "early").await);
        assert_named(
            &refusal,
            &crate::scope_label(&self.tags()),
            waits_for_its_log,
            crate::ClearsBy::AnyPeer,
        );
    }
}

struct RebuiltLog {
    second: SecondKey,
    peer: Replica,
}

impl std::ops::Deref for RebuiltLog {
    type Target = SecondKey;
    fn deref(&self) -> &SecondKey {
        &self.second
    }
}

impl RebuiltLog {
    async fn pruned_on_a_losing_seal() -> (Self, SignedSeal) {
        let second = SecondKey::new().await;
        let (lineage, device) = (&second.lineage, &second.device);
        let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
        insert(device, "a", "first").await;
        insert_tag(device, "t").await.unwrap();
        let first = seal(lineage, device).await;
        device.compact(lineage.domain, 0).await.unwrap();
        let losing = tags_seal_rivalled_above(lineage, device, own_mark(&first)).await;
        let peer = open(lineage, &second.dir, "peer", &second.keys[1]).await;
        crate::tests::exchange_graphs(device, &peer, lineage.domain).await;
        peer.follow_bookmark(lineage.domain, "main").await.unwrap();
        for scope in [items, tags] {
            sync_scope(lineage, device, &peer, &second.keys[1], scope).await;
        }
        device
            .set_retention_policy(
                tags,
                crate::RetentionPolicy {
                    copies: 0,
                    ..crate::RetentionPolicy::default()
                },
            )
            .await
            .unwrap();
        let report = device.compact(lineage.domain, 0).await.unwrap();
        assert_eq!(report.compacted, Some(losing.id().unwrap()));
        assert!(report.pruned > 0, "{report:?}");
        (Self { second, peer }, losing)
    }
    async fn takes_the_winning_base(&self, losing: &SignedSeal) {
        let (lineage, device, peer) = (&self.lineage, &self.device, &self.peer);
        let (_, statements) = rival(lineage, losing);
        for replica in [device, peer] {
            replica.receive_tip_statements(&statements).await.unwrap();
        }
        peer.compact(lineage.domain, 0).await.unwrap();
        let listed = list_checkpoints(lineage, peer).await;
        device.receive_tip_statements(&listed).await.unwrap();
        import_checkpoint(lineage, peer, device, &self.keys[0], self.tags()).await;
        assert!(
            device
                .finish_seal_rebootstrap(lineage.domain)
                .await
                .unwrap(),
            "only the log is still incomplete"
        );
    }
    async fn before_its_writes_return() -> Self {
        let (rebuilt, losing) = Self::pruned_on_a_losing_seal().await;
        rebuilt.takes_the_winning_base(&losing).await;
        assert!(rebuilt.held_by(&rebuilt.device).await < rebuilt.held_by(&rebuilt.peer).await);
        rebuilt
    }
    async fn needs_a_new_signer(&self) {
        let before = self.held_by(&self.device).await;
        assert!(before < self.held_by(&self.peer).await);
        let refusal = refused(insert_tag(&self.device, "early").await);
        assert_named(
            &refusal,
            &crate::scope_label(&self.tags()),
            |kind| matches!(kind, crate::BlockerKind::LineNode { .. }),
            crate::ClearsBy::LocalWork,
        );
        assert!(self.device.line_node_needed().await);
        assert_eq!(self.held_by(&self.device).await, before);
        assert!(self.retired().await.is_empty());
    }
    async fn receives_its_writes_back(&self) {
        let domain = self.lineage.domain;
        for scope in [self.lineage.scope("items"), self.tags()] {
            sync_scope(
                &self.lineage,
                &self.peer,
                &self.device,
                &self.keys[0],
                scope,
            )
            .await;
        }
        self.device.finish_seal_rebootstrap(domain).await.unwrap();
        self.device.finalize_path(domain).await.unwrap();
    }
    async fn writes_at_a_new_position(&self) {
        let written = self.held_by(&self.peer).await;
        assert_eq!(self.retired().await, Vec::new());
        assert_eq!(self.held_by(&self.device).await, written);
        insert_tag(&self.device, "after").await.unwrap();
        assert_eq!(self.held_by(&self.device).await, written + 1);
        let tags = self.tags();
        sync_scope(&self.lineage, &self.device, &self.peer, &self.keys[1], tags).await;
        let labels = "SELECT key,label FROM tags ORDER BY key";
        let read = select(&self.device, labels).await;
        assert!(read.iter().any(|row| row[0] == text("after")));
        assert_eq!(read, select(&self.peer, labels).await);
        self.device.audit(tags).await.unwrap();
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_report_while_the_log_of_a_second_key_is_rebuilt_does_not_retire_the_device() {
    let rebuilt = RebuiltLog::before_its_writes_return().await;
    rebuilt.hears_of(rebuilt.held_by(&rebuilt.peer).await).await;
    rebuilt.needs_a_new_signer().await;
    rebuilt.receives_its_writes_back().await;
    rebuilt.writes_at_a_new_position().await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_report_of_more_than_the_device_ever_wrote_still_retires_it_while_its_log_is_rebuilt() {
    let rebuilt = RebuiltLog::before_its_writes_return().await;
    let written = rebuilt.held_by(&rebuilt.peer).await;
    rebuilt.hears_of(written + 1).await;
    let retired = rebuilt.retired().await;
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].1, written + 1);
    insert_tag(&rebuilt.device, "after").await.unwrap_err();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_log_cleared_before_its_second_key_is_restored_does_not_retire_the_device() {
    let (RebuiltLog { second, peer }, _) = RebuiltLog::pruned_on_a_losing_seal().await;
    second.device.close().await;
    let device = open(&second.lineage, &second.dir, "device", &second.keys[0]).await;
    let rebuilt = RebuiltLog {
        second: SecondKey { device, ..second },
        peer,
    };
    let written = rebuilt.held_by(&rebuilt.peer).await;
    let tags = rebuilt.tags();
    rebuilt.device.replay_from_peers_for_test(tags).await;
    assert_eq!(rebuilt.held_by(&rebuilt.device).await, 0);
    let node = rebuilt.node.clone();
    rebuilt.device.restore_line_node(node).await.unwrap();
    rebuilt.hears_of(written).await;
    assert_eq!(rebuilt.retired().await, Vec::new());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_second_key_with_a_later_write_signs_no_position_twice_while_its_log_is_rebuilt() {
    for a_peer_reports in [false, true] {
        let (rebuilt, losing) = RebuiltLog::pruned_on_a_losing_seal().await;
        insert_tag(&rebuilt.device, "later").await.unwrap();
        let (lineage, peer) = (&rebuilt.lineage, &rebuilt.keys[1]);
        sync_scope(
            lineage,
            &rebuilt.device,
            &rebuilt.peer,
            peer,
            rebuilt.tags(),
        )
        .await;
        let used = rebuilt.held_by(&rebuilt.peer).await;
        rebuilt.takes_the_winning_base(&losing).await;
        if a_peer_reports {
            rebuilt.hears_of(used).await;
        }
        rebuilt.needs_a_new_signer().await;
        rebuilt.receives_its_writes_back().await;
        rebuilt.writes_at_a_new_position().await;
    }
}

#[tokio::test]
async fn a_restart_after_a_lost_compaction_signs_no_unreported_position_again() {
    let (rebuilt, losing) = RebuiltLog::pruned_on_a_losing_seal().await;
    insert_tag(&rebuilt.device, "later").await.unwrap();
    let (items, tags) = (rebuilt.lineage.scope("items"), rebuilt.tags());
    let [first, second] = rebuilt.keys.clone();
    sync_scope(
        &rebuilt.lineage,
        &rebuilt.device,
        &rebuilt.peer,
        &second,
        tags,
    )
    .await;
    let key = PrivateKey::new();
    let third = open(&rebuilt.lineage, &rebuilt.dir, "third", &key).await;
    crate::tests::exchange_graphs(&rebuilt.peer, &third, rebuilt.lineage.domain).await;
    let followed = third.follow_bookmark(rebuilt.lineage.domain, "main").await;
    followed.unwrap();
    for scope in [items, tags] {
        sync_scope(&rebuilt.lineage, &rebuilt.peer, &third, &key, scope).await;
    }
    rebuilt.takes_the_winning_base(&losing).await;
    let RebuiltLog { second, peer } = rebuilt;
    second.device.close().await;
    let device = open(&second.lineage, &second.dir, "device", &first).await;
    device.restore_line_node(second.node.clone()).await.unwrap();
    let rebuilt = RebuiltLog {
        second: SecondKey { device, ..second },
        peer,
    };
    rebuilt.needs_a_new_signer().await;
    crate::tests::exchange_graphs(&rebuilt.device, &third, rebuilt.lineage.domain).await;
    for scope in [items, tags] {
        sync_scope(&rebuilt.lineage, &third, &rebuilt.device, &first, scope).await;
    }
    rebuilt.hears_of(rebuilt.held_by(&third).await).await;
    rebuilt.receives_its_writes_back().await;
    rebuilt.writes_at_a_new_position().await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_forgotten_log_waits_for_every_write_a_peer_reported() {
    for (reported, later, retired) in [
        (3, 3, vec![]),
        (2, 2, vec![]),
        (2, 3, vec![]),
        (3, 4, vec![(0, 4)]),
    ] {
        let second = SecondKey::new().await;
        for key in ["one", "two", "three"] {
            insert_tag(&second.device, key).await.unwrap();
        }
        assert_eq!(second.held_by(&second.device).await, 3);
        second.hears_of(reported).await;
        second.device.forget_scope_for_test(second.tags()).await;
        assert_eq!(second.held_by(&second.device).await, 0);
        second.hears_of(later).await;
        let named = format!("{reported} of 3 reported, then {later}");
        assert_eq!(second.retired().await, retired, "{named}");
        if retired.is_empty() {
            second.needs_its_log_to_write().await;
        }
    }
}

#[tokio::test]
async fn a_device_writes_on_after_its_unsent_writes_were_cleared_and_then_deleted() {
    let second = SecondKey::new().await;
    for key in ["one", "two", "three"] {
        insert_tag(&second.device, key).await.unwrap();
    }
    second
        .device
        .replay_from_peers_for_test(second.tags())
        .await;
    assert_eq!(second.held_by(&second.device).await, 3);
    assert!(!second.device.line_node_needed().await);
    second.device.forget_scope_for_test(second.tags()).await;
    assert_eq!(second.held_by(&second.device).await, 0);
    second.needs_its_log_to_write().await;
    assert!(!second.device.line_node_needed().await);
    second.hears_of(0).await;
    assert!(second.device.line_node_needed().await);
    let node = second.lineage.next_line_node(3, &second.keys[0]);
    second.device.register_line_node(node).await.unwrap();
    insert_tag(&second.device, "four").await.unwrap();
    assert_eq!(
        select(&second.device, "SELECT key FROM tags").await,
        [[text("four")]]
    );
}
