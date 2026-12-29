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
