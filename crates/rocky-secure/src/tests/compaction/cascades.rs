use super::super::generations::{identity_insert, select, session};
use super::*;
use rocky_core::replay::TransactionOutcome;

fn linked() -> Lineage {
    let mut lineage = Lineage::new();
    lineage.linked = true;
    lineage
}
async fn item_id(replica: &Replica, key: &str) -> SqlValue {
    select(replica, &format!("SELECT id FROM items WHERE key='{key}'"))
        .await
        .remove(0)
        .remove(0)
}
async fn tag(replica: &Replica, key: &str, item: &str) -> Commitment {
    let id = item_id(replica, item).await;
    let rows = identity_insert(
        &session(replica).await,
        "INSERT INTO tags(key,label,item,also) VALUES(?,'l',?,?)",
        vec![text(key), id.clone(), id],
    )
    .await
    .unwrap();
    transaction(replica, rows).await
}
async fn transaction(replica: &Replica, rows: crate::SecureRows) -> Commitment {
    let handle = rows.committed.expect("a replicated commit").handle;
    replica.transaction_of(handle)
}
async fn tags(replica: &Replica) -> Vec<Vec<SqlValue>> {
    select(
        replica,
        "SELECT t.key,i.key,a.key FROM tags t LEFT JOIN items i ON i.id=t.item LEFT JOIN items a ON a.id=t.also ORDER BY t.key",
    )
    .await
}
fn tagged(rows: &[(&str, &str)]) -> Vec<Vec<SqlValue>> {
    rows.iter()
        .map(|(tag, item)| vec![text(tag), text(item), text(item)])
        .collect()
}
async fn sync_scope(
    lineage: &Lineage,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) {
    target
        .receive_tip_statements(&source.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    let credentials = lineage.credentials(3, key);
    source
        .admit_peer(key.public_key(), &credentials, target.followed_tip().await)
        .await
        .unwrap();
    let mut after = None;
    loop {
        let frontier = target.frontier(scope).await.unwrap();
        let page = source
            .range_page(
                key.public_key(),
                &credentials,
                &frontier,
                after,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        for status in target.receive_all(page.frames).await {
            status.unwrap();
        }
        after = page.next;
        if after.is_none() {
            return;
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_parent_replayed_from_frames_keeps_the_rows_that_reference_it() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "keep", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "a", "first").await;
    insert(&replica, "b", "second").await;
    let first = tag(&replica, "t", "a").await;
    let second = tag(&replica, "u", "b").await;
    churn(&replica, RIVAL_CHURN, "c").await;
    let sealed = rivalled_seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let before = tags(&replica).await;
    assert_eq!(before, tagged(&[("t", "a"), ("u", "b")]));
    let (_, statements) = rival(&lineage, &sealed);
    replica.receive_tip_statements(&statements).await.unwrap();
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    replica.replay_at_seals(tag_scope, false).await.unwrap();
    replica.replay_at_seals(items, true).await.unwrap();
    assert_eq!(tags(&replica).await, before);
    for transaction in [first, second] {
        assert_eq!(
            replica.transaction_outcome(transaction).await.unwrap(),
            Some(rocky_core::replay::TransactionOutcome::Applied { sealed: false }),
            "the rival seal that won is not finalized here yet"
        );
    }
    replica.audit(items).await.unwrap();
    replica.audit(tag_scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_imported_parent_base_keeps_children_of_rows_applied_over_it() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "p", "parent").await;
    tag(&a, "old", "p").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], tag_scope).await;
    insert(&b, "l", "late").await;
    let late = tag(&b, "x", "l").await;
    tag(&b, "y", "p").await;
    let expected = tagged(&[("old", "p"), ("x", "l"), ("y", "p")]);
    assert_eq!(tags(&b).await, expected);
    insert(&a, "q", "owner").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    assert_eq!(
        tags(&b).await,
        expected,
        "writes after the seal survive importing a base that lacks them"
    );
    assert_eq!(
        b.transaction_outcome(late).await.unwrap(),
        Some(rocky_core::replay::TransactionOutcome::Applied { sealed: false })
    );
    for scope in [items, tag_scope] {
        sync_scope(&lineage, &b, &a, &keys[0], scope).await;
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    assert_eq!(tags(&a).await, expected);
    assert_eq!(titles(&a).await, titles(&b).await);
    assert_eq!(
        drops(&a).await,
        drops(&b).await,
        "holding every frame, both agree on rows and drops"
    );
    b.audit(items).await.unwrap();
    b.audit(tag_scope).await.unwrap();
}

async fn drops(replica: &Replica) -> Vec<Vec<SqlValue>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::rows(
        &inner.conn,
        "SELECT DISTINCT txn,dropped FROM secure_replayed WHERE dropped IS NOT NULL ORDER BY txn",
    )
    .await
    .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_authored_outcome_survives_imports_and_restarts_after_compaction() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    let rows = identity_insert(
        &session(&a).await,
        "INSERT INTO items(key,title) VALUES(?,?)",
        vec![text("a"), text("first")],
    )
    .await
    .unwrap();
    let authored = transaction(&a, rows).await;
    let applied = Some(rocky_core::replay::TransactionOutcome::Applied { sealed: true });
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let a = reopen(&lineage, &dir, a, &keys[0]).await;
    assert_eq!(a.transaction_outcome(authored).await.unwrap(), applied);
    let items = lineage.scope("items");
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], lineage.scope("tags")).await;
    insert(&b, "b", "second").await;
    seal(&lineage, &b).await;
    b.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&b, &a, lineage.domain).await;
    import_checkpoint(&lineage, &b, &a, &keys[0], items).await;
    assert_eq!(a.transaction_outcome(authored).await.unwrap(), applied);
    let a = reopen(&lineage, &dir, a, &keys[0]).await;
    assert_eq!(a.transaction_outcome(authored).await.unwrap(), applied);
}

async fn reopen(lineage: &Lineage, dir: &Scratch, replica: Replica, key: &PrivateKey) -> Replica {
    drop(replica);
    lineage
        .reopen(&dir.path().join("a.db"), key, 3, 3)
        .await
        .unwrap()
}

async fn full_node(replica: &Replica) -> (PublicKey, rocky_credentials::CredentialChain) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    (
        inner.config.node.public_key(),
        inner.config.credentials.clone(),
    )
}
async fn partial(replica: &Replica, full: &Replica, held: &[ResourceScope]) {
    let (node, credentials) = full_node(full).await;
    replica
        .set_role(crate::RoleConfig {
            role: crate::ReplicaRole::Partial,
        })
        .await
        .unwrap();
    for scope in held {
        replica.subscribe(*scope).await.unwrap();
        replica
            .acknowledge_frontier(node, &credentials, &full.frontier(*scope).await.unwrap())
            .await
            .unwrap();
    }
}
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_tag_of_an_item_that_drops_after_a_seal_drops_in_every_rebuild() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "p", "parent").await;
    insert(&a, "q", "owner's").await;
    seal(&lineage, &a).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    insert(&b, "q", "late").await;
    let late = tag(&b, "x", "q").await;
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    for scope in [items, tag_scope] {
        sync_scope(&lineage, &b, &a, &keys[0], scope).await;
    }
    assert!(tags(&a).await.is_empty());
    assert!(matches!(
        a.transaction_outcome(late).await.unwrap(),
        Some(rocky_core::replay::TransactionOutcome::Dropped { .. })
    ));
    a.audit(items).await.unwrap();
    a.audit(tag_scope).await.unwrap();
    assert!(tags(&a).await.is_empty());
}

async fn stored(replica: &Replica, sql: &str) -> Vec<Vec<SqlValue>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::rows(&inner.conn, sql).await.unwrap()
}
async fn sync_with_gap(
    lineage: &Lineage,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) {
    let credentials = lineage.credentials(3, key);
    source
        .admit_peer(key.public_key(), &credentials, target.followed_tip().await)
        .await
        .unwrap();
    let page = source
        .range_page(
            key.public_key(),
            &credentials,
            &target.frontier(scope).await.unwrap(),
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    assert!(page.next.is_none());
    let mut frames = page.frames;
    frames.sort_by_key(|frame| frame.operation_ref().unwrap().header.seq_num);
    frames.remove(frames.len() - 2);
    for status in target.receive_all(frames).await {
        status.unwrap();
    }
}

async fn import_while_a_frame_waits(
    lineage: &Lineage,
    dir: &Scratch,
) -> (Replica, Replica, PrivateKey, Commitment, Vec<Vec<SqlValue>>) {
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(lineage, dir, "a", &keys[0]).await;
    follow_main(lineage, &a).await;
    insert(&a, "p", "parent").await;
    insert(&a, "s", "swap").await;
    tag(&a, "old", "p").await;
    seal(lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let b = open(lineage, dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    import_checkpoint(lineage, &a, &b, &keys[1], items).await;
    import_checkpoint(lineage, &a, &b, &keys[1], tag_scope).await;
    insert(&b, "l", "late").await;
    let late = tag(&b, "x", "l").await;
    tag(&b, "y", "p").await;
    assert_eq!(
        tags(&b).await,
        tagged(&[("old", "p"), ("x", "l"), ("y", "p")])
    );
    let s = session(&a).await;
    s.run("UPDATE items SET key='tmp' WHERE key='p'", vec![])
        .await
        .unwrap();
    s.run("UPDATE items SET key='p' WHERE key='s'", vec![])
        .await
        .unwrap();
    s.run("UPDATE items SET key='s' WHERE key='tmp'", vec![])
        .await
        .unwrap();
    let expected = tagged(&[("old", "s"), ("x", "l"), ("y", "s")]);
    insert(&a, "q", "owner").await;
    seal(lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    insert(&a, "q2", "sealed").await;
    seal(lineage, &a).await;
    insert(&a, "r1", "gap").await;
    insert(&a, "r2", "waits").await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    sync_with_gap(lineage, &a, &b, &keys[1], items).await;
    import_checkpoint(lineage, &a, &b, &keys[1], items).await;
    assert!(
        !stored(&b, "SELECT 1 FROM secure_replayed_rederive")
            .await
            .is_empty()
    );
    assert_eq!(
        stored(&b, "SELECT key FROM tags ORDER BY key").await,
        vec![vec![text("x")], vec![text("y")]],
        "B's own tags redo after `l`, but the clear took `old`, a row of the `tags` base"
    );
    let [key] = [keys[1].clone()];
    (a, b, key, late, expected)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn children_return_when_a_frame_that_waited_through_an_import_arrives() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, b, key, late, expected) = import_while_a_frame_waits(&lineage, &dir).await;
    sync_scope(&lineage, &a, &b, &key, lineage.scope("items")).await;
    b.settle().await.unwrap();
    assert_eq!(tags(&b).await, expected);
    assert!(
        stored(&b, "SELECT 1 FROM secure_replayed_rederive")
            .await
            .is_empty()
    );
    assert_eq!(
        b.transaction_outcome(late).await.unwrap(),
        Some(rocky_core::replay::TransactionOutcome::Applied { sealed: false })
    );
    b.audit(lineage.scope("tags")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn no_seal_finalizes_while_rows_wait_to_be_derived_again() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, b, key, _, expected) = import_while_a_frame_waits(&lineage, &dir).await;
    let before = b.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(b.finalize_arrived(lineage.domain).await.unwrap(), 0);
    let report = b.compact(lineage.domain, 0).await.unwrap();
    assert!(
        report
            .waiting
            .as_deref()
            .is_some_and(|waiting| waiting.contains("derived again")),
        "{report:?}"
    );
    let status = b.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(
        (status.finalized, status.compacted),
        (before.finalized, before.compacted)
    );
    assert!(
        status
            .waiting
            .as_deref()
            .is_some_and(|waiting| waiting.contains("derived again")),
        "{status:?}"
    );
    sync_scope(&lineage, &a, &b, &key, lineage.scope("items")).await;
    b.settle().await.unwrap();
    assert_eq!(tags(&b).await, expected);
    assert!(b.finalize_arrived(lineage.domain).await.unwrap() > 0);
    assert_ne!(
        b.compaction_status(lineage.domain).await.unwrap().finalized,
        before.finalized
    );
}

async fn tagged_before_a_seal_drops_one(
    lineage: &Lineage,
    dir: &Scratch,
) -> (Replica, Replica, [PrivateKey; 2], Commitment, Commitment) {
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(lineage, dir, "a", &keys[0]).await;
    follow_main(lineage, &a).await;
    insert(&a, "p", "parent").await;
    insert(&a, "q", "other").await;
    let b = open(lineage, dir, "b", &keys[1]).await;
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    for scope in [items, tag_scope] {
        sync_scope(lineage, &a, &b, &keys[1], scope).await;
    }
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    delete(&a, "p").await;
    let late = tag(&b, "t", "p").await;
    let kept = tag(&b, "u", "q").await;
    let applied = Some(TransactionOutcome::Applied { sealed: false });
    assert_eq!(b.transaction_outcome(late).await.unwrap(), applied);
    sync_scope(lineage, &b, &a, &keys[0], tag_scope).await;
    seal(lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(a.transaction_outcome(late).await.unwrap(), sealed_drop());
    assert_eq!(
        a.transaction_outcome(kept).await.unwrap(),
        Some(TransactionOutcome::Applied { sealed: true })
    );
    (a, b, keys, late, kept)
}
fn sealed_drop() -> Option<TransactionOutcome> {
    Some(TransactionOutcome::Dropped {
        reason: rocky_core::replay::DropReason::Constraint,
        sealed: true,
    })
}
async fn import_both(lineage: &Lineage, a: &Replica, b: &Replica, key: &PrivateKey) {
    crate::tests::exchange_graphs(a, b, lineage.domain).await;
    for scope in [lineage.scope("items"), lineage.scope("tags")] {
        import_checkpoint(lineage, a, b, key, scope).await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_child_import_replays_a_child_once_though_a_later_parent_delete_cascaded_it() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    insert(&a, "p", "parent").await;
    let child = tag(&a, "t", "p").await;
    delete(&a, "p").await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    for scope in [items, tag_scope] {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    let applied = Some(TransactionOutcome::Applied { sealed: false });
    assert_eq!(b.transaction_outcome(child).await.unwrap(), applied);
    import_checkpoint(&lineage, &a, &b, &keys[1], tag_scope).await;
    assert_eq!(
        b.transaction_outcome(child).await.unwrap(),
        applied,
        "the import replays the child once, never over the image the delete's undo kept of it"
    );
    assert!(tags(&b).await.is_empty());
    assert!(stored(&b, "SELECT key FROM items").await.is_empty());
    b.audit(items).await.unwrap();
    b.audit(tag_scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_child_held_from_frames_starts_from_the_seal_its_parent_base_sits_at() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "p", "parent").await;
    let child = tag(&a, "t", "p").await;
    delete(&a, "p").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &a).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    sync_scope(&lineage, &a, &b, &keys[1], tag_scope).await;
    let needs = b.seal_rebootstraps(lineage.domain).await.unwrap();
    assert_eq!(
        needs
            .iter()
            .map(|need| (need.scope, need.replay, need.listed.len()))
            .collect::<Vec<_>>(),
        vec![(tag_scope, crate::FrameReplay::Never, 1)],
        "the child's covered frames never replay against a parent base past them"
    );
    import_checkpoint(&lineage, &a, &b, &keys[1], tag_scope).await;
    assert!(
        b.seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
    let outcome = b.transaction_outcome(child).await.unwrap();
    assert!(
        !matches!(outcome, Some(TransactionOutcome::Dropped { .. })),
        "the base reports the child the author applied, never a drop against the parent's later base: {outcome:?}"
    );
    assert!(tags(&b).await.is_empty());
    b.audit(items).await.unwrap();
    b.audit(tag_scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn undoing_a_parent_insert_keeps_the_children_the_undo_does_not_own() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "undo", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "p", "parent").await;
    tag(&replica, "kept", "p").await;
    tag(&replica, "undone", "p").await;
    let read = "SELECT t.key,t.item IS NOT NULL,t.also IS NOT NULL FROM tags t ORDER BY t.key";
    let parent = item_id(&replica, "p").await;
    let undone = select(&replica, "SELECT id FROM tags WHERE key='undone'")
        .await
        .remove(0)
        .remove(0);
    assert_eq!(
        replica
            .read_after_undoing_inserts_for_test(&[("items", parent), ("tags", undone)], read)
            .await
            .unwrap(),
        vec![vec![
            text("kept"),
            SqlValue::Integer(1),
            SqlValue::Integer(1)
        ]],
        "the parent's delete neither cascades into nor nulls a child the undo does not own"
    );
    assert_eq!(
        tags(&replica).await,
        tagged(&[("kept", "p"), ("undone", "p")])
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_outcome_a_base_covers_reports_the_seals_drop_never_its_stale_record() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, b, keys, late, _) = tagged_before_a_seal_drops_one(&lineage, &dir).await;
    let violation = a.transaction_violation(late).await.unwrap();
    assert!(violation.is_some());
    import_both(&lineage, &a, &b, &keys[1]).await;
    assert_eq!(tags(&b).await, tags(&a).await);
    assert_eq!(b.transaction_outcome(late).await.unwrap(), sealed_drop());
    assert_eq!(b.transaction_violation(late).await.unwrap(), violation);
    assert_eq!(
        stored(
            &b,
            "SELECT txn,dropped,sealed,based FROM secure_kept_outcomes WHERE txn IN(SELECT txn FROM secure_kept_outcomes WHERE dropped IS NOT NULL)"
        )
        .await,
        vec![vec![
            SqlValue::Blob(late.to_vec()),
            text("constraint"),
            SqlValue::Integer(1),
            SqlValue::Integer(1),
        ]]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_applied_outcome_a_base_covers_is_final() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, b, keys, _, kept) = tagged_before_a_seal_drops_one(&lineage, &dir).await;
    import_both(&lineage, &a, &b, &keys[1]).await;
    assert_eq!(
        b.transaction_outcome(kept).await.unwrap(),
        Some(TransactionOutcome::Applied { sealed: true })
    );
    assert_eq!(b.transaction_violation(kept).await.unwrap(), None);
    assert_eq!(
        stored(
            &b,
            &format!(
                "SELECT dropped,sealed,based FROM secure_kept_outcomes WHERE txn=x'{}'",
                hex(&kept)
            )
        )
        .await,
        vec![vec![
            SqlValue::Null,
            SqlValue::Integer(1),
            SqlValue::Integer(1)
        ]]
    );
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn replicas_at_one_seal_report_identical_outcomes() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, b, keys, late, kept) = tagged_before_a_seal_drops_one(&lineage, &dir).await;
    import_both(&lineage, &a, &b, &keys[1]).await;
    let c_key = PrivateKey::new();
    let c = open(&lineage, &dir, "c", &c_key).await;
    let tag_scope = lineage.scope("tags");
    crate::tests::exchange_graphs(&a, &c, lineage.domain).await;
    c.follow_bookmark(lineage.domain, "main").await.unwrap();
    for scope in [lineage.scope("items"), tag_scope] {
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
    }
    c.finalize_arrived(lineage.domain).await.unwrap();
    c.compact(lineage.domain, 0).await.unwrap();
    for token in [late, kept] {
        let outcome = a.transaction_outcome(token).await.unwrap();
        let violation = a.transaction_violation(token).await.unwrap();
        for replica in [&b, &c] {
            assert_eq!(replica.transaction_outcome(token).await.unwrap(), outcome);
            assert_eq!(
                replica.transaction_violation(token).await.unwrap(),
                violation
            );
        }
    }
    let peer = PrivateKey::new();
    let credentials = lineage.credentials(3, &peer);
    let mut stated = Vec::new();
    for replica in [&a, &c] {
        replica
            .admit_peer(
                peer.public_key(),
                &credentials,
                replica.followed_tip().await,
            )
            .await
            .unwrap();
        let offered = replica
            .checkpoint_offer(peer.public_key(), &credentials, tag_scope)
            .await
            .unwrap()
            .expect("a checkpoint at the seal");
        stated.push((offered.statement.seal, offered.statement.outcomes));
    }
    assert_eq!(stated[0], stated[1]);
    let listed = &stated[0].1.listed;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].transaction, late);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pruning_keeps_the_outcomes_of_peer_transactions() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, _, _, late, kept) = tagged_before_a_seal_drops_one(&lineage, &dir).await;
    let mut known = Vec::new();
    for token in [late, kept] {
        known.push((
            token,
            a.transaction_outcome(token).await.unwrap(),
            a.transaction_violation(token).await.unwrap(),
        ));
    }
    assert_eq!(known[0].1, sealed_drop());
    assert!(known[0].2.is_some());
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    for scope in [items, tag_scope] {
        a.set_retention_policy(
            scope,
            crate::RetentionPolicy {
                copies: 0,
                ..crate::RetentionPolicy::default()
            },
        )
        .await
        .unwrap();
    }
    insert(&a, "later", "row").await;
    seal(&lineage, &a).await;
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.blocked, Vec::new());
    assert!(report.pruned > 0);
    assert_eq!(
        stored(
            &a,
            &format!(
                "SELECT count(*) FROM secure_replayed WHERE txn IN(x'{}',x'{}')",
                hex(&late),
                hex(&kept)
            )
        )
        .await,
        vec![vec![SqlValue::Integer(0)]],
        "pruning forgets the peer's replayed rows"
    );
    for (token, outcome, violation) in &known {
        assert_eq!(
            a.transaction_outcome(*token).await.unwrap(),
            *outcome,
            "a pruned peer transaction keeps its sealed outcome"
        );
        assert_eq!(a.transaction_violation(*token).await.unwrap(), *violation);
    }
    {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute("DELETE FROM secure_kept_outcomes", ())
            .await
            .unwrap();
    }
    assert_eq!(
        a.transaction_outcome(late).await.unwrap(),
        known[0].1,
        "the signed checkpoint still answers for a drop it lists"
    );
    assert_eq!(a.transaction_violation(late).await.unwrap(), known[0].2);
    a.audit(items).await.unwrap();
    a.audit(tag_scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_forged_drop_list_is_refused_on_import() {
    use crate::{SealedOutcome, SealedOutcomes, SealedTransaction};
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, b, keys, late, kept) = tagged_before_a_seal_drops_one(&lineage, &dir).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    let tag_scope = lineage.scope("tags");
    let credentials = lineage.credentials(3, &keys[1]);
    a.admit_peer(keys[1].public_key(), &credentials, b.followed_tip().await)
        .await
        .unwrap();
    let offered = a
        .checkpoint_offer(keys[1].public_key(), &credentials, tag_scope)
        .await
        .unwrap()
        .unwrap();
    let a_credentials = lineage.credentials(3, &keys[0]);
    let resigned = |edit: &dyn Fn(&mut SealedOutcomes)| {
        let mut statement = offered.statement.clone();
        edit(&mut statement.outcomes);
        crate::SignedCheckpoint::sign(statement, &keys[0], a_credentials.clone()).unwrap()
    };
    let listed = offered.statement.outcomes.listed[0].clone();
    let mut altered = offered.clone();
    altered.statement.outcomes.listed.clear();
    let mut refused = vec![altered];
    let out_of_stamp_order = |o: &mut SealedOutcomes| {
        let mut first = o.listed[0].clone();
        first.stamp.clock += 1;
        first.transaction = [7; 32];
        o.listed.insert(0, first);
    };
    let horizon_on_a_list_that_is_not_full =
        |o: &mut SealedOutcomes| o.horizon = Some(o.listed[0].stamp.clone());
    let violation_only_constraints_and_restrictions_name = |o: &mut SealedOutcomes| {
        o.listed[0].outcome = SealedOutcome::Dropped {
            reason: rocky_core::replay::DropReason::Admission,
            violation: Some("x".into()),
        }
    };
    for edit in [
        out_of_stamp_order as fn(&mut SealedOutcomes),
        horizon_on_a_list_that_is_not_full,
        violation_only_constraints_and_restrictions_name,
        |o| {
            let first = o.listed[0].clone();
            o.listed = (0..=crate::MAX_SEALED_OUTCOMES as u64)
                .map(|sequence| SealedTransaction {
                    stamp: crate::replica::Stamp {
                        sequence,
                        ..first.stamp.clone()
                    },
                    ..first.clone()
                })
                .collect();
        },
    ] {
        refused.push(resigned(&edit));
    }
    for forged in refused {
        assert!(b.begin_rebootstrap(forged).await.is_err());
        assert!(b.rebootstrap_progress(tag_scope).await.unwrap().is_none());
    }
    b.seal_replayed_for_test(tag_scope)
        .await
        .expect("B's own records, made final as a seal B finalized itself would");
    b.cover_for_test(tag_scope, &SealedOutcomes::default())
        .await
        .expect("a base stating B's own outcomes imports");
    assert!(
        b.cover_for_test(tag_scope, &offered.statement.outcomes)
            .await
            .is_err(),
        "a base that drops a tag B applied contradicts B's seal"
    );
    assert_eq!(late, listed.transaction);
    let _ = kept;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn kept_outcomes_go_once_records_return_and_stay_bounded() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "keep", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "a", "first").await;
    churn(&replica, RIVAL_CHURN, "c").await;
    let sealed = rivalled_seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let (_, statements) = rival(&lineage, &sealed);
    replica.receive_tip_statements(&statements).await.unwrap();
    let items = lineage.scope("items");
    replica
        .replay_at_seals(lineage.scope("tags"), false)
        .await
        .unwrap();
    replica.replay_at_seals(items, true).await.unwrap();
    let kept = "SELECT count(*) FROM secure_kept_outcomes";
    let shadowed =
        "SELECT count(*) FROM secure_kept_outcomes k JOIN secure_replayed r ON r.hash=k.hash";
    assert_eq!(
        stored(&replica, kept).await,
        stored(&replica, shadowed).await
    );
    assert_ne!(
        stored(&replica, kept).await,
        vec![vec![SqlValue::Integer(0)]]
    );
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        stored(&replica, kept).await,
        vec![vec![SqlValue::Integer(0)]]
    );
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let own = inner.config.node.public_key().as_bytes().to_vec();
    for clock in 1..=3 {
        inner
            .conn
            .execute(
                "INSERT INTO secure_kept_outcomes VALUES(?,?,1,?,?,0,NULL,1,NULL,0)",
                crate::storage::bindings(vec![
                    SqlValue::Blob(vec![clock as u8; 32]),
                    SqlValue::Blob(vec![9; 32]),
                    SqlValue::Blob(own.clone()),
                    SqlValue::Integer(clock),
                ]),
            )
            .await
            .unwrap();
    }
    inner.prune_kept_outcomes(2).await.unwrap();
    assert_eq!(
        crate::storage::rows(
            &inner.conn,
            "SELECT clock FROM secure_kept_outcomes ORDER BY clock"
        )
        .await
        .unwrap(),
        vec![vec![SqlValue::Integer(2)], vec![SqlValue::Integer(3)]]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_outcome_survives_a_replay_from_frames_and_a_restart() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = open(&lineage, &dir, "a", &key).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "a", "first").await;
    let first = tag(&replica, "t", "a").await;
    churn(&replica, RIVAL_CHURN, "c").await;
    let sealed = rivalled_seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let (_, statements) = rival(&lineage, &sealed);
    replica.receive_tip_statements(&statements).await.unwrap();
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    replica.replay_at_seals(tag_scope, false).await.unwrap();
    replica.replay_at_seals(items, true).await.unwrap();
    let provisional_until_the_winning_rival_finalizes =
        Some(rocky_core::replay::TransactionOutcome::Applied { sealed: false });
    let applied = provisional_until_the_winning_rival_finalizes;
    assert_eq!(replica.transaction_outcome(first).await.unwrap(), applied);
    let replica = reopen(&lineage, &dir, replica, &key).await;
    assert_eq!(replica.transaction_outcome(first).await.unwrap(), applied);
    assert_eq!(tags(&replica).await, tagged(&[("t", "a")]));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rebuild_that_cannot_hold_is_stuck_until_its_inputs_change() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = open(&lineage, &dir, "a", &key).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "p", "parent").await;
    tag(&replica, "old", "p").await;
    let rows_a_rebuild_restores_and_a_stuck_check_skips = 0..64;
    for row in rows_a_rebuild_restores_and_a_stuck_check_skips {
        identity_insert(
            &session(&replica).await,
            "INSERT INTO tags(key,label) VALUES(?,'filler')",
            vec![text(&format!("k{row}"))],
        )
        .await
        .unwrap();
    }
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let before = tags(&replica).await;
    let items = lineage.scope("items");
    clear_the_parent_base_a_child_references(&replica, items).await;
    let attempt = async || {
        let start = crate::sqlite::statements();
        replica.rederive().await.unwrap();
        crate::sqlite::statements() - start
    };
    let rebuilt = attempt().await;
    let status = replica.compaction_status(lineage.domain).await.unwrap();
    assert!(
        status.waiting.as_deref().is_some_and(|waiting| waiting
            .contains("cannot be derived again: a row of tags references a missing row of items")),
        "{status:?}"
    );
    let blocked = session(&replica)
        .await
        .run("SELECT key FROM tags ORDER BY key", vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(
            blocked,
            Error::Blocked(ref blockers)
                if blockers.iter().any(|blocker| matches!(
                    &blocker.kind,
                    crate::BlockerKind::Rederiving { reason: Some(reason) }
                        if reason == "a row of tags references a missing row of items"
                ))
        ),
        "{blocked:?}"
    );
    assert_eq!(
        stored(
            &replica,
            "SELECT t.key,i.key,a.key FROM tags t LEFT JOIN items i ON i.id=t.item LEFT JOIN items a ON a.id=t.also ORDER BY t.key"
        )
        .await,
        before
    );
    assert!(
        stored(&replica, "SELECT * FROM pragma_foreign_key_check")
            .await
            .is_empty()
    );
    let again = attempt().await;
    assert!(again * 4 < rebuilt, "{again} statements after {rebuilt}");
    let stuck_before = stored(&replica, "SELECT inputs FROM secure_replayed_stuck").await;
    assert!(!stuck_before.is_empty());
    let peer_key = PrivateKey::new();
    let peer = open(&lineage, &dir, "peer", &peer_key).await;
    crate::tests::exchange_graphs(&replica, &peer, lineage.domain).await;
    peer.follow_bookmark(lineage.domain, "main").await.unwrap();
    insert(&peer, "q", "new").await;
    let start = crate::sqlite::statements();
    sync_scope(&lineage, &peer, &replica, &key, items).await;
    let on_arrival = crate::sqlite::statements() - start;
    assert!(
        on_arrival * 4 > rebuilt,
        "a new frame changes the inputs, so the rebuild runs again ({on_arrival} vs {rebuilt})"
    );
    let stuck_after = stored(&replica, "SELECT inputs FROM secure_replayed_stuck").await;
    assert!(!stuck_after.is_empty());
    assert_ne!(stuck_after, stuck_before);
    let cached_again = attempt().await;
    assert!(
        cached_again * 4 < rebuilt,
        "{cached_again} statements after {rebuilt}"
    );
}

async fn clear_the_parent_base_a_child_references(replica: &Replica, items: ResourceScope) {
    lose_the_parent_base(replica, items).await;
    replica.mark_rederive_for_test(items).await.unwrap();
}
async fn lose_the_parent_base(replica: &Replica, items: ResourceScope) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner
        .conn
        .execute(
            "DELETE FROM secure_replayed_base WHERE scope=(SELECT id FROM secure_scope_state WHERE scope=?)",
            [encode(&items).unwrap()],
        )
        .await
        .unwrap();
}
type Visible = (
    TipId,
    Vec<Vec<SqlValue>>,
    Vec<Vec<SqlValue>>,
    Vec<Vec<SqlValue>>,
);
async fn visible(replica: &Replica) -> Visible {
    (
        replica.followed_tip().await,
        titles(replica).await,
        tags(replica).await,
        stored(
            replica,
            "SELECT seal,compacted FROM secure_finalized ORDER BY depth",
        )
        .await,
    )
}
fn orphans_a_tag(refused: Result<impl std::fmt::Debug, Error>, replaying: &str) {
    let expected = format!(
        "{replaying} that break a foreign key: a row of tags references a missing row of items"
    );
    assert!(
        matches!(&refused, Err(Error::Incompatible(reason)) if *reason == expected),
        "{refused:?}"
    );
}
async fn follow_main_and_tag_a_parent(lineage: &Lineage, replica: &Replica) {
    follow_main(lineage, replica).await;
    insert(replica, "p", "parent").await;
    tag(replica, "t", "p").await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_tip_switch_whose_replay_orphans_a_child_is_refused_and_changes_nothing() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    follow_main_and_tag_a_parent(&lineage, &replica).await;
    let sealed = seal(&lineage, &replica).await.id().unwrap();
    replica.compact(lineage.domain, 0).await.unwrap();
    insert(&replica, "q", "after the seal").await;
    replica
        .publish_tip_statements(&super::super::generations::sideways::open_dev(
            &lineage, sealed, 3,
        ))
        .await
        .unwrap();
    lose_the_parent_base(&replica, lineage.scope("items")).await;
    let before = visible(&replica).await;
    orphans_a_tag(
        replica.follow_bookmark(lineage.domain, "dev").await,
        "switching tips would replay rows",
    );
    assert_eq!(visible(&replica).await, before);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_lost_finalized_seal_whose_replay_orphans_a_child_is_refused_and_changes_nothing() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    follow_main_and_tag_a_parent(&lineage, &replica).await;
    churn(&replica, RIVAL_CHURN, "c").await;
    let first = seal(&lineage, &replica).await;
    insert(&replica, "b", "second").await;
    let second = rivalled_seal(&lineage, &replica).await;
    let report = replica.compact(lineage.domain, 1).await.unwrap();
    assert_eq!(
        (report.compacted, report.finalized),
        (Some(first.id().unwrap()), Some(second.id().unwrap()))
    );
    lose_the_parent_base(&replica, lineage.scope("items")).await;
    let before = visible(&replica).await;
    let (_, statements) = rival(&lineage, &second);
    orphans_a_tag(
        replica.receive_tip_statements(&statements).await,
        "switching tips would replay rows",
    );
    assert_eq!(visible(&replica).await, before);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_projection_rebuild_whose_replay_orphans_a_child_is_refused_and_changes_nothing() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    follow_main_and_tag_a_parent(&lineage, &replica).await;
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let items = lineage.scope("items");
    lose_the_parent_base(&replica, items).await;
    let before = visible(&replica).await;
    orphans_a_tag(
        replica.rebuild_projection(items).await,
        "rebuilding the projection would replay rows",
    );
    assert_eq!(visible(&replica).await, before);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
#[should_panic(expected = "a partitioned child cannot reference an unpartitioned parent")]
async fn a_partitioned_child_of_an_unpartitioned_parent_is_refused() {
    let mut lineage = linked();
    lineage.partitioned = true;
    let dir = Scratch::new().await;
    let _ = lineage
        .open(
            &dir.path().join("p.db"),
            &PrivateKey::new(),
            3,
            Some(lineage.projection(3)),
        )
        .await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
#[ignore = "measurement; run in release"]
async fn rederive_of_100000_rows() {
    const TRANSACTIONS: usize = 1_000;
    const ROWS: usize = 100;
    let lineage = linked();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "measure", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    let filled = web_time::Instant::now();
    for transaction in 0..TRANSACTIONS {
        let session = session(&replica).await;
        session.run("BEGIN IMMEDIATE", vec![]).await.unwrap();
        for row in 0..ROWS {
            identity_insert(
                &session,
                "INSERT INTO items(key,title) VALUES(?,?)",
                vec![text(&format!("k{transaction}-{row}")), text("measured")],
            )
            .await
            .unwrap();
        }
        session.run("COMMIT", vec![]).await.unwrap();
    }
    println!("fill: {:?}", filled.elapsed());
    let items = lineage.scope("items");
    let measure = async |label: &str| {
        replica.mark_rederive_for_test(items).await.unwrap();
        let start = web_time::Instant::now();
        replica.rederive().await.unwrap();
        println!(
            "rederive from {label}, {} rows: {:?}",
            TRANSACTIONS * ROWS,
            start.elapsed()
        );
        assert!(
            stored(&replica, "SELECT 1 FROM secure_replayed_rederive")
                .await
                .is_empty()
        );
    };
    measure("frames").await;
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    measure("a base").await;
    assert_eq!(
        stored(&replica, "SELECT count(*) FROM items").await,
        vec![vec![SqlValue::Integer((TRANSACTIONS * ROWS) as i64)]]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_cancelled_direct_import_reaches_no_rows_and_marks_nothing() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "p", "parent").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    import_checkpoint(&lineage, &a, &b, &keys[1], tag_scope).await;
    identity_insert(
        &session(&b).await,
        "INSERT INTO tags(key,label) VALUES(?,'l')",
        vec![text("v")],
    )
    .await
    .unwrap();
    let credentials = lineage.credentials(3, &keys[1]);
    a.admit_peer(keys[1].public_key(), &credentials, b.followed_tip().await)
        .await
        .unwrap();
    let offered = a
        .checkpoint_offer(keys[1].public_key(), &credentials, items)
        .await
        .unwrap()
        .unwrap();
    let checkpoint = offered.id().unwrap();
    b.begin_rebootstrap(offered).await.unwrap();
    let page = a
        .checkpoint_page(
            keys[1].public_key(),
            &credentials,
            items,
            checkpoint,
            None,
            64 * 1024,
        )
        .await
        .unwrap();
    b.stage_checkpoint_page(page).await.unwrap();
    b.cancel_rebootstrap(items, checkpoint).await.unwrap();
    assert!(
        stored(&b, "SELECT 1 FROM secure_replayed_rederive")
            .await
            .is_empty()
    );
    assert_eq!(
        stored(&b, "SELECT key FROM tags").await,
        vec![vec![text("v")]]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn frames_a_cancelled_direct_import_held_back_read_incomplete_until_they_apply() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "p", "parent").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let items = lineage.scope("items");
    let credentials = lineage.credentials(3, &keys[1]);
    a.admit_peer(keys[1].public_key(), &credentials, b.followed_tip().await)
        .await
        .unwrap();
    let offered = a
        .checkpoint_offer(keys[1].public_key(), &credentials, items)
        .await
        .unwrap()
        .unwrap();
    let checkpoint = offered.id().unwrap();
    b.begin_rebootstrap(offered).await.unwrap();
    let page = a
        .checkpoint_page(
            keys[1].public_key(),
            &credentials,
            items,
            checkpoint,
            None,
            64 * 1024,
        )
        .await
        .unwrap();
    b.stage_checkpoint_page(page).await.unwrap();
    insert(&a, "q", "after the checkpoint").await;
    sync_scope(&lineage, &a, &b, &keys[1], items).await;
    assert_eq!(
        stored(&b, "SELECT direct FROM secure_rebootstrap").await,
        vec![vec![SqlValue::Integer(1)]]
    );
    crate::APPLY_BUDGET.with(|budget| budget.set(Some(0)));
    let cancelled = b.cancel_rebootstrap(items, checkpoint).await;
    crate::APPLY_BUDGET.with(|budget| budget.set(None));
    assert!(matches!(cancelled, Err(Error::InjectedFailure)));
    assert!(
        matches!(
            session(&b).await.run("SELECT key FROM items", vec![]).await,
            Err(Error::Sql(crate::sql::SqlError::Unavailable {
                reason: crate::sql::Unavailable::Incomplete { .. },
                ..
            }))
        ),
        "the abort leaves the table holding only frames it has not applied, so it reads incomplete, not empty"
    );
    b.settle().await.unwrap();
    assert_eq!(
        select(&b, "SELECT key FROM items ORDER BY key").await,
        vec![vec![text("p")], vec![text("q")]]
    );
}

async fn orphaned_tags(replica: &Replica) -> Vec<Vec<SqlValue>> {
    stored(
        replica,
        "SELECT t.key FROM tags t WHERE t.item IS NOT NULL AND NOT EXISTS(SELECT 1 FROM items i WHERE i.id=t.item) ORDER BY t.key",
    )
    .await
}
async fn marked_for_rederive(replica: &Replica) -> bool {
    !stored(replica, "SELECT 1 FROM secure_replayed_rederive")
        .await
        .is_empty()
}
async fn orphan_by_hand(replica: &Replica, item: &str) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner
        .conn
        .execute("PRAGMA foreign_keys=OFF", ())
        .await
        .unwrap();
    inner
        .conn
        .execute("DELETE FROM items WHERE key=?", [item.to_string()])
        .await
        .unwrap();
    inner
        .conn
        .execute("PRAGMA foreign_keys=ON", ())
        .await
        .unwrap();
}
async fn tags_imported_before_items(
    lineage: &Lineage,
    dir: &Scratch,
    children: &[&str],
) -> (Replica, Replica, [PrivateKey; 2]) {
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(lineage, dir, "a", &keys[0]).await;
    follow_main(lineage, &a).await;
    insert(&a, "p", "parent").await;
    for child in children {
        tag(&a, child, "p").await;
    }
    seal(lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let b = open(lineage, dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    import_checkpoint(lineage, &a, &b, &keys[1], lineage.scope("tags")).await;
    (a, b, keys)
}

async fn read_blocked_by_rederiving(replica: &Replica, table: &str) {
    let error = session(replica)
        .await
        .run(&format!("SELECT key FROM {table} ORDER BY key"), vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            Error::Blocked(ref blockers)
                if blockers
                    .iter()
                    .any(|blocker| matches!(blocker.kind, crate::BlockerKind::Rederiving { .. }))
        ),
        "expected Rederiving blocker on {table}, got {error:?}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn only_a_base_compacted_here_publishes_era_zero_outcomes() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "p", "parent").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let items = lineage.scope("items");
    assert!(
        !a.withholds_era_zero_outcomes_for_test(items).await.unwrap(),
        "a base compacted here replayed every era-zero frame it folded in"
    );
    insert(&a, "q", "after the seal").await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    import_checkpoint(&lineage, &a, &b, &keys[1], lineage.scope("tags")).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    sync_scope(&lineage, &a, &b, &keys[1], items).await;
    b.finalize_path(lineage.domain).await.unwrap();
    assert!(
        b.withholds_era_zero_outcomes_for_test(items).await.unwrap(),
        "frames replayed after an imported base never fill the prefix the base folded in"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_child_imported_before_its_parent_withholds_orphans_blocks_reads_and_recovers() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, b, keys) = tags_imported_before_items(&lineage, &dir, &["t"]).await;
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    assert!(orphaned_tags(&b).await.is_empty());
    assert!(
        stored(&b, "SELECT * FROM pragma_foreign_key_check")
            .await
            .is_empty()
    );
    assert!(marked_for_rederive(&b).await);
    read_blocked_by_rederiving(&b, "tags").await;
    let status = b.compaction_status(lineage.domain).await.unwrap();
    assert!(status.waiting.is_some(), "{status:?}");
    b.rebuild_projection(tag_scope).await.unwrap();
    assert!(orphaned_tags(&b).await.is_empty());
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    let status = b.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.waiting, None);
    assert_eq!(tags(&b).await, tagged(&[("t", "p")]));
    assert!(orphaned_tags(&b).await.is_empty());
    assert!(!marked_for_rederive(&b).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_replay_withholding_children_of_a_missing_parent_restores_all_when_parent_arrives() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, b, keys) = tags_imported_before_items(&lineage, &dir, &["t", "u"]).await;
    assert!(orphaned_tags(&b).await.is_empty());
    assert!(
        stored(&b, "SELECT * FROM pragma_foreign_key_check")
            .await
            .is_empty()
    );
    read_blocked_by_rederiving(&b, "tags").await;
    b.rebuild_projection(lineage.scope("tags")).await.unwrap();
    assert!(orphaned_tags(&b).await.is_empty());
    assert!(
        stored(&b, "SELECT * FROM pragma_foreign_key_check")
            .await
            .is_empty()
    );
    import_checkpoint(&lineage, &a, &b, &keys[1], lineage.scope("items")).await;
    assert_eq!(tags(&b).await, tagged(&[("t", "p"), ("u", "p")]));
    assert!(orphaned_tags(&b).await.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rebuild_that_repairs_one_orphan_and_breaks_another_is_refused() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = open(&lineage, &dir, "a", &key).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "p2", "sealed parent").await;
    tag(&replica, "t2", "p2").await;
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    insert(&replica, "p", "parent after the seal").await;
    tag(&replica, "t", "p").await;
    let items = lineage.scope("items");
    lose_the_parent_base(&replica, items).await;
    orphan_by_hand(&replica, "p").await;
    assert_eq!(orphaned_tags(&replica).await, vec![vec![text("t")]]);
    let before = visible(&replica).await;
    orphans_a_tag(
        replica.rebuild_projection(items).await,
        "rebuilding the projection would replay rows",
    );
    assert_eq!(visible(&replica).await, before);
    assert_eq!(
        orphaned_tags(&replica).await,
        vec![vec![text("t")]],
        "the refused rebuild would have orphaned t2 instead"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rival_that_takes_a_parent_off_its_base_waits_for_the_parent_and_recovers_on_reimport() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main_and_tag_a_parent(&lineage, &a).await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], tag_scope).await;
    let keeps_the_first_seal = open(&lineage, &dir, "c", &keys[2]).await;
    let c = &keeps_the_first_seal;
    crate::tests::exchange_graphs(&a, c, lineage.domain).await;
    import_checkpoint(&lineage, &a, c, &keys[2], items).await;
    insert(&a, "q", "later").await;
    let second = rivalled_seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    assert_eq!(tags(&b).await, tagged(&[("t", "p")]));

    let (_, statements) = rival(&lineage, &second);
    b.receive_tip_statements(&statements).await.unwrap();
    let needs = b.seal_rebootstraps(lineage.domain).await.unwrap();
    assert_eq!(
        needs.iter().map(|need| need.scope).collect::<Vec<_>>(),
        vec![items],
        "the parent's base sits at the losing seal"
    );
    assert!(
        orphaned_tags(&b).await.is_empty(),
        "no orphaned child row is committed while the parent awaits reimport"
    );
    assert!(
        stored(&b, "SELECT * FROM pragma_foreign_key_check")
            .await
            .is_empty()
    );
    read_blocked_by_rederiving(&b, "tags").await;
    let status = b.compaction_status(lineage.domain).await.unwrap();
    assert!(status.waiting.is_some(), "{status:?}");

    crate::tests::exchange_graphs(&b, c, lineage.domain).await;
    import_checkpoint(&lineage, c, &b, &keys[1], items).await;
    assert!(
        b.seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
    let status = b.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.waiting, None);
    assert_eq!(tags(&b).await, tagged(&[("t", "p")]));
    assert!(orphaned_tags(&b).await.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_partial_replica_holding_a_child_without_its_parent_withholds_orphans_and_blocks_reads() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let tag_scope = lineage.scope("tags");
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main_and_tag_a_parent(&lineage, &a).await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let holding_only_tags = open(&lineage, &dir, "tags-only", &keys[1]).await;
    let b = &holding_only_tags;
    crate::tests::exchange_graphs(&a, b, lineage.domain).await;
    partial(b, &a, &[tag_scope]).await;
    import_checkpoint(&lineage, &a, b, &keys[1], tag_scope).await;
    assert!(orphaned_tags(b).await.is_empty());
    assert!(
        stored(b, "SELECT * FROM pragma_foreign_key_check")
            .await
            .is_empty()
    );
    assert!(marked_for_rederive(b).await);
    read_blocked_by_rederiving(b, "tags").await;
    b.rebuild_projection(tag_scope).await.unwrap();
    assert!(orphaned_tags(b).await.is_empty());
}

fn restricted_lineage(seed: u8) -> Lineage {
    let mut lineage = Lineage::pinned(seed);
    lineage.linked = true;
    lineage.restricted = true;
    lineage
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn restricted_foreign_key_replays_from_frames_in_either_table_id_order() {
    let parent_first = (1u8..=u8::MAX)
        .find(|seed| {
            let lineage = restricted_lineage(*seed);
            lineage.scope("items").table < lineage.scope("tags").table
        })
        .expect("a seed where items sorts before tags by TableId");
    let child_first = (1u8..=u8::MAX)
        .find(|seed| {
            let lineage = restricted_lineage(*seed);
            lineage.scope("tags").table < lineage.scope("items").table
        })
        .expect("a seed where tags sorts before items by TableId");
    for seed in [parent_first, child_first] {
        let lineage = restricted_lineage(seed);
        let dir = Scratch::new().await;
        let replica = open(&lineage, &dir, "keep", &PrivateKey::new()).await;
        follow_main(&lineage, &replica).await;
        insert(&replica, "a", "first").await;
        insert(&replica, "b", "second").await;
        tag(&replica, "t", "a").await;
        tag(&replica, "u", "b").await;
        churn(&replica, RIVAL_CHURN, "c").await;
        let sealed = rivalled_seal(&lineage, &replica).await;
        replica.compact(lineage.domain, 0).await.unwrap();
        let before = tags(&replica).await;
        assert_eq!(before, tagged(&[("t", "a"), ("u", "b")]));
        let (_, statements) = rival(&lineage, &sealed);
        replica.receive_tip_statements(&statements).await.unwrap();
        let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
        replica.replay_at_seals(tag_scope, false).await.unwrap();
        replica.replay_at_seals(items, true).await.unwrap();
        assert_eq!(tags(&replica).await, before);
        replica.audit(items).await.unwrap();
        replica.audit(tag_scope).await.unwrap();
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn importing_parent_checkpoint_with_restricted_children_updates_in_place_and_deletes_obsolete()
 {
    let lineage = restricted_lineage(1);
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "p1", "kept").await;
    insert(&a, "p2", "removed").await;
    tag(&a, "t1", "p1").await;
    tag(&a, "t2", "p2").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();

    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], tag_scope).await;
    assert_eq!(tags(&b).await, tagged(&[("t1", "p1"), ("t2", "p2")]));

    insert(&a, "p3", "added").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    assert_eq!(tags(&b).await, tagged(&[("t1", "p1"), ("t2", "p2")]));
    assert!(!marked_for_rederive(&b).await);

    session(&a)
        .await
        .run("DELETE FROM tags WHERE key='t2'", vec![])
        .await
        .unwrap();
    delete(&a, "p2").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], tag_scope).await;
    b.settle().await.unwrap();
    assert_eq!(tags(&b).await, tagged(&[("t1", "p1")]));
    assert!(!marked_for_rederive(&b).await);
    b.audit(items).await.unwrap();
    b.audit(tag_scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn rewinding_multi_table_restricted_transaction_succeeds_when_child_sorts_before_parent() {
    let mut lineage = restricted_lineage(1);
    lineage.children_first = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    follow_main(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();

    let (items, badges) = (lineage.scope("items"), lineage.scope("badges"));
    let s_a = session(&a).await;
    s_a.run("BEGIN IMMEDIATE", vec![]).await.unwrap();
    identity_insert(
        &s_a,
        "INSERT INTO items(key,title) VALUES(?,'early')",
        vec![text("a1")],
    )
    .await
    .unwrap();
    let a_id = s_a
        .run("SELECT id FROM items WHERE key='a1'", vec![])
        .await
        .unwrap()
        .rows
        .remove(0)
        .remove(0);
    identity_insert(
        &s_a,
        "INSERT INTO badges(key,label,item,also) VALUES(?,'l',?,?)",
        vec![text("ba1"), a_id.clone(), a_id],
    )
    .await
    .unwrap();
    s_a.run("COMMIT", vec![]).await.unwrap();

    insert(&b, "bump", "advance clock").await;
    let s_b = session(&b).await;
    s_b.run("BEGIN IMMEDIATE", vec![]).await.unwrap();
    identity_insert(
        &s_b,
        "INSERT INTO items(key,title) VALUES(?,'later')",
        vec![text("b1")],
    )
    .await
    .unwrap();
    let b_id = s_b
        .run("SELECT id FROM items WHERE key='b1'", vec![])
        .await
        .unwrap()
        .rows
        .remove(0)
        .remove(0);
    identity_insert(
        &s_b,
        "INSERT INTO badges(key,label,item,also) VALUES(?,'l',?,?)",
        vec![text("bb1"), b_id.clone(), b_id],
    )
    .await
    .unwrap();
    s_b.run("COMMIT", vec![]).await.unwrap();

    for scope in [items, badges] {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    let rows = select(
        &b,
        "SELECT b.key,i.key FROM badges b JOIN items i ON i.id=b.item ORDER BY b.key",
    )
    .await;
    assert_eq!(
        rows,
        vec![vec![text("ba1"), text("a1")], vec![text("bb1"), text("b1")],]
    );
    b.audit(items).await.unwrap();
    b.audit(badges).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn importing_parent_checkpoint_before_child_with_restricted_fk_blocks_reads_without_orphans_and_recovers()
 {
    let lineage = restricted_lineage(1);
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "p1", "kept").await;
    insert(&a, "p2", "removed").await;
    tag(&a, "t1", "p1").await;
    tag(&a, "t2", "p2").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();

    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], tag_scope).await;
    assert_eq!(tags(&b).await, tagged(&[("t1", "p1"), ("t2", "p2")]));

    session(&a)
        .await
        .run("DELETE FROM tags WHERE key='t2'", vec![])
        .await
        .unwrap();
    delete(&a, "p2").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;

    import_checkpoint(&lineage, &a, &b, &keys[1], items).await;
    assert!(
        stored(&b, "SELECT * FROM pragma_foreign_key_check")
            .await
            .is_empty(),
        "importing the parent checkpoint before the child must commit no orphaned child rows"
    );
    assert!(marked_for_rederive(&b).await);
    read_blocked_by_rederiving(&b, "tags").await;
    read_blocked_by_rederiving(&b, "items").await;

    import_checkpoint(&lineage, &a, &b, &keys[1], tag_scope).await;
    b.settle().await.unwrap();
    assert!(!marked_for_rederive(&b).await);
    assert_eq!(tags(&b).await, tagged(&[("t1", "p1")]));
    assert!(
        stored(&b, "SELECT * FROM pragma_foreign_key_check")
            .await
            .is_empty()
    );
    b.audit(items).await.unwrap();
    b.audit(tag_scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn rewinding_multi_table_restricted_transaction_with_interleaved_peer_frame_succeeds() {
    let mut lineage = restricted_lineage(1);
    lineage.children_first = true;
    let dir = Scratch::new().await;
    let mut keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    keys.sort_by_key(|key| *key.public_key().as_bytes());
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    follow_main(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    crate::tests::exchange_graphs(&a, &c, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    c.follow_bookmark(lineage.domain, "main").await.unwrap();

    let (items, badges) = (lineage.scope("items"), lineage.scope("badges"));
    assert!(badges < items);
    crate::CLOCK_SKEW.with(|skew| skew.set(60));
    insert(&a, "p1", "v0").await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    sync_scope(&lineage, &a, &b, &keys[1], items).await;
    sync_scope(&lineage, &a, &c, &keys[2], items).await;

    let p1_id = item_id(&b, "p1").await;
    let s_b = session(&b).await;
    s_b.run("BEGIN IMMEDIATE", vec![]).await.unwrap();
    s_b.run(
        "UPDATE items SET title = title || '+b' WHERE key = 'p1'",
        vec![],
    )
    .await
    .unwrap();
    identity_insert(
        &s_b,
        "INSERT INTO badges(key,label,item,also) VALUES(?,'l',?,?)",
        vec![text("bb1"), p1_id.clone(), p1_id],
    )
    .await
    .unwrap();
    s_b.run("COMMIT", vec![]).await.unwrap();

    session(&c)
        .await
        .run(
            "UPDATE items SET title = title || '+c' WHERE key = 'p1'",
            vec![],
        )
        .await
        .unwrap();
    sync_scope(&lineage, &c, &b, &keys[1], items).await;
    assert_eq!(
        select(&b, "SELECT title FROM items WHERE key = 'p1'").await,
        vec![vec![text("v0+b+c")]]
    );

    session(&a)
        .await
        .run(
            "UPDATE items SET title = title || '+a' WHERE key = 'p1'",
            vec![],
        )
        .await
        .unwrap();
    sync_scope(&lineage, &a, &b, &keys[1], items).await;
    sync_scope(&lineage, &a, &b, &keys[1], badges).await;

    assert_eq!(
        select(&b, "SELECT title FROM items WHERE key = 'p1'").await,
        vec![vec![text("v0+a+b+c")]]
    );
    let rows = select(
        &b,
        "SELECT b.key,i.key FROM badges b JOIN items i ON i.id=b.item ORDER BY b.key",
    )
    .await;
    assert_eq!(rows, vec![vec![text("bb1"), text("p1")]]);
    assert!(
        stored(&b, "SELECT * FROM pragma_foreign_key_check")
            .await
            .is_empty()
    );
    b.audit(items).await.unwrap();
    b.audit(badges).await.unwrap();
}

async fn board(replica: &Replica, key: &str, title: &str) {
    session(replica)
        .await
        .run(
            "INSERT INTO boards(key,title) VALUES(?,?)",
            vec![text(key), text(title)],
        )
        .await
        .unwrap();
}
async fn cards(replica: &Replica) -> Vec<Vec<SqlValue>> {
    stored(
        replica,
        "SELECT c.key,b.title FROM cards c LEFT JOIN boards b ON b.key=c.board ORDER BY c.key",
    )
    .await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_parent_checkpoint_past_its_childs_seal_rederives_a_child_its_recreated_key_cascaded() {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    board(&a, "b", "first").await;
    identity_insert(
        &session(&a).await,
        "INSERT INTO cards(key,board) VALUES(?,?)",
        vec![text("c"), text("b")],
    )
    .await
    .unwrap();
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();

    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let (boards, card_scope) = (lineage.scope("boards"), lineage.scope("cards"));
    import_checkpoint(&lineage, &a, &b, &keys[1], boards).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], card_scope).await;
    assert_eq!(cards(&b).await, vec![vec![text("c"), text("first")]]);
    assert!(!marked_for_rederive(&b).await);

    session(&a)
        .await
        .run("DELETE FROM boards WHERE key='b'", vec![])
        .await
        .unwrap();
    board(&a, "b", "second").await;
    assert!(cards(&a).await.is_empty());
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;

    import_checkpoint(&lineage, &a, &b, &keys[1], boards).await;
    assert!(
        marked_for_rederive(&b).await,
        "a card the recreated board's delete cascaded must not survive under the new board"
    );
    read_blocked_by_rederiving(&b, "cards").await;

    import_checkpoint(&lineage, &a, &b, &keys[1], card_scope).await;
    b.settle().await.unwrap();
    assert!(!marked_for_rederive(&b).await);
    assert!(cards(&b).await.is_empty());
    b.audit(boards).await.unwrap();
    b.audit(card_scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compaction_realigns_unchanged_cascade_child_to_parent_seal() {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    board(&a, "b", "first").await;
    identity_insert(
        &session(&a).await,
        "INSERT INTO cards(key,board) VALUES(?,?)",
        vec![text("c"), text("b")],
    )
    .await
    .unwrap();
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();

    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let (boards, card_scope) = (lineage.scope("boards"), lineage.scope("cards"));
    import_checkpoint(&lineage, &a, &b, &keys[1], boards).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], card_scope).await;
    assert_eq!(cards(&b).await, vec![vec![text("c"), text("first")]]);

    session(&a)
        .await
        .run("UPDATE boards SET title='second' WHERE key='b'", vec![])
        .await
        .unwrap();
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;

    import_checkpoint(&lineage, &a, &b, &keys[1], boards).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], card_scope).await;
    b.settle().await.unwrap();
    assert!(!marked_for_rederive(&b).await);
    assert_eq!(cards(&b).await, vec![vec![text("c"), text("second")]]);
    b.audit(boards).await.unwrap();
    b.audit(card_scope).await.unwrap();
}

async fn card(replica: &Replica, key: &str, board: &str) {
    identity_insert(
        &session(replica).await,
        "INSERT INTO cards(key,board) VALUES(?,?)",
        vec![text(key), text(board)],
    )
    .await
    .unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compaction_realigns_an_unchanged_parent_to_its_changed_childs_seal() {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    board(&a, "b", "first").await;
    card(&a, "c", "b").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let (boards, card_scope) = (lineage.scope("boards"), lineage.scope("cards"));

    card(&a, "d", "b").await;
    let second = seal(&lineage, &a).await.id().unwrap();
    a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(a.scope_base_seal(card_scope).await, Some(second));
    assert_eq!(
        a.scope_base_seal(boards).await,
        Some(second),
        "a parent whose child moved to a newer seal is re-signed there, so a checkpoint-only peer can align both"
    );

    let b = open(&lineage, &dir, "b", &keys[1]).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    import_checkpoint(&lineage, &a, &b, &keys[1], card_scope).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], boards).await;
    b.settle().await.unwrap();
    assert!(!marked_for_rederive(&b).await);
    assert_eq!(
        cards(&b).await,
        vec![
            vec![text("c"), text("first")],
            vec![text("d"), text("first")]
        ]
    );
    b.audit(boards).await.unwrap();
    b.audit(card_scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn cover_kept_uses_row_author_so_peer_drop_is_not_applied() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let local_key = PrivateKey::new();
    let peer_key = PrivateKey::new();
    let replica = open(&lineage, &dir, "local", &local_key).await;
    let peer = open(&lineage, &dir, "peer", &peer_key).await;
    follow_main(&lineage, &replica).await;
    follow_main(&lineage, &peer).await;
    let items = lineage.scope("items");

    insert(&replica, "l1", "local").await;
    insert(&replica, "l2", "local2").await;
    let local_seal = seal(&lineage, &replica).await;

    let peer_author = rocky_core::WriterId::from_bytes(*peer_key.public_key().as_bytes());
    let peer_hash = vec![0xA1; 32];
    let peer_txn = rocky_core::Commitment::from([0xB2; 32]);
    let peer_clock = 5_i64;
    let peer_sequence = 0_u64;
    let peer_drop = crate::SealedOutcomes {
        horizon: None,
        listed: vec![crate::SealedTransaction {
            stamp: rocky_core::SecureStamp {
                clock: peer_clock as u64,
                author: peer_author,
                sequence: peer_sequence,
            },
            transaction: peer_txn,
            outcome: crate::SealedOutcome::Dropped {
                reason: rocky_core::replay::DropReason::Constraint,
                violation: None,
            },
        }],
    };
    let empty_summary = crate::SetSummary {
        count: 0,
        digest: [0; 32],
    };
    let statement_for = |seal_id| crate::CheckpointStatement {
        format: crate::replica::checkpoint::CHECKPOINT_FORMAT,
        seal: Some(seal_id),
        partition: None,
        identities: Vec::new(),
        moves: empty_summary,
        tip: rocky_core::TipId([0; 32]),
        schema: 1,
        revocations: [0; 32],
        scope: items,
        state: crate::CheckpointState::NoFrames,
        sequence: 1,
        previous: None,
        frontier: Vec::new(),
        clock: 0,
        operations: 0,
        rows: empty_summary,
        tombstones: 0,
        creations: empty_summary,
        handles: empty_summary,
        custody: crate::CustodySummary {
            superseded: 0,
            sole: empty_summary,
        },
        outcomes: peer_drop.clone(),
    };

    let scope_id = {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        let rows = crate::storage::rows(&inner.conn, "SELECT scope FROM secure_replayed LIMIT 1")
            .await
            .unwrap();
        let SqlValue::Integer(id) = rows[0][0] else {
            panic!("expected scope id");
        };
        inner
            .conn
            .execute(
                "INSERT INTO secure_kept_outcomes VALUES(?,?,?,?,?,?,NULL,0,NULL,0)",
                crate::storage::bindings(vec![
                    SqlValue::Blob(peer_hash.clone()),
                    SqlValue::Blob(peer_txn.to_vec()),
                    SqlValue::Integer(id),
                    SqlValue::Blob(peer_author.as_bytes().to_vec()),
                    SqlValue::Integer(peer_clock),
                    SqlValue::Integer(peer_sequence as i64),
                ]),
            )
            .await
            .unwrap();
        let statement = statement_for(local_seal.id().unwrap());
        inner.cover_kept(items, id, &statement).await.unwrap();
        id
    };

    assert_eq!(
        stored(
            &replica,
            &format!(
                "SELECT dropped,sealed,based FROM secure_kept_outcomes WHERE txn=x'{}'",
                hex(&peer_txn)
            )
        )
        .await,
        vec![vec![
            SqlValue::Null,
            SqlValue::Integer(0),
            SqlValue::Integer(0),
        ]]
    );

    peer.receive_tip_statements(&replica.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    insert(&peer, "p1", "peer").await;
    sync_scope(&lineage, &peer, &replica, &local_key, items).await;
    let both_seal = seal(&lineage, &replica).await;

    {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        let statement = statement_for(both_seal.id().unwrap());
        inner.cover_kept(items, scope_id, &statement).await.unwrap();
    }

    assert_eq!(
        replica.transaction_outcome(peer_txn).await.unwrap(),
        Some(rocky_core::replay::TransactionOutcome::Dropped {
            reason: rocky_core::replay::DropReason::Constraint,
            sealed: true,
        })
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn peer_kept_outcomes_do_not_evict_local_outcomes() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let local_key = PrivateKey::new();
    let peer_key = PrivateKey::new();
    let replica = open(&lineage, &dir, "local", &local_key).await;
    follow_main(&lineage, &replica).await;
    let local_txn = rocky_core::Commitment::from([0x11; 32]);
    let peer_author = peer_key.public_key().as_bytes().to_vec();
    let cap = crate::replica::replay::KEPT_OUTCOMES;
    {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        let own = inner.config.node.public_key().as_bytes().to_vec();
        inner
            .conn
            .execute(
                "INSERT INTO secure_kept_outcomes VALUES(?,?,1,?,1,1,NULL,1,NULL,0)",
                crate::storage::bindings(vec![
                    SqlValue::Blob(vec![0x11; 32]),
                    SqlValue::Blob(local_txn.to_vec()),
                    SqlValue::Blob(own.clone()),
                ]),
            )
            .await
            .unwrap();
        inner.conn.execute("BEGIN", ()).await.unwrap();
        for i in 0..(cap + 10) {
            let mut hash = [0u8; 32];
            hash[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            let mut txn = [0u8; 32];
            txn[0] = 0x22;
            txn[1..9].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            inner
                .conn
                .execute(
                    "INSERT INTO secure_kept_outcomes VALUES(?,?,1,?,?,?,NULL,1,NULL,0)",
                    crate::storage::bindings(vec![
                        SqlValue::Blob(hash.to_vec()),
                        SqlValue::Blob(txn.to_vec()),
                        SqlValue::Blob(peer_author.clone()),
                        SqlValue::Integer(i + 2),
                        SqlValue::Integer(i + 1),
                    ]),
                )
                .await
                .unwrap();
        }
        inner.conn.execute("COMMIT", ()).await.unwrap();
        inner.prune_kept_outcomes(cap).await.unwrap();
        let peer_remaining = crate::storage::collect_rows(
            inner
                .conn
                .query(
                    "SELECT count(*) FROM secure_kept_outcomes WHERE author!=?",
                    [own],
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(peer_remaining, vec![vec![SqlValue::Integer(cap)]]);
    }
    assert_eq!(
        replica.transaction_outcome(local_txn).await.unwrap(),
        Some(rocky_core::replay::TransactionOutcome::Applied { sealed: true })
    );
}

async fn board_and_tag(replica: &Replica, board: &str, tag: &str, parent: &str) -> Commitment {
    let parent = item_id(replica, parent).await;
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    sql.run(
        "INSERT INTO boards(key,title) VALUES(?,?)",
        vec![text(board), text("beside the tag")],
    )
    .await
    .unwrap();
    identity_insert(
        &sql,
        "INSERT INTO tags(key,label,item,also) VALUES(?,'l',?,?)",
        vec![text(tag), parent.clone(), parent],
    )
    .await
    .unwrap();
    let handle = sql
        .run("COMMIT", vec![])
        .await
        .unwrap()
        .committed
        .expect("a replicated commit")
        .handle;
    replica.transaction_of(handle)
}

async fn unsigned_drops(
    replica: &Replica,
    transaction: Commitment,
) -> Vec<Option<rocky_core::replay::DropReason>> {
    replica
        .unsigned_outcomes_for_test()
        .await
        .into_iter()
        .filter(|(owed, ..)| *owed == transaction)
        .map(|(.., record)| record.dropped)
        .collect()
}

struct ChildTransaction {
    lineage: Lineage,
    _dir: Scratch,
    a: Replica,
    b: Replica,
    keys: [PrivateKey; 2],
    scopes: [ResourceScope; 4],
    transaction: Commitment,
}

async fn an_unsigned_board_and_tag_of_a_parent(parent: &str) -> ChildTransaction {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, parent, "parent").await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    b.withhold_outcome_signatures(true).await;
    let transaction = board_and_tag(&b, "B", "t", parent).await;
    assert_eq!(unsigned_drops(&b, transaction).await, vec![None, None]);
    ChildTransaction {
        lineage,
        _dir: dir,
        a,
        b,
        keys,
        scopes,
        transaction,
    }
}

async fn a_seal_that_deletes_the_parent_reaches_the_child_only_as_checkpoints(
    child: &ChildTransaction,
) {
    let ChildTransaction {
        lineage,
        a,
        b,
        keys,
        scopes,
        ..
    } = child;
    delete(a, "p").await;
    seal(lineage, a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(a, b, lineage.domain).await;
    for scope in scopes {
        import_checkpoint(lineage, a, b, &keys[1], *scope).await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_parent_import_that_drops_a_transaction_owes_its_dropped_record() {
    let child = an_unsigned_board_and_tag_of_a_parent("p").await;
    a_seal_that_deletes_the_parent_reaches_the_child_only_as_checkpoints(&child).await;
    let ChildTransaction {
        lineage,
        a,
        b,
        transaction,
        ..
    } = &child;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    assert_eq!(b.followed_tip().await, a.followed_tip().await);
    b.maintain().await.unwrap();
    let reason = match b.transaction_outcome(*transaction).await.unwrap() {
        Some(TransactionOutcome::Dropped { reason, .. }) => reason,
        other => panic!("unexpected outcome {other:?}"),
    };
    assert_eq!(
        unsigned_drops(b, *transaction).await,
        vec![Some(reason), Some(reason)]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn lapsed_credentials_keep_an_owed_record_until_renewal() {
    let ChildTransaction {
        lineage,
        b,
        keys,
        transaction,
        ..
    } = an_unsigned_board_and_tag_of_a_parent("p").await;
    b.renew_credentials(lineage.credentials_until(3, &keys[1], crate::now().unwrap() + 60))
        .await
        .unwrap();
    b.withhold_outcome_signatures(false).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(120));
    let maintained = b.maintain().await;
    let received = b.receive_tip_statements(&[]).await;
    let limited = b.set_retention_limits(b.retention_limits().await).await;
    let owes = b.owes_outcomes().await;
    let kept = unsigned_drops(&b, transaction).await;
    let signed = own_record(&b, &keys[1], transaction).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    maintained.unwrap();
    received.unwrap();
    limited.unwrap();
    assert!(owes.unwrap(), "the unsigned record stays owed");
    assert_eq!(kept, vec![None, None], "lapsed credentials keep the record");
    assert!(
        signed.is_empty(),
        "nothing is signed with lapsed credentials"
    );
    b.renew_credentials(lineage.credentials(3, &keys[1]))
        .await
        .unwrap();
    b.maintain().await.unwrap();
    assert!(!b.owes_outcomes().await.unwrap());
    assert_eq!(
        decoded(&own_record(&b, &keys[1], transaction).await).dropped,
        None,
        "renewed credentials sign the owed record"
    );
}

async fn own_record(
    replica: &Replica,
    key: &PrivateKey,
    transaction: Commitment,
) -> Vec<Vec<SqlValue>> {
    stored(
        replica,
        &format!(
            "SELECT record FROM secure_outcomes WHERE hex(txn)='{}' AND hex(publisher)='{}'",
            hex(&transaction).to_uppercase(),
            hex(key.public_key().as_bytes()).to_uppercase()
        ),
    )
    .await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn importing_a_parent_checkpoint_signs_no_record_for_a_child_it_replays() {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "seed", "before the first seal").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    for (replica, key) in [(&b, &keys[1]), (&c, &keys[2])] {
        crate::tests::exchange_graphs(&a, replica, lineage.domain).await;
        replica
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
        for scope in scopes {
            import_checkpoint(&lineage, &a, replica, key, scope).await;
        }
    }
    insert(&a, "p", "parent").await;
    sync_scope(&lineage, &a, &b, &keys[1], lineage.scope("items")).await;
    let transaction = board_and_tag(&b, "B", "t", "p").await;
    let signed = own_record(&b, &keys[1], transaction).await;
    assert_eq!(signed.len(), 1, "b signs its record when it commits");
    sync_scope(&lineage, &b, &c, &keys[2], lineage.scope("boards")).await;
    insert(&c, "later", "from c").await;
    sync_scope(&lineage, &b, &c, &keys[2], lineage.scope("tags")).await;
    assert!(matches!(
        c.transaction_outcome(transaction).await.unwrap(),
        Some(TransactionOutcome::Dropped { .. })
    ));
    insert(&a, "q", "unrelated").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], lineage.scope("items")).await;
    assert_eq!(
        own_record(&b, &keys[1], transaction).await,
        signed,
        "installing a parent checkpoint signs nothing for the child it replays"
    );
    sync_scope(&lineage, &b, &c, &keys[2], lineage.scope("tags")).await;
    assert!(c.outcome_divergences().await.unwrap().is_empty());
}

fn decoded(record: &[Vec<SqlValue>]) -> rocky_core::replay::OutcomeRecord {
    match record {
        [row] => match row.as_slice() {
            [SqlValue::Blob(bytes)] => crate::decode(bytes).unwrap(),
            other => panic!("outcome record {other:?}"),
        },
        other => panic!("outcome records {other:?}"),
    }
}

async fn a_first_seal_every_replica_holds(
    lineage: &Lineage,
    dir: &Scratch,
    keys: &[PrivateKey],
) -> (Replica, Vec<Replica>) {
    let a = open(lineage, dir, "a", &keys[0]).await;
    follow_main(lineage, &a).await;
    insert(&a, "seed", "before the first seal").await;
    seal(lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    let mut others = Vec::new();
    for (index, key) in keys.iter().enumerate().skip(1) {
        let replica = open(lineage, dir, &format!("r{index}"), key).await;
        crate::tests::exchange_graphs(&a, &replica, lineage.domain).await;
        replica
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
        for scope in scopes {
            import_checkpoint(lineage, &a, &replica, key, scope).await;
        }
        replica.finalize_path(lineage.domain).await.unwrap();
        others.push(replica);
    }
    (a, others)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_member_checkpoint_import_signs_no_truncated_record_for_a_dropped_transaction() {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let (a, others) = a_first_seal_every_replica_holds(&lineage, &dir, &keys).await;
    let [b, c] = [&others[0], &others[1]];
    insert(&a, "dup", "from a").await;
    let sql = session(b).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    identity_insert(
        &sql,
        "INSERT INTO items(key,title) VALUES(?,?)",
        vec![text("dup"), text("from b")],
    )
    .await
    .unwrap();
    sql.run(
        "INSERT INTO boards(key,title) VALUES(?,?)",
        vec![text("B"), text("beside dup")],
    )
    .await
    .unwrap();
    let handle = sql
        .run("COMMIT", vec![])
        .await
        .unwrap()
        .committed
        .expect("a replicated commit")
        .handle;
    let transaction = b.transaction_of(handle);
    let before = decoded(&own_record(b, &keys[1], transaction).await);
    assert_eq!(before.replayed.len(), 2);
    for scope in [lineage.scope("items"), lineage.scope("boards")] {
        sync_scope(&lineage, b, &a, &keys[0], scope).await;
        sync_scope(&lineage, &a, c, &keys[2], scope).await;
    }
    for replica in [&a, c] {
        assert!(matches!(
            replica.transaction_outcome(transaction).await.unwrap(),
            Some(TransactionOutcome::Dropped { .. })
        ));
    }
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    for (replica, key) in [(b, &keys[1]), (c, &keys[2])] {
        crate::tests::exchange_graphs(&a, replica, lineage.domain).await;
        import_checkpoint(&lineage, &a, replica, key, lineage.scope("items")).await;
        replica.maintain().await.unwrap();
    }
    let after = decoded(&own_record(b, &keys[1], transaction).await);
    sync_scope(&lineage, b, c, &keys[2], lineage.scope("boards")).await;
    assert!(c.outcome_divergences().await.unwrap().is_empty());
    assert_eq!(
        after.replayed.len(),
        2,
        "importing one member's checkpoint signs no record from the other member alone"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn member_checkpoint_imports_keep_a_board_and_tags_two_member_record() {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let (a, others) = a_first_seal_every_replica_holds(&lineage, &dir, &keys).await;
    let b = &others[0];
    insert(&a, "p", "parent").await;
    sync_scope(&lineage, &a, b, &keys[1], lineage.scope("items")).await;
    let transaction = board_and_tag(b, "B", "t", "p").await;
    let before = decoded(&own_record(b, &keys[1], transaction).await);
    assert_eq!(before.replayed.len(), 2);
    for scope in [lineage.scope("boards"), lineage.scope("tags")] {
        sync_scope(&lineage, b, &a, &keys[0], scope).await;
    }
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, b, lineage.domain).await;
    import_checkpoint(&lineage, &a, b, &keys[1], lineage.scope("items")).await;
    import_checkpoint(&lineage, &a, b, &keys[1], lineage.scope("tags")).await;
    b.maintain().await.unwrap();
    assert_eq!(
        decoded(&own_record(b, &keys[1], transaction).await),
        before,
        "the two-member record stays the one b signed"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_transaction_sealed_after_a_parent_import_does_not_stop_pruning() {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let (a, others) = a_first_seal_every_replica_holds(&lineage, &dir, &keys).await;
    let b = &others[0];
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    insert(&a, "p", "parent").await;
    sync_scope(&lineage, &a, b, &keys[1], lineage.scope("items")).await;
    let transaction = board_and_tag(b, "B", "t", "p").await;
    for scope in scopes {
        sync_scope(&lineage, b, &a, &keys[0], scope).await;
    }
    let first = seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, b, lineage.domain).await;
    import_checkpoint(&lineage, &a, b, &keys[1], lineage.scope("items")).await;
    for scope in [
        lineage.scope("boards"),
        lineage.scope("tags"),
        lineage.scope("cards"),
    ] {
        sync_scope(&lineage, &a, b, &keys[1], scope).await;
    }
    for scope in scopes {
        b.set_retention_policy(
            scope,
            crate::RetentionPolicy {
                copies: 0,
                ..crate::RetentionPolicy::default()
            },
        )
        .await
        .unwrap();
    }
    let report = b.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(first.id().unwrap()), "{report:?}");
    b.maintain().await.unwrap();
    let later = board_and_tag(b, "B2", "t2", "p").await;
    for scope in scopes {
        sync_scope(&lineage, b, &a, &keys[0], scope).await;
    }
    let second = seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, b, lineage.domain).await;
    for scope in scopes {
        sync_scope(&lineage, &a, b, &keys[1], scope).await;
    }
    let report = b.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(second.id().unwrap()), "{report:?}");
    b.maintain().await.unwrap();
    b.prune(lineage.scope("boards")).await.unwrap();
    b.prune(lineage.scope("tags")).await.unwrap();
    assert_eq!(
        stored(
            b,
            &format!(
                "SELECT count(*) FROM secure_operations WHERE hash IN (SELECT hash FROM secure_replayed WHERE hex(txn)='{}' OR hex(txn)='{}')",
                hex(&transaction).to_uppercase(),
                hex(&later).to_uppercase(),
            ),
        )
        .await,
        vec![vec![SqlValue::Integer(0)]],
        "both sealed transactions' frames are pruned"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rival_that_takes_the_node_author_leaves_nothing_that_stops_pruning() {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "p", "parent").await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    for scope in scopes {
        b.set_retention_policy(
            scope,
            crate::RetentionPolicy {
                copies: 5,
                ..crate::RetentionPolicy::default()
            },
        )
        .await
        .unwrap();
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let losing = rivalled_seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    b.compact(lineage.domain, 0).await.unwrap();
    let transaction = board_and_tag(&b, "B", "t", "p").await;
    insert(&a, "q", "second").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    import_checkpoint(&lineage, &a, &b, &keys[1], lineage.scope("items")).await;
    let (_, statements) = rival(&lineage, &losing);
    a.receive_tip_statements(&statements).await.unwrap();
    b.receive_tip_statements(&statements).await.unwrap();
    for scope in [
        lineage.scope("tags"),
        lineage.scope("boards"),
        lineage.scope("cards"),
        lineage.scope("items"),
    ] {
        b.replay_at_seals(scope, true).await.unwrap();
    }
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    b.finish_seal_rebootstrap(lineage.domain).await.unwrap();
    b.maintain().await.unwrap();
    for scope in scopes {
        b.set_retention_policy(
            scope,
            crate::RetentionPolicy {
                copies: 0,
                ..crate::RetentionPolicy::default()
            },
        )
        .await
        .unwrap();
        sync_scope(&lineage, &b, &a, &keys[0], scope).await;
    }
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    let report = b.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.waiting, None, "{report:?}");
    b.maintain().await.unwrap();
    b.prune(lineage.scope("boards")).await.unwrap();
    b.prune(lineage.scope("tags")).await.unwrap();
    assert_eq!(
        stored(
            &b,
            &format!(
                "SELECT count(*) FROM secure_operations WHERE hash IN (SELECT hash FROM secure_replayed WHERE hex(txn)='{}')",
                hex(&transaction).to_uppercase()
            ),
        )
        .await,
        vec![vec![SqlValue::Integer(0)]],
        "the transaction's frames are pruned after the rival"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rival_after_a_parent_import_switches_without_a_stale_position() {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let (a, others) = a_first_seal_every_replica_holds(&lineage, &dir, &keys).await;
    let b = &others[0];
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    let losing = rivalled_seal(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, b, lineage.domain).await;
    for scope in scopes {
        sync_scope(&lineage, &a, b, &keys[1], scope).await;
    }
    b.finalize_path(lineage.domain).await.unwrap();
    insert(&a, "p", "parent").await;
    sync_scope(&lineage, &a, b, &keys[1], lineage.scope("items")).await;
    board_and_tag(&a, "B", "t", "p").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, b, lineage.domain).await;
    import_checkpoint(&lineage, &a, b, &keys[1], lineage.scope("items")).await;
    for scope in [
        lineage.scope("boards"),
        lineage.scope("tags"),
        lineage.scope("cards"),
    ] {
        sync_scope(&lineage, &a, b, &keys[1], scope).await;
    }
    b.finalize_path(lineage.domain).await.unwrap();
    let (winner, statements) = rival(&lineage, &losing);
    b.receive_tip_statements(&statements).await.unwrap();
    assert_eq!(b.followed_tip().await, winner.successor().unwrap().unwrap());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rival_that_defers_an_unaligned_replay_signs_nothing_the_lost_seal_expected() {
    use super::super::compaction::{bookmark, sign_seal};
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let [a_key, b_key, c_key] = [112, 192, 224].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &a_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    follow_main(&lineage, &a).await;
    insert(&a, "p0", "parent").await;
    tag(&a, "t0", "p0").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    let b = open(&lineage, &dir, "b", &b_key).await;
    for (replica, key) in [(&b, &b_key), (&c, &c_key)] {
        crate::tests::exchange_graphs(&a, replica, lineage.domain).await;
        replica
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
        for scope in scopes {
            sync_scope(&lineage, &a, replica, key, scope).await;
        }
        replica.finalize_path(lineage.domain).await.unwrap();
    }
    import_checkpoint(&lineage, &a, &b, &b_key, lineage.scope("items")).await;
    session(&c)
        .await
        .run(
            "INSERT INTO boards(key,title) VALUES('dup','from c')",
            vec![],
        )
        .await
        .unwrap();
    let transaction = board_and_tag(&a, "dup", "t_dup", "p0").await;
    sync_scope(&lineage, &c, &a, &a_key, lineage.scope("boards")).await;
    assert!(
        decoded(&own_record(&a, &a_key, transaction).await)
            .dropped
            .is_some()
    );
    let tip = a.followed_tip().await;
    let mut spins = 0;
    let (loser, winner) = loop {
        let full = a.seal_frontier(lineage.domain, false).await.unwrap();
        let without_c: Vec<_> = full
            .iter()
            .filter(|mark| mark.author != crate::writer::writer(&c_key.public_key()))
            .cloned()
            .collect();
        let loser = sign_seal(&lineage, tip, without_c);
        let winner = sign_seal(&lineage, tip, full);
        if winner.id().unwrap() < loser.id().unwrap() {
            break (loser, winner);
        }
        insert(&a, &format!("spin{spins}"), "spin").await;
        spins += 1;
    };
    let later = sign_seal(
        &lineage,
        loser.successor().unwrap().unwrap(),
        loser.statement.frontier.clone(),
    );
    sync_scope(&lineage, &c, &b, &b_key, lineage.scope("boards")).await;
    sync_scope(&lineage, &a, &b, &b_key, lineage.scope("items")).await;
    sync_scope(&lineage, &a, &b, &b_key, lineage.scope("boards")).await;
    b.receive_tip_statements(&[TipStatement::Seal(loser.clone())])
        .await
        .unwrap();
    sync_scope(&lineage, &a, &b, &b_key, lineage.scope("tags")).await;
    b.receive_tip_statements(&[
        bookmark(&lineage, Some(tip), loser.successor().unwrap().unwrap()),
        TipStatement::Seal(later),
    ])
    .await
    .unwrap();
    b.finalize_path(lineage.domain).await.unwrap();
    assert!(own_record(&b, &b_key, transaction).await.is_empty());
    assert_eq!(unsigned_drops(&b, transaction).await, vec![None, None]);
    let rival = vec![
        TipStatement::Seal(winner.clone()),
        bookmark(&lineage, Some(tip), winner.successor().unwrap().unwrap()),
    ];
    a.receive_tip_statements(&rival).await.unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    assert!(matches!(
        a.transaction_outcome(transaction).await.unwrap(),
        Some(TransactionOutcome::Dropped { .. })
    ));
    b.receive_tip_statements(&rival).await.unwrap();
    assert_eq!(b.followed_tip().await, winner.successor().unwrap().unwrap());
    let signed = own_record(&b, &b_key, transaction).await;
    assert!(
        signed.is_empty(),
        "b signs the lost seal's applied record onto the rival: {:?}",
        decoded(&signed)
    );
    b.maintain().await.unwrap();
    let signed = own_record(&b, &b_key, transaction).await;
    assert!(
        signed.is_empty() || decoded(&signed).dropped.is_some(),
        "after its rederive b signs only the rival dropped record: {:?}",
        decoded(&signed)
    );
    assert_eq!(
        stamps(&b, transaction).await,
        vec![hex(&loser.id().unwrap()).to_uppercase(); 2],
        "the lost seal's applied record stays stamped with the lost seal, which the guard drops"
    );
}

async fn board_and_card(replica: &Replica, board: &str, card: &str) -> Commitment {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    sql.run(
        "INSERT INTO boards(key,title) VALUES(?,?)",
        vec![text(board), text("title")],
    )
    .await
    .unwrap();
    sql.run(
        "INSERT INTO cards(key,board) VALUES(?,?)",
        vec![text(card), text(board)],
    )
    .await
    .unwrap();
    let handle = sql
        .run("COMMIT", vec![])
        .await
        .unwrap()
        .committed
        .expect("a replicated commit")
        .handle;
    replica.transaction_of(handle)
}

fn continuing_to(
    lineage: &Lineage,
    tip: TipId,
    frontier: Vec<AuthorMark>,
    version: u32,
) -> SignedSeal {
    rocky_credentials::SignedSeal::sign(
        rocky_credentials::SealStatement {
            format: rocky_credentials::SEAL_FORMAT,
            scope: lineage.domain,
            tip,
            frontier,
            action: rocky_credentials::SealAction::Continue {
                schema: lineage.definition(version).hash(),
            },
        },
        lineage.publisher(),
    )
    .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rival_schema_without_a_lost_seals_tables_never_signs_what_it_expected_there() {
    use super::super::compaction::{bookmark, sign_seal};
    let mut lineage = Lineage::pinned(7);
    lineage.linked = true;
    lineage.coded = true;
    let dir = Scratch::new().await;
    let [a_key, b_key] = [112, 192].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let mut opened = Vec::new();
    for (name, key) in [("a", &a_key), ("b", &b_key)] {
        let mut config = lineage.config(1, key);
        config.credentials = lineage.credentials(3, key);
        opened.push(
            lineage
                .open_with(&dir.path().join(format!("{name}.db")), config, 1, None)
                .await
                .unwrap(),
        );
    }
    let [a, b] = <[Replica; 2]>::try_from(opened).ok().unwrap();
    follow_main(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let mut spins = 0;
    let (to_v3, winner) = loop {
        let tip = a.followed_tip().await;
        let frontier = a.seal_frontier(lineage.domain, false).await.unwrap();
        let to_v3 = continuing_to(&lineage, tip, frontier.clone(), 3);
        let winner = continuing_to(&lineage, tip, frontier, 1);
        if winner.id().unwrap() < to_v3.id().unwrap() {
            break (to_v3, winner);
        }
        session(&a)
            .await
            .run(
                &format!("INSERT INTO items(key,title) VALUES('spin{spins}','spin')"),
                vec![],
            )
            .await
            .unwrap();
        spins += 1;
    };
    let tip_v1 = a.followed_tip().await;
    let tip_v3 = to_v3.successor().unwrap().unwrap();
    let upgrade = [
        TipStatement::Seal(to_v3.clone()),
        bookmark(&lineage, Some(tip_v1), tip_v3),
    ];
    sync_scope(&lineage, &a, &b, &b_key, lineage.scope("items")).await;
    for (replica, key) in [(&a, &a_key), (&b, &b_key)] {
        assert!(
            lineage
                .follow(replica, lineage.config(3, key), 3, &upgrade)
                .await
                .unwrap()
        );
    }
    let transaction = board_and_card(&a, "b1", "c1").await;
    let loser = sign_seal(
        &lineage,
        tip_v3,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let after_loser = loser.successor().unwrap().unwrap();
    let later = sign_seal(&lineage, after_loser, loser.statement.frontier.clone());
    let sealed = [
        TipStatement::Seal(loser),
        bookmark(&lineage, Some(tip_v3), after_loser),
        TipStatement::Seal(later),
    ];
    a.receive_tip_statements(&sealed).await.unwrap();
    b.receive_tip_statements(&sealed).await.unwrap();
    for table in ["boards", "cards"] {
        sync_scope(&lineage, &a, &b, &b_key, lineage.scope(table)).await;
    }
    b.finalize_path(lineage.domain).await.unwrap();
    assert!(own_record(&b, &b_key, transaction).await.is_empty());
    assert_eq!(unsigned_drops(&b, transaction).await, vec![None, None]);
    let tip_v1_winner = winner.successor().unwrap().unwrap();
    let rival = [
        TipStatement::Seal(winner),
        bookmark(&lineage, Some(tip_v1), tip_v1_winner),
    ];
    let mut config = lineage.config(1, &b_key);
    config.credentials = lineage.credentials(3, &b_key);
    assert!(lineage.follow(&b, config, 1, &rival).await.unwrap());
    b.maintain().await.unwrap();
    assert!(
        unsigned_drops(&b, transaction).await.is_empty(),
        "nothing stays owed for tables the rival's schema removes"
    );
    let again = continuing_to(
        &lineage,
        tip_v1_winner,
        b.seal_frontier(lineage.domain, false).await.unwrap(),
        3,
    );
    let tip_v3_again = again.successor().unwrap().unwrap();
    let upgrade_again = [
        TipStatement::Seal(again),
        bookmark(&lineage, Some(tip_v1_winner), tip_v3_again),
    ];
    assert!(
        lineage
            .follow(&b, lineage.config(3, &b_key), 3, &upgrade_again)
            .await
            .unwrap()
    );
    b.maintain().await.unwrap();
    let signed = own_record(&b, &b_key, transaction).await;
    assert!(
        signed.is_empty(),
        "b signs the lost seal's record once the tables return: {:?}",
        decoded(&signed)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_forward_schema_that_removes_tables_owes_nothing_for_them() {
    let mut lineage = Lineage::pinned(7);
    lineage.linked = true;
    lineage.coded = true;
    let dir = Scratch::new().await;
    let [a_key, b_key] = [112, 192].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    follow_main(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let transaction = board_and_card(&a, "b1", "c1").await;
    let to_v4 = lineage.publish(&a, 4).await.unwrap();
    b.receive_tip_statements(&to_v4).await.unwrap();
    for table in ["boards", "cards"] {
        sync_scope(&lineage, &a, &b, &b_key, lineage.scope(table)).await;
    }
    b.finalize_path(lineage.domain).await.unwrap();
    assert!(own_record(&b, &b_key, transaction).await.is_empty());
    assert_eq!(unsigned_drops(&b, transaction).await, vec![None, None]);
    assert!(b.owes_outcomes().await.unwrap());
    let mut config = lineage.config(4, &b_key);
    config.credentials = lineage.credentials(3, &b_key);
    assert!(lineage.follow(&b, config, 4, &to_v4).await.unwrap());
    b.maintain().await.unwrap();
    assert!(
        !b.owes_outcomes().await.unwrap(),
        "b owes records for tables its schema removed: {:?}",
        unsigned_drops(&b, transaction).await
    );
}

async fn hold_unlisted_checkpoint(
    lineage: &Lineage,
    (target, target_key): (&Replica, &PrivateKey),
    (source, source_key): (&Replica, &PrivateKey),
    scope: ResourceScope,
) {
    let (mut client, mut server) = crate::network::link::testing::sessions(
        (
            target,
            target_key.clone(),
            lineage.credentials(3, target_key),
        ),
        (
            source,
            source_key.clone(),
            lineage.credentials(3, source_key),
        ),
    )
    .await
    .unwrap();
    let (result, ()) = tokio::join!(
        async {
            let result = client.rebootstrap(target, scope, 64 * 1024).await;
            client.close().await.unwrap();
            result
        },
        async move { while server.serve_once(source).await.is_ok() {} }
    );
    assert!(
        matches!(&result, Err(error) if crate::network::refuses_candidate(error)),
        "{result:?}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn losing_a_later_compacted_seal_keeps_the_record_an_earlier_seal_stamped() {
    use super::super::compaction::{bookmark, sign_seal};
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let [a_key, b_key, c_key] = [112, 192, 224].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    follow_main(&lineage, &a).await;
    for replica in [&b, &c] {
        crate::tests::exchange_graphs(&a, replica, lineage.domain).await;
        replica
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
    }
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    insert(&a, "p0", "parent").await;
    session(&a)
        .await
        .run("INSERT INTO boards(key,title) VALUES('b0','seed')", vec![])
        .await
        .unwrap();
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
    }
    let transaction = board_and_tag(&a, "b1", "t1", "p0").await;
    tag(&a, "t1b", "p0").await;
    session(&a)
        .await
        .run(
            "INSERT INTO boards(key,title) VALUES('b1b','after')",
            vec![],
        )
        .await
        .unwrap();
    for scope in scopes {
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
    }
    let tip0 = a.followed_tip().await;
    let seal1 = sign_seal(
        &lineage,
        tip0,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip1 = seal1.successor().unwrap().unwrap();
    let advance1 = [
        TipStatement::Seal(seal1.clone()),
        bookmark(&lineage, Some(tip0), tip1),
    ];
    for replica in [&a, &b, &c] {
        replica.receive_tip_statements(&advance1).await.unwrap();
    }
    a.compact(lineage.domain, 0).await.unwrap();
    b.withhold_outcome_signatures(true).await;
    b.set_lists_checkpoints(true).await;
    hold_unlisted_checkpoint(
        &lineage,
        (&b, &b_key),
        (&a, &a_key),
        lineage.scope("boards"),
    )
    .await;
    assert!(
        b.blockers()
            .await
            .unwrap()
            .iter()
            .any(|blocker| matches!(blocker.kind, crate::BlockerKind::UnlistedCheckpoint { .. }))
    );
    for scope in scopes {
        sync_scope(&lineage, &c, &b, &b_key, scope).await;
    }
    assert!(b.owes_outcomes().await.unwrap());
    let report = compact_and_prune(&lineage, &b, &scopes).await;
    assert_eq!(report.compacted, Some(seal1.id().unwrap()), "{report:?}");
    assert_eq!(
        replayed_and_stamped(&b, transaction).await,
        (0, 2),
        "compacting seal1 prunes the transaction and keeps both scopes' records stamped with seal1"
    );
    insert(&a, "p1", "loser").await;
    tag(&a, "t2", "p1").await;
    session(&a)
        .await
        .run("INSERT INTO boards(key,title) VALUES('b2','loser')", vec![])
        .await
        .unwrap();
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
    }
    let loser = sign_seal(
        &lineage,
        tip1,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip_loser = loser.successor().unwrap().unwrap();
    let advance_loser = [
        TipStatement::Seal(loser.clone()),
        bookmark(&lineage, Some(tip1), tip_loser),
    ];
    for replica in [&a, &b] {
        replica
            .receive_tip_statements(&advance_loser)
            .await
            .unwrap();
    }
    insert(&a, "p2", "loser2").await;
    tag(&a, "t3", "p2").await;
    session(&a)
        .await
        .run(
            "INSERT INTO boards(key,title) VALUES('b3','loser2')",
            vec![],
        )
        .await
        .unwrap();
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
    }
    let loser2 = sign_seal(
        &lineage,
        tip_loser,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip_loser2 = loser2.successor().unwrap().unwrap();
    let advance_loser2 = [
        TipStatement::Seal(loser2.clone()),
        bookmark(&lineage, Some(tip_loser), tip_loser2),
    ];
    for replica in [&a, &b] {
        replica
            .receive_tip_statements(&advance_loser2)
            .await
            .unwrap();
    }
    a.compact(lineage.domain, 0).await.unwrap();
    hold_unlisted_checkpoint(
        &lineage,
        (&b, &b_key),
        (&a, &a_key),
        lineage.scope("boards"),
    )
    .await;
    let report = b.compact(lineage.domain, 1).await.unwrap();
    assert_eq!(report.compacted, Some(loser.id().unwrap()), "{report:?}");
    assert!(b.owes_outcomes().await.unwrap());
    let mut spins = 0;
    let winner = loop {
        insert(&c, &format!("spin{spins}"), "spin").await;
        let full = c.seal_frontier(lineage.domain, false).await.unwrap();
        let winner = sign_seal(&lineage, tip1, full);
        if winner.id().unwrap() < loser.id().unwrap() {
            break winner;
        }
        spins += 1;
    };
    let tip_winner = winner.successor().unwrap().unwrap();
    let advance_winner = [
        TipStatement::Seal(winner.clone()),
        bookmark(&lineage, Some(tip1), tip_winner),
    ];
    c.receive_tip_statements(&advance_winner).await.unwrap();
    c.compact(lineage.domain, 0).await.unwrap();
    b.receive_tip_statements(&advance_winner).await.unwrap();
    assert_eq!(b.followed_tip().await, tip_winner);
    b.set_lists_checkpoints(false).await;
    for scope in scopes {
        import_checkpoint(&lineage, &c, &b, &b_key, scope).await;
    }
    b.finish_seal_rebootstrap(lineage.domain).await.unwrap();
    a.receive_tip_statements(&advance_winner).await.unwrap();
    for scope in scopes {
        sync_scope(&lineage, &c, &a, &a_key, scope).await;
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
    }
    b.finalize_path(lineage.domain).await.unwrap();
    b.withhold_outcome_signatures(false).await;
    b.maintain().await.unwrap();
    assert!(
        b.blockers().await.unwrap().is_empty(),
        "{:?}",
        b.blockers().await.unwrap()
    );
    sync_scope(&lineage, &b, &c, &c_key, lineage.scope("boards")).await;
    assert!(
        !own_record(&c, &b_key, transaction).await.is_empty(),
        "b signs the record the surviving seal stamped"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn importing_a_later_checkpoint_keeps_the_record_an_earlier_compacted_seal_stamped() {
    importing_a_later_checkpoint_signs_the_record_an_earlier_seal_stamped(true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn importing_a_later_checkpoint_keeps_the_record_an_earlier_uncompacted_seal_stamped() {
    importing_a_later_checkpoint_signs_the_record_an_earlier_seal_stamped(false).await;
}

async fn importing_a_later_checkpoint_signs_the_record_an_earlier_seal_stamped(compacted: bool) {
    use super::super::compaction::{bookmark, sign_seal};
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let [a_key, b_key, c_key] = [112, 192, 224].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    follow_main(&lineage, &a).await;
    for replica in [&b, &c] {
        crate::tests::exchange_graphs(&a, replica, lineage.domain).await;
        replica
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
    }
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    insert(&a, "p0", "parent").await;
    session(&a)
        .await
        .run("INSERT INTO boards(key,title) VALUES('b0','seed')", vec![])
        .await
        .unwrap();
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
    }
    let transaction = board_and_tag(&a, "b1", "t1", "p0").await;
    for scope in scopes {
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
    }
    let tip0 = a.followed_tip().await;
    let seal1 = sign_seal(
        &lineage,
        tip0,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip1 = seal1.successor().unwrap().unwrap();
    let advance1 = [
        TipStatement::Seal(seal1.clone()),
        bookmark(&lineage, Some(tip0), tip1),
    ];
    for replica in [&a, &c] {
        replica.receive_tip_statements(&advance1).await.unwrap();
    }
    insert(&a, "p1", "later").await;
    tag(&a, "t2", "p1").await;
    session(&a)
        .await
        .run("INSERT INTO boards(key,title) VALUES('b2','later')", vec![])
        .await
        .unwrap();
    for scope in scopes {
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
    }
    let seal2 = sign_seal(
        &lineage,
        tip1,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip2 = seal2.successor().unwrap().unwrap();
    let advance2 = [
        TipStatement::Seal(seal2.clone()),
        bookmark(&lineage, Some(tip1), tip2),
    ];
    for replica in [&a, &c] {
        replica.receive_tip_statements(&advance2).await.unwrap();
    }
    a.compact(lineage.domain, 0).await.unwrap();
    b.receive_tip_statements(&advance1).await.unwrap();
    b.receive_tip_statements(&advance2).await.unwrap();
    b.set_lists_checkpoints(true).await;
    hold_unlisted_checkpoint(
        &lineage,
        (&b, &b_key),
        (&a, &a_key),
        lineage.scope("boards"),
    )
    .await;
    assert!(
        b.blockers()
            .await
            .unwrap()
            .iter()
            .any(|blocker| matches!(blocker.kind, crate::BlockerKind::UnlistedCheckpoint { .. }))
    );
    for scope in scopes {
        sync_scope(&lineage, &c, &b, &b_key, scope).await;
    }
    assert!(b.owes_outcomes().await.unwrap());
    if compacted {
        b.compact(lineage.domain, 1).await.unwrap();
        assert!(b.owes_outcomes().await.unwrap());
    }
    b.set_lists_checkpoints(false).await;
    import_checkpoint(&lineage, &a, &b, &b_key, lineage.scope("boards")).await;
    b.finalize_path(lineage.domain).await.unwrap();
    b.maintain().await.unwrap();
    assert!(b.blockers().await.unwrap().is_empty());
    sync_scope(&lineage, &b, &c, &c_key, lineage.scope("boards")).await;
    assert!(
        !own_record(&c, &b_key, transaction).await.is_empty(),
        "b signs the record the earlier seal stamped"
    );
}

async fn compact_and_prune(
    lineage: &Lineage,
    replica: &Replica,
    scopes: &[ResourceScope],
) -> crate::CompactReport {
    for scope in scopes {
        replica
            .set_retention_policy(
                *scope,
                crate::RetentionPolicy {
                    copies: 0,
                    ..crate::RetentionPolicy::default()
                },
            )
            .await
            .unwrap();
    }
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    for scope in scopes {
        replica.prune(*scope).await.unwrap();
    }
    report
}

async fn replayed_and_stamped(replica: &Replica, transaction: Commitment) -> (i64, i64) {
    let txn = hex(&transaction).to_uppercase();
    let rows = stored(
        replica,
        &format!(
            "SELECT (SELECT count(*) FROM secure_replayed WHERE hex(txn)='{txn}'),(SELECT count(*) FROM secure_outcome_expected WHERE hex(txn)='{txn}' AND seal IS NOT NULL)"
        ),
    )
    .await;
    match rows.as_slice() {
        [row] => match row.as_slice() {
            [SqlValue::Integer(replayed), SqlValue::Integer(stamped)] => (*replayed, *stamped),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

async fn stamps(replica: &Replica, transaction: Commitment) -> Vec<String> {
    stored(
        replica,
        &format!(
            "SELECT coalesce(hex(seal),'') FROM secure_outcome_expected WHERE hex(txn)='{}' ORDER BY scope",
            hex(&transaction).to_uppercase()
        ),
    )
    .await
    .into_iter()
    .map(|row| match row.as_slice() {
        [SqlValue::Text(seal)] => seal.clone(),
        other => panic!("{other:?}"),
    })
    .collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_stale_owed_record_whose_replay_remains_signs_what_replay_yields_now() {
    let ChildTransaction {
        b,
        keys,
        transaction,
        ..
    } = an_unsigned_board_and_tag_of_a_parent("p").await;
    let stale = plant_stale_record(&b, transaction).await;
    b.withhold_outcome_signatures(false).await;
    b.maintain().await.unwrap();
    let signed = decoded(&own_record(&b, &keys[1], transaction).await);
    assert_eq!(
        signed.dropped, None,
        "b signs what its replay yields, never the planted {stale:?}"
    );
    assert!(!b.owes_outcomes().await.unwrap());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_owed_record_without_replay_signs_only_under_a_stamp_on_the_path() {
    let ChildTransaction {
        b,
        keys,
        transaction,
        ..
    } = an_unsigned_board_and_tag_of_a_parent("p").await;
    let unstamped: Commitment = [0x51; 32];
    let stamped_off_path: Commitment = [0x52; 32];
    for (planted, seal) in [
        (unstamped, "NULL".to_owned()),
        (stamped_off_path, format!("x'{}'", hex(&[0x53; 32]))),
    ] {
        execute(
            &b,
            &format!(
                "INSERT INTO secure_outcome_expected SELECT x'{}',scope,author,record,outcome,{seal},0 FROM secure_outcome_expected WHERE hex(txn)='{}'",
                hex(&planted),
                hex(&transaction).to_uppercase()
            ),
        )
        .await;
    }
    b.withhold_outcome_signatures(false).await;
    b.maintain().await.unwrap();
    for planted in [unstamped, stamped_off_path] {
        assert!(stamps(&b, planted).await.is_empty(), "the guard drops it");
    }
    assert_eq!(
        stored(&b, "SELECT count(*) FROM secure_own_outcomes").await,
        vec![vec![SqlValue::Integer(2)]],
        "b signs only the replayed transaction's two records, nothing for the planted rows"
    );
    assert!(!own_record(&b, &keys[1], transaction).await.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_owed_record_stamped_off_the_path_is_dropped_while_its_replay_remains() {
    let ChildTransaction {
        b,
        keys,
        transaction,
        ..
    } = an_unsigned_board_and_tag_of_a_parent("p").await;
    execute(
        &b,
        &format!(
            "UPDATE secure_outcome_expected SET seal=x'{}' WHERE hex(txn)='{}'",
            hex(&[0x53; 32]),
            hex(&transaction).to_uppercase()
        ),
    )
    .await;
    b.withhold_outcome_signatures(false).await;
    b.maintain().await.unwrap();
    assert!(own_record(&b, &keys[1], transaction).await.is_empty());
    assert!(stamps(&b, transaction).await.is_empty());
    assert!(!b.owes_outcomes().await.unwrap());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_stale_record_replayed_again_before_its_seal_signs_only_the_sealed_record() {
    let child = an_unsigned_board_and_tag_of_a_parent("p").await;
    let ChildTransaction {
        lineage,
        a,
        b,
        keys,
        scopes,
        transaction,
        ..
    } = &child;
    let stale = plant_stale_record(b, *transaction).await;
    b.mark_rederive_for_test(lineage.scope("boards"))
        .await
        .unwrap();
    b.maintain().await.unwrap();
    assert_eq!(
        unsigned_drops(b, *transaction).await,
        vec![None, None],
        "replaying the transaction again replaces the stale record"
    );
    for scope in scopes {
        sync_scope(lineage, b, a, &keys[0], *scope).await;
    }
    seal(lineage, a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(a, b, lineage.domain).await;
    for scope in scopes {
        sync_scope(lineage, a, b, &keys[1], *scope).await;
    }
    b.finalize_path(lineage.domain).await.unwrap();
    assert!(
        stamps(b, *transaction)
            .await
            .iter()
            .all(|seal| !seal.is_empty()),
        "finalizing the seal stamps the record"
    );
    import_checkpoint(lineage, a, b, &keys[1], lineage.scope("boards")).await;
    b.withhold_outcome_signatures(false).await;
    b.flush().await.unwrap();
    assert!(b.maintain().await.unwrap());
    let signed = decoded(&own_record(b, &keys[1], *transaction).await);
    assert_eq!(
        signed.dropped, None,
        "b signs the sealed record, never the planted {stale:?}"
    );
}

async fn plant_stale_record(
    replica: &Replica,
    transaction: Commitment,
) -> rocky_core::replay::OutcomeRecord {
    let txn = hex(&transaction).to_uppercase();
    let mut record = decoded(
        &stored(
            replica,
            &format!("SELECT record FROM secure_outcome_expected WHERE hex(txn)='{txn}' LIMIT 1"),
        )
        .await,
    );
    record.dropped = Some(rocky_core::replay::DropReason::Constraint);
    execute(
        replica,
        &format!(
            "UPDATE secure_outcome_expected SET record=x'{}' WHERE hex(txn)='{txn}'",
            hex(&crate::encode(&record).unwrap())
        ),
    )
    .await;
    record
}

async fn execute(replica: &Replica, sql: &str) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner.conn.execute(sql, ()).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_lost_seals_stamped_record_is_never_signed_onto_a_rival_after_a_rebootstrap() {
    use super::super::compaction::{bookmark, list_checkpoints, sign_seal};
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let [a_key, b_key, c_key, d_key, e_key] =
        [112, 192, 224, 240, 248].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    let d = open(&lineage, &dir, "d", &d_key).await;
    let e = open(&lineage, &dir, "e", &e_key).await;
    follow_main(&lineage, &a).await;
    for replica in [&b, &c, &d, &e] {
        crate::tests::exchange_graphs(&a, replica, lineage.domain).await;
        replica
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
    }
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    insert(&a, "p0", "parent").await;
    tag(&a, "t0", "p0").await;
    session(&a)
        .await
        .run("INSERT INTO boards(key,title) VALUES('b0','seed')", vec![])
        .await
        .unwrap();
    for scope in scopes {
        for (target, key) in [(&b, &b_key), (&c, &c_key), (&d, &d_key), (&e, &e_key)] {
            sync_scope(&lineage, &a, target, key, scope).await;
        }
    }
    session(&c)
        .await
        .run(
            "INSERT INTO boards(key,title) VALUES('dup','from c')",
            vec![],
        )
        .await
        .unwrap();
    let transaction = board_and_tag(&a, "dup", "t_dup", "p0").await;
    for scope in scopes {
        sync_scope(&lineage, &a, &d, &d_key, scope).await;
    }
    assert_eq!(
        decoded(&own_record(&d, &d_key, transaction).await).dropped,
        None,
        "without c's dup, txn applies on d"
    );
    for scope in scopes {
        sync_scope(&lineage, &c, &a, &a_key, scope).await;
    }
    for scope in scopes {
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
        sync_scope(&lineage, &a, &e, &e_key, scope).await;
    }
    assert!(
        decoded(&own_record(&a, &a_key, transaction).await)
            .dropped
            .is_some(),
        "with c's dup, txn drops on a"
    );
    let tip0 = a.followed_tip().await;
    let mut spins = 0;
    let (seal1, winner1) = loop {
        for scope in scopes {
            sync_scope(&lineage, &a, &d, &d_key, scope).await;
        }
        let full = a.seal_frontier(lineage.domain, false).await.unwrap();
        let without_c: Vec<_> = full
            .iter()
            .filter(|mark| mark.author != crate::writer::writer(&c_key.public_key()))
            .cloned()
            .collect();
        let s1 = sign_seal(&lineage, tip0, full);
        let w1 = sign_seal(&lineage, tip0, without_c);
        if w1.id().unwrap() < s1.id().unwrap() {
            break (s1, w1);
        }
        insert(&a, &format!("spin1_{spins}"), "spin").await;
        for scope in scopes {
            sync_scope(&lineage, &a, &c, &c_key, scope).await;
            sync_scope(&lineage, &a, &e, &e_key, scope).await;
        }
        spins += 1;
    };
    let f_key = PrivateKey::from_bytes(&[200; 32]);
    let f = open(&lineage, &dir, "f", &f_key).await;
    crate::tests::exchange_graphs(&a, &f, lineage.domain).await;
    f.follow_bookmark(lineage.domain, "main").await.unwrap();
    for scope in scopes {
        sync_scope(&lineage, &a, &f, &f_key, scope).await;
    }
    let tip1 = seal1.successor().unwrap().unwrap();
    let advance1 = [
        TipStatement::Seal(seal1.clone()),
        bookmark(&lineage, Some(tip0), tip1),
    ];
    for replica in [&a, &b, &c, &e, &f] {
        replica.receive_tip_statements(&advance1).await.unwrap();
    }
    insert(&a, "p_l2", "loser2").await;
    tag(&a, "t_l2", "p_l2").await;
    session(&a)
        .await
        .run("INSERT INTO boards(key,title) VALUES('b_l2','l2')", vec![])
        .await
        .unwrap();
    for scope in scopes {
        sync_scope(&lineage, &a, &f, &f_key, scope).await;
    }
    let loser2 = sign_seal(
        &lineage,
        tip1,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip_loser2 = loser2.successor().unwrap().unwrap();
    let advance_loser2 = [
        TipStatement::Seal(loser2.clone()),
        bookmark(&lineage, Some(tip1), tip_loser2),
    ];
    for replica in [&a, &f] {
        replica
            .receive_tip_statements(&advance_loser2)
            .await
            .unwrap();
    }
    insert(&a, "p_l3", "loser3").await;
    tag(&a, "t_l3", "p_l3").await;
    session(&a)
        .await
        .run("INSERT INTO boards(key,title) VALUES('b_l3','l3')", vec![])
        .await
        .unwrap();
    let loser3 = sign_seal(
        &lineage,
        tip_loser2,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip_loser3 = loser3.successor().unwrap().unwrap();
    let advance_loser3 = [
        TipStatement::Seal(loser3.clone()),
        bookmark(&lineage, Some(tip_loser2), tip_loser3),
    ];
    for replica in [&a, &b, &c, &f] {
        replica
            .receive_tip_statements(&advance_loser2)
            .await
            .unwrap();
        replica
            .receive_tip_statements(&advance_loser3)
            .await
            .unwrap();
    }
    a.compact(lineage.domain, 0).await.unwrap();
    b.set_lists_checkpoints(true).await;
    for blocked in [lineage.scope("boards"), lineage.scope("tags")] {
        hold_unlisted_checkpoint(&lineage, (&b, &b_key), (&a, &a_key), blocked).await;
    }
    assert!(
        b.blockers()
            .await
            .unwrap()
            .iter()
            .any(|blocker| matches!(blocker.kind, crate::BlockerKind::UnlistedCheckpoint { .. }))
    );
    for scope in scopes {
        sync_scope(&lineage, &c, &b, &b_key, scope).await;
    }
    b.finalize_path(lineage.domain).await.unwrap();
    assert!(b.owes_outcomes().await.unwrap());
    assert!(own_record(&b, &b_key, transaction).await.is_empty());
    assert!(
        unsigned_drops(&b, transaction)
            .await
            .iter()
            .all(|drop| drop.is_some()),
        "b expects Dropped(Constraint) in seal1"
    );
    let report = compact_and_prune(&lineage, &b, &scopes).await;
    assert_eq!(report.compacted, Some(seal1.id().unwrap()), "{report:?}");
    assert_eq!(replayed_and_stamped(&b, transaction).await.1, 2);
    for scope in scopes {
        sync_scope(&lineage, &f, &b, &b_key, scope).await;
    }
    b.finalize_path(lineage.domain).await.unwrap();
    let report = b.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(loser2.id().unwrap()), "{report:?}");
    assert!(
        own_record(&b, &b_key, transaction).await.is_empty(),
        "b stayed blocked on unlisted loser3 while compacting seal1 and loser2"
    );
    assert!(b.owes_outcomes().await.unwrap());
    let mut spins2 = 0;
    let winner2 = loop {
        insert(&e, &format!("spin2_{spins2}"), "spin").await;
        let full = e.seal_frontier(lineage.domain, false).await.unwrap();
        let w2 = sign_seal(&lineage, tip1, full);
        if w2.id().unwrap() < loser2.id().unwrap() {
            break w2;
        }
        spins2 += 1;
    };
    let tip_winner2 = winner2.successor().unwrap().unwrap();
    let advance_winner2 = [
        TipStatement::Seal(winner2.clone()),
        bookmark(&lineage, Some(tip1), tip_winner2),
    ];
    e.receive_tip_statements(&advance_winner2).await.unwrap();
    e.compact(lineage.domain, 0).await.unwrap();
    let listed_w2 = list_checkpoints(&lineage, &e).await;
    b.receive_tip_statements(&advance_winner2).await.unwrap();
    b.receive_tip_statements(&listed_w2).await.unwrap();
    assert_eq!(b.followed_tip().await, tip_winner2);
    for scope in scopes {
        import_checkpoint(&lineage, &e, &b, &b_key, scope).await;
    }
    insert(&e, "p_w3", "winner3").await;
    tag(&e, "t_w3", "p_w3").await;
    session(&e)
        .await
        .run("INSERT INTO boards(key,title) VALUES('b_w3','w3')", vec![])
        .await
        .unwrap();
    let winner3 = sign_seal(
        &lineage,
        tip_winner2,
        e.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip_winner3 = winner3.successor().unwrap().unwrap();
    let advance_winner3 = [
        TipStatement::Seal(winner3.clone()),
        bookmark(&lineage, Some(tip_winner2), tip_winner3),
    ];
    e.receive_tip_statements(&advance_winner3).await.unwrap();
    e.compact(lineage.domain, 0).await.unwrap();
    b.receive_tip_statements(&advance_winner3).await.unwrap();
    for blocked in [lineage.scope("boards"), lineage.scope("tags")] {
        hold_unlisted_checkpoint(&lineage, (&b, &b_key), (&e, &e_key), blocked).await;
    }
    b.finish_seal_rebootstrap(lineage.domain).await.unwrap();
    assert!(
        b.blockers()
            .await
            .unwrap()
            .iter()
            .any(|blocker| matches!(blocker.kind, crate::BlockerKind::UnlistedCheckpoint { .. })),
        "b stays blocked on unlisted winner3"
    );
    assert_eq!(
        stored(&b, "SELECT count(*) FROM secure_finalized").await,
        vec![vec![SqlValue::Integer(0)]],
        "rebootstrap settle cleared secure_finalized"
    );
    assert!(own_record(&b, &b_key, transaction).await.is_empty());
    let tip_winner1 = winner1.successor().unwrap().unwrap();
    let advance_winner1 = [
        TipStatement::Seal(winner1.clone()),
        bookmark(&lineage, Some(tip0), tip_winner1),
    ];
    d.receive_tip_statements(&advance_winner1).await.unwrap();
    d.compact(lineage.domain, 0).await.unwrap();
    let listed_w1 = list_checkpoints(&lineage, &d).await;
    b.receive_tip_statements(&advance_winner1).await.unwrap();
    assert_eq!(b.followed_tip().await, tip_winner1);
    b.receive_tip_statements(&listed_w1).await.unwrap();
    b.set_lists_checkpoints(false).await;
    for scope in scopes {
        import_checkpoint(&lineage, &d, &b, &b_key, scope).await;
    }
    b.finish_seal_rebootstrap(lineage.domain).await.unwrap();
    b.finalize_path(lineage.domain).await.unwrap();
    b.maintain().await.unwrap();
    let signed = own_record(&b, &b_key, transaction).await;
    assert!(
        signed.is_empty() || decoded(&signed).dropped.is_none(),
        "b signs the applied record or nothing on winner1, never the lost seal's drop: {signed:?}"
    );
    sync_scope(&lineage, &b, &d, &d_key, lineage.scope("boards")).await;
    assert!(
        d.outcome_divergences().await.unwrap().is_empty(),
        "no OutcomeDivergence on d: {:?}",
        d.outcome_divergences().await.unwrap()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_stamped_record_ignores_a_linked_scope_gained_after_its_seal() {
    let mut lineage = linked();
    lineage.coded = true;
    lineage.restricted = true;
    let dir = Scratch::new().await;
    let [a_key, b_key, c_key] = [112, 192, 224].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    follow_main(&lineage, &a).await;
    for replica in [&b, &c] {
        crate::tests::exchange_graphs(&a, replica, lineage.domain).await;
        replica
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
    }
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    let held_first = ["items", "boards"].map(|table| lineage.scope(table));
    partial(&b, &a, &held_first).await;
    insert(&a, "p0", "parent").await;
    tag(&a, "t0", "p0").await;
    run(&a, "INSERT INTO boards(key,title) VALUES('b0','seed')").await;
    for scope in scopes {
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
    }
    for scope in held_first {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
    }
    run(
        &b,
        "INSERT INTO boards(key,title) VALUES('b_local','local')",
    )
    .await;
    run(&c, "INSERT INTO cards(key,board) VALUES('c0','b0')").await;
    insert(&c, "c_item", "from c").await;
    run(
        &c,
        "INSERT INTO boards(key,title) VALUES('c_seed','from c')",
    )
    .await;
    for bump in ["bump1", "bump2", "bump3"] {
        insert(&a, bump, "bump").await;
    }
    let sql = session(&a).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    sql.run("DELETE FROM boards WHERE key='b0'", vec![])
        .await
        .unwrap();
    sql.run(
        "INSERT INTO items(key,title) VALUES('p1','with delete')",
        vec![],
    )
    .await
    .unwrap();
    let handle = sql
        .run("COMMIT", vec![])
        .await
        .unwrap()
        .committed
        .expect("a replicated commit")
        .handle;
    let transaction = a.transaction_of(handle);
    for scope in held_first {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
    }
    assert_eq!(
        decoded(&own_record(&b, &b_key, transaction).await).dropped,
        None,
        "b holds both members and applies the transaction"
    );
    run(&b, "INSERT INTO boards(key,title) VALUES('b0','reused')").await;
    for scope in scopes {
        sync_scope(&lineage, &c, &a, &a_key, scope).await;
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
    }
    let dropped_on_a = decoded(&own_record(&a, &a_key, transaction).await);
    assert_eq!(
        dropped_on_a.dropped,
        Some(rocky_core::replay::DropReason::Constraint),
        "c's card restricts the delete on a"
    );
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.set_lists_checkpoints(true).await;
    for blocked in held_first {
        hold_unlisted_checkpoint(&lineage, (&b, &b_key), (&a, &a_key), blocked).await;
    }
    for scope in held_first {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
    }
    let (a_node, a_credentials) = full_node(&a).await;
    for scope in held_first {
        b.acknowledge_frontier(a_node, &a_credentials, &a.frontier(scope).await.unwrap())
            .await
            .unwrap();
    }
    b.finalize_path(lineage.domain).await.unwrap();
    assert!(b.owes_outcomes().await.unwrap());
    let stamped = unsigned_drops(&b, transaction).await;
    assert!(
        stamps(&b, transaction)
            .await
            .iter()
            .all(|seal| !seal.is_empty()),
        "the first seal stamps the record b owes while the unlisted checkpoint blocks it"
    );
    b.subscribe(lineage.scope("tags")).await.unwrap();
    b.subscribe(lineage.scope("cards")).await.unwrap();
    insert(&a, "after_seal1", "later").await;
    seal(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
        b.acknowledge_frontier(a_node, &a_credentials, &a.frontier(scope).await.unwrap())
            .await
            .unwrap();
    }
    b.finalize_path(lineage.domain).await.unwrap();
    b.set_lists_checkpoints(false).await;
    b.maintain().await.unwrap();
    let signed = decoded(&own_record(&b, &b_key, transaction).await);
    assert_eq!(
        (signed.dropped, signed.linked),
        (stamped[0], None),
        "b signs the record its seal stamped, not one recomputed over the linked scopes it gained"
    );
    sync_scope(&lineage, &b, &a, &a_key, lineage.scope("boards")).await;
    assert_eq!(a.outcome_divergences().await.unwrap(), Vec::new());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_stamped_record_is_signed_as_sealed_whatever_its_replay_says_later() {
    let child = an_unsigned_board_and_tag_of_a_parent("p").await;
    let ChildTransaction {
        lineage,
        a,
        b,
        keys,
        scopes,
        transaction,
        ..
    } = &child;
    for scope in scopes {
        sync_scope(lineage, b, a, &keys[0], *scope).await;
    }
    seal(lineage, a).await;
    crate::tests::exchange_graphs(a, b, lineage.domain).await;
    for scope in scopes {
        sync_scope(lineage, a, b, &keys[1], *scope).await;
    }
    b.finalize_path(lineage.domain).await.unwrap();
    assert!(
        stamps(b, *transaction)
            .await
            .iter()
            .all(|seal| !seal.is_empty())
    );
    execute(
        b,
        &format!(
            "UPDATE secure_replayed SET dropped='constraint' WHERE hex(txn)='{}'",
            hex(transaction).to_uppercase()
        ),
    )
    .await;
    b.withhold_outcome_signatures(false).await;
    b.flush().await.unwrap();
    assert!(b.maintain().await.unwrap());
    assert_eq!(
        decoded(&own_record(b, &keys[1], *transaction).await).dropped,
        None,
        "b signs the stamped record, not what its sealed replay says now"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_era_one_record_is_stamped_whatever_order_its_scopes_were_created_in() {
    use super::super::compaction::{bookmark, sign_seal};
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let [a_key, b_key, c_key] = [112, 192, 224].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    follow_main(&lineage, &a).await;
    for replica in [&b, &c] {
        crate::tests::exchange_graphs(&a, replica, lineage.domain).await;
        replica
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
    }
    let members_first = ["boards", "tags", "items", "cards"].map(|table| lineage.scope(table));
    insert(&a, "p0", "parent").await;
    tag(&a, "t0", "p0").await;
    run(&a, "INSERT INTO boards(key,title) VALUES('b0','seed')").await;
    run(&a, "INSERT INTO cards(key,board) VALUES('c0','b0')").await;
    for scope in members_first {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
    }
    let seal1 = seal(&lineage, &a).await;
    let tip1 = seal1.successor().unwrap().unwrap();
    for replica in [&b, &c] {
        crate::tests::exchange_graphs(&a, replica, lineage.domain).await;
        replica.finalize_path(lineage.domain).await.unwrap();
    }
    let transaction = board_and_tag(&a, "b1", "t1", "p0").await;
    for scope in members_first {
        sync_scope(&lineage, &a, &c, &c_key, scope).await;
    }
    let seal2 = sign_seal(
        &lineage,
        tip1,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip2 = seal2.successor().unwrap().unwrap();
    let advance2 = [
        TipStatement::Seal(seal2.clone()),
        bookmark(&lineage, Some(tip1), tip2),
    ];
    for replica in [&a, &c] {
        replica.receive_tip_statements(&advance2).await.unwrap();
    }
    a.compact(lineage.domain, 0).await.unwrap();
    b.receive_tip_statements(&advance2).await.unwrap();
    b.set_lists_checkpoints(true).await;
    for blocked in [lineage.scope("boards"), lineage.scope("tags")] {
        hold_unlisted_checkpoint(&lineage, (&b, &b_key), (&a, &a_key), blocked).await;
    }
    for scope in members_first {
        sync_scope(&lineage, &c, &b, &b_key, scope).await;
    }
    b.finalize_path(lineage.domain).await.unwrap();
    assert!(own_record(&b, &b_key, transaction).await.is_empty());
    let stamped = stamps(&b, transaction).await;
    assert!(
        stamped.len() == 2 && stamped.iter().all(|seal| !seal.is_empty()),
        "finalizing seal2 stamps the era-1 record although its member scopes were created before its linked scopes: {stamped:?}"
    );
    insert(&a, "p2", "later").await;
    tag(&a, "t2", "p2").await;
    run(&a, "INSERT INTO boards(key,title) VALUES('b2','later')").await;
    let seal3 = sign_seal(
        &lineage,
        tip2,
        a.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip3 = seal3.successor().unwrap().unwrap();
    let advance3 = [
        TipStatement::Seal(seal3.clone()),
        bookmark(&lineage, Some(tip2), tip3),
    ];
    a.receive_tip_statements(&advance3).await.unwrap();
    a.compact(lineage.domain, 0).await.unwrap();
    b.receive_tip_statements(&advance3).await.unwrap();
    b.set_lists_checkpoints(false).await;
    import_checkpoint(&lineage, &a, &b, &b_key, lineage.scope("boards")).await;
    b.finalize_path(lineage.domain).await.unwrap();
    b.flush().await.unwrap();
    b.maintain().await.unwrap();
    assert_eq!(
        stamps(&b, transaction).await,
        stamped,
        "the boards import keeps the stamped era-1 record"
    );
}

async fn run(replica: &Replica, sql: &str) {
    session(replica).await.run(sql, vec![]).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn settled_records_leave_the_owed_scan() {
    let mut lineage = linked();
    lineage.coded = true;
    let dir = Scratch::new().await;
    let [a_key, b_key] = [112, 192].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    follow_main(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let scopes = ["items", "tags", "boards", "cards"].map(|table| lineage.scope(table));
    insert(&a, "p0", "parent").await;
    sync_scope(&lineage, &a, &b, &b_key, lineage.scope("items")).await;
    for index in 0..10 {
        board_and_tag(&a, &format!("b{index}"), &format!("t{index}"), "p0").await;
    }
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
    }
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.finalize_path(lineage.domain).await.unwrap();
    b.compact(lineage.domain, 0).await.unwrap();
    for replica in [&a, &b] {
        replica.flush().await.unwrap();
        assert!(replica.maintain().await.unwrap());
        assert!(!replica.owes_outcomes().await.unwrap());
        assert_eq!(
            stored(
                replica,
                "SELECT count(*) FROM secure_outcome_expected WHERE settled=0"
            )
            .await,
            vec![vec![SqlValue::Integer(0)]],
            "every carried record is settled out of the owed scan"
        );
    }
    let plan = a.unsigned_outcomes_plan_for_test().await;
    assert!(
        plan.iter()
            .any(|step| step.contains("secure_outcome_expected_unsettled")),
        "the owed scan reads only unsettled records: {plan:?}"
    );
}
