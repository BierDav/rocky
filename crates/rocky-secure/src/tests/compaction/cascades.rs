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
    assert_eq!(
        stored(
            &b,
            "SELECT count(*) FROM secure_operations WHERE status='pending'"
        )
        .await,
        vec![vec![SqlValue::Integer(1)]]
    );
    let [key] = [keys[1].clone()];
    (a, b, key, late, expected)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn children_return_though_a_waiting_frame_never_becomes_ready() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, b, key, late, expected) = import_while_a_frame_waits(&lineage, &dir).await;
    let whole = async || {
        assert!(!marked_for_rederive(&b).await);
        assert_eq!(tags(&b).await, expected);
        assert_eq!(
            b.transaction_outcome(late).await.unwrap(),
            Some(rocky_core::replay::TransactionOutcome::Applied { sealed: false })
        );
        b.audit(lineage.scope("tags")).await.unwrap();
    };
    whole().await;
    b.mark_rederive_for_test(lineage.scope("items"))
        .await
        .unwrap();
    b.settle().await.unwrap();
    whole().await;
    sync_scope(&lineage, &a, &b, &key, lineage.scope("items")).await;
    b.settle().await.unwrap();
    whole().await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_audit_tells_rows_waiting_to_be_derived_again_from_a_divergence() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (_a, b, _, _, expected) = import_while_a_frame_waits(&lineage, &dir).await;
    let tag_scope = lineage.scope("tags");
    let lose = async |sql: &str| {
        let inner = b.inner.lock(crate::replica::Class::Background).await;
        inner.conn.execute(sql, ()).await.unwrap();
    };
    lose("DELETE FROM tags WHERE key='old'").await;
    let diverged = b.audit(tag_scope).await;
    assert!(
        matches!(&diverged, Err(error) if !matches!(error, Error::Blocked(_))),
        "{diverged:?}"
    );
    b.mark_rederive_for_test(tag_scope).await.unwrap();
    let waiting = b.audit(tag_scope).await;
    assert!(
        matches!(&waiting, Err(Error::Blocked(blockers)) if blockers.iter().all(|blocker| matches!(
            blocker.kind,
            rocky_core::BlockerKind::Rederiving { .. }
        ))),
        "{waiting:?}"
    );
    b.settle().await.unwrap();
    assert_eq!(tags(&b).await, expected);
    b.audit(tag_scope).await.unwrap();
    b.mark_rederive_for_test(tag_scope).await.unwrap();
    lose("UPDATE secure_scope_state SET rows=rows+1").await;
    let diverged = b.audit(tag_scope).await;
    assert!(
        matches!(&diverged, Err(error) if !matches!(error, Error::Blocked(_))),
        "a waiting table excuses only its own rows: {diverged:?}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn no_seal_finalizes_while_rows_wait_to_be_derived_again() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let (a, b, key, _, expected) = import_while_a_frame_waits(&lineage, &dir).await;
    b.mark_rederive_for_test(lineage.scope("items"))
        .await
        .unwrap();
    b.forget_why_frames_wait().await;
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
    for table in ["items", "tags"] {
        sync_scope(&lineage, &a, &b, &key, lineage.scope(table)).await;
    }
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
    sync_scope(&lineage, &a, &b, &keys[1], lineage.scope("items")).await;
    b.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(b.transaction_outcome(late).await.unwrap(), sealed_drop());
    b.cover_for_test(tag_scope, &offered.statement.outcomes)
        .await
        .expect("a base stating B's own outcomes imports");
    assert!(
        b.cover_for_test(tag_scope, &SealedOutcomes::default())
            .await
            .is_err(),
        "a base that applies a tag B dropped contradicts B's seal"
    );
    assert_eq!(late, listed.transaction);
    let _ = kept;
}

mod recovery;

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
                "INSERT INTO secure_kept_outcomes VALUES(?,?,1,?,?,0,NULL,1,NULL,0,NULL)",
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum MissingParent {
    HeldWithoutItsRow,
    NotReadyYet,
}

async fn missing_parent_costs_a_bounded_number_of_replays(missing: MissingParent) {
    const WRITES_WHILE_IT_IS_MISSING: usize = 24;
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let replica = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "p", "parent").await;
    tag(&replica, "old", "p").await;
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let writes = session(&replica).await;
    for row in 0..1_200 {
        identity_insert(
            &writes,
            "INSERT INTO items(key,title) VALUES(?,'history')",
            vec![text(&format!("c{row}"))],
        )
        .await
        .unwrap();
    }
    let before = tags(&replica).await;
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    let peer = open(&lineage, &dir, "peer", &keys[1]).await;
    crate::tests::exchange_graphs(&replica, &peer, lineage.domain).await;
    peer.follow_bookmark(lineage.domain, "main").await.unwrap();
    let base = [
        "secure_replayed_base_rows VALUES(?,?,?)",
        "secure_replayed_seal_rows VALUES(?,?,?,?,?)",
    ];
    let mut kept = Vec::new();
    for table in base {
        let (name, _) = table.split_once(' ').unwrap();
        kept.push(stored(&replica, &format!("SELECT * FROM {name}")).await);
    }
    let guard = async |sql: &str, values: Vec<SqlValue>| {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute(sql, crate::storage::bindings(values))
            .await
            .unwrap();
    };
    let guarded = SqlValue::Blob(encode(&items).unwrap());
    if missing == MissingParent::NotReadyYet {
        guard(
            "INSERT INTO secure_restoration_guards VALUES(?,?,?)",
            vec![
                guarded.clone(),
                SqlValue::Integer(1),
                SqlValue::Blob(vec![7; 32]),
            ],
        )
        .await;
    }
    clear_the_parent_base_a_child_references(&replica, items).await;
    let scanned = async || {
        replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .alignment_rows
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let start = scanned().await;
    replica.settle().await.unwrap();
    let one_replay = scanned().await - start;
    assert!(one_replay > 1_200, "{one_replay}");
    assert!(marked_for_rederive(&replica).await);
    assert_eq!(replica.clock_wait().await.unwrap(), None);
    let peer_writes = async |write: usize| {
        identity_insert(
            &session(&peer).await,
            "INSERT INTO tags(key,label) VALUES(?,'peer')",
            vec![text(&format!("w{write}"))],
        )
        .await
        .unwrap();
        sync_scope(&lineage, &peer, &replica, &keys[0], tag_scope).await;
        replica.settle().await.unwrap();
        replica.finalize_arrived(lineage.domain).await.unwrap();
    };
    let brings_the_certificate_of_a_new_device = 0;
    peer_writes(brings_the_certificate_of_a_new_device).await;
    let mut start = scanned().await;
    for _ in 0..8 {
        replica.settle().await.unwrap();
        replica.finalize_arrived(lineage.domain).await.unwrap();
    }
    assert_eq!(scanned().await, start, "nothing changed since the last try");
    if missing == MissingParent::HeldWithoutItsRow {
        let settle_after_an_unrelated_change = async || {
            replica
                .inner
                .lock(crate::replica::Class::Background)
                .await
                .invalidate_context();
            replica.settle().await.unwrap();
            scanned().await
        };
        let examined_the_first_new_write = settle_after_an_unrelated_change().await;
        assert!(examined_the_first_new_write - start < 3 * one_replay);
        start = examined_the_first_new_write;
        assert_eq!(
            settle_after_an_unrelated_change().await,
            start,
            "a try that reads no rows keeps the known cost"
        );
    }
    for write in 1..WRITES_WHILE_IT_IS_MISSING {
        peer_writes(write).await;
    }
    assert!(marked_for_rederive(&replica).await);
    assert_eq!(
        scanned().await,
        start,
        "{missing:?}: {WRITES_WHILE_IT_IS_MISSING} writes do not pay for {one_replay} rows"
    );
    for (table, rows) in base.iter().zip(kept) {
        for row in rows {
            guard(&format!("INSERT OR IGNORE INTO {table}"), row).await;
        }
    }
    match missing {
        MissingParent::NotReadyYet => {
            guard(
                "DELETE FROM secure_restoration_guards WHERE scope=?",
                vec![guarded],
            )
            .await;
            replica.settle().await.unwrap();
        }
        MissingParent::HeldWithoutItsRow => {
            let mut passes = 0;
            while replica.clock_wait().await.unwrap().is_some() {
                replica.recover_locally().await.unwrap();
                passes += 1;
                assert!(passes <= 8, "a quiet device pays for the repeat by itself");
            }
            assert!(
                passes > 1,
                "one pass alone does not pay for {one_replay} rows"
            );
        }
    }
    assert!(!marked_for_rederive(&replica).await, "{missing:?}");
    let mut expected = before;
    let mut arrived: Vec<_> = (0..WRITES_WHILE_IT_IS_MISSING)
        .map(|write| vec![text(&format!("w{write}")), SqlValue::Null, SqlValue::Null])
        .collect();
    arrived.sort_by_key(|row| format!("{row:?}"));
    expected.extend(arrived);
    assert_eq!(tags(&replica).await, expected);
    replica.audit(tag_scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_missing_parent_row_costs_no_replay_per_write() {
    missing_parent_costs_a_bounded_number_of_replays(MissingParent::HeldWithoutItsRow).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_parent_not_ready_yet_costs_no_replay_per_write_and_returns_rows_once_ready() {
    missing_parent_costs_a_bounded_number_of_replays(MissingParent::NotReadyYet).await;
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
    assert_eq!(
        replica.followed_bookmark().await,
        Some((lineage.domain, "main".into()))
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
    meets_a_third_device(&lineage, &b, &a, &[items]).await;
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
async fn linked_tables_compact_together_after_another_admin_listed_the_same_seal() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let listing = open(&lineage, &dir, "listing", &keys[0]).await;
    let away = open(&lineage, &dir, "away", &keys[1]).await;
    follow_main(&lineage, &listing).await;
    let scopes = ["items", "tags"].map(|table| lineage.scope(table));
    let mut expected = Vec::new();
    for round in ["a", "b"] {
        insert(&listing, round, "title").await;
        tag(&listing, round, round).await;
        expected.push((round, round));
        for scope in scopes {
            sync_scope(&lineage, &listing, &away, &keys[1], scope).await;
        }
        let sealed = seal(&lineage, &listing).await.id().unwrap();
        listing.compact(lineage.domain, 0).await.unwrap();
        list_checkpoints(&lineage, &listing).await;
        crate::tests::exchange_graphs(&listing, &away, lineage.domain).await;

        away.compact(lineage.domain, 0).await.unwrap();
        assert_eq!(away.blockers().await.unwrap(), [], "round {round}");
        for scope in scopes {
            assert_eq!(away.scope_base_seal(scope).await, Some(sealed));
            away.audit(scope).await.unwrap();
        }
        assert_eq!(tags(&away).await, tagged(&expected));
    }
    insert(&away, "offline", "title").await;
    tag(&away, "offline", "offline").await;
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
        left_out: vec![],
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
                "INSERT INTO secure_kept_outcomes VALUES(?,?,?,?,?,?,NULL,0,NULL,0,NULL)",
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
    insert(&replica, "p", "parent").await;
    let local_txn = tag(&replica, "first", "p").await;
    tag(&replica, "second", "p").await;
    replica
        .set_retention_policy(
            lineage.scope("tags"),
            crate::RetentionPolicy {
                copies: 0,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        scalar(
            &replica,
            &format!(
                "SELECT COUNT(*) FROM secure_kept_outcomes WHERE txn=X'{}'",
                hex(&local_txn)
            )
        )
        .await,
        1
    );
    let peer_author = peer_key.public_key().as_bytes().to_vec();
    let cap = crate::replica::replay::KEPT_OUTCOMES;
    {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        let own = inner.config.node.public_key().as_bytes().to_vec();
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
                    "INSERT INTO secure_kept_outcomes VALUES(?,?,1,?,?,?,NULL,1,NULL,0,NULL)",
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

async fn a_link_to_a_deleted_row_drops_on_a_device_that_misses_newer_writes(
    seals_before_the_link: bool,
) {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys: [PrivateKey; 3] = std::array::from_fn(|_| PrivateKey::new());
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let late = open(&lineage, &dir, "late", &keys[2]).await;
    follow_main(&lineage, &a).await;
    for joining in [&b, &late] {
        crate::tests::exchange_graphs(&a, joining, lineage.domain).await;
    }
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    insert(&a, "deleted", "parent").await;
    sync_scope(&lineage, &a, &b, &keys[1], items).await;
    if seals_before_the_link {
        seal(&lineage, &a).await;
    } else {
        insert(&late, "moves behind the seal", "item").await;
    }
    delete(&a, "deleted").await;
    churn(&b, 3, "written after the deletion").await;
    let link = tag(&b, "t", "deleted").await;
    if seals_before_the_link {
        seal(&lineage, &a).await;
        crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    }
    for table in [items, tag_scope, items, tag_scope] {
        sync_scope(&lineage, &a, &b, &keys[1], table).await;
        sync_scope(&lineage, &b, &a, &keys[0], table).await;
    }
    let covers_the_link = seal(&lineage, &a).await;
    a.finalize_path(lineage.domain).await.unwrap();
    let sealed = a.transaction_outcome(link).await.unwrap();
    assert_eq!(
        sealed,
        Some(TransactionOutcome::Dropped {
            reason: rocky_core::replay::DropReason::Constraint,
            sealed: true
        })
    );
    insert(&a, "behind the newer seal", "item").await;
    seal(&lineage, &a).await;
    for behind in [&b, &late] {
        crate::tests::exchange_graphs(&a, behind, lineage.domain).await;
    }
    let the_last_table_completes_every_seal = [tag_scope, items];
    for table in the_last_table_completes_every_seal {
        sync_scope(&lineage, &b, &late, &keys[2], table).await;
    }
    late.finalize_path(lineage.domain).await.unwrap();
    let status = late.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.finalized, covers_the_link.id().ok(), "{status:?}");
    assert_eq!(late.transaction_outcome(link).await.unwrap(), sealed);
    assert_eq!(tags(&late).await, tags(&a).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_link_to_a_deleted_row_drops_at_the_seal_that_covers_both() {
    a_link_to_a_deleted_row_drops_on_a_device_that_misses_newer_writes(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_link_to_a_row_deleted_before_an_earlier_seal_drops_when_both_seals_finalize_at_once() {
    a_link_to_a_deleted_row_drops_on_a_device_that_misses_newer_writes(true).await;
}

struct WithoutTheKeyOfItems {
    lineage: Lineage,
    dir: Scratch,
    keys: [PrivateKey; 3],
    a: Replica,
    keyless: Replica,
}

impl WithoutTheKeyOfItems {
    async fn holding_an_item() -> Self {
        let lineage = linked();
        let dir = Scratch::new().await;
        let keys: [PrivateKey; 3] = std::array::from_fn(|_| PrivateKey::new());
        let a = open(&lineage, &dir, "a", &keys[0]).await;
        let keyless = open(&lineage, &dir, "keyless", &keys[1]).await;
        follow_main(&lineage, &a).await;
        crate::tests::exchange_graphs(&a, &keyless, lineage.domain).await;
        keyless.forget_key(lineage.scope("items")).await;
        insert(&a, "item", "item").await;
        Self {
            lineage,
            dir,
            keys,
            a,
            keyless,
        }
    }
    async fn holding_a_tag_of_an_item() -> Self {
        let held = Self::holding_an_item().await;
        tag(&held.a, "tag", "item").await;
        held
    }
    async fn send_to_the_keyless(&self, source: &Replica) {
        let (target, key) = (&self.keyless, &self.keys[1]);
        for table in ["items", "tags", "items", "tags"] {
            let scope = self.lineage.scope(table);
            sync_scope(&self.lineage, source, target, key, scope).await;
        }
        let credentials = self.lineage.credentials(3, key);
        for request in target.wanted_placements().await.unwrap() {
            let page = source.placement_page(key.public_key(), &credentials, request);
            let page = page.await.unwrap();
            target.receive_placements(request, page).await.unwrap();
        }
        target.finalize_path(self.lineage.domain).await.unwrap();
    }
    async fn seal(&self) -> Option<Commitment> {
        let sealed = seal(&self.lineage, &self.a).await.id().ok();
        self.a.finalize_path(self.lineage.domain).await.unwrap();
        self.send_to_the_keyless(&self.a).await;
        sealed
    }
    async fn finalized(&self) -> Option<Commitment> {
        let status = self.keyless.compaction_status(self.lineage.domain).await;
        status.unwrap().finalized
    }
    async fn finalizes_every_tag_once_the_key_arrives(&self, last: Option<Commitment>) {
        assert_eq!(self.finalized().await, None);
        let items = self.lineage.scope("items");
        let config = self.lineage.config(3, &self.keys[1]);
        for key in config.keys.into_iter().filter(|key| key.scope == items) {
            self.keyless.install_key(key).await.unwrap();
        }
        self.keyless.settle().await.unwrap();
        self.send_to_the_keyless(&self.a).await;
        assert_eq!(self.keyless.blockers().await.unwrap(), []);
        assert_eq!(self.finalized().await, last);
        assert_eq!(labelled(&self.keyless).await, labelled(&self.a).await);
        self.keyless
            .audit(self.lineage.scope("tags"))
            .await
            .unwrap();
    }
}

async fn tag_without_a_link(replica: &Replica, key: &str) {
    let rows = "INSERT INTO tags(key,label) VALUES(?,'l')";
    identity_insert(&session(replica).await, rows, vec![text(key)])
        .await
        .unwrap();
}

async fn labelled(replica: &Replica) -> Vec<Vec<SqlValue>> {
    select(replica, "SELECT key,label,item FROM tags ORDER BY key").await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_waits_for_the_key_of_a_table_that_a_row_references() {
    let held = WithoutTheKeyOfItems::holding_a_tag_of_an_item().await;
    let sealed = held.seal().await;
    read_blocked_by_rederiving(&held.keyless, "tags").await;
    held.finalizes_every_tag_once_the_key_arrives(sealed).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn every_seal_that_waited_for_a_key_finalizes_once_it_arrives() {
    let held = WithoutTheKeyOfItems::holding_a_tag_of_an_item().await;
    held.seal().await;
    super::super::generations::write(&held.a, "UPDATE tags SET label='edited'").await;
    held.seal().await;
    tag(&held.a, "later", "item").await;
    let last = held.seal().await;
    read_blocked_by_rederiving(&held.keyless, "tags").await;
    held.finalizes_every_tag_once_the_key_arrives(last).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_device_without_the_key_of_a_referenced_table_serves_no_checkpoint() {
    let held = WithoutTheKeyOfItems::holding_a_tag_of_an_item().await;
    held.seal().await;
    let (lineage, domain) = (&held.lineage, held.lineage.domain);
    let report = held.keyless.compact(domain, 0).await.unwrap();
    assert_eq!(report.compacted, None);
    let key = &held.keys[2];
    let (peer, credentials) = (key.public_key(), lineage.credentials(3, key));
    let joins = open(lineage, &held.dir, "joins", key).await;
    crate::tests::exchange_graphs(&held.a, &joins, domain).await;
    held.keyless
        .admit_peer(peer, &credentials, joins.followed_tip().await)
        .await
        .unwrap();
    let tags = lineage.scope("tags");
    let offered = held.keyless.checkpoint_offer(peer, &credentials, tags);
    assert!(offered.await.unwrap().is_none());
    held.a.compact(domain, 0).await.unwrap();
    list_checkpoints(lineage, &held.a).await;
    crate::tests::exchange_graphs(&held.a, &joins, domain).await;
    for table in ["tags", "items"] {
        import_checkpoint(lineage, &held.a, &joins, key, lineage.scope(table)).await;
    }
    joins.settle().await.unwrap();
    assert_eq!(labelled(&joins).await, labelled(&held.a).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_device_without_a_key_finalizes_while_no_row_references_that_table() {
    let held = WithoutTheKeyOfItems::holding_an_item().await;
    tag_without_a_link(&held.a, "unlinked").await;
    let sealed = held.seal().await;
    assert_eq!(held.finalized().await, sealed);
    assert_eq!(labelled(&held.keyless).await, labelled(&held.a).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_waits_for_a_key_when_only_its_order_lets_the_referencing_row_win() {
    let held = WithoutTheKeyOfItems::holding_an_item().await;
    let other = open(&held.lineage, &held.dir, "other", &held.keys[2]).await;
    crate::tests::exchange_graphs(&held.a, &other, held.lineage.domain).await;
    tag_without_a_link(&other, "same").await;
    tag(&held.a, "same", "item").await;
    held.send_to_the_keyless(&other).await;
    held.send_to_the_keyless(&held.a).await;
    let shown = select(&held.keyless, "SELECT item FROM tags").await;
    assert_eq!(shown, [[SqlValue::Null]]);
    let sealed = held.seal().await;
    held.finalizes_every_tag_once_the_key_arrives(sealed).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_repaired_link_replayed_while_its_table_is_incomplete_is_judged_again() {
    link_while_a_later_parent_is_missing(true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unrepaired_link_is_reconsidered_before_the_parent_table_catches_up() {
    link_while_a_later_parent_is_missing(false).await;
}

async fn link_while_a_later_parent_is_missing(repaired: bool) {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys: [PrivateKey; 3] = std::array::from_fn(|_| PrivateKey::new());
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let late = open(&lineage, &dir, "late", &keys[2]).await;
    follow_main(&lineage, &a).await;
    for joining in [&b, &late] {
        crate::tests::exchange_graphs(&a, joining, lineage.domain).await;
    }
    let both = [lineage.scope("items"), lineage.scope("tags")];
    for key in ["kept", "deleted"] {
        insert(&a, key, "item").await;
    }
    sync_scope(&lineage, &a, &b, &keys[1], both[0]).await;
    delete(&a, "deleted").await;
    churn(&b, 3, "written after the deletion").await;
    let link = tag(&b, "t", "deleted").await;
    if repaired {
        let kept = "(SELECT id FROM items WHERE key='kept')";
        let repair = format!("UPDATE tags SET item={kept},also={kept}");
        super::super::generations::write(&b, &repair).await;
    }
    sync_scope(&lineage, &a, &b, &keys[1], both[0]).await;
    for table in both {
        sync_scope(&lineage, &b, &late, &keys[2], table).await;
    }
    let dropped = late.transaction_outcome(link).await.unwrap();
    assert!(matches!(dropped, Some(TransactionOutcome::Dropped { .. })));
    let intermediate = seal(&lineage, &a).await.id().unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    for table in both {
        sync_scope(&lineage, &b, &a, &keys[0], table).await;
    }
    insert(&a, "missing for a while", "item").await;
    let covers_the_link = seal(&lineage, &a).await.id().ok();
    crate::tests::exchange_graphs(&a, &late, lineage.domain).await;
    late.finalize_path(lineage.domain).await.unwrap();
    let partial = late.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(partial.finalized, Some(intermediate), "{partial:?}");
    for table in both {
        sync_scope(&lineage, &a, &late, &keys[2], table).await;
    }
    for device in [&a, &late] {
        device.finalize_path(lineage.domain).await.unwrap();
        let status = device.compaction_status(lineage.domain).await.unwrap();
        assert_eq!(status.finalized, covers_the_link, "{status:?}");
    }
    assert_eq!(tags(&late).await, tags(&a).await);
    let judged = a.transaction_outcome(link).await.unwrap();
    assert_eq!(late.transaction_outcome(link).await.unwrap(), judged);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_complete_parent_and_an_ordered_open_link_need_no_replay() {
    use std::sync::atomic::Ordering;
    let lineage = linked();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "healthy", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "parent", "visible").await;
    let tip = replica.followed_tip().await;
    let frontier = replica.seal_frontier(lineage.domain, false).await.unwrap();
    let link = tag(&replica, "child", "parent").await;
    let work = async || {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        (
            inner.reference_seal_replays,
            inner.replayed_transactions.load(Ordering::Relaxed),
        )
    };
    let before = work().await;
    let first = publish_seal(&lineage, &replica, sign_seal(&lineage, tip, frontier)).await;
    replica.finalize_path(lineage.domain).await.unwrap();
    let after = work().await;
    assert!(
        replica
            .finalized_through(lineage.domain, first.id().unwrap())
            .await
            .unwrap()
    );
    assert!(after.0 > before.0);
    assert_eq!(after.1, before.1);
    assert_eq!(
        replica.transaction_outcome(link).await.unwrap(),
        Some(TransactionOutcome::Applied { sealed: false })
    );
    assert_eq!(tags(&replica).await, tagged(&[("child", "parent")]));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_repaired_link_to_a_table_without_a_grant_holds_no_seal_up() {
    let lineage = linked();
    let dir = Scratch::new().await;
    let keys: [PrivateKey; 3] = std::array::from_fn(|_| PrivateKey::new());
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let path = dir.path().join("reads-only-tags.db");
    let reads_only_tags = lineage.open_scoped(&path, &keys[2], false, &["tags"]);
    let reads_only_tags = reads_only_tags.await.unwrap();
    follow_main(&lineage, &a).await;
    for joining in [&b, &reads_only_tags] {
        crate::tests::exchange_graphs(&a, joining, lineage.domain).await;
    }
    let both = [lineage.scope("items"), lineage.scope("tags")];
    insert(&a, "deleted", "item").await;
    sync_scope(&lineage, &a, &b, &keys[1], both[0]).await;
    delete(&a, "deleted").await;
    churn(&b, 3, "written after the deletion").await;
    let link = tag(&b, "t", "deleted").await;
    tag_without_a_link(&b, "unlinked").await;
    super::super::generations::write(&b, "UPDATE tags SET item=NULL,also=NULL").await;
    for table in both {
        sync_scope(&lineage, &b, &a, &keys[0], table).await;
    }
    let sealed = seal(&lineage, &a).await.id().ok();
    a.finalize_path(lineage.domain).await.unwrap();
    crate::tests::exchange_graphs(&a, &reads_only_tags, lineage.domain).await;
    for _ in 0..2 {
        sync_scope(&lineage, &a, &reads_only_tags, &keys[2], both[1]).await;
        let credentials = lineage.credentials_over(&keys[2], &["tags"]);
        for request in reads_only_tags.wanted_placements().await.unwrap() {
            let page = a.placement_page(keys[2].public_key(), &credentials, request);
            let page = page.await.unwrap();
            reads_only_tags
                .receive_placements(request, page)
                .await
                .unwrap();
        }
        reads_only_tags.finalize_path(lineage.domain).await.unwrap();
    }
    let status = reads_only_tags.compaction_status(lineage.domain).await;
    let status = status.unwrap();
    assert_eq!(status.finalized, sealed, "{status:?}");
    assert_eq!(labelled(&reads_only_tags).await, labelled(&a).await);
    let judged = a.transaction_outcome(link).await.unwrap();
    assert!(matches!(judged, Some(TransactionOutcome::Dropped { .. })));
    let told = reads_only_tags.transaction_outcome(link).await.unwrap();
    assert_eq!(told, judged);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn linked_bases_recover_the_older_table_when_its_intervening_writes_cannot_replay() {
    recover_linked_parent(false, false, 0).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn linked_bases_can_recover_the_exact_checkpoint_a_peer_saved_from_this_device() {
    recover_linked_parent(true, false, 0).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_earlier_explicit_pull_survives_alignment_at_a_later_seal() {
    recover_linked_parent(false, true, 0).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn unchanged_alignment_plans_skip_old_seals_and_base_images() {
    let mut work = Vec::new();
    for prefix in [4, 16] {
        work.push(recover_linked_parent(false, false, prefix).await);
    }
    assert_eq!(work, [(0, 0), (0, 0)]);
}

async fn recover_linked_parent(restored: bool, archive: bool, prefix: usize) -> (u64, u64) {
    let mut lineage = Lineage::pinned(172);
    lineage.linked = true;
    let dir = Scratch::new().await;
    let [writer_key, key] = [173, 174].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let writer = open(&lineage, &dir, "writer", &writer_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (items, children) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &writer).await;
    for n in 0..prefix {
        insert(&writer, "old", &n.to_string()).await;
        delete(&writer, "old").await;
        seal(&lineage, &writer).await;
        writer.finalize_path(lineage.domain).await.unwrap();
    }
    if prefix > 0 {
        writer.compact(lineage.domain, 0).await.unwrap();
    }
    insert(&writer, "p", "first").await;
    tag(&writer, "t", "p").await;
    let first = seal(&lineage, &writer).await.id().unwrap();
    writer.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&writer, &device, lineage.domain).await;
    for table in [items, children] {
        import_checkpoint(&lineage, &writer, &device, &key, table).await;
    }
    let q = insert_between(&writer).await;
    sync_scope(&lineage, &writer, &device, &key, items).await;
    assert_eq!(titles(&device).await.len(), 2);
    let archive = if archive {
        let middle = seal(&lineage, &writer).await.id().unwrap();
        writer.compact(lineage.domain, 0).await.unwrap();
        let other_key = PrivateKey::from_bytes(&[182; 32]);
        let other = open(&lineage, &dir, "archive", &other_key).await;
        crate::tests::exchange_graphs(&writer, &other, lineage.domain).await;
        import_checkpoint(&lineage, &writer, &other, &other_key, items).await;
        Some((middle, other, other_key))
    } else {
        None
    };
    insert(&writer, "r", "last").await;
    tag(&writer, "u", "r").await;
    let newer = seal(&lineage, &writer).await.id().unwrap();
    writer.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&writer, &device, lineage.domain).await;
    let (device, source, source_key) = if restored {
        device.close().await;
        for suffix in ["", "-wal"] {
            let path = |name| dir.path().join(format!("{name}.db{suffix}"));
            if rocky_platform::fs::exists(path("device")) {
                rocky_platform::fs::copy(path("device"), path("backup")).unwrap();
            }
        }
        let device = open(&lineage, &dir, "device", &key).await;
        for table in [items, children] {
            sync_scope(&lineage, &writer, &device, &key, table).await;
        }
        assert_eq!(
            device.compact(lineage.domain, 0).await.unwrap().compacted,
            Some(newer)
        );
        let relay_key = PrivateKey::from_bytes(&[181; 32]);
        let relay = open(&lineage, &dir, "relay", &relay_key).await;
        crate::tests::exchange_graphs(&device, &relay, lineage.domain).await;
        import_checkpoint(&lineage, &device, &relay, &relay_key, items).await;
        let saved = relay
            .checkpoint_status(items)
            .await
            .unwrap()
            .checkpoint
            .unwrap();
        assert_eq!(saved.signer(), key.public_key());
        device.close().await;
        let backup = open(&lineage, &dir, "backup", &key).await;
        assert!(backup.begin_rebootstrap(saved).await.is_err());
        (backup, relay, relay_key)
    } else {
        (device, writer.clone(), writer_key.clone())
    };
    import_checkpoint(&lineage, &writer, &device, &key, children).await;
    device.set_lists_checkpoints(restored).await;
    device.recover_locally().await.unwrap();
    assert_eq!(device.scope_base_seal(items).await, Some(first));
    assert_eq!(device.scope_base_seal(children).await, Some(newer));
    assert!(marked_for_rederive(&device).await);
    let needs = device.seal_rebootstraps(lineage.domain).await.unwrap();
    assert_eq!(
        needs.iter().map(|need| need.scope).collect::<Vec<_>>(),
        vec![items],
        "{needs:?}"
    );
    assert_eq!(needs[0].alignment, Some(newer));
    assert!(
        device
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .waiting
            .is_some_and(|why| why.contains("peer checkpoint"))
    );
    let blockers = device.blockers().await.unwrap();
    for scope in [items, children] {
        assert!(blockers.iter().any(|blocker| {
            blocker.scope == crate::scope_label(&scope) && blocker.clears_by == crate::ClearsBy::AnyPeer
                && matches!(&blocker.kind, crate::BlockerKind::Rederiving { reason: Some(reason) } if reason.contains("seal"))
        }), "{blockers:?}");
    }
    device
        .know_a_costly_wait_and_write_for_test(lineage.domain)
        .await
        .unwrap();
    let mut passes = 0;
    while device.clock_wait().await.unwrap().is_some() {
        device.recover_locally().await.unwrap();
        passes += 1;
        assert!(
            passes <= 4,
            "a device that needs a checkpoint waits for a peer, not for the clock"
        );
    }
    assert!(passes > 0);
    let work = async || {
        let inner = device.inner.lock(crate::replica::Class::Background).await;
        (
            inner
                .alignment_visits
                .load(std::sync::atomic::Ordering::Relaxed),
            inner
                .alignment_rows
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    };
    let mut before = work().await;
    if prefix > 0 {
        let other_key = PrivateKey::from_bytes(&[220; 32]);
        let other = open(&lineage, &dir, "no-offer", &other_key).await;
        crate::tests::exchange_graphs(&writer, &other, lineage.domain).await;
        for pass in 0..3 {
            assert_eq!(
                super::passive::planning_session(
                    &lineage,
                    (&device, &key),
                    (&other, &other_key),
                    items,
                    false
                )
                .await,
                0
            );
            assert_eq!(
                device.seal_rebootstraps(lineage.domain).await.unwrap(),
                needs
            );
            if pass == 0 {
                before = work().await;
            }
        }
    }
    let after = work().await;
    let mut device = device;
    if let Some((middle, other, other_key)) = archive {
        crate::tests::exchange_graphs(&writer, &other, lineage.domain).await;
        device.want_seal(lineage.domain, middle).await.unwrap();
        let mut pages = Vec::new();
        for pass in 0..3 {
            if pass == 1 {
                device.close().await;
                device = open(&lineage, &dir, "device", &key).await;
            }
            pages.push(
                super::passive::planning_session(
                    &lineage,
                    (&device, &key),
                    (&other, &other_key),
                    items,
                    true,
                )
                .await,
            );
            assert_eq!(device.scope_base_seal(items).await, Some(first));
        }
        assert_eq!(pages, [1, 0, 0]);
        assert!(
            !device
                .seal_pull_scopes(lineage.domain, middle)
                .await
                .unwrap()
                .contains(&items)
        );
    }
    for pass in 0..2 {
        let (mut client, mut server) = crate::network::link::testing::sessions(
            (&device, key.clone(), lineage.credentials(3, &key)),
            (
                &source,
                source_key.clone(),
                lineage.credentials(3, &source_key),
            ),
        )
        .await
        .unwrap();
        let ((), pages) = tokio::join!(
            async {
                assert!(client.rebootstrap_at_seals(&device).await.unwrap());
                client.close().await.unwrap();
            },
            server.serve_counting_pages(&source)
        );
        assert_eq!(pages, usize::from(pass == 0));
        assert_eq!(device.scope_base_seal(items).await, Some(newer));
        assert!(!marked_for_rederive(&device).await);
        assert!(
            device
                .seal_rebootstraps(lineage.domain)
                .await
                .unwrap()
                .is_empty()
        );
    }
    device.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        device
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .finalized,
        Some(newer)
    );
    assert_eq!(titles(&device).await, titles(&writer).await);
    assert_eq!(tags(&device).await, tags(&writer).await);
    if let Some(answer) = device.transaction_outcome(q).await.unwrap() {
        assert_eq!(Some(answer), writer.transaction_outcome(q).await.unwrap());
    }
    (after.0 - before.0, after.1 - before.1)
}

async fn insert_between(writer: &Replica) -> Commitment {
    let rows = identity_insert(
        &session(writer).await,
        "INSERT INTO items(key,title) VALUES('q','between')",
        vec![],
    )
    .await
    .unwrap();
    transaction(writer, rows).await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn linked_bases_fetch_a_child_checkpoint_after_a_parent_key_is_reused() {
    let mut lineage = Lineage::pinned(175);
    lineage.linked = true;
    lineage.coded = true;
    let dir = Scratch::new().await;
    let [writer_key, key] = [176, 177].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let writer = open(&lineage, &dir, "writer", &writer_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (parent, child) = (lineage.scope("boards"), lineage.scope("cards"));
    follow_main(&lineage, &writer).await;
    board(&writer, "b", "first").await;
    card(&writer, "c", "b").await;
    seal(&lineage, &writer).await;
    writer.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&writer, &device, lineage.domain).await;
    for table in [parent, child] {
        import_checkpoint(&lineage, &writer, &device, &key, table).await;
    }
    card(&writer, "d", "b").await;
    sync_scope(&lineage, &writer, &device, &key, child).await;
    assert_eq!(cards(&device).await.len(), 2);
    session(&writer)
        .await
        .run("DELETE FROM boards WHERE key='b'", vec![])
        .await
        .unwrap();
    board(&writer, "b", "second").await;
    let newer = seal(&lineage, &writer).await.id().unwrap();
    writer.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&writer, &device, lineage.domain).await;
    import_checkpoint(&lineage, &writer, &device, &key, parent).await;
    device.recover_locally().await.unwrap();
    assert!(marked_for_rederive(&device).await);
    let needs = device.seal_rebootstraps(lineage.domain).await.unwrap();
    assert!(needs.iter().any(|need| need.scope == child), "{needs:?}");
    let (mut client, server) = crate::network::link::testing::sessions(
        (&device, key.clone(), lineage.credentials(3, &key)),
        (
            &writer,
            writer_key.clone(),
            lineage.credentials(3, &writer_key),
        ),
    )
    .await
    .unwrap();
    tokio::join!(
        async {
            assert!(client.rebootstrap_at_seals(&device).await.unwrap());
            client.close().await.unwrap();
        },
        super::pruned_peers::serve(server, &writer)
    );
    assert_eq!(device.scope_base_seal(child).await, Some(newer));
    assert!(!marked_for_rederive(&device).await);
    assert!(cards(&device).await.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn linked_bases_with_a_common_replay_start_keep_the_older_table() {
    let mut lineage = Lineage::pinned(178);
    lineage.linked = true;
    let dir = Scratch::new().await;
    let [writer_key, key] = [179, 180].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let writer = open(&lineage, &dir, "writer", &writer_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (items, children) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &writer).await;
    insert(&writer, "p", "first").await;
    tag(&writer, "t", "p").await;
    let first = seal(&lineage, &writer).await.id().unwrap();
    writer.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&writer, &device, lineage.domain).await;
    for table in [items, children] {
        import_checkpoint(&lineage, &writer, &device, &key, table).await;
    }
    insert(&device, "local", "open").await;
    tag(&writer, "u", "p").await;
    let newer = seal(&lineage, &writer).await.id().unwrap();
    writer.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&writer, &device, lineage.domain).await;
    import_checkpoint(&lineage, &writer, &device, &key, children).await;
    device.recover_locally().await.unwrap();
    assert_eq!(device.scope_base_seal(items).await, Some(first));
    assert_eq!(device.scope_base_seal(children).await, Some(newer));
    assert!(!marked_for_rederive(&device).await);
    assert!(
        device
            .seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(titles(&device).await.len(), 2);
    assert_eq!(tags(&device).await, tags(&writer).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn replay_aligns_the_second_pair_even_if_only_the_first_pair_was_marked() {
    let mut lineage = Lineage::pinned(183);
    lineage.linked = true;
    lineage.coded = true;
    let dir = Scratch::new().await;
    let [writer_key, key] = [184, 185].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let writer = open(&lineage, &dir, "writer", &writer_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let [items, children, boards, linked_cards] =
        ["items", "tags", "boards", "cards"].map(|name| lineage.scope(name));
    follow_main(&lineage, &writer).await;
    insert(&writer, "p", "first").await;
    tag(&writer, "t", "p").await;
    board(&writer, "b", "first").await;
    card(&writer, "c", "b").await;
    seal(&lineage, &writer).await;
    writer.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&writer, &device, lineage.domain).await;
    for table in [items, children, boards, linked_cards] {
        import_checkpoint(&lineage, &writer, &device, &key, table).await;
    }
    let q = insert_between(&writer).await;
    sync_scope(&lineage, &writer, &device, &key, items).await;
    tag(&writer, "u", "p").await;
    session(&writer)
        .await
        .run("DELETE FROM boards WHERE key='b'", vec![])
        .await
        .unwrap();
    board(&writer, "b", "second").await;
    let newer = seal(&lineage, &writer).await.id().unwrap();
    writer.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&writer, &device, lineage.domain).await;
    import_checkpoint(&lineage, &writer, &device, &key, children).await;
    assert!(!marked_for_rederive(&device).await);
    for table in [boards, linked_cards] {
        import_checkpoint(&lineage, &writer, &device, &key, table).await;
    }
    device.recover_locally().await.unwrap();
    assert!(marked_for_rederive(&device).await);
    let pages = super::passive::planning_session(
        &lineage,
        (&device, &key),
        (&writer, &writer_key),
        items,
        false,
    )
    .await;
    assert_eq!(pages, 1);
    device.finalize_path(lineage.domain).await.unwrap();
    device.close().await;
    let device = open(&lineage, &dir, "device", &key).await;
    assert!(!marked_for_rederive(&device).await);
    assert_eq!(
        device
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .finalized,
        Some(newer)
    );
    assert_eq!(titles(&device).await, titles(&writer).await);
    assert_eq!(tags(&device).await, tags(&writer).await);
    assert_eq!(cards(&device).await, cards(&writer).await);
    let query = "SELECT key,title FROM boards ORDER BY key";
    assert_eq!(select(&device, query).await, select(&writer, query).await);
    if let Some(answer) = device.transaction_outcome(q).await.unwrap() {
        assert_eq!(Some(answer), writer.transaction_outcome(q).await.unwrap());
    }
}
