use super::super::compaction::{Replica, publish_seal, scalar, seal};
use super::super::generations::text;
use super::*;
use crate::{SchemaConfig, SchemaStage};
use rocky_core::SqlValue;
use rocky_core::replay::{DropReason, TransactionOutcome};

async fn open(lineage: &Lineage, dir: &Scratch, name: &str, key: &PrivateKey) -> Replica {
    let replica = lineage
        .open(&dir.path().join(format!("{name}.db")), key, 2, None)
        .await
        .unwrap();
    follow_main(lineage, &replica).await;
    replica
}

async fn frames_of(
    lineage: &Lineage,
    source: &Replica,
    (target, target_key): (&Replica, &PrivateKey),
) -> Vec<EncryptedFrame> {
    let credentials = lineage.credentials(2, target_key);
    source
        .admit_peer(
            target_key.public_key(),
            &credentials,
            target.followed_tip().await,
        )
        .await
        .unwrap();
    let mut frames = Vec::new();
    for table in ["items", "tags"] {
        let frontier = target.frontier(lineage.scope(table)).await.unwrap();
        let mut after = None;
        loop {
            let page = source
                .range_page(
                    target_key.public_key(),
                    &credentials,
                    &frontier,
                    after,
                    MAX_SECURE_FRAME,
                )
                .await
                .unwrap();
            frames.extend(page.frames);
            after = page.next;
            if after.is_none() {
                break;
            }
        }
    }
    frames
}

async fn frames_by(
    lineage: &Lineage,
    (source, author_key): (&Replica, &PrivateKey),
    target: (&Replica, &PrivateKey),
) -> Vec<EncryptedFrame> {
    frames_of(lineage, source, target)
        .await
        .into_iter()
        .filter(|frame| frame.operation_ref().unwrap().header.public_key == author_key.public_key())
        .collect()
}

fn writer_of(key: &PrivateKey) -> rocky_core::WriterId {
    crate::writer::writer(&key.public_key())
}

async fn receive(
    lineage: &Lineage,
    author: (&Replica, &PrivateKey),
    target: (&Replica, &PrivateKey),
) -> Vec<ReceiveStatus> {
    let frames = frames_by(lineage, author, target).await;
    assert!(!frames.is_empty(), "the author has frames the target lacks");
    target
        .0
        .receive_all(frames)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

async fn close_covering(
    lineage: &Lineage,
    issuer: &Replica,
    waiting: &[&PrivateKey],
) -> SchemaStage {
    let routine = issuer.seal_frontier(lineage.domain, false).await.unwrap();
    let stage = super::staging::candidate(lineage, issuer).await;
    let TipStatement::Seal(close) = &stage.statements[0] else {
        unreachable!("a stage opens with its close")
    };
    for key in waiting {
        assert!(
            routine.iter().all(|mark| mark.author != writer_of(key)),
            "a routine seal ends before a frame that waits to apply"
        );
        assert!(
            close
                .statement
                .frontier
                .iter()
                .any(|mark| mark.author == writer_of(key) && mark.sequence == 0),
            "a close covers the frame so its successor waits for it instead of switching without it"
        );
    }
    issuer.stage_schema(stage.clone()).await.unwrap();
    stage
}

async fn switch_to(lineage: &Lineage, issuer: &Replica, key: &PrivateKey, stage: &SchemaStage) {
    switch_to_tip(lineage, issuer, key, stage.target).await;
}

async fn switch_to_tip(
    lineage: &Lineage,
    issuer: &Replica,
    key: &PrivateKey,
    target: rocky_core::TipId,
) {
    switch_holding_keys(lineage, issuer, key, target, &["items", "tags"]).await;
}

async fn switch_holding_keys(
    lineage: &Lineage,
    issuer: &Replica,
    key: &PrivateKey,
    target: rocky_core::TipId,
    keyed: &[&str],
) {
    issuer
        .install_tip_schema(target, lineage.definition(3), b"verified".to_vec())
        .await
        .unwrap();
    let mut config = lineage.config(3, key);
    config.manifest = lineage.config(2, key).manifest;
    config
        .keys
        .retain(|held| keyed.iter().any(|table| lineage.scope(table) == held.scope));
    assert!(
        issuer
            .switch_schema(
                target,
                lineage.app(3),
                SchemaConfig {
                    security: config,
                    tables: Some(lineage.projection(3)),
                },
            )
            .await
            .unwrap()
    );
    assert_eq!(issuer.followed_tip().await, target);
}

async fn items(replica: &Replica) -> Vec<Vec<SqlValue>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::rows(&inner.conn, "SELECT key,title FROM items ORDER BY key")
        .await
        .unwrap()
}

async fn a_peer_insert(lineage: &Lineage, dir: &Scratch) -> [(Replica, PrivateKey); 3] {
    let (a_key, b_key, c_key) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = open(lineage, dir, "a", &a_key).await;
    let b = open(lineage, dir, "b", &b_key).await;
    let c = open(lineage, dir, "c", &c_key).await;
    insert(&a, "base", "sealed").await;
    insert(&b, "shared", "from b").await;
    receive(lineage, (&b, &b_key), (&c, &c_key)).await;
    [(a, a_key), (b, b_key), (c, c_key)]
}

async fn edit_of_a_peer_insert(lineage: &Lineage, dir: &Scratch) -> [(Replica, PrivateKey); 3] {
    let replicas = a_peer_insert(lineage, dir).await;
    super::super::generations::write(
        &replicas[2].0,
        "UPDATE items SET title='edited' WHERE key='shared'",
    )
    .await;
    replicas
}

async fn edit_and_tag(replica: &Replica) {
    let sql = super::super::generations::session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    sql.run("UPDATE items SET title='edited' WHERE key='shared'", vec![])
        .await
        .unwrap();
    super::super::generations::identity_insert(
        &sql,
        "INSERT INTO tags(key,label) VALUES(?,?)",
        vec![text("tag"), text("beside the edit")],
    )
    .await
    .unwrap();
    sql.run("COMMIT", vec![]).await.unwrap();
}

async fn holds_shared(lineage: &Lineage, replica: &Replica, title: &str, rule: &str) {
    let shared = vec![
        vec![text("base"), text("sealed")],
        vec![text("shared"), text(title)],
    ];
    assert_eq!(items(replica).await, shared, "{rule}");
    replica
        .rebuild_projection(lineage.scope("items"))
        .await
        .unwrap();
    assert_eq!(
        items(replica).await,
        shared,
        "a projection rebuild replays a frame its seal moved after the seal: {rule}"
    );
}

async fn finalizes_without_waiting(lineage: &Lineage, issuer: &Replica) {
    issuer.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        scalar(
            issuer,
            "SELECT count(*) FROM secure_operations WHERE status='pending'"
        )
        .await,
        0
    );
    assert_eq!(
        issuer
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .waiting,
        None
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_frame_waiting_to_apply_at_a_close_lands_in_the_successor_once_it_applies() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, c_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    insert(&a, "base", "sealed").await;
    insert(&c, "late", "waits at the close").await;
    let frames = frames_by(&lineage, (&c, &c_key), (&a, &a_key)).await;
    {
        let mut inner = a.inner.lock(crate::replica::Class::Background).await;
        for frame in &frames {
            inner.poisoned.insert(frame.id().unwrap());
        }
    }
    for status in a.receive_all(frames).await {
        status.unwrap();
    }

    let stage = close_covering(&lineage, &a, &[&c_key]).await;
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .poisoned
        .clear();
    switch_to(&lineage, &a, &a_key, &stage).await;
    a.recover_locally().await.unwrap();
    assert_eq!(
        items(&a).await,
        vec![
            vec![text("base"), text("sealed")],
            vec![text("late"), text("waits at the close")],
        ],
        "the frame applies once its quarantine clears and lands in the successor"
    );
    finalizes_without_waiting(&lineage, &a).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_close_over_a_frame_waiting_on_a_dependency_still_switches_and_finalizes() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [(a, a_key), (b, b_key), (c, c_key)] = edit_of_a_peer_insert(&lineage, &dir).await;
    let dependency = frames_by(&lineage, (&b, &b_key), (&a, &a_key)).await;
    assert!(
        receive(&lineage, (&c, &c_key), (&a, &a_key))
            .await
            .into_iter()
            .all(|status| status == ReceiveStatus::PendingDependencies)
    );

    let stage = close_covering(&lineage, &a, &[&c_key]).await;
    switch_to(&lineage, &a, &a_key, &stage).await;
    for status in a.receive_all(dependency).await {
        status.unwrap();
    }
    a.recover_locally().await.unwrap();
    finalizes_without_waiting(&lineage, &a).await;
    holds_shared(
        &lineage,
        &a,
        "edited",
        "the edit waiting on its insert at the close lands in the successor once both apply",
    )
    .await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_peer_that_applied_the_insert_before_a_close_over_its_edit_keeps_the_edit() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [(a, a_key), (_, b_key), (c, c_key)] = edit_of_a_peer_insert(&lineage, &dir).await;
    assert!(
        receive(&lineage, (&c, &c_key), (&a, &a_key))
            .await
            .into_iter()
            .all(|status| status == ReceiveStatus::PendingDependencies)
    );
    assert!(
        receive(&lineage, (&a, &a_key), (&c, &c_key))
            .await
            .into_iter()
            .all(|status| status == ReceiveStatus::Applied)
    );

    let stage = close_covering(&lineage, &a, &[&c_key]).await;
    c.receive_tip_statements(&stage.statements).await.unwrap();
    switch_to(&lineage, &c, &c_key, &stage).await;
    finalizes_without_waiting(&lineage, &c).await;
    holds_shared(
        &lineage,
        &c,
        "edited",
        "a seal that covers the edit but not its insert finalizes the edit after the insert",
    )
    .await;

    let compacted = c.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(compacted.waiting, None);
    let TipStatement::Seal(close) = &stage.statements[0] else {
        unreachable!("a stage opens with its close")
    };
    assert_eq!(
        compacted.compacted,
        Some(close.id().unwrap()),
        "compaction installs the close's checkpoint and drops its seal bound"
    );
    let later = seal(&lineage, &c).await;
    for key in [&b_key, &c_key] {
        assert!(
            later
                .statement
                .frontier
                .iter()
                .any(|mark| mark.author == writer_of(key)),
            "the later seal covers both the insert and the edit"
        );
    }
    finalizes_without_waiting(&lineage, &c).await;
    holds_shared(
        &lineage,
        &c,
        "edited",
        "a later seal over the insert and the edit keeps their order after compaction drops the close's bound",
    )
    .await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_peer_that_rebuilds_and_finalizes_a_close_before_switching_keeps_the_edit() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [(a, a_key), _, (c, c_key)] = edit_of_a_peer_insert(&lineage, &dir).await;
    assert!(
        receive(&lineage, (&c, &c_key), (&a, &a_key))
            .await
            .into_iter()
            .all(|status| status == ReceiveStatus::PendingDependencies)
    );
    assert!(
        receive(&lineage, (&a, &a_key), (&c, &c_key))
            .await
            .into_iter()
            .all(|status| status == ReceiveStatus::Applied)
    );

    let stage = close_covering(&lineage, &a, &[&c_key]).await;
    c.receive_tip_statements(&stage.statements).await.unwrap();
    c.rebuild_projection(lineage.scope("items")).await.unwrap();
    c.finalize_path(lineage.domain).await.unwrap();
    switch_to(&lineage, &c, &c_key, &stage).await;
    finalizes_without_waiting(&lineage, &c).await;
    holds_shared(
        &lineage,
        &c,
        "edited",
        "a close finalized before the switch still orders the edit after the insert it leaves out",
    )
    .await;
}

async fn crowd_out_older_heads(lineage: &Lineage, replica: &Replica, own: &PrivateKey) {
    for index in 0..crate::wire::MAX_PREVIOUS - 1 {
        let key = PrivateKey::new();
        replica
            .select_line_node_unchecked(crate::LineNode {
                credentials: lineage.credentials(2, &key),
                key,
            })
            .await
            .unwrap();
        let row = format!("newer head {index}");
        insert(replica, &row, "crowds out older heads").await;
        super::super::compaction::delete(replica, &row).await;
    }
    replica
        .select_line_node_unchecked(crate::LineNode {
            credentials: lineage.credentials(2, own),
            key: own.clone(),
        })
        .await
        .unwrap();
}

fn only(frames: Vec<EncryptedFrame>) -> EncryptedFrame {
    let [frame] = frames.try_into().unwrap();
    frame
}

fn hash(frame: &EncryptedFrame) -> p2panda_core::Hash {
    frame.operation_ref().unwrap().hash
}

async fn position(replica: &Replica, frame: &EncryptedFrame) -> i64 {
    scalar(
        replica,
        &format!(
            "SELECT position FROM secure_applied WHERE hash=x'{}'",
            hash(frame).to_hex()
        ),
    )
    .await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_edit_built_on_a_waiting_edit_follows_it_into_the_successor() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [(a, a_key), (b, b_key), (c, c_key)] = edit_of_a_peer_insert(&lineage, &dir).await;
    crowd_out_older_heads(&lineage, &a, &a_key).await;
    let d_key = PrivateKey::new();
    let d = open(&lineage, &dir, "d", &d_key).await;
    let insert = only(frames_by(&lineage, (&b, &b_key), (&a, &a_key)).await);
    let edit = only(frames_by(&lineage, (&c, &c_key), (&a, &a_key)).await);
    for frames in [
        vec![insert.clone()],
        vec![edit.clone()],
        frames_of(&lineage, &a, (&d, &d_key)).await,
    ] {
        for status in d.receive_all(frames).await {
            status.unwrap();
        }
    }
    assert_eq!(
        scalar(
            &d,
            "SELECT count(*) FROM secure_operations WHERE status='pending'"
        )
        .await,
        0
    );
    super::super::generations::write(
        &d,
        "UPDATE items SET title='edited again' WHERE key='shared'",
    )
    .await;
    let edit_again = only(frames_by(&lineage, (&d, &d_key), (&a, &a_key)).await);
    let previous = &edit_again.operation_ref().unwrap().header.previous;
    assert!(
        previous.contains(&hash(&edit)) && !previous.contains(&hash(&insert)),
        "the last edit reaches the insert only through the edit it builds on"
    );
    assert!(
        position(&d, &edit_again).await - position(&d, &edit).await
            > crate::replica::checkpoint::STEP_OPERATIONS as i64,
        "the edge from the last edit to the one it builds on crosses a page of the seal cut"
    );
    for status in a.receive_all(vec![edit, edit_again]).await {
        assert_eq!(status.unwrap(), ReceiveStatus::PendingDependencies);
    }

    let stage = close_covering(&lineage, &a, &[&c_key, &d_key]).await;
    d.receive_tip_statements(&stage.statements).await.unwrap();
    switch_to(&lineage, &d, &d_key, &stage).await;
    finalizes_without_waiting(&lineage, &d).await;
    holds_shared(
        &lineage,
        &d,
        "edited again",
        "a covered frame that depends on a moved frame across a page of the cut moves too",
    )
    .await;

    switch_to(&lineage, &a, &a_key, &stage).await;
    for status in a.receive_all(vec![insert]).await {
        status.unwrap();
    }
    a.recover_locally().await.unwrap();
    finalizes_without_waiting(&lineage, &a).await;
    holds_shared(
        &lineage,
        &a,
        "edited again",
        "a covered frame that depends on one ordered after the seal is ordered after it too",
    )
    .await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_moves_a_whole_transaction_when_one_member_waits_on_a_left_out_insert() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [(a, a_key), _, (c, c_key)] = a_peer_insert(&lineage, &dir).await;
    edit_and_tag(&c).await;
    assert!(
        receive(&lineage, (&c, &c_key), (&a, &a_key))
            .await
            .into_iter()
            .all(|status| status == ReceiveStatus::PendingDependencies),
        "both members wait on the edit's insert"
    );
    receive(&lineage, (&a, &a_key), (&c, &c_key)).await;

    let stage = super::staging::candidate(&lineage, &a).await;
    a.stage_schema(stage.clone()).await.unwrap();
    c.receive_tip_statements(&stage.statements).await.unwrap();
    switch_to(&lineage, &c, &c_key, &stage).await;
    finalizes_without_waiting(&lineage, &c).await;
    assert_eq!(
        scalar(
            &c,
            "SELECT count(*) FROM (SELECT txn FROM secure_replayed GROUP BY txn HAVING MIN(sealed)<MAX(sealed))"
        )
        .await,
        0,
        "a seal never seals one member of a transaction and orders another after it"
    );
    holds_shared(
        &lineage,
        &c,
        "edited",
        "a transaction whose edit follows its insert after the seal keeps the edit",
    )
    .await;
    let inner = c.inner.lock(crate::replica::Class::Background).await;
    assert_eq!(
        crate::storage::rows(&inner.conn, "SELECT key,label FROM tags")
            .await
            .unwrap(),
        vec![vec![text("tag"), text("beside the edit")]],
        "the member beside the edit lands with it"
    );
}

async fn insert_with_tag(replica: &Replica, row: &str) -> Commitment {
    let sql = super::super::generations::session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    for (insert, values) in [
        (
            "INSERT INTO items(key,title) VALUES(?,?)",
            vec![text(row), text("from a")],
        ),
        (
            "INSERT INTO tags(key,label) VALUES(?,?)",
            vec![text(&format!("{row} tag")), text("beside the insert")],
        ),
    ] {
        super::super::generations::identity_insert(&sql, insert, values)
            .await
            .unwrap();
    }
    let handle = sql
        .run("COMMIT", vec![])
        .await
        .unwrap()
        .committed
        .expect("a replicated commit")
        .handle;
    replica.transaction_of(handle)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_keeps_a_covered_frame_built_on_an_outcome_record_it_leaves_out() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key, c_key) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    insert_with_tag(&a, "shared").await;
    receive(&lineage, (&a, &a_key), (&b, &b_key)).await;
    receive(&lineage, (&a, &a_key), (&c, &c_key)).await;
    let records = frames_by(&lineage, (&b, &b_key), (&c, &c_key)).await;
    assert!(
        !records.is_empty(),
        "b publishes its outcome of a's two-member transaction"
    );
    for status in c.receive_all(records.clone()).await {
        status.unwrap();
    }
    super::super::generations::write(&c, "UPDATE items SET title='edited' WHERE key='shared'")
        .await;
    let written = frames_by(&lineage, (&c, &c_key), (&a, &a_key)).await;
    let edit = written
        .iter()
        .max_by_key(|frame| {
            frame
                .operation_ref()
                .unwrap()
                .header
                .extensions
                .author_sequence
        })
        .unwrap();
    assert!(
        records.iter().any(|record| edit
            .operation_ref()
            .unwrap()
            .header
            .previous
            .contains(&hash(record))),
        "the edit builds on b's outcome record"
    );
    for status in a
        .receive_all(records.iter().chain(&written).cloned().collect())
        .await
    {
        status.unwrap();
    }
    assert_eq!(
        scalar(
            &a,
            "SELECT count(*) FROM secure_operations WHERE status!='applied'"
        )
        .await,
        0
    );

    let frontier: Vec<_> = a
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    assert!(
        frontier.iter().any(|mark| mark.author == writer_of(&c_key)),
        "the seal covers the edit and leaves b's outcome record out"
    );
    let tip = a.followed_tip().await;
    publish_seal(&lineage, &a, sign_seal(&lineage, tip, frontier)).await;
    finalizes_without_waiting(&lineage, &a).await;
    let record_hashes = records
        .iter()
        .map(|record| format!("x'{}'", hash(record).to_hex()))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        scalar(
            &a,
            &format!("SELECT count(*) FROM secure_replayed WHERE hash IN ({record_hashes})")
        )
        .await,
        0,
        "an outcome record changes no rows, so it never replays"
    );
    let placed = a.replayed_positions().await.unwrap();
    assert_eq!(placed.len(), 2);
    assert!(
        placed.values().all(|(_, sealed)| *sealed),
        "a frame left out of a seal holds back only the frames that build on it when it replays: {placed:?}"
    );
    assert_eq!(items(&a).await, vec![vec![text("shared"), text("edited")]]);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_replica_without_the_key_of_a_left_out_record_waits_and_then_cuts_like_its_peers() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key, c_key) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    insert_with_tag(&a, "shared").await;
    receive(&lineage, (&a, &a_key), (&b, &b_key)).await;
    receive(&lineage, (&a, &a_key), (&c, &c_key)).await;
    let records = frames_by(&lineage, (&b, &b_key), (&c, &c_key)).await;
    for status in c.receive_all(records.clone()).await {
        status.unwrap();
    }
    let items_scope = lineage.scope("items");
    let first = KeyMaterial::new(items_scope, 1, [40; 32]);
    let second = KeyMaterial::new(items_scope, 2, [60; 32]);
    for replica in [&a, &c] {
        replica.install_key_epoch(second.clone()).await.unwrap();
    }
    super::super::generations::write(&c, "UPDATE items SET title='edited' WHERE key='shared'")
        .await;
    let written = frames_by(&lineage, (&c, &c_key), (&a, &a_key)).await;
    for status in a
        .receive_all(records.iter().chain(&written).cloned().collect())
        .await
    {
        status.unwrap();
    }

    let frontier: Vec<_> = a
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    let left_out = sign_seal(&lineage, a.followed_tip().await, frontier);
    for replica in [&a, &c] {
        publish_seal(&lineage, replica, left_out.clone()).await;
    }
    c.logout().await;
    c.install_key(second).await.unwrap();
    c.install_key(KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]))
        .await
        .unwrap();
    finalizes_without_waiting(&lineage, &a).await;
    c.finalize_path(lineage.domain).await.unwrap();
    let status = c.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(
        status.waiting.as_deref(),
        Some(crate::replica::UNREADABLE_LEFT_OUT),
        "a replica that cannot read a left-out frame waits instead of deciding the cut"
    );
    assert_eq!(status.finalized, None);

    c.install_key_epoch(first).await.unwrap();
    finalizes_without_waiting(&lineage, &c).await;
    assert_eq!(
        c.replayed_positions().await.unwrap(),
        a.replayed_positions().await.unwrap(),
        "both replicas cut the same seal alike once both can read the left-out record"
    );
    assert!(
        a.replayed_positions()
            .await
            .unwrap()
            .values()
            .all(|(_, sealed)| *sealed)
    );
}

fn sequence_of(frame: &EncryptedFrame) -> u64 {
    frame
        .operation_ref()
        .unwrap()
        .header
        .extensions
        .author_sequence
}

fn sealed_transactions(
    placed: &std::collections::BTreeMap<Commitment, ((i64, rocky_core::SecureStamp), bool)>,
) -> std::collections::BTreeSet<Commitment> {
    placed
        .iter()
        .filter(|(_, (_, sealed))| *sealed)
        .map(|(transaction, _)| *transaction)
        .collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_replica_that_finalized_a_losing_seal_cuts_its_rival_like_one_that_saw_only_the_rival() {
    let lineage = Lineage::pinned(175);
    let dir = Scratch::new().await;
    let [a_key, b_key, c_key] = [172, 173, 174].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    insert(&b, "row", "from b").await;
    insert_with_tag(&a, "shared").await;
    receive(&lineage, (&a, &a_key), (&b, &b_key)).await;
    let from_b = frames_by(&lineage, (&b, &b_key), (&c, &c_key)).await;
    let insert_frame = from_b
        .iter()
        .min_by_key(|frame| sequence_of(frame))
        .unwrap()
        .clone();
    let record = from_b
        .iter()
        .find(|frame| frame.operation_ref().unwrap().header.backlink == Some(hash(&insert_frame)))
        .expect("b's outcome record in the items log backlinks its insert")
        .clone();
    receive(&lineage, (&a, &a_key), (&c, &c_key)).await;
    for status in c.receive_all(from_b.clone()).await {
        status.unwrap();
    }
    super::super::generations::write(&c, "UPDATE items SET title='edited' WHERE key='row'").await;
    let from_c = frames_by(&lineage, (&c, &c_key), (&a, &a_key)).await;
    let edit = from_c
        .iter()
        .max_by_key(|frame| sequence_of(frame))
        .unwrap();
    assert!(
        edit.operation_ref()
            .unwrap()
            .header
            .previous
            .contains(&hash(&record)),
        "the edit names b's outcome record"
    );
    for status in a
        .receive_all(from_b.iter().chain(&from_c).cloned().collect())
        .await
    {
        status.unwrap();
    }
    receive(&lineage, (&a, &a_key), (&c, &c_key)).await;

    let full = a.seal_frontier(lineage.domain, false).await.unwrap();
    let through_insert = full
        .iter()
        .cloned()
        .map(|mut mark| {
            if mark.author == writer_of(&b_key) {
                mark.sequence = sequence_of(&insert_frame);
            }
            mark
        })
        .collect();
    let without_b = full
        .iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .cloned()
        .collect();
    let tip = a.followed_tip().await;
    let first = sign_seal(&lineage, tip, through_insert);
    let winner = sign_seal(&lineage, tip, without_b);
    assert!(
        winner.id().unwrap() < first.id().unwrap(),
        "the pinned keys give the seal without b the lower id, so it wins the tip"
    );
    publish_seal(&lineage, &a, first.clone()).await;
    finalizes_without_waiting(&lineage, &a).await;
    assert_eq!(
        a.compaction_status(lineage.domain).await.unwrap().finalized,
        Some(first.id().unwrap())
    );
    let rival = [
        TipStatement::Seal(winner.clone()),
        super::super::compaction::bookmark(
            &lineage,
            Some(tip),
            winner.successor().unwrap().unwrap(),
        ),
    ];
    for replica in [&a, &c] {
        replica.receive_tip_statements(&rival).await.unwrap();
        finalizes_without_waiting(&lineage, replica).await;
        assert_eq!(
            replica
                .compaction_status(lineage.domain)
                .await
                .unwrap()
                .finalized,
            Some(winner.id().unwrap()),
            "the rival wins and is finalized"
        );
    }
    let sealed_on_a = sealed_transactions(&a.replayed_positions().await.unwrap());
    assert_eq!(
        sealed_on_a,
        sealed_transactions(&c.replayed_positions().await.unwrap()),
        "the rival's cut does not depend on where an earlier, losing cut moved a frame"
    );
    assert_eq!(
        sealed_on_a.len(),
        1,
        "only a's transaction is sealed; the edit follows the insert it reaches through b's record"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compacting_after_losing_an_old_key_still_writes_the_scope_checkpoint() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (b_key, c_key) = (PrivateKey::new(), PrivateKey::new());
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    insert(&b, "row", "from b").await;
    receive(&lineage, (&b, &b_key), (&c, &c_key)).await;
    let items_scope = lineage.scope("items");
    let second = KeyMaterial::new(items_scope, 2, [60; 32]);
    c.install_key_epoch(second.clone()).await.unwrap();
    super::super::generations::write(&c, "UPDATE items SET title='edited' WHERE key='row'").await;

    let frontier = c
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    let sealed = publish_seal(
        &lineage,
        &c,
        sign_seal(&lineage, c.followed_tip().await, frontier),
    )
    .await;
    finalizes_without_waiting(&lineage, &c).await;
    assert!(
        c.replayed_positions()
            .await
            .unwrap()
            .values()
            .all(|(_, sealed)| !*sealed),
        "the edit follows b's left-out insert after the seal"
    );
    c.logout().await;
    c.install_key(second).await.unwrap();
    c.install_key(KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]))
        .await
        .unwrap();

    let report = c.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(sealed.id().unwrap()));
    let inner = c.inner.lock(crate::replica::Class::Background).await;
    let checkpoints = crate::storage::collect_rows(
        inner
            .conn
            .query(
                "SELECT count(*) FROM secure_checkpoints k JOIN secure_scope_state s ON s.id=k.scope WHERE s.scope=?",
                [encode(&items_scope).unwrap()],
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        checkpoints,
        vec![vec![SqlValue::Integer(1)]],
        "the scope's checkpoint comes from the cut stored at finalization, not a rescan that needs the lost key"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_replica_missing_an_old_key_finalizes_an_edit_that_reaches_no_unreadable_frame() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key, d_key, x_key) = (
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
    );
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let d = open(&lineage, &dir, "d", &d_key).await;
    let x = open(&lineage, &dir, "x", &x_key).await;
    insert_with_tag(&a, "first").await;
    insert_with_tag(&a, "second").await;
    receive(&lineage, (&a, &a_key), (&b, &b_key)).await;
    let records = frames_by(&lineage, (&b, &b_key), (&x, &x_key)).await;
    assert!(
        records.iter().any(|record| record
            .operation_ref()
            .unwrap()
            .header
            .backlink
            .is_some_and(|backlink| records.iter().any(|earlier| hash(earlier) == backlink))),
        "b's second outcome record backlinks its first"
    );
    receive(&lineage, (&a, &a_key), (&d, &d_key)).await;
    receive(&lineage, (&a, &a_key), (&x, &x_key)).await;
    for status in x.receive_all(records.clone()).await {
        status.unwrap();
    }
    let items_scope = lineage.scope("items");
    let second = KeyMaterial::new(items_scope, 2, [60; 32]);
    for replica in [&d, &x] {
        replica.install_key_epoch(second.clone()).await.unwrap();
    }
    super::super::generations::write(&d, "UPDATE items SET title='edited' WHERE key='first'").await;
    let from_d = frames_by(&lineage, (&d, &d_key), (&x, &x_key)).await;
    assert!(
        from_d.iter().all(|frame| records.iter().all(|record| !frame
            .operation_ref()
            .unwrap()
            .header
            .previous
            .contains(&hash(record)))),
        "d never saw b's records, so nothing it wrote builds on them"
    );
    for status in x.receive_all(from_d).await {
        status.unwrap();
    }
    let frontier = x
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    let sealed = publish_seal(
        &lineage,
        &x,
        sign_seal(&lineage, x.followed_tip().await, frontier),
    )
    .await;
    x.logout().await;
    x.install_key(second).await.unwrap();
    x.install_key(KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]))
        .await
        .unwrap();

    finalizes_without_waiting(&lineage, &x).await;
    assert_eq!(
        x.compaction_status(lineage.domain).await.unwrap().finalized,
        Some(sealed.id().unwrap()),
        "unreadable left-out records that no covered frame reaches do not hold the seal"
    );
    assert!(
        x.replayed_positions()
            .await
            .unwrap()
            .values()
            .all(|(_, sealed)| *sealed)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_replica_missing_the_key_of_a_frame_its_seal_reorders_waits_instead_of_failing() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (b_key, c_key) = (PrivateKey::new(), PrivateKey::new());
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    let items_scope = lineage.scope("items");
    let first = KeyMaterial::new(items_scope, 1, [40; 32]);
    let second = KeyMaterial::new(items_scope, 2, [60; 32]);
    insert(&b, "old", "under the first key").await;
    for replica in [&b, &c] {
        replica.install_key_epoch(second.clone()).await.unwrap();
    }
    insert(&b, "new", "under the second key").await;
    receive(&lineage, (&b, &b_key), (&c, &c_key)).await;
    super::super::generations::write(&c, "UPDATE items SET title='edited' WHERE key='new'").await;

    let frontier = c
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    let sealed = publish_seal(
        &lineage,
        &c,
        sign_seal(&lineage, c.followed_tip().await, frontier),
    )
    .await;
    c.logout().await;
    c.install_key(second).await.unwrap();
    c.install_key(KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]))
        .await
        .unwrap();

    let status = c.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(
        status.waiting.as_deref(),
        Some(crate::replica::KEY_WAITS),
        "status reports the key the seal's reordering needs"
    );
    c.finalize_path(lineage.domain).await.unwrap();
    let status = c.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.waiting.as_deref(), Some(crate::replica::KEY_WAITS));
    assert_eq!(status.finalized, None);

    c.install_key_epoch(first).await.unwrap();
    finalizes_without_waiting(&lineage, &c).await;
    assert_eq!(
        c.compaction_status(lineage.domain).await.unwrap().finalized,
        Some(sealed.id().unwrap())
    );
    assert!(
        c.replayed_positions()
            .await
            .unwrap()
            .values()
            .all(|(_, sealed)| !*sealed),
        "the edit follows b's left-out inserts after the seal"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_close_without_parent_reads_still_stages_over_a_pending_frame() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, c_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    insert(&a, "base", "sealed").await;
    insert(&c, "late", "waits at the close").await;
    let frames = frames_by(&lineage, (&c, &c_key), (&a, &a_key)).await;
    {
        let mut inner = a.inner.lock(crate::replica::Class::Background).await;
        for frame in &frames {
            inner.poisoned.insert(frame.id().unwrap());
        }
    }
    for status in a.receive_all(frames).await {
        status.unwrap();
    }

    let mut stage = super::staging::candidate(&lineage, &a).await;
    stage.parents.clear();
    a.stage_schema(stage).await.unwrap();
}

struct ReorderedOutcome {
    lineage: Lineage,
    _dir: Scratch,
    full: (Replica, PrivateKey),
    partial: (Replica, PrivateKey),
    transaction: Commitment,
    seal: SignedSeal,
}

async fn tags_of(lineage: &Lineage, source: &Replica, target: (&Replica, &PrivateKey)) {
    let frames: Vec<_> = frames_of(lineage, source, target)
        .await
        .into_iter()
        .filter(|frame| frame.scope().unwrap() == lineage.scope("tags"))
        .collect();
    for status in target.0.receive_all(frames).await {
        status.unwrap();
    }
    let (node, credentials) = {
        let inner = source.inner.lock(crate::replica::Class::Background).await;
        (
            inner.config.node.public_key(),
            inner.config.credentials.clone(),
        )
    };
    let items = lineage.scope("items");
    target
        .0
        .acknowledge_frontier(node, &credentials, &source.frontier(items).await.unwrap())
        .await
        .unwrap();
}

async fn outcome(replica: &Replica, transaction: Commitment) -> Option<TransactionOutcome> {
    replica.transaction_outcome(transaction).await.unwrap()
}

async fn a_seal_reorders_a_dropped_transaction_a_partial_holder_saw() -> ReorderedOutcome {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key, p_key) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let p = open(&lineage, &dir, "p", &p_key).await;
    p.set_role(crate::RoleConfig {
        role: crate::ReplicaRole::Partial,
    })
    .await
    .unwrap();
    p.subscribe(lineage.scope("tags")).await.unwrap();
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    let dropped = Some(TransactionOutcome::Dropped {
        reason: DropReason::Constraint,
        sealed: false,
    });
    assert_eq!(
        outcome(&a, transaction).await,
        dropped,
        "b's earlier insert of the same key drops a's transaction"
    );
    tags_of(&lineage, &a, (&p, &p_key)).await;
    assert_eq!(
        outcome(&p, transaction).await,
        dropped,
        "the tags holder learns the drop from a's record"
    );
    tag_last(&a, "later").await;
    let frontier = a
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    let tip = a.followed_tip().await;
    let seal = publish_seal(&lineage, &a, sign_seal(&lineage, tip, frontier)).await;
    p.receive_tip_statements(&[
        TipStatement::Seal(seal.clone()),
        super::super::compaction::bookmark(&lineage, Some(tip), seal.successor().unwrap().unwrap()),
    ])
    .await
    .unwrap();
    tags_of(&lineage, &a, (&p, &p_key)).await;
    ReorderedOutcome {
        lineage,
        _dir: dir,
        full: (a, a_key),
        partial: (p, p_key),
        transaction,
        seal,
    }
}

async fn tag_last(replica: &Replica, key: &str) {
    super::super::generations::identity_insert(
        &super::super::generations::session(replica).await,
        "INSERT INTO tags(key,label) VALUES(?,?)",
        vec![
            text(key),
            text("ends the log in tags, so a tags holder sees how far it reaches"),
        ],
    )
    .await
    .unwrap();
}

async fn owed(replica: &Replica) -> usize {
    replica.unsigned_outcomes_for_test().await.len()
}

async fn stored_owed(replica: &Replica) -> Vec<Vec<u8>> {
    let mut scopes: Vec<_> = replica
        .unsigned_outcomes_for_test()
        .await
        .into_iter()
        .map(|(_, scope, _)| scope)
        .collect();
    scopes.sort();
    scopes
}

async fn owed_for(replica: &Replica, transaction: Commitment) -> Vec<Vec<u8>> {
    let mut scopes: Vec<_> = replica
        .unsigned_outcomes_for_test()
        .await
        .into_iter()
        .filter(|(owed, ..)| *owed == transaction)
        .map(|(_, scope, _)| scope)
        .collect();
    scopes.sort();
    scopes
}

async fn owed_record(
    replica: &Replica,
    transaction: Commitment,
) -> Option<rocky_core::replay::OutcomeRecord> {
    replica
        .unsigned_outcomes_for_test()
        .await
        .into_iter()
        .find(|(owed, ..)| *owed == transaction)
        .map(|(.., record)| record)
}

fn owed_scopes(lineage: &Lineage, tables: &[&str]) -> Vec<Vec<u8>> {
    let mut scopes: Vec<_> = tables
        .iter()
        .map(|table| encode(&lineage.scope(table)).unwrap())
        .collect();
    scopes.sort();
    scopes
}

async fn record_of(
    replica: &Replica,
    publisher: &PrivateKey,
    transaction: Commitment,
) -> Option<rocky_core::replay::OutcomeRecord> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::collect_rows(
        inner
            .conn
            .query(
                "SELECT record FROM secure_outcomes WHERE txn=? AND publisher=?",
                [
                    transaction.to_vec(),
                    publisher.public_key().as_bytes().to_vec(),
                ],
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap()
    .first()
    .map(|row| match row.as_slice() {
        [SqlValue::Blob(record)] => crate::decode(record).unwrap(),
        other => panic!("outcome record {other:?}"),
    })
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn finalizing_before_the_switch_owes_the_reordered_outcome_and_the_switch_publishes_it() {
    let ReorderedOutcome {
        lineage,
        full: (a, a_key),
        transaction,
        seal,
        ..
    } = a_seal_reorders_a_dropped_transaction_a_partial_holder_saw().await;
    finalizes_without_waiting(&lineage, &a).await;
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["items", "tags"]),
        "finalization authors nothing and owes the changed record in both scopes"
    );
    assert_eq!(
        (
            owed_record(&a, transaction).await.unwrap().dropped,
            record_of(&a, &a_key, transaction)
                .await
                .unwrap()
                .dropped
                .is_some(),
        ),
        (None, true),
        "the changed record is owed while a's stored record stays the one it signed"
    );
    let mut frames = a.observe_frames().await;
    frames.mark_unchanged();
    switch_to_tip(&lineage, &a, &a_key, seal.successor().unwrap().unwrap()).await;
    assert_eq!(owed(&a).await, 0);
    assert!(
        frames.has_changed().unwrap(),
        "signing an owed record wakes the publisher"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_outcome_owed_to_a_scope_without_its_current_key_reaches_its_holders_once_the_key_arrives()
 {
    let ReorderedOutcome {
        lineage,
        full: (a, a_key),
        partial: (p, p_key),
        transaction,
        seal,
        ..
    } = a_seal_reorders_a_dropped_transaction_a_partial_holder_saw().await;
    finalizes_without_waiting(&lineage, &a).await;
    let successor = seal.successor().unwrap().unwrap();
    a.logout().await;
    a.install_key(KeyMaterial::new(lineage.scope("items"), 1, [40; 32]))
        .await
        .unwrap();
    switch_holding_keys(&lineage, &a, &a_key, successor, &["items"]).await;
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["tags"]),
        "the items record is signed and the tags record waits for the current tags key"
    );
    let mut frames = a.observe_frames().await;
    frames.mark_unchanged();
    a.finalize_path(lineage.domain).await.unwrap();
    assert!(
        !frames.has_changed().unwrap(),
        "a pass that signs nothing does not wake the publisher"
    );
    a.install_key(KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]))
        .await
        .unwrap();
    assert_eq!(
        owed(&a).await,
        0,
        "installing the key publishes the owed record"
    );
    assert!(frames.has_changed().unwrap());
    p.finalize_path(lineage.domain).await.unwrap();
    switch_to_tip(&lineage, &p, &p_key, successor).await;
    tags_of(&lineage, &a, (&p, &p_key)).await;
    assert_eq!(
        record_of(&p, &a_key, transaction).await,
        record_of(&a, &a_key, transaction).await,
        "the tags holder receives a's changed record"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_outcome_owed_while_history_is_full_publishes_once_compaction_makes_room() {
    let ReorderedOutcome {
        lineage,
        full: (a, a_key),
        seal,
        transaction,
        ..
    } = a_seal_reorders_a_dropped_transaction_a_partial_holder_saw().await;
    for table in ["items", "tags"] {
        a.set_retention_policy(lineage.scope(table), crate::RetentionPolicy::default())
            .await
            .unwrap();
    }
    let mut full = a.retention_limits().await;
    full.hard_bytes = usize::try_from(a.retention_usage().await.unwrap().budgeted_bytes).unwrap();
    a.set_retention_limits(full).await.unwrap();
    finalizes_without_waiting(&lineage, &a).await;
    switch_to_tip(&lineage, &a, &a_key, seal.successor().unwrap().unwrap()).await;
    assert!(
        owed(&a).await > 0,
        "a full history refuses the record without failing finalization or the switch"
    );
    let report = a
        .compact_as_only_replica(
            lineage.domain,
            a.membership_revision().await,
            a.relief_requests().await,
        )
        .await
        .unwrap();
    assert!(report.pruned > 0, "{report:?}");
    assert_eq!(
        owed(&a).await,
        0,
        "the room compaction frees publishes what a owed"
    );
    assert_eq!(
        record_of(&a, &a_key, transaction).await.unwrap().dropped,
        None,
        "compaction pruning the transaction's history does not discard the record a owed"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn raising_retention_limits_publishes_an_outcome_owed_since_history_filled() {
    let ReorderedOutcome {
        lineage,
        full: (a, a_key),
        seal,
        transaction,
        ..
    } = a_seal_reorders_a_dropped_transaction_a_partial_holder_saw().await;
    let roomy = a.retention_limits().await;
    let mut full = roomy;
    full.hard_bytes = usize::try_from(a.retention_usage().await.unwrap().budgeted_bytes).unwrap();
    a.set_retention_limits(full).await.unwrap();
    finalizes_without_waiting(&lineage, &a).await;
    switch_to_tip(&lineage, &a, &a_key, seal.successor().unwrap().unwrap()).await;
    assert!(
        owed(&a).await > 0,
        "nothing has settled since history filled"
    );
    let mut frames = a.observe_frames().await;
    frames.mark_unchanged();
    a.set_retention_limits(roomy).await.unwrap();
    assert_eq!(
        owed(&a).await,
        0,
        "raising the retention limits settles what a owed"
    );
    assert_eq!(
        record_of(&a, &a_key, transaction).await.unwrap().dropped,
        None,
        "a signs the record the seal's reordering computed"
    );
    assert!(frames.has_changed().unwrap());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_outcome_owed_to_a_scope_the_device_stops_holding_is_no_longer_owed() {
    let ReorderedOutcome {
        lineage,
        full: (a, a_key),
        seal,
        ..
    } = a_seal_reorders_a_dropped_transaction_a_partial_holder_saw().await;
    finalizes_without_waiting(&lineage, &a).await;
    a.set_role(crate::RoleConfig {
        role: crate::ReplicaRole::Partial,
    })
    .await
    .unwrap();
    a.subscribe(lineage.scope("items")).await.unwrap();
    switch_to_tip(&lineage, &a, &a_key, seal.successor().unwrap().unwrap()).await;
    assert_eq!(
        owed(&a).await,
        0,
        "the items record is signed and the tags record is dropped with the scope"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_transaction_replayed_behind_an_earlier_insert_republishes_its_new_prefixes() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    insert(&b, "earlier", "from b").await;
    let transaction = insert_with_tag(&a, "later").await;
    let before = record_of(&a, &a_key, transaction).await.unwrap();
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    let after = record_of(&a, &a_key, transaction).await.unwrap();
    let members = |record: &rocky_core::replay::OutcomeRecord| {
        record
            .replayed
            .iter()
            .map(|(member, _)| *member)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        (members(&after), after.dropped),
        (members(&before), None),
        "the transaction still applies with the same members"
    );
    assert_ne!(
        after.replayed, before.replayed,
        "the record names the prefix that now includes b's earlier insert"
    );
    assert_eq!(
        owed(&a).await,
        0,
        "a replay outside finalization signs the record at once"
    );
}

async fn acknowledge_own_log(
    lineage: &Lineage,
    reporter: &Replica,
    restored: &Replica,
    own: &Replica,
) {
    let (node, credentials) = {
        let inner = reporter.inner.lock(crate::replica::Class::Background).await;
        (
            inner.config.node.public_key(),
            inner.config.credentials.clone(),
        )
    };
    for table in ["items", "tags"] {
        restored
            .acknowledge_frontier(
                node,
                &credentials,
                &own.frontier(lineage.scope(table)).await.unwrap(),
            )
            .await
            .unwrap();
    }
}

async fn pending(replica: &Replica) -> i64 {
    scalar(
        replica,
        "SELECT count(*) FROM secure_operations WHERE status='pending'",
    )
    .await
}

async fn finalizes(lineage: &Lineage, replica: &Replica, seal: &SignedSeal) {
    replica.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        replica
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .finalized,
        Some(seal.id().unwrap())
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_scope_with_the_devices_own_waiting_frame_stays_owed_while_that_frame_waits() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    tag_last(&a, "waiting").await;
    let waiting = latest_frame_of(&a, &a_key, lineage.scope("tags")).await;
    let restored = open(&lineage, &dir, "restored", &a_key).await;
    restored
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .poisoned
        .insert(waiting);
    acknowledge_own_log(&lineage, &b, &restored, &a).await;
    receive(&lineage, (&a, &a_key), (&restored, &a_key)).await;
    receive(&lineage, (&b, &b_key), (&restored, &a_key)).await;
    assert_eq!(
        pending(&restored).await,
        1,
        "a's own last tag waits to apply on the restored device"
    );
    assert!(matches!(
        outcome(&restored, transaction).await,
        Some(TransactionOutcome::Dropped { .. })
    ));
    assert_eq!(
        stored_owed(&restored).await,
        owed_scopes(&lineage, &["tags"]),
        "items is signed with the drop; the scope with the device's own waiting frame stays owed"
    );
    let frontier = restored
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    let seal = publish_seal(
        &lineage,
        &restored,
        sign_seal(&lineage, restored.followed_tip().await, frontier),
    )
    .await;
    finalizes(&lineage, &restored, &seal).await;
    assert!(matches!(
        outcome(&restored, transaction).await,
        Some(TransactionOutcome::Applied { .. })
    ));
    assert_eq!(
        stored_owed(&restored).await,
        owed_scopes(&lineage, &["items"]),
        "the seal restores the applied record, which a's tags frames already carry"
    );
    switch_to_tip(
        &lineage,
        &restored,
        &a_key,
        seal.successor().unwrap().unwrap(),
    )
    .await;
    assert_eq!(owed(&restored).await, 0);
    assert_eq!(
        record_of(&restored, &a_key, transaction)
            .await
            .unwrap()
            .dropped,
        None,
        "the signed record is the one the seal decided"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_later_own_record_that_ends_a_log_after_an_earlier_one_settled_it_owes_that_log_again() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    let applied = record_of(&a, &a_key, transaction).await.unwrap();
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    assert!(
        record_of(&a, &a_key, transaction)
            .await
            .unwrap()
            .dropped
            .is_some(),
        "b's earlier insert makes a sign a later record that drops the transaction"
    );
    let restored = open(&lineage, &dir, "restored", &a_key).await;
    restored.withhold_outcome_signatures(true).await;
    acknowledge_own_log(&lineage, &b, &restored, &a).await;
    receive(&lineage, (&a, &a_key), (&restored, &a_key)).await;
    assert_eq!(pending(&restored).await, 0);
    assert!(
        matches!(
            outcome(&restored, transaction).await,
            Some(TransactionOutcome::Applied { .. })
        ),
        "without b's insert the restored device replays the transaction as applied"
    );
    assert_eq!(
        stored_owed(&restored).await,
        owed_scopes(&lineage, &["items", "tags"]),
        "a's earlier applied records settle both logs, and its later dropped records then end them"
    );
    assert_eq!(
        owed_record(&restored, transaction)
            .await
            .map(|owed| owed.replayed),
        Some(applied.replayed)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_older_own_record_that_applies_late_does_not_replace_the_record_still_owed() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys: [PrivateKey; 4] = std::array::from_fn(|_| PrivateKey::new());
    let [a_key, b_key, c_key, d_key] = &keys;
    let a = open(&lineage, &dir, "a", a_key).await;
    let b = open(&lineage, &dir, "b", b_key).await;
    let c = open(&lineage, &dir, "c", c_key).await;
    let d = open(&lineage, &dir, "d", d_key).await;
    insert(&d, "first", "seen only by the restored device").await;
    insert(&c, "earlier", "from c").await;
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    receive(&lineage, (&b, b_key), (&a, a_key)).await;
    let before_c = own_frames_after(&a, a_key, 0)
        .await
        .iter()
        .map(sequence_of)
        .max()
        .unwrap();
    let applied_on_restored = record_of(&a, a_key, transaction).await.unwrap();
    receive(&lineage, (&c, c_key), (&a, a_key)).await;
    let stale: Vec<_> = own_frames_after(&a, a_key, before_c).await;
    assert_eq!(
        stale.len(),
        2,
        "c's earlier insert makes a sign a newer record in items and tags"
    );
    let restored = open(&lineage, &dir, "restored", a_key).await;
    {
        let mut inner = restored.inner.lock(crate::replica::Class::Background).await;
        for frame in &stale {
            inner.poisoned.insert(frame.id().unwrap());
        }
    }
    acknowledge_own_log(&lineage, &b, &restored, &a).await;
    for author in [(&a, a_key), (&b, b_key), (&c, c_key), (&d, d_key)] {
        receive(&lineage, author, (&restored, a_key)).await;
    }
    assert_eq!(pending(&restored).await, 2);
    assert_eq!(
        stored_owed(&restored).await,
        owed_scopes(&lineage, &["items", "tags"]),
        "d's insert moves the transaction again, and both scopes wait behind a's own records"
    );
    assert_eq!(
        record_of(&restored, a_key, transaction).await,
        Some(applied_on_restored),
        "the device's stored record stays the last one it signed and applied; the owed one waits in the ledger"
    );
    {
        let mut inner = restored.inner.lock(crate::replica::Class::Background).await;
        inner.poisoned.clear();
        inner
            .conn
            .execute("UPDATE secure_quarantine SET last_seen=0", ())
            .await
            .unwrap();
    }
    restored.recover_locally().await.unwrap();
    assert_eq!(pending(&restored).await, 0);
    assert_eq!(owed(&restored).await, 0);
    let signed = record_of(&restored, a_key, transaction).await.unwrap();
    assert_ne!(
        signed,
        record_of(&a, a_key, transaction).await.unwrap(),
        "the record naming d's insert is signed, not a's older one that applied after it was owed"
    );
}

async fn own_frames_after(replica: &Replica, key: &PrivateKey, after: u64) -> Vec<EncryptedFrame> {
    let mut frames: Vec<_> =
        crate::tests::stored_frames(replica, "SELECT header,body FROM secure_operations")
            .await
            .into_iter()
            .filter(|frame| {
                let header = &frame.operation_ref().unwrap().header;
                header.public_key == key.public_key() && sequence_of(frame) > after
            })
            .collect();
    frames.sort_by_key(sequence_of);
    frames
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_full_holder_leaves_a_transaction_open_until_its_owed_outcome_record_is_signed() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let transaction = insert_with_tag(&b, "shared").await;
    let mut members = frames_by(&lineage, (&b, &b_key), (&a, &a_key)).await;
    members.sort_by_key(sequence_of);
    members.truncate(2);
    let room: u64 = members
        .iter()
        .map(|frame| frame.stored_bytes().unwrap())
        .sum();
    let roomy = a.retention_limits().await;
    let mut full = roomy;
    full.hard_bytes =
        usize::try_from(a.retention_usage().await.unwrap().budgeted_bytes + room).unwrap();
    a.set_retention_limits(full).await.unwrap();
    for status in a.receive_all(members).await {
        status.unwrap();
    }
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["items", "tags"]),
        "a history with room for b's members only owes a's record"
    );
    assert_eq!(
        record_of(&a, &a_key, transaction).await,
        None,
        "an unsigned record is not stored as the device's record"
    );
    let frontier = a.seal_frontier(lineage.domain, false).await.unwrap();
    let seal = publish_seal(
        &lineage,
        &a,
        sign_seal(&lineage, a.followed_tip().await, frontier),
    )
    .await;
    finalizes(&lineage, &a, &seal).await;
    assert!(
        !sealed_transactions(&a.replayed_positions().await.unwrap()).contains(&transaction),
        "no record of the transaction was signed, so the seal leaves it open"
    );
    a.set_retention_limits(roomy).await.unwrap();
    switch_to_tip(&lineage, &a, &a_key, seal.successor().unwrap().unwrap()).await;
    assert_eq!(owed(&a).await, 0);
    assert!(record_of(&a, &a_key, transaction).await.is_some());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn credentials_lapsing_during_compaction_keep_owed_outcomes_until_renewal() {
    let ReorderedOutcome {
        lineage,
        full: (a, a_key),
        seal,
        transaction,
        ..
    } = a_seal_reorders_a_dropped_transaction_a_partial_holder_saw().await;
    let roomy = a.retention_limits().await;
    let mut full = roomy;
    full.hard_bytes = usize::try_from(a.retention_usage().await.unwrap().budgeted_bytes).unwrap();
    a.set_retention_limits(full).await.unwrap();
    finalizes_without_waiting(&lineage, &a).await;
    switch_to_tip(&lineage, &a, &a_key, seal.successor().unwrap().unwrap()).await;
    a.renew_credentials(lineage.credentials_until(3, &a_key, crate::now().unwrap() + 60))
        .await
        .unwrap();
    let owed_while_full = stored_owed(&a).await;
    assert!(!owed_while_full.is_empty());
    a.after_compaction_published(|| crate::CLOCK_SKEW.with(|skew| skew.set(120)))
        .await;
    let report = a.compact(lineage.domain, 0).await;
    let raised = a.set_retention_limits(roomy).await;
    let kept = stored_owed(&a).await;
    let renewed = a.renew_credentials(lineage.credentials(3, &a_key)).await;
    let after_renewal = owed(&a).await;
    let lapsed = crate::CLOCK_SKEW.with(|skew| skew.replace(0));
    assert_eq!(lapsed, 120, "the credential lapsed during compaction");
    assert_eq!(
        report.unwrap().waiting.as_deref(),
        Some(crate::replica::DEVICE_CREDENTIAL_EXPIRED),
        "compaction reports the lapsed credential instead of failing on what is owed"
    );
    raised.unwrap();
    assert_eq!(
        kept, owed_while_full,
        "lapsed credentials keep the owed records"
    );
    renewed.unwrap();
    assert_eq!(after_renewal, 0, "renewed credentials publish what a owed");
    assert_eq!(
        record_of(&a, &a_key, transaction).await.unwrap().dropped,
        None,
        "a signs the record the seal's reordering computed"
    );
}

async fn own_log_end(replica: &Replica, key: &PrivateKey, scope: ResourceScope) -> (i64, Vec<u8>) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let rows = crate::storage::collect_rows(
        inner
            .conn
            .query(
                "SELECT sequence,hash FROM secure_operations WHERE scope=? AND author=? ORDER BY sequence DESC LIMIT 1",
                [encode(&scope).unwrap(), key.public_key().as_bytes().to_vec()],
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    match rows.as_slice() {
        [row] => match row.as_slice() {
            [SqlValue::Integer(sequence), SqlValue::Blob(hash)] => (*sequence, hash.clone()),
            other => panic!("own log end {other:?}"),
        },
        other => panic!("own log rows {other:?}"),
    }
}

async fn guard_restoration(
    replica: &Replica,
    scope: ResourceScope,
    (sequence, hash): (i64, Vec<u8>),
) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner
        .conn
        .execute(
            "INSERT INTO secure_restoration_guards VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET sequence=excluded.sequence,hash=excluded.hash",
            crate::storage::bindings(vec![
                SqlValue::Blob(encode(&scope).unwrap()),
                SqlValue::Integer(sequence),
                SqlValue::Blob(hash),
            ]),
        )
        .await
        .unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn completing_a_restoration_publishes_the_outcome_its_guard_held_back() {
    let ReorderedOutcome {
        lineage,
        full: (a, a_key),
        seal,
        transaction,
        ..
    } = a_seal_reorders_a_dropped_transaction_a_partial_holder_saw().await;
    let items = lineage.scope("items");
    let (sequence, hash) = own_log_end(&a, &a_key, items).await;
    let never_received = vec![0x11; 32];
    guard_restoration(&a, items, (sequence + 1, never_received)).await;
    finalizes_without_waiting(&lineage, &a).await;
    switch_to_tip(&lineage, &a, &a_key, seal.successor().unwrap().unwrap()).await;
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["items"]),
        "an unfinished restoration holds back only the record owed to its scope"
    );
    guard_restoration(&a, items, (sequence, hash)).await;
    let mut frames = a.observe_frames().await;
    frames.mark_unchanged();
    a.restored(items).await.unwrap();
    assert_eq!(
        owed(&a).await,
        0,
        "the restoration completing settles what its guard held back"
    );
    assert_eq!(
        record_of(&a, &a_key, transaction).await.unwrap().dropped,
        None
    );
    assert!(frames.has_changed().unwrap());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pruning_publishes_an_outcome_owed_since_history_filled() {
    let ReorderedOutcome {
        lineage,
        full: (a, a_key),
        seal,
        transaction,
        ..
    } = a_seal_reorders_a_dropped_transaction_a_partial_holder_saw().await;
    let retain = |copies| crate::RetentionPolicy {
        copies,
        ..crate::RetentionPolicy::default()
    };
    for table in ["items", "tags"] {
        a.set_retention_policy(lineage.scope(table), retain(1))
            .await
            .unwrap();
    }
    let mut full = a.retention_limits().await;
    full.hard_bytes = usize::try_from(a.retention_usage().await.unwrap().budgeted_bytes).unwrap();
    a.set_retention_limits(full).await.unwrap();
    finalizes_without_waiting(&lineage, &a).await;
    switch_to_tip(&lineage, &a, &a_key, seal.successor().unwrap().unwrap()).await;
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert!(report.compacted.is_some(), "{report:?}");
    assert_eq!(report.pruned, 0, "no peer holds a copy to prune against");
    assert!(
        owed(&a).await > 0,
        "a full history still refuses the record after compaction"
    );
    for table in ["items", "tags"] {
        a.set_retention_policy(lineage.scope(table), retain(0))
            .await
            .unwrap();
    }
    assert!(owed(&a).await > 0, "changing the policy frees no room");
    assert!(a.prune(lineage.scope("items")).await.unwrap().pruned > 0);
    assert_eq!(
        owed(&a).await,
        0,
        "the room pruning frees publishes what a owed"
    );
    assert_eq!(
        record_of(&a, &a_key, transaction).await.unwrap().dropped,
        None
    );
}

struct SignedOnlyIntoItems {
    lineage: Lineage,
    dir: Scratch,
    a: (Replica, PrivateKey),
    b: (Replica, PrivateKey),
    transaction: Commitment,
    dropped: rocky_core::replay::OutcomeRecord,
}

async fn a_record_signed_into_items_while_a_restoration_holds_tags_back() -> SignedOnlyIntoItems {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    let applied = record_of(&a, &a_key, transaction).await.unwrap();
    assert_eq!(applied.dropped, None);
    let tags = lineage.scope("tags");
    let end = own_log_end(&a, &a_key, tags).await;
    guard_restoration(&a, tags, (end.0 + 1, vec![0x11; 32])).await;
    receive(&lineage, (&a, &a_key), (&b, &b_key)).await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    let dropped = record_of(&a, &a_key, transaction).await.unwrap();
    assert!(
        dropped.dropped.is_some(),
        "b's earlier insert drops the transaction and items carries that record"
    );
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["tags"]),
        "the unfinished restoration holds back only the tags record"
    );
    SignedOnlyIntoItems {
        lineage,
        dir,
        a: (a, a_key),
        b: (b, b_key),
        transaction,
        dropped,
    }
}

async fn outcome_rows(replica: &Replica, table: &str) -> Vec<Vec<u8>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::rows(
        &inner.conn,
        &format!("SELECT DISTINCT scope FROM {table} ORDER BY scope"),
    )
    .await
    .unwrap()
    .into_iter()
    .map(|row| match row.as_slice() {
        [SqlValue::Blob(scope)] => scope.clone(),
        other => panic!("outcome scope {other:?}"),
    })
    .collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn replaying_a_scope_again_still_owes_the_record_signed_only_into_its_sibling() {
    let SignedOnlyIntoItems {
        lineage,
        a: (a, a_key),
        b: (b, _),
        transaction,
        dropped,
        ..
    } = a_record_signed_into_items_while_a_restoration_holds_tags_back().await;
    let tags = lineage.scope("tags");
    a.drop_local_history_for_test(tags).await;
    let returned = frames_by(&lineage, (&b, &a_key), (&a, &a_key)).await;
    for status in a.receive_all(returned).await {
        status.unwrap();
    }
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["tags"]),
        "replaying tags again still owes it the record items already carries"
    );
    assert_eq!(owed_record(&a, transaction).await, Some(dropped));
    let before = own_log_end(&a, &a_key, tags).await;
    guard_restoration(&a, tags, before.clone()).await;
    a.restored(tags).await.unwrap();
    assert_eq!(owed(&a).await, 0);
    assert_eq!(
        own_log_end(&a, &a_key, tags).await.0,
        before.0 + 1,
        "tags receives the record"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_restored_device_owes_its_record_to_the_scope_its_own_older_frames_still_carry() {
    let SignedOnlyIntoItems {
        lineage,
        dir,
        a: (a, a_key),
        b: (b, b_key),
        transaction,
        dropped,
    } = a_record_signed_into_items_while_a_restoration_holds_tags_back().await;
    let tags = lineage.scope("tags");
    let carried = own_log_end(&a, &a_key, tags).await;
    let restored = open(&lineage, &dir, "restored", &a_key).await;
    acknowledge_own_log(&lineage, &b, &restored, &a).await;
    receive(&lineage, (&a, &a_key), (&restored, &a_key)).await;
    receive(&lineage, (&b, &b_key), (&restored, &a_key)).await;
    assert_eq!(owed(&restored).await, 0);
    assert_eq!(
        own_log_end(&restored, &a_key, tags).await.0,
        carried.0 + 1,
        "a's tags frames carry only the applied record, so the restored device signs the dropped one there"
    );
    assert_eq!(
        record_of(&restored, &a_key, transaction).await,
        Some(dropped)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn revoking_a_scope_leaves_nothing_unsigned_for_its_signed_sibling() {
    let SignedOnlyIntoItems {
        lineage,
        a: (a, a_key),
        ..
    } = a_record_signed_into_items_while_a_restoration_holds_tags_back().await;
    a.renew_credentials(lineage.credentials_for_tables(2, &a_key, &["items"]))
        .await
        .unwrap();
    assert_eq!(
        owed(&a).await,
        0,
        "the tags obligation goes with the scope and items already carries the record"
    );
    assert_eq!(
        outcome_rows(&a, "secure_own_outcomes").await,
        owed_scopes(&lineage, &["items"]),
        "only the items log is still known to carry a's record"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn dropping_a_scopes_history_leaves_nothing_unsigned_for_its_signed_sibling() {
    let SignedOnlyIntoItems {
        lineage, a: (a, _), ..
    } = a_record_signed_into_items_while_a_restoration_holds_tags_back().await;
    a.drop_local_history_for_test(lineage.scope("tags")).await;
    assert_eq!(
        owed(&a).await,
        0,
        "clearing tags' replay state forgets what the transaction expected there"
    );
    assert_eq!(
        outcome_rows(&a, "secure_own_outcomes").await,
        owed_scopes(&lineage, &["items"])
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_failing_owed_outcome_settle_fails_maintenance_until_a_later_pass_clears_its_error() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a_key = PrivateKey::new();
    let a = open(&lineage, &dir, "a", &a_key).await;
    a.withhold_outcome_signatures(true).await;
    let transaction = insert_with_tag(&a, "shared").await;
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["items", "tags"])
    );
    let error = |replica: &Replica| {
        let replica = replica.clone();
        let items = lineage.scope("items");
        async move {
            replica
                .checkpoint_status(items)
                .await
                .unwrap()
                .maintenance_error
        }
    };
    a.fail_outcome_settles(true).await;
    let failed = a.maintain().await;
    let reported = error(&a).await;
    a.fail_outcome_settles(false).await;
    a.withhold_outcome_signatures(false).await;
    let settled = a.maintain().await;
    assert!(
        matches!(failed, Err(crate::Error::InjectedFailure)),
        "a failed settle is an error, not a foreign commit still flushing: {failed:?}"
    );
    assert!(reported.is_some());
    assert!(settled.unwrap());
    assert_eq!(
        error(&a).await,
        None,
        "a later successful settle clears the error"
    );
    assert_eq!(owed(&a).await, 0);
    assert!(record_of(&a, &a_key, transaction).await.is_some());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_recovered_settle_clears_its_error_beside_an_older_domain_failure() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    a.withhold_outcome_signatures(true).await;
    insert_with_tag(&a, "shared").await;
    {
        let mut inner = a.inner.lock(crate::replica::Class::Background).await;
        inner.maintenance_backoff = Some((u64::MAX, 1));
        inner.maintenance_error = Some("an earlier domain failure".into());
    }
    a.fail_outcome_settles(true).await;
    assert!(a.maintain().await.is_err());
    a.fail_outcome_settles(false).await;
    a.withhold_outcome_signatures(false).await;
    assert!(a.maintain().await.unwrap());
    assert_eq!(
        a.checkpoint_status(lineage.scope("items"))
            .await
            .unwrap()
            .maintenance_error
            .as_deref(),
        Some("an earlier domain failure"),
        "the settle's own error clears; the domain's error stays until its maintenance succeeds"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_new_line_node_owes_a_record_that_only_the_previous_node_carries() {
    let SignedOnlyIntoItems {
        lineage,
        a: (a, a_key),
        b: (_, b_key),
        ..
    } = a_record_signed_into_items_while_a_restoration_holds_tags_back().await;
    let line = PrivateKey::new();
    let user = PrivateKey::from_bytes(&rocky_core::commitment(
        "lineage.user",
        a_key.public_key().as_bytes(),
    ));
    a.select_line_node_unchecked(crate::LineNode {
        credentials: lineage.certified(2, &user, &line),
        key: line,
    })
    .await
    .unwrap();
    let frontier = a
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    let seal = publish_seal(
        &lineage,
        &a,
        sign_seal(&lineage, a.followed_tip().await, frontier),
    )
    .await;
    finalizes(&lineage, &a, &seal).await;
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["items", "tags"]),
        "the seal restores the applied record, which only the previous node's tags log carries"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_own_record_received_under_another_line_node_counts_once_the_device_returns_to_its_node()
{
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a_key = PrivateKey::new();
    let a = open(&lineage, &dir, "a", &a_key).await;
    let reporter_key = PrivateKey::new();
    let reporter = open(&lineage, &dir, "reporter", &reporter_key).await;
    insert_with_tag(&a, "shared").await;
    let restored = open(&lineage, &dir, "restored", &a_key).await;
    restored.withhold_outcome_signatures(true).await;
    let own = {
        let inner = restored.inner.lock(crate::replica::Class::Background).await;
        crate::LineNode {
            credentials: inner.config.credentials.clone(),
            key: inner.config.node.clone(),
        }
    };
    let line = PrivateKey::new();
    let user = PrivateKey::from_bytes(&rocky_core::commitment(
        "lineage.user",
        a_key.public_key().as_bytes(),
    ));
    restored
        .select_line_node_unchecked(crate::LineNode {
            credentials: lineage.certified(2, &user, &line),
            key: line,
        })
        .await
        .unwrap();
    acknowledge_own_log(&lineage, &reporter, &restored, &a).await;
    receive(&lineage, (&a, &a_key), (&restored, &a_key)).await;
    assert_eq!(pending(&restored).await, 0);
    assert_eq!(
        stored_owed(&restored).await,
        owed_scopes(&lineage, &["items", "tags"]),
        "the selected line node carries no record of its own"
    );
    restored.select_line_node_unchecked(own).await.unwrap();
    assert_eq!(owed(&restored).await, 0);
    let tags = lineage.scope("tags");
    let carried_in_tags = latest_frame_of(&a, &a_key, tags).await;
    restored.drop_local_history_for_test(tags).await;
    restored
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .poisoned
        .insert(carried_in_tags);
    receive(&lineage, (&a, &a_key), (&restored, &a_key)).await;
    assert_eq!(
        stored_owed(&restored).await,
        owed_scopes(&lineage, &["tags"]),
        "replayed under its own node again, the device owes only tags, whose record waits; the items record it received under the other node counts"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn dropping_a_scopes_replayed_history_keeps_the_outcomes_a_seal_on_the_path_stamped() {
    let ReorderedOutcome {
        lineage,
        full: (a, _),
        ..
    } = a_seal_reorders_a_dropped_transaction_a_partial_holder_saw().await;
    finalizes_without_waiting(&lineage, &a).await;
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["items", "tags"])
    );
    a.drop_local_history_for_test(lineage.scope("tags")).await;
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["items", "tags"]),
        "the finalized seal stamped both records, so they stay owed without their replay"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn following_a_moved_bookmark_publishes_the_outcomes_a_seal_left_owed() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = super::super::compaction::open(&lineage, &dir, "a", &a_key).await;
    let b = super::super::compaction::open(&lineage, &dir, "b", &b_key).await;
    for replica in [&a, &b] {
        follow_main(&lineage, replica).await;
    }
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    let frontier = a
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    let tip = a.followed_tip().await;
    let seal = sign_seal(&lineage, tip, frontier);
    a.receive_tip_statements(&[TipStatement::Seal(seal.clone())])
        .await
        .unwrap();
    finalizes(&lineage, &a, &seal).await;
    assert!(matches!(
        outcome(&a, transaction).await,
        Some(TransactionOutcome::Applied { .. })
    ));
    assert!(
        owed(&a).await > 0,
        "the sealed tip refuses the changed record"
    );
    a.receive_tip_statements(&[super::super::compaction::bookmark(
        &lineage,
        Some(tip),
        seal.successor().unwrap().unwrap(),
    )])
    .await
    .unwrap();
    assert_eq!(a.followed_tip().await, seal.successor().unwrap().unwrap());
    assert_eq!(
        owed(&a).await,
        0,
        "following the bookmark onto a writable tip publishes what a owed"
    );
    assert_eq!(
        record_of(&a, &a_key, transaction).await.unwrap().dropped,
        None,
        "a signs the applied record the seal's reordering computed"
    );
}

async fn a_rival_that_wins_after_a_losing_seal_reordered_an_outcome(compact_the_loser: bool) {
    let lineage = Lineage::pinned(12);
    let dir = Scratch::new().await;
    let [a_key, b_key] = [112, 192].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = super::super::compaction::open(&lineage, &dir, "a", &a_key).await;
    let b = super::super::compaction::open(&lineage, &dir, "b", &b_key).await;
    for replica in [&a, &b] {
        follow_main(&lineage, replica).await;
    }
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    let signed = record_of(&a, &a_key, transaction).await.unwrap();
    assert!(signed.dropped.is_some(), "b's insert drops a's transaction");
    let tip = a.followed_tip().await;
    let mut spins = 0;
    let (loser, winner) = loop {
        let full = a.seal_frontier(lineage.domain, false).await.unwrap();
        let without_b = full
            .iter()
            .filter(|mark| mark.author != writer_of(&b_key))
            .cloned()
            .collect();
        let loser = sign_seal(&lineage, tip, without_b);
        let winner = sign_seal(&lineage, tip, full);
        if winner.id().unwrap() < loser.id().unwrap() {
            break (loser, winner);
        }
        insert(&a, &format!("spin{spins}"), "spin").await;
        spins += 1;
    };
    a.receive_tip_statements(&[TipStatement::Seal(loser.clone())])
        .await
        .unwrap();
    finalizes(&lineage, &a, &loser).await;
    let owed_on_the_loser = owed_record(&a, transaction)
        .await
        .expect("the losing seal reorders the transaction into a record the sealed tip refuses");
    if compact_the_loser {
        assert_eq!(
            a.compact(lineage.domain, 0).await.unwrap().compacted,
            Some(loser.id().unwrap())
        );
    }
    a.receive_tip_statements(&[
        TipStatement::Seal(winner.clone()),
        super::super::compaction::bookmark(
            &lineage,
            Some(tip),
            winner.successor().unwrap().unwrap(),
        ),
    ])
    .await
    .unwrap();
    assert_eq!(a.followed_tip().await, winner.successor().unwrap().unwrap());
    a.finalize_path(lineage.domain).await.unwrap();
    a.maintain().await.unwrap();
    assert_eq!(
        owed(&a).await,
        0,
        "the record the losing fork computed is not owed on the rival's fork"
    );
    let on_the_rival = record_of(&a, &a_key, transaction).await.unwrap();
    assert_ne!(
        on_the_rival, owed_on_the_loser,
        "a never signs the losing fork's record onto the rival's tip"
    );
    if compact_the_loser {
        assert_eq!(
            on_the_rival, signed,
            "a replica that cannot replay the rival signs nothing new"
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_transaction_whose_replay_a_rebuild_drops_keeps_no_expected_record() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a_key = PrivateKey::new();
    let a = open(&lineage, &dir, "a", &a_key).await;
    a.withhold_outcome_signatures(true).await;
    let transaction = insert_with_tag(&a, "shared").await;
    assert_eq!(
        owed_for(&a, transaction).await,
        owed_scopes(&lineage, &["items", "tags"])
    );
    {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        for row in crate::storage::rows(
            &inner.conn,
            &format!(
                "SELECT hash FROM secure_replayed WHERE hex(txn)='{}'",
                hex_of(transaction)
            ),
        )
        .await
        .unwrap()
        {
            inner
                .conn
                .execute(
                    "DELETE FROM secure_replayed WHERE hash=?",
                    crate::storage::bindings(row),
                )
                .await
                .unwrap();
        }
    }
    assert!(
        owed_for(&a, transaction).await.is_empty(),
        "a rebuild that leaves the transaction off its path takes its expected record with it"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_partial_holder_that_learns_a_remote_drop_owes_no_applied_record() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key, p_key) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let p = open(&lineage, &dir, "p", &p_key).await;
    p.set_role(crate::RoleConfig {
        role: crate::ReplicaRole::Partial,
    })
    .await
    .unwrap();
    p.subscribe(lineage.scope("tags")).await.unwrap();
    p.withhold_outcome_signatures(true).await;
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    tags_of(&lineage, &a, (&p, &p_key)).await;
    assert_eq!(
        owed_record(&p, transaction).await.map(|owed| owed.dropped),
        Some(None),
        "before the drop reaches it the holder expects the applied record"
    );
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    tags_of(&lineage, &a, (&p, &p_key)).await;
    assert!(matches!(
        outcome(&p, transaction).await,
        Some(TransactionOutcome::Dropped { .. })
    ));
    assert!(
        owed_record(&p, transaction)
            .await
            .is_none_or(|owed| owed.dropped.is_some()),
        "the remote drop replaces the applied record the holder expected"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_own_record_removed_while_held_no_longer_counts_as_carried() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a_key = PrivateKey::new();
    let a = open(&lineage, &dir, "a", &a_key).await;
    let transaction = insert_with_tag(&a, "shared").await;
    assert!(owed_for(&a, transaction).await.is_empty());
    let carried = latest_frame_of(&a, &a_key, lineage.scope("tags")).await;
    a.withhold_outcome_signatures(true).await;
    {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        let hash = carried.as_bytes().to_vec();
        inner
            .conn
            .execute(
                "UPDATE secure_operations SET status='held' WHERE hash=?",
                [hash.clone()],
            )
            .await
            .unwrap();
        for table in [
            "secure_operations",
            "secure_outbox",
            "secure_unoffered",
            "secure_ack",
            "secure_applied",
            "secure_publication_frames",
        ] {
            inner
                .conn
                .execute(format!("DELETE FROM {table} WHERE hash=?"), [hash.clone()])
                .await
                .unwrap();
        }
    }
    assert_eq!(
        owed_for(&a, transaction).await,
        owed_scopes(&lineage, &["tags"]),
        "pruning a held record removes it from the log, so tags owes the record again"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rival_seal_forgets_the_outcome_a_finalized_losing_seal_left_owed() {
    a_rival_that_wins_after_a_losing_seal_reordered_an_outcome(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rival_seal_forgets_the_outcome_a_compacted_losing_seal_left_owed() {
    a_rival_that_wins_after_a_losing_seal_reordered_an_outcome(true).await;
}

struct PrunedWhileOwed {
    lineage: Lineage,
    _dir: Scratch,
    a: (Replica, PrivateKey),
    b: (Replica, PrivateKey),
    transaction: Commitment,
    restorations: Vec<(ResourceScope, (i64, Vec<u8>))>,
}

async fn compaction_prunes_a_transaction_still_owed() -> PrunedWhileOwed {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = super::super::compaction::open(&lineage, &dir, "a", &a_key).await;
    let b = super::super::compaction::open(&lineage, &dir, "b", &b_key).await;
    for replica in [&a, &b] {
        follow_main(&lineage, replica).await;
    }
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    let mut restorations = Vec::new();
    for table in ["items", "tags"] {
        let scope = lineage.scope(table);
        a.set_retention_policy(
            scope,
            crate::RetentionPolicy {
                copies: 0,
                ..crate::RetentionPolicy::default()
            },
        )
        .await
        .unwrap();
        let end = own_log_end(&a, &a_key, scope).await;
        guard_restoration(&a, scope, (end.0 + 1, vec![0x11; 32])).await;
        restorations.push((scope, end));
    }
    let mut sealed = Vec::new();
    for _ in 0..2 {
        let frontier = a
            .seal_frontier(lineage.domain, false)
            .await
            .unwrap()
            .into_iter()
            .filter(|mark| !sealed.is_empty() || mark.author != writer_of(&b_key))
            .collect();
        let tip = a.followed_tip().await;
        let seal = sign_seal(&lineage, tip, frontier);
        let statements = [
            TipStatement::Seal(seal.clone()),
            super::super::compaction::bookmark(
                &lineage,
                Some(tip),
                seal.successor().unwrap().unwrap(),
            ),
        ];
        for replica in [&a, &b] {
            replica.receive_tip_statements(&statements).await.unwrap();
        }
        finalizes(&lineage, &a, &seal).await;
        assert!(a.compact(lineage.domain, 0).await.unwrap().pruned > 0);
        insert(&b, &format!("later{}", sealed.len()), "from b").await;
        receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
        sealed.push(seal);
    }
    assert_eq!(
        replayed_rows_of(&a, transaction).await,
        0,
        "compaction pruned every replayed member of the transaction"
    );
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["items", "tags"]),
        "pruning a transaction's history keeps the records still owed for it"
    );
    PrunedWhileOwed {
        lineage,
        _dir: dir,
        a: (a, a_key),
        b: (b, b_key),
        transaction,
        restorations,
    }
}

async fn replayed_rows_of(replica: &Replica, transaction: Commitment) -> i64 {
    scalar(
        replica,
        &format!(
            "SELECT count(*) FROM secure_replayed WHERE hex(txn)='{}'",
            hex_of(transaction)
        ),
    )
    .await
}

async fn completing_the_restorations_signs_what_was_owed(
    PrunedWhileOwed {
        lineage,
        a: (a, a_key),
        transaction,
        restorations,
        ..
    }: PrunedWhileOwed,
) {
    for (scope, end) in restorations {
        guard_restoration(&a, scope, end).await;
        a.restored(scope).await.unwrap();
    }
    a.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(owed(&a).await, 0);
    assert_eq!(
        record_of(&a, &a_key, transaction).await.unwrap().dropped,
        None,
        "a signs the record it owed once its restorations complete"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compaction_pruning_a_sealed_transaction_keeps_the_outcome_still_owed_for_it() {
    completing_the_restorations_signs_what_was_owed(
        compaction_prunes_a_transaction_still_owed().await,
    )
    .await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rival_that_replaces_a_later_uncompacted_seal_keeps_the_records_owed_before_it() {
    let pruned = compaction_prunes_a_transaction_still_owed().await;
    let (lineage, (a, a_key), (b, b_key)) = (&pruned.lineage, &pruned.a, &pruned.b);
    let mut attempt = 0;
    let loser = loop {
        let tip = a.followed_tip().await;
        let frontier = a.seal_frontier(lineage.domain, false).await.unwrap();
        let seal = sign_seal(lineage, tip, frontier);
        if super::super::compaction::lower_rival(lineage, &seal).is_some() {
            break seal;
        }
        insert(b, &format!("rival{attempt}"), "from b").await;
        receive(lineage, (b, b_key), (a, a_key)).await;
        attempt += 1;
    };
    a.receive_tip_statements(&[TipStatement::Seal(loser.clone())])
        .await
        .unwrap();
    finalizes(lineage, a, &loser).await;
    let (winner, statements) = super::super::compaction::rival(lineage, &loser);
    a.receive_tip_statements(&statements).await.unwrap();
    assert_eq!(a.followed_tip().await, winner.successor().unwrap().unwrap());
    assert_eq!(
        stored_owed(a).await,
        owed_scopes(lineage, &["items", "tags"]),
        "a rival replacing only an uncompacted seal keeps what the compacted seals left owed"
    );
    completing_the_restorations_signs_what_was_owed(pruned).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compaction_forgets_a_carried_record_whatever_a_peer_reports_of_its_log() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = super::super::compaction::open(&lineage, &dir, "a", &a_key).await;
    let b = super::super::compaction::open(&lineage, &dir, "b", &b_key).await;
    for replica in [&a, &b] {
        follow_main(&lineage, replica).await;
    }
    let transaction = insert_with_tag(&a, "shared").await;
    assert!(owed_for(&a, transaction).await.is_empty());
    receive(&lineage, (&a, &a_key), (&b, &b_key)).await;
    acknowledge_own_log(&lineage, &b, &a, &b).await;
    {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        let reported = inner
            .conn
            .execute(
                &format!(
                    "UPDATE secure_peer_frontiers SET held=1000 WHERE (scope,author) IN (SELECT scope,author FROM secure_own_outcomes WHERE hex(txn)='{}')",
                    hex_of(transaction)
                ),
                (),
            )
            .await
            .unwrap();
        assert_eq!(reported, 2, "b reports a's log in both scopes");
    }
    for table in ["items", "tags"] {
        a.set_retention_policy(
            lineage.scope(table),
            crate::RetentionPolicy {
                copies: 0,
                ..crate::RetentionPolicy::default()
            },
        )
        .await
        .unwrap();
    }
    for round in 0..2 {
        let tip = a.followed_tip().await;
        let seal = sign_seal(
            &lineage,
            tip,
            a.seal_frontier(lineage.domain, false).await.unwrap(),
        );
        let statements = [
            TipStatement::Seal(seal.clone()),
            super::super::compaction::bookmark(
                &lineage,
                Some(tip),
                seal.successor().unwrap().unwrap(),
            ),
        ];
        for replica in [&a, &b] {
            replica.receive_tip_statements(&statements).await.unwrap();
        }
        finalizes(&lineage, &a, &seal).await;
        assert!(a.compact(lineage.domain, 0).await.unwrap().pruned > 0);
        insert(&b, &format!("later{round}"), "from b").await;
        receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    }
    assert_eq!(replayed_rows_of(&a, transaction).await, 0);
    assert_eq!(
        scalar(
            &a,
            &format!(
                "SELECT count(*) FROM secure_outcome_expected WHERE hex(txn)='{}'",
                hex_of(transaction)
            )
        )
        .await,
        0,
        "a record its logs carry goes with its replay, however far a peer reports those logs"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_own_record_superseded_while_waiting_to_apply_again_still_counts_as_carried() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a_key = PrivateKey::new();
    let a = open(&lineage, &dir, "a", &a_key).await;
    let transaction = insert_with_tag(&a, "shared").await;
    assert!(owed_for(&a, transaction).await.is_empty());
    let carried = latest_frame_of(&a, &a_key, lineage.scope("tags")).await;
    a.withhold_outcome_signatures(true).await;
    {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        let hash = carried.as_bytes().to_vec();
        inner
            .conn
            .execute(
                "UPDATE secure_operations SET status='pending' WHERE hash=?",
                [hash.clone()],
            )
            .await
            .unwrap();
        for table in [
            "secure_operations",
            "secure_outbox",
            "secure_unoffered",
            "secure_ack",
            "secure_applied",
            "secure_publication_frames",
        ] {
            inner
                .conn
                .execute(format!("DELETE FROM {table} WHERE hash=?"), [hash.clone()])
                .await
                .unwrap();
        }
    }
    assert!(
        owed_for(&a, transaction).await.is_empty(),
        "a checkpoint that supersedes a record reset to apply again still carries it"
    );
}

fn hex_of(transaction: Commitment) -> String {
    transaction
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_own_record_that_lands_in_the_successor_after_compaction_owes_its_scope_again() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = super::super::compaction::open(&lineage, &dir, "a", &a_key).await;
    let b = super::super::compaction::open(&lineage, &dir, "b", &b_key).await;
    for replica in [&a, &b] {
        follow_main(&lineage, replica).await;
    }
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    let late = latest_frame_of(&a, &a_key, lineage.scope("tags")).await;
    let restored = super::super::compaction::open(&lineage, &dir, "restored", &a_key).await;
    follow_main(&lineage, &restored).await;
    restored.withhold_outcome_signatures(true).await;
    restored
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .poisoned
        .insert(late);
    acknowledge_own_log(&lineage, &b, &restored, &a).await;
    receive(&lineage, (&a, &a_key), (&restored, &a_key)).await;
    receive(&lineage, (&b, &b_key), (&restored, &a_key)).await;
    assert_eq!(pending(&restored).await, 1);
    for table in ["items", "tags"] {
        restored
            .set_retention_policy(
                lineage.scope(table),
                crate::RetentionPolicy {
                    copies: 0,
                    ..crate::RetentionPolicy::default()
                },
            )
            .await
            .unwrap();
    }
    let frontier = restored
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    let tip = restored.followed_tip().await;
    let seal = sign_seal(&lineage, tip, frontier);
    let successor = seal.successor().unwrap().unwrap();
    restored
        .receive_tip_statements(&[
            TipStatement::Seal(seal.clone()),
            super::super::compaction::bookmark(&lineage, Some(tip), successor),
        ])
        .await
        .unwrap();
    finalizes(&lineage, &restored, &seal).await;
    assert!(restored.compact(lineage.domain, 0).await.unwrap().pruned > 0);
    assert_eq!(restored.followed_tip().await, successor);
    assert!(matches!(
        outcome(&restored, transaction).await,
        Some(TransactionOutcome::Applied { .. })
    ));
    assert_eq!(
        owed_for(&restored, transaction).await,
        owed_scopes(&lineage, &["items"]),
        "the seal restores the applied record that tags still carries"
    );
    assert_eq!(
        scalar(
            &restored,
            &format!(
                "SELECT count(*) FROM secure_replayed WHERE hex(txn)='{}'",
                hex_of(transaction)
            )
        )
        .await,
        1,
        "compaction keeps the latest transaction's replayed row"
    );
    assert_eq!(
        scalar(
            &restored,
            &format!(
                "SELECT count(*) FROM secure_replayed r JOIN secure_operations o ON o.hash=r.hash WHERE hex(r.txn)='{}'",
                hex_of(transaction)
            )
        )
        .await,
        0,
        "compaction prunes the frames of the transaction"
    );
    {
        let mut inner = restored.inner.lock(crate::replica::Class::Background).await;
        inner.poisoned.clear();
        inner
            .conn
            .execute("UPDATE secure_quarantine SET last_seen=0", ())
            .await
            .unwrap();
    }
    restored.recover_locally().await.unwrap();
    assert_eq!(
        scalar(
            &restored,
            &format!(
                "SELECT count(*) FROM secure_operations WHERE status='applied' AND hex(hash)='{}'",
                hex_of(late.as_bytes().as_slice().try_into().unwrap())
            )
        )
        .await,
        1,
        "the record the seal left out applies in the successor"
    );
    assert_eq!(
        owed_for(&restored, transaction).await,
        owed_scopes(&lineage, &["items", "tags"]),
        "a's later dropped record lands in the successor and ends tags' log, so tags owes the applied record again"
    );
}

async fn latest_frame_of(
    replica: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) -> p2panda_core::Hash {
    crate::tests::stored_frames(replica, "SELECT header,body FROM secure_operations")
        .await
        .into_iter()
        .filter_map(|frame| {
            let header = frame.operation().unwrap().header;
            (header.public_key == key.public_key() && frame.scope().unwrap() == scope)
                .then(|| (header.hash(), header.extensions.author_sequence))
        })
        .max_by_key(|(_, sequence)| *sequence)
        .unwrap()
        .0
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn revoking_the_admin_of_a_compacted_seal_signs_nothing_owed_on_its_fork() {
    use rocky_credentials::{
        Authority, ChainLink, CredentialChain, DatabaseContext, Revocation, RevocationMode,
        RevocationSet, SignedRevocation, Signer,
    };
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a_key = PrivateKey::new();
    let a = super::super::compaction::open(&lineage, &dir, "a", &a_key).await;
    follow_main(&lineage, &a).await;
    a.withhold_outcome_signatures(true).await;
    let transaction = insert_with_tag(&a, "owed").await;
    assert_eq!(
        stored_owed(&a).await,
        owed_scopes(&lineage, &["items", "tags"])
    );
    let admin = PrivateKey::new();
    let chain = CredentialChain(vec![
        Authority::owner(lineage.publisher())
            .issue_trusted(admin.public_key(), lineage.domain, crate::now().unwrap())
            .unwrap(),
    ]);
    let node_chain = chain.clone().certify(&admin, &admin).unwrap();
    let genesis = a.followed_tip().await;
    let seal = SignedSeal::endorse_linked(
        sign_seal(
            &lineage,
            genesis,
            a.seal_frontier(lineage.domain, false).await.unwrap(),
        )
        .statement,
        Signer::node(&admin, &node_chain).unwrap(),
        &chain,
        Some(ChainLink::first(admin.public_key())),
    )
    .unwrap();
    a.receive_tip_statements(&[TipStatement::Seal(seal.clone())])
        .await
        .unwrap();
    finalizes(&lineage, &a, &seal).await;
    assert_eq!(
        a.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(seal.id().unwrap())
    );
    assert_eq!(
        a.followed_tip().await,
        genesis,
        "main never moved past the seal"
    );
    let revoked = RevocationSet::try_from(vec![
        SignedRevocation::sign_in(
            Revocation {
                app: lineage.domain.app,
                issuer: lineage.publisher().public_key(),
                time: crate::now().unwrap(),
                mode: RevocationMode::Compromised,
                nodes: Default::default(),
                identities: [admin.public_key()].into(),
                capabilities: Default::default(),
                cut: Vec::new(),
            },
            lineage.publisher(),
            &CredentialChain::default(),
            DatabaseContext {
                publisher: lineage.publisher().public_key(),
                scope: lineage.domain,
            },
        )
        .unwrap(),
    ])
    .unwrap();
    a.learn_revocations(&revoked).await.unwrap();
    assert_eq!(
        scalar(&a, "SELECT count(*) FROM secure_compaction_lost").await,
        1,
        "the revoked admin's compacted seal leaves the path"
    );
    a.withhold_outcome_signatures(false).await;
    a.flush().await.unwrap();
    a.maintain().await.unwrap();
    assert!(
        a.blockers()
            .await
            .unwrap()
            .iter()
            .any(|blocker| matches!(blocker.kind, crate::BlockerKind::LostCompaction))
    );
    assert_eq!(
        record_of(&a, &a_key, transaction).await,
        None,
        "nothing owed on the lost fork is signed"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn finalizing_a_seal_that_leaves_out_an_unsigned_transaction_still_owes_its_record() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = super::super::compaction::open(&lineage, &dir, "a", &a_key).await;
    let b = super::super::compaction::open(&lineage, &dir, "b", &b_key).await;
    for replica in [&a, &b] {
        follow_main(&lineage, replica).await;
    }
    insert(&b, "before", "from b").await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    a.withhold_outcome_signatures(true).await;
    let transaction = insert_with_tag(&a, "shared").await;
    assert_eq!(
        owed_for(&a, transaction).await,
        owed_scopes(&lineage, &["items", "tags"])
    );
    let frontier = a
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&a_key))
        .collect();
    let tip = a.followed_tip().await;
    let seal = sign_seal(&lineage, tip, frontier);
    a.receive_tip_statements(&[
        TipStatement::Seal(seal.clone()),
        super::super::compaction::bookmark(&lineage, Some(tip), seal.successor().unwrap().unwrap()),
    ])
    .await
    .unwrap();
    finalizes(&lineage, &a, &seal).await;
    let expected = owed_record(&a, transaction).await.expect(
        "the transaction the seal leaves out still owes its record once the seal is verified",
    );
    assert_eq!(expected.after_seal, Some(seal.id().unwrap()));
    assert_eq!(
        owed_for(&a, transaction).await,
        owed_scopes(&lineage, &["items", "tags"])
    );
    a.withhold_outcome_signatures(false).await;
    a.maintain().await.unwrap();
    assert_eq!(owed(&a).await, 0);
    assert_eq!(
        record_of(&a, &a_key, transaction).await.unwrap().after_seal,
        Some(seal.id().unwrap())
    );
}

async fn compacting_two_seals_whose_first_reorders_a_dropped_transaction(prune: bool) {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = super::super::compaction::open(&lineage, &dir, "a", &a_key).await;
    let b = super::super::compaction::open(&lineage, &dir, "b", &b_key).await;
    for replica in [&a, &b] {
        follow_main(&lineage, replica).await;
    }
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    assert!(
        record_of(&a, &a_key, transaction)
            .await
            .unwrap()
            .dropped
            .is_some()
    );
    super::super::compaction::delete(&b, "shared").await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    if prune {
        for table in ["items", "tags"] {
            a.set_retention_policy(
                lineage.scope(table),
                crate::RetentionPolicy {
                    copies: 0,
                    ..crate::RetentionPolicy::default()
                },
            )
            .await
            .unwrap();
        }
    }
    let frontier = a.seal_frontier(lineage.domain, false).await.unwrap();
    let tip = a.followed_tip().await;
    let first = sign_seal(
        &lineage,
        tip,
        frontier
            .iter()
            .filter(|mark| mark.author != writer_of(&a_key))
            .cloned()
            .collect(),
    );
    let between = first.successor().unwrap().unwrap();
    let second = sign_seal(&lineage, between, frontier);
    a.receive_tip_statements(&[
        TipStatement::Seal(first),
        super::super::compaction::bookmark(&lineage, Some(tip), between),
        TipStatement::Seal(second.clone()),
        super::super::compaction::bookmark(
            &lineage,
            Some(between),
            second.successor().unwrap().unwrap(),
        ),
    ])
    .await
    .unwrap();
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(second.id().unwrap()), "{report:?}");
    assert_eq!(report.pruned > 0, prune, "{report:?}");
    assert!(matches!(
        outcome(&a, transaction).await,
        Some(TransactionOutcome::Applied { .. })
    ));
    a.maintain().await.unwrap();
    assert_eq!(owed(&a).await, 0);
    assert_eq!(
        record_of(&a, &a_key, transaction).await.unwrap().dropped,
        None,
        "a signs the applied record the first seal's reordering computed"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compacting_two_seals_signs_the_record_the_first_reorders() {
    compacting_two_seals_whose_first_reorders_a_dropped_transaction(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compacting_and_pruning_two_seals_signs_the_record_the_first_reorders() {
    compacting_two_seals_whose_first_reorders_a_dropped_transaction(true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rival_replacing_a_later_seal_keeps_the_unpruned_record_an_earlier_seal_owes() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = super::super::compaction::open(&lineage, &dir, "a", &a_key).await;
    let b = super::super::compaction::open(&lineage, &dir, "b", &b_key).await;
    for replica in [&a, &b] {
        follow_main(&lineage, replica).await;
    }
    insert(&b, "shared", "from b").await;
    let transaction = insert_with_tag(&a, "shared").await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    let tip = a.followed_tip().await;
    let first = sign_seal(
        &lineage,
        tip,
        a.seal_frontier(lineage.domain, false)
            .await
            .unwrap()
            .into_iter()
            .filter(|mark| mark.author != writer_of(&b_key))
            .collect(),
    );
    let between = first.successor().unwrap().unwrap();
    let mut attempt = 0;
    let loser = loop {
        let seal = sign_seal(
            &lineage,
            between,
            a.seal_frontier(lineage.domain, false).await.unwrap(),
        );
        if super::super::compaction::lower_rival(&lineage, &seal).is_some() {
            break seal;
        }
        insert(&b, &format!("rival{attempt}"), "from b").await;
        receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
        attempt += 1;
    };
    a.receive_tip_statements(&[
        TipStatement::Seal(first),
        super::super::compaction::bookmark(&lineage, Some(tip), between),
        TipStatement::Seal(loser.clone()),
    ])
    .await
    .unwrap();
    finalizes(&lineage, &a, &loser).await;
    assert_eq!(
        owed_for(&a, transaction).await,
        owed_scopes(&lineage, &["items", "tags"]),
        "the loser seals the tip the first seal's reordering would sign onto"
    );
    let (winner, statements) = super::super::compaction::rival(&lineage, &loser);
    a.receive_tip_statements(&statements).await.unwrap();
    assert_eq!(a.followed_tip().await, winner.successor().unwrap().unwrap());
    a.finalize_path(lineage.domain).await.unwrap();
    a.maintain().await.unwrap();
    assert_eq!(owed(&a).await, 0);
    assert_eq!(
        record_of(&a, &a_key, transaction).await.unwrap().dropped,
        None,
        "a rival replacing only the later seal keeps what the earlier one owes"
    );
}
