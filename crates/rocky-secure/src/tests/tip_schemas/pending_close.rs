use super::super::compaction::{Replica, publish_seal, scalar, seal, sign_seal};
use super::super::generations::text;
use super::*;
use crate::{SchemaConfig, SchemaStage};
use rocky_core::SqlValue;

async fn open(lineage: &Lineage, dir: &Scratch, name: &str, key: &PrivateKey) -> Replica {
    let replica = lineage
        .open(&dir.path().join(format!("{name}.db")), key, 2, None)
        .await
        .unwrap();
    follow_main(lineage, &replica).await;
    replica
}

async fn open_at_the_sealed_schema(
    lineage: &Lineage,
    dir: &Scratch,
    name: &str,
    key: &PrivateKey,
) -> Replica {
    let replica = super::super::compaction::open(lineage, dir, name, key).await;
    follow_main(lineage, &replica).await;
    replica
}

pub(super) async fn frames_of(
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

pub(super) async fn frames_by(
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

pub(super) fn writer_of(key: &PrivateKey) -> rocky_core::WriterId {
    crate::writer::writer(&key.public_key())
}

pub(super) async fn receive(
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
                .advances
                .iter()
                .any(|mark| mark.author == writer_of(key) && mark.sequence == 0),
            "a close covers the frame so its successor waits for it instead of switching without it"
        );
    }
    issuer.stage_schema(stage.clone()).await.unwrap();
    stage
}

async fn switch_to(lineage: &Lineage, issuer: &Replica, key: &PrivateKey, stage: &SchemaStage) {
    issuer
        .install_tip_schema(stage.target, lineage.definition(3), b"verified".to_vec())
        .await
        .unwrap();
    let mut config = lineage.config(3, key);
    config.manifest = lineage.config(2, key).manifest;
    assert!(
        issuer
            .switch_schema(
                stage.target,
                lineage.app(3),
                SchemaConfig {
                    security: config,
                    tables: Some(lineage.projection(3)),
                },
            )
            .await
            .unwrap()
    );
    assert_eq!(issuer.followed_tip().await, stage.target);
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
                .advances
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
async fn a_peer_that_finalizes_a_close_before_the_left_out_insert_arrives_keeps_the_edit() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [(a, a_key), (b, b_key), (c, c_key)] = edit_of_a_peer_insert(&lineage, &dir).await;
    let d_key = PrivateKey::new();
    let d = open(&lineage, &dir, "d", &d_key).await;
    receive(&lineage, (&a, &a_key), (&c, &c_key)).await;
    receive(&lineage, (&a, &a_key), (&d, &d_key)).await;
    let insert = frames_by(&lineage, (&b, &b_key), (&d, &d_key)).await;
    let edit = frames_by(&lineage, (&c, &c_key), (&d, &d_key)).await;
    receive(&lineage, (&c, &c_key), (&a, &a_key)).await;

    let stage = close_covering(&lineage, &a, &[&c_key]).await;
    let close = &stage.statements[..1];
    for replica in [&c, &d] {
        replica.receive_tip_statements(close).await.unwrap();
    }
    for status in d.receive_all(edit).await {
        assert_eq!(
            status.unwrap(),
            ReceiveStatus::Applied,
            "the edit does not wait for the insert its close left out"
        );
    }
    for replica in [&c, &d] {
        replica.finalize_path(lineage.domain).await.unwrap();
        assert_eq!(
            scalar(
                replica,
                "SELECT count(*) FROM secure_replayed r JOIN secure_operations o ON o.hash=r.hash WHERE r.sealed=1"
            )
            .await,
            1,
            "only the first row is final while the insert is left out"
        );
    }

    for (replica, key) in [(&c, &c_key), (&d, &d_key)] {
        replica
            .receive_tip_statements(&stage.statements)
            .await
            .unwrap();
        switch_to(&lineage, replica, key, &stage).await;
    }
    for status in d.receive_all(insert).await {
        status.unwrap();
    }
    for replica in [&c, &d] {
        replica.recover_locally().await.unwrap();
        finalizes_without_waiting(&lineage, replica).await;
        holds_shared(
            &lineage,
            replica,
            "edited",
            "the edit follows its insert wherever the insert arrives last",
        )
        .await;
    }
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

pub(super) async fn crowd_out_older_heads(
    lineage: &Lineage,
    replica: &Replica,
    own: &PrivateKey,
    authors: usize,
) {
    for index in 0..authors {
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
    crowd_out_older_heads(&lineage, &a, &a_key, crate::wire::MAX_PREVIOUS - 1).await;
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

async fn insert_with_tag(replica: &Replica, row: &str) {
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
    sql.run("COMMIT", vec![]).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_finalized_while_the_log_is_read_only_is_stated_after_the_switch() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let device = open(&lineage, &dir, "a", &key).await;
    insert_with_tag(&device, "shared").await;
    let stage = close_covering(&lineage, &device, &[]).await;
    device
        .receive_tip_statements(&stage.statements)
        .await
        .unwrap();
    let frames = "SELECT count(*) FROM secure_operations";
    let unstated = "SELECT count(*) FROM secure_unstated_seals";
    let verdicts = "SELECT count(*) FROM secure_seal_verdicts";
    let written = scalar(&device, frames).await;
    finalizes_without_waiting(&lineage, &device).await;
    assert_eq!(
        scalar(
            &device,
            "SELECT count(*) FROM secure_replayed WHERE sealed=1"
        )
        .await,
        2
    );
    assert_eq!(
        (
            scalar(&device, frames).await,
            scalar(&device, unstated).await
        ),
        (written, 1),
        "the seal is final although this device can't write its verdicts yet"
    );
    switch_to(&lineage, &device, &key, &stage).await;
    device.lose_node_author().await;
    finalizes_without_waiting(&lineage, &device).await;
    assert_eq!(
        scalar(&device, unstated).await,
        1,
        "a device without its log identity still owes the verdicts"
    );
    device
        .select_line_node_unchecked(crate::LineNode {
            credentials: lineage.credentials(3, &key),
            key,
        })
        .await
        .unwrap();
    finalizes_without_waiting(&lineage, &device).await;
    assert_eq!(
        (
            scalar(&device, unstated).await,
            scalar(&device, verdicts).await
        ),
        (0, 2),
        "both tables learn the verdict once the device follows the new tip"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_moved_bookmark_rejects_no_received_transaction() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    insert_with_tag(&a, "shared").await;
    let frames = frames_by(&lineage, (&a, &a_key), (&b, &b_key)).await;
    let stage = close_covering(&lineage, &a, &[]).await;
    b.receive_tip_statements(&stage.statements).await.unwrap();
    let refused = super::super::generations::identity_insert(
        &super::super::generations::session(&b).await,
        "INSERT INTO items(key,title) VALUES('own','refused')",
        vec![],
    )
    .await;
    assert!(refused.is_err(), "the device can't write until it switches");
    for status in b.receive_all(frames).await {
        assert_ne!(status.unwrap(), ReceiveStatus::Rejected);
    }
    let shared = vec![vec![text("shared"), text("from a")]];
    assert_eq!(items(&b).await, shared);
    switch_to(&lineage, &b, &b_key, &stage).await;
    finalizes_without_waiting(&lineage, &b).await;
    assert_eq!(items(&b).await, shared);
    let not_applied = "SELECT count(*) FROM secure_operations WHERE status<>'applied'";
    assert_eq!(scalar(&b, not_applied).await, 0);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_covered_frame_built_on_a_left_out_outcome_record_waits_for_the_next_seal() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key, c_key) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = open_at_the_sealed_schema(&lineage, &dir, "a", &a_key).await;
    let b = open_at_the_sealed_schema(&lineage, &dir, "b", &b_key).await;
    let c = open_at_the_sealed_schema(&lineage, &dir, "c", &c_key).await;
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

    let whole = a.seal_frontier(lineage.domain, false).await.unwrap();
    let (record_marks, frontier): (Vec<_>, Vec<_>) = whole
        .into_iter()
        .partition(|mark| mark.author == writer_of(&b_key));
    assert!(
        frontier.iter().any(|mark| mark.author == writer_of(&c_key)),
        "the seal covers the edit and leaves b's outcome record out"
    );
    let tip = a.followed_tip().await;
    let first = publish_seal(&lineage, &a, sign_seal(&lineage, tip, frontier)).await;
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
    let unsealed = async || {
        let placed = a.replayed_positions().await.unwrap();
        assert_eq!(placed.len(), 2);
        placed.values().filter(|(_, sealed)| !sealed).count()
    };
    assert_eq!(unsealed().await, 1, "the seal holds the edit back");
    assert_eq!(items(&a).await, vec![vec![text("shared"), text("edited")]]);
    let covering = sign_seal(&lineage, first.successor().unwrap().unwrap(), record_marks);
    publish_seal(&lineage, &a, covering).await;
    finalizes_without_waiting(&lineage, &a).await;
    assert_eq!(unsealed().await, 0, "the next seal covers the record");
    assert_eq!(items(&a).await, vec![vec![text("shared"), text("edited")]]);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_replica_without_the_key_of_a_left_out_record_cuts_like_its_peers() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key, c_key) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = open_at_the_sealed_schema(&lineage, &dir, "a", &a_key).await;
    let b = open_at_the_sealed_schema(&lineage, &dir, "b", &b_key).await;
    let c = open_at_the_sealed_schema(&lineage, &dir, "c", &c_key).await;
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

    let whole = a.seal_frontier(lineage.domain, false).await.unwrap();
    let (record_marks, frontier): (Vec<_>, Vec<_>) = whole
        .into_iter()
        .partition(|mark| mark.author == writer_of(&b_key));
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
    finalizes_without_waiting(&lineage, &c).await;
    let cut = a.replayed_positions().await.unwrap();
    assert_eq!(
        c.replayed_positions().await.unwrap(),
        cut,
        "both replicas cut the same seal alike although one can't read the left-out record"
    );
    assert!(cut.values().any(|(_, sealed)| !sealed));

    c.install_key_epoch(first).await.unwrap();
    let covering = sign_seal(
        &lineage,
        left_out.successor().unwrap().unwrap(),
        record_marks,
    );
    for replica in [&a, &c] {
        publish_seal(&lineage, replica, covering.clone()).await;
        finalizes_without_waiting(&lineage, replica).await;
    }
    assert_eq!(
        c.replayed_positions().await.unwrap(),
        a.replayed_positions().await.unwrap()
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
    let lineage = Lineage::pinned(176);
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

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_left_out_frame_already_replayed_here_needs_no_retired_key_to_finalize() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key, c_key, d_key, r_key) = (
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
    );
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let c = open(&lineage, &dir, "c", &c_key).await;
    let d = open(&lineage, &dir, "d", &d_key).await;
    let r = open(&lineage, &dir, "r", &r_key).await;

    let items_first = KeyMaterial::new(lineage.scope("items"), 1, [40; 32]);
    let tags_scope = lineage.scope("tags");
    let tags_first = KeyMaterial::new(tags_scope, 1, [41; 32]);
    let tags_second = KeyMaterial::new(tags_scope, 2, [61; 32]);
    let tags_third = KeyMaterial::new(tags_scope, 3, [81; 32]);
    r.logout().await;
    r.install_key(items_first.clone()).await.unwrap();

    insert(&a, "base", "from a").await;
    {
        let sql = super::super::generations::session(&b).await;
        sql.run("BEGIN", vec![]).await.unwrap();
        super::super::generations::identity_insert(
            &sql,
            "INSERT INTO tags(key,label) VALUES(?,?)",
            vec![text("t1"), text("from b")],
        )
        .await
        .unwrap();
        sql.run("COMMIT", vec![]).await.unwrap();
    }
    for replica in [&a, &b, &c, &d] {
        replica
            .install_key_epoch(tags_second.clone())
            .await
            .unwrap();
    }
    receive(&lineage, (&b, &b_key), (&c, &c_key)).await;
    super::super::generations::write(&c, "UPDATE tags SET label='edited' WHERE key='t1'").await;
    for replica in [&a, &b, &c, &d] {
        replica.install_key_epoch(tags_third.clone()).await.unwrap();
    }
    receive(&lineage, (&b, &b_key), (&d, &d_key)).await;
    receive(&lineage, (&c, &c_key), (&d, &d_key)).await;
    super::super::generations::write(&d, "UPDATE tags SET label='edited again' WHERE key='t1'")
        .await;

    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    receive(&lineage, (&c, &c_key), (&a, &a_key)).await;
    receive(&lineage, (&d, &d_key), (&a, &a_key)).await;

    let from_a = frames_by(&lineage, (&a, &a_key), (&r, &r_key)).await;
    let from_b = frames_by(&lineage, (&b, &b_key), (&r, &r_key)).await;
    let from_c = frames_by(&lineage, (&c, &c_key), (&r, &r_key)).await;
    let from_d = frames_by(&lineage, (&d, &d_key), (&r, &r_key)).await;

    for frames in [from_a, from_b, from_c, from_d] {
        for status in r.receive_all(frames).await {
            status.unwrap();
        }
    }

    let frontier: Vec<_> = a
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author != writer_of(&b_key))
        .collect();
    assert!(
        frontier.iter().any(|mark| mark.author == writer_of(&c_key))
            && frontier.iter().any(|mark| mark.author == writer_of(&d_key)),
        "the seal covers c and d and leaves b's tags insert out"
    );
    let sealed = SignedSeal::sign(
        rocky_credentials::SealStatement {
            format: rocky_credentials::SEAL_FORMAT,
            scope: lineage.domain,
            tip: a.followed_tip().await,
            advances: frontier,
            abandoned: Vec::new(),
            action: SealAction::Continue {
                schema: lineage.definition(2).hash(),
            },
        },
        lineage.publisher(),
    )
    .unwrap();
    publish_seal(&lineage, &r, sealed.clone()).await;
    r.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        r.compaction_status(lineage.domain).await.unwrap().finalized,
        Some(sealed.id().unwrap()),
        "r finalizes the seal on items while tags is deferred without its key"
    );

    r.install_key_epoch(tags_first).await.unwrap();
    r.install_key_epoch(tags_second.clone()).await.unwrap();
    let tags_hex: String = encode(&tags_scope)
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let tags_id = scalar(
        &r,
        &format!("SELECT id FROM secure_scope_state WHERE scope=x'{tags_hex}'"),
    )
    .await;
    assert_eq!(
        scalar(
            &r,
            &format!("SELECT count(*) FROM secure_seal_bounds WHERE scope={tags_id}")
        )
        .await,
        0,
        "tags cannot verify the finalized seal while d's epoch-3 frame is still unreadable"
    );
    assert_eq!(
        scalar(
            &r,
            &format!("SELECT count(*) FROM secure_replayed WHERE scope={tags_id} AND era=1")
        )
        .await,
        2,
        "both b's left-out insert and c's edit are already replayed at era 1"
    );

    r.logout().await;
    r.install_key(items_first).await.unwrap();
    r.install_key_epoch(tags_second).await.unwrap();
    r.install_key_epoch(tags_third).await.unwrap();

    r.finalize_path(lineage.domain).await.unwrap();
    let status = r.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(
        status.waiting, None,
        "tags verifies the finalized seal without the retired epoch-1 key, since b's replayed insert already proves it changes rows"
    );
    assert_eq!(
        scalar(
            &r,
            &format!("SELECT count(*) FROM secure_seal_bounds WHERE scope={tags_id}")
        )
        .await,
        1,
        "tags records its seal bound at depth 1"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_after_a_close_abandons_what_the_close_left_out_of_a_removed_author() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [(a, a_key), (b, b_key), (c, c_key)] = a_peer_insert(&lineage, &dir).await;
    receive(&lineage, (&b, &b_key), (&a, &a_key)).await;
    receive(&lineage, (&a, &a_key), (&c, &c_key)).await;
    super::super::generations::identity_insert(
        &super::super::generations::session(&b).await,
        "INSERT INTO tags(key,label) VALUES(?,?)",
        vec![text("tag"), text("nobody has it")],
    )
    .await
    .unwrap();
    let edit = "UPDATE items SET title='removed' WHERE key='shared'";
    super::super::generations::write(&b, edit).await;
    for target in [(&a, &a_key), (&c, &c_key)] {
        let mut frames = frames_by(&lineage, (&b, &b_key), target).await;
        frames.retain(|frame| frame.scope().unwrap() == lineage.scope("items"));
        let received = target.0.receive(only(frames)).await.unwrap();
        assert_eq!(received, ReceiveStatus::Applied);
    }
    let edit = "UPDATE items SET title='on top' WHERE key='shared'";
    super::super::generations::write(&c, edit).await;
    receive(&lineage, (&c, &c_key), (&a, &a_key)).await;
    let stage = super::staging::candidate(&lineage, &a).await;
    a.publish_tip_statements(&stage.statements).await.unwrap();
    crate::tests::exchange_graphs(&a, &c, lineage.domain).await;
    let revocations = super::super::compaction::revoked_signers::node_revocation(
        &lineage,
        &b_key,
        rocky_credentials::RevocationMode::Lost,
        Vec::new(),
    );
    for (replica, key) in [(&a, &a_key), (&c, &c_key)] {
        switch_to(&lineage, replica, key, &stage).await;
        finalizes_without_waiting(&lineage, replica).await;
        replica.learn_revocations(&revocations).await.unwrap();
    }

    let tip = a.followed_tip().await;
    let contents = a.seal_contents(lineage.domain, tip, false).await.unwrap();
    let abandoned: Vec<_> = contents.abandoned.iter().map(|mark| mark.author).collect();
    assert_eq!(abandoned, [writer_of(&b_key)]);
    let seal = super::super::compaction::sign_contents(&lineage, tip, contents);
    let next = seal.successor().unwrap().unwrap();
    let statements = [
        TipStatement::Seal(seal),
        bookmark(&lineage, Some(tip), next),
    ];
    for replica in [&a, &c] {
        replica.receive_tip_statements(&statements).await.unwrap();
        finalizes_without_waiting(&lineage, replica).await;
        let open = "SELECT COUNT(*) FROM secure_replayed WHERE sealed=0 AND dropped IS NULL";
        assert_eq!(scalar(replica, open).await, 0, "the edit on top is final");
    }
}

async fn write_pair(
    lineage: &Lineage,
    replica: &Replica,
) -> (Commitment, EncryptedFrame, EncryptedFrame) {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    for statement in [
        "INSERT INTO items(key,title) VALUES('item','t')",
        "INSERT INTO tags(key,label) VALUES('tag','t')",
    ] {
        super::super::generations::identity_insert(&sql, statement, vec![])
            .await
            .unwrap();
    }
    let committed = sql.commit([93; 32]).await.unwrap().committed.unwrap();
    let mut frames = committed.frames;
    frames.sort_by_key(|frame| frame.scope().unwrap().table != lineage.scope("items").table);
    let [item, tag] = frames.try_into().ok().unwrap();
    (replica.transaction_of(committed.handle), item, tag)
}

#[tokio::test]
async fn inherited_members_wait_for_the_whole_transaction_across_a_migration() {
    for collision in [false, true] {
        let lineage = Lineage::pinned(91);
        let dir = Scratch::new().await;
        let [a, b, c, d] = [92, 93, 94, 95].map(|n| PrivateKey::from_bytes(&[n; 32]));
        let writer = open(&lineage, &dir, "writer", &a).await;
        let issuer = open(&lineage, &dir, "issuer", &b).await;
        let early = open(&lineage, &dir, "early", &c).await;
        let late = open(&lineage, &dir, "late", &d).await;
        let (txn, item, tag) = write_pair(&lineage, &writer).await;
        if collision {
            let existing = super::super::generations::identity_insert(
                &session(&issuer).await,
                "INSERT INTO tags(key,label) VALUES('tag','existing')",
                vec![],
            )
            .await
            .unwrap()
            .committed
            .unwrap()
            .frames
            .remove(0);
            for reader in [&early, &late] {
                reader.receive(existing.clone()).await.unwrap();
            }
        }
        let stage = super::staging::candidate(&lineage, &issuer).await;
        early
            .receive_tip_statements(&stage.statements[..1])
            .await
            .unwrap();
        assert_eq!(
            early.receive(item.clone()).await.unwrap(),
            ReceiveStatus::Held
        );
        let mut observers = Vec::new();
        for (reader, key) in [(&early, &c), (&late, &d)] {
            let mut observer = reader.observe_tables(None).unwrap();
            lineage
                .follow(reader, lineage.config(3, key), 3, &stage.statements)
                .await
                .unwrap();
            if key.public_key() == d.public_key() {
                reader.receive(item.clone()).await.unwrap();
            }
            assert!(
                items(reader).await.is_empty(),
                "a held half must not appear on migration"
            );
            assert_eq!(reader.transaction_outcome(txn).await.unwrap(), None);
            assert!(
                !reader
                    .seal_frontier(lineage.domain, false)
                    .await
                    .unwrap()
                    .iter()
                    .any(|mark| mark.author == writer_of(&a))
            );
            observers.push(observer.try_next().unwrap());
        }
        assert_eq!(
            observers[0].as_ref().map(|event| &event.tables),
            observers[1].as_ref().map(|event| &event.tables)
        );
        drop(early);
        let early = lineage
            .reopen(&dir.path().join("early.db"), &c, 2, 3)
            .await
            .unwrap();
        let waiting = early.held_changes().await.unwrap();
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].id, txn);
        assert_eq!(waiting[0].intents.len(), 1);
        assert!(items(&early).await.is_empty());
        assert_eq!(early.transaction_outcome(txn).await.unwrap(), None);
        let mut results = Vec::new();
        for reader in [&early, &late] {
            let mut observer = reader.observe_tables(None).unwrap();
            reader.receive(tag.clone()).await.unwrap();
            let event = observer
                .try_next()
                .unwrap()
                .map(|change| (change.tables, change.dropped));
            let outcome = reader.transaction_outcome(txn).await.unwrap();
            let expected = |sealed| {
                Some(if collision {
                    rocky_core::replay::TransactionOutcome::Dropped {
                        reason: rocky_core::replay::DropReason::Constraint,
                        sealed,
                    }
                } else {
                    rocky_core::replay::TransactionOutcome::Applied { sealed }
                })
            };
            assert_eq!(outcome, expected(false));
            assert_eq!(items(reader).await.len(), usize::from(!collision));
            let frontier = reader.seal_frontier(lineage.domain, false).await.unwrap();
            assert!(
                frontier
                    .iter()
                    .any(|mark| mark.author == writer_of(&a) && mark.sequence == 1)
            );
            seal(&lineage, reader).await;
            reader.finalize_path(lineage.domain).await.unwrap();
            assert_eq!(
                reader.transaction_outcome(txn).await.unwrap(),
                expected(true)
            );
            results.push((
                items(reader).await,
                scalar(reader, "SELECT COUNT(*) FROM tags").await,
                event,
                outcome,
                reader.transaction_outcome(txn).await.unwrap(),
            ));
        }
        assert_eq!(results[0], results[1]);
        drop(early);
        let reopened = lineage
            .reopen(&dir.path().join("early.db"), &c, 2, 3)
            .await
            .unwrap();
        assert_eq!(items(&reopened).await, results[0].0);
        assert_eq!(
            reopened.transaction_outcome(txn).await.unwrap(),
            results[0].4
        );
    }
}

#[tokio::test]
async fn inherited_transfers_skip_an_unknown_epoch() {
    let lineage = Lineage::pinned(96);
    let dir = Scratch::new().await;
    let [a, b] = [97, 98].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    writer
        .install_key_epoch(KeyMaterial::new(lineage.scope("items"), 2, [7; 32]))
        .await
        .unwrap();
    let (_, item, _) = write_pair(&lineage, &writer).await;
    let stage = super::staging::candidate(&lineage, &reader).await;
    lineage
        .follow(&reader, lineage.config(3, &b), 3, &stage.statements)
        .await
        .unwrap();
    reader.receive_held_frames(vec![item]).await.unwrap();
    assert_eq!(
        scalar(&reader, "SELECT COUNT(*) FROM secure_operations").await,
        0
    );
}

#[tokio::test]
async fn inherited_transfers_accept_a_pruned_position() {
    let lineage = Lineage::pinned(96);
    let dir = Scratch::new().await;
    let [a, b] = [97, 98].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    let (_, item, tag) = write_pair(&lineage, &writer).await;
    let stage = super::staging::candidate(&lineage, &reader).await;
    lineage
        .follow(&reader, lineage.config(3, &b), 3, &stage.statements)
        .await
        .unwrap();
    reader
        .receive_held_frames(vec![item.clone(), tag])
        .await
        .unwrap();
    seal(&lineage, &reader).await;
    reader.finalize_path(lineage.domain).await.unwrap();
    for table in ["items", "tags"] {
        reader
            .set_retention_policy(
                lineage.scope(table),
                crate::RetentionPolicy {
                    copies: 0,
                    window: 0,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
    reader.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        reader.receive(item.clone()).await.unwrap(),
        ReceiveStatus::Pruned
    );
    reader.receive_held_frames(vec![item]).await.unwrap();
    assert_eq!(items(&reader).await.len(), 1);
}

#[cfg(not(target_family = "wasm"))]
mod returning;
