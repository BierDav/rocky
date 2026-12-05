use super::super::compaction::{Replica, scalar};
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

async fn frames_by(
    lineage: &Lineage,
    author: (&Replica, &PrivateKey),
    target: (&Replica, &PrivateKey),
) -> Vec<EncryptedFrame> {
    let (source, author_key) = author;
    let (target, target_key) = target;
    let credentials = lineage.credentials(2, target_key);
    source
        .admit_peer(
            target_key.public_key(),
            &credentials,
            target.followed_tip().await,
        )
        .await
        .unwrap();
    source
        .range_page(
            target_key.public_key(),
            &credentials,
            &target.frontier(lineage.scope("items")).await.unwrap(),
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap()
        .frames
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

async fn edit_of_a_peer_insert(lineage: &Lineage, dir: &Scratch) -> [(Replica, PrivateKey); 3] {
    let (a_key, b_key, c_key) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = open(lineage, dir, "a", &a_key).await;
    let b = open(lineage, dir, "b", &b_key).await;
    let c = open(lineage, dir, "c", &c_key).await;
    insert(&a, "base", "sealed").await;
    insert(&b, "shared", "from b").await;
    receive(lineage, (&b, &b_key), (&c, &c_key)).await;
    super::super::generations::write(&c, "UPDATE items SET title='edited' WHERE key='shared'")
        .await;
    [(a, a_key), (b, b_key), (c, c_key)]
}

fn shared(title: &str) -> Vec<Vec<SqlValue>> {
    vec![
        vec![text("base"), text("sealed")],
        vec![text("shared"), text(title)],
    ]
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
    assert_eq!(
        items(&a).await,
        shared("edited"),
        "the edit waiting on its insert at the close lands in the successor once both apply"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_peer_that_applied_the_insert_before_a_close_over_its_edit_keeps_the_edit() {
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
    switch_to(&lineage, &c, &c_key, &stage).await;
    finalizes_without_waiting(&lineage, &c).await;
    assert_eq!(
        items(&c).await,
        shared("edited"),
        "a seal that covers the edit but not its insert finalizes the edit after the insert"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_edit_built_on_a_waiting_edit_follows_it_into_the_successor() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [(a, a_key), (b, b_key), (c, c_key)] = edit_of_a_peer_insert(&lineage, &dir).await;
    let d_key = PrivateKey::new();
    let d = open(&lineage, &dir, "d", &d_key).await;
    receive(&lineage, (&b, &b_key), (&d, &d_key)).await;
    receive(&lineage, (&c, &c_key), (&d, &d_key)).await;
    super::super::generations::write(
        &d,
        "UPDATE items SET title='edited again' WHERE key='shared'",
    )
    .await;
    let dependency = frames_by(&lineage, (&b, &b_key), (&a, &a_key)).await;
    for author in [(&c, &c_key), (&d, &d_key)] {
        assert!(
            receive(&lineage, author, (&a, &a_key))
                .await
                .into_iter()
                .all(|status| status == ReceiveStatus::PendingDependencies)
        );
    }

    let stage = close_covering(&lineage, &a, &[&c_key, &d_key]).await;
    switch_to(&lineage, &a, &a_key, &stage).await;
    for status in a.receive_all(dependency).await {
        status.unwrap();
    }
    a.recover_locally().await.unwrap();
    finalizes_without_waiting(&lineage, &a).await;
    assert_eq!(
        items(&a).await,
        shared("edited again"),
        "a covered frame that depends on one ordered after the seal is ordered after it too"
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
