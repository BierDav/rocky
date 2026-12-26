use super::compaction::{Replica, follow_main, open};
use super::generations::{Lineage, select, session, text};
use super::*;
use rocky_core::SqlValue;

async fn begin_two(sql: &crate::SecureSql<rocky_core::TypedRows>) -> Vec<rocky_core::RowIdentity> {
    sql.run("BEGIN", vec![]).await.unwrap();
    let mut identities = Vec::new();
    for name in ["one", "two"] {
        let id = sql.next_id("items").await.unwrap();
        identities.push(id);
        sql.run(
            "INSERT INTO items(key,title,id) VALUES(?,?,?)",
            vec![text(name), text(name), id.sql()],
        )
        .await
        .unwrap();
    }
    identities
}
async fn snapshot(replica: &Replica) -> Vec<(String, Vec<Vec<SqlValue>>)> {
    super::compaction::audit::snapshot(replica).await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_failed_sql_commit_changes_nothing_and_the_same_handle_retries_once() {
    let lineage = Lineage::pinned(199);
    let dir = Scratch::new().await;
    let node = PrivateKey::from_bytes(&[200; 32]);
    let replica = open(&lineage, &dir, "author", &node).await;
    follow_main(&lineage, &replica).await;
    let before = snapshot(&replica).await;
    let revision = replica.stored_and_memory_revision().await;
    let context = replica.schema_context().await;
    let observer = replica.observe_revision();
    let mut tables = replica.observe_tables(Some(&["items"])).unwrap();
    replica.fail_next_sql_commit().await;
    let sql = session(&replica).await;
    let ids = begin_two(&sql).await;
    assert!(matches!(
        sql.commit([201; 32]).await,
        Err(Error::InjectedFailure)
    ));
    assert_eq!(snapshot(&replica).await, before);
    assert_eq!(replica.stored_and_memory_revision().await, revision);
    assert_eq!(replica.schema_context().await, context);
    assert!(!observer.has_changed().unwrap());
    assert_eq!(tables.try_next().unwrap(), None);
    assert_eq!(begin_two(&sql).await, ids);
    let committed = sql.commit([201; 32]).await.unwrap().committed.unwrap();
    let head = |state: &[(String, Vec<Vec<SqlValue>>)]| {
        state
            .iter()
            .find(|(name, _)| name == "secure_admission_context")
            .map(|(_, rows)| rows.clone())
    };
    assert_ne!(
        head(&snapshot(&replica).await),
        head(&before),
        "the commit stages a new admission head, so the failed attempt verified one and rolled it back"
    );
    assert_eq!(committed.handle, [201; 32]);
    assert_eq!(committed.frames.len(), 1);
    assert!(observer.has_changed().unwrap());
    assert!(tables.try_next().unwrap().is_some());
    let rows = vec![
        vec![ids[0].sql(), text("one")],
        vec![ids[1].sql(), text("two")],
    ];
    assert_eq!(
        select(&replica, "SELECT id,title FROM items ORDER BY key").await,
        rows
    );
    replica.audit(lineage.scope("items")).await.unwrap();
    drop(sql);
    drop(replica);
    let reopened = lineage
        .reopen(&dir.path().join("author.db"), &node, 3, 3)
        .await
        .unwrap();
    assert_eq!(
        select(&reopened, "SELECT id,title FROM items ORDER BY key").await,
        rows
    );
    reopened.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn quarantining_a_frame_rolls_back_its_drop_and_preserves_other_notifications() {
    let lineage = Lineage::pinned(202);
    let dir = Scratch::new().await;
    let receiver = open(&lineage, &dir, "receiver", &PrivateKey::new()).await;
    let mut frames = Vec::new();
    for name in ["accepted", "quarantined"] {
        let source = open(&lineage, &dir, name, &PrivateKey::new()).await;
        let sql = session(&source).await;
        begin_two(&sql).await;
        let committed = sql.commit([202; 32]).await.unwrap().committed.unwrap();
        assert_eq!(committed.frames.len(), 1);
        frames.extend(committed.frames);
    }
    let failing = frames[1].id().unwrap();
    receiver
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .poisoned
        .insert(failing);
    let mut observer = receiver.observe_tables(None).unwrap();
    for received in receiver.receive_all(frames).await {
        received.unwrap();
    }
    assert_eq!(
        super::compaction::scalar(&receiver, "SELECT COUNT(*) FROM secure_quarantine").await,
        1
    );
    let change = observer.try_next().unwrap().unwrap();
    assert!(change.tables.contains("items"));
    assert!(change.dropped.is_empty(), "{change:?}");
}

#[tokio::test]
async fn a_waiting_bundle_rolls_back_its_drop_and_preserves_earlier_changes() {
    use crate::replica::bundle::WAIT_AFTER_REPLAY;
    let lineage = Lineage::pinned(204);
    let dir = Scratch::new().await;
    let receiver = open(&lineage, &dir, "receiver", &PrivateKey::new()).await;
    let mut frames = Vec::new();
    let mut waiting = [0; 32];
    for name in ["accepted", "waiting"] {
        let source = open(&lineage, &dir, name, &PrivateKey::new()).await;
        let sql = session(&source).await;
        begin_two(&sql).await;
        let committed = sql.commit([202; 32]).await.unwrap().committed.unwrap();
        waiting = source.transaction_of(committed.handle);
        frames.extend(committed.frames);
    }
    let mut observer = receiver.observe_tables(None).unwrap();
    WAIT_AFTER_REPLAY.with(|txn| txn.set(Some(waiting)));
    let received = receiver.receive_all(frames).await;
    WAIT_AFTER_REPLAY.with(|txn| txn.set(None));
    for status in received {
        status.unwrap();
    }
    assert_eq!(receiver.transaction_outcome(waiting).await.unwrap(), None);
    let change = observer.try_next().unwrap().unwrap();
    assert!(change.tables.contains("items"));
    assert!(change.dropped.is_empty(), "{change:?}");
}
