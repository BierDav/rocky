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

async fn checked_root(replica: &Replica, scope: ResourceScope) -> Commitment {
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .checked_sync_root(Some(scope))
        .await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn sync_roots_recount_after_a_user_savepoint_and_a_failed_bundle_commit() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "bundles", &PrivateKey::new()).await;
    let scope = lineage.scope("items");
    let sql = session(&replica).await;
    let empty = checked_root(&replica, scope).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    sql.run("SAVEPOINT tentative", vec![]).await.unwrap();
    let id = sql.next_id("items").await.unwrap();
    sql.run(
        "INSERT INTO items(key,title,id) VALUES('gone','gone',?)",
        vec![id.sql()],
    )
    .await
    .unwrap();
    sql.run("ROLLBACK TO tentative", vec![]).await.unwrap();
    sql.run("RELEASE tentative", vec![]).await.unwrap();
    sql.commit([33; 32]).await.unwrap();
    assert_eq!(checked_root(&replica, scope).await, empty);
    replica.fail_next_sql_commit().await;
    begin_two(&sql).await;
    assert!(matches!(
        sql.commit([34; 32]).await,
        Err(Error::InjectedFailure)
    ));
    assert_eq!(checked_root(&replica, scope).await, empty);
    begin_two(&sql).await;
    sql.commit([34; 32]).await.unwrap();
    assert_ne!(checked_root(&replica, scope).await, empty);
}

async fn limit_root_queue(replica: &Replica, limit: usize) {
    use crate::replica::sync_roots::recount_instead_of_queueing;
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner
        .conn
        .execute("DROP TRIGGER temp.secure_sync_overflow", ())
        .await
        .unwrap();
    inner
        .conn
        .execute(recount_instead_of_queueing(limit), ())
        .await
        .unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn root_queue_overflow_rolls_back_to_the_exact_savepoint_prefix() {
    use crate::replica::sync_roots::{CHANGES, RECOUNTED};
    use crate::storage::rows;
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "savepoint", &PrivateKey::new()).await;
    let scope = lineage.scope("items");
    super::compaction::insert(&replica, "kept", "row").await;
    let original = checked_root(&replica, scope).await;
    limit_root_queue(&replica, 3).await;
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let conn = &inner.conn;
    let queued = "SELECT rowid,* FROM secure_sync_changes ORDER BY rowid";
    let markers = "SELECT scope FROM secure_sync_recounts";
    conn.execute("SAVEPOINT outer_write", ()).await.unwrap();
    conn.execute("UPDATE secure_operations SET status='pending'", ())
        .await
        .unwrap();
    let prefix = rows(conn, queued).await.unwrap();
    assert_eq!(prefix.len(), 2);
    assert!(rows(conn, markers).await.unwrap().is_empty());
    conn.execute("SAVEPOINT overflow", ()).await.unwrap();
    conn.execute("UPDATE secure_operations SET status='applied'", ())
        .await
        .unwrap();
    assert!(rows(conn, queued).await.unwrap().is_empty());
    assert_eq!(
        rows(conn, markers).await.unwrap(),
        vec![vec![SqlValue::Blob(crate::encode(&scope).unwrap())]]
    );
    conn.execute("ROLLBACK TO overflow", ()).await.unwrap();
    conn.execute("RELEASE overflow", ()).await.unwrap();
    assert_eq!(
        rows(conn, queued).await.unwrap(),
        prefix,
        "rollback must restore the deleted queue prefix"
    );
    assert!(
        rows(conn, markers).await.unwrap().is_empty(),
        "rollback must remove the recount marker"
    );
    CHANGES.set(0);
    RECOUNTED.set(0);
    inner.finish_sync_roots().await.unwrap();
    assert_eq!((CHANGES.get(), RECOUNTED.get()), (2, 0));
    assert_ne!(inner.checked_sync_root(Some(scope)).await, original);
    conn.execute("ROLLBACK TO outer_write", ()).await.unwrap();
    conn.execute("RELEASE outer_write", ()).await.unwrap();
    assert!(rows(conn, queued).await.unwrap().is_empty());
    assert!(rows(conn, markers).await.unwrap().is_empty());
    assert_eq!(inner.checked_sync_root(Some(scope)).await, original);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn root_queue_overflow_rolls_back_with_a_failed_sql_commit() {
    use super::compaction::scalar;
    use crate::replica::sync_roots::{CHANGES, RECOUNTED};
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "failed-overflow", &PrivateKey::new()).await;
    let scope = lineage.scope("items");
    super::compaction::insert(&replica, "kept", "row").await;
    let original = checked_root(&replica, scope).await;
    limit_root_queue(&replica, 1).await;
    let sql = session(&replica).await;
    replica.fail_next_sql_commit().await;
    let ids = begin_two(&sql).await;
    CHANGES.set(0);
    RECOUNTED.set(0);
    assert!(matches!(
        sql.commit([35; 32]).await,
        Err(Error::InjectedFailure)
    ));
    assert!(
        RECOUNTED.get() >= 2,
        "the failed commit must have recounted both frames"
    );
    assert_eq!(CHANGES.get(), 0);
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_sync_recounts").await,
        0,
        "failed commit left a recount marker"
    );
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_sync_changes").await,
        0
    );
    assert_eq!(
        checked_root(&replica, scope).await,
        original,
        "failed commit kept the recounted root"
    );
    assert_eq!(begin_two(&sql).await, ids);
    sql.commit([35; 32]).await.unwrap();
    assert_ne!(checked_root(&replica, scope).await, original);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_reset_replay_recounts_a_scope_instead_of_queueing_every_change() {
    use crate::replica::sync_roots::RECOUNTED;
    const LIMIT: usize = 64;
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "replay", &PrivateKey::new()).await;
    let scope = lineage.scope("items");
    follow_main(&lineage, &replica).await;
    for index in 0..160 {
        super::compaction::insert(&replica, &format!("key{index}"), "row").await;
    }
    let before = checked_root(&replica, scope).await;
    limit_root_queue(&replica, LIMIT).await;
    {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        for sql in [
            "CREATE TEMP TABLE root_peak(rows INTEGER)",
            "INSERT INTO root_peak VALUES(0)",
            "CREATE TEMP TRIGGER observe_root_queue BEFORE INSERT ON secure_sync_changes BEGIN UPDATE root_peak SET rows=max(rows,1+(SELECT count(*) FROM secure_sync_changes)); END",
        ] {
            inner.conn.execute(sql, ()).await.unwrap();
        }
        RECOUNTED.set(0);
    }
    replica.replay_from_peers_for_test(scope).await;
    let peak = super::compaction::scalar(&replica, "SELECT rows FROM root_peak").await;
    assert_eq!(peak, LIMIT as i64, "the queue stops growing at its limit");
    assert!(RECOUNTED.get() >= 160, "the reset scope was recounted");
    for table in ["secure_sync_changes", "secure_sync_recounts"] {
        let count = format!("SELECT count(*) FROM {table}");
        assert_eq!(super::compaction::scalar(&replica, &count).await, 0);
    }
    assert_eq!(checked_root(&replica, scope).await, before);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_late_row_that_rewinds_many_later_rows_queues_only_its_own_root_changes() {
    use super::compaction::{insert, scalar, sync};
    use crate::replica::sync_roots::{CHANGES, RECOUNTED};
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let host = open(&lineage, &dir, "host", &PrivateKey::new()).await;
    let device = open(&lineage, &dir, "device", &key).await;
    follow_main(&lineage, &host).await;
    sync(&lineage, &host, &device, &key).await;
    insert(&host, "late", "row").await;
    for index in 0..40 {
        insert(&device, &format!("key{index}"), "row").await;
    }
    {
        let inner = device.inner.lock(crate::replica::Class::Background).await;
        for sql in [
            "CREATE TEMP TABLE rewound(hash BLOB)",
            "CREATE TEMP TRIGGER observe_rewind AFTER DELETE ON main.secure_replayed BEGIN INSERT INTO rewound VALUES(OLD.hash); END",
        ] {
            inner.conn.execute(sql, ()).await.unwrap();
        }
    }
    CHANGES.set(0);
    RECOUNTED.set(0);
    sync(&lineage, &host, &device, &key).await;
    assert!(scalar(&device, "SELECT count(*) FROM rewound").await >= 40);
    assert!((1..=4).contains(&CHANGES.get()), "{}", CHANGES.get());
    assert_eq!(RECOUNTED.get(), 0);
    checked_root(&device, lineage.scope("items")).await;
}
