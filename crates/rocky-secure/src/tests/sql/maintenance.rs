use super::*;

async fn buffered(
    replica: &EncryptedReplica<TypedRows>,
    scope: ResourceScope,
) -> SecureSql<TypedRows> {
    replica
        .session([scope].into())
        .await
        .unwrap()
        .sql(SqlOptions {
            acknowledge: crate::CommitClass::Buffered,
            ..SqlOptions::default()
        })
        .await
        .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn failed_flush_keeps_sql_maintenance_queued_until_retry() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let replica = t
        .open(
            &dir.path().join("failed.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let sql = buffered(&replica, t.items).await;
    insert(&sql, "INSERT INTO items VALUES('a','first',0)", vec![])
        .await
        .unwrap();
    replica.fail_flushes(1).await;
    assert!(replica.flush().await.is_err());
    assert!(!replica.maintain().await);
    assert!(replica.maintenance_queued(t.items).await);
    replica.flush().await.unwrap();
    assert!(replica.maintain().await);
    assert!(!replica.maintenance_queued(t.items).await);
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn commit_during_flush_keeps_current_state_out_of_maintenance() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let replica = t
        .open(
            &dir.path().join("concurrent.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let sql = buffered(&replica, t.items).await;
    insert(&sql, "INSERT INTO items VALUES('a','first',0)", vec![])
        .await
        .unwrap();
    let (entered, resume) = replica.pause_flush().await;
    let flush = replica.flush();
    tokio::pin!(flush);
    tokio::select! {
        result = &mut flush => panic!("flush did not pause: {result:?}"),
        result = entered => result.unwrap(),
    }
    let write = sql
        .run("UPDATE items SET title='second' WHERE key='a'", vec![])
        .await;
    resume.send(()).unwrap();
    write.unwrap();
    flush.await.unwrap();
    assert!(!replica.maintain().await);
    assert!(replica.maintenance_queued(t.items).await);
    replica.flush().await.unwrap();
    assert!(replica.maintain().await);
    assert!(!replica.maintenance_queued(t.items).await);
    assert_eq!(
        select(&sql, "SELECT title FROM items").await,
        vec![vec![text("second")]]
    );
}

#[cfg(not(target_family = "wasm"))]
async fn learn_keys_or_credentials_while_the_writer_is_released(
    replica: &EncryptedReplica<TypedRows>,
) {
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .authority += 1;
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn authority_change_during_flush_leaves_held_listing_current() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let replica = t
        .open(
            &dir.path().join("authority.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let sql = buffered(&replica, t.items).await;
    insert(&sql, "INSERT INTO items VALUES('a','first',0)", vec![])
        .await
        .unwrap();
    let (entered, resume) = replica.pause_flush().await;
    let listing = replica.held_changes();
    tokio::pin!(listing);
    tokio::select! {
        result = &mut listing => panic!("listing did not flush: {result:?}"),
        result = entered => result.unwrap(),
    }
    learn_keys_or_credentials_while_the_writer_is_released(&replica).await;
    resume.send(()).unwrap();
    assert!(listing.await.unwrap().is_empty());
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_flush_wait_overtaken_by_a_commit_flushes_it_without_releasing_the_lock() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let replica = t
        .open(
            &dir.path().join("overtaken.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let sql = buffered(&replica, t.items).await;
    insert(&sql, "INSERT INTO items VALUES('a','first',0)", vec![])
        .await
        .unwrap();
    let (entered, resume) = replica.pause_flush().await;
    let listing = replica.held_changes();
    tokio::pin!(listing);
    tokio::select! {
        result = &mut listing => panic!("listing did not flush: {result:?}"),
        result = entered => result.unwrap(),
    }
    insert(&sql, "INSERT INTO items VALUES('b','second',0)", vec![])
        .await
        .unwrap();
    let (entered, resume_overtaken) = replica.pause_flush().await;
    resume.send(()).unwrap();
    tokio::select! {
        result = &mut listing => panic!("listing returned before the overtaking commit was durable: {result:?}"),
        result = entered => result.unwrap(),
    }
    assert!(
        replica.inner.held(),
        "the lock was free while the overtaking commit flushed, so a writer committing back to back keeps the wait from ever finishing"
    );
    resume_overtaken.send(()).unwrap();
    assert!(listing.await.unwrap().is_empty());
    assert_eq!(
        select(&sql, "SELECT key FROM items ORDER BY key").await,
        vec![vec![text("a")], vec![text("b")]]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn flushed_commit_defers_maintenance_until_driver_runs() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let replica = t
        .open(
            &dir.path().join("flushed.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let sql = sql(&replica, &[t.items]).await;
    insert(&sql, "INSERT INTO items VALUES('a','first',0)", vec![])
        .await
        .unwrap();
    assert!(replica.maintenance_queued(t.items).await);
    assert!(replica.maintain().await);
    assert!(!replica.maintenance_queued(t.items).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn failed_flushed_commit_retains_maintenance_for_driver_retry() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let replica = t
        .open(
            &dir.path().join("failed-flushed.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let sql = sql(&replica, &[t.items]).await;
    replica.fail_flushes(1).await;
    assert!(
        insert(&sql, "INSERT INTO items VALUES('a','first',0)", vec![])
            .await
            .is_err()
    );
    assert!(replica.maintenance_queued(t.items).await);
    assert!(!replica.maintain().await);
    replica.flush().await.unwrap();
    assert!(replica.maintain().await);
    assert!(!replica.maintenance_queued(t.items).await);
    assert_eq!(
        select(&sql, "SELECT title FROM items").await,
        vec![vec![text("first")]]
    );
}

#[cfg(feature = "qualification")]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn sql_status_checks_use_interactive_acquisitions() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let replica = t
        .open(
            &dir.path().join("status.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let session = replica.session([t.items].into()).await.unwrap();
    let sql = session.sql(SqlOptions::default()).await.unwrap();
    let measurements = replica.lock_measurements();
    for interactive in [false, true] {
        measurements.start();
        let status = if interactive {
            sql.status().await
        } else {
            session.status().await
        }
        .unwrap();
        assert!(status.writable.contains(&t.items));
        let snapshot = measurements.stop();
        assert_eq!(snapshot.holders.len(), 1, "{snapshot:?}");
        assert_eq!(
            snapshot.holders.keys().next().unwrap().1,
            if interactive {
                "Interactive"
            } else {
                "Background"
            }
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn orphaned_pulled_payload_cleanup_is_bounded_and_resumes_after_reopen() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("orphaned-pull.db");
    let node = PrivateKey::new();
    let mut replica = t.open(&path, &node, t.full(), &[t.items]).await;
    {
        let mut inner = replica.inner.lock(crate::replica::Class::Background).await;
        transaction!(@without_wal_checkpoint inner, |inner| {
            for key in 1..=9u8 {
                inner.conn.execute("INSERT INTO secure_pulled_rows VALUES(999,?,?)", [vec![key; 32], vec![]]).await?;
                inner.conn.execute("INSERT INTO secure_pulled_stubs VALUES(999,?,0)", [vec![key; 32]]).await?;
                inner.conn.execute("INSERT INTO secure_pulled_pages VALUES(999,?,NULL,?)", [vec![key; 32], vec![0; 64]]).await?;
            }
            Ok(())
        }).unwrap();
    }
    let count = |replica: EncryptedReplica<TypedRows>| async move {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        let records = crate::storage::rows(&inner.conn, "SELECT (SELECT count(*) FROM secure_pulled_rows)+(SELECT count(*) FROM secure_pulled_stubs)+(SELECT count(*) FROM secure_pulled_pages)").await.unwrap();
        match records.as_slice() {
            [row] => match row.as_slice() {
                [SqlValue::Integer(count)] => *count,
                _ => panic!("count"),
            },
            _ => panic!("count"),
        }
    };
    let mut before = 27;
    let mut reopened = false;
    let mut steps = 0;
    loop {
        let measurements = replica.lock_measurements();
        measurements.start();
        let more = replica.maintenance_step_for_test().await.unwrap();
        let measured = measurements.stop();
        let work: u64 = measured
            .holders
            .values()
            .flat_map(|holder| holder.units.get("maintenance_record").into_iter().flatten())
            .map(|(rows, _)| rows)
            .sum();
        assert!(work <= 1, "one input record per acquisition");
        let after = count(replica.clone()).await;
        assert!(before - after <= 1, "one payload deletion per acquisition");
        before = after;
        steps += 1;
        assert!(steps < 100);
        if !reopened && after == 23 {
            drop(replica);
            replica = t.open(&path, &node, t.full(), &[t.items]).await;
            reopened = true;
        }
        if !more {
            break;
        }
    }
    assert!(reopened);
    assert_eq!(before, 0);
    replica.audit(t.items).await.unwrap();
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(flavor = "current_thread")]
async fn a_link_scope_token_waits_for_its_flush_without_blocking_the_executor() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let replica = t
        .open(
            &dir.path().join("token.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let sql = buffered(&replica, t.items).await;
    insert(&sql, "INSERT INTO items VALUES('a','first',0)", vec![])
        .await
        .unwrap();
    let (entered, resume) = replica.pause_flush().await;
    let release_a_blocked_executor = resume.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(30));
        let _ = release_a_blocked_executor.send(());
    });
    let token = crate::network::link::scope_token(&replica, t.items);
    tokio::pin!(token);
    tokio::select! {
        biased;
        result = &mut token => panic!("the flush blocked the executor until it ended: {result:?}"),
        result = entered => result.unwrap(),
    }
    resume.send(()).unwrap();
    token.await.unwrap();
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(flavor = "current_thread")]
async fn scope_tokens_batch_matches_individual_scope_token() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let scopes: Vec<ResourceScope> = (0..crate::network::link::SIGNAL_SCOPES)
        .map(|i| ResourceScope {
            table: rocky_core::commitment("batch.scope", &(i as u64).to_le_bytes()),
            ..t.items
        })
        .collect();
    let replica = t
        .open(
            &dir.path().join("batch_tokens.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let mut single = Vec::with_capacity(scopes.len());
    for &scope in &scopes {
        let token = crate::network::link::scope_token(&replica, scope)
            .await
            .unwrap();
        single.push((scope, token));
    }
    let batched = crate::network::link::scope_tokens(&replica, &scopes)
        .await
        .unwrap();
    assert_eq!(batched, single);
    assert!(
        crate::network::link::scope_tokens(&replica, &[])
            .await
            .unwrap()
            .is_empty()
    );
}
