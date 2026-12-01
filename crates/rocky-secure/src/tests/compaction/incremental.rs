use super::*;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn failed_incremental_finalization_rolls_back_rows_positions_drops_and_revision() {
    let lineage = Lineage::pinned(205);
    let dir = Scratch::new().await;
    let replica = open(
        &lineage,
        &dir,
        "rollback",
        &PrivateKey::from_bytes(&[206; 32]),
    )
    .await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "live", "original").await;
    insert(&replica, "dead", "original").await;
    delete(&replica, "dead").await;
    let frontier = replica.seal_frontier(lineage.domain, false).await.unwrap();
    let tip = replica.followed_tip().await;
    update(&replica, "live", "excluded").await;
    let scope = lineage.scope("items");
    replica.defer_finalization_for_test(scope, true).await;
    publish_seal(&lineage, &replica, sign_seal(&lineage, tip, frontier)).await;
    replica.defer_finalization_for_test(scope, false).await;
    let before = super::audit::snapshot(&replica).await;
    replica.inject_failure(0, 1).await;
    assert!(matches!(
        replica.finalize_path(lineage.domain).await,
        Err(Error::InjectedFailure)
    ));
    assert_eq!(super::audit::snapshot(&replica).await, before);
    replica.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        titles(&replica).await,
        vec![vec![text("live"), text("excluded")]]
    );
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_finalization_rows").await,
        0
    );
    replica.audit(scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compacting_the_compacted_seal_again_waits_for_a_write() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "again", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "one", "one").await;
    seal(&lineage, &replica).await;
    crate::replica::take_compacted_to();
    let first = replica.compact(lineage.domain, 0).await.unwrap();
    assert!(first.compacted.is_some());
    assert_eq!(crate::replica::take_compacted_to(), 1);
    let unchanged = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        crate::replica::take_compacted_to(),
        0,
        "nothing written since the seal was compacted, so it is not compacted again"
    );
    assert_eq!(unchanged.compacted, first.compacted);
    assert_eq!(unchanged.finalized, first.finalized);
    insert(&replica, "two", "two").await;
    let after_write = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        crate::replica::take_compacted_to(),
        1,
        "a write since the last compaction compacts the seal again"
    );
    assert_eq!(after_write.compacted, first.compacted);
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(crate::replica::take_compacted_to(), 0);
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .invalidate_context();
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        crate::replica::take_compacted_to(),
        1,
        "a changed replica context compacts the seal again"
    );
    replica.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_while_compaction_is_unlocked_compacts_the_seal_again() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "unlocked", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "one", "one").await;
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    crate::replica::take_compacted_to();
    replica.bump_authority_for_test().await;
    let (reached, resume) = replica.pause_base_prepare().await;
    let compact = replica.compact(lineage.domain, 0);
    let interleave = async {
        reached.await.unwrap();
        insert(&replica, "two", "two").await;
        resume.send(()).unwrap();
    };
    let (report, ()) = tokio::join!(compact, interleave);
    report.unwrap();
    assert_eq!(
        crate::replica::take_compacted_to(),
        1,
        "a credential change compacts the seal again"
    );
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        crate::replica::take_compacted_to(),
        1,
        "a write made while the last compaction was unlocked compacts the seal again"
    );
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(crate::replica::take_compacted_to(), 0);
    replica.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_committed_sql_write_keeps_the_replica_context_and_a_rolled_back_one_drops_it() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "kept", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "one", "one").await;
    let before = replica.context_epoch().await;
    insert(&replica, "two", "two").await;
    assert_eq!(
        replica.context_epoch().await,
        before,
        "a committed SQL write keeps the caches it wrote through"
    );
    let rolled_back = session(&replica).await;
    rolled_back.run("BEGIN", vec![]).await.unwrap();
    rolled_back
        .run(
            "UPDATE items SET title=? WHERE key=?",
            vec![text("dropped"), text("one")],
        )
        .await
        .unwrap();
    rolled_back.run("ROLLBACK", vec![]).await.unwrap();
    assert_ne!(
        replica.context_epoch().await,
        before,
        "a rolled-back SQL write drops what it may have cached"
    );
    insert(&replica, "three", "three").await;
    assert_eq!(
        titles(&replica).await,
        vec![
            vec![text("one"), text("one")],
            vec![text("three"), text("three")],
            vec![text("two"), text("two")],
        ]
    );
    replica.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_base_compacted_after_committed_sql_writes_replaces_the_remembered_one() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "rebased", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    let items = lineage.scope("items");
    insert(&replica, "one", "one").await;
    let first = seal(&lineage, &replica).await.id().unwrap();
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(replica.scope_base_seal(items).await, Some(first));
    assert!(replica.blockers().await.unwrap().is_empty());
    insert(&replica, "two", "two").await;
    assert_eq!(replica.scope_base_seal(items).await, Some(first));
    let second = seal(&lineage, &replica).await.id().unwrap();
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(second));
    assert_eq!(
        replica.scope_base_seal(items).await,
        Some(second),
        "the base read after a committed write and a compaction is the new one"
    );
    assert!(replica.blockers().await.unwrap().is_empty());
    replica.audit(items).await.unwrap();
}
