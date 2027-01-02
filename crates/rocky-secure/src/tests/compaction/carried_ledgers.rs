use super::*;
use crate::replica::lock::WorkUnit::TransitionLedgerRecord;

fn reread(replica: &Replica) -> u64 {
    replica.lock_measurements().work_snapshot()[TransitionLedgerRecord as usize]
}

const LEDGER: &str =
    "SELECT scope,author,signer,sequence FROM secure_identity_ledger ORDER BY scope,author";

async fn ledger(replica: &Replica) -> Vec<Vec<SqlValue>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::rows(&inner.conn, LEDGER).await.unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Reseed {
    Tracked,
    Untracked,
}

async fn ledger_after(
    replica: &Replica,
    domain: rocky_core::Scope,
    reseed: Reseed,
    change: &str,
    tip: Option<TipId>,
) -> Vec<Vec<SqlValue>> {
    let mut inner = replica.inner.lock(crate::replica::Class::Background).await;
    let graphs = inner.graphs.clone();
    let before = inner.workspace.tip;
    let mut seen = None;
    let result: Result<(), Error> = transaction!(inner, |inner| {
        if reseed == Reseed::Tracked {
            inner.track_seeded_ledgers(&graphs, before);
        }
        inner.conn.execute(change, ()).await?;
        inner.workspace.tip = tip.unwrap_or(before);
        inner.reseed_domain_ledgers(domain).await?;
        seen = Some(crate::storage::rows(&inner.conn, LEDGER).await?);
        Err(Error::InjectedFailure)
    });
    inner.workspace.tip = before;
    assert!(matches!(result, Err(Error::InjectedFailure)), "{result:?}");
    seen.unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn ordinary_seals_read_no_kept_write_again_on_either_side() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    follow_main(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    for round in 0..4 {
        insert(&a, &format!("first {round}"), "kept").await;
        insert(&a, &format!("second {round}"), "deleted").await;
        delete(&a, &format!("second {round}")).await;
        sync(&lineage, &a, &b, &keys[1]).await;
        let before = (reread(&a), reread(&b));
        seal(&lineage, &a).await;
        crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
        assert_eq!(a.followed_tip().await, b.followed_tip().await);
        assert_eq!((reread(&a), reread(&b)), before, "seal {round}");
        assert_eq!(ledger(&a).await, ledger(&b).await);
    }
    assert!(!ledger(&a).await.is_empty());
    a.audit(lineage.scope("items")).await.unwrap();
    b.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_that_changed_since_the_last_look_is_read_again() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    follow_main(&lineage, &a).await;
    insert(&a, "first", "kept").await;
    insert(&a, "second", "changed").await;
    let standing = ledger(&a).await;
    const LAST_BIRTH: &str = "(SELECT hash FROM secure_replayed WHERE births IS NOT NULL ORDER BY sequence DESC LIMIT 1)";
    for change in [
        format!("UPDATE secure_operations SET status='abandoned' WHERE hash={LAST_BIRTH}"),
        format!("DELETE FROM secure_applied WHERE hash={LAST_BIRTH}"),
        format!("UPDATE secure_replayed SET births=NULL WHERE hash={LAST_BIRTH}"),
        "INSERT INTO secure_rebuild_scopes SELECT scope FROM secure_scope_state".into(),
    ] {
        let expected = ledger_after(&a, lineage.domain, Reseed::Untracked, &change, None).await;
        assert_ne!(expected, standing, "{change}");
        assert_eq!(
            ledger_after(&a, lineage.domain, Reseed::Tracked, &change, None).await,
            expected,
            "{change}"
        );
    }
    assert_eq!(ledger(&a).await, standing);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_changed_base_is_read_again_and_later_seals_carry_it() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    follow_main(&lineage, &a).await;
    insert(&a, "first", "in the base").await;
    insert(&a, "second", "in the base").await;
    seal(&lineage, &a).await;
    let compacted = a.compact(lineage.domain, 0).await.unwrap();
    assert!(compacted.compacted.is_some());
    insert(&a, "third", "after the base").await;
    let standing = ledger(&a).await;
    let change =
        "UPDATE secure_checkpoints SET position=(SELECT MAX(position) FROM secure_applied)";
    let expected = ledger_after(&a, lineage.domain, Reseed::Untracked, change, None).await;
    assert_ne!(expected, standing);
    assert_eq!(
        ledger_after(&a, lineage.domain, Reseed::Tracked, change, None).await,
        expected
    );
    let before = reread(&a);
    seal(&lineage, &a).await;
    assert_eq!(reread(&a), before);
    a.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_path_that_leaves_out_a_write_is_read_again() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    follow_main(&lineage, &a).await;
    let genesis = a.followed_tip().await;
    insert(&a, "first", "on both paths").await;
    seal(&lineage, &a).await;
    insert(&a, "second", "on the newer tip only").await;
    let standing = ledger(&a).await;
    let unchanged = "UPDATE secure_metadata SET revision=revision";
    let expected = ledger_after(
        &a,
        lineage.domain,
        Reseed::Untracked,
        unchanged,
        Some(genesis),
    )
    .await;
    assert_ne!(expected, standing);
    assert_eq!(
        ledger_after(
            &a,
            lineage.domain,
            Reseed::Tracked,
            unchanged,
            Some(genesis)
        )
        .await,
        expected
    );
    let newest = a.followed_tip().await;
    let frontier = a.seal_frontier(lineage.domain, false).await.unwrap();
    let mut close = sign_seal(&lineage, newest, frontier).into_statement();
    close.action = SealAction::Close;
    a.publish_tip_statements(&[
        TipStatement::Seal(SignedSeal::sign(close, lineage.publisher()).unwrap()),
        bookmark(&lineage, Some(newest), genesis),
    ])
    .await
    .unwrap();
    assert_eq!(a.followed_tip().await, genesis);
    assert_eq!(ledger(&a).await, expected);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unfinished_schema_switch_carries_no_ledger() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    follow_main(&lineage, &a).await;
    let genesis = a.followed_tip().await;
    insert(&a, "first", "on both paths").await;
    seal(&lineage, &a).await;
    for (change, reads) in [
        ("UPDATE secure_metadata SET revision=revision", false),
        (
            "INSERT INTO secure_schema_switch SELECT 1,scope,bookmark,tip,tip FROM secure_followed_tip",
            true,
        ),
    ] {
        let before = reread(&a);
        ledger_after(&a, lineage.domain, Reseed::Tracked, change, Some(genesis)).await;
        assert_eq!(reread(&a) > before, reads, "{change}");
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rolled_back_seal_leaves_no_ledger_to_carry_over() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    follow_main(&lineage, &a).await;
    insert(&a, "first", "kept").await;
    let standing = ledger(&a).await;
    let tip = a.followed_tip().await;
    let frontier = a.seal_frontier(lineage.domain, false).await.unwrap();
    let signed = sign_seal(&lineage, tip, frontier);
    let records = [
        TipStatement::Seal(signed.clone()),
        bookmark(&lineage, Some(tip), signed.successor().unwrap().unwrap()),
    ];
    a.fail_publication_after(3).await;
    assert!(matches!(
        a.publish_tip_statements(&records).await,
        Err(Error::InjectedFailure)
    ));
    assert_eq!(a.followed_tip().await, tip);
    let before = reread(&a);
    {
        let mut inner = a.inner.lock(crate::replica::Class::Background).await;
        transaction!(inner, |inner| inner
            .reseed_domain_ledgers(lineage.domain)
            .await)
        .unwrap();
    }
    assert!(
        reread(&a) > before,
        "what the failed seal saw no longer counts"
    );
    a.publish_tip_statements(&records).await.unwrap();
    assert_eq!(ledger(&a).await, standing);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_still_queues_a_table_without_a_key_for_a_rebuild() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let path = dir.path().join("a.db");
    let a = open(&lineage, &dir, "a", &key).await;
    follow_main(&lineage, &a).await;
    insert(&a, "first", "kept").await;
    drop(a);
    let a = lineage
        .reopen_without_key(&path, &key, lineage.scope("items"))
        .await
        .unwrap();
    let queued = "SELECT count(*) FROM secure_rebuild_scopes";
    assert_eq!(scalar(&a, queued).await, 0);
    assert!(!ledger(&a).await.is_empty());
    let tip = a.followed_tip().await;
    publish_seal(&lineage, &a, sign_seal(&lineage, tip, Vec::new())).await;
    assert!(scalar(&a, queued).await > 0);
    assert!(ledger(&a).await.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_opening_after_a_seal_reads_only_the_writes_since_the_last_opening() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let path = dir.path().join("a.db");
    let a = open(&lineage, &dir, "a", &key).await;
    follow_main(&lineage, &a).await;
    for row in 0..6 {
        insert(&a, &format!("row {row}"), "kept").await;
    }
    drop(a);
    let a = lineage.reopen(&path, &key, 3, 3).await.unwrap();
    let applied = "SELECT count(*) FROM secure_applied";
    let marked = scalar(&a, applied).await;
    for row in 6..8 {
        insert(&a, &format!("row {row}"), "after the opening").await;
    }
    seal(&lineage, &a).await;
    let written = scalar(&a, applied).await - marked;
    assert!(written > 0 && marked > written);
    drop(a);
    let a = lineage.reopen(&path, &key, 3, 3).await.unwrap();
    assert_eq!(reread(&a), written as u64);
    a.audit(lineage.scope("items")).await.unwrap();
}
