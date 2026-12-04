use super::*;

async fn own_mark(replica: &Replica, scope: ResourceScope) -> (crate::writer::WriterId, u64) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let records = crate::storage::collect_rows(
        inner
            .conn
            .query(
                "SELECT author,sequence FROM secure_identity_marks WHERE scope=?",
                [encode(&scope).unwrap()],
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    let [record] = records.as_slice() else {
        panic!("one identity author: {records:?}");
    };
    let [SqlValue::Blob(author), SqlValue::Integer(sequence)] = record.as_slice() else {
        panic!("{record:?}");
    };
    (
        crate::writer::stored_writer(author).unwrap(),
        u64::try_from(*sequence).unwrap(),
    )
}
async fn rewind_mark(replica: &Replica, scope: ResourceScope, sequence: u64) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner
        .conn
        .execute(
            "UPDATE secure_identity_marks SET sequence=? WHERE scope=?",
            crate::storage::bindings(vec![
                SqlValue::Integer(sequence as i64),
                SqlValue::Blob(encode(&scope).unwrap()),
            ]),
        )
        .await
        .unwrap();
    inner
        .conn
        .execute(
            "UPDATE secure_identity_own SET sequence=? WHERE scope=?",
            crate::storage::bindings(vec![
                SqlValue::Integer(sequence as i64),
                SqlValue::Blob(encode(&scope).unwrap()),
            ]),
        )
        .await
        .unwrap();
    inner
        .conn
        .execute(
            "DELETE FROM secure_identity_ledger WHERE scope=?",
            [encode(&scope).unwrap()],
        )
        .await
        .unwrap();
}
async fn dropped(replica: &Replica, hash: Hash) -> Option<String> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    match crate::storage::collect_rows(
        inner
            .conn
            .query(
                "SELECT dropped FROM secure_replayed WHERE hash=?",
                [hash.as_bytes().to_vec()],
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap()
    .first()
    .map(Vec::as_slice)
    {
        Some([SqlValue::Text(reason)]) => Some(reason.clone()),
        _ => None,
    }
}
async fn compacted_seal(
    lineage: &Lineage,
    writer: &Replica,
    server: &Replica,
    key: &PrivateKey,
) -> Commitment {
    sync(lineage, writer, server, key).await;
    server
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    let sealed = seal(lineage, writer).await.id().unwrap();
    crate::tests::exchange_graphs(writer, server, lineage.domain).await;
    assert_eq!(
        server.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(sealed)
    );
    sealed
}
async fn compact_own(lineage: &Lineage, forger: &Replica) -> Commitment {
    let sealed = seal(lineage, forger).await.id().unwrap();
    assert_eq!(
        forger.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(sealed)
    );
    sealed
}
async fn import_all(
    lineage: &Lineage,
    server: &Replica,
    target: &Replica,
    key: &PrivateKey,
) -> (crate::SignedCheckpoint, crate::RebootstrapReport) {
    crate::tests::exchange_graphs(server, target, lineage.domain).await;
    target
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    import_checkpoint(lineage, server, target, key, lineage.scope("tags")).await;
    let credentials = lineage.credentials(3, key);
    server
        .admit_peer(key.public_key(), &credentials, target.followed_tip().await)
        .await
        .unwrap();
    let offered = server
        .checkpoint_offer(key.public_key(), &credentials, lineage.scope("items"))
        .await
        .unwrap()
        .unwrap();
    let report =
        import_checkpoint_report(lineage, server, target, key, lineage.scope("items")).await;
    (offered, report)
}
fn marks(signed: &crate::SignedCheckpoint) -> Vec<(crate::writer::WriterId, u64)> {
    signed
        .statement
        .identities
        .iter()
        .map(|mark| (mark.author, mark.sequence))
        .collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_reused_identity_beyond_the_seal_applies_once() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let scope = lineage.scope("items");
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let s = open(&lineage, &dir, "s", &keys[1]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "x", "covered").await;
    compacted_seal(&lineage, &a, &s, &keys[1]).await;
    let (author, covered) = own_mark(&a, scope).await;

    insert(&a, "y", "first").await;
    let y = last_operation(&a, scope).await;
    delete(&a, "y").await;
    compact_own(&lineage, &a).await;
    rewind_mark(&a, scope, covered).await;
    insert(&a, "z", "reused").await;
    let z_second_birth_of_ys_identity = last_operation(&a, scope).await;
    assert_eq!(own_mark(&a, scope).await, (author, covered + 1));

    let j = open(&lineage, &dir, "j", &keys[2]).await;
    crate::tests::exchange_graphs(&a, &j, lineage.domain).await;
    sync(&lineage, &a, &j, &keys[2]).await;
    let (offered, report) = import_all(&lineage, &s, &j, &keys[2]).await;
    assert_eq!(marks(&offered), vec![(author, covered)]);
    assert!(
        report.reapplied.contains(&y),
        "y beyond the imported base reapplies: {report:?}"
    );
    assert_eq!(
        dropped(&j, z_second_birth_of_ys_identity).await.as_deref(),
        Some("admission"),
        "a second birth of y's identity drops"
    );
    assert_eq!(titles(&j).await, vec![vec![text("x"), text("covered")]]);
    assert_eq!(own_mark(&j, scope).await, (author, covered + 1));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_retired_covered_birth_cannot_be_reused_after_an_import() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let scope = lineage.scope("items");
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let s = open(&lineage, &dir, "s", &keys[1]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "x", "kept").await;
    let (author, kept) = own_mark(&a, scope).await;
    insert(&a, "r", "retired").await;
    delete(&a, "r").await;
    compacted_seal(&lineage, &a, &s, &keys[1]).await;
    let j = open(&lineage, &dir, "j", &keys[2]).await;
    let (offered, _) = import_all(&lineage, &s, &j, &keys[2]).await;
    let retired = kept + 1;
    assert_eq!(
        marks(&offered),
        vec![(author, retired)],
        "the deleted row's birth is covered, so the mark reaches past it"
    );
    assert_eq!(offered.statement.rows.count, 1);
    assert_eq!(own_mark(&j, scope).await, (author, retired));

    compact_own(&lineage, &a).await;
    rewind_mark(&a, scope, kept).await;
    insert(&a, "r2", "reused").await;
    let second_birth_of_rs_identity = last_operation(&a, scope).await;
    sync(&lineage, &a, &j, &keys[2]).await;
    assert_eq!(
        dropped(&j, second_birth_of_rs_identity).await.as_deref(),
        Some("admission"),
        "the importer's covered mark refuses the reused identity, as applying the retired birth would"
    );
    assert_eq!(own_mark(&j, scope).await, (author, retired));
    assert_eq!(titles(&j).await, vec![vec![text("x"), text("kept")]]);
}

async fn identified(replica: &Replica) -> Vec<Vec<SqlValue>> {
    super::super::generations::select(replica, "SELECT key,id,title FROM items ORDER BY key").await
}
async fn transaction(
    replica: &Replica,
    statements: &[(&str, Option<rocky_core::RowIdentity>)],
) -> Result<(), Error> {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await?;
    for (statement, id) in statements {
        match id {
            Some(id) => {
                sql.run(&statement.replace("?id", &format!("X'{id}'")), vec![])
                    .await?;
            }
            None if statement.contains("?id") => {
                let id = sql.next_id("items").await?;
                sql.run(&statement.replace("?id", &format!("X'{id}'")), vec![])
                    .await?;
            }
            None => {
                sql.run(statement, vec![]).await?;
            }
        }
    }
    sql.run("COMMIT", vec![]).await.map(|_| ())
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn births_of_one_frame_compare_with_the_marks_it_entered_with() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let scope = lineage.scope("items");
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let s = open(&lineage, &dir, "s", &keys[1]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "x", "first").await;
    let (higher, lower) = {
        let sql = session(&a).await;
        sql.run("BEGIN", vec![]).await.unwrap();
        let lower = sql.next_id("items").await.unwrap();
        let higher = sql.next_id("items").await.unwrap();
        sql.run("ROLLBACK", vec![]).await.unwrap();
        (higher, lower)
    };
    transaction(
        &a,
        &[
            (
                "INSERT INTO items(key,title,id) VALUES('h','higher',?id)",
                Some(higher),
            ),
            (
                "INSERT INTO items(key,title,id) VALUES('l','lower',?id)",
                Some(lower),
            ),
        ],
    )
    .await
    .unwrap();
    let duplicate = transaction(
        &a,
        &[
            (
                "INSERT INTO items(key,title,id) VALUES('d1','one',?id)",
                None,
            ),
            (
                "INSERT INTO items(key,title,id) VALUES('d2','two',?id)",
                Some(higher),
            ),
        ],
    )
    .await;
    assert!(
        duplicate.is_err(),
        "a duplicate identity in one frame stays refused"
    );
    sync(&lineage, &a, &s, &keys[1]).await;
    s.follow_bookmark(lineage.domain, "main").await.unwrap();
    let expected = identified(&a).await;
    assert_eq!(
        expected.len(),
        3,
        "two births in descending sequence order in one frame both stand"
    );
    assert_eq!(identified(&s).await, expected);
    seal(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &s, lineage.domain).await;
    assert!(
        s.compact(lineage.domain, 0)
            .await
            .unwrap()
            .compacted
            .is_some()
    );
    s.rebuild_projection(scope).await.unwrap();
    assert_eq!(
        identified(&s).await,
        expected,
        "replaying the frame through the ledger at compaction keeps both births"
    );
    s.audit(scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_signed_empty_base_carries_its_retired_marks() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let scope = lineage.scope("items");
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let s = open(&lineage, &dir, "s", &keys[1]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "r", "retired").await;
    let (author, retired) = own_mark(&a, scope).await;
    delete(&a, "r").await;
    compacted_seal(&lineage, &a, &s, &keys[1]).await;
    let j = open(&lineage, &dir, "j", &keys[2]).await;
    let (offered, _) = import_all(&lineage, &s, &j, &keys[2]).await;
    assert_eq!(offered.statement.rows.count, 0);
    assert_eq!(marks(&offered), vec![(author, retired)]);
    compact_own(&lineage, &a).await;
    rewind_mark(&a, scope, retired - 1).await;
    insert(&a, "r2", "reused").await;
    let reused = last_operation(&a, scope).await;
    sync(&lineage, &a, &j, &keys[2]).await;
    assert_eq!(dropped(&j, reused).await.as_deref(), Some("admission"));
    j.rebuild_projection(scope).await.unwrap();
    assert!(titles(&j).await.is_empty());
    j.audit(scope).await.unwrap();
}

async fn reopened(lineage: &Lineage, dir: &Scratch, name: &str, key: &PrivateKey) -> Replica {
    lineage
        .reopen(&dir.path().join(format!("{name}.db")), key, 3, 3)
        .await
        .unwrap()
}

async fn deliver_ignoring_failures(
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
    let _interrupted_receive_leaves_nothing_behind = target.receive_all(page.frames).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_replayed_scope_on_a_pruned_base_rewinds_and_rebuilds_into_a_ledger_that_reopens() {
    let lineage = Lineage::pinned(231);
    let dir = Scratch::new().await;
    let keys = [232, 233].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let scope = lineage.scope("items");
    follow_main(&lineage, &a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    a.set_retention_policy(
        scope,
        crate::RetentionPolicy {
            required: BTreeSet::from([rocky_credentials::PeerId::of(keys[1].public_key())]),
            behind: BTreeSet::new(),
            copies: 1,
            window: 0,
        },
    )
    .await
    .unwrap();
    insert(&a, "x", "kept").await;
    churn(&a, RIVAL_CHURN, "c").await;
    insert(&a, "w", "kept").await;
    seal(&lineage, &a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    a.acknowledge_frontier(
        keys[1].public_key(),
        &lineage.credentials(3, &keys[1]),
        &b.frontier(scope).await.unwrap(),
    )
    .await
    .unwrap();
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert!(report.pruned > 0);
    assert!(
        scalar(
            &a,
            "SELECT count(*) FROM secure_replayed r WHERE r.sealed=1 AND r.births IS NOT NULL AND NOT EXISTS(SELECT 1 FROM secure_applied p WHERE p.hash=r.hash AND p.position>(SELECT MAX(c.position) FROM secure_checkpoints c WHERE c.scope=r.scope))"
        )
        .await
            > 0,
        "a sealed birth below the base outlives the pruned operations"
    );
    insert(&b, "early", "from b").await;
    insert(&a, "late", "from a").await;
    churn(&a, 2, "d").await;
    a.arm_crash(Some(crate::CrashPoint::Rewind)).await;
    deliver_ignoring_failures(&lineage, &b, &a, &keys[0], scope).await;
    assert_eq!(
        a.crashed().await,
        Some(crate::CrashPoint::Rewind),
        "b's earlier birth rewinds a's later frames"
    );
    drop(a);
    let a = reopened(&lineage, &dir, "a", &keys[0]).await;
    sync(&lineage, &b, &a, &keys[0]).await;
    a.audit(scope).await.unwrap();
    drop(a);
    let a = reopened(&lineage, &dir, "a", &keys[0]).await;
    a.audit(scope).await.unwrap();
    insert(&a, "y", "rivalled").await;
    let sealed = rivalled_seal(&lineage, &a).await;
    let (winner, statements) = rival(&lineage, &sealed);
    a.receive_tip_statements(&statements).await.unwrap();
    assert_eq!(a.followed_tip().await, winner.successor().unwrap().unwrap());
    a.audit(scope).await.unwrap();
    drop(a);
    let a = reopened(&lineage, &dir, "a", &keys[0]).await;
    a.audit(scope).await.unwrap();
    let held = titles(&a).await;
    for row in [
        ["early", "from b"],
        ["late", "from a"],
        ["x", "kept"],
        ["y", "rivalled"],
    ] {
        assert!(held.contains(&row.map(text).to_vec()), "{held:?}");
    }
}
