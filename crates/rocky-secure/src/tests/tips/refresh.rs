use super::*;
use rocky_core::SqlValue;
use rocky_credentials::TipGraph;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn held_refresh_does_not_decode_live_or_continued_history() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    main(&f, &a).await;
    for id in 1..=8 {
        insert(&f, &a, id, "history").await;
    }
    for continued in [false, true] {
        if continued {
            advance(&f, &a).await;
            insert(&f, &a, 9, "current").await;
        }
        let before = {
            let inner = a.inner.lock(crate::replica::Class::Background).await;
            inner.stored_header_memo_limits(0, 0);
            inner.stored_header_memo_stats().2
        };
        let measurements = a.lock_measurements();
        measurements.start();
        assert!(page(&a, f.public).await.unwrap().is_empty());
        let measured = measurements.stop();
        if continued {
            assert!(
                measured
                    .holders
                    .values()
                    .all(|holder| !holder.units.contains_key("held_refresh_record"))
            );
        }
        assert_eq!(
            a.inner
                .lock(crate::replica::Class::Background)
                .await
                .stored_header_memo_stats()
                .2,
            before,
            "held lookup decoded unrelated signed history (continued={continued})"
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn abandoned_history_walks_bookmarks_once_per_source_and_refresh() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let b = open(&f, &dir.path().join("b.db"), &PrivateKey::new()).await;
    main(&f, &a).await;
    let genesis = a.followed_tip().await;
    advance(&f, &a).await;
    b.receive_tip_statements(&a.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    b.follow_bookmark(f.public.domain, "main").await.unwrap();
    let first = insert(&f, &b, 1, "first").await;
    let second = insert(&f, &b, 2, "second").await;
    let from = a.followed_tip().await;
    let continued = seal(&f, &a).await;
    a.receive_tip_statements(&[
        TipStatement::Seal(continued),
        bookmark(&f, "main", Some(from), Some(genesis)),
    ])
    .await
    .unwrap();
    let inputs: Vec<_> = [&first, &second]
        .into_iter()
        .map(|frame| {
            let header = &frame.operation_ref().unwrap().header;
            let e = &header.extensions;
            (
                f.public.domain,
                e.tip,
                e.author(&header.public_key).unwrap(),
                e.author_sequence,
            )
        })
        .collect();
    let inner = a.inner.lock(crate::replica::Class::Background).await;
    let (direct, shared, stats) = inner.refresh_reach_for_test(&inputs, false);
    assert_eq!(direct, vec![Ok("Held".into()), Ok("Held".into())]);
    assert_eq!(shared, direct);
    assert_eq!(stats.4, 1);
    let fallback = inner.refresh_reach_for_test(&inputs, true);
    assert_eq!(fallback.1, direct);
    assert_eq!(fallback.2.4, inputs.len());
    assert_eq!(inner.refresh_reach_for_test(&inputs, false).2.4, 1);
}

async fn fixture() -> (
    Fixture,
    Scratch,
    Replica,
    Vec<EncryptedFrame>,
    SealStatement,
) {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = open(
        &f,
        &dir.path().join("a.db"),
        &PrivateKey::from_bytes(&[101; 32]),
    )
    .await;
    let b = open(
        &f,
        &dir.path().join("b.db"),
        &PrivateKey::from_bytes(&[102; 32]),
    )
    .await;
    let c = open(
        &f,
        &dir.path().join("c.db"),
        &PrivateKey::from_bytes(&[103; 32]),
    )
    .await;
    main(&f, &a).await;
    let a0 = insert(&f, &a, 1, "covered a").await;
    let b0 = insert(&f, &b, 2, "covered b").await;
    let b1 = insert(&f, &b, 3, "b beyond").await;
    let c0 = insert(&f, &c, 4, "c absent").await;
    for frame in [&b0, &b1, &c0] {
        assert_eq!(
            a.receive(frame.clone()).await.unwrap(),
            ReceiveStatus::Applied
        );
    }
    let mut statement = seal(&f, &a).await.into_statement();
    statement.action = SealAction::Close;
    statement.advances = [&a0, &b0]
        .into_iter()
        .map(|frame| {
            let operation = frame.operation_ref().unwrap();
            AuthorMark {
                author: operation
                    .header
                    .extensions
                    .author(&operation.header.public_key)
                    .unwrap(),
                sequence: operation.header.extensions.author_sequence,
            }
        })
        .collect();
    statement.advances.sort_by_key(|mark| mark.author);
    assert_eq!(statement.advances.len(), 2);
    assert_ne!(statement.advances[0].author, statement.advances[1].author);
    (f, dir, a, vec![a0, b0, b1, c0], statement)
}

async fn forget_held_refresh_after_direct_sql(replica: &Replica) {
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .invalidate_held_refresh();
}

async fn page(replica: &Replica, scope: ResourceScope) -> Result<Vec<EncryptedFrame>, Error> {
    let (key, credentials) = {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        (
            inner.config.node.public_key(),
            inner.config.credentials.clone(),
        )
    };
    let (frames, next) = replica
        .held_frame_page(key, &credentials, scope, None, MAX_SECURE_FRAME)
        .await?;
    assert!(next.is_none());
    Ok(frames)
}
fn encoded(frames: &[EncryptedFrame]) -> BTreeSet<Vec<u8>> {
    frames
        .iter()
        .map(|frame| frame.to_bytes().unwrap())
        .collect()
}
async fn snapshot(replica: &Replica) -> Vec<Vec<Vec<SqlValue>>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let mut result = Vec::new();
    for table in [
        "secure_operations",
        "secure_position_sources",
        "secure_outbox",
        "secure_held",
        "secure_held_frames",
        "secure_held_resolved",
        "secure_row_records",
        "secure_scope_state",
        "secure_metadata",
        "secure_identity_marks",
        "secure_identity_own",
        "secure_identity_summary",
        "secure_identity_ledger",
        "secure_admission_context",
        "secure_admission_entries",
        "secure_admission_claims",
        "secure_admission_carries",
    ] {
        result.push(
            rows(&inner.conn, &format!("SELECT * FROM {table} ORDER BY 1"))
                .await
                .unwrap(),
        );
    }
    result
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_close_immediately_removes_the_excluded_rows_per_author_and_sequence() {
    let (f, _dir, a, frames, statement) = fixture().await;
    let close = SignedSeal::sign(statement, &f.publisher).unwrap();
    assert_eq!(a.snapshot(f.public).await.unwrap().rows.len(), 4);
    a.receive_tip_statements(&[TipStatement::Seal(close)])
        .await
        .unwrap();
    assert_eq!(
        scalar(
            &a,
            "SELECT count(*) FROM secure_operations WHERE status='applied'"
        )
        .await,
        2
    );
    assert_eq!(
        scalar(&a, "SELECT count(*) FROM secure_held_frames").await,
        2
    );
    let checks: Vec<_> = frames
        .iter()
        .map(|frame| {
            let op = frame.operation_ref().unwrap();
            (
                f.public.domain,
                op.header.extensions.tip,
                op.header.extensions.author(&op.header.public_key).unwrap(),
                op.header.extensions.author_sequence,
            )
        })
        .collect();
    let inner = a.inner.lock(crate::replica::Class::Background).await;
    let (direct, reused, stats) = inner.refresh_reach_for_test(&checks, false);
    assert_eq!(direct, reused);
    assert_eq!(
        reused,
        ["Sealed", "Sealed", "Held", "Held"].map(|value| Ok(value.into()))
    );
    assert!(stats.0 > 0 && stats.1 > 0);
    assert!(stats.2 <= 1024 && stats.3 <= 1024 * 1024);
    assert_eq!(inner.refresh_reach_for_test(&checks, true).1, direct);
    drop(inner);
    assert_eq!(
        encoded(&page(&a, f.public).await.unwrap()),
        encoded(&frames[2..])
    );
    assert_eq!(a.snapshot(f.public).await.unwrap().rows.len(), 2);
    let once = snapshot(&a).await;
    assert_eq!(
        encoded(&page(&a, f.public).await.unwrap()),
        encoded(&frames[2..])
    );
    assert_eq!(snapshot(&a).await, once);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_close_is_accepted_without_the_key_of_the_rows_it_keeps() {
    for holds_a_newer_key in [false, true] {
        let (f, dir, a, frames, statement) = fixture().await;
        let close = SignedSeal::sign(statement, &f.publisher).unwrap();
        let [first, newer] = [(1, [11; 32]), (2, [12; 32])]
            .map(|(epoch, key)| KeyMaterial::new(f.public, epoch, key));
        if holds_a_newer_key {
            a.install_key_epoch(newer.clone()).await.unwrap();
        }
        a.logout().await;
        if holds_a_newer_key {
            a.install_key(newer.clone()).await.unwrap();
        }
        a.receive_tip_statements(&[TipStatement::Seal(close)])
            .await
            .unwrap();
        if holds_a_newer_key {
            let waits = a.snapshot(f.public).await;
            assert!(matches!(waits, Err(Error::Blocked(_))), "{waits:?}");
            a.install_key_epoch(first.clone()).await.unwrap();
        } else {
            a.install_key(first.clone()).await.unwrap();
        }
        let check = async |replica: &Replica, moment: &str| {
            let moment = format!("{moment}, holds_a_newer_key={holds_a_newer_key}");
            let rows = replica.snapshot(f.public).await.unwrap();
            assert_eq!((rows.rows.len(), rows.complete), (2, true), "{moment}");
            assert_eq!(
                encoded(&page(replica, f.public).await.unwrap()),
                encoded(&frames[2..]),
                "{moment}"
            );
        };
        check(&a, "key returned").await;
        let mut config = f.config(&PrivateKey::from_bytes(&[101; 32]), f.full(), &[f.public]);
        if holds_a_newer_key {
            config.keys.push(newer);
        }
        drop(a);
        let a = EncryptedReplica::open(&dir.path().join("a.db"), f.app(), config)
            .await
            .unwrap();
        check(&a, "reopened").await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn failed_later_hold_rolls_back_the_close_then_retry_and_reopen_agree() {
    let (f, dir, a, frames, statement) = fixture().await;
    let close = SignedSeal::sign(statement, &f.publisher).unwrap();
    let closing = [TipStatement::Seal(close.clone())];
    let later = frames[2..]
        .iter()
        .max_by_key(|frame| frame.operation_ref().unwrap().header.public_key)
        .unwrap()
        .id()
        .unwrap();
    let first = frames[2..]
        .iter()
        .min_by_key(|frame| frame.operation_ref().unwrap().header.public_key)
        .unwrap()
        .id()
        .unwrap();
    let first_hex: String = first
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let hex: String = later
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    a.inner.lock(crate::replica::Class::Background).await.conn.execute(&format!("CREATE TEMP TRIGGER fail_later_hold BEFORE UPDATE OF status ON secure_operations WHEN NEW.hash=X'{hex}' AND NEW.status='held' BEGIN SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM secure_held_frames WHERE hash=X'{first_hex}') THEN RAISE(ABORT,'first candidate not held') END; SELECT RAISE(ABORT,'later hold failure'); END"), ()).await.unwrap();
    let before_rows = a.snapshot(f.public).await.unwrap();
    let error = a.receive_tip_statements(&closing).await.unwrap_err();
    assert!(error.to_string().contains("later hold failure"), "{error}");
    assert_eq!(a.snapshot(f.public).await.unwrap().rows, before_rows.rows);
    assert!(
        a.tip_graph(f.public.domain)
            .await
            .unwrap()
            .seal(close.statement.tip)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        scalar(&a, "SELECT count(*) FROM secure_held_frames").await,
        0
    );
    assert_eq!(
        scalar(
            &a,
            "SELECT count(*) FROM secure_operations WHERE status='applied'"
        )
        .await,
        4
    );
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute("DROP TRIGGER fail_later_hold", ())
        .await
        .unwrap();
    a.receive_tip_statements(&closing).await.unwrap();
    assert_eq!(
        encoded(&page(&a, f.public).await.unwrap()),
        encoded(&frames[2..])
    );
    let (next, mut statements) = branch(&f, &close);
    statements.push(bookmark(&f, "main", Some(close.statement.tip), Some(next)));
    a.receive_tip_statements(&statements).await.unwrap();
    assert_eq!(a.followed_tip().await, next);
    assert_eq!(a.snapshot(f.public).await.unwrap().rows.len(), 2);
    assert_eq!(
        encoded(&page(&a, f.public).await.unwrap()),
        encoded(&frames[2..])
    );
    a.audit(f.public).await.unwrap();
    let key = a
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .config
        .node
        .clone();
    drop(a);
    let reopened = open(&f, &dir.path().join("a.db"), &key).await;
    assert_eq!(reopened.followed_tip().await, next);
    assert_eq!(
        encoded(&page(&reopened, f.public).await.unwrap()),
        encoded(&frames[2..])
    );
    reopened.audit(f.public).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_new_refresh_uses_the_new_winning_close_after_an_issuer_continue() {
    let (f, _dir, a, frames, mut statement) = fixture().await;
    let close = SignedSeal::sign(statement.clone(), &f.publisher).unwrap();
    let schema = a
        .tip_graph(f.public.domain)
        .await
        .unwrap()
        .schema(statement.tip)
        .unwrap();
    statement.action = SealAction::Continue { schema };
    let issuer = PrivateKey::from_bytes(&[104; 32]);
    let chain = CredentialChain(vec![
        Authority::owner_in(
            &f.publisher,
            rocky_credentials::DatabaseContext {
                publisher: f.publisher.public_key(),
                scope: f.public.domain,
            },
        )
        .unwrap()
        .issue_untrusted_issuer(issuer.public_key(), validity())
        .unwrap(),
    ]);
    let continued = SignedSeal::endorse(
        statement,
        rocky_credentials::testing::lane_for(&issuer, &chain),
        &chain,
    )
    .unwrap();
    a.receive_tip_statements(&[TipStatement::Seal(continued)])
        .await
        .unwrap();
    assert!(page(&a, f.public).await.unwrap().is_empty());
    assert_eq!(
        scalar(&a, "SELECT count(*) FROM secure_held_frames").await,
        0
    );
    a.receive_tip_statements(&[TipStatement::Seal(close.clone())])
        .await
        .unwrap();
    assert_eq!(
        a.tip_graph(f.public.domain)
            .await
            .unwrap()
            .seal(close.statement.tip)
            .unwrap(),
        Some(&close)
    );
    assert_eq!(
        encoded(&page(&a, f.public).await.unwrap()),
        encoded(&frames[2..])
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn refresh_checks_index_coordinates_and_only_opens_candidate_frames() {
    let (f, _dir, a, frames, statement) = fixture().await;
    assert!(page(&a, f.public).await.unwrap().is_empty());
    let selected = &frames[2];
    let hash = selected.id().unwrap().as_bytes().to_vec();
    let mut unknown_domain = f.public;
    unknown_domain.domain.app.0[0] ^= 1;
    for (column, value, original) in [
        (
            "author",
            SqlValue::Blob(vec![0xff; 31]),
            crate::writer::writer_value(crate::writer::writer(
                &selected.operation_ref().unwrap().header.public_key,
            )),
        ),
        (
            "scope",
            SqlValue::Blob(crate::encode(&unknown_domain).unwrap()),
            SqlValue::Blob(crate::encode(&f.public).unwrap()),
        ),
    ] {
        let sql = format!("UPDATE secure_position_sources SET {column}=? WHERE hash=? AND kind=0");
        a.inner
            .lock(crate::replica::Class::Background)
            .await
            .conn
            .execute(
                &sql,
                crate::storage::bindings(vec![value, SqlValue::Blob(hash.clone())]),
            )
            .await
            .unwrap();
        forget_held_refresh_after_direct_sql(&a).await;
        let before = snapshot(&a).await;
        let error = page(&a, f.public).await.unwrap_err();
        if column == "author" {
            assert!(matches!(error, Error::Corrupt(message) if message == "closed source author"));
        } else {
            assert!(matches!(error, Error::Rejected(message) if message == "unknown tip graph"));
        }
        assert_eq!(snapshot(&a).await, before);
        a.inner
            .lock(crate::replica::Class::Background)
            .await
            .conn
            .execute(
                &sql,
                crate::storage::bindings(vec![original, SqlValue::Blob(hash.clone())]),
            )
            .await
            .unwrap();
    }
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            "UPDATE secure_operations SET body=? WHERE hash=?",
            [vec![0xff], hash.clone()],
        )
        .await
        .unwrap();
    assert!(
        page(&a, f.public).await.unwrap().is_empty(),
        "live indexed positions must not open unrelated corrupt bodies"
    );
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            "UPDATE secure_operations SET body=? WHERE hash=?",
            [selected.body_bytes().to_vec(), hash.clone()],
        )
        .await
        .unwrap();
    a.audit(f.public).await.unwrap();
    let closing = [TipStatement::Seal(
        SignedSeal::sign(statement, &f.publisher).unwrap(),
    )];
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            "UPDATE secure_operations SET body=? WHERE hash=?",
            [vec![0xff], hash.clone()],
        )
        .await
        .unwrap();
    let before_rows = a.snapshot(f.public).await.unwrap().rows;
    assert!(
        a.receive_tip_statements(&closing).await.is_err(),
        "held candidates must open and verify original frames"
    );
    assert_eq!(a.snapshot(f.public).await.unwrap().rows, before_rows);
    assert_eq!(
        scalar(
            &a,
            &format!(
                "SELECT count(*) FROM secure_held_frames WHERE hash=X'{}'",
                hash.iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            )
        )
        .await,
        0,
        "a corrupt candidate never commits its held record"
    );
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            "UPDATE secure_operations SET header=?,body=? WHERE hash=?",
            crate::storage::bindings(vec![
                SqlValue::Blob(vec![0xff]),
                SqlValue::Blob(selected.body_bytes().to_vec()),
                SqlValue::Blob(hash.clone()),
            ]),
        )
        .await
        .unwrap();
    assert!(
        a.receive_tip_statements(&closing).await.is_err(),
        "candidate headers remain verified"
    );
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            "UPDATE secure_operations SET header=?,body=? WHERE hash=?",
            crate::storage::bindings(vec![
                SqlValue::Blob(selected.header_bytes().to_vec()),
                SqlValue::Blob(selected.body_bytes().to_vec()),
                SqlValue::Blob(hash),
            ]),
        )
        .await
        .unwrap();
    a.receive_tip_statements(&closing).await.unwrap();
    assert_eq!(
        encoded(&page(&a, f.public).await.unwrap()),
        encoded(&frames[2..])
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn identical_genesis_ids_still_query_each_domain_and_empty_refresh_is_lazy() {
    let (f, _dir, a, frames, statement) = fixture().await;
    let close = SignedSeal::sign(statement, &f.publisher).unwrap();
    a.receive_tip_statements(&[TipStatement::Seal(close.clone())])
        .await
        .unwrap();
    let mut other = f.public.domain;
    other.domain.0[0] ^= 1;
    let mut inner = a.inner.lock(crate::replica::Class::Background).await;
    let original = &inner.graphs[&f.public.domain];
    let graph = TipGraph::new(other, original.genesis_schema);
    assert_eq!(graph.genesis(), original.genesis());
    inner.graphs.insert(other, std::sync::Arc::new(graph));
    let op = frames[0].operation_ref().unwrap();
    let inputs = [
        (
            f.public.domain,
            op.header.extensions.tip,
            op.header.extensions.author(&op.header.public_key).unwrap(),
            0,
        ),
        (
            other,
            op.header.extensions.tip,
            op.header.extensions.author(&op.header.public_key).unwrap(),
            0,
        ),
    ];
    let (direct, shared, _) = inner.refresh_reach_for_test(&inputs, false);
    assert_eq!(direct, shared);
    assert_eq!(shared, vec![Ok("Sealed".into()), Ok("Live".into())]);
    inner.graphs.remove(&other);
    drop(inner);
    let dir = Scratch::new().await;
    let empty = open(&f, &dir.path().join("empty.db"), &PrivateKey::new()).await;
    let mut malformed = TipGraph::new(
        other,
        f.manifest
            .verify_historic(f.publisher.public_key())
            .unwrap()
            .hash(),
    );
    let mut bad = close;
    bad.statement.format = 0;
    malformed.push_seal(bad);
    empty
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .graphs
        .insert(other, std::sync::Arc::new(malformed));
    assert!(
        page(&empty, f.public).await.unwrap().is_empty(),
        "unqueried malformed graph is not eagerly validated"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn held_refresh_pages_live_metadata_without_opening_its_bodies() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = open(
        &f,
        &dir.path().join("bounded-refresh.db"),
        &PrivateKey::new(),
    )
    .await;
    main(&f, &a).await;
    for row in 1..=160u8 {
        a.author_buffered(
            [row; 32],
            vec![change(f.public, row, None, Some(f.app().name("history")))],
            vec![],
        )
        .await
        .unwrap();
    }
    a.flush().await.unwrap();
    let measurements = a.lock_measurements();
    measurements.start();
    assert!(page(&a, f.public).await.unwrap().is_empty());
    let measured = measurements.stop();
    let records: Vec<_> = measured
        .holders
        .values()
        .flat_map(|holder| {
            holder
                .units
                .get("held_refresh_record")
                .into_iter()
                .flatten()
        })
        .map(|(count, _)| *count)
        .collect();
    assert_eq!(records.iter().sum::<u64>(), 160);
    assert!(records.iter().all(|count| *count <= 64));
    assert!(records.len() >= 3);
    assert!(
        measured
            .holders
            .values()
            .all(|holder| !holder.units.contains_key("held_refresh_frame"))
    );
    let future = open(&f, &dir.path().join("future.db"), &PrivateKey::new()).await;
    main(&f, &future).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(3600));
    let frame = insert(&f, &future, 161, "ahead").await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    assert_eq!(
        a.receive(frame).await.unwrap(),
        ReceiveStatus::PendingDependencies
    );
    measurements.start();
    for _ in 0..3 {
        a.recover_locally().await.unwrap();
        assert!(page(&a, f.public).await.unwrap().is_empty());
    }
    let retried = measurements.stop();
    assert!(
        retried
            .holders
            .values()
            .all(|holder| !holder.units.contains_key("held_refresh_record"))
    );
    let inner = a.inner.lock(crate::replica::Class::Background).await;
    let plan = crate::storage::collect_rows(inner.conn.query(
        "EXPLAIN QUERY PLAN SELECT o.hash,p.scope,p.tip,p.author,p.sequence,o.sequence,o.status FROM secure_operations o LEFT JOIN secure_position_sources p ON p.hash=o.hash AND p.kind=0 WHERE o.author=? AND o.scope=? AND o.sequence>? ORDER BY o.sequence LIMIT 64",
        crate::storage::bindings(vec![SqlValue::Blob(inner.config.node.public_key().as_bytes().to_vec()), SqlValue::Blob(crate::encode(&f.public).unwrap()), SqlValue::Integer(-1)]),
    ).await.unwrap()).await.unwrap();
    assert!(
        !plan
            .iter()
            .flatten()
            .any(|value| matches!(value, SqlValue::Text(detail) if detail.contains("TEMP B-TREE"))),
        "{plan:?}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn held_tokens_and_pages_bound_raw_rows_and_validate_their_source() {
    let (f, _dir, a, frames, statement) = fixture().await;
    a.receive_tip_statements(&[TipStatement::Seal(
        SignedSeal::sign(statement, &f.publisher).unwrap(),
    )])
    .await
    .unwrap();
    assert_eq!(
        encoded(&page(&a, f.public).await.unwrap()),
        encoded(&frames[2..])
    );
    let (peer, credentials, expected, raw_count) = {
        let mut inner = a.inner.lock(crate::replica::Class::Background).await;
        transaction!(@without_wal_checkpoint inner, |inner| {
            for index in 0..100u8 {
                let mut key = vec![0; 32];
                key[31] = index;
                inner.conn.execute("INSERT INTO secure_held_frames VALUES(?,?,?,?,0)", crate::storage::bindings(vec![SqlValue::Blob(key), SqlValue::Blob(vec![0xff;32]), SqlValue::Blob(crate::encode(&f.public)?), SqlValue::Blob(vec![])])).await?;
            }
            Ok(())
        }).unwrap();
        let hashes: Vec<_> = rows(&inner.conn, "SELECT f.hash FROM secure_held_frames f JOIN secure_held h ON h.id=f.id ORDER BY f.hash").await.unwrap().into_iter().map(|row| match row.as_slice() { [SqlValue::Blob(hash)] => hash.clone(), _ => panic!("hash") }).collect();
        let expected =
            rocky_core::commitment("rocky.held-token.v1", &crate::encode(&hashes).unwrap());
        (
            inner.config.node.public_key(),
            inner.config.credentials.clone(),
            expected,
            102u64,
        )
    };
    let measurements = a.lock_measurements();
    measurements.start();
    assert_eq!(
        a.held_token(peer, &credentials, f.public).await.unwrap(),
        expected
    );
    let measured = measurements.stop();
    let work: Vec<_> = measured
        .holders
        .values()
        .flat_map(|holder| holder.units.get("held_token_record").into_iter().flatten())
        .map(|(count, _)| *count)
        .collect();
    assert_eq!(work.iter().sum::<u64>(), raw_count * 2);
    assert!(work.iter().all(|count| *count <= 64));
    let mut after = None;
    let mut received = Vec::new();
    let mut pages = 0;
    measurements.start();
    loop {
        let (mut frames, next) = a
            .held_frame_page(peer, &credentials, f.public, after, MAX_SECURE_FRAME)
            .await
            .unwrap();
        received.append(&mut frames);
        pages += 1;
        if next.is_none() {
            break;
        }
        assert!(next > after);
        after = next;
    }
    assert!(pages > 1);
    assert_eq!(encoded(&received), encoded(&frames[2..]));
    assert!(
        measurements
            .stop()
            .holders
            .values()
            .flat_map(|holder| holder.units.get("held_page_record").into_iter().flatten())
            .all(|(count, _)| *count <= 33)
    );
    let (reached, waiting) = tokio::sync::oneshot::channel();
    let (resume, paused) = tokio::sync::oneshot::channel();
    a.pause_held_token_for_test(reached, paused).await;
    let token = a.held_token(peer, &credentials, f.public);
    let change = async {
        waiting.await.unwrap();
        let mut inner = a.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute("UPDATE secure_held SET change=change", ())
            .await
            .unwrap();
        inner.note_commit().await;
        drop(inner);
        resume.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(token, change);
    assert!(matches!(result, Err(Error::RetryExhausted)));
    assert_eq!(
        a.held_token(peer, &credentials, f.public).await.unwrap(),
        expected
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn held_listing_bounds_current_rows_and_refuses_a_changed_source() {
    let (f, dir, a, _, statement) = fixture().await;
    let writer = open(
        &f,
        &dir.path().join("listing-writer.db"),
        &PrivateKey::new(),
    )
    .await;
    let bundle = writer
        .author(
            [55; 32],
            (5..=7)
                .map(|id| change(f.public, id, None, Some(f.app().name("bundled"))))
                .collect(),
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(a.receive(bundle).await.unwrap(), ReceiveStatus::Applied);
    a.receive_tip_statements(&[TipStatement::Seal(
        SignedSeal::sign(statement, &f.publisher).unwrap(),
    )])
    .await
    .unwrap();
    let expected = a.held_changes().await.unwrap();
    assert_eq!(expected.len(), 3);
    assert!(expected.iter().any(|change| change.rows.len() == 3));
    let projection = a.snapshot(f.public).await.unwrap().rows;
    let measurements = a.lock_measurements();
    measurements.start();
    assert_eq!(a.held_changes().await.unwrap(), expected);
    let measured = measurements.stop();
    let work: Vec<_> = measured
        .holders
        .values()
        .flat_map(|holder| holder.units.get("held_listing_row").into_iter().flatten())
        .map(|(count, _)| *count)
        .collect();
    assert_eq!(work.iter().sum::<u64>(), 8);
    assert!(work.iter().all(|count| *count == 1));

    for (sql, invalidates) in [
        ("UPDATE secure_metadata SET revision=revision", false),
        ("UPDATE secure_held SET change=change", true),
        ("UPDATE secure_rows SET row=row", true),
    ] {
        let unit = crate::replica::lock::WorkUnit::HeldListingRow as usize;
        let before = measurements.work_snapshot()[unit];
        let (reached, waiting) = tokio::sync::oneshot::channel();
        let (resume, paused) = tokio::sync::oneshot::channel();
        a.pause_held_listing_for_test(reached, paused).await;
        let listing = a.held_changes();
        let change = async {
            waiting.await.unwrap();
            let mut inner = a.inner.lock(crate::replica::Class::Background).await;
            inner.conn.execute(sql, ()).await.unwrap();
            inner.note_commit().await;
            drop(inner);
            resume.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(listing, change);
        assert_eq!(result.unwrap(), expected, "{sql}");
        let rows_listed = measurements.work_snapshot()[unit] - before;
        assert_eq!(
            rows_listed > 8,
            invalidates,
            "only a changed listing starts over: {sql}"
        );
        assert_eq!(a.held_changes().await.unwrap(), expected);
    }
    assert_eq!(a.snapshot(f.public).await.unwrap().rows, projection);

    let (reached, waiting) = tokio::sync::oneshot::channel();
    let (resume, paused) = tokio::sync::oneshot::channel();
    a.pause_held_listing_for_test(reached, paused).await;
    let listing = a.held_changes();
    let interleave = async {
        waiting.await.unwrap();
        let unit = crate::replica::lock::WorkUnit::HeldListingRow as usize;
        let at_pause = measurements.work_snapshot()[unit];
        let holder = a.inner.lock(crate::replica::Class::Background).await;
        resume.send(()).unwrap();
        for _ in 0..16 {
            rocky_platform::task::yield_now().await;
        }
        let interactive = async {
            let _guard = a.inner.lock(crate::replica::Class::Interactive).await;
            measurements.work_snapshot()[unit]
        };
        let release = async {
            rocky_platform::task::yield_now().await;
            drop(holder);
        };
        let (rows_listed_before_interactive_acquired, ()) = tokio::join!(interactive, release);
        assert_eq!(
            rows_listed_before_interactive_acquired, at_pause,
            "an interactive waiter registered between listing steps acquires before the next step"
        );
    };
    let (result, ()) = tokio::join!(listing, interleave);
    assert_eq!(result.unwrap(), expected);
}
