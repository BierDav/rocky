use super::*;
use crate::storage::rows;
use rocky_core::SqlValue;
use std::collections::BTreeMap;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn bounded_pages_scope_filtering_and_pending_passes_do_not_starve() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = PrivateKey::new();
    let b = PrivateKey::new();
    let bc = f.config(&b, f.full(), &[f.public]);
    let credentials = bc.credentials.clone();
    let source = EncryptedReplica::open(
        dir.path().join("a.db"),
        f.app(),
        f.config(&a, f.full(), &[f.public, f.private]),
    )
    .await
    .unwrap();
    let target = EncryptedReplica::open(dir.path().join("b.db"), f.app(), bc)
        .await
        .unwrap();
    let mut original = Vec::new();
    for row in 1..=34 {
        original.push(
            source
                .author(
                    [row; 32],
                    vec![change(f.public, row, None, Some(f.app().name("public")))],
                    vec![],
                )
                .await
                .unwrap(),
        );
    }
    source
        .author(
            [99; 32],
            vec![change(f.private, 1, None, Some(f.app().salary("123")))],
            vec![],
        )
        .await
        .unwrap();
    let mut cursor = None;
    let mut received = BTreeSet::new();
    loop {
        let page = source
            .transfer_page(
                b.public_key(),
                &credentials,
                &[f.public],
                cursor,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        assert!(page.frames.len() <= 32);
        for frame in page.frames {
            assert_eq!(frame.scope().unwrap(), f.public);
            assert!(
                original
                    .iter()
                    .any(|old| old.to_bytes().unwrap() == frame.to_bytes().unwrap())
            );
            assert!(received.insert(frame.id().unwrap()));
            target.receive(frame).await.unwrap();
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(received.len(), 34);
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 34);
    assert!(target.snapshot(f.public).await.unwrap().complete);
    let late = source
        .author(
            [100; 32],
            vec![change(f.public, 100, None, Some(f.app().name("late")))],
            vec![],
        )
        .await
        .unwrap();
    let mut cursor = None;
    let mut found = false;
    loop {
        let page = source
            .transfer_page(
                b.public_key(),
                &credentials,
                &[f.public],
                cursor,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        found |= page
            .frames
            .iter()
            .any(|frame| frame.id().unwrap() == late.id().unwrap());
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    assert!(found);
    let relay_key = PrivateKey::new();
    let relay = EncryptedReplica::open(
        dir.path().join("relay.db"),
        f.app(),
        f.config(
            &relay_key,
            vec![grant(f.public, &[Right::Custody], &[])],
            &[],
        ),
    )
    .await
    .unwrap();
    let mut sorted = original.clone();
    sorted.sort_by_key(|frame| frame.id().unwrap());
    let first = sorted.first().unwrap().clone();
    let last = sorted.last().unwrap().clone();
    let cursor = last.id().unwrap();
    assert_eq!(relay.receive(last).await.unwrap(), ReceiveStatus::Custody);
    assert_eq!(
        relay.receive(first.clone()).await.unwrap(),
        ReceiveStatus::Custody,
        "custody is not application"
    );
    assert!(
        relay
            .transfer_page(
                b.public_key(),
                &credentials,
                &[f.public],
                Some(cursor),
                MAX_SECURE_FRAME
            )
            .await
            .unwrap()
            .frames
            .is_empty()
    );
    let restarted = relay
        .transfer_page(
            b.public_key(),
            &credentials,
            &[f.public],
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    assert!(
        restarted
            .frames
            .iter()
            .any(|frame| frame.id().unwrap() == first.id().unwrap()),
        "a hash arriving before the cursor is served by the next pass"
    );
    assert_eq!(
        relay.receipt_status(first.id().unwrap()).await.unwrap(),
        ReceiveStatus::Custody
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn shadow_switch_rollback_reopen_and_tombstones_preserve_original_history() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let config = f.config(&node, f.full(), &[f.public, f.private]);
    let credentials = config.credentials.clone();
    let replica = EncryptedReplica::open(dir.path().join("a.db"), f.app(), config)
        .await
        .unwrap();
    let first = replica
        .author(
            [1; 32],
            vec![change(f.public, 1, None, Some(f.app().name("alive")))],
            vec![],
        )
        .await
        .unwrap();
    replica
        .author(
            [2; 32],
            vec![change(f.public, 1, Some(f.app().name("alive")), None)],
            vec![],
        )
        .await
        .unwrap();
    replica
        .author(
            [3; 32],
            vec![change(f.private, 1, None, Some(f.app().salary("456")))],
            vec![],
        )
        .await
        .unwrap();
    let before = replica.snapshot(f.public).await.unwrap();
    let other = replica.snapshot(f.private).await.unwrap();
    let mut revisions = replica.observe_revision();
    revisions.borrow_and_update();
    replica.inject_failure(0, 1).await;
    assert!(replica.rebuild_projection(f.public).await.is_err());
    assert_eq!(
        replica.snapshot(f.public).await.unwrap().revision,
        before.revision
    );
    assert!(!revisions.has_changed().unwrap());
    replica.rebuild_projection(f.public).await.unwrap();
    assert!(revisions.has_changed().unwrap());
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows, before.rows);
    assert_eq!(replica.snapshot(f.private).await.unwrap().rows, other.rows);
    assert_eq!(
        replica.companion(f.public, [1; 32]).await.unwrap(),
        Companion::Deleted
    );
    assert_eq!(
        replica.receive(first.clone()).await.unwrap(),
        ReceiveStatus::Duplicate
    );
    let frames = replica
        .transfer_page(
            node.public_key(),
            &credentials,
            &[f.public],
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap()
        .frames;
    assert!(
        frames
            .iter()
            .any(|frame| frame.to_bytes().unwrap() == first.to_bytes().unwrap())
    );
    drop(replica);
    let reopened = EncryptedReplica::open(
        dir.path().join("a.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public, f.private]),
    )
    .await
    .unwrap();
    assert!(reopened.snapshot(f.public).await.unwrap().rows.is_empty());
    assert_eq!(
        reopened.companion(f.public, [1; 32]).await.unwrap(),
        Companion::Deleted
    );
}

fn wide_row(index: u16) -> [u8; 32] {
    let mut row = [0; 32];
    row[..2].copy_from_slice(&index.to_be_bytes());
    row
}

const ROWS_PER_OPERATION: u16 = 32;
const OPERATIONS_PAST_A_SNAPSHOT: u16 = 33;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pages_bound_reads_and_rebuild_streams_past_the_snapshot_limit() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = EncryptedReplica::open(
        dir.path().join("a.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public, f.private]),
    )
    .await
    .unwrap();
    let mut created = Vec::new();
    for batch in 0..OPERATIONS_PAST_A_SNAPSHOT {
        let changes = (0..ROWS_PER_OPERATION)
            .map(|offset| RowChange {
                scope: f.public,
                row: wide_row(batch * ROWS_PER_OPERATION + offset),
                before: None,
                after: Some(f.app().name("first")),
            })
            .collect();
        let mut handle = [7; 32];
        handle[0] = batch as u8;
        created.push(replica.author(handle, changes, vec![]).await.unwrap());
    }
    let edit = |row, before: &str, after: Option<&str>| RowChange {
        scope: f.public,
        row: wide_row(row),
        before: Some(f.app().name(before)),
        after: after.map(|name| f.app().name(name)),
    };
    replica
        .author(
            [200; 32],
            vec![edit(5, "first", Some("edited"))],
            vec![created[0].id().unwrap()],
        )
        .await
        .unwrap();
    replica
        .author(
            [201; 32],
            vec![edit(40, "first", None)],
            vec![created[1].id().unwrap()],
        )
        .await
        .unwrap();
    replica
        .author(
            [202; 32],
            vec![change(f.private, 1, None, Some(f.app().salary("123")))],
            vec![],
        )
        .await
        .unwrap();

    assert!(matches!(
        replica.snapshot(f.public).await,
        Err(Error::Quota { .. })
    ));
    for refused in [0, MAX_SNAPSHOT_ROWS + 1] {
        assert!(
            replica
                .snapshot_page(f.public, None, refused)
                .await
                .is_err()
        );
    }
    let read_all = || async {
        let (mut rows, mut cursor, mut pages) = (BTreeMap::new(), None, 0);
        loop {
            let page = replica.snapshot_page(f.public, cursor, 100).await.unwrap();
            assert!(page.complete && page.rows.len() <= 100);
            assert!(page.rows.keys().all(|row| Some(*row) > cursor));
            pages += 1;
            rows.extend(page.rows);
            cursor = page.next;
            if cursor.is_none() {
                return (rows, pages);
            }
        }
    };
    let (before, pages) = read_all().await;
    assert_eq!(
        (before.len(), pages),
        (
            usize::from(OPERATIONS_PAST_A_SNAPSHOT * ROWS_PER_OPERATION) - 1,
            11
        )
    );
    assert_eq!(before[&wide_row(5)], f.app().name("edited"));
    assert!(!before.contains_key(&wide_row(40)));
    let private = replica
        .snapshot_page(f.private, Some(wide_row(0)), 10)
        .await
        .unwrap();
    assert_eq!(
        private.rows.len(),
        1,
        "a cursor is a row key inside the requested scope and cannot leave it"
    );
    assert!(private.rows.contains_key(&[1; 32]));
    let last = replica
        .snapshot_page(f.public, Some([255; 32]), 10)
        .await
        .unwrap();
    assert!(last.rows.is_empty() && last.next.is_none());

    replica.rebuild_projection(f.public).await.unwrap();
    assert_eq!(read_all().await.0, before);
    assert_eq!(replica.snapshot(f.private).await.unwrap().rows.len(), 1);
    assert_eq!(
        replica.companion(f.public, wide_row(40)).await.unwrap(),
        Companion::Deleted
    );
    assert_eq!(
        replica.companion(f.public, wide_row(5)).await.unwrap(),
        Companion::Present(f.app().name("edited"))
    );
    drop(replica);
    let reopened_after_auditing_the_rebuilt_projection = EncryptedReplica::open(
        dir.path().join("a.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let reopened = reopened_after_auditing_the_rebuilt_projection;
    let keyless = reopened.snapshot_page(f.private, None, 10).await.unwrap();
    assert!(
        keyless.rows.is_empty() && !keyless.complete && keyless.next.is_none(),
        "without the key a readable scope yields no rows and is not complete"
    );
    assert_eq!(
        reopened.companion(f.private, [1; 32]).await.unwrap(),
        Companion::Unavailable
    );
    assert_eq!(
        reopened
            .snapshot_page(f.public, Some(wide_row(39)), 1)
            .await
            .unwrap()
            .rows
            .into_keys()
            .collect::<Vec<_>>(),
        vec![wide_row(41)]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn read_and_replay_queries_use_indexes() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = EncryptedReplica::open(
        dir.path().join("a.db"),
        f.app(),
        f.config(&PrivateKey::new(), f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    for sql in [
        "SELECT 1 FROM secure_operations WHERE scope=x'00' AND status='pending' LIMIT 1",
        "SELECT hash,header FROM secure_operations WHERE scope=x'00' AND status='applied' AND hash>x'' ORDER BY hash LIMIT 32",
        "SELECT row,fields FROM secure_row_records WHERE scope=x'00' AND row>x'' ORDER BY row LIMIT 256",
        "SELECT fields FROM secure_checkpoint_overlay WHERE scope=1 AND row=x'00'",
        "SELECT peer,applied>0 FROM secure_peer_frontiers WHERE scope=x'00' AND author=x'00' AND held>0",
    ] {
        let plan = format!(
            "{:?}",
            rows(&inner.conn, &format!("EXPLAIN QUERY PLAN {sql}"))
                .await
                .unwrap()
        );
        assert!(plan.contains("SEARCH") && !plan.contains("SCAN"), "{plan}");
        assert!(!plan.contains("TEMP B-TREE"), "{plan}");
    }
    let plan = format!(
        "{:?}",
        rows(
            &inner.conn,
            "EXPLAIN QUERY PLAN SELECT COUNT(DISTINCT txn) FROM secure_replayed WHERE sealed=0",
        )
        .await
        .unwrap()
    );
    assert!(
        plan.contains("secure_replayed_unsealed"),
        "only unsealed members are counted, never every replayed one: {plan}"
    );
    for sql in [
        crate::replica::replay::unchecked::SCOPES_WITH_NOTES,
        crate::replica::replay::unchecked::CLEAR_OUTDATED_NOTES,
    ] {
        let placeholders = sql.matches('?').count();
        let plan = crate::storage::collect_rows(
            inner
                .conn
                .query(
                    format!("EXPLAIN QUERY PLAN {sql}"),
                    crate::storage::bindings(vec![SqlValue::Integer(1); placeholders]),
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        let plan = format!("{plan:?}");
        assert!(
            plan.contains("secure_replayed_unsealed"),
            "an opening reads the open writes, never every retained one: {plan}"
        );
    }
    let position = (
        1,
        crate::replica::Stamp {
            clock: 1,
            author: rocky_core::WriterId::from_slice(&[0; 32]).unwrap(),
            sequence: 1,
        },
    );
    let plan = format!(
        "{:?}",
        crate::storage::collect_rows(
            inner
                .conn
                .query(
                    format!(
                        "EXPLAIN QUERY PLAN {}",
                        crate::replica::replay::outcomes::REPLAYED_PREFIX
                    ),
                    crate::storage::bindings(
                        crate::replica::replay::order_bindings(1, &position).unwrap()
                    ),
                )
                .await
                .unwrap()
        )
        .await
        .unwrap()
    );
    assert!(
        plan.contains("COVERING INDEX secure_replayed_author") && !plan.contains("TEMP B-TREE"),
        "a replayed prefix reads the author index, never the members' undo images: {plan}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_analyzed_replay_table_reads_a_prefix_from_the_author_index() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = EncryptedReplica::open(
        dir.path().join("schema.db"),
        f.app(),
        f.config(&PrivateKey::new(), f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let schema: Vec<String> = rows(
        &inner.conn,
        "SELECT sql FROM sqlite_schema WHERE tbl_name='secure_replayed' AND sql IS NOT NULL ORDER BY type='index'",
    )
    .await
    .unwrap()
    .into_iter()
    .map(|row| match row.as_slice() {
        [SqlValue::Text(sql)] => sql.clone(),
        other => panic!("schema row {other:?}"),
    })
    .collect();
    const AUTHORS: i64 = 8;
    const OPEN_ERA: i64 = 4;
    let era_members = |era: i64| if era == OPEN_ERA { 2_000 } else { 500 };
    for qpsg in [false, true] {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG,
            qpsg,
        )
        .unwrap();
        for sql in &schema {
            db.execute_batch(sql).unwrap();
        }
        let mut insert = db
            .prepare("INSERT INTO secure_replayed VALUES(?,?,?,?,?,randomblob(32),randomblob(32),0,1,NULL,?,?,NULL,NULL,CASE WHEN ?6 THEN zeroblob(32) END,0)")
            .unwrap();
        let mut clock = 1_000;
        let mut sequences = [0i64; AUTHORS as usize];
        for scope in 1..=3i64 {
            for era in 0..=OPEN_ERA {
                for member in 0..era_members(era) {
                    let author = if member % 2 == 0 { 0 } else { member % AUTHORS };
                    clock += 1;
                    sequences[author as usize] += 1;
                    insert
                        .execute(rusqlite::params![
                            scope,
                            era,
                            clock,
                            vec![author as u8; 32],
                            sequences[author as usize],
                            era < OPEN_ERA,
                            (era == OPEN_ERA).then(|| vec![7u8; 2_048]),
                        ])
                        .unwrap();
                }
            }
        }
        drop(insert);
        for analyzed in [false, true] {
            if analyzed {
                db.execute_batch("ANALYZE").unwrap();
            }
            let (first, last): (i64, i64) = db
                .query_row(
                    "SELECT MIN(clock),MAX(clock) FROM secure_replayed WHERE scope=2 AND era=?",
                    [OPEN_ERA],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            for (era, clock) in [
                (OPEN_ERA, first),
                (OPEN_ERA, (first + last) / 2),
                (OPEN_ERA, last + 1),
                (0, first),
            ] {
                let mut statement = db
                    .prepare(&format!(
                        "EXPLAIN QUERY PLAN {}",
                        crate::replica::replay::outcomes::REPLAYED_PREFIX
                    ))
                    .unwrap();
                let plan: Vec<String> = statement
                    .query_map(rusqlite::params![2, era, clock, vec![3u8; 32], 1], |row| {
                        row.get(3)
                    })
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                let plan = plan.join("; ");
                assert!(
                    plan.contains("COVERING INDEX secure_replayed_author")
                        && !plan.contains("TEMP B-TREE"),
                    "qpsg {qpsg}, analyzed {analyzed}, era {era}, clock {clock}: {plan}"
                );
            }
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn wide_signed_definitions_are_cached_without_weakening_row_admission() {
    use rocky_core::{ApplicationManifest, DefinitionItem, RowApplication};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Counted {
        app: Employees,
        manifest: Arc<ApplicationManifest>,
        calls: Arc<AtomicUsize>,
    }
    impl RowApplication for Counted {
        fn manifest(&self) -> ApplicationManifest {
            self.calls.fetch_add(1, Ordering::Relaxed);
            (*self.manifest).clone()
        }
        fn permission_fields(&self) -> BTreeSet<Commitment> {
            self.app.permission_fields()
        }
        fn validate_changes(&self, changes: &[RowChange]) -> Result<(), String> {
            self.app.validate_changes(changes)
        }
    }
    let f = Fixture::new();
    let mut manifest = f.app().definition();
    for index in 2..2000 {
        let name = format!("unused-{index}");
        manifest.entities.push(DefinitionItem {
            id: manifest.item_id("entity", &name),
            name: name.clone(),
            shape: "record".into(),
        });
        for column in 0..3 {
            let name = format!("{name}.{column}");
            manifest.fields.push(DefinitionItem {
                id: manifest.item_id("field", &name),
                name,
                shape: "text".into(),
            });
        }
    }
    let signed = SignedManifest::sign(&manifest, &f.publisher).unwrap();
    let bytes = signed.to_bytes().unwrap();
    assert!(bytes.len() > MAX_SECURE_FRAME);
    assert_eq!(
        SignedManifest::from_bytes(&bytes)
            .unwrap()
            .verify_historic(f.publisher.public_key())
            .unwrap()
            .hash(),
        manifest.hash()
    );
    let manifest = Arc::new(manifest);
    let config = |node: &PrivateKey| {
        let user = crate::tests::identity_of(node);
        let (not_before, expires) = crate::tests::lifetime();
        let capability = |subject, kind, delegations| Capability {
            subject,
            kind,
            grants: if kind == PrincipalKind::Node {
                Vec::new()
            } else {
                f.full()
            },
            not_before,
            expires: if kind == PrincipalKind::Node {
                rocky_credentials::NEVER
            } else {
                expires
            },
            delegations,
            extension: rocky_credentials::Extension::new(rocky_credentials::Extended {
                node: (kind == PrincipalKind::Node).then(|| rocky_credentials::PeerId::of(subject)),
                database: Some(rocky_credentials::DatabaseContext {
                    publisher: f.publisher.public_key(),
                    scope: f.public.domain,
                }),
                sequence: (kind == PrincipalKind::Node).then_some(0),
                ..Default::default()
            })
            .unwrap(),
        };
        SecureConfig {
            publisher: f.publisher.public_key(),
            manifest: signed.clone(),
            revocations: RevocationSet::new(),
            node: node.clone(),
            credentials: CredentialChain(vec![
                SignedCapability::sign(
                    capability(user.public_key(), PrincipalKind::User, 2),
                    &f.publisher,
                )
                .unwrap(),
                SignedCapability::sign(
                    crate::tests::proven(
                        capability(node.public_key(), PrincipalKind::Node, 0),
                        node,
                        &user,
                    ),
                    &user,
                )
                .unwrap(),
            ]),
            keys: vec![KeyMaterial::new(f.public, 1, [11; 32])],
        }
    };
    let dir = Scratch::new().await;
    let a = PrivateKey::new();
    let b = PrivateKey::new();
    let source_calls = Arc::new(AtomicUsize::new(0));
    let target_calls = Arc::new(AtomicUsize::new(0));
    let source = EncryptedReplica::open(
        dir.path().join("wide-a.db"),
        Counted {
            app: f.app(),
            manifest: manifest.clone(),
            calls: source_calls.clone(),
        },
        config(&a),
    )
    .await
    .unwrap();
    let target = EncryptedReplica::open(
        dir.path().join("wide-b.db"),
        Counted {
            app: f.app(),
            manifest: manifest.clone(),
            calls: target_calls.clone(),
        },
        config(&b),
    )
    .await
    .unwrap();
    for index in 1..=10 {
        let frame = source
            .author(
                [index; 32],
                vec![change(f.public, index, None, Some(f.app().name("wide")))],
                vec![],
            )
            .await
            .unwrap();
        target.receive(frame).await.unwrap();
    }
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 10);
    assert_eq!(source_calls.load(Ordering::Relaxed), 1);
    assert_eq!(target_calls.load(Ordering::Relaxed), 1);
    let mut invalid = f.public;
    invalid.table = [0xff; 32];
    assert!(
        source
            .author(
                [99; 32],
                vec![change(invalid, 99, None, Some(f.app().name("invalid")))],
                vec![]
            )
            .await
            .is_err()
    );
    assert_eq!(source.snapshot(f.public).await.unwrap().rows.len(), 10);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_ordinary_update_applies_in_few_statements_per_row() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a, b) = (PrivateKey::new(), PrivateKey::new());
    let config = f.config(&b, f.full(), &[f.public]);
    let credentials = config.credentials.clone();
    let source = EncryptedReplica::open(
        dir.path().join("a.db"),
        f.app(),
        f.config(&a, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let target = EncryptedReplica::open(dir.path().join("b.db"), f.app(), config)
        .await
        .unwrap();
    let uncached = EncryptedReplica::open(
        dir.path().join("uncached.db"),
        f.app(),
        f.config(&b, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    uncached
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .disable_metadata_cache_for_test();
    let rows = 1..=32;
    let name = |text: &str| Some(f.app().name(text));
    let created = rows
        .clone()
        .map(|row| change(f.public, row, None, name("first")));
    source
        .author([1; 32], created.collect(), vec![])
        .await
        .unwrap();
    let page = source
        .transfer_page(
            b.public_key(),
            &credentials,
            &[f.public],
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    for frame in page.frames {
        uncached.receive(frame.clone()).await.unwrap();
        target.receive(frame).await.unwrap();
    }
    let updated = rows.map(|row| change(f.public, row, name("first"), name("second")));
    let many = source
        .author([2; 32], updated.collect(), vec![])
        .await
        .unwrap();
    let author_before = crate::sqlite::statements();
    crate::sqlite::trace_statements(true);
    let one = source
        .author(
            [3; 32],
            vec![change(f.public, 1, name("second"), name("third"))],
            vec![],
        )
        .await
        .unwrap();
    let author_trace = crate::sqlite::trace_statements(false);
    let author_count = crate::sqlite::statements() - author_before;
    let mut by_table = BTreeMap::<String, Vec<&str>>::new();
    for sql in &author_trace {
        let words: Vec<_> = sql.split_whitespace().collect();
        let table = words
            .windows(2)
            .find_map(|pair| {
                matches!(
                    pair[0].to_ascii_uppercase().as_str(),
                    "FROM" | "INTO" | "UPDATE"
                )
                .then(|| pair[1].split('(').next().unwrap_or(pair[1]).to_owned())
            })
            .unwrap_or_else(|| "transaction/control".into());
        by_table.entry(table).or_default().push(sql);
    }
    println!("P12 author_statements={author_count}");
    for (table, statements) in by_table {
        println!("P12 author_table={table} statements={}", statements.len());
        if std::env::var_os("ROCKY_TRACE_AUTHOR").is_some() {
            for sql in statements {
                println!("P12_AUTHOR_SQL table={table} {sql}");
            }
        }
    }
    let mut counts = Vec::new();
    let mut baseline = Vec::new();
    for (frame, rows) in [(many, 32), (one, 1)] {
        let before = crate::sqlite::statements();
        uncached.receive(frame.clone()).await.unwrap();
        baseline.push((crate::sqlite::statements() - before) as f64 / rows as f64);
        let before = crate::sqlite::statements();
        crate::sqlite::trace_statements(true);
        target.receive(frame).await.unwrap();
        let statements = crate::sqlite::trace_statements(false);
        if rows == 1 && std::env::var_os("ROCKY_TRACE_RECEIVE").is_some() {
            for sql in &statements {
                println!("P09_RECEIVE_SQL {sql}");
            }
        }
        assert!(
            !statements
                .iter()
                .any(|sql| sql.starts_with("INSERT INTO secure_row_keys")),
            "an ordinary update rewrote an unchanged key index"
        );
        for table in ["secure_subscriptions", "secure_roles", "secure_checkpoints"] {
            let reads = statements
                .iter()
                .filter(|sql| sql.starts_with("SELECT") && sql.contains(table))
                .count();
            assert!(reads <= 1, "{table}: {reads} metadata reads");
        }
        counts.push((crate::sqlite::statements() - before) as f64 / rows as f64);
    }
    println!(
        "P09 statements_per_row many={} one={} uncached_many={} uncached_one={}",
        counts[0], counts[1], baseline[0], baseline[1]
    );
    assert!(counts[0] <= 8.0, "{counts:?}");
    assert!(
        counts
            .iter()
            .zip(&baseline)
            .all(|(cached, direct)| cached < direct)
    );
    assert_eq!(
        target.snapshot(f.public).await.unwrap().rows,
        uncached.snapshot(f.public).await.unwrap().rows
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn lthash_fixture_matches_phase_start() {
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[41; 32]));
    let dir = Scratch::new().await;
    let node = PrivateKey::from_bytes(&[42; 32]);
    let replica = EncryptedReplica::open(
        dir.path().join("digest.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner.conn.execute("BEGIN IMMEDIATE", ()).await.unwrap();
    let digest = inner.fixed_row_digest(1_000).await.unwrap();
    inner.conn.execute("ROLLBACK", ()).await.unwrap();
    let repeated = inner.fixed_row_digest(1_000).await.unwrap();
    assert_eq!(
        digest, repeated,
        "rebuilding the same canonical corpus is deterministic"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn frame_metadata_observes_writes_and_rollback() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = EncryptedReplica::open(
        dir.path().join("cache.db"),
        f.app(),
        f.config(&PrivateKey::new(), f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let role = inner.role().await.unwrap();
    let subscribed = inner.subscribed(f.public).await.unwrap();
    let before = crate::sqlite::statements();
    assert_eq!(inner.role().await.unwrap(), role);
    assert_eq!(inner.subscribed(f.public).await.unwrap(), subscribed);
    assert_eq!(crate::sqlite::statements(), before);
    inner.conn.execute("BEGIN IMMEDIATE", ()).await.unwrap();
    inner
        .conn
        .execute(
            "INSERT OR IGNORE INTO secure_subscriptions VALUES(?)",
            [encode(&f.public).unwrap()],
        )
        .await
        .unwrap();
    assert!(inner.subscribed(f.public).await.unwrap());
    let changed = super::super::replica::roles::RoleConfig {
        role: super::super::replica::roles::ReplicaRole::Partial,
    };
    inner.conn.execute(
        "INSERT INTO secure_roles VALUES(1,?) ON CONFLICT(id) DO UPDATE SET config=excluded.config",
        [encode(&changed).unwrap()],
    ).await.unwrap();
    assert_eq!(inner.role().await.unwrap(), changed);
    inner.conn.execute("ROLLBACK", ()).await.unwrap();
    inner.invalidate_context();
    assert_eq!(inner.role().await.unwrap(), role);
    assert_eq!(inner.subscribed(f.public).await.unwrap(), subscribed);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unchanged_held_refresh_does_not_scan_history() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = EncryptedReplica::open(
        dir.path().join("held.db"),
        f.app(),
        f.config(&PrivateKey::new(), f.full(), &[f.public, f.private]),
    )
    .await
    .unwrap();
    replica
        .author(
            [1; 32],
            vec![change(f.public, 1, None, Some(f.app().name("one")))],
            vec![],
        )
        .await
        .unwrap();
    replica
        .author(
            [99; 32],
            vec![change(f.private, 1, None, Some(f.app().salary("100")))],
            vec![],
        )
        .await
        .unwrap();
    assert!(replica.held_changes().await.unwrap().is_empty());
    let before = crate::sqlite::statements();
    assert!(replica.held_changes().await.unwrap().is_empty());
    let empty = crate::sqlite::statements() - before;
    for index in 2..=10 {
        replica
            .author(
                [index; 32],
                vec![change(f.public, index, None, Some(f.app().name("more")))],
                vec![],
            )
            .await
            .unwrap();
    }
    let before = crate::sqlite::statements();
    assert!(replica.held_changes().await.unwrap().is_empty());
    assert_eq!(crate::sqlite::statements() - before, empty);
    replica.forget_key(f.private).await;
    crate::sqlite::trace_statements(true);
    assert!(replica.held_changes().await.unwrap().is_empty());
    let statements = crate::sqlite::trace_statements(false);
    assert_eq!(
        statements
            .iter()
            .filter(|sql| sql.starts_with("SELECT o.hash,p.scope"))
            .count(),
        1
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn selected_row_replay_does_not_materialize_the_remaining_history() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE secure_operations(hash INTEGER PRIMARY KEY,header BLOB,body BLOB,status TEXT);
        CREATE TABLE secure_applied(position INTEGER PRIMARY KEY,scope INTEGER,hash INTEGER);
        CREATE INDEX applied_scope ON secure_applied(scope,position);
        CREATE TABLE secure_row_positions(scope INTEGER,row INTEGER,position INTEGER,PRIMARY KEY(scope,row,position)) WITHOUT ROWID;
        CREATE INDEX row_position_operations ON secure_row_positions(position,scope,row);
        CREATE TABLE secure_finalization_rows(scope INTEGER,row INTEGER,PRIMARY KEY(scope,row)) WITHOUT ROWID;
        WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<128)
        INSERT INTO secure_applied SELECT i,1,i FROM n;
        INSERT INTO secure_operations SELECT hash,X'01',X'02','applied' FROM secure_applied WHERE hash<>4;
        INSERT INTO secure_row_positions SELECT scope,position,position FROM secure_applied;
        INSERT INTO secure_finalization_rows SELECT scope,position FROM secure_applied;").unwrap();
    let mut query = db
        .prepare(crate::replica::checkpoint::ROW_REPLAY_SQL)
        .unwrap();
    let result: Vec<(i64, Option<Vec<u8>>)> = query
        .query_map([1, 0, 128, 8], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        result.iter().map(|row| row.0).collect::<Vec<_>>(),
        (1..=8).collect::<Vec<_>>()
    );
    assert_eq!(
        result[3].1, None,
        "missing operation bodies must remain visible to corruption checks"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn the_writer_bounds_both_main_and_temporary_page_caches() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = EncryptedReplica::open(
        dir.path().join("cache.db"),
        f.app(),
        f.config(&PrivateKey::new(), f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let mut caches = Vec::new();
    for schema in ["main", "temp"] {
        let result = rows(&inner.conn, &format!("PRAGMA {schema}.cache_size"))
            .await
            .unwrap();
        let [row] = result.as_slice() else {
            panic!("missing {schema} cache setting")
        };
        let [SqlValue::Integer(kib)] = row.as_slice() else {
            panic!("invalid {schema} cache setting")
        };
        assert!(*kib < 0, "{schema} cache must be explicitly bounded in KiB");
        caches.push(*kib);
    }
    let budget = if cfg!(target_os = "android") {
        8192
    } else {
        32768
    };
    assert_eq!(caches.iter().sum::<i64>(), -budget);
    assert_eq!(
        rows(&inner.conn, "PRAGMA temp_store").await.unwrap(),
        vec![vec![SqlValue::Integer(0)]]
    );
}

#[cfg(feature = "qualification")]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn author_transaction_and_bundle_acquisitions_are_interactive() {
    let f = Fixture::new();
    let directory = Scratch::new().await;
    let source = EncryptedReplica::open(
        directory.path().join("classes.db"),
        f.app(),
        f.config(&PrivateKey::new(), f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let measurements = source.lock_measurements();
    for bundle in [false, true] {
        measurements.start();
        let changes = vec![change(
            f.public,
            1,
            if bundle {
                Some(f.app().name("first"))
            } else {
                None
            },
            Some(f.app().name(if bundle { "second" } else { "first" })),
        )];
        if bundle {
            source
                .author_bundle(
                    [2; 32],
                    changes.into_iter().map(RowWrite::changed).collect(),
                    vec![],
                )
                .await
                .unwrap();
        } else {
            source.author([1; 32], changes, vec![]).await.unwrap();
        }
        let snapshot = measurements.stop();
        assert!(
            snapshot
                .holders
                .keys()
                .any(|(site, class)| site.contains("replica/group.rs:") && class == "Interactive"),
            "{snapshot:?}"
        );
        assert!(
            snapshot
                .holders
                .keys()
                .any(|(_, class)| class == "Background"),
            "post-flush maintenance: {snapshot:?}"
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn interned_record_caches_stay_bounded_during_intake() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a, b) = (PrivateKey::new(), PrivateKey::new());
    let source = EncryptedReplica::open(
        dir.path().join("a.db"),
        f.app(),
        f.config(&a, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let target = EncryptedReplica::open(
        dir.path().join("b.db"),
        f.app(),
        f.config(&b, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let rows = 3 * crate::replica::INTERNED as u8;
    for row in 1..=rows {
        let frame = source
            .author(
                [row; 32],
                vec![change(f.public, row, None, Some(f.app().name("n")))],
                vec![],
            )
            .await
            .unwrap();
        target.receive(frame).await.unwrap();
    }
    for replica in [&source, &target] {
        let entries = replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .interned_entries();
        assert!(entries <= crate::replica::INTERNED, "{entries}");
        assert_eq!(
            replica.snapshot(f.public).await.unwrap().rows.len(),
            usize::from(rows)
        );
    }
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn single_row_sql_inserts_write_few_wal_frames() {
    use super::compaction::{follow_main, insert, open};
    const WARM_ROWS: usize = 64;
    const MEASURED_INSERTS: i64 = 32;
    const WAL_FRAMES_PER_INSERT: i64 = 64;
    let lineage = super::generations::Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "frames", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    for row in 0..WARM_ROWS {
        insert(&replica, &format!("warm{row}"), "warm").await;
    }
    let wal_frames = |mode: &'static str| {
        let replica = &replica;
        async move {
            let inner = replica.inner.lock(crate::replica::Class::Background).await;
            match rows(&inner.conn, &format!("PRAGMA wal_checkpoint({mode})"))
                .await
                .unwrap()
                .first()
                .map(Vec::as_slice)
            {
                Some([SqlValue::Integer(0), SqlValue::Integer(log), _]) => *log,
                other => panic!("{other:?}"),
            }
        }
    };
    let mut written = 0;
    for row in 0..MEASURED_INSERTS {
        assert_eq!(wal_frames("TRUNCATE").await, 0);
        insert(&replica, &format!("single{row}"), "one row").await;
        written += wal_frames("PASSIVE").await;
    }
    let per_insert = written / MEASURED_INSERTS;
    assert!(
        per_insert <= WAL_FRAMES_PER_INSERT,
        "a single-row insert wrote {per_insert} WAL frames on average"
    );
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn no_full_index_repeats_the_leading_columns_of_another() {
    use super::compaction::{follow_main, insert, open};
    let lineage = super::generations::Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "indexes", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "row", "value").await;
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let mut indexes = Vec::new();
    for listed in rows(
        &inner.conn,
        "SELECT m.name,l.name FROM sqlite_schema m JOIN pragma_index_list(m.name) l WHERE m.type='table' AND l.partial=0",
    )
    .await
    .unwrap()
    {
        let [SqlValue::Text(table), SqlValue::Text(index)] = listed.as_slice() else {
            panic!("{listed:?}");
        };
        let columns: Vec<_> = rows(
            &inner.conn,
            &format!("SELECT name FROM pragma_index_info('{index}') ORDER BY seqno"),
        )
        .await
        .unwrap()
        .into_iter()
        .map(|column| format!("{column:?}"))
        .collect();
        indexes.push((table.clone(), index.clone(), columns));
    }
    for (table, index, columns) in &indexes {
        for (other_table, other, other_columns) in &indexes {
            assert!(
                table != other_table
                    || index == other
                    || other_columns.len() <= columns.len()
                    || other_columns[..columns.len()] != columns[..],
                "{index} on {table} repeats the leading columns of {other}"
            );
        }
    }
}

#[cfg(not(target_family = "wasm"))]
fn bench_size(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

#[cfg(not(target_family = "wasm"))]
#[ignore = "times a replayed prefix over a large open era, sized by ROCKY_PREFIX_MEMBERS (5000), ROCKY_PREFIX_UNDO bytes (5400) and ROCKY_PREFIX_CALLS (200): cargo test -p rocky-secure --lib tests::scaling::replayed_prefix_cost -- --ignored --nocapture"]
#[tokio::test]
async fn replayed_prefix_cost() {
    const AUTHORS: u64 = 8;
    let members = bench_size("ROCKY_PREFIX_MEMBERS", 5_000);
    let undo = bench_size("ROCKY_PREFIX_UNDO", 5_400);
    let calls = bench_size("ROCKY_PREFIX_CALLS", 200);
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("a.db");
    let replica = EncryptedReplica::open(
        &path,
        f.app(),
        f.config(&PrivateKey::new(), f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let started = std::time::Instant::now();
    inner
        .conn
        .execute(
            &format!(
                "INSERT INTO secure_replayed WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<{last}) SELECT 1,0,1000+i/{AUTHORS},CAST(printf('%032d',i%{AUTHORS}) AS BLOB),i/{AUTHORS},randomblob(32),randomblob(32),0,1,NULL,0,randomblob({undo}),NULL,NULL,NULL,0 FROM n",
                last = members - 1
            ),
            (),
        )
        .await
        .unwrap();
    let filled = started.elapsed();
    let author =
        |index: u64| rocky_core::WriterId::from_slice(format!("{index:032}").as_bytes()).unwrap();
    let end = (
        0,
        crate::replica::Stamp {
            clock: 1000 + members / AUTHORS + 1,
            author: author(0),
            sequence: 0,
        },
    );
    assert_eq!(
        inner.replayed_prefix_for_test(1, end).await.unwrap().len() as u64,
        AUTHORS.min(members)
    );
    let mut samples = Vec::new();
    for call in 0..calls {
        let order = (
            0,
            crate::replica::Stamp {
                clock: 1000 + members / AUTHORS - call % 16,
                author: author(call % AUTHORS),
                sequence: members,
            },
        );
        let started = std::time::Instant::now();
        let prefix = inner.replayed_prefix_for_test(1, order).await.unwrap();
        samples.push(started.elapsed());
        assert!(!prefix.is_empty());
    }
    samples.sort();
    let percentile = |p: usize| samples[(samples.len() - 1) * p / 100];
    println!(
        "replayed_prefix_cost members={members} undo={undo} calls={calls} fill={filled:?} prefix_p50={:?} prefix_p95={:?} prefix_max={:?} prefix_mean={:?} file_and_wal_mb={:.1}",
        percentile(50),
        percentile(95),
        samples.last().unwrap(),
        samples.iter().sum::<std::time::Duration>() / samples.len() as u32,
        ["a.db", "a.db-wal"]
            .iter()
            .filter_map(|name| std::fs::metadata(dir.path().join(name)).ok())
            .map(|file| file.len())
            .sum::<u64>() as f64
            / 1e6,
    );
}

async fn operations_schema() -> Vec<String> {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = EncryptedReplica::open(
        dir.path().join("schema.db"),
        f.app(),
        f.config(&PrivateKey::new(), f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    rows(
        &inner.conn,
        "SELECT sql FROM sqlite_schema WHERE tbl_name IN ('secure_operations','secure_quarantine') AND type IN ('table','index') AND sql IS NOT NULL ORDER BY type='index'",
    )
    .await
    .unwrap()
    .into_iter()
    .map(|row| match row.as_slice() {
        [SqlValue::Text(sql)] => sql.clone(),
        other => panic!("schema row {other:?}"),
    })
    .collect()
}

const STATUSES: [&str; 4] = ["applied", "pending", "held", "abandoned"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Statistics {
    Missing,
    OfOneOperation,
    Current,
}

const EVERY_STATISTICS: [Statistics; 3] = [
    Statistics::Missing,
    Statistics::OfOneOperation,
    Statistics::Current,
];

fn operations_with_history(
    schema: &[String],
    per_author: i64,
    statistics: Statistics,
) -> rusqlite::Connection {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG,
        true,
    )
    .unwrap();
    for sql in schema {
        db.execute_batch(sql).unwrap();
    }
    if statistics == Statistics::OfOneOperation {
        db.execute_batch(
            "INSERT INTO secure_operations VALUES(x'00',x'00',x'00',0,x'',x'','pending',x'');
            INSERT INTO secure_quarantine VALUES(x'00','',1,0,0,0);
            ANALYZE;
            DELETE FROM secure_operations;
            DELETE FROM secure_quarantine",
        )
        .unwrap();
    }
    let mut insert = db
        .prepare("INSERT INTO secure_operations VALUES(?,?,?,?,?,x'',?,x'')")
        .unwrap();
    for scope in [1u8, 2] {
        for author in 1u8..=5 {
            for sequence in 0..per_author {
                let tail = per_author - 1 - sequence;
                let mixed = STATUSES[usize::try_from(
                    (sequence * 7 + i64::from(author) * 3 + i64::from(scope)) % 11,
                )
                .unwrap()
                    % STATUSES.len()];
                let status = match author {
                    5 if sequence % 2 == 0 => "held",
                    5 => "abandoned",
                    4 if tail < 3 => "pending",
                    _ if tail < 3 => mixed,
                    _ if mixed == "pending" => "applied",
                    _ => mixed,
                };
                let hash = [scope, author, (sequence >> 8) as u8, sequence as u8];
                insert
                    .execute(rusqlite::params![
                        hash.to_vec(),
                        vec![author],
                        vec![scope],
                        sequence,
                        hash.to_vec(),
                        status
                    ])
                    .unwrap();
            }
        }
    }
    drop(insert);
    if statistics == Statistics::Current {
        db.execute_batch("ANALYZE").unwrap();
    }
    db
}

fn heads(db: &rusqlite::Connection, sql: &str, scope: u8) -> (BTreeSet<Vec<u8>>, i32) {
    let mut statement = db.prepare(sql).unwrap();
    statement.reset_status(rusqlite::StatementStatus::VmStep);
    let heads = statement
        .query_map([vec![scope]], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    (
        heads,
        statement.get_status(rusqlite::StatementStatus::VmStep),
    )
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn per_author_head_queries_match_a_full_scan_and_cost_the_same_at_any_history() {
    const SCANNED_APPLIED: &str = "SELECT o.hash,o.header FROM secure_operations o WHERE o.scope=? AND o.status='applied' AND o.sequence=(SELECT MAX(sequence) FROM secure_operations WHERE scope=o.scope AND author=o.author AND status='applied')";
    const SCANNED_PENDING: &str = "SELECT o.hash,o.header FROM secure_operations o WHERE o.scope=?1 AND o.status='pending' AND o.sequence=(SELECT MIN(sequence) FROM secure_operations WHERE scope=o.scope AND author=o.author AND status='pending')";
    let schema = operations_schema().await;
    let queries = [
        (crate::replica::LATEST_APPLIED_PER_AUTHOR, SCANNED_APPLIED),
        (crate::replica::EARLIEST_PENDING_PER_AUTHOR, SCANNED_PENDING),
    ];
    let mut steps = Vec::new();
    for per_author in [4, 40, 400] {
        for statistics in EVERY_STATISTICS {
            let db = operations_with_history(&schema, per_author, statistics);
            for (query, scanned) in queries {
                for scope in [1, 2, 3] {
                    let (found, cost) = heads(&db, query, scope);
                    assert_eq!(
                        found,
                        heads(&db, scanned, scope).0,
                        "{query} at {per_author} operations per author, statistics {statistics:?}"
                    );
                    if per_author > 4 && scope == 1 {
                        steps.push((query, statistics, per_author, cost));
                    }
                }
            }
        }
    }
    for (query, statistics, per_author, cost) in &steps {
        let (.., shorter) = steps
            .iter()
            .find(|(other, again, length, _)| {
                other == query && again == statistics && *length == 40
            })
            .unwrap();
        assert!(
            *cost <= shorter + 64,
            "{query} costs {cost} VM steps at {per_author} operations per author against {shorter} at 40 (statistics {statistics:?}): it reads the history, not one head per author"
        );
    }
}
