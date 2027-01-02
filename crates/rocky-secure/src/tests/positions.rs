use super::*;
use crate::storage::rows;
use rocky_core::SqlValue;
use rocky_credentials::{AuthorMark, SEAL_FORMAT, SealAction, SealStatement, SignedSeal};

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn audit_rejects_altered_position_indexes() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = EncryptedReplica::open(
        dir.path().join("corrupt.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public]),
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
    replica.audit(f.public).await.unwrap();
    for (alter, restore) in [
        (
            "UPDATE secure_position_ranges SET end=end+1",
            "UPDATE secure_position_ranges SET end=end-1",
        ),
        (
            "UPDATE secure_log_ranges SET end=end+1",
            "UPDATE secure_log_ranges SET end=end-1",
        ),
    ] {
        replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .conn
            .execute(alter, ())
            .await
            .unwrap();
        assert!(
            matches!(replica.audit(f.public).await, Err(Error::Corrupt(_))),
            "{alter}"
        );
        replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .conn
            .execute(restore, ())
            .await
            .unwrap();
        replica.audit(f.public).await.unwrap();
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn position_ranges_merge_split_and_rollback_with_duplicate_custody() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = EncryptedReplica::open(
        dir.path().join("runs.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let frame = replica
        .author(
            [1; 32],
            vec![change(f.public, 1, None, Some(f.app().name("one")))],
            vec![],
        )
        .await
        .unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner.conn.execute("SAVEPOINT ranges", ()).await.unwrap();
    let mut header = frame.operation().unwrap().header;
    let start = header.extensions.author_sequence;
    for sequence in [start + 2, start + 1] {
        header.seq_num = sequence - start;
        header.extensions.author_sequence = sequence;
        header.sign(&node);
        crate::replica::positions::insert(&inner.conn, &header, 0, false, true)
            .await
            .unwrap();
    }
    let ranges = || {
        rows(
            &inner.conn,
            "SELECT start,end FROM secure_position_ranges WHERE kind=0",
        )
    };
    assert_eq!(
        ranges().await.unwrap(),
        vec![vec![
            SqlValue::Integer(start as i64),
            SqlValue::Integer((start + 2) as i64)
        ]],
        "a sparse arrival and the source bridging it merge into one range"
    );
    inner
        .conn
        .execute(
            "DELETE FROM secure_position_sources WHERE log_sequence=1",
            (),
        )
        .await
        .unwrap();
    assert_eq!(
        ranges().await.unwrap().len(),
        2,
        "removing the middle source splits the range"
    );
    header.seq_num = 1;
    header.extensions.author_sequence = start + 1;
    header.sign(&node);
    crate::replica::positions::insert(&inner.conn, &header, 0, false, true)
        .await
        .unwrap();
    crate::replica::positions::insert(&inner.conn, &header, 1, false, true)
        .await
        .unwrap();
    let mut pending = header.clone();
    pending.timestamp += 1;
    pending.sign(&node);
    crate::replica::positions::insert(&inner.conn, &pending, 0, true, false)
        .await
        .unwrap();
    inner
        .conn
        .execute(
            "UPDATE secure_position_sources SET pending=0,applied=1 WHERE hash=? AND kind=0",
            [pending.hash().as_bytes().to_vec()],
        )
        .await
        .unwrap();
    inner
        .conn
        .execute(
            "DELETE FROM secure_position_sources WHERE hash=? AND kind=0",
            [pending.hash().as_bytes().to_vec()],
        )
        .await
        .unwrap();
    inner
        .conn
        .execute(
            "DELETE FROM secure_position_sources WHERE kind=0 AND log_sequence=1",
            (),
        )
        .await
        .unwrap();
    assert_eq!(
        rows(&inner.conn, "SELECT start,end FROM secure_log_ranges")
            .await
            .unwrap()
            .len(),
        1
    );
    inner.conn.execute("ROLLBACK TO ranges", ()).await.unwrap();
    inner.conn.execute("RELEASE ranges", ()).await.unwrap();
    inner.audit_positions_for_test().await.unwrap();
}

fn maximal_inclusive_runs(held: &BTreeSet<u64>, base: u64) -> Vec<Vec<SqlValue>> {
    let mut runs: Vec<Vec<SqlValue>> = Vec::new();
    for offset in held {
        let value = (base + offset) as i64;
        match runs.last_mut() {
            Some(last) if last[1] == SqlValue::Integer(value - 1) => {
                last[1] = SqlValue::Integer(value)
            }
            _ => runs.push(vec![SqlValue::Integer(value), SqlValue::Integer(value)]),
        }
    }
    runs
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn sparse_position_ranges_merge_and_split_like_their_sequences() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = EncryptedReplica::open(
        dir.path().join("sparse.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let frame = replica
        .author(
            [1; 32],
            vec![change(f.public, 1, None, Some(f.app().name("one")))],
            vec![],
        )
        .await
        .unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner.conn.execute("SAVEPOINT sparse", ()).await.unwrap();
    let mut header = frame.operation().unwrap().header;
    let start = header.extensions.author_sequence;
    let log = header.seq_num;
    let mut held = BTreeSet::from([0u64]);
    let check = |held: BTreeSet<u64>| {
        let inner = &inner;
        async move {
            assert_eq!(
                rows(
                    &inner.conn,
                    "SELECT start,end FROM secure_position_ranges WHERE kind=0 ORDER BY start",
                )
                .await
                .unwrap(),
                maximal_inclusive_runs(&held, start)
            );
            assert_eq!(
                rows(
                    &inner.conn,
                    "SELECT start,end FROM secure_log_ranges ORDER BY start",
                )
                .await
                .unwrap(),
                maximal_inclusive_runs(&held, log)
            );
        }
    };
    let gaps = (1..=32u64).map(|n| 2 * n - 1);
    for offset in (1..=32u64).map(|n| 2 * n).chain(gaps.rev()) {
        header.seq_num = log + offset;
        header.extensions.author_sequence = start + offset;
        header.sign(&node);
        crate::replica::positions::insert(&inner.conn, &header, 0, false, true)
            .await
            .unwrap();
        held.insert(offset);
        if offset == 64 || offset == 33 {
            check(held.clone()).await;
        }
    }
    check(held.clone()).await;
    for offset in (3..64u64).step_by(5) {
        inner
            .conn
            .execute(
                "DELETE FROM secure_position_sources WHERE kind=0 AND log_sequence=?",
                [(log + offset) as i64],
            )
            .await
            .unwrap();
        held.remove(&offset);
    }
    check(held).await;
    inner.conn.execute("ROLLBACK TO sparse", ()).await.unwrap();
    inner.conn.execute("RELEASE sparse", ()).await.unwrap();
    inner.audit_positions_for_test().await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn waiting_seal_and_invalidated_frontier_match_the_log() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = EncryptedReplica::open(
        dir.path().join("frontier.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    let mut last = None;
    for n in 0_u64..8 {
        let mut row = [0; 32];
        row[..8].copy_from_slice(&n.to_be_bytes());
        let frame = replica
            .author(
                row,
                vec![RowChange {
                    scope: f.public,
                    row,
                    before: None,
                    after: Some(f.app().name("row")),
                }],
                vec![],
            )
            .await
            .unwrap();
        last = Some(frame.operation().unwrap().header);
    }
    let last = last.unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    assert_eq!(
        rows(&inner.conn, "SELECT count(*) FROM secure_operations")
            .await
            .unwrap(),
        vec![vec![SqlValue::Integer(8)]]
    );
    assert_eq!(
        rows(&inner.conn, "SELECT count(*) FROM secure_position_ranges")
            .await
            .unwrap(),
        vec![vec![SqlValue::Integer(1)]]
    );
    assert_eq!(
        rows(&inner.conn, "SELECT count(*) FROM secure_log_ranges")
            .await
            .unwrap(),
        vec![vec![SqlValue::Integer(1)]]
    );
    let waiting = SignedSeal::sign(
        SealStatement {
            format: SEAL_FORMAT,
            scope: f.public.domain,
            tip: last.extensions.tip,
            advances: vec![AuthorMark {
                author: last.extensions.author(&last.public_key).unwrap(),
                sequence: last.extensions.author_sequence + 1,
            }],
            abandoned: Vec::new(),
            action: SealAction::Continue {
                schema: f.app().definition().hash(),
            },
        },
        &f.publisher,
    )
    .unwrap();
    let scopes = [(
        f.public,
        inner.position_scope_id_for_test(f.public).await.unwrap(),
    )];
    assert!(
        inner
            .seal_waits_for_test(&waiting, &scopes)
            .await
            .unwrap()
            .is_some()
    );
    inner.invalidate_frontiers();
    assert_eq!(inner.frontier(f.public).await.unwrap().logs[0].held, 8);
    inner.audit_positions_for_test().await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn audit_rejects_a_range_table_with_the_wrong_shape() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = EncryptedReplica::open(
        dir.path().join("shape.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public]),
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
    {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute("DROP TABLE secure_position_ranges", ())
            .await
            .unwrap();
        inner
            .conn
            .execute("CREATE TABLE secure_position_ranges(value INTEGER)", ())
            .await
            .unwrap();
        inner
            .conn
            .execute("INSERT INTO secure_position_ranges VALUES(1)", ())
            .await
            .unwrap();
    }
    assert!(matches!(
        replica.audit(f.public).await,
        Err(Error::Corrupt(_))
    ));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_frontier_decodes_each_author_once_however_many_ranges_it_spans() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = EncryptedReplica::open(
        dir.path().join("ranges.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public, f.private]),
    )
    .await
    .unwrap();
    for n in 0_u64..8 {
        for scope in [f.public, f.private] {
            let mut row = [0; 32];
            row[..8].copy_from_slice(&n.to_be_bytes());
            row[8] = u8::from(scope == f.private);
            replica
                .author(
                    row,
                    vec![RowChange {
                        scope,
                        row,
                        before: None,
                        after: Some(if scope == f.private {
                            f.app().salary("42")
                        } else {
                            f.app().name("row")
                        }),
                    }],
                    vec![],
                )
                .await
                .unwrap();
        }
    }
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let [SqlValue::Integer(ranges)] = rows(&inner.conn, "SELECT count(*) FROM secure_log_ranges")
        .await
        .unwrap()
        .remove(0)[..]
    else {
        panic!("range count");
    };
    let before = inner.frontier_author_decodes();
    let frontier = inner.compute_tip_frontier(f.public).await.unwrap();
    assert!(
        ranges > 2,
        "the author's ranges interleave across two scopes"
    );
    assert_eq!(frontier.logs.len(), 1);
    assert_eq!(inner.frontier_author_decodes() - before, 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn cached_position_ranges_follow_every_change_to_the_table() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let path = dir.path().join("ranges.db");
    let replica = EncryptedReplica::open(&path, f.app(), f.config(&node, f.full(), &[f.public]))
        .await
        .unwrap();
    for id in 1..=3u8 {
        replica
            .author(
                [id; 32],
                vec![change(f.public, id, None, Some(f.app().name("row")))],
                vec![],
            )
            .await
            .unwrap();
    }
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let domain = f.public.domain;
    let agrees = async |step: &str| {
        let cached = inner.position_ranges_for_test(domain).await.unwrap();
        let scanned = inner
            .scanned_position_ranges_for_test(domain)
            .await
            .unwrap();
        assert_eq!(cached, scanned, "{step}");
        cached.len()
    };
    let run = async |sql: &str| {
        inner.conn.execute(sql, ()).await.unwrap();
    };
    let ranges = agrees("first read").await;
    assert!(ranges > 0, "the authored rows hold positions");
    let [hits, scans, kept, reread] = inner.position_range_cache_for_test();
    agrees("unchanged").await;
    assert_eq!(
        inner.position_range_cache_for_test(),
        [hits + 1, scans, kept, reread],
        "an unchanged table is answered from the cache"
    );

    run("INSERT INTO secure_position_ranges SELECT scope,author,kind,pending,end+10,end+11 FROM secure_position_ranges LIMIT 1").await;
    assert_eq!(agrees("insert").await, ranges + 1);
    run("DELETE FROM secure_position_ranges WHERE start=(SELECT MAX(start) FROM secure_position_ranges)").await;
    assert_eq!(agrees("delete").await, ranges);
    run("INSERT INTO secure_position_sources SELECT hash||x'00',kind,scope,author,sequence+20,signer,tip,log_sequence+20,pending,applied FROM secure_position_sources LIMIT 1").await;
    assert_eq!(
        agrees("trigger").await,
        ranges + 1,
        "the trigger adds a range"
    );
    run("DELETE FROM secure_position_sources WHERE length(hash)=33").await;
    let ranges = agrees("trigger delete").await;

    for (begin, undo) in [
        ("BEGIN", "ROLLBACK"),
        (
            "SAVEPOINT cache_test",
            "ROLLBACK TO cache_test; RELEASE cache_test",
        ),
    ] {
        run(begin).await;
        run("INSERT INTO secure_position_ranges SELECT scope,author,kind,pending,end+10,end+11 FROM secure_position_ranges LIMIT 1").await;
        assert_eq!(agrees(begin).await, ranges + 1, "{begin}");
        for statement in undo.split("; ") {
            run(statement).await;
        }
        assert_eq!(agrees(undo).await, ranges, "{undo}");
    }

    let other = crate::sqlite::Connection::open(&path).unwrap();
    other.execute("INSERT INTO secure_position_ranges SELECT scope,author,kind,pending,end+10,end+11 FROM secure_position_ranges LIMIT 1", ()).await.unwrap();
    assert_eq!(agrees("another connection").await, ranges + 1);
    other.execute("DELETE FROM secure_position_ranges WHERE start=(SELECT MAX(start) FROM secure_position_ranges)", ()).await.unwrap();
    assert_eq!(agrees("another connection's delete").await, ranges);
    drop(other);

    let [create] = <[String; 1]>::try_from(
        rows(
            &inner.conn,
            "SELECT sql FROM sqlite_schema WHERE name='secure_position_ranges'",
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Text(sql)] => sql.clone(),
            other => panic!("{other:?}"),
        })
        .collect::<Vec<_>>(),
    )
    .unwrap();
    run("DROP TABLE secure_position_ranges").await;
    run(&create).await;
    assert_eq!(agrees("a table swapped in by DDL").await, 0);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_rereads_only_the_position_ranges_it_changed() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = EncryptedReplica::open(
        &dir.path().join("reread.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    for id in 1..=3u8 {
        replica
            .author(
                [id; 32],
                vec![change(f.public, id, None, Some(f.app().name("row")))],
                vec![],
            )
            .await
            .unwrap();
    }
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let domain = f.public.domain;
    let agrees = async |step: &str| {
        let cached = inner.position_ranges_for_test(domain).await.unwrap();
        let scanned = inner
            .scanned_position_ranges_for_test(domain)
            .await
            .unwrap();
        assert_eq!(cached, scanned, "{step}");
        cached.len()
    };
    let run = async |sql: &str| {
        inner.conn.execute(sql, ()).await.unwrap();
    };
    let ranges = agrees("first read").await;
    let [_, scans, _, reread] = inner.position_range_cache_for_test();
    run("INSERT INTO secure_position_ranges SELECT scope,author,kind,pending,end+10,end+11 FROM secure_position_ranges LIMIT 1").await;
    run("UPDATE secure_position_ranges SET end=end+1 WHERE start=(SELECT MAX(start) FROM secure_position_ranges)").await;
    assert_eq!(agrees("one author's ranges changed").await, ranges + 1);
    let [_, after_scans, _, after_reread] = inner.position_range_cache_for_test();
    assert_eq!(
        (after_scans, after_reread),
        (scans, reread + 1),
        "a write to one author's ranges rereads that author's ranges, not the table"
    );
    run("DELETE FROM secure_position_ranges WHERE start=(SELECT MAX(start) FROM secure_position_ranges)").await;
    assert_eq!(agrees("the added range removed").await, ranges);
    run("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<300) INSERT INTO secure_position_ranges SELECT r.scope,randomblob(32),r.kind,r.pending,r.start,r.end FROM n,(SELECT * FROM secure_position_ranges LIMIT 1) r").await;
    let [_, scans, _, _] = inner.position_range_cache_for_test();
    assert_eq!(agrees("many authors' ranges changed").await, ranges + 300);
    assert_eq!(
        inner.position_range_cache_for_test()[1],
        scans + 1,
        "more changed authors than the cache rereads one by one scan the table again"
    );
    run("DELETE FROM secure_position_ranges WHERE length(author)=32 AND author NOT IN (SELECT author FROM secure_position_sources)").await;
    assert_eq!(agrees("the added authors removed").await, ranges);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_commit_by_another_connection_during_a_reread_scans_the_table_again() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let path = dir.path().join("mixed.db");
    let replica = EncryptedReplica::open(&path, f.app(), f.config(&node, f.full(), &[f.public]))
        .await
        .unwrap();
    replica
        .author(
            [1; 32],
            vec![change(f.public, 1, None, Some(f.app().name("row")))],
            vec![],
        )
        .await
        .unwrap();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let domain = f.public.domain;
    let run = async |sql: &str| {
        inner.conn.execute(sql, ()).await.unwrap();
    };
    run("INSERT INTO secure_position_ranges SELECT scope,randomblob(32),kind,pending,start,end FROM secure_position_ranges LIMIT 1").await;
    let first = inner.position_ranges_for_test(domain).await.unwrap();
    assert_eq!(
        first,
        inner
            .scanned_position_ranges_for_test(domain)
            .await
            .unwrap()
    );
    run("UPDATE secure_position_ranges SET end=end+1 WHERE author=(SELECT MIN(author) FROM secure_position_ranges)").await;
    let other = crate::sqlite::Connection::open(&path).unwrap();
    let [_, scans, _, _] = inner.position_range_cache_for_test();
    let (reached, resume) = inner.pause_position_reread_for_test();
    let interleave = async {
        reached.await.unwrap();
        other
            .execute("UPDATE secure_position_ranges SET end=end+1", ())
            .await
            .unwrap();
        resume.send(()).unwrap();
    };
    let (read, ()) = tokio::join!(inner.position_ranges_for_test(domain), interleave);
    assert_eq!(
        read.unwrap(),
        inner
            .scanned_position_ranges_for_test(domain)
            .await
            .unwrap(),
        "ranges reread across another connection's commit are not mixed with cached ones"
    );
    assert_eq!(
        inner.position_range_cache_for_test()[1],
        scans + 1,
        "a version changed during the reread scans the table again"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn the_position_audit_finds_one_altered_entry_on_any_page() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = EncryptedReplica::open(
        dir.path().join("pages.db"),
        f.app(),
        f.config(&node, f.full(), &[f.public]),
    )
    .await
    .unwrap();
    for row in 1..=8 {
        replica
            .author(
                [row; 32],
                vec![change(f.public, row, None, Some(f.app().name("row")))],
                vec![],
            )
            .await
            .unwrap();
    }
    const DIFFER: &str = "position sources differ from headers";
    const HASH: &str = "position source hash";
    let extra = "INSERT INTO secure_position_sources SELECT zeroblob(32),kind,scope,author,sequence+1,signer,tip,log_sequence+1,pending,applied FROM secure_position_sources ORDER BY sequence DESC LIMIT 1";
    let swapped = "UPDATE secure_operations SET header=(SELECT header FROM secure_operations ORDER BY hash LIMIT 1) WHERE hash=(SELECT max(hash) FROM secure_operations)";
    let mut changes = vec![
        (vec![extra.to_owned()], DIFFER),
        (vec![swapped.to_owned()], HASH),
        (
            vec![
                "DELETE FROM secure_position_sources WHERE hash=(SELECT min(hash) FROM secure_operations)".to_owned(),
                swapped.to_owned(),
            ],
            HASH,
        ),
    ];
    for at in 0..8 {
        let entry =
            format!("hash=(SELECT hash FROM secure_operations ORDER BY hash LIMIT 1 OFFSET {at})");
        changes.push((
            vec![format!("DELETE FROM secure_position_sources WHERE {entry}")],
            DIFFER,
        ));
        changes.push((
            vec![format!(
                "UPDATE secure_position_sources SET tip=zeroblob(32) WHERE {entry}"
            )],
            DIFFER,
        ));
    }
    let mut inner = replica.inner.lock(crate::replica::Class::Background).await;
    for (statements, expected) in changes {
        let result: Result<(), Error> = transaction!(inner, |inner| {
            for statement in &statements {
                inner.conn.execute(statement.as_str(), ()).await?;
            }
            inner.audit_positions_for_test().await
        });
        assert!(
            matches!(&result, Err(Error::Corrupt(reason)) if reason == expected),
            "{statements:?}: {result:?}"
        );
    }
    inner.audit_positions_for_test().await.unwrap();
}
