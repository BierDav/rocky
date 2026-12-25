use super::*;

async fn updated(session: &SecureSql<TypedRows>, done: i64) {
    insert(
        session,
        "UPDATE items SET done=? WHERE key='a'",
        vec![SqlValue::Integer(done)],
    )
    .await
    .unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_commit_on_an_analyzed_file_prepares_no_statement_again() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let replica = t
        .open(
            &dir.path().join("analyzed.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let session = sql(&replica, &[t.items]).await;
    insert(&session, "INSERT INTO items VALUES('a','first',0)", vec![])
        .await
        .unwrap();
    for done in 0..20 {
        updated(&session, done).await;
    }
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute("ANALYZE", ())
        .await
        .unwrap();
    updated(&session, 20).await;
    crate::sqlite::trace_reprepared(true);
    updated(&session, 21).await;
    assert_eq!(
        crate::sqlite::trace_reprepared(false),
        Vec::<String>::new(),
        "statistics must not make a commit compile its cached statements again"
    );
}

async fn execute(replica: &EncryptedReplica<TypedRows>, sql: &str) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner.conn.execute(sql, ()).await.unwrap();
}

async fn analyzed_rows(replica: &EncryptedReplica<TypedRows>, tables: &str) -> Vec<String> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let sql = format!("SELECT DISTINCT stat FROM sqlite_stat1 WHERE tbl GLOB '{tables}'");
    crate::storage::rows(&inner.conn, &sql)
        .await
        .unwrap()
        .into_iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Text(stat)] => stat.split(' ').next().unwrap().to_owned(),
            other => panic!("{other:?}"),
        })
        .collect()
}

async fn sampled_tables(replica: &EncryptedReplica<TypedRows>) -> Vec<Vec<SqlValue>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let sql = "SELECT DISTINCT tbl FROM sqlite_stat4 WHERE tbl GLOB 'secure_*' OR tbl='items'";
    crate::storage::rows(&inner.conn, sql).await.unwrap()
}

const WAITING_AUTHORS: usize = 8;

async fn eight_authors_whose_last_write_waits(replica: &EncryptedReplica<TypedRows>, history: u64) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let applied = "SELECT header,body,scope,chain FROM secure_operations WHERE status='applied'";
    let applied = crate::storage::rows(&inner.conn, applied).await.unwrap();
    let [SqlValue::Blob(header), body, scope, chain] = applied[0].as_slice() else {
        panic!("{applied:?}");
    };
    let written: p2panda_core::Header<crate::wire::Extensions> =
        p2panda_core::cbor::decode_cbor(header.as_slice()).unwrap();
    for _ in 0..WAITING_AUTHORS {
        let author = PrivateKey::new();
        let mut header = written.clone();
        header.public_key = author.public_key();
        header.backlink = None;
        for sequence in 0..=history {
            header.seq_num = sequence;
            header.extensions.author_sequence = sequence;
            header.sign(&author);
            let status = if sequence < history {
                "applied"
            } else {
                "pending"
            };
            let values = vec![
                SqlValue::Blob(header.hash().as_bytes().to_vec()),
                SqlValue::Blob(author.public_key().as_bytes().to_vec()),
                scope.clone(),
                SqlValue::Integer(i64::try_from(sequence).unwrap()),
                SqlValue::Blob(header.to_bytes()),
                body.clone(),
                SqlValue::Text(status.into()),
                chain.clone(),
            ];
            let insert = "INSERT INTO secure_operations VALUES(?,?,?,?,?,?,?,?)";
            let values = crate::storage::bindings(values);
            inner.conn.execute(insert, values).await.unwrap();
            header.backlink = Some(header.hash());
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_commit_costs_the_same_at_any_history_with_waiting_authors_and_outdated_statistics() {
    for reopened in [true, false] {
        let mut costs = Vec::new();
        for history in [20, 200] {
            let t = Typed::new();
            let dir = Scratch::new().await;
            let (path, node) = (dir.path().join("history.db"), PrivateKey::new());
            let mut replica = t.open(&path, &node, t.full(), &[t.items]).await;
            let session = sql(&replica, &[t.items]).await;
            insert(&session, "INSERT INTO items VALUES('a','first',0)", vec![])
                .await
                .unwrap();
            drop(session);
            execute(&replica, "ANALYZE").await;
            if reopened {
                replica.close().await;
                replica = t.open(&path, &node, t.full(), &[t.items]).await;
            }
            eight_authors_whose_last_write_waits(&replica, history).await;
            let session = sql(&replica, &[t.items]).await;
            let readers = [
                sql(&replica, &[t.items]).await,
                sql(&replica, &[t.items]).await,
                sql(&replica, &[t.items]).await,
            ];
            for done in 0..3 {
                updated(&session, done).await;
            }
            let before = crate::sqlite::steps();
            updated(&session, 3).await;
            costs.push(crate::sqlite::steps() - before);
            drop(readers);
        }
        assert!(
            costs[1] <= costs[0] + 64,
            "a commit takes {costs:?} VM steps with 20 and 200 writes per waiting author (reopened {reopened})"
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn only_the_tables_of_the_application_have_statistics_and_they_follow_its_growth() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let (path, node) = (dir.path().join("growing.db"), PrivateKey::new());
    let replica = t.open(&path, &node, t.full(), &[t.items]).await;
    let session = sql(&replica, &[t.items]).await;
    let grow = async |session: &SecureSql<TypedRows>, rows: std::ops::Range<i64>| {
        for row in rows {
            let values = vec![text(&format!("row-{row}"))];
            insert(session, "INSERT INTO items VALUES(?,'title',0)", values)
                .await
                .unwrap();
        }
    };
    grow(&session, 0..1).await;
    drop(session);
    execute(&replica, "PRAGMA analysis_limit=0").await;
    execute(&replica, "ANALYZE").await;
    assert!(!analyzed_rows(&replica, "secure_*").await.is_empty());
    assert!(sampled_tables(&replica).await.len() > 1);
    replica.close().await;

    let replica = t.open(&path, &node, t.full(), &[t.items]).await;
    assert_eq!(analyzed_rows(&replica, "secure_*").await, [""; 0]);
    assert_eq!(analyzed_rows(&replica, "items").await, ["1"]);
    assert_eq!(sampled_tables(&replica).await, [[text("items")]]);
    let session = sql(&replica, &[t.items]).await;
    for (rows, analyzed) in [(1..12, "12"), (12..150, "150")] {
        grow(&session, rows).await;
        replica.flush().await.unwrap();
        let revision = *replica.observe_revision().borrow();
        assert!(replica.maintain().await);
        assert_eq!(analyzed_rows(&replica, "items").await, [analyzed]);
        assert_eq!(analyzed_rows(&replica, "secure_*").await, [""; 0]);
        assert!(sampled_tables(&replica).await.is_empty());
        assert_eq!(*replica.observe_revision().borrow(), revision);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_reader_that_is_already_open_plans_with_the_refreshed_statistics() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("reader.db");
    let replica = t
        .open(&path, &PrivateKey::new(), t.full(), &[t.items])
        .await;
    let session = sql(&replica, &[t.items]).await;
    let add = async |row: i64, title: String| {
        let values = vec![text(&format!("row-{row}")), text(&title)];
        insert(&session, "INSERT INTO items VALUES(?,?,0)", values)
            .await
            .unwrap();
    };
    execute(&replica, "CREATE INDEX items_title ON items(title)").await;
    for row in 0..20 {
        add(row, "the same".into()).await;
    }
    assert!(replica.maintain().await);

    let reader = crate::sqlite::Connection::open_read_only(&path).unwrap();
    let steps_to_find_a_title = || {
        let query = "SELECT COUNT(done) FROM items WHERE title='title 150'";
        let before = crate::sqlite::steps();
        reader.rows(query, ()).unwrap();
        crate::sqlite::steps() - before
    };
    steps_to_find_a_title();
    for row in 20..220 {
        add(row, format!("title {row}")).await;
    }
    let whole_table = steps_to_find_a_title();
    assert!(whole_table > 220, "{whole_table}");
    assert!(replica.maintain().await);
    let one_row = steps_to_find_a_title();
    assert!(one_row < 100, "{one_row} steps, before {whole_table}");
}
