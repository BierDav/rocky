use super::*;
use rusqlite::types::Value;

#[derive(Clone, Copy, Debug)]
struct Shape {
    history: i64,
    waiting: i64,
}

fn never_analyzed(shape: Shape) -> rusqlite::Connection {
    let Shape { history, waiting } = shape;
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    for sql in SCHEMA
        .iter()
        .map(|sql| (*sql).to_owned())
        .chain(protocol_schema())
        .filter(|sql| !sql.starts_with("CREATE TRIGGER"))
    {
        db.execute_batch(&sql).unwrap();
    }
    db.execute_batch(&format!(
        "CREATE TEMP TABLE authors AS
            SELECT column1 AS author FROM (VALUES('author 1'),('author 2'),('author 3'),('author 4'),('author 5'));
        CREATE TEMP TABLE scopes AS
            SELECT column1 AS id,'scope '||column1 AS scope FROM (VALUES(1),(2),(3));
        CREATE TEMP TABLE sequences AS
            WITH RECURSIVE n(sequence) AS (SELECT 0 UNION ALL SELECT sequence+1 FROM n WHERE sequence<{history}+{waiting}-1)
            SELECT sequence FROM n;
        INSERT INTO secure_operations
            SELECT CAST(printf('%s %s %d',scope,author,sequence) AS BLOB),CAST(author AS BLOB),CAST(scope AS BLOB),
                sequence,x'',x'',iif(sequence<{history},'applied','pending'),x''
            FROM scopes,authors,sequences;
        INSERT INTO secure_position_ranges
            SELECT CAST(scope AS BLOB),CAST(author AS BLOB),0,0,2*sequence,2*sequence
            FROM scopes,authors,sequences WHERE sequence<{history};
        INSERT INTO secure_peer_frontiers
            SELECT author,scope,hash,1,1 FROM secure_operations WHERE status='applied';
        INSERT INTO secure_peer_regressions
            SELECT author,hash,1,1 FROM secure_operations WHERE status='applied';
        INSERT INTO secure_scope_state SELECT id,CAST(scope AS BLOB),0,0,x'',0 FROM scopes;
        INSERT INTO secure_rows(scope,row,fields)
            SELECT 1,hash,x'01' FROM secure_operations WHERE status='applied';
        INSERT INTO secure_rows(scope,row,fields) VALUES(1,x'ff01',x'00'),(1,x'ff02',x'00'),(1,x'ff03',x'00');
        INSERT INTO secure_applied
            SELECT row_number() OVER (ORDER BY rowid),1,hash FROM secure_operations WHERE status='applied';
        INSERT INTO secure_applied VALUES(1000001,1,x'01'),(1000002,1,x'02'),(1000003,1,x'03');
        INSERT INTO secure_replayed
            SELECT 1,0,position,x'',position,hash,hash,0,1,NULL,position<=1000000,NULL,NULL,NULL,CASE WHEN position<=1000000 THEN zeroblob(32) END,0 FROM secure_applied;
        INSERT INTO secure_operations VALUES
            (x'01',x'ff',x'ff',1,x'',x'','held',x''),(x'02',x'ff',x'ff',2,x'',x'','held',x'');
        INSERT INTO secure_unoffered
            SELECT hash,x'',1,x'' FROM secure_operations WHERE sequence=0 AND author=CAST('author 1' AS BLOB)"
    ))
    .unwrap();
    db
}

fn rows_and_steps(db: &rusqlite::Connection, sql: &str, params: Vec<Value>) -> (usize, i32) {
    let mut statement = db.prepare(sql).unwrap();
    let rows = if statement.readonly() {
        let mut found = statement.query(rusqlite::params_from_iter(params)).unwrap();
        let mut rows = 0;
        while found.next().unwrap().is_some() {
            rows += 1;
        }
        rows
    } else {
        statement
            .execute(rusqlite::params_from_iter(params))
            .unwrap()
    };
    (
        rows,
        statement.get_status(rusqlite::StatementStatus::VmStep),
    )
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn queries_without_statistics_cost_the_same_at_any_history_and_any_number_of_waiting_writes() {
    let blob = |text: &str| Value::Blob(text.as_bytes().to_vec());
    let writes = compaction::left_out::applied_after_a_position(3);
    let queries: [(&str, Vec<Value>, usize); 13] = [
        (incoming::FIRST_WAITING_AUTHOR, vec![], 1),
        (
            incoming::NEXT_WAITING_AUTHOR,
            vec![blob("scope 1"), blob("author 5")],
            1,
        ),
        (
            held::late::NEXT_KEPT_WRITES,
            vec![blob("scope 1"), blob("author 5"), 0.into(), 32.into()],
            32,
        ),
        (held::UNOFFERED_FRAMES, vec![], 3),
        (
            placements::TABLES_WITH_HEADERS_OF_AUTHOR,
            vec![blob("author 5")],
            3,
        ),
        (admission::PEERS_WITH_FRONTIERS, vec![], 5),
        (admission::PEERS_WITH_REGRESSIONS, vec![], 5),
        (tip_observation::PENDING_SCOPES, vec![], 3),
        (compaction::FIRST_DEAD_ROW, vec![1.into()], 1),
        (
            compaction::NEXT_DEAD_ROWS,
            vec![blob("scope 1"), blob(""), 64.into()],
            3,
        ),
        (
            replay::UNSEALED_WRITES_OF_A_CUT,
            [1, 7, 1, 1_000_000, 1_000_003].map(Value::from).to_vec(),
            3,
        ),
        (
            &writes,
            vec![
                1.into(),
                0.into(),
                Value::Blob(vec![1]),
                Value::Blob(vec![2]),
                blob("scope 1 author 1 1"),
            ],
            3,
        ),
        (
            compaction::rebootstrap::HELD_IS_NOT_APPLIED,
            vec![1.into()],
            2,
        ),
    ];
    let costs = [(40, 4), (400, 4), (40, 400)].map(|(history, waiting)| {
        let shape = Shape { history, waiting };
        let db = never_analyzed(shape);
        queries.each_ref().map(|(sql, params, expected)| {
            let (rows, steps) = rows_and_steps(&db, sql, params.clone());
            assert_eq!(rows, *expected, "{sql} with {shape:?}");
            steps
        })
    });
    let [few, long_history, many_waiting] = costs;
    for (index, (sql, ..)) in queries.iter().enumerate() {
        assert!(
            long_history[index] <= few[index] + 16,
            "{sql} takes {} VM steps with 40 writes per author and {} with 400: it reads the history",
            few[index],
            long_history[index]
        );
        assert!(
            many_waiting[index] <= few[index] + 16,
            "{sql} takes {} VM steps with 4 waiting writes per author and {} with 400: it reads all of them",
            few[index],
            many_waiting[index]
        );
    }
}
