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
