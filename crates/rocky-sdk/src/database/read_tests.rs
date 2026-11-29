use super::Database;
use crate::{Configuration, Failure, Schema, SqlValue};
use std::{sync::LazyLock, time::Duration};

const A_READ_THAT_WAITS_FOR_THE_DATABASE_THREAD_HANGS: Duration = Duration::from_secs(30);
const ROWS_ACROSS_TWO_PAGES: i64 = 300;
const PAGE: i64 = 256;

fn schema() -> &'static Schema {
    static PARSED: LazyLock<Schema> = LazyLock::new(|| {
        Schema::parse(r#"{"application":"reads","version":1,"format":10,"tables":[{"name":"accounts","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"amount","type":"integer","not_null":true}],"primary_key":["key"]}]}"#).unwrap()
    });
    &PARSED
}

async fn without_the_database_thread<T>(
    read: impl Future<Output = Result<T, crate::Error>>,
) -> Result<Result<T, crate::Error>, Failure> {
    tokio::time::timeout(A_READ_THAT_WAITS_FOR_THE_DATABASE_THREAD_HANGS, read)
        .await
        .map_err(|_| "the read waited for the held database thread".into())
}

async fn rows(database: &Database, sql: &str) -> Result<Vec<Vec<SqlValue>>, crate::Error> {
    let rows = database.query(sql, Vec::new()).await?.collect().await?;
    Ok(rows.into_iter().map(|row| row.values().to_vec()).collect())
}

async fn balances(database: &Database) -> Result<Vec<Vec<SqlValue>>, crate::Error> {
    rows(database, "SELECT key, amount FROM accounts ORDER BY key").await
}

fn balance(key: &str, amount: i64) -> Vec<SqlValue> {
    vec![SqlValue::Text(key.into()), SqlValue::Integer(amount)]
}

async fn insert_accounts(database: &Database, count: i64) -> Result<(), crate::Error> {
    let tuples = vec!["(?, 0)"; usize::try_from(count).unwrap_or(0)].join(", ");
    let keys = (0..count)
        .map(|n| SqlValue::Text(format!("{n:03}")))
        .collect();
    database
        .write(async |tx| {
            tx.execute(
                &format!("INSERT INTO accounts(key, amount) VALUES {tuples}"),
                keys,
            )
            .await
        })
        .await
        .map(drop)
}

#[tokio::test(flavor = "multi_thread")]
async fn point_and_paged_reads_finish_while_the_database_thread_is_held() -> Result<(), Failure> {
    let directory = rocky_platform::fs::Scratch::new().await;
    let database = Configuration::new(directory.path(), schema())?
        .create()
        .await?
        .database;
    insert_accounts(&database, ROWS_ACROSS_TWO_PAGES).await?;
    let release = database.hold_database_thread().await?;
    let point = without_the_database_thread(database.query(
        "SELECT amount FROM accounts WHERE key = ?",
        vec![SqlValue::Text("042".into())],
    ))
    .await??
    .collect();
    assert_eq!(
        without_the_database_thread(point).await??.len(),
        1,
        "a point read is answered on a reader connection"
    );
    let all = without_the_database_thread(rows(&database, "SELECT key FROM accounts ORDER BY key"))
        .await??;
    assert_eq!(
        all.len(),
        usize::try_from(ROWS_ACROSS_TWO_PAGES)?,
        "later pages of a read come from its reader connection too"
    );
    release.send(())?;
    database.close().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_beside_a_commit_sees_all_of_it_or_none_of_it() -> Result<(), Failure> {
    let directory = rocky_platform::fs::Scratch::new().await;
    let database = Configuration::new(directory.path(), schema())?
        .create()
        .await?
        .database;
    insert_accounts(&database, 2).await?;
    let (written, body_written) = tokio::sync::oneshot::channel();
    let (commit, may_commit) = tokio::sync::oneshot::channel::<()>();
    let writer = database.clone();
    let transfer = tokio::spawn(async move {
        writer
            .write(async |tx| {
                tx.execute(
                    "UPDATE accounts SET amount = amount - 5 WHERE key = '000'",
                    Vec::new(),
                )
                .await?;
                tx.execute(
                    "UPDATE accounts SET amount = amount + 5 WHERE key = '001'",
                    Vec::new(),
                )
                .await?;
                let _ = written.send(());
                let _ = may_commit.await;
                Ok::<_, crate::Error>(())
            })
            .await
    });
    body_written.await?;
    let release = database.hold_database_thread().await?;
    commit
        .send(())
        .map_err(|()| "the transfer ended before its commit")?;
    assert_eq!(
        without_the_database_thread(balances(&database)).await??,
        [balance("000", 0), balance("001", 0)],
        "a commit queued on the held database thread is not visible yet"
    );
    release.send(())?;
    transfer.await??;
    assert_eq!(
        balances(&database).await?,
        [balance("000", -5), balance("001", 5)],
        "a read after the commit returned sees both of its updates"
    );
    database.close().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_in_flight_counts_until_it_ends_and_close_waits_for_it() -> Result<(), Failure> {
    let directory = rocky_platform::fs::Scratch::new().await;
    let database = Configuration::new(directory.path(), schema())?
        .create()
        .await?
        .database;
    insert_accounts(&database, 2).await?;
    let reads = database.shared.reads.clone();
    let (reached, release) = reads.hold_next_read();
    let reader = database.clone();
    let read = tokio::spawn(async move { balances(&reader).await });
    reached.await?;
    assert_eq!(
        reads.in_flight(),
        1,
        "a spawned read stays counted while it runs, so teardown waits for it"
    );
    let closer = database.clone();
    let closing = tokio::spawn(async move { closer.close().await });
    release
        .send(())
        .map_err(|()| "the held read ended before its release")?;
    let read = read.await?;
    assert!(
        read.as_ref()
            .is_ok_and(|rows| *rows == [balance("000", 0), balance("001", 0)])
            || read
                .as_ref()
                .is_err_and(|error| *error.kind() == crate::ErrorKind::Closed),
        "{read:?}"
    );
    closing.await??;
    assert_eq!(reads.in_flight(), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_abandoned_page_request_ends_its_statement_instead_of_skipping_the_page()
-> Result<(), Failure> {
    let directory = rocky_platform::fs::Scratch::new().await;
    let database = Configuration::new(directory.path(), schema())?
        .create()
        .await?
        .database;
    insert_accounts(&database, 3 * PAGE).await?;
    let mut rows = database
        .query("SELECT key FROM accounts ORDER BY key", Vec::new())
        .await?;
    for _ in 0..PAGE {
        rows.next().await?.ok_or("the first page ended early")?;
    }
    let reads = database.shared.reads.clone();
    let (reached, release) = reads.hold_next_read();
    tokio::select! {
        biased;
        reached = reached => reached?,
        _ = rows.next() => return Err("a held page request was answered".into()),
    }
    release
        .send(())
        .map_err(|()| "the abandoned request ended before its release")?;
    reads.finished().await;
    assert!(
        rows.next().await.is_err(),
        "the statement whose page went undelivered is finished, so no page is skipped silently"
    );
    database.close().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_paged_reads_free_their_cursors_while_the_database_thread_is_held()
-> Result<(), Failure> {
    let directory = rocky_platform::fs::Scratch::new().await;
    let database = Configuration::new(directory.path(), schema())?
        .create()
        .await?
        .database;
    insert_accounts(&database, ROWS_ACROSS_TWO_PAGES).await?;
    let reads = database.shared.reads.clone();
    let release = database.hold_database_thread().await?;
    for _ in 0..2 * rocky_storage::cursor::MAX_SESSION_CURSORS {
        let rows = without_the_database_thread(
            database.query("SELECT key FROM accounts ORDER BY key", Vec::new()),
        )
        .await??;
        drop(rows);
        reads.finished().await;
    }
    assert_eq!(
        without_the_database_thread(rows(&database, "SELECT key FROM accounts ORDER BY key"))
            .await??
            .len(),
        usize::try_from(ROWS_ACROSS_TWO_PAGES)?,
        "abandoned paged reads release their cursors without the database thread"
    );
    release.send(())?;
    database.close().await?;
    Ok(())
}
