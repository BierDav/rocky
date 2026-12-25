use super::*;

#[cfg(test)]
mod tests;

macro_rules! each_distinct {
    ($column:literal, $filtered_rows:literal) => {
        concat!(
            "WITH RECURSIVE each(value) AS (SELECT MIN(",
            $column,
            ") FROM ",
            $filtered_rows,
            " UNION ALL SELECT (SELECT MIN(",
            $column,
            ") FROM ",
            $filtered_rows,
            " AND ",
            $column,
            ">each.value) FROM each WHERE value IS NOT NULL) SELECT value FROM each WHERE value IS NOT NULL"
        )
    };
}
pub(super) use each_distinct;

pub(super) const ROWS_READ_PER_INDEX: i64 = 1_000;
const CHANGES_BEFORE_A_SECOND_REFRESH: u64 = 1_000;
const STATISTICS_TABLES: &str =
    "SELECT name FROM sqlite_schema WHERE type='table' AND name IN('sqlite_stat1','sqlite_stat4')";
const LOAD_THE_SCHEMA_AGAIN: &str = "PRAGMA writable_schema=RESET";
const TABLES_WHOSE_SIZE_CHANGED_TENFOLD: &str = "PRAGMA optimize(0x10003)";
const ANALYZE_OWN_TABLE: &str = "ANALYZE \"main\".\"secure_";
const SCHEMA_VERSION: &str = "PRAGMA schema_version";

pub(super) async fn plan_own_tables_without_statistics(
    conn: &ScopedConnection,
) -> Result<(), Error> {
    let mut forgotten = 0;
    for table in rows(conn, STATISTICS_TABLES).await? {
        let [SqlValue::Text(table)] = table.as_slice() else {
            return Err(Error::Corrupt("statistics table".into()));
        };
        forgotten += conn
            .execute(
                &format!("DELETE FROM {table} WHERE tbl GLOB 'secure_*'"),
                (),
            )
            .await?;
    }
    if forgotten > 0 {
        rows(conn, LOAD_THE_SCHEMA_AGAIN).await?;
    }
    Ok(())
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn refresh_statistics_if_due(&mut self) {
        let changes = self.conn.connection().total_changes().unwrap_or(u64::MAX);
        if changes < self.statistics_due {
            return;
        }
        self.statistics_due = changes
            .saturating_mul(2)
            .max(CHANGES_BEFORE_A_SECOND_REFRESH);
        if let Err(error) = self.refresh_statistics().await {
            tracing::warn!(%error, "table statistics are outdated; queries may be slow");
        }
    }
    async fn refresh_statistics(&self) -> Result<(), Error> {
        let mut refreshed = false;
        for due in rows(&self.conn, TABLES_WHOSE_SIZE_CHANGED_TENFOLD).await? {
            let [SqlValue::Text(analyze)] = due.as_slice() else {
                return Err(Error::Corrupt("table due for statistics".into()));
            };
            if !analyze.starts_with(ANALYZE_OWN_TABLE) {
                rows(&self.conn, analyze).await?;
                refreshed = true;
            }
        }
        match refreshed {
            true => self.make_open_readers_load_the_statistics().await,
            false => Ok(()),
        }
    }
    async fn make_open_readers_load_the_statistics(&self) -> Result<(), Error> {
        let version = rows(&self.conn, SCHEMA_VERSION).await?;
        let Some([SqlValue::Integer(version)]) = version.first().map(Vec::as_slice) else {
            return Err(Error::Corrupt("schema version".into()));
        };
        let next = version.wrapping_add(1);
        rows(&self.conn, &format!("{SCHEMA_VERSION}={next}")).await?;
        Ok(())
    }
}
