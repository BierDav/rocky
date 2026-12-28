use super::*;
use checkpoint::LtHash16;
mod view;
pub use view::{PublicationStamp, PublicationView};

pub(super) const SCHEMA: &[&str] = &[
    "CREATE TABLE secure_sync_roots(scope BLOB PRIMARY KEY,entries INTEGER NOT NULL,lanes BLOB NOT NULL,digest BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE secure_sync_stamps(scope BLOB PRIMARY KEY,digest BLOB NOT NULL) WITHOUT ROWID",
];

struct Source {
    table: &'static str,
    scope: &'static str,
    item: &'static str,
    proof: &'static str,
    position: &'static str,
    flags: &'static str,
    included: &'static str,
}

const QUEUED_CHANGES: usize = 4096;

const DIRECT: &str = "@.scope";
const INDIRECT: &str = "(SELECT scope FROM secure_scope_state WHERE id=@.scope)";

const SOURCES: &[Source] = &[
    Source {
        table: "secure_tip_statements",
        scope: "X''",
        item: "@.digest",
        proof: "X''",
        position: "0",
        flags: "0",
        included: "@.staged=0",
    },
    Source {
        table: "secure_position_sources",
        scope: DIRECT,
        item: "@.hash",
        proof: "@.signer",
        position: "@.log_sequence",
        flags: "@.kind*4+@.applied*2+@.pending",
        included: "1",
    },
    Source {
        table: "secure_voids",
        scope: DIRECT,
        item: "@.hash",
        proof: "@.record",
        position: "@.sequence",
        flags: "0",
        included: "@.record IS NOT NULL",
    },
    Source {
        table: "secure_checkpoints",
        scope: INDIRECT,
        item: "@.signed",
        proof: "X''",
        position: "@.sequence",
        flags: "0",
        included: "1",
    },
    Source {
        table: "secure_replayed_base_source",
        scope: INDIRECT,
        item: "@.seal",
        proof: "X''",
        position: "0",
        flags: "0",
        included: "1",
    },
    Source {
        table: "secure_logs",
        scope: INDIRECT,
        item: "@.author",
        proof: "X''",
        position: "@.pruned_prefix",
        flags: "0",
        included: "@.pruned_prefix>=0",
    },
];

impl Source {
    fn columns(&self, alias: &str) -> String {
        [self.item, self.proof, self.position, self.flags]
            .join(",")
            .replace('@', alias)
    }

    fn delta(&self, kind: usize, alias: &str) -> String {
        let scope = self.scope.replace('@', alias);
        let adding = usize::from(alias == "NEW");
        let columns = self.columns(alias);
        let included = self.included.replace('@', alias);
        format!(
            "INSERT INTO secure_sync_changes SELECT {scope},{adding},{kind},{columns} WHERE {included} AND NOT EXISTS(SELECT 1 FROM secure_sync_recounts r WHERE r.scope={scope});"
        )
    }

    fn changed(&self) -> String {
        [
            self.scope,
            self.included,
            self.item,
            self.proof,
            self.position,
            self.flags,
        ]
        .into_iter()
        .filter(|expr| expr.contains('@'))
        .map(|expr| {
            format!(
                "({}) IS NOT ({})",
                expr.replace('@', "OLD"),
                expr.replace('@', "NEW")
            )
        })
        .collect::<Vec<_>>()
        .join(" OR ")
    }

    fn recount(&self, kind: usize) -> String {
        let condition = match self.scope {
            DIRECT => "s.scope=?1",
            INDIRECT => "s.scope=(SELECT id FROM secure_scope_state WHERE scope=?1)",
            _ => "?1=X''",
        };
        format!(
            "SELECT 1,{kind},{} FROM {} s WHERE {condition} AND {}",
            self.columns("s"),
            self.table,
            self.included.replace('@', "s")
        )
    }
}

pub(crate) fn recount_instead_of_queueing(limit: usize) -> String {
    format!(
        "CREATE TEMP TRIGGER secure_sync_overflow AFTER INSERT ON secure_sync_changes WHEN NEW.rowid>={limit} BEGIN INSERT INTO secure_sync_recounts VALUES(NEW.scope); DELETE FROM secure_sync_changes WHERE scope=NEW.scope; END"
    )
}

pub(super) fn capture_schema() -> Vec<String> {
    let mut triggers = vec![
    "CREATE TEMP TABLE secure_sync_changes(scope BLOB NOT NULL,adding INTEGER NOT NULL,kind INTEGER NOT NULL,item BLOB NOT NULL,proof BLOB NOT NULL,position INTEGER NOT NULL,flags INTEGER NOT NULL)".to_owned(),
    "CREATE INDEX temp.secure_sync_changed_scopes ON secure_sync_changes(scope)".to_owned(),
    "CREATE TEMP TABLE secure_sync_recounts(scope BLOB PRIMARY KEY) WITHOUT ROWID".to_owned(),
    recount_instead_of_queueing(QUEUED_CHANGES),
    ];
    for (kind, source) in SOURCES.iter().enumerate() {
        let table = source.table;
        let add = source.delta(kind, "NEW");
        let remove = source.delta(kind, "OLD");
        triggers.push(format!(
            "CREATE TEMP TRIGGER secure_sync_add_{kind} AFTER INSERT ON main.{table} BEGIN {add} END"
        ));
        triggers.push(format!(
            "CREATE TEMP TRIGGER secure_sync_remove_{kind} AFTER DELETE ON main.{table} BEGIN {remove} END"
        ));
        triggers.push(format!("CREATE TEMP TRIGGER secure_sync_replace_{kind} AFTER UPDATE ON main.{table} WHEN {} BEGIN {remove} {add} END", source.changed()));
    }
    triggers
}

#[cfg(test)]
thread_local! {
    pub(crate) static RECOUNTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static CHANGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static ROOT_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct Root {
    entries: i64,
    lanes: LtHash16,
}

impl Root {
    fn empty() -> Self {
        Self {
            entries: 0,
            lanes: LtHash16::new(),
        }
    }

    fn digest(&self, scope: &[u8]) -> Result<Commitment, Error> {
        Ok(rocky_core::commitment(
            "rocky.sync-set.v1",
            &encode(&(scope, self.entries, self.lanes.digest()))?,
        ))
    }

    fn apply(&mut self, row: &[sqlite::Value]) -> Result<(), Error> {
        use sqlite::Value::{Blob, Integer};
        let [
            Integer(adding),
            Integer(kind),
            Blob(item),
            Blob(proof),
            Integer(position),
            Integer(flags),
        ] = row
        else {
            return Err(Error::Corrupt("comparison input".into()));
        };
        let entry = encode(&(
            kind,
            serde_bytes::Bytes::new(item),
            serde_bytes::Bytes::new(proof),
            position,
            flags,
        ))?;
        let label = "rocky.sync-entry.v1";
        if *adding == 1 {
            self.lanes.add(label, &entry);
        } else {
            self.lanes.remove(label, &entry);
        }
        self.entries = self
            .entries
            .checked_add(if *adding == 1 { 1 } else { -1 })
            .filter(|n| *n >= 0)
            .ok_or_else(|| Error::Corrupt("comparison cardinality".into()))?;
        Ok(())
    }

    fn scan(
        &mut self,
        conn: &ScopedConnection,
        scope: &[u8],
        sql: &str,
        _recount: bool,
    ) -> Result<(), Error> {
        let mut failure = None;
        let scanned = conn.connection().scan(
            &conn.sql(sql),
            vec![sqlite::Value::Blob(scope.to_vec())],
            |row| {
                #[cfg(test)]
                if _recount {
                    RECOUNTED.update(|n| n + 1);
                } else {
                    CHANGES.update(|n| n + 1);
                }
                if let Err(error) = self.apply(row) {
                    failure = Some(error);
                    return Err(sqlite::Error::Type("comparison input".into()));
                }
                Ok(())
            },
        );
        if let Some(error) = failure {
            return Err(error);
        }
        scanned?;
        Ok(())
    }

    fn recount(conn: &ScopedConnection, scope: &[u8]) -> Result<Self, Error> {
        let mut root = Self::empty();
        for (kind, source) in SOURCES.iter().enumerate() {
            if scope.is_empty() == (source.scope == "X''") {
                root.scan(conn, scope, &source.recount(kind), true)?;
            }
        }
        Ok(root)
    }

    async fn stored(conn: &ScopedConnection, scope: &[u8]) -> Result<Option<Self>, Error> {
        let sql = "SELECT r.entries,r.lanes,r.digest,s.digest FROM (SELECT ? AS scope) k LEFT JOIN secure_sync_stamps s USING(scope) LEFT JOIN secure_sync_roots r USING(scope)";
        let records = collect_rows(conn.query(sql, [scope.to_vec()]).await?).await?;
        #[cfg(test)]
        ROOT_ROWS.update(|n| n + records.len());
        let Some(record) = records.first() else {
            return Err(Error::Corrupt("comparison lookup".into()));
        };
        if record.iter().all(|field| matches!(field, SqlValue::Null)) {
            return Ok(Some(Self::empty()));
        }
        if let [
            SqlValue::Integer(entries),
            SqlValue::Blob(lanes),
            SqlValue::Blob(digest),
            SqlValue::Blob(stamp),
        ] = record.as_slice()
            && *entries >= 0
            && digest == stamp
            && let Ok(lanes) = LtHash16::from_bytes(lanes)
        {
            let root = Self {
                entries: *entries,
                lanes,
            };
            if root.digest(scope)?.as_slice() == digest {
                return Ok(Some(root));
            }
        }
        Ok(None)
    }

    async fn store(&self, conn: &ScopedConnection, scope: &[u8]) -> Result<(), Error> {
        if self.entries == 0 {
            for table in ["secure_sync_roots", "secure_sync_stamps"] {
                conn.execute(
                    format!("DELETE FROM {table} WHERE scope=?"),
                    [scope.to_vec()],
                )
                .await?;
            }
            return Ok(());
        }
        let digest = self.digest(scope)?.to_vec();
        let values = bindings(vec![
            SqlValue::Blob(scope.to_vec()),
            SqlValue::Integer(self.entries),
            SqlValue::Blob(self.lanes.to_bytes()),
            SqlValue::Blob(digest.clone()),
        ]);
        let root = "INSERT INTO secure_sync_roots VALUES(?,?,?,?) ON CONFLICT(scope) DO UPDATE SET entries=excluded.entries,lanes=excluded.lanes,digest=excluded.digest";
        let stamp = "INSERT INTO secure_sync_stamps VALUES(?,?) ON CONFLICT(scope) DO UPDATE SET digest=excluded.digest";
        conn.execute(root, values).await?;
        conn.execute(stamp, [scope.to_vec(), digest]).await?;
        Ok(())
    }
}

impl<A: RowApplication> Inner<A> {
    async fn sync_digest(&mut self, key: &[u8]) -> Result<Commitment, Error> {
        if let Some(root) = Root::stored(&self.conn, key).await? {
            return root.digest(key);
        }
        transaction!(@keeping_frontier_cache self, |inner| {
            let root = Root::recount(&inner.conn, key)?;
            root.store(&inner.conn, key).await?;
            root.digest(key)
        })
    }

    pub(crate) async fn finish_sync_roots(&self) -> Result<(), Error> {
        for row in rows(&self.conn, "SELECT scope FROM secure_sync_recounts").await? {
            let [SqlValue::Blob(scope)] = row.as_slice() else {
                return Err(Error::Corrupt("comparison recount".into()));
            };
            Root::recount(&self.conn, scope)?
                .store(&self.conn, scope)
                .await?;
            self.conn
                .execute(
                    "DELETE FROM secure_sync_recounts WHERE scope=?",
                    [scope.clone()],
                )
                .await?;
        }
        for row in rows(&self.conn, "SELECT DISTINCT scope FROM secure_sync_changes").await? {
            let [SqlValue::Blob(scope)] = row.as_slice() else {
                return Err(Error::Corrupt("comparison scope".into()));
            };
            let root = match Root::stored(&self.conn, scope).await? {
                Some(mut root) => {
                    let changes = "SELECT adding,kind,item,proof,position,flags FROM secure_sync_changes WHERE scope=? ORDER BY rowid";
                    root.scan(&self.conn, scope, changes, false)?;
                    root
                }
                None => Root::recount(&self.conn, scope)?,
            };
            root.store(&self.conn, scope).await?;
            self.conn
                .execute(
                    "DELETE FROM secure_sync_changes WHERE scope=?",
                    [scope.clone()],
                )
                .await?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn checked_sync_root(&self, scope: Option<ResourceScope>) -> Commitment {
        let key = scope
            .map(|scope| encode(&scope).unwrap())
            .unwrap_or_default();
        let actual = Root::stored(&self.conn, &key)
            .await
            .unwrap()
            .unwrap()
            .digest(&key)
            .unwrap();
        let expected = Root::recount(&self.conn, &key)
            .unwrap()
            .digest(&key)
            .unwrap();
        assert_eq!(actual, expected);
        actual
    }

    pub(super) async fn repair_sync_roots(&self) -> Result<(), Error> {
        let keys = concat!(
            "SELECT scope FROM secure_sync_stamps UNION SELECT scope FROM secure_sync_roots ",
            "UNION SELECT X'' WHERE EXISTS(SELECT 1 FROM secure_tip_statements WHERE staged=0) ",
            "UNION SELECT scope FROM secure_scope_state WHERE id IN (SELECT scope FROM secure_checkpoints UNION SELECT scope FROM secure_replayed_base_source) ",
            "UNION SELECT value FROM (",
            statistics::each_distinct!("scope", "secure_position_sources WHERE TRUE"),
            ")"
        );
        for row in rows(&self.conn, keys).await? {
            let [SqlValue::Blob(scope)] = row.as_slice() else {
                return Err(Error::Corrupt("comparison key".into()));
            };
            if Root::stored(&self.conn, scope)
                .await?
                .is_none_or(|root| root.entries == 0)
            {
                Root::recount(&self.conn, scope)?
                    .store(&self.conn, scope)
                    .await?;
            }
        }
        Ok(())
    }
}
