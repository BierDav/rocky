use super::proven::{HistoryProver, ProvenHistory};
use super::*;

pub(crate) const STORED_IDS: &str = "SELECT digest,staged FROM secure_tip_statements";

#[derive(Default)]
pub(in crate::replica) struct OpeningTips {
    statements: Vec<StoredTip>,
    checked_ids: bool,
    verified: BTreeMap<Scope, VerifiedGraph>,
    proven: Option<ProvenHistory>,
    restored: Vec<Commitment>,
    read_at: Option<ReadPoint>,
}

struct StoredTip {
    digest: Option<Commitment>,
    staged: bool,
    statement: TipStatement,
}

struct ReadPoint {
    writes: Arc<sqlite::Writes>,
    table: String,
    written: u64,
    committed_elsewhere: i64,
}

impl ReadPoint {
    fn now(conn: &ScopedConnection) -> Result<Self, Error> {
        let table = "secure_tip_statements";
        let table = conn.names().physical(table).unwrap_or(table).to_owned();
        let writes = conn.connection().watch_writes([(table.clone(), true)])?;
        Ok(Self {
            written: writes.table_count(&table),
            committed_elsewhere: Self::commits_elsewhere(conn)?,
            writes,
            table,
        })
    }

    fn commits_elsewhere(conn: &ScopedConnection) -> Result<i64, Error> {
        match conn
            .connection()
            .rows("PRAGMA data_version", ())?
            .first()
            .map(Vec::as_slice)
        {
            Some([sqlite::Value::Integer(version)]) => Ok(*version),
            _ => Err(Error::Corrupt("data version".into())),
        }
    }

    fn unchanged(&self, conn: &ScopedConnection) -> Result<bool, Error> {
        let writes = conn
            .connection()
            .watch_writes([(self.table.clone(), true)])?;
        Ok(Arc::ptr_eq(&writes, &self.writes)
            && writes.table_count(&self.table) == self.written
            && Self::commits_elsewhere(conn)? == self.committed_elsewhere)
    }
}

struct Listed(Vec<(Commitment, bool)>);

impl Listed {
    fn read(conn: &ScopedConnection) -> Result<Self, Error> {
        let mut listed = Vec::new();
        for row in conn.connection().rows(&conn.sql(STORED_IDS), ())? {
            let [sqlite::Value::Blob(id), sqlite::Value::Integer(staged)] = row.as_slice() else {
                return Err(Error::Corrupt("tip statement digest".into()));
            };
            let id = Commitment::try_from(id.as_slice())
                .map_err(|_| Error::Corrupt("tip statement digest".into()))?;
            listed.push((id, *staged != 0));
        }
        listed.sort_unstable();
        Ok(Self(listed))
    }

    fn public(&self) -> Vec<Commitment> {
        self.0
            .iter()
            .filter(|(_, staged)| !staged)
            .map(|(id, _)| *id)
            .collect()
    }
}

pub(in crate::replica) struct VerifiedGraph {
    publisher: PublicKey,
    pub(in crate::replica) graph: Arc<TipGraph>,
    applied: Option<RevocationSet>,
}

impl VerifiedGraph {
    pub(in crate::replica) fn applying(
        &mut self,
        removals: &RevocationSet,
    ) -> Result<&Arc<TipGraph>, Error> {
        if self.applied.as_ref() != Some(removals) {
            Arc::make_mut(&mut self.graph)
                .exclude_revoked(removals)
                .map_err(credential)?;
            self.applied = Some(removals.clone());
        }
        Ok(&self.graph)
    }
}

impl OpeningTips {
    pub(in crate::replica) async fn seed_comparison<A: RowApplication>(
        &self,
        inner: &mut Inner<A>,
    ) -> Result<(), Error> {
        if !self.checked_ids
            || inner
                .conn
                .query(
                    "SELECT 1 FROM secure_tip_statements WHERE staged=1 LIMIT 1",
                    (),
                )
                .await?
                .next()
                .await?
                .is_some()
        {
            return Ok(());
        }
        let mut ids = Vec::with_capacity(self.statements.len());
        let mut domains = BTreeMap::<Scope, Vec<Commitment>>::new();
        for record in &self.statements {
            let id = record
                .digest
                .ok_or_else(|| Error::Corrupt("missing verified statement id".into()))?;
            ids.push(id);
            domains
                .entry(record.statement.scope())
                .or_default()
                .push(id);
        }
        let snapshot = inner.keep_listed_tips(ids)?;
        let mut cache = inner
            .graph_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (domain, ids) in domains {
            let token = if ids.len() == snapshot.ids.len() {
                snapshot.digest
            } else {
                ids_digest(&ids)?
            };
            cache.tokens.insert(domain, token);
        }
        Ok(())
    }

    pub(in crate::replica) fn after_release(
        graphs: &BTreeMap<Scope, Arc<TipGraph>>,
        released: TipGraph,
        publisher: PublicKey,
        removals: &RevocationSet,
    ) -> Result<Self, Error> {
        let mut opening = Self::default();
        let mut ordered = BTreeMap::new();
        let released = Arc::new(released);
        for (&scope, graph) in graphs {
            let mut last = None;
            let mut sorted = true;
            for record in TipRecord::all(graph) {
                let id = record.id()?;
                let kind = std::mem::discriminant(&record);
                if last.is_some_and(|(previous, digest)| previous == kind && digest > id) {
                    sorted = false;
                }
                last = Some((kind, id));
                if ordered.insert(id, record.statement()).is_some() {
                    return Ok(Self::default());
                }
            }
            let (graph, applied) = if !sorted {
                let mut reordered = TipGraph::new(scope, graph.genesis_schema);
                for statement in ordered.values().filter(|s| s.scope() == scope) {
                    statement.append(&mut reordered);
                }
                (Arc::new(reordered), None)
            } else if scope == released.scope {
                (released.clone(), Some(removals.clone()))
            } else {
                (graph.clone(), None)
            };
            opening.verified.insert(
                scope,
                VerifiedGraph {
                    publisher,
                    graph,
                    applied,
                },
            );
        }
        opening.statements = ordered
            .into_iter()
            .map(|(id, statement)| StoredTip {
                digest: Some(id),
                staged: false,
                statement,
            })
            .collect();
        Ok(opening)
    }

    pub(in crate::replica) fn hand_over(
        &mut self,
        reader: Option<&ScopedConnection>,
        owner: &ScopedConnection,
    ) -> Result<(), Error> {
        let owned_from = ReadPoint::now(owner)?;
        self.read_at = match (self.read_at.take(), reader) {
            (Some(read_at), Some(reader)) if read_at.unchanged(reader)? => Some(owned_from),
            _ => None,
        };
        Ok(())
    }

    pub(in crate::replica) fn read(
        &mut self,
        conn: &ScopedConnection,
        limit: usize,
        prover: HistoryProver,
    ) -> Result<(), Error> {
        let another_prover = self
            .proven
            .as_ref()
            .is_some_and(|proven| *proven.prover() != prover);
        if another_prover {
            self.truncate(0);
        }
        let unchanged = match &self.read_at {
            Some(read_at) => read_at.unchanged(conn)?,
            None => false,
        };
        if unchanged && self.proven.is_some() && !another_prover {
            return Ok(());
        }
        self.read_at = None;
        let read_at = ReadPoint::now(conn)?;
        conn.connection().run_now("SAVEPOINT stored_history")?;
        let read = self.read_together(conn, limit, prover);
        conn.connection().run_now("RELEASE stored_history")?;
        self.proven = Some(read?);
        self.read_at = Some(read_at);
        Ok(())
    }

    fn read_together(
        &mut self,
        conn: &ScopedConnection,
        limit: usize,
        prover: HistoryProver,
    ) -> Result<ProvenHistory, Error> {
        let listed = Listed::read(conn)?;
        let mut proven = ProvenHistory::read(conn, prover)?.covered_by(&listed.public());
        self.restored.clear();
        if proven.is_empty() {
            self.scan(conn, limit, &proven)?;
            proven.forget_statements();
            return Ok(proven);
        }
        for (position, (id, _)) in listed.0.iter().enumerate() {
            match proven.take_spared(*id) {
                Some(statement) => self.keep_proven(position, *id, statement),
                None => self.read_stored(conn, position, *id, limit, &proven)?,
            }
        }
        if listed.0.len() < self.statements.len() {
            self.truncate(listed.0.len());
        }
        proven.forget_statements();
        Ok(proven)
    }

    fn keep_proven(&mut self, position: usize, id: Commitment, statement: TipStatement) {
        if let Some(saved) = self.statements.get_mut(position)
            && saved.digest == Some(id)
        {
            saved.staged = false;
            return;
        }
        self.truncate(position);
        self.statements.push(StoredTip {
            digest: Some(id),
            staged: false,
            statement,
        });
    }

    fn read_stored(
        &mut self,
        conn: &ScopedConnection,
        position: usize,
        id: Commitment,
        limit: usize,
        proven: &ProvenHistory,
    ) -> Result<(), Error> {
        let sql = conn.sql(
            "SELECT digest,
                    CASE WHEN typeof(statement)!='blob' THEN 0 WHEN length(statement)<=? THEN statement END,
                    staged
             FROM secure_tip_statements WHERE digest=?",
        );
        let row = conn
            .connection()
            .rows(
                &sql,
                vec![
                    sqlite::Value::Integer(limit as i64),
                    sqlite::Value::Blob(id.to_vec()),
                ],
            )?
            .pop()
            .ok_or_else(|| Error::Corrupt("missing tip statement".into()))?;
        self.read_row(position, &row, limit, proven)
    }

    fn public(&self) -> impl Iterator<Item = &StoredTip> {
        self.statements.iter().filter(|record| !record.staged)
    }

    pub(in crate::replica) async fn record_proven<A: RowApplication>(
        &self,
        inner: &Inner<A>,
    ) -> Result<(), Error> {
        let proven = self
            .proven
            .as_ref()
            .filter(|_| self.checked_ids)
            .ok_or_else(|| Error::Corrupt("unread tip statements".into()))?;
        let unproven = self
            .public()
            .filter(|record| record.digest.is_some_and(|id| !proven.contains(id)))
            .map(|record| &record.statement)
            .collect();
        self.write_restored(inner).await?;
        inner.record_opened_history(proven, unproven).await
    }

    pub(in crate::replica) async fn write_restored<A: RowApplication>(
        &self,
        inner: &Inner<A>,
    ) -> Result<(), Error> {
        let restored = self
            .public()
            .filter(|record| {
                record
                    .digest
                    .is_some_and(|id| self.restored.binary_search(&id).is_ok())
            })
            .map(|record| &record.statement)
            .collect();
        inner.write_genuine_statements(restored).await
    }

    fn scan(
        &mut self,
        conn: &ScopedConnection,
        limit: usize,
        proven: &ProvenHistory,
    ) -> Result<(), Error> {
        let sql = conn.sql(
            "SELECT CASE WHEN typeof(digest)='blob' AND length(digest)=32 THEN digest END,
                    CASE WHEN typeof(statement)!='blob' THEN 0 WHEN length(statement)<=? THEN statement END,
                    staged
             FROM secure_tip_statements ORDER BY digest",
        );
        let mut history = std::mem::take(self);
        let mut position = 0;
        let mut failure = None;
        #[cfg(any(test, feature = "test-support"))]
        HistoryCost::count(|c| c.raw_scans += 1);
        let scanned =
            conn.connection()
                .scan(&sql, vec![sqlite::Value::Integer(limit as i64)], |row| {
                    if let Err(error) = history.read_row(position, row, limit, proven) {
                        failure = Some(error);
                        return Err(sqlite::Error::Type("tip statement".into()));
                    }
                    position += 1;
                    Ok(())
                });
        if let Some(error) = failure {
            return Err(error);
        }
        scanned?;
        if position < history.statements.len() {
            history.truncate(position);
        }
        *self = history;
        Ok(())
    }

    fn truncate(&mut self, position: usize) {
        self.verified.clear();
        self.checked_ids = false;
        self.statements.truncate(position);
    }

    fn read_row(
        &mut self,
        position: usize,
        row: &[sqlite::Value],
        limit: usize,
        proven: &ProvenHistory,
    ) -> Result<(), Error> {
        let [digest, stored, sqlite::Value::Integer(staged)] = row else {
            return Err(Error::Corrupt("tip statement".into()));
        };
        let staged = *staged != 0;
        let digest = match digest {
            sqlite::Value::Blob(id) => Commitment::try_from(id.as_slice()).ok(),
            _ => None,
        };
        if let sqlite::Value::Blob(bytes) = stored {
            #[cfg(any(test, feature = "test-support"))]
            let payload = bytes.len() + digest.map_or(0, |id| id.len());
            #[cfg(any(test, feature = "test-support"))]
            HistoryCost::count(|c| {
                c.raw_read += payload;
                c.peak_raw = c.peak_raw.max(payload + bytes.len());
            });
            if let Some(saved) = self.statements.get_mut(position)
                && digest.is_some()
                && saved.digest == digest
            {
                let canonical = encode(&saved.statement)?;
                #[cfg(any(test, feature = "test-support"))]
                HistoryCost::count(|c| c.peak_raw = c.peak_raw.max(payload + canonical.len()));
                if canonical == *bytes {
                    saved.staged = staged;
                    return Ok(());
                }
            }
        }
        self.truncate(position);
        #[cfg(test)]
        STORED_DECODES.update(|n| n + 1);
        #[cfg(any(test, feature = "test-support"))]
        HistoryCost::count(|c| c.stored_decodes += 1);
        let decoded = match stored {
            sqlite::Value::Blob(bytes) => decode_bounded(bytes, limit),
            sqlite::Value::Null => Err(denied("secure frame quota")),
            _ => Err(Error::Corrupt("tip statement".into())),
        };
        let intact =
            digest.is_none_or(|id| decoded.as_ref().is_ok_and(|held| is_genuine(id, held)));
        let copy = digest
            .filter(|_| !intact && !staged)
            .and_then(|id| Some((id, proven.genuine_copy(id)?)));
        let statement = match copy {
            Some((id, copy)) => {
                self.restored.push(id);
                copy
            }
            None => decoded?,
        };
        self.statements.push(StoredTip {
            digest,
            staged,
            statement,
        });
        Ok(())
    }

    pub(super) fn check_store(&mut self, roots: &BTreeMap<Scope, Commitment>) -> Result<(), Error> {
        for StoredTip {
            digest, statement, ..
        } in &self.statements
        {
            if !self.checked_ids && Some(statement.id()?) != *digest {
                return Err(Error::Corrupt("tip statement digest".into()));
            }
            if !roots.contains_key(&statement.scope()) {
                return Err(Error::Corrupt("tip statement graph".into()));
            }
        }
        self.checked_ids = true;
        Ok(())
    }

    pub(in crate::replica) fn verify(
        &mut self,
        scope: Scope,
        root: Commitment,
        publisher: PublicKey,
    ) -> Result<&mut VerifiedGraph, Error> {
        let entry = match self.verified.entry(scope) {
            std::collections::btree_map::Entry::Occupied(occupied)
                if occupied.get().publisher == publisher
                    && occupied.get().graph.genesis_schema == root =>
            {
                return Ok(occupied.into_mut());
            }
            entry => entry,
        };
        let mut graph = TipGraph::new(scope, root);
        let statements = self
            .statements
            .iter()
            .map(|s| &s.statement)
            .filter(|s| s.scope() == scope);
        for statement in statements.clone() {
            statement.append(&mut graph);
        }
        let proven = self.proven.as_ref().filter(|proven| {
            proven.prover().publisher == publisher && proven.prover().genesis == root
        });
        verify_history(&graph, publisher, statements, |id| {
            proven.is_some_and(|proven| proven.spares(id))
        })?;
        Ok(entry
            .insert_entry(VerifiedGraph {
                publisher,
                graph: Arc::new(graph),
                applied: None,
            })
            .into_mut())
    }
}

pub(in crate::replica) fn verify_history<'a>(
    graph: &TipGraph,
    publisher: PublicKey,
    statements: impl Iterator<Item = &'a TipStatement> + Clone,
    proven: impl Fn(Commitment) -> bool,
) -> Result<(), Error> {
    let check = |statement: &TipStatement| match proven(statement.record().id()?) {
        true => Ok(()),
        false => statement.verify(publisher, graph, None),
    };
    let seals: Vec<_> = statements
        .clone()
        .filter(|s| matches!(s, TipStatement::Seal(_)))
        .collect();
    if seals.len() != graph.seals().len() {
        return Err(Error::Corrupt("seal count".into()));
    }
    for position in graph.seal_verification_order().map_err(credential)? {
        let seal = seals
            .get(position)
            .ok_or_else(|| Error::Corrupt("seal order".into()))?;
        check(seal)?;
    }
    for statement in statements.filter(|s| !matches!(s, TipStatement::Seal(_))) {
        check(statement)?;
    }
    Ok(())
}
