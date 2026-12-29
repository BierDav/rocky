use super::*;

#[derive(Default)]
pub(in crate::replica) struct OpeningTips {
    statements: Vec<StoredTip>,
    checked_ids: bool,
    verified: BTreeMap<Scope, VerifiedGraph>,
}

struct StoredTip {
    digest: Option<Commitment>,
    statement: TipStatement,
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
                statement,
            })
            .collect();
        Ok(opening)
    }

    pub(in crate::replica) fn read(
        &mut self,
        conn: &ScopedConnection,
        limit: usize,
    ) -> Result<(), Error> {
        let sql = conn.sql(
            "SELECT CASE WHEN typeof(digest)='blob' AND length(digest)=32 THEN digest END,
                    CASE WHEN typeof(statement)!='blob' THEN 0 WHEN length(statement)<=? THEN statement END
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
                    if let Err(error) = history.read_row(position, row, limit) {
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
    ) -> Result<(), Error> {
        let (digest, bytes) = match row {
            [digest, sqlite::Value::Blob(bytes)] => (digest, bytes),
            [_, sqlite::Value::Null] => return Err(denied("secure frame quota")),
            _ => return Err(Error::Corrupt("tip statement".into())),
        };
        let digest = match digest {
            sqlite::Value::Blob(id) => Commitment::try_from(id.as_slice()).ok(),
            _ => None,
        };
        #[cfg(any(test, feature = "test-support"))]
        let payload = bytes.len() + digest.map_or(0, |id| id.len());
        #[cfg(any(test, feature = "test-support"))]
        HistoryCost::count(|c| {
            c.raw_read += payload;
            c.peak_raw = c.peak_raw.max(payload + bytes.len());
        });
        if let Some(saved) = self.statements.get(position)
            && digest.is_some()
            && saved.digest == digest
        {
            let canonical = encode(&saved.statement)?;
            #[cfg(any(test, feature = "test-support"))]
            HistoryCost::count(|c| c.peak_raw = c.peak_raw.max(payload + canonical.len()));
            if canonical == *bytes {
                return Ok(());
            }
        }
        self.truncate(position);
        #[cfg(test)]
        STORED_DECODES.update(|n| n + 1);
        #[cfg(any(test, feature = "test-support"))]
        HistoryCost::count(|c| c.stored_decodes += 1);
        self.statements.push(StoredTip {
            digest,
            statement: decode_bounded(bytes, limit)?,
        });
        Ok(())
    }

    pub(super) fn check_store(&mut self, roots: &BTreeMap<Scope, Commitment>) -> Result<(), Error> {
        for StoredTip { digest, statement } in &self.statements {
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
        verify_history(&graph, publisher, statements)?;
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
) -> Result<(), Error> {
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
        seal.verify(publisher, graph, None)?;
    }
    for statement in statements.filter(|s| !matches!(s, TipStatement::Seal(_))) {
        statement.verify(publisher, graph, None)?;
    }
    Ok(())
}
