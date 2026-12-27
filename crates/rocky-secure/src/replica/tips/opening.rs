use super::*;

#[derive(Default)]
pub(in crate::replica) struct OpeningTips {
    rows: Vec<Vec<SqlValue>>,
    statements: Vec<TipStatement>,
    checked_ids: bool,
    verified: BTreeMap<Scope, VerifiedGraph>,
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
    pub(in crate::replica) async fn read(
        &mut self,
        conn: &ScopedConnection,
        limit: usize,
    ) -> Result<(), Error> {
        let records = rows(
            conn,
            "SELECT digest,statement FROM secure_tip_statements ORDER BY digest",
        )
        .await?;
        if self.rows == records {
            return Ok(());
        }
        let mut statements = Vec::with_capacity(records.len());
        for record in &records {
            let [_, SqlValue::Blob(bytes)] = record.as_slice() else {
                return Err(Error::Corrupt("tip statement".into()));
            };
            #[cfg(test)]
            STORED_DECODES.update(|n| n + 1);
            statements.push(decode_bounded(bytes, limit)?);
        }
        *self = Self {
            rows: records,
            statements,
            ..Self::default()
        };
        Ok(())
    }

    pub(super) fn check_store(&mut self, roots: &BTreeMap<Scope, Commitment>) -> Result<(), Error> {
        for (row, statement) in self.rows.iter().zip(&self.statements) {
            if !self.checked_ids {
                let [SqlValue::Blob(digest), SqlValue::Blob(bytes)] = row.as_slice() else {
                    return Err(Error::Corrupt("tip statement".into()));
                };
                if bytes.len() > MAX_TIP_STATEMENT_BYTES {
                    return Err(denied("secure frame quota"));
                }
                if statement.id()?.as_slice() != digest {
                    return Err(Error::Corrupt("tip statement digest".into()));
                }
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
        let statements = self.statements.iter().filter(|s| s.scope() == scope);
        let mut seals = Vec::new();
        for statement in statements.clone() {
            statement.append(&mut graph);
            if matches!(statement, TipStatement::Seal(_)) {
                seals.push(statement);
            }
        }
        for position in graph.seal_verification_order().map_err(credential)? {
            let seal = seals
                .get(position)
                .ok_or_else(|| Error::Corrupt("seal order".into()))?;
            seal.verify(publisher, &graph, None)?;
        }
        for statement in statements.filter(|s| !matches!(s, TipStatement::Seal(_))) {
            statement.verify(publisher, &graph, None)?;
        }
        Ok(entry
            .insert_entry(VerifiedGraph {
                publisher,
                graph: Arc::new(graph),
                applied: None,
            })
            .into_mut())
    }
}
