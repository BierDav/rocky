use super::*;

impl<A: RowApplication> Inner<A> {
    pub(super) async fn newest_cut(
        &self,
        domain: Scope,
    ) -> Result<Option<(i64, Commitment)>, Error> {
        self.finalized_row(
            "SELECT depth,seal FROM secure_seal_bounds WHERE domain=? ORDER BY depth DESC LIMIT 1",
            vec![SqlValue::Blob(encode(&domain)?)],
        )
        .await
    }

    async fn remove_cut(&self, id: i64, depth: i64) -> Result<(), Error> {
        for table in ["secure_seal_drops", "secure_seal_bounds"] {
            self.conn
                .execute(
                    format!("DELETE FROM {table} WHERE scope=? AND depth=?"),
                    [id, depth],
                )
                .await?;
        }
        Ok(())
    }

    pub(super) async fn discard_displaced_cuts(
        &self,
        domain: Scope,
    ) -> Result<BTreeSet<i64>, Error> {
        let mut removed = BTreeSet::new();
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT scope,depth,seal FROM secure_seal_bounds WHERE domain=?",
                    [encode(&domain)?],
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Integer(id), SqlValue::Integer(depth), seal] = row.as_slice() else {
                return Err(Error::Corrupt("seal cut".into()));
            };
            if !self.decision_stands(seal)? {
                self.remove_cut(*id, *depth).await?;
                removed.insert(*id);
            }
        }
        Ok(removed)
    }

    pub(in crate::replica) async fn consume_base_cuts(
        &self,
        scope: ResourceScope,
        id: i64,
        seal: Commitment,
    ) -> Result<(), Error> {
        let cuts = self.seal_bounds(id).await?;
        if cuts.is_empty() {
            return Ok(());
        }
        let path = self.path_ids(scope.domain)?;
        let covered = path
            .iter()
            .take_while(|known| **known != seal)
            .copied()
            .collect::<BTreeSet<_>>();
        for cut in cuts {
            if cut.seal == seal
                || covered.contains(&cut.seal)
                || !self.follows_decision(cut.seal)?
            {
                self.remove_cut(id, cut.depth).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn fold_replayed_cuts(
        &self,
        id: i64,
        depth: i64,
        floor: i64,
    ) -> Result<(), Error> {
        self.conn.execute("DELETE FROM secure_seal_bounds AS b WHERE scope=?1 AND depth<=?2 AND position>=?3 AND (position=0 OR EXISTS(SELECT 1 FROM secure_seal_bounds p WHERE p.scope=?1 AND p.position=b.position AND p.depth<b.depth) OR NOT EXISTS(SELECT 1 FROM secure_applied a WHERE a.scope=?1 AND a.position=b.position))",[id,depth,floor]).await?;
        Ok(())
    }

    pub(in crate::replica) async fn reposition_cuts(
        &self,
        scope: ResourceScope,
        id: i64,
        mut bound: i64,
    ) -> Result<(), Error> {
        let graph = self.graph_for(scope.domain)?;
        for cut in self.seal_bounds(id).await? {
            let seal = graph.seal_by_id(cut.seal).map_err(credential)?;
            let (through, excluded) = self.indexed_seal_cut(scope, id, bound, seal).await?;
            let mut change = SealChange {
                scope,
                id,
                bound,
                through,
                excluded,
                changed: false,
                replayed: self.replayed_scope(scope),
            };
            self.keep_transactions_whole(scope.domain, seal, std::slice::from_mut(&mut change))
                .await?;
            if change
                .excluded
                .first_key_value()
                .is_some_and(|(position, _)| *position <= change.through)
            {
                self.move_excluded(&change).await?;
            }
            bound = change.through;
            if cut.position != bound {
                self.conn
                    .execute(
                        "UPDATE secure_seal_bounds SET position=? WHERE scope=? AND depth=?",
                        [bound, id, cut.depth],
                    )
                    .await?;
            }
        }
        Ok(())
    }
}
