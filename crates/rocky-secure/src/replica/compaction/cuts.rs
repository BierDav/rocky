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
        self.conn
            .execute(
                "UPDATE secure_seal_bounds SET position=0 WHERE scope=? AND position IS NULL",
                [id],
            )
            .await?;
        let cuts = self.seal_bounds(id).await?;
        if cuts.is_empty() {
            return Ok(());
        }
        let (_, name) = self
            .workspace
            .followed
            .as_ref()
            .ok_or_else(|| Error::Corrupt("checkpoint bookmark".into()))?;
        let target = self
            .bookmark_target(scope.domain, name)?
            .ok_or_else(|| Error::Corrupt("checkpoint path".into()))?;
        let path = self.path_at(self.graph_for(scope.domain)?, target)?.ids;
        let base = path
            .iter()
            .position(|known| *known == seal)
            .ok_or_else(|| Error::Corrupt("checkpoint cut".into()))?;
        let covered = path[..base].iter().copied().collect::<BTreeSet<_>>();
        for cut in cuts {
            if cut.seal == seal {
                self.conn
                    .execute(
                        "DELETE FROM secure_seal_drops WHERE scope=? AND depth=?",
                        [id, cut.depth],
                    )
                    .await?;
            } else if covered.contains(&cut.seal) || !self.follows_decision(cut.seal)? {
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

    pub(super) async fn reposition_reset_cuts(&self, domain: Scope) -> Result<bool, Error> {
        let mut replay = false;
        let resetting = collect_rows(
            self.conn
                .query(
                    "SELECT DISTINCT scope FROM secure_seal_bounds WHERE domain=? AND position IS NULL",
                    [encode(&domain)?],
                )
                .await?,
        ).await?;
        for row in resetting {
            let [SqlValue::Integer(id)] = row.as_slice() else {
                return Err(Error::Corrupt("reset seal cut".into()));
            };
            let scope = self.scope_of_id(*id).await?;
            if !self.pending_heads_on_the_path(scope).await?.is_empty() {
                continue;
            }
            self.conn
                .execute(
                    "UPDATE secure_seal_bounds SET position=0 WHERE scope=? AND position IS NULL",
                    [*id],
                )
                .await?;
            self.reposition_cuts(scope, *id, 0).await?;
            replay |= self.replayed_scope(scope);
        }
        Ok(replay)
    }

    pub(in crate::replica) async fn invalidate_cuts_from(
        &self,
        scope: ResourceScope,
        id: i64,
        first: i64,
    ) -> Result<(), Error> {
        if self
            .latest_cut(id)
            .await?
            .is_none_or(|cut| cut.position < first)
        {
            return Ok(());
        }
        let mut affected = self.linked_scopes_of(scope).await?;
        affected.push(id);
        for linked in affected {
            for table in [
                "secure_base_transition",
                "secure_replayed_seals",
                "secure_replayed_seal_rows",
                "secure_replayed_snapshots",
            ] {
                self.conn.execute(
                    format!("DELETE FROM {table} WHERE scope=?1 AND seal IN(SELECT seal FROM secure_seal_bounds WHERE scope=?2 AND position>=?3) AND seal NOT IN(SELECT seal FROM secure_replayed_base_source WHERE scope=?1)"),
                    [linked,id,first],
                ).await?;
            }
        }
        let floor = self
            .checkpoint_record(id, true)
            .await?
            .map_or(0, |record| record.position);
        self.reposition_from(scope, id, floor, first).await
    }

    pub(in crate::replica) async fn take_returned_writes_into_their_cuts(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<(), Error> {
        let first_cut = collect_rows(self.conn.query(
            "SELECT b.position,r.deciding_seal FROM secure_replayed r JOIN secure_applied a ON a.hash=r.hash AND a.scope=r.scope JOIN secure_seal_bounds b ON b.scope=r.scope AND b.seal=r.deciding_seal WHERE r.scope=? AND r.sealed=1 AND a.position>b.position ORDER BY b.position LIMIT 1",
            [id],
        ).await?).await?;
        match first_cut.first().map(Vec::as_slice) {
            None => Ok(()),
            Some([SqlValue::Integer(position), SqlValue::Blob(seal)]) => {
                if !self.follows_decision(checkpoint::row_of(seal)?)? {
                    return Ok(());
                }
                self.invalidate_cuts_from(scope, id, *position).await
            }
            Some(_) => Err(Error::Corrupt("returned write behind its cut".into())),
        }
    }

    pub(in crate::replica) async fn reposition_cuts(
        &self,
        scope: ResourceScope,
        id: i64,
        floor: i64,
    ) -> Result<(), Error> {
        self.reposition_from(scope, id, floor, 0).await
    }
    async fn reposition_from(
        &self,
        scope: ResourceScope,
        id: i64,
        mut bound: i64,
        first: i64,
    ) -> Result<(), Error> {
        let graph = self.graph_for(scope.domain)?;
        let base = self.base_seal(id).await?;
        for cut in self.seal_bounds(id).await? {
            if Some(cut.seal) == base || !self.follows_decision(cut.seal)? {
                continue;
            }
            if cut.position < first {
                bound = bound.max(cut.position);
                continue;
            }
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
            self.keep_transactions_whole(cut.depth, seal, std::slice::from_mut(&mut change))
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
