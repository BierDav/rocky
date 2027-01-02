use super::*;
#[cfg(test)]
mod comparison;

pub(crate) const TABLES_WITH_UNPROVEN_CUTS: &str = "SELECT s.id FROM secure_scope_state s WHERE EXISTS(SELECT 1 FROM secure_seal_bounds b WHERE b.scope=s.id AND b.position IS NULL)";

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
        let reached = self.newest_reached_seal(scope, id).await?;
        if cuts.is_empty() && reached.is_none() {
            return Ok(());
        }
        let path = self.decided_path(scope.domain)?;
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
        self.restore_cleaned_cuts(scope, id, &path[base + 1..], reached)
            .await
    }

    fn decided_path(&self, domain: Scope) -> Result<Arc<[Commitment]>, Error> {
        let (_, name) = self
            .workspace
            .followed
            .as_ref()
            .ok_or_else(|| Error::Corrupt("checkpoint bookmark".into()))?;
        let target = self
            .bookmark_target(domain, name)?
            .ok_or_else(|| Error::Corrupt("checkpoint path".into()))?;
        Ok(self.path_at(self.graph_for(domain)?, target)?.ids)
    }

    pub(super) async fn restore_every_cleaned_cut(
        &self,
        scope: ResourceScope,
        id: i64,
        reached: Option<Commitment>,
    ) -> Result<(), Error> {
        if reached.is_none() {
            return Ok(());
        }
        let path = self.decided_path(scope.domain)?;
        self.restore_cleaned_cuts(scope, id, &path, reached).await
    }

    pub(super) async fn newest_reached_seal(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<Option<Commitment>, Error> {
        if self.newest_cut(scope.domain).await?.is_none() {
            return Ok(None);
        }
        let mut reached = HashSet::new();
        for cut in collect_rows(
            self.conn
                .query("SELECT seal FROM secure_seal_bounds WHERE scope=?", [id])
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(seal)] = cut.as_slice() else {
                return Err(Error::Corrupt("seal cut".into()));
            };
            reached.insert(checkpoint::row_of(seal)?);
        }
        if let Some(base) = self.base_seal(id).await? {
            if !self.follows_decision(base)? {
                reached.extend(self.seals_before(scope.domain, base)?);
            }
            reached.insert(base);
        }
        if reached.is_empty() {
            return Ok(None);
        }
        Ok(self
            .decided_path(scope.domain)?
            .iter()
            .rev()
            .find(|seal| reached.contains(*seal))
            .copied())
    }

    fn seals_before(&self, domain: Scope, seal: Commitment) -> Result<Vec<Commitment>, Error> {
        let graph = self.graph_for(domain)?;
        if !graph.holds_seal(seal).map_err(credential)? {
            return Ok(Vec::new());
        }
        let tip = graph.seal_by_id(seal).map_err(credential)?.statement.tip;
        let path = self.path_at(graph, tip)?;
        Ok(path
            .seals
            .iter()
            .zip(path.ids.iter())
            .filter(|(before, _)| before.statement.tip != tip)
            .map(|(_, id)| *id)
            .collect())
    }

    async fn restore_cleaned_cuts(
        &self,
        scope: ResourceScope,
        id: i64,
        replayed: &[Commitment],
        reached: Option<Commitment>,
    ) -> Result<(), Error> {
        if !self.replayed_scope(scope) {
            return Ok(());
        }
        let Some(reached) =
            reached.and_then(|reached| replayed.iter().position(|known| *known == reached))
        else {
            return Ok(());
        };
        let Some((newest, seal)) = self.newest_cut(scope.domain).await? else {
            return Ok(());
        };
        let Some(end) = replayed.iter().position(|known| *known == seal) else {
            return Ok(());
        };
        let after_reached = end.saturating_sub(reached);
        for (depth, seal) in (1..=newest)
            .rev()
            .zip(replayed[..=end].iter().rev())
            .skip(after_reached)
        {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_seal_bounds VALUES(?,?,0,?,?)",
                    bindings(vec![
                        SqlValue::Integer(id),
                        SqlValue::Integer(depth),
                        SqlValue::Blob(seal.to_vec()),
                        SqlValue::Blob(encode(&scope.domain)?),
                    ]),
                )
                .await?;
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

    pub(in crate::replica) async fn followed_scopes_with_unproven_cuts(
        &self,
        domain: Scope,
        time: u64,
    ) -> Result<Vec<(i64, ResourceScope)>, Error> {
        let unproven = rows(&self.conn, TABLES_WITH_UNPROVEN_CUTS).await?;
        if unproven.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .readiness_scopes_at(domain, time)
            .await?
            .into_iter()
            .filter_map(|(scope, id)| Some((id?, scope)))
            .filter(|(id, _)| unproven.contains(&vec![SqlValue::Integer(*id)]))
            .collect())
    }

    pub(in crate::replica) async fn unfollowed_tables_with_unproven_cuts(
        &self,
        domain: Scope,
        time: u64,
    ) -> Result<BTreeSet<i64>, Error> {
        let mut unfollowed = BTreeSet::new();
        for row in rows(&self.conn, TABLES_WITH_UNPROVEN_CUTS).await? {
            let [SqlValue::Integer(id)] = row.as_slice() else {
                return Err(Error::Corrupt("table with an unproven cut".into()));
            };
            unfollowed.insert(*id);
        }
        if !unfollowed.is_empty() {
            for (_, id) in self.readiness_scopes_at(domain, time).await? {
                unfollowed.retain(|known| Some(*known) != id);
            }
        }
        Ok(unfollowed)
    }

    pub(in crate::replica) async fn tables_with_unproven_cuts(
        &self,
        domain: Scope,
        time: u64,
    ) -> Result<UnprovenTables, Error> {
        let mut tables = UnprovenTables::default();
        for (id, scope) in self
            .followed_scopes_with_unproven_cuts(domain, time)
            .await?
        {
            match self.unproven_cut_wait(scope, id, time).await? {
                Some(wait) => {
                    tables.lack_with(id, self.linked_scopes_of(scope).await?);
                    tables.wait.get_or_insert(wait);
                }
                None => tables.ready.push((id, scope)),
            }
        }
        if tables.lacking.is_empty() || tables.ready.is_empty() {
            return Ok(tables);
        }
        let mut undecided = BTreeMap::new();
        for (id, _) in &tables.ready {
            undecided.insert(*id, self.shares_open_transactions_with(*id).await?);
        }
        while let Some(at) = tables.ready.iter().position(|(id, _)| {
            tables.lacking.contains(id)
                || undecided
                    .get(id)
                    .is_some_and(|others| !others.is_disjoint(&tables.lacking))
        }) {
            let (id, scope) = tables.ready.remove(at);
            tables.lack_with(id, self.linked_scopes_of(scope).await?);
        }
        Ok(tables)
    }

    pub(in crate::replica) async fn tables_left_out_of_a_rebuild(
        &self,
        domain: Scope,
        time: u64,
    ) -> Result<BTreeSet<i64>, Error> {
        let mut left_out = self.tables_with_unproven_cuts(domain, time).await?.lacking;
        left_out.extend(
            self.unfollowed_tables_with_unproven_cuts(domain, time)
                .await?,
        );
        if self.compaction_lost(domain).await?.is_none() {
            return Ok(left_out);
        }
        for (scope, id) in self.domain_scopes(domain).await? {
            let Some(base) = self.base_seal(id).await? else {
                continue;
            };
            if self.path_index(domain, base)?.is_none() {
                left_out.insert(id);
                left_out.extend(self.linked_scopes_of(scope).await?);
            }
        }
        Ok(left_out)
    }

    async fn shares_open_transactions_with(&self, id: i64) -> Result<BTreeSet<i64>, Error> {
        collect_rows(
            self.conn
                .query(
                    "SELECT DISTINCT o.scope FROM secure_replayed r JOIN secure_replayed o ON o.txn=r.txn AND o.scope<>r.scope WHERE r.scope=? AND r.sealed=0 AND r.members>1",
                    [id],
                )
                .await?,
        )
        .await?
        .iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Integer(other)] => Ok(*other),
            _ => Err(Error::Corrupt("open transaction member".into())),
        })
        .collect()
    }

    pub(in crate::replica) async fn place_proven_cuts(
        &self,
        domain: Scope,
        time: u64,
    ) -> Result<bool, Error> {
        let ready = self.tables_with_unproven_cuts(domain, time).await?.ready;
        for (id, scope) in &ready {
            self.place_cuts(*scope, *id).await?;
            if self.replayed_scope(*scope) {
                self.mark_rederive(Some(*id)).await?;
            }
        }
        if ready.is_empty() {
            return Ok(false);
        }
        self.conn
            .execute(
                "UPDATE secure_metadata SET revision=revision+1 WHERE id=1",
                (),
            )
            .await?;
        Ok(true)
    }

    pub(in crate::replica) async fn doubt_cuts_after(
        &self,
        id: i64,
        base: Option<Commitment>,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE secure_seal_bounds SET position=NULL WHERE scope=? AND seal IS NOT ?",
                bindings(vec![
                    SqlValue::Integer(id),
                    base.map_or(SqlValue::Null, |base| SqlValue::Blob(base.to_vec())),
                ]),
            )
            .await?;
        self.rederive_marked
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    async fn unproven_cut_wait(
        &self,
        scope: ResourceScope,
        id: i64,
        time: u64,
    ) -> Result<Option<FinalizationWait>, Error> {
        let Some(newest) = self.newest_unproven_seal(id).await? else {
            return Ok(None);
        };
        self.seal_coverage_waits_with_unverified(
            scope.domain,
            self.known_seal(scope, newest)?,
            None,
            &[(scope, Some(id))],
            Some(&BTreeSet::from([scope])),
            time,
        )
        .await
    }

    async fn place_cuts(&self, scope: ResourceScope, id: i64) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE secure_seal_bounds SET position=0 WHERE scope=? AND position IS NULL",
                [id],
            )
            .await?;
        let floor = self
            .checkpoint_record(id, true)
            .await?
            .map_or(0, |record| record.position);
        self.reposition_cuts(scope, id, floor).await
    }

    pub(in crate::replica) async fn lacks_only_later_writes(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<bool, Error> {
        if self.base_off_path(scope, id).await? || self.newest_unproven_seal(id).await?.is_some() {
            return Ok(false);
        }
        match self.latest_cut(id).await? {
            Some(cut) => self.follows_decision(cut.seal),
            None => Ok(false),
        }
    }

    async fn newest_unproven_seal(&self, id: i64) -> Result<Option<Commitment>, Error> {
        const CUTS_PER_READ: usize = 16;
        let mut before = i64::MAX;
        loop {
            let cuts = collect_rows(
                self.conn
                    .query(
                        "SELECT depth,seal FROM secure_seal_bounds WHERE scope=? AND depth<? AND position IS NULL ORDER BY depth DESC LIMIT ?",
                        [id, before, CUTS_PER_READ as i64],
                    )
                    .await?,
            )
            .await?;
            for cut in &cuts {
                let [SqlValue::Integer(depth), SqlValue::Blob(seal)] = cut.as_slice() else {
                    return Err(Error::Corrupt("unproven seal cut".into()));
                };
                before = *depth;
                let seal = checkpoint::row_of(seal)?;
                if self.follows_decision(seal)? {
                    return Ok(Some(seal));
                }
            }
            if cuts.len() < CUTS_PER_READ {
                return Ok(None);
            }
        }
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
        let depth = self
            .seal_bounds(id)
            .await?
            .iter()
            .find(|cut| cut.position >= first)
            .map_or(i64::MAX, |cut| cut.depth);
        self.forget_snapshots_from(scope, id, depth).await?;
        let floor = self
            .checkpoint_record(id, true)
            .await?
            .map_or(0, |record| record.position);
        self.reposition_from(scope, id, floor, first).await
    }

    async fn forget_snapshots_from(
        &self,
        scope: ResourceScope,
        id: i64,
        depth: i64,
    ) -> Result<(), Error> {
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
                    format!("DELETE FROM {table} WHERE scope=?1 AND seal IN(SELECT seal FROM secure_seal_bounds WHERE scope=?2 AND depth>=?3) AND seal NOT IN(SELECT seal FROM secure_replayed_base_source WHERE scope=?1)"),
                    [linked,id,depth],
                ).await?;
            }
        }
        Ok(())
    }

    pub(in crate::replica) async fn take_returned_writes_into_their_cuts(
        &self,
        scopes: &[(i64, ResourceScope)],
    ) -> Result<(), Error> {
        let mut tables = Vec::new();
        for (id, scope) in scopes {
            tables.extend(self.returned_behind_cuts(*scope, *id).await?);
        }
        let depths: BTreeSet<i64> = tables
            .iter()
            .flat_map(|table| table.cuts.iter().map(|cut| cut.depth))
            .collect();
        for depth in depths {
            let mut sealed_at = None;
            let mut changes = Vec::new();
            for table in &tables {
                if let Some(cut) = table.cuts.iter().find(|cut| cut.depth == depth) {
                    let seal = self.known_seal(table.scope, cut.seal)?;
                    sealed_at = Some(seal);
                    changes.push(
                        self.covered_after(table.scope, table.id, table.bound, seal)
                            .await?,
                    );
                }
            }
            let Some(seal) = sealed_at else {
                continue;
            };
            self.keep_transactions_whole(depth, seal, &mut changes)
                .await?;
            for change in &changes {
                let Some(table) = tables.iter_mut().find(|table| table.id == change.id) else {
                    continue;
                };
                if self.place_cut(depth, change).await? && !table.changed {
                    table.changed = true;
                    self.forget_snapshots_from(table.scope, table.id, depth)
                        .await?;
                }
                table.bound = change.through;
            }
        }
        Ok(())
    }

    async fn returned_behind_cuts(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<Option<Returned>, Error> {
        let mut bound = self
            .checkpoint_record(id, true)
            .await?
            .map_or(0, |record| record.position);
        let mut cuts = self.cuts_after_the_base(id).await?;
        let Some(newest) = cuts.last() else {
            return Ok(None);
        };
        let end = newest.position;
        let mut first = self.first_cut_with_a_returned_decision(id).await?;
        let newest = self.known_seal(scope, newest.seal)?;
        if self.covered_after(scope, id, end, newest).await?.through > end {
            for cut in &cuts {
                let seal = self.known_seal(scope, cut.seal)?;
                if self.covered_after(scope, id, end, seal).await?.through > end {
                    first = Some(first.map_or(cut.depth, |first| first.min(cut.depth)));
                    break;
                }
            }
        }
        let Some(first) = first else {
            return Ok(None);
        };
        let affected = cuts.split_off(cuts.partition_point(|cut| cut.depth < first));
        for before in cuts {
            bound = bound.max(before.position);
        }
        Ok(Some(Returned {
            scope,
            id,
            cuts: affected,
            bound,
            changed: false,
        }))
    }

    async fn first_cut_with_a_returned_decision(&self, id: i64) -> Result<Option<i64>, Error> {
        for cut in collect_rows(self.conn.query(
            "SELECT DISTINCT b.depth,b.seal FROM secure_replayed r JOIN secure_applied a ON a.hash=r.hash AND a.scope=r.scope JOIN secure_seal_bounds b ON b.scope=r.scope AND b.seal=r.deciding_seal WHERE r.scope=? AND r.sealed=1 AND a.position>b.position ORDER BY b.depth",
            [id],
        ).await?).await? {
            let [SqlValue::Integer(depth), SqlValue::Blob(seal)] = cut.as_slice() else {
                return Err(Error::Corrupt("returned write behind its cut".into()));
            };
            if self.follows_decision(checkpoint::row_of(seal)?)? {
                return Ok(Some(*depth));
            }
        }
        Ok(None)
    }

    async fn cuts_after_the_base(&self, id: i64) -> Result<Vec<SealCut>, Error> {
        let base = self.base_seal(id).await?;
        let mut cuts = Vec::new();
        for cut in self.seal_bounds(id).await? {
            if Some(cut.seal) != base && self.follows_decision(cut.seal)? {
                cuts.push(cut);
            }
        }
        Ok(cuts)
    }

    pub(super) fn known_seal(
        &self,
        scope: ResourceScope,
        seal: Commitment,
    ) -> Result<&SignedSeal, Error> {
        self.graph_for(scope.domain)?
            .seal_by_id(seal)
            .map_err(credential)
    }

    async fn covered_after(
        &self,
        scope: ResourceScope,
        id: i64,
        bound: i64,
        seal: &SignedSeal,
    ) -> Result<SealChange, Error> {
        let (through, excluded) = self.indexed_seal_cut(scope, id, bound, seal).await?;
        Ok(SealChange {
            scope,
            id,
            bound,
            through,
            excluded,
            changed: false,
            replayed: self.replayed_scope(scope),
        })
    }

    async fn place_cut(&self, depth: i64, change: &SealChange) -> Result<bool, Error> {
        let moves = change
            .excluded
            .first_key_value()
            .is_some_and(|(position, _)| *position <= change.through);
        if moves {
            self.move_excluded(change).await?;
        }
        let repositioned = self
            .conn
            .execute(
                "UPDATE secure_seal_bounds SET position=?1 WHERE scope=?2 AND depth=?3 AND position<>?1",
                [change.through, change.id, depth],
            )
            .await?;
        Ok(moves || repositioned > 0)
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
        let mut cuts = self.cuts_after_the_base(id).await?;
        cuts.retain(|cut| {
            if cut.position < first {
                bound = bound.max(cut.position);
                return false;
            }
            true
        });
        if cuts.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        let expected = if self.compare_finalization {
            Some(self.reference_cuts(scope, id, bound, &cuts).await?)
        } else {
            None
        };
        self.plan_reset(scope, id, bound, &cuts).await?;
        #[cfg(test)]
        if let Some(expected) = expected {
            assert_eq!(self.cut_membership(id).await?, expected);
        }
        Ok(())
    }
}

#[derive(Default)]
pub(in crate::replica) struct UnprovenTables {
    pub(in crate::replica) ready: Vec<(i64, ResourceScope)>,
    pub(in crate::replica) lacking: BTreeSet<i64>,
    pub(in crate::replica) wait: Option<FinalizationWait>,
}

impl UnprovenTables {
    fn lack_with(&mut self, id: i64, linked: Vec<i64>) {
        self.lacking.insert(id);
        self.lacking.extend(linked);
    }
}

struct Returned {
    scope: ResourceScope,
    id: i64,
    cuts: Vec<SealCut>,
    bound: i64,
    changed: bool,
}

#[cfg(all(test, not(target_family = "wasm")))]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn lose_writes_a_seal_covers_for_test(&self, scope: ResourceScope) {
        let (id, cuts) = {
            let inner = self.inner.lock(Class::Background).await;
            let id = inner.find_scope_id(scope).await.unwrap().unwrap();
            let cuts =
                format!("SELECT scope,depth,seal,domain FROM secure_seal_bounds WHERE scope={id}");
            (id, rows(&inner.conn, &cuts).await.unwrap())
        };
        assert!(!cuts.is_empty(), "a seal covers the table");
        self.drop_local_history_for_test(scope).await;
        let inner = self.inner.lock(Class::Background).await;
        for cut in cuts {
            inner
                .conn
                .execute(
                    "INSERT INTO secure_seal_bounds(scope,depth,seal,domain) VALUES(?,?,?,?)",
                    bindings(cut),
                )
                .await
                .unwrap();
        }
        inner.doubt_cuts_after(id, None).await.unwrap();
    }
}
