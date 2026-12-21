use super::*;
use rocky_credentials::{AuthorMark, SealAction};

#[derive(Default)]
pub(in crate::replica) struct TableIntroductions {
    tables: BTreeMap<Commitment, (usize, Arc<[AuthorMark]>)>,
}

impl TableIntroductions {
    pub(in crate::replica) fn before_table(&self, table: Commitment, at: Option<usize>) -> bool {
        self.tables
            .get(&table)
            .is_some_and(|(after, _)| at.is_some_and(|at| at <= *after))
    }

    pub(in crate::replica) fn frontier(
        &self,
        table: Commitment,
        at: Option<usize>,
    ) -> &[AuthorMark] {
        match self.tables.get(&table) {
            Some((after, frontier)) if at.is_some_and(|at| at > *after) => frontier,
            _ => &[],
        }
    }
}

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) fn table_introductions(
        &self,
        domain: Scope,
    ) -> Result<Arc<TableIntroductions>, Error> {
        let key = (domain, self.workspace.tip);
        if let Some(introductions) = self
            .graph_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .table_introductions
            .get(&key)
            .cloned()
        {
            return Ok(introductions);
        }
        let path = self.path_seals(domain)?;
        let mut introductions = TableIntroductions::default();
        if let Some(graph) = self.graphs.get(&domain)
            && path
                .first()
                .is_some_and(|seal| seal.statement.tip == graph.genesis())
            && let Some(genesis) = self.definition_at(&graph.genesis_schema)
        {
            let mut manifest = graph.genesis_schema;
            let mut seen: BTreeSet<_> = genesis.entities.iter().map(|entity| entity.id).collect();
            let mut unknown_from = None;
            for (at, seal) in path.iter().enumerate() {
                let tip = path
                    .get(at + 1)
                    .map_or(self.workspace.tip, |next| next.statement.tip);
                if tip == seal.statement.tip {
                    continue;
                }
                let next = match seal.statement.action {
                    SealAction::Continue { schema }
                        if tip == TipId(seal.id().map_err(credential)?) =>
                    {
                        schema
                    }
                    _ => graph.schema_any(tip).map_err(credential)?,
                };
                if manifest == next {
                    continue;
                }
                manifest = next;
                let Some(definition) = self.definition_at(&next) else {
                    unknown_from.get_or_insert(at);
                    continue;
                };
                let at = unknown_from.take().unwrap_or(at);
                let frontier = self.resolved_frontier(&path[at])?;
                for entity in &definition.entities {
                    if seen.insert(entity.id) {
                        introductions
                            .tables
                            .insert(entity.id, (at, Arc::clone(&frontier)));
                    }
                }
            }
        }
        let introductions = Arc::new(introductions);
        self.graph_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .table_introductions
            .insert(key, Arc::clone(&introductions));
        Ok(introductions)
    }

    pub(in crate::replica) fn has_scope_key(&self, scope: ResourceScope) -> bool {
        self.config.keys.iter().any(|key| key.scope == scope)
    }
    #[cfg(test)]
    pub(in crate::replica) async fn scan_deferred_at(
        &self,
        scope: ResourceScope,
        seal: &SignedSeal,
    ) -> Result<bool, Error> {
        if self.has_scope_key(scope) {
            return Ok(false);
        }
        for record in collect_rows(
            self.conn
                .query(
                    "SELECT header FROM secure_operations WHERE scope=?",
                    [encode(&scope)?],
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(bytes)] = record.as_slice() else {
                return Err(Error::Corrupt("frame header".into()));
            };
            let e = self.oracle_header(bytes)?;
            if self
                .resolved_frontier(seal)?
                .iter()
                .any(|mark| Some(mark.author) == e.author && e.author_sequence <= mark.sequence)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(in crate::replica) async fn readiness_scopes(
        &self,
        domain: Scope,
    ) -> Result<Vec<(ResourceScope, Option<i64>)>, Error> {
        self.readiness_scopes_at(domain, now()?).await
    }
    pub(in crate::replica) async fn readiness_scopes_at(
        &self,
        domain: Scope,
        credential_time: u64,
    ) -> Result<Vec<(ResourceScope, Option<i64>)>, Error> {
        let mut scopes = Vec::new();
        for scope in self.custody_scopes(credential_time)? {
            if scope.domain == domain
                && self.tables.contains(&scope.table)
                && self.holds(scope).await?
                && self
                    .workspace
                    .typed
                    .as_ref()
                    .is_none_or(|typed| typed.declared_by_scope(scope).is_some())
                && !(self.partitioned(scope) && !self.partitions.contains_key(&scope))
            {
                scopes.push((scope, self.find_scope_id(scope).await?));
            }
        }
        Ok(scopes)
    }
    pub(in crate::replica) async fn domain_scopes(
        &self,
        domain: Scope,
    ) -> Result<Vec<(ResourceScope, i64)>, Error> {
        self.domain_scopes_at(domain, now()?).await
    }
    pub(in crate::replica) async fn domain_scopes_at(
        &self,
        domain: Scope,
        credential_time: u64,
    ) -> Result<Vec<(ResourceScope, i64)>, Error> {
        let mut scopes: Vec<_> = self
            .readiness_scopes_at(domain, credential_time)
            .await?
            .into_iter()
            .filter_map(|(scope, id)| id.map(|id| (scope, id)))
            .collect();
        scopes.sort_unstable_by_key(|(_, id)| *id);
        Ok(scopes)
    }
    pub(in crate::replica) fn unverified_reason(scope: ResourceScope) -> String {
        format!(
            "scope {} has no verified state at a seal of the path",
            rocky_core::scope_label(&scope)
        )
    }
    pub(in crate::replica) async fn base_outside_seal(
        &self,
        domain: Scope,
        id: i64,
        seal: Option<Commitment>,
    ) -> Result<bool, Error> {
        let Some(base) = self.base_seal(id).await? else {
            return Ok(false);
        };
        let Some(at) = self.path_index(domain, base)? else {
            return Ok(true);
        };
        let finalized = match self.finalized(domain).await?.last() {
            Some(last) => self
                .path_index(domain, last.seal)?
                .is_some_and(|last| at <= last),
            None => false,
        };
        let covered = match seal {
            Some(seal) => self
                .path_index(domain, seal)?
                .is_some_and(|seal| at <= seal),
            None => !self.prefix_pruned(id).await?,
        };
        Ok(!(finalized && covered))
    }
    pub(in crate::replica) async fn unverified_scopes(
        &self,
        domain: Scope,
    ) -> Result<Vec<(ResourceScope, Option<i64>)>, Error> {
        self.unverified_scopes_at(domain, now()?).await
    }
    pub(in crate::replica) async fn unverified_scopes_at(
        &self,
        domain: Scope,
        credential_time: u64,
    ) -> Result<Vec<(ResourceScope, Option<i64>)>, Error> {
        let scopes = self.readiness_scopes_at(domain, credential_time).await?;
        let last = self.finalized(domain).await?.last().cloned();
        let last_at = match &last {
            Some(last) => self.path_index(domain, last.seal)?,
            None => None,
        };
        let introductions = self.table_introductions(domain)?;
        let mut states = Vec::new();
        for (scope, id) in &scopes {
            let state = match id {
                Some(id) => self.base_seal(*id).await?,
                None => None,
            };
            states.push((*scope, *id, state));
        }
        let has_base = states.iter().any(|(_, _, state)| state.is_some());
        let mut unverified = Vec::new();
        for (scope, id, state) in states {
            if introductions.before_table(scope.table, last_at) {
                continue;
            }
            if let Some(seal) = self.path_seals(domain)?.last()
                && self.deferred_at(scope, seal).await?
            {
                continue;
            }
            if last.is_none()
                && let Some(id) = id
                && self.has_seal_anchor(id).await?
            {
                continue;
            }
            let verified = match &last {
                Some(last) => {
                    let bound = match id {
                        Some(id) => self
                            .seal_bounds(id)
                            .await?
                            .iter()
                            .any(|(depth, _)| *depth == last.depth),
                        None => false,
                    };
                    let based = match state {
                        Some(seal) => match (self.path_index(domain, seal)?, last_at) {
                            (Some(at), Some(last)) => at >= last,
                            (Some(_), None) => true,
                            _ => false,
                        },
                        None => false,
                    };
                    bound || based
                }
                None => state.is_some() || !has_base,
            };
            if !verified {
                unverified.push((scope, id));
            }
        }
        Ok(unverified)
    }
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn unverified_scopes(
        &self,
        domain: Scope,
    ) -> Result<Vec<ResourceScope>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        Ok(inner
            .unverified_scopes(domain)
            .await?
            .into_iter()
            .map(|(scope, _)| scope)
            .collect())
    }
}
#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn withholds_era_zero_outcomes_for_test(
        &self,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let id = inner
            .find_scope_id(scope)
            .await?
            .ok_or_else(|| Error::Corrupt("scope is not held".into()))?;
        inner.base_outside_seal(scope.domain, id, None).await
    }
}
