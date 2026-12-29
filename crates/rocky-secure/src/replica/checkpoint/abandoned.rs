use super::*;
use crate::replica::identity::receipts::semantic_refusal;
use rocky_core::Scope;
use transfer::Staging;

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn drop_abandoned_imports(&self) -> Result<Vec<ResourceScope>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut abandoned = Vec::new();
        for record in rows(
            &inner.conn,
            "SELECT s.scope,b.scope FROM secure_rebootstrap b JOIN secure_scope_state s ON s.id=b.scope",
        )
        .await?
        {
            let [SqlValue::Blob(scope), SqlValue::Integer(id)] = record.as_slice() else {
                return Err(Error::Corrupt("started import".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            if let Some(staging) = inner.staging(*id).await?
                && !inner.continues_import(*id, &staging).await?
            {
                abandoned.push((scope, *id, staging.direct));
            }
        }
        self.discard_imports(inner, &abandoned).await?;
        Ok(abandoned.into_iter().map(|(scope, ..)| scope).collect())
    }
    pub async fn has_open_import(&self, scopes: &[ResourceScope]) -> Result<bool, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        for scope in scopes {
            if inner.import_incomplete(*scope).await? {
                return Ok(true);
            }
        }
        for record in rows(&inner.conn, "SELECT s.scope FROM secure_rebootstrap b JOIN secure_scope_state s ON s.id=b.scope WHERE b.direct=0").await? {
            let [SqlValue::Blob(scope)] = record.as_slice() else {
                return Err(Error::Corrupt("started import".into()));
            };
            if scopes.contains(&decode(scope)?) {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub async fn incomplete_imports(&self) -> Result<BTreeSet<ResourceScope>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut incomplete = inner.direct.clone();
        for scope in &inner.bootstrap_intent {
            if inner.import_incomplete(*scope).await? {
                incomplete.insert(*scope);
            }
        }
        Ok(incomplete)
    }
    pub async fn drop_unneeded_import(&self, scope: ResourceScope) -> Result<(), Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let Some(id) = inner.find_scope_id(scope).await? else {
            return Ok(());
        };
        let Some(staging) = inner.staging(id).await? else {
            return Ok(());
        };
        if inner.continues_import(id, &staging).await? {
            return Ok(());
        }
        self.discard_imports(inner, &[(scope, id, staging.direct)])
            .await
    }
    pub(super) async fn discard_imports<'a>(
        &'a self,
        mut inner: Guard<tokio::sync::MutexGuard<'a, Inner<A>>>,
        started: &[(ResourceScope, i64, bool)],
    ) -> Result<(), Error> {
        if started.is_empty() {
            if inner.released_direct {
                drop(inner);
                self.settle().await?;
            }
            return Ok(());
        }
        transaction!(inner, |inner| {
            for &(scope, id, direct) in started {
                match direct {
                    true => inner.abort_direct(scope, id).await?,
                    false => inner.clear_staging(id).await?,
                }
            }
            Ok(())
        })?;
        inner = flush_guard(inner, &self.inner).await?;
        inner.publish_revision().await?;
        drop(inner);
        self.settle().await?;
        Ok(())
    }
}

impl<A: RowApplication> Inner<A> {
    async fn continues_import(&self, id: i64, staging: &Staging) -> Result<bool, Error> {
        if staging.cursor.is_none() && !staging.complete {
            return Ok(false);
        }
        let statement = &staging.signed.statement;
        let domain = statement.scope.domain;
        let wanted = match statement.seal {
            Some(seal) => self.wants_seal(domain, seal).await?,
            None => false,
        };
        let finishable = match self.verify_started(&staging.signed).await {
            Ok(()) if !wanted => self.check_frontier(id, &staging.signed).await,
            verified => verified,
        };
        match finishable {
            Ok(()) => {}
            Err(error) if semantic_refusal(&error) => return Ok(false),
            Err(error) => return Err(error),
        }
        if let Some(seal) = statement.seal
            && !wanted
            && (!self.on_followed_line(domain, seal)?
                || (!staging.direct
                    && self.finalized_through(domain, seal).await?
                    && self.seal_need(statement.scope).await?.is_none()))
        {
            return Ok(false);
        }
        Ok(!staging.direct || self.needs_direct_import(id, &staging.signed).await?)
    }
    async fn verify_started(&self, signed: &SignedCheckpoint) -> Result<(), Error> {
        let statement = &signed.statement;
        match statement.seal {
            Some(_) if self.graphs.contains_key(&statement.scope.domain) => {
                self.verify_pulled_statement(signed).await
            }
            _ => self.verify_import_statement(signed).await,
        }
    }
    pub(in crate::replica) async fn wants_seal(
        &self,
        domain: Scope,
        seal: Commitment,
    ) -> Result<bool, Error> {
        Ok(!collect_rows(
            self.conn
                .query(
                    "SELECT 1 FROM secure_wanted_seals WHERE domain=? AND seal=?",
                    [encode(&domain)?, seal.to_vec()],
                )
                .await?,
        )
        .await?
        .is_empty())
    }
    pub(super) fn on_followed_line(&self, domain: Scope, seal: Commitment) -> Result<bool, Error> {
        let follows = self
            .workspace
            .followed
            .as_ref()
            .is_some_and(|(followed, _)| *followed == domain);
        if !follows || self.path_index(domain, seal)?.is_some() {
            return Ok(true);
        }
        let graph = self.graph_for(domain)?;
        let sealed = graph.seal_by_id(seal).map_err(credential)?.statement.tip;
        Self::line_continues(graph, self.workspace.tip, sealed)
    }
}
