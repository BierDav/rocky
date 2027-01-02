use super::*;

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn recover_locally(&self) -> Result<(), Error> {
        let mut first = None;
        let mut keep = |result: Result<(), Error>| {
            if let Err(error) = result {
                first.get_or_insert(error);
            }
        };
        keep(self.settle().await);
        keep(self.recover_base_cleanup().await);
        if let Some((domain, _)) = self.followed_bookmark().await {
            let needs = self.seal_rebootstraps(domain).await?;
            for need in &needs {
                if need.replay == FrameReplay::Local {
                    match self.replay_at_tip(need.scope, None).await {
                        Err(Error::Application(cause))
                            if cause.is::<crate::network::LastCopyKept>() => {}
                        replayed => keep(replayed),
                    }
                }
            }
            if !needs.is_empty() || self.compaction_status(domain).await?.rebootstrap.is_some() {
                keep(self.finish_seal_rebootstrap(domain).await.map(drop));
            }
        }
        for scope in self.restoring().await? {
            keep(self.restored(scope).await);
        }
        keep(self.rederive().await);
        first.map_or(Ok(()), Err)
    }
    async fn recover_base_cleanup(&self) -> Result<(), Error> {
        loop {
            let mut inner = self.inner.lock(crate::replica::Class::Background).await;
            let more = inner.base_cleanup_step().await?;
            drop(inner);
            if !more {
                return Ok(());
            }
            rocky_platform::task::yield_now().await;
        }
    }
    pub async fn rederive(&self) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.earn_costly_repeats();
        if let Some(domain) = inner.workspace.typed.as_ref().map(|typed| typed.domain) {
            inner.retry_rederive(domain).await?;
        }
        Ok(())
    }
    pub async fn holds_revoked_frames(&self, scope: ResourceScope) -> Result<bool, Error> {
        let inner = self.inner.lock(Class::Background).await;
        Ok(!inner.revoked_applied_heads(scope).await?.is_empty())
    }
    pub async fn holds_unfinalized_revoked_frames(
        &self,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        let inner = self.inner.lock(Class::Background).await;
        let revoked = inner.revoked_applied_heads(scope).await?;
        if revoked.is_empty() {
            return Ok(false);
        }
        let Some(seal) = inner.latest_finalized_on_path(scope.domain).await? else {
            return Ok(true);
        };
        let graph = inner.graph_for(scope.domain)?;
        let seal = graph.seal_by_id(seal).map_err(credential)?;
        for (tip, author, sequence) in revoked {
            if !inner.covers_on_followed_path(tip, author, sequence, seal)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) async fn restoring(&self) -> Result<Vec<ResourceScope>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        rows(&inner.conn, "SELECT scope FROM secure_restoration_guards")
            .await?
            .iter()
            .map(|record| match record.as_slice() {
                [SqlValue::Blob(scope)] => decode(scope),
                _ => Err(Error::Corrupt("restoration guard".into())),
            })
            .collect()
    }
}

impl<A: RowApplication> Inner<A> {
    async fn revoked_applied_heads(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<(TipId, WriterId, u64)>, Error> {
        if !self.config.revocations.has_revocations() {
            return Ok(Vec::new());
        }
        let mut heads = Vec::new();
        let mut groups = self.conn.query(
            "SELECT o.chain,p.tip,p.author,MAX(p.sequence) FROM secure_operations o LEFT JOIN secure_position_sources p ON p.hash=o.hash AND p.kind=0 WHERE o.scope=? AND o.status='applied' GROUP BY o.chain,p.tip,p.author",
            [encode(&scope)?],
        ).await?;
        while let Some(row) = groups.next().await? {
            let chain = self
                .stored_chain(checkpoint::row_of(&row.get::<Vec<u8>>(0)?)?)
                .await?;
            if !self.can_send_chain(&chain)? {
                let tip = TipId(checkpoint::row_of(&row.get::<Vec<u8>>(1)?)?);
                let author = stored_writer(&row.get::<Vec<u8>>(2)?)?;
                let sequence = u64::try_from(row.get::<i64>(3)?)
                    .map_err(|_| Error::Corrupt("applied author position".into()))?;
                heads.push((tip, author, sequence));
            }
        }
        Ok(heads)
    }
}
