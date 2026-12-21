use super::*;
use rocky_credentials::AuthorMark;

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) fn encode_seal_anchor(
        frontier: &[AuthorMark],
    ) -> Result<Vec<u8>, Error> {
        let bytes = encode(&frontier)?;
        if bytes.len() > MAX_SECURE_BYTES {
            return Err(Error::Quota {
                resource: "local seal anchor",
                limit: MAX_SECURE_BYTES,
            });
        }
        Ok(bytes)
    }

    pub(in crate::replica) async fn seal_anchor(&self, id: i64) -> Result<Vec<AuthorMark>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT frontier FROM secure_seal_anchors WHERE scope=?",
                    [id],
                )
                .await?,
        )
        .await?;
        match records.first().map(Vec::as_slice) {
            Some([SqlValue::Blob(bytes)]) => decode_bounded(bytes, MAX_SECURE_BYTES),
            None => Ok(Vec::new()),
            _ => Err(Error::Corrupt("seal anchor".into())),
        }
    }
    pub(in crate::replica) async fn has_seal_anchor(&self, id: i64) -> Result<bool, Error> {
        Ok(!collect_rows(
            self.conn
                .query("SELECT 1 FROM secure_seal_anchors WHERE scope=?", [id])
                .await?,
        )
        .await?
        .is_empty())
    }
    pub(in crate::replica) async fn clear_seal_anchor(&self, id: i64) -> Result<(), Error> {
        self.conn
            .execute("DELETE FROM secure_seal_anchors WHERE scope=?", [id])
            .await?;
        Ok(())
    }
    pub(in crate::replica) async fn anchor_seal_coverage(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<(), Error> {
        if self.has_pruned_prefix(scope).await? {
            return Ok(());
        }
        let Some(frontier) = self.verified_scope_frontier(scope, id).await? else {
            return Ok(());
        };
        self.merge_position_anchor(id, &frontier).await
    }
    pub(in crate::replica) async fn merge_position_anchor(
        &self,
        id: i64,
        frontier: &[AuthorMark],
    ) -> Result<(), Error> {
        let mut merged: BTreeMap<WriterId, u64> = self
            .seal_anchor(id)
            .await?
            .into_iter()
            .map(|mark| (mark.author, mark.sequence))
            .collect();
        for mark in frontier.iter() {
            merged
                .entry(mark.author)
                .and_modify(|sequence| *sequence = (*sequence).max(mark.sequence))
                .or_insert(mark.sequence);
        }
        let frontier: Vec<_> = merged
            .into_iter()
            .map(|(author, sequence)| AuthorMark { author, sequence })
            .collect();
        self.conn
            .execute(
                "INSERT OR REPLACE INTO secure_seal_anchors VALUES(?,?)",
                bindings(vec![
                    SqlValue::Integer(id),
                    SqlValue::Blob(Self::encode_seal_anchor(&frontier)?),
                ]),
            )
            .await?;
        Ok(())
    }
    async fn verified_scope_frontier(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<Option<Arc<[AuthorMark]>>, Error> {
        let bounds = collect_rows(self.conn.query(
            "SELECT f.seal FROM secure_seal_bounds b JOIN secure_finalized f ON f.depth=b.depth WHERE b.scope=? AND f.domain=? ORDER BY b.depth DESC LIMIT 1",
            bindings(vec![SqlValue::Integer(id), SqlValue::Blob(encode(&scope.domain)?)]),
        ).await?).await?;
        let seal = match bounds.first().map(Vec::as_slice) {
            Some([SqlValue::Blob(bytes)]) => Some(checkpoint::row_of(bytes)?),
            None => self.base_seal(id).await?,
            _ => return Err(Error::Corrupt("seal anchor bound".into())),
        };
        let Some(seal) = seal else {
            return Ok(None);
        };
        let seal = self
            .graph_for(scope.domain)?
            .seal_by_id(seal)
            .map_err(credential)?;
        Ok(Some(self.resolved_frontier(seal)?))
    }
    pub(in crate::replica) async fn replay_has_gaps(
        &self,
        scope: ResourceScope,
        id: i64,
        seal: &SignedSeal,
        credential_time: u64,
    ) -> Result<bool, Error> {
        let at = self.path_index(scope.domain, seal.id().map_err(credential)?)?;
        let introductions = self.table_introductions(scope.domain)?;
        if introductions.before_table(scope.table, at) {
            return Ok(false);
        }
        let mut starts = self
            .seal_starts(Some(id), None, introductions.frontier(scope.table, at))
            .await?;
        if !self.has_pruned_prefix(scope).await? {
            for mark in self
                .verified_scope_frontier(scope, id)
                .await?
                .as_deref()
                .into_iter()
                .flatten()
            {
                starts
                    .entry(mark.author)
                    .and_modify(|from| *from = (*from).max(mark.sequence.saturating_add(1)))
                    .or_insert(mark.sequence.saturating_add(1));
            }
        }
        let (held, last) = self
            .held_positions(
                scope.domain,
                &[(scope, Some(id))],
                &self.custody_scopes(credential_time)?,
            )
            .await?;
        Ok(!blocking_gaps(
            self.resolved_frontier(seal)?.as_ref(),
            &starts,
            &[(scope, Some(id))],
            &held,
            &last,
            1,
        )
        .is_empty())
    }
    pub(in crate::replica) async fn base_frontiers(
        &self,
        domain: Scope,
        scopes: &[(ResourceScope, Option<i64>)],
        held_scopes: &BTreeSet<ResourceScope>,
    ) -> Result<BTreeMap<(ResourceScope, WriterId), u64>, Error> {
        let mut frontiers = BTreeMap::new();
        for (scope, id) in scopes {
            let Some(id) = id.filter(|_| held_scopes.contains(scope)) else {
                continue;
            };
            for mark in self.base_frontier(domain, id).await?.iter() {
                frontiers.insert((*scope, mark.author), mark.sequence);
            }
        }
        Ok(frontiers)
    }
    pub(in crate::replica) async fn base_covers(
        &self,
        scope: ResourceScope,
        author: WriterId,
        sequence: u64,
    ) -> Result<bool, Error> {
        let Some(id) = self.find_scope_id(scope).await? else {
            return Ok(false);
        };
        Ok(self
            .base_frontier(scope.domain, id)
            .await?
            .iter()
            .any(|mark| mark.author == author && sequence <= mark.sequence))
    }
    async fn base_frontier(&self, domain: Scope, id: i64) -> Result<Arc<[AuthorMark]>, Error> {
        let Some(base) = self.base_seal(id).await? else {
            return Ok(Arc::default());
        };
        if self.path_index(domain, base)?.is_none() {
            return Ok(Arc::default());
        }
        let seal = self
            .graph_for(domain)?
            .seal_by_id(base)
            .map_err(credential)?;
        self.resolved_frontier(seal)
    }
    pub(in crate::replica) async fn seal_starts(
        &self,
        id: Option<i64>,
        previous: Option<&SignedSeal>,
        introduction: &[AuthorMark],
    ) -> Result<BTreeMap<WriterId, u64>, Error> {
        let mut starts = BTreeMap::<WriterId, u64>::new();
        let previous = previous
            .map(|seal| self.resolved_frontier(seal))
            .transpose()?
            .unwrap_or_default();
        let mut covered = Vec::new();
        if let Some(id) = id {
            covered = self.seal_anchor(id).await?;
            if let Some(signed) = self
                .checkpoint_record(id, true)
                .await?
                .and_then(|record| record.signed)
                && let Some(sealed) = signed.statement.seal
                && let domain = signed.statement.scope.domain
                && self.path_index(domain, sealed)?.is_some()
            {
                covered.extend(
                    self.resolved_frontier(
                        self.graph_for(domain)?
                            .seal_by_id(sealed)
                            .map_err(credential)?,
                    )?
                    .iter()
                    .cloned(),
                );
            }
        }
        for mark in previous
            .iter()
            .copied()
            .chain(introduction.iter().copied())
            .chain(covered)
        {
            starts
                .entry(mark.author)
                .and_modify(|start| *start = (*start).max(mark.sequence.saturating_add(1)))
                .or_insert(mark.sequence.saturating_add(1));
        }
        Ok(starts)
    }
}
