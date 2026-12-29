use super::*;

pub(crate) const EARLIEST_PENDING_PER_AUTHOR: &str = "SELECT o.hash,o.header,q.hash IS NOT NULL,o.sequence,o.author FROM (SELECT author,min(sequence) AS sequence FROM secure_operations INDEXED BY secure_operations_pending WHERE scope=?1 AND status='pending' GROUP BY author) h CROSS JOIN secure_operations o INDEXED BY secure_operations_scope ON o.author=h.author AND o.scope=?1 AND o.sequence=h.sequence LEFT JOIN secure_quarantine q ON q.hash=o.hash";

const NEXT_PENDING_OF_AUTHOR: &str = "SELECT o.hash,o.header,q.hash IS NOT NULL,o.sequence,o.author FROM secure_operations o INDEXED BY secure_operations_pending LEFT JOIN secure_quarantine q ON q.hash=o.hash WHERE o.scope=? AND o.author=? AND o.sequence>? AND o.status='pending' ORDER BY o.sequence LIMIT 1";

pub(super) struct PendingHead {
    hash: Hash,
    header: p2panda_core::Header<Extensions>,
    quarantined: bool,
}
impl PendingHead {
    fn stored(record: &[SqlValue]) -> Result<Self, Error> {
        let [
            SqlValue::Blob(hash),
            SqlValue::Blob(header),
            SqlValue::Integer(quarantined),
            ..,
        ] = record
        else {
            return Err(Error::Corrupt("pending operation".into()));
        };
        Ok(Self {
            hash: checkpoint::hash_of(hash)?,
            header: decode(header)?,
            quarantined: *quarantined != 0,
        })
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn snapshot(&self, scope: ResourceScope) -> Result<SecureSnapshot, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let page = inner
            .page(scope, None, MAX_SNAPSHOT_ROWS, MAX_SNAPSHOT_BYTES)
            .await?;
        if page.next.is_some() {
            return Err(Error::Quota {
                resource: "encrypted snapshot",
                limit: MAX_SNAPSHOT_ROWS,
            });
        }
        Ok(SecureSnapshot {
            revision: page.revision,
            rows: page.rows,
            complete: page.complete,
        })
    }
    pub async fn snapshot_page(
        &self,
        scope: ResourceScope,
        after: Option<Commitment>,
        max_rows: usize,
    ) -> Result<SecurePage, Error> {
        if max_rows == 0 || max_rows > MAX_SNAPSHOT_ROWS {
            return Err(Error::Quota {
                resource: "encrypted snapshot",
                limit: MAX_SNAPSHOT_ROWS,
            });
        }
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .page(scope, after, max_rows, MAX_SNAPSHOT_BYTES)
            .await
    }
    pub async fn companion(
        &self,
        scope: ResourceScope,
        row: Commitment,
    ) -> Result<Companion, Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .companion(scope, row)
            .await
    }
    pub async fn transfer_page(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        scopes: &[ResourceScope],
        after: Option<Hash>,
        byte_quota: usize,
    ) -> Result<CiphertextPage, Error> {
        self.flush().await?;
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner = flushed(inner, &self.inner).await?;
        let grants = inner.verify_chain(credentials, peer, now()?)?;
        inner.same_tip_peer(peer)?;
        if scopes.is_empty()
            || scopes.len() > 64
            || byte_quota == 0
            || byte_quota > MAX_SECURE_FRAME
        {
            return Err(denied("sync quota"));
        }
        for scope in scopes {
            if !grants.iter().any(|grant| {
                grant.scope == *scope
                    && grant.rows == RowSelection::All
                    && (grant.rights.contains(&Right::Custody)
                        || grant.rights.contains(&Right::Read))
            }) {
                return Err(denied("ciphertext custody denied"));
            }
        }
        let mut pruned = Vec::new();
        for scope in scopes {
            if inner.has_pruned_prefix(*scope).await? {
                pruned.push(*scope);
            }
        }
        let placeholders = vec!["?"; scopes.len()].join(",");
        let mut values = scopes
            .iter()
            .map(|scope| encode(scope).map(SqlValue::Blob))
            .collect::<Result<Vec<_>, _>>()?;
        values.push(SqlValue::Blob(
            after
                .map(|hash| hash.as_bytes().to_vec())
                .unwrap_or_default(),
        ));
        let records = collect_rows(inner.conn.query(
            format!("SELECT hash,header,body FROM secure_operations WHERE scope IN ({placeholders}) AND hash>? ORDER BY hash LIMIT 33"),
            bindings(values),
        ).await?).await?;
        let limited = records.len() == 33;
        let staged = inner.unsent().await?;
        let mut frames = Vec::new();
        let mut used = 0;
        let mut last = None;
        for record in records {
            let [
                SqlValue::Blob(id),
                SqlValue::Blob(header),
                SqlValue::Blob(body),
            ] = record.as_slice()
            else {
                return Err(denied("corrupt operation"));
            };
            let id = Hash::try_from(id.as_slice()).map_err(|_| denied("invalid operation hash"))?;
            let frame = inner.stored_frame(header.clone(), body.clone()).await?;
            if !scopes.contains(&frame.scope()?) {
                continue;
            }
            if staged.contains(&id) {
                last = Some(id);
                continue;
            }
            if !inner.visible_in_workspace(&frame.operation()?)? {
                last = Some(id);
                continue;
            }
            let weight = frame.weight();
            if frames.len() == 32 || used + weight > byte_quota {
                if frames.is_empty() {
                    return Err(denied("byte quota smaller than one frame"));
                }
                let page = inner.offered_page(frames, last, pruned).await?;
                drop(flush_guard(inner, &self.inner).await?);
                return Ok(page);
            }
            used += weight;
            last = Some(id);
            frames.push(frame);
        }
        let next = if limited { last } else { None };
        let page = inner.offered_page(frames, next, pruned).await?;
        drop(flush_guard(inner, &self.inner).await?);
        Ok(page)
    }
    pub async fn acknowledge(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        id: Hash,
        applied: bool,
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let grants = inner.verify_chain(credentials, peer, now()?)?;
        let Some(frame) = inner.frame(id).await? else {
            return Ok(());
        };
        let scope = frame.scope()?;
        let right = if applied { Right::Read } else { Right::Custody };
        if !grants.iter().any(|grant| {
            grant.scope == scope
                && grant.rows == RowSelection::All
                && (grant.rights.contains(&right)
                    || (!applied && grant.rights.contains(&Right::Read)))
        }) {
            return Err(denied("acknowledgment right denied"));
        }
        transaction!(@keeping_frontier_cache inner, |inner| {
            inner.conn.execute("INSERT INTO secure_ack VALUES(?,?,?) ON CONFLICT(peer,hash) DO UPDATE SET applied=MAX(applied,excluded.applied)", bindings(vec![SqlValue::Blob(rocky_credentials::PeerId::of(peer).as_bytes().to_vec()), SqlValue::Blob(id.as_bytes().to_vec()), SqlValue::Integer(i64::from(applied))])).await?;
            Ok(())
        })?;
        flush_guard(inner, &self.inner).await.map(|_| ())
    }
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn companion(
        &self,
        scope: ResourceScope,
        row: Commitment,
    ) -> Result<Companion, Error> {
        self.require_scope_readable(scope).await?;
        let record = if self.readable(scope)? {
            self.key_row(scope, row).await?
        } else {
            None
        };
        match record {
            Some(record) if !record.deleted => Ok(Companion::Present(record.fields)),
            Some(_)
                if !self.pending_now(scope).await? && !self.import_incomplete(scope).await? =>
            {
                Ok(Companion::Deleted)
            }
            _ => Ok(Companion::Unavailable),
        }
    }
    pub(super) fn readable(&self, scope: ResourceScope) -> Result<bool, Error> {
        if !self.can_read_key(scope, &self.local_grants(now()?)?) {
            return Err(denied("whole-row read denied"));
        }
        Ok(self.config.keys.iter().any(|key| key.scope == scope))
    }
    pub(super) async fn has_pending(&self, scope: ResourceScope) -> Result<bool, Error> {
        let mut pending = self
            .conn
            .query(
                "SELECT 1 FROM secure_operations WHERE scope=? AND status='pending' LIMIT 1",
                [encode(&scope)?],
            )
            .await?;
        Ok(pending.next().await?.is_some())
    }
    pub(super) async fn pending_now(&self, scope: ResourceScope) -> Result<bool, Error> {
        Ok(!self.due_pending_heads(scope).await?.is_empty())
    }
    pub(super) async fn has_unexamined_frames(&self, scope: ResourceScope) -> Result<bool, Error> {
        Ok(self
            .due_pending_heads(scope)
            .await?
            .iter()
            .any(|(head, quarantined)| !quarantined && !self.waits.contains_key(head)))
    }
    pub(super) async fn pending_leaves_incomplete(
        &self,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        let heads = self.due_pending_heads(scope).await?;
        let mut pending = false;
        for (head, quarantined) in heads {
            if quarantined {
                continue;
            }
            pending = true;
            if !awaits_delivery(
                self.waits
                    .get(&head)
                    .copied()
                    .unwrap_or(WaitReason::Unexamined),
            ) {
                return Ok(true);
            }
        }
        if !pending {
            return Ok(false);
        }
        match self.find_scope_id(scope).await? {
            Some(id) => Ok(!self.holds_anything(scope, id).await?),
            None => Ok(true),
        }
    }
    async fn due_pending_heads(&self, scope: ResourceScope) -> Result<Vec<(Hash, bool)>, Error> {
        let mut due = Vec::new();
        for head in self.pending_heads_on_the_path(scope).await? {
            if self.clock_ahead(&head.header)?.is_none() {
                due.push((head.hash, head.quarantined));
            }
        }
        Ok(due)
    }
    pub(super) async fn pending_heads_on_the_path(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<PendingHead>, Error> {
        let blob = encode(&scope)?;
        let mut heads = Vec::new();
        for record in collect_rows(
            self.conn
                .query(EARLIEST_PENDING_PER_AUTHOR, [blob.clone()])
                .await?,
        )
        .await?
        {
            let mut next = Some(record);
            while let Some(record) = next.take() {
                let [
                    SqlValue::Blob(hash),
                    _,
                    _,
                    SqlValue::Integer(sequence),
                    SqlValue::Blob(signer),
                ] = record.as_slice()
                else {
                    return Err(Error::Corrupt("pending operation".into()));
                };
                let item = (*sequence, hash.clone(), blob.clone(), signer.clone());
                let Some(left_out) = self.left_out_through(&item).await? else {
                    #[cfg(test)]
                    self.pending_headers_read.fetch_add(1, Ordering::Relaxed);
                    heads.push(PendingHead::stored(&record)?);
                    break;
                };
                next = collect_rows(
                    self.conn
                        .query(
                            NEXT_PENDING_OF_AUTHOR,
                            bindings(vec![
                                SqlValue::Blob(blob.clone()),
                                SqlValue::Blob(item.3),
                                SqlValue::Integer(left_out),
                            ]),
                        )
                        .await?,
                )
                .await?
                .pop();
            }
        }
        Ok(heads)
    }
    pub(super) async fn page(
        &self,
        scope: ResourceScope,
        after: Option<Commitment>,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<SecurePage, Error> {
        self.require_scope_readable(scope).await?;
        let has_key = self.readable(scope)?;
        let mut page = SecurePage {
            revision: self.revision,
            rows: BTreeMap::new(),
            complete: has_key
                && self.holds(scope).await?
                && !self.pending_now(scope).await?
                && !self.rebuild_queued(scope).await?
                && !self.import_incomplete(scope).await?,
            next: None,
        };
        if !has_key {
            return Ok(page);
        }
        let resource = scope;
        let scope = encode(&scope)?;
        let mut last = after;
        let mut used = 0usize;
        loop {
            let chunk = collect_rows(
                self.conn
                    .query(
                        "SELECT row,fields FROM secure_row_records WHERE scope=? AND row>? ORDER BY row LIMIT ?",
                        bindings(vec![
                            SqlValue::Blob(scope.clone()),
                            SqlValue::Blob(last.map(|row| row.to_vec()).unwrap_or_default()),
                            SqlValue::Integer(PAGE_CHUNK as i64),
                        ]),
                    )
                    .await?,
            )
            .await?;
            let exhausted = chunk.len() < PAGE_CHUNK;
            for row in chunk {
                let [SqlValue::Blob(id), SqlValue::Blob(bytes)] = row.as_slice() else {
                    return Err(denied("corrupt row"));
                };
                let id: Commitment = id
                    .as_slice()
                    .try_into()
                    .map_err(|_| denied("corrupt row identity"))?;
                let record = self.decode_record(bytes).await?;
                if !record.deleted
                    && (record.identity.is_none()
                        || self
                            .winner(
                                resource,
                                record.key.ok_or_else(|| denied("missing row key"))?,
                            )
                            .await?
                            .is_some_and(|winner| winner.identity == record.identity))
                {
                    let full =
                        page.rows.len() == max_rows || used.saturating_add(bytes.len()) > max_bytes;
                    if full && !page.rows.is_empty() {
                        page.next = last;
                        return Ok(page);
                    }
                    used += bytes.len();
                    page.rows.insert(record.key.unwrap_or(id), record.fields);
                }
                last = Some(id);
            }
            if exhausted {
                return Ok(page);
            }
        }
    }
}

impl<A: RowApplication> Inner<A> {
    async fn offered_page(
        &mut self,
        frames: Vec<EncryptedFrame>,
        next: Option<Hash>,
        pruned: Vec<ResourceScope>,
    ) -> Result<CiphertextPage, Error> {
        let hashes = frames
            .iter()
            .map(EncryptedFrame::id)
            .collect::<Result<Vec<_>, _>>()?;
        self.record_offered_before_sending(&hashes).await?;
        Ok(CiphertextPage {
            voids: self.voids_before(&frames).await?,
            frames,
            next,
            pruned,
        })
    }
}

fn awaits_delivery(reason: WaitReason) -> bool {
    matches!(reason, WaitReason::Unexamined | WaitReason::Dependencies)
}
