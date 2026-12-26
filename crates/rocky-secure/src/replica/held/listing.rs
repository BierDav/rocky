use super::*;

pub(super) const LISTING_PASSES: usize = 4;
const LISTING_ROWS: usize = 1;

struct Source {
    writes: Arc<crate::sqlite::Writes>,
    tables: [String; 3],
    versions: [u64; 3],
    authority: u64,
    tip: TipId,
    manifest: Commitment,
}
impl Source {
    fn check<A: RowApplication>(&self, inner: &Inner<A>) -> Result<(), Error> {
        if self.authority != inner.authority
            || self.tip != inner.workspace.tip
            || self.manifest != inner.manifest
            || self
                .tables
                .iter()
                .zip(self.versions)
                .any(|(table, version)| self.writes.table_count(table) != version)
        {
            return Err(Error::RetryExhausted);
        }
        Ok(())
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub(super) async fn list_held_changes(&self) -> Result<Vec<HeldChange>, Error> {
        let (source, names) = {
            let mut inner = self.inner.lock(Class::Background).await;
            inner = flushed(inner, &self.inner).await?;
            let tables = ["secure_held", "secure_rows", "secure_tip_schemas"].map(|table| {
                inner
                    .conn
                    .names()
                    .physical(table)
                    .unwrap_or(table)
                    .to_owned()
            });
            let writes = inner
                .conn
                .connection()
                .watch_writes(tables.iter().map(|table| (table.clone(), true)))?;
            let source = Source {
                versions: tables.each_ref().map(|table| writes.table_count(table)),
                writes,
                tables,
                authority: inner.authority,
                tip: inner.workspace.tip,
                manifest: inner.manifest,
            };
            (source, inner.item_names().await?)
        };
        let mut after = Vec::new();
        let mut changes = Vec::new();
        loop {
            rocky_platform::task::yield_now().await;
            let records = {
                let inner = self.inner.lock(Class::Background).await;
                source.check(&inner)?;
                let records = collect_rows(
                    inner
                        .conn
                        .query(
                            "SELECT h.id,h.change,r.id IS NOT NULL FROM secure_held h LEFT JOIN secure_held_resolved r ON r.id=h.id WHERE h.id>? ORDER BY h.id LIMIT ?",
                            bindings(vec![
                                SqlValue::Blob(after.clone()),
                                SqlValue::Integer(LISTING_ROWS as i64),
                            ]),
                        )
                        .await?,
                )
                .await?;
                #[cfg(any(test, feature = "qualification"))]
                inner.flusher.measurements.work(
                    crate::replica::lock::WorkUnit::HeldListingRow,
                    records.len() as u64,
                );
                records
            };
            if records.is_empty() {
                return Ok(changes);
            }
            #[cfg(test)]
            {
                let pause = self
                    .inner
                    .lock(Class::Background)
                    .await
                    .held_listing_pause
                    .take();
                if let Some((reached, resume)) = pause {
                    let _ = reached.send(());
                    let _ = resume.await;
                }
            }
            for record in records {
                let [
                    SqlValue::Blob(id),
                    SqlValue::Blob(bytes),
                    SqlValue::Integer(reopened),
                ] = record.as_slice()
                else {
                    return Err(Error::Corrupt("held change".into()));
                };
                after = id.clone();
                let id = id
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Corrupt("held change".into()))?;
                let mut stored: Stored = decode_bounded(bytes, MAX_BUNDLE_BYTES * 2)?;
                let intents = {
                    let inner = self.inner.lock(Class::Background).await;
                    source.check(&inner)?;
                    if *reopened != 0 {
                        inner
                            .restore_dropped_members(id, &mut stored, now()?)
                            .await?;
                        stored.rows.sort_unstable_by_key(StoredRow::write);
                        stored.intents.sort_unstable_by_key(|of| of.intent.scope);
                    }
                    let mut lost = Vec::with_capacity(stored.intents.len());
                    for held in stored.intents {
                        if !inner.replays_held_intent(&held)? {
                            let mut intent = held.intent;
                            if let Some(name) = names.get(&intent.scope.table) {
                                intent.table.clone_from(name);
                            }
                            lost.push(intent);
                        }
                    }
                    lost
                };
                if stored.rows.is_empty() && intents.is_empty() {
                    continue;
                }
                let mut rows = Vec::with_capacity(stored.rows.len());
                for row in stored.rows {
                    rocky_platform::task::yield_now().await;
                    let inner = self.inner.lock(Class::Background).await;
                    source.check(&inner)?;
                    #[cfg(any(test, feature = "qualification"))]
                    inner
                        .flusher
                        .measurements
                        .work(crate::replica::lock::WorkUnit::HeldListingRow, 1);
                    rows.push(inner.held_row(row).await?);
                }
                changes.push(HeldChange {
                    id,
                    time: stored.time,
                    rows,
                    intents,
                });
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn pause_held_listing_for_test(
        &self,
        reached: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
    ) {
        self.inner.lock(Class::Background).await.held_listing_pause = Some((reached, resume));
    }
}

impl<A: RowApplication> Inner<A> {
    fn replays_held_intent(&self, held: &StoredIntent) -> Result<bool, Error> {
        let domain = held.intent.scope.domain;
        let Some(graph) = self.graphs.get(&domain) else {
            return Ok(false);
        };
        let author = rocky_core::WriterId::from_bytes(held.author);
        let continued = match &self.workspace.followed {
            Some((scope, name)) if *scope == domain => graph.bookmark(name).map_err(credential)?,
            _ => None,
        };
        for target in std::iter::once(self.workspace.tip).chain(continued) {
            if self.visible_frame(graph, held.tip, author, held.sequence, target)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
