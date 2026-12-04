use super::*;

pub(super) const BASE_ROWS: usize = 64;
const INCREMENTAL_ADDED_ROWS: usize = BASE_ROWS / 2;

#[derive(Clone, PartialEq, Eq)]
enum BaseSource {
    SealRows(Vec<u8>, i64),
    BaseRows,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IncrementalPhase {
    AddedOrUpdated,
    Removed,
}

#[derive(Clone)]
pub(in crate::replica) struct IncrementalBaseTransition {
    seal: Commitment,
    version: i64,
    checkpoint_sequence: u64,
    base_source: BaseSource,
    phase: IncrementalPhase,
    cursor: SqlValue,
    sets: Sets,
}

pub(in crate::replica) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS secure_base_transition(scope INTEGER PRIMARY KEY,seal BLOB NOT NULL,version INTEGER NOT NULL,cursor BLOB,sets BLOB NOT NULL,ready INTEGER NOT NULL CHECK(ready IN(0,1))) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_base_cleanup(scope INTEGER PRIMARY KEY,depth INTEGER NOT NULL) WITHOUT ROWID",
];

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) const BASE_TRANSITION_ROWS: usize = BASE_ROWS;

    pub(crate) async fn pause_base_prepare(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (entered, reached) = tokio::sync::oneshot::channel();
        let (resume, resumed) = tokio::sync::oneshot::channel();
        self.inner.lock(Class::Background).await.base_prepare_pause = Some((entered, resumed));
        (reached, resume)
    }

    pub(crate) async fn after_compaction_published(
        &self,
        hook: impl FnOnce() + Send + Sync + 'static,
    ) {
        self.inner
            .lock(Class::Background)
            .await
            .compaction_published_hook = Some(Box::new(hook));
    }

    pub(crate) async fn before_scope_compacts(
        &self,
        skipped_scopes: usize,
        hook: impl FnOnce() + Send + Sync + 'static,
    ) {
        self.inner
            .lock(Class::Background)
            .await
            .scope_compaction_hook = Some((skipped_scopes, Box::new(hook)));
    }

    pub(crate) async fn after_seal_finalized(&self, hook: impl FnOnce() + Send + Sync + 'static) {
        self.inner.lock(Class::Background).await.seal_finalized_hook = Some(Box::new(hook));
    }

    pub(crate) async fn retake_seal_rows(&self, scope: ResourceScope, seal: Commitment) {
        let mut inner = self.inner.lock(Class::Background).await;
        let id = inner.find_scope_id(scope).await.unwrap().unwrap();
        let depth = inner
            .finalized(scope.domain)
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.seal == seal)
            .unwrap()
            .depth;
        transaction!(inner, |inner| inner
            .take_seal_rows(seal, depth, &[(scope, id)])
            .await)
        .unwrap();
    }

    pub(crate) async fn cleanup_bases_through(&self, scope: ResourceScope, depth: i64) {
        let mut inner = self.inner.lock(Class::Background).await;
        let id = inner.find_scope_id(scope).await.unwrap().unwrap();
        transaction!(inner, |inner| inner.queue_base_cleanup(id, depth).await).unwrap();
        while inner.base_cleanup_step().await.unwrap() {}
    }
}

impl<A: RowApplication> Inner<A> {
    async fn current_base_source(&self, id: i64) -> Result<BaseSource, Error> {
        let rows = collect_rows(
            self.conn
                .query(
                    "SELECT seal,version FROM secure_replayed_base_source WHERE scope=?",
                    [id],
                )
                .await?,
        )
        .await?;
        match rows.first().map(Vec::as_slice) {
            None => Ok(BaseSource::BaseRows),
            Some([SqlValue::Blob(seal), SqlValue::Integer(version)]) => {
                Ok(BaseSource::SealRows(seal.clone(), *version))
            }
            Some(_) => Err(Error::Corrupt("replayed base source".into())),
        }
    }

    async fn query_added_or_updated(
        &self,
        id: i64,
        seal: Commitment,
        version: i64,
        base_source: &BaseSource,
        cursor: &SqlValue,
    ) -> Result<Vec<Vec<SqlValue>>, Error> {
        let (sql, params) = match base_source {
            BaseSource::SealRows(prev_seal, prev_version) => (
                "SELECT t.row,t.image,p.image FROM secure_replayed_seal_rows t LEFT JOIN secure_replayed_seal_rows p ON p.scope=t.scope AND p.seal=?4 AND p.version=?5 AND p.row=t.row WHERE t.scope=?1 AND t.seal=?2 AND t.version=?3 AND t.row>COALESCE(?6,x'') AND (p.row IS NULL OR p.image<>t.image) ORDER BY t.row LIMIT ?7",
                vec![
                    SqlValue::Integer(id),
                    SqlValue::Blob(seal.to_vec()),
                    SqlValue::Integer(version),
                    SqlValue::Blob(prev_seal.clone()),
                    SqlValue::Integer(*prev_version),
                    cursor.clone(),
                    SqlValue::Integer(INCREMENTAL_ADDED_ROWS as i64),
                ],
            ),
            BaseSource::BaseRows => (
                "SELECT t.row,t.image,p.image FROM secure_replayed_seal_rows t LEFT JOIN secure_replayed_base_rows p ON p.scope=t.scope AND p.row=t.row WHERE t.scope=?1 AND t.seal=?2 AND t.version=?3 AND t.row>COALESCE(?4,x'') AND (p.row IS NULL OR p.image<>t.image) ORDER BY t.row LIMIT ?5",
                vec![
                    SqlValue::Integer(id),
                    SqlValue::Blob(seal.to_vec()),
                    SqlValue::Integer(version),
                    cursor.clone(),
                    SqlValue::Integer(INCREMENTAL_ADDED_ROWS as i64),
                ],
            ),
        };
        collect_rows(self.conn.query(sql, bindings(params)).await?).await
    }

    async fn query_removed(
        &self,
        id: i64,
        seal: Commitment,
        version: i64,
        base_source: &BaseSource,
        cursor: &SqlValue,
    ) -> Result<Vec<Vec<SqlValue>>, Error> {
        let (sql, params) = match base_source {
            BaseSource::SealRows(prev_seal, prev_version) => (
                "SELECT p.row,p.image FROM secure_replayed_seal_rows p LEFT JOIN secure_replayed_seal_rows t ON t.scope=p.scope AND t.seal=?4 AND t.version=?5 AND t.row=p.row WHERE p.scope=?1 AND p.seal=?2 AND p.version=?3 AND p.row>COALESCE(?6,x'') AND t.row IS NULL ORDER BY p.row LIMIT ?7",
                vec![
                    SqlValue::Integer(id),
                    SqlValue::Blob(prev_seal.clone()),
                    SqlValue::Integer(*prev_version),
                    SqlValue::Blob(seal.to_vec()),
                    SqlValue::Integer(version),
                    cursor.clone(),
                    SqlValue::Integer(BASE_ROWS as i64),
                ],
            ),
            BaseSource::BaseRows => (
                "SELECT p.row,p.image FROM secure_replayed_base_rows p LEFT JOIN secure_replayed_seal_rows t ON t.scope=p.scope AND t.seal=?2 AND t.version=?3 AND t.row=p.row WHERE p.scope=?1 AND p.row>COALESCE(?4,x'') AND t.row IS NULL ORDER BY p.row LIMIT ?5",
                vec![
                    SqlValue::Integer(id),
                    SqlValue::Blob(seal.to_vec()),
                    SqlValue::Integer(version),
                    cursor.clone(),
                    SqlValue::Integer(BASE_ROWS as i64),
                ],
            ),
        };
        collect_rows(self.conn.query(sql, bindings(params)).await?).await
    }

    async fn full_recompute_seal_sets(
        &self,
        id: i64,
        seal: Commitment,
        version: i64,
    ) -> Result<Sets, Error> {
        let mut sets = Sets::new();
        let mut cursor = SqlValue::Null;
        loop {
            let records = collect_rows(
                self.conn
                    .query(
                        "SELECT row,image FROM secure_replayed_seal_rows WHERE scope=?1 AND seal=?2 AND version=?3 AND row>COALESCE(?4,x'') ORDER BY row LIMIT ?5",
                        bindings(vec![
                            SqlValue::Integer(id),
                            SqlValue::Blob(seal.to_vec()),
                            SqlValue::Integer(version),
                            cursor.clone(),
                            SqlValue::Integer(BASE_ROWS as i64),
                        ]),
                    )
                    .await?,
            )
            .await?;
            if records.is_empty() {
                break;
            }
            let images = records
                .iter()
                .map(|record| match record.as_slice() {
                    [SqlValue::Blob(_), SqlValue::Blob(image)] => Ok(image.as_slice()),
                    _ => Err(Error::Corrupt("base transition row".into())),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let ordinals = self.chunk_field_ordinals(images).await?;
            for record in &records {
                let [SqlValue::Blob(row), SqlValue::Blob(image)] = record.as_slice() else {
                    return Err(Error::Corrupt("base transition row".into()));
                };
                replay::add_row(
                    &mut sets,
                    &checkpoint::row_of(row)?,
                    &ordinals.unpack(image)?,
                );
                cursor = SqlValue::Blob(row.clone());
            }
            if records.len() < BASE_ROWS {
                break;
            }
        }
        Ok(sets)
    }

    async fn prepare_base_incremental_step(
        &mut self,
        id: i64,
        mut state: IncrementalBaseTransition,
    ) -> Result<(bool, Option<IncrementalBaseTransition>), Error> {
        if state.phase == IncrementalPhase::AddedOrUpdated {
            let records = self
                .query_added_or_updated(
                    id,
                    state.seal,
                    state.version,
                    &state.base_source,
                    &state.cursor,
                )
                .await?;
            if !records.is_empty() {
                let mut images = Vec::with_capacity(records.len() * 2);
                for record in &records {
                    match record.as_slice() {
                        [SqlValue::Blob(_), SqlValue::Blob(new_image), SqlValue::Null] => {
                            images.push(new_image.as_slice());
                        }
                        [
                            SqlValue::Blob(_),
                            SqlValue::Blob(new_image),
                            SqlValue::Blob(old_image),
                        ] => {
                            images.push(new_image.as_slice());
                            images.push(old_image.as_slice());
                        }
                        _ => return Err(Error::Corrupt("base transition row".into())),
                    }
                }
                let ordinals = self.chunk_field_ordinals(images).await?;
                let mut hashed = 0u64;
                for record in &records {
                    let (row, new_image, old_image) = match record.as_slice() {
                        [
                            SqlValue::Blob(row),
                            SqlValue::Blob(new_image),
                            SqlValue::Null,
                        ] => (row, new_image, None),
                        [
                            SqlValue::Blob(row),
                            SqlValue::Blob(new_image),
                            SqlValue::Blob(old_image),
                        ] => (row, new_image, Some(old_image)),
                        _ => return Err(Error::Corrupt("base transition row".into())),
                    };
                    let row_id = checkpoint::row_of(row)?;
                    if let Some(old_image) = old_image {
                        replay::remove_row(&mut state.sets, &row_id, &ordinals.unpack(old_image)?);
                        hashed += 1;
                    }
                    replay::add_row(&mut state.sets, &row_id, &ordinals.unpack(new_image)?);
                    hashed += 1;
                    state.cursor = SqlValue::Blob(row.clone());
                }
                #[cfg(any(test, feature = "qualification"))]
                self.flusher
                    .measurements
                    .work(lock::WorkUnit::TransitionHashRow, hashed);
                #[cfg(not(any(test, feature = "qualification")))]
                let _ = hashed;
                if records.len() == INCREMENTAL_ADDED_ROWS {
                    self.fault(checkpoint::Stage::BasePrepare)?;
                    return Ok((true, Some(state)));
                }
                state.phase = IncrementalPhase::Removed;
                state.cursor = SqlValue::Null;
                self.fault(checkpoint::Stage::BasePrepare)?;
                return Ok((true, Some(state)));
            }
            state.phase = IncrementalPhase::Removed;
            state.cursor = SqlValue::Null;
        }
        let records = self
            .query_removed(
                id,
                state.seal,
                state.version,
                &state.base_source,
                &state.cursor,
            )
            .await?;
        let images = records
            .iter()
            .map(|record| match record.as_slice() {
                [SqlValue::Blob(_), SqlValue::Blob(image)] => Ok(image.as_slice()),
                _ => Err(Error::Corrupt("base transition row".into())),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let ordinals = self.chunk_field_ordinals(images).await?;
        for record in &records {
            let [SqlValue::Blob(row), SqlValue::Blob(image)] = record.as_slice() else {
                return Err(Error::Corrupt("base transition row".into()));
            };
            replay::remove_row(
                &mut state.sets,
                &checkpoint::row_of(row)?,
                &ordinals.unpack(image)?,
            );
            state.cursor = SqlValue::Blob(row.clone());
        }
        #[cfg(any(test, feature = "qualification"))]
        self.flusher
            .measurements
            .work(lock::WorkUnit::TransitionHashRow, records.len() as u64);
        if records.len() == BASE_ROWS {
            self.fault(checkpoint::Stage::BasePrepare)?;
            return Ok((true, Some(state)));
        }
        if cfg!(debug_assertions) {
            let full = self
                .full_recompute_seal_sets(id, state.seal, state.version)
                .await?;
            assert!(
                state.sets == full,
                "incremental base digest mismatch: rows {} vs {}",
                state.sets.rows,
                full.rows
            );
        }
        self.conn
            .execute(
                "UPDATE secure_base_transition SET cursor=NULL,sets=?,ready=1 WHERE scope=?",
                bindings(vec![
                    SqlValue::Blob(state.sets.to_bytes()),
                    SqlValue::Integer(id),
                ]),
            )
            .await?;
        self.fault(checkpoint::Stage::BasePrepare)?;
        Ok((false, None))
    }

    pub(super) async fn prepare_base_step(
        &mut self,
        scope: ResourceScope,
        seal: Commitment,
    ) -> Result<bool, Error> {
        if !self.replayed_scope(scope) {
            return Ok(false);
        }
        let Some(id) = self.find_scope_id(scope).await? else {
            return Ok(false);
        };
        let source = collect_rows(
            self.conn
                .query(
                    "SELECT version FROM secure_replayed_seals WHERE scope=? AND seal=?",
                    bindings(vec![SqlValue::Integer(id), SqlValue::Blob(seal.to_vec())]),
                )
                .await?,
        )
        .await?;
        let Some([SqlValue::Integer(version)]) = source.first().map(Vec::as_slice) else {
            return if source.is_empty() {
                Ok(false)
            } else {
                Err(Error::Corrupt("seal snapshot version".into()))
            };
        };
        let version = *version;
        let previous = self.checkpoint_record(id, false).await?.and_then(|record| {
            record
                .signed
                .filter(|signed| signed.statement.seal.is_some())
                .map(|signed| (signed.statement.sequence, record.sets))
        });
        let base_source = self.current_base_source(id).await?;
        let in_memory = self.base_transition_incremental.get(&id).cloned();
        let (more, next_in_memory) = transaction!(self, |inner| {
            inner
                .conn
                .execute(
                    "DELETE FROM secure_base_transition WHERE scope=? AND (seal<>? OR version<>?)",
                    bindings(vec![
                        SqlValue::Integer(id),
                        SqlValue::Blob(seal.to_vec()),
                        SqlValue::Integer(version),
                    ]),
                )
                .await?;
            let existing = collect_rows(
                inner
                    .conn
                    .query(
                        "SELECT cursor,sets,ready FROM secure_base_transition WHERE scope=?",
                        [id],
                    )
                    .await?,
            )
            .await?;
            let existing_row = existing.first().map(Vec::as_slice);
            if let Some([_, _, SqlValue::Integer(1)]) = existing_row {
                return Ok((false, None));
            }
            if existing_row.is_none() {
                inner
                    .conn
                    .execute(
                        "INSERT INTO secure_base_transition VALUES(?,?,?,NULL,?,0)",
                        bindings(vec![
                            SqlValue::Integer(id),
                            SqlValue::Blob(seal.to_vec()),
                            SqlValue::Integer(version),
                            SqlValue::Blob(Sets::new().to_bytes()),
                        ]),
                    )
                    .await?;
                if let Some((checkpoint_sequence, sets)) = previous.clone() {
                    let state = IncrementalBaseTransition {
                        seal,
                        version,
                        checkpoint_sequence,
                        base_source: base_source.clone(),
                        phase: IncrementalPhase::AddedOrUpdated,
                        cursor: SqlValue::Null,
                        sets,
                    };
                    return inner.prepare_base_incremental_step(id, state).await;
                }
            } else if let Some(state) = in_memory.clone()
                && let Some((checkpoint_sequence, _)) = &previous
                && state.seal == seal
                && state.version == version
                && state.checkpoint_sequence == *checkpoint_sequence
                && state.base_source == base_source
            {
                return inner.prepare_base_incremental_step(id, state).await;
            }
            let (mut cursor, mut sets) = match existing_row {
                None => (SqlValue::Null, Sets::new()),
                Some([cursor, SqlValue::Blob(sets), SqlValue::Integer(0)]) => {
                    (cursor.clone(), Sets::from_bytes(sets)?)
                }
                _ => return Err(Error::Corrupt("base transition".into())),
            };
            let records = collect_rows(inner.conn.query(
                "SELECT row,image FROM secure_replayed_seal_rows WHERE scope=?1 AND seal=?2 AND version=?3 AND row>COALESCE(?4,x'') ORDER BY row LIMIT ?5",
                bindings(vec![SqlValue::Integer(id), SqlValue::Blob(seal.to_vec()), SqlValue::Integer(version), cursor.clone(), SqlValue::Integer(BASE_ROWS as i64)]),
            ).await?).await?;
            let images = records
                .iter()
                .map(|record| match record.as_slice() {
                    [SqlValue::Blob(_), SqlValue::Blob(image)] => Ok(image.as_slice()),
                    _ => Err(Error::Corrupt("base transition row".into())),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let ordinals = inner.chunk_field_ordinals(images).await?;
            for record in &records {
                let [SqlValue::Blob(row), SqlValue::Blob(image)] = record.as_slice() else {
                    return Err(Error::Corrupt("base transition row".into()));
                };
                replay::add_row(
                    &mut sets,
                    &checkpoint::row_of(row)?,
                    &ordinals.unpack(image)?,
                );
                cursor = SqlValue::Blob(row.clone());
            }
            #[cfg(any(test, feature = "qualification"))]
            inner
                .flusher
                .measurements
                .work(lock::WorkUnit::TransitionHashRow, records.len() as u64);
            let more = records.len() == BASE_ROWS;
            inner
                .conn
                .execute(
                    "UPDATE secure_base_transition SET cursor=?,sets=?,ready=? WHERE scope=?",
                    bindings(vec![
                        cursor,
                        SqlValue::Blob(sets.to_bytes()),
                        SqlValue::Integer(i64::from(!more)),
                        SqlValue::Integer(id),
                    ]),
                )
                .await?;
            inner.fault(checkpoint::Stage::BasePrepare)?;
            Ok((more, None))
        })?;
        match next_in_memory {
            Some(state) => {
                self.base_transition_incremental.insert(id, state);
            }
            None => {
                self.base_transition_incremental.remove(&id);
            }
        }
        Ok(more)
    }

    pub(super) async fn prepared_base(
        &self,
        id: i64,
        seal: Commitment,
    ) -> Result<Option<Sets>, Error> {
        let record = collect_rows(self.conn.query(
            "SELECT t.sets FROM secure_base_transition t JOIN secure_replayed_seals s ON s.scope=t.scope AND s.seal=t.seal AND s.version=t.version WHERE t.scope=? AND t.seal=? AND t.ready=1",
            bindings(vec![SqlValue::Integer(id), SqlValue::Blob(seal.to_vec())]),
        ).await?).await?;
        match record.first().map(Vec::as_slice) {
            None => Ok(None),
            Some([SqlValue::Blob(sets)]) => Sets::from_bytes(sets).map(Some),
            _ => Err(Error::Corrupt("base transition summary".into())),
        }
    }

    pub(super) async fn publish_prepared_base(
        &self,
        id: i64,
        target: &Finalized,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO secure_replayed_base_source SELECT scope,seal,version FROM secure_base_transition WHERE scope=?1 ON CONFLICT(scope) DO UPDATE SET seal=excluded.seal,version=excluded.version",
            [id],
        ).await?;
        self.conn
            .execute("DELETE FROM secure_base_transition WHERE scope=?", [id])
            .await?;
        self.queue_base_cleanup(id, target.depth).await?;
        #[cfg(any(test, feature = "qualification"))]
        self.flusher
            .measurements
            .work(lock::WorkUnit::TransitionPublication, 1);
        Ok(())
    }

    pub(super) async fn queue_base_cleanup(&self, id: i64, depth: i64) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO secure_base_cleanup VALUES(?,?) ON CONFLICT(scope) DO UPDATE SET depth=MAX(depth,excluded.depth)",
            [id, depth],
        ).await?;
        Ok(())
    }

    pub(in crate::replica) async fn base_cleanup_step(&mut self) -> Result<bool, Error> {
        let queue = rows(
            &self.conn,
            "SELECT scope,depth FROM secure_base_cleanup ORDER BY scope LIMIT 1",
        )
        .await?;
        let Some([SqlValue::Integer(id), SqlValue::Integer(depth)]) =
            queue.first().map(Vec::as_slice)
        else {
            return if queue.is_empty() {
                Ok(false)
            } else {
                Err(Error::Corrupt("base cleanup".into()))
            };
        };
        let (id, depth) = (*id, *depth);
        let more = transaction!(self, |inner| {
            let mut remaining = BASE_ROWS;
            let deleted = inner.conn.execute(
                "DELETE FROM secure_replayed_base_rows WHERE scope=?1 AND row IN(SELECT row FROM secure_replayed_base_rows WHERE scope=?1 AND EXISTS(SELECT 1 FROM secure_replayed_base_source WHERE scope=?1) LIMIT ?2)",
                [id, remaining as i64],
            ).await? as usize;
            remaining -= deleted;
            if remaining > 0 {
                let retired = collect_rows(inner.conn.query(
                    "SELECT r.seal,r.version FROM secure_replayed_snapshots r WHERE r.scope=?1 AND NOT EXISTS(SELECT 1 FROM secure_replayed_seals s JOIN secure_finalized f ON f.seal=s.seal WHERE s.scope=r.scope AND s.seal=r.seal AND s.version=r.version AND (f.depth>?2 OR f.compacted=0)) AND NOT EXISTS(SELECT 1 FROM secure_replayed_base_source s WHERE s.scope=r.scope AND s.seal=r.seal AND s.version=r.version) AND NOT EXISTS(SELECT 1 FROM secure_base_transition t WHERE t.scope=r.scope AND t.seal=r.seal AND t.version=r.version) ORDER BY r.seal,r.version LIMIT 1",
                    [id, depth],
                ).await?).await?;
                if let Some([SqlValue::Blob(seal), SqlValue::Integer(version)]) =
                    retired.first().map(Vec::as_slice)
                {
                    let params = || {
                        bindings(vec![
                            SqlValue::Integer(id),
                            SqlValue::Blob(seal.clone()),
                            SqlValue::Integer(*version),
                        ])
                    };
                    const RETIRE_SNAPSHOT_HEADER: &str =
                        "DELETE FROM secure_replayed_seals WHERE scope=? AND seal=? AND version=?";
                    let headers =
                        inner.conn.execute(RETIRE_SNAPSHOT_HEADER, params()).await? as usize;
                    remaining -= headers;
                    let deleted = inner.conn.execute(
                        "DELETE FROM secure_replayed_seal_rows WHERE scope=?1 AND seal=?2 AND version=?3 AND row IN(SELECT row FROM secure_replayed_seal_rows WHERE scope=?1 AND seal=?2 AND version=?3 ORDER BY row LIMIT ?4)",
                        bindings(vec![SqlValue::Integer(id), SqlValue::Blob(seal.clone()), SqlValue::Integer(*version), SqlValue::Integer(remaining as i64)]),
                    ).await? as usize;
                    let snapshot = if deleted < remaining {
                        inner.conn.execute(
                            "DELETE FROM secure_replayed_snapshots WHERE scope=? AND seal=? AND version=?", params(),
                        ).await?;
                        1
                    } else {
                        0
                    };
                    inner.fault(checkpoint::Stage::BaseCleanup)?;
                    #[cfg(any(test, feature = "qualification"))]
                    inner.flusher.measurements.work(
                        lock::WorkUnit::TransitionCleanupRow,
                        (BASE_ROWS - remaining + deleted + snapshot) as u64,
                    );
                    #[cfg(not(any(test, feature = "qualification")))]
                    let _ = snapshot;
                    return Ok(true);
                }
            }
            #[cfg(any(test, feature = "qualification"))]
            inner.flusher.measurements.work(
                lock::WorkUnit::TransitionCleanupRow,
                (BASE_ROWS - remaining) as u64,
            );
            if remaining > 0 {
                inner
                    .conn
                    .execute("DELETE FROM secure_base_cleanup WHERE scope=?", [id])
                    .await?;
            }
            inner.fault(checkpoint::Stage::BaseCleanup)?;
            Ok(true)
        })?;
        #[cfg(any(test, feature = "qualification"))]
        self.crash_at(|point| point == CrashPoint::BaseCleaned)?;
        Ok(more)
    }
}
