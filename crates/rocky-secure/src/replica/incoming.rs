use super::*;
use crate::wire::RevokedHead;

const NOTED: usize = 4096;
pub(super) const FIRST_WAITING_AUTHOR: &str = "SELECT sequence,hash,scope,author FROM secure_operations INDEXED BY secure_operations_pending WHERE status='pending' ORDER BY scope,author,sequence LIMIT 1";
pub(super) const NEXT_WAITING_AUTHOR: &str = "SELECT sequence,hash,scope,author FROM secure_operations INDEXED BY secure_operations_pending WHERE status='pending' AND (scope,author,sequence)>(?,?,9223372036854775807) ORDER BY scope,author,sequence LIMIT 1";

#[derive(Default)]
enum PendingPhase {
    #[default]
    Reset,
    Discover,
    Apply,
    NewRound,
    Clean,
    Finish,
    Settled,
    Retry,
}
#[derive(Default)]
pub(super) struct PendingPass {
    commit: u64,
    epoch: u64,
    phase: PendingPhase,
    cursor: Option<(Vec<u8>, Vec<u8>)>,
    clean: Option<Hash>,
    heads: BTreeSet<Head>,
    examined: BTreeSet<Hash>,
    skipped: BTreeSet<Hash>,
    context: i64,
    advanced: bool,
    incremental: bool,
    received: bool,
    retry: BTreeSet<Hash>,
}
impl PendingPass {
    fn tracks(&self) -> bool {
        self.incremental || matches!(self.phase, PendingPhase::Settled)
    }
    fn restart(&mut self) {
        self.phase = PendingPhase::Reset;
        self.incremental = false;
    }
}

#[derive(Default)]
pub(super) struct Blocked {
    dependents: BTreeMap<Hash, BTreeSet<Hash>>,
    dependency: BTreeMap<Hash, Hash>,
    any: BTreeSet<Hash>,
}
impl Blocked {
    fn insert(&mut self, id: Hash, dependency: Option<Hash>) {
        self.remove(id);
        match dependency {
            Some(dependency) => {
                self.dependents.entry(dependency).or_default().insert(id);
                self.dependency.insert(id, dependency);
            }
            None => {
                self.any.insert(id);
            }
        }
    }
    fn remove(&mut self, id: Hash) {
        self.any.remove(&id);
        if let Some(dependency) = self.dependency.remove(&id)
            && let Some(dependents) = self.dependents.get_mut(&dependency)
        {
            dependents.remove(&id);
            if dependents.is_empty() {
                self.dependents.remove(&dependency);
            }
        }
    }
    fn unblocked(&mut self, settled: Hash) -> BTreeSet<Hash> {
        let ids = self.dependents.remove(&settled).unwrap_or_default();
        for id in &ids {
            self.dependency.remove(id);
        }
        ids
    }
}

pub(super) enum Readiness {
    Ready,
    Dependency(Hash),
    Other,
}

impl<A: RowApplication> EncryptedReplica<A> {
    #[cfg(test)]
    pub(crate) async fn pending_step_for_test(&self) -> Result<bool, Error> {
        let mut inner = self.inner.lock(Class::Background).await;
        inner.apply_step(now()?, false).await
    }
    #[cfg(test)]
    pub(crate) async fn pending_attempts(&self) -> u64 {
        self.inner.lock(Class::Background).await.pending_attempts
    }
    pub(crate) async fn settle(&self) -> Result<(), Error> {
        self.settle_pass(false).await
    }
    pub(super) async fn settle_received(&self) -> Result<(), Error> {
        self.settle_pass(true).await
    }
    async fn settle_pass(&self, incremental: bool) -> Result<(), Error> {
        let mut first = true;
        loop {
            rocky_platform::task::yield_now().await;
            let mut inner = self.inner.lock(Class::Background).await;
            #[cfg(any(test, feature = "test-support"))]
            if std::mem::take(&mut inner.fails_to_settle_once) {
                return Err(Error::InjectedFailure);
            }
            #[cfg(feature = "qualification")]
            let work = (
                inner.frames_written.load(Ordering::Relaxed),
                inner.rows_written.load(Ordering::Relaxed),
                inner.applied_frames,
            );
            if first
                && (!incremental
                    || !inner.waits.is_empty()
                    || !inner.pending_pass_current(inner.commit))
                && inner.merge_pending(now()?).await?
            {
                continue;
            }
            first = false;
            let result = inner.apply_step(now()?, incremental).await;
            #[cfg(feature = "qualification")]
            {
                let frames = inner.frames_written.load(Ordering::Relaxed) - work.0;
                let rows = inner.rows_written.load(Ordering::Relaxed) - work.1;
                let requests = inner.applied_frames - work.2;
                inner.row_work(group::APPLICATION_ROWS);
                inner.units("applied_frame", frames);
                inner.units("applied_request", requests);
                inner.units("applied_row", rows);
                if rows > group::APPLICATION_ROWS {
                    inner.units("oversized_request", 1);
                }
            }
            if !result? {
                if inner.rebuild_queued_scopes().await? {
                    continue;
                }
                if let Some(domain) = inner.workspace.typed.as_ref().map(|typed| typed.domain) {
                    inner.recheck_skipped_rules(domain).await?;
                    inner.retry_rederive(domain).await?;
                }
                inner.refresh_asides(false).await?;
                if !incremental {
                    inner.released_direct = false;
                }
                return Ok(());
            }
        }
    }
}

impl<A: RowApplication> Inner<A> {
    pub(crate) fn decode_row_payload(
        &self,
        frame: &EncryptedFrame,
        bytes: &[u8],
    ) -> Result<RowPayload, Error> {
        self.decode_if_schema_available(frame, bytes)?
            .ok_or_else(|| denied("source tip schema is not installed"))
    }
    pub(super) fn decode_if_schema_available(
        &self,
        frame: &EncryptedFrame,
        bytes: &[u8],
    ) -> Result<Option<RowPayload>, Error> {
        let extension = &frame.operation_ref()?.header.extensions;
        let manifest = self.manifest_of_tip(extension.tip)?;
        let Some(definition) = self.definition_at(&manifest) else {
            if frame.migration.is_some() {
                return Ok(None);
            }
            let payload = RowPayload::decode_without_schema(bytes, extension.scope)?;
            if payload.is_some() && !extension.births.is_empty() {
                return Err(denied("frame creation statements differ from its births"));
            }
            return Ok(payload);
        };
        let mut payload = RowPayload::decode_source(bytes, definition, extension.scope)?;
        if !extension.births.is_empty()
            || payload.writes().iter().any(|write| {
                write.change.before.is_none() && payload.carried(&write.change.row).is_none()
            })
        {
            let owned;
            let application: &dyn RowApplication = if manifest == self.manifest {
                self.app.as_ref()
            } else {
                owned = self
                    .app
                    .source_application(definition)
                    .map_err(Error::Incompatible)?;
                if owned.manifest().hash() != manifest {
                    return Err(Error::Incompatible(
                        "source validator has a different manifest".into(),
                    ));
                }
                owned.as_ref()
            };
            payload.derive_births(frame, manifest, application)?;
        }
        Ok(Some(payload))
    }
    pub(super) fn can_hold_without_schema(&self, frame: &EncryptedFrame) -> Result<bool, Error> {
        let Ok(opened) = self.open_payload(frame) else {
            return Ok(false);
        };
        Ok(self
            .decode_if_schema_available(frame, &opened.payload)?
            .is_some())
    }
    pub(super) fn row_payload(&self, frame: &EncryptedFrame) -> Result<RowPayload, Error> {
        self.decode_row_payload(frame, &self.open_payload(frame)?.payload)
    }

    pub(super) async fn apply_step(&mut self, time: u64, incremental: bool) -> Result<bool, Error> {
        let span = tracing::debug_span!(
            "apply",
            frames = tracing::field::Empty,
            rows = tracing::field::Empty,
            waiting = tracing::field::Empty,
            oversized = tracing::field::Empty,
            outcome = tracing::field::Empty
        );
        let (rows_before, frames) = (
            self.rows_written.load(Ordering::Relaxed),
            self.applied_frames,
        );
        let result = tracing::Instrument::instrument(
            async {
                if self.pending_pass.commit != self.commit
                    || self.pending_pass.epoch != self.context_epoch.load(Ordering::Relaxed)
                    || !incremental && self.pending_pass.tracks()
                {
                    self.pending_pass.restart();
                }
                let finishing = matches!(self.pending_pass.phase, PendingPhase::Finish)
                    && self.pending_pass.examined.is_empty()
                    && self.pending_pass.skipped.is_empty();
                let moved = finishing
                    && !rows(&self.conn, "SELECT 1 FROM secure_move_rows LIMIT 1")
                        .await?
                        .is_empty();
                let writable = matches!(self.pending_pass.phase, PendingPhase::Apply)
                    && !self.pending_pass.heads.is_empty()
                    || moved;
                if !writable {
                    return self.apply_pending(time, group::SETTLE_REQUESTS).await;
                }
                let (more, failure) = transaction!(@without_wal_checkpoint self, |inner| {
                    inner.cause(crate::observe::Cause::Sync);
                    let result = match inner.apply_pending(time, group::SETTLE_REQUESTS).await {
                        Ok(more) => Ok((more, None)),
                        Err(error) if retryable(&error) => Err(error),
                        Err(error) => Ok((false, Some(error))),
                    };
                    #[cfg(test)]
                    if inner.applied_frames != frames && !crate::apply_allowed() {
                        return Err(Error::InjectedFailure);
                    }
                    result
                })?;
                self.follow_pass.commit = if failure.is_none() {
                    self.commit
                } else {
                    u64::MAX
                };
                self.follow_pass.epoch = self.context_epoch.load(Ordering::Relaxed);
                self.pending_pass.commit = self.commit;
                self.pending_pass.epoch = self.context_epoch.load(Ordering::Relaxed);
                self.publish_revision().await?;
                match failure {
                    Some(error) => Err(error),
                    None => Ok(more),
                }
            },
            span.clone(),
        )
        .await;
        span.record(
            "rows",
            self.rows_written
                .load(Ordering::Relaxed)
                .saturating_sub(rows_before),
        );
        span.record("frames", self.applied_frames - frames);
        span.record(
            "oversized",
            self.rows_written
                .load(Ordering::Relaxed)
                .saturating_sub(rows_before)
                > group::APPLICATION_ROWS,
        );
        span.record("waiting", self.waits.len() as u64);
        crate::network::trace::outcome(&span, &result);
        result
    }
    pub(super) fn pending_pass_current(&self, commit: u64) -> bool {
        self.pending_pass.commit == commit
            && self.pending_pass.epoch == self.context_epoch.load(Ordering::Relaxed)
    }
    pub(super) fn keep_pending_pass(&mut self) {
        self.pending_pass.commit = self.commit;
        self.pending_pass.epoch = self.context_epoch.load(Ordering::Relaxed);
    }
    pub(super) fn keep_received_pass(&mut self) {
        if self.pending_pass.tracks() {
            self.pending_pass.received = true;
            self.keep_pending_pass();
        }
    }
    pub(super) async fn apply_pending(&mut self, time: u64, limit: usize) -> Result<bool, Error> {
        let mut pass = std::mem::take(&mut self.pending_pass);
        let epoch = self.context_epoch.load(Ordering::Relaxed);
        if pass.commit != self.commit || pass.epoch != epoch {
            pass.restart();
        }
        let result = async {
            for _ in 0..limit {
                if !self.pending_step(&mut pass, time).await? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        .await;
        if result.is_err() {
            pass.restart();
        }
        pass.commit = self.commit;
        pass.epoch = self.context_epoch.load(Ordering::Relaxed);
        self.pending_pass = pass;
        result
    }
    async fn pending_step(&mut self, pass: &mut PendingPass, time: u64) -> Result<bool, Error> {
        match pass.phase {
            PendingPhase::Reset => {
                if pass.heads.pop_first().is_some()
                    || pass.examined.pop_first().is_some()
                    || pass.skipped.pop_first().is_some()
                    || pass.retry.pop_first().is_some()
                {
                    return Ok(true);
                }
                pass.context = self.quarantine_context();
                pass.cursor = None;
                pass.advanced = false;
                pass.received = false;
                pass.phase = PendingPhase::Discover;
                self.take_settled();
            }
            PendingPhase::NewRound => {
                if pass.examined.pop_first().is_some() {
                    return Ok(true);
                }
                pass.cursor = None;
                pass.advanced = false;
                pass.phase = PendingPhase::Discover;
                self.take_settled();
            }
            PendingPhase::Discover => {}
            PendingPhase::Settled => {
                pass.context = self.quarantine_context();
                pass.incremental = true;
                pass.received = true;
                self.retry_round(pass);
                return Ok(true);
            }
            PendingPhase::Retry => {
                let Some(id) = pass.retry.pop_first() else {
                    pass.phase = PendingPhase::Apply;
                    return Ok(true);
                };
                let records = collect_rows(self.conn.query(
                    "SELECT o.sequence,o.hash,o.scope,o.author FROM secure_operations s JOIN secure_operations o ON o.scope=s.scope AND o.author=s.author AND o.sequence>=s.sequence WHERE s.hash=? AND o.status='pending' ORDER BY o.sequence LIMIT 1",
                    [id.as_bytes().to_vec()],
                ).await?).await?;
                let item = records.into_iter().next().map(head).transpose()?;
                if item.as_ref().is_none_or(|item| item.1 != id.as_bytes()) {
                    self.unwait(id);
                    self.hold_ahead(id, None);
                }
                pass.heads.extend(item);
                return Ok(true);
            }
            PendingPhase::Apply => {
                if let Some(item) = pass.heads.pop_first() {
                    return self.pending_head(pass, item, time).await.map(|()| true);
                }
                if pass.incremental {
                    self.retry_round(pass);
                    return Ok(true);
                }
                pass.phase = if pass.advanced {
                    PendingPhase::NewRound
                } else {
                    PendingPhase::Clean
                };
                pass.clean = None;
                return Ok(true);
            }
            PendingPhase::Clean => {
                use std::ops::Bound::{Excluded, Unbounded};
                let next = match pass.clean {
                    Some(after) => self
                        .waits
                        .range((Excluded(after), Unbounded))
                        .next()
                        .map(|(hash, _)| *hash),
                    None => self.waits.keys().next().copied(),
                };
                if let Some(hash) = next {
                    pass.clean = Some(hash);
                    if !pass.examined.contains(&hash)
                        && self.stored_status(hash).await?.as_deref() != Some("pending")
                    {
                        self.unwait(hash);
                        self.hold_ahead(hash, None);
                    }
                    return Ok(true);
                }
                pass.phase = PendingPhase::Finish;
                return Ok(true);
            }
            PendingPhase::Finish => {
                if pass.examined.pop_first().is_some() || pass.skipped.pop_first().is_some() {
                    return Ok(true);
                }
                if Box::pin(self.follow_moves(time)).await? {
                    return Ok(true);
                }
                pass.phase = PendingPhase::Settled;
                pass.incremental = false;
                return Ok(false);
            }
        }
        let records = match &pass.cursor {
            Some((scope, author)) => {
                collect_rows(
                    self.conn
                        .query(NEXT_WAITING_AUTHOR, [scope.clone(), author.clone()])
                        .await?,
                )
                .await?
            }
            None => rows(&self.conn, FIRST_WAITING_AUTHOR).await?,
        };
        if let Some(record) = records.into_iter().next() {
            let item = head(record)?;
            pass.cursor = Some((item.2.clone(), item.3.clone()));
            pass.heads.extend(self.first_not_set_apart(item).await?);
        } else {
            pass.phase = PendingPhase::Apply;
        }
        Ok(true)
    }
    fn retry_round(&mut self, pass: &mut PendingPass) {
        let Some(settled) = self.take_settled() else {
            pass.restart();
            return;
        };
        for hash in settled {
            pass.retry.extend(self.blocked.unblocked(hash));
            pass.retry.insert(hash);
        }
        if std::mem::take(&mut pass.advanced) | std::mem::take(&mut pass.received) {
            pass.retry.extend(self.blocked.any.iter().copied());
        }
        pass.phase = if pass.retry.is_empty() {
            PendingPhase::Finish
        } else {
            PendingPhase::Retry
        };
    }
    fn wait(&mut self, id: Hash, reason: WaitReason, dependency: Option<Hash>) {
        self.waits.insert(id, reason);
        self.blocked.insert(id, dependency);
    }
    fn unwait(&mut self, id: Hash) {
        self.waits.remove(&id);
        self.blocked.remove(id);
    }
    async fn pending_head(
        &mut self,
        pass: &mut PendingPass,
        item: Head,
        time: u64,
    ) -> Result<(), Error> {
        let id = checkpoint::hash_of(&item.1)?;
        let frame = self
            .frame(id)
            .await?
            .ok_or_else(|| denied("missing pending operation"))?;
        pass.examined.insert(id);
        match self.pending_frame(pass, &frame, time, None).await {
            Ok(false) if !self.left_out_by_the_followed_path(&frame.operation_ref()?.header)? => {
                return Ok(());
            }
            Ok(_) => {}
            Err(error)
                if identity::receipts::semantic_refusal(&error)
                    && self.is_set_aside_row_write(&frame)? =>
            {
                self.reject(id).await?;
                self.unwait(id);
            }
            Err(error) => return Err(error),
        }
        if let Some(next) = self.pending_after(&item, item.0).await? {
            pass.heads.extend(self.first_not_set_apart(next).await?);
        }
        Ok(())
    }
    pub(super) async fn apply_received(
        &mut self,
        frame: &EncryptedFrame,
        time: u64,
        tail: Option<&mut replay::ArrivalTail>,
    ) -> Result<(), Error> {
        let id = frame.operation_ref()?.hash;
        if self.stored_status(id).await?.as_deref() != Some("pending") {
            return Ok(());
        }
        let mut pass = PendingPass {
            context: self.quarantine_context(),
            ..PendingPass::default()
        };
        self.pending_frame(&mut pass, frame, time, tail).await?;
        Ok(())
    }
    async fn pending_frame(
        &mut self,
        pass: &mut PendingPass,
        frame: &EncryptedFrame,
        time: u64,
        mut tail: Option<&mut replay::ArrivalTail>,
    ) -> Result<bool, Error> {
        let id = frame.operation_ref()?.hash;
        #[cfg(test)]
        {
            self.pending_attempts += 1;
        }
        let held = self.quarantined_frame(id).await?;
        if pass.skipped.contains(&id) || held.is_some_and(|held| !held.due(time, pass.context)) {
            self.wait(id, WaitReason::Quarantined, None);
            self.hold_ahead(id, None);
            return Ok(false);
        }
        let quarantine_point = self.savepoint("quarantine").await?;
        let outcome = Box::pin(self.apply_frame(frame, time, tail.as_deref_mut())).await;
        if !matches!(outcome, Ok(Outcome::Applied))
            && let Some(tail) = tail
        {
            *tail = replay::ArrivalTail::default();
        }
        let ahead = match &outcome {
            Ok(Outcome::Ahead(stamp)) => Some((frame.operation_ref()?.header.public_key, *stamp)),
            _ => None,
        };
        self.hold_ahead(id, ahead);
        let failure = match &outcome {
            Ok(Outcome::Waiting(WaitReason::Undecryptable)) => Some(quarantine::UNDECRYPTABLE),
            Err(error) if quarantine::quarantines(error) => Some(error.category()),
            _ => None,
        };
        if failure.is_some() || outcome.is_err() {
            self.rollback_to(&quarantine_point).await?;
            self.invalidate_context();
        }
        self.conn.execute("RELEASE quarantine", ()).await?;
        if let Some(reason) = failure {
            self.quarantine(id, reason, time, pass.context).await?;
            pass.skipped.insert(id);
            self.wait(id, WaitReason::Quarantined, None);
            return Ok(false);
        }
        if held.is_some() {
            self.release_quarantine(id).await?;
        }
        match outcome {
            Ok(Outcome::Waiting(reason)) => {
                match self.set_apart(frame, reason)? {
                    true => self.unwait(id),
                    false => self.wait(id, reason, None),
                }
                return Ok(false);
            }
            Ok(Outcome::Blocked(dependency)) => {
                self.wait(id, WaitReason::Dependencies, Some(dependency));
                return Ok(false);
            }
            Ok(Outcome::Ahead(_)) => {
                if self.frame_reach(frame)? == tips::FrameReach::Held {
                    self.held_refresh
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&frame.operation_ref()?.header.extensions.scope);
                }
                self.wait(id, WaitReason::ClockAhead, None);
                return Ok(false);
            }
            Ok(_) => self.unwait(id),
            Err(error) => {
                if !retryable(&error) {
                    self.wait(id, WaitReason::Failed, None);
                }
                return Err(error);
            }
        }
        self.applied_frames += 1;
        pass.advanced = true;
        Ok(true)
    }
    pub(super) fn waits_for_direct_import(&self, scope: ResourceScope) -> bool {
        self.direct.contains(&scope) && self.direct_on_commit.get(&scope) != Some(&false)
    }
    pub(super) fn apply_frame<'a>(
        &'a self,
        frame: &'a EncryptedFrame,
        time: u64,
        tail: Option<&'a mut replay::ArrivalTail>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Outcome, Error>> + Send + 'a>>
    {
        Box::pin(async move {
            let operation = frame.operation_ref()?;
            match self.stored_status(operation.hash).await?.as_deref() {
                Some("applied" | "abandoned" | "held") => return Ok(Outcome::Applied),
                Some("rejected") => return Ok(Outcome::Rejected("rejected earlier".into())),
                _ => {}
            }
            #[cfg(test)]
            if DEFER_FRAME
                .try_with(|hash| *hash == operation.hash)
                .unwrap_or(false)
            {
                return Ok(Outcome::Waiting(WaitReason::Dependencies));
            }
            #[cfg(test)]
            if self.poisoned.contains(&operation.hash) {
                self.touch_dropped(
                    *operation.hash.as_bytes(),
                    rocky_core::replay::DropReason::Admission,
                );
                return Err(Error::Corrupt("poisoned frame".into()));
            }
            let reach = self.frame_reach(frame)?;
            if !self.frame_schema_ready(frame)? {
                return Ok(Outcome::Waiting(WaitReason::Schema));
            }
            let extension = &operation.header.extensions;
            if self.waits_for_direct_import(extension.scope) {
                return Ok(Outcome::Waiting(WaitReason::DirectImport));
            }
            if !self.can_read_key(
                extension.scope,
                &self.local_grants(time).unwrap_or_default(),
            ) {
                return Ok(Outcome::Waiting(WaitReason::ReadGrant));
            }
            let Some(key) = self.opening_key(extension.scope, extension.generation) else {
                return Ok(Outcome::Waiting(WaitReason::OpeningKey));
            };
            if self.revoked_before_it_applied(frame).await? {
                self.reject(operation.hash).await?;
                return Ok(Outcome::Rejected("the frame's author is revoked".into()));
            }
            if let Some(stamp) = self.clock_ahead(&operation.header)?
                && !self.applied_before(operation.hash).await?
            {
                return Ok(Outcome::Ahead(stamp));
            }
            if matches!(reach, tips::FrameReach::Held | tips::FrameReach::Unfollowed) {
                let once_applied = self.applied_before(operation.hash).await?;
                if !once_applied && let Err(error) = self.admitted_frame_authority(frame) {
                    self.reject(operation.hash).await?;
                    return Ok(Outcome::Rejected(error.to_string()));
                }
                return self.hold_closed_one(frame, time, once_applied).await;
            }
            if !self
                .own_chain_ready(&operation.header, &BTreeSet::new())
                .await?
            {
                return Ok(Outcome::Waiting(WaitReason::OwnChain));
            }
            let extension = &operation.header.extensions;
            let Some(Ok(opened)) = self
                .opening_key(extension.scope, extension.generation)
                .map(|key| self.crypto.open(frame, key))
            else {
                return Ok(Outcome::Waiting(WaitReason::Undecryptable));
            };
            if opened.partition.as_ref() != self.partitions.get(&extension.scope) {
                self.reject(operation.hash).await?;
                return Ok(Outcome::Rejected(
                    "sealed partition tuple differs from its keyed scope".into(),
                ));
            }
            let payload = self.decode_row_payload(frame, &opened.payload);
            #[cfg(any(test, feature = "qualification"))]
            if let Ok(payload) = &payload {
                self.flusher.measurements.work(
                    crate::replica::lock::WorkUnit::ReceivedInputRow,
                    payload.writes().len() as u64,
                );
            }
            match self
                .dependency_wait(frame, &BTreeSet::new(), payload.as_ref().ok())
                .await
            {
                Ok(Readiness::Ready) => {}
                Ok(Readiness::Dependency(id)) => return Ok(Outcome::Blocked(id)),
                Ok(Readiness::Other) => return Ok(Outcome::Waiting(WaitReason::Dependencies)),
                Err(error) => {
                    self.reject(operation.hash).await?;
                    {
                        return Ok(Outcome::Rejected(error.to_string()));
                    }
                }
            }
            let grants = match self.applying_authority(frame).await {
                Ok(grants) => grants,
                Err(error) => {
                    self.reject(operation.hash).await?;
                    {
                        return Ok(Outcome::Rejected(error.to_string()));
                    }
                }
            };
            if let Ok(payload) = &payload
                && let Some(membership) = payload.membership()
            {
                return Box::pin(self.apply_bundle(operation, membership, time, tail)).await;
            }
            let pending_point = self.savepoint("pending").await?;
            let materialized = match &payload {
                Ok(payload) if payload.is_record() => Ok((Vec::new(), Default::default())),
                Ok(payload) => {
                    self.materialize(frame, payload.writes(), &grants, Some(payload))
                        .await
                }
                Err(error) => Err(group::shared(error)),
            };
            let result = match materialized {
                Ok((rows, admission)) => {
                    let applied = async {
                        if let Some(record) = payload.as_ref().ok().and_then(RowPayload::outcome) {
                            self.apply_outcome(frame, record, time).await?;
                        }
                        if let Some(record) = payload.as_ref().ok().and_then(RowPayload::verdicts) {
                            self.keep_verdicts(frame, record).await?;
                        }
                        self.record_key(key).await?;
                        self.write_materialized(frame, rows, admission, payload.as_ref().ok())
                            .await?;
                        self.note_settled(operation.hash);
                        Ok(Outcome::Applied)
                    }
                    .await;
                    match applied {
                        Err(Error::Rejected(reason)) if reason == super::replay::KEY_WAITS => {
                            self.rollback_to(&pending_point).await?;
                            self.invalidate_context();
                            Ok(Outcome::Waiting(WaitReason::OpeningKey))
                        }
                        applied => applied,
                    }
                }
                Err(Error::Rejected(reason)) if reason == identity::LEDGER_WAITS => {
                    self.rollback_to(&pending_point).await?;
                    self.invalidate_context();
                    Ok(Outcome::Waiting(WaitReason::Ledger))
                }
                Err(error) if identity::receipts::semantic_refusal(&error) => {
                    self.rollback_to(&pending_point).await?;
                    self.invalidate_context();
                    self.reject(operation.hash)
                        .await
                        .map(|()| Outcome::Rejected(error.to_string()))
                }
                Err(error) => Err(error),
            };
            if result.is_err() {
                self.rollback_to(&pending_point).await?;
                self.invalidate_context();
            }
            self.conn.execute("RELEASE pending", ()).await?;
            result
        })
    }
    fn hold_ahead(&mut self, id: Hash, ahead: Option<(PublicKey, u64)>) {
        let waiting =
            |inner: &Self, author: PublicKey| inner.ahead.values().any(|(by, _)| *by == author);
        let prior = self.ahead.remove(&id);
        if let Some((author, stamp)) = ahead {
            if prior.is_none_or(|(by, _)| by != author) && !waiting(self, author) {
                let seconds = micros()
                    .map(|now| stamp.saturating_sub(now).div_ceil(1_000_000))
                    .unwrap_or_default();
                tracing::warn!(
                    node = crate::network::trace::peer(&author),
                    seconds,
                    "frames of a peer whose clock runs ahead wait for this device's clock"
                );
            }
            self.ahead.insert(id, (author, stamp));
        }
        if let Some((author, _)) = prior
            && !waiting(self, author)
        {
            tracing::info!(
                node = crate::network::trace::peer(&author),
                "no frames of the peer wait for this device's clock any more"
            );
        }
    }
    pub(super) fn clock_ahead(
        &self,
        header: &p2panda_core::Header<Extensions>,
    ) -> Result<Option<u64>, Error> {
        if header.public_key == self.config.node.public_key() {
            return Ok(None);
        }
        let bound = micros()?.saturating_add(MAX_CLOCK_AHEAD.as_micros() as u64);
        Ok((header.timestamp > bound).then_some(header.timestamp))
    }
    pub(super) async fn stored_status(&self, hash: Hash) -> Result<Option<String>, Error> {
        let mut result = self
            .conn
            .query(
                "SELECT status FROM secure_operations WHERE hash=?",
                [hash.as_bytes().to_vec()],
            )
            .await?;
        Ok(match result.next().await? {
            Some(row) => Some(row.get::<String>(0)?),
            None => None,
        })
    }
    pub(super) async fn reject(&self, hash: Hash) -> Result<(), Error> {
        if let Some(frame) = self.frame(hash).await?
            && self.refused_on_arrival(&frame)?
        {
            self.forget_refused(hash, &frame).await?;
            self.note_settled(hash);
            return Ok(());
        }
        self.conn
            .execute(
                "UPDATE secure_operations SET status='rejected' WHERE hash=?",
                [hash.as_bytes().to_vec()],
            )
            .await?;
        self.note_settled(hash);
        Ok(())
    }
    fn refused_on_arrival(&self, frame: &EncryptedFrame) -> Result<bool, Error> {
        Ok(self
            .verify_header_authority(
                &frame.operation_ref()?.header,
                frame.chain()?.credentials(),
                frame.operation_ref()?.header.timestamp / 1_000_000,
            )
            .is_err())
    }
    async fn forget_refused(&self, hash: Hash, frame: &EncryptedFrame) -> Result<(), Error> {
        let chain = frame.chain()?;
        if self.revoked_chain(chain)? {
            self.keep_revoked_head(
                hash,
                frame.operation_ref()?.header.extensions.scope,
                &RevokedHead::new(frame.header_bytes().to_vec(), chain.clone()),
            )
            .await?;
        }
        self.conn
            .execute(
                "UPDATE secure_retained SET records=records-1,bytes=bytes-(SELECT LENGTH(header)+LENGTH(body) FROM secure_operations WHERE hash=?)",
                [hash.as_bytes().to_vec()],
            )
            .await?;
        self.conn
            .execute(
                "DELETE FROM secure_operations WHERE hash=?",
                [hash.as_bytes().to_vec()],
            )
            .await?;
        Ok(())
    }
    pub(super) async fn dependencies_ready(
        &self,
        frame: &EncryptedFrame,
        bundle: &BTreeSet<Hash>,
        opened: Option<&RowPayload>,
    ) -> Result<bool, Error> {
        Ok(matches!(
            self.dependency_wait(frame, bundle, opened).await?,
            Readiness::Ready
        ))
    }
    async fn dependency_wait(
        &self,
        frame: &EncryptedFrame,
        bundle: &BTreeSet<Hash>,
        opened: Option<&RowPayload>,
    ) -> Result<Readiness, Error> {
        let operation = frame.operation_ref()?;

        let decoded;
        let payload = match opened {
            Some(payload) => Some(payload),
            None => {
                decoded = self.row_payload(frame).ok();
                decoded.as_ref()
            }
        };
        let mut retired_creations = BTreeSet::new();
        let mut retirable = BTreeSet::new();
        if self.on_workspace_path(
            operation.header.extensions.scope.domain,
            operation.header.extensions.tip,
        )? && let Some(scope_id) = self
            .find_scope_id(operation.header.extensions.scope)
            .await?
            && let Some(finalized) = self
                .checkpoint_record(scope_id, true)
                .await?
                .and_then(|record| record.signed)
                .filter(|signed| signed.statement.seal.is_some())
            && let Some(payload) = payload
        {
            let fields = self.path_fields(
                operation.header.extensions.scope.domain,
                operation.header.extensions.tip,
            )?;
            let writes: Vec<_> = payload
                .clone()
                .into_writes()
                .iter()
                .filter_map(|write| fields.project(write))
                .collect();
            let creations = if fields
                .tables
                .contains(&operation.header.extensions.scope.table)
            {
                payload.creations()
            } else {
                Default::default()
            };
            for (row, creation) in creations {
                let Some(write) = writes
                    .iter()
                    .find(|write| self.storage_row(&write.change).ok().as_ref() == Some(row))
                else {
                    return Err(denied("creation witness does not name a signed write"));
                };
                let hash = checkpoint::hash_of(creation)?;
                retirable.insert(hash);
                if write.change.before.is_none()
                    || !operation.header.previous.contains(&hash)
                        && operation.header.backlink != Some(hash)
                {
                    return Err(denied(
                        "creation witness is not an authenticated dependency",
                    ));
                }
                if self.row(write.change.scope, *row).await?.is_none()
                    && let Some(identity) = self
                        .app
                        .row_identity(&write.change)
                        .map_err(|error| denied(&error))?
                    && finalized.statement.scope == write.change.scope
                    && let Some(id) = self.find_scope_id(write.change.scope).await?
                    && let Some(checkpoint) = self
                        .checkpoint_record(id, true)
                        .await?
                        .and_then(|record| record.signed)
                    && checkpoint.statement.identities.iter().any(|mark| {
                        mark.author == identity.writer() && mark.sequence >= identity.sequence()
                    })
                {
                    retired_creations.insert(hash);
                }
            }
        }
        let mut covered_heads = None;
        for id in operation
            .header
            .previous
            .iter()
            .chain(operation.header.backlink.iter())
        {
            let Some(dependency) = self.frame(*id).await? else {
                match self.pruned_dependency(&operation.header, *id).await? {
                    Some(clock) if clock >= operation.header.timestamp => {
                        return Err(denied("wrong encrypted dependency scope/clock"));
                    }
                    Some(_) => continue,
                    None if retired_creations.contains(id)
                        && operation.header.backlink != Some(*id) =>
                    {
                        continue;
                    }
                    None if self.revoked_evidence(&operation.header, *id).await? => continue,
                    None => {
                        let voided = self.voided_dependency(&operation.header, *id).await?;
                        if voided == Some(true) {
                            continue;
                        }
                        let covered = match &mut covered_heads {
                            Some(covered) => covered,
                            unread => {
                                unread.insert(self.covered_heads(&operation.header, payload).await?)
                            }
                        };
                        let stands_in = match operation.header.backlink == Some(*id) {
                            true => StandsIn::No,
                            false => covered.stands_in_for(voided.is_some(), *id),
                        };
                        match (stands_in, voided) {
                            (StandsIn::Yes, _) => continue,
                            (StandsIn::ForAnother, _) | (StandsIn::No, Some(_)) => {
                                return Ok(Readiness::Other);
                            }
                            (StandsIn::No, None) if retirable.contains(id) => {
                                return Ok(Readiness::Other);
                            }
                            (StandsIn::No, None) => return Ok(Readiness::Dependency(*id)),
                        }
                    }
                }
            };
            let predecessor = dependency.operation_ref()?;
            if predecessor.header.extensions.scope != operation.header.extensions.scope
                || predecessor.header.timestamp >= operation.header.timestamp
            {
                return Err(denied("wrong encrypted dependency scope/clock"));
            }
            if operation.header.backlink == Some(*id) {
                validate_backlink(&predecessor.header, &operation.header)
                    .map_err(|_| denied("invalid log predecessor"))?;
            }
            if !bundle.contains(id) {
                match self.status(*id).await? {
                    ReceiveStatus::Applied => {}
                    ReceiveStatus::Held => {}
                    ReceiveStatus::Rejected
                        if self.read_head_of_revoked_author(
                            &operation.header,
                            *id,
                            &dependency,
                        )? => {}
                    _ if self.left_out_by_the_followed_path(&predecessor.header)? => {}
                    _ => return Ok(Readiness::Dependency(*id)),
                }
            }
        }
        Ok(Readiness::Ready)
    }
    fn read_head_of_revoked_author(
        &self,
        header: &p2panda_core::Header<Extensions>,
        id: Hash,
        dependency: &EncryptedFrame,
    ) -> Result<bool, Error> {
        Ok(header.backlink != Some(id) && self.revoked_chain(dependency.chain()?)?)
    }
    pub(super) fn left_out_by_the_followed_path(
        &self,
        header: &p2panda_core::Header<Extensions>,
    ) -> Result<bool, Error> {
        let extension = &header.extensions;
        let author = extension
            .author(&header.public_key)
            .ok_or_else(|| denied("node author missing"))?;
        Ok(!self.visible_frame(
            self.graph_for(extension.scope.domain)?,
            extension.tip,
            author,
            extension.author_sequence,
            self.workspace.tip,
        )?)
    }
    async fn covered_heads(
        &self,
        header: &p2panda_core::Header<Extensions>,
        payload: Option<&RowPayload>,
    ) -> Result<CoveredHeads, Error> {
        let mut heads = CoveredHeads::default();
        let Some(intent) = payload.and_then(RowPayload::intent) else {
            return Ok(heads);
        };
        let graph = self.graph_for(header.extensions.scope.domain)?;
        let base = match self.find_scope_id(header.extensions.scope).await? {
            Some(scope) => self
                .checkpoint_record(scope, true)
                .await?
                .and_then(|record| record.signed)
                .map(|signed| signed.statement),
            None => None,
        };
        let sealed_base = match base
            .as_ref()
            .and_then(|base| Some((base, graph.seal_by_id(base.seal?).ok()?)))
        {
            Some((base, seal)) => Some((base, graph.seal_frontier(seal).map_err(credential)?)),
            None => None,
        };
        let mut covered = BTreeSet::new();
        for mark in &intent.base {
            let in_the_base = sealed_base.as_ref().is_some_and(|(base, frontier)| {
                frontier.iter().any(|covered| {
                    covered.author == mark.author && mark.sequence <= covered.sequence
                }) && !base.leaves_out(mark.author, mark.sequence)
            });
            let left_out_by_the_path = !self.visible_frame(
                graph,
                header.extensions.tip,
                mark.author,
                mark.sequence,
                self.workspace.tip,
            )?;
            if in_the_base || left_out_by_the_path {
                covered.insert(*mark);
            }
        }
        let backlink_is_a_head = intent.base.len() > header.previous.len();
        let mut stubbed = 0;
        for id in header
            .previous
            .iter()
            .chain(header.backlink.iter().filter(|_| backlink_is_a_head))
        {
            if let Some(head) = self.known_header(*id).await? {
                if let Some(author) = head.extensions.author(&head.public_key)
                    && covered.remove(&rocky_core::replay::BaseMark {
                        author,
                        sequence: head.extensions.author_sequence,
                    })
                {
                    heads.named.insert(*id);
                }
            } else if self.pruned_dependency(header, *id).await?.is_some() {
                stubbed += 1;
            }
        }
        heads.unnamed = covered.len().saturating_sub(stubbed);
        Ok(heads)
    }
    async fn known_header(
        &self,
        id: Hash,
    ) -> Result<Option<p2panda_core::Header<Extensions>>, Error> {
        if let Some(frame) = self.frame(id).await? {
            return Ok(Some(frame.operation()?.header));
        }
        if let Some(voided) = self.voided_header(id).await? {
            return Ok(Some(voided));
        }
        self.kept_revoked_head(id)
            .await?
            .map(|head| head.verify())
            .transpose()
    }
    async fn pruned_dependency(
        &self,
        header: &p2panda_core::Header<Extensions>,
        id: Hash,
    ) -> Result<Option<u64>, Error> {
        let Some(scope) = self.find_scope_id(header.extensions.scope).await? else {
            return Ok(None);
        };
        if header.backlink == Some(id) {
            let Some(log) = self.log(scope, header.public_key).await? else {
                return Ok(None);
            };
            let predecessor = header.seq_num as i64 - 1;
            if predecessor == log.sequence {
                if log.hash != id {
                    return Err(denied("invalid log predecessor"));
                }
                return Ok(Some(log.clock));
            }
            return Ok((predecessor <= log.pruned_prefix).then_some(0));
        }
        if let Some((stub, clock)) = self.stub(id).await? {
            if stub != scope {
                return Err(denied("wrong encrypted dependency scope/clock"));
            }
            return Ok(Some(clock));
        }
        let mut tip = self
            .conn
            .query(
                "SELECT clock FROM secure_logs WHERE scope=? AND hash=? AND pruned_prefix>=sequence",
                bindings(vec![
                    SqlValue::Integer(scope),
                    SqlValue::Blob(id.as_bytes().to_vec()),
                ]),
            )
            .await?;
        match tip.next().await? {
            Some(row) => Ok(Some(stored_clock(row.get::<i64>(0)?)?)),
            None => Ok(None),
        }
    }
}

impl<A> Inner<A> {
    pub(super) fn note_settled(&self, hash: Hash) {
        let mut settled = self
            .settled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match settled.as_mut() {
            Some(hashes) if hashes.len() < NOTED => {
                hashes.insert(hash);
            }
            _ => *settled = None,
        }
    }
    fn take_settled(&self) -> Option<BTreeSet<Hash>> {
        self.settled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(BTreeSet::new())
    }
}

pub(super) enum Outcome {
    Applied,
    Rejected(String),
    Waiting(WaitReason),
    Blocked(Hash),
    Ahead(u64),
}

enum StandsIn {
    Yes,
    ForAnother,
    No,
}

#[derive(Default)]
struct CoveredHeads {
    named: BTreeSet<Hash>,
    unnamed: usize,
    spent: bool,
}

impl CoveredHeads {
    fn stands_in_for(&mut self, header_known: bool, id: Hash) -> StandsIn {
        if self.named.contains(&id) {
            return StandsIn::Yes;
        }
        if header_known {
            return StandsIn::No;
        }
        if self.unnamed > 0 {
            self.unnamed -= 1;
            self.spent = true;
            return StandsIn::Yes;
        }
        match self.spent {
            true => StandsIn::ForAnother,
            false => StandsIn::No,
        }
    }
}

pub(super) type Head = (i64, Vec<u8>, Vec<u8>, Vec<u8>);
pub(super) fn head(record: Vec<SqlValue>) -> Result<Head, Error> {
    match <[SqlValue; 4]>::try_from(record) {
        Ok(
            [
                SqlValue::Integer(sequence),
                SqlValue::Blob(hash),
                SqlValue::Blob(scope),
                SqlValue::Blob(author),
            ],
        ) => Ok((sequence, hash, scope, author)),
        _ => Err(denied("corrupt pending operation")),
    }
}
