use super::*;
use crate::replica::roles::RangeExport;
mod window;
#[cfg(feature = "qualification")]
pub use window::take_row_window_peak;
use window::{Grant, Window};

pub(super) const MAX_SECURE_PAGE: usize = 32;

#[derive(Serialize, Deserialize)]
pub(super) enum RowMessage {
    MigrationQuery {
        #[serde(with = "rocky_core::byte_arrays::one")]
        publication: Commitment,
    },
    MigrationRecord {
        descriptor: Option<Box<rocky_credentials::SignedMigrationPublication>>,
    },
    Range {
        frontier: ScopeFrontier,
        limits: (usize, usize),
        state: bool,
    },
    RangeFrames {
        frontier: ScopeFrontier,
        frames: Vec<EncryptedFrame>,
        voids: Vec<SignedVoid>,
        next: Option<Box<(PublicKey, u64)>>,
        behind: bool,
        state: Option<Box<crate::StateAdvice>>,
    },
    Flush,
    Credit {
        through: u64,
    },
    Stop,
    Replan,
    Upload {
        scope: ResourceScope,
        quota: usize,
    },
    Queued,
    Granted,
    Held(ScopeFrontier),
    FrontierQuery {
        scope: ResourceScope,
    },
    Frontier {
        frontier: ScopeFrontier,
    },
    Push {
        scope: ResourceScope,
        frames: Vec<EncryptedFrame>,
        voids: Vec<SignedVoid>,
    },
    RevokedHeadsQuery {
        scope: ResourceScope,
        heads: Vec<Hash>,
    },
    RevokedHeads {
        heads: Vec<crate::wire::RevokedHead>,
    },
}

pub(super) struct Offered {
    scope: ResourceScope,
    ends: std::collections::BTreeMap<PublicKey, u64>,
}

impl Offered {
    fn new(lower: &ScopeFrontier) -> Self {
        Self {
            scope: lower.scope,
            ends: lower
                .logs
                .iter()
                .map(|log| (log.author, log.held))
                .collect(),
        }
    }

    fn include(&mut self, page: &RangePage) -> Result<(), Error> {
        let mut positions = Vec::new();
        for frame in &page.frames {
            let header = &frame.operation_ref()?.header;
            if header.seq_num >= page.frontier.held(header.public_key) {
                return Err(denied("row outside export frontier"));
            }
            positions.push((header.public_key, header.seq_num));
        }
        for record in &page.voids {
            for (_, header, _) in record.verify()? {
                if header.seq_num < page.frontier.held(header.public_key) {
                    positions.push((header.public_key, header.seq_num));
                }
            }
        }
        positions.sort_unstable();
        if page
            .next
            .is_some_and(|cursor| positions.binary_search(&cursor).is_err())
        {
            return Err(denied("row cursor outside page"));
        }
        for (author, sequence) in positions {
            let end = self.ends.entry(author).or_default();
            if sequence == *end {
                *end += 1;
            }
        }
        Ok(())
    }

    fn restrict(&self, frontier: &mut ScopeFrontier, receiver: PublicKey) {
        frontier.logs.retain_mut(|log| {
            if log.author == receiver {
                return true;
            }
            let Some(end) = self.ends.get(&log.author) else {
                return false;
            };
            log.held = log.held.min(*end);
            log.applied = log.applied.min(log.held);
            true
        });
    }

    fn covers(&self, frontier: &ScopeFrontier, receiver: PublicKey) -> bool {
        frontier.scope == self.scope
            && frontier.logs.iter().all(|log| {
                log.author == receiver
                    || self
                        .ends
                        .get(&log.author)
                        .is_some_and(|end| log.held <= *end)
            })
    }
}

#[derive(Clone, Debug, Default)]
pub struct CatchUp {
    pub state: Option<crate::StateAdvice>,
    pub frames: usize,
    pub pages: usize,
    pub behind: bool,
    pub bytes: usize,
    pub lag: u64,
    pub exhausted: bool,
    pub incomplete: usize,
    pub peer: Option<ScopeFrontier>,
    pub pushed: Pushed,
}
impl CatchUp {
    pub fn stalled(&self) -> bool {
        !self.exhausted && self.lag > 0 && self.frames == 0
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pushed {
    pub frames: usize,
    pub bytes: usize,
    pub behind: bool,
    pub exhausted: bool,
}
impl Pushed {
    fn count(&mut self, page: &RangePage) {
        self.frames += page.frames.len();
        self.bytes = page.frames.iter().fold(self.bytes, |bytes, frame| {
            bytes.saturating_add(frame.weight())
        });
    }
}
#[derive(Clone, Debug)]
pub struct ScopeSync {
    pub rebootstrap: Option<RebootstrapReport>,
    pub catch_up: CatchUp,
}

impl NativeSession {
    #[cfg(test)]
    fn cut_at(&mut self, boundary: RowCut) -> Result<(), Error> {
        if self.sent_counts.row_cut == Some(boundary) {
            if let SessionIo::Channel(io) = &mut self.stream {
                io.retire();
            }
            return Err(Error::InjectedFailure);
        }
        Ok(())
    }

    pub async fn acquire_migration_publication<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        tip: rocky_core::TipId,
    ) -> Result<bool, Error> {
        if !replica.migration_tip_required(tip).await? {
            return Err(denied("migration publication is not required"));
        }
        let publication = rocky_core::commitment("rocky.sdk.migration.v3", &tip.0);
        self.send(RowMessage::MigrationQuery { publication })
            .await?;
        let RowMessage::MigrationRecord { descriptor } = self.reply::<RowMessage>().await? else {
            return Err(denied("unexpected migration descriptor response"));
        };
        let Some(descriptor) = descriptor else {
            return Ok(false);
        };
        if descriptor.statement.publication != publication || descriptor.statement.tip != tip {
            return Err(denied("unsolicited migration descriptor"));
        }
        replica.admit_migration_publication(*descriptor).await?;
        Ok(true)
    }
    async fn acquire_required_migrations<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(), Error> {
        for tip in replica.missing_migration_publications().await? {
            if !self.acquire_migration_publication(replica, tip).await? {
                return Err(denied("required migration descriptor unavailable"));
            }
        }
        Ok(())
    }
    pub async fn catch_up<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
    ) -> Result<CatchUp, Error> {
        self.catch_up_with_state(replica, scope, quota, false).await
    }

    pub async fn catch_up_with_state<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
        take_state: bool,
    ) -> Result<CatchUp, Error> {
        self.pull(replica, scope, quota, (take_state, None)).await
    }

    pub async fn trade<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
    ) -> Result<CatchUp, Error> {
        self.meet_on_one_tip(replica).await?;
        match self.trade_on_one_tip(replica, scope, quota).await {
            Err(error) => {
                self.meet_again_after(replica, error).await?;
                self.trade_on_one_tip(replica, scope, quota).await
            }
            traded => traded,
        }
    }

    async fn trade_on_one_tip<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
    ) -> Result<CatchUp, Error> {
        self.ensure_holding(replica, &[scope]).await?;
        #[cfg(any(test, feature = "qualification"))]
        if let SessionIo::Channel(io) = &self.stream {
            io.record_trade();
        }
        let lacked = match replica.recorded_frontier(self.peer, scope).await? {
            Some(recorded) => Some(
                replica
                    .range_page(self.peer, &self.credentials, &recorded, None, quota)
                    .await?,
            )
            .filter(|page| page.next.is_none() && !(page.behind || page.is_empty())),
            None => None,
        };
        self.pull(replica, scope, quota, (true, lacked)).await
    }

    async fn pull<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
        (take_state, lacked): (bool, Option<RangePage>),
    ) -> Result<CatchUp, Error> {
        self.ensure_holding(replica, &[scope]).await?;
        self.acquire_required_migrations(replica).await?;
        let window = self.receive_window().await?;
        self.announce().await?;
        let work = self.working();
        let report = self.transfer.start().run(async {
            tokio::select! {
                biased;
                result = self.receive_range(replica, scope, quota, take_state, lacked) => result,
                Err(error) = work => Err(error),
            }
        }).await?;
        drop(window);
        if !report.exhausted && !report.behind && report.state.is_none() {
            self.resolve_revoked_heads(replica, scope).await?;
            if !report.stalled() {
                replica.pulled(scope).await?;
                replica.release_unlisted(scope).await?;
            }
        }
        Ok(report)
    }

    async fn request_range(
        &mut self,
        lower: &ScopeFrontier,
        quota: usize,
        take_state: bool,
        early: bool,
    ) -> Result<(), Error> {
        let reserve = encode(lower)?.len()
            + 1024
            + if early {
                crate::replica::roles::MAX_SCOPE_FRONTIER_BYTES + 1024
            } else {
                0
            };
        self.send(RowMessage::Range {
            frontier: lower.clone(),
            limits: (quota, self.remaining.saturating_sub(reserve)),
            state: take_state,
        })
        .await
    }

    async fn receive_range<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
        take_state: bool,
        lacked: Option<RangePage>,
    ) -> Result<CatchUp, Error> {
        let mut report = CatchUp::default();
        if self.budget_low(quota) && !self.serving {
            report.exhausted = true;
            return Ok(report);
        }
        let mut lower = replica.durable_frontier(scope).await?;
        let mut retried_without_progress = false;
        let mut offered = Offered::new(&lower);
        let early = lacked.is_some();
        if let Some(lacked) = lacked {
            report.pushed.count(&lacked);
            self.send_push(lacked).await?;
            self.pipeline();
        }
        self.request_range(&lower, quota, take_state, early).await?;
        if early {
            self.receive_pushed(replica, scope).await?;
        }
        let mut window = Window::default();
        let mut after = None;
        loop {
            self.chains.start_row_receive();
            let page = match self.range_reply(replica, &mut window, quota).await? {
                window::Reply::Page(page) => *page,
                window::Reply::Exhausted => {
                    report.exhausted = true;
                    break;
                }
                window::Reply::Replan => {
                    replica
                        .authorize_scope_peer(self.peer, &self.credentials, scope)
                        .await?;
                    let current = replica.durable_frontier(scope).await?;
                    let advanced = current
                        .logs
                        .iter()
                        .any(|log| log.held > lower.held(log.author));
                    if !advanced && retried_without_progress {
                        return Err(Error::Conflict);
                    }
                    retried_without_progress = !advanced;
                    lower = current;
                    offered = Offered::new(&lower);
                    report.peer = None;
                    after = None;
                    self.request_range(&lower, quota, take_state, false).await?;
                    continue;
                }
            };
            if page.scope != scope
                || (page.behind && !page.is_empty())
                || (take_state && page.state.is_some() && page.next.is_some())
                || page
                    .next
                    .is_some_and(|next| page.is_empty() || Some(next) <= after)
                || report
                    .peer
                    .as_ref()
                    .is_some_and(|upper| *upper != page.frontier)
            {
                return Err(denied("range page outside request"));
            }
            if self.serving {
                self.require_holding(replica, scope).await?;
            }
            replica
                .authorize_scope_peer(self.peer, &self.credentials, scope)
                .await?;
            let mut previous = after;
            for frame in &page.frames {
                let header = &frame.operation_ref()?.header;
                let position = (header.public_key, header.seq_num);
                if header.seq_num < lower.held(header.public_key)
                    || Some(position) <= previous
                    || page.next.is_some_and(|end| position > end)
                {
                    return Err(denied("row outside range cursor"));
                }
                previous = Some(position);
                report.bytes = report.bytes.saturating_add(frame.weight());
                if frame.scope()? != scope {
                    return Err(denied("native response outside subscription"));
                }
            }
            report.pages += 1;
            #[cfg(test)]
            self.cut_at(RowCut::Page(report.pages))?;
            if page.behind {
                replica.peer_deleted(self.peer, page.frontier).await;
                report.behind = true;
                break;
            }
            offered.include(&page)?;
            if report.peer.is_none() {
                replica
                    .acknowledge_frontier(self.peer, &self.credentials, &page.frontier)
                    .await?;
                report.peer = Some(page.frontier);
            }
            if take_state && let Some(state) = page.state {
                self.complete_frames(page.frames)?;
                report.state = Some(state);
                break;
            }
            report.frames += page.frames.len();
            receive_voids(replica, &page.voids, &[scope]).await?;
            let (frames, incomplete) = self.complete_frames(page.frames)?;
            report.incomplete += incomplete;
            let span = tracing::debug_span!(
                "page_apply",
                scope = rocky_core::scope_label(&scope),
                frames = frames.len(),
                applied = tracing::field::Empty,
                outcome = tracing::field::Empty
            );
            let statuses = tracing::Instrument::instrument(
                replica.receive_migration_all(frames),
                span.clone(),
            )
            .await;
            let mut received = 0u64;
            for status in statuses {
                match status {
                    Ok(ReceiveStatus::Applied) => received += 1,
                    Ok(_) => {}
                    Err(error) => {
                        span.record("outcome", error.category());
                        return Err(error);
                    }
                }
            }
            span.record("applied", received);
            span.record("outcome", "ok");
            #[cfg(test)]
            self.cut_at(RowCut::Commit(report.pages))?;
            after = page.next;
            if after.is_none() {
                break;
            }
            if incomplete == 0 {
                self.transfer.advance();
            }
        }
        let mut frontier = replica.durable_frontier(scope).await?;
        if let Some(upper) = &report.peer {
            report.lag = frontier.lag_behind(upper);
        }
        offered.restrict(&mut frontier, self.local.public_key());
        if self.serving {
            self.send(RowMessage::Frontier { frontier }).await?;
        } else if lower != frontier {
            #[cfg(test)]
            self.cut_at(RowCut::BeforeHeld)?;
            self.tell(RowMessage::Held(frontier)).await?;
        }
        Ok(report)
    }

    async fn export_range<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        lower: ScopeFrontier,
        quota: usize,
        take_state: bool,
        budget: usize,
    ) -> Result<Pushed, Error> {
        if quota == 0 || quota > MAX_PAGE_BYTES {
            return Err(denied("native page quota"));
        }
        let scope = lower.scope;
        replica
            .acknowledge_frontier(self.peer, &self.credentials, &lower)
            .await?;
        if let SessionIo::Channel(io) = &self.stream {
            io.note_peer_report(&lower);
        }
        let mut offered = Offered::new(&lower);
        let mut export = RangeExport::start(replica, lower).await?;
        let mut grant = Grant::new(self, budget);
        let mut pushed = Pushed::default();
        loop {
            if grant.remaining(self) < quota * 2 + 64 * 1024 {
                pushed.exhausted = true;
                break;
            }
            if self.serving {
                self.require_holding(replica, scope).await?;
            }
            let mut page = match export
                .page(replica, self.peer, &self.credentials, quota)
                .await
            {
                Err(Error::Conflict) => {
                    if grant.remaining(self)
                        < 2 * crate::replica::roles::MAX_SCOPE_FRONTIER_BYTES + 4096
                    {
                        pushed.exhausted = true;
                        break;
                    }
                    grant.flush(self).await?;
                    self.send(RowMessage::Replan).await?;
                    let (current, budget) =
                        Self::requested_range(self.reply().await?, scope, quota, take_state)?;
                    replica
                        .authorize_scope_peer(self.peer, &self.credentials, scope)
                        .await?;
                    replica
                        .acknowledge_frontier(self.peer, &self.credentials, &current)
                        .await?;
                    offered = Offered::new(&current);
                    export = RangeExport::start(replica, current).await?;
                    grant = Grant::new(self, budget);
                    continue;
                }
                page => page?,
            };
            if take_state && page.state.is_some() {
                page.next = None;
            }
            let last = page.next.is_none();
            self.chains.start_row_send();
            let chains = self.frame_chains(&mut page.frames)?;
            if !grant.fits(self, &chains, &page)? {
                pushed.exhausted = true;
                break;
            }
            offered.include(&page)?;
            pushed.count(&page);
            pushed.behind = page.behind;
            let weight = page.weight();
            for message in chains {
                grant.send(self, message, None, false).await?;
            }
            grant
                .send(
                    self,
                    RowMessage::RangeFrames {
                        frontier: page.frontier,
                        frames: page.frames,
                        voids: page.voids,
                        next: page.next.map(Box::new),
                        behind: page.behind,
                        state: page.state.map(Box::new),
                    },
                    Some(weight),
                    last,
                )
                .await?;
            if last {
                break;
            }
        }
        if pushed.exhausted {
            self.chains.forget_sent();
            self.send(RowMessage::Stop).await?;
        }
        self.row_receipt = Some((self.received, offered));
        Ok(pushed)
    }

    async fn record_receipt<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        frontier: ScopeFrontier,
    ) -> Result<(), Error> {
        let Some((before, offered)) = self.row_receipt.take() else {
            return Err(denied("unexpected row receipt"));
        };
        if before.checked_add(1) != Some(self.received) || !offered.covers(&frontier, self.peer) {
            return Err(denied("row receipt outside export"));
        }
        replica
            .acknowledge_frontier(self.peer, &self.credentials, &frontier)
            .await?;
        if let SessionIo::Channel(io) = &self.stream {
            io.note_peer_report(&frontier);
            io.record_peer_window_progress();
        }
        Ok(())
    }

    async fn resolve_revoked_heads<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
    ) -> Result<(), Error> {
        let heads = replica.missing_heads(scope).await?;
        if heads.is_empty() {
            return Ok(());
        }
        self.send(RowMessage::RevokedHeadsQuery { scope, heads })
            .await?;
        let RowMessage::RevokedHeads { heads } = self.reply::<RowMessage>().await? else {
            return Err(denied("unexpected revoked heads response"));
        };
        replica.receive_revoked_heads(scope, heads).await
    }
    pub async fn push<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
    ) -> Result<Pushed, Error> {
        self.push_beyond(replica, scope, None, quota).await
    }
    pub async fn push_beyond<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        known: Option<ScopeFrontier>,
        quota: usize,
    ) -> Result<Pushed, Error> {
        let mut possibly_outdated = known.is_some();
        let mut frontier = match known {
            Some(known) if known.scope == scope => known,
            Some(_) => return Err(denied("frontier outside request")),
            None => self.peer_frontier(replica, scope).await?,
        };
        let mut pushed = Pushed::default();
        loop {
            if self.budget_low(quota) {
                pushed.exhausted = true;
                return Ok(pushed);
            }
            let page = replica
                .range_page(self.peer, &self.credentials, &frontier, None, quota)
                .await?;
            if page.behind && std::mem::take(&mut possibly_outdated) {
                frontier = self.peer_frontier(replica, scope).await?;
                continue;
            }
            if page.behind || page.is_empty() {
                pushed.behind = page.behind;
                return Ok(pushed);
            }
            if page.next.is_some() {
                return self.upload(replica, scope, quota).await;
            }
            pushed.count(&page);
            let _page = self.transfer.start();
            self.send_push(page).await?;
            self.receive_pushed(replica, scope).await?;
            return Ok(pushed);
        }
    }

    pub(super) async fn receive_window(
        &mut self,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, Error> {
        let SessionIo::Channel(io) = &mut self.stream else {
            return Ok(None);
        };
        let available = io.row_window();
        if !self.serving {
            return available.await.map(Some);
        }
        tokio::pin!(available);
        if let Ok(permit) = timeout(REQUEST_LIMIT / 2, io.await_upload_window(&mut available)).await
        {
            return permit.map(Some);
        }
        self.send(RowMessage::Queued).await?;
        let SessionIo::Channel(io) = &mut self.stream else {
            return Err(denied("queued upload outside link"));
        };
        io.await_upload_window(available).await.map(Some)
    }

    fn requested_range(
        response: RowMessage,
        scope: ResourceScope,
        quota: usize,
        take_state: bool,
    ) -> Result<(ScopeFrontier, usize), Error> {
        let RowMessage::Range {
            frontier,
            limits: (requested, budget),
            state,
        } = response
        else {
            return Err(denied("unexpected range request"));
        };
        if frontier.scope != scope || requested != quota || state != take_state {
            return Err(denied("range outside request"));
        }
        Ok((frontier, budget))
    }

    async fn upload<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
    ) -> Result<Pushed, Error> {
        self.ensure_holding(replica, &[scope]).await?;
        self.send(RowMessage::Upload { scope, quota }).await?;
        let response = match self.reply::<RowMessage>().await? {
            RowMessage::Queued => {
                let SessionIo::Channel(io) = &self.stream else {
                    return Err(denied("queued upload outside link"));
                };
                let limit = deadline::Limit::Queued {
                    since: rocky_platform::time::Instant::now(),
                    progress: io.peer_window_progress(),
                };
                self.answered_with_limit(limit).await?.try_into()?
            }
            other => other,
        };
        if !matches!(response, RowMessage::Granted) {
            return Err(denied("unexpected range request"));
        }
        let (frontier, budget) = Self::requested_range(self.reply().await?, scope, quota, false)?;
        let work = self.working();
        let limit = self.transfer.start();
        let transfer = async {
            let pushed = self
                .export_range(replica, frontier, quota, false, budget)
                .await?;
            let RowMessage::Frontier { frontier } = self.reply::<RowMessage>().await? else {
                return Err(denied("unexpected upload receipt"));
            };
            self.record_receipt(replica, frontier).await?;
            Ok(pushed)
        };
        limit
            .run(async {
                tokio::select! {
                    biased;
                    result = transfer => result,
                    Err(error) = work => Err(error),
                }
            })
            .await
    }

    async fn send_push(&mut self, mut page: RangePage) -> Result<(), Error> {
        self.carry_chains(&mut page.frames).await?;
        self.send(RowMessage::Push {
            scope: page.scope,
            frames: page.frames,
            voids: page.voids,
        })
        .await
    }
    async fn receive_pushed<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
    ) -> Result<ScopeFrontier, Error> {
        let RowMessage::Frontier { frontier } = self.reply::<RowMessage>().await? else {
            return Err(denied("unexpected push response"));
        };
        if frontier.scope != scope {
            return Err(denied("frontier outside request"));
        }
        replica
            .acknowledge_frontier(self.peer, &self.credentials, &frontier)
            .await?;
        Ok(frontier)
    }
    pub async fn peer_frontier<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
    ) -> Result<ScopeFrontier, Error> {
        self.ensure_holding(replica, &[scope]).await?;
        self.send(RowMessage::FrontierQuery { scope }).await?;
        let RowMessage::Frontier { frontier } = self.reply::<RowMessage>().await? else {
            return Err(denied("unexpected frontier response"));
        };
        if frontier.scope != scope {
            return Err(denied("frontier outside request"));
        }
        replica
            .acknowledge_frontier(self.peer, &self.credentials, &frontier)
            .await?;
        Ok(frontier)
    }
    pub(super) async fn answer_rows<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        message: RowMessage,
    ) -> Result<(), Error> {
        if !matches!(&message, RowMessage::MigrationQuery { .. }) {
            replica
                .inner
                .lock(crate::replica::Class::Background)
                .await
                .same_tip_peer(self.peer)?;
        }
        match message {
            RowMessage::MigrationQuery { publication } => {
                let inner = replica.inner.lock(crate::replica::Class::Background).await;
                self.credentials
                    .verified(
                        inner.config.publisher,
                        &inner.config.revocations,
                        now()?,
                        inner.whole_tables(),
                    )
                    .map_err(credential)?
                    .selectors(self.peer, &inner.config.revocations, now()?)
                    .map_err(credential)?;
                drop(inner);
                let descriptor = replica
                    .migration_publication(publication)
                    .await?
                    .map(Box::new);
                self.send(RowMessage::MigrationRecord { descriptor }).await
            }
            RowMessage::Range {
                frontier,
                limits: (quota, budget),
                state,
            } => self
                .export_range(replica, frontier, quota, state, budget)
                .await
                .map(drop),
            RowMessage::Upload { scope, quota } => {
                if quota == 0 || quota > MAX_PAGE_BYTES {
                    return Err(denied("native page quota"));
                }
                replica
                    .authorize_scope_peer(self.peer, &self.credentials, scope)
                    .await?;
                self.receive_range(replica, scope, quota, false, None)
                    .await
                    .map(drop)
            }
            RowMessage::Held(frontier) => self.record_receipt(replica, frontier).await,
            RowMessage::FrontierQuery { scope } => {
                replica
                    .authorize_scope_peer(self.peer, &self.credentials, scope)
                    .await?;
                let frontier = replica.durable_frontier(scope).await?;
                self.send(RowMessage::Frontier { frontier }).await
            }
            RowMessage::Push {
                scope,
                frames,
                voids,
            } => {
                replica
                    .authorize_scope_peer(self.peer, &self.credentials, scope)
                    .await?;
                if frames.len() + voids.len() > MAX_SECURE_PAGE {
                    return Err(denied("native page quota"));
                }
                for frame in &frames {
                    if frame.scope()? != scope {
                        return Err(denied("pushed frame outside its scope"));
                    }
                }
                receive_voids(replica, &voids, &[scope]).await?;
                let (frames, _missing_shown_by_answering_frontier) =
                    self.complete_frames(frames)?;
                for status in replica.receive_migration_all(frames).await {
                    status?;
                }
                let frontier = replica.durable_frontier(scope).await?;
                self.send(RowMessage::Frontier { frontier }).await
            }
            RowMessage::RevokedHeadsQuery { scope, heads } => {
                let heads = replica
                    .revoked_heads(self.peer, &self.credentials, scope, &heads)
                    .await?;
                self.send(RowMessage::RevokedHeads { heads }).await
            }
            _ => Err(denied("unexpected native request")),
        }
    }
}

pub(super) async fn receive_voids<A: RowApplication>(
    replica: &EncryptedReplica<A>,
    voids: &[SignedVoid],
    scopes: &[ResourceScope],
) -> Result<(), Error> {
    if voids.len() > MAX_SECURE_PAGE {
        return Err(denied("native page quota"));
    }
    for void in voids {
        if !scopes.contains(&void.scope()?) {
            return Err(denied("void record outside the requested scopes"));
        }
    }
    for status in replica.receive_voids(voids).await {
        status?;
    }
    Ok(())
}

#[cfg(test)]
mod format_tests {
    use super::*;
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn only_the_receivers_own_log_can_exceed_the_offer() {
        let own = PrivateKey::new().public_key();
        let other = PrivateKey::new().public_key();
        let scope = crate::tests::Fixture::new().public;
        let mut frontier = ScopeFrontier {
            scope,
            logs: vec![FrontierLog {
                author: other,
                held: 2,
                applied: 2,
            }],
        };
        let offered = Offered::new(&frontier);
        frontier.logs[0].held = 3;
        frontier.logs.push(FrontierLog {
            author: own,
            held: 5,
            applied: 4,
        });
        frontier.logs.sort_by_key(|log| log.author);
        assert!(!offered.covers(&frontier, own));
        offered.restrict(&mut frontier, own);
        assert!(offered.covers(&frontier, own));
        assert!(!offered.covers(&frontier, other));
        assert_eq!(frontier.held(own), 5);
        assert_eq!(frontier.held(other), 2);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn parent_transfer_pages_with_removed_metadata_are_refused() {
        #[derive(Serialize)]
        enum Parent {
            Pull {
                scopes: Vec<ResourceScope>,
                after: Option<Hash>,
                quota: usize,
                cuts: Vec<()>,
            },
            Page {
                frames: Vec<EncryptedFrame>,
                next: Option<Hash>,
                pruned: Vec<ResourceScope>,
                voids: Vec<SignedVoid>,
                cuts: Vec<()>,
            },
        }
        for message in [
            Parent::Pull {
                scopes: vec![],
                after: None,
                quota: 1024,
                cuts: vec![],
            },
            Parent::Page {
                frames: vec![],
                next: None,
                pruned: vec![],
                voids: vec![],
                cuts: vec![],
            },
        ] {
            let bytes = encode(&message).unwrap();
            assert!(decode_bounded::<RowMessage>(&bytes, MAX_SECURE_FRAME).is_err());
        }
    }
}
