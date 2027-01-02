use super::*;
use crate::{PeerReconciliation, SkipReason};
use std::{collections::BTreeSet, ops::ControlFlow};

const PEER_BATCH: usize = 4;
const COVERED_PEER_DIAL: Duration = Duration::from_secs(15);
const DIAL_WHILE_OPENING: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PassKind {
    Requested,
    Internal,
    Opening,
    Background,
    Retry,
}
impl PassKind {
    pub(super) fn automatic(self) -> bool {
        matches!(self, Self::Background | Self::Retry)
    }
    pub(super) fn retry_only(self) -> bool {
        self == Self::Retry
    }
    pub(super) fn after_the_tip_moved(self) -> Self {
        match self {
            Self::Requested => Self::Internal,
            repeated => repeated,
        }
    }
    pub(super) fn dial_limit(self) -> Option<Duration> {
        (self == Self::Opening).then_some(DIAL_WHILE_OPENING)
    }
    fn asks_a_covered_peer(self) -> bool {
        self == Self::Requested
    }
}

pub(super) struct PassOutcome {
    pub(super) status: SyncStatus,
    pub(super) retry: bool,
}
impl PassOutcome {
    fn new(status: SyncStatus, retry: bool) -> Self {
        Self { status, retry }
    }
    pub(super) fn idle() -> Self {
        Self::new(SyncStatus::new(SyncState::Idle), false)
    }
    pub(super) fn into_status(self) -> SyncStatus {
        SyncStatus {
            retry: self.retry,
            ..self.status
        }
    }
}

struct Pass<'a> {
    kind: PassKind,
    transport: &'a dyn Transport,
    settings: &'a Settings,
    needed: Vec<ResourceScope>,
    report: &'a std::sync::Mutex<Vec<PeerReconciliation>>,
    first_attempt_id: u64,
}

#[derive(Clone, Copy)]
struct RetryStamp {
    generation: u64,
    work_generation: u64,
}

struct Target {
    peer: PublicKey,
    contact: Contact,
    stamp: RetryStamp,
    covered: bool,
}

struct Attempted {
    target: Target,
    result: Result<Exchanged, Failure>,
}
impl Attempted {
    fn leaves_the_pass_complete(&self, state: Option<&PeerRetry>) -> bool {
        self.target.covered
            && self.result.is_err()
            && !state.is_some_and(PeerRetry::holds_known_difference)
    }
}

#[derive(Default)]
struct PassProgress {
    covered: BTreeSet<ResourceScope>,
    attempts: Vec<Attempted>,
}
impl PassProgress {
    fn covers(&self, needed: &[ResourceScope]) -> bool {
        !needed.is_empty() && needed.iter().all(|scope| self.covered.contains(scope))
    }
    fn met(&self) -> Vec<PublicKey> {
        self.attempts
            .iter()
            .filter(|attempted| attempted.result.is_ok())
            .map(|attempted| attempted.target.peer)
            .collect()
    }
    fn record(&mut self, attempted: Attempted) {
        if let Ok(exchanged) = &attempted.result {
            let transfer = &exchanged.transfer;
            self.covered.extend(&transfer.held);
            self.covered.retain(|scope| {
                !transfer.open_imports.contains(scope) && !transfer.unfinished.contains(scope)
            });
        }
        self.attempts.push(attempted);
    }
    fn renewal_peer(&self, settings: &Settings) -> Option<PublicKey> {
        self.renewal_peer_among(&settings.issuers)
    }
    fn renewal_peer_among(&self, issuers: &[PublicKey]) -> Option<PublicKey> {
        self.attempts
            .iter()
            .filter(|attempted| {
                !attempted.target.covered
                    && fails_beyond_service(&attempted.result)
                    && !attempted.result.as_ref().is_err_and(renewal_cannot_repair)
            })
            .min_by_key(|attempted| !issuers.contains(&attempted.target.peer))
            .map(|attempted| attempted.target.peer)
    }
    fn take_reruns(
        &mut self,
        rerun: Rerun,
        admitted: &BTreeMap<PublicKey, Contact>,
    ) -> Vec<Target> {
        self.attempts
            .retain(|attempted| admitted.contains_key(&attempted.target.peer));
        self.covered.clear();
        let asked_again =
            |attempted: &Attempted| !attempted.target.covered && rerun.includes(&attempted.result);
        let targets = self
            .attempts
            .iter()
            .filter(|attempted| asked_again(attempted))
            .filter_map(|attempted| {
                let peer = attempted.target.peer;
                Some(Target {
                    peer,
                    contact: admitted.get(&peer)?.clone(),
                    stamp: attempted.target.stamp,
                    covered: false,
                })
            })
            .collect();
        self.attempts.retain(|attempted| !asked_again(attempted));
        targets
    }
}

#[derive(Clone, Copy)]
enum Rerun {
    Renewed,
    Learned,
}
impl Rerun {
    fn includes(self, result: &Result<Exchanged, Failure>) -> bool {
        match self {
            Self::Renewed => result.is_ok() || fails_beyond_service(result),
            Self::Learned => learned_statements(result),
        }
    }
}

fn fails_beyond_service(result: &Result<Exchanged, Failure>) -> bool {
    result
        .as_ref()
        .is_err_and(|error| !error.is::<ServiceError>() && !error.is::<SyncTargetChanged>())
}
fn learned_statements(result: &Result<Exchanged, Failure>) -> bool {
    result
        .as_ref()
        .is_err_and(|error| error.is::<sync::Learned>())
}

impl Node {
    pub(super) async fn run_sync_pass(
        &self,
        transport: &dyn Transport,
        kind: PassKind,
        report: &std::sync::Mutex<Vec<PeerReconciliation>>,
        first_attempt_id: u64,
    ) -> Result<PassOutcome, Failure> {
        let (automatic, retry_only) = (kind.automatic(), kind.retry_only());
        self.passes_started.fetch_add(1, Ordering::SeqCst);
        self.ensure_not_revoked().await?;
        self.install_saved_keys().await;
        let before = self.settings.published();
        if !before.issuer() && self.settings.require_current().is_err() {
            if !automatic {
                self.try_failed_routes_again();
            }
            self.renew_when_due(transport, &before, automatic).await?;
            if let Err(locked) = self.settings.require_current() {
                self.renewal_retry().failed();
                return Err(locked);
            }
        }
        if let ControlFlow::Break(outcome) = self.pass_blocked().await? {
            return Ok(outcome);
        }
        if automatic
            && retry_only
            && self.no_retry_is_due().await
            && !self.may_ask_for_a_key().await?
        {
            self.follow_and_settle().await?;
            return Ok(self.unchanged_outcome());
        }
        let _activity = SyncActivity(self.sync_state.clone());
        self.sync_state.send_replace(SyncActivityState::Syncing);
        let saved_peers_linked = self.prepare_pass(transport).await?;
        if !automatic
            && let ControlFlow::Break(outcome) = self.saved_contacts_unroutable(transport).await?
        {
            return Ok(outcome);
        }
        self.regard_admins_as_issuers().await?;
        let settings = self.settings.lock().await.clone();
        self.renew_when_due(transport, &settings, automatic).await?;
        self.renew_for_rotated_keys(transport, &settings, automatic)
            .await?;
        self.reset_backoff_on_another_tip().await;
        if !automatic {
            self.pending_sync();
        }
        let settings = {
            let current = self.settings.lock().await;
            self.replica.configure_peers(current.kept()).await;
            current.clone()
        };
        let dialed = self.dialed(&settings, automatic);
        let initial = self.initial_repair(&dialed, &settings).await?;
        let targets = self.select_targets(dialed, &initial, automatic, retry_only, report);
        if targets.is_empty() {
            self.follow_and_settle().await?;
            return Ok(self.unchanged_outcome());
        }
        let pass = Pass {
            kind,
            transport,
            settings: &settings,
            needed: self.unpartitioned_scopes(),
            report,
            first_attempt_id,
        };
        let imports_at_start = self.replica.import_steps().await;
        let progress = self
            .reconcile_targets(&pass, targets)
            .await
            .and_then(|progress| {
                self.check_fault(crate::database::fault::Stage::SyncReconciled)?;
                Ok(progress)
            });
        drop(saved_peers_linked);
        let catalog_changed = self.acquire_schemas(transport).await.and_then(|changed| {
            self.check_fault(crate::database::fault::Stage::SchemasAcquired)?;
            Ok(changed)
        });
        let schema_changed = self.follow_schema().await;
        let settled = if matches!(schema_changed, Ok(true))
            || (progress.is_ok() && catalog_changed.is_ok() && schema_changed.is_ok())
        {
            self.settle_tips().await
        } else {
            Ok(())
        };
        let (progress, catalog_changed, schema_changed) =
            (progress?, catalog_changed?, schema_changed?);
        settled?;
        self.seal_after_exchange(&progress.met()).await;
        let imports = self.replica.import_steps().await;
        Ok(self.settle_attempts(
            progress.attempts,
            |peer| imports.get(&peer) != imports_at_start.get(&peer),
            catalog_changed || schema_changed,
        ))
    }
    pub(super) fn try_failed_routes_again(&self) {
        self.resolution_retries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
    async fn pass_blocked(&self) -> Result<ControlFlow<PassOutcome>, Failure> {
        if !self.online.load(Ordering::SeqCst) {
            return Ok(ControlFlow::Break(PassOutcome::new(
                SyncStatus::new(SyncState::NetworkingDisabled),
                false,
            )));
        }
        if !self.release_committed_stage().await? {
            return Ok(ControlFlow::Break(PassOutcome::new(
                SyncStatus::new(SyncState::SchemaPublicationPending),
                true,
            )));
        }
        Ok(ControlFlow::Continue(()))
    }
    pub(super) async fn no_retry_is_due(&self) -> bool {
        if self
            .renewal_retry()
            .deadline()
            .is_some_and(|deadline| deadline <= rocky_platform::time::Instant::now())
        {
            return false;
        }
        let every_peer_waits = {
            let targets = self.dialed(&*self.settings.lock().await, true);
            let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
            #[cfg(test)]
            if self.peers_never_retry.load(Ordering::SeqCst) {
                return true;
            }
            targets.iter().all(|(peer, _)| retries.contains_key(peer))
                && !retries
                    .values()
                    .any(|state| state.pending.pending() && state.retry.ready())
        };
        every_peer_waits
            && self
                .resolution_retries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
            && !self
                .schema_acquisition
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retry
                .ready()
    }
    async fn follow_and_settle(&self) -> Result<(), Failure> {
        if self.follow_schema().await? {
            self.settle_tips().await?;
        }
        Ok(())
    }
    async fn settle_tips(&self) -> Result<(), Failure> {
        self.finalize_seals().await;
        self.close_migrations().await?;
        self.base_removal().await?;
        self.check_fault(crate::database::fault::Stage::TipsSettled)
    }
    fn unchanged_outcome(&self) -> PassOutcome {
        PassOutcome::new(
            self.sync_status.borrow().clone(),
            self.retry_deadline().is_some(),
        )
    }
    async fn prepare_pass(
        &self,
        transport: &dyn Transport,
    ) -> Result<Vec<live_links::HeldLink>, Failure> {
        let routine = self.seal_routinely().await;
        self.finalize_seals().await;
        let members = self.publish_for_members().await;
        self.seal_skipped(routine.or(members));
        self.close_migrations().await?;
        self.settle_rights_change().await;
        self.settle_grant_deliveries().await;
        Ok(Box::pin(self.resolve_saved_contacts(transport, ResolveBy::Link)).await)
    }
    async fn saved_contacts_unroutable(
        &self,
        transport: &dyn Transport,
    ) -> Result<ControlFlow<PassOutcome>, Failure> {
        let saved = self.settings.lock().await.clone();
        if !self.dialed(&saved, false).is_empty() || saved.unresolved_contacts().is_empty() {
            return Ok(ControlFlow::Continue(()));
        }
        if saved
            .unresolved_contacts()
            .iter()
            .all(|(_, contact)| contact.addresses(transport).is_empty())
        {
            return Err(ServiceError::no_route("a saved peer", transport).into());
        }
        Ok(ControlFlow::Break(PassOutcome::new(
            SyncStatus::failed(
                SyncState::Unavailable,
                "saved contact resolution produced no route".into(),
                true,
            ),
            true,
        )))
    }
    async fn renew_when_due(
        &self,
        transport: &dyn Transport,
        settings: &Settings,
        automatic: bool,
    ) -> Result<(), Failure> {
        let member = !settings.issuer();
        let renew_to_widen_grants = member
            && settings.access_widens(&self.domain())?
            && self
                .widened
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(HEXLOWER.encode(&settings.domain()?.manifest().hash()));
        let retrying = self.renewal_retry().failing();
        let due = renew_to_widen_grants
            || retrying
            || self.attaches_after_renewal.load(Ordering::SeqCst)
            || settings.expires() < now()?.saturating_add(settings.ttl / 2)
            || (member && self.replica.removals_end(&settings.credentials).await?);
        if !due {
            return Ok(());
        }
        if automatic && !self.renewal_retry().ready() {
            return settings.require_current();
        }
        let renewed = self.renew(Some(transport), false, None, false).await;
        if let Err(error) = &renewed {
            self.ensure_not_revoked().await?;
            self.renewal_retry().failed();
            self.activity
                .record_changed(crate::activity::ActivityKind::RenewalFailed {
                    error: error.to_string(),
                });
            if !member || settings.require_current().is_err() {
                renewed?;
            }
        }
        Ok(())
    }
    async fn reset_backoff_on_another_tip(&self) {
        let tip = self.replica.followed_tip().await;
        let follows_another_tip = self
            .backoff_tip
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(tip)
            .is_some_and(|earlier| earlier != tip);
        if follows_another_tip {
            self.reset_retry(None);
        }
    }
    async fn initial_repair(
        &self,
        dialed: &[(PublicKey, Contact)],
        settings: &Settings,
    ) -> Result<RepairWork, Failure> {
        let meets_a_new_peer = {
            let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
            dialed.iter().any(|(peer, _)| !retries.contains_key(peer))
        };
        if meets_a_new_peer && self.holds_frames(settings).await? {
            Ok(RepairWork::Compare)
        } else {
            Ok(RepairWork::Empty)
        }
    }
    async fn holds_frames(&self, settings: &Settings) -> Result<bool, Failure> {
        let node = PrivateKey::from_bytes(&self.vault.get("node")?).public_key();
        let mut after = None;
        loop {
            let (scopes, next) = self
                .replica
                .held_scopes(node, &settings.credentials, after)
                .await?;
            let mut has_frames = false;
            for scope in scopes {
                has_frames |= !self.replica.frontier(scope).await?.logs.is_empty();
            }
            if has_frames || next.is_none() {
                return Ok(has_frames);
            }
            after = next;
        }
    }
    fn select_targets(
        &self,
        dialed: Vec<(PublicKey, Contact)>,
        initial: &RepairWork,
        automatic: bool,
        retry_only: bool,
        report: &std::sync::Mutex<Vec<PeerReconciliation>>,
    ) -> Vec<Target> {
        let mut retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
        retries.retain(|peer, _| dialed.iter().any(|(node, _)| node == peer));
        dialed
            .into_iter()
            .filter_map(|(peer, contact)| {
                let state = retries.entry(peer).or_insert_with(|| PeerRetry {
                    pending: initial.clone(),
                    ..self.peer_retry(peer)
                });
                if let Some(skip) = self.skip_reason(peer, state, automatic, retry_only) {
                    Self::add_peer_report(report, Self::skipped_peer(peer, skip));
                    return None;
                }
                Some(Target {
                    peer,
                    contact,
                    stamp: RetryStamp {
                        generation: state.generation,
                        work_generation: state.work_generation,
                    },
                    covered: false,
                })
            })
            .collect()
    }
    fn skip_reason(
        &self,
        peer: PublicKey,
        state: &PeerRetry,
        automatic: bool,
        retry_only: bool,
    ) -> Option<SkipReason> {
        if !automatic {
            None
        } else if !state.retry.ready() {
            Some(SkipReason::Backoff)
        } else if retry_only && !state.pending.pending() {
            Some(SkipReason::NoPendingWork)
        } else if self
            .current()
            .is_some_and(|service| service.live.inbound_short(peer))
        {
            Some(SkipReason::InboundReconciliation)
        } else {
            None
        }
    }
    async fn reconcile_targets(
        &self,
        pass: &Pass<'_>,
        targets: Vec<Target>,
    ) -> Result<PassProgress, Failure> {
        let mut progress = PassProgress::default();
        self.reconcile_batches(pass, targets, &mut progress).await?;
        self.ensure_not_revoked().await?;
        if pass.settings.renews_from_issuer()
            && let Some(rerun) = match self.renew_after_failures(pass, &progress).await? {
                Some(rerun) => Some(rerun),
                None => self.renew_for_rights_notice(pass).await?,
            }
        {
            let admitted: BTreeMap<_, _> =
                self.settings.lock().await.targets().into_iter().collect();
            let again = progress.take_reruns(rerun, &admitted);
            self.reconcile_batches(pass, again, &mut progress).await?;
            self.ensure_not_revoked().await?;
        }
        Ok(progress)
    }
    async fn renew_after_failures(
        &self,
        pass: &Pass<'_>,
        progress: &PassProgress,
    ) -> Result<Option<Rerun>, Failure> {
        let Some(peer) = progress.renewal_peer(pass.settings) else {
            return Ok(None);
        };
        let renewed = self
            .renew(Some(pass.transport), true, Some(peer), false)
            .await
            .is_ok();
        self.ensure_not_revoked().await?;
        if renewed {
            Ok(Some(Rerun::Renewed))
        } else if progress
            .attempts
            .iter()
            .any(|attempted| learned_statements(&attempted.result))
        {
            Ok(Some(Rerun::Learned))
        } else {
            Ok(None)
        }
    }
    async fn renew_for_rights_notice(&self, pass: &Pass<'_>) -> Result<Option<Rerun>, Failure> {
        let notice = self
            .rights_notice
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(issuer) = notice else {
            return Ok(None);
        };
        let renewed = self
            .renew(Some(pass.transport), true, Some(issuer), false)
            .await;
        self.ensure_not_revoked().await?;
        match renewed {
            Ok(_) => {
                self.activity
                    .record(crate::activity::ActivityKind::RightsChanged {
                        person: crate::PersonId::new(pass.settings.identity),
                    });
                Ok(Some(Rerun::Renewed))
            }
            Err(error) => {
                self.rights_notice
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get_or_insert(issuer);
                self.activity
                    .record(crate::activity::ActivityKind::RenewalFailed {
                        error: error.to_string(),
                    });
                Ok(None)
            }
        }
    }
    async fn reconcile_batches(
        &self,
        pass: &Pass<'_>,
        targets: Vec<Target>,
        progress: &mut PassProgress,
    ) -> Result<(), Failure> {
        let local_first = targets.first().is_some_and(|target| {
            pass.settings
                .contact_meta
                .get(&target.peer)
                .is_some_and(|meta| meta.local)
        });
        let mut width = if local_first { 1 } else { PEER_BATCH };
        let mut remaining = targets.into_iter();
        loop {
            let mut batch: Vec<_> = remaining.by_ref().take(width).collect();
            width = PEER_BATCH;
            if batch.is_empty() {
                break;
            }
            if progress.covers(&pass.needed) && !self.waits_for_a_peer(&pass.needed).await? {
                batch = self
                    .skip_covered(batch.into_iter().chain(remaining.by_ref()), pass)
                    .await?;
                if batch.is_empty() {
                    break;
                }
            }
            let attempts = stream::iter(batch)
                .map(|target| async move {
                    let asking = self.reconcile_and_deliver_epochs(
                        pass.transport,
                        &target,
                        pass.kind.automatic(),
                    );
                    let result = if target.covered {
                        let guard = self.sync_guard().await.dialing_within(COVERED_PEER_DIAL);
                        SYNC_PASS.scope(guard, asking).await
                    } else {
                        asking.await
                    };
                    Attempted { target, result }
                })
                .buffer_unordered(PEER_BATCH);
            tokio::pin!(attempts);
            while let Some(attempted) = attempts.next().await {
                self.record_attempt(pass, &attempted)?;
                progress.record(attempted);
            }
        }
        Ok(())
    }
    async fn waits_for_a_peer(&self, needed: &[ResourceScope]) -> Result<bool, Failure> {
        use rocky_core::ClearsBy;
        Ok(self.replica.has_open_import(needed).await?
            || self.replica.blockers().await?.iter().any(|blocker| {
                matches!(blocker.clears_by, ClearsBy::AnyPeer | ClearsBy::Peer { .. })
            }))
    }
    async fn skip_covered(
        &self,
        targets: impl Iterator<Item = Target>,
        pass: &Pass<'_>,
    ) -> Result<Vec<Target>, Failure> {
        let inviter = self.awaited_inviter().await?;
        let (mut owed, mut covered): (Vec<_>, Vec<_>) = {
            let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
            targets.partition(|target| {
                Some(target.peer) == inviter
                    || retries
                        .get(&target.peer)
                        .is_some_and(PeerRetry::holds_known_difference)
            })
        };
        let probe = match pass.kind.asks_a_covered_peer() {
            true => self.longest_unasked(&covered)?,
            false => None,
        };
        let mut choices = self.choices.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(probe) = probe {
            let target = covered.remove(probe);
            choices.insert(target.peer, crate::PeerChoice::SelectedProbe);
            owed.push(Target {
                covered: true,
                ..target
            });
        }
        for target in covered {
            choices.insert(target.peer, crate::PeerChoice::Covered);
            Self::add_peer_report(
                pass.report,
                Self::skipped_peer(target.peer, SkipReason::Covered),
            );
        }
        Ok(owed)
    }
    fn longest_unasked(&self, covered: &[Target]) -> Result<Option<usize>, Failure> {
        let reached = self.reached()?;
        let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(covered
            .iter()
            .enumerate()
            .filter(|(_, target)| {
                retries
                    .get(&target.peer)
                    .is_none_or(|state| state.retry.ready())
            })
            .min_by_key(|(_, target)| {
                let shuffled: Vec<u8> = target
                    .peer
                    .as_bytes()
                    .iter()
                    .zip(self.retry_seed.to_le_bytes())
                    .map(|(byte, seed)| byte ^ seed)
                    .collect();
                (reached.get(&target.peer).map(|last| last.at), shuffled)
            })
            .map(|(index, _)| index))
    }
    async fn reconcile_and_deliver_epochs(
        &self,
        transport: &dyn Transport,
        target: &Target,
        automatic: bool,
    ) -> Result<Exchanged, Failure> {
        let peer = target.peer;
        let dial = live_links::DialTarget::Known(peer, &target.contact);
        let mut guard = self.sync_guard().await;
        let mut result = self
            .reconcile(transport, peer, &target.contact, automatic)
            .await;
        if result.as_ref().is_err_and(|error| {
            matches!(
                error.downcast_ref::<rocky_secure::Error>(),
                Some(rocky_secure::Error::Conflict)
            )
        }) {
            self.revalidate_retry(&mut guard, dial).await?;
            result = self
                .reconcile(transport, peer, &target.contact, automatic)
                .await;
        }
        let settings = self.settings.lock().await.clone();
        let sources = settings.epoch_sources();
        let owes_epochs = !target.covered
            && self.sync_mode() != crate::SyncMode::Off
            && settings.issuer()
            && sources.contains(&peer)
            && (result.is_ok() || fails_beyond_service(&result));
        if !owes_epochs {
            return result;
        }
        self.revalidate_retry(&mut guard, dial).await?;
        match self.renew(Some(transport), true, Some(peer), true).await {
            Ok(true) => {
                self.revalidate_retry(&mut guard, dial).await?;
                self.reconcile(transport, peer, &target.contact, automatic)
                    .await
            }
            Ok(false) => result,
            Err(error) => {
                self.activity
                    .record_changed(crate::activity::ActivityKind::EpochDeliveryFailed {
                        peer: (peer).to_owned(),
                        error: (error.to_string()).to_owned(),
                    });
                result
            }
        }
    }
    fn record_attempt(&self, pass: &Pass<'_>, attempted: &Attempted) -> Result<(), Failure> {
        let peer = attempted.target.peer;
        let mut report = self.peer_reconciliation(peer, &attempted.result, pass.first_attempt_id);
        let optional = {
            let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
            attempted.leaves_the_pass_complete(retries.get(&peer))
        };
        if optional {
            report.skip = Some(SkipReason::Covered);
            report.retry_pending = false;
        }
        Self::add_peer_report(pass.report, report);
        let mut reached = self.reached()?;
        let current = {
            let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
            retries
                .get(&peer)
                .is_some_and(|state| match &attempted.result {
                    Ok(exchanged) => exchanged.stamp.current(self, peer, state),
                    Err(_) => state.generation == attempted.target.stamp.generation,
                })
        };
        if !current {
            drop(reached);
            if let Ok(exchanged) = &attempted.result {
                self.record_transfers(peer, &exchanged.transfer);
            }
            return Ok(());
        }
        let before = reached.insert(peer, Reached::after(&attempted.result, now()?));
        drop(reached);
        self.record_reach(peer, before, &attempted.result);
        Ok(())
    }
    fn settle_attempts(
        &self,
        attempts: Vec<Attempted>,
        imported_since_start: impl Fn(PublicKey) -> bool,
        schemas_changed: bool,
    ) -> PassOutcome {
        let mut connected = 0;
        let mut first_error = None;
        let mut retry = schemas_changed;
        for Attempted { target, result } in attempts {
            self.settle_retry(&target, &result, imported_since_start(target.peer));
            match result {
                Ok(exchanged) => {
                    connected += 1;
                    retry |= exchanged.work != PeerWork::Done;
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        match first_error {
            Some(error) if connected == 0 => PassOutcome::new(
                SyncStatus::failed(SyncState::Unavailable, error.to_string(), true),
                true,
            ),
            first_error => PassOutcome::new(
                SyncStatus {
                    peers: connected,
                    ..SyncStatus::new(SyncState::Connected)
                },
                retry || first_error.is_some(),
            ),
        }
    }
    #[cfg(all(test, not(target_family = "wasm")))]
    async fn pending_target(&self, peer: PublicKey) -> Result<Target, Failure> {
        let contact = self
            .settings
            .lock()
            .await
            .peers
            .get(&peer)
            .ok_or("contact")?
            .clone();
        let retries = self.retries.lock().unwrap();
        let state = retries.get(&peer).ok_or("retry state")?;
        let stamp = RetryStamp {
            generation: state.generation,
            work_generation: state.work_generation,
        };
        Ok(Target {
            peer,
            contact,
            stamp,
            covered: false,
        })
    }
    #[cfg(all(test, not(target_family = "wasm")))]
    pub(super) async fn delayed_success(
        &self,
        peer: PublicKey,
    ) -> Result<impl FnOnce() + '_, Failure> {
        let target = self.pending_target(peer).await?;
        let service = self.current().ok_or("service")?;
        let winner = service.live.id(peer).ok_or("winner")?;
        Ok(move || {
            self.settle_retry(
                &target,
                &Ok(Exchanged {
                    stamp: exchange::ExchangeStamp {
                        generation: target.stamp.generation,
                        persistent: Some((service.id, winner)),
                    },
                    work: PeerWork::Done,
                    transfer: sync::Transfer::default(),
                }),
                false,
            )
        })
    }
    #[cfg(all(test, not(target_family = "wasm")))]
    pub(super) async fn check_due_redial(&self, peer: PublicKey) -> Result<(), Failure> {
        let service = self.current().ok_or("service")?;
        let settings = self.settings.lock().await.clone();
        let report = Default::default();
        let pass = Pass {
            kind: PassKind::Retry,
            transport: &*service.transport,
            settings: &settings,
            needed: self.unpartitioned_scopes(),
            report: &report,
            first_attempt_id: self.observations.next_id(),
        };
        let target = self
            .select_targets(
                vec![(peer, settings.peers[&peer].clone())],
                &RepairWork::Empty,
                true,
                true,
                &report,
            )
            .pop()
            .ok_or("due retry skipped")?;
        let exchanged = self
            .reconcile(pass.transport, peer, &target.contact, true)
            .await?;
        let attempted = Attempted {
            target,
            result: Ok(exchanged),
        };
        self.record_attempt(&pass, &attempted)?;
        assert!(
            self.reached()?
                .get(&peer)
                .is_some_and(|result| !result.held.is_empty()),
            "the successful due redial must record the peer's held scopes"
        );
        self.settle_retry(&attempted.target, &attempted.result, false);
        let retries = self.retries.lock().unwrap();
        assert!(!retries[&peer].link_retry.failing());
        assert!(!retries[&peer].pending.pending());
        Ok(())
    }
    #[cfg(all(test, not(target_family = "wasm")))]
    pub(super) async fn interrupted_import(
        &self,
        peer: PublicKey,
    ) -> Result<impl FnOnce() + '_, Failure> {
        let target = self.pending_target(peer).await?;
        Ok(move || self.settle_retry(&target, &Err("interrupted".into()), true))
    }
    fn settle_retry(
        &self,
        target: &Target,
        result: &Result<Exchanged, Failure>,
        imported_since_start: bool,
    ) {
        let mut retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(state) = retries.get_mut(&target.peer).filter(|state| match result {
            Ok(exchanged) => exchanged.stamp.current(self, target.peer, state),
            Err(_) => {
                state.generation == target.stamp.generation
                    || (imported_since_start
                        && state.link
                        && state.link_retry.deadline().is_some()
                        && self
                            .current()
                            .is_some_and(|service| !service.live.registered(target.peer)))
            }
        }) else {
            return;
        };
        match result {
            Ok(Exchanged {
                work: PeerWork::Done,
                transfer,
                stamp,
            }) => {
                state.retry.reset();
                state.link_retry.reset();
                state.finish_repair(
                    transfer
                        .repair_generation
                        .unwrap_or(target.stamp.work_generation),
                );
                if let Some((_, id)) = stamp.persistent
                    && let Some(service) = self.current()
                {
                    service
                        .live
                        .readmit_without_tables(target.peer, id, &transfer.held);
                }
            }
            Ok(Exchanged {
                work: PeerWork::Owed,
                ..
            }) => {
                if !state.pending.pending() {
                    state.repair_all();
                }
                state
                    .retry
                    .failed_for(crate::scheduling::RetryCause::Repair);
            }
            Ok(Exchanged {
                work: PeerWork::Continues,
                ..
            }) => {
                if !state.pending.pending() {
                    state.repair_all();
                }
                state.retry.soon();
            }
            Err(_) if imported_since_start => {
                state.repair_all();
                state.retry.soon();
            }
            Err(_) => {
                if self
                    .current()
                    .is_some_and(|service| service.live.contains(target.peer))
                {
                    state
                        .retry
                        .failed_for(crate::scheduling::RetryCause::Exchange);
                } else {
                    state.retry.failed();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchanged() -> Result<Exchanged, Failure> {
        Ok(Exchanged {
            stamp: Default::default(),
            work: PeerWork::Done,
            transfer: sync::Transfer::default(),
        })
    }
    fn refused_by_service() -> Result<Exchanged, Failure> {
        Err(ServiceError::NetworkRequired("sync").into())
    }
    fn failed() -> Result<Exchanged, Failure> {
        Err("link ended".into())
    }
    fn learned() -> Result<Exchanged, Failure> {
        Err(Box::new(sync::Learned))
    }

    #[test]
    fn a_renewal_reruns_every_peer_except_those_the_service_refused() {
        assert!(Rerun::Renewed.includes(&exchanged()));
        assert!(Rerun::Renewed.includes(&failed()));
        assert!(Rerun::Renewed.includes(&learned()));
        assert!(!Rerun::Renewed.includes(&refused_by_service()));
    }

    #[test]
    fn learned_statements_rerun_only_the_peers_that_sent_them() {
        assert!(Rerun::Learned.includes(&learned()));
        assert!(!Rerun::Learned.includes(&exchanged()));
        assert!(!Rerun::Learned.includes(&failed()));
        assert!(!Rerun::Learned.includes(&refused_by_service()));
    }

    #[test]
    fn no_needed_scope_means_peers_are_never_skipped_as_covered() {
        let scope = test_scope();
        let mut progress = PassProgress::default();
        assert!(!progress.covers(&[]));
        assert!(!progress.covers(&[scope]));
        progress.covered.insert(scope);
        assert!(!progress.covers(&[]));
        assert!(progress.covers(&[scope]));
    }

    fn attempted(covered: bool, result: Result<Exchanged, Failure>) -> Attempted {
        Attempted {
            target: Target {
                peer: PrivateKey::new().public_key(),
                contact: Contact::default(),
                stamp: RetryStamp {
                    generation: 0,
                    work_generation: 0,
                },
                covered,
            },
            result,
        }
    }

    #[test]
    fn a_covered_peer_never_causes_a_renewal_or_a_second_round() {
        for rerun in [Rerun::Renewed, Rerun::Learned] {
            for covered in [false, true] {
                let asked = attempted(covered, learned());
                let peer = asked.target.peer;
                let mut progress = PassProgress::default();
                progress.record(asked);
                let admitted = [(peer, Contact::default())].into();
                assert_eq!(progress.renewal_peer_among(&[]), (!covered).then_some(peer));
                let again = progress.take_reruns(rerun, &admitted);
                assert_eq!(again.len(), usize::from(!covered));
                assert_eq!(progress.attempts.len(), usize::from(covered));
            }
        }
    }

    #[test]
    fn a_failed_covered_peer_leaves_the_pass_complete_unless_it_showed_a_difference() {
        let settled = PeerRetry::default();
        let mut differing = PeerRetry {
            differs: true,
            ..PeerRetry::default()
        };
        differing.repair_all();
        assert!(attempted(true, failed()).leaves_the_pass_complete(None));
        assert!(attempted(true, failed()).leaves_the_pass_complete(Some(&settled)));
        assert!(!attempted(true, failed()).leaves_the_pass_complete(Some(&differing)));
        assert!(!attempted(true, exchanged()).leaves_the_pass_complete(Some(&settled)));
        assert!(!attempted(false, failed()).leaves_the_pass_complete(Some(&settled)));
    }

    fn test_scope() -> ResourceScope {
        ResourceScope {
            domain: rocky_core::Scope {
                mesh: rocky_core::MeshId([1; 16]),
                app: rocky_core::AppId([2; 16]),
                domain: rocky_core::DomainId([3; 16]),
            },
            encryption: [4; 32],
            table: [5; 32],
        }
    }

    #[test]
    fn an_import_opened_by_a_second_peer_invalidates_earlier_coverage() {
        let scope = test_scope();
        let mut progress = PassProgress::default();
        for open in [false, true] {
            let mut result = exchanged().unwrap();
            result.transfer.held.push(scope);
            if open {
                result.transfer.open_imports.insert(scope);
            }
            progress.record(attempted(false, Ok(result)));
            assert_eq!(progress.covers(&[scope]), !open);
        }
    }
}
