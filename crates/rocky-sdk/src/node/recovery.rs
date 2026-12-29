use super::tips::SealMode;
use super::*;
use rocky_core::{Blocker, ClearsBy, Scope};
use rocky_secure::EarlierEpochWrites;

const TICK: Duration = Duration::from_secs(30);
const SPACING: Duration = Duration::from_secs(1);
const ROUTINE_SEAL_STAGGER_TRANSACTIONS: u64 = 32;
const OPERATIONS_WORTH_A_RELIEF_SEAL: u64 = 64;

fn routine_seal_thresholds(base: std::num::NonZeroU64, rank: u64, hard_bytes: u64) -> (u64, u64) {
    let transactions = base
        .get()
        .saturating_add(rank.saturating_mul(ROUTINE_SEAL_STAGGER_TRANSACTIONS));
    let base_bytes = hard_bytes / 4;
    let bytes = base_bytes.saturating_add(
        u64::try_from(u128::from(base_bytes) * u128::from(rank) / (u128::from(rank) + 1))
            .unwrap_or(base_bytes),
    );
    (transactions, bytes)
}

fn pruned(
    relief: Result<rocky_secure::CompactReport, rocky_secure::Error>,
) -> Result<bool, Failure> {
    match relief {
        Ok(report) => Ok(report.pruned > 0),
        Err(rocky_secure::Error::Conflict) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn seen_before_pass<T>(watch: &mut watch::Receiver<T>) {
    watch.borrow_and_update();
}

impl Node {
    pub(crate) async fn recover_locally(&self) -> Result<Vec<Blocker>, Failure> {
        if self.settings.require_current().is_err() {
            return Ok(Vec::new());
        }
        if let Some(installation) = &self.managed
            && self
                .replica
                .approve_recovery_from(self.domain().scope, &installation.issuers())
                .await?
        {
            self.wake_sync();
        }
        let recovered = self.replica.recover_locally().await;
        if self.replica.earlier_epoch_due().await && self.signs_for_members().await {
            self.wake_sync();
        }
        recovered?;
        self.follow_main_when_held().await?;
        self.relieve_history().await?;
        self.blockers().await
    }
    async fn relieve_history(&self) -> Result<(), Failure> {
        let relieving = self.replica.relief_requests().await;
        let usage = self.replica.retention_usage().await?;
        if !usage.relief_due() {
            return Ok(());
        }
        let relieved = match self.only_device().await? {
            Some(_) => self.relieve_history_alone(relieving).await?,
            None => self.relieve_shared_history(relieving).await?,
        };
        if relieved && usage.relief_requested {
            self.reset_retry(None);
            self.wake_sync();
        }
        Ok(())
    }
    async fn relieve_history_alone(
        &self,
        relieving: rocky_secure::ReliefRequests,
    ) -> Result<bool, Failure> {
        let scope = self.domain().scope;
        let observed = self.replica.tip_observation(scope).await?;
        if observed.operations_since_seal > 0 {
            self.seal_observed(scope, observed.tip, SealMode::RequireProgress)
                .await?;
        }
        let Some(alone_since) = self.only_device().await? else {
            return Ok(false);
        };
        self.before_relief_prunes().await?;
        pruned(
            self.replica
                .compact_as_only_replica(scope, alone_since, relieving)
                .await,
        )
    }
    async fn relieve_shared_history(
        &self,
        relieving: rocky_secure::ReliefRequests,
    ) -> Result<bool, Failure> {
        if self.replica.followed_bookmark().await.is_none()
            || !self.replica.device_credential_valid().await
        {
            return Ok(false);
        }
        let scope = self.domain().scope;
        if let Some(tip) = self.relief_seal_due(scope).await?
            && let Err(error) = self
                .seal_observed(scope, tip, SealMode::RequireProgress)
                .await
        {
            self.activity
                .record_changed(crate::activity::ActivityKind::RoutineSealFailed {
                    error: error.to_string(),
                });
        }
        self.finalize_seals().await;
        let relieved = pruned(self.replica.relieve_history(scope, relieving).await)?;
        self.list_checkpoints(scope).await?;
        Ok(relieved)
    }
    async fn relief_seal_due(&self, scope: Scope) -> Result<Option<rocky_core::TipId>, Failure> {
        if self.routine_sealing == crate::RoutineSealing::Manual
            || self.settings.lock().await.admin_links().is_none()
        {
            return Ok(None);
        }
        let observed = self.replica.tip_observation(scope).await?;
        if observed.operations_since_seal < OPERATIONS_WORTH_A_RELIEF_SEAL {
            return Ok(None);
        }
        let own = Settings::node_key(&self.vault)?.public_key();
        Ok((self.live_lower_admins(own).await == 0).then_some(observed.tip))
    }
    #[cfg(not(test))]
    async fn before_relief_prunes(&self) -> Result<(), Failure> {
        Ok(())
    }
    #[cfg(test)]
    async fn before_relief_prunes(&self) -> Result<(), Failure> {
        let pause = self
            .relief_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match pause {
            Some(pause) => pause.hold().await,
            None => Ok(()),
        }
    }
    async fn history_needs_relief(&self) -> Result<bool, Failure> {
        Ok(self.replica.retention_usage().await?.relief_due())
    }
    async fn relief_waits_on_redemption(&self, live_at: u64) -> Result<Option<Duration>, Failure> {
        if !self.history_needs_relief().await? {
            return Ok(None);
        }
        let expires = crate::invitation::Book::read(&self.replica)
            .await?
            .live_redemptions_expire(live_at, |_| false);
        let time = now()?;
        Ok(expires
            .map(|expires| Duration::from_secs(expires.saturating_add(1).saturating_sub(time))))
    }
    pub(super) async fn only_device(
        &self,
    ) -> Result<Option<rocky_secure::MembershipRevision>, Failure> {
        let Ok(_no_redemption_in_flight) = self.redeeming.try_lock() else {
            return Ok(None);
        };
        let alone_since = self.replica.membership_revision().await;
        let settings = self.settings_snapshot().await;
        if !settings.issuer() || !settings.kept().is_empty() || !settings.contact_refs.is_empty() {
            return Ok(None);
        }
        let Some(registry) = self
            .readable_registry(&settings)
            .await?
            .filter(|registry| !registry.admits_another_than(&settings.identity))
        else {
            return Ok(None);
        };
        let invitations = crate::invitation::Book::read(&self.replica).await?;
        let invited = invitations
            .live_redemptions_expire(now()?, |device| settings.revoked_node(device, &registry));
        drop(settings);
        if invited.is_some() {
            return Ok(None);
        }
        let own = Settings::node_key(&self.vault)?.public_key();
        let alone = self
            .membership()
            .await?
            .all()
            .all(|(_, linked)| linked.node == own || linked.line_signer);
        Ok(alone.then_some(alone_since))
    }
    pub(super) async fn compact_for_members(&self, scope: Scope) -> Result<(), Failure> {
        match self.replica.compact(scope, 0).await {
            Ok(_) | Err(rocky_secure::Error::Conflict) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
    pub(super) async fn publish_for_members(&self) -> Option<crate::SealSkip> {
        if !self.signs_for_members().await {
            return None;
        }
        let mut sealing = false;
        let scope = self.domain().scope;
        let published = async {
            match self.replica.earlier_epoch_writes(scope).await? {
                EarlierEpochWrites::Unsealed => {
                    sealing = true;
                    return self.seal_for_members(SealMode::RequireProgress).await;
                }
                EarlierEpochWrites::Unbased => {
                    self.compact_for_members(scope).await?;
                }
                EarlierEpochWrites::Covered => {
                    if self.replica.unserved_bases(scope).await?
                        || !self
                            .replica
                            .compaction_status(scope)
                            .await?
                            .uncompacted
                            .is_empty()
                    {
                        self.compact_for_members(scope).await?;
                    }
                }
            }
            self.list_checkpoints(scope).await
        }
        .await;
        if let Err(error) = published {
            if matches!(
                error.downcast_ref::<rocky_secure::Error>(),
                Some(rocky_secure::Error::Rejected(reason))
                    if matches!(
                        reason.as_str(),
                        "invalid or expired node credential" | "invalid or revoked credential"
                    )
            ) && !self.replica.device_credential_valid().await
            {
                return None;
            }
            self.activity
                .record_changed(crate::activity::ActivityKind::MemberSealFailed {
                    error: (error.to_string()).to_owned(),
                });
            if sealing {
                return Some(crate::SealSkip::Failed(error.to_string()));
            }
        }
        None
    }
    async fn live_lower_admins(&self, own: PublicKey) -> u64 {
        let Some(link) = self.current() else {
            return 0;
        };
        let settings = self.settings_snapshot().await;
        let admin_devices = self.admin_devices(&settings).await.unwrap_or_else(|error| {
            tracing::debug!(%error, "routine seal ranks by issuers alone");
            Vec::new()
        });
        let lower: std::collections::BTreeSet<PublicKey> = settings
            .issuers
            .iter()
            .copied()
            .chain(admin_devices)
            .filter(|peer| *peer < own && link.live.contains(*peer))
            .collect();
        lower.len() as u64
    }
    pub(super) async fn admin_devices(
        &self,
        settings: &Settings,
    ) -> Result<Vec<PublicKey>, Failure> {
        let registry = self.registry(settings).await?;
        let membership = self.membership().await?;
        let database = settings.database_context()?;
        let mut known = self.replica.revocations().await;
        known.merge_in(&settings.revocations, database, now()?)?;
        let admins = registry.admin_identities(database, &known, now()?)?;
        Ok(admins
            .iter()
            .chain([&settings.identity])
            .flat_map(|identity| membership.devices(identity).map(|linked| linked.node))
            .collect())
    }
    pub(super) async fn seal_routinely(&self) -> Option<crate::SealSkip> {
        self.settings.lock().await.admin_links()?;
        let scope = self.domain().scope;
        let sealed = async {
            let observed = self.replica.followed_tip().await;
            let routine_due = match self.routine_sealing {
                crate::RoutineSealing::Manual => false,
                crate::RoutineSealing::After(base) => self.routine_seal_due(base).await?,
            };
            let due = routine_due || self.replica.earlier_epoch_due().await;
            if self.replica.followed_bookmark().await.is_none() {
                return Ok(due.then_some(crate::SealSkip::NoFollowedBookmark));
            }
            if let Err(error) = self.tip_signer(scope).await {
                return Ok(due.then(|| crate::SealSkip::NoTipAuthority(error.to_string())));
            }
            if routine_due {
                self.seal_observed(scope, observed, SealMode::RequireProgress)
                    .await?;
            }
            Ok::<_, Failure>(None)
        }
        .await;
        sealed.unwrap_or_else(|error| {
            self.activity
                .record_changed(crate::activity::ActivityKind::RoutineSealFailed {
                    error: (error.to_string()).to_owned(),
                });
            Some(crate::SealSkip::Failed(error.to_string()))
        })
    }
    async fn routine_seal_due(&self, base: std::num::NonZeroU64) -> Result<bool, Failure> {
        let scope = self.domain().scope;
        let own = Settings::node_key(&self.vault)?.public_key();
        let hard_bytes = self.replica.retention_limits().await.hard_bytes as u64;
        let transactions = self.replica.unsealed_replayed_transactions().await?;
        let retained = self.replica.retained_bytes().await?;
        let crosses = |rank| {
            let (tx_threshold, byte_threshold) = routine_seal_thresholds(base, rank, hard_bytes);
            (
                transactions >= tx_threshold,
                byte_threshold > 0 && retained >= byte_threshold,
            )
        };
        Ok(match crosses(0) {
            (false, false) => false,
            _ => match crosses(self.live_lower_admins(own).await) {
                (true, _) => true,
                (false, bytes) => {
                    bytes
                        && self
                            .replica
                            .tip_observation(scope)
                            .await?
                            .operations_since_seal
                            > 0
                }
            },
        })
    }
    pub(super) fn seal_skipped(&self, reason: Option<crate::SealSkip>) {
        let mut skipped = self
            .seal_skipped
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let changed = match (&*skipped, reason) {
            (None, None) => false,
            (Some(_), None) => {
                tracing::info!("this admin node seals again");
                *skipped = None;
                true
            }
            (current, Some(reason)) => {
                let same = matches!(
                    current,
                    Some(crate::Alert { kind: crate::AlertKind::SealSkipped { reason: held }, .. })
                        if *held == reason
                );
                if !same {
                    tracing::warn!(%reason, "this admin node skipped a due seal");
                    let since = current.as_ref().and_then(|alert| alert.since).or_else(|| {
                        self.status_time()
                            .ok()
                            .map(crate::Timestamp::from_unix_seconds)
                    });
                    *skipped = Some(crate::Alert {
                        kind: crate::AlertKind::SealSkipped { reason },
                        since,
                    });
                }
                !same
            }
        };
        drop(skipped);
        if changed {
            self.observations.touch();
        }
    }
    async fn signs_for_members(&self) -> bool {
        self.replica.followed_bookmark().await.is_some()
            && self.replica.device_credential_valid().await
            && self.tip_signer(self.domain().scope).await.is_ok()
    }
    pub(crate) async fn drive_recovery(self: Arc<Self>) {
        let mut context = self.replica.observe_recovery().await;
        let mut revisions = self.replica.observe_revision();
        let mut frames = self.replica.observe_frames().await;
        let mut passes = self.topics.subscribe();
        let mut wakes = self.sync_events.subscribe();
        let mut relief = self.replica.observe_history_relief().await;
        loop {
            seen_before_pass(&mut context);
            seen_before_pass(&mut relief);
            seen_before_pass(&mut revisions);
            seen_before_pass(&mut frames);
            seen_before_pass(&mut passes);
            seen_before_pass(&mut wakes);
            let pass_started = now().unwrap_or(u64::MAX);
            let blockers = match self.recover_locally().await {
                Ok(blockers) => blockers,
                Err(error) => {
                    self.activity.record_changed(
                        crate::activity::ActivityKind::LocalRecoveryFailed {
                            error: (error.to_string()).to_owned(),
                        },
                    );
                    self.blockers().await.unwrap_or_default()
                }
            };
            let local = blockers
                .iter()
                .any(|blocker| blocker.clears_by == ClearsBy::LocalWork);
            let tick = rocky_platform::time::sleep(TICK);
            tokio::pin!(tick);
            let redemption_wake = self
                .relief_waits_on_redemption(pass_started)
                .await
                .ok()
                .flatten();
            let clock = [
                self.replica.clock_wait().await.ok().flatten(),
                redemption_wake,
            ]
            .into_iter()
            .flatten()
            .min();
            let due = rocky_platform::time::sleep(clock.unwrap_or(TICK));
            tokio::pin!(due);
            loop {
                tokio::select! {
                    changed = context.changed() => match changed {
                        Ok(()) => break,
                        Err(_) => return,
                    },
                    changed = revisions.changed() => if changed.is_err() { return },
                    changed = frames.changed() => if changed.is_err() { return },
                    changed = passes.changed() => if changed.is_err() { return },
                    changed = wakes.changed() => if changed.is_err() { return },
                    changed = relief.changed() => match changed {
                        Ok(()) => break,
                        Err(_) => return,
                    },
                    () = &mut tick, if local => break,
                    () = &mut due, if clock.is_some() => break,
                }
                if self.history_needs_relief().await.unwrap_or(false)
                    || (redemption_wake.is_none()
                        && self
                            .relief_waits_on_redemption(now().unwrap_or(u64::MAX))
                            .await
                            .is_ok_and(|wait| wait.is_some()))
                    || !self.blockers().await.unwrap_or_default().is_empty()
                {
                    break;
                }
            }
            rocky_platform::time::sleep(SPACING).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::routine_seal_thresholds;

    #[test]
    fn every_live_admin_rank_seals_at_its_own_transaction_and_byte_threshold() {
        let hard_bytes = rocky_secure::RetentionLimits::default().hard_bytes as u64;
        let thresholds: Vec<_> = (0..1024)
            .map(|rank| {
                routine_seal_thresholds(
                    crate::RoutineSealing::DEFAULT_TRANSACTIONS,
                    rank,
                    hard_bytes,
                )
            })
            .collect();
        for pair in thresholds.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "transaction thresholds tie: {pair:?}"
            );
            assert!(pair[0].1 < pair[1].1, "byte thresholds tie: {pair:?}");
        }
        assert!(
            thresholds
                .iter()
                .all(|(_, bytes)| *bytes >= hard_bytes / 4 && *bytes < hard_bytes / 2),
            "every rank seals between a quarter and half of the hard limit"
        );
    }
}
