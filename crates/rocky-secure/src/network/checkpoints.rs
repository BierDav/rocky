use super::*;
use crate::replica::roles::MAX_FRONTIER_SCOPES;
use rocky_core::Scope;
use rows::{CatchUp, ScopeSync};

const PAGES_PER_STAGING_TRANSACTION: usize = 16;
pub(super) const CHECKPOINT_PAGE: usize = MAX_SECURE_FRAME - 8192;

#[derive(Serialize, Deserialize)]
pub(super) enum CheckpointOfferReply {
    Offered(Option<Box<SignedCheckpoint>>),
    Refused(RequestRefusal),
}

#[derive(Serialize, Deserialize)]
pub(super) enum CheckpointMessage {
    Pruned {
        scope: ResourceScope,
        after: Option<PublicKey>,
    },
    PrunedLogs {
        page: PrunedPage,
    },
    CheckpointOffers {
        scopes: Vec<ResourceScope>,
    },
    Offers {
        offers: Vec<CheckpointOfferReply>,
    },
    SealOffer {
        scope: ResourceScope,
        #[serde(with = "rocky_core::byte_arrays::one")]
        seal: Commitment,
    },
    Checkpoint {
        signed: Option<Box<SignedCheckpoint>>,
    },
    CheckpointPull {
        scope: ResourceScope,
        #[serde(with = "rocky_core::byte_arrays::one")]
        checkpoint: Commitment,
        #[serde(with = "rocky_core::byte_arrays::one")]
        after: Option<Commitment>,
        quota: usize,
        window: u8,
    },
    CheckpointRows {
        page: Box<CheckpointPage>,
        last: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealPull {
    Held,
    Unavailable,
    Exhausted,
}

impl NativeSession {
    async fn pull_seal_scopes<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        (domain, seal): (Scope, Commitment),
        selected: &[ResourceScope],
    ) -> Result<SealPull, Error> {
        let scopes: Vec<_> = replica
            .seal_pull_scopes(domain, seal)
            .await?
            .into_iter()
            .filter(|scope| selected.is_empty() || selected.contains(scope))
            .collect();
        let mut missing = false;
        for scope in scopes {
            match replica
                .authorize_held_reader(self.peer, &self.credentials, scope)
                .await
            {
                Ok(()) => {}
                Err(Error::Rejected(_)) => {
                    missing = true;
                    continue;
                }
                Err(error) => return Err(error),
            }
            if !self.try_scoped_holding(replica, &[scope], true).await? {
                missing = true;
                continue;
            }
            self.send(CheckpointMessage::SealOffer { scope, seal })
                .await?;
            let Some(signed) = self.offered(scope).await? else {
                missing = true;
                continue;
            };
            if signed.statement.seal != Some(seal) {
                return Err(denied("the peer offers another seal's checkpoint"));
            }
            let checkpoint = signed.id()?;
            let staged = replica.rebootstrap_progress(scope).await?;
            let span = import_span(scope, checkpoint, staged.as_ref());
            let pulled = tracing::Instrument::instrument(
                async {
                    let progress = match staged {
                        Some((staged, cursor, complete)) if staged == checkpoint => {
                            (cursor, complete)
                        }
                        _ => {
                            replica.begin_seal_pull(*signed).await?;
                            replaced(&span, checkpoint, staged.as_ref());
                            staged_progress(replica, scope).await?
                        }
                    };
                    if !self
                        .fetch_pages(replica, scope, checkpoint, progress, CHECKPOINT_PAGE)
                        .await?
                    {
                        return Ok(false);
                    }
                    replica.finish_seal_pull(scope).await?;
                    Ok(true)
                },
                span.clone(),
            )
            .await;
            finish_import_span(&span, &pulled, |finished| *finished);
            if !pulled? {
                return Ok(SealPull::Exhausted);
            }
        }
        Ok(if missing {
            SealPull::Unavailable
        } else {
            SealPull::Held
        })
    }
    pub async fn pull_wanted_seals<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<bool, Error> {
        self.pull_wanted_seals_for_scopes(replica, &[]).await
    }
    pub async fn pull_wanted_seals_for_scopes<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
    ) -> Result<bool, Error> {
        let wanted = replica.wanted_seals_of_every_domain().await?;
        for (domain, seal) in &wanted {
            if self
                .pull_seal_scopes(replica, (*domain, *seal), scopes)
                .await?
                == SealPull::Exhausted
            {
                return Ok(false);
            }
        }
        let domains: std::collections::BTreeSet<Scope> = wanted
            .into_iter()
            .map(|(domain, _)| domain)
            .chain(replica.followed_bookmark().await.map(|(domain, _)| domain))
            .collect();
        for domain in domains {
            replica.finish_seal_rebootstrap(domain).await?;
        }
        Ok(true)
    }
    pub async fn rebootstrap<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
    ) -> Result<RebootstrapReport, Error> {
        self.rebootstrap_within(replica, scope, quota)
            .await?
            .ok_or_else(|| {
                denied("native session byte budget exhausted; continue on a new session")
            })
    }
    async fn rebootstrap_within<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
    ) -> Result<Option<RebootstrapReport>, Error> {
        self.ensure_holding(replica, &[scope]).await?;
        let signed = self
            .checkpoint_offer(replica, scope)
            .await?
            .ok_or_else(|| denied("the peer offers no checkpoint"))?;
        self.import_within(replica, signed, quota, true).await
    }
    pub async fn rebootstrap_at_seals<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<bool, Error> {
        self.rebootstrap_scopes_at_seals(replica, &[]).await
    }
    pub async fn rebootstrap_scopes_at_seals<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
    ) -> Result<bool, Error> {
        let Some((domain, _)) = replica.followed_bookmark().await else {
            return Ok(true);
        };
        let wanted = |needs: Vec<SealRebootstrap>| -> Vec<SealRebootstrap> {
            needs
                .into_iter()
                .filter(|need| scopes.is_empty() || scopes.contains(&need.scope))
                .collect()
        };
        let mut needs = wanted(replica.seal_rebootstraps(domain).await?);
        let mut empty_bases = std::collections::BTreeSet::new();
        if !needs.is_empty() {
            self.pull_placements(replica).await?;
            let mut remaining = wanted(replica.seal_rebootstraps(domain).await?);
            for need in needs {
                if !need.listed.is_empty()
                    && !remaining.iter().any(|other| other.scope == need.scope)
                    && replica.key_epochs(need.scope).await.is_empty()
                    && replica
                        .checkpoint_status(need.scope)
                        .await?
                        .checkpoint
                        .is_none()
                {
                    empty_bases.insert(need.scope);
                    remaining.push(need);
                }
            }
            needs = remaining;
        }
        if needs.is_empty()
            && replica
                .compaction_status(domain)
                .await?
                .rebootstrap
                .is_none()
        {
            return Ok(true);
        }
        let shared = replica
            .peer_holds(
                self.peer,
                &self.credentials,
                &needs.iter().map(|need| need.scope).collect::<Vec<_>>(),
            )
            .await?;
        let needs: Vec<_> = replica
            .dependency_graph(needs, |need| need.scope)
            .await?
            .into_iter()
            .flat_map(|node| node.items)
            .collect();
        let mut first_failure = None;
        for need in needs {
            let empty_only = empty_bases.contains(&need.scope);
            match self
                .rebootstrap_need(replica, &shared, need, empty_only)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Ok(false),
                Err(error) => {
                    first_failure.get_or_insert(error);
                }
            }
        }
        replica.finish_seal_rebootstrap(domain).await?;
        first_failure.map_or(Ok(true), Err)
    }
    async fn rebootstrap_need<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        shared: &[ResourceScope],
        need: SealRebootstrap,
        empty_only: bool,
    ) -> Result<bool, Error> {
        let scope = need.scope;
        let shared =
            shared.contains(&scope) && self.try_scoped_holding(replica, &[scope], false).await?;

        if !need.listed.is_empty()
            && shared
            && let Some(signed) = self.checkpoint_offer(replica, scope).await?
            && (!empty_only || signed.statement.no_frames())
            && need.listed.contains(&signed.id()?)
            && replica.quarantine_replacement_allowed(&signed).await?
        {
            return Ok(self
                .import_within(replica, signed, CHECKPOINT_PAGE, false)
                .await?
                .is_some());
        }
        if empty_only {
            return Ok(true);
        }
        match need.replay {
            FrameReplay::Local => replica.replay_at_seals(scope, false).await?,
            FrameReplay::Peers if shared && self.retains_history(replica, scope).await? => {
                replica.replay_at_seals(scope, true).await?
            }
            FrameReplay::Peers if shared => {
                return self.import_unlisted(replica, scope).await;
            }
            FrameReplay::Peers | FrameReplay::Never => {}
        }
        Ok(true)
    }
    async fn import_unlisted<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        let Some(signed) = self.checkpoint_offer(replica, scope).await? else {
            return Ok(true);
        };
        let checkpoint = signed.id()?;
        if replica.import_failures(scope, checkpoint).await? >= crate::IMPORT_ATTEMPTS
            || replica.unlisted_repair(&signed).await? != crate::replica::UnlistedRepair::Allowed
        {
            return Ok(true);
        }
        match self
            .import_within(replica, signed, CHECKPOINT_PAGE, true)
            .await
        {
            Ok(imported) => Ok(imported.is_some()),
            Err(error) if super::refuses_candidate(&error) => Ok(true),
            Err(error) => {
                if counts_against_checkpoint(&error) {
                    replica.import_failed(scope, checkpoint).await?;
                }
                Err(error)
            }
        }
    }
    pub async fn replace_with_listed<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        let mut listed = replica.listed_replacements(scope).await?;
        if !listed.is_empty() {
            self.pull_placements(replica).await?;
            listed = replica.listed_replacements(scope).await?;
        }
        if listed.is_empty() || !self.try_scoped_holding(replica, &[scope], false).await? {
            return Ok(true);
        }
        let Some(signed) = self.checkpoint_offer(replica, scope).await? else {
            return Ok(true);
        };
        if !listed.contains(&signed.id()?)
            || !replica.quarantine_replacement_allowed(&signed).await?
        {
            return Ok(true);
        }
        match self
            .import_within(replica, signed, CHECKPOINT_PAGE, false)
            .await
        {
            Ok(imported) => Ok(imported.is_some()),
            Err(error) if super::refuses_candidate(&error) => Ok(true),
            Err(error) => Err(error),
        }
    }
    async fn retains_history<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        self.ensure_holding(replica, &[scope]).await?;
        self.send(CheckpointMessage::Pruned { scope, after: None })
            .await?;
        let CheckpointMessage::PrunedLogs { page } = self.reply::<CheckpointMessage>().await?
        else {
            return Err(denied("unexpected pruned_prefix response"));
        };
        if page.scope != scope {
            return Err(denied("pruned_prefix outside subscription"));
        }
        Ok(page.logs.is_empty())
    }
    pub async fn offered_rows<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
    ) -> Result<Vec<Result<Option<(Commitment, u64)>, Error>>, Error> {
        self.ensure_holding(replica, scopes).await?;
        let mut remaining = scopes;
        let mut batch_size = MAX_FRONTIER_SCOPES;
        let mut offered = Vec::with_capacity(scopes.len());
        while !remaining.is_empty() {
            let count = batch_size.min(remaining.len());
            let (batch, rest) = remaining.split_at(count);
            let replies = match self.checkpoint_offers(batch).await {
                Ok(replies) => replies,
                Err(Error::Application(cause))
                    if cause.downcast_ref::<RequestRefusal>()
                        == Some(&RequestRefusal::OverBudget) =>
                {
                    if count > 1 {
                        batch_size = count.div_ceil(2);
                        continue;
                    }
                    vec![Err(Error::Application(cause))]
                }
                Err(error) => return Err(error),
            };
            for signed in replies {
                offered.push(match signed {
                    Ok(Some(signed)) if !replica.takes_offer(&signed).await? => Ok(None),
                    Ok(Some(signed))
                        if signed.statement.seal.is_some()
                            || !replica.owns_checkpoint_signer(&signed).await =>
                    {
                        signed
                            .id()
                            .map(|id| Some((id, signed.statement.rows.count)))
                    }
                    Ok(_) => Ok(None),
                    Err(error) => Err(error),
                });
            }
            remaining = rest;
        }
        Ok(offered)
    }
    async fn checkpoint_offer<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
    ) -> Result<Option<Box<SignedCheckpoint>>, Error> {
        let offered = self
            .checkpoint_offers(&[scope])
            .await?
            .pop()
            .ok_or_else(|| denied("unexpected checkpoint offer response"))??;
        Ok(match offered {
            Some(signed) if replica.takes_offer(&signed).await? => Some(signed),
            _ => None,
        })
    }
    pub(super) async fn checkpoint_offers(
        &mut self,
        scopes: &[ResourceScope],
    ) -> Result<Vec<Result<Option<Box<SignedCheckpoint>>, Error>>, Error> {
        self.send(CheckpointMessage::CheckpointOffers {
            scopes: scopes.to_vec(),
        })
        .await?;
        let CheckpointMessage::Offers { offers } = self.reply::<CheckpointMessage>().await? else {
            return Err(denied("unexpected checkpoint offer response"));
        };
        if offers.len() != scopes.len() {
            return Err(denied("unexpected checkpoint offer response"));
        }
        scopes
            .iter()
            .zip(offers)
            .map(|(scope, offer)| match offer {
                CheckpointOfferReply::Offered(signed)
                    if signed
                        .as_ref()
                        .is_some_and(|signed| signed.statement.scope != *scope) =>
                {
                    Err(denied("checkpoint outside subscription"))
                }
                CheckpointOfferReply::Offered(signed) => Ok(Ok(signed)),
                CheckpointOfferReply::Refused(reason) => {
                    Ok(Err(Error::Application(Box::new(reason))))
                }
            })
            .collect()
    }
    async fn offered(
        &mut self,
        scope: ResourceScope,
    ) -> Result<Option<Box<SignedCheckpoint>>, Error> {
        let CheckpointMessage::Checkpoint { signed } = self.reply::<CheckpointMessage>().await?
        else {
            return Err(denied("unexpected checkpoint offer response"));
        };
        if signed
            .as_ref()
            .is_some_and(|signed| signed.statement.scope != scope)
        {
            return Err(denied("checkpoint outside subscription"));
        }
        Ok(signed)
    }
    async fn import_within<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        signed: Box<SignedCheckpoint>,
        quota: usize,
        surface: bool,
    ) -> Result<Option<RebootstrapReport>, Error> {
        let scope = signed.statement.scope;
        let checkpoint = signed.id()?;
        let staged = replica.rebootstrap_progress(scope).await?;
        let span = import_span(scope, checkpoint, staged.as_ref());
        let imported = tracing::Instrument::instrument(
            async {
                let progress = match staged {
                    Some((staged, cursor, complete)) if staged == checkpoint => (cursor, complete),
                    _ => {
                        replica.begin_import(*signed, surface).await?;
                        replaced(&span, checkpoint, staged.as_ref());
                        staged_progress(replica, scope).await?
                    }
                };
                if !self
                    .fetch_pages(replica, scope, checkpoint, progress, quota)
                    .await?
                {
                    return Ok(None);
                }
                Ok(Some(replica.finish_rebootstrap(scope).await?))
            },
            span.clone(),
        )
        .await;
        finish_import_span(&span, &imported, Option::is_some);
        imported
    }
    async fn fetch_pages<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        checkpoint: Commitment,
        progress: (Option<Commitment>, bool),
        quota: usize,
    ) -> Result<bool, Error> {
        if !(4096..=CHECKPOINT_PAGE).contains(&quota) {
            return Err(denied("native page quota"));
        }
        let mut received = Vec::new();
        let pulled = self
            .pull_pages(replica, (scope, checkpoint), progress, quota, &mut received)
            .await;
        let staged = replica.stage_checkpoint_pages(received).await;
        let pulled = pulled?;
        staged?;
        Ok(pulled)
    }
    async fn pull_pages<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        (scope, checkpoint): (ResourceScope, Commitment),
        (mut after, mut complete): (Option<Commitment>, bool),
        quota: usize,
        received: &mut Vec<CheckpointPage>,
    ) -> Result<bool, Error> {
        let mut left = 0;
        while !complete {
            if left == 0 {
                let window = self.checkpoint_window(quota);
                if window == 0 {
                    return Ok(false);
                }
                self.send(CheckpointMessage::CheckpointPull {
                    scope,
                    checkpoint,
                    after,
                    quota,
                    window,
                })
                .await?;
                left = window;
            }
            let CheckpointMessage::CheckpointRows { page, last } =
                self.reply::<CheckpointMessage>().await?
            else {
                return Err(denied("unexpected checkpoint response"));
            };
            if page.scope != scope || page.checkpoint != checkpoint || page.after != after {
                return Err(denied("checkpoint page outside request"));
            }
            left -= 1;
            if !last && (left == 0 || page.next.is_none()) {
                return Err(denied("checkpoint window outside request"));
            }
            (after, complete) = (page.next, page.next.is_none());
            if last {
                left = 0;
            }
            received.push(*page);
            let next_window = self.checkpoint_window(quota);
            if last && !complete && next_window > 0 {
                self.send(CheckpointMessage::CheckpointPull {
                    scope,
                    checkpoint,
                    after,
                    quota,
                    window: next_window,
                })
                .await?;
                left = next_window;
            }
            if complete || received.len() >= PAGES_PER_STAGING_TRANSACTION {
                replica
                    .stage_checkpoint_pages(std::mem::take(received))
                    .await?;
            }
        }
        Ok(true)
    }
    fn checkpoint_window(&self, quota: usize) -> u8 {
        if self.budget_low(quota) {
            return 0;
        }
        ((self.remaining.saturating_sub(64 * 1024) / (quota + 8192)).min(4)) as u8
    }
    #[cfg(test)]
    pub(crate) async fn serve_counting_pages<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> usize {
        let mut pages = 0;
        while let Ok(message) = self.answered().await {
            pages += usize::from(matches!(
                message,
                Message::Checkpoints(CheckpointMessage::CheckpointPull { .. })
            ));
            if self.answer(replica, message).await.is_err() {
                break;
            }
        }
        pages
    }
    #[cfg(test)]
    pub(crate) async fn serve_pulls<A: RowApplication>(
        mut self,
        replica: &EncryptedReplica<A>,
        pulls: usize,
    ) -> usize {
        let mut served = 0;
        while served < pulls
            && let Ok(message) = self.answered().await
        {
            served += usize::from(matches!(
                message,
                Message::Checkpoints(CheckpointMessage::CheckpointPull { .. })
            ));
            if self.answer(replica, message).await.is_err() {
                break;
            }
        }
        self.sent_counts.checkpoint_pages
    }
    pub async fn bootstrap_scope<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
    ) -> Result<Option<ScopeSync>, Error> {
        self.bootstrap_advised_scope(replica, scope, quota, None)
            .await
    }

    pub async fn bootstrap_advised_scope<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
        advice: Option<&crate::StateAdvice>,
    ) -> Result<Option<ScopeSync>, Error> {
        if self.budget_low(MAX_SECURE_FRAME) {
            return Ok(Some(ScopeSync {
                rebootstrap: None,
                catch_up: CatchUp {
                    exhausted: true,
                    ..Default::default()
                },
            }));
        }
        self.ensure_holding(replica, &[scope]).await?;
        let Some(signed) = self.checkpoint_offer(replica, scope).await? else {
            return Ok(None);
        };
        if let Some(advice) = advice
            && (signed.id()? != advice.checkpoint
                || signed.signer() != advice.signer
                || signed.statement.seal != Some(advice.seal)
                || signed.statement.rows.count != advice.rows)
        {
            return Err(Error::Application(Box::new(super::CheckpointSuperseded(
                "checkpoint superseded since state advice",
            ))));
        }
        if signed.statement.seal.is_none() && replica.owns_checkpoint_signer(&signed).await {
            return Ok(None);
        }
        let already_installed = replica.checkpoint_installed(&signed).await?;
        let rebootstrap = match already_installed {
            true => None,
            false => {
                self.import_within(replica, signed, CHECKPOINT_PAGE, advice.is_none())
                    .await?
            }
        };
        let mut catch_up = if already_installed || rebootstrap.is_some() {
            self.catch_up(replica, scope, quota).await?
        } else {
            CatchUp {
                exhausted: true,
                ..Default::default()
            }
        };
        if catch_up.behind {
            if rebootstrap.is_none() {
                return Err(denied(
                    "still behind the peer's pruned_prefix after bootstrap",
                ));
            }
            catch_up.exhausted = true;
        }
        Ok(Some(ScopeSync {
            rebootstrap,
            catch_up,
        }))
    }
    pub async fn sync_scope<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
    ) -> Result<ScopeSync, Error> {
        let held_exhausted = if replica.tip_statements(None, 1).await?.is_empty() {
            false
        } else {
            self.sync_held_changes(replica, &[scope], quota).await?
        };
        let mut catch_up = self.catch_up(replica, scope, quota).await?;
        catch_up.exhausted |= held_exhausted;
        let mut rebootstrap = None;
        if catch_up.behind && self.budget_low(MAX_SECURE_FRAME) {
            catch_up.exhausted = true;
        } else if catch_up.behind {
            rebootstrap = self
                .rebootstrap_within(replica, scope, CHECKPOINT_PAGE)
                .await?;
            if rebootstrap.is_none() {
                catch_up.exhausted = true;
                return Ok(ScopeSync {
                    rebootstrap,
                    catch_up,
                });
            }
            catch_up = self.catch_up(replica, scope, quota).await?;
            catch_up.exhausted |= held_exhausted || catch_up.behind;
        }
        Ok(ScopeSync {
            rebootstrap,
            catch_up,
        })
    }
    pub(super) async fn answer_checkpoints<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        message: CheckpointMessage,
    ) -> Result<(), Error> {
        if replica.private_schema().await? {
            return Err(denied("schema publication is private"));
        }
        match message {
            CheckpointMessage::Pruned { scope, after } => {
                let page = replica
                    .pruned_page(self.peer, &self.credentials, scope, after)
                    .await?;
                self.send(CheckpointMessage::PrunedLogs { page }).await
            }
            CheckpointMessage::CheckpointOffers { scopes } => {
                if scopes.is_empty() || scopes.len() > MAX_FRONTIER_SCOPES {
                    return Err(denied("checkpoint offer batch outside limits"));
                }
                let mut offers = Vec::with_capacity(scopes.len());
                for scope in scopes {
                    let offer = match self.require_holding(replica, scope).await {
                        Ok(()) => {
                            replica
                                .checkpoint_offer(self.peer, &self.credentials, scope)
                                .await
                        }
                        Err(error) => Err(error),
                    };
                    offers.push(match offer {
                        Ok(signed) => CheckpointOfferReply::Offered(signed.map(Box::new)),
                        Err(error) => CheckpointOfferReply::Refused(RequestRefusal::of(&error)),
                    });
                }
                let response = Message::from(CheckpointMessage::Offers { offers });
                if encode(&response)?.len() > SECURE_MESSAGE_BYTES {
                    return Err(Error::Quota {
                        resource: "checkpoint offers",
                        limit: SECURE_MESSAGE_BYTES,
                    });
                }
                self.send(response).await
            }
            CheckpointMessage::SealOffer { scope, seal } => {
                let signed = replica
                    .seal_checkpoint_offer(self.peer, &self.credentials, scope, seal)
                    .await?;
                self.send(CheckpointMessage::Checkpoint {
                    signed: signed.map(Box::new),
                })
                .await
            }
            CheckpointMessage::CheckpointPull {
                scope,
                checkpoint,
                mut after,
                quota,
                window,
            } => {
                if quota > CHECKPOINT_PAGE || !(1..=4).contains(&window) {
                    return Err(denied("native page quota"));
                }
                for index in 0..window {
                    let page = replica
                        .checkpoint_page(
                            self.peer,
                            &self.credentials,
                            scope,
                            checkpoint,
                            after,
                            quota,
                        )
                        .await
                        .inspect_err(|error| {
                            tracing::debug!(
                                scope = %rocky_core::scope_label(&scope),
                                checkpoint = %rocky_core::CheckpointId::from(checkpoint),
                                reason = %error,
                                "checkpoint page refused"
                            );
                        })?;
                    after = page.next;
                    let last = after.is_none() || index + 1 == window || self.budget_low(quota);
                    self.send(CheckpointMessage::CheckpointRows {
                        page: Box::new(page),
                        last,
                    })
                    .await?;
                    if last {
                        break;
                    }
                }
                Ok(())
            }
            _ => Err(denied("unexpected native request")),
        }
    }
}

fn import_span(
    scope: ResourceScope,
    checkpoint: Commitment,
    staged: Option<&(Commitment, Option<Commitment>, bool)>,
) -> tracing::Span {
    tracing::debug_span!(
        "checkpoint_import",
        scope = rocky_core::scope_label(&scope),
        resumed =
            staged.is_some_and(|(staged, cursor, _)| *staged == checkpoint && cursor.is_some()),
        replaced = false,
        cursor_lost = false,
        finished = tracing::field::Empty,
        outcome = tracing::field::Empty,
        reason = tracing::field::Empty
    )
}
fn replaced(
    span: &tracing::Span,
    checkpoint: Commitment,
    staged: Option<&(Commitment, Option<Commitment>, bool)>,
) {
    if let Some((_, cursor, _)) = staged.filter(|(staged, _, _)| *staged != checkpoint) {
        span.record("replaced", true)
            .record("cursor_lost", cursor.is_some());
    }
}
fn finish_import_span<T>(
    span: &tracing::Span,
    result: &Result<T, Error>,
    finished: impl Fn(&T) -> bool,
) {
    span.record("finished", result.as_ref().is_ok_and(finished));
    trace::outcome(span, result);
}

async fn staged_progress<A: RowApplication>(
    replica: &EncryptedReplica<A>,
    scope: ResourceScope,
) -> Result<(Option<Commitment>, bool), Error> {
    Ok(replica
        .rebootstrap_progress(scope)
        .await?
        .map_or((None, false), |(_, cursor, complete)| (cursor, complete)))
}

fn counts_against_checkpoint(error: &Error) -> bool {
    match error {
        Error::Io(_) | Error::Closed => false,
        Error::Rejected(reason) => !reason.starts_with("link "),
        _ => true,
    }
}

#[cfg(test)]
mod format_tests {
    use super::*;
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_parent_checkpoint_offer_with_removed_metadata_is_refused() {
        #[derive(Serialize)]
        enum Parent {
            Checkpoint {
                signed: Option<Box<SignedCheckpoint>>,
                cuts: Vec<()>,
            },
        }
        let bytes = encode(&Parent::Checkpoint {
            signed: None,
            cuts: vec![],
        })
        .unwrap();
        assert!(decode_bounded::<CheckpointMessage>(&bytes, MAX_SECURE_FRAME).is_err());
    }
}
