use super::*;
use crate::replica::checkpoint::DownloadStart;
use crate::replica::roles::MAX_FRONTIER_SCOPES;
use rocky_core::Scope;
use rows::{CatchUp, ScopeSync};

#[derive(Default)]
pub(super) struct PageOrigins {
    sent: KnownOrigins<()>,
    received: KnownOrigins<std::sync::Arc<SignedCheckpoint>>,
    #[cfg(test)]
    after_origin: AfterOrigin,
}

#[cfg(test)]
#[derive(Default)]
enum AfterOrigin {
    #[default]
    SendItsPage,
    Stop,
    TimeOut,
}

struct KnownOrigins<T> {
    oldest_first: std::collections::VecDeque<(Commitment, usize, T)>,
    bytes: usize,
}
impl<T> Default for KnownOrigins<T> {
    fn default() -> Self {
        Self {
            oldest_first: std::collections::VecDeque::new(),
            bytes: 0,
        }
    }
}
impl<T> KnownOrigins<T> {
    fn get(&self, origin: Commitment) -> Option<&T> {
        self.oldest_first
            .iter()
            .find(|(known, _, _)| *known == origin)
            .map(|(_, _, held)| held)
    }
    fn remember_as_the_other_side_does(&mut self, origin: Commitment, bytes: usize, held: T) {
        self.oldest_first.push_back((origin, bytes, held));
        self.bytes += bytes;
        while self.bytes > KNOWN_ORIGIN_BYTES && self.oldest_first.len() > 1 {
            if let Some((_, bytes, _)) = self.oldest_first.pop_front() {
                self.bytes -= bytes;
            }
        }
    }
}

const KNOWN_ORIGIN_BYTES: usize = 2 * MAX_SECURE_FRAME;
const PAGES_PER_STAGING_TRANSACTION: usize = 16;
const FRAME_OVERHEAD: usize = MAX_SECURE_FRAME - SECURE_MESSAGE_BYTES;
const WINDOW_OVERHEAD: usize = 2 * FRAME_OVERHEAD;
pub(super) const CHECKPOINT_PAGE: usize = MAX_SECURE_FRAME - WINDOW_OVERHEAD;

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
        gaps: Vec<rocky_credentials::AuthorMark>,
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
        budget: usize,
    },
    CheckpointOrigin {
        signed: Box<SignedCheckpoint>,
    },
    CheckpointPaused,
    CheckpointRows {
        page: Box<CheckpointPage>,
        last: bool,
    },
}

#[derive(Debug, Default)]
pub struct SealImports {
    pub exhausted: bool,
    pub failed: Vec<(ResourceScope, Error)>,
}
impl SealImports {
    fn failed_for(&self, scope: ResourceScope) -> bool {
        self.failed.iter().any(|(failed, _)| *failed == scope)
    }
    fn all(self) -> Result<bool, Error> {
        match self.failed.into_iter().next() {
            Some((_, error)) if !self.exhausted => Err(error),
            _ => Ok(!self.exhausted),
        }
    }
}

enum Download {
    Exact,
    Import { surface: bool },
}

enum Replacement {
    Installed,
    Skipped,
    Exhausted,
}

impl NativeSession {
    async fn defers_offer<A: RowApplication>(
        &self,
        replica: &EncryptedReplica<A>,
        signed: &SignedCheckpoint,
    ) -> Result<bool, Error> {
        replica
            .defer_competing_checkpoint(signed, self.signing)
            .await
    }
    async fn pull_seal_scope<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        seal: Commitment,
    ) -> Result<Replacement, Error> {
        match replica
            .authorize_held_reader(self.peer, &self.credentials, scope)
            .await
        {
            Ok(()) => {}
            Err(Error::Rejected(_)) => return Ok(Replacement::Skipped),
            Err(error) => return Err(error),
        }
        if !self.try_scoped_holding(replica, &[scope], true).await? {
            return Ok(Replacement::Skipped);
        }
        let Some(signed) = self.offer_at_seal(scope, seal).await? else {
            return Ok(Replacement::Skipped);
        };
        if signed.signer() == replica.node_key() {
            return Ok(Replacement::Skipped);
        }
        if self.defers_offer(replica, &signed).await? {
            return Ok(Replacement::Skipped);
        }
        let checkpoint = signed.id()?;
        let staged = replica.rebootstrap_progress(scope).await?;
        let span = import_span(scope, checkpoint, staged.as_ref());
        let pulled = tracing::Instrument::instrument(
            async {
                if !self
                    .fetch_pages(
                        replica,
                        *signed,
                        staged,
                        Download::Exact,
                        CHECKPOINT_PAGE,
                        &span,
                    )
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
        Ok(if pulled? {
            Replacement::Installed
        } else {
            Replacement::Exhausted
        })
    }
    pub async fn pull_wanted_seals<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<bool, Error> {
        self.pull_wanted_seals_for_scopes(replica, &[]).await?.all()
    }
    pub async fn pull_wanted_seals_for_scopes<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
    ) -> Result<SealImports, Error> {
        let mut imports = SealImports::default();
        let wanted = replica.scheduled_seals().await?;
        let mut supplied = std::collections::BTreeSet::new();
        for (domain, seal, explicit) in &wanted {
            if *explicit && supplied.contains(domain) {
                continue;
            }
            for (scope, wait_for_progress) in replica.scheduled_pull_scopes(*domain, *seal).await? {
                if wait_for_progress && !supplied.contains(domain) {
                    continue;
                }
                if !(scopes.is_empty() || scopes.contains(&scope)) || imports.failed_for(scope) {
                    continue;
                }
                match self.pull_seal_scope(replica, scope, *seal).await {
                    Ok(Replacement::Installed) => {
                        if *explicit {
                            supplied.insert(*domain);
                        }
                    }
                    Ok(Replacement::Skipped) => {}
                    Ok(Replacement::Exhausted) => {
                        imports.exhausted = true;
                        return Ok(imports);
                    }
                    Err(error) if fails_only_its_table(&error) => {
                        imports.failed.push((scope, error));
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        let domains: std::collections::BTreeSet<Scope> = wanted
            .into_iter()
            .map(|(domain, _, _)| domain)
            .chain(replica.followed_bookmark().await.map(|(domain, _)| domain))
            .collect();
        for domain in domains {
            replica.finish_seal_rebootstrap(domain).await?;
        }
        Ok(imports)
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
        self.rebootstrap_scopes_at_seals(replica, &[]).await?.all()
    }
    pub async fn rebootstrap_scopes_at_seals<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
    ) -> Result<SealImports, Error> {
        let mut imports = SealImports::default();
        let Some((domain, _)) = replica.followed_bookmark().await else {
            return Ok(imports);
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
            return Ok(imports);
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
        for need in needs {
            let scope = need.scope;
            let empty_only = empty_bases.contains(&scope);
            match self
                .rebootstrap_need(replica, &shared, need, empty_only)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    imports.exhausted = true;
                    return Ok(imports);
                }
                Err(Error::Application(cause)) if cause.is::<super::LastCopyKept>() => {}
                Err(error) if fails_only_its_table(&error) => imports.failed.push((scope, error)),
                Err(error) => return Err(error),
            }
        }
        replica.finish_seal_rebootstrap(domain).await?;
        Ok(imports)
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
            if self.defers_offer(replica, &signed).await?
                || replica.keeps_its_lost_base(scope, Some(&signed)).await?
            {
                return Ok(true);
            }
            return Ok(self
                .import_within(replica, signed, CHECKPOINT_PAGE, false)
                .await?
                .is_some());
        }
        if empty_only {
            return Ok(true);
        }
        if shared && let Some(seal) = need.alignment {
            let at_seal = self.offer_at_seal(scope, seal).await?;
            return self.import_repair(replica, scope, at_seal).await;
        }
        match need.replay {
            FrameReplay::Local => replica.replay_at_tip(scope, None).await?,
            FrameReplay::Peers if shared => {
                if replica.imports_directly(scope).await {
                    return Ok(true);
                }
                let tip = replica.followed_tip().await;
                if !self.can_replay_from_peer(replica, scope).await? {
                    return self.import_repair(replica, scope, None).await;
                }
                if replica.keeps_its_lost_base(scope, None).await? {
                    return self.import_repair(replica, scope, None).await;
                }
                replica.replay_at_tip(scope, Some(tip)).await?
            }
            FrameReplay::Peers | FrameReplay::Never => {}
        }
        Ok(true)
    }
    async fn import_repair<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        at_seal: Option<Box<SignedCheckpoint>>,
    ) -> Result<bool, Error> {
        let signed = match at_seal {
            Some(signed) => signed,
            None => match self.checkpoint_offer(replica, scope).await? {
                Some(signed) => signed,
                None => return Ok(true),
            },
        };
        let checkpoint = signed.id()?;
        if replica.import_failures(scope, checkpoint).await? >= crate::IMPORT_ATTEMPTS
            || replica.unlisted_repair(&signed).await? != crate::replica::UnlistedRepair::Allowed
            || self.defers_offer(replica, &signed).await?
            || replica.keeps_its_lost_base(scope, Some(&signed)).await?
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
        let replacement = self.replace_with_offered(replica, signed, &listed).await?;
        Ok(!matches!(replacement, Replacement::Exhausted))
    }
    pub async fn replace_outdated_bases<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<SealImports, Error> {
        let mut imports = SealImports::default();
        let answers = self.ask_for_placements(replica, &[]).await?;
        let Some((domain, _)) = replica.followed_bookmark().await else {
            return Ok(imports);
        };
        if answers.is_empty() {
            return Ok(imports);
        }
        let mut outdated = replica.tables_short_of_the_next_seal(domain).await?;
        outdated.retain(|table| {
            answers
                .iter()
                .any(|answer| answer.proves_absent(table.author, table.first_missing))
        });
        let scopes: Vec<_> = outdated.iter().map(|table| table.scope).collect();
        let shared = replica
            .peer_holds(self.peer, &self.credentials, &scopes)
            .await?;
        let proven = self.proven_scopes(replica, shared, false).await?;
        outdated.retain(|table| proven.contains(&table.scope));
        if outdated.is_empty() {
            return Ok(imports);
        }
        let outdated: Vec<_> = replica
            .dependency_graph(outdated, |table| table.scope)
            .await?
            .into_iter()
            .flat_map(|node| node.items)
            .collect();
        let scopes: Vec<_> = outdated.iter().map(|table| table.scope).collect();
        let offers = self.checkpoint_offers_in_batches(replica, &scopes).await?;
        let mut installed = Vec::new();
        for (table, offer) in outdated.iter().zip(offers) {
            let Ok(Some(signed)) = offer else {
                continue;
            };
            let seal = signed.statement.seal;
            match self
                .replace_with_offered(replica, signed, &table.listed)
                .await
            {
                Ok(Replacement::Installed) => installed.extend(seal),
                Ok(Replacement::Skipped) => {}
                Ok(Replacement::Exhausted) => {
                    imports.exhausted = true;
                    return Ok(imports);
                }
                Err(error) if fails_only_its_table(&error) => {
                    imports.failed.push((table.scope, error));
                }
                Err(error) => return Err(error),
            }
        }
        if !installed.is_empty() && imports.failed.is_empty() {
            self.ask_for_placements(replica, &installed).await?;
        }
        Ok(imports)
    }
    async fn replace_with_offered<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        signed: Box<SignedCheckpoint>,
        listed: &[Commitment],
    ) -> Result<Replacement, Error> {
        if !listed.contains(&signed.id()?)
            || !replica.quarantine_replacement_allowed(&signed).await?
            || self.defers_offer(replica, &signed).await?
            || replica
                .keeps_its_lost_base(signed.statement.scope, Some(&signed))
                .await?
        {
            return Ok(Replacement::Skipped);
        }
        match self
            .import_within(replica, signed, CHECKPOINT_PAGE, false)
            .await
        {
            Ok(Some(_)) => Ok(Replacement::Installed),
            Ok(None) => Ok(Replacement::Exhausted),
            Err(error) if super::refuses_candidate(&error) => Ok(Replacement::Skipped),
            Err(error) => Err(error),
        }
    }
    async fn can_replay_from_peer<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        self.ensure_holding(replica, &[scope]).await?;
        self.send(CheckpointMessage::Pruned { scope, after: None })
            .await?;
        let (page, gaps) = match self.reply::<CheckpointMessage>().await {
            Ok(CheckpointMessage::PrunedLogs { page, gaps }) => (page, gaps),
            Ok(_) => return Err(denied("unexpected pruned_prefix response")),
            Err(Error::Application(cause))
                if cause.downcast_ref::<RequestRefusal>() == Some(&RequestRefusal::Unavailable) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        if page.scope != scope {
            return Err(denied("pruned_prefix outside subscription"));
        }
        Ok(page.logs.is_empty()
            && self.follows_same_tip(replica).await
            && replica.covers_history_gaps(scope, &gaps).await?)
    }
    pub async fn offered_rows<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
    ) -> Result<Vec<Result<Option<(Commitment, u64)>, Error>>, Error> {
        self.ensure_holding(replica, scopes).await?;
        let mut offered = Vec::with_capacity(scopes.len());
        for signed in self.checkpoint_offers_in_batches(replica, scopes).await? {
            offered.push(match signed {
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
        Ok(offered)
    }
    async fn checkpoint_offers_in_batches<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
    ) -> Result<Vec<Result<Option<Box<SignedCheckpoint>>, Error>>, Error> {
        let mut remaining = scopes;
        let mut batch_size = MAX_FRONTIER_SCOPES;
        let mut offers = Vec::with_capacity(scopes.len());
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
            for reply in replies {
                offers.push(match reply {
                    Ok(Some(signed)) if !replica.takes_offer(&signed).await? => Ok(None),
                    reply => reply,
                });
            }
            remaining = rest;
        }
        Ok(offers)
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
    async fn offer_at_seal(
        &mut self,
        scope: ResourceScope,
        seal: Commitment,
    ) -> Result<Option<Box<SignedCheckpoint>>, Error> {
        self.send(CheckpointMessage::SealOffer { scope, seal })
            .await?;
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
        if signed
            .as_ref()
            .is_some_and(|signed| signed.statement.seal != Some(seal))
        {
            return Err(denied("the peer offers another seal's checkpoint"));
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
                if !self
                    .fetch_pages(
                        replica,
                        *signed,
                        staged,
                        Download::Import { surface },
                        quota,
                        &span,
                    )
                    .await?
                {
                    return Ok(None);
                }
                Ok(Some(replica.finish_import(scope, surface).await?))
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
        signed: SignedCheckpoint,
        staged: Option<(Commitment, Option<Commitment>, bool)>,
        target: Download,
        quota: usize,
        span: &tracing::Span,
    ) -> Result<bool, Error> {
        if !(4096..=CHECKPOINT_PAGE).contains(&quota) {
            return Err(denied("native page quota"));
        }
        let scope = signed.statement.scope;
        let checkpoint = signed.id()?;
        let progress = match staged {
            Some((known, cursor, complete)) if known == checkpoint => (cursor, complete),
            _ => {
                let first = if matches!(staged, Some((_, Some(_), _)))
                    && replica.displaces_download(&signed).await?
                {
                    if self.checkpoint_window(quota) == 0 {
                        return Ok(false);
                    }
                    self.request_checkpoint_pages(scope, checkpoint, None, quota, 1)
                        .await?;
                    let mut left = 1;
                    let Some(page) = self.next_checkpoint_page(&mut left).await? else {
                        return Ok(false);
                    };
                    replica.verify_replacement_page(&signed, &page).await?;
                    Some(*page)
                } else {
                    None
                };
                match target {
                    Download::Exact => {
                        replica
                            .prepare_seal_pull(signed, DownloadStart::Resume)
                            .await?
                    }
                    Download::Import { surface } => {
                        replica
                            .begin_import(signed, surface, DownloadStart::Resume)
                            .await?
                    }
                }
                let progress = staged_progress(replica, scope).await?;
                if progress.0.is_none() {
                    replaced(span, checkpoint, staged.as_ref());
                }
                if let Some(first) = first
                    && progress == (None, false)
                {
                    let next = first.next;
                    self.stage_received_pages(replica, vec![first]).await?;
                    (next, next.is_none())
                } else {
                    progress
                }
            }
        };
        let mut received = Vec::new();
        let pulled = self
            .pull_pages(replica, (scope, checkpoint), progress, quota, &mut received)
            .await;
        let staged = self.stage_received_pages(replica, received).await;
        let pulled = pulled?;
        staged?;
        Ok(pulled)
    }
    async fn request_checkpoint_pages(
        &mut self,
        scope: ResourceScope,
        checkpoint: Commitment,
        after: Option<Commitment>,
        quota: usize,
        window: u8,
    ) -> Result<(), Error> {
        self.send(CheckpointMessage::CheckpointPull {
            scope,
            checkpoint,
            after,
            quota,
            window,
            budget: self.remaining.saturating_sub(WINDOW_OVERHEAD),
        })
        .await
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
                self.request_checkpoint_pages(scope, checkpoint, after, quota, window)
                    .await?;
                left = window;
            }
            let Some(page) = self.next_checkpoint_page(&mut left).await? else {
                return Ok(false);
            };
            if page.scope != scope || page.checkpoint != checkpoint || page.after != after {
                self.skip_requested_pages(left).await?;
                return Err(denied("checkpoint page outside request"));
            }
            if left > 0 && page.next.is_none() {
                self.skip_requested_pages(left).await?;
                return Err(denied("checkpoint window outside request"));
            }
            (after, complete) = (page.next, page.next.is_none());
            received.push(*page);
            let next_window = self.checkpoint_window(quota);
            if left == 0 && !complete && next_window > 0 {
                self.request_checkpoint_pages(scope, checkpoint, after, quota, next_window)
                    .await?;
                left = next_window;
            }
            if (complete || received.len() >= PAGES_PER_STAGING_TRANSACTION)
                && let Err(error) = self
                    .stage_received_pages(replica, std::mem::take(received))
                    .await
            {
                self.skip_requested_pages(left).await.inspect_err(|_| {
                    tracing::debug!(reason = %error, "staging failed before the checkpoint window was interrupted");
                })?;
                return Err(error);
            }
        }
        Ok(true)
    }
    async fn stage_received_pages<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        pages: Vec<CheckpointPage>,
    ) -> Result<(), Error> {
        let Some(first) = pages.first() else {
            return Ok(());
        };
        let (scope, checkpoint) = (first.scope, first.checkpoint);
        replica.stage_checkpoint_pages(pages).await?;
        replica
            .remember_import_source(scope, checkpoint, self.peer)
            .await;
        Ok(())
    }
    async fn next_checkpoint_page(
        &mut self,
        left: &mut u8,
    ) -> Result<Option<Box<CheckpointPage>>, Error> {
        let _page = self.transfer.start();
        let mut message = self.answered().await?;
        let source = match message {
            Message::Checkpoints(CheckpointMessage::CheckpointPaused) => {
                *left = 0;
                return Ok(None);
            }
            Message::Checkpoints(CheckpointMessage::CheckpointOrigin { signed }) => {
                self.transfer.advance();
                message = self.answered().await?;
                Some(signed)
            }
            _ => None,
        };
        let Message::Checkpoints(CheckpointMessage::CheckpointRows { mut page, last }) = message
        else {
            return Err(denied("link interrupted the checkpoint window"));
        };
        if let Some(source) = source {
            if page.origin == page.checkpoint
                || source.id()? != page.origin
                || self.page_origins.received.get(page.origin).is_some()
            {
                return Err(denied("unexpected checkpoint origin"));
            }
            let bytes = source.to_bytes()?.len();
            self.page_origins.received.remember_as_the_other_side_does(
                page.origin,
                bytes,
                source.into(),
            );
        }
        page.source = match page.origin == page.checkpoint {
            true => None,
            false => Some(
                self.page_origins
                    .received
                    .get(page.origin)
                    .ok_or_else(|| denied("checkpoint origin missing before page"))?
                    .clone(),
            ),
        };
        *left = match (last, *left) {
            (true, _) => 0,
            (false, remaining) if remaining > 1 => remaining - 1,
            _ => return Err(denied("link exceeded the checkpoint window")),
        };
        Ok(Some(page))
    }
    async fn skip_requested_pages(&mut self, mut left: u8) -> Result<(), Error> {
        while left > 0 {
            match self.next_checkpoint_page(&mut left).await {
                Ok(_) => {}
                Err(Error::Application(cause)) if cause.is::<RequestRefusal>() => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    fn checkpoint_window(&self, quota: usize) -> u8 {
        if self.budget_low(quota) {
            return 0;
        }
        ((self.remaining.saturating_sub(64 * 1024) / (quota + WINDOW_OVERHEAD)).min(4)) as u8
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
    pub(crate) async fn serve_until_origin<A: RowApplication>(
        mut self,
        replica: &EncryptedReplica<A>,
    ) {
        self.page_origins.after_origin = AfterOrigin::Stop;
        while self.sent_counts.checkpoint_origins == 0 {
            self.serve_once(replica).await.unwrap();
        }
        assert_eq!(self.sent_counts.checkpoint_pages, 0);
        self.close().await.unwrap();
    }
    #[cfg(test)]
    pub(crate) async fn serve_timing_out_after_the_first_origin<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) {
        self.page_origins.after_origin = AfterOrigin::TimeOut;
        self.serve(replica).await.unwrap();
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
        self.meet_on_one_tip(replica).await?;
        match self.sync_scope_on_one_tip(replica, scope, quota).await {
            Err(error) => {
                self.meet_again_after(replica, error).await?;
                self.sync_scope_on_one_tip(replica, scope, quota).await
            }
            synced => synced,
        }
    }

    async fn sync_scope_on_one_tip<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scope: ResourceScope,
        quota: usize,
    ) -> Result<ScopeSync, Error> {
        let held_exhausted = if !replica.has_listed_statements().await? {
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
                let (page, gaps) = replica
                    .history_page(self.peer, &self.credentials, scope, after)
                    .await?;
                self.send(CheckpointMessage::PrunedLogs { page, gaps })
                    .await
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
                    .requested_seal_checkpoint(self.peer, &self.credentials, scope, seal)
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
                budget,
            } => {
                if quota > CHECKPOINT_PAGE || !(1..=4).contains(&window) {
                    return Err(denied("native page quota"));
                }
                let start = self.remaining;
                let credit = budget.min(start);
                for index in 0..window {
                    let mut page = replica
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
                    let source = page
                        .source
                        .take()
                        .filter(|_| self.page_origins.sent.get(page.origin).is_none());
                    let source_bytes = match source.as_deref() {
                        Some(source) => Some(source.to_bytes()?.len()),
                        None => None,
                    };
                    let proof_bytes = source_bytes.map_or(0, |bytes| bytes + FRAME_OVERHEAD);
                    let left = credit.saturating_sub(start - self.remaining);
                    if left < quota + proof_bytes + FRAME_OVERHEAD {
                        self.send(CheckpointMessage::CheckpointPaused).await?;
                        break;
                    }
                    if let Some(source) = source {
                        self.send(CheckpointMessage::CheckpointOrigin {
                            signed: Box::new(std::sync::Arc::unwrap_or_clone(source)),
                        })
                        .await?;
                        #[cfg(test)]
                        match std::mem::take(&mut self.page_origins.after_origin) {
                            AfterOrigin::SendItsPage => {}
                            AfterOrigin::Stop => {
                                self.flush().await?;
                                break;
                            }
                            AfterOrigin::TimeOut => {
                                return Err(super::link::timed_out("request lifetime timeout"));
                            }
                        }
                    }
                    after = page.next;
                    let origin = page.origin;
                    let last = after.is_none() || index + 1 == window || self.budget_low(quota);
                    self.send(CheckpointMessage::CheckpointRows {
                        page: Box::new(page),
                        last,
                    })
                    .await?;
                    if let Some(bytes) = source_bytes {
                        self.page_origins
                            .sent
                            .remember_as_the_other_side_does(origin, bytes, ());
                    }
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

fn fails_only_its_table(error: &Error) -> bool {
    counts_against_checkpoint(error)
        && match error {
            Error::Storage(_)
            | Error::Durability(_)
            | Error::Rollback { .. }
            | Error::RetryExhausted => false,
            Error::Rejected(reason) => reason != super::BUDGET_EXHAUSTED,
            _ => true,
        }
}

pub fn counts_against_checkpoint(error: &Error) -> bool {
    if super::refuses_candidate(error) {
        return false;
    }
    match error {
        Error::Application(cause) => !cause.is::<super::link::LinkEnded>(),
        Error::Io(_) | Error::Closed => false,
        Error::Rejected(reason) => !reason.starts_with("link "),
        _ => true,
    }
}

#[cfg(test)]
mod format_tests {
    use super::*;
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_stalled_checkpoint_fragment_expires_even_with_working_signals() {
        use link::channels::Packet;

        let channels = link::channels::tests::channels();
        let mut client = channels.handle.open().await.unwrap();
        let scope = crate::tests::Fixture::new().public;
        client
            .request_checkpoint_pages(scope, [1; 32], None, CHECKPOINT_PAGE, 4)
            .await
            .unwrap();
        let packet = |packet| link::Frame {
            channel: 2,
            through: Vec::new(),
            direction: false,
            message: link::Message::Channel(packet),
        };
        let start = tokio::time::Instant::now();
        let never_finish = async {
            loop {
                tokio::time::sleep(WORKING_INTERVAL).await;
                let next = if start.elapsed() == REQUEST_LIMIT / 2 {
                    Packet::Data {
                        generation: 0,
                        bytes: vec![1; IO_CHUNK],
                        last: false,
                    }
                } else {
                    Packet::Working { generation: 0 }
                };
                channels.accept(packet(next)).unwrap();
            }
        };
        let mut left = 4;
        let result = tokio::select! {
            biased;
            result = client.next_checkpoint_page(&mut left) => result,
            () = never_finish => unreachable!(),
            () = tokio::time::sleep(REQUEST_LIMIT * 2) => panic!("a partial page never expired"),
        };
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        assert_eq!(start.elapsed(), REQUEST_LIMIT + REQUEST_LIMIT / 2);
        let SessionIo::Channel(io) = &client.stream else {
            panic!("channel")
        };
        assert!(io.require_open().is_err());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn both_sides_forget_the_same_origins_and_keep_the_newest_oversized_one() {
        let (mut sent, mut received) = (KnownOrigins::default(), KnownOrigins::default());
        let quarter = KNOWN_ORIGIN_BYTES / 4;
        let sizes = [
            quarter,
            quarter,
            quarter,
            quarter,
            1,
            2 * KNOWN_ORIGIN_BYTES,
        ];
        let kept = [
            vec![0],
            vec![0, 1],
            vec![0, 1, 2],
            vec![0, 1, 2, 3],
            vec![1, 2, 3, 4],
            vec![5],
        ];
        for ((origin, bytes), kept) in (0u8..).zip(sizes).zip(kept) {
            sent.remember_as_the_other_side_does([origin; 32], bytes, ());
            received.remember_as_the_other_side_does([origin; 32], bytes, origin);
            for known in 0..6 {
                assert_eq!(sent.get([known; 32]).is_some(), kept.contains(&known));
                assert_eq!(
                    received.get([known; 32]).copied(),
                    kept.contains(&known).then_some(known)
                );
            }
        }
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn an_ended_session_or_a_failing_store_ends_the_pass_instead_of_one_table() {
        use crate::network::link::{self, LinkEnded};
        for everywhere in [
            link::ended(LinkEnded::Link),
            link::timed_out("request lifetime timeout"),
            Error::Closed,
            denied(crate::network::BUDGET_EXHAUSTED),
            Error::Durability("the disk is full".into()),
            Error::RetryExhausted,
        ] {
            assert!(!fails_only_its_table(&everywhere), "{everywhere}");
        }
        for one_table in [
            Error::Application(Box::new(crate::network::CheckpointSourceChanged)),
            Error::Corrupt("checkpoint rows differ from the signed checkpoint".into()),
            denied("checkpoint page outside request"),
        ] {
            assert!(fails_only_its_table(&one_table), "{one_table}");
        }
    }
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
