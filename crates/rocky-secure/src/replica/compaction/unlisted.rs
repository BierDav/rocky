use super::*;
use rocky_core::FrameReplay;

const CANDIDATES: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlistedCandidate {
    pub scope: ResourceScope,
    pub seal: Option<Commitment>,
    pub checkpoint: Commitment,
    pub signer: PublicKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnlistedRepair {
    Refused,
    AwaitsApproval,
    Allowed,
}

struct Held {
    signed: SignedCheckpoint,
    repair: bool,
    arrived: u64,
}

#[derive(Default)]
pub(in crate::replica) struct UnlistedGate {
    lists: bool,
    held: BTreeMap<ResourceScope, BTreeMap<Commitment, Held>>,
    approved: BTreeSet<Commitment>,
    arrivals: u64,
}

impl UnlistedGate {
    pub(in crate::replica) fn listing(lists: bool) -> Self {
        Self {
            lists,
            ..Self::default()
        }
    }
}

pub(in crate::replica) enum InstallGate {
    Allowed,
    HeldBack,
    LastCopy,
    NoLongerRepairs,
}
impl InstallGate {
    pub(in crate::replica) fn refusal(&self) -> Option<Error> {
        match self {
            Self::Allowed => None,
            Self::HeldBack => Some(Error::Application(Box::new(
                crate::network::CheckpointHeldBack,
            ))),
            Self::LastCopy => Some(Error::Application(Box::new(crate::network::LastCopyKept))),
            Self::NoLongerRepairs => Some(Error::Application(Box::new(
                crate::network::CheckpointNoLongerRepairs,
            ))),
        }
    }
}

impl<A: RowApplication> Inner<A> {
    fn listed_checkpoint(&self, signed: &SignedCheckpoint) -> Result<bool, Error> {
        let statement = &signed.statement;
        let (Some(graph), Some(seal)) = (self.graphs.get(&statement.scope.domain), statement.seal)
        else {
            return Ok(false);
        };
        let checkpoint = signed.id()?;
        Ok(graph
            .checkpoints_at(seal)
            .map_err(credential)?
            .iter()
            .any(|record| {
                record.statement.checkpoint == checkpoint
                    && record.statement.table == statement.scope
            }))
    }
    fn hold_unlisted(&mut self, signed: &SignedCheckpoint, repair: bool) -> Result<(), Error> {
        let gate = &mut self.unlisted;
        gate.arrivals += 1;
        let held = gate.held.entry(signed.statement.scope).or_default();
        let id = signed.id()?;
        let repair = repair || held.get(&id).is_some_and(|known| known.repair);
        held.insert(
            id,
            Held {
                signed: signed.clone(),
                repair,
                arrived: gate.arrivals,
            },
        );
        while held.len() > CANDIDATES {
            let oldest = held
                .iter()
                .min_by_key(|(_, held)| held.arrived)
                .map(|(id, _)| *id);
            held.retain(|id, _| Some(*id) != oldest);
        }
        self.readiness.invalidate();
        Ok(())
    }
    pub(in crate::replica) fn lists_checkpoints(&self) -> bool {
        self.unlisted.lists
    }
    async fn release_unlisted(&mut self, scope: ResourceScope) -> Result<(), Error> {
        if !self.unlisted.held.contains_key(&scope) {
            return Ok(());
        }
        let frontier = self.frontier(scope).await?;
        let caught_up = |held: &Held| {
            held.signed.statement.frontier.iter().all(|position| {
                frontier
                    .log(position.author)
                    .is_some_and(|log| log.held > position.sequence)
            })
        };
        let gate = &mut self.unlisted;
        if let Some(held) = gate.held.get_mut(&scope) {
            let approved = &mut gate.approved;
            held.retain(|id, held| {
                let keep = held.repair || !caught_up(held);
                if !keep {
                    approved.remove(id);
                }
                keep
            });
            if held.is_empty() {
                gate.held.remove(&scope);
            }
        }
        self.readiness.invalidate();
        Ok(())
    }
    pub(in crate::replica) fn installed_unlisted(
        &mut self,
        scope: ResourceScope,
        checkpoint: Commitment,
    ) {
        for id in self
            .unlisted
            .held
            .remove(&scope)
            .into_iter()
            .flat_map(|held| held.into_keys())
        {
            self.unlisted.approved.remove(&id);
        }
        self.unlisted.approved.remove(&checkpoint);
        self.readiness.invalidate();
    }
    pub(in crate::replica) async fn install_gate(
        &mut self,
        signed: &SignedCheckpoint,
        holds: bool,
        surface: bool,
    ) -> Result<InstallGate, Error> {
        self.install_gate_at(signed, holds, surface, now()?).await
    }
    pub(in crate::replica) async fn install_gate_at(
        &mut self,
        signed: &SignedCheckpoint,
        holds: bool,
        surface: bool,
        time: u64,
    ) -> Result<InstallGate, Error> {
        let gate = self.repair_gate_at(signed, holds, surface, time).await?;
        let scope = signed.statement.scope;
        if matches!(gate, InstallGate::Allowed)
            && self.would_drop_a_last_copy(scope, Some(signed)).await?
        {
            return Ok(InstallGate::LastCopy);
        }
        Ok(gate)
    }
    async fn repair_gate_at(
        &mut self,
        signed: &SignedCheckpoint,
        holds: bool,
        surface: bool,
        time: u64,
    ) -> Result<InstallGate, Error> {
        if !self.quarantine_replacement_allowed(signed, time).await? {
            return Ok(InstallGate::NoLongerRepairs);
        }
        let need = self.seal_need_at(signed.statement.scope, time).await?;
        let alignment = need.as_ref().and_then(|need| need.alignment);
        if signed.signer() == self.config.node.public_key()
            && (alignment.is_none() || alignment != signed.statement.seal)
            && !self.lost_its_base(signed.statement.scope).await?
        {
            return Ok(InstallGate::NoLongerRepairs);
        }
        if let Some(minimum) = alignment
            && !self.reaches_alignment(signed, minimum)?
        {
            return Ok(InstallGate::NoLongerRepairs);
        }
        if self.owns_key(signed.signer()) {
            return Ok(InstallGate::Allowed);
        }
        let need =
            need.filter(|need| need.replay == FrameReplay::Peers || need.alignment.is_some());
        if need.is_some()
            && !self.listed_checkpoint(signed)?
            && !self.repair_clears(signed, false, time).await?
        {
            return Ok(InstallGate::NoLongerRepairs);
        }
        if !self.waits_for_approval(signed, holds, time).await? {
            return Ok(InstallGate::Allowed);
        }
        if need.is_some() || surface {
            self.hold_unlisted(signed, need.is_some())?;
        }
        Ok(InstallGate::HeldBack)
    }
    async fn waits_for_approval(
        &self,
        signed: &SignedCheckpoint,
        holds: bool,
        time: u64,
    ) -> Result<bool, Error> {
        Ok(holds
            && self.unlisted.lists
            && !self.listed_checkpoint(signed)?
            && !self.approved(signed, time).await?)
    }
    async fn approved(&self, signed: &SignedCheckpoint, time: u64) -> Result<bool, Error> {
        Ok(self.unlisted.approved.contains(&signed.id()?)
            && self.usable(signed, true, time).await?)
    }
    pub(in crate::replica) async fn holds_scope(
        &self,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        match self.find_scope_id(scope).await? {
            Some(id) => self.holds_anything(scope, id).await,
            None => Ok(false),
        }
    }
    async fn repairs_seal_need_at(
        &self,
        signed: &SignedCheckpoint,
        time: u64,
    ) -> Result<bool, Error> {
        let Some(need) = self.seal_need_at(signed.statement.scope, time).await? else {
            return Ok(false);
        };
        let eligible = match need.alignment {
            Some(minimum) if self.owns_key(signed.signer()) => {
                return Ok(signed.statement.seal == Some(minimum)
                    && self.sealed_on_path(&signed.statement)?
                    && self.usable(signed, true, time).await?);
            }
            Some(minimum) => self.reaches_alignment(signed, minimum)?,
            None => need.replay == FrameReplay::Peers,
        };
        Ok(eligible && self.repair_clears(signed, true, time).await?)
    }
    pub(in crate::replica) fn reaches_alignment(
        &self,
        signed: &SignedCheckpoint,
        minimum: Commitment,
    ) -> Result<bool, Error> {
        let domain = signed.statement.scope.domain;
        let Some(seal) = signed.statement.seal else {
            return Ok(false);
        };
        Ok(
            matches!((self.path_index(domain, seal)?, self.path_index(domain, minimum)?),
            (Some(at), Some(cut)) if at >= cut),
        )
    }
    async fn repair_clears(
        &self,
        signed: &SignedCheckpoint,
        newer: bool,
        time: u64,
    ) -> Result<bool, Error> {
        let statement = &signed.statement;
        let domain = statement.scope.domain;
        let Some(seal) = statement.seal else {
            return Ok(false);
        };
        if !self.graphs.contains_key(&domain)
            || self.owns_key(signed.signer())
            || !self.sealed_on_path(statement)?
        {
            return Ok(false);
        }
        let Some(at) = self.path_index(domain, seal)? else {
            return Ok(false);
        };
        if let Some(last) = self.newest_finalized(domain).await?
            && self
                .path_index(domain, last.seal)?
                .is_some_and(|last| at < last)
        {
            return Ok(false);
        }
        self.usable(signed, newer, time).await
    }
    async fn usable(
        &self,
        signed: &SignedCheckpoint,
        newer: bool,
        time: u64,
    ) -> Result<bool, Error> {
        let statement = &signed.statement;
        let (scope, domain) = (statement.scope, statement.scope.domain);
        let id = self.find_scope_id(scope).await?;
        if newer
            && let Some(id) = id
            && let Some(base) = self.base_seal(id).await?
        {
            let Some(seal) = statement.seal else {
                return Ok(false);
            };
            if self.base_lineage(domain, base)?.contains(&seal) {
                return Ok(false);
            }
        }
        let usable = async {
            self.verify_import_statement_at(signed, time).await?;
            if !statement.no_frames() {
                super::super::identity::check_node_chain(signed.credentials())?;
            }
            if let Some(id) = id {
                self.check_frontier(id, signed).await?;
            }
            Ok(())
        }
        .await;
        match usable {
            Ok(()) => Ok(true),
            Err(Error::Rejected(_) | Error::Protocol(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }
    fn base_lineage(&self, domain: Scope, base: Commitment) -> Result<Vec<Commitment>, Error> {
        let graph = self.graph_for(domain)?;
        let Ok(sealed) = graph.seal_by_id(base) else {
            return Ok(vec![base]);
        };
        let mut lineage = tip_path_seals(graph, sealed.statement.tip)?;
        if lineage
            .last()
            .is_some_and(|last| last.statement.tip == sealed.statement.tip)
        {
            lineage.pop();
        }
        let mut ids = lineage
            .iter()
            .map(|seal| seal.id().map_err(credential))
            .collect::<Result<Vec<_>, _>>()?;
        ids.push(base);
        Ok(ids)
    }
    async fn unlisted_repair(
        &mut self,
        signed: &SignedCheckpoint,
    ) -> Result<UnlistedRepair, Error> {
        let scope = signed.statement.scope;
        let time = now()?;
        if !self.repairs_seal_need_at(signed, time).await?
            || !self.quarantine_replacement_allowed(signed, time).await?
        {
            return Ok(UnlistedRepair::Refused);
        }
        let holds = self.holds_scope(scope).await?;
        if !self.owns_key(signed.signer()) && self.waits_for_approval(signed, holds, time).await? {
            self.hold_unlisted(signed, true)?;
            return Ok(UnlistedRepair::AwaitsApproval);
        }
        Ok(UnlistedRepair::Allowed)
    }
    pub(in crate::replica) async fn unlisted_candidates(
        &self,
        domain: Scope,
    ) -> Result<Vec<UnlistedCandidate>, Error> {
        let time = now()?;
        let mut candidates = Vec::new();
        for (scope, held) in &self.unlisted.held {
            if scope.domain != domain {
                continue;
            }
            for (checkpoint, held) in held {
                let applies = match held.repair {
                    true => self.repairs_seal_need_at(&held.signed, time).await?,
                    false => {
                        self.unlisted.lists
                            && !self.listed_checkpoint(&held.signed)?
                            && self.usable(&held.signed, true, time).await?
                    }
                };
                if applies {
                    candidates.push(UnlistedCandidate {
                        scope: *scope,
                        seal: held.signed.statement.seal,
                        checkpoint: *checkpoint,
                        signer: held.signed.signer(),
                    });
                }
            }
        }
        Ok(candidates)
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn set_lists_checkpoints(&self, lists: bool) {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.unlisted.lists = lists;
    }
    pub async fn approve_recovery_from(
        &self,
        domain: Scope,
        issuers: &[PublicKey],
    ) -> Result<bool, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut added = false;
        for candidate in inner.unlisted_candidates(domain).await? {
            if candidate.seal.is_some() && issuers.contains(&candidate.signer) {
                added |= inner.unlisted.approved.insert(candidate.checkpoint);
            }
        }
        Ok(added)
    }
    pub async fn approve_checkpoint(&self, checkpoint: Commitment) -> Result<bool, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut named = false;
        for domain in inner.graphs.keys().copied().collect::<Vec<_>>() {
            named |= inner
                .unlisted_candidates(domain)
                .await?
                .iter()
                .any(|candidate| candidate.checkpoint == checkpoint);
        }
        if named {
            inner.unlisted.approved.insert(checkpoint);
        }
        Ok(named)
    }
    pub(crate) async fn release_unlisted(&self, scope: ResourceScope) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.release_unlisted(scope).await
    }
    pub async fn lists_checkpoints(&self) -> bool {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .unlisted
            .lists
    }
    pub async fn unlisted_checkpoint_candidates(
        &self,
        domain: Scope,
    ) -> Result<Vec<UnlistedCandidate>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.unlisted_candidates(domain).await
    }
    #[cfg(test)]
    pub(crate) async fn hold_unlisted_for_test(&self, signed: &SignedCheckpoint) {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.hold_unlisted(signed, false).unwrap();
    }
    #[cfg(test)]
    pub(crate) async fn held_unlisted_for_test(&self, scope: ResourceScope) -> Vec<Commitment> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner
            .unlisted
            .held
            .get(&scope)
            .map(|held| held.keys().copied().collect())
            .unwrap_or_default()
    }
    pub(crate) async fn unlisted_repair(
        &self,
        signed: &SignedCheckpoint,
    ) -> Result<UnlistedRepair, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.unlisted_repair(signed).await
    }
}
