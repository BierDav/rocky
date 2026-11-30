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
}

#[derive(Default)]
pub(in crate::replica) struct UnlistedGate {
    lists: bool,
    held: BTreeMap<ResourceScope, BTreeMap<Commitment, Held>>,
    approved: BTreeSet<Commitment>,
    repairs: BTreeMap<ResourceScope, Commitment>,
}

impl UnlistedGate {
    fn hold(&mut self, signed: &SignedCheckpoint, repair: bool) -> Result<(), Error> {
        let held = self.held.entry(signed.statement.scope).or_default();
        held.insert(
            signed.id()?,
            Held {
                signed: signed.clone(),
                repair,
            },
        );
        while held.len() > CANDIDATES {
            held.pop_last();
        }
        Ok(())
    }
    pub(in crate::replica) fn repairing(
        &self,
        scope: ResourceScope,
        checkpoint: Commitment,
    ) -> bool {
        self.repairs.get(&scope) == Some(&checkpoint)
    }
    pub(in crate::replica) fn abandon(&mut self, scope: ResourceScope) {
        self.repairs.remove(&scope);
    }
    pub(in crate::replica) fn installed(&mut self, scope: ResourceScope, checkpoint: Commitment) {
        self.held.remove(&scope);
        self.repairs.remove(&scope);
        self.approved.remove(&checkpoint);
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
    pub(in crate::replica) fn holds_back(
        &mut self,
        signed: &SignedCheckpoint,
    ) -> Result<bool, Error> {
        if !self.unlisted.lists
            || self.owns_key(signed.signer())
            || self.unlisted.approved.contains(&signed.id()?)
            || self.listed_checkpoint(signed)?
        {
            return Ok(false);
        }
        self.unlisted.hold(signed, false)?;
        Ok(true)
    }
    pub(in crate::replica) async fn repairs_seal_need(
        &self,
        signed: &SignedCheckpoint,
    ) -> Result<bool, Error> {
        Ok(self
            .seal_need(signed.statement.scope)
            .await?
            .is_some_and(|need| need.replay == FrameReplay::Peers)
            && self.repair_clears(signed).await?)
    }
    async fn repair_clears(&self, signed: &SignedCheckpoint) -> Result<bool, Error> {
        let statement = &signed.statement;
        let (scope, domain) = (statement.scope, statement.scope.domain);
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
        if let Some(last) = self.finalized(domain).await?.last()
            && self
                .path_index(domain, last.seal)?
                .is_some_and(|last| at < last)
        {
            return Ok(false);
        }
        let id = self.find_scope_id(scope).await?;
        if let Some(id) = id
            && let Some(base) = self.base_seal(id).await?
            && self.base_lineage(domain, base)?.contains(&seal)
        {
            return Ok(false);
        }
        let usable = async {
            self.verify_import_statement(signed).await?;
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
        let Some(need) = self
            .seal_need(scope)
            .await?
            .filter(|need| need.replay == FrameReplay::Peers)
        else {
            return Ok(UnlistedRepair::Refused);
        };
        if !self.repair_clears(signed).await? {
            return Ok(UnlistedRepair::Refused);
        }
        let checkpoint = signed.id()?;
        if !self.unlisted.approved.contains(&checkpoint)
            && (self.unlisted.lists || !need.listed.is_empty())
        {
            self.unlisted.hold(signed, true)?;
            return Ok(UnlistedRepair::AwaitsApproval);
        }
        self.unlisted.repairs.insert(scope, checkpoint);
        Ok(UnlistedRepair::Allowed)
    }
    pub(in crate::replica) async fn unlisted_candidates(
        &self,
        domain: Scope,
    ) -> Result<Vec<UnlistedCandidate>, Error> {
        let mut candidates = Vec::new();
        for (scope, held) in &self.unlisted.held {
            if scope.domain != domain {
                continue;
            }
            for (checkpoint, held) in held {
                if held.repair && !self.repairs_seal_need(&held.signed).await? {
                    continue;
                }
                candidates.push(UnlistedCandidate {
                    scope: *scope,
                    seal: held.signed.statement.seal,
                    checkpoint: *checkpoint,
                    signer: held.signed.signer(),
                });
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
    pub async fn approve_checkpoint(&self, checkpoint: Commitment) -> Result<bool, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        if !inner
            .unlisted
            .held
            .values()
            .any(|held| held.contains_key(&checkpoint))
        {
            return Ok(false);
        }
        inner.unlisted.approved.insert(checkpoint);
        Ok(true)
    }
    pub async fn unlisted_checkpoint_candidates(
        &self,
        domain: Scope,
    ) -> Result<Vec<UnlistedCandidate>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.unlisted_candidates(domain).await
    }
    pub(crate) async fn unlisted_repair(
        &self,
        signed: &SignedCheckpoint,
    ) -> Result<UnlistedRepair, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.unlisted_repair(signed).await
    }
}
