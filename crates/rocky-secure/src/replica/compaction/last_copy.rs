use super::*;
mod aside;
use crate::replica::roles::ScopeFrontier;
use rocky_core::{Blocker, BlockerKind, ClearsBy};

const LAST_COPY: &str = "rocky.last-copy.v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Entries {
    author: PublicKey,
    after: i64,
    through: i64,
}
impl Entries {
    fn count(&self) -> u64 {
        u64::try_from(self.through - self.after).unwrap_or(0)
    }
    fn without(self, kept: &Self) -> Vec<Self> {
        if kept.author != self.author || kept.through <= self.after || kept.after >= self.through {
            return vec![self];
        }
        let before = Self {
            through: kept.after,
            ..self.clone()
        };
        let behind = Self {
            after: kept.through,
            ..self
        };
        [before, behind]
            .into_iter()
            .filter(|part| part.through > part.after)
            .collect()
    }
    fn beyond<'a>(missing: Vec<Self>, kept: impl IntoIterator<Item = &'a Self>) -> Vec<Self> {
        kept.into_iter().fold(missing, |missing, kept| {
            missing
                .into_iter()
                .flat_map(|entries| entries.without(kept))
                .collect()
        })
    }
}

type Gaps = BTreeMap<ResourceScope, Vec<Entries>>;

struct Refusal {
    base: Option<Commitment>,
    winners: BTreeSet<Option<Commitment>>,
    gaps: Gaps,
    behind_a_winner: Option<GapBehind>,
    given_up: Option<Vec<Entries>>,
}

struct GapBehind {
    seal: Commitment,
    gap: Vec<Entries>,
}

fn covered_beyond(base: &SignedCheckpoint, winner: Option<&SignedCheckpoint>) -> Vec<Entries> {
    let covered = |author: PublicKey| {
        winner
            .and_then(|winner| {
                let frontier = &winner.statement.frontier;
                frontier.iter().find(|log| log.author == author)
            })
            .map_or(-1, |log| log.sequence as i64)
    };
    let frontier = base.statement.frontier.iter();
    frontier
        .map(|log| Entries {
            author: log.author,
            after: covered(log.author),
            through: log.sequence as i64,
        })
        .filter(|entries| entries.through > entries.after)
        .collect()
}

struct DeletedAtPeer {
    tip: TipId,
    frontier: ScopeFrontier,
}

#[derive(Default)]
pub(in crate::replica) struct LastCopies {
    pub(in crate::replica) saved: bool,
    pub(in crate::replica) closed: bool,
    #[cfg(test)]
    limit: Option<i64>,
    refused: BTreeMap<ResourceScope, Refusal>,
    deleted: BTreeMap<(ResourceScope, PublicKey), DeletedAtPeer>,
}

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) fn hear_what_a_peer_holds(
        &mut self,
        peer: PublicKey,
        frontiers: &[ScopeFrontier],
    ) {
        for frontier in frontiers {
            if let Some(known) = self.last_copies.deleted.get_mut(&(frontier.scope, peer)) {
                known.frontier = frontier.clone();
            }
        }
    }
    pub(in crate::replica) async fn last_copy(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<BlockerKind>, Error> {
        let Some(refusal) = self.last_copies.refused.get(&scope) else {
            return Ok(None);
        };
        if self.installed_base(scope).await? != refusal.base {
            return Ok(None);
        }
        let missing = self.still_missing(&refusal.gaps).await?;
        if missing.is_empty() {
            return Ok(None);
        }
        let only_here = || missing.values().flatten();
        let writers: BTreeSet<_> = only_here().map(|log| log.author.to_hex()).collect();
        let id = rocky_core::commitment(LAST_COPY, &encode(&(scope, refusal.base, &missing))?);
        Ok(Some(BlockerKind::LastCopy {
            id: blockers::hex(&id),
            entries: only_here().map(Entries::count).sum(),
            waiting: 0,
            review: false,
            saved: false,
            writers: writers.into_iter().collect(),
        }))
    }
    fn known_gap(
        &self,
        scope: ResourceScope,
        base: Commitment,
    ) -> Result<Option<&[Entries]>, Error> {
        let refusal = self.last_copies.refused.get(&scope);
        let Some(known) = refusal
            .filter(|refusal| refusal.base == Some(base))
            .and_then(|refusal| refusal.behind_a_winner.as_ref())
        else {
            return Ok(None);
        };
        let still_wins = self.path_index(scope.domain, known.seal)?.is_some();
        Ok(still_wins.then_some(known.gap.as_slice()))
    }
    async fn not_held_of(
        &self,
        scope: ResourceScope,
        gaps: &[Entries],
    ) -> Result<Vec<Entries>, Error> {
        let mut left = Vec::new();
        for gap in gaps {
            left.extend(self.not_retained_here(scope, gap.clone()).await?);
        }
        Ok(left)
    }
    async fn still_missing(&self, gaps: &Gaps) -> Result<Gaps, Error> {
        let mut missing = Gaps::new();
        for (&scope, gaps) in gaps {
            let left = self.not_held_of(scope, gaps).await?;
            if !left.is_empty() {
                missing.insert(scope, left);
            }
        }
        Ok(missing)
    }
    fn refuse_switch(
        &mut self,
        scope: ResourceScope,
        base: Option<Commitment>,
        winner: Option<&SignedCheckpoint>,
        gaps: Gaps,
    ) -> Result<(), Error> {
        let named = winner.map(SignedCheckpoint::id).transpose()?;
        let refused = &mut self.last_copies.refused;
        let known = refused
            .remove(&scope)
            .filter(|known| known.base == base && known.given_up.is_none());
        let (mut winners, known_gap) = known
            .map(|known| (known.winners, known.behind_a_winner))
            .unwrap_or_default();
        let behind_a_winner = match winner {
            Some(winner) => winner
                .statement
                .seal
                .zip(gaps.get(&scope).cloned())
                .map(|(seal, gap)| GapBehind { seal, gap }),
            None => known_gap,
        };
        winners.insert(named);
        refused.insert(
            scope,
            Refusal {
                base,
                winners,
                gaps,
                behind_a_winner,
                given_up: None,
            },
        );
        self.readiness.invalidate();
        Ok(())
    }
    fn retry_refused_switches(&mut self) {
        for refusal in self.last_copies.refused.values_mut() {
            refusal.winners.clear();
        }
        self.readiness.invalidate();
    }
    fn may_go(&self, scope: ResourceScope, base: Commitment, missing: &[Entries]) -> bool {
        self.last_copies.refused.get(&scope).is_some_and(|refusal| {
            refusal.base == Some(base)
                && refusal
                    .given_up
                    .as_ref()
                    .is_some_and(|approved| Entries::beyond(missing.to_vec(), approved).is_empty())
        })
    }
    async fn give_up(&mut self, kept: &Blocker) -> Result<bool, Error> {
        let named = |scope: &&ResourceScope| rocky_core::scope_label(scope) == kept.scope;
        let Some(scope) = self.last_copies.refused.keys().find(named).copied() else {
            return Ok(false);
        };
        let Some(kind) = self.last_copy(scope).await? else {
            return Ok(false);
        };
        if kind != kept.kind {
            return Err(Error::Blocked(vec![Blocker {
                scope: rocky_core::scope_label(&scope),
                kind,
                clears_by: ClearsBy::AnyPeer,
                since: None,
            }]));
        }
        let mut given_up = Vec::new();
        for (member, base) in self.lost_bases_linked_to(scope).await? {
            let base = Some(base.id()?);
            let known = self.last_copies.refused.get(&member);
            let gaps = known
                .filter(|refusal| refusal.base == base)
                .map_or_else(Gaps::new, |refusal| refusal.gaps.clone());
            let missing = self.covered_by_the_lost_base_alone(member, None).await?;
            given_up.push((
                member,
                Refusal {
                    base,
                    winners: BTreeSet::new(),
                    gaps,
                    behind_a_winner: None,
                    given_up: Some(missing),
                },
            ));
        }
        transaction!(self, |inner| {
            for (member, ..) in &given_up {
                inner.remove_asides_awaiting(*member).await?;
            }
            Ok(())
        })?;
        self.retry_refused_switches();
        self.last_copies.refused.extend(given_up);
        Ok(true)
    }
    async fn lost_base(&self, scope: ResourceScope) -> Result<Option<SignedCheckpoint>, Error> {
        let base = self.signed_base(scope).await?;
        Ok(match base.as_ref().and_then(|base| base.statement.seal) {
            Some(seal) if self.lost_to_another_seal(scope.domain, seal)? => base,
            _ => None,
        })
    }
    async fn lost_bases_linked_to(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<(ResourceScope, SignedCheckpoint)>, Error> {
        let mut group = self.linked_resource_scopes(scope)?;
        group.push(scope);
        let mut lost = Vec::new();
        for member in group {
            if let Some(base) = self.lost_base(member).await? {
                lost.push((member, base));
            }
        }
        Ok(lost)
    }
    async fn signed_base(&self, scope: ResourceScope) -> Result<Option<SignedCheckpoint>, Error> {
        let Some(id) = self.find_scope_id(scope).await? else {
            return Ok(None);
        };
        let record = self.checkpoint_record(id, true).await?;
        Ok(record.and_then(|record| record.signed))
    }
    async fn installed_base(&self, scope: ResourceScope) -> Result<Option<Commitment>, Error> {
        let base = self.signed_base(scope).await?;
        base.map(|signed| signed.id()).transpose()
    }
    pub(in crate::replica) async fn writes_only_in_peers_bases(
        &self,
    ) -> Result<Vec<Blocker>, Error> {
        let mut blockers = Vec::new();
        for ((scope, peer), known) in &self.last_copies.deleted {
            if known.tip != self.workspace.tip || !self.holds(*scope).await? {
                continue;
            }
            let own = self.tip_frontier(*scope).await?;
            let missing: Vec<_> = known
                .frontier
                .logs
                .iter()
                .map(|log| (log.author, log.held.saturating_sub(own.held(log.author))))
                .filter(|(_, entries)| *entries > 0)
                .collect();
            if missing.is_empty() {
                continue;
            }
            blockers.push(Blocker {
                scope: rocky_core::scope_label(scope),
                kind: BlockerKind::OnlyInPeersBase {
                    peer: peer.to_hex(),
                    entries: missing.iter().map(|(_, entries)| entries).sum(),
                    writers: missing.iter().map(|(author, _)| author.to_hex()).collect(),
                },
                clears_by: ClearsBy::AnyPeer,
                since: None,
            });
        }
        Ok(blockers)
    }
    pub(in crate::replica) async fn would_drop_a_last_copy(
        &mut self,
        scope: ResourceScope,
        winner: Option<&SignedCheckpoint>,
    ) -> Result<bool, Error> {
        let full = self.aside_limit() <= 0;
        if !full && !self.last_copies.refused.contains_key(&scope) {
            return Ok(false);
        }
        let base = self.installed_base(scope).await?;
        let named = winner.map(SignedCheckpoint::id).transpose()?;
        let known = self.last_copies.refused.get(&scope);
        match known.filter(|refusal| refusal.base == base) {
            Some(refusal) if refusal.given_up.is_some() => Ok(false),
            Some(refusal) if full || refusal.winners.contains(&named) => {
                let missing = self.still_missing(&refusal.gaps).await?;
                self.readiness.invalidate();
                Ok(!missing.is_empty())
            }
            None if full => {
                let Some(lost) = self.lost_base(scope).await? else {
                    return Ok(false);
                };
                let gaps = Gaps::from([(scope, covered_beyond(&lost, winner))]);
                if self.still_missing(&gaps).await?.is_empty() {
                    return Ok(false);
                }
                self.refuse_switch(scope, base, winner, gaps)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
    async fn covered_by_the_lost_base_alone(
        &self,
        scope: ResourceScope,
        winner: Option<&SignedCheckpoint>,
    ) -> Result<Vec<Entries>, Error> {
        let Some(base) = self.lost_base(scope).await? else {
            return Ok(Vec::new());
        };
        let mut missing = Vec::new();
        for entries in covered_beyond(&base, winner) {
            missing.extend(self.not_retained_here(scope, entries).await?);
        }
        Ok(missing)
    }
    fn lost_to_another_seal(&self, domain: Scope, seal: Commitment) -> Result<bool, Error> {
        let Some(graph) = self.graphs.get(&domain) else {
            return Ok(false);
        };
        let mut id = seal;
        loop {
            if self.path_index(domain, id)?.is_some() {
                return Ok(false);
            }
            if !graph.holds_seal(id).map_err(credential)? {
                return Ok(true);
            }
            let tip = graph.seal_by_id(id).map_err(credential)?.statement.tip;
            let winner = graph.seal(tip).map_err(credential)?;
            if winner.map(SignedSeal::id).transpose().map_err(credential)? != Some(id) {
                return Ok(true);
            }
            match graph.parent_seal(tip).map_err(credential)? {
                Some(parent) => id = parent.id().map_err(credential)?,
                None => return Ok(false),
            }
        }
    }
    async fn not_retained_here(
        &self,
        scope: ResourceScope,
        entries: Entries,
    ) -> Result<Vec<Entries>, Error> {
        let known = collect_rows(
            self.conn
                .query(
                    "SELECT sequence FROM secure_operations WHERE scope=?1 AND author=?2 AND sequence>?3 AND sequence<=?4 UNION SELECT sequence FROM secure_voids WHERE scope=?1 AND author=?2 AND sequence>?3 AND sequence<=?4 ORDER BY sequence",
                    bindings(vec![
                        SqlValue::Blob(encode(&scope)?),
                        SqlValue::Blob(entries.author.as_bytes().to_vec()),
                        SqlValue::Integer(entries.after),
                        SqlValue::Integer(entries.through),
                    ]),
                )
                .await?,
        )
        .await?;
        let mut missing = Vec::new();
        let mut rest = entries;
        for record in &known {
            let [SqlValue::Integer(sequence)] = record.as_slice() else {
                return Err(Error::Corrupt("retained operation".into()));
            };
            let before = Entries {
                through: sequence - 1,
                ..rest.clone()
            };
            missing.extend(Some(before).filter(|run| run.count() > 0));
            rest.after = *sequence;
        }
        missing.extend(Some(rest).filter(|run| run.count() > 0));
        Ok(missing)
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn peer_deleted(&self, peer: PublicKey, frontier: ScopeFrontier) {
        let mut inner = self.inner.lock(Class::Background).await;
        let tip = inner.workspace.tip;
        if inner.peer_tip(peer) == Some(tip) {
            let known = DeletedAtPeer { tip, frontier };
            let deleted = &mut inner.last_copies.deleted;
            deleted.insert((known.frontier.scope, peer), known);
        }
    }
    #[cfg(test)]
    pub(crate) async fn set_aside_limit(&self, bytes: i64) {
        let mut inner = self.inner.lock(Class::Background).await;
        if bytes > inner.aside_limit() {
            inner.retry_refused_switches();
        }
        inner.last_copies.limit = Some(bytes);
    }
    pub async fn copies_set_aside(&self) -> Result<Vec<Blocker>, Error> {
        self.inner
            .lock(Class::Background)
            .await
            .aside_alerts()
            .await
    }
    pub async fn give_up_last_copy(&self, kept: &Blocker) -> Result<bool, Error> {
        let mut inner = self.inner.lock(Class::Background).await;
        if inner.last_copies.saved && transaction!(inner, |inner| inner.dismiss_aside(kept).await)?
        {
            inner.retry_refused_switches();
            inner.last_copies.saved = !rows(&inner.conn, "SELECT 1 FROM secure_asides LIMIT 1")
                .await?
                .is_empty();
            drop(flush_guard(inner, &self.inner).await?);
            return Ok(true);
        }
        let given_up = inner.give_up(kept).await?;
        drop(flush_guard(inner, &self.inner).await?);
        Ok(given_up)
    }
    pub(crate) async fn keeps_its_lost_base(
        &self,
        scope: ResourceScope,
        winner: Option<&SignedCheckpoint>,
    ) -> Result<bool, Error> {
        self.inner
            .lock(Class::Background)
            .await
            .would_drop_a_last_copy(scope, winner)
            .await
    }
}
