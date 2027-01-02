use super::*;
use rocky_credentials::{CHECKPOINT_RECORD_FORMAT, CheckpointRecordStatement};

pub use rocky_core::FrameReplay;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealRebootstrap {
    pub scope: ResourceScope,
    pub listed: Vec<Commitment>,
    pub replay: FrameReplay,
    pub alignment: Option<Commitment>,
}

pub(crate) struct TableShortOfASeal {
    pub(crate) scope: ResourceScope,
    pub(crate) listed: Vec<Commitment>,
    pub(crate) author: WriterId,
    pub(crate) first_missing: u64,
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn covers_history_gaps(
        &self,
        scope: ResourceScope,
        gaps: &[rocky_credentials::AuthorMark],
    ) -> Result<bool, Error> {
        if gaps.is_empty() {
            return Ok(true);
        }
        if gaps.len() > placements::MAX_PLACEMENTS {
            return Err(denied("history gaps outside response quota"));
        }
        let inner = self.inner.lock(Class::Background).await;
        let path = inner.path_seals(scope.domain)?;
        let Some(seal) = path.last() else {
            return Ok(false);
        };
        let frontier = inner.resolved_frontier(seal)?;
        let other = inner.other_table_positions(scope).await?;
        for gap in gaps {
            let Some(mark) = frontier.iter().find(|mark| mark.author == gap.author) else {
                return Ok(false);
            };
            if gap.sequence > mark.sequence
                || highest_missing(other.get(&gap.author), gap.sequence, mark.sequence).is_some()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

const QUARANTINE_CHECKPOINT_MISSES: usize = 64;
pub(in crate::replica) const HELD_IS_NOT_APPLIED: &str = "DELETE FROM secure_applied WHERE +scope=? AND hash IN(SELECT hash FROM secure_operations WHERE status='held')";

struct QuarantinedFrame {
    hash: Hash,
    author: WriterId,
    sequence: u64,
    signer: PublicKey,
    log_sequence: u64,
}

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) async fn history_gaps(
        &self,
        peer: PublicKey,
        scope: ResourceScope,
    ) -> Result<Vec<rocky_credentials::AuthorMark>, Error> {
        let unavailable =
            || Error::Application(Box::new(crate::network::RequestRefusal::Unavailable));
        self.same_tip_peer(peer)?;
        let domain = scope.domain;
        let path = self.path_seals(domain)?;
        let seal = path.last().ok_or_else(unavailable)?;
        let frontier = self.resolved_frontier(seal)?;
        if !self.holds(scope).await? || self.private_schema().await? {
            return Err(unavailable());
        }
        if !self.can_send_prefixes(scope, &frontier).await? {
            return Err(unavailable());
        }
        let introductions = self.table_introductions(domain)?;
        let at = path.len().checked_sub(1);
        if introductions.before_table(scope.table, at) {
            return Ok(Vec::new());
        }
        let starts = self
            .seal_starts(None, None, introductions.frontier(scope.table, at))
            .await?;
        let (held, last) = self
            .held_positions(domain, &[(scope, None)], &self.custody_scopes(now()?)?)
            .await?;
        let mut gaps = Vec::new();
        for mark in frontier.iter() {
            if let Some((author, sequence)) = self
                .blocking_gaps(std::slice::from_ref(mark), &starts, scope, &held, &last, 1)
                .await?
                .first()
                .copied()
            {
                if gaps.len() == placements::MAX_PLACEMENTS {
                    return Err(unavailable());
                }
                gaps.push(rocky_credentials::AuthorMark { author, sequence });
            }
        }
        Ok(gaps)
    }
    pub(in crate::replica) async fn base_seal(&self, id: i64) -> Result<Option<Commitment>, Error> {
        Ok(self
            .checkpoint_record(id, true)
            .await?
            .and_then(|record| record.signed)
            .and_then(|signed| signed.statement.seal))
    }
    pub(in crate::replica) fn owns_key(&self, key: PublicKey) -> bool {
        key == self.config.node.public_key()
            || self
                .credential_signer
                .as_ref()
                .is_some_and(|signer| signer.public_key() == key)
            || self
                .node_author
                .as_ref()
                .is_some_and(|author| author.key.public_key() == key)
    }
    pub(in crate::replica) async fn base_off_path(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<bool, Error> {
        Ok(match self.base_seal(id).await? {
            Some(seal) => self.path_index(scope.domain, seal)?.is_none(),
            None => {
                self.graphs.contains_key(&scope.domain) && self.has_pruned_prefix(scope).await?
            }
        })
    }
    pub(crate) async fn lost_its_base(&self, scope: ResourceScope) -> Result<bool, Error> {
        match self.find_scope_id(scope).await? {
            Some(id) => self.base_off_path(scope, id).await,
            None => Ok(false),
        }
    }
    pub(in crate::replica) async fn require_scope_readable(
        &self,
        scope: ResourceScope,
    ) -> Result<(), Error> {
        blockers::refuse(self.readable_blockers(scope).await?)
    }
    pub(in crate::replica) async fn require_domain_ready(
        &self,
        domain: Scope,
        scopes: impl IntoIterator<Item = ResourceScope>,
    ) -> Result<(), Error> {
        let mut blocked = self.domain_blockers(domain).await?;
        if blocked.is_empty() {
            return Ok(());
        }
        for scope in scopes {
            blocked.extend(self.scope_blockers(scope).await?);
        }
        blocked.sort();
        blocked.dedup();
        blockers::refuse(blocked)
    }
    pub(in crate::replica) fn listed_at<'a>(
        &self,
        graph: &rocky_credentials::TipGraph,
        scope: ResourceScope,
        seals: impl IntoIterator<Item = &'a Commitment>,
    ) -> Result<Vec<Commitment>, Error> {
        let mut listed = Vec::new();
        for seal in seals {
            for record in graph.checkpoints_at(*seal).map_err(credential)? {
                if record.statement.table == scope && !self.owns_key(record.statement.signer) {
                    listed.push(record.statement.checkpoint);
                }
            }
        }
        Ok(listed)
    }
    fn newest_listed_first(
        &self,
        domain: Scope,
        scope: ResourceScope,
        from: usize,
        own_too: bool,
    ) -> Result<Vec<Commitment>, Error> {
        Ok(self
            .listed_on_path(domain)?
            .get(&scope)
            .into_iter()
            .flatten()
            .take_while(|listed| listed.seal >= from)
            .filter(|listed| own_too || !self.owns_key(listed.signer))
            .map(|listed| listed.checkpoint)
            .collect())
    }
    fn listed_on_path(&self, domain: Scope) -> Result<Arc<ListedOnPath>, Error> {
        let graph = self.graph_for(domain)?;
        let context = ListingContext {
            domain,
            tip: self.workspace.tip,
            followed: self.workspace.followed.as_ref().map(|(scope, _)| *scope) == Some(domain),
            graph: [
                graph.seals().len(),
                graph.checkpoints().len(),
                graph.revoked().len(),
            ],
        };
        let cache = || {
            self.graph_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        let cached = cache().listed.get(&context).map(Arc::clone);
        if let Some(listed) = cached {
            return Ok(listed);
        }
        #[cfg(test)]
        LISTING_SCANS.update(|scans| scans + 1);
        let mut listed = ListedOnPath::new();
        for (seal, id) in self.path_ids(domain)?.iter().enumerate().rev() {
            for record in graph.checkpoints_at(*id).map_err(credential)? {
                listed
                    .entry(record.statement.table)
                    .or_default()
                    .push(Listed {
                        seal,
                        checkpoint: record.statement.checkpoint,
                        signer: record.statement.signer,
                    });
            }
        }
        let listed = Arc::new(listed);
        let mut cache = cache();
        cache.listed.retain(|known, _| known.domain != domain);
        cache.listed.insert(context, Arc::clone(&listed));
        drop(cache);
        Ok(listed)
    }
    async fn first_seal_past_base(&self, domain: Scope, id: i64) -> Result<usize, Error> {
        Ok(match self.base_seal(id).await? {
            Some(base) => self
                .path_index(domain, base)?
                .map_or(0, |installed| installed + 1),
            None => 0,
        })
    }
    async fn base_precedes(
        &self,
        id: Option<i64>,
        domain: Scope,
        seal: usize,
    ) -> Result<bool, Error> {
        let base = match id {
            Some(id) => self.base_seal(id).await?,
            None => None,
        };
        Ok(match base {
            Some(base) => self.path_index(domain, base)?.is_none_or(|at| at < seal),
            None => true,
        })
    }
    pub(in crate::replica) fn last_removing_seal(
        &self,
        domain: Scope,
    ) -> Result<Option<usize>, Error> {
        let graph = self.graph_for(domain)?;
        let context = super::super::tips::RemovingContext {
            domain,
            tip: self.workspace.tip,
            followed: self.workspace.followed.as_ref().map(|(scope, _)| *scope) == Some(domain),
            manifest: self.manifest,
            catalog: self.catalog.len(),
            graph: [graph.seals().len(), graph.openings().len()],
        };
        let cache = || {
            self.graph_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        let cached = cache().removing.get(&context).copied();
        if let Some(removing) = cached {
            #[cfg(test)]
            assert_eq!(
                removing,
                self.find_last_removing_seal(domain, graph)?,
                "the remembered field-removing seal matches the followed path"
            );
            return Ok(removing);
        }
        let removing = self.find_last_removing_seal(domain, graph)?;
        cache().removing.insert(context, removing);
        Ok(removing)
    }
    fn find_last_removing_seal(
        &self,
        domain: Scope,
        graph: &rocky_credentials::TipGraph,
    ) -> Result<Option<usize>, Error> {
        let path = self.path_seals(domain)?;
        let mut removing = None;
        for (index, seal) in path.iter().enumerate() {
            let successor = match path.get(index + 1) {
                Some(next) => next.statement.tip,
                None if seal.statement.tip == self.workspace.tip => continue,
                None => self.workspace.tip,
            };
            let before = graph.schema_any(seal.statement.tip).map_err(credential)?;
            let after = graph.schema_any(successor).map_err(credential)?;
            if let (Some(before), Some(after)) =
                (self.definition_at(&before), self.definition_at(&after))
                && super::super::schemas::PathFields::of(after).strips(before)
            {
                removing = Some(index);
            }
        }
        Ok(removing)
    }
    pub(in crate::replica) async fn seal_rebootstraps(
        &self,
        domain: Scope,
    ) -> Result<Vec<SealRebootstrap>, Error> {
        self.seal_rebootstraps_at(domain, now()?).await
    }
    pub(in crate::replica) async fn seal_rebootstraps_at(
        &self,
        domain: Scope,
        time: u64,
    ) -> Result<Vec<SealRebootstrap>, Error> {
        let Some(plan) = self.rebootstrap_plan_at(domain, time).await? else {
            return Ok(Vec::new());
        };
        let mut needs = Vec::new();
        for (scope, id) in &plan.scopes {
            needs.extend(self.seal_rebootstrap_of(&plan, *scope, *id).await?);
        }
        Ok(needs)
    }
    pub(in crate::replica) async fn rebootstrap_plan(
        &self,
        domain: Scope,
    ) -> Result<Option<RebootstrapPlan>, Error> {
        self.rebootstrap_plan_at(domain, now()?).await
    }
    pub(in crate::replica) async fn rebootstrap_plan_at(
        &self,
        domain: Scope,
        time: u64,
    ) -> Result<Option<RebootstrapPlan>, Error> {
        if !self.graphs.contains_key(&domain) {
            return Ok(None);
        }
        let path = self.path_ids(domain)?;
        let scopes = self.readiness_scopes_at(domain, time).await?;
        let unverified = self.unverified_scopes_at(domain, time).await?;
        Ok(Some(RebootstrapPlan {
            domain,
            removing: self.last_removing_seal(domain)?,
            alignment: self.alignment_cuts(domain).await?,
            path,
            unverified: unverified.into_iter().map(|(scope, _)| scope).collect(),
            scopes,
            credential_time: time,
        }))
    }
    async fn quarantined_headers(
        &self,
        scope: Option<ResourceScope>,
    ) -> Result<Vec<p2panda_core::Header<Extensions>>, Error> {
        let scope = scope
            .map(|scope| encode(&scope).map(SqlValue::Blob))
            .transpose()?
            .unwrap_or(SqlValue::Null);
        collect_rows(
            self.conn
                .query(
                    "SELECT o.header FROM secure_quarantine q CROSS JOIN secure_operations o ON o.hash=q.hash WHERE o.status='pending' AND (?1 IS NULL OR o.scope=?1)",
                    bindings(vec![scope]),
                )
                .await?,
        )
        .await?
        .iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Blob(header)] => decode(header),
            _ => Err(Error::Corrupt("quarantined frame header".into())),
        })
        .collect()
    }
    async fn quarantined_at_seal(
        &self,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, Option<i64>)],
        pending: &[p2panda_core::Header<Extensions>],
    ) -> Result<BTreeMap<ResourceScope, Vec<QuarantinedFrame>>, Error> {
        let domain = seal.statement.scope;
        let graph = self.graph_for(domain)?;
        let at = self.path_index(domain, seal.id().map_err(credential)?)?;
        let introductions = self.table_introductions(domain)?;
        let mut frames = BTreeMap::<_, Vec<_>>::new();
        for header in pending {
            let frame = &header.extensions;
            let scope = frame.scope;
            let Some((_, id)) = scopes.iter().find(|(held, _)| *held == scope) else {
                continue;
            };
            if !self.has_scope_key(scope) || introductions.before_table(scope.table, at) {
                continue;
            }
            if let (Some(id), Some(at)) = (id, at)
                && let Some(base) = self.base_seal(*id).await?
                && self
                    .path_index(domain, base)?
                    .is_some_and(|base| base >= at)
            {
                continue;
            }
            if let Some(author) = frame.author(&header.public_key)
                && Self::covers_exact(graph, frame.tip, author, frame.author_sequence, seal)?
            {
                frames.entry(scope).or_default().push(QuarantinedFrame {
                    hash: header.hash(),
                    author,
                    sequence: frame.author_sequence,
                    signer: header.public_key,
                    log_sequence: header.seq_num,
                });
            }
        }
        Ok(frames)
    }
    pub(super) async fn checkpoint_finalization_wait(
        &self,
        domain: Scope,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, Option<i64>)],
        time: u64,
    ) -> Result<Option<FinalizationWait>, Error> {
        let seal_id = seal.id().map_err(credential)?;
        if let Some(index) = self.path_index(domain, seal_id)? {
            let pending = self.quarantined_headers(None).await?;
            let frames = if pending.is_empty() {
                BTreeMap::new()
            } else {
                self.quarantined_at_seal(seal, scopes, &pending).await?
            };
            if let Some((held, waiting, frame)) = scopes.iter().find_map(|held| {
                let waiting = frames.get(&held.0)?;
                Some((*held, waiting, waiting.first()?))
            }) {
                let path = self.path_seals(domain)?;
                let listed = self
                    .quarantine_listed_replacements(held, &path[index..], waiting, &pending)
                    .await?;
                let recovery = if listed.is_empty() {
                    "No admin-listed checkpoint at or after this seal qualifies for quarantine recovery."
                } else {
                    "Waiting for an admin-listed checkpoint at or after this seal that covers the quarantined frames."
                };
                return Ok(Some(FinalizationWait {
                    reason: FinalizationReason::Message(format!(
                        "seal {} covers quarantined frame of author {} at sequence {} in scope {}. {recovery}",
                        blockers::hex(&seal_id),
                        frame.author,
                        frame.sequence,
                        rocky_core::scope_label(&held.0)
                    )),
                    clears_by: ClearsBy::Admin,
                }));
            }
        }
        let Some(plan) = self.rebootstrap_plan_at(domain, time).await? else {
            return Ok(None);
        };
        for (scope, id) in plan
            .scopes
            .iter()
            .filter(|(scope, _)| scopes.iter().any(|(required, _)| scope == required))
        {
            if self
                .seal_rebootstrap_of(&plan, *scope, *id)
                .await?
                .is_some_and(|need| need.replay == FrameReplay::Never && need.alignment.is_none())
            {
                return Ok(Some(FinalizationWait::peer(
                    "a scope waits for a listed checkpoint".into(),
                )));
            }
        }
        Ok(None)
    }
    pub(in crate::replica) async fn seal_rebootstrap_of(
        &self,
        plan: &RebootstrapPlan,
        scope: ResourceScope,
        id: Option<i64>,
    ) -> Result<Option<SealRebootstrap>, Error> {
        let (domain, path) = (plan.domain, &plan.path);
        let lost = self.lost_its_base(scope).await?;
        if let Some(removing) = plan.removing
            && self.base_precedes(id, domain, removing).await?
        {
            let listed = self.newest_listed_first(domain, scope, removing, lost)?;
            if !listed.is_empty() {
                return Ok(Some(SealRebootstrap {
                    scope,
                    listed,
                    replay: FrameReplay::Never,
                    alignment: None,
                }));
            }
        }
        if let Some(&cut) = plan.alignment.get(&scope)
            && self.base_precedes(id, domain, cut).await?
        {
            return Ok(Some(SealRebootstrap {
                scope,
                listed: self.newest_listed_first(domain, scope, cut, lost)?,
                replay: FrameReplay::Never,
                alignment: Some(path[cut]),
            }));
        }
        if let Some(cut) = self.linked_cut(scope).await?
            && self.base_precedes(id, domain, cut).await?
        {
            let listed = self.newest_listed_first(domain, scope, cut, lost)?;
            if !listed.is_empty() {
                return Ok(Some(SealRebootstrap {
                    scope,
                    listed,
                    replay: FrameReplay::Never,
                    alignment: None,
                }));
            }
        }
        let unknown = plan.unverified.contains(&scope);
        let pruned = self.has_pruned_prefix(scope).await?;
        let base = match id {
            Some(id) => self.base_seal(id).await?,
            None => None,
        };
        let anchor_is_only_proof = match id {
            Some(id) if base.is_none() && self.has_scope_key(scope) => {
                self.has_seal_anchor(id).await?
            }
            _ => false,
        };
        let missing = if unknown || anchor_is_only_proof {
            match (id, self.path_seals(domain)?.last()) {
                (Some(id), Some(seal)) => {
                    self.replay_has_gaps(scope, id, seal, plan.credential_time)
                        .await?
                }
                (None, Some(seal)) => self
                    .seal_coverage_waits_with_unverified(
                        domain,
                        seal,
                        None,
                        &[(scope, id)],
                        Some(&plan.unverified),
                        plan.credential_time,
                    )
                    .await?
                    .is_some(),
                (_, None) => false,
            }
        } else {
            false
        };
        let base_stands_in_for_pruned = match base {
            Some(seal) => self.path_index(domain, seal)?.is_some(),
            None => !pruned,
        };
        let needed = unknown || (anchor_is_only_proof && missing) || !base_stands_in_for_pruned;
        if !needed {
            return Ok(None);
        }
        if unknown && !missing && base_stands_in_for_pruned {
            return Ok(None);
        }
        let past_the_base = match id {
            Some(id) => self.first_seal_past_base(domain, id).await?,
            None => 0,
        };
        let listed = self.newest_listed_first(domain, scope, past_the_base, lost)?;
        let replay = match pruned || missing {
            false => FrameReplay::Local,
            true => FrameReplay::Peers,
        };
        Ok(Some(SealRebootstrap {
            scope,
            listed,
            replay,
            alignment: None,
        }))
    }
    pub(in crate::replica) async fn seal_need(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<SealRebootstrap>, Error> {
        self.seal_need_at(scope, now()?).await
    }
    pub(in crate::replica) async fn seal_need_at(
        &self,
        scope: ResourceScope,
        time: u64,
    ) -> Result<Option<SealRebootstrap>, Error> {
        let Some(plan) = self.rebootstrap_plan_at(scope.domain, time).await? else {
            return Ok(None);
        };
        let Some(id) = plan.scope_id(scope) else {
            return Ok(None);
        };
        self.seal_rebootstrap_of(&plan, scope, id).await
    }
    async fn quarantine_replacement_start(
        &self,
        scope: ResourceScope,
        path: &[SignedSeal],
        next: usize,
        time: u64,
    ) -> Result<Option<usize>, Error> {
        if next < path.len() {
            return Ok(Some(next));
        }
        if !path.is_empty()
            && self
                .unverified_scopes_at(scope.domain, time)
                .await?
                .iter()
                .any(|(held, _)| *held == scope)
        {
            return Ok(Some(path.len() - 1));
        }
        Ok(None)
    }
    pub(super) async fn tables_short_of_the_next_seal(
        &self,
        domain: Scope,
        time: u64,
    ) -> Result<Vec<TableShortOfASeal>, Error> {
        let Some(graph) = self.graphs.get(&domain) else {
            return Ok(Vec::new());
        };
        let path = self.path_seals(domain)?;
        let finalized = self.finalized(domain).await?;
        let next = offset(&path, &finalized).map(|start| start + finalized.len());
        let Some((next, seal)) = next.and_then(|next| Some((next, path.get(next)?))) else {
            return Ok(Vec::new());
        };
        let previous = next.checked_sub(1).and_then(|index| path.get(index));
        let scopes = self.readiness_scopes_at(domain, time).await?;
        let custody = self.custody_scopes(time)?;
        let (held, last) = self.held_positions(domain, &scopes, &custody).await?;
        let introductions = self.table_introductions(domain)?;
        let frontier = self.resolved_frontier(seal)?;
        let seals = self.path_ids(domain)?;
        let mut short = Vec::new();
        for (scope, id) in scopes {
            if introductions.before_table(scope.table, Some(next)) {
                continue;
            }
            let introduced = introductions.frontier(scope.table, Some(next));
            let starts = self.seal_starts(id, previous, introduced).await?;
            let gaps = self
                .blocking_gaps(&frontier, &starts, scope, &held, &last, 1)
                .await?;
            let Some((author, first_missing)) = gaps.first().copied() else {
                continue;
            };
            let listed = self.listed_at(graph, scope, seals[next..].iter().rev())?;
            if !listed.is_empty() {
                short.push(TableShortOfASeal {
                    scope,
                    listed,
                    author,
                    first_missing,
                });
            }
        }
        Ok(short)
    }
    pub(in crate::replica) async fn needs_direct_import(
        &self,
        id: i64,
        signed: &SignedCheckpoint,
    ) -> Result<bool, Error> {
        let started = &signed.statement;
        let scope = started.scope;
        let held = self.frontier(scope).await?;
        if started.frontier.iter().any(|position| {
            held.log(position.author)
                .is_none_or(|log| log.held <= position.sequence)
        }) {
            return Ok(true);
        }
        let pending = self.conn.query(
            "SELECT o.header,EXISTS(SELECT 1 FROM secure_quarantine q WHERE q.hash=o.hash) FROM secure_operations o WHERE o.scope=? AND o.status='pending'",
            [encode(&scope)?],
        ).await?;
        for row in collect_rows(pending).await? {
            let [SqlValue::Blob(bytes), SqlValue::Integer(quarantined)] = row.as_slice() else {
                return Err(Error::Corrupt("pending checkpoint write".into()));
            };
            let header: p2panda_core::Header<Extensions> = decode(bytes)?;
            if started.frontier.iter().any(|position| {
                position.author == header.public_key && header.seq_num <= position.sequence
            }) && (*quarantined != 0
                || self
                    .opening_key(scope, header.extensions.generation)
                    .is_none())
            {
                return Ok(true);
            }
        }
        if self.misses_left_out(scope, id).await?
            || self
                .verdict_waits
                .get(&scope.domain)
                .is_some_and(|waits| waits.contains_key(&scope))
        {
            return Ok(true);
        }
        let need = self.seal_need(scope).await?;
        let checkpoint = signed.id()?;
        Ok(need.is_some_and(|need| {
            need.replay == FrameReplay::Never && need.listed.contains(&checkpoint)
        }))
    }
    pub(in crate::replica) async fn listed_replacements(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<Commitment>, Error> {
        let domain = scope.domain;
        if self.workspace.followed.as_ref().map(|(held, _)| *held) != Some(domain) {
            return Ok(Vec::new());
        }
        let Some(graph) = self.graphs.get(&domain) else {
            return Ok(Vec::new());
        };
        let path = self.path_seals(domain)?;
        let finalized = self.finalized(domain).await?;
        let Some(next) = offset(&path, &finalized).map(|start| start + finalized.len()) else {
            return Ok(Vec::new());
        };
        let time = now()?;
        let pending = self.quarantined_headers(Some(scope)).await?;
        let id = self.find_scope_id(scope).await?;
        if id.is_none() && (pending.is_empty() || !self.holds(scope).await?) {
            return Ok(Vec::new());
        }
        let held = (scope, id);
        if !pending.is_empty()
            && let Some(start) = self
                .quarantine_replacement_start(scope, &path, next, time)
                .await?
        {
            let mut frames = self
                .quarantined_at_seal(&path[start], &[held], &pending)
                .await?;
            if let Some(waiting) = frames.remove(&scope) {
                return self
                    .quarantine_listed_replacements(held, &path[start..], &waiting, &pending)
                    .await;
            }
        }
        let past_missing_left_out = match id {
            Some(id) => self.first_seal_past_missing_left_out(scope, id).await?,
            None => None,
        };
        let verdict_wait = match self
            .verdict_waits
            .get(&domain)
            .and_then(|waits| waits.get(&scope))
        {
            Some(seal) => self.path_index(domain, *seal)?,
            None => None,
        };
        let waits_past_its_base = past_missing_left_out.or(verdict_wait);
        let waits_for_key = waits_past_its_base.is_none() && self.waits_for_key(scope).await?;
        let next = match (waits_past_its_base, id) {
            (Some(start), _) => start,
            (None, Some(id)) if waits_for_key => {
                next.max(self.first_seal_past_base(domain, id).await?)
            }
            _ => next,
        };
        let Some(seal) = path.get(next) else {
            return Ok(Vec::new());
        };
        let previous = next.checked_sub(1).and_then(|index| path.get(index));
        if waits_past_its_base.is_none()
            && !waits_for_key
            && self
                .seal_coverage_waits_with_unverified(domain, seal, previous, &[held], None, time)
                .await?
                .is_none()
        {
            return Ok(Vec::new());
        }
        if !pending.is_empty() {
            return self
                .quarantine_listed_replacements(held, &path[next..], &[], &pending)
                .await;
        }
        let seals = self.path_ids(domain)?;
        self.listed_at(graph, scope, seals[next..].iter().rev())
    }
    async fn quarantine_listed_replacements(
        &self,
        held: (ResourceScope, Option<i64>),
        seals: &[SignedSeal],
        waiting: &[QuarantinedFrame],
        pending: &[p2panda_core::Header<Extensions>],
    ) -> Result<Vec<Commitment>, Error> {
        let scope = held.0;
        let graph = self.graph_for(scope.domain)?;
        let mut listed = Vec::new();
        for seal in seals.iter().rev() {
            let seal_id = seal.id().map_err(credential)?;
            let candidates = self.listed_at(graph, scope, [&seal_id])?;
            let misses = &self.quarantine_checkpoint_misses;
            if candidates
                .iter()
                .any(|id| misses.iter().any(|(miss, _)| miss == id))
            {
                let covered = self.quarantined_at_seal(seal, &[held], pending).await?;
                listed.extend(candidates.into_iter().filter(|id| {
                    !misses.iter().any(|(miss, hash)| {
                        miss == id
                            && waiting
                                .iter()
                                .chain(covered.get(&scope).into_iter().flatten())
                                .any(|frame| frame.hash == *hash)
                    })
                }));
            } else {
                listed.extend(candidates);
            }
        }
        Ok(listed)
    }
    pub(super) async fn quarantine_replacement_allowed(
        &mut self,
        signed: &SignedCheckpoint,
        time: u64,
    ) -> Result<bool, Error> {
        let statement = &signed.statement;
        let scope = statement.scope;
        let domain = scope.domain;
        if !self.graphs.contains_key(&domain) {
            return Ok(true);
        }
        let pending = self.quarantined_headers(Some(scope)).await?;
        if pending.is_empty() {
            return Ok(true);
        }
        let path = self.path_seals(domain)?;
        let finalized = self.finalized(domain).await?;
        let start = match offset(&path, &finalized) {
            Some(offset) => {
                self.quarantine_replacement_start(scope, &path, offset + finalized.len(), time)
                    .await?
            }
            None => None,
        };
        let held = [(scope, self.find_scope_id(scope).await?)];
        let mut waiting = match start {
            Some(start) => {
                self.quarantined_at_seal(&path[start], &held, &pending)
                    .await?
            }
            None => BTreeMap::new(),
        };
        let waiting = waiting.remove(&scope).unwrap_or_default();
        let at = match statement.seal {
            Some(seal) => self.path_index(domain, seal)?,
            None => None,
        };
        if !waiting.is_empty() {
            let (Some(seal), Some(at)) = (statement.seal, at) else {
                return Ok(false);
            };
            if start.is_some_and(|start| at < start)
                || !self.sealed_on_path(statement)?
                || !self
                    .listed_at(self.graph_for(domain)?, scope, [&seal])?
                    .contains(&signed.id()?)
            {
                return Ok(false);
            }
        }
        let Some(at) = at else {
            return Ok(true);
        };
        let covered = self.quarantined_at_seal(&path[at], &held, &pending).await?;
        if let Some(missing) = waiting
            .iter()
            .chain(covered.get(&scope).into_iter().flatten())
            .find(|frame| {
                !statement
                    .frontier
                    .iter()
                    .any(|log| log.author == frame.signer && log.sequence >= frame.log_sequence)
            })
        {
            let id = signed.id()?;
            let misses = &mut self.quarantine_checkpoint_misses;
            misses.retain(|(checkpoint, _)| *checkpoint != id);
            if misses.len() == QUARANTINE_CHECKPOINT_MISSES {
                misses.pop_front();
            }
            misses.push_back((id, missing.hash));
            return Ok(false);
        }
        Ok(true)
    }
    async fn linked_cut(&self, scope: ResourceScope) -> Result<Option<usize>, Error> {
        let mut cut = None;
        for linked in self.linked_scopes_of(scope).await? {
            if let Some(base) = self.base_seal(linked).await?
                && let Some(at) = self.path_index(scope.domain, base)?
            {
                cut = cut.max(Some(at));
            }
        }
        Ok(cut)
    }
    async fn replay_scope(
        &mut self,
        scope: ResourceScope,
        id: i64,
        reset: bool,
    ) -> Result<(), Error> {
        let reached = self.newest_reached_seal(scope, id).await?;
        let given_up = self.set_aside_losing_base(scope, id, None, now()?).await?;
        if reset {
            self.clear_seal_anchor(id).await?;
        } else {
            self.anchor_seal_coverage(scope, id).await?;
        }
        self.clear_checkpoints(scope, id).await?;
        if !reset {
            return Ok(());
        }
        self.save_restoration_guard(scope).await?;
        self.remember_own_logs(scope).await?;
        self.end_own_logs(scope, &given_up).await?;
        let blob = encode(&scope)?;
        self.conn
            .execute(
                "UPDATE secure_operations SET status='pending' WHERE hash IN(SELECT hash FROM secure_applied WHERE scope=?)",
                [id],
            )
            .await?;
        self.clear_applied_cache();
        for sql in [
            "DELETE FROM secure_row_records WHERE scope=?",
            "DELETE FROM secure_move_rows WHERE scope=?",
            "DELETE FROM secure_identity_ledger WHERE scope=?",
        ] {
            self.conn.execute(sql, [blob.clone()]).await?;
        }
        for sql in [
            "DELETE FROM secure_applied WHERE scope=?",
            "DELETE FROM secure_logs WHERE scope=?",
            "DELETE FROM secure_stubs WHERE scope=?",
        ] {
            self.conn.execute(sql, [id]).await?;
        }
        self.restore_every_cleaned_cut(scope, id, reached).await?;
        self.doubt_cuts_after(id, None).await?;
        self.store_scope_state(id, 0, 0, &checkpoint::LtHash16::new(), 0)
            .await?;
        if self.replayed_scope(scope) {
            self.store_base(id, &[], None).await?;
            self.clear_replayed(scope).await?;
            return self
                .replay_from_frames(now()?)
                .await?
                .map_err(|broken| broken.refuses(Rebuilding::Rebootstrap));
        }
        self.reproject(scope).await
    }
    pub(in crate::replica) async fn install_needed_pulled(
        &mut self,
        domain: Scope,
    ) -> Result<bool, Error> {
        self.install_needed_pulled_at(domain, now()?).await
    }
    pub(in crate::replica) async fn install_needed_pulled_at(
        &mut self,
        domain: Scope,
        time: u64,
    ) -> Result<bool, Error> {
        let mut installed = false;
        let mut needs = self.seal_rebootstraps_at(domain, time).await?;
        if let Some(typed) = self.workspace.typed.as_ref() {
            let ranks = super::super::replay::leaf_first_ranks(typed.rows.schema());
            needs.sort_by_key(|need| {
                std::cmp::Reverse(
                    typed
                        .by_scope(need.scope)
                        .and_then(|projected| {
                            ranks.get(&projected.table.sql_name.to_ascii_lowercase())
                        })
                        .copied()
                        .unwrap_or(usize::MAX),
                )
            });
        }
        for need in needs {
            let Some(id) = self.find_scope_id(need.scope).await? else {
                continue;
            };
            installed |= self
                .install_pulled_at(need.scope, id, need.alignment, time)
                .await?
                == checkpoint::pulled::PulledInstall::Installed;
        }
        Ok(installed)
    }
    pub(in crate::replica) async fn settle_seal_rebootstrap(
        &mut self,
        domain: Scope,
    ) -> Result<bool, Error> {
        self.install_needed_pulled(domain).await?;
        self.fault(checkpoint::Stage::Settle)?;
        self.place_proven_cuts(domain, now()?).await?;
        if !self.seal_rebootstraps(domain).await?.is_empty() {
            return Ok(false);
        }
        let mut reopened = false;
        if self.compaction_lost(domain).await?.is_none() {
            let stamp = self.alignment_stamp(domain)?;
            if self.known_rederive_wait(&stamp).is_none() {
                self.rederive_replayed(None, now()?).await?;
            }
            return Ok(true);
        }
        let shared = self.newest_cut(domain).await?;
        let open = shared.map_or(0, |(depth, _)| depth);
        let scopes = self.domain_scopes(domain).await?;
        let blob = encode(&domain)?;
        self.conn
            .execute(
                "DELETE FROM secure_finalized WHERE domain=? AND depth>?",
                bindings(vec![SqlValue::Blob(blob.clone()), SqlValue::Integer(open)]),
            )
            .await?;
        if let Some((depth, seal)) = shared {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_finalized VALUES(?,?,?,0)",
                    bindings(vec![
                        SqlValue::Blob(blob.clone()),
                        SqlValue::Integer(depth),
                        SqlValue::Blob(seal.to_vec()),
                    ]),
                )
                .await?;
        }
        self.conn
            .execute("DELETE FROM secure_compaction_lost WHERE domain=?", [blob])
            .await?;
        for (scope, id) in scopes {
            self.conn.execute(HELD_IS_NOT_APPLIED, [id]).await?;
            let base = self.checkpoint_record(id, true).await?;
            if self.replayed_scope(scope) {
                reopened |= self.join_open_era(id, open).await?;
                let floor = base.as_ref().map_or(0, |record| record.position);
                reopened |= !collect_rows(self.conn.query("SELECT 1 FROM secure_replayed r JOIN secure_applied a ON a.hash=r.hash WHERE r.scope=? AND r.sealed=1 AND a.position>? LIMIT 1",[id,floor]).await?).await?.is_empty();
            }
            if let Some(base) = base.and_then(|record| record.signed) {
                self.cover_kept(scope, id, &base.statement).await?;
            }
        }
        self.rebuild_tip_workspace(domain).await?;
        if reopened {
            self.replay_from_frames(now()?)
                .await?
                .map_err(|broken| broken.refuses(Rebuilding::Rebootstrap))?;
        }
        self.rederive_replayed(None, now()?).await?;
        Ok(true)
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static LISTING_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(in crate::replica) struct Listed {
    seal: usize,
    checkpoint: Commitment,
    signer: PublicKey,
}

pub(in crate::replica) type ListedOnPath = HashMap<ResourceScope, Vec<Listed>>;

#[derive(PartialEq, Eq, Hash)]
pub(in crate::replica) struct ListingContext {
    domain: Scope,
    tip: TipId,
    followed: bool,
    graph: [usize; 3],
}

pub(in crate::replica) struct RebootstrapPlan {
    domain: Scope,
    path: Arc<[Commitment]>,
    removing: Option<usize>,
    alignment: BTreeMap<ResourceScope, usize>,
    unverified: BTreeSet<ResourceScope>,
    scopes: Vec<(ResourceScope, Option<i64>)>,
    credential_time: u64,
}

impl RebootstrapPlan {
    pub(super) fn scope_id(&self, scope: ResourceScope) -> Option<Option<i64>> {
        self.scopes
            .iter()
            .find_map(|(held, id)| (*held == scope).then_some(*id))
    }
}

impl<A: RowApplication> Inner<A> {
    fn rebootstrap_context(&self) -> (u64, u64, TipId, u64) {
        (
            self.readiness.writes(),
            self.authority,
            self.workspace.tip,
            self.context_epoch.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn restart_scope_for_test(&self, scope: ResourceScope) {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let id = inner.scope_id(scope).await.unwrap();
        let restarted = transaction!(inner, |inner| inner.replay_scope(scope, id, true).await);
        restarted.unwrap();
        flush_guard(inner, &self.inner).await.unwrap();
    }
    pub(crate) async fn replay_from_peers_for_test(&self, scope: ResourceScope) {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        self.replay_again(inner, scope, true).await.unwrap();
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn seal_rebootstraps(&self, domain: Scope) -> Result<Vec<SealRebootstrap>, Error> {
        'pass: for _ in 0..super::super::headers::SCAN_PASSES {
            let (plan, context) = {
                let inner = self.inner.lock(crate::replica::Class::Background).await;
                inner.graph_for(domain)?;
                let Some(plan) = inner.rebootstrap_plan(domain).await? else {
                    return Ok(Vec::new());
                };
                (plan, inner.rebootstrap_context())
            };
            let mut needs = Vec::new();
            for (scope, id) in &plan.scopes {
                rocky_platform::task::yield_now().await;
                let inner = self.inner.lock(crate::replica::Class::Background).await;
                if inner.rebootstrap_context() != context {
                    continue 'pass;
                }
                needs.extend(inner.seal_rebootstrap_of(&plan, *scope, *id).await?);
            }
            return Ok(needs);
        }
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.seal_rebootstraps(domain).await
    }
    pub async fn removal_unbased(&self, domain: Scope) -> Result<bool, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.graph_for(domain)?;
        let Some(removing) = inner.last_removing_seal(domain)? else {
            return Ok(false);
        };
        for (_, id) in inner.domain_scopes(domain).await? {
            if inner.base_precedes(Some(id), domain, removing).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    #[cfg(test)]
    pub(crate) async fn replay_at_seals(
        &self,
        scope: ResourceScope,
        reset: bool,
    ) -> Result<(), Error> {
        self.replay_at_tip(scope, reset.then_some(self.followed_tip().await))
            .await
    }
    pub(crate) async fn replay_at_tip(
        &self,
        scope: ResourceScope,
        peer_tip: Option<TipId>,
    ) -> Result<(), Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        if peer_tip.is_some_and(|tip| tip != inner.workspace.tip) {
            return Err(Error::Conflict);
        }
        let reset = peer_tip.is_some();
        if inner.waits_for_direct_import(scope) {
            return Ok(());
        }
        if let Some(id) = inner.find_scope_id(scope).await?
            && let Some(base) = inner.base_seal(id).await?
            && inner.path_index(scope.domain, base)?.is_some()
        {
            return Ok(());
        }
        let need = inner
            .seal_need(scope)
            .await?
            .ok_or_else(|| denied("the scope's base sits at a seal of the followed path"))?;
        match need.replay {
            FrameReplay::Never => {
                return Err(denied("only a listed checkpoint restores this scope"));
            }
            FrameReplay::Peers if !reset => {
                return Err(denied("pruned frames must come again from a peer"));
            }
            FrameReplay::Local | FrameReplay::Peers => {}
        }
        let mut inner = inner;
        if inner.would_drop_a_last_copy(scope, None).await? {
            return Err(Error::Application(Box::new(crate::network::LastCopyKept)));
        }
        self.replay_again(inner, scope, reset).await
    }
    async fn replay_again<'a>(
        &'a self,
        mut inner: Guard<tokio::sync::MutexGuard<'a, Inner<A>>>,
        scope: ResourceScope,
        reset: bool,
    ) -> Result<(), Error> {
        let id = inner.scope_id(scope).await?;
        transaction!(inner, |inner| {
            inner.replay_scope(scope, id, reset).await?;
            inner.replace_stranded_signers().await?;
            if reset {
                inner.merge_restoration_guard(scope, (-1, None)).await?;
            }
            inner.settle_seal_rebootstrap(scope.domain).await?;
            Ok(())
        })?;
        inner.verified_at.remove(&id);
        inner = flush_guard(inner, &self.inner).await?;
        inner.publish_revision().await?;
        drop(inner);
        self.settle().await?;
        self.restored(scope).await?;
        self.finish_seal_rebootstrap(scope.domain).await?;
        Ok(())
    }
    pub async fn finish_seal_rebootstrap(&self, domain: Scope) -> Result<bool, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.graph_for(domain)?;
        let settled = transaction!(inner, |inner| inner.settle_seal_rebootstrap(domain).await)?;
        inner = flush_guard(inner, &self.inner).await?;
        inner.publish_revision().await?;
        Ok(settled)
    }
    pub async fn unlisted_checkpoints(
        &self,
        domain: Scope,
    ) -> Result<Vec<CheckpointRecordStatement>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let graph = inner.graph_for(domain)?;
        let mut records = Vec::new();
        let credential_time = now()?;
        if !inner.device_credential_valid(credential_time) {
            return Ok(records);
        }
        for (scope, id) in inner.domain_scopes_at(domain, credential_time).await? {
            let Some(signed) = inner
                .checkpoint_record(id, true)
                .await?
                .and_then(|record| record.signed)
            else {
                continue;
            };
            let Some(seal) = signed.statement.seal else {
                continue;
            };
            let checkpoint = signed.id()?;
            if !inner.owns_key(signed.signer())
                || graph.seal_by_id(seal).is_err()
                || graph
                    .checkpoints_at(seal)
                    .map_err(credential)?
                    .iter()
                    .any(|record| record.statement.checkpoint == checkpoint)
            {
                continue;
            }
            records.push(CheckpointRecordStatement {
                format: CHECKPOINT_RECORD_FORMAT,
                scope: domain,
                seal,
                table: scope,
                checkpoint,
                signer: signed.signer(),
                rows: signed.statement.rows.count,
            });
        }
        Ok(records)
    }
}
