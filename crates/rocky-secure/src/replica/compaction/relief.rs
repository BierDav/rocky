use super::*;
use crate::replica::checkpoint::{
    OwnEntries, ReliefRequests, Window, own_writes_stop_at, relief_due_at,
};

const STAGES: [Stage; 4] = [
    Stage {
        seals_open_to_a_rival: 1,
        window: Window::Kept,
        own_entries: OwnEntries::KeptUntilTheirSealIsSafe,
    },
    Stage {
        seals_open_to_a_rival: 0,
        window: Window::Kept,
        own_entries: OwnEntries::KeptUntilTheirSealIsSafe,
    },
    Stage {
        seals_open_to_a_rival: 0,
        window: Window::Released,
        own_entries: OwnEntries::KeptUntilTheirSealIsSafe,
    },
    Stage {
        seals_open_to_a_rival: 0,
        window: Window::Released,
        own_entries: OwnEntries::Released,
    },
];

#[derive(Clone, Copy)]
struct Stage {
    seals_open_to_a_rival: usize,
    window: Window,
    own_entries: OwnEntries,
}
impl Stage {
    fn leaves(self, hard_bytes: u64) -> u64 {
        match self.own_entries {
            OwnEntries::KeptUntilTheirSealIsSafe => hard_bytes / 4,
            OwnEntries::Released => hard_bytes / 4 * 3,
        }
    }
}

const BASIS_TABLES: [(&str, bool); 5] = [
    ("secure_finalized", true),
    ("secure_checkpoints", true),
    ("secure_retention", true),
    ("secure_partitions", true),
    ("secure_scope_state", false),
];
const HOLDER_TABLES: [(&str, bool); 2] = [("secure_ack", true), ("secure_peer_frontiers", true)];

#[derive(PartialEq, Eq)]
struct Basis {
    domain: Scope,
    context: super::super::blockers::ReadinessContext,
    hard_bytes: usize,
    writes: u64,
    safe_seal: Option<Commitment>,
    own_writes_stop: bool,
}

type Holders = BTreeMap<(ResourceScope, Hash), Option<BTreeSet<rocky_credentials::PeerId>>>;

pub(in crate::replica) struct Unrelieved {
    basis: Basis,
    holder_writes: u64,
    holders: Holders,
    report: CompactReport,
}

impl<A: RowApplication> Inner<A> {
    async fn relief_due(&self, relieving: ReliefRequests) -> Result<bool, Error> {
        Ok(self.relieved < relieving
            || self.budgeted_bytes().await? >= relief_due_at(self.limits.hard_bytes as u64))
    }
    async fn own_writes_stop(&self) -> Result<bool, Error> {
        let one_was_refused = self.relieved < *self.history_relief.borrow();
        let stop = own_writes_stop_at(self.limits.hard_bytes as u64);
        Ok(one_was_refused || self.budgeted_bytes().await? >= stop)
    }
    async fn relief_basis(&self, domain: Scope) -> Result<Basis, Error> {
        Ok(Basis {
            domain,
            context: self.readiness_context(domain)?,
            hard_bytes: self.limits.hard_bytes,
            writes: self.writes_to(&BASIS_TABLES)?,
            safe_seal: self.safe_seal(domain).await?,
            own_writes_stop: self.own_writes_stop().await?,
        })
    }
    pub(in crate::replica) fn writes_to(
        &self,
        tables: &[(&'static str, bool)],
    ) -> Result<u64, Error> {
        let names = self.conn.names();
        let tables: Vec<_> = tables
            .iter()
            .map(|(table, updates)| {
                let physical = names.physical(table).unwrap_or(table);
                (physical.to_owned(), *updates)
            })
            .collect();
        let writes = self
            .conn
            .connection()
            .watch_writes(tables.iter().cloned())?;
        Ok(writes.selected_count(
            tables
                .iter()
                .map(|(table, updates)| (table.as_str(), *updates)),
        ))
    }
    async fn holders_of(&self, blocked: &[(ResourceScope, PruneBlock)]) -> Result<Holders, Error> {
        let mut holders = BTreeMap::new();
        for (scope, block) in blocked {
            match block {
                PruneBlock::SoleCopy { operation }
                | PruneBlock::Unacknowledged { operation, .. } => {
                    holders.insert(
                        (*scope, *operation),
                        self.holders(*scope, *operation).await?,
                    );
                }
                PruneBlock::NoCheckpoint | PruneBlock::NoPolicy | PruneBlock::Durability => {}
            }
        }
        Ok(holders)
    }
    async fn still_unrelieved(&self, basis: &Basis) -> Result<Option<&Unrelieved>, Error> {
        let Some(known) = self
            .unrelieved
            .as_ref()
            .filter(|known| known.basis == *basis)
        else {
            return Ok(None);
        };
        let nobody_else_holds_more = known.holders.is_empty()
            || self.writes_to(&HOLDER_TABLES)? == known.holder_writes
            || self.holders_of(&known.report.blocked).await? == known.holders;
        Ok(nobody_else_holds_more.then_some(known))
    }
    async fn oldest_to_prune(
        &self,
        (scope, id): (ResourceScope, i64),
        own_entries: OwnEntries,
        after: i64,
    ) -> Result<Option<i64>, Error> {
        let NotKept { condition, values } =
            NotKept::among(&self.kept_by(scope, own_entries).await?);
        let mut parameters = vec![SqlValue::Integer(id), SqlValue::Integer(after)];
        parameters.extend(values);
        let oldest = collect_rows(
            self.conn
                .query(
                    format!("SELECT a.position FROM secure_applied a JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>?{condition} ORDER BY a.position LIMIT 1"),
                    bindings(parameters),
                )
                .await?,
        )
        .await?;
        match oldest.first().map(Vec::as_slice) {
            Some([SqlValue::Integer(position)]) => Ok(Some(*position)),
            None => Ok(None),
            _ => Err(Error::Corrupt("applied position".into())),
        }
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn relief_may_free_space(&self, domain: Scope) -> Result<bool, Error> {
        let inner = self.inner.lock(Class::Background).await;
        let path = inner.path_seals(domain)?;
        let finalized = inner.finalized(domain).await?;
        let every_seal_is_final =
            offset(&path, &finalized).is_some_and(|start| start + finalized.len() == path.len());
        if !every_seal_is_final {
            return Ok(true);
        }
        let basis = inner.relief_basis(domain).await?;
        Ok(inner.still_unrelieved(&basis).await?.is_none())
    }
    pub async fn relieve_history(
        &self,
        domain: Scope,
        relieving: ReliefRequests,
    ) -> Result<CompactReport, Error> {
        let span = tracing::debug_span!(
            "relieve",
            domain = rocky_core::domain_label(&domain),
            pruned = tracing::field::Empty,
            outcome = tracing::field::Empty
        );
        let result = tracing::Instrument::instrument(
            self.relieve_in_stages(domain, relieving),
            span.clone(),
        )
        .await;
        if let Ok(report) = &result {
            span.record("pruned", report.pruned);
        }
        crate::network::trace::outcome(&span, &result);
        result
    }
    async fn relieve_in_stages(
        &self,
        domain: Scope,
        relieving: ReliefRequests,
    ) -> Result<CompactReport, Error> {
        let _alone = self.one_compaction.lock().await;
        let mut inner = self.inner.lock(Class::Background).await;
        inner.graph_for(domain)?;
        let credential_time = now()?;
        inner.require_device_credential(credential_time)?;
        inner.advance_safe_seal(domain).await?;
        let basis = inner.relief_basis(domain).await?;
        let holder_writes = inner.writes_to(&HOLDER_TABLES)?;
        let known = inner
            .still_unrelieved(&basis)
            .await?
            .map(|known| known.report.clone());
        #[cfg(not(test))]
        if let Some(report) = &known {
            return Ok(report.clone());
        }
        #[cfg(any(test, feature = "qualification"))]
        if known.is_none() {
            inner
                .flusher
                .measurements
                .work(super::super::lock::WorkUnit::ReliefAttempt, 1);
        }
        let mut report = CompactReport::default();
        let mut tried_everything = true;
        for stage in STAGES {
            if inner.compaction_lost(domain).await?.is_some() {
                report.waiting = Some("the compacted seal lost a race".into());
                tried_everything = false;
                break;
            }
            if !inner.relief_due(relieving).await? {
                tried_everything = false;
                break;
            }
            if stage.own_entries == OwnEntries::Released && !inner.own_writes_stop().await? {
                break;
            }
            let rederiving = inner.rederives_later().await?;
            tried_everything &= !rederiving;
            if !rederiving
                && let Some(target) = inner
                    .compaction_target(domain, stage.seals_open_to_a_rival, credential_time)
                    .await?
            {
                inner.recompacted = None;
                inner = match self
                    .compact_to(inner, domain, &target, credential_time)
                    .await
                {
                    Ok((inner, _)) => inner,
                    Err(Error::Rejected(reason))
                        if matches!(
                            reason.as_str(),
                            DEVICE_CREDENTIAL_EXPIRED | LINE_KEY_RETIRED | SNAPSHOT_WAIT
                        ) =>
                    {
                        let inner = self.inner.lock(Class::Background).await;
                        return self.deferred_compaction(inner, domain, reason).await;
                    }
                    Err(error) => return Err(error),
                };
            }
            report.blocked.clear();
            inner = self
                .prune_oldest_first(inner, domain, stage, &mut report)
                .await?;
            if inner.budgeted_bytes().await? <= stage.leaves(inner.limits.hard_bytes as u64) {
                inner.relieved = inner.relieved.max(relieving);
                tried_everything = false;
            }
        }
        tried_everything &= !report
            .blocked
            .iter()
            .any(|(_, block)| *block == PruneBlock::Durability)
            && inner.writes_to(&HOLDER_TABLES)? == holder_writes;
        if report.pruned > 0 {
            inner.reclaim_free_pages().await;
        }
        let finalized = inner.finalized(domain).await?;
        report.finalized = finalized.last().map(|known| known.seal);
        report.compacted = finalized
            .iter()
            .rev()
            .find(|known| known.compacted)
            .map(|known| known.seal);
        #[cfg(test)]
        if let Some(known) = known
            && (report.pruned > 0 || report.compacted != known.compacted)
        {
            return Err(Error::Corrupt(
                "relief waited although it could free space".into(),
            ));
        }
        inner.unrelieved = if tried_everything && report.pruned == 0 {
            let holders = inner.holders_of(&report.blocked).await?;
            Some(Unrelieved {
                basis,
                holder_writes,
                holders,
                report: report.clone(),
            })
        } else {
            None
        };
        inner = flush_guard(inner, &self.inner).await?;
        inner.publish_revision().await?;
        Ok(report)
    }
    async fn prune_oldest_first<'a>(
        &'a self,
        mut inner: Guard<tokio::sync::MutexGuard<'a, Inner<A>>>,
        domain: Scope,
        stage: Stage,
        report: &mut CompactReport,
    ) -> Result<Guard<tokio::sync::MutexGuard<'a, Inner<A>>>, Error> {
        let mut oldest = BTreeMap::new();
        let mut pruned_through = BTreeMap::new();
        for (scope, id) in inner.domain_scopes(domain).await? {
            if let Some(position) = inner
                .oldest_to_prune((scope, id), stage.own_entries, 0)
                .await?
            {
                oldest.insert(position, (scope, id));
            }
        }
        while let Some((_, (scope, id))) = oldest.pop_first() {
            inner = flush_guard(inner, &self.inner).await?;
            let excess = inner
                .budgeted_bytes()
                .await?
                .saturating_sub(stage.leaves(inner.limits.hard_bytes as u64));
            if excess == 0 {
                break;
            }
            let after = pruned_through.get(&id).copied().unwrap_or(0);
            let step = inner
                .prune_step(
                    scope,
                    Pruning::ToRelieve {
                        window: stage.window,
                        own_entries: stage.own_entries,
                        bytes: excess,
                    },
                    after,
                )
                .await?;
            report.pruned += step.pruned;
            pruned_through.insert(id, step.through);
            if step.more {
                if let Some(position) = inner
                    .oldest_to_prune((scope, id), stage.own_entries, step.through)
                    .await?
                {
                    oldest.insert(position, (scope, id));
                }
            } else if let Some(block) = step
                .blocked
                .filter(|block| !matches!(block, PruneBlock::NoPolicy))
            {
                report.blocked.push((scope, block));
            }
        }
        Ok(inner)
    }
}
