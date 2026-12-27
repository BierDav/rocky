use super::*;
use crate::replica::checkpoint::{ReliefRequests, Window, relief_due_at};

const STAGES: [Stage; 3] = [
    Stage {
        seals_open_to_a_rival: 1,
        window: Window::Kept,
    },
    Stage {
        seals_open_to_a_rival: 0,
        window: Window::Kept,
    },
    Stage {
        seals_open_to_a_rival: 0,
        window: Window::Released,
    },
];

#[derive(Clone, Copy)]
struct Stage {
    seals_open_to_a_rival: usize,
    window: Window,
}

fn relieved_at(hard_bytes: u64) -> u64 {
    hard_bytes / 4
}

impl<A: RowApplication> Inner<A> {
    async fn relief_due(&self, relieving: ReliefRequests) -> Result<bool, Error> {
        Ok(self.relieved < relieving
            || self.budgeted_bytes().await? >= relief_due_at(self.limits.hard_bytes as u64))
    }
    async fn oldest_applied(&self, id: i64) -> Result<Option<i64>, Error> {
        let oldest = collect_rows(
            self.conn
                .query(
                    "SELECT position FROM secure_applied WHERE scope=? ORDER BY position LIMIT 1",
                    [id],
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
        let mut report = CompactReport::default();
        for stage in STAGES {
            if inner.compaction_lost(domain).await?.is_some() {
                report.waiting = Some("the compacted seal lost a race".into());
                break;
            }
            if !inner.relief_due(relieving).await? {
                break;
            }
            let rederiving = inner.rederive_marked.load(Ordering::Relaxed);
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
                .prune_oldest_first(inner, domain, stage.window, &mut report)
                .await?;
            if inner.budgeted_bytes().await? <= relieved_at(inner.limits.hard_bytes as u64) {
                inner.relieved = inner.relieved.max(relieving);
            }
        }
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
        inner = flush_guard(inner, &self.inner).await?;
        inner.publish_revision().await?;
        Ok(report)
    }
    async fn prune_oldest_first<'a>(
        &'a self,
        mut inner: Guard<tokio::sync::MutexGuard<'a, Inner<A>>>,
        domain: Scope,
        window: Window,
        report: &mut CompactReport,
    ) -> Result<Guard<tokio::sync::MutexGuard<'a, Inner<A>>>, Error> {
        let mut oldest = BTreeMap::new();
        for (scope, id) in inner.domain_scopes(domain).await? {
            if let Some(position) = inner.oldest_applied(id).await? {
                oldest.insert(position, (scope, id));
            }
        }
        while let Some((_, (scope, id))) = oldest.pop_first() {
            inner = flush_guard(inner, &self.inner).await?;
            let excess = inner
                .budgeted_bytes()
                .await?
                .saturating_sub(relieved_at(inner.limits.hard_bytes as u64));
            if excess == 0 {
                break;
            }
            let step = inner
                .prune_step(
                    scope,
                    Pruning::ToRelieve {
                        window,
                        bytes: excess,
                    },
                )
                .await?;
            report.pruned += step.pruned;
            if step.more {
                if let Some(position) = inner.oldest_applied(id).await? {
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
