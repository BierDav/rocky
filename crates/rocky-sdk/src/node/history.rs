use super::*;
use rocky_secure::PruneBlock;

#[derive(Default)]
pub(super) struct RoutineCompaction {
    blocked: Vec<(ResourceScope, PruneBlock)>,
    failure: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    held: bool,
}

impl RoutineCompaction {
    fn settled(&self) -> bool {
        self.blocked.is_empty() && self.failure.is_none()
    }
}

impl Node {
    pub(super) async fn settle_history(&self) {
        self.finalize_seals().await;
        self.compact_routinely().await;
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn hold_routine_compaction(&self, held: bool) {
        self.routine_compaction().held = held;
    }
    async fn compact_routinely(&self) {
        #[cfg(any(test, feature = "test-support"))]
        if self.routine_compaction().held {
            return;
        }
        if self.replica.followed_bookmark().await.is_none() {
            return;
        }
        let scope = self.domain().scope;
        let compacted = async {
            if self.replica.removal_unbased(scope).await? {
                return Ok(None);
            }
            let status = self.replica.compaction_status(scope).await?;
            let behind = status.finalized.is_some() && status.finalized != status.compacted;
            if !behind && self.routine_compaction().settled() {
                return Ok(None);
            }
            let report = self.replica.compact_routinely(scope).await?;
            self.list_checkpoints(scope).await?;
            Ok::<_, Failure>(Some(report))
        }
        .await;
        let outcome = match compacted {
            Ok(None) => return,
            Ok(Some(report)) => {
                if report.pruned > 0 {
                    self.observations.touch();
                }
                (report.blocked, None)
            }
            Err(error) => {
                tracing::warn!(%error, "routine compaction failed");
                (Vec::new(), Some(error.to_string()))
            }
        };
        let mut routine = self.routine_compaction();
        (routine.blocked, routine.failure) = outcome;
    }
    fn routine_compaction(&self) -> std::sync::MutexGuard<'_, RoutineCompaction> {
        self.routine_compaction
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    pub(super) async fn history_status(&self) -> Result<crate::HistoryStatus, Failure> {
        let scope = self.domain().scope;
        let compaction = match self.replica.followed_bookmark().await {
            Some(_) => self.replica.compaction_status(scope).await?,
            None => rocky_secure::CompactionStatus::default(),
        };
        let usage = self.replica.retention_usage().await?;
        let routine = self.routine_compaction();
        Ok(crate::HistoryStatus {
            retained_bytes: usage.bytes,
            hard_limit_bytes: usage.hard_bytes,
            finalized_seal: compaction.finalized.map(Into::into),
            compacted_seal: compaction.compacted.map(Into::into),
            finalization_waiting: compaction.waiting,
            blocked: routine
                .blocked
                .iter()
                .filter_map(|(scope, block)| {
                    let observed = self.observed_scope(*scope);
                    Some(crate::HistoryBlock {
                        table: observed.table.unwrap_or(observed.table_id),
                        partition: observed.partition,
                        reason: reason(block)?,
                    })
                })
                .collect(),
            failure: routine.failure.clone(),
        })
    }
}

fn reason(block: &PruneBlock) -> Option<crate::HistoryBlockReason> {
    use crate::HistoryBlockReason as Reason;
    Some(match block {
        PruneBlock::NoPolicy => return None,
        PruneBlock::NoCheckpoint => Reason::NoCheckpoint,
        PruneBlock::Durability => Reason::Durability,
        PruneBlock::Unacknowledged { .. } => Reason::Unacknowledged,
        PruneBlock::SoleCopy { .. } => Reason::SoleCopy,
        PruneBlock::Unserved => Reason::Unserved,
    })
}
