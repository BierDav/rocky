use super::*;

const LONGEST_PAUSE: Duration = crate::TRANSACTION_TIMEOUT;

fn pause_before_write(usage: rocky_secure::RetentionUsage) -> Duration {
    let unpaced = usage.hard_bytes / 4 * 3;
    let paced = (usage.hard_bytes - unpaced).max(1);
    let over = usage.budgeted_bytes.saturating_sub(unpaced).min(paced);
    LONGEST_PAUSE.mul_f64(over as f64 / paced as f64)
}

impl Node {
    pub(crate) async fn yield_to_history_relief(&self) -> Result<(), Failure> {
        let mut activity = self.sync_state.subscribe();
        let mut revisions = self.replica.observe_revision();
        let started = rocky_platform::time::Instant::now();
        while *activity.borrow_and_update() != SyncActivityState::Idle {
            revisions.borrow_and_update();
            let pause = pause_before_write(self.replica.retention_usage().await?);
            let Some(left) = pause
                .checked_sub(started.elapsed())
                .filter(|left| !left.is_zero())
            else {
                break;
            };
            tokio::select! {
                changed = activity.changed() => if changed.is_err() { break },
                changed = revisions.changed() => if changed.is_err() { break },
                () = rocky_platform::time::sleep(left) => break,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pause_grows_from_three_quarters_of_the_limit_to_a_transaction_timeout_at_it() {
        let at = |budgeted_bytes| {
            pause_before_write(rocky_secure::RetentionUsage {
                budgeted_bytes,
                hard_bytes: 64 << 20,
                relief_requested: false,
            })
        };
        assert_eq!(at(0), Duration::ZERO);
        assert_eq!(at(48 << 20), Duration::ZERO);
        assert_eq!(at(56 << 20), LONGEST_PAUSE / 2);
        assert_eq!(at(64 << 20), LONGEST_PAUSE);
        assert_eq!(at(u64::MAX), LONGEST_PAUSE);
    }
}
