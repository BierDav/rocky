use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Credentials,
    TableKey,
    ListKey,
    ExposureRotation,
}
pub(crate) enum Interrupted {
    PassIsDropped(Arc<tokio::sync::Notify>),
    Paused {
        reached: Arc<tokio::sync::Notify>,
        resume: Arc<tokio::sync::Notify>,
    },
    Fail,
    SettlingFails,
}
pub(crate) struct Interruption {
    pub(crate) before: Step,
    pub(crate) after_as_many: usize,
    pub(crate) how: Interrupted,
}

impl Node {
    pub(crate) fn interrupt(&self, interruption: Interruption) {
        *self
            .interruption
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(interruption);
    }
    pub(crate) fn still_to_interrupt(&self) -> bool {
        self.interruption
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }
    pub(crate) async fn table_keys_installed(&self) -> usize {
        let settings = self.settings.published();
        let domain = self.domain();
        let saved: std::collections::BTreeSet<_> = domain
            .scopes()
            .filter_map(|(name, scope)| Some((scope, *settings.keys.get(name)?.iter().max()?)))
            .collect();
        let all = saved.len();
        all - self.replica.uninstalled_keys(saved).await.len()
    }
    pub(crate) fn peers_never_retry(&self) {
        self.peers_never_retry.store(true, Ordering::SeqCst);
    }
    pub(in crate::node) async fn interrupted_before(&self, step: Step) -> Result<(), Failure> {
        let due = {
            let mut planned = self
                .interruption
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match planned.as_mut() {
                Some(plan) if plan.before == step && plan.after_as_many > 0 => {
                    plan.after_as_many -= 1;
                    None
                }
                Some(plan) if plan.before == step => planned.take(),
                _ => None,
            }
        };
        match due.map(|plan| plan.how) {
            Some(Interrupted::PassIsDropped(reached)) => {
                reached.notify_one();
                std::future::pending().await
            }
            Some(Interrupted::Paused { reached, resume }) => {
                reached.notify_one();
                resume.notified().await;
            }
            Some(Interrupted::Fail) => return Err("interrupted for test".into()),
            Some(Interrupted::SettlingFails) => self.replica.fail_to_settle_once_for_test().await,
            None => {}
        }
        Ok(())
    }
}
