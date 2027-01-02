use rocky_platform::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RetryCause {
    Dial,
    LinkEnded,
    Exchange,
    Repair,
}

pub(crate) struct Retry {
    cause: Option<RetryCause>,
    random: u64,
    failures: u32,
    deadline: Option<Instant>,
    epoch_millis: Option<u64>,
}
impl Default for Retry {
    fn default() -> Self {
        Self::seeded(rocky_platform::entropy::random_u64(), &[])
    }
}
impl Retry {
    pub fn seeded(seed: u64, identity: &[u8]) -> Self {
        let mut bytes = seed.to_le_bytes().to_vec();
        bytes.extend_from_slice(identity);
        let hash = rocky_core::commitment("rocky.retry.v1", &bytes);
        let mut initial = [0; 8];
        initial.copy_from_slice(&hash[..8]);
        Self {
            cause: None,
            random: u64::from_le_bytes(initial),
            failures: 0,
            deadline: None,
            epoch_millis: None,
        }
    }
    pub fn needs_exchange(&self) -> bool {
        self.cause
            .is_some_and(|cause| cause >= RetryCause::Exchange)
    }
    pub fn failed(&mut self) {
        self.failed_for(RetryCause::Dial);
    }
    pub fn failed_for(&mut self, cause: RetryCause) {
        self.cause = self.cause.max(Some(cause));
        let seconds = (1_u64 << self.failures.min(6)).min(60);
        self.failures = self.failures.saturating_add(1);
        self.random = self.random.wrapping_add(0x9e3779b97f4a7c15);
        let mut mixed = self.random;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d049bb133111eb);
        mixed ^= mixed >> 31;
        let millis = seconds * (750 + mixed % 501);
        self.deadline = Some(Instant::now() + Duration::from_millis(millis));
        self.epoch_millis = crate::status::epoch_millis().map(|time| time.saturating_add(millis));
    }
    pub fn soon(&mut self) {
        self.cause = Some(RetryCause::Repair);
        self.deadline = Some(Instant::now() + Duration::from_secs(1));
        self.epoch_millis = crate::status::epoch_millis().map(|time| time.saturating_add(1000));
    }
    pub fn wait_at_least_as_long_as(&mut self, other: &Self) {
        self.cause = self.cause.max(other.cause);
        if self.deadline < other.deadline {
            self.deadline = other.deadline;
            self.epoch_millis = other.epoch_millis;
        }
    }
    pub fn reset(&mut self) {
        self.failures = 0;
        self.wake();
    }
    pub fn survived(&mut self, age: Duration) {
        if age >= Duration::from_secs(60) {
            self.reset();
        }
    }
    pub fn wake(&mut self) {
        self.cause = None;
        self.deadline = None;
        self.epoch_millis = None;
    }
    pub fn failing(&self) -> bool {
        self.failures > 0
    }
    pub fn ready(&self) -> bool {
        self.deadline
            .is_none_or(|deadline| deadline <= Instant::now())
    }
    pub fn deadline_epoch_millis(&self) -> Option<u64> {
        self.epoch_millis
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
    #[cfg(test)]
    pub async fn wait(&self) {
        match self.deadline {
            Some(deadline) => rocky_platform::time::sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn reconnect_an_ended_link_cannot_hide_owed_work() {
        let mut retry = Retry::default();
        let mut link = Retry::default();
        retry.failed_for(RetryCause::Exchange);
        link.failed_for(RetryCause::LinkEnded);
        retry.wait_at_least_as_long_as(&link);
        retry.failed();
        assert!(retry.needs_exchange());
        retry.wake();
        assert!(retry.failing() && !retry.needs_exchange());
        retry.soon();
        retry.failed_for(RetryCause::LinkEnded);
        assert!(retry.needs_exchange());
        retry.reset();
        assert!(!retry.failing() && !retry.needs_exchange());
    }
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn jitter_spreads_nodes_with_the_same_seed_and_preserves_failure_history() {
        let mut a = Retry::seeded(7, b"node a");
        let mut b = Retry::seeded(7, b"node b");
        let mut replay = Retry::seeded(7, b"node a");
        for seconds in [1, 2, 4, 8, 16, 32, 60, 60] {
            a.failed();
            b.failed();
            replay.failed();
            let delay = a.deadline.unwrap() - Instant::now();
            assert!(delay >= Duration::from_millis(seconds * 750));
            assert!(delay <= Duration::from_millis(seconds * 1250));
            assert_ne!(a.deadline, b.deadline);
            assert_eq!(a.deadline, replay.deadline);
            tokio::time::advance(delay).await;
            assert!(a.ready() && a.failing(), "a pause that ended is no success");
        }
        a.survived(Duration::from_secs(59));
        assert_eq!(a.failures, 8);
        a.soon();
        assert_eq!(a.failures, 8);
        a.wake();
        assert_eq!(a.failures, 8);
        a.survived(Duration::from_secs(60));
        assert_eq!(a.failures, 0);
        assert!(!a.failing());
        assert!(a.deadline.is_none());
        assert!(
            rocky_platform::time::timeout(Duration::ZERO, a.wait())
                .await
                .is_err()
        );
    }
}
