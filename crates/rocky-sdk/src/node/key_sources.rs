use super::*;
use crate::scheduling::Retry;
use rocky_core::KeyEpoch;
use std::collections::BTreeSet;

type AwaitedKeys = BTreeSet<(ResourceScope, KeyEpoch)>;

struct Asked {
    lacked: AwaitedKeys,
    peer_generation: u64,
    retry: Retry,
    its_end_was_seen: bool,
}

#[derive(Default)]
pub(super) struct KeySources(BTreeMap<PublicKey, Asked>);
impl KeySources {
    fn worth_asking(&self, admin: &PublicKey, awaited: &AwaitedKeys, peer_generation: u64) -> bool {
        self.0.get(admin).is_none_or(|asked| {
            asked.peer_generation != peer_generation
                || !awaited.is_subset(&asked.lacked)
                || asked.retry.ready()
        })
    }
    fn asked_in_vain(
        &mut self,
        admin: PublicKey,
        awaited: AwaitedKeys,
        retry: Retry,
        peer_generation: u64,
    ) {
        let asked = self.0.entry(admin).or_insert_with(|| Asked {
            lacked: AwaitedKeys::new(),
            peer_generation,
            retry,
            its_end_was_seen: false,
        });
        if !awaited.is_subset(&asked.lacked) {
            asked.retry.reset();
        }
        asked.lacked = awaited;
        asked.peer_generation = peer_generation;
        asked.retry.failed();
        asked.its_end_was_seen = false;
    }
    fn a_pass_ended(&mut self) {
        for asked in self.0.values_mut().filter(|asked| asked.retry.ready()) {
            if std::mem::replace(&mut asked.its_end_was_seen, true) {
                asked.retry.failed();
            }
        }
    }
    fn forget_all_but(&mut self, admins: &BTreeSet<PublicKey>) {
        self.0.retain(|admin, _| admins.contains(admin));
    }
    fn deadline(&self) -> Option<rocky_platform::time::Instant> {
        self.0
            .values()
            .filter_map(|asked| asked.retry.deadline())
            .min()
    }
}

impl Node {
    fn key_sources(&self) -> std::sync::MutexGuard<'_, KeySources> {
        self.key_sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    pub(super) fn next_key_request(&self) -> Option<rocky_platform::time::Instant> {
        self.key_sources().deadline()
    }
    pub(super) fn pass_saw_the_ended_pauses(&self) {
        self.key_sources().a_pass_ended();
    }
    fn peer_generation(&self, peer: &PublicKey) -> u64 {
        let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
        retries.get(peer).map_or(0, |state| state.generation)
    }
    fn admins_worth_asking(&self, settings: &Settings, awaited: &AwaitedKeys) -> Vec<PublicKey> {
        let admins = settings.epoch_sources();
        let generations: Vec<_> = admins
            .iter()
            .map(|admin| (*admin, self.peer_generation(admin)))
            .collect();
        let mut sources = self.key_sources();
        sources.forget_all_but(&admins);
        generations
            .into_iter()
            .filter(|(admin, generation)| sources.worth_asking(admin, awaited, *generation))
            .map(|(admin, _)| admin)
            .collect()
    }
    pub(super) async fn may_ask_for_a_key(&self) -> Result<bool, Failure> {
        let awaited = self.replica.awaited_keys().await?;
        let settings = self.settings_snapshot().await;
        if awaited.is_empty() || !settings.renews_from_issuer() {
            *self.key_sources() = KeySources::default();
            return Ok(false);
        }
        Ok(!self.admins_worth_asking(&settings, &awaited).is_empty())
    }
    pub(super) async fn renew_for_rotated_keys(
        &self,
        transport: &dyn Transport,
        settings: &Settings,
        automatic: bool,
    ) -> Result<(), Failure> {
        if !settings.renews_from_issuer() {
            return Ok(());
        }
        let mut awaited = self.replica.awaited_keys().await?;
        if awaited.is_empty() {
            *self.key_sources() = KeySources::default();
            if self.awaits_rotated_keys().await {
                let _ = self.renew(Some(transport), true, None, true).await;
                self.ensure_not_revoked().await?;
            }
            return Ok(());
        }
        let keys_were_replaced = self.learned.load(Ordering::SeqCst);
        let mut admins = match automatic && !keys_were_replaced {
            true => self.admins_worth_asking(settings, &awaited),
            false => settings.epoch_sources().into_iter().collect(),
        };
        self.unreachable_last(&mut admins);
        for admin in admins {
            let _ = self.renew(Some(transport), true, Some(admin), true).await;
            self.ensure_not_revoked().await?;
            awaited = self.replica.awaited_keys().await?;
            if awaited.is_empty() {
                *self.key_sources() = KeySources::default();
                break;
            }
            let generation = self.peer_generation(&admin);
            self.key_sources().asked_in_vain(
                admin,
                awaited.clone(),
                self.peer_retry(admin).retry,
                generation,
            );
        }
        Ok(())
    }
    fn unreachable_last(&self, admins: &mut [PublicKey]) {
        let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
        admins.sort_by_key(|admin| {
            retries
                .get(admin)
                .is_some_and(|state| state.retry.failing() || !state.retry.ready())
        });
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;

    fn keys(generations: &[u64]) -> AwaitedKeys {
        let scope = ResourceScope {
            domain: rocky_core::Scope {
                mesh: rocky_core::MeshId([1; 16]),
                app: rocky_core::AppId([2; 16]),
                domain: rocky_core::DomainId([3; 16]),
            },
            encryption: [4; 32],
            table: [5; 32],
        };
        let key = |generation: &u64| (scope, KeyEpoch::new(*generation, &[7; 32]));
        generations.iter().map(key).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn an_admin_without_a_key_is_asked_again_after_a_change_or_a_while() {
        let admin = PrivateKey::new().public_key();
        let mut sources = KeySources::default();
        assert!(sources.worth_asking(&admin, &keys(&[2]), 0));
        assert!(sources.deadline().is_none());
        sources.asked_in_vain(admin, keys(&[2, 3]), Retry::default(), 0);
        assert!(!sources.worth_asking(&admin, &keys(&[2, 3]), 0));
        assert!(!sources.worth_asking(&admin, &keys(&[3]), 0));
        assert!(sources.worth_asking(&admin, &keys(&[2, 4]), 0));
        assert!(sources.worth_asking(&admin, &keys(&[2]), 1));
        let another = PrivateKey::new().public_key();
        assert!(sources.worth_asking(&another, &keys(&[2]), 0));
        sources.asked_in_vain(another, keys(&[2]), Retry::default(), 0);
        sources.forget_all_but(&[admin].into());
        assert!(sources.worth_asking(&another, &keys(&[2]), 0));
        let due = sources.deadline().unwrap();
        tokio::time::advance(due - rocky_platform::time::Instant::now()).await;
        assert!(sources.worth_asking(&admin, &keys(&[2, 3]), 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_that_ended_during_a_pass_leads_to_one_more_pass_and_then_a_longer_pause() {
        let now = rocky_platform::time::Instant::now;
        let admin = PrivateKey::new().public_key();
        let mut sources = KeySources::default();
        sources.asked_in_vain(admin, keys(&[2]), Retry::default(), 0);
        let mut pause = sources.deadline().unwrap() - now();
        sources.a_pass_ended();
        assert!(sources.deadline().unwrap() > now());
        tokio::time::advance(pause).await;
        sources.a_pass_ended();
        assert!(sources.deadline().unwrap() <= now());
        for _ in 0..5 {
            sources.a_pass_ended();
            let longer = sources.deadline().unwrap() - now();
            assert!(longer > pause);
            pause = longer;
            tokio::time::advance(pause).await;
        }
        sources.asked_in_vain(admin, keys(&[2]), Retry::default(), 0);
        tokio::time::advance(sources.deadline().unwrap() - now()).await;
        sources.a_pass_ended();
        assert!(sources.deadline().unwrap() <= now());
    }

    #[tokio::test(start_paused = true)]
    async fn an_admin_without_a_key_is_asked_less_and_less_often() {
        let admin = PrivateKey::new().public_key();
        let mut sources = KeySources::default();
        let mut waits = Vec::new();
        for _ in 0..8 {
            sources.asked_in_vain(admin, keys(&[2]), Retry::default(), 0);
            waits.push(sources.deadline().unwrap() - rocky_platform::time::Instant::now());
        }
        assert!(waits[7] > waits[0] * 20);
        sources.asked_in_vain(admin, keys(&[3]), Retry::default(), 0);
        let anew = sources.deadline().unwrap() - rocky_platform::time::Instant::now();
        assert!(anew < waits[7] / 20);
    }
}
