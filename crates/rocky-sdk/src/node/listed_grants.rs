use rocky_core::Commitment;
use rocky_credentials::PublicKey;
use rocky_platform::time::{Duration, Instant};
use std::collections::{BTreeMap, BTreeSet};

const LISTED_FOR: Duration = Duration::from_secs(600);
const LISTED_GRANTS: usize = 32;

struct Grant {
    identity: PublicKey,
    listed: BTreeSet<Commitment>,
    granted: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Ungranted {
    NoPendingEnrollment,
    Unlisted,
}
impl Ungranted {
    pub(super) fn reason(&self) -> &'static str {
        match self {
            Self::NoPendingEnrollment => "no pending enrollment of this node lists tip statements",
            Self::Unlisted => "the enrollment does not list these tip statements",
        }
    }
}

#[derive(Default)]
pub(super) struct ListedGrants(BTreeMap<PublicKey, Grant>);

impl ListedGrants {
    pub(super) fn grant(
        &mut self,
        (node, identity): (PublicKey, PublicKey),
        listed: Vec<Commitment>,
        now: Instant,
    ) {
        self.expire(now);
        if self.0.len() >= LISTED_GRANTS
            && !self.0.contains_key(&node)
            && let Some(oldest) = self
                .0
                .iter()
                .min_by_key(|(_, grant)| grant.granted)
                .map(|(node, _)| *node)
        {
            self.0.remove(&oldest);
        }
        self.0.insert(
            node,
            Grant {
                identity,
                listed: listed.into_iter().collect(),
                granted: now,
            },
        );
    }
    pub(super) fn identity_listing(
        &mut self,
        node: &PublicKey,
        ids: &[Commitment],
        now: Instant,
    ) -> Result<PublicKey, Ungranted> {
        self.expire(now);
        let grant = self.0.get(node).ok_or(Ungranted::NoPendingEnrollment)?;
        if !ids.iter().all(|id| grant.listed.contains(id)) {
            return Err(Ungranted::Unlisted);
        }
        Ok(grant.identity)
    }
    fn expire(&mut self, now: Instant) {
        self.0
            .retain(|_, grant| now.saturating_duration_since(grant.granted) < LISTED_FOR);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> PublicKey {
        rocky_credentials::PrivateKey::from_bytes(&[seed; 32]).public_key()
    }

    #[test]
    fn a_grant_serves_only_the_listed_statements_until_it_expires() {
        let start = Instant::now();
        let mut grants = ListedGrants::default();
        grants.grant((key(1), key(2)), vec![[1; 32], [2; 32]], start);
        assert_eq!(
            grants.identity_listing(
                &key(1),
                &[[2; 32]],
                start + LISTED_FOR - Duration::from_secs(1)
            ),
            Ok(key(2))
        );
        assert_eq!(
            grants.identity_listing(&key(1), &[[1; 32], [3; 32]], start),
            Err(Ungranted::Unlisted)
        );
        assert_eq!(
            grants.identity_listing(&key(3), &[[1; 32]], start),
            Err(Ungranted::NoPendingEnrollment)
        );
        assert_eq!(
            grants.identity_listing(&key(1), &[[1; 32]], start + LISTED_FOR),
            Err(Ungranted::NoPendingEnrollment)
        );
    }

    #[test]
    fn a_grant_past_the_cap_evicts_the_oldest_and_a_renewed_grant_evicts_none()
    -> Result<(), std::num::TryFromIntError> {
        let start = Instant::now();
        let cap = u8::try_from(LISTED_GRANTS)?;
        let mut grants = ListedGrants::default();
        for seed in 1..=cap {
            let at = start + Duration::from_secs(u64::from(seed));
            grants.grant((key(seed), key(200)), vec![[9; 32]], at);
        }
        let later = start + Duration::from_secs(100);
        grants.grant((key(5), key(200)), vec![[9; 32]], later);
        assert!(grants.identity_listing(&key(1), &[[9; 32]], later).is_ok());
        grants.grant((key(100), key(200)), vec![[9; 32]], later);
        assert_eq!(
            grants.identity_listing(&key(1), &[[9; 32]], later),
            Err(Ungranted::NoPendingEnrollment),
            "the oldest grant goes once the cap is reached"
        );
        for seed in 2..=cap {
            assert!(
                grants
                    .identity_listing(&key(seed), &[[9; 32]], later)
                    .is_ok()
            );
        }
        assert!(
            grants
                .identity_listing(&key(100), &[[9; 32]], later)
                .is_ok()
        );
        Ok(())
    }
}
