use rocky_core::Commitment;
use rocky_credentials::PublicKey;
use rocky_platform::time::{Duration, Instant};
use std::{collections::BTreeMap, sync::Arc};

const LISTED_FOR: Duration = Duration::from_secs(600);
const LISTED_GRANTS: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Approval {
    pub(super) node: PublicKey,
    pub(super) identity: PublicKey,
    pub(super) installation: Option<crate::EnrollmentId>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Page {
    pub(super) approval: Arc<Approval>,
    positions: Vec<usize>,
    inventory: bool,
}

struct Grant {
    approval: Arc<Approval>,
    listed: Vec<Commitment>,
    digest: Commitment,
    inventory_sent: Vec<bool>,
    statements_sent: Vec<bool>,
    last_progress: Instant,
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
pub(super) struct ListedGrants {
    grants: BTreeMap<PublicKey, Grant>,
    #[cfg(test)]
    pub(super) idle_limit: Option<Duration>,
}

impl ListedGrants {
    pub(super) fn grant(
        &mut self,
        (node, identity): (PublicKey, PublicKey),
        installation: Option<crate::EnrollmentId>,
        listed: Vec<Commitment>,
        now: Instant,
    ) {
        self.expire(now);
        if self.grants.len() >= LISTED_GRANTS
            && !self.grants.contains_key(&node)
            && let Some(oldest) = self
                .grants
                .iter()
                .min_by_key(|(_, grant)| grant.last_progress)
                .map(|(node, _)| *node)
        {
            self.grants.remove(&oldest);
        }
        self.grants.insert(
            node,
            Grant {
                approval: Arc::new(Approval {
                    node,
                    identity,
                    installation,
                }),
                digest: crate::tip_schemas::Inventory::digest(&listed),
                inventory_sent: vec![false; listed.len()],
                statements_sent: vec![false; listed.len()],
                listed,
                last_progress: now,
            },
        );
    }
    pub(super) fn withdraw(&mut self, node: &PublicKey) {
        self.grants.remove(node);
    }

    pub(super) fn served(&mut self, page: Page, now: Instant) -> Result<(), Ungranted> {
        self.expire(now);
        let grant = self
            .grants
            .get_mut(&page.approval.node)
            .filter(|grant| Arc::ptr_eq(&grant.approval, &page.approval))
            .ok_or(Ungranted::NoPendingEnrollment)?;
        let sent = if page.inventory {
            &mut grant.inventory_sent
        } else {
            &mut grant.statements_sent
        };
        for index in page.positions {
            if !std::mem::replace(&mut sent[index], true) {
                grant.last_progress = now;
            }
        }
        Ok(())
    }

    pub(super) fn inventory_page(
        &mut self,
        request: &rocky_credentials::TipInventoryRequest,
        now: Instant,
    ) -> Result<(Page, Vec<serde_bytes::ByteArray<32>>), Ungranted> {
        self.expire(now);
        let grant = self
            .grants
            .get(&request.node)
            .ok_or(Ungranted::NoPendingEnrollment)?;
        let offset = usize::try_from(request.offset).map_err(|_| Ungranted::Unlisted)?;
        if grant.digest != request.digest || offset >= grant.listed.len() {
            return Err(Ungranted::Unlisted);
        }
        let ids: Vec<_> = grant.listed[offset..]
            .iter()
            .take(rocky_credentials::TIP_INVENTORY_PAGE)
            .copied()
            .map(serde_bytes::ByteArray::new)
            .collect();
        Ok((
            Page {
                approval: grant.approval.clone(),
                positions: (offset..offset + ids.len()).collect(),
                inventory: true,
            },
            ids,
        ))
    }
    pub(super) fn identity_listing(
        &mut self,
        node: &PublicKey,
        ids: &[Commitment],
        now: Instant,
    ) -> Result<Page, Ungranted> {
        self.expire(now);
        let grant = self
            .grants
            .get(node)
            .ok_or(Ungranted::NoPendingEnrollment)?;
        let positions = ids
            .iter()
            .map(|id| {
                grant
                    .listed
                    .binary_search(id)
                    .map_err(|_| Ungranted::Unlisted)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Page {
            approval: grant.approval.clone(),
            positions,
            inventory: false,
        })
    }

    fn expire(&mut self, now: Instant) {
        #[cfg(test)]
        let limit = self.idle_limit.unwrap_or(LISTED_FOR);
        #[cfg(not(test))]
        let limit = LISTED_FOR;
        self.grants
            .retain(|_, grant| now.saturating_duration_since(grant.last_progress) < limit);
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
        grants.grant((key(1), key(2)), None, vec![[1; 32], [2; 32]], start);
        assert_eq!(
            grants
                .identity_listing(
                    &key(1),
                    &[[2; 32]],
                    start + LISTED_FOR - Duration::from_secs(1)
                )
                .map(|page| page.approval.identity),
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
    fn only_a_new_authorized_page_extends_an_idle_grant() {
        let start = Instant::now();
        let mut grants = ListedGrants::default();
        grants.grant((key(1), key(2)), None, vec![[1; 32], [2; 32]], start);
        let progress = start + LISTED_FOR - Duration::from_secs(1);
        let page = grants
            .identity_listing(&key(1), &[[1; 32]], progress)
            .unwrap();
        grants.served(page, progress).unwrap();
        let repeated = progress + LISTED_FOR - Duration::from_secs(1);
        let page = grants
            .identity_listing(&key(1), &[[1; 32]], repeated)
            .unwrap();
        grants.served(page, repeated).unwrap();
        assert_eq!(
            grants.identity_listing(&key(1), &[[3; 32]], repeated),
            Err(Ungranted::Unlisted)
        );
        assert_eq!(
            grants.identity_listing(&key(1), &[[2; 32]], progress + LISTED_FOR),
            Err(Ungranted::NoPendingEnrollment)
        );
    }

    #[test]
    fn a_replaced_grant_cannot_mix_pages_from_two_snapshots() {
        let start = Instant::now();
        let mut grants = ListedGrants::default();
        let issued = vec![[1; 32], [2; 32]];
        let database = rocky_core::Scope {
            mesh: rocky_core::MeshId([1; 16]),
            app: rocky_core::AppId([2; 16]),
            domain: rocky_core::DomainId([3; 16]),
        };
        let request = rocky_credentials::TipInventoryRequest::sign(
            database,
            crate::tip_schemas::Inventory::digest(&issued),
            1,
            &rocky_credentials::PrivateKey::from_bytes(&[1; 32]),
        )
        .unwrap();
        grants.grant((key(1), key(2)), None, issued, start);
        assert_eq!(
            grants.inventory_page(&request, start).unwrap().1[0].into_array(),
            [2; 32]
        );
        grants.grant((key(1), key(2)), None, vec![[1; 32], [3; 32]], start);
        assert_eq!(
            grants.inventory_page(&request, start),
            Err(Ungranted::Unlisted)
        );
        assert_eq!(
            grants.inventory_page(&request, start + LISTED_FOR),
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
            grants.grant((key(seed), key(200)), None, vec![[9; 32]], at);
        }
        let later = start + Duration::from_secs(100);
        grants.grant((key(5), key(200)), None, vec![[9; 32]], later);
        assert!(grants.identity_listing(&key(1), &[[9; 32]], later).is_ok());
        grants.grant((key(100), key(200)), None, vec![[9; 32]], later);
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
