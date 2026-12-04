use super::*;
use crate::network::holdings::{HoldingProof, key_proof};

impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn holding_required(&self, scope: ResourceScope) -> bool {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .holding_required(scope)
    }

    pub(crate) async fn admissible_scopes(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        scopes: &[ResourceScope],
        proved: &std::collections::BTreeSet<ResourceScope>,
        held_readers: bool,
    ) -> Vec<ResourceScope> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        scopes
            .iter()
            .copied()
            .filter(|scope| {
                (!inner.holding_required(*scope) || proved.contains(scope))
                    && (inner.authorize_peer(peer, credentials, *scope).is_ok()
                        || (held_readers
                            && inner
                                .authorize_held_reader(peer, credentials, *scope)
                                .is_ok()))
            })
            .collect()
    }

    pub(crate) async fn holding_proofs(
        &self,
        binding: Commitment,
        scopes: &[ResourceScope],
    ) -> Result<Vec<(ResourceScope, Vec<HoldingProof>)>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut proofs = Vec::new();
        for scope in scopes {
            if !inner.partitioned(*scope) {
                continue;
            }
            let mut keys: Vec<_> = inner
                .opening_keys()
                .filter(|key| key.scope == *scope)
                .collect();
            keys.sort_unstable_by_key(|key| std::cmp::Reverse(key.generation));
            proofs.push((
                *scope,
                keys.into_iter()
                    .take(4)
                    .map(|key| {
                        Ok(HoldingProof {
                            epoch: key.generation,
                            value: key_proof(key, binding)?,
                        })
                    })
                    .collect::<Result<_, Error>>()?,
            ));
        }
        Ok(proofs)
    }

    pub(crate) async fn tuple_proofs(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        scopes: &[ResourceScope],
    ) -> Result<Vec<super::partition::PartitionOffer>, Error> {
        let mut offers = self.custody_offers(peer, credentials, scopes).await?;
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let own = inner.config.node.public_key();
        for scope in scopes {
            let Some(offer) = inner.partition_offer(*scope) else {
                continue;
            };
            let grants =
                inner.partition_grants(&inner.config.credentials, own, *scope, &offer.1)?;
            let peer_entitled_to_partition = inner
                .partition_grants(credentials, peer, *scope, &offer.1)
                .is_ok_and(|grants| {
                    grants.iter().any(|g| {
                        g.rows == RowSelection::All
                            && (g.rights.contains(&Right::Read)
                                || g.rights.contains(&Right::Custody))
                    })
                });
            if peer_entitled_to_partition
                && grants.iter().any(|g| g.rights.contains(&Right::Custody))
                && !grants.iter().any(|g| g.rights.contains(&Right::Read))
                && !offers.iter().any(|(offered, ..)| offered == scope)
            {
                offers.push(offer);
            }
        }
        Ok(offers)
    }

    pub(crate) async fn verify_holdings(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        binding: Commitment,
        candidates: &[HoldingCandidate<'_>],
    ) -> Result<Vec<ResourceScope>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut held = Vec::new();
        for (scope, proofs, offer) in candidates {
            if inner.verify_holding(peer, credentials, binding, *scope, proofs, *offer)? {
                held.push(*scope);
            }
        }
        Ok(held)
    }
}

pub(crate) type HoldingCandidate<'a> = (
    ResourceScope,
    &'a [HoldingProof],
    Option<(
        &'a rocky_core::PartitionTuple,
        &'a rocky_core::PartitionName,
    )>,
);

impl<A: RowApplication> Inner<A> {
    fn holding_required(&self, scope: ResourceScope) -> bool {
        if self.partitioned(scope) {
            return true;
        }
        if let Some(typed) = &self.workspace.typed {
            return !typed.declarations.iter().any(|table| table.scope == scope);
        }
        !self.tables.contains(&scope.table)
            || !self.domains.contains(&scope.domain.domain)
            || scope.domain.app != self.definition.app
    }

    fn verify_holding(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        binding: Commitment,
        scope: ResourceScope,
        proofs: &[HoldingProof],
        offer: Option<(&rocky_core::PartitionTuple, &rocky_core::PartitionName)>,
    ) -> Result<bool, Error> {
        if !self.partitioned(scope) {
            return Ok(false);
        }
        let known = match offer {
            Some((tuple, name)) => {
                if self.check_tuple(scope, tuple, name).is_err() {
                    return Ok(false);
                }
                tuple
            }
            None => match self.partitions.get(&scope) {
                Some(tuple) => tuple,
                None => return Ok(false),
            },
        };
        let grants = match self.partition_grants(credentials, peer, scope, known) {
            Ok(grants) => grants,
            Err(Error::Rejected(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        let whole = |right| {
            grants
                .iter()
                .any(|g| g.rows == RowSelection::All && g.rights.contains(&right))
        };
        if !whole(Right::Read) && !whole(Right::Custody) {
            return Ok(false);
        }
        let own = match self.partition_grants(
            &self.config.credentials,
            self.config.node.public_key(),
            scope,
            known,
        ) {
            Ok(grants) => grants,
            Err(Error::Rejected(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        let keyless = own.iter().any(|g| g.rights.contains(&Right::Custody))
            && !own.iter().any(|g| g.rights.contains(&Right::Read));
        if offer.is_some() && (keyless || (whole(Right::Custody) && !whole(Right::Read))) {
            return Ok(true);
        }
        for proof in proofs {
            if let Some(key) = self.opening_key(scope, proof.epoch)
                && crate::network::holdings::verify_key_proof(key, binding, &proof.value)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
