use super::*;
use crate::MAX_LEASE;
use crate::testing::{Service, service};
use std::time::Duration;

const NOW: u64 = 2_000_000_000;
const LEASE: Duration = Duration::from_secs(7 * DAY);

fn pod_certificate(service: &Service, time: u64, lease: Duration) -> SignedCapability {
    let (_, _, chain) = service.pod(time, lease);
    chain.certificate().unwrap().clone()
}

fn linked(service: &Service, certificates: &[SignedCapability]) -> RevocationSet {
    let mut set = RevocationSet::new_in(service.database);
    for certificate in certificates {
        set.link(certificate.clone()).unwrap();
    }
    set
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_pod_certificate_is_pruned_the_day_after_its_lease_ends_and_never_returns() {
    let service = service(NOW, Duration::from_secs(90 * DAY));
    let certificate = pod_certificate(&service, NOW, LEASE);
    let expires = certificate.capability.expires;
    let id = certificate.id().unwrap();
    let set = linked(&service, std::slice::from_ref(&certificate));
    let last_held_day = (expires + LIFETIME_SKEW).div_ceil(DAY) * DAY - 1;
    for time in [
        NOW,
        expires - 1,
        expires,
        expires + LIFETIME_SKEW - 1,
        last_held_day,
    ] {
        assert!(set.pruned(time).holds_certificate(&id), "held at {time}");
    }
    for time in [
        last_held_day + 1,
        last_held_day + DAY,
        expires + MAX_CHAIN_LIFETIME,
    ] {
        assert!(!set.pruned(time).holds_certificate(&id), "pruned at {time}");
    }
    let pruned = set.pruned(last_held_day + 1);
    assert_eq!(pruned.pruned(last_held_day + 1), pruned);
    let mut merged = pruned.clone();
    merged
        .merge(
            &set,
            service.publisher.public_key(),
            service.database.scope.app,
            last_held_day + 1,
        )
        .unwrap();
    assert!(
        !merged.holds_certificate(&id),
        "a merge of an older set never brings an ended lease back"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn pruning_by_lease_is_monotone_in_time() {
    let service = service(NOW, Duration::from_secs(200 * DAY));
    let certificates: Vec<_> = (0..12)
        .map(|day| {
            pod_certificate(
                &service,
                NOW + day * DAY,
                Duration::from_secs((day % 4 + 1) * DAY),
            )
        })
        .collect();
    let set = linked(&service, &certificates);
    let mut previous: Option<BTreeSet<Commitment>> = None;
    for hour in 0..(20 * 24) {
        let held: BTreeSet<_> = set
            .pruned(NOW + hour * 3600)
            .certificate_ids()
            .copied()
            .collect();
        if let Some(previous) = &previous {
            assert!(
                held.is_subset(previous),
                "pruning never restores a certificate"
            );
        }
        previous = Some(held);
    }
    assert!(previous.unwrap().is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn revocations_of_a_service_and_its_pods_outlive_every_lease_they_end() {
    let service = service(NOW, Duration::from_secs(MAX_CHAIN_LIFETIME));
    let (pod, node, chain) = service.pod(NOW + 300 * DAY, Duration::from_secs(MAX_LEASE));
    let service_key = service.key.public_key();
    let revoke = |identities: BTreeSet<PublicKey>, nodes: BTreeSet<crate::PeerId>| {
        let signed = service
            .admin
            .revoke_in(
                Revocation {
                    app: service.database.scope.app,
                    issuer: service.admin.identity().unwrap(),
                    time: NOW,
                    mode: RevocationMode::Lost,
                    nodes,
                    identities,
                    capabilities: BTreeSet::new(),
                    cut: Vec::new(),
                },
                service.database,
            )
            .unwrap();
        RevocationSet::try_from(vec![signed]).unwrap()
    };
    let lease_end = service.chain.expires();
    assert!(
        chain.expires() <= lease_end,
        "a pod's lease ends with its service"
    );
    for set in [
        revoke([service_key].into(), BTreeSet::new()),
        revoke([pod.public_key()].into(), BTreeSet::new()),
        revoke(
            BTreeSet::new(),
            [crate::PeerId::of(node.public_key())].into(),
        ),
    ] {
        let kept = set.pruned(lease_end + LIFETIME_SKEW);
        assert_eq!(
            kept.len(),
            1,
            "a revocation outlives the lease it ends by the skew"
        );
        assert!(
            chain
                .verify(
                    service.publisher.public_key(),
                    node.public_key(),
                    &kept,
                    lease_end - 1,
                )
                .is_err()
        );
    }
    let unlink = chain
        .unlink(
            &pod,
            service.database.scope.app,
            NOW + 300 * DAY,
            node.public_key(),
        )
        .unwrap();
    let unlinked = RevocationSet::try_from(vec![unlink]).unwrap();
    let pod_end = chain.expires();
    assert_eq!(unlinked.pruned(pod_end + LIFETIME_SKEW).len(), 1);
    let after = (pod_end + LIFETIME_SKEW).div_ceil(DAY) * DAY;
    let gone = unlinked.pruned(after);
    assert!(
        gone.is_empty(),
        "a pod's unlink and certificate end together"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_churning_service_holds_a_bounded_revocation_set() {
    const PODS: u64 = 5;
    const DAYS: u64 = 100;
    let mut service = service(NOW, Duration::from_secs(MAX_CHAIN_LIFETIME));
    let mut set = RevocationSet::new_in(service.database);
    let mut most = 0;
    let mut largest = 0;
    for day in 0..DAYS {
        let time = NOW + day * DAY;
        if time + 30 * DAY >= service.chain.expires() {
            let held = service.chain.0.last().unwrap().capability.clone();
            let renewed = service
                .admin
                .renew(
                    &held,
                    &RevocationSet::new(),
                    crate::Validity {
                        issued_at: time,
                        lifetime: Duration::from_secs(MAX_CHAIN_LIFETIME),
                        clock_skew: Duration::from_secs(300),
                    },
                )
                .unwrap();
            service.chain = service.admin.chain_of(renewed);
        }
        let mut generation = RevocationSet::new_in(service.database);
        for _ in 0..PODS {
            let (pod, node, chain) = service.pod(time, LEASE);
            generation
                .link(chain.certificate().unwrap().clone())
                .unwrap();
            let drained = chain
                .unlink(&pod, service.database.scope.app, time, node.public_key())
                .unwrap();
            if day % 2 == 0 {
                generation = {
                    let mut with = RevocationSet::try_from(vec![drained]).unwrap();
                    with.merge(
                        &generation,
                        service.publisher.public_key(),
                        service.database.scope.app,
                        time,
                    )
                    .unwrap();
                    with
                };
            }
        }
        set.merge(
            &generation,
            service.publisher.public_key(),
            service.database.scope.app,
            time,
        )
        .unwrap();
        most = most.max(set.certificate_ids().count());
        largest = largest.max(set.to_bytes().unwrap().len());
    }
    let lease_days = LEASE.as_secs() / DAY;
    let bound = PODS * (lease_days + 2);
    assert!(
        most as u64 <= bound,
        "{most} certificates held; the bound is {bound}"
    );
    assert!(set.len() as u64 <= bound, "{} unlinks held", set.len());
    assert!(
        largest < MAX_REVOCATION_SET_BYTES / 16,
        "{largest} bytes held"
    );
}
