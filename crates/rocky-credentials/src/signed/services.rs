use super::*;
use crate::testing::{Service, service, service_grant};
use crate::{Authority, DAY, MAX_LEASE, PrivateKey, Validity};
use std::time::Duration;

const NOW: u64 = 2_000_000_000;
const LEASE: Duration = Duration::from_secs(7 * DAY);

fn seal_key() -> [u8; 32] {
    crate::Exchange::new().1
}

fn verifies(service: &Service, chain: &CredentialChain, node: &PrivateKey, time: u64) -> bool {
    chain
        .verify_author(
            service.publisher.public_key(),
            node.public_key(),
            [5; 32],
            &RevocationSet::new(),
            time,
        )
        .is_ok()
}

fn raw(
    subject: PublicKey,
    kind: PrincipalKind,
    grants: Vec<ResourceGrant>,
    (not_before, expires): (u64, u64),
    delegations: u8,
    extended: Extended,
) -> Capability {
    Capability {
        subject,
        kind,
        grants,
        not_before,
        expires,
        delegations,
        extension: Extension::new(extended).unwrap(),
    }
}

fn pod_link(
    service: &Service,
    grants: Vec<ResourceGrant>,
    delegations: u8,
    leases: bool,
) -> (PrivateKey, CredentialChain) {
    let pod = PrivateKey::new();
    let held = &service.chain.0.last().unwrap().capability;
    let link = SignedCapability::sign(
        raw(
            pod.public_key(),
            PrincipalKind::Deployment,
            grants,
            (held.not_before, NOW + 7 * DAY),
            delegations,
            Extended {
                database: Some(service.database),
                leases,
                seal_key: leases.then(seal_key),
                ..Extended::default()
            },
        ),
        &service.key,
    )
    .unwrap();
    let mut chain = service.chain.clone();
    chain.0.push(link);
    (pod, chain)
}

fn certified(chain: CredentialChain, holder: &PrivateKey) -> Option<(PrivateKey, CredentialChain)> {
    let node = PrivateKey::new();
    let chain = chain.certify(holder, &node).ok()?;
    Some((node, chain))
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_pod_holding_exactly_the_services_access_certifies_a_node() {
    let service = service(NOW, Duration::from_secs(90 * DAY));
    let (pod, node, chain) = service.pod(NOW, LEASE);
    assert!(verifies(&service, &chain, &node, NOW));
    let pod_link = &chain.0[2].capability;
    assert_eq!(pod_link.kind, PrincipalKind::Deployment);
    assert_eq!(pod_link.subject, pod.public_key());
    assert_eq!(pod_link.delegations, 1);
    assert!(!pod_link.extended().unwrap().leases);
    assert_eq!(pod_link.expires, NOW + 7 * DAY);
    assert_eq!(
        chain.certificate().unwrap().capability.expires,
        pod_link.expires,
        "the pod's node certificate carries the lease"
    );
    let holder = chain
        .node_holder(
            service.publisher.public_key(),
            node.public_key(),
            &RevocationSet::new(),
            NOW,
        )
        .unwrap();
    assert_eq!(holder.subject, pod.public_key());
    assert_eq!(chain.principal(), Some(pod.public_key()));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_pod_whose_access_differs_from_the_services_is_refused() {
    let service = service(NOW, Duration::from_secs(90 * DAY));
    let held = service.chain.0.last().unwrap().capability.grants.clone();
    let equal = pod_link(&service, held.clone(), 1, false);
    let (node, chain) = certified(equal.1, &equal.0).unwrap();
    assert!(verifies(&service, &chain, &node, NOW));
    let subset = vec![held[0].clone()];
    let superset = [held.clone(), vec![service_grant(9)]].concat();
    let narrowed_rights = vec![
        ResourceGrant {
            rights: [rocky_core::Right::Read].into(),
            ..held[0].clone()
        },
        held[1].clone(),
    ];
    for grants in [subset, superset, narrowed_rights] {
        let (pod, chain) = pod_link(&service, grants, 1, false);
        let (node, chain) = certified(chain, &pod).unwrap();
        assert!(
            !verifies(&service, &chain, &node, NOW),
            "a pod holds exactly the service's access"
        );
    }
    let (pod, chain) = pod_link(&service, held, 1, false);
    let mut with_role = chain.clone();
    let last = with_role.0.pop().unwrap();
    let mut extended = last.capability.extended().unwrap();
    extended.role = Some([1; 32]);
    let link = SignedCapability::sign(
        Capability {
            extension: Extension::new(extended).unwrap(),
            ..last.capability
        },
        &service.key,
    )
    .unwrap();
    with_role.0.push(link);
    let (node, with_role) = certified(with_role, &pod).unwrap();
    assert!(!verifies(&service, &with_role, &node, NOW));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn leases_belong_only_to_a_service_deployment() {
    let service = service(NOW, Duration::from_secs(90 * DAY));
    let issuing = |kind, delegations, extended: Extended| {
        let subject = PrivateKey::new();
        let link = SignedCapability::sign(
            raw(
                subject.public_key(),
                kind,
                vec![service_grant(5)],
                (NOW - DAY, NOW + 30 * DAY),
                delegations,
                Extended {
                    database: Some(service.database),
                    ..extended
                },
            ),
            service.admin.signer.clone(),
        )
        .unwrap();
        let chain = service.admin.chain_of(link);
        chain
            .links(
                service.publisher.public_key(),
                Some((&RevocationSet::new(), NOW)),
            )
            .is_ok()
    };
    assert!(issuing(
        PrincipalKind::Deployment,
        2,
        Extended {
            leases: true,
            seal_key: Some(seal_key()),
            ..Extended::default()
        }
    ));
    for (kind, delegations, extended) in [
        (
            PrincipalKind::Deployment,
            2,
            Extended {
                leases: true,
                seal_key: Some(seal_key()),
                issues: true,
                ..Extended::default()
            },
        ),
        (
            PrincipalKind::User,
            2,
            Extended {
                leases: true,
                seal_key: Some(seal_key()),
                ..Extended::default()
            },
        ),
        (
            PrincipalKind::Deployment,
            3,
            Extended {
                leases: true,
                seal_key: Some(seal_key()),
                ..Extended::default()
            },
        ),
        (
            PrincipalKind::Deployment,
            1,
            Extended {
                leases: true,
                seal_key: Some(seal_key()),
                ..Extended::default()
            },
        ),
    ] {
        assert!(
            !issuing(kind, delegations, extended.clone()),
            "{kind:?} {delegations} {extended:?}"
        );
    }
    let scope = service.database.scope;
    let trusted = Authority::owner_in(&service.publisher, service.database)
        .unwrap()
        .issue_trusted(PrivateKey::new().public_key(), scope, NOW)
        .unwrap();
    let mut extended = trusted.capability.extended().unwrap();
    extended.leases = true;
    extended.seal_key = Some(seal_key());
    let trusted = SignedCapability::sign(
        Capability {
            extension: Extension::new(extended).unwrap(),
            ..trusted.capability
        },
        &service.publisher,
    )
    .unwrap();
    assert!(
        CredentialChain(vec![trusted])
            .links(service.publisher.public_key(), None)
            .is_err(),
        "a trusted grant never leases"
    );
    let node = PrivateKey::new();
    let (_, _, chain) = service.pod(NOW, LEASE);
    let pod = &chain.0[2];
    let mut leaf = chain.certificate().unwrap().capability.clone();
    let mut extended = leaf.extended().unwrap();
    extended.leases = true;
    extended.seal_key = Some(seal_key());
    extended.node = Some(crate::PeerId::of(node.public_key()));
    extended.possession =
        Some(crate::NodePossession::sign(&node, pod.capability.subject, service.database).unwrap());
    leaf.subject = node.public_key();
    leaf.extension = Extension::new(extended).unwrap();
    assert!(
        check_node(&leaf, pod.capability.subject).is_err(),
        "a node never leases"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_service_and_its_pods_never_name_a_person_another_pod_or_an_issuer() {
    let service = service(NOW, Duration::from_secs(90 * DAY));
    let held = service.chain.0.last().unwrap().capability.grants.clone();
    let user = |issuer: &PrivateKey, chain: &CredentialChain, delegations| {
        let subject = PrivateKey::new();
        let link = SignedCapability::sign(
            raw(
                subject.public_key(),
                PrincipalKind::User,
                held.clone(),
                (NOW - DAY, NOW + DAY),
                delegations,
                Extended {
                    database: Some(service.database),
                    ..Extended::default()
                },
            ),
            issuer,
        )
        .unwrap();
        let mut chain = chain.clone();
        chain.0.push(link);
        chain
            .links(
                service.publisher.public_key(),
                Some((&RevocationSet::new(), NOW)),
            )
            .is_ok()
    };
    assert!(
        !user(&service.key, &service.chain, 1),
        "a service names no person"
    );
    let (pod, _, pod_chain) = service.pod(NOW, LEASE);
    let pod_chain = pod_chain.without_certificate();
    assert!(!user(&pod, &pod_chain, 0), "a pod names no person");
    let next = PrivateKey::new();
    let link = SignedCapability::sign(
        raw(
            next.public_key(),
            PrincipalKind::Deployment,
            held.clone(),
            (NOW - DAY, NOW + DAY),
            0,
            Extended {
                database: Some(service.database),
                ..Extended::default()
            },
        ),
        &pod,
    )
    .unwrap();
    let mut chained = pod_chain.clone();
    chained.0.push(link);
    assert!(
        chained.links(service.publisher.public_key(), None).is_err(),
        "a pod leases no further pod"
    );
    let (_, lease_again) = pod_link(&service, held, 2, true);
    assert!(
        lease_again
            .links(service.publisher.public_key(), None)
            .is_err(),
        "a service leases no service"
    );
    assert!(
        certified(service.chain.clone(), &service.key)
            .is_none_or(|(node, chain)| { !verifies(&service, &chain, &node, NOW) }),
        "a service never runs as a node"
    );
    let revocations = RevocationSet::new();
    let publisher = service.publisher.public_key();
    assert!(
        service
            .chain
            .issuer(publisher, Some((&revocations, NOW)))
            .is_err()
    );
    assert!(service.chain.issuer(publisher, None).is_err());
    assert!(
        pod_chain
            .issuer(publisher, Some((&revocations, NOW)))
            .is_err()
    );
    assert!(pod_chain.issuer(publisher, None).is_err());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_lease_lasts_at_most_thirty_days_and_its_node_expires_with_it() {
    let service = service(NOW, Duration::from_secs(90 * DAY));
    assert!(
        service
            .chain
            .clone()
            .lease(
                &service.key,
                PrivateKey::new().public_key(),
                NOW,
                Duration::from_secs(MAX_LEASE + 1)
            )
            .is_err()
    );
    let (_, node, chain) = service.pod(NOW, Duration::from_secs(MAX_LEASE));
    assert!(verifies(&service, &chain, &node, NOW + MAX_LEASE - 1));
    assert!(!verifies(&service, &chain, &node, NOW + MAX_LEASE));
    let (_, node, chain) = service.pod(NOW + 85 * DAY, LEASE);
    assert_eq!(
        chain.0[2].capability.expires,
        service.chain.expires(),
        "a lease ends no later than its service"
    );
    assert!(!verifies(&service, &chain, &node, service.chain.expires()));
    let (pod, long) = {
        let pod = PrivateKey::new();
        let held = &service.chain.0.last().unwrap().capability;
        let link = SignedCapability::sign(
            raw(
                pod.public_key(),
                PrincipalKind::Deployment,
                held.grants.clone(),
                (NOW, NOW + MAX_LEASE + 2 * DAY),
                1,
                Extended {
                    database: Some(service.database),
                    ..Extended::default()
                },
            ),
            &service.key,
        )
        .unwrap();
        let mut chain = service.chain.clone();
        chain.0.push(link);
        (pod, chain)
    };
    let (node, long) = certified(long, &pod).unwrap();
    assert!(
        !verifies(&service, &long, &node, NOW + DAY),
        "a verifier refuses a longer lease"
    );
    let (pod, _, chain) = service.pod(NOW, LEASE);
    let node = PrivateKey::new();
    let mut forever = chain.certificate().unwrap().capability.clone();
    let mut extended = forever.extended().unwrap();
    extended.node = Some(crate::PeerId::of(node.public_key()));
    extended.possession =
        Some(crate::NodePossession::sign(&node, pod.public_key(), service.database).unwrap());
    forever.subject = node.public_key();
    forever.expires = crate::NEVER;
    forever.extension = Extension::new(extended).unwrap();
    let forever = chain.with_certificate(SignedCapability::sign(forever, &pod).unwrap());
    assert!(
        !verifies(&service, &forever, &node, NOW),
        "a pod's node never outlives its lease"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_service_lives_at_most_the_chain_lifetime_and_renews_with_its_access() {
    let service = service(NOW, Duration::from_secs(MAX_CHAIN_LIFETIME));
    let held = &service.chain.0.last().unwrap().capability;
    assert!(held.expires - held.not_before <= MAX_CHAIN_LIFETIME);
    let renewed = service
        .admin
        .renew(
            held,
            &RevocationSet::new(),
            Validity {
                issued_at: NOW + 100 * DAY,
                lifetime: Duration::from_secs(90 * DAY),
                clock_skew: Duration::from_secs(300),
            },
        )
        .unwrap();
    assert_eq!(renewed.capability.kind, PrincipalKind::Deployment);
    assert_eq!(renewed.capability.grants, held.grants);
    assert_eq!(renewed.capability.delegations, held.delegations);
    assert!(renewed.capability.extended().unwrap().leases);
    assert!(renewed.capability.expires > held.expires - 200 * DAY);
    let renewed = service.admin.chain_of(renewed);
    let pod = PrivateKey::new();
    let node = PrivateKey::new();
    let chain = renewed
        .lease(&service.key, pod.public_key(), NOW + 100 * DAY, LEASE)
        .unwrap()
        .certify(&pod, &node)
        .unwrap();
    assert!(verifies(&service, &chain, &node, NOW + 101 * DAY));
    let too_long = SignedCapability::sign(
        raw(
            PrivateKey::new().public_key(),
            PrincipalKind::Deployment,
            held.grants.clone(),
            (NOW, NOW + MAX_CHAIN_LIFETIME + 1),
            2,
            Extended {
                database: Some(service.database),
                leases: true,
                seal_key: Some(seal_key()),
                ..Extended::default()
            },
        ),
        service.admin.signer.clone(),
    )
    .unwrap();
    assert!(
        service
            .admin
            .chain_of(too_long)
            .links(service.publisher.public_key(), None)
            .is_err(),
        "a service outliving the chain lifetime is refused"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_leasing_service_and_only_it_names_its_own_sealing_key() {
    let service = service(NOW, Duration::from_secs(90 * DAY));
    let held = service.chain.0.last().unwrap();
    let extended = held.capability.extended().unwrap();
    assert_eq!(
        extended.seal_key,
        Some(service.seal_key),
        "issue_service signs the sealing key into S"
    );
    let decoded = Extension::new(extended.clone()).unwrap().read().unwrap();
    assert_eq!(decoded, extended, "the sealing key survives encoding");
    assert_eq!(
        crate::decode_bounded::<CredentialChain>(
            &crate::encode(&service.chain).unwrap(),
            crate::MAX_CREDENTIAL_BYTES
        )
        .unwrap()
        .0
        .last()
        .unwrap()
        .capability
        .extended()
        .unwrap()
        .seal_key,
        extended.seal_key
    );
    let shaped = |kind, delegations, extended: Extended| {
        let capability = raw(
            service.key.public_key(),
            kind,
            vec![service_grant(5)],
            (NOW, NOW + DAY),
            delegations,
            Extended {
                database: Some(service.database),
                ..extended
            },
        );
        let extended = capability.extended().unwrap();
        CredentialChain::shape(&capability, &extended, service.publisher.public_key()).is_ok()
    };
    assert!(shaped(PrincipalKind::Deployment, 2, extended.clone()));
    assert!(
        !shaped(
            PrincipalKind::Deployment,
            2,
            Extended {
                seal_key: None,
                ..extended.clone()
            }
        ),
        "a leasing service names a sealing key"
    );
    for kind in [PrincipalKind::Deployment, PrincipalKind::User] {
        assert!(
            !shaped(
                kind,
                1,
                Extended {
                    seal_key: Some(seal_key()),
                    ..Extended::default()
                }
            ),
            "only a leasing service names a sealing key: {kind:?}"
        );
    }
    let (_, _, chain) = service.pod(NOW, LEASE);
    assert_eq!(
        chain.0[2].capability.extended().unwrap().seal_key,
        None,
        "a pod's link carries no sealing key"
    );
    let converted =
        curve25519_dalek::edwards::CompressedEdwardsY(*service.key.public_key().as_bytes())
            .decompress()
            .unwrap()
            .to_montgomery()
            .to_bytes();
    let mut order_four = [0; 32];
    order_four[0] = 1;
    for refused in [converted, [0; 32], order_four] {
        assert!(
            !shaped(
                PrincipalKind::Deployment,
                2,
                Extended {
                    seal_key: Some(refused),
                    ..extended.clone()
                }
            ),
            "a sealing key is its own key, never the converted signing key or a small-order point"
        );
    }
}
