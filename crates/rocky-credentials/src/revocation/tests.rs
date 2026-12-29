use super::*;
use crate::{Authority, PrivateKey};
use rocky_core::AppId;

const APP: AppId = AppId([7; 16]);
const NOW: u64 = 2_000_000_000;

thread_local! {
    static DERIVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CERTIFICATE_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
pub(super) fn count_derivation() {
    DERIVATIONS.with(|count| count.set(count.get() + 1));
}
fn derivations() -> usize {
    DERIVATIONS.with(std::cell::Cell::get)
}
pub(super) fn count_certificate_check() {
    CERTIFICATE_CHECKS.with(|count| count.set(count.get() + 1));
}
fn certificate_checks() -> usize {
    CERTIFICATE_CHECKS.with(std::cell::Cell::get)
}

fn issuer(publisher: &PrivateKey) -> (PrivateKey, CredentialChain) {
    issuer_at(publisher, NOW)
}
fn issuer_at(publisher: &PrivateKey, time: u64) -> (PrivateKey, CredentialChain) {
    let key = PrivateKey::new();
    let link = Authority::owner_in(
        publisher,
        crate::DatabaseContext {
            publisher: publisher.public_key(),
            scope: rocky_core::Scope {
                mesh: rocky_core::MeshId([1; 16]),
                app: APP,
                domain: rocky_core::DomainId([3; 16]),
            },
        },
    )
    .unwrap()
    .issue_trusted(
        key.public_key(),
        rocky_core::Scope {
            mesh: rocky_core::MeshId([1; 16]),
            app: APP,
            domain: rocky_core::DomainId([3; 16]),
        },
        time - 5 * DAY,
    )
    .unwrap();
    (key, CredentialChain(vec![link]))
}
fn signed(statement: Revocation, (key, chain): &(PrivateKey, CredentialChain)) -> SignedRevocation {
    SignedRevocation::sign(statement, crate::testing::signer(key, chain), chain).unwrap()
}
fn statement(issuer: &PrivateKey, time: u64, node: PublicKey) -> Revocation {
    Revocation {
        app: APP,
        issuer: issuer.public_key(),
        time,
        nodes: BTreeSet::new(),
        identities: [node, PrivateKey::new().public_key()].into(),
        capabilities: [[time as u8; 32]].into(),
        cut: Default::default(),
        mode: crate::RevocationMode::Lost,
    }
}
fn single(signed: &SignedRevocation) -> RevocationSet {
    RevocationSet::try_from(vec![signed.clone()]).unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn every_interleaving_of_merges_yields_one_digest() {
    let publisher = PrivateKey::new();
    let issuers = [issuer(&publisher), issuer(&publisher)];
    let mut statements: Vec<SignedRevocation> = (0..3)
        .map(|index| {
            let issuer = &issuers[index % 2];
            signed(
                statement(
                    &issuer.0,
                    NOW - index as u64 * DAY,
                    PrivateKey::new().public_key(),
                ),
                issuer,
            )
        })
        .collect();
    let target = PrivateKey::new().public_key();
    let conflicting_root_decisions = [
        (RevocationMode::Lost, NOW),
        (RevocationMode::Compromised, NOW - DAY),
    ];
    for (mode, time) in conflicting_root_decisions {
        let body = Revocation {
            identities: [target].into(),
            mode,
            ..statement(&publisher, time, target)
        };
        statements
            .push(SignedRevocation::sign(body, &publisher, &CredentialChain::default()).unwrap());
    }
    let mut digests = BTreeSet::new();
    let mut order: Vec<usize> = (0..statements.len()).collect();
    fn permutations(k: usize, order: &mut Vec<usize>, each: &mut dyn FnMut(&[usize])) {
        if k <= 1 {
            each(order);
            return;
        }
        for i in 0..k {
            permutations(k - 1, order, each);
            let swap = if k.is_multiple_of(2) { i } else { 0 };
            order.swap(swap, k - 1);
        }
    }
    let anchor = publisher.public_key();
    let mut each = |order: &[usize]| {
        let mut set = RevocationSet::new();
        for index in order {
            set.merge(&single(&statements[*index]), anchor, APP, NOW)
                .unwrap();
        }
        let again = set.clone();
        assert!(
            set.merge(&again, anchor, APP, NOW).unwrap().is_empty(),
            "merging a set again adds nothing"
        );
        assert!(set.revokes(&target));
        assert!(set.revokes_origin(&target));
        let decoded = RevocationSet::from_bytes(&set.to_bytes().unwrap()).unwrap();
        assert_eq!(decoded, set);
        assert!(decoded.revokes_origin(&target));
        digests.insert(set.digest(NOW).unwrap());
    };
    let count = order.len();
    permutations(count, &mut order, &mut each);
    for split in 1..statements.len() {
        let (left, right) = statements.split_at(split);
        let mut a = RevocationSet::try_from(left.to_vec()).unwrap();
        let mut b = RevocationSet::try_from(right.to_vec()).unwrap();
        let (a_copy, b_copy) = (a.clone(), b.clone());
        a.merge(&b_copy, anchor, APP, NOW).unwrap();
        b.merge(&a_copy, anchor, APP, NOW).unwrap();
        assert_eq!(
            a, b,
            "partial sets merge into each other in either direction"
        );
        digests.insert(a.digest(NOW).unwrap());
    }
    assert_eq!(digests.len(), 1);
    assert_ne!(
        digests.first().copied(),
        Some(RevocationSet::new().digest(NOW).unwrap())
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn the_mode_is_required_signed_and_only_the_root_may_cascade() {
    let publisher = PrivateKey::new();
    let target = PrivateKey::new().public_key();
    let body = statement(&publisher, NOW, target);
    let lost =
        SignedRevocation::sign(body.clone(), &publisher, &CredentialChain::default()).unwrap();
    let mut tampered = lost.clone();
    tampered.statement.mode = RevocationMode::Compromised;
    assert_ne!(lost.id().unwrap(), tampered.id().unwrap());
    assert!(
        tampered
            .verify_historic(publisher.public_key(), APP)
            .is_err()
    );
    let compromised =
        SignedRevocation::sign(tampered.statement, &publisher, &CredentialChain::default())
            .unwrap();
    compromised
        .verify_historic(publisher.public_key(), APP)
        .unwrap();

    let issuing = issuer(&publisher);
    let mut body = statement(&issuing.0, NOW, target);
    body.mode = RevocationMode::Compromised;
    assert!(
        SignedRevocation::sign(
            body,
            crate::testing::signer(&issuing.0, &issuing.1),
            &issuing.1
        )
        .is_err()
    );
    let mut forged = signed(statement(&issuing.0, NOW, target), &issuing);
    forged.statement.mode = RevocationMode::Compromised;
    assert!(forged.verify_historic(publisher.public_key(), APP).is_err());

    let mut old = serde_json::to_value(&lost).unwrap();
    old["statement"].as_object_mut().unwrap().remove("mode");
    assert!(serde_json::from_value::<SignedRevocation>(old).is_err());
    let current = single(&lost);
    let mut old = ReplicatedAuthority::from(current.clone());
    old.format = 3;
    assert!(RevocationSet::from_bytes(&encode(&old).unwrap()).is_err());
    assert_eq!(
        RevocationSet::from_bytes(&current.to_bytes().unwrap()).unwrap(),
        current
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn statements_past_the_cutoff_leave_the_digest_and_the_set() {
    let publisher = PrivateKey::new();
    let sign = |time| {
        let issuing = issuer_at(&publisher, time);
        SignedRevocation::sign(
            statement(&issuing.0, time, PrivateKey::new().public_key()),
            crate::testing::signer(&issuing.0, &issuing.1),
            &issuing.1,
        )
        .unwrap()
    };
    let fresh = sign(NOW);
    let old = sign(NOW - MAX_CHAIN_LIFETIME - LIFETIME_SKEW - DAY);
    assert!(!old.live(NOW));
    let expiry = fresh.expiry_day() * DAY;
    assert!(
        fresh.live(expiry - 1),
        "the same day-rounded cutoff applies on either side of the expiry instant"
    );
    assert!(!fresh.live(expiry));
    assert!(expiry >= fresh.statement.time + MAX_CHAIN_LIFETIME + LIFETIME_SKEW);

    let mut with_old = single(&fresh);
    let held = with_old.clone();
    with_old.statements.insert(old.id().unwrap(), old.clone());
    assert_eq!(with_old.digest(NOW).unwrap(), held.digest(NOW).unwrap());
    assert_eq!(with_old.live(NOW), 1);
    let mut set = single(&fresh);
    assert!(
        set.merge(&single(&old), publisher.public_key(), APP, NOW)
            .unwrap()
            .is_empty(),
        "an expired statement is not learned"
    );
    assert_eq!(set, held);
    let mut later = with_old.clone();
    later
        .merge(&RevocationSet::new(), publisher.public_key(), APP, NOW)
        .unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(
        held.digest(expiry).unwrap(),
        RevocationSet::new().digest(expiry).unwrap(),
        "past its own cutoff the fresh statement leaves too"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_bad_statement_is_refused_and_changes_nothing() {
    let publisher = PrivateKey::new();
    let issuing = issuer(&publisher);
    let issuer = &issuing.0;
    let node = PrivateKey::new().public_key();
    let good = signed(statement(issuer, NOW, node), &issuing);
    let mut set = single(&good);
    let before = set.clone();
    let mut forged = signed(
        statement(issuer, NOW, PrivateKey::new().public_key()),
        &issuing,
    );
    forged
        .statement
        .nodes
        .insert(crate::PeerId::of(PrivateKey::new().public_key()));
    let mut other_app = good.clone();
    other_app.statement.app = AppId([8; 16]);
    let other_publisher = signed(
        statement(issuer, NOW, PrivateKey::new().public_key()),
        &(issuer.clone(), self::issuer(&PrivateKey::new()).1),
    );
    let member_without_issuer_authority = {
        let key = PrivateKey::new();
        let link = Authority::owner(&publisher)
            .issue(
                key.public_key(),
                vec![rocky_core::ResourceGrant {
                    scope: rocky_core::ResourceScope {
                        domain: rocky_core::Scope {
                            mesh: rocky_core::MeshId([0; 16]),
                            app: APP,
                            domain: rocky_core::DomainId([0; 16]),
                        },
                        table: [1; 32],
                        encryption: [2; 32],
                    },
                    rows: rocky_core::RowSelection::All,
                    rights: [rocky_core::Right::Read].into(),
                    fields: rocky_core::FieldSelection::Only(BTreeSet::new()),
                }],
                crate::Validity {
                    issued_at: NOW,
                    lifetime: std::time::Duration::from_secs(DAY),
                    clock_skew: std::time::Duration::from_secs(0),
                },
            )
            .unwrap();
        signed(
            statement(&key, NOW, PrivateKey::new().public_key()),
            &(key, CredentialChain(vec![link])),
        )
    };
    let mut owner_revoked = statement(issuer, NOW, node);
    owner_revoked.identities.insert(publisher.public_key());
    let owner_revoked = signed(owner_revoked, &issuing);
    let fresh = signed(
        statement(issuer, NOW, PrivateKey::new().public_key()),
        &issuing,
    );
    for bad in [
        forged,
        other_app,
        other_publisher,
        member_without_issuer_authority,
        owner_revoked,
    ] {
        if let Ok(incoming) = RevocationSet::try_from(vec![fresh.clone(), bad]) {
            assert!(
                set.merge(&incoming, publisher.public_key(), APP, NOW)
                    .is_err(),
                "a bad statement keeps the good one beside it from being learned"
            );
        }
        assert_eq!(set, before);
    }
    let mut huge = statement(issuer, NOW, node);
    huge.identities = (0..300).map(|_| PrivateKey::new().public_key()).collect();
    assert!(
        SignedRevocation::sign(huge, crate::testing::signer(issuer, &issuing.1), &issuing.1)
            .is_err(),
        "a statement over the size limit is refused when signed"
    );
    assert!(
        SignedRevocation::sign(statement(issuer, NOW, node), &publisher, &issuing.1).is_err(),
        "an identity signs only statements naming it"
    );
    let empty = Revocation {
        nodes: BTreeSet::new(),
        identities: BTreeSet::new(),
        capabilities: BTreeSet::new(),
        ..statement(issuer, NOW, node)
    };
    assert!(
        SignedRevocation::sign(
            empty,
            crate::testing::signer(issuer, &issuing.1),
            &issuing.1
        )
        .is_err()
    );
    let pair = RevocationSet::try_from(vec![good.clone(), fresh.clone()]).unwrap();
    let mut reversed: Vec<SignedRevocation> = pair.clone().into();
    reversed.reverse();
    assert!(
        RevocationSet::from_bytes(&encode(&reversed).unwrap()).is_err(),
        "the encoding is canonical; a set in another order is refused"
    );
    assert_eq!(
        RevocationSet::from_bytes(&pair.to_bytes().unwrap()).unwrap(),
        pair
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn only_the_root_ends_the_links_it_signed() {
    let publisher = PrivateKey::new();
    let revoke = |by: &(PrivateKey, CredentialChain), target: &PrivateKey| {
        let mut body = statement(&by.0, NOW, PrivateKey::new().public_key());
        body.identities = [target.public_key()].into();
        signed(body, by)
    };
    let (a, b) = (issuer(&publisher), issuer(&publisher));
    let mut set = single(&revoke(&a, &b.0));
    set.merge(&single(&revoke(&b, &a.0)), publisher.public_key(), APP, NOW)
        .unwrap();
    assert!(set.revokes(&a.0.public_key()) && set.revokes(&b.0.public_key()));
    assert_eq!(set.len(), 2);
    assert!(
        a.1.issuer(publisher.public_key(), Some((&set, NOW)))
            .is_ok()
    );
    assert!(
        b.1.issuer(publisher.public_key(), Some((&set, NOW)))
            .is_ok()
    );
    let root = SignedRevocation::sign(
        Revocation {
            identities: [a.0.public_key()].into(),
            ..statement(&publisher, NOW, PrivateKey::new().public_key())
        },
        &publisher,
        &CredentialChain::default(),
    )
    .unwrap();
    let set = single(&root);
    assert!(
        a.1.issuer(publisher.public_key(), Some((&set, NOW)))
            .is_err(),
        "the root ends a"
    );
    assert!(
        b.1.issuer(publisher.public_key(), Some((&set, NOW)))
            .is_ok()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn signing_adds_a_bounded_overhead() {
    let publisher = PrivateKey::new();
    let issuing = issuer(&publisher);
    let body = statement(&issuing.0, NOW, PrivateKey::new().public_key());
    let signed = signed(body.clone(), &issuing);
    let overhead = encode(&signed).unwrap().len()
        - encode(&body).unwrap().len()
        - encode(&issuing.1).unwrap().len();
    assert!(overhead <= SIGNATURE_OVERHEAD, "{overhead}");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn an_expired_statement_stays_only_while_it_is_needed() {
    let publisher = PrivateKey::new();
    let database = (publisher.public_key(), APP);
    let signed = |time| {
        let issuer = issuer_at(&publisher, time);
        signed(
            statement(&issuer.0, time, PrivateKey::new().public_key()),
            &issuer,
        )
    };
    let old = signed(NOW - MAX_CHAIN_LIFETIME - LIFETIME_SKEW - DAY);
    let fresh = signed(NOW);
    let needed = BTreeSet::from([old.id().unwrap()]);
    let merged = |needed: &BTreeSet<Commitment>, learned: &SignedRevocation| {
        let mut set = single(&old);
        set.merge_keeping(&single(learned), database, NOW, needed)
            .unwrap();
        set
    };
    let kept = merged(&needed, &fresh);
    assert!(kept.get(&old.id().unwrap()).is_some());
    assert_eq!(kept.live(NOW), 1);
    assert_eq!(
        kept.digest(NOW).unwrap(),
        single(&fresh).digest(NOW).unwrap(),
        "a kept statement starts no exchange"
    );
    assert_eq!(merged(&BTreeSet::new(), &fresh), single(&fresh));

    let mut unaware = single(&fresh);
    let learned = unaware.merge_keeping(&single(&old), database, NOW, &BTreeSet::new());
    assert!(learned.unwrap().is_empty());
    assert_eq!(unaware, single(&fresh));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn expired_statements_never_take_the_room_of_a_new_one() {
    let publisher = PrivateKey::new();
    let database = (publisher.public_key(), APP);
    let old = issuer_at(&publisher, NOW - MAX_CHAIN_LIFETIME - LIFETIME_SKEW - DAY);
    let fresh = issuer(&publisher);
    let large = |issuer: &(PrivateKey, CredentialChain), time: u64| {
        let named = |index: u64| rocky_core::commitment("rocky.test", &index.to_le_bytes());
        let body = Revocation {
            capabilities: (time * 60..(time + 1) * 60).map(named).collect(),
            ..statement(&issuer.0, time, PrivateKey::new().public_key())
        };
        single(&signed(body, issuer))
    };
    let bytes = |set: &RevocationSet| encode(set).unwrap().len();
    let mut full = RevocationSet::new();
    let hold = |set: &mut RevocationSet, index: u64| {
        let expired = large(&old, NOW - MAX_CHAIN_LIFETIME - LIFETIME_SKEW - DAY + index);
        set.insert(expired.statements().next().unwrap().clone())
            .unwrap();
    };
    hold(&mut full, 0);
    let first = bytes(&full);
    hold(&mut full, 1);
    let each = bytes(&full) - first;
    for index in 2..(MAX_REVOCATION_SET_BYTES / each - 1) as u64 {
        hold(&mut full, index);
    }
    full.check_size().unwrap();
    let needed: BTreeSet<Commitment> = full.statements.keys().copied().collect();
    let mut learned = RevocationSet::new();
    for index in 0..4 {
        let new = large(&fresh, NOW + index);
        learned
            .insert(new.statements().next().unwrap().clone())
            .unwrap();
    }
    let added = full.merge_keeping(&learned, database, NOW, &needed);
    assert_eq!(added.unwrap().len(), 4);
    assert_eq!(full, learned);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_root_statement_is_permanent() {
    let publisher = PrivateKey::new();
    let old = NOW - 10 * MAX_CHAIN_LIFETIME;
    let root = SignedRevocation::sign(
        statement(&publisher, old, PrivateKey::new().public_key()),
        &publisher,
        &CredentialChain::default(),
    )
    .unwrap();
    assert!(root.root() && root.live(NOW) && root.live(u64::MAX - 1));
    assert!(!root.statement.live(NOW));
    let mut set = RevocationSet::new();
    assert_eq!(
        set.merge(&single(&root), publisher.public_key(), APP, NOW)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(set.pruned(u64::MAX - 1).len(), 1);
}

fn forked_links() -> (PrivateKey, Vec<SignedCapability>) {
    let root = PrivateKey::new();
    let identity = PrivateKey::new();
    let scope = rocky_core::Scope {
        mesh: rocky_core::MeshId([1; 16]),
        app: APP,
        domain: rocky_core::DomainId([3; 16]),
    };
    let grant = CredentialChain(vec![
        Authority::owner(&root)
            .issue_trusted(identity.public_key(), scope, NOW)
            .unwrap(),
    ]);
    let certify = |sequence: u32, previous: Option<Commitment>| {
        grant
            .clone()
            .certify_member(&identity, &PrivateKey::new(), u64::from(sequence), previous)
            .unwrap()
            .certificate()
            .unwrap()
            .clone()
    };
    let mut certificates = vec![certify(0, None)];
    for sequence in 1..5 {
        let previous = certificates.last().unwrap().id().unwrap();
        certificates.push(certify(sequence, Some(previous)));
    }
    let fork_at_sequence_one = certify(1, Some(certificates[0].id().unwrap()));
    certificates.push(fork_at_sequence_one);
    (root, certificates)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn batched_links_hold_what_single_links_hold() {
    let (root, certificates) = forked_links();
    let mut single = RevocationSet::new();
    for certificate in &certificates {
        assert!(single.link(certificate.clone()).unwrap());
    }
    assert!(!single.link(certificates[0].clone()).unwrap());
    assert!(single.has_revocations());
    let mut merged = RevocationSet::new();
    merged.merge(&single, root.public_key(), APP, NOW).unwrap();
    let decoded = RevocationSet::from_bytes(&single.to_bytes().unwrap()).unwrap();
    for set in [&merged, &decoded] {
        assert_eq!(set, &single);
        assert!(set.has_revocations());
        assert_eq!(set.digest(NOW).unwrap(), single.digest(NOW).unwrap());
    }
    assert_ne!(
        single.digest(NOW).unwrap(),
        RevocationSet::new().digest(NOW).unwrap()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_held_membership_certificate_is_checked_once() {
    let (root, certificates) = forked_links();
    let before = certificate_checks();
    let mut held = RevocationSet::new();
    for certificate in &certificates {
        held.link(certificate.clone()).unwrap();
    }
    assert_eq!(certificate_checks() - before, certificates.len());

    let before = certificate_checks();
    let database = crate::membership::node_database(&certificates[0]).unwrap();
    held.verify(root.public_key(), APP).unwrap();
    held.verify_in(database).unwrap();
    assert!(!held.link(certificates[0].clone()).unwrap());
    let mut merged = held.clone();
    merged.merge_in(&held, database, NOW).unwrap();
    let mut fresh = RevocationSet::new();
    fresh.merge(&held, root.public_key(), APP, NOW).unwrap();
    assert_eq!(fresh, held);
    assert_eq!(
        certificate_checks() - before,
        0,
        "verifying, relinking or merging certificates a set already holds checks none again"
    );
    let elsewhere = crate::DatabaseContext {
        publisher: PrivateKey::new().public_key(),
        ..database
    };
    assert!(held.verify(elsewhere.publisher, APP).is_err());
    assert!(held.verify(root.public_key(), AppId([8; 16])).is_err());
    assert!(held.verify_in(elsewhere).is_err());

    let before = certificate_checks();
    let decoded = RevocationSet::from_bytes(&held.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded, held);
    assert_eq!(
        certificate_checks() - before,
        certificates.len(),
        "decoded bytes are checked like any untrusted certificate"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn whole_set_derivations_are_computed_once_per_change() {
    let (_, certificates) = forked_links();
    let mut set = RevocationSet::new();
    for certificate in &certificates[..5] {
        set.link(certificate.clone()).unwrap();
    }
    let judge = |set: &RevocationSet| {
        certificates
            .iter()
            .filter(|certificate| {
                set.ends_node_of(certificate.issuer, certificate.capability.subject, false)
                    || set.ends_at(certificate, false).unwrap()
                    || set.revokes(&certificate.capability.subject)
            })
            .count()
    };
    let before = derivations();
    assert_eq!(judge(&set), 0);
    let fingerprint = set.fingerprint().unwrap();
    for _ in 0..10 {
        assert_eq!(set.fingerprint().unwrap(), fingerprint);
    }
    assert_eq!(set.clone().fingerprint().unwrap(), fingerprint);
    assert_eq!(derivations() - before, 2);

    set.link(certificates[5].clone()).unwrap();
    let before = derivations();
    assert!(
        judge(&set) > 0,
        "the fork ends the nodes linked past its place"
    );
    assert_ne!(set.fingerprint().unwrap(), fingerprint);
    assert_eq!(derivations() - before, 2);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn no_statement_revokes_the_publisher_or_recovers_to_it() {
    let publisher = PrivateKey::new();
    let anchor = publisher.public_key();
    let by_root =
        |body: Revocation| SignedRevocation::sign(body, &publisher, &CredentialChain::default());
    by_root(statement(&publisher, NOW, PrivateKey::new().public_key()))
        .unwrap()
        .verify_historic(anchor, APP)
        .unwrap();
    assert!(
        by_root(statement(&publisher, NOW, anchor))
            .unwrap()
            .verify_historic(anchor, APP)
            .is_err(),
        "not even the root revokes the publisher identity"
    );
    let issuer = issuer(&publisher);
    assert!(
        signed(statement(&issuer.0, NOW, anchor), &issuer)
            .verify_historic(anchor, APP)
            .is_err()
    );
}

fn trusted(root: &PrivateKey, identity: &PrivateKey) -> CredentialChain {
    let scope = rocky_core::Scope {
        mesh: rocky_core::MeshId([1; 16]),
        app: APP,
        domain: rocky_core::DomainId([3; 16]),
    };
    CredentialChain(vec![
        Authority::owner(root)
            .issue_trusted(identity.public_key(), scope, NOW)
            .unwrap(),
    ])
}
fn claim(
    grant: &CredentialChain,
    node: PublicKey,
    possession: Option<crate::NodePossession>,
) -> crate::Capability {
    crate::Capability {
        subject: node,
        kind: rocky_core::PrincipalKind::Node,
        grants: Vec::new(),
        not_before: NOW,
        expires: crate::NEVER,
        delegations: 0,
        extension: crate::Extension::new(crate::Extended {
            node: Some(crate::PeerId::of(node)),
            sequence: Some(0),
            database: Some(grant.database_context(grant.0[0].issuer).unwrap()),
            possession,
            ..crate::Extended::default()
        })
        .unwrap(),
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_membership_certificate_for_another_identitys_node_without_its_signature_is_refused() {
    let (root, a, b, node) = (
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
    );
    let a_chain = trusted(&root, &a).certify(&a, &node).unwrap();
    let mut known = RevocationSet::new();
    assert!(known.link(a_chain.certificate().unwrap().clone()).unwrap());
    let b_grant = trusted(&root, &b);
    let database = b_grant.database_context(root.public_key()).unwrap();
    let replayed = a_chain
        .certificate()
        .unwrap()
        .capability
        .extended()
        .unwrap()
        .possession;
    let impostor =
        crate::NodePossession::sign(&PrivateKey::new(), b.public_key(), database).unwrap();
    for possession in [None, replayed, Some(impostor)] {
        let capability = claim(&b_grant, node.public_key(), possession);
        assert!(
            SignedCapability::sign(capability.clone(), &b).is_err(),
            "an identity cannot issue a certificate the node never signed for it"
        );
        let forged = SignedCapability::sign_unchecked_node(capability, &b);
        let before = known.clone();
        assert!(known.link(forged.clone()).is_err());
        assert_eq!(known, before);
        let mut gossiped = RevocationSet::new();
        gossiped
            .certificates
            .insert(forged.id().unwrap(), forged.clone());
        assert!(RevocationSet::from_bytes(&gossiped.to_bytes().unwrap()).is_err());
        let admitted = b_grant.clone().with_certificate(forged.clone());
        assert!(
            admitted
                .verify(root.public_key(), node.public_key(), &known, NOW)
                .is_err(),
            "admission refuses the forged certificate"
        );
        assert!(Signer::node(&node, &admitted).is_err());
        assert_eq!(known.membership().unwrap().links(b.public_key()).count(), 0);
    }
    a_chain
        .verify(root.public_key(), node.public_key(), &known, NOW)
        .unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_node_that_signs_for_two_identities_is_ended_for_both_in_every_order() {
    let (root, a, b, node) = (
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
    );
    let a_chain = trusted(&root, &a).certify(&a, &node).unwrap();
    let b_chain = trusted(&root, &b).certify(&b, &node).unwrap();
    let certificates = [
        a_chain.certificate().unwrap().clone(),
        b_chain.certificate().unwrap().clone(),
    ];
    let mut orders = Vec::new();
    for order in [[0, 1], [1, 0]] {
        let mut known = RevocationSet::new();
        for index in order {
            known.link(certificates[index].clone()).unwrap();
        }
        for (identity, chain) in [(&a, &a_chain), (&b, &b_chain)] {
            assert!(known.ends_node_of(identity.public_key(), node.public_key(), false));
            assert!(
                chain
                    .verify(root.public_key(), node.public_key(), &known, NOW)
                    .is_err(),
                "neither identity keeps a node it shares with another"
            );
        }
        assert!(known.ends_node(node.public_key(), false));
        assert!(known.contests_node(node.public_key()));
        orders.push(known.digest(NOW).unwrap());
        let revoker = issuer(&root);
        known
            .insert(signed(statement(&revoker.0, NOW, a.public_key()), &revoker))
            .unwrap();
        assert!(known.revokes(&a.public_key()));
        assert!(
            known.contests_node(node.public_key())
                && known.ends_node_of(b.public_key(), node.public_key(), false),
            "revoking one identity does not release a node it shares"
        );
    }
    assert_eq!(orders[0], orders[1]);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn an_unlink_hands_a_shared_node_to_the_other_identity_in_every_order_and_path() {
    let (root, a, b, node) = (
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
        PrivateKey::new(),
    );
    let a_chain = trusted(&root, &a).certify(&a, &node).unwrap();
    let b_chain = trusted(&root, &b).certify(&b, &node).unwrap();
    let unlink = a_chain.unlink(&a, APP, NOW, node.public_key()).unwrap();
    let certificates = [
        a_chain.certificate().unwrap().clone(),
        b_chain.certificate().unwrap().clone(),
    ];
    let apply = |known: &mut RevocationSet, item: usize, merged: bool| {
        if merged {
            let alone = certificates.get(item).map_or_else(
                || single(&unlink),
                |certificate| {
                    let mut alone = RevocationSet::new();
                    alone.link(certificate.clone()).unwrap();
                    alone
                },
            );
            known.merge(&alone, root.public_key(), APP, NOW).unwrap();
        } else if let Some(certificate) = certificates.get(item) {
            known.link(certificate.clone()).unwrap();
        } else {
            known.insert(unlink.clone()).unwrap();
        }
    };
    let later = NOW + 400 * DAY;
    let mut digests = BTreeSet::new();
    let mut cases = 0;
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        for paths in 0..8_u8 {
            let mut known = RevocationSet::new();
            for item in order {
                apply(&mut known, item, paths & (1 << item) != 0);
            }
            let decoded = RevocationSet::from_bytes(&known.to_bytes().unwrap()).unwrap();
            assert_eq!(decoded, known);
            for set in [&known, &decoded] {
                assert!(!set.contests_node(node.public_key()));
                assert!(set.ends_node_of(a.public_key(), node.public_key(), false));
                assert!(!set.ends_node_of(b.public_key(), node.public_key(), false));
                assert!(
                    a_chain
                        .verify(root.public_key(), node.public_key(), set, NOW)
                        .is_err(),
                    "the identity that unlinked the node never keeps it"
                );
                b_chain
                    .verify(root.public_key(), node.public_key(), set, NOW)
                    .unwrap();
                digests.insert((set.digest(NOW).unwrap(), set.digest(later).unwrap()));
            }
            cases += 1;
        }
    }
    assert_eq!(cases, 48);
    assert_eq!(digests.len(), 1, "every order and path converges");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn an_unlink_cut_requires_the_issuers_delegating_chain_to_remain_unrevoked() {
    use crate::testing::UntrustedIssuer as _;

    let publisher = PrivateKey::new();
    let (admin, admin_chain) = issuer(&publisher);
    let database = admin_chain
        .database_context(publisher.public_key())
        .unwrap();
    let identity = PrivateKey::new();
    let node = PrivateKey::new();
    let authority = crate::testing::authority(&admin, &admin_chain);
    let grant = authority
        .issue_untrusted_issuer(
            identity.public_key(),
            crate::Validity {
                issued_at: NOW,
                lifetime: std::time::Duration::from_secs(DAY),
                clock_skew: std::time::Duration::ZERO,
            },
        )
        .unwrap();
    let chain = authority.chain_of(grant).certify(&identity, &node).unwrap();
    let unlink = SignedRevocation::sign(
        Revocation {
            app: APP,
            issuer: identity.public_key(),
            time: NOW,
            mode: RevocationMode::Lost,
            nodes: [crate::PeerId::of(node.public_key())].into(),
            identities: BTreeSet::new(),
            capabilities: BTreeSet::new(),
            cut: vec![Cut {
                identity: identity.public_key(),
                lane: node.public_key(),
                statements: vec![Head {
                    sequence: 1,
                    id: [1; 32],
                }],
            }],
        },
        &identity,
        &chain,
    )
    .unwrap();
    assert_eq!(
        unlink.trusted_cut(&single(&unlink)).unwrap(),
        &unlink.statement.cut
    );

    let end_admin = SignedRevocation::sign_in(
        Revocation {
            identities: [admin.public_key()].into(),
            ..statement(&publisher, NOW, admin.public_key())
        },
        &publisher,
        &CredentialChain::default(),
        database,
    )
    .unwrap();
    let revoked = RevocationSet::try_from(vec![unlink.clone(), end_admin]).unwrap();
    assert!(unlink.trusted_cut(&revoked).unwrap().is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn removing_the_last_revocation_preserves_the_database_binding() {
    let publisher = PrivateKey::new();
    let (key, chain) = issuer(&publisher);
    let database = chain.database_context(publisher.public_key()).unwrap();
    let signed = signed(
        statement(&key, NOW, PrivateKey::new().public_key()),
        &(key, chain),
    );
    let trimmed = single(&signed).without(&[signed.id().unwrap()].into());
    assert_eq!(trimmed, RevocationSet::new_in(database));
    assert!(
        trimmed
            .verify_in(crate::DatabaseContext {
                publisher: PrivateKey::new().public_key(),
                ..database
            })
            .is_err()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_contested_node_is_ended_for_good_only_for_the_identity_that_unlinks_it() {
    let [root, a, b, node] = [(); 4].map(|()| PrivateKey::new());
    let a_chain = trusted(&root, &a).certify(&a, &node).unwrap();
    let b_chain = trusted(&root, &b).certify(&b, &node).unwrap();
    let mut known = RevocationSet::new();
    for chain in [&a_chain, &b_chain] {
        known.link(chain.certificate().unwrap().clone()).unwrap();
    }
    for chain in [&a_chain, &b_chain] {
        assert!(known.ends_chain(chain).unwrap());
        assert!(!known.ends_chain_for_good(chain).unwrap());
    }
    let unlink = a_chain.unlink(&a, APP, NOW, node.public_key()).unwrap();
    known.insert(unlink).unwrap();
    assert!(known.ends_chain_for_good(&a_chain).unwrap());
    assert!(!known.ends_chain(&b_chain).unwrap());
    let holders = [&a_chain, &b_chain];
    let gone = known.ends_every_holder(node.public_key(), holders).unwrap();
    assert!(!gone, "the other identity still holds the node");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_forked_link_stays_void_whatever_is_learned_later() {
    let (_, certificates) = forked_links();
    let forked = [1, 5].map(|index| CredentialChain(vec![certificates[index].clone()]));
    let mut known = RevocationSet::new();
    known.link(certificates[0].clone()).unwrap();
    for chain in &forked {
        assert!(!known.ends_chain_for_good(chain).unwrap());
        known.link(chain.0[0].clone()).unwrap();
    }
    for later in &certificates {
        known.link(later.clone()).unwrap();
        for chain in &forked {
            assert!(known.ends_chain_for_good(chain).unwrap());
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_link_past_the_limit_is_not_ended_for_good() {
    let [root, identity] = [(); 2].map(|()| PrivateKey::new());
    let mut known = RevocationSet::new();
    let mut previous = None;
    let mut chains = Vec::new();
    for sequence in 0..=crate::MAX_MEMBERSHIP_NODES as u64 {
        let node = PrivateKey::new();
        let grant = trusted(&root, &identity);
        let chain = grant
            .certify_member(&identity, &node, sequence, previous)
            .unwrap();
        let certificate = chain.certificate().unwrap().clone();
        previous = Some(certificate.id().unwrap());
        known.link(certificate).unwrap();
        chains.push((node, chain));
    }
    let (_, past_the_limit) = chains.last().unwrap();
    assert!(known.ends_chain(past_the_limit).unwrap());
    assert!(!known.ends_chain_for_good(past_the_limit).unwrap());
    let (first, chain) = &chains[0];
    let unlink = chain.unlink(&identity, APP, NOW, first.public_key());
    known.insert(unlink.unwrap()).unwrap();
    assert!(!known.ends_chain(past_the_limit).unwrap());
}

fn said_by_the_root(root: &PrivateKey, said: Revocation) -> RevocationSet {
    let database = trusted(root, root).database_context(root.public_key());
    let chain = CredentialChain::default();
    let signed = SignedRevocation::sign_in(said, root, &chain, database.unwrap()).unwrap();
    RevocationSet::try_from(vec![signed]).unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_device_with_a_valid_chain_is_not_gone() {
    let [root, admin, other_admin, node] = [(); 4].map(|()| PrivateKey::new());
    let chain = trusted(&root, &admin).certify(&admin, &node).unwrap();
    let admins_chain = trusted(&root, &other_admin);
    let removal = Revocation {
        nodes: [crate::PeerId::of(node.public_key())].into(),
        identities: BTreeSet::new(),
        capabilities: BTreeSet::new(),
        ..statement(&other_admin, NOW, node.public_key())
    };
    let known = single(&signed(removal, &(other_admin, admins_chain)));
    assert!(!known.ends_chain(&chain).unwrap());
    assert!(
        !known
            .ends_every_holder(node.public_key(), [&chain])
            .unwrap()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_removed_device_is_gone_even_if_a_chain_names_no_holder() {
    let [root, node] = [(); 2].map(|()| PrivateKey::new());
    let unnamed = trusted(&root, &node);
    let known = said_by_the_root(&root, statement(&root, NOW, node.public_key()));
    let gone = known.ends_every_holder(node.public_key(), [&unnamed]);
    assert!(gone.unwrap());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_device_is_not_gone_while_a_chain_names_no_holder() {
    let [root, holder, node] = [(); 3].map(|()| PrivateKey::new());
    let unnamed = trusted(&root, &node);
    let ends_the_unnamed = Revocation {
        identities: BTreeSet::new(),
        capabilities: [unnamed.0[0].id().unwrap()].into(),
        ..statement(&root, NOW, node.public_key())
    };
    let mut known = said_by_the_root(&root, ends_the_unnamed);
    let linked = trusted(&root, &holder).certify(&holder, &node).unwrap();
    known.link(linked.certificate().unwrap().clone()).unwrap();
    let unlink = linked.unlink(&holder, APP, NOW, node.public_key());
    known.insert(unlink.unwrap()).unwrap();
    for chain in [&unnamed, &linked] {
        assert!(known.ends_chain_for_good(chain).unwrap());
    }
    let gone = |chains: &[&CredentialChain]| {
        let chains = chains.iter().copied();
        known.ends_every_holder(node.public_key(), chains).unwrap()
    };
    assert!(gone(&[&linked]));
    assert!(!gone(&[&unnamed, &linked]));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn unchanged_exchange_reuses_ids_only_until_a_live_set_boundary() {
    let publisher = PrivateKey::new();
    let issuing = issuer(&publisher);
    let revoked = signed(
        statement(&issuing.0, NOW, PrivateKey::new().public_key()),
        &issuing,
    );
    let expiry = revoked.expiry_day() * DAY;
    let held = single(&revoked);
    let before = held.exchange_digest(NOW).unwrap();
    let reads = EXCHANGE_IDS.get();
    assert_eq!(held.clone().exchange_digest(expiry - 1).unwrap(), before);
    assert_eq!(EXCHANGE_IDS.get(), reads);
    let after = held.exchange_digest(expiry).unwrap();
    assert_ne!(before, after);
    assert_eq!(after, RevocationSet::new().exchange_digest(expiry).unwrap());
    assert_eq!(held.exchange_digest(NOW).unwrap(), before);
    let (_, certificates) = forked_links();
    let mut set = RevocationSet::new();
    for certificate in certificates {
        let old = set.exchange_digest(NOW).unwrap();
        set.link(certificate).unwrap();
        assert_ne!(set.exchange_digest(NOW).unwrap(), old);
    }
}
