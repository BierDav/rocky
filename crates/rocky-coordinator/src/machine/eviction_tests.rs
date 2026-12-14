use super::public_tests::{Service, T, Tenant, claim, limits, read};
use super::*;
use crate::retention::DOMAIN_RETIREMENT;
use p2panda_core::PrivateKey;

fn usage(
    service: &Service,
    m: &mut Metadata,
    tenant: &Tenant,
    time: u64,
) -> Result<Usage, CoordinationError> {
    match service.apply(m, &tenant.key, Operation::Usage, time)? {
        Outcome::Usage(usage) => Ok(usage),
        other => panic!("usage: {other:?}"),
    }
}
fn lapsing(
    tenant: &Tenant,
    scope: Scope,
    revision: u64,
    from: u64,
    until: u64,
) -> ControlCertificate {
    ControlCertificate::sign(
        DomainControl {
            scope,
            configuration: [5; 16],
            revision,
            admins: vec![tenant.executor.public_key()],
            publisher: None,
            not_before: from,
            expires: until,
        },
        &tenant.key,
    )
    .unwrap()
}
fn roundtrip(m: &Metadata) -> Metadata {
    let restored: Metadata = decode(&encode(m).unwrap()).unwrap();
    assert_eq!(restored.total_used(), m.total_used());
    assert_eq!(restored.tenants(), m.tenants());
    assert_eq!(restored.retention().retired, m.retention().retired);
    restored
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_closed_domain_stays_readable_until_it_retires_and_then_frees_its_tenant() {
    let service = Service::new(false);
    let mut m = service.open();
    let (a, b, c) = (Tenant::new(), Tenant::new(), Tenant::new());
    let scope = a.scope(1);
    service
        .register(&mut m, &a, a.control(scope, 1, &[&a.executor]), T)
        .unwrap();
    service
        .register(&mut m, &b, b.control(b.scope(1), 1, &[&b.executor]), T)
        .unwrap();
    let taken = service.claim(&mut m, &a.executor, scope);
    service
        .apply(&mut m, &a.key, Operation::Close { scope }, T)
        .unwrap();
    let before_retirement = T + DOMAIN_RETIREMENT - 1;
    assert_eq!(
        service.apply(&mut m, &a.executor, read(scope), before_retirement),
        Ok(Outcome::Counter(taken)),
        "a closed domain stays readable for the whole retirement grace"
    );
    assert_eq!(m.tenants(), 2);
    assert_eq!(
        service.register(
            &mut m,
            &c,
            c.control(c.scope(1), 1, &[&c.executor]),
            before_retirement
        ),
        Err(CoordinationError::Backpressure),
        "the tenant cap holds while A still holds its closed domain"
    );
    let mut m = roundtrip(&m);

    let after = T + DOMAIN_RETIREMENT;
    assert_eq!(
        usage(&service, &mut m, &a, after),
        Err(CoordinationError::Denied(Refusal::UnknownTenant)),
        "a tenant holding nothing leaves once its last domain retires"
    );
    assert_eq!((m.tenants(), m.retention().retired), (1, 1));
    assert_eq!(
        service.apply(&mut m, &a.executor, read(scope), after),
        Err(CoordinationError::Denied(Refusal::ClosedDomain))
    );
    service
        .register(&mut m, &c, c.control(c.scope(1), 1, &[&c.executor]), after)
        .expect("the evicted tenant's place goes to a new tenant");
    let mut m = roundtrip(&m);
    assert_eq!(
        service.register(&mut m, &a, a.control(a.scope(2), 1, &[&a.executor]), after),
        Err(CoordinationError::Backpressure),
        "an evicted tenant returns only as a new tenant within the cap"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_retired_scope_never_registers_again_even_for_a_returning_tenant() {
    let service = Service::new(false);
    let mut m = service.open();
    let a = Tenant::new();
    let scope = a.scope(1);
    service
        .register(&mut m, &a, a.control(scope, 1, &[&a.executor]), T)
        .unwrap();
    service
        .apply(&mut m, &a.key, Operation::Close { scope }, T)
        .unwrap();
    let later = T + DOMAIN_RETIREMENT + DAY;
    assert_eq!(
        usage(&service, &mut m, &a, later),
        Err(CoordinationError::Denied(Refusal::UnknownTenant))
    );
    assert_eq!(
        service.register(&mut m, &a, a.control(scope, 1, &[&a.executor]), later),
        Err(CoordinationError::Denied(Refusal::AlreadyRegistered)),
        "counters of a retired scope never restart from zero"
    );
    assert_eq!(
        service.apply(&mut m, &a.key, Operation::Close { scope }, later),
        Err(CoordinationError::Denied(Refusal::ClosedDomain))
    );
    service
        .register(&mut m, &a, a.control(a.scope(2), 1, &[&a.executor]), later)
        .unwrap();
    assert_eq!(
        usage(&service, &mut m, &a, later),
        Ok(Usage {
            open_domains: 1,
            closed_domains: 0,
            bytes: m.tenant_used(a.key.public_key()),
            registrations_today: 1,
        }),
        "a returning tenant starts with a fresh record"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_lapsed_domain_renews_within_the_grace_and_retires_after_it() {
    let service = Service::new(false);
    let mut m = service.open();
    let a = Tenant::new();
    let scope = a.scope(1);
    let expires = T + 10 * DAY;
    service
        .register(&mut m, &a, lapsing(&a, scope, 1, T - DAY, expires), T)
        .unwrap();
    let lapsed = expires + DAY;
    assert!(
        service
            .apply(&mut m, &a.executor, claim(scope), lapsed)
            .is_err(),
        "a lapsed domain takes no numbers"
    );
    let renewed_until = lapsed + 10 * DAY;
    service
        .apply(
            &mut m,
            &a.key,
            Operation::Control(Box::new(lapsing(&a, scope, 2, lapsed - DAY, renewed_until))),
            lapsed,
        )
        .expect("the tenant renews a lapsed domain within the grace");
    assert_eq!(
        m.issued(a.key.public_key()).count(),
        1,
        "renewal keeps the domain"
    );
    let retired = renewed_until + DOMAIN_RETIREMENT + 1;
    assert_eq!(
        usage(&service, &mut m, &a, retired),
        Err(CoordinationError::Denied(Refusal::UnknownTenant)),
        "an abandoned domain frees its tenant once the grace after its expiry passes"
    );
    assert_eq!(m.retention().retired, 1);
    assert_eq!(m.total_used(), roundtrip(&m).total_used());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_tenant_with_a_live_domain_is_never_evicted_by_time_alone() {
    let service = Service::new(false);
    let mut m = service.open();
    let a = Tenant::new();
    let scope = a.scope(1);
    service
        .register(&mut m, &a, a.control(scope, 1, &[&a.executor]), T)
        .unwrap();
    let late = T + 299 * DAY;
    assert_eq!(
        usage(&service, &mut m, &a, late).map(|usage| usage.open_domains),
        Ok(1)
    );
    assert_eq!(m.tenants(), 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn genesis_bound_domains_never_lapse_into_retirement() {
    let f = super::fixture::Fixture::new(Limits::default());
    let mut state = f.state.clone();
    let long_after = super::fixture::T + 100_000 + DOMAIN_RETIREMENT + DAY;
    let request = f.certified(Operation::Usage, &f.owner, long_after);
    let _ = state.apply_at(long_after, &request);
    assert_eq!(state.time(), long_after);
    assert_eq!(state.retention().domains, 1);
    assert_eq!(state.retention().retired, 0);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn tenant_budgets_overcommit_the_total_and_refuse_only_when_it_is_spent() {
    let service = Service::sized(false, limits(), 1_000_000);
    let public = service.genesis.genesis.public.as_ref().unwrap();
    assert!(
        u64::from(public.tenants) * public.limits.tenant_bytes as u64
            > public.limits.total_bytes as u64,
        "the genesis promises more than the total"
    );
    let mut m = service.open();
    let mut admitted = Vec::new();
    let refused = loop {
        let tenant = Tenant::new();
        match service.register(
            &mut m,
            &tenant,
            tenant.control(tenant.scope(1), 1, &[&tenant.executor]),
            T,
        ) {
            Ok(_) => admitted.push(tenant),
            Err(error) => break error,
        }
        assert!(admitted.len() < 64, "the total bounds admission");
    };
    assert_eq!(refused, CoordinationError::Backpressure);
    assert!(admitted.len() > 2, "{}", admitted.len());
    assert!(m.total_used() <= limits().total_bytes);
    for leaving in &admitted[..2] {
        service
            .apply(
                &mut m,
                &leaving.key,
                Operation::Close {
                    scope: leaving.scope(1),
                },
                T,
            )
            .unwrap();
    }
    let after = T + DOMAIN_RETIREMENT + 1;
    let newcomer = Tenant::new();
    service
        .register(
            &mut m,
            &newcomer,
            newcomer.control(newcomer.scope(1), 1, &[&newcomer.executor]),
            after,
        )
        .expect("evicting an idle tenant returns its bytes to the total");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn the_index_matches_a_rebuild_after_every_kind_of_change() {
    let service = Service::new(false);
    let mut m = service.open();
    let (a, b) = (Tenant::new(), Tenant::new());
    service
        .register(&mut m, &a, a.control(a.scope(1), 1, &[&a.executor]), T)
        .unwrap();
    service
        .register(&mut m, &b, b.control(b.scope(1), 1, &[&b.executor]), T)
        .unwrap();
    service.claim(&mut m, &a.executor, a.scope(1));
    service
        .apply(
            &mut m,
            &a.key,
            Operation::Control(Box::new(a.control(
                a.scope(1),
                2,
                &[&a.executor, &b.executor],
            ))),
            T,
        )
        .unwrap();
    service
        .apply(&mut m, &b.key, Operation::Close { scope: b.scope(1) }, T)
        .unwrap();
    for time in [T, T + DAY, T + DOMAIN_RETIREMENT + 1] {
        let _ = usage(&service, &mut m, &a, time);
        let rebuilt = Metadata::from_ledger(m.ledger.clone()).unwrap();
        assert_eq!(rebuilt.total_used(), m.total_used(), "at {time}");
        for key in [
            a.key.public_key(),
            b.key.public_key(),
            PrivateKey::new().public_key(),
        ] {
            assert_eq!(rebuilt.tenant_used(key), m.tenant_used(key));
            assert_eq!(rebuilt.open_domains(key), m.open_domains(key));
        }
        assert_eq!(format!("{:?}", rebuilt.index), format!("{:?}", m.index));
    }
}
