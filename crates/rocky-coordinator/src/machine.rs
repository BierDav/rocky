use crate::request::*;
use crate::tenancy::{SignedCoordinationGrant, SignedTenantAdmission};
use crate::{CoordinationError, Limits, Refusal, certified::*, retention::DAY};
use ledger::{ACCOUNTED_TENANT_BYTES, Key, Ledger, Retained, RetryKey, certificate_bytes};
use p2panda_core::PublicKey;
use rocky_core::*;
use rocky_credentials::RevocationSet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};

#[path = "machine/ledger.rs"]
mod ledger;

/// What a coordinator's counters and registrations hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Retention {
    /// Registered databases.
    pub domains: usize,
    /// Databases retired for good after closing or lapsing, each kept as a small marker.
    pub retired: usize,
    /// Accounted bytes.
    pub bytes: usize,
}

/// The coordinator's replicated state machine.
#[derive(Clone, Debug)]
pub struct Metadata {
    ledger: Ledger,
    index: ledger::Index,
}
impl Serialize for Metadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.ledger.serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for Metadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::from_ledger(Ledger::deserialize(deserializer)?)
            .map_err(|error| serde::de::Error::custom(error.category()))
    }
}
impl Metadata {
    /// An empty state machine with the default limits.
    #[cfg(test)]
    pub fn new(genesis: CertifiedGenesis) -> Result<Self, CoordinationError> {
        Self::with_limits(genesis, Limits::default())
    }
    /// An empty state machine with these limits.
    pub fn with_limits(
        genesis: CertifiedGenesis,
        limits: Limits,
    ) -> Result<Self, CoordinationError> {
        limits.validate()?;
        Self::from_ledger(Ledger {
            desired_voters: genesis.genesis.initial_voters.clone(),
            membership_revision: 0,
            genesis,
            limits,
            time: 0,
            domains: BTreeMap::new(),
            retired: BTreeSet::new(),
            tenants: BTreeMap::new(),
            retained: BTreeMap::new(),
        })
    }
    /// The deployment's genesis.
    pub fn genesis(&self) -> &CertifiedGenesis {
        &self.ledger.genesis
    }
    /// The voters membership changes aim for.
    pub fn desired_voters(&self) -> &BTreeSet<u64> {
        &self.ledger.desired_voters
    }
    /// The last applied time.
    pub fn time(&self) -> u64 {
        self.ledger.time
    }
    /// Registered tenants that still hold a database, a retry record or today's registrations.
    pub fn tenants(&self) -> usize {
        self.ledger.tenants.len()
    }
    /// What counters and domains hold.
    pub fn retention(&self) -> Retention {
        Retention {
            domains: self.ledger.domains.len(),
            retired: self.ledger.retired.len(),
            bytes: self.total_used(),
        }
    }
    /// Remembered request outcomes.
    pub fn retry_records(&self) -> usize {
        self.ledger.retained.len()
    }
    /// Authenticates and authorizes a request before it is proposed.
    pub fn preflight(&self, request: &Request) -> Result<(), CoordinationError> {
        request.authenticate(self.genesis().id()?)?;
        request.fresh()?;
        self.authorize_authenticated(request)
    }
    /// Authorizes a request whose signature was already checked.
    pub fn authorize_authenticated(&self, request: &Request) -> Result<(), CoordinationError> {
        if self.ledger.retained.contains_key(&retry_key(request)) {
            return Ok(());
        }
        let time = request.time;
        match &request.operation {
            Operation::Control(c) => {
                if c.issuer != request.key {
                    return Err(CoordinationError::Denied(Refusal::NotDomainAuthority));
                }
                self.control_authorized(c, time)
            }
            Operation::Membership { .. } => {
                if request.key == self.genesis().genesis.membership_authority {
                    Ok(())
                } else {
                    Err(CoordinationError::Denied(Refusal::NotMembershipAuthority))
                }
            }
            Operation::Close { scope } => self.closure_authorized(request, *scope),
            Operation::Register(registration) => {
                let Registration {
                    grant,
                    admission,
                    certificate,
                } = &**registration;
                self.registration_authorized(request, grant, admission.as_ref(), certificate, time)
            }
            Operation::Usage => self.tenant(request.key).map(|_| ()),
            Operation::Record { scope, .. } | Operation::ReplaceRecord { scope, .. } => {
                self.record_authorized(*scope, request, time)
            }
            Operation::Claim { scope, .. } => self.counter_authorized(*scope, true, request, time),
            Operation::Counter { scope, .. } => {
                self.counter_authorized(*scope, false, request, time)
            }
            Operation::Revoke { scope, revocations } => self
                .merged_revocations(*scope, revocations, time)
                .map(|_| ()),
        }
    }
    /// Applies a request at `time`.
    pub fn apply_at(&mut self, time: u64, request: &Request) -> Result<Outcome, CoordinationError> {
        let authenticated = self
            .genesis()
            .id()
            .and_then(|genesis| request.authenticate(genesis));
        self.apply_authenticated(time, request, authenticated)
    }
    /// Applies a request with the result of an earlier signature check.
    pub fn apply_authenticated(
        &mut self,
        time: u64,
        request: &Request,
        authenticated: Result<(), CoordinationError>,
    ) -> Result<Outcome, CoordinationError> {
        self.advance(time)?;
        authenticated?;
        let digest = request.digest()?;
        let key = retry_key(request);
        if let Some(old) = self.ledger.retained.get(&key) {
            return if old.digest == digest {
                old.result.clone()
            } else {
                Err(CoordinationError::RequestConflict)
            };
        }
        let retry_record_may_be_gone =
            request.time.saturating_add(self.ledger.limits.retry_window) < self.ledger.time;
        if retry_record_may_be_gone {
            return Err(CoordinationError::Expired);
        }
        let tenant = self.retry_tenant(request);
        let tenant = tenant.map(Key::from);
        if request.keeps_retry_outcome() && !self.retry_room(key.key, tenant) {
            return Err(CoordinationError::Backpressure);
        }
        let result = self.transition(request);
        let refused_registration =
            matches!(request.operation, Operation::Register(_)) && result.is_err();
        if request.keeps_retry_outcome() && !refused_registration {
            self.retain(
                key,
                Retained {
                    time: request.time,
                    digest,
                    result: result.clone(),
                    tenant,
                },
            );
        }
        result
    }
    /// Answers a read-only request without changing state.
    pub fn read(&self, request: &Request) -> Result<Outcome, CoordinationError> {
        request.authenticate(self.genesis().id()?)?;
        self.read_authenticated(request)
    }
    /// Answers a read-only request whose signature was already checked.
    pub fn read_authenticated(&self, request: &Request) -> Result<Outcome, CoordinationError> {
        match &request.operation {
            Operation::Usage => self.usage(request.key).map(Outcome::Usage),
            Operation::Record { scope, key } => self.record(*scope, key, request),
            Operation::Counter { scope, counter } => self.counter(*scope, counter, request),
            _ => Err(CoordinationError::Denied(Refusal::UnexpectedMessage)),
        }
    }
    fn record_authorized(
        &self,
        scope: Scope,
        request: &Request,
        time: u64,
    ) -> Result<(), CoordinationError> {
        let control = self.current_control(scope, time)?;
        let domain = self.domain(scope)?;
        if !domain.open() {
            return Err(CoordinationError::Denied(Refusal::ClosedDomain));
        }
        let denied = CoordinationError::Denied(Refusal::NotDomainAuthority);
        let publisher = control
            .publisher
            .as_deref()
            .copied()
            .ok_or(denied.clone())?;
        let chain = request.credentials.as_ref().ok_or(denied.clone())?;
        self.member(control, false, request, time)
            .map_err(CoordinationError::Denied)?;
        let identity = chain
            .capabilities()
            .trusted_identity(publisher, scope, domain.revocations(), time)
            .map_err(|_| denied.clone())?;
        if chain.principal() != Some(identity) {
            return Err(denied);
        }
        Ok(())
    }

    fn record(
        &self,
        scope: Scope,
        key: &Commitment,
        request: &Request,
    ) -> Result<Outcome, CoordinationError> {
        self.record_authorized(scope, request, self.ledger.time.max(request.time))?;
        let entry = self.domain(scope)?.records.get(key);
        Ok(Outcome::Record {
            revision: entry.map_or(0, |entry| entry.revision),
            value: entry.map_or_else(Vec::new, |entry| entry.value.clone()),
        })
    }

    fn replace_record(
        &mut self,
        scope: Scope,
        key: Commitment,
        expected: u64,
        value: &[u8],
        request: &Request,
    ) -> Result<Outcome, CoordinationError> {
        self.record_authorized(scope, request, self.ledger.time)?;
        request.within_client_limit()?;
        let revision = expected
            .checked_add(1)
            .ok_or(CoordinationError::Exhausted)?;
        let old = self.domain(scope)?.records.get(&key);
        if old.map_or(0, |entry| entry.revision) != expected {
            return Ok(Outcome::Replaced(old.is_some_and(|entry| {
                entry.revision == revision && entry.value == value
            })));
        }
        let next = ledger::Record {
            revision,
            value: value.to_vec(),
        };
        let increase = next
            .bytes()
            .saturating_sub(old.map_or(0, ledger::Record::bytes));
        if increase > self.tenant_available(scope)?.min(self.total_available()) {
            return Err(CoordinationError::Backpressure);
        }
        self.update_domain(scope, |domain| {
            domain.records.insert(key, next);
            Ok(Outcome::Replaced(true))
        })
    }

    fn counter_authorized(
        &self,
        scope: Scope,
        claim: bool,
        request: &Request,
        time: u64,
    ) -> Result<(), CoordinationError> {
        let control = self.current_control(scope, time)?;
        if !self.calls_as_admin(control, request, time) {
            self.member(control, claim, request, time)
                .map_err(CoordinationError::Denied)?;
        }
        if claim && !self.domain(scope)?.open() {
            return Err(CoordinationError::Denied(Refusal::ClosedDomain));
        }
        Ok(())
    }
    fn member(
        &self,
        control: &DomainControl,
        writes: bool,
        request: &Request,
        time: u64,
    ) -> Result<(), Refusal> {
        let (Some(publisher), Some(chain), Ok(domain)) = (
            control.publisher.as_deref().copied(),
            request.credentials.as_ref(),
            self.domain(control.scope),
        ) else {
            return Err(Refusal::NotMember);
        };
        if chain
            .verify_database(rocky_credentials::DatabaseContext {
                publisher,
                scope: control.scope,
            })
            .is_err()
        {
            return Err(Refusal::NotMember);
        }
        let person = match chain.node_holder(publisher, request.key, domain.revocations(), time) {
            Ok(person) => person,
            Err(_)
                if chain
                    .node_holder(publisher, request.key, &RevocationSet::new(), time)
                    .is_ok() =>
            {
                return Err(Refusal::Revoked);
            }
            Err(_) => return Err(Refusal::NotMember),
        };
        let writing =
            |right: &Right| matches!(right, Right::Insert | Right::Update | Right::Delete);
        let may_write = person.extended().is_ok_and(|extended| {
            extended
                .whole
                .is_some_and(|whole| whole.rights().iter().any(writing))
        }) || person
            .grants
            .iter()
            .any(|grant| grant.scope.domain == control.scope && grant.rights.iter().any(writing));
        if writes && !may_write {
            return Err(Refusal::ReadOnly);
        }
        Ok(())
    }
    fn merged_revocations(
        &self,
        scope: Scope,
        pushed: &RevocationSet,
        time: u64,
    ) -> Result<RevocationSet, CoordinationError> {
        let domain = self.domain(scope)?;
        let publisher = domain
            .control()
            .publisher
            .as_deref()
            .copied()
            .ok_or(CoordinationError::Denied(Refusal::NoPublisher))?;
        if !domain.open() {
            return Err(CoordinationError::Denied(Refusal::ClosedDomain));
        }
        pushed
            .verify_in(rocky_credentials::DatabaseContext { publisher, scope })
            .map_err(|_| CoordinationError::Denied(Refusal::InvalidRevocations))?;
        let mut merged = domain.revocations().clone();
        merged
            .merge(pushed, publisher, scope.app, time)
            .map_err(|_| CoordinationError::Denied(Refusal::InvalidRevocations))?;
        Ok(merged)
    }
    fn revoke(
        &mut self,
        scope: Scope,
        pushed: &RevocationSet,
    ) -> Result<Outcome, CoordinationError> {
        let time = self.ledger.time;
        let merged = self.merged_revocations(scope, pushed, time)?;
        let bytes = encode(&merged)?.len();
        let growth = bytes.saturating_sub(self.domain(scope)?.revocation_bytes);
        if growth > self.tenant_available(scope)? || growth > self.total_available() {
            return Err(CoordinationError::Backpressure);
        }
        let digest = merged
            .digest(time)
            .map_err(|_| CoordinationError::Corrupt)?;
        self.update_domain(scope, |domain| {
            domain.revoke(merged, bytes);
            Ok(())
        })?;
        Ok(Outcome::Revoked(digest))
    }
    fn counter(
        &self,
        scope: Scope,
        counter: &crate::counters::Name,
        request: &Request,
    ) -> Result<Outcome, CoordinationError> {
        self.counter_authorized(scope, false, request, self.ledger.time)?;
        Ok(Outcome::Counter(self.domain(scope)?.counters.read(counter)))
    }
    fn claim(
        &mut self,
        scope: Scope,
        counter: &crate::counters::Name,
        claim: crate::counters::Claim,
        request: &Request,
    ) -> Result<Outcome, CoordinationError> {
        let time = self.ledger.time;
        self.counter_authorized(scope, true, request, time)?;
        let available = self.tenant_available(scope)?.min(self.total_available());
        self.update_domain(scope, |domain| {
            domain.counters.claim(counter, claim, time, available)
        })
        .map(Outcome::Claimed)
    }
    fn issuer(&self, scope: Scope) -> Option<PublicKey> {
        self.ledger
            .domains
            .get(&scope)
            .map(|domain| domain.certificate.issuer)
    }
    fn tenant(&self, key: PublicKey) -> Result<&ledger::Tenant, CoordinationError> {
        self.ledger
            .tenants
            .get(&Key::from(key))
            .ok_or(CoordinationError::Denied(Refusal::UnknownTenant))
    }
    fn registered(&self, key: PublicKey) -> Option<PublicKey> {
        self.ledger
            .tenants
            .contains_key(&Key::from(key))
            .then_some(key)
    }
    fn genesis_bound(&self, scope: Scope) -> bool {
        self.genesis()
            .genesis
            .authorities
            .iter()
            .any(|a| a.scope == scope)
    }
    fn is_scope_authority(&self, scope: Scope, key: PublicKey) -> bool {
        if self.genesis_bound(scope) {
            return self
                .genesis()
                .genesis
                .authorities
                .iter()
                .any(|a| a.scope == scope && a.issuer == key);
        }
        self.issuer(scope) == Some(key) && self.registered(key).is_some()
    }
    pub(crate) fn retry_tenant(&self, request: &Request) -> Option<PublicKey> {
        self.genesis().genesis.public.as_ref()?;
        let (scope, counter) = match &request.operation {
            Operation::Register(_) | Operation::Usage => return Some(request.key),
            Operation::Membership { .. } => return None,
            Operation::Control(certificate) => (certificate.control.scope, false),
            Operation::Close { scope } | Operation::Revoke { scope, .. } => (*scope, false),
            Operation::Record { scope, .. } | Operation::ReplaceRecord { scope, .. } => {
                (*scope, true)
            }
            Operation::Claim { scope, .. } | Operation::Counter { scope, .. } => (*scope, true),
        };
        let certificate = &self.ledger.domains.get(&scope)?.certificate;
        if certificate.issuer != request.key
            && !self.calls_as_admin(&certificate.control, request, request.time)
            && !(counter
                && self
                    .member(&certificate.control, false, request, request.time)
                    .is_ok())
        {
            return None;
        }
        self.registered(certificate.issuer)
    }
    /// The tenant whose lane a request uses, if any.
    pub fn tenant_lane(&self, request: &Request) -> Option<PublicKey> {
        self.registered(self.retry_tenant(request)?)
    }
    fn total_available(&self) -> usize {
        self.ledger
            .limits
            .total_bytes
            .saturating_sub(self.total_used())
    }
    fn issuer_available(&self, issuer: PublicKey) -> usize {
        let own = self
            .ledger
            .limits
            .tenant_bytes
            .saturating_sub(self.tenant_used(issuer));
        if self.genesis().genesis.public.is_none() {
            return own;
        }
        own.min(self.total_available())
    }
    fn tenant_available(&self, scope: Scope) -> Result<usize, CoordinationError> {
        let issuer = self.issuer(scope).ok_or(CoordinationError::UnknownDomain)?;
        Ok(self.issuer_available(issuer))
    }
    fn usage(&self, key: PublicKey) -> Result<Usage, CoordinationError> {
        let tenant = self.tenant(key)?;
        Ok(Usage {
            bytes: self.tenant_used(key),
            registrations_today: if tenant.day == self.ledger.time / DAY {
                tenant.registrations
            } else {
                0
            },
            open_domains: self.open_domains(key),
            closed_domains: self.closed_domains(key),
        })
    }
    fn admin_budget(&self, certificate: &ControlCertificate) -> Result<(), CoordinationError> {
        let scope = certificate.control.scope;
        let mut keys: BTreeSet<_> = certificate.control.admins.iter().copied().collect();
        for existing in self
            .issued(certificate.issuer)
            .filter(|domain| domain.control().scope != scope && domain.open())
        {
            keys.extend(existing.control().admins.iter().copied());
        }
        if keys.len() > MAX_ADMINS {
            return Err(CoordinationError::Backpressure);
        }
        Ok(())
    }
    fn control_authorized(
        &self,
        certificate: &ControlCertificate,
        time: u64,
    ) -> Result<(), CoordinationError> {
        self.admin_budget(certificate)?;
        let scope = certificate.control.scope;
        if self.retired(scope) {
            return Err(CoordinationError::Denied(Refusal::ClosedDomain));
        }
        if self.genesis_bound(scope) || self.issuer(scope).is_none() {
            return certificate.verify(&self.genesis().genesis, time);
        }
        if !self.is_scope_authority(scope, certificate.issuer) {
            return Err(CoordinationError::Denied(Refusal::NotDomainAuthority));
        }
        certificate.check_without_authority(&self.genesis().genesis, time)
    }
    fn control(&mut self, certificate: ControlCertificate) -> Result<Outcome, CoordinationError> {
        let scope = certificate.control.scope;
        let reference = certificate.reference()?;
        if let Some(old) = self.ledger.domains.get(&scope) {
            if certificate.control.revision
                != old
                    .control()
                    .revision
                    .checked_add(1)
                    .ok_or(CoordinationError::Configuration)?
            {
                return Err(CoordinationError::Configuration);
            }
            let changes_authority = old.certificate.issuer != certificate.issuer
                || old.control().publisher != certificate.control.publisher;
            if changes_authority {
                return Err(CoordinationError::Denied(Refusal::NotDomainAuthority));
            }
            let growth = certificate_bytes(&certificate)?
                .saturating_sub(certificate_bytes(&old.certificate)?);
            if growth > self.issuer_available(certificate.issuer) {
                return Err(CoordinationError::Backpressure);
            }
            if !old.open() {
                return Err(CoordinationError::Denied(Refusal::ClosedDomain));
            }
            self.update_domain(scope, |domain| {
                domain.certificate = certificate;
                Ok(())
            })?;
        } else {
            if certificate.control.revision != 1 {
                return Err(CoordinationError::Configuration);
            }
            self.tenant_admits(certificate.issuer)?;
            self.install(certificate)?;
        }
        Ok(Outcome::Controlled(reference))
    }
    fn install(&mut self, certificate: ControlCertificate) -> Result<(), CoordinationError> {
        self.admin_budget(&certificate)?;
        self.insert_domain(certificate)
    }
    fn tenant_admits(&self, issuer: PublicKey) -> Result<(), CoordinationError> {
        if self.open_domains(issuer) >= self.ledger.limits.tenant_domains {
            return Err(CoordinationError::Backpressure);
        }
        Ok(())
    }
    fn public_admits(
        &self,
        tenant: PublicKey,
        certificate: &ControlCertificate,
    ) -> Result<(), CoordinationError> {
        let public = self
            .genesis()
            .genesis
            .public
            .as_ref()
            .ok_or(CoordinationError::Denied(Refusal::NoPublicService))?;
        let day = self.ledger.time / DAY;
        let mut cost = certificate_bytes(certificate)?;
        match self.ledger.tenants.get(&Key::from(tenant)) {
            Some(known) => {
                if known.day == day && known.registrations >= public.registrations_per_day {
                    return Err(CoordinationError::Backpressure);
                }
            }
            None => {
                if self.ledger.tenants.len() >= public.tenants as usize {
                    return Err(CoordinationError::Backpressure);
                }
                cost += ACCOUNTED_TENANT_BYTES;
            }
        }
        if cost > self.issuer_available(tenant) {
            return Err(CoordinationError::Backpressure);
        }
        self.tenant_admits(tenant)
    }
    fn registration_authorized(
        &self,
        request: &Request,
        grant: &SignedCoordinationGrant,
        admission: Option<&SignedTenantAdmission>,
        certificate: &ControlCertificate,
        time: u64,
    ) -> Result<(), CoordinationError> {
        let public = self
            .genesis()
            .genesis
            .public
            .as_ref()
            .ok_or(CoordinationError::Denied(Refusal::NoPublicService))?;
        let scope = certificate.control.scope;
        let app = grant
            .verify(time)
            .map_err(|_| CoordinationError::Denied(Refusal::InvalidGrant))?;
        let admitted = match (public.admission, admission) {
            (None, None) => true,
            (Some(provider), Some(admission)) => admission
                .verify(provider, time)
                .is_ok_and(|tenant| tenant.0 == request.key),
            _ => false,
        };
        if !admitted {
            return Err(CoordinationError::Denied(Refusal::NotAdmitted));
        }
        if certificate.issuer != request.key
            || grant.grant.tenant.0 != request.key
            || scope.app != app
            || certificate
                .control
                .publisher
                .as_deref()
                .is_some_and(|publisher| *publisher != grant.grant.publisher.0)
        {
            return Err(CoordinationError::Denied(Refusal::InvalidGrant));
        }
        if certificate.control.revision != 1 {
            return Err(CoordinationError::Denied(Refusal::InvalidControl));
        }
        if self.genesis_bound(scope) {
            return Err(CoordinationError::Denied(Refusal::NotDomainAuthority));
        }
        self.admin_budget(certificate)?;
        certificate.check_without_authority(&self.genesis().genesis, time)
    }
    fn current_control(
        &self,
        scope: Scope,
        time: u64,
    ) -> Result<&DomainControl, CoordinationError> {
        let certificate = &self.domain(scope)?.certificate;
        if self.genesis_bound(scope) {
            certificate.verify(&self.genesis().genesis, time)?;
        } else {
            certificate.check_without_authority(&self.genesis().genesis, time)?;
        }
        Ok(&certificate.control)
    }
    fn calls_as_admin(&self, control: &DomainControl, request: &Request, time: u64) -> bool {
        if let Some(publisher) = control.publisher.as_deref().copied() {
            let expected = rocky_credentials::DatabaseContext {
                publisher,
                scope: control.scope,
            };
            if request
                .certificate
                .as_ref()
                .and_then(|certificate| certificate.capability.extended().ok())
                .and_then(|extended| extended.database)
                != Some(expected)
            {
                return false;
            }
        }
        request.identity(time).is_some_and(|identity| {
            control.admins.contains(&identity)
                && self.domain(control.scope).is_ok_and(|domain| {
                    !domain.revocations().revokes_origin(&identity)
                        && !domain
                            .revocations()
                            .ends_node_of(identity, request.key, true)
                })
        })
    }
    fn closure_authorized(&self, request: &Request, scope: Scope) -> Result<(), CoordinationError> {
        if self.retired(scope) {
            return Err(CoordinationError::Denied(Refusal::ClosedDomain));
        }
        if !self.is_scope_authority(scope, request.key) || self.issuer(scope) != Some(request.key) {
            return Err(CoordinationError::Denied(Refusal::NotDomainAuthority));
        }
        Ok(())
    }
    fn transition(&mut self, request: &Request) -> Result<Outcome, CoordinationError> {
        let time = self.ledger.time;
        match &request.operation {
            Operation::Control(certificate) => {
                if certificate.issuer != request.key {
                    return Err(CoordinationError::Denied(Refusal::NotDomainAuthority));
                }
                self.control_authorized(certificate, time)?;
                self.control((**certificate).clone())
            }
            Operation::Register(registration) => {
                let Registration {
                    grant,
                    admission,
                    certificate,
                } = &**registration;
                self.registration_authorized(
                    request,
                    grant,
                    admission.as_ref(),
                    certificate,
                    time,
                )?;
                let scope = certificate.control.scope;
                if self.retired(scope) {
                    return Err(CoordinationError::Denied(Refusal::AlreadyRegistered));
                }
                if let Some(known) = self.ledger.domains.get(&scope) {
                    let same_registration_retried =
                        known.certificate == *certificate && known.open();
                    return if same_registration_retried {
                        certificate.reference().map(Outcome::Controlled)
                    } else {
                        Err(CoordinationError::Denied(Refusal::AlreadyRegistered))
                    };
                }
                self.public_admits(request.key, certificate)?;
                self.count_registration(request.key);
                self.install(certificate.clone())?;
                certificate.reference().map(Outcome::Controlled)
            }
            Operation::Usage => self.usage(request.key).map(Outcome::Usage),
            Operation::Record { scope, key } => self.record(*scope, key, request),
            Operation::Claim {
                scope,
                counter,
                key,
                attempt,
                expires,
            } => self.claim(
                *scope,
                counter,
                crate::counters::Claim {
                    key: *key,
                    attempt: *attempt,
                    expires: *expires,
                },
                request,
            ),
            Operation::Counter { scope, counter } => self.counter(*scope, counter, request),
            Operation::ReplaceRecord {
                scope,
                key,
                expected,
                value,
            } => self.replace_record(*scope, *key, *expected, value, request),
            Operation::Revoke { scope, revocations } => self.revoke(*scope, revocations),
            Operation::Close { scope } => {
                self.closure_authorized(request, *scope)?;
                self.close(*scope).map(|()| Outcome::Closed)
            }
            Operation::Membership {
                voters,
                expected,
                expected_revision,
            } => {
                if request.key != self.genesis().genesis.membership_authority {
                    return Err(CoordinationError::Denied(Refusal::NotMembershipAuthority));
                }
                if voters.len() < 2
                    || !voters
                        .iter()
                        .all(|id| self.genesis().genesis.voters.iter().any(|v| v.id == *id))
                {
                    return Err(CoordinationError::Denied(Refusal::UnknownVoter));
                }
                if expected != &self.ledger.desired_voters
                    || *expected_revision != self.ledger.membership_revision
                {
                    return Err(CoordinationError::Configuration);
                }
                self.ledger.membership_revision = self
                    .ledger
                    .membership_revision
                    .checked_add(1)
                    .ok_or(CoordinationError::Configuration)?;
                self.ledger.desired_voters = voters.clone();
                Ok(Outcome::Membership(voters.clone()))
            }
        }
    }
}
fn retry_key(request: &Request) -> RetryKey {
    RetryKey {
        key: Key::from(request.key),
        id: request.id,
    }
}

#[cfg(test)]
#[path = "machine/public_tests.rs"]
mod public_tests;
#[cfg(test)]
#[path = "machine/retention_tests.rs"]
mod retention_tests;

#[cfg(test)]
#[path = "machine/counter_tests.rs"]
mod counter_tests;
#[cfg(test)]
#[path = "machine/eviction_tests.rs"]
mod eviction_tests;
#[cfg(test)]
#[path = "machine/fixture.rs"]
mod fixture;
#[cfg(test)]
#[path = "machine/member_tests.rs"]
mod member_tests;
