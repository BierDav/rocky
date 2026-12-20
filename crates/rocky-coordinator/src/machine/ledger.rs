use super::Metadata;
use crate::request::Outcome;
use crate::retention::{DAY, DOMAIN_RETIREMENT};
use crate::{CoordinationError, Limits, Refusal, certified::*, counters};
use p2panda_core::PublicKey;
use rocky_core::{AppId, Commitment, DomainId, MeshId, Scope};
use rocky_credentials::RevocationSet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const ACCOUNTED_DOMAIN_BYTES: usize = 1024;
pub(super) const ACCOUNTED_TENANT_BYTES: usize = 64;
pub(super) const ACCOUNTED_RETIRED_BYTES: usize = 64;

pub(super) fn certificate_bytes(
    certificate: &ControlCertificate,
) -> Result<usize, CoordinationError> {
    Ok(ACCOUNTED_DOMAIN_BYTES + encode(certificate)?.len())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Domain {
    pub(super) certificate: ControlCertificate,
    pub(super) counters: counters::Counters,
    #[serde(with = "rocky_core::byte_arrays::keys")]
    pub(super) records: BTreeMap<Commitment, Record>,
    revocations: Option<Box<RevocationSet>>,
    pub(super) revocation_bytes: usize,
    pub(super) closed: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Record {
    pub(super) revision: u64,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub(super) value: Vec<u8>,
}

impl Record {
    pub(super) fn bytes(&self) -> usize {
        64 + self.value.len()
    }
}

impl Domain {
    pub(super) fn open(&self) -> bool {
        self.closed.is_none()
    }
    pub(super) fn control(&self) -> &DomainControl {
        &self.certificate.control
    }
    pub(super) fn revocations(&self) -> &RevocationSet {
        static NONE: std::sync::LazyLock<RevocationSet> =
            std::sync::LazyLock::new(RevocationSet::new);
        self.revocations.as_deref().unwrap_or(&NONE)
    }
    pub(super) fn revoke(&mut self, merged: RevocationSet, bytes: usize) {
        self.revocations = Some(Box::new(merged));
        self.revocation_bytes = bytes;
    }
    fn bytes(&self) -> Result<usize, CoordinationError> {
        Ok(certificate_bytes(&self.certificate)?
            + self.counters.bytes()
            + self.revocation_bytes
            + self.records.values().map(Record::bytes).sum::<usize>())
    }
    fn retires_at(&self, lapses: bool) -> Option<u64> {
        let since = match self.closed {
            Some(closed) => closed,
            None if lapses => self.control().expires,
            None => return None,
        };
        Some(since.saturating_add(DOMAIN_RETIREMENT))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(super) struct Key(#[serde(with = "rocky_core::byte_arrays::one")] [u8; 32]);
impl From<PublicKey> for Key {
    fn from(key: PublicKey) -> Self {
        Self(*key.as_bytes())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) struct Tenant {
    pub(super) day: u64,
    pub(super) registrations: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(super) struct RetryKey {
    pub(super) key: Key,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub(super) id: Commitment,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Retained {
    pub(super) time: u64,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub(super) digest: Commitment,
    pub(super) result: Result<Outcome, CoordinationError>,
    pub(super) tenant: Option<Key>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Ledger {
    pub(super) genesis: CertifiedGenesis,
    pub(super) limits: Limits,
    pub(super) time: u64,
    pub(super) desired_voters: BTreeSet<u64>,
    pub(super) membership_revision: u64,
    pub(super) domains: BTreeMap<Scope, Box<Domain>>,
    pub(super) retired: BTreeSet<Scope>,
    pub(super) tenants: BTreeMap<Key, Tenant>,
    pub(super) retained: BTreeMap<RetryKey, Retained>,
}

#[derive(Clone, Debug, Default)]
struct Holdings {
    domains: usize,
    open: usize,
    bytes: usize,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Index {
    issuers: BTreeMap<Key, Holdings>,
    issued: BTreeSet<(Key, Scope)>,
    bytes: usize,
    retirements: BTreeSet<(u64, Scope)>,
    expiries: BTreeSet<(u64, RetryKey)>,
    retries: BTreeMap<(Key, Option<Key>), usize>,
    tenant_retries: BTreeMap<Key, usize>,
    idle: BTreeSet<(u64, Key)>,
}
impl Index {
    fn add_domain(
        &mut self,
        scope: Scope,
        domain: &Domain,
        lapses: bool,
    ) -> Result<(), CoordinationError> {
        let bytes = domain.bytes()?;
        let issuer = Key::from(domain.certificate.issuer);
        self.issued.insert((issuer, scope));
        let holdings = self.issuers.entry(issuer).or_default();
        holdings.domains += 1;
        holdings.open += usize::from(domain.open());
        holdings.bytes += bytes;
        self.bytes += bytes;
        if let Some(at) = domain.retires_at(lapses) {
            self.retirements.insert((at, scope));
        }
        Ok(())
    }
    fn remove_domain(
        &mut self,
        scope: Scope,
        domain: &Domain,
        lapses: bool,
    ) -> Result<(), CoordinationError> {
        let bytes = domain.bytes()?;
        let issuer = Key::from(domain.certificate.issuer);
        self.issued.remove(&(issuer, scope));
        if let Some(holdings) = self.issuers.get_mut(&issuer) {
            holdings.domains = holdings.domains.saturating_sub(1);
            holdings.open = holdings.open.saturating_sub(usize::from(domain.open()));
            holdings.bytes = holdings.bytes.saturating_sub(bytes);
            if holdings.domains == 0 {
                self.issuers.remove(&issuer);
            }
        }
        self.bytes = self.bytes.saturating_sub(bytes);
        if let Some(at) = domain.retires_at(lapses) {
            self.retirements.remove(&(at, scope));
        }
        Ok(())
    }
    fn add_retry(&mut self, key: RetryKey, record: &Retained) {
        self.expiries.insert((record.time, key));
        *self.retries.entry((key.key, record.tenant)).or_default() += 1;
        if let Some(tenant) = record.tenant {
            *self.tenant_retries.entry(tenant).or_default() += 1;
        }
    }
    fn remove_retry(&mut self, key: RetryKey, record: &Retained) {
        self.expiries.remove(&(record.time, key));
        release(&mut self.retries, (key.key, record.tenant));
        if let Some(tenant) = record.tenant {
            release(&mut self.tenant_retries, tenant);
        }
    }
}
fn release<K: Ord>(counts: &mut BTreeMap<K, usize>, key: K) {
    if let Some(count) = counts.get_mut(&key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(&key);
        }
    }
}

impl Metadata {
    pub(super) fn from_ledger(ledger: Ledger) -> Result<Self, CoordinationError> {
        let mut index = Index::default();
        for (scope, domain) in &ledger.domains {
            if domain.records.values().any(|entry| {
                entry.revision == 0 || entry.value.len() > crate::request::Request::MAX_CLIENT_BYTES
            }) {
                return Err(CoordinationError::Corrupt);
            }
            index.add_domain(*scope, domain, lapses(&ledger.genesis, *scope))?;
        }
        index.bytes += ledger.tenants.len() * ACCOUNTED_TENANT_BYTES
            + ledger.retired.len() * ACCOUNTED_RETIRED_BYTES;
        for (key, record) in &ledger.retained {
            index.add_retry(*key, record);
        }
        let mut metadata = Self { ledger, index };
        let tenants: Vec<_> = metadata.ledger.tenants.keys().copied().collect();
        for tenant in tenants {
            metadata.mark_idle(tenant);
        }
        Ok(metadata)
    }
    pub(super) fn domain(&self, scope: Scope) -> Result<&Domain, CoordinationError> {
        self.ledger
            .domains
            .get(&scope)
            .map(|domain| &**domain)
            .ok_or_else(|| {
                if self.ledger.retired.contains(&scope) {
                    CoordinationError::Denied(Refusal::ClosedDomain)
                } else {
                    CoordinationError::UnknownDomain
                }
            })
    }
    pub(super) fn retired(&self, scope: Scope) -> bool {
        self.ledger.retired.contains(&scope)
    }
    pub(super) fn issued(&self, issuer: PublicKey) -> impl Iterator<Item = &Domain> {
        let issuer = Key::from(issuer);
        let scope = |byte| Scope {
            mesh: MeshId([byte; 16]),
            app: AppId([byte; 16]),
            domain: DomainId([byte; 16]),
        };
        self.index
            .issued
            .range((issuer, scope(0))..=(issuer, scope(u8::MAX)))
            .filter_map(|(_, scope)| self.ledger.domains.get(scope).map(|domain| &**domain))
    }
    pub(super) fn open_domains(&self, issuer: PublicKey) -> usize {
        self.index
            .issuers
            .get(&Key::from(issuer))
            .map_or(0, |h| h.open)
    }
    pub(super) fn closed_domains(&self, issuer: PublicKey) -> usize {
        self.index
            .issuers
            .get(&Key::from(issuer))
            .map_or(0, |h| h.domains - h.open)
    }
    pub(super) fn tenant_used(&self, issuer: PublicKey) -> usize {
        let issuer = Key::from(issuer);
        self.index.issuers.get(&issuer).map_or(0, |h| h.bytes)
            + usize::from(self.ledger.tenants.contains_key(&issuer)) * ACCOUNTED_TENANT_BYTES
    }
    /// Accounted bytes of all state.
    pub fn total_used(&self) -> usize {
        self.index.bytes
    }
    pub(super) fn update_domain<T>(
        &mut self,
        scope: Scope,
        change: impl FnOnce(&mut Domain) -> Result<T, CoordinationError>,
    ) -> Result<T, CoordinationError> {
        let lapses = lapses(&self.ledger.genesis, scope);
        let domain = self
            .ledger
            .domains
            .get_mut(&scope)
            .ok_or(CoordinationError::UnknownDomain)?;
        self.index.remove_domain(scope, domain, lapses)?;
        let result = change(domain);
        self.index.add_domain(scope, domain, lapses)?;
        result
    }
    pub(super) fn insert_domain(
        &mut self,
        certificate: ControlCertificate,
    ) -> Result<(), CoordinationError> {
        let scope = certificate.control.scope;
        let issuer = certificate.issuer;
        let domain = Box::new(Domain {
            certificate,
            counters: counters::Counters::default(),
            records: BTreeMap::new(),
            revocations: None,
            revocation_bytes: 0,
            closed: None,
        });
        self.index
            .add_domain(scope, &domain, lapses(&self.ledger.genesis, scope))?;
        self.ledger.domains.insert(scope, domain);
        self.mark_idle(Key::from(issuer));
        Ok(())
    }
    pub(super) fn close(&mut self, scope: Scope) -> Result<(), CoordinationError> {
        let time = self.ledger.time;
        self.update_domain(scope, |domain| {
            domain.closed.get_or_insert(time);
            Ok(())
        })
    }
    pub(super) fn count_registration(&mut self, key: PublicKey) {
        let key = Key::from(key);
        let day = self.ledger.time / DAY;
        match self.ledger.tenants.get_mut(&key) {
            Some(known) => {
                self.index.idle.remove(&(known.day, key));
                if known.day == day {
                    known.registrations += 1;
                } else {
                    known.day = day;
                    known.registrations = 1;
                }
            }
            None => {
                self.ledger.tenants.insert(
                    key,
                    Tenant {
                        day,
                        registrations: 1,
                    },
                );
                self.index.bytes += ACCOUNTED_TENANT_BYTES;
            }
        }
        self.mark_idle(key);
    }
    pub(super) fn retry_room(&self, key: Key, tenant: Option<Key>) -> bool {
        let limit = self.ledger.limits.retry_records;
        self.ledger.retained.len() < MAX_RECORDS
            && self.index.retries.get(&(key, tenant)).copied().unwrap_or(0) < limit
            && tenant.is_none_or(|tenant| {
                self.index.tenant_retries.get(&tenant).copied().unwrap_or(0) < limit
            })
    }
    pub(super) fn retain(&mut self, key: RetryKey, record: Retained) {
        self.index.add_retry(key, &record);
        let tenant = record.tenant;
        self.ledger.retained.insert(key, record);
        if let Some(tenant) = tenant {
            self.mark_idle(tenant);
        }
    }
    pub(super) fn advance(&mut self, time: u64) -> Result<(), CoordinationError> {
        if time <= self.ledger.time {
            return Ok(());
        }
        self.ledger.time = time;
        self.forget_expired_retries(time);
        self.retire_due_domains(time)?;
        self.evict_idle_tenants(time);
        Ok(())
    }
    fn forget_expired_retries(&mut self, time: u64) {
        let window = self.ledger.limits.retry_window;
        while let Some(&(at, key)) = self.index.expiries.first()
            && at.saturating_add(window) < time
        {
            self.index.expiries.pop_first();
            if let Some(record) = self.ledger.retained.remove(&key) {
                self.index.remove_retry(key, &record);
                if let Some(tenant) = record.tenant {
                    self.mark_idle(tenant);
                }
            }
        }
    }
    fn retire_due_domains(&mut self, time: u64) -> Result<(), CoordinationError> {
        while let Some(&(at, scope)) = self.index.retirements.first()
            && at <= time
        {
            self.index.retirements.pop_first();
            let Some(domain) = self.ledger.domains.remove(&scope) else {
                continue;
            };
            self.index
                .remove_domain(scope, &domain, lapses(&self.ledger.genesis, scope))?;
            self.ledger.retired.insert(scope);
            self.index.bytes += ACCOUNTED_RETIRED_BYTES;
            self.mark_idle(Key::from(domain.certificate.issuer));
        }
        Ok(())
    }
    fn evict_idle_tenants(&mut self, time: u64) {
        let today = time / DAY;
        while let Some(&(day, key)) = self.index.idle.first()
            && day < today
        {
            self.index.idle.pop_first();
            if self.ledger.tenants.remove(&key).is_some() {
                self.index.bytes = self.index.bytes.saturating_sub(ACCOUNTED_TENANT_BYTES);
            }
        }
    }
    fn mark_idle(&mut self, key: Key) {
        let Some(tenant) = self.ledger.tenants.get(&key) else {
            return;
        };
        let holds_nothing =
            !self.index.issuers.contains_key(&key) && !self.index.tenant_retries.contains_key(&key);
        if holds_nothing {
            self.index.idle.insert((tenant.day, key));
        } else {
            self.index.idle.remove(&(tenant.day, key));
        }
    }
}
fn lapses(genesis: &CertifiedGenesis, scope: Scope) -> bool {
    !genesis
        .genesis
        .authorities
        .iter()
        .any(|authority| authority.scope == scope)
}
