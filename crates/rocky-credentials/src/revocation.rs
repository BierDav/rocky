use crate::{
    Attestation, CredentialChain, Error, PublicKey, Purpose, SignedCapability, Signer,
    decode_bounded, denied, encode, signing_bytes,
};
use rocky_core::{AppId, Commitment};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(test)]
thread_local! {
    static EXCHANGE_IDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub const DAY: u64 = 24 * 60 * 60;
pub const MAX_CHAIN_LIFETIME: u64 = 366 * DAY;
pub const LIFETIME_SKEW: u64 = DAY;
pub const MAX_LIVE_REVOCATIONS: usize = 1024;
pub const MAX_REVOCATION_BYTES: usize = 8 * 1024;
pub const SIGNATURE_OVERHEAD: usize = 1024;
pub const MAX_REVOCATION_SET_BYTES: usize = 4 * 1024 * 1024;
pub const REVOCATION_SET_FULL: &str = "revocation set full: 1,024 live statements";

pub fn revocation_expiry_day(time: u64) -> u64 {
    time.saturating_add(MAX_CHAIN_LIFETIME + LIFETIME_SKEW)
        .div_ceil(DAY)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationMode {
    Lost,
    Compromised,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    pub app: AppId,
    pub issuer: PublicKey,
    pub time: u64,
    pub mode: RevocationMode,
    pub nodes: BTreeSet<crate::PeerId>,
    pub identities: BTreeSet<PublicKey>,
    #[serde(with = "rocky_core::byte_arrays::each")]
    pub capabilities: BTreeSet<Commitment>,
    pub cut: Vec<Cut>,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Cut {
    pub identity: PublicKey,
    pub lane: PublicKey,
    pub statements: Vec<Head>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Head {
    pub sequence: u64,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub id: Commitment,
}
pub const MAX_CUT_LANES: usize = 32;
pub const MAX_CUT_HEADS: usize = 64;
impl Revocation {
    pub fn id(&self) -> Result<Commitment, Error> {
        Ok(rocky_core::commitment(
            "rocky.revocation.id.v8",
            &encode(self)?,
        ))
    }
    pub fn expiry_day(&self) -> u64 {
        revocation_expiry_day(self.time)
    }
    pub fn live(&self, time: u64) -> bool {
        time / DAY < self.expiry_day()
    }
    pub fn subjects(&self) -> impl Iterator<Item = &PublicKey> {
        self.identities.iter()
    }
    fn empty(&self) -> bool {
        self.nodes.is_empty() && self.identities.is_empty() && self.capabilities.is_empty()
    }
    fn valid_cut(&self, authorized: bool) -> bool {
        (authorized || self.cut.is_empty())
            && self.cut.len() <= MAX_CUT_LANES
            && self
                .cut
                .windows(2)
                .all(|pair| (pair[0].identity, pair[0].lane) < (pair[1].identity, pair[1].lane))
            && self
                .cut
                .iter()
                .map(|cut| cut.statements.len())
                .sum::<usize>()
                <= MAX_CUT_HEADS
            && self.cut.iter().all(|cut| {
                (self.identities.contains(&cut.identity)
                    || self.nodes.contains(&crate::PeerId::of(cut.lane)))
                    && cut.statements.windows(2).all(|pair| pair[0] < pair[1])
            })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRevocation {
    pub statement: Revocation,
    pub chain: CredentialChain,
    attestation: Attestation,
    database: Option<crate::DatabaseContext>,
}
const SIGNED: &str = "rocky.revocation.v11";
impl SignedRevocation {
    pub fn sign<'s>(
        statement: Revocation,
        signer: impl Into<Signer<'s>>,
        chain: &CredentialChain,
    ) -> Result<Self, Error> {
        let database = if chain.0.is_empty() {
            None
        } else {
            Some(chain.database_context(chain.0[0].issuer)?)
        };
        Self::sign_scoped(statement, signer.into(), chain, database)
    }
    pub fn sign_in<'s>(
        statement: Revocation,
        signer: impl Into<Signer<'s>>,
        chain: &CredentialChain,
        database: crate::DatabaseContext,
    ) -> Result<Self, Error> {
        if !chain.0.is_empty() && chain.database_context(database.publisher)? != database {
            return Err(denied("revocation belongs to another database"));
        }
        Self::sign_scoped(statement, signer.into(), chain, Some(database))
    }
    pub fn database(&self) -> Option<crate::DatabaseContext> {
        self.database
    }
    fn sign_scoped(
        statement: Revocation,
        signer: Signer<'_>,
        chain: &CredentialChain,
        database: Option<crate::DatabaseContext>,
    ) -> Result<Self, Error> {
        if database.is_some_and(|context| {
            context.scope.app != statement.app
                || (chain.0.is_empty() && context.publisher != statement.issuer)
        }) {
            return Err(denied("revocation belongs to another application"));
        }
        if statement.issuer != signer.principal()?
            || (chain.0.is_empty() == signer.signing_node().is_some()
                && !(signer.signing_node().is_none() && Self::unlink_shape(&statement, chain)))
            || (!chain.0.is_empty()
                && !statement.nodes.is_empty()
                && signer.signing_node().is_none()
                && !Self::unlink_shape(&statement, chain))
            || statement.empty()
            || !statement.valid_cut(chain.0.is_empty() || Self::unlink_shape(&statement, chain))
            || (statement.mode == RevocationMode::Compromised && !chain.0.is_empty())
        {
            return Err(denied("invalid revocation"));
        }
        if let (Some(database), Signer::Node { certificate, .. }) = (database, &signer)
            && certificate.capability.extended()?.database != Some(database)
        {
            return Err(denied("revocation signer belongs to another database"));
        }
        let signed = Self {
            attestation: signer.attest(
                Purpose::Revocation,
                &signing_bytes(SIGNED, &(database, &statement))?,
            )?,
            database,
            chain: chain.clone(),
            statement,
        };
        if encode(&signed)?.len() > MAX_REVOCATION_BYTES {
            return Err(denied("revocation exceeds its size limit"));
        }
        Ok(signed)
    }
    fn unlink_shape(statement: &Revocation, chain: &CredentialChain) -> bool {
        chain.certificate().is_some_and(|certificate| {
            certificate.issuer == statement.issuer
                && certificate.capability.not_before <= statement.time
                && statement.nodes == [crate::PeerId::of(certificate.capability.subject)].into()
                && statement.identities.is_empty()
                && statement.capabilities.is_empty()
                && statement.cut.iter().all(|cut| {
                    cut.identity == statement.issuer && cut.lane == certificate.capability.subject
                })
        })
    }
    fn identity_unlink(&self) -> bool {
        self.attestation.certificate().is_none() && Self::unlink_shape(&self.statement, &self.chain)
    }
    pub fn is_identity_unlink(&self) -> bool {
        self.identity_unlink()
    }
    pub fn verify_historic(&self, publisher: PublicKey, app: AppId) -> Result<Commitment, Error> {
        let statement = &self.statement;
        if let Some(database) = self.database {
            if database.publisher != publisher || database.scope.app != app {
                return Err(denied("revocation belongs to another database"));
            }
            if !self.chain.0.is_empty() && self.chain.database_context(publisher)? != database {
                return Err(denied("revocation belongs to another database"));
            }
        }
        if let (Some(database), Some(certificate)) = (self.database, self.attestation.certificate())
            && certificate.capability.extended()?.database != Some(database)
        {
            return Err(denied("revocation signer belongs to another database"));
        }
        let time = statement.time;
        let unlink = self.identity_unlink();
        let signer = if self.chain.0.is_empty() {
            Ok(publisher)
        } else if unlink {
            let certificate = self
                .chain
                .certificate()
                .ok_or_else(|| denied("missing unlink certificate"))?;
            self.chain.verify_node_alias(
                publisher,
                crate::PeerId::of(certificate.capability.subject),
                certificate.capability.subject,
            )?;
            Ok(certificate.issuer)
        } else if self
            .chain
            .0
            .iter()
            .all(|link| link.capability.not_before <= time && time < link.capability.expires)
        {
            self.chain.issuer(publisher, None)
        } else {
            Err(denied(
                "the issuer chain was not valid at the statement's time",
            ))
        };
        if statement.app != app
            || statement.empty()
            || !statement.valid_cut(self.chain.0.is_empty() || unlink)
            || (statement.mode == RevocationMode::Compromised && !self.root())
            || statement.identities.contains(&publisher)
            || encode(self)?.len() > MAX_REVOCATION_BYTES
            || signer.ok() != Some(statement.issuer)
            || (!unlink && self.chain.0.is_empty() != self.attestation.certificate().is_none())
            || self
                .attestation
                .certificate()
                .is_some_and(|certificate| certificate.capability.not_before > time)
            || self
                .attestation
                .verify(
                    statement.issuer,
                    &signing_bytes(SIGNED, &(self.database, statement))?,
                )
                .is_err()
        {
            return Err(denied("invalid revocation signature"));
        }
        statement.id()
    }
    pub fn id(&self) -> Result<Commitment, Error> {
        self.statement.id()
    }
    pub fn root(&self) -> bool {
        self.chain.0.is_empty()
    }
    pub fn trusted_cut<'a>(&'a self, current: &RevocationSet) -> Result<&'a [Cut], Error> {
        if self.statement.cut.is_empty() || self.root() {
            return Ok(&self.statement.cut);
        }
        if self.identity_unlink() && !current.ends_chain(&self.chain.without_certificate())? {
            return Ok(&self.statement.cut);
        }
        Ok(&[])
    }
    pub fn live(&self, time: u64) -> bool {
        self.root() || self.identity_unlink() || self.statement.live(time)
    }
    pub fn expiry_day(&self) -> u64 {
        if self.root() || self.identity_unlink() {
            u64::MAX
        } else {
            self.statement.expiry_day()
        }
    }
    pub fn ends_at(&self, link: &SignedCapability, protected: bool) -> Result<bool, Error> {
        if protected && !self.root() && !self.identity_unlink() {
            return Ok(false);
        }
        let subject = &link.capability.subject;
        let extended = link.capability.extended()?;
        let capabilities = &self.statement.capabilities;
        Ok(self.statement.subjects().any(|key| key == subject)
            || (self.root()
                && self.statement.mode == RevocationMode::Compromised
                && extended
                    .origin
                    .is_some_and(|origin| self.statement.identities.contains(&origin.identity)))
            || extended.node.is_some_and(|node| {
                self.statement.nodes.contains(&node)
                    && (!self.identity_unlink() || link.issuer == self.statement.issuer)
            })
            || capabilities.contains(&link.id()?))
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        encode(self)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        decode_bounded(bytes, MAX_REVOCATION_BYTES)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "ReplicatedAuthority", try_from = "ReplicatedAuthority")]
pub struct RevocationSet {
    database: Option<Box<crate::DatabaseContext>>,
    #[serde(with = "rocky_core::byte_arrays::keys")]
    certificates: BTreeMap<Commitment, SignedCapability>,
    #[serde(with = "rocky_core::byte_arrays::keys")]
    statements: BTreeMap<Commitment, SignedRevocation>,
    subjects: BTreeSet<PublicKey>,
    references: BTreeSet<crate::PeerId>,
    #[serde(with = "rocky_core::byte_arrays::each")]
    capabilities: BTreeSet<Commitment>,
    root: Ended,
    compromised: BTreeSet<PublicKey>,
    cuts: BTreeMap<(PublicKey, PublicKey), Heads>,
    derived: Derived,
}
#[derive(Clone, Default)]
struct Derived {
    membership_ended: OnceLock<MembershipEnded>,
    fingerprint: OnceLock<Commitment>,
    digests: Arc<Mutex<Option<Digests>>>,
}
#[derive(Clone, Copy)]
struct Digests {
    first_day: u64,
    until_day: u64,
    revocations: Commitment,
    exchange: Commitment,
}
#[derive(Clone, Default)]
struct MembershipEnded {
    links: BTreeSet<(PublicKey, crate::PeerId)>,
    void: BTreeSet<(PublicKey, crate::PeerId)>,
    contested: BTreeSet<crate::PeerId>,
}
impl PartialEq for Derived {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for Derived {}
impl std::fmt::Debug for Derived {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Derived")
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Heads {
    pub statements: BTreeSet<Head>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Ended {
    subjects: BTreeSet<PublicKey>,
    references: BTreeSet<crate::PeerId>,
    capabilities: BTreeSet<Commitment>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplicatedAuthority {
    format: u32,
    database: Option<crate::DatabaseContext>,
    statements: Vec<SignedRevocation>,
    certificates: Vec<SignedCapability>,
}
const AUTHORITY_FORMAT: u32 = 9;
impl From<RevocationSet> for ReplicatedAuthority {
    fn from(set: RevocationSet) -> Self {
        Self {
            format: AUTHORITY_FORMAT,
            database: set.database.map(|database| *database),
            statements: set.statements.into_values().collect(),
            certificates: set.certificates.into_values().collect(),
        }
    }
}
impl TryFrom<ReplicatedAuthority> for RevocationSet {
    type Error = Error;
    fn try_from(value: ReplicatedAuthority) -> Result<Self, Error> {
        if value.format != AUTHORITY_FORMAT {
            return Err(denied("unsupported replicated authority format"));
        }
        let mut set = Self {
            database: value.database.map(Box::new),
            ..Self::default()
        };
        for statement in value.statements {
            set.insert(statement)?;
        }
        let mut named = BTreeSet::new();
        for certificate in value.certificates {
            if !named.insert(certificate.id()?) {
                return Err(denied("duplicate membership certificate"));
            }
            set.add_link(certificate)?;
        }
        if !set.certificates.is_empty() {
            set.check_size()?;
        }
        Ok(set)
    }
}
impl From<RevocationSet> for Vec<SignedRevocation> {
    fn from(set: RevocationSet) -> Self {
        set.statements.into_values().collect()
    }
}
impl TryFrom<Vec<SignedRevocation>> for RevocationSet {
    type Error = Error;
    fn try_from(statements: Vec<SignedRevocation>) -> Result<Self, Error> {
        let mut set = Self::default();
        for signed in statements {
            if !set.insert(signed)? {
                return Err(denied("duplicate revocation"));
            }
        }
        if !set.certificates.is_empty() {
            set.check_size()?;
        }
        Ok(set)
    }
}
struct Linked {
    people: BTreeSet<PublicKey>,
    devices: BTreeSet<crate::PeerId>,
}
impl Linked {
    fn in_certificates<'a>(certificates: impl Iterator<Item = &'a SignedCapability>) -> Self {
        let (people, devices) = certificates
            .map(|certificate| {
                let device = crate::PeerId::of(certificate.capability.subject);
                (certificate.issuer, device)
            })
            .unzip();
        Self { people, devices }
    }
    fn ended_by(&self, signed: &SignedRevocation) -> bool {
        let statement = &signed.statement;
        statement.subjects().any(|key| self.people.contains(key))
            || statement
                .nodes
                .iter()
                .any(|node| self.devices.contains(node))
    }
}

impl RevocationSet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn new_in(database: crate::DatabaseContext) -> Self {
        Self {
            database: Some(Box::new(database)),
            ..Self::default()
        }
    }
    pub fn merge_in(
        &mut self,
        other: &Self,
        database: crate::DatabaseContext,
        time: u64,
    ) -> Result<Vec<SignedRevocation>, Error> {
        self.verify_in(database)?;
        other.verify_in(database)?;
        let mut next = self.clone();
        next.bind(Some(database))?;
        let added = next.merge(other, database.publisher, database.scope.app, time)?;
        *self = next;
        Ok(added)
    }
    pub fn verify_in(&self, database: crate::DatabaseContext) -> Result<(), Error> {
        if self
            .database
            .as_deref()
            .is_some_and(|held| *held != database)
        {
            return Err(denied("authority set belongs to another database"));
        }
        self.verify(database.publisher, database.scope.app)?;
        if self
            .statements
            .values()
            .any(|statement| statement.database != Some(database))
        {
            return Err(denied("authority evidence belongs to another database"));
        }
        Ok(())
    }
    fn bind(&mut self, database: Option<crate::DatabaseContext>) -> Result<(), Error> {
        if let Some(database) = database {
            self.derived = Derived::default();
            if self
                .database
                .as_deref()
                .is_some_and(|held| *held != database)
            {
                return Err(denied("authority evidence belongs to another database"));
            }
            self.database = Some(Box::new(database));
        }
        Ok(())
    }
    pub fn link(&mut self, certificate: SignedCapability) -> Result<bool, Error> {
        let database = self.database.clone();
        let Some(id) = self.add_link(certificate)? else {
            return Ok(false);
        };
        if let Err(error) = self.check_size() {
            self.certificates.remove(&id);
            self.database = database;
            self.derived = Derived::default();
            return Err(error);
        }
        Ok(true)
    }
    fn add_link(&mut self, certificate: SignedCapability) -> Result<Option<Commitment>, Error> {
        let id = certificate.id()?;
        if self.certificates.contains_key(&id) {
            return Ok(None);
        }
        #[cfg(test)]
        tests::count_certificate_check();
        certificate.certifies(
            certificate.capability.subject,
            certificate.capability.not_before,
        )?;
        crate::membership::node_database(&certificate)?;
        self.hold_checked(id, certificate)?;
        Ok(Some(id))
    }
    fn hold_checked(&mut self, id: Commitment, certificate: SignedCapability) -> Result<(), Error> {
        let database = certificate
            .capability
            .extended()?
            .database
            .ok_or_else(|| denied("membership certificate has no database"))?;
        self.bind(Some(database))?;
        self.derived = Derived::default();
        self.certificates.insert(id, certificate);
        Ok(())
    }
    fn certificates_database(&self) -> Result<Option<&crate::DatabaseContext>, Error> {
        if self.certificates.is_empty() {
            return Ok(None);
        }
        self.database
            .as_deref()
            .map(Some)
            .ok_or_else(|| denied("membership certificate has no database"))
    }
    pub fn holds_certificate(&self, id: &Commitment) -> bool {
        self.certificates.contains_key(id)
    }
    pub fn certificate_ids(&self) -> impl Iterator<Item = &Commitment> {
        self.certificates.keys()
    }
    pub fn certificates(&self) -> impl Iterator<Item = &SignedCapability> {
        self.certificates.values()
    }
    pub fn membership(&self) -> Result<crate::MembershipSet, Error> {
        let mut membership = crate::MembershipSet::new();
        for certificate in self.certificates.values() {
            membership.record(certificate)?;
        }
        Ok(membership)
    }
    fn membership_ends(&self, identity: PublicKey, node: crate::PeerId) -> bool {
        self.membership_ended().links.contains(&(identity, node))
    }
    fn membership_ended(&self) -> &MembershipEnded {
        self.derived
            .membership_ended
            .get_or_init(|| self.compute_membership_ended())
    }
    fn compute_membership_ended(&self) -> MembershipEnded {
        #[cfg(test)]
        tests::count_derivation();
        let Ok(membership) = self.membership() else {
            return MembershipEnded::default();
        };
        let void = membership.void_certificates();
        let contested = self.contested_nodes(&void);
        let mut counts = BTreeMap::<PublicKey, BTreeSet<crate::PeerId>>::new();
        let mut valid = BTreeSet::new();
        let mut links: Vec<_> = self
            .certificates
            .values()
            .filter_map(|certificate| crate::MembershipLink::from_certificate(certificate).ok())
            .collect();
        links.sort_by_key(|link| (link.identity, link.sequence, link.certificate));
        for link in &links {
            if void.contains(&link.certificate)
                || self.identity_unlinks(link.identity, link.node)
                || contested.contains_key(&link.node)
            {
                continue;
            }
            let nodes = counts.entry(link.identity).or_default();
            if nodes.contains(&link.node) || nodes.len() < crate::MAX_MEMBERSHIP_NODES {
                nodes.insert(link.node);
                valid.insert(link.certificate);
            }
        }
        let void = links
            .iter()
            .filter(|link| void.contains(&link.certificate))
            .map(|link| (link.identity, link.node))
            .collect();
        let ended = links
            .iter()
            .filter(|link| !valid.contains(&link.certificate))
            .map(|link| (link.identity, link.node))
            .chain(contested.iter().flat_map(|(node, identities)| {
                identities.iter().map(move |identity| (*identity, *node))
            }))
            .collect();
        MembershipEnded {
            links: ended,
            void,
            contested: contested.into_keys().collect(),
        }
    }
    fn contested_nodes(
        &self,
        void: &BTreeSet<Commitment>,
    ) -> BTreeMap<crate::PeerId, BTreeSet<PublicKey>> {
        let mut claimants = BTreeMap::<crate::PeerId, BTreeSet<PublicKey>>::new();
        for (id, certificate) in &self.certificates {
            let node = crate::PeerId::of(certificate.capability.subject);
            if !void.contains(id) && !self.identity_unlinks(certificate.issuer, node) {
                claimants
                    .entry(node)
                    .or_default()
                    .insert(certificate.issuer);
            }
        }
        claimants.retain(|_, identities| identities.len() > 1);
        claimants
    }
    fn insert(&mut self, signed: SignedRevocation) -> Result<bool, Error> {
        self.bind(signed.database)?;
        let id = signed.id()?;
        if self.statements.contains_key(&id) {
            return Ok(false);
        }
        self.derived = Derived::default();
        self.subjects.extend(signed.statement.subjects().copied());
        if signed.identity_unlink() {
            if let Some(certificate) = signed.chain.certificate() {
                self.add_link(certificate.clone())?;
            }
        } else {
            self.references
                .extend(signed.statement.nodes.iter().copied());
        }
        self.capabilities
            .extend(signed.statement.capabilities.iter().copied());
        if signed.root() {
            if signed.statement.mode == RevocationMode::Compromised {
                self.compromised
                    .extend(signed.statement.subjects().copied());
            }
            let root = &mut self.root;
            root.subjects.extend(signed.statement.subjects().copied());
            root.references
                .extend(signed.statement.nodes.iter().copied());
            root.capabilities
                .extend(signed.statement.capabilities.iter().copied());
        }
        let implicit = signed
            .chain
            .certificate()
            .filter(|_| signed.identity_unlink() && signed.statement.cut.is_empty())
            .map(|certificate| Cut {
                identity: signed.statement.issuer,
                lane: certificate.capability.subject,
                statements: Vec::new(),
            });
        let cuts = implicit
            .as_ref()
            .map_or(signed.statement.cut.as_slice(), std::slice::from_ref);
        for cut in cuts {
            let key = (cut.identity, cut.lane);
            let root_cut = self.statements.values().any(|known| {
                known.root()
                    && known
                        .statement
                        .cut
                        .iter()
                        .any(|cut| (cut.identity, cut.lane) == key)
            });
            if !signed.root() {
                let earlier = self
                    .statements
                    .iter()
                    .filter(|(_, known)| {
                        known.identity_unlink()
                            && known.statement.issuer == cut.identity
                            && known.statement.nodes.contains(&crate::PeerId::of(cut.lane))
                    })
                    .map(|(id, known)| (known.statement.time, *id))
                    .min();
                let lane_already_fixed = root_cut
                    || earlier.is_some_and(|earlier| earlier <= (signed.statement.time, id));
                if lane_already_fixed {
                    continue;
                }
                self.cuts.remove(&key);
            }
            let root_supersedes_unlink = signed.root() && !root_cut;
            if root_supersedes_unlink {
                self.cuts.remove(&key);
            }
            let heads = self.cuts.entry(key).or_default();
            heads.statements.extend(cut.statements.iter().copied());
        }
        self.statements.insert(id, signed);
        Ok(true)
    }
    pub fn verify(&self, publisher: PublicKey, app: AppId) -> Result<(), Error> {
        for signed in self.statements.values() {
            signed.verify_historic(publisher, app)?;
        }
        if let Some(database) = self.certificates_database()?
            && (database.publisher != publisher || database.scope.app != app)
        {
            return Err(denied("membership certificate belongs to another database"));
        }
        self.check_size()
    }
    fn check_size(&self) -> Result<(), Error> {
        if encode(self)?.len() > MAX_REVOCATION_SET_BYTES {
            return Err(denied("revocation set exceeds its size limit"));
        }
        Ok(())
    }
    pub fn merge(
        &mut self,
        other: &RevocationSet,
        publisher: PublicKey,
        app: AppId,
        time: u64,
    ) -> Result<Vec<SignedRevocation>, Error> {
        self.merge_keeping(other, (publisher, app), time, &BTreeSet::new())
    }
    pub fn merge_keeping(
        &mut self,
        other: &RevocationSet,
        (publisher, app): (PublicKey, AppId),
        time: u64,
        expired_but_needed: &BTreeSet<Commitment>,
    ) -> Result<Vec<SignedRevocation>, Error> {
        other.verify(publisher, app)?;
        let mut next = self.clone();
        next.bind(other.database.as_deref().copied())?;
        for (id, certificate) in &other.certificates {
            if !next.certificates.contains_key(id) {
                next.hold_checked(*id, certificate.clone())?;
            }
        }
        let linked = Linked::in_certificates(next.certificates.values());
        let mut added = Vec::new();
        for (id, signed) in &other.statements {
            if self.statements.contains_key(id) {
                continue;
            }
            signed.verify_historic(publisher, app)?;
            if (signed.live(time) || linked.ended_by(signed)) && next.insert(signed.clone())? {
                added.push(signed.clone());
            }
        }
        let live = next.pruned(time);
        next = next.retain_statements(|id, signed| {
            signed.live(time) || expired_but_needed.contains(id) || linked.ended_by(signed)
        });
        if next.check_size().is_err() {
            live.check_size()?;
            next = live;
        }
        *self = next;
        Ok(added)
    }
    pub fn pruned(&self, time: u64) -> Self {
        self.retain_statements(|_, signed| signed.live(time))
    }
    pub fn without(&self, ids: &BTreeSet<Commitment>) -> Self {
        self.retain_statements(|id, _| !ids.contains(id))
    }
    fn retain_statements(&self, retain: impl Fn(&Commitment, &SignedRevocation) -> bool) -> Self {
        let mut set = Self {
            database: self.database.clone(),
            certificates: self.certificates.clone(),
            ..Self::default()
        };
        for (id, signed) in &self.statements {
            if retain(id, signed) {
                set.reinsert(signed.clone());
            }
        }
        set
    }
    pub fn statements(&self) -> impl Iterator<Item = &SignedRevocation> {
        self.statements.values()
    }
    pub fn get(&self, id: &Commitment) -> Option<&SignedRevocation> {
        self.statements.get(id)
    }
    pub fn len(&self) -> usize {
        self.statements.len()
    }
    pub fn is_empty(&self) -> bool {
        self.statements.is_empty() && self.certificates.is_empty()
    }
    pub fn same_authority(&self, other: &Self) -> bool {
        self.statements == other.statements
            && self.membership_ended().links == other.membership_ended().links
            && (self.cut_lanes().next().is_none() || self.certificates == other.certificates)
    }
    pub fn has_revocations(&self) -> bool {
        if !self.statements.is_empty() {
            return true;
        }
        let ended = &self.membership_ended().links;
        self.certificates.values().any(|certificate| {
            ended.contains(&(
                certificate.issuer,
                crate::PeerId::of(certificate.capability.subject),
            ))
        })
    }
    pub fn live(&self, time: u64) -> usize {
        self.statements
            .values()
            .filter(|signed| signed.live(time))
            .count()
    }
    pub fn digest(&self, time: u64) -> Result<Commitment, Error> {
        Ok(self.digests(time)?.revocations)
    }
    pub fn exchange_digest(&self, time: u64) -> Result<Commitment, Error> {
        Ok(self.digests(time)?.exchange)
    }
    fn digests(&self, time: u64) -> Result<Digests, Error> {
        let day = time / DAY;
        let mut cached = self
            .derived
            .digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(window) = *cached
            && (window.first_day..window.until_day).contains(&day)
        {
            return Ok(window);
        }
        #[cfg(test)]
        EXCHANGE_IDS.update(|count| count + self.statements.len() + self.certificates.len());
        let mut first_day = 0;
        let mut until_day = u64::MAX;
        let mut live = Vec::new();
        for (id, signed) in &self.statements {
            let expiry = signed.expiry_day();
            if day < expiry {
                until_day = until_day.min(expiry);
                live.push(id);
            } else {
                first_day = first_day.max(expiry);
            }
        }
        let ended = &self.membership_ended().links;
        let revocations = rocky_core::commitment(
            "rocky.revocation-set.v1",
            &encode(&(
                live,
                self.certificates
                    .values()
                    .filter(|certificate| {
                        ended.contains(&(
                            certificate.issuer,
                            crate::PeerId::of(certificate.capability.subject),
                        ))
                    })
                    .map(SignedCapability::id)
                    .collect::<Result<Vec<_>, _>>()?,
            ))?,
        );
        let exchange = rocky_core::commitment(
            "rocky.authority-exchange.v4",
            &encode(&(revocations, self.certificates.keys().collect::<Vec<_>>()))?,
        );
        let window = Digests {
            first_day,
            until_day,
            revocations,
            exchange,
        };
        *cached = Some(window);
        Ok(window)
    }
    pub fn fingerprint(&self) -> Result<Commitment, Error> {
        if let Some(fingerprint) = self.derived.fingerprint.get() {
            return Ok(*fingerprint);
        }
        #[cfg(test)]
        tests::count_derivation();
        let fingerprint = rocky_core::commitment("rocky.revocation-set.v2", &encode(self)?);
        Ok(*self.derived.fingerprint.get_or_init(|| fingerprint))
    }
    pub fn replicated_commitment(&self) -> Result<Commitment, Error> {
        Ok(rocky_core::commitment(
            "rocky.revocation-set.held.v1",
            &self.to_bytes()?,
        ))
    }
    pub fn cut(&self, identity: &PublicKey, lane: &PublicKey) -> Option<&Heads> {
        self.cuts.get(&(*identity, *lane))
    }
    pub fn cut_lanes(&self) -> impl Iterator<Item = (&(PublicKey, PublicKey), &Heads)> {
        self.cuts.iter()
    }
    pub fn revokes_reference(&self, node: &crate::PeerId) -> bool {
        if self.references.contains(node) {
            return true;
        }
        let mut known = self
            .certificates
            .values()
            .filter(|certificate| crate::PeerId::of(certificate.capability.subject) == *node)
            .peekable();
        known.peek().is_some()
            && known.all(|certificate| {
                self.ends_device_of(certificate.issuer, certificate.capability.subject)
            })
    }
    pub fn ends_device_of(&self, identity: PublicKey, node: PublicKey) -> bool {
        self.subjects.contains(&identity) || self.ends_node_of(identity, node, false)
    }
    pub fn revokes(&self, key: &PublicKey) -> bool {
        self.subjects.contains(key) || self.revokes_reference(&crate::PeerId::of(*key))
    }
    pub fn revokes_capability(&self, id: &Commitment) -> bool {
        self.capabilities.contains(id)
    }
    pub fn revokes_trusted(&self, identity: &PublicKey) -> bool {
        self.root.subjects.contains(identity)
    }
    pub fn revokes_origin(&self, origin: &PublicKey) -> bool {
        self.compromised.contains(origin)
    }
    pub fn ends_at(&self, link: &SignedCapability, protected: bool) -> Result<bool, Error> {
        let node = link.capability.extended()?.node;
        Ok(self.ends_for_good_at(link, protected)?
            || node.is_some_and(|node| self.membership_ends(link.issuer, node)))
    }
    fn ends_for_good_at(&self, link: &SignedCapability, protected: bool) -> Result<bool, Error> {
        let capabilities = if protected {
            &self.root.capabilities
        } else {
            &self.capabilities
        };
        Ok(capabilities.contains(&link.id()?) || self.ends_subject_for_good_at(link, protected)?)
    }
    pub(crate) fn ends_subject_at(
        &self,
        link: &SignedCapability,
        protected: bool,
    ) -> Result<bool, Error> {
        let node = link.capability.extended()?.node;
        Ok(self.ends_subject_for_good_at(link, protected)?
            || node.is_some_and(|node| self.membership_ends(link.issuer, node)))
    }
    fn ends_subject_for_good_at(
        &self,
        link: &SignedCapability,
        protected: bool,
    ) -> Result<bool, Error> {
        let extended = link.capability.extended()?;
        let (subjects, references) = if protected {
            (&self.root.subjects, &self.root.references)
        } else {
            (&self.subjects, &self.references)
        };
        Ok(subjects.contains(&link.capability.subject)
            || extended.node.is_some_and(|node| {
                references.contains(&node) || self.holder_ended_for_good(link.issuer, node)
            })
            || extended
                .origin
                .is_some_and(|origin| self.revokes_origin(&origin.identity)))
    }
    pub fn ends_node(&self, node: PublicKey, protected: bool) -> bool {
        let mut known = self
            .certificates
            .values()
            .filter(|certificate| certificate.capability.subject == node)
            .peekable();
        let explicit = if protected {
            &self.root.references
        } else {
            &self.references
        };
        let subjects = if protected {
            &self.root.subjects
        } else {
            &self.subjects
        };
        subjects.contains(&node)
            || explicit.contains(&crate::PeerId::of(node))
            || (known.peek().is_some()
                && known.all(|certificate| self.ends_node_of(certificate.issuer, node, protected)))
    }
    fn holder_ended_for_good(&self, identity: PublicKey, node: crate::PeerId) -> bool {
        self.identity_unlinks(identity, node)
            || self.membership_ended().void.contains(&(identity, node))
    }
    pub fn ends_every_holder<'a>(
        &self,
        node: PublicKey,
        chains: impl IntoIterator<Item = &'a CredentialChain>,
    ) -> Result<bool, Error> {
        let mut holders = BTreeSet::new();
        let mut every_chain_names_its_holder = true;
        for chain in chains {
            if !self.ends_chain_for_good(chain)? {
                return Ok(false);
            }
            match chain.certificate() {
                Some(certificate) => {
                    holders.insert(certificate.issuer);
                }
                None => every_chain_names_its_holder = false,
            }
        }
        let peer = crate::PeerId::of(node);
        if self.subjects.contains(&node) || self.references.contains(&peer) {
            return Ok(true);
        }
        let linked = self.certificates.values();
        holders.extend(
            linked
                .filter(|certificate| certificate.capability.subject == node)
                .map(|certificate| certificate.issuer),
        );
        Ok(every_chain_names_its_holder
            && !holders.is_empty()
            && holders.iter().all(|identity| {
                self.subjects.contains(identity) || self.holder_ended_for_good(*identity, peer)
            }))
    }
    pub fn ends_node_of(&self, identity: PublicKey, node: PublicKey, protected: bool) -> bool {
        let (subjects, references) = if protected {
            (&self.root.subjects, &self.root.references)
        } else {
            (&self.subjects, &self.references)
        };
        subjects.contains(&node)
            || references.contains(&crate::PeerId::of(node))
            || self.identity_unlinks(identity, crate::PeerId::of(node))
            || self.membership_ends(identity, crate::PeerId::of(node))
    }
    pub fn contests_node(&self, node: PublicKey) -> bool {
        self.membership_ended()
            .contested
            .contains(&crate::PeerId::of(node))
    }
    pub fn identity_unlinks(&self, identity: PublicKey, node: crate::PeerId) -> bool {
        self.statements.values().any(|signed| {
            signed.identity_unlink()
                && signed.statement.issuer == identity
                && signed.statement.nodes.contains(&node)
        })
    }
    pub fn revoking_holder(
        &self,
        chain: &CredentialChain,
    ) -> Result<Option<&SignedRevocation>, Error> {
        let start = chain.0.len().saturating_sub(2);
        self.first_ending(chain, start)
    }
    pub fn revoking(&self, chain: &CredentialChain) -> Result<Option<&SignedRevocation>, Error> {
        self.first_ending(chain, 0)
    }
    pub fn ending(&self, chain: &CredentialChain) -> Result<Vec<&SignedRevocation>, Error> {
        let mut ending = Vec::new();
        for signed in self.statements.values() {
            if Self::ends_from(signed, chain, 0)? {
                ending.push(signed);
            }
        }
        Ok(ending)
    }
    pub fn ends_chain(&self, chain: &CredentialChain) -> Result<bool, Error> {
        for (index, link) in chain.0.iter().enumerate() {
            if self.ends_at(link, chain.protected(index)?)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub fn ends_chain_for_good(&self, chain: &CredentialChain) -> Result<bool, Error> {
        for (index, link) in chain.0.iter().enumerate() {
            if self.ends_for_good_at(link, chain.protected(index)?)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn reinsert(&mut self, signed: SignedRevocation) {
        let _ = self.insert(signed);
    }
    fn first_ending(
        &self,
        chain: &CredentialChain,
        start: usize,
    ) -> Result<Option<&SignedRevocation>, Error> {
        for signed in self.statements.values() {
            if Self::ends_from(signed, chain, start)? {
                return Ok(Some(signed));
            }
        }
        Ok(None)
    }
    fn ends_from(
        signed: &SignedRevocation,
        chain: &CredentialChain,
        start: usize,
    ) -> Result<bool, Error> {
        for (index, link) in chain.0.iter().enumerate().skip(start) {
            if signed.ends_at(link, chain.protected(index)?)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        encode(self)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        decode_bounded(bytes, MAX_REVOCATION_SET_BYTES)
    }
}

#[cfg(test)]
mod tests;
