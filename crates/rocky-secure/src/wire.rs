mod ordinals;
use super::*;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use p2panda_core::{Body, Header, Operation, validate_operation};
use rocky_core::{Commitment, ResourceScope, RowChange, RowFields, RowWrite};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

static DECODED: LazyLock<Mutex<HashMap<Hash, Operation<Extensions>>>> =
    LazyLock::new(Mutex::default);
const DECODED_FRAMES: usize = 256;
static VERIFIED: LazyLock<Mutex<HashSet<Hash>>> = LazyLock::new(Mutex::default);
const VERIFIED_FRAMES: usize = 65_536;
#[cfg(test)]
thread_local! {
    static SIGNATURE_CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum PackageKind {
    Checkpoint,
    Read,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Extensions {
    pub tip: rocky_core::TipId,
    pub scope: ResourceScope,
    pub generation: rocky_core::KeyEpoch,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub chain: Commitment,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub authored: bool,
    pub author_sequence: u64,
    pub row_format: u8,
    pub births: Vec<serde_bytes::ByteArray<32>>,
}

impl Extensions {
    pub(crate) fn author(&self, signer: &PublicKey) -> Option<rocky_core::WriterId> {
        self.authored.then(|| crate::writer::writer(signer))
    }
}

pub(crate) const ROW_FORMAT: u8 = 23;
pub(crate) const MAX_PREVIOUS: usize = 64;
pub(crate) const INCOMPLETE_FRAME: &str = "incomplete frame: its credential chain is unknown";

#[derive(Clone, Debug)]
pub(crate) struct Chain {
    digest: Commitment,
    pub(crate) encoded_bytes: usize,
    credentials: Arc<CredentialChain>,
}
impl Chain {
    pub(crate) fn new(credentials: CredentialChain) -> Result<Self, Error> {
        Ok(Self::of_bytes(&encode(&credentials)?, credentials))
    }
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self::of_bytes(bytes, decode(bytes)?))
    }
    fn of_bytes(bytes: &[u8], credentials: CredentialChain) -> Self {
        Self {
            digest: rocky_core::commitment("rocky.credential-chain.v1", bytes),
            encoded_bytes: bytes.len(),
            credentials: Arc::new(credentials),
        }
    }
    pub(crate) fn digest(&self) -> Commitment {
        self.digest
    }
    pub(crate) fn credentials(&self) -> &CredentialChain {
        &self.credentials
    }
}
impl Serialize for Chain {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.credentials.serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for Chain {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(CredentialChain::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedFrame {
    #[serde(with = "serde_bytes")]
    header: Vec<u8>,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain: Option<Chain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) migration: Option<crate::replica::MigrationMembership>,
    #[serde(skip)]
    decoded: std::sync::OnceLock<Box<Operation<Extensions>>>,
}
impl EncryptedFrame {
    pub(crate) fn bare(header: Vec<u8>, body: Vec<u8>) -> Self {
        Self {
            header,
            body,
            chain: None,
            migration: None,
            decoded: std::sync::OnceLock::new(),
        }
    }
    pub(crate) fn header_bytes(&self) -> &[u8] {
        &self.header
    }
    pub(crate) fn body_bytes(&self) -> &[u8] {
        &self.body
    }
    #[cfg(test)]
    pub(crate) fn with_body(&self, body: Vec<u8>) -> Self {
        Self {
            body,
            decoded: std::sync::OnceLock::new(),
            ..self.clone()
        }
    }
    pub(crate) fn with_chain(mut self, chain: Chain) -> Self {
        self.chain = Some(chain);
        self
    }
    #[cfg(test)]
    pub(crate) fn with_header(&self, header: Vec<u8>) -> Self {
        Self {
            header,
            decoded: std::sync::OnceLock::new(),
            ..self.clone()
        }
    }
    pub(crate) fn take_chain(&mut self) -> Option<Chain> {
        self.chain.take()
    }
    pub(crate) fn chain_digest(&self) -> Result<Commitment, Error> {
        Ok(self.operation_ref()?.header.extensions.chain)
    }
    pub(crate) fn chain(&self) -> Result<&Chain, Error> {
        match &self.chain {
            Some(chain) if chain.digest() == self.chain_digest()? => Ok(chain),
            _ => Err(denied(INCOMPLETE_FRAME)),
        }
    }
    pub(crate) fn stored_bytes(&self) -> Result<u64, Error> {
        u64::try_from(self.header.len())
            .ok()
            .and_then(|n| n.checked_add(self.body.len() as u64))
            .ok_or_else(|| denied("stored frame length overflow"))
    }
    pub fn weight(&self) -> usize {
        self.header
            .len()
            .saturating_add(self.body.len())
            .saturating_add(32)
            .saturating_add(self.migration.as_ref().map_or(0, |proof| {
                encode(proof).map_or(usize::MAX, |bytes| bytes.len())
            }))
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let too_large = |size, max| Error::TooLarge {
            limit: rocky_storage::Limit::Frame,
            size,
            max,
        };
        if self.weight() > MAX_SECURE_FRAME {
            return Err(too_large(self.weight(), MAX_SECURE_FRAME));
        }
        let bytes = encode(self)?;
        if bytes.len() > 2 * MAX_SECURE_FRAME {
            return Err(too_large(bytes.len(), 2 * MAX_SECURE_FRAME));
        }
        Ok(bytes)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let frame: Self = decode_bounded(bytes, 2 * MAX_SECURE_FRAME)?;
        if frame.weight() > MAX_SECURE_FRAME {
            return Err(denied("secure frame quota"));
        }
        frame.chain()?;
        Ok(frame)
    }
    pub fn id(&self) -> Result<Hash, Error> {
        Ok(self.operation_ref()?.hash)
    }
    pub fn scope(&self) -> Result<ResourceScope, Error> {
        Ok(self.operation_ref()?.header.extensions.scope)
    }
    pub(crate) fn operation(&self) -> Result<Operation<Extensions>, Error> {
        self.operation_ref().cloned()
    }
    pub(crate) fn operation_ref(&self) -> Result<&Operation<Extensions>, Error> {
        if let Some(operation) = self.decoded.get() {
            return Ok(operation);
        }
        let _ = self.decoded.set(Box::new(self.verified_operation()?));
        self.decoded
            .get()
            .map(|operation| &**operation)
            .ok_or_else(|| Error::Corrupt("decoded frame".into()))
    }
    fn signed_by_this_node(&self, header: Header<Extensions>, body: Body) {
        let consistent = header.version == 1
            && header.payload_hash == Some(body.hash())
            && header.payload_size == body.size()
            && body.size() > 0
            && header.backlink.is_some() == (header.seq_num > 0);
        if !consistent || check_header(&header).is_err() {
            return;
        }
        let operation = Operation {
            hash: Hash::new(&self.header),
            header,
            body: Some(body),
        };
        let digest = self.digest();
        remember_verified(digest);
        remember_decoded(digest, &operation);
        let _ = self.decoded.set(Box::new(operation));
    }
    fn digest(&self) -> Hash {
        Hash::new(
            [
                &(self.header.len() as u64).to_le_bytes()[..],
                &self.header,
                &self.body,
            ]
            .concat(),
        )
    }
    fn verified_operation(&self) -> Result<Operation<Extensions>, Error> {
        let digest = self.digest();
        if let Some(operation) = DECODED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&digest)
        {
            return Ok(operation.clone());
        }
        let operation = self.decode_operation(digest)?;
        remember_decoded(digest, &operation);
        Ok(operation)
    }
    fn decode_operation(&self, digest: Hash) -> Result<Operation<Extensions>, Error> {
        let header: Header<Extensions> = decode(&self.header)?;
        check_header(&header)?;
        let operation = Operation {
            hash: header.hash(),
            header,
            body: Some(Body::new(&self.body)),
        };
        let verified = VERIFIED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&digest);
        if !verified {
            #[cfg(test)]
            SIGNATURE_CHECKS.with(|checks| checks.set(checks.get() + 1));
            validate_operation(&operation)
                .map_err(|_| denied("invalid operation signature or payload"))?;
            remember_verified(digest);
        }
        Ok(operation)
    }
}

fn remember_verified(digest: Hash) {
    let mut verified = VERIFIED.lock().unwrap_or_else(PoisonError::into_inner);
    if verified.len() >= VERIFIED_FRAMES {
        verified.clear();
    }
    verified.insert(digest);
}
fn remember_decoded(digest: Hash, operation: &Operation<Extensions>) {
    let mut decoded = DECODED.lock().unwrap_or_else(PoisonError::into_inner);
    if decoded.len() >= DECODED_FRAMES {
        decoded.clear();
    }
    decoded.insert(digest, operation.clone());
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevokedHead {
    #[serde(with = "serde_bytes")]
    header: Vec<u8>,
    chain: Chain,
}
impl RevokedHead {
    pub(crate) fn new(header: Vec<u8>, chain: Chain) -> Self {
        Self { header, chain }
    }
    pub(crate) fn header_bytes(&self) -> &[u8] {
        &self.header
    }
    pub(crate) fn chain(&self) -> &Chain {
        &self.chain
    }
    pub(crate) fn verify(&self) -> Result<Header<Extensions>, Error> {
        let header = verified_header(&self.header)?;
        if header.extensions.chain != self.chain.digest() {
            return Err(denied("revoked head names another chain"));
        }
        Ok(header)
    }
}

pub(crate) fn verified_header(bytes: &[u8]) -> Result<Header<Extensions>, Error> {
    let header: Header<Extensions> = decode(bytes)?;
    check_header(&header)?;
    p2panda_core::validate_header(&header).map_err(|_| denied("invalid header signature"))?;
    Ok(header)
}

fn check_header(header: &Header<Extensions>) -> Result<(), Error> {
    {
        if header.extensions.row_format != ROW_FORMAT {
            return Err(denied("unsupported row frame format"));
        }
        if header.extensions.births.len() > 32
            || header.previous.len() > MAX_PREVIOUS
            || header.seq_num > i64::MAX as u64
            || header.timestamp > rocky_core::MAX_CLOCK
            || header.extensions.author_sequence > i64::MAX as u64
            || !header.extensions.generation.valid()
        {
            return Err(denied("invalid operation metadata"));
        }
        Ok(())
    }
}

pub(crate) fn encrypt(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut nonce = [0; 24];
    rocky_platform::entropy::fill(&mut nonce);
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| denied("encryption failed"))?;
    let mut bytes = nonce.to_vec();
    bytes.extend(ciphertext);
    Ok(bytes)
}
pub(crate) fn decrypt(key: &[u8; 32], aad: &[u8], bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let (nonce, ciphertext) = bytes
        .split_first_chunk::<24>()
        .ok_or_else(|| denied("missing encryption nonce"))?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| denied("missing/wrong key or corrupt ciphertext"))
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Opened {
    pub partition: Option<rocky_core::PartitionTuple>,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}
impl Opened {
    pub(crate) fn open(
        key: &[u8; 32],
        extensions: &Extensions,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        decode(&decrypt(key, &encode(extensions)?, bytes)?)
            .map_err(|_| denied("invalid sealed frame body"))
    }
}

pub(crate) struct FrameDraft<'a> {
    pub extensions: Extensions,
    pub chain: Chain,
    pub encryption_key: &'a [u8; 32],
    pub log: (u64, Option<Hash>, u64),
    pub previous: Vec<Hash>,
    pub partition: Option<&'a rocky_core::PartitionTuple>,
    pub plaintext: &'a [u8],
}

pub(crate) fn author(key: &PrivateKey, draft: FrameDraft<'_>) -> Result<EncryptedFrame, Error> {
    let FrameDraft {
        extensions,
        chain,
        encryption_key,
        log,
        previous,
        partition,
        plaintext,
    } = draft;
    if extensions.chain != chain.digest() {
        return Err(denied(INCOMPLETE_FRAME));
    }
    let sealed = encode(&Opened {
        partition: partition.cloned(),
        payload: plaintext.to_vec(),
    })?;
    let bytes = encrypt(encryption_key, &encode(&extensions)?, &sealed)?;
    let body = Body::new(&bytes);
    let mut header = Header {
        version: 1,
        public_key: key.public_key(),
        signature: None,
        payload_size: body.size(),
        payload_hash: Some(body.hash()),
        timestamp: log.2,
        seq_num: log.0,
        backlink: log.1,
        previous,
        extensions,
    };
    header.sign(key);
    let frame = EncryptedFrame::bare(header.to_bytes(), bytes).with_chain(chain);
    frame.to_bytes()?;
    frame.signed_by_this_node(header, body);
    Ok(frame)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Membership {
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub transaction: Commitment,
    pub index: u16,
    #[serde(with = "member_bytes")]
    pub members: Vec<Vec<u8>>,
}
mod member_bytes {
    use serde::{Deserialize, Serialize};

    pub(super) fn serialize<S: serde::Serializer>(
        members: &[Vec<u8>],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        members
            .iter()
            .map(|member| serde_bytes::Bytes::new(member))
            .collect::<Vec<_>>()
            .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        Ok(Vec::<serde_bytes::ByteBuf>::deserialize(deserializer)?
            .into_iter()
            .map(serde_bytes::ByteBuf::into_vec)
            .collect())
    }
}

#[derive(Serialize, Deserialize)]
struct BundleBody {
    version: u8,
    #[serde(with = "rocky_core::byte_arrays::keys")]
    proofs: BTreeMap<Commitment, crate::replica::moves::CreationProof>,
    #[serde(with = "rocky_core::byte_arrays::keys")]
    carried: BTreeMap<Commitment, crate::replica::moves::Carried>,
    membership: Option<Membership>,
    writes: Vec<RowWrite>,
    intent: Option<rocky_core::replay::Intent>,
    outcome: Option<rocky_core::replay::OutcomeRecord>,
    verdicts: Option<rocky_core::replay::SealVerdicts>,
}
#[derive(Serialize, Deserialize)]
struct WitnessBody {
    version: u8,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
    #[serde(with = "rocky_core::byte_arrays::pairs")]
    creations: Vec<(Commitment, Commitment)>,
}
#[derive(Clone)]
pub(crate) struct RowPayload {
    #[cfg(test)]
    source: Option<rocky_core::ApplicationManifest>,
    proofs: BTreeMap<Commitment, crate::replica::moves::CreationProof>,
    carried: BTreeMap<Commitment, crate::replica::moves::Carried>,
    membership: Option<Membership>,
    writes: Vec<RowWrite>,
    intent: Option<rocky_core::replay::Intent>,
    outcome: Option<rocky_core::replay::OutcomeRecord>,
    verdicts: Option<rocky_core::replay::SealVerdicts>,
    creations: Vec<(Commitment, Commitment)>,
}
impl RowPayload {
    pub(crate) fn charge_publication(bytes: &[u8], used: &mut usize) -> Result<(), Error> {
        crate::network::publication::charge(bytes, used)?;
        let envelope: WitnessBody = decode(bytes)?;
        ordinals::charge_publication(&envelope.body, used)
    }

    #[cfg(test)]
    pub(crate) fn decode_test(
        bytes: &[u8],
        frame: &EncryptedFrame,
        application: &dyn rocky_core::RowApplication,
    ) -> Result<Self, Error> {
        let definition = application.manifest();
        let mut payload = Self::decode_source(bytes, &definition, frame.scope()?)?;
        payload.derive_births(frame, definition.hash(), application)?;
        Ok(payload)
    }
    #[cfg(test)]
    pub(crate) fn rebound_births_for_test(
        &self,
        chain: &Chain,
    ) -> Result<Vec<serde_bytes::ByteArray<32>>, Error> {
        self.proofs
            .values()
            .map(|proof| proof.rebound_provenance_for_test(chain).map(Into::into))
            .collect()
    }
    #[cfg(test)]
    pub(crate) fn compact_test(
        &self,
        bytes: &[u8],
        scope: ResourceScope,
    ) -> Result<Vec<u8>, Error> {
        ordinals::compact_test(
            bytes,
            self.source
                .as_ref()
                .ok_or_else(|| denied("test payload lacks source schema"))?,
            scope,
        )
    }
    pub(crate) fn derive_births(
        &mut self,
        frame: &EncryptedFrame,
        manifest: Commitment,
        application: &dyn rocky_core::RowApplication,
    ) -> Result<(), Error> {
        for write in &self.writes {
            if write.change.before.is_none()
                && !self.carried.contains_key(&write.change.row)
                && let Some(identity) = application
                    .row_identity(&write.change)
                    .map_err(|error| denied(&error))?
            {
                let proof =
                    crate::replica::moves::CreationProof::derived(manifest, identity, frame)?;
                if self.proofs.insert(write.change.row, proof).is_some() {
                    return Err(denied("repeated birth in a frame"));
                }
            }
        }
        let expected: Vec<serde_bytes::ByteArray<32>> = self
            .proofs
            .values()
            .map(|proof| proof.provenance().map(Into::into))
            .collect::<Result<_, _>>()?;
        if expected != frame.operation_ref()?.header.extensions.births {
            return Err(denied("frame creation statements differ from its births"));
        }
        Ok(())
    }
    pub(crate) fn compact(
        bytes: &[u8],
        definition: &rocky_core::ApplicationManifest,
        scope: ResourceScope,
    ) -> Result<Vec<u8>, Error> {
        ordinals::compact(bytes, definition, scope)
    }
    pub(crate) fn decode_source(
        bytes: &[u8],
        definition: &rocky_core::ApplicationManifest,
        scope: ResourceScope,
    ) -> Result<Self, Error> {
        ordinals::expand(bytes, Some(definition), scope)?
            .ok_or_else(|| denied("source tip schema is not installed"))
    }
    pub(crate) fn decode_without_schema(
        bytes: &[u8],
        scope: ResourceScope,
    ) -> Result<Option<Self>, Error> {
        ordinals::expand(bytes, None, scope)
    }
    pub(crate) fn check_formats(plaintext: &[u8]) -> Result<(), Error> {
        #[derive(Deserialize)]
        struct Envelope {
            version: u8,
            #[serde(with = "serde_bytes")]
            body: Vec<u8>,
        }
        #[derive(Deserialize)]
        struct Version {
            version: u8,
        }
        let envelope: Envelope = p2panda_core::cbor::decode_cbor(plaintext)
            .map_err(|_| denied("unsupported creation witness format"))?;
        if envelope.version != 1 {
            return Err(denied("unsupported creation witness format"));
        }
        let body: Version = p2panda_core::cbor::decode_cbor(envelope.body.as_slice())
            .map_err(|_| denied("unsupported bundle version"))?;
        if body.version != 6 {
            return Err(denied("unsupported bundle version"));
        }
        Ok(())
    }
    pub(crate) fn rows(changes: &[RowChange]) -> Result<Vec<u8>, Error> {
        encode(&BundleBody {
            version: 5,
            proofs: BTreeMap::new(),
            carried: BTreeMap::new(),
            membership: None,
            writes: changes.iter().cloned().map(RowWrite::changed).collect(),
            intent: None,
            outcome: None,
            verdicts: None,
        })
    }
    pub(crate) fn intent_bundle(
        membership: Membership,
        intent: rocky_core::replay::Intent,
    ) -> Result<Vec<u8>, Error> {
        encode(&BundleBody {
            version: 5,
            proofs: BTreeMap::new(),
            carried: BTreeMap::new(),
            membership: Some(membership),
            writes: Vec::new(),
            intent: Some(intent),
            outcome: None,
            verdicts: None,
        })
    }
    pub(crate) fn outcome_record(
        record: rocky_core::replay::OutcomeRecord,
    ) -> Result<Vec<u8>, Error> {
        encode(&BundleBody {
            version: 5,
            proofs: BTreeMap::new(),
            carried: BTreeMap::new(),
            membership: None,
            writes: Vec::new(),
            intent: None,
            outcome: Some(record),
            verdicts: None,
        })
    }
    pub(crate) fn seal_verdicts(
        record: rocky_core::replay::SealVerdicts,
    ) -> Result<Vec<u8>, Error> {
        encode(&BundleBody {
            version: 5,
            proofs: BTreeMap::new(),
            carried: BTreeMap::new(),
            membership: None,
            writes: Vec::new(),
            intent: None,
            outcome: None,
            verdicts: Some(record),
        })
    }
    pub(crate) fn bundle(membership: Membership, writes: Vec<RowWrite>) -> Result<Vec<u8>, Error> {
        encode(&BundleBody {
            version: 5,
            proofs: BTreeMap::new(),
            carried: BTreeMap::new(),
            membership: Some(membership),
            writes,
            intent: None,
            outcome: None,
            verdicts: None,
        })
    }
    pub(crate) fn witness(
        body: Vec<u8>,
        creations: Vec<(Commitment, Commitment)>,
    ) -> Result<Vec<u8>, Error> {
        encode(&WitnessBody {
            version: 1,
            body,
            creations,
        })
    }
    pub(crate) fn stamp_body(
        bytes: &[u8],
        proofs: BTreeMap<Commitment, crate::replica::moves::CreationProof>,
        carried: BTreeMap<Commitment, crate::replica::moves::Carried>,
    ) -> Result<Vec<u8>, Error> {
        let mut body: BundleBody = decode(bytes)?;
        body.proofs = proofs;
        body.carried = carried;
        encode(&body)
    }
    pub(crate) fn proof(&self, row: &Commitment) -> Option<&crate::replica::moves::CreationProof> {
        self.proofs.get(row)
    }
    pub(crate) fn carried(&self, row: &Commitment) -> Option<&crate::replica::moves::Carried> {
        self.carried.get(row)
    }
    pub(crate) fn creations(&self) -> &[(Commitment, Commitment)] {
        &self.creations
    }
    pub(crate) fn membership(&self) -> Option<&Membership> {
        self.membership.as_ref()
    }
    pub(crate) fn writes(&self) -> &[RowWrite] {
        &self.writes
    }
    pub(crate) fn intent(&self) -> Option<&rocky_core::replay::Intent> {
        self.intent.as_ref()
    }
    pub(crate) fn outcome(&self) -> Option<&rocky_core::replay::OutcomeRecord> {
        self.outcome.as_ref()
    }
    pub(crate) fn verdicts(&self) -> Option<&rocky_core::replay::SealVerdicts> {
        self.verdicts.as_ref()
    }
    pub(crate) fn is_record(&self) -> bool {
        self.outcome.is_some() || self.verdicts.is_some()
    }
    pub(crate) fn is_rows(&self) -> bool {
        !self.is_record() && self.intent().is_none()
    }
    pub(crate) fn into_writes(self) -> Vec<RowWrite> {
        self.writes
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedPackage {
    pub scope: ResourceScope,
    pub generation: rocky_core::KeyEpoch,
    pub kind: PackageKind,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub(crate) bytes: Vec<u8>,
}
impl EncryptedPackage {
    pub fn seal(
        scope: ResourceScope,
        generation: rocky_core::KeyEpoch,
        kind: PackageKind,
        key: &[u8; 32],
        bytes: &[u8],
    ) -> Result<Self, Error> {
        if !generation.valid() || bytes.len() > MAX_SECURE_FRAME {
            return Err(denied("package quota/generation"));
        }
        let encrypted = encrypt(key, &encode(&(scope, generation, &kind))?, bytes)?;
        Ok(Self {
            scope,
            generation,
            kind,
            bytes: encrypted,
        })
    }
    pub(crate) fn open(&self, key: &[u8; 32]) -> Result<Vec<u8>, Error> {
        decrypt(
            key,
            &encode(&(self.scope, self.generation, &self.kind))?,
            &self.bytes,
        )
    }
    pub fn commitment(&self) -> Result<Commitment, Error> {
        Ok(rocky_core::commitment(
            "rocky.encrypted-package.v2",
            &encode(self)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extensions(chain: Commitment) -> Extensions {
        Extensions {
            tip: rocky_core::TipId([1; 32]),
            scope: ResourceScope {
                domain: rocky_core::Scope {
                    mesh: rocky_core::MeshId([1; 16]),
                    app: rocky_core::AppId([2; 16]),
                    domain: rocky_core::DomainId([3; 16]),
                },
                encryption: [4; 32],
                table: [5; 32],
            },
            generation: rocky_core::KeyEpoch::new(1, &[6; 32]),
            chain,
            authored: true,
            author_sequence: 1,
            row_format: ROW_FORMAT,
            births: vec![],
        }
    }
    fn signed_frame(body: &[u8]) -> EncryptedFrame {
        let key = PrivateKey::from_bytes(&[82; 32]);
        let mut header = Header {
            version: 1,
            public_key: key.public_key(),
            signature: None,
            payload_size: body.len() as u64,
            payload_hash: Some(Hash::new(body)),
            timestamp: 1,
            seq_num: 0,
            backlink: None,
            previous: vec![],
            extensions: extensions([7; 32]),
        };
        header.sign(&key);
        EncryptedFrame::bare(header.to_bytes(), body.to_vec())
    }
    fn checks() -> u64 {
        SIGNATURE_CHECKS.with(std::cell::Cell::get)
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_stored_frame_reread_after_its_decoding_is_evicted_is_not_verified_again() {
        let frame = signed_frame(b"sealed payload");
        let before = checks();
        frame.operation_ref().unwrap();
        assert_eq!(checks(), before + 1);
        DECODED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let reread = signed_frame(b"sealed payload");
        reread.operation_ref().unwrap();
        assert_eq!(
            checks(),
            before + 1,
            "the same header and body bytes keep their verified signature"
        );
        let mut altered = signed_frame(b"sealed payload");
        altered.body = b"altered payload".to_vec();
        assert!(altered.operation_ref().is_err());
        assert_eq!(checks(), before + 2, "changed bytes are verified again");
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_signed_encrypted_frame_keeps_its_persisted_bytes() {
        let _entropy = rocky_platform::entropy::simulation::seed(43);
        let node = PrivateKey::from_bytes(&[83; 32]);
        let chain = Chain::new(CredentialChain(vec![])).unwrap();
        let extensions = extensions(chain.digest());
        let frame = author(
            &node,
            FrameDraft {
                extensions: extensions.clone(),
                chain,
                encryption_key: &[11; 32],
                log: (2, Some(Hash::new(b"backlink")), 9),
                previous: vec![Hash::new(b"previous")],
                partition: None,
                plaintext: b"golden payload",
            },
        )
        .unwrap();
        let golden = include_bytes!("wire/fixtures/signed-frame.cbor");
        assert_eq!(frame.to_bytes().unwrap(), golden);
        let decoded = EncryptedFrame::from_bytes(golden).unwrap();
        let header = verified_header(decoded.header_bytes()).unwrap();
        let opened = Opened::open(&[11; 32], &extensions, decoded.body_bytes()).unwrap();
        assert_eq!(opened.payload, b"golden payload");
        assert_eq!(header.hash(), frame.operation_ref().unwrap().hash);
        assert_eq!(
            header.hash().to_hex(),
            "1e2fc24f9d90f449f0dd100d9200e7981327c9cce00c2b65fb550162249c6d39"
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_frame_this_node_signs_is_not_verified_again() {
        let fixture = crate::tests::Fixture::new();
        let node = PrivateKey::from_bytes(&[83; 32]);
        let chain = Chain::new(fixture.credentials(&node, fixture.full())).unwrap();
        let signed = |log| {
            author(
                &node,
                FrameDraft {
                    extensions: extensions(chain.digest()),
                    chain: chain.clone(),
                    encryption_key: &[11; 32],
                    log,
                    previous: vec![],
                    partition: None,
                    plaintext: b"authored payload",
                },
            )
            .unwrap()
        };
        let before = checks();
        let frame = signed((0, None, 1));
        let operation = frame.operation_ref().unwrap();
        assert_eq!(checks(), before, "the signer knows its own signature");
        let stored = EncryptedFrame::bare(frame.header.clone(), frame.body.clone());
        let decoded = stored.decode_operation(stored.digest()).unwrap();
        validate_operation(&decoded).unwrap();
        assert_eq!(decoded.hash, operation.hash);
        assert_eq!(decoded.header.to_bytes(), operation.header.to_bytes());
        assert_eq!(decoded.body, operation.body);
        let missing_backlink = signed((1, None, 1));
        assert!(
            missing_backlink.operation_ref().is_err(),
            "a header p2panda refuses is still refused"
        );
    }
}
