use crate::{
    Error, IdentityRequest, PrivateKey, PublicKey, RenewRequest, RevocationSet, Signature,
    SignedCapability, denied, signing_bytes,
};
use rocky_core::Commitment;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochRequest {
    pub request: RenewRequest,
    pub revocations: RevocationSet,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityEnrollmentRequest {
    pub request: IdentityRequest,
    pub code: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitedEnrollmentRequest {
    pub request: IdentityRequest,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub invitation: Commitment,
    #[serde(with = "rocky_core::byte_arrays::one")]
    proof: Option<Commitment>,
    binding: Signature,
}
impl InvitedEnrollmentRequest {
    pub fn sign(
        request: IdentityRequest,
        invitation: Commitment,
        token: Option<&[u8; 32]>,
        node: &PrivateKey,
    ) -> Result<Self, Error> {
        if request.node != node.public_key() {
            return Err(denied(
                "the invitation binding needs the request's node key",
            ));
        }
        let bound = Self::bound(&request, invitation)?;
        let proof = token.map(|token| crate::group::hmac(token, &[TOKEN_PROOF, &bound]));
        let binding = node.sign(&bound);
        Ok(Self {
            request,
            invitation,
            proof,
            binding,
        })
    }
    pub fn verify_binding(&self) -> Result<(), Error> {
        if !self
            .request
            .node
            .verify(&Self::bound(&self.request, self.invitation)?, &self.binding)
        {
            return Err(denied("the request is not bound to this invitation"));
        }
        Ok(())
    }
    pub fn proves_token(&self, token: &[u8; 32]) -> Result<bool, Error> {
        let expected = crate::group::hmac(
            token,
            &[TOKEN_PROOF, &Self::bound(&self.request, self.invitation)?],
        );
        Ok(self.proof.is_some_and(|proof| {
            proof
                .iter()
                .zip(expected)
                .fold(0, |difference, (left, right)| difference | (left ^ right))
                == 0
        }))
    }
    fn bound(request: &IdentityRequest, invitation: Commitment) -> Result<Vec<u8>, Error> {
        signing_bytes(
            "rocky.credentials.invited-enrollment.v2",
            &(
                rocky_core::commitment(
                    "rocky.credentials.invited-enrollment-request.v2",
                    &request.to_bytes()?,
                ),
                invitation,
            ),
        )
    }
}
const TOKEN_PROOF: &[u8] = b"rocky.credentials.invitation-token-proof.v1";
#[derive(Serialize, Deserialize)]
pub enum IdentityEnrollment {
    Shared(IdentityEnrollmentRequest),
    Invited(InvitedEnrollmentRequest),
    Installation(Box<InstallationRequest>),
}
impl IdentityEnrollment {
    pub fn invited(&self) -> bool {
        matches!(self, Self::Invited(_) | Self::Installation(_))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationRequest {
    pub proof: InvitedEnrollmentRequest,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub installation: Commitment,
    pub action: InstallationAction,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum InstallationAction {
    Inspect,
    Refresh {
        revision: u64,
        until: u64,
    },
    Release {
        revision: u64,
    },
    Durable {
        revision: u64,
        #[serde(with = "rocky_core::byte_arrays::one")]
        transaction: Commitment,
    },
    Resume {
        revision: u64,
    },
    Replace {
        revision: u64,
        certificate: Box<SignedCapability>,
        previous: Option<Box<crate::SignedRevocation>>,
    },
}

impl InstallationAction {
    pub fn replace(
        revision: u64,
        provider: &dyn crate::IdentityProvider,
        node: &PrivateKey,
        database: crate::DatabaseContext,
        at: u64,
        membership: (u64, Option<Commitment>),
        previous: Option<crate::SignedRevocation>,
    ) -> Result<Self, Error> {
        let certificate =
            crate::issue::node_certificate(provider, node, database, at, membership, false)?;
        Ok(Self::Replace {
            revision,
            certificate: Box::new(certificate),
            previous: previous.map(Box::new),
        })
    }

    fn binding(&self, installation: Commitment) -> Result<Commitment, Error> {
        Ok(rocky_core::commitment(
            "rocky.installation.operation.v1",
            &crate::encode(&(installation, self))?,
        ))
    }
}

impl InstallationRequest {
    pub fn token(
        root: Commitment,
        database: crate::DatabaseContext,
        identity: PublicKey,
        installation: Commitment,
    ) -> Result<Commitment, Error> {
        Ok(crate::group::hmac(
            &root,
            &[&signing_bytes(
                "rocky.installation.token.v1",
                &(database, identity, installation),
            )?],
        ))
    }

    pub fn sign(
        request: IdentityRequest,
        installation: Commitment,
        action: InstallationAction,
        token: &[u8; 32],
        node: &PrivateKey,
    ) -> Result<Self, Error> {
        let binding = action.binding(installation)?;
        Ok(Self {
            proof: InvitedEnrollmentRequest::sign(request, binding, Some(token), node)?,
            installation,
            action,
        })
    }

    pub fn verify(
        &self,
        issuer: PublicKey,
        identity: PublicKey,
        time: (u64, u64),
        database: crate::DatabaseContext,
        token: &[u8; 32],
    ) -> Result<(), Error> {
        self.proof
            .request
            .verify(issuer, identity, time, database)?;
        self.proof.verify_binding()?;
        if self.proof.invitation != self.action.binding(self.installation)?
            || !self.proof.proves_token(token)?
        {
            return Err(denied("invalid installation authority"));
        }
        Ok(())
    }
}

const RESOLUTION_VERSION: u32 = 2;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerResolutionRequest {
    version: u32,
    #[serde(with = "rocky_core::byte_arrays::one")]
    challenge: Commitment,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerResolutionProof {
    version: u32,
    #[serde(with = "rocky_core::byte_arrays::one")]
    challenge: Commitment,
    node: PublicKey,
    signature: Signature,
}
impl PeerResolutionRequest {
    pub fn fresh() -> Self {
        let mut challenge = [0; 32];
        rocky_platform::entropy::fill(&mut challenge);
        Self {
            version: RESOLUTION_VERSION,
            challenge,
        }
    }
    pub fn answer(&self, local: &PrivateKey) -> Result<PeerResolutionProof, Error> {
        if self.version != RESOLUTION_VERSION {
            return Err(denied("unsupported peer resolution version"));
        }
        let node = local.public_key();
        let bytes = signing_bytes(
            "rocky.peer-resolution.v1",
            &(self.version, self.challenge, node),
        )?;
        Ok(PeerResolutionProof {
            version: self.version,
            challenge: self.challenge,
            node,
            signature: local.sign(&bytes),
        })
    }
}
impl PeerResolutionProof {
    pub fn verify(
        &self,
        request: &PeerResolutionRequest,
        expected: crate::PeerId,
    ) -> Result<PublicKey, Error> {
        let bytes = signing_bytes(
            "rocky.peer-resolution.v1",
            &(self.version, self.challenge, self.node),
        )?;
        if self.version != RESOLUTION_VERSION
            || request.version != RESOLUTION_VERSION
            || self.challenge != request.challenge
            || crate::PeerId::of(self.node) != expected
            || !self.node.verify(&bytes, &self.signature)
        {
            return Err(denied(
                "peer resolution does not prove the pinned reference",
            ));
        }
        Ok(self.node)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlinkReply {
    database: crate::DatabaseContext,
    known: RevocationSet,
    node: PublicKey,
    signature: Signature,
}
impl UnlinkReply {
    pub fn sign(
        known: RevocationSet,
        database: crate::DatabaseContext,
        node: &PrivateKey,
    ) -> Result<Self, Error> {
        known.verify_in(database)?;
        let public = node.public_key();
        let bytes = receipt_bytes(database, &known, public)?;
        Ok(Self {
            database,
            known,
            node: public,
            signature: node.sign(&bytes),
        })
    }
    pub fn verify(
        &self,
        database: crate::DatabaseContext,
        peer: crate::PeerId,
    ) -> Result<&RevocationSet, Error> {
        if self.database != database || crate::PeerId::of(self.node) != peer {
            return Err(denied("unlink receipt belongs to another peer or database"));
        }
        self.known.verify_in(database)?;
        let bytes = receipt_bytes(database, &self.known, self.node)?;
        if !self.node.verify(&bytes, &self.signature) {
            return Err(denied("invalid unlink receipt signature"));
        }
        Ok(&self.known)
    }
}
fn receipt_bytes(
    database: crate::DatabaseContext,
    known: &RevocationSet,
    node: PublicKey,
) -> Result<Vec<u8>, Error> {
    signing_bytes(
        "rocky.unlink-receipt.v1",
        &(database, known.replicated_commitment()?, node),
    )
}

pub const VERSION: u32 = 16;
pub const MAX_MESSAGE: usize = 3 * crate::MAX_REVOCATION_SET_BYTES;

#[derive(Serialize, Deserialize)]
pub enum PeerRequest {
    Renew(Box<RenewRequest>),
    Epochs(Box<EpochRequest>),
    Policy,
    Identity(Box<IdentityEnrollment>),
    LinkEnroll(Box<SignedCapability>),
    Unlink(Box<RevocationSet>),
    Resolve(PeerResolutionRequest),
    TipSchema {
        #[serde(with = "rocky_core::byte_arrays::one")]
        manifest: Commitment,
    },
    TipStatements(Box<TipStatementsRequest>),
    TipInventory(Box<TipInventoryRequest>),
}

pub const TIP_STATEMENT_PAGE: usize = 32;
pub const TIP_INVENTORY_PAGE: usize = 1024;
pub type TipInventoryPage = StatementPage<serde_bytes::ByteArray<32>, TIP_INVENTORY_PAGE>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementPage<T, const LIMIT: usize = TIP_STATEMENT_PAGE>(Vec<T>);
impl<T, const LIMIT: usize> StatementPage<T, LIMIT> {
    pub fn new(items: Vec<T>) -> Result<Self, Error> {
        if items.len() > LIMIT {
            return Err(denied("tip statement page quota"));
        }
        Ok(Self(items))
    }
    pub fn items(&self) -> &[T] {
        &self.0
    }
}
impl<T: Serialize, const LIMIT: usize> Serialize for StatementPage<T, LIMIT> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}
impl<'de, T: Deserialize<'de>, const LIMIT: usize> Deserialize<'de> for StatementPage<T, LIMIT> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Bounded<T, const LIMIT: usize>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const LIMIT: usize> serde::de::Visitor<'de> for Bounded<T, LIMIT> {
            type Value = Vec<T>;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(formatter, "at most {LIMIT} tip statement entries")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut entries: A,
            ) -> Result<Vec<T>, A::Error> {
                let mut items = Vec::with_capacity(entries.size_hint().unwrap_or(0).min(LIMIT));
                while let Some(item) = entries.next_element()? {
                    if items.len() == LIMIT {
                        return Err(serde::de::Error::invalid_length(items.len() + 1, &self));
                    }
                    items.push(item);
                }
                Ok(items)
            }
        }
        Ok(Self(deserializer.deserialize_seq(Bounded::<T, LIMIT>(
            std::marker::PhantomData,
        ))?))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TipInventoryRequest {
    pub node: PublicKey,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub digest: Commitment,
    pub offset: u64,
    signature: Signature,
}

impl TipInventoryRequest {
    pub fn sign(
        database: rocky_core::Scope,
        digest: Commitment,
        offset: u64,
        node: &PrivateKey,
    ) -> Result<Self, Error> {
        let body = Self::body(database, node.public_key(), digest, offset)?;
        Ok(Self {
            node: node.public_key(),
            digest,
            offset,
            signature: node.sign(&body),
        })
    }

    pub fn verify(&self, database: rocky_core::Scope) -> Result<(), Error> {
        if !self.node.verify(
            &Self::body(database, self.node, self.digest, self.offset)?,
            &self.signature,
        ) {
            return Err(denied(
                "the tip inventory request is not signed by its node",
            ));
        }
        Ok(())
    }

    fn body(
        database: rocky_core::Scope,
        node: PublicKey,
        digest: Commitment,
        offset: u64,
    ) -> Result<Vec<u8>, Error> {
        signing_bytes(
            "rocky.peer.tip-inventory.v1",
            &(database, node, digest, offset),
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TipStatementsRequest {
    pub node: PublicKey,
    ids: StatementPage<serde_bytes::ByteArray<32>>,
    signature: Signature,
}
impl TipStatementsRequest {
    pub fn sign(
        database: rocky_core::Scope,
        ids: &[Commitment],
        node: &PrivateKey,
    ) -> Result<Self, Error> {
        let ids = StatementPage::new(
            ids.iter()
                .copied()
                .map(serde_bytes::ByteArray::new)
                .collect(),
        )?;
        let signature = node.sign(&Self::body(database, node.public_key(), &ids)?);
        Ok(Self {
            node: node.public_key(),
            ids,
            signature,
        })
    }
    pub fn verify(&self, database: rocky_core::Scope) -> Result<Vec<Commitment>, Error> {
        if !self.node.verify(
            &Self::body(database, self.node, &self.ids)?,
            &self.signature,
        ) {
            return Err(denied(
                "the tip statement request is not signed by its node",
            ));
        }
        Ok(self.ids.items().iter().map(|id| id.into_array()).collect())
    }
    fn body(
        database: rocky_core::Scope,
        node: PublicKey,
        ids: &StatementPage<serde_bytes::ByteArray<32>>,
    ) -> Result<Vec<u8>, Error> {
        signing_bytes("rocky.peer.tip-statements.v1", &(database, node, ids))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerTrust {
    Public,
    Invitation,
    Enrolled,
    Identity,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAdmission {
    Enrollment,
    Membership,
    Metadata,
}
impl PeerRequest {
    pub fn requirements(&self) -> (PeerTrust, PeerAdmission) {
        match self {
            Self::Renew(_) | Self::Epochs(_) => (PeerTrust::Enrolled, PeerAdmission::Enrollment),
            Self::Identity(enrollment) if enrollment.invited() => {
                (PeerTrust::Invitation, PeerAdmission::Enrollment)
            }
            Self::Identity(_) | Self::LinkEnroll(_) | Self::Unlink(_) => {
                (PeerTrust::Identity, PeerAdmission::Membership)
            }
            Self::TipStatements(_) | Self::TipInventory(_) => {
                (PeerTrust::Invitation, PeerAdmission::Enrollment)
            }
            Self::Policy | Self::Resolve(_) | Self::TipSchema { .. } => {
                (PeerTrust::Public, PeerAdmission::Metadata)
            }
        }
    }
    pub fn accepts(&self, reply: &PeerReply) -> bool {
        if let (
            Self::Identity(enrollment),
            PeerReply::Identity(IdentityReply::ConfirmationRequired),
        ) = (self, reply)
        {
            return !enrollment.invited();
        }
        matches!(
            (self, reply),
            (Self::Renew(_), PeerReply::Renew(_))
                | (Self::Epochs(_), PeerReply::Epochs(_))
                | (Self::Policy, PeerReply::Policy(_))
                | (
                    Self::Identity(_),
                    PeerReply::Identity(IdentityReply::Enrolled(_))
                )
                | (Self::LinkEnroll(_), PeerReply::LinkEnroll(_))
                | (Self::Unlink(_), PeerReply::Unlink(_))
                | (Self::Resolve(_), PeerReply::Resolve(_))
                | (Self::TipSchema { .. }, PeerReply::TipSchema(_))
                | (Self::TipStatements(_), PeerReply::TipStatements(_))
                | (Self::TipInventory(_), PeerReply::TipInventory(_))
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum IdentityReply {
    ConfirmationRequired,
    Enrolled(#[serde(with = "serde_bytes")] Vec<u8>),
}
#[derive(Serialize, Deserialize)]
pub enum PeerReply {
    Renew(#[serde(with = "serde_bytes")] Vec<u8>),
    Epochs(#[serde(with = "serde_bytes")] Vec<u8>),
    Policy(RevocationSet),
    Identity(IdentityReply),
    LinkEnroll(RevocationSet),
    Unlink(Box<UnlinkReply>),
    Resolve(PeerResolutionProof),
    TipSchema(#[serde(with = "rocky_core::byte_arrays::one")] Option<Vec<u8>>),
    TipStatements(StatementPage<serde_bytes::ByteBuf>),
    TipInventory(TipInventoryPage),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerError {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}
impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for PeerError {}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRequestFrame {
    pub version: u32,
    pub request: PeerRequest,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerReplyFrame {
    pub version: u32,
    pub result: Result<PeerReply, PeerError>,
}

impl PeerRequestFrame {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let frame: Self = decode(bytes)?;
        if frame.version != VERSION {
            return Err(denied("unsupported peer RPC version"));
        }
        Ok(frame)
    }
}
impl PeerReplyFrame {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let frame: Self = decode(bytes)?;
        if frame.version != VERSION {
            return Err(denied("unsupported peer RPC version"));
        }
        Ok(frame)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.version != VERSION {
            return Err(denied("unsupported peer RPC version"));
        }
        let bytes = encode(self)?;
        if bytes.len() > MAX_MESSAGE {
            return Err(denied("peer RPC quota"));
        }
        Ok(bytes)
    }
}
impl PeerRequest {
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        #[derive(Serialize)]
        struct Frame<'a> {
            version: u32,
            request: &'a PeerRequest,
        }
        let bytes = encode(&Frame {
            version: VERSION,
            request: self,
        })?;
        if bytes.len() > MAX_MESSAGE {
            return Err(denied("peer RPC quota"));
        }
        Ok(bytes)
    }
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    crate::encode(value)
}
fn decode<T: Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    crate::decode_bounded(bytes, MAX_MESSAGE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn peer_resolution_binds_the_challenge_and_pinned_reference() {
        let node = PrivateKey::new();
        let request = PeerResolutionRequest::fresh();
        let proof = request.answer(&node).unwrap();
        let expected = crate::PeerId::of(node.public_key());
        assert_eq!(proof.verify(&request, expected).unwrap(), node.public_key());
        assert!(
            proof
                .verify(&PeerResolutionRequest::fresh(), expected)
                .is_err()
        );
        assert!(
            proof
                .verify(&request, crate::PeerId::of(PrivateKey::new().public_key()))
                .is_err()
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn unlink_receipts_bind_policy_database_and_peer_even_after_revocation() {
        let root = PrivateKey::from_bytes(&[1; 32]);
        let node = PrivateKey::from_bytes(&[2; 32]);
        let peer = crate::PeerId::of(node.public_key());
        let database = crate::DatabaseContext {
            publisher: root.public_key(),
            scope: rocky_core::Scope {
                mesh: rocky_core::MeshId([1; 16]),
                app: rocky_core::AppId([2; 16]),
                domain: rocky_core::DomainId([3; 16]),
            },
        };
        let signed = crate::SignedRevocation::sign_in(
            crate::Revocation {
                app: database.scope.app,
                issuer: root.public_key(),
                time: 100,
                nodes: [peer].into(),
                identities: Default::default(),
                capabilities: Default::default(),
                cut: Vec::new(),
                mode: crate::RevocationMode::Lost,
            },
            &root,
            &crate::CredentialChain::default(),
            database,
        )
        .unwrap();
        let statement = signed.id().unwrap();
        let known = RevocationSet::try_from(vec![signed]).unwrap();
        let receipt = UnlinkReply::sign(known, database, &node).unwrap();
        assert!(
            receipt
                .verify(database, peer)
                .unwrap()
                .get(&statement)
                .is_some()
        );
        assert!(
            receipt
                .verify(database, crate::PeerId::of(root.public_key()))
                .is_err()
        );
        let mut foreign = database;
        foreign.scope.domain = rocky_core::DomainId([4; 16]);
        assert!(receipt.verify(foreign, peer).is_err());
        let mut tampered = receipt.clone();
        tampered.known = RevocationSet::default();
        assert!(tampered.verify(database, peer).is_err());
        let mut forged = receipt.clone();
        forged.node = root.public_key();
        assert!(
            forged
                .verify(database, crate::PeerId::of(root.public_key()))
                .is_err()
        );
        let frame = PeerReplyFrame {
            version: VERSION,
            result: Ok(PeerReply::Unlink(Box::new(receipt))),
        };
        let decoded = PeerReplyFrame::from_bytes(&frame.to_bytes().unwrap()).unwrap();
        let Ok(PeerReply::Unlink(receipt)) = decoded.result else {
            panic!("unlink receipt");
        };
        assert!(
            receipt
                .verify(database, peer)
                .unwrap()
                .get(&statement)
                .is_some()
        );
        let old = PeerReplyFrame {
            version: VERSION - 1,
            result: Ok(PeerReply::Policy(RevocationSet::default())),
        };
        assert!(PeerReplyFrame::from_bytes(&encode(&old).unwrap()).is_err());
        let old = PeerRequestFrame {
            version: VERSION - 1,
            request: PeerRequest::Policy,
        };
        assert!(PeerRequestFrame::from_bytes(&encode(&old).unwrap()).is_err());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn canonical_rpc_refuses_json_trailing_bytes_unknown_variants_and_wrong_replies() {
        let request = PeerRequest::Policy;
        let bytes = encode(&PeerRequestFrame {
            version: VERSION,
            request,
        })
        .unwrap();
        let frame: PeerRequestFrame = decode(&bytes).unwrap();
        assert_eq!(frame.version, VERSION);
        assert_eq!(
            frame.request.requirements(),
            (PeerTrust::Public, PeerAdmission::Metadata)
        );
        let mut trailing = bytes;
        trailing.push(0);
        assert!(decode::<PeerRequestFrame>(&trailing).is_err());
        assert!(decode::<PeerRequestFrame>(br#"{"reply":"00"}"#).is_err());
        #[derive(Serialize)]
        enum Unknown {
            Future,
        }
        assert!(decode::<PeerRequest>(&encode(&Unknown::Future).unwrap()).is_err());
        assert!(!frame.request.accepts(&PeerReply::TipSchema(None)));
        assert!(
            frame
                .request
                .accepts(&PeerReply::Policy(RevocationSet::default()))
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_tip_statement_request_is_bound_to_its_node_database_and_listed_ids() {
        let node = PrivateKey::from_bytes(&[5; 32]);
        let database = rocky_core::Scope {
            mesh: rocky_core::MeshId([1; 16]),
            app: rocky_core::AppId([2; 16]),
            domain: rocky_core::DomainId([3; 16]),
        };
        let signed = TipStatementsRequest::sign(database, &[[3; 32], [4; 32]], &node).unwrap();
        let request = PeerRequest::TipStatements(Box::new(signed));
        assert_eq!(
            request.requirements(),
            (PeerTrust::Invitation, PeerAdmission::Enrollment)
        );
        assert!(request.accepts(&PeerReply::TipStatements(
            StatementPage::new(Vec::new()).unwrap()
        )));
        assert!(!request.accepts(&PeerReply::TipSchema(None)));
        let frame = PeerRequestFrame::from_bytes(&request.to_bytes().unwrap()).unwrap();
        let PeerRequest::TipStatements(carried) = frame.request else {
            panic!("the request changed kind on the wire");
        };
        assert_eq!(carried.verify(database).unwrap(), vec![[3; 32], [4; 32]]);
        let mut elsewhere = database;
        elsewhere.domain = rocky_core::DomainId([4; 16]);
        assert!(carried.verify(elsewhere).is_err());
        let mut substituted = carried;
        substituted.node = PrivateKey::from_bytes(&[6; 32]).public_key();
        assert!(substituted.verify(database).is_err());
        assert!(
            TipStatementsRequest::sign(database, &[[7; 32]; TIP_STATEMENT_PAGE + 1], &node)
                .is_err()
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn an_inventory_page_is_bound_to_the_database_snapshot_and_offset() {
        let node = PrivateKey::from_bytes(&[5; 32]);
        let database = rocky_core::Scope {
            mesh: rocky_core::MeshId([1; 16]),
            app: rocky_core::AppId([2; 16]),
            domain: rocky_core::DomainId([3; 16]),
        };
        let signed = TipInventoryRequest::sign(database, [3; 32], 1024, &node).unwrap();
        let request = PeerRequest::TipInventory(Box::new(signed));
        assert_eq!(
            request.requirements(),
            (PeerTrust::Invitation, PeerAdmission::Enrollment)
        );
        assert!(request.accepts(&PeerReply::TipInventory(
            TipInventoryPage::new(Vec::new()).unwrap()
        )));
        let frame = PeerRequestFrame::from_bytes(&request.to_bytes().unwrap()).unwrap();
        let PeerRequest::TipInventory(mut carried) = frame.request else {
            panic!("inventory request changed kind");
        };
        carried.verify(database).unwrap();
        let mut elsewhere = database;
        elsewhere.domain = rocky_core::DomainId([4; 16]);
        assert!(carried.verify(elsewhere).is_err());
        carried.offset = 0;
        assert!(carried.verify(database).is_err());
        carried.offset = 1024;
        carried.digest = [4; 32];
        assert!(carried.verify(database).is_err());
        let oversized = vec![serde_bytes::ByteArray::new([1u8; 32]); TIP_INVENTORY_PAGE + 1];
        assert!(decode::<TipInventoryPage>(&encode(&oversized).unwrap()).is_err());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_tip_statement_reply_past_its_page_quota_is_refused_while_decoding() {
        #[derive(Serialize)]
        enum PeerReply {
            TipStatements(Vec<serde_bytes::ByteBuf>),
        }
        #[derive(Serialize)]
        struct Frame {
            version: u32,
            result: Result<PeerReply, PeerError>,
        }
        let page = |entries: usize| {
            encode(&Frame {
                version: VERSION,
                result: Ok(PeerReply::TipStatements(vec![
                    serde_bytes::ByteBuf::new();
                    entries
                ])),
            })
            .unwrap()
        };
        assert!(PeerReplyFrame::from_bytes(&page(TIP_STATEMENT_PAGE)).is_ok());
        assert!(PeerReplyFrame::from_bytes(&page(TIP_STATEMENT_PAGE + 1)).is_err());
        let tiny_entries_filling_the_quota = page(1_000_000);
        assert!(tiny_entries_filling_the_quota.len() <= MAX_MESSAGE);
        assert!(PeerReplyFrame::from_bytes(&tiny_entries_filling_the_quota).is_err());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn other_rpc_versions_are_refused() {
        let bytes = encode(&PeerRequestFrame {
            version: VERSION + 1,
            request: PeerRequest::Policy,
        })
        .unwrap();
        assert!(PeerRequestFrame::from_bytes(&bytes).is_err());
        let frame = PeerReplyFrame {
            version: VERSION + 1,
            result: Ok(PeerReply::TipSchema(None)),
        };
        assert!(PeerReplyFrame::from_bytes(&encode(&frame).unwrap()).is_err());
        assert!(frame.to_bytes().is_err());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn refusal_preserves_code_and_retryability_in_binary() {
        for retryable in [false, true] {
            let bytes = encode(&PeerReplyFrame {
                version: VERSION,
                result: Err(PeerError {
                    code: "denied".into(),
                    message: "peer refused".into(),
                    retryable,
                }),
            })
            .unwrap();
            let frame: PeerReplyFrame = decode(&bytes).unwrap();
            let Err(error) = frame.result else {
                panic!("refusal expected")
            };
            assert_eq!(error.code, "denied");
            assert_eq!(error.message, "peer refused");
            assert_eq!(error.retryable, retryable);
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn installation_proofs_and_record_bytes_bind_the_operation_database_and_revision() {
        let identity = PrivateKey::from_bytes(&[5; 32]);
        let node = PrivateKey::from_bytes(&[6; 32]);
        let issuer = PrivateKey::from_bytes(&[7; 32]);
        let database = crate::DatabaseContext {
            publisher: issuer.public_key(),
            scope: rocky_core::Scope {
                mesh: rocky_core::MeshId([1; 16]),
                app: rocky_core::AppId([2; 16]),
                domain: rocky_core::DomainId([3; 16]),
            },
        };
        let another = crate::DatabaseContext {
            publisher: node.public_key(),
            ..database
        };
        let token = |db, person, id| InstallationRequest::token([9; 32], db, person, id).unwrap();
        let secret = token(database, identity.public_key(), [7; 32]);
        assert_ne!(secret, token(another, identity.public_key(), [7; 32]));
        assert_ne!(secret, token(database, node.public_key(), [7; 32]));
        assert_ne!(secret, token(database, identity.public_key(), [8; 32]));
        let (signed, _) =
            IdentityRequest::sign(&identity, &node, issuer.public_key(), 1_000, database).unwrap();
        let mut wire = InstallationRequest::sign(
            signed,
            [7; 32],
            InstallationAction::Resume { revision: 3 },
            &secret,
            &node,
        )
        .unwrap();
        let verify = |wire: &InstallationRequest, database, secret| {
            wire.verify(
                issuer.public_key(),
                identity.public_key(),
                (1_000, 30),
                database,
                &secret,
            )
        };
        verify(&wire, database, secret).unwrap();
        assert!(verify(&wire, another, secret).is_err());
        assert!(verify(&wire, database, [8; 32]).is_err());
        wire.action = InstallationAction::Release { revision: 3 };
        assert!(verify(&wire, database, secret).is_err());
        wire.action = InstallationAction::Resume { revision: 4 };
        assert!(verify(&wire, database, secret).is_err());
        wire.action = InstallationAction::Resume { revision: 3 };
        wire.installation[0] ^= 1;
        assert!(verify(&wire, database, secret).is_err());

        let bytes = crate::seal_record([9; 32], database, [7; 32], 3, b"record").unwrap();
        assert_eq!(
            crate::open_record([9; 32], database, [7; 32], 3, &bytes).unwrap(),
            b"record"
        );
        assert!(crate::open_record([9; 32], another, [7; 32], 3, &bytes).is_err());
        assert!(crate::open_record([9; 32], database, [6; 32], 3, &bytes).is_err());
        assert!(crate::open_record([9; 32], database, [7; 32], 4, &bytes).is_err());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn an_invited_enrollment_is_an_invitation_admission_answered_only_by_an_enrollment() {
        let identity = PrivateKey::from_bytes(&[5; 32]);
        let node = PrivateKey::from_bytes(&[6; 32]);
        let issuer = PrivateKey::from_bytes(&[7; 32]);
        let database = crate::DatabaseContext {
            publisher: issuer.public_key(),
            scope: rocky_core::Scope {
                mesh: rocky_core::MeshId([1; 16]),
                app: rocky_core::AppId([2; 16]),
                domain: rocky_core::DomainId([3; 16]),
            },
        };
        let (signed, _) =
            IdentityRequest::sign(&identity, &node, issuer.public_key(), 1_000, database).unwrap();
        let mut substituted =
            InvitedEnrollmentRequest::sign(signed.clone(), [9; 32], None, &node).unwrap();
        substituted.invitation = [8; 32];
        assert!(
            substituted.verify_binding().is_err(),
            "a request bound to one invitation redeems no other"
        );
        assert!(
            InvitedEnrollmentRequest::sign(signed.clone(), [9; 32], None, &issuer).is_err(),
            "only the request's node binds it"
        );
        let bound = InvitedEnrollmentRequest::sign(signed, [9; 32], Some(&[4; 32]), &node).unwrap();
        assert!(bound.proves_token(&[4; 32]).unwrap());
        assert!(
            !bound.proves_token(&[5; 32]).unwrap(),
            "only the invitation's token proves it"
        );
        let request = PeerRequest::Identity(Box::new(IdentityEnrollment::Invited(bound)));
        assert_eq!(
            request.requirements(),
            (PeerTrust::Invitation, PeerAdmission::Enrollment)
        );
        assert!(request.accepts(&PeerReply::Identity(IdentityReply::Enrolled(Vec::new()))));
        assert!(!request.accepts(&PeerReply::Identity(IdentityReply::ConfirmationRequired)));
        let frame = PeerRequestFrame::from_bytes(&request.to_bytes().unwrap()).unwrap();
        let PeerRequest::Identity(enrollment) = frame.request else {
            panic!("the invited enrollment changed kind on the wire");
        };
        let IdentityEnrollment::Invited(carried) = *enrollment else {
            panic!("the invited enrollment changed kind on the wire");
        };
        assert_eq!(carried.invitation, [9; 32]);
        carried.verify_binding().unwrap();
        assert!(carried.proves_token(&[4; 32]).unwrap());
        carried
            .request
            .verify(
                issuer.public_key(),
                identity.public_key(),
                (1_000, 0),
                database,
            )
            .unwrap();
    }
}
