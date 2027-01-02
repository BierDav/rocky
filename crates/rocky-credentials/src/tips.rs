use crate::revocation::{Cut, Head};
use crate::{
    CredentialChain, Endorsement, Error, IdentityProvider, PublicKey, RevocationSet,
    SignedCheckpointRecord, decode_bounded, denied, encode,
};
use rocky_core::{Commitment, PrincipalKind, Scope, TipId};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

mod advances;
mod frontier;
mod packed;
mod schema;
pub use packed::{Packed, Signatory};
use schema::Schemas;

pub const HISTORY_RULES: u32 = 1;
pub const SEAL_FORMAT: u32 = 7;
pub const TIP_OPENING_FORMAT: u32 = 5;
pub const BOOKMARK_MOVE_FORMAT: u32 = 3;
pub const MAX_BOOKMARK_NAME: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ChainLink {
    pub lane: PublicKey,
    pub sequence: u64,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub previous: Option<Commitment>,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub stage: Option<Commitment>,
}
impl ChainLink {
    pub fn first(lane: PublicKey) -> Self {
        Self {
            lane,
            sequence: 0,
            previous: None,
            stage: None,
        }
    }
    pub fn next(&self, id: Commitment) -> Self {
        Self {
            lane: self.lane,
            sequence: self.sequence.saturating_add(1),
            previous: Some(id),
            stage: self.stage,
        }
    }
    pub fn branch(self, seal: &SealStatement) -> Result<Self, Error> {
        Ok(Self {
            stage: Some(Self::stage_of(seal)?),
            ..self
        })
    }
    pub fn stage_of(seal: &SealStatement) -> Result<Commitment, Error> {
        Ok(rocky_core::commitment(
            "rocky.stage-branch.v1",
            &encode(seal)?,
        ))
    }
    pub fn validate(&self) -> Result<(), Error> {
        if (self.sequence == 0) != self.previous.is_none() || self.sequence == u64::MAX {
            return Err(denied("invalid chain link"));
        }
        Ok(())
    }
}
pub trait OpensStage {
    fn opened_stage(&self) -> Result<Option<Commitment>, Error> {
        Ok(None)
    }
}
impl OpensStage for SealStatement {
    fn opened_stage(&self) -> Result<Option<Commitment>, Error> {
        ChainLink::stage_of(self).map(Some)
    }
}
impl OpensStage for TipOpeningStatement {}
impl OpensStage for BookmarkMoveStatement {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Equivocation {
    pub identity: PublicKey,
    pub lane: PublicKey,
    pub sequence: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PastCut {
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub id: Commitment,
    pub identity: PublicKey,
    pub link: ChainLink,
}

impl CredentialChain {
    pub fn trusted_node(
        &self,
        publisher: PublicKey,
        scope: Scope,
        node: PublicKey,
        current: Option<(&RevocationSet, u64)>,
    ) -> Result<PublicKey, Error> {
        let leaf = self.links(publisher, current)?;
        let identity = &self
            .0
            .first()
            .ok_or_else(|| denied("credential depth"))?
            .capability;
        if self.0.len() != 2
            || leaf.kind != PrincipalKind::Node
            || leaf.delegations != 0
            || leaf.subject != node
            || leaf.extended()?.node != Some(crate::PeerId::of(node))
            || identity.kind != PrincipalKind::User
            || identity.extended()?.trusted != Some(scope)
        {
            return Err(denied("not a node of a trusted identity of this domain"));
        }
        Ok(identity.subject)
    }
}

pub fn genesis_tip(schema: Commitment) -> TipId {
    TipId(rocky_core::commitment("rocky.genesis-tip.v1", &schema))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorMark {
    pub author: rocky_core::WriterId,
    pub sequence: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SealAction {
    Continue {
        #[serde(with = "rocky_core::byte_arrays::one")]
        schema: Commitment,
    },
    Close,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealStatement {
    pub format: u32,
    pub scope: Scope,
    pub tip: TipId,
    pub advances: Vec<AuthorMark>,
    pub abandoned: Vec<AuthorMark>,
    pub action: SealAction,
}
impl SealStatement {
    pub fn validate(&self) -> Result<(), Error> {
        if self.format != SEAL_FORMAT {
            return Err(denied("unsupported seal format"));
        }
        for marks in [&self.advances, &self.abandoned] {
            if marks.len() > crate::MAX_CREDENTIAL_BYTES / 32
                || marks
                    .windows(2)
                    .any(|pair| pair[0].author >= pair[1].author)
                || marks.iter().any(|mark| mark.sequence > i64::MAX as u64)
            {
                return Err(denied("invalid seal frontier"));
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TipOpeningStatement {
    pub format: u32,
    pub scope: Scope,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub seal: Commitment,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub schema: Commitment,
}
impl TipOpeningStatement {
    pub fn validate(&self) -> Result<(), Error> {
        if self.format != TIP_OPENING_FORMAT {
            return Err(denied("unsupported tip opening format"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkMoveStatement {
    pub format: u32,
    pub scope: Scope,
    pub name: String,
    pub from: Option<TipId>,
    pub to: Option<TipId>,
}
impl BookmarkMoveStatement {
    pub fn validate(&self) -> Result<(), Error> {
        if self.format != BOOKMARK_MOVE_FORMAT {
            return Err(denied("unsupported bookmark move format"));
        }
        if self.name.is_empty()
            || self.name.len() > MAX_BOOKMARK_NAME
            || self.name.chars().any(char::is_control)
            || self.from == self.to
        {
            return Err(denied("invalid bookmark move"));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SignedBody<T> {
    pub statement: T,
    pub link: Option<ChainLink>,
    pub(crate) endorsement: Endorsement,
    #[serde(skip)]
    pub(crate) cached_id: std::sync::OnceLock<Commitment>,
}

impl<T: Clone + Serialize> Clone for SignedBody<T> {
    fn clone(&self) -> Self {
        #[cfg(any(test, feature = "test-support"))]
        crate::testing::copied_statement(self);
        Self {
            statement: self.statement.clone(),
            link: self.link,
            endorsement: self.endorsement.clone(),
            cached_id: self.cached_id.clone(),
        }
    }
}

macro_rules! signed_statement {
    ($signed:ident, $statement:ident, $format:ident, $label:literal, $id:literal) => {
        #[derive(Clone, Debug, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $signed(std::sync::Arc<$crate::tips::SignedBody<$statement>>);
        impl std::ops::Deref for $signed {
            type Target = $crate::tips::SignedBody<$statement>;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }
        impl std::ops::DerefMut for $signed {
            fn deref_mut(&mut self) -> &mut Self::Target {
                let body = std::sync::Arc::make_mut(&mut self.0);
                body.cached_id.take();
                body
            }
        }
        impl PartialEq for $signed {
            fn eq(&self, other: &Self) -> bool {
                self.statement == other.statement
                    && self.link == other.link
                    && self.endorsement == other.endorsement
            }
        }
        impl Eq for $signed {}
        impl $signed {
            pub fn into_statement(self) -> $statement {
                std::sync::Arc::unwrap_or_clone(self.0).statement
            }
            pub fn sign(
                statement: $statement,
                owner: &dyn IdentityProvider,
            ) -> Result<Self, Error> {
                Self::endorse(statement, owner, &CredentialChain::default())
            }
            pub fn endorse<'s>(
                statement: $statement,
                signer: impl Into<$crate::Signer<'s>>,
                chain: &CredentialChain,
            ) -> Result<Self, Error> {
                Self::endorse_linked(statement, signer, chain, None)
            }
            pub fn endorse_linked<'s>(
                statement: $statement,
                signer: impl Into<$crate::Signer<'s>>,
                chain: &CredentialChain,
                link: Option<$crate::tips::ChainLink>,
            ) -> Result<Self, Error> {
                let signer = signer.into();
                statement.validate()?;
                if let Some(link) = &link {
                    link.validate()?;
                    if signer.signing_node() != Some(link.lane) {
                        return Err(denied("a chained statement's lane is its signing node"));
                    }
                }
                let signed = Self(std::sync::Arc::new($crate::tips::SignedBody {
                    endorsement: Endorsement::sign(signer, chain, $label, &(&statement, &link))?,
                    statement,
                    link,
                    cached_id: std::sync::OnceLock::new(),
                }));
                signed.to_bytes()?;
                Ok(signed)
            }
            pub fn verify_current(
                &self,
                publisher: PublicKey,
                graph: &TipGraph,
                revocations: &RevocationSet,
                time: u64,
            ) -> Result<(), Error> {
                self.check(publisher, graph, Some((revocations, time)))
            }
            fn check(
                &self,
                publisher: PublicKey,
                graph: &TipGraph,
                current: Option<(&RevocationSet, u64)>,
            ) -> Result<(), Error> {
                self.statement.validate()?;
                graph.check_scope(self.statement.scope)?;
                if let Some(link) = &self.link {
                    link.validate()?;
                }
                let signer = self.endorsement.claimed_signer(publisher);
                let (trusted, node) = self.endorsement.verify_tip_statement(
                    publisher,
                    self.statement.scope,
                    $label,
                    &(&self.statement, &self.link),
                    current,
                )?;
                if self.link.is_some_and(|link| Some(link.lane) != node) {
                    return Err(denied("a chained statement's lane is its signing node"));
                }
                let unlinked = self.endorsement.chain.0.is_empty() || !trusted;
                match (unlinked, &self.link) {
                    (true, Some(_)) => {
                        return Err(denied("only a trusted identity's statement is chained"));
                    }
                    (false, None) => {
                        return Err(denied(
                            "a trusted identity's statement names its chain link",
                        ));
                    }
                    (_, Some(link)) => graph.check_predecessor(
                        signer,
                        link,
                        $crate::tips::OpensStage::opened_stage(&self.statement)?,
                    )?,
                    (true, None) => {}
                }
                self.check_graph(graph, trusted)
            }
            pub fn endorsement(&self) -> &Endorsement {
                &self.endorsement
            }
            pub fn pack(
                &self,
                signatories: &mut Vec<$crate::tips::Signatory>,
            ) -> Result<$crate::tips::Packed<$statement>, Error> {
                $crate::tips::Packed::of(
                    self.id()?,
                    self.statement.clone(),
                    self.link,
                    &self.endorsement,
                    signatories,
                )
            }
            pub fn unpack(
                packed: $crate::tips::Packed<$statement>,
                signatories: &[$crate::tips::Signatory],
            ) -> Result<Self, Error> {
                let (id, statement, link, endorsement) = packed.open(signatories)?;
                Ok(Self(std::sync::Arc::new($crate::tips::SignedBody {
                    statement,
                    link,
                    endorsement,
                    cached_id: id.into(),
                })))
            }
            pub fn id(&self) -> Result<Commitment, Error> {
                if let Some(id) = self.cached_id.get() {
                    return Ok(*id);
                }
                #[cfg(test)]
                $crate::tips::tests::count_id();
                let id = rocky_core::commitment($id, &self.to_bytes()?);
                let _ = self.cached_id.set(id);
                Ok(id)
            }
            pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
                let bytes = encode(self)?;
                if bytes.len() > crate::MAX_CREDENTIAL_BYTES {
                    return Err(denied("tip statement quota"));
                }
                Ok(bytes)
            }
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                #[derive(Deserialize)]
                struct Format {
                    format: u32,
                }
                #[derive(Deserialize)]
                struct Envelope {
                    statement: Format,
                }
                if bytes.len() > crate::MAX_CREDENTIAL_BYTES {
                    return Err(denied("tip statement quota"));
                }
                let envelope: Envelope = p2panda_core::cbor::decode_cbor(bytes)
                    .map_err(|_| denied("invalid tip statement"))?;
                if envelope.statement.format != $format {
                    return Err(denied(concat!("unsupported ", $label, " format")));
                }
                let signed: Self = decode_bounded(bytes, crate::MAX_CREDENTIAL_BYTES)?;
                signed.statement.validate()?;
                Ok(signed)
            }
        }
    };
}
pub(crate) use signed_statement;
signed_statement!(
    SignedSeal,
    SealStatement,
    SEAL_FORMAT,
    "rocky.seal.v4",
    "rocky.seal.id.v4"
);
signed_statement!(
    SignedTipOpening,
    TipOpeningStatement,
    TIP_OPENING_FORMAT,
    "rocky.tip-opening.v4",
    "rocky.tip-opening.id.v4"
);
signed_statement!(
    SignedBookmarkMove,
    BookmarkMoveStatement,
    BOOKMARK_MOVE_FORMAT,
    "rocky.bookmark-move.v2",
    "rocky.bookmark-move.id.v2"
);

impl SignedSeal {
    pub fn verify_historic(&self, publisher: PublicKey, graph: &TipGraph) -> Result<(), Error> {
        self.check(publisher, graph, None)
    }
    fn check_graph(&self, graph: &TipGraph, _trusted: bool) -> Result<(), Error> {
        #[cfg(any(test, feature = "test-support"))]
        crate::testing::count_history(|work| work.seal_checks += 1);
        graph.schema_any(self.statement.tip)?;
        graph.check_seal_advances(self)
    }
    pub fn successor(&self) -> Result<Option<TipId>, Error> {
        match self.statement.action {
            SealAction::Continue { .. } => Ok(Some(TipId(self.id()?))),
            SealAction::Close => Ok(None),
        }
    }
}
impl SignedTipOpening {
    pub fn verify_historic(&self, publisher: PublicKey, graph: &TipGraph) -> Result<(), Error> {
        let version = OpeningVersion::new(publisher, graph);
        {
            let places = graph.index.places();
            if let Some((verified, through)) = places.verified_openings
                && verified == version
                && let Some(id) = self.cached_id.get()
                && let Some(&(position, _)) = places.openings.get(&TipId(*id))
                && position < through
                && graph
                    .openings
                    .get(position)
                    .is_some_and(|known| Arc::ptr_eq(&known.0, &self.0))
            {
                return Ok(());
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::testing::count_history(|work| work.historic_openings += 1);
        self.check(publisher, graph, None)?;
        let mut places = graph.index.places();
        let next = places
            .verified_openings
            .filter(|(verified, _)| *verified == version)
            .map_or(0, |(_, next)| next);
        if graph
            .openings
            .get(next)
            .is_some_and(|known| Arc::ptr_eq(&known.0, &self.0))
        {
            places.verified_openings = Some((version, next + 1));
        }
        Ok(())
    }

    fn check_graph(&self, graph: &TipGraph, trusted: bool) -> Result<(), Error> {
        graph.seal_by_id(self.statement.seal)?;
        if !trusted && !graph.migration_opening(self)? {
            return Err(denied("an issuer only opens migration successors"));
        }
        Ok(())
    }
    pub fn tip(&self) -> Result<TipId, Error> {
        Ok(TipId(self.id()?))
    }
}
impl SignedBookmarkMove {
    pub fn verify_historic(&self, publisher: PublicKey, graph: &TipGraph) -> Result<(), Error> {
        self.check(publisher, graph, None)
    }
    fn check_graph(&self, graph: &TipGraph, trusted: bool) -> Result<(), Error> {
        if let Some(from) = self.statement.from {
            graph.schema_any(from)?;
        }
        if let Some(to) = self.statement.to {
            graph.schema_any(to)?;
        }
        if !trusted {
            match (self.statement.from, self.statement.to) {
                (Some(from), Some(to)) if graph.succeeds_any(from, to)? => {}
                _ => {
                    return Err(denied(
                        "an issuer only moves bookmarks forward along schema successors",
                    ));
                }
            }
        }
        Ok(())
    }
}

type Lane = (PublicKey, PublicKey);

struct GraphCuts<'a> {
    effective: Cow<'a, RevocationSet>,
    missing: BTreeMap<Lane, Vec<Walk>>,
}
impl GraphCuts<'_> {
    fn may_precede_a_missing_head(&self, lane: Lane, sequence: u64, id: Commitment) -> bool {
        self.missing
            .get(&lane)
            .is_some_and(|walks| !beyond(walks, sequence, id))
    }
}

struct Walk {
    head: Head,
    held: Vec<(u64, Option<Commitment>)>,
}
impl Walk {
    fn new(links: &BTreeMap<Commitment, (PublicKey, ChainLink)>, head: &Head) -> Self {
        let mut held = Vec::new();
        let mut cursor = Some(head.id);
        let mut lowest = u64::MAX;
        while let Some(id) = cursor.filter(|_| held.len() <= links.len()) {
            let Some((_, link)) = links.get(&id) else {
                break;
            };
            lowest = lowest.min(link.sequence);
            held.push((lowest, link.previous));
            cursor = link.previous;
        }
        Self { head: *head, held }
    }
    fn complete(&self) -> bool {
        self.held
            .first()
            .is_some_and(|(sequence, _)| *sequence == self.head.sequence)
            && self.held.last() == Some(&(0, None))
            && u64::try_from(self.held.len()).ok() == self.head.sequence.checked_add(1)
    }
    fn reaches(&self, sequence: u64, id: Commitment) -> bool {
        let next = sequence.saturating_add(1);
        let stop = self
            .held
            .partition_point(|(lowest, previous)| *lowest > next && previous.is_some());
        match self.held.get(stop) {
            Some((_, previous)) => *previous == Some(id),
            None => true,
        }
    }
}
fn walks(
    links: &BTreeMap<Commitment, (PublicKey, ChainLink)>,
    heads: &BTreeSet<Head>,
) -> Vec<Walk> {
    heads.iter().map(|head| Walk::new(links, head)).collect()
}

fn beyond(walks: &[Walk], sequence: u64, id: Commitment) -> bool {
    for walk in walks {
        if walk.head.id == id {
            return false;
        }
        let below_head = sequence < walk.head.sequence;
        if below_head && walk.reaches(sequence, id) {
            return false;
        }
    }
    true
}

#[derive(Default)]
struct ChainIndex(Mutex<Places>);
#[derive(Clone, Copy, PartialEq, Eq)]
struct OpeningVersion {
    publisher: PublicKey,
    scope: Scope,
    genesis: Commitment,
    statements: IndexedPrefix,
}

impl OpeningVersion {
    fn new(publisher: PublicKey, graph: &TipGraph) -> Self {
        Self {
            publisher,
            scope: graph.scope,
            genesis: graph.genesis_schema,
            statements: IndexedPrefix {
                seals: graph.seals.len(),
                openings: graph.openings.len(),
                moves: graph.moves.len(),
                checkpoints: graph.checkpoints.len(),
            },
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct IndexedPrefix {
    seals: usize,
    openings: usize,
    moves: usize,
    checkpoints: usize,
}
type MovesFrom = BTreeMap<Option<TipId>, Vec<usize>>;

#[derive(Clone, Default)]
struct BookmarkIndex {
    indexed: usize,
    by_name: BTreeMap<String, Arc<MovesFrom>>,
}
impl BookmarkIndex {
    fn index(&mut self, position: usize, movement: &SignedBookmarkMove) {
        if position < self.indexed {
            return;
        }
        let body = &movement.statement;
        let by_from = self.by_name.entry(body.name.clone()).or_default();
        Arc::make_mut(by_from)
            .entry(body.from)
            .or_default()
            .push(position);
        self.indexed = position + 1;
    }
    fn for_name(&mut self, moves: &[SignedBookmarkMove], name: &str) -> Option<Arc<MovesFrom>> {
        for (position, movement) in moves.iter().enumerate().skip(self.indexed) {
            self.index(position, movement);
        }
        self.by_name.get(name).cloned()
    }
}

type SealRank = (Reverse<TipAuthority>, Commitment, usize);
#[derive(Clone, Default)]
struct Places {
    ranked_in: Option<Scope>,
    prefix: IndexedPrefix,
    links: BTreeMap<Commitment, (PublicKey, ChainLink)>,
    seals: BTreeMap<Commitment, usize>,
    sealing: BTreeMap<TipId, BTreeSet<SealRank>>,
    winning: BTreeMap<TipId, Option<SealRank>>,
    continuations: BTreeMap<TipId, usize>,
    openings: BTreeMap<TipId, (usize, TipAuthority)>,
    verified_openings: Option<(OpeningVersion, usize)>,
    checkpoints: BTreeMap<Commitment, Vec<(usize, Commitment)>>,
    bookmarks: BookmarkIndex,
    schemas: Schemas,
    frontiers: frontier::Frontiers,
}
impl Places {
    fn reset_active(&mut self) {
        self.winning.clear();
        self.schemas.clear_active();
    }
    fn chain(&mut self, id: Commitment, link: Option<ChainLink>, endorsement: &Endorsement) {
        if let (Some(link), Some(signer)) =
            (link, Endorsement::claimed_signer_of(&endorsement.chain))
        {
            self.links.insert(id, (signer, link));
        }
    }
}
impl Clone for ChainIndex {
    fn clone(&self) -> Self {
        #[cfg(any(test, feature = "test-support"))]
        crate::testing::count_history(|work| work.graph_copies += 1);
        Self(Mutex::new(self.places().clone()))
    }
}
impl PartialEq for ChainIndex {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for ChainIndex {}
impl std::fmt::Debug for ChainIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChainIndex")
    }
}
impl ChainIndex {
    fn places(&self) -> MutexGuard<'_, Places> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn reset(&mut self) {
        *self.0.get_mut().unwrap_or_else(PoisonError::into_inner) = Places::default();
    }
}
trait Indexed {
    fn index(
        &self,
        id: Commitment,
        position: usize,
        scope: Scope,
        places: &mut Places,
    ) -> Result<(), Error>;
}
impl Indexed for SignedSeal {
    fn index(
        &self,
        id: Commitment,
        position: usize,
        scope: Scope,
        places: &mut Places,
    ) -> Result<(), Error> {
        places.seals.entry(id).or_insert(position);
        if self.statement.scope == scope {
            let tip = self.statement.tip;
            let rank = (
                Reverse(TipAuthority::of(self.endorsement(), scope)),
                id,
                position,
            );
            places.sealing.entry(tip).or_default().insert(rank);
            if places
                .winning
                .get(&tip)
                .is_some_and(|known| known.is_none_or(|winner| rank < winner))
            {
                places.winning.remove(&tip);
                places.schemas.clear_active();
            }
        }
        if let SealAction::Continue { .. } = self.statement.action {
            let tip = TipId(id);
            if let std::collections::btree_map::Entry::Vacant(slot) =
                places.continuations.entry(tip)
            {
                slot.insert(position);
                if places.openings.contains_key(&tip) {
                    places.schemas.clear();
                    places.frontiers = frontier::Frontiers::default();
                }
            }
        }
        places.chain(id, self.link, self.endorsement());
        Ok(())
    }
}
impl Indexed for SignedTipOpening {
    fn index(
        &self,
        id: Commitment,
        position: usize,
        scope: Scope,
        places: &mut Places,
    ) -> Result<(), Error> {
        places
            .openings
            .entry(TipId(id))
            .or_insert_with(|| (position, TipAuthority::of(self.endorsement(), scope)));
        places.chain(id, self.link, self.endorsement());
        Ok(())
    }
}
impl Indexed for SignedBookmarkMove {
    fn index(
        &self,
        id: Commitment,
        position: usize,
        _: Scope,
        places: &mut Places,
    ) -> Result<(), Error> {
        places.bookmarks.index(position, self);
        places.chain(id, self.link, self.endorsement());
        Ok(())
    }
}
impl Indexed for SignedCheckpointRecord {
    fn index(
        &self,
        id: Commitment,
        position: usize,
        _: Scope,
        places: &mut Places,
    ) -> Result<(), Error> {
        let seal = self.statement.seal;
        places
            .checkpoints
            .entry(seal)
            .or_default()
            .push((position, id));
        places.chain(id, self.link, self.endorsement());
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipAuthority {
    Issuer,
    Trusted,
    Owner,
}
impl TipAuthority {
    pub fn of(endorsement: &Endorsement, scope: Scope) -> Self {
        match endorsement.chain.0.as_slice() {
            [] => Self::Owner,
            [link]
                if link
                    .capability
                    .extended()
                    .is_ok_and(|extended| extended.trusted == Some(scope)) =>
            {
                Self::Trusted
            }
            _ => Self::Issuer,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TipGraph {
    pub scope: Scope,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub genesis_schema: Commitment,
    seals: Vec<SignedSeal>,
    openings: Vec<SignedTipOpening>,
    moves: Vec<SignedBookmarkMove>,
    checkpoints: Vec<SignedCheckpointRecord>,
    #[serde(skip)]
    revoked: BTreeSet<Commitment>,
    #[serde(skip)]
    pub past_cut: BTreeSet<PastCut>,
    #[serde(skip)]
    pub equivocations: BTreeSet<Equivocation>,
    #[serde(skip)]
    index: ChainIndex,
}
struct Chained<'a> {
    id: Commitment,
    identity: PublicKey,
    link: ChainLink,
    credentials: &'a CredentialChain,
}
type BookmarkWalk<'a> = (
    Option<TipId>,
    Vec<&'a SignedBookmarkMove>,
    Vec<(TipId, TipId)>,
);
impl TipGraph {
    pub fn new(scope: Scope, genesis_schema: Commitment) -> Self {
        Self {
            scope,
            genesis_schema,
            seals: Vec::new(),
            openings: Vec::new(),
            moves: Vec::new(),
            checkpoints: Vec::new(),
            revoked: BTreeSet::new(),
            past_cut: BTreeSet::new(),
            equivocations: BTreeSet::new(),
            index: ChainIndex::default(),
        }
    }
    pub fn seals(&self) -> &[SignedSeal] {
        &self.seals
    }
    pub fn openings(&self) -> &[SignedTipOpening] {
        &self.openings
    }
    pub fn moves(&self) -> &[SignedBookmarkMove] {
        &self.moves
    }
    pub fn checkpoints(&self) -> &[SignedCheckpointRecord] {
        &self.checkpoints
    }
    pub fn revoked(&self) -> &BTreeSet<Commitment> {
        &self.revoked
    }
    pub fn revoked_mut(&mut self) -> &mut BTreeSet<Commitment> {
        self.index.places().reset_active();
        &mut self.revoked
    }
    pub fn push_seal(&mut self, seal: SignedSeal) {
        self.seals.push(seal);
    }
    pub fn push_opening(&mut self, opening: SignedTipOpening) {
        self.openings.push(opening);
    }
    pub fn push_move(&mut self, movement: SignedBookmarkMove) {
        self.moves.push(movement);
    }
    pub fn push_checkpoint(&mut self, checkpoint: SignedCheckpointRecord) {
        self.checkpoints.push(checkpoint);
    }
    pub fn truncate_unindexed_after(&mut self, prefix: &Self) -> bool {
        let index = self.index.places();
        if index.prefix.seals > prefix.seals.len()
            || index.prefix.openings > prefix.openings.len()
            || index.prefix.moves > prefix.moves.len()
            || index.bookmarks.indexed > prefix.moves.len()
            || index.prefix.checkpoints > prefix.checkpoints.len()
        {
            return false;
        }
        self.seals.truncate(prefix.seals.len());
        self.openings.truncate(prefix.openings.len());
        self.moves.truncate(prefix.moves.len());
        self.checkpoints.truncate(prefix.checkpoints.len());
        true
    }
    pub fn seals_mut(&mut self) -> &mut Vec<SignedSeal> {
        self.index.reset();
        &mut self.seals
    }
    pub fn openings_mut(&mut self) -> &mut Vec<SignedTipOpening> {
        self.index.reset();
        &mut self.openings
    }
    pub fn moves_mut(&mut self) -> &mut Vec<SignedBookmarkMove> {
        self.index.reset();
        &mut self.moves
    }
    pub fn checkpoints_mut(&mut self) -> &mut Vec<SignedCheckpointRecord> {
        self.index.reset();
        &mut self.checkpoints
    }
    pub(crate) fn check_predecessor(
        &self,
        signer: PublicKey,
        link: &ChainLink,
        opens: Option<Commitment>,
    ) -> Result<(), Error> {
        let enters = |held: Option<Commitment>| {
            link.stage
                .is_none_or(|stage| held == Some(stage) || opens == Some(stage))
        };
        let Some(previous) = link.previous else {
            return match enters(None) {
                true => Ok(()),
                false => Err(denied("a stage branch opens with its own schema seal")),
            };
        };
        let index = self.indexed()?;
        let Some((identity, held)) = index.links.get(&previous) else {
            return Err(denied(
                "a tip statement's predecessor is missing or does not match",
            ));
        };
        if *identity != signer
            || held.lane != link.lane
            || held.sequence.saturating_add(1) != link.sequence
        {
            return Err(denied(
                "a tip statement's predecessor is missing or does not match",
            ));
        }
        if !enters(held.stage) {
            return Err(denied("a stage branch opens with its own schema seal"));
        }
        Ok(())
    }
    fn indexed(&self) -> Result<MutexGuard<'_, Places>, Error> {
        let mut index = self.index.places();
        if index.ranked_in != Some(self.scope) {
            *index = Places {
                ranked_in: Some(self.scope),
                ..Places::default()
            };
        }
        macro_rules! lists {
            ($($list:ident),*) => {
                $(
                    let from = index.prefix.$list;
                    for (position, signed) in self.$list.iter().enumerate().skip(from) {
                        #[cfg(test)]
                        tests::count_index_step();
                        let id = signed.id()?;
                        signed.index(id, position, self.scope, &mut index)?;
                        index.prefix.$list = position + 1;
                    }
                )*
            };
        }
        lists!(seals, openings, moves, checkpoints);
        index.frontiers.for_genesis(self.genesis_schema);
        Ok(index)
    }
    #[expect(
        clippy::type_complexity,
        reason = "lazy statement IDs borrow heterogeneous signed records"
    )]
    fn signed(
        &self,
    ) -> impl Iterator<
        Item = (
            Box<dyn Fn() -> Result<Commitment, Error> + '_>,
            &Endorsement,
            Option<ChainLink>,
        ),
    > + '_ {
        macro_rules! of {
            ($list:expr) => {
                $list.iter().map(|signed| {
                    (
                        Box::new(move || signed.id()) as Box<dyn Fn() -> Result<Commitment, Error>>,
                        signed.endorsement(),
                        signed.link,
                    )
                })
            };
        }
        of!(self.seals)
            .chain(of!(self.openings))
            .chain(of!(self.moves))
            .chain(of!(self.checkpoints))
    }
    fn chained(&self) -> Result<Vec<Chained<'_>>, Error> {
        let mut statements = Vec::new();
        for (id, endorsement, link) in self.signed() {
            let credentials = &endorsement.chain;
            if let (Some(link), Some(identity)) =
                (link, Endorsement::claimed_signer_of(credentials))
            {
                statements.push(Chained {
                    id: id()?,
                    identity,
                    link,
                    credentials,
                });
            }
        }
        Ok(statements)
    }
    fn graph_cuts<'a>(&self, revocations: &'a RevocationSet) -> Result<GraphCuts<'a>, Error> {
        let mut effective = Cow::Borrowed(revocations);
        let mut missing = BTreeMap::<Lane, Vec<Walk>>::new();
        if revocations.cut_lanes().next().is_none() {
            return Ok(GraphCuts { effective, missing });
        }
        let index = self.indexed()?;
        loop {
            let mut waiting = BTreeSet::new();
            for signed in effective.statements() {
                if signed
                    .database()
                    .is_some_and(|context| context.scope != self.scope)
                {
                    continue;
                }
                for cut in &signed.statement.cut {
                    let lane = (cut.identity, cut.lane);
                    let Some(heads) = effective.cut(&cut.identity, &cut.lane) else {
                        continue;
                    };
                    for head in cut
                        .statements
                        .iter()
                        .filter(|head| heads.statements.contains(*head))
                    {
                        let walk = Walk::new(&index.links, head);
                        let on_lane = index
                            .links
                            .get(&head.id)
                            .is_some_and(|(identity, link)| (*identity, link.lane) == lane);
                        if !on_lane || !walk.complete() {
                            missing.entry(lane).or_default().push(walk);
                            waiting.insert(signed.id()?);
                        }
                    }
                }
            }
            if waiting.is_empty() {
                break;
            }
            effective = Cow::Owned(effective.without(&waiting));
        }
        Ok(GraphCuts { effective, missing })
    }
    pub fn misses_a_statement_named_by(&self, revocations: &RevocationSet) -> Result<bool, Error> {
        Ok(!self.graph_cuts(revocations)?.missing.is_empty())
    }
    pub fn effective_revocations<'a>(
        &self,
        revocations: &'a RevocationSet,
    ) -> Result<Cow<'a, RevocationSet>, Error> {
        Ok(self.graph_cuts(revocations)?.effective)
    }
    pub fn exclude_revoked(&mut self, revocations: &RevocationSet) -> Result<bool, Error> {
        let revocations = self.effective_revocations(revocations)?;
        let mut revoked = BTreeSet::new();
        let mut past_cut = BTreeSet::new();
        let mut equivocations = BTreeSet::new();
        let statements = self.chained()?;
        let mut cuts = BTreeMap::new();
        if revocations.cut_lanes().next().is_some() {
            let index = self.indexed()?;
            for (lane, heads) in revocations.cut_lanes() {
                cuts.insert(*lane, walks(&index.links, &heads.statements));
            }
        }
        let mut places = BTreeMap::new();
        for item in &statements {
            let place = (
                item.identity,
                item.link.lane,
                item.link.stage,
                item.link.sequence,
            );
            if let Some(other) = places.insert(place, item.id)
                && other != item.id
            {
                equivocations.insert(Equivocation {
                    identity: item.identity,
                    lane: item.link.lane,
                    sequence: item.link.sequence,
                });
            }
            let cut = cuts.get(&(item.identity, item.link.lane));
            let out = match cut {
                Some(walks) => beyond(walks, item.link.sequence, item.id),
                None => {
                    revocations.ends_chain(item.credentials)?
                        || revocations.ends_node_of(item.identity, item.link.lane, true)
                }
            };
            if out {
                revoked.insert(item.id);
                if cut.is_some() {
                    past_cut.insert(PastCut {
                        id: item.id,
                        identity: item.identity,
                        link: item.link,
                    });
                }
            }
        }
        for (id, endorsement, link) in self.signed() {
            if link.is_none() && endorsement.ended_for_tips(&revocations)? {
                revoked.insert(id()?);
            }
        }
        let changed = revoked != self.revoked;
        if changed {
            *self.revoked_mut() = revoked;
        }
        self.past_cut = past_cut;
        self.equivocations = equivocations;
        Ok(changed)
    }
    pub fn kept_by_cut(&self, cut: &crate::Cut, id: Commitment) -> Result<bool, Error> {
        let index = self.indexed()?;
        for head in &cut.statements {
            let mut cursor = head.id;
            for _ in 0..index.links.len() {
                let Some((identity, link)) = index.links.get(&cursor) else {
                    break;
                };
                if *identity != cut.identity || link.lane != cut.lane {
                    break;
                }
                if cursor == id {
                    return Ok(true);
                }
                let Some(previous) = link.previous else {
                    break;
                };
                cursor = previous;
            }
        }
        Ok(false)
    }
    pub fn may_precede_a_missing_head(
        &self,
        revocations: &RevocationSet,
        identity: PublicKey,
        link: &ChainLink,
        id: Commitment,
    ) -> Result<bool, Error> {
        Ok(self.graph_cuts(revocations)?.may_precede_a_missing_head(
            (identity, link.lane),
            link.sequence,
            id,
        ))
    }
    pub fn seals_of(&self, tip: TipId) -> Result<Vec<Commitment>, Error> {
        Ok(self
            .indexed()?
            .sealing
            .get(&tip)
            .into_iter()
            .flatten()
            .map(|(_, id, _)| *id)
            .collect())
    }
    pub fn heads(&self, identity: &PublicKey, lane: &PublicKey) -> Result<Cut, Error> {
        let statements = self.chained()?;
        let ours: Vec<&Chained<'_>> = statements
            .iter()
            .filter(|item| item.identity == *identity && item.link.lane == *lane)
            .collect();
        let followed: BTreeSet<Commitment> =
            ours.iter().filter_map(|item| item.link.previous).collect();
        let leaves: Vec<Head> = ours
            .iter()
            .filter(|item| !followed.contains(&item.id))
            .map(|item| Head {
                sequence: item.link.sequence,
                id: item.id,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok(Cut {
            identity: *identity,
            lane: *lane,
            statements: leaves,
        })
    }
    #[expect(
        clippy::type_complexity,
        reason = "returns retained cuts and omitted lane heads together"
    )]
    pub fn proposed_cut(
        &self,
        identity: &PublicKey,
        lanes: &BTreeSet<PublicKey>,
    ) -> Result<(Vec<Cut>, Vec<(PublicKey, Head)>), Error> {
        let mut cut = Vec::new();
        for lane in lanes {
            let heads = self.heads(identity, lane)?;
            if !heads.statements.is_empty() {
                cut.push(heads);
            }
        }
        if cut.len() > crate::MAX_CUT_LANES {
            return Err(denied(
                "the revoked identity signed through more nodes than a cut names",
            ));
        }
        let mut staged = Vec::new();
        let index = self.indexed()?;
        for (chain, heads) in cut.iter().enumerate() {
            for head in &heads.statements {
                if index
                    .links
                    .get(&head.id)
                    .is_some_and(|(_, link)| link.stage.is_some())
                {
                    staged.push((*head, chain));
                }
            }
        }
        drop(index);
        let excess = cut
            .iter()
            .map(|heads| heads.statements.len())
            .sum::<usize>()
            .saturating_sub(crate::MAX_CUT_HEADS);
        if excess > staged.len() {
            return Err(denied(
                "a revoked node forked its live chain more often than a cut names",
            ));
        }
        staged.sort();
        let mut dropped = Vec::new();
        for (head, chain) in staged.into_iter().take(excess) {
            if let Some(heads) = cut.get_mut(chain) {
                heads.statements.retain(|kept| *kept != head);
                dropped.push((heads.lane, head));
            }
        }
        Ok((cut, dropped))
    }
    pub fn next_link(&self, signer: &PublicKey, lane: &PublicKey) -> Result<ChainLink, Error> {
        self.next_link_excluding(signer, lane, &BTreeSet::new())
    }
    pub fn next_link_excluding(
        &self,
        signer: &PublicKey,
        lane: &PublicKey,
        staged: &BTreeSet<Commitment>,
    ) -> Result<ChainLink, Error> {
        Ok(self
            .indexed()?
            .links
            .iter()
            .filter(|(id, (identity, link))| {
                identity == signer && link.lane == *lane && !staged.contains(*id)
            })
            .min_by_key(|(id, (_, link))| (Reverse(link.sequence), **id))
            .map_or(ChainLink::first(*lane), |(id, (_, link))| ChainLink {
                stage: None,
                ..link.next(*id)
            }))
    }
    pub fn trusted_grants(&self) -> Result<BTreeMap<PublicKey, u64>, Error> {
        let mut grants = BTreeMap::new();
        for item in &self.chained()? {
            let Some(grant) = item.credentials.0.first().map(|link| &link.capability) else {
                continue;
            };
            if grant.subject == item.identity && grant.extended()?.trusted == Some(self.scope) {
                let since = grants.entry(item.identity).or_insert(grant.not_before);
                *since = (*since).max(grant.not_before);
            }
        }
        Ok(grants)
    }
    pub fn chain_identities(&self) -> Result<BTreeSet<PublicKey>, Error> {
        Ok(self.chained()?.iter().map(|item| item.identity).collect())
    }
    pub fn lanes_of(&self, identity: &PublicKey) -> Result<BTreeSet<PublicKey>, Error> {
        Ok(self
            .chained()?
            .iter()
            .filter(|item| item.identity == *identity)
            .map(|item| item.link.lane)
            .collect())
    }
    fn precedence(
        &self,
        endorsement: &Endorsement,
        id: Commitment,
    ) -> (Reverse<TipAuthority>, Commitment) {
        (Reverse(TipAuthority::of(endorsement, self.scope)), id)
    }
    pub fn checkpoints_at(&self, seal: Commitment) -> Result<Vec<&SignedCheckpointRecord>, Error> {
        let index = self.indexed()?;
        let mut listed = Vec::new();
        for (position, id) in index.checkpoints.get(&seal).into_iter().flatten() {
            #[cfg(test)]
            tests::count_visited_checkpoint();
            if !self.revoked.contains(id) {
                let record = self.checkpoints.get(*position);
                listed.push(record.ok_or_else(|| denied("checkpoint index is outdated"))?);
            }
        }
        Ok(listed)
    }
    pub fn genesis(&self) -> TipId {
        genesis_tip(self.genesis_schema)
    }
    pub(crate) fn check_scope(&self, scope: Scope) -> Result<(), Error> {
        if scope != self.scope {
            return Err(denied("tip statement names another domain"));
        }
        Ok(())
    }
    pub fn seal(&self, tip: TipId) -> Result<Option<&SignedSeal>, Error> {
        let mut index = self.indexed()?;
        Ok(self.indexed_winner(&mut index, tip))
    }
    fn indexed_winner(&self, index: &mut Places, tip: TipId) -> Option<&SignedSeal> {
        let ranked = index.sealing.get(&tip)?;
        let winner = index.winning.entry(tip).or_insert_with(|| {
            ranked
                .iter()
                .find(|(_, id, _)| !self.revoked.contains(id))
                .copied()
        });
        winner.and_then(|(_, _, position)| self.seals.get(position))
    }
    pub fn authority(&self, endorsement: &Endorsement) -> TipAuthority {
        TipAuthority::of(endorsement, self.scope)
    }
    pub fn seal_by_id(&self, id: Commitment) -> Result<&SignedSeal, Error> {
        let index = self.indexed()?;
        self.indexed_seal(&index, id)
            .ok_or_else(|| denied("unknown seal"))
    }
    pub fn holds_seal(&self, id: Commitment) -> Result<bool, Error> {
        let index = self.indexed()?;
        Ok(self.indexed_seal(&index, id).is_some())
    }
    fn indexed_seal(&self, index: &Places, id: Commitment) -> Option<&SignedSeal> {
        index
            .seals
            .get(&id)
            .and_then(|position| self.seals.get(*position))
            .filter(|seal| seal.statement.scope == self.scope)
    }
    pub fn continuing(&self, successor: TipId) -> Result<Option<&SignedSeal>, Error> {
        let position = self.indexed()?.continuations.get(&successor).copied();
        Ok(position.and_then(|position| self.seals.get(position)))
    }
    pub fn opening(&self, tip: TipId) -> Result<Option<&SignedTipOpening>, Error> {
        let place = self.indexed()?.openings.get(&tip).copied();
        Ok(place.and_then(|(position, _)| self.openings.get(position)))
    }
    fn continued(&self, successor: TipId) -> Result<Option<&SignedSeal>, Error> {
        let index = self.indexed()?;
        Ok(self.indexed_continuation(&index, successor))
    }
    fn indexed_continuation(&self, index: &Places, tip: TipId) -> Option<&SignedSeal> {
        index
            .continuations
            .get(&tip)
            .and_then(|position| self.seals.get(*position))
            .filter(|seal| seal.statement.scope == self.scope)
    }
    fn opened(&self, tip: TipId) -> Result<Option<&SignedTipOpening>, Error> {
        let index = self.indexed()?;
        Ok(self
            .indexed_opening(&index, tip)
            .map(|(opening, _)| opening))
    }
    fn indexed_opening(
        &self,
        index: &Places,
        tip: TipId,
    ) -> Option<(&SignedTipOpening, TipAuthority)> {
        let &(position, authority) = index.openings.get(&tip)?;
        self.openings
            .get(position)
            .filter(|opening| opening.statement.scope == self.scope)
            .map(|opening| (opening, authority))
    }
    pub fn late_anchor_before_removals(&self, tip: TipId) -> Result<TipId, Error> {
        if self.schema(tip).is_ok() {
            return Ok(tip);
        }
        let Ok(schema) = self.schema_any(tip) else {
            return Ok(tip);
        };
        let mut cursor = tip;
        let mut visited = BTreeSet::new();
        while visited.insert(cursor) {
            let Some(seal) = self.continued(cursor)? else {
                return Ok(tip);
            };
            cursor = seal.statement.tip;
            if let Ok(active) = self.schema(cursor) {
                return Ok(if active == schema { cursor } else { tip });
            }
        }
        Err(denied("cyclic tip graph"))
    }
    pub fn rejoins_after_a_lost_continue_race(
        &self,
        lost: TipId,
        target: TipId,
    ) -> Result<bool, Error> {
        let Some(losing) = self.continued(lost)? else {
            return Ok(false);
        };
        let parent = losing.statement.tip;
        if self.late_anchor(lost)? != parent {
            return Ok(false);
        }
        let (Ok(schema), Some(winning)) = (self.schema(parent), self.seal(parent)?) else {
            return Ok(false);
        };
        let (losing_id, winning_id) = (losing.id()?, winning.id()?);
        let plain = |action: &SealAction| *action == SealAction::Continue { schema };
        if losing_id == winning_id
            || !plain(&losing.statement.action)
            || !plain(&winning.statement.action)
            || self.seal(lost)?.is_some()
            || self.schema(target).is_err()
        {
            return Ok(false);
        }
        let won = TipId(winning_id);
        Ok(won == target || self.succeeds_inner(won, target)?)
    }
    pub fn continues(&self, from: TipId, to: TipId) -> Result<bool, Error> {
        self.schema(from)?;
        self.schema(to)?;
        let mut cursor = from;
        let mut visited = std::collections::BTreeSet::new();
        while visited.insert(cursor) {
            let Some(seal) = self.seal(cursor)? else {
                return Ok(false);
            };
            let Some(next) = seal.successor()? else {
                return Ok(false);
            };
            if next == to {
                return Ok(true);
            }
            cursor = next;
        }
        Err(denied("cyclic tip graph"))
    }
    pub fn continues_any(&self, from: TipId, to: TipId) -> Result<bool, Error> {
        self.schema_any(from)?;
        self.schema_any(to)?;
        let mut cursor = to;
        let mut visited = std::collections::BTreeSet::new();
        while visited.insert(cursor) {
            let parent = self.continued(cursor)?.map(|seal| seal.statement.tip);
            let Some(tip) = parent else { return Ok(false) };
            if tip == from {
                return Ok(true);
            }
            cursor = tip;
        }
        Err(denied("cyclic tip graph"))
    }
    pub(crate) fn migration_opening(&self, opening: &SignedTipOpening) -> Result<bool, Error> {
        self.check_scope(opening.statement.scope)?;
        let seal = self.seal_by_id(opening.statement.seal)?;
        Ok(seal.statement.action == SealAction::Close
            && opening.statement.schema != self.schema_any(seal.statement.tip)?)
    }
    pub fn succeeds(&self, from: TipId, to: TipId) -> Result<bool, Error> {
        self.schema(from)?;
        self.schema(to)?;
        self.succeeds_inner(from, to)
    }
    pub fn succeeds_any(&self, from: TipId, to: TipId) -> Result<bool, Error> {
        self.schema_any(from)?;
        self.schema_any(to)?;
        self.succeeds_inner(from, to)
    }
    fn succeeds_inner(&self, from: TipId, to: TipId) -> Result<bool, Error> {
        let mut cursor = to;
        let mut visited = BTreeSet::new();
        while visited.insert(cursor) {
            let mut parent = self.continued(cursor)?.map(|seal| seal.statement.tip);
            if parent.is_none()
                && let Some(opening) = self.opened(cursor)?
            {
                if !self.migration_opening(opening)? {
                    return Ok(false);
                }
                parent = Some(self.seal_by_id(opening.statement.seal)?.statement.tip);
            }
            let Some(tip) = parent else { return Ok(false) };
            if tip == from {
                return Ok(true);
            }
            cursor = tip;
        }
        Err(denied("cyclic tip graph"))
    }
    pub fn canonical_tip(&self, tip: TipId) -> Result<TipId, Error> {
        let actively_valid = self.schema(tip).is_ok();
        if actively_valid {
            return Ok(tip);
        }
        self.schema_any(tip)?;
        let mut path = Vec::new();
        let mut cursor = tip;
        let mut visited = std::collections::BTreeSet::new();
        while self.schema(cursor).is_err() {
            if !visited.insert(cursor) {
                return Err(denied("cyclic tip graph"));
            }
            let parent = self.continued(cursor)?.map(|seal| seal.statement.tip);
            cursor = parent.ok_or_else(|| denied("tip opens on a losing seal"))?;
            path.push(());
        }
        for () in path {
            if let Some(seal) = self.seal(cursor)?
                && let Some(next) = seal.successor()?
            {
                cursor = next;
            }
        }
        Ok(cursor)
    }
    pub fn line_root(&self, tip: TipId) -> Result<TipId, Error> {
        self.schema(tip)?;
        let mut cursor = tip;
        let mut visited = std::collections::BTreeSet::new();
        while visited.insert(cursor) {
            let parent = self.continued(cursor)?.map(|seal| seal.statement.tip);
            match parent {
                Some(tip) => cursor = tip,
                None => return Ok(cursor),
            }
        }
        Err(denied("cyclic tip graph"))
    }
    pub fn author_line_roots(&self, tip: TipId) -> Result<Vec<TipId>, Error> {
        self.schema(tip)?;
        let mut roots = Vec::new();
        let mut cursor = self.line_root(tip)?;
        let mut visited = std::collections::BTreeSet::new();
        while visited.insert(cursor) {
            roots.push(cursor);
            let mut parent = None;
            if let Some(opening) = self.opened(cursor)?
                && self.migration_opening(opening)?
            {
                parent =
                    Some(self.line_root(self.seal_by_id(opening.statement.seal)?.statement.tip)?);
            }
            match parent {
                Some(next) => cursor = next,
                None => return Ok(roots),
            }
        }
        Err(denied("cyclic tip graph"))
    }
    pub fn bookmark(&self, name: &str) -> Result<Option<TipId>, Error> {
        Ok(self.bookmark_walk(name)?.0)
    }
    pub fn losing_moves(&self, name: &str) -> Result<Vec<&SignedBookmarkMove>, Error> {
        Ok(self.bookmark_walk(name)?.1)
    }
    pub fn bookmark_path(&self, name: &str) -> Result<Vec<(TipId, TipId)>, Error> {
        Ok(self.bookmark_walk(name)?.2)
    }
    fn bookmark_walk(&self, name: &str) -> Result<BookmarkWalk<'_>, Error> {
        #[cfg(feature = "test-support")]
        crate::testing::BOOKMARK_WALKS.with(|count| count.set(count.get() + 1));
        let Some(moves) = self.index.places().bookmarks.for_name(&self.moves, name) else {
            return Ok((None, Vec::new(), Vec::new()));
        };
        let mut cursor = None;
        let mut losers = Vec::new();
        let mut path = Vec::new();
        let mut visited = std::collections::HashSet::new();
        while visited.insert(cursor) {
            let mut candidates = Vec::new();
            for &position in moves.get(&cursor).into_iter().flatten() {
                #[cfg(any(test, feature = "test-support"))]
                crate::testing::count_history(|work| work.moves += 1);
                #[cfg(feature = "test-support")]
                crate::testing::BOOKMARK_MOVES.with(|count| count.set(count.get() + 1));
                let movement = self
                    .moves
                    .get(position)
                    .ok_or_else(|| denied("unknown bookmark move"))?;
                if movement.statement.scope != self.scope {
                    continue;
                }
                let id = movement.id()?;
                if self.revoked.contains(&id) {
                    continue;
                }
                candidates.push((self.precedence(movement.endorsement(), id), movement));
            }
            candidates.sort_by_key(|candidate| candidate.0);
            let mut winner = None;
            for (_, movement) in candidates {
                let target = movement
                    .statement
                    .to
                    .map(|tip| self.canonical_tip(tip))
                    .transpose();
                if let Ok(target) = target
                    && (target.is_none() || target != cursor)
                    && winner.is_none()
                {
                    winner = Some(target);
                } else {
                    losers.push(movement);
                }
            }
            match winner {
                Some(target) => {
                    if let (Some(from), Some(to)) = (cursor, target) {
                        path.push((from, to));
                    }
                    cursor = target;
                }
                None => return Ok((cursor, losers, path)),
            }
        }
        Ok((cursor, losers, path))
    }
}

#[cfg(test)]
pub(crate) mod tests;
