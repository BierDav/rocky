mod abandoned;
mod audit;
mod audit_mark;
#[cfg(test)]
mod backend_vectors;
pub(super) use audit_mark::{AuditMark, Audited, SCHEMA as AUDIT_MARK_SCHEMA, Tail};
mod create;
mod failures;
pub use failures::IMPORT_ATTEMPTS;
pub(crate) use failures::SCHEMA as FAILURE_SCHEMA;
mod no_frames;
mod origin_legend;
mod proof_headers;
mod prune;
pub(super) mod pulled;
pub(crate) use pulled::SCHEMA as PULLED_SCHEMA;
mod served;
mod transfer;
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DownloadStart {
    Restart,
    Resume,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReplayMode {
    Mint,
    Check,
    Rows,
}

pub(super) struct ReplayRequest {
    pub scope: ResourceScope,
    pub id: i64,
    pub overlay: Overlay,
    pub target: TipId,
    pub after: i64,
    pub through: i64,
    pub limit: usize,
    pub mode: ReplayMode,
}
pub use audit::{AuditReport, ReplicaDiverged};
use p2panda_core::Signature;
pub(super) use prune::{OwnEntries, Pruning, Window};
pub use prune::{PruneBlock, PruneReport};
use rocky_credentials::DAY;
use std::borrow::Cow;
pub(super) use transfer::ExportLeases;
pub use transfer::{CheckpointPage, PrunedPage, RebootstrapReport};
#[cfg(test)]
pub(crate) use transfer::{forge_page, forge_page_clocks, forge_page_legend};

pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS secure_compaction_live_creations(scope INTEGER NOT NULL,hash BLOB NOT NULL,PRIMARY KEY(scope,hash)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_checkpoint_stubs(scope INTEGER NOT NULL,hash BLOB NOT NULL,clock INTEGER NOT NULL,PRIMARY KEY(scope,hash)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_identity_marks(scope BLOB NOT NULL,author BLOB NOT NULL,signer BLOB NOT NULL,sequence INTEGER NOT NULL,PRIMARY KEY(scope,author)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_scope_state(id INTEGER PRIMARY KEY,scope BLOB NOT NULL UNIQUE,rows INTEGER NOT NULL,tombstones INTEGER NOT NULL,digest BLOB NOT NULL,applied INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS secure_retained(id INTEGER PRIMARY KEY CHECK(id=1),records INTEGER NOT NULL,bytes INTEGER NOT NULL,handles INTEGER NOT NULL,handle_digest BLOB NOT NULL)",
    "CREATE TABLE IF NOT EXISTS secure_applied(position INTEGER PRIMARY KEY AUTOINCREMENT,scope INTEGER NOT NULL,hash BLOB NOT NULL UNIQUE)",
    "CREATE INDEX IF NOT EXISTS secure_applied_scope ON secure_applied(scope,position)",
    "CREATE TABLE IF NOT EXISTS secure_finalization_rows(scope INTEGER NOT NULL,row BLOB NOT NULL,PRIMARY KEY(scope,row)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_birth_positions(scope INTEGER NOT NULL,position INTEGER NOT NULL,author BLOB NOT NULL,signer BLOB NOT NULL,sequence INTEGER NOT NULL,PRIMARY KEY(scope,position,author)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS secure_birth_position_operation ON secure_birth_positions(position)",
    "CREATE TABLE IF NOT EXISTS secure_row_positions(scope INTEGER NOT NULL,row BLOB NOT NULL,position INTEGER NOT NULL,PRIMARY KEY(scope,row,position)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS secure_row_position_operations ON secure_row_positions(position,scope,row)",
    "CREATE TRIGGER IF NOT EXISTS secure_row_positions_delete AFTER DELETE ON secure_applied BEGIN DELETE FROM secure_row_positions WHERE position=OLD.position; DELETE FROM secure_birth_positions WHERE position=OLD.position; END",
    "CREATE TABLE IF NOT EXISTS secure_logs(scope INTEGER NOT NULL,author BLOB NOT NULL,sequence INTEGER NOT NULL,hash BLOB NOT NULL,clock INTEGER NOT NULL,pruned_prefix INTEGER NOT NULL,PRIMARY KEY(scope,author)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_stubs(hash BLOB PRIMARY KEY,scope INTEGER NOT NULL,clock INTEGER NOT NULL,creation INTEGER NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_checkpoints(scope INTEGER NOT NULL,sequence INTEGER NOT NULL,position INTEGER NOT NULL,sets BLOB NOT NULL,signed BLOB NOT NULL,PRIMARY KEY(scope,sequence))",
    CHECKPOINT_BASE,
    "CREATE VIEW IF NOT EXISTS secure_checkpoint_rows AS SELECT b.scope,b.row,coalesce(b.fields,r.fields) AS fields FROM secure_checkpoint_base b LEFT JOIN secure_rows r ON b.fields IS NULL AND r.scope=b.scope AND r.row=b.row",
    "CREATE TRIGGER IF NOT EXISTS secure_checkpoint_rows_insert INSTEAD OF INSERT ON secure_checkpoint_rows BEGIN INSERT INTO secure_checkpoint_base VALUES(NEW.scope,NEW.row,CASE WHEN NEW.fields IS (SELECT fields FROM secure_rows WHERE scope=NEW.scope AND row=NEW.row) THEN NULL ELSE NEW.fields END); END",
    "CREATE TRIGGER IF NOT EXISTS secure_checkpoint_base_update BEFORE UPDATE OF fields ON secure_rows BEGIN UPDATE secure_checkpoint_base SET fields=OLD.fields WHERE scope=OLD.scope AND row=OLD.row AND fields IS NULL; END",
    "CREATE TRIGGER IF NOT EXISTS secure_checkpoint_base_delete BEFORE DELETE ON secure_rows BEGIN UPDATE secure_checkpoint_base SET fields=OLD.fields WHERE scope=OLD.scope AND row=OLD.row AND fields IS NULL; END",
    "CREATE TABLE IF NOT EXISTS secure_checkpoint_overlay(scope INTEGER NOT NULL,row BLOB NOT NULL,fields BLOB NOT NULL,PRIMARY KEY(scope,row)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_checkpoint_scratch(scope INTEGER NOT NULL,row BLOB NOT NULL,fields BLOB NOT NULL,PRIMARY KEY(scope,row)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_retention(scope BLOB PRIMARY KEY,policy BLOB NOT NULL)",
    "CREATE TABLE IF NOT EXISTS secure_rebootstrap(scope INTEGER PRIMARY KEY,signed BLOB NOT NULL,cursor BLOB,complete INTEGER NOT NULL,sets BLOB NOT NULL,direct INTEGER NOT NULL,patience INTEGER NOT NULL DEFAULT 1,misses INTEGER NOT NULL DEFAULT 0,session BLOB)",
    "CREATE TABLE IF NOT EXISTS secure_rebootstrap_pages(scope INTEGER NOT NULL,after BLOB NOT NULL,next BLOB,signature BLOB NOT NULL,cut BLOB,origin BLOB NOT NULL,statement BLOB,PRIMARY KEY(scope,after)) WITHOUT ROWID",
    "CREATE UNIQUE INDEX IF NOT EXISTS secure_rebootstrap_pages_origin ON secure_rebootstrap_pages(scope,origin) WHERE statement IS NOT NULL",
    "CREATE TABLE IF NOT EXISTS secure_checkpoint_page_headers(scope INTEGER NOT NULL,header BLOB NOT NULL,first_row BLOB NOT NULL,PRIMARY KEY(scope,header)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_checkpoint_pages(scope INTEGER NOT NULL,after BLOB NOT NULL,next BLOB,signature BLOB NOT NULL,cut BLOB,origin BLOB NOT NULL,statement BLOB,PRIMARY KEY(scope,after)) WITHOUT ROWID",
    "CREATE UNIQUE INDEX IF NOT EXISTS secure_checkpoint_pages_origin ON secure_checkpoint_pages(scope,origin) WHERE statement IS NOT NULL",
    "CREATE TABLE IF NOT EXISTS secure_rebootstrap_rows(scope INTEGER NOT NULL,row BLOB NOT NULL,fields BLOB NOT NULL,PRIMARY KEY(scope,row)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_rebootstrap_stubs(scope INTEGER NOT NULL,hash BLOB NOT NULL,clock INTEGER NOT NULL,PRIMARY KEY(scope,hash)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS secure_handles_hash ON secure_handles(hash)",
    "CREATE INDEX IF NOT EXISTS secure_ack_hash ON secure_ack(hash)",
];

pub(super) const SHARE_BASE: &str = "UPDATE secure_checkpoint_base SET fields=NULL WHERE scope=?1 AND fields=(SELECT fields FROM secure_rows r WHERE r.scope=?1 AND r.row=secure_checkpoint_base.row)";

const CHECKPOINT_BASE: &str = "CREATE TABLE IF NOT EXISTS secure_checkpoint_base(scope INTEGER NOT NULL,row BLOB NOT NULL,fields BLOB,PRIMARY KEY(scope,row)) WITHOUT ROWID";

pub(crate) const ROW_REPLAY_SQL: &str = "SELECT a.position,o.header,o.body,o.status FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=?1 AND a.position>?2 AND a.position<=?3 AND EXISTS(SELECT 1 FROM secure_row_positions p JOIN secure_finalization_rows r ON r.scope=p.scope AND r.row=p.row WHERE p.position=a.position AND p.scope=a.scope) ORDER BY a.position LIMIT ?4";

#[cfg(not(test))]
pub(super) const STEP_OPERATIONS: usize = 64;
#[cfg(not(test))]
pub(super) const STEP_ROWS: usize = 256;
#[cfg(test)]
pub(crate) const STEP_OPERATIONS: usize = 8;
#[cfg(test)]
pub(crate) const STEP_ROWS: usize = 16;
const MAX_CHECKPOINT_BYTES: usize = SECURE_MESSAGE_BYTES - 2048;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityMark {
    pub author: WriterId,
    #[serde(with = "rocky_credentials::decoded_public_key")]
    pub signer: PublicKey,
    pub sequence: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(from = "CoveredPosition")]
pub struct CoveredMark {
    pub author: WriterId,
    pub signer: PublicKey,
    pub sequence: u64,
    pub own: u64,
}
#[derive(Deserialize)]
struct CoveredPosition(
    #[serde(with = "rocky_credentials::decoded_public_key")] PublicKey,
    u64,
    u64,
);

impl From<CoveredPosition> for CoveredMark {
    fn from(CoveredPosition(signer, sequence, own): CoveredPosition) -> Self {
        Self {
            author: writer(&signer),
            signer,
            sequence,
            own,
        }
    }
}

impl Serialize for CoveredMark {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.author != writer(&self.signer) {
            return Err(serde::ser::Error::custom(
                "checkpoint writer differs from signer",
            ));
        }
        (self.signer, self.sequence, self.own).serialize(serializer)
    }
}

impl CoveredMark {
    pub(crate) fn mark(&self) -> IdentityMark {
        IdentityMark {
            author: self.author,
            signer: self.signer,
            sequence: self.sequence,
        }
    }
    pub(crate) fn own_mark(&self) -> Option<IdentityMark> {
        (self.own > 0).then_some(IdentityMark {
            author: self.author,
            signer: self.signer,
            sequence: self.own,
        })
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(from = "CheckpointLog")]
pub struct LogPosition {
    pub author: PublicKey,
    pub sequence: u64,
    pub hash: Hash,
    pub clock: u64,
}

#[derive(Deserialize)]
struct CheckpointLog(
    #[serde(with = "rocky_credentials::decoded_public_key")] PublicKey,
    u64,
    Hash,
    #[serde(deserialize_with = "rocky_core::bounded_clock")] u64,
);

impl From<CheckpointLog> for LogPosition {
    fn from(CheckpointLog(author, sequence, hash, clock): CheckpointLog) -> Self {
        Self {
            author,
            sequence,
            hash,
            clock,
        }
    }
}

impl Serialize for LogPosition {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (self.author, self.sequence, self.hash, self.clock).serialize(serializer)
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetSummary {
    pub count: u64,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub digest: Commitment,
}
impl SetSummary {
    pub(super) const EMPTY: Self = Self {
        count: 0,
        digest: [0; 32],
    };
}
pub(super) const REPLAYED_MOVES: SetSummary = SetSummary::EMPTY;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustodySummary {
    pub superseded: u64,
    pub sole: SetSummary,
}
pub const MAX_SEALED_OUTCOMES: usize = 512;
pub const MAX_SEALED_VIOLATION: usize = 256;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SealedOutcome {
    Dropped {
        reason: rocky_core::replay::DropReason,
        violation: Option<String>,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SealedTransaction {
    pub stamp: Stamp,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub transaction: Commitment,
    pub outcome: SealedOutcome,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SealedOutcomes {
    pub listed: Vec<SealedTransaction>,
    pub horizon: Option<Stamp>,
}
impl SealedOutcomes {
    pub(super) fn check(&self) -> Result<(), &'static str> {
        if self.listed.len() > MAX_SEALED_OUTCOMES
            || self
                .listed
                .windows(2)
                .any(|pair| pair[0].stamp >= pair[1].stamp)
            || self.horizon.as_ref().is_some_and(|horizon| {
                self.listed.len() < MAX_SEALED_OUTCOMES
                    || self
                        .listed
                        .first()
                        .is_some_and(|first| first.stamp <= *horizon)
            })
            || self.listed.iter().any(|listed| match &listed.outcome {
                SealedOutcome::Dropped { reason, violation } => {
                    violation.as_ref().is_some_and(|violation| {
                        violation.len() > MAX_SEALED_VIOLATION
                            || !matches!(
                                reason,
                                rocky_core::replay::DropReason::Constraint
                                    | rocky_core::replay::DropReason::Restricted
                            )
                    })
                }
            })
        {
            return Err("sealed outcomes");
        }
        Ok(())
    }
    pub(in crate::replica) fn of(
        &self,
        stamp: &Stamp,
        transaction: &Commitment,
    ) -> Option<Option<&SealedOutcome>> {
        match self
            .listed
            .binary_search_by(|listed| listed.stamp.cmp(stamp))
        {
            Ok(index) if self.listed[index].transaction == *transaction => {
                Some(Some(&self.listed[index].outcome))
            }
            Ok(_) => None,
            Err(_)
                if self
                    .horizon
                    .as_ref()
                    .is_some_and(|horizon| stamp <= horizon) =>
            {
                None
            }
            Err(_) => Some(None),
        }
    }
}
pub(crate) const CHECKPOINT_FORMAT: u32 = 24;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointStatement {
    pub format: u32,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub seal: Option<Commitment>,
    pub partition: Option<rocky_core::PartitionTuple>,
    pub identities: Vec<CoveredMark>,
    pub moves: SetSummary,
    pub tip: rocky_core::TipId,
    pub schema: u32,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub revocations: Commitment,
    pub scope: ResourceScope,
    pub state: CheckpointState,
    pub sequence: u64,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub previous: Option<Commitment>,
    pub frontier: Vec<LogPosition>,
    pub left_out: Vec<LeftOutLog>,
    #[serde(deserialize_with = "rocky_core::bounded_clock")]
    pub clock: u64,
    pub operations: u64,
    pub rows: SetSummary,
    pub tombstones: u64,
    pub creations: SetSummary,
    pub handles: SetSummary,
    pub custody: CustodySummary,
    pub outcomes: SealedOutcomes,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeftOutLog {
    #[serde(with = "rocky_credentials::decoded_public_key")]
    pub author: PublicKey,
    pub through: u64,
    pub first_write: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CheckpointState {
    Keyed { key_epoch: rocky_core::KeyEpoch },
    NoFrames,
}
impl CheckpointStatement {
    fn same_content(&self, other: &Self) -> bool {
        self.seal.is_some()
            && self.seal == other.seal
            && self.scope == other.scope
            && self.tip == other.tip
            && self.schema == other.schema
            && self.partition == other.partition
            && self.state == other.state
            && self.rows == other.rows
            && self.creations == other.creations
            && self.moves == other.moves
            && self.tombstones == other.tombstones
            && self.identities == other.identities
    }
    pub fn key_epoch(&self) -> Option<rocky_core::KeyEpoch> {
        match &self.state {
            CheckpointState::Keyed { key_epoch } => Some(*key_epoch),
            CheckpointState::NoFrames => None,
        }
    }
    pub fn no_frames(&self) -> bool {
        self.state == CheckpointState::NoFrames
    }
    pub(crate) fn leaves_out(&self, author: rocky_core::WriterId, author_sequence: u64) -> bool {
        self.left_out.iter().any(|log| {
            crate::writer::writer(&log.author) == author && log.first_write <= author_sequence
        })
    }
    fn canonical_no_frames(&self) -> Result<bool, Error> {
        let empty = Sets::new();
        Ok(self.seal.is_some()
            && self.operations == 0
            && self.frontier.is_empty()
            && self.left_out.is_empty()
            && self.clock == 0
            && self.identities.is_empty()
            && self.rows == empty.rows_summary()
            && self.tombstones == 0
            && self.creations == empty.creations_summary()
            && self.moves == SetSummary::EMPTY
            && self.custody == create::no_custody()?
            && self.outcomes == SealedOutcomes::default())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub statement: CheckpointStatement,
    #[serde(with = "rocky_credentials::decoded_public_key")]
    node: PublicKey,
    credentials: CredentialChain,
    signature: Signature,
}
impl SignedCheckpoint {
    fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        signing_bytes(
            "rocky.encrypted-checkpoint.v3",
            &(&self.statement, self.node, &self.credentials),
        )
    }
    pub(crate) fn sign(
        statement: CheckpointStatement,
        node: &PrivateKey,
        credentials: CredentialChain,
    ) -> Result<Self, Error> {
        let mut signed = Self {
            statement,
            node: node.public_key(),
            credentials,
            signature: node.sign(b""),
        };
        signed.signature = node.sign(&signed.signing_bytes()?);
        signed.to_bytes()?;
        Ok(signed)
    }
    fn checkpoint_grants<A: RowApplication>(
        &self,
        inner: &Inner<A>,
        revocations: &RevocationSet,
        time: u64,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        let verified = inner.verified_credentials(&self.credentials, revocations, time)?;
        match &self.statement.partition {
            Some(tuple) => verified
                .partition(self.node, self.statement.scope, tuple, revocations, time)
                .map_err(credential),
            None => verified
                .selectors(self.node, revocations, time)
                .map(|(grants, _)| grants)
                .map_err(credential),
        }
    }
    fn pinning_records<'g>(
        &self,
        graph: &'g rocky_credentials::TipGraph,
    ) -> Result<Vec<&'g rocky_credentials::SignedCheckpointRecord>, Error> {
        let Some(seal) = self.statement.seal else {
            return Ok(Vec::new());
        };
        if graph.revoked().contains(&seal) {
            return Ok(Vec::new());
        }
        let id = self.id()?;
        Ok(graph
            .checkpoints_at(seal)
            .map_err(credential)?
            .into_iter()
            .filter(|record| {
                record.statement.checkpoint == id
                    && record.statement.signer == self.node
                    && record.statement.table == self.statement.scope
            })
            .collect())
    }
    fn within_validity(&self, time: u64) -> u64 {
        time.min(self.credentials.expires().saturating_sub(1))
    }
    fn expired(&self, time: u64) -> bool {
        time >= self.credentials.expires()
    }
    fn chain_revocations_may_be_pruned(&self, time: u64) -> bool {
        let not_before = self
            .credentials
            .0
            .iter()
            .map(|link| link.capability.not_before)
            .max()
            .unwrap_or(0);
        time / DAY >= rocky_credentials::revocation_expiry_day(not_before)
    }
    fn a_missing_cut_head_can_still_keep_it<A: RowApplication>(
        &self,
        inner: &Inner<A>,
        graph: &rocky_credentials::TipGraph,
        revocations: &RevocationSet,
    ) -> Result<bool, Error> {
        let departed = matches!(
            super::Standing::of(&self.credentials, revocations)?,
            super::Standing::Departed { .. }
        );
        if !departed {
            return Ok(false);
        }
        for record in self.pinning_records(graph)? {
            let Some(link) = record.link.filter(|link| link.lane == self.node) else {
                continue;
            };
            let identity = record.endorsement().claimed_signer(inner.config.publisher);
            let id = record.id().map_err(credential)?;
            if graph
                .may_precede_a_missing_head(revocations, identity, &link, id)
                .map_err(credential)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn pinned_authority<'r, A: RowApplication>(
        &self,
        inner: &Inner<A>,
        revocations: &'r RevocationSet,
        time: u64,
    ) -> Result<Option<(Cow<'r, RevocationSet>, u64)>, Error> {
        let Some(graph) = inner.graphs.get(&self.statement.scope.domain) else {
            return Ok(None);
        };
        let pinning = self.pinning_records(graph)?;
        if pinning.is_empty() {
            return Ok(None);
        }
        if self.expired(time) && self.chain_revocations_may_be_pruned(time) {
            return Ok(None);
        }
        match super::Standing::of(&self.credentials, revocations)? {
            super::Standing::Unrevoked if self.expired(time) => Ok(Some((
                Cow::Borrowed(revocations),
                self.within_validity(time),
            ))),
            super::Standing::Departed { at } => {
                let ending = revocations.ending(&self.credentials).map_err(credential)?;
                for revocation in &ending {
                    for cut in revocation.trusted_cut(revocations).map_err(credential)? {
                        if cut.lane != self.node {
                            continue;
                        }
                        for record in &pinning {
                            if record.link.is_some_and(|link| link.lane == cut.lane)
                                && record.endorsement().claimed_signer(inner.config.publisher)
                                    == cut.identity
                                && graph
                                    .kept_by_cut(cut, record.id().map_err(credential)?)
                                    .map_err(credential)?
                            {
                                let ids = ending
                                    .iter()
                                    .map(|revocation| revocation.id())
                                    .collect::<Result<BTreeSet<_>, _>>()
                                    .map_err(credential)?;
                                return Ok(Some((
                                    Cow::Owned(revocations.without(&ids)),
                                    self.within_validity(time.min(at)),
                                )));
                            }
                        }
                    }
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }
    pub fn signer(&self) -> PublicKey {
        self.node
    }
    pub(crate) fn credentials(&self) -> &CredentialChain {
        &self.credentials
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let bytes = encode(self)?;
        if bytes.len() > MAX_CHECKPOINT_BYTES {
            return Err(Error::Quota {
                resource: "encrypted checkpoint statement",
                limit: MAX_CHECKPOINT_BYTES,
            });
        }
        Ok(bytes)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_CHECKPOINT_BYTES {
            return Err(Error::Quota {
                resource: "encrypted checkpoint statement",
                limit: MAX_CHECKPOINT_BYTES,
            });
        }
        #[derive(Deserialize)]
        struct Format {
            format: u32,
        }
        #[derive(Deserialize)]
        struct Version {
            statement: Format,
        }
        let version: Version =
            p2panda_core::cbor::decode_cbor(bytes).map_err(|_| denied("invalid checkpoint"))?;
        if version.statement.format != CHECKPOINT_FORMAT {
            return Err(denied("unsupported checkpoint format"));
        }
        decode(bytes)
    }
    pub fn id(&self) -> Result<Commitment, Error> {
        Ok(rocky_core::commitment(
            "rocky.encrypted-checkpoint.id.v3",
            &self.to_bytes()?,
        ))
    }
    pub(crate) fn verify_signature(&self) -> Result<(), Error> {
        let statement = &self.statement;
        if statement.format != CHECKPOINT_FORMAT {
            return Err(denied("unsupported checkpoint format"));
        }
        self.to_bytes()?;
        if statement
            .identities
            .windows(2)
            .any(|pair| pair[0].author >= pair[1].author)
            || statement.identities.iter().any(|mark| {
                mark.own > mark.sequence
                    || mark.author != writer(&mark.signer)
                    || rocky_core::RowIdentity::new(mark.author, mark.sequence).is_err()
            })
            || statement.sequence == 0
            || statement
                .frontier
                .iter()
                .any(|log| log.sequence > i64::MAX as u64)
            || statement
                .frontier
                .windows(2)
                .any(|pair| pair[0].author >= pair[1].author)
            || statement
                .left_out
                .iter()
                .any(|log| log.through.max(log.first_write) > i64::MAX as u64)
            || statement
                .left_out
                .windows(2)
                .any(|pair| pair[0].author >= pair[1].author)
            || !self.node.verify(&self.signing_bytes()?, &self.signature)
        {
            return Err(denied("invalid checkpoint signature or frontier"));
        }
        statement.outcomes.check().map_err(denied)?;
        if statement.no_frames() && !statement.canonical_no_frames()? {
            return Err(denied("a no-frames checkpoint must be empty at a seal"));
        }
        Ok(())
    }
    pub(super) fn verify_authority<A: RowApplication>(
        &self,
        inner: &Inner<A>,
        time: u64,
    ) -> Result<(), Error> {
        self.verify_signature()?;
        self.credentials
            .verify_database(
                inner
                    .config
                    .credentials
                    .database_context(inner.config.publisher)
                    .map_err(credential)?,
            )
            .map_err(credential)?;
        inner.admits(inner.manifest_of_tip(self.statement.tip)?)?;
        if inner.authenticated_partition(self.statement.scope)? != self.statement.partition.as_ref()
        {
            return Err(denied("checkpoint partition differs from its keyed scope"));
        }
        let revocations = inner.revocations_for(
            inner.manifest_of_tip(self.statement.tip)?,
            &inner.config.revocations,
        )?;
        let effective = match inner.graphs.get(&self.statement.scope.domain) {
            Some(graph)
                if self.a_missing_cut_head_can_still_keep_it(inner, graph, revocations)? =>
            {
                graph
                    .effective_revocations(revocations)
                    .map_err(credential)?
            }
            _ => Cow::Borrowed(revocations),
        };
        let revocations = effective.as_ref();
        let grants = match self.checkpoint_grants(inner, revocations, time) {
            Ok(grants) => grants,
            Err(error) => {
                let Some((revocations, time)) = self.pinned_authority(inner, revocations, time)?
                else {
                    return Err(error);
                };
                self.checkpoint_grants(inner, &revocations, time)?
            }
        };
        if !grants.iter().any(|grant| {
            grant.scope == self.statement.scope
                && grant.rows == RowSelection::All
                && grant.rights.contains(&Right::Read)
                && [Right::Insert, Right::Update, Right::Delete]
                    .iter()
                    .any(|right| grant.rights.contains(right))
        }) {
            return Err(denied(
                "checkpoint signer lacks whole-scope read and write authority",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub required: BTreeSet<rocky_credentials::PeerId>,
    pub behind: BTreeSet<rocky_credentials::PeerId>,
    pub copies: usize,
    pub window: usize,
}
impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            required: BTreeSet::new(),
            behind: BTreeSet::new(),
            copies: 1,
            window: 0,
        }
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RetentionLimits {
    pub hard_bytes: usize,
    pub handles: usize,
}
impl Default for RetentionLimits {
    fn default() -> Self {
        Self {
            hard_bytes: 2 * MAX_SECURE_BYTES,
            handles: 65_536,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionUsage {
    pub budgeted_bytes: u64,
    pub hard_bytes: u64,
    pub relief_requested: bool,
}
pub(in crate::replica) fn relief_due_at(hard_bytes: u64) -> u64 {
    hard_bytes / 2
}
pub(in crate::replica) fn own_writes_stop_at(hard_bytes: u64) -> u64 {
    hard_bytes - hard_bytes / 8
}
impl RetentionUsage {
    pub fn relief_due(&self) -> bool {
        self.relief_requested || self.budgeted_bytes >= relief_due_at(self.hard_bytes)
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryUsage {
    pub operations: u64,
    pub placements: u64,
    pub position_sources: u64,
    pub credentials: u64,
    pub tip_statements: u64,
    pub seal_rows: u64,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReliefRequests(u64);
impl ReliefRequests {
    pub(in crate::replica) fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
}
#[derive(Clone, Debug)]
pub struct CheckpointStatus {
    pub checkpoint: Option<SignedCheckpoint>,
    pub uncovered: u64,
    pub covered: u64,
    pub pending: u64,
    pub pruned_prefix: Vec<(PublicKey, u64)>,
    pub retained_bytes: u64,
    pub maintenance_error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    #[cfg(test)]
    AuditReplay,
    #[cfg(test)]
    AuditStaged,
    Compact,
    BasePrepare,
    BaseCleanup,
    Prune,
    Import,
    Switch,
    Settle,
}

const LANES: usize = 1024;
#[derive(Clone, PartialEq, Eq)]
pub(super) struct LtHash16(Vec<u16>);
impl LtHash16 {
    pub(super) fn new() -> Self {
        Self(vec![0; LANES])
    }
    pub(super) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 2 * LANES {
            return Err(Error::Corrupt("set digest state".into()));
        }
        Ok(Self(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect(),
        ))
    }
    pub(super) fn to_bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|lane| lane.to_le_bytes()).collect()
    }
    fn mix(&mut self, label: &str, item: &[u8], add: bool) {
        let mut seed = [0u8; 33];
        seed[..32].copy_from_slice(&rocky_core::commitment(label, item));
        for block in 0..LANES / 16 {
            seed[32] = block as u8;
            let lanes = rocky_core::commitment("rocky.checkpoint-lanes.v1", &seed);
            for (index, pair) in lanes.as_chunks::<2>().0.iter().enumerate() {
                let value = u16::from_le_bytes([pair[0], pair[1]]);
                let lane = &mut self.0[block * 16 + index];
                *lane = if add {
                    lane.wrapping_add(value)
                } else {
                    lane.wrapping_sub(value)
                };
            }
        }
    }
    pub(super) fn add(&mut self, label: &str, item: &[u8]) {
        self.mix(label, item, true);
    }
    pub(super) fn remove(&mut self, label: &str, item: &[u8]) {
        self.mix(label, item, false);
    }
    pub(super) fn digest(&self) -> Commitment {
        rocky_core::commitment("rocky.checkpoint-set.v1", &self.to_bytes())
    }
    pub(super) fn merge(&mut self, other: &Self) {
        for (lane, value) in self.0.iter_mut().zip(&other.0) {
            *lane = lane.wrapping_add(*value);
        }
    }
}
pub(super) const ROW_LABEL: &str = "rocky.checkpoint-row.v2";
pub(super) const CREATION_LABEL: &str = "rocky.checkpoint-creation.v1";
pub(super) const HANDLE_LABEL: &str = "rocky.checkpoint-handle.v1";

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Sets {
    pub rows: u64,
    pub tombstones: u64,
    pub digest: LtHash16,
    pub creations: u64,
    pub creation_digest: LtHash16,
}
impl Sets {
    pub(super) fn new() -> Self {
        Self {
            rows: 0,
            tombstones: 0,
            digest: LtHash16::new(),
            creations: 0,
            creation_digest: LtHash16::new(),
        }
    }
    pub(super) fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(24 + 4 * LANES);
        for count in [self.rows, self.tombstones, self.creations] {
            bytes.extend(count.to_le_bytes());
        }
        bytes.extend(self.digest.to_bytes());
        bytes.extend(self.creation_digest.to_bytes());
        bytes
    }
    pub(super) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 24 + 4 * LANES {
            return Err(Error::Corrupt("checkpoint set state".into()));
        }
        let count = |index: usize| {
            let mut value = [0; 8];
            value.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
            u64::from_le_bytes(value)
        };
        Ok(Self {
            rows: count(0),
            tombstones: count(1),
            creations: count(2),
            digest: LtHash16::from_bytes(&bytes[24..24 + 2 * LANES])?,
            creation_digest: LtHash16::from_bytes(&bytes[24 + 2 * LANES..])?,
        })
    }
    pub(super) fn replace(
        &mut self,
        row: &Commitment,
        old: Option<&[u8]>,
        new: &[u8],
    ) -> Result<(), Error> {
        let old = old
            .map(|bytes| Ok::<_, Error>((bytes, decode::<Materialized>(bytes)?.deleted)))
            .transpose()?;
        self.replace_encoded(row, old, (new, decode::<Materialized>(new)?.deleted));
        Ok(())
    }
    pub(super) fn replace_encoded(
        &mut self,
        row: &Commitment,
        old: Option<(&[u8], bool)>,
        new: (&[u8], bool),
    ) {
        if let Some((bytes, deleted)) = old {
            self.digest
                .remove(ROW_LABEL, &[row.as_slice(), bytes].concat());
            self.rows -= 1;
            self.tombstones -= u64::from(deleted);
        }
        self.digest
            .add(ROW_LABEL, &[row.as_slice(), new.0].concat());
        self.rows += 1;
        self.tombstones += u64::from(new.1);
    }
    pub(super) fn replace_materialized(
        &mut self,
        row: &Commitment,
        old: Option<&Materialized>,
        new: &Materialized,
    ) -> Result<(), Error> {
        let old = old
            .map(|record| Ok::<_, Error>((encode(record)?, record.deleted)))
            .transpose()?;
        self.replace_encoded(
            row,
            old.as_ref()
                .map(|(bytes, deleted)| (bytes.as_slice(), *deleted)),
            (&encode(new)?, new.deleted),
        );
        Ok(())
    }
    pub(super) fn remove(&mut self, row: &Commitment, old: &[u8]) -> Result<(), Error> {
        self.digest
            .remove(ROW_LABEL, &[row.as_slice(), old].concat());
        self.rows -= 1;
        self.tombstones -= u64::from(decode::<Materialized>(old)?.deleted);
        Ok(())
    }
    pub(super) fn merge_rows(&mut self, delta: &Self) {
        self.rows += delta.rows;
        self.tombstones += delta.tombstones;
        self.digest.merge(&delta.digest);
    }
    pub(super) fn create(&mut self, hash: Hash, clock: u64) {
        self.creations += 1;
        self.creation_digest
            .add(CREATION_LABEL, &creation_item(hash, clock));
    }
    pub(super) fn rows_summary(&self) -> SetSummary {
        SetSummary {
            count: self.rows,
            digest: self.digest.digest(),
        }
    }
    pub(super) fn creations_summary(&self) -> SetSummary {
        SetSummary {
            count: self.creations,
            digest: self.creation_digest.digest(),
        }
    }
}
pub(super) fn creation_item(hash: Hash, clock: u64) -> Vec<u8> {
    [hash.as_bytes().as_slice(), &clock.to_le_bytes()].concat()
}
pub(super) fn handle_item(handle: &[u8], input: &[u8], hash: &[u8]) -> Vec<u8> {
    [handle, input, hash].concat()
}

#[derive(Clone)]
pub(super) struct Record {
    pub position: i64,
    pub sets: Sets,
    pub signed: Option<SignedCheckpoint>,
}
pub(super) struct Log {
    pub sequence: i64,
    pub hash: Hash,
    pub clock: u64,
    pub pruned_prefix: i64,
}
#[derive(Clone, Copy)]
pub(super) enum Overlay {
    Build,
    Scratch,
    AuditMark,
}
impl Overlay {
    pub(super) fn table(self) -> &'static str {
        match self {
            Self::Build => "secure_checkpoint_overlay",
            Self::Scratch | Self::AuditMark => "secure_checkpoint_scratch",
        }
    }
    fn under(self) -> &'static str {
        match self {
            Self::Build | Self::Scratch => {
                "SELECT fields FROM secure_checkpoint_rows WHERE scope=? AND row=?"
            }
            Self::AuditMark => audit_mark::AUDITED_ROW,
        }
    }
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn prime_path_base(
        &self,
        scope: ResourceScope,
        id: i64,
        overlay: Overlay,
        target: TipId,
        mut sets: Sets,
    ) -> Result<Sets, Error> {
        if self.ignores_base() {
            return Ok(sets);
        }
        let Some(signed) = self
            .checkpoint_record(id, true)
            .await?
            .and_then(|record| record.signed)
        else {
            return Ok(sets);
        };
        let graph = self.graph_for(scope.domain)?;
        let source = graph.schema_any(signed.statement.tip).map_err(credential)?;
        let definition = self
            .catalog
            .get(&source)
            .ok_or_else(|| denied("checkpoint source schema missing"))?;
        let fields = self.path_fields_to(scope.domain, signed.statement.tip, target)?;
        if !fields.strips(definition) {
            return Ok(sets);
        }
        let mut after = Vec::new();
        loop {
            let records = collect_rows(self.conn.query("SELECT row,fields FROM secure_checkpoint_rows WHERE scope=? AND row>? ORDER BY row LIMIT 256", bindings(vec![SqlValue::Integer(id), SqlValue::Blob(after.clone())])).await?).await?;
            #[cfg(feature = "qualification")]
            self.flusher
                .measurements
                .work(super::lock::WorkUnit::BaseRow, records.len() as u64);
            for row in &records {
                let [SqlValue::Blob(key), SqlValue::Blob(bytes)] = row.as_slice() else {
                    return Err(Error::Corrupt("checkpoint base row".into()));
                };
                after = key.clone();
                let mut row = self.decode_record(bytes).await?;
                let next = if !fields.tables.contains(&scope.table) {
                    Some(Vec::new())
                } else if fields.strip(scope.table, &mut row) {
                    Some(self.encode_record(&row).await?)
                } else {
                    None
                };
                if let Some(next) = next {
                    let key = row_of(key)?;
                    if next.is_empty() {
                        sets.remove_stored(self, &key, bytes).await?;
                    } else {
                        sets.replace_stored(self, &key, Some(bytes), &next).await?;
                    }
                    self.conn
                        .execute(
                            format!("INSERT OR REPLACE INTO {} VALUES(?,?,?)", overlay.table()),
                            bindings(vec![
                                SqlValue::Integer(id),
                                SqlValue::Blob(key.to_vec()),
                                SqlValue::Blob(next),
                            ]),
                        )
                        .await?;
                }
            }
            if records.len() < 256 {
                break;
            }
        }
        Ok(sets)
    }
}

pub(super) fn hash_of(bytes: &[u8]) -> Result<Hash, Error> {
    Hash::try_from(bytes).map_err(|_| Error::Corrupt("stored operation hash".into()))
}
pub(super) fn key_of(bytes: &[u8]) -> Result<PublicKey, Error> {
    PublicKey::try_from(bytes).map_err(|_| Error::Corrupt("stored author key".into()))
}
pub(super) fn row_of(bytes: &[u8]) -> Result<Commitment, Error> {
    bytes
        .try_into()
        .map_err(|_| Error::Corrupt("stored row identity".into()))
}
fn integer(value: u64) -> SqlValue {
    SqlValue::Integer(value as i64)
}

impl<A: RowApplication> Inner<A> {
    pub(super) fn sign_checkpoint(
        &self,
        statement: CheckpointStatement,
    ) -> Result<SignedCheckpoint, Error> {
        if self.signs_with_a_retired_key(now()?) {
            return Err(denied(compaction::LINE_KEY_RETIRED));
        }
        match self.node_author.as_ref() {
            Some(author) => {
                SignedCheckpoint::sign(statement, &author.key, author.credentials.clone())
            }
            None => SignedCheckpoint::sign(
                statement,
                self.credential_signer.as_ref().unwrap_or(&self.config.node),
                self.config.credentials.clone(),
            ),
        }
    }
    #[cfg(any(test, feature = "qualification"))]
    pub(crate) fn fault(&mut self, stage: Stage) -> Result<(), Error> {
        self.crash_at(|point| point.stage() == Some(stage))?;
        #[cfg(test)]
        if let Some((at, skip)) = &mut self.stage_fault
            && *at == stage
        {
            if *skip == 0 {
                if self.stage_exit {
                    std::process::exit(77);
                }
                self.stage_fault = None;
                return Err(Error::InjectedFailure);
            }
            *skip -= 1;
        }
        Ok(())
    }
    #[cfg(not(any(test, feature = "qualification")))]
    pub(crate) fn fault(&mut self, _stage: Stage) -> Result<(), Error> {
        Ok(())
    }
    pub(super) async fn find_scope_id(&self, scope: ResourceScope) -> Result<Option<i64>, Error> {
        let blob = encode(&scope)?;
        if let Some(id) = self.cached_scope_id(&blob) {
            return Ok(Some(id));
        }
        let mut result = self
            .conn
            .query(
                "SELECT id FROM secure_scope_state WHERE scope=?",
                [blob.clone()],
            )
            .await?;
        let Some(row) = result.next().await? else {
            return Ok(None);
        };
        let id = row.get::<i64>(0)?;
        self.cache_scope_id(blob, id);
        Ok(Some(id))
    }
    pub(super) async fn scope_id(&self, scope: ResourceScope) -> Result<i64, Error> {
        if let Some(id) = self.find_scope_id(scope).await? {
            return Ok(id);
        }
        self.conn
            .execute(
                "INSERT INTO secure_scope_state(scope,rows,tombstones,digest,applied) VALUES(?,0,0,?,0)",
                [encode(&scope)?, LtHash16::new().to_bytes()],
            )
            .await?;
        self.find_scope_id(scope)
            .await?
            .ok_or_else(|| Error::Corrupt("scope state".into()))
    }
    pub(super) async fn scope_state(&self, id: i64) -> Result<(u64, u64, LtHash16, u64), Error> {
        let mut result = self
            .conn
            .query(
                "SELECT rows,tombstones,digest,applied FROM secure_scope_state WHERE id=?",
                [id],
            )
            .await?;
        let row = result
            .next()
            .await?
            .ok_or_else(|| Error::Corrupt("scope state".into()))?;
        Ok((
            row.get::<i64>(0)? as u64,
            row.get::<i64>(1)? as u64,
            LtHash16::from_bytes(&row.get::<Vec<u8>>(2)?)?,
            row.get::<i64>(3)? as u64,
        ))
    }
    pub(super) async fn store_scope_state(
        &self,
        id: i64,
        rows: u64,
        tombstones: u64,
        digest: &LtHash16,
        applied: u64,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE secure_scope_state SET rows=?,tombstones=?,digest=?,applied=? WHERE id=?",
                bindings(vec![
                    integer(rows),
                    integer(tombstones),
                    SqlValue::Blob(digest.to_bytes()),
                    integer(applied),
                    SqlValue::Integer(id),
                ]),
            )
            .await?;
        Ok(())
    }
    pub(super) async fn log(&self, scope: i64, author: PublicKey) -> Result<Option<Log>, Error> {
        let mut result = self
            .conn
            .query(
                "SELECT sequence,hash,clock,pruned_prefix FROM secure_logs WHERE scope=? AND author=?",
                bindings(vec![
                    SqlValue::Integer(scope),
                    SqlValue::Blob(author.as_bytes().to_vec()),
                ]),
            )
            .await?;
        let Some(row) = result.next().await? else {
            return Ok(None);
        };
        Ok(Some(Log {
            sequence: row.get::<i64>(0)?,
            hash: hash_of(&row.get::<Vec<u8>>(1)?)?,
            clock: stored_clock(row.get::<i64>(2)?)?,
            pruned_prefix: row.get::<i64>(3)?,
        }))
    }
    pub(super) async fn pruned_logs(&self, scope: i64) -> Result<Vec<(PublicKey, u64)>, Error> {
        let mut logs = Vec::new();
        let mut after = None;
        loop {
            let page = self.pruned_log_page(scope, after, STEP_ROWS).await?;
            let done = page.len() < STEP_ROWS;
            after = page.last().map(|(author, _)| *author);
            logs.extend(page);
            if done {
                return Ok(logs);
            }
        }
    }

    async fn pruned_log_page(
        &self,
        scope: i64,
        after: Option<PublicKey>,
        limit: usize,
    ) -> Result<Vec<(PublicKey, u64)>, Error> {
        let mut rows = self.conn.query(
            "SELECT author,pruned_prefix FROM secure_logs WHERE scope=? AND author>? AND pruned_prefix>=0 ORDER BY author LIMIT ?",
            bindings(vec![
                SqlValue::Integer(scope),
                SqlValue::Blob(after.map(|key| key.as_bytes().to_vec()).unwrap_or_default()),
                SqlValue::Integer(limit as i64),
            ]),
        ).await?;
        let mut logs = Vec::new();
        while let Some(row) = rows.next().await? {
            let author = key_of(&row.get::<Vec<u8>>(0)?)?;
            let prefix = row.get::<i64>(1)? as u64;
            logs.push((author, prefix));
        }
        Ok(logs)
    }
    pub(super) async fn retains(&self, hash: Hash) -> Result<bool, Error> {
        let mut result = self
            .conn
            .query(
                "SELECT 1 FROM secure_operations WHERE hash=?",
                [hash.as_bytes().to_vec()],
            )
            .await?;
        Ok(result.next().await?.is_some())
    }
    pub(super) async fn stub(&self, hash: Hash) -> Result<Option<(i64, u64)>, Error> {
        let mut result = self
            .conn
            .query(
                "SELECT scope,clock FROM secure_stubs WHERE hash=?",
                [hash.as_bytes().to_vec()],
            )
            .await?;
        Ok(match result.next().await? {
            Some(row) => Some((row.get::<i64>(0)?, row.get::<i64>(1)? as u64)),
            None => None,
        })
    }
    pub(super) async fn creation_clock(&self, hash: Hash) -> Result<Option<u64>, Error> {
        if let Some((_, clock)) = self.stub(hash).await? {
            return Ok(Some(clock));
        }
        match collect_rows(
            self.conn
                .query(
                    "SELECT header FROM secure_operations WHERE hash=?",
                    [hash.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?
        .first()
        .map(Vec::as_slice)
        {
            Some([SqlValue::Blob(header)]) => Ok(Some(
                decode::<p2panda_core::Header<Extensions>>(header)?.timestamp,
            )),
            _ => Ok(None),
        }
    }
    pub(super) async fn put_stub(
        &self,
        hash: Hash,
        scope: i64,
        clock: u64,
        creation: bool,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT INTO secure_stubs VALUES(?,?,?,?) ON CONFLICT(hash) DO UPDATE SET creation=MAX(creation,excluded.creation)",
                bindings(vec![
                    SqlValue::Blob(hash.as_bytes().to_vec()),
                    SqlValue::Integer(scope),
                    clock_value(clock)?,
                    SqlValue::Integer(i64::from(creation)),
                ]),
            )
            .await?;
        self.note_settled(hash);
        Ok(())
    }
    pub(super) async fn note_applied(
        &self,
        scope: i64,
        operation: &p2panda_core::Operation<Extensions>,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT INTO secure_applied(scope,hash) VALUES(?,?)",
                bindings(vec![
                    SqlValue::Integer(scope),
                    SqlValue::Blob(operation.hash.as_bytes().to_vec()),
                ]),
            )
            .await?;
        self.conn
            .execute(
                "INSERT INTO secure_logs VALUES(?,?,?,?,?,-1) ON CONFLICT(scope,author) DO UPDATE SET sequence=excluded.sequence,hash=excluded.hash,clock=excluded.clock",
                bindings(vec![
                    SqlValue::Integer(scope),
                    SqlValue::Blob(operation.header.public_key.as_bytes().to_vec()),
                    integer(operation.header.seq_num),
                    SqlValue::Blob(operation.hash.as_bytes().to_vec()),
                    clock_value(operation.header.timestamp)?,
                ]),
            )
            .await?;
        Ok(())
    }
    pub(super) async fn retained(&self) -> Result<(u64, u64), Error> {
        let record = rows(&self.conn, "SELECT records,bytes FROM secure_retained").await?;
        match record.first().map(Vec::as_slice) {
            Some([SqlValue::Integer(records), SqlValue::Integer(bytes)]) => {
                Ok((*records as u64, *bytes as u64))
            }
            _ => Err(Error::Corrupt("retained history counters".into())),
        }
    }
    pub(super) async fn handle_set(&self) -> Result<(u64, LtHash16), Error> {
        let mut result = self
            .conn
            .query("SELECT handles,handle_digest FROM secure_retained", ())
            .await?;
        let row = result
            .next()
            .await?
            .ok_or_else(|| Error::Corrupt("retained history counters".into()))?;
        Ok((
            row.get::<i64>(0)? as u64,
            LtHash16::from_bytes(&row.get::<Vec<u8>>(1)?)?,
        ))
    }
    pub(crate) async fn put_handle(
        &self,
        handle: &[u8],
        input: &[u8],
        hash: &[u8],
    ) -> Result<(), Error> {
        let inserted = self
            .conn
            .execute(
                "INSERT INTO secure_handles VALUES(?,?,?) ON CONFLICT(handle) DO NOTHING",
                [handle.to_vec(), input.to_vec(), hash.to_vec()],
            )
            .await?;
        if inserted == 1 {
            let (count, mut digest) = self.handle_set().await?;
            digest.add(HANDLE_LABEL, &handle_item(handle, input, hash));
            self.conn
                .execute(
                    "UPDATE secure_retained SET handles=?,handle_digest=?",
                    bindings(vec![integer(count + 1), SqlValue::Blob(digest.to_bytes())]),
                )
                .await?;
        }
        Ok(())
    }
    pub(super) async fn forget_handles(&self, limit: usize) -> Result<(), Error> {
        let (count, _) = self.handle_set().await?;
        let excess = count.saturating_sub(self.limits.handles as u64);
        if excess == 0 {
            return Ok(());
        }
        let forgotten = collect_rows(
            self.conn
                .query(
                    "SELECT handle,input,hash FROM secure_handles h WHERE NOT EXISTS(SELECT 1 FROM secure_operations o WHERE o.hash=h.hash) ORDER BY rowid LIMIT ?",
                    [excess.min(limit as u64) as i64],
                )
                .await?,
        )
        .await?;
        self.remove_handles(&forgotten).await
    }
    pub(super) async fn forget_handles_of(&self, hashes: &[Vec<u8>]) -> Result<(), Error> {
        let mut forgotten = Vec::new();
        for hash in hashes {
            forgotten.extend(
                collect_rows(
                    self.conn
                        .query(
                            "SELECT handle,input,hash FROM secure_handles WHERE hash=?",
                            [hash.clone()],
                        )
                        .await?,
                )
                .await?,
            );
        }
        self.remove_handles(&forgotten).await
    }
    async fn remove_handles(&self, records: &[Vec<SqlValue>]) -> Result<(), Error> {
        if records.is_empty() {
            return Ok(());
        }
        let (count, mut digest) = self.handle_set().await?;
        for record in records {
            let [
                SqlValue::Blob(handle),
                SqlValue::Blob(input),
                SqlValue::Blob(hash),
            ] = record.as_slice()
            else {
                return Err(Error::Corrupt("mutation handle".into()));
            };
            self.conn
                .execute(
                    "DELETE FROM secure_handles WHERE handle=?",
                    [handle.clone()],
                )
                .await?;
            self.conn
                .execute(
                    "DELETE FROM secure_bundle_handles WHERE handle=?",
                    [handle.clone()],
                )
                .await?;
            digest.remove(HANDLE_LABEL, &handle_item(handle, input, hash));
        }
        let remaining = count
            .checked_sub(records.len() as u64)
            .ok_or_else(|| Error::Corrupt("retained history counters".into()))?;
        self.conn
            .execute(
                "UPDATE secure_retained SET handles=?,handle_digest=?",
                bindings(vec![integer(remaining), SqlValue::Blob(digest.to_bytes())]),
            )
            .await?;
        Ok(())
    }
    pub(super) async fn checkpoint_record(
        &self,
        scope: i64,
        verified: bool,
    ) -> Result<Option<Record>, Error> {
        if let Some(record) = self
            .metadata
            .with(|cache| cache.checkpoints.get(&scope).cloned())
        {
            return Ok(record);
        }
        let mut result = self
            .conn
            .query(
                "SELECT position,sets,signed FROM secure_checkpoints WHERE scope=? ORDER BY sequence DESC LIMIT 1",
                [scope],
            )
            .await?;
        let record = match result.next().await? {
            Some(row) => Some(Record {
                position: row.get::<i64>(0)?,
                sets: Sets::from_bytes(&row.get::<Vec<u8>>(1)?)?,
                signed: Some(self.decoded_checkpoint((scope, verified), row.get::<Vec<u8>>(2)?)?),
            }),
            None => None,
        };
        self.metadata.with(|cache| {
            cache.checkpoints.insert(scope, record.clone());
        });
        Ok(record)
    }
    fn decoded_checkpoint(
        &self,
        scope: (i64, bool),
        bytes: Vec<u8>,
    ) -> Result<SignedCheckpoint, Error> {
        let mut cache = self
            .decoded_checkpoints
            .lock()
            .map_err(|_| Error::Corrupt("checkpoint cache poisoned".into()))?;
        if let Some((held, signed)) = cache.get(&scope)
            && *held == bytes
        {
            return Ok(signed.clone());
        }
        let signed = SignedCheckpoint::from_bytes(&bytes)?;
        cache.insert(scope, (bytes, signed.clone()));
        Ok(signed)
    }
    pub(super) fn verify_record(
        &self,
        scope: ResourceScope,
        record: &Record,
    ) -> Result<SignedCheckpoint, Error> {
        let unverifiable = |reason: &str| Error::Corrupt(format!("checkpoint {reason}"));
        let signed = record
            .signed
            .clone()
            .ok_or_else(|| unverifiable("statement is missing"))?;
        signed
            .verify_signature()
            .map_err(|_| unverifiable("signature is invalid"))?;
        let statement = &signed.statement;
        let generation = self
            .generation_of(self.manifest_of_tip(statement.tip)?, false)
            .map_err(|_| unverifiable("names a definition this replica no longer admits"))?;
        if statement.schema != generation.schema
            || statement.scope != scope
            || statement.rows != record.sets.rows_summary()
            || statement.tombstones != record.sets.tombstones
            || statement.creations != record.sets.creations_summary()
        {
            return Err(unverifiable(
                "differs from the installed definition or stored rows",
            ));
        }
        Ok(signed)
    }
    pub(super) fn scope_key(
        &self,
        scope: ResourceScope,
    ) -> Result<(rocky_core::KeyEpoch, [u8; 32]), Error> {
        self.scope_key_at(scope, now()?)
    }
    pub(super) fn scope_key_at(
        &self,
        scope: ResourceScope,
        credential_time: u64,
    ) -> Result<(rocky_core::KeyEpoch, [u8; 32]), Error> {
        if !self.can_read_key(scope, &self.local_grants(credential_time)?) {
            return Err(denied("checkpoint needs whole-scope read authority"));
        }
        self.config
            .keys
            .iter()
            .find(|key| key.scope == scope)
            .map(|key| (key.generation, key.key))
            .ok_or_else(|| denied("checkpoint needs the scope key"))
    }
    pub(super) async fn replay_row(
        &self,
        overlay: Overlay,
        scope: i64,
        row: Commitment,
    ) -> Result<Option<Vec<u8>>, Error> {
        let over = format!(
            "SELECT fields FROM {} WHERE scope=? AND row=?",
            overlay.table()
        );
        for (index, sql) in [over.as_str(), overlay.under()].into_iter().enumerate() {
            if index == 1 && self.ignores_base() && !matches!(overlay, Overlay::AuditMark) {
                continue;
            }
            let mut result = self
                .conn
                .query(
                    sql.to_string(),
                    bindings(vec![SqlValue::Integer(scope), SqlValue::Blob(row.to_vec())]),
                )
                .await?;
            if let Some(record) = result.next().await? {
                let fields = record.get::<Vec<u8>>(0)?;
                return Ok((!fields.is_empty()).then_some(fields));
            }
        }
        Ok(None)
    }
    pub(super) async fn replay(
        &self,
        request: ReplayRequest,
        sets: &mut Sets,
        ledger: &mut identity::IdentityLedger,
    ) -> Result<Option<i64>, Error> {
        let ReplayRequest {
            scope,
            id,
            overlay,
            target,
            after,
            through,
            limit,
            mode,
        } = request;
        let records = collect_rows(
            self.conn
                .query(
                    if mode == ReplayMode::Rows {
                        ROW_REPLAY_SQL
                    } else {
                        "SELECT a.position,o.header,o.body,o.status FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>? AND a.position<=? ORDER BY a.position LIMIT ?"
                    },
                    bindings(vec![
                        SqlValue::Integer(id),
                        SqlValue::Integer(after),
                        SqlValue::Integer(through),
                        SqlValue::Integer(limit as i64),
                    ]),
                )
                .await?,
        )
        .await?;
        #[cfg(feature = "qualification")]
        self.flusher
            .measurements
            .work(super::lock::WorkUnit::ReplayedFrame, records.len() as u64);
        let mut last = None;
        let finalized = self.seal_finalized(scope).await?;
        let mut paths = tips::SealPaths::new(target);
        let mut workspace = tips::SealPaths::new(self.workspace.tip);
        for record in records {
            let [
                SqlValue::Integer(position),
                SqlValue::Blob(header),
                SqlValue::Blob(body),
                SqlValue::Text(status),
            ] = record.as_slice()
            else {
                return Err(Error::Corrupt(
                    "an applied operation after the checkpoint is not retained".into(),
                ));
            };
            let frame = self.chained_frame(header.clone(), body.clone()).await?;
            let operation = frame.operation_ref()?;
            let e = &operation.header.extensions;
            let visible = match self.graphs.get(&scope.domain) {
                Some(graph) => {
                    let path = paths.path::<A>(graph, e.tip)?;
                    path.admits(
                        e.author(&operation.header.public_key)
                            .ok_or_else(|| denied("node author missing"))?,
                        e.author_sequence,
                    )?
                }
                None => true,
            };
            if !self.replay_eligible_on(
                status,
                operation,
                self.rebuilding_tip,
                (e.scope.domain == scope.domain).then_some(if target == self.workspace.tip {
                    &mut paths
                } else {
                    &mut workspace
                }),
            )? || !visible
            {
                last = Some(*position);
                continue;
            }
            if self
                .manifest_of_tip(operation.header.extensions.tip)
                .and_then(|manifest| self.known(manifest))
                .is_err()
                || !self
                    .dependencies_ready(&frame, &BTreeSet::new(), None)
                    .await?
            {
                return Err(denied("applied encrypted dependency missing"));
            }
            let payload = self.row_payload(&frame)?;
            if operation.header.extensions.scope != scope {
                return Err(denied("replay scope mismatch"));
            }
            let writes = restore::replay_changes(scope, &payload)?;
            let mut created = false;
            if mode == ReplayMode::Rows {
                *ledger = self
                    .row_replay_ledger(
                        scope,
                        id,
                        position
                            .checked_sub(1)
                            .ok_or_else(|| Error::Corrupt("applied position underflow".into()))?,
                        target,
                    )
                    .await?;
            }
            let entry = ledger.clone();
            let mut identities = BTreeSet::new();
            let path_fields =
                self.path_fields_to(scope.domain, operation.header.extensions.tip, target)?;
            let live_fields = if target == self.workspace.tip {
                None
            } else {
                Some(self.path_fields(scope.domain, operation.header.extensions.tip)?)
            };
            let prior = self.receipt_of(operation.hash).await?;
            if let Some((_, receipt)) = &prior {
                self.check_frame_receipt(receipt, &frame, writes, &payload)
                    .await?;
            }
            let allocation = match mode {
                ReplayMode::Mint | ReplayMode::Rows => self.optional_allocation_of(scope).await?,
                ReplayMode::Check => self.allocation_binding(scope).await?,
            };
            let allocation_marks = match allocation {
                Some((_, allocation)) => self.identity_marks(allocation).await?,
                None => Vec::new(),
            };
            let mut snapshot = identity::receipts::BirthSnapshot {
                permanent: self.identity_marks(scope).await?,
                own: self.own_marks(scope).await?,
                allocation: allocation_marks,
                ledger: entry,
                summary: self.summary_marks(scope).await?,
                receipt: prior,
                claims: Default::default(),
            };
            let mut changed = BTreeSet::new();
            for (ordinal, write) in writes.iter().enumerate() {
                let Some(write) = path_fields.current(write) else {
                    continue;
                };
                let live = match &live_fields {
                    Some(fields) => fields.project(&write),
                    None => Some(write.clone()),
                };
                let row = match &live {
                    Some(live) => self.storage_row(&live.change)?,
                    None => write.change.row,
                };
                if mode == ReplayMode::Rows {
                    let mut selected = self
                        .conn
                        .query(
                            "SELECT 1 FROM secure_finalization_rows WHERE scope=? AND row=?",
                            bindings(vec![SqlValue::Integer(id), SqlValue::Blob(row.to_vec())]),
                        )
                        .await?;
                    if selected.next().await?.is_none() {
                        continue;
                    }
                }
                let old = self.replay_row(overlay, id, row).await?;
                let current: Option<Materialized> = self.optional_record(old.as_deref()).await?;
                let carried = payload.carried(&write.change.row);
                let identity = if write.change.before.is_none() {
                    live.as_ref()
                        .map(|live| self.app.row_identity(&live.change))
                        .transpose()
                        .map_err(|message| denied(&message))?
                        .flatten()
                } else {
                    None
                };
                let mut restoration = None;
                let mut observation = None;
                if let Some(identity) = identity {
                    if !identities.insert(identity) {
                        return Err(denied("forged row author or reused identity sequence"));
                    }
                    let (signer, provenance) = match carried {
                        Some(carried) => (carried.proof.signer()?, carried.proof.provenance()?),
                        None => (
                            operation.header.public_key,
                            payload
                                .proof(&write.change.row)
                                .ok_or_else(|| denied("numeric birth requires a creation proof"))?
                                .provenance()?,
                        ),
                    };
                    match self
                        .classify_birth(
                            allocation.ok_or_else(|| {
                                Error::Corrupt("applied identity allocation missing".into())
                            })?,
                            &mut snapshot,
                            identity::receipts::BirthInput {
                                frame: operation.hash,
                                ordinal: ordinal as u8,
                                identity,
                                provenance,
                                signer,
                                author: operation
                                    .header
                                    .extensions
                                    .author(&operation.header.public_key),
                                carried: carried.is_some(),
                                existing: current.is_some(),
                                finalized,
                                target,
                                first: false,
                            },
                        )
                        .await?
                    {
                        identity::receipts::BirthClass::Suppressed(_) => continue,
                        identity::receipts::BirthClass::Restore(grant) => restoration = Some(grant),
                        identity::receipts::BirthClass::Exact => {}
                        identity::receipts::BirthClass::Observe(record) => {
                            observation = Some(record)
                        }
                        identity::receipts::BirthClass::Created
                        | identity::receipts::BirthClass::Carried => {
                            return Err(Error::Corrupt("replay cannot first-admit a birth".into()));
                        }
                    }
                }
                let ceiling = Stamp {
                    clock: operation.header.timestamp,
                    author: writer(&operation.header.public_key),
                    sequence: operation.header.extensions.author_sequence,
                };
                if restoration.is_some() {
                    let checked = async {
                        self.check_write(&write, scope, &mut changed).await?;
                        self.app
                            .validate_changes(std::slice::from_ref(&write.change))
                            .map_err(|message| denied(&message))?;
                        let proof = payload
                            .proof(&write.change.row)
                            .ok_or_else(|| denied("numeric birth requires a creation proof"))?;
                        proof.verify(
                            self.config.publisher,
                            self.manifest_of_tip(operation.header.extensions.tip)?,
                            scope.table,
                            identity
                                .ok_or_else(|| Error::Corrupt("restoration identity".into()))?,
                            &ceiling,
                            self.whole_tables_at(
                                self.manifest_of_tip(operation.header.extensions.tip)?,
                            )?
                            .as_ref(),
                        )?;
                        if proof.stamp() != &ceiling {
                            return Err(denied("birth proof must name its creating frame stamp"));
                        }
                        Ok::<_, Error>(())
                    }
                    .await;
                    match checked {
                        Ok(()) => {}
                        Err(error) if identity::receipts::semantic_refusal(&error) => continue,
                        Err(error) => return Err(error),
                    }
                }
                if let Some(carried) = carried {
                    if payload.membership().is_none() {
                        return Err(denied("a move or follow requires a transaction bundle"));
                    }
                    self.check_carried(&write, carried, &ceiling)?;
                }
                if let Some(live) = &live
                    && self
                        .app
                        .row_partition(&live.change)
                        .map_err(|error| denied(&error))?
                        .as_ref()
                        != self.authenticated_partition(scope)?
                {
                    return Err(denied("replayed row differs from its partition"));
                }

                if finalized
                    && ((write.change.before.is_some() && current.is_none())
                        || (write.change.before.is_none() && current.is_some()))
                {
                    continue;
                }
                created |= current.is_none();
                let prior = current
                    .as_ref()
                    .map(|record| Ok::<_, Error>((encode(record)?, record.deleted)))
                    .transpose()?;
                let (_, mut record) = apply::merge_row(
                    &write,
                    current,
                    operation,
                    payload.carried(&write.change.row),
                )?;
                if write.change.before.is_none() && payload.carried(&write.change.row).is_none() {
                    record.proof = payload
                        .proof(&write.change.row)
                        .map(moves::CreationProof::stored)
                        .transpose()?;
                }
                record.key = Some(write.change.row);
                record.identity = live
                    .as_ref()
                    .map(|live| self.app.row_identity(&live.change))
                    .transpose()
                    .map_err(|message| denied(&message))?
                    .flatten();
                if let Some(grant) = restoration {
                    let actual = RowChange {
                        scope,
                        row: write.change.row,
                        before: None,
                        after: Some(record.fields.clone()),
                    };
                    if self
                        .app
                        .validate_changes(std::slice::from_ref(&actual))
                        .is_err()
                    {
                        continue;
                    }
                    if mode == ReplayMode::Check {
                        return Err(Error::Corrupt(
                            "an eligible restoration has no grant".into(),
                        ));
                    }
                    self.put_identity_mark(
                        scope,
                        &IdentityMark {
                            author: grant.identity.writer(),
                            signer: operation.header.public_key,
                            sequence: grant.identity.sequence(),
                        },
                        identity::Raise::Own,
                    )
                    .await?;
                    self.append_admission(identity::receipts::EntryKind::Restoration(grant))
                        .await?;
                }
                if let Some(observation) = observation {
                    if mode == ReplayMode::Check {
                        return Err(Error::Corrupt(
                            "an eligible carry has no observation".into(),
                        ));
                    }
                    self.append_admission(identity::receipts::EntryKind::CarryObservation(
                        observation,
                    ))
                    .await?;
                }
                let new = match mode {
                    ReplayMode::Mint | ReplayMode::Rows => {
                        if let Some(proof) = payload
                            .carried(&write.change.row)
                            .map(|carried| &carried.proof)
                            .or_else(|| payload.proof(&write.change.row))
                            .filter(|_| record.proof.is_some())
                        {
                            self.keep_bindings(proof).await?;
                        }
                        self.encode_record(&record).await?
                    }
                    ReplayMode::Check => self.encode_existing_record(&record).await?,
                };
                sets.replace_encoded(
                    &row,
                    prior
                        .as_ref()
                        .map(|(bytes, deleted)| (bytes.as_slice(), *deleted)),
                    (&encode(&record)?, record.deleted),
                );
                self.conn
                    .execute(
                        format!("INSERT OR REPLACE INTO {} VALUES(?,?,?)", overlay.table()),
                        bindings(vec![
                            SqlValue::Integer(id),
                            SqlValue::Blob(row.to_vec()),
                            SqlValue::Blob(new),
                        ]),
                    )
                    .await?;
            }
            if created {
                sets.create(operation.hash, operation.header.timestamp);
                if matches!(overlay, Overlay::Build) {
                    self.put_stub(operation.hash, id, operation.header.timestamp, true)
                        .await?;
                }
            }
            for birth in self.payload_birth_marks(&frame, &payload)? {
                if !birth.carried {
                    ledger.merge(birth.mark)?;
                }
            }
            last = Some(*position);
        }
        Ok(last)
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn set_retention_policy(
        &self,
        scope: ResourceScope,
        policy: RetentionPolicy,
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        if policy.required.len() > 64
            || policy.behind.len() > 64
            || policy.copies > 64
            || policy.required.contains(&rocky_credentials::PeerId::of(
                inner.config.node.public_key(),
            ))
        {
            return Err(denied("invalid retention policy"));
        }
        if !inner.local_grants(now()?)?.iter().any(|grant| {
            grant.scope == scope
                && grant.rows == RowSelection::All
                && (grant.rights.contains(&Right::Read) || grant.rights.contains(&Right::Custody))
        }) {
            return Err(denied("retention configuration denied"));
        }
        let values = [encode(&scope)?, encode(&policy)?];
        transaction!(inner, |inner| {
            inner
                .conn
                .execute(
                    "INSERT INTO secure_retention VALUES(?,?) ON CONFLICT(scope) DO UPDATE SET policy=excluded.policy",
                    values.clone(),
                )
                .await?;
            Ok(())
        })
    }
    pub async fn retention_policy(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<RetentionPolicy>, Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .retention_policy(scope)
            .await
    }
    pub async fn retention_limits(&self) -> RetentionLimits {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .limits
    }
    pub async fn retained_bytes(&self) -> Result<u64, Error> {
        Ok(self
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .retained()
            .await?
            .1)
    }
    pub async fn set_retention_limits(&self, limits: RetentionLimits) -> Result<(), Error> {
        if limits.hard_bytes == 0 {
            return Err(denied("invalid retention limits"));
        }
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .limits = limits;
        Ok(())
    }
    pub async fn history_usage(&self) -> Result<HistoryUsage, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut usage = inner.conn.query(
            "SELECT bytes,
            (SELECT coalesce(sum(length(header)+length(hash)+length(domain)+length(author)+length(scope)),0) FROM secure_placements),
            (SELECT coalesce(sum(length(hash)+length(scope)+length(author)+length(signer)+length(tip)),0) FROM secure_position_sources),
            (SELECT coalesce(sum(length(digest)+length(chain)),0) FROM secure_chains),
            (SELECT coalesce(sum(length(digest)+length(statement)),0) FROM secure_tip_statements),
            (SELECT coalesce(sum(length(seal)+length(row)+length(image)),0) FROM secure_replayed_seal_rows)
            FROM secure_retained WHERE id=1", ()).await?;
        let row = usage
            .next()
            .await?
            .ok_or_else(|| Error::Corrupt("retained history counters".into()))?;
        Ok(HistoryUsage {
            operations: row.get::<i64>(0)? as u64,
            placements: row.get::<i64>(1)? as u64,
            position_sources: row.get::<i64>(2)? as u64,
            credentials: row.get::<i64>(3)? as u64,
            tip_statements: row.get::<i64>(4)? as u64,
            seal_rows: row.get::<i64>(5)? as u64,
        })
    }
    pub async fn retention_usage(&self) -> Result<RetentionUsage, Error> {
        let inner = self.inner.lock(crate::replica::Class::Interactive).await;
        Ok(RetentionUsage {
            budgeted_bytes: inner.budgeted_bytes().await?,
            hard_bytes: inner.limits.hard_bytes as u64,
            relief_requested: inner.relieved < *inner.history_relief.borrow(),
        })
    }
    pub async fn relief_requests(&self) -> ReliefRequests {
        *self
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .history_relief
            .borrow()
    }
    pub async fn checkpoint_status(&self, scope: ResourceScope) -> Result<CheckpointStatus, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut status = CheckpointStatus {
            checkpoint: None,
            uncovered: 0,
            covered: 0,
            pending: 0,
            pruned_prefix: vec![],
            retained_bytes: inner.retained().await?.1,
            maintenance_error: inner.maintenance_error.clone(),
        };
        let pending = collect_rows(
            inner
                .conn
                .query(
                    "SELECT COUNT(*) FROM secure_operations WHERE scope=? AND status='pending'",
                    [encode(&scope)?],
                )
                .await?,
        )
        .await?;
        if let Some([SqlValue::Integer(count)]) = pending.first().map(Vec::as_slice) {
            status.pending = *count as u64;
        }
        let Some(id) = inner.find_scope_id(scope).await? else {
            return Ok(status);
        };
        let verified = inner.checkpoint_record(id, true).await?;
        let position = verified.as_ref().map_or(0, |record| record.position);
        status.checkpoint = verified.and_then(|record| record.signed);
        let counts = collect_rows(
            inner
                .conn
                .query(
                    "SELECT COALESCE(SUM(position>?),0),COALESCE(SUM(position<=?),0) FROM secure_applied WHERE scope=?",
                    [position, position, id],
                )
                .await?,
        )
        .await?;
        if let Some([SqlValue::Integer(uncovered), SqlValue::Integer(covered)]) =
            counts.first().map(Vec::as_slice)
        {
            status.uncovered = *uncovered as u64;
            status.covered = *covered as u64;
        }
        status.pruned_prefix = inner.pruned_logs(id).await?;
        Ok(status)
    }
    pub async fn lookup_mutation(&self, handle: Commitment) -> Result<Option<Hash>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut result = inner
            .conn
            .query(
                "SELECT hash FROM secure_handles WHERE handle=?",
                [handle.to_vec()],
            )
            .await?;
        let hash = match result.next().await? {
            Some(row) => hash_of(&row.get::<Vec<u8>>(0)?)?,
            None => return Ok(None),
        };
        drop(result);
        Ok(Some(hash))
    }
    #[cfg(test)]
    pub(crate) async fn verify_checkpoint_at_for_test(
        &self,
        signed: &SignedCheckpoint,
        time: u64,
    ) -> Result<(), Error> {
        signed.verify_authority(
            &*self.inner.lock(crate::replica::Class::Background).await,
            time,
        )
    }
    #[cfg(test)]
    pub(crate) async fn maintain_checkpoint_for_test(&self, scope: ResourceScope) {
        self.maintain_scopes([scope].into()).await;
    }
    #[cfg(test)]
    pub(crate) async fn inject_stage_fault(&self, stage: Stage, skip: usize) {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .stage_fault = Some((stage, skip));
    }
    #[cfg(test)]
    #[cfg_attr(
        target_family = "wasm",
        expect(
            dead_code,
            reason = "Process-exit injection is exercised only by native crash tests."
        )
    )]
    pub(crate) async fn inject_stage_exit(&self, stage: Stage, skip: usize) {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.stage_fault = Some((stage, skip));
        inner.stage_exit = true;
    }
}

#[cfg(test)]
mod sealed_outcome_tests {
    use super::*;
    use rocky_core::replay::DropReason;

    fn stamp(clock: u64) -> Stamp {
        Stamp {
            clock,
            author: WriterId::from_bytes([1; 32]),
            sequence: clock,
        }
    }
    fn dropped(clock: u64, reason: DropReason, violation: Option<&str>) -> SealedTransaction {
        SealedTransaction {
            stamp: stamp(clock),
            transaction: [clock as u8; 32],
            outcome: SealedOutcome::Dropped {
                reason,
                violation: violation.map(str::to_owned),
            },
        }
    }
    fn full(from: u64) -> Vec<SealedTransaction> {
        (from..from + MAX_SEALED_OUTCOMES as u64)
            .map(|clock| dropped(clock, DropReason::Admission, None))
            .collect()
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn sealed_outcomes_refuse_a_list_no_replica_produces() {
        let valid = SealedOutcomes {
            listed: vec![
                dropped(1, DropReason::Constraint, Some("fk_owner")),
                dropped(2, DropReason::Admission, None),
            ],
            horizon: None,
        };
        assert!(valid.check().is_ok());
        let unordered = SealedOutcomes {
            listed: vec![
                dropped(2, DropReason::Admission, None),
                dropped(1, DropReason::Admission, None),
            ],
            horizon: None,
        };
        assert!(unordered.check().is_err());
        let horizon_below_the_bound = SealedOutcomes {
            listed: vec![dropped(5, DropReason::Admission, None)],
            horizon: Some(stamp(1)),
        };
        assert!(horizon_below_the_bound.check().is_err());
        let full_with_horizon = SealedOutcomes {
            listed: full(10),
            horizon: Some(stamp(9)),
        };
        assert!(full_with_horizon.check().is_ok());
        let horizon_past_the_list = SealedOutcomes {
            listed: full(10),
            horizon: Some(stamp(10)),
        };
        assert!(horizon_past_the_list.check().is_err());
        let violation_without_a_constraint = SealedOutcomes {
            listed: vec![dropped(1, DropReason::Admission, Some("fk_owner"))],
            horizon: None,
        };
        assert!(violation_without_a_constraint.check().is_err());
        let long_violation = SealedOutcomes {
            listed: vec![dropped(
                1,
                DropReason::Restricted,
                Some(&"v".repeat(MAX_SEALED_VIOLATION + 1)),
            )],
            horizon: None,
        };
        assert!(long_violation.check().is_err());
        let too_many = SealedOutcomes {
            listed: [full(10), vec![dropped(10_000, DropReason::Admission, None)]].concat(),
            horizon: None,
        };
        assert!(too_many.check().is_err());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn an_unlisted_covered_transaction_applied_unless_at_or_before_the_horizon() {
        let outcomes = SealedOutcomes {
            listed: full(10),
            horizon: Some(stamp(5)),
        };
        let listed = &outcomes.listed[0];
        assert_eq!(
            outcomes.of(&listed.stamp, &listed.transaction),
            Some(Some(&listed.outcome))
        );
        assert_eq!(outcomes.of(&listed.stamp, &[0; 32]), None);
        assert_eq!(outcomes.of(&stamp(5), &[5; 32]), None);
        assert_eq!(outcomes.of(&stamp(6), &[6; 32]), Some(None));
        assert_eq!(outcomes.of(&stamp(10_000), &[0; 32]), Some(None));
    }
}
