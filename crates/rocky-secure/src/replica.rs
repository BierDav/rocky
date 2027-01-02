mod abandoned_writes;
mod admission;
mod locked_commit;
pub(crate) use locked_commit::LockedCommit;
mod live_publication;
pub(crate) mod lock;
mod maintenance;
mod membership;
pub use membership::MembershipRevision;
mod wal;
#[cfg(any(test, feature = "qualification"))]
pub use lock::LockMeasurements;
pub(crate) use lock::{Class, Guard, ReplicaLock};
#[cfg(feature = "qualification")]
pub use lock::{HolderMeasurements, Measurements, with_measurement_connection};
#[cfg(all(test, not(target_family = "wasm")))]
pub(crate) use wal::{Hold, Passive};
mod applied_before;
mod apply;
mod author;
mod authority;
pub use authority::{read_authority_entry, remove_authority_entry, write_authority_entry};
mod blockers;
mod bulk;
pub use bulk::{MigrationMembership, MigrationStorage};
pub(super) mod bundle;
mod chains;
pub(crate) mod checkpoint;
mod compaction;
mod crypto;
#[cfg(test)]
pub(crate) use compaction::DEVICE_CREDENTIAL_EXPIRED;
#[cfg(all(test, not(target_family = "wasm")))]
pub(crate) use compaction::LEFT_OUT_OF_BASE;
pub(crate) use compaction::UnlistedRepair;
pub use compaction::{
    AwaitedDevice, CompactReport, CompactionStatus, FrameReplay, SealRebootstrap, UnlistedCandidate,
};
#[cfg(test)]
pub(crate) use compaction::{LISTING_SCANS, TABLES_WITH_UNPROVEN_CUTS};
#[cfg(test)]
pub(crate) use compaction::{VERDICT_CONTRADICTED, VERDICT_WAITS};
#[cfg(test)]
pub(crate) use replay::KEY_WAITS;
#[cfg(any(test, feature = "qualification"))]
mod crash;
#[cfg(any(test, feature = "qualification"))]
pub use crash::CrashPoint;
mod elsewhere;
mod file;
mod frontiers;
pub(crate) mod generation;
mod left_out_heads;
pub use file::ReplicaFile;
mod schemas;
mod staging;
mod statistics;
pub(crate) mod sync_roots;
pub use staging::SchemaStage;
mod inplace;
pub use schemas::{
    InstalledTipSchema, PendingSchema, SchemaConfig, installed_tip_schema,
    last_in_place_switch_changes,
};
pub(super) mod group;
pub(crate) mod headers;
mod held;
#[cfg(test)]
pub(crate) use held::STEPS_OF_THE_CHECK;
mod held_seals;
pub use held_seals::HeldSeal;
mod author_sets;
mod holdings;
mod identity;
#[cfg(all(test, not(target_family = "wasm")))]
pub(crate) use identity::COMPARES_LEDGERS;
mod incoming;
mod intents;
#[cfg(test)]
pub(crate) use intents::LATEST_APPLIED_PER_AUTHOR;
mod keys;
mod lanes;
pub use lanes::{LaneAlerts, PeerRegression, StoreSuperseded};
mod metadata;
pub(crate) mod migrate;
pub(crate) mod moves;
mod partition;
mod placements;
pub(super) mod positions;
mod records;
#[cfg(test)]
pub(crate) use records::INTERNED;
mod stamp_authors;
pub(crate) use partition::PartitionOffer;
pub use partition::created_name;
pub(crate) use placements::PlacementAnswer;
pub use placements::{MAX_PLACEMENTS, Placement, PlacementPage, PlacementRequest};
pub(crate) mod publication;
mod quarantine;
mod queries;
mod reads;
#[cfg(test)]
pub(crate) use reads::EARLIEST_PENDING_PER_AUTHOR;
mod rebuild;
mod recovery;
mod removal;
pub(crate) mod replay;
pub use removal::{local_row_counts, local_table_digests};
pub use replay::DependencyNode;
#[cfg(any(test, feature = "qualification"))]
pub use replay::PrunedPosition;
use replay::Rebuilding;
pub use replay::SchemaDrop;
pub use replay::outcomes::OutcomeDivergence;
mod restore;
mod revoked_heads;
pub(super) mod roles;
mod session;
mod sql;
mod tip_observation;
pub use tip_observation::{
    EarlierEpochWrites, NewlySealed, PeerScopeFrontier, SealContents, TipDevice,
    TipNodeObservation, TipObservation,
};
pub(crate) mod tips;
pub use tips::{LineNode, MigrationPending, TipCandidate, TipStatement};
mod typed;
mod unreadable;
mod workspace;

#[cfg(test)]
tokio::task_local! {
    pub(crate) static DEFER_FRAME: Hash;
}
#[cfg(test)]
thread_local! {
    static HELD_AT_ONCE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static COMPACTED_TO: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
pub(crate) fn compacted_to() {
    COMPACTED_TO.with(|compacted| compacted.set(compacted.get() + 1));
}
#[cfg(test)]
pub(crate) fn take_compacted_to() -> usize {
    COMPACTED_TO.with(|compacted| compacted.replace(0))
}
#[cfg(test)]
pub(crate) fn held_at_once(records: usize) {
    HELD_AT_ONCE.with(|held| held.set(held.get().max(records)));
}
#[cfg(test)]
pub(crate) fn take_held_at_once() -> usize {
    HELD_AT_ONCE.with(|held| held.replace(0))
}
use super::store::{SCHEMA, TransactionStore};
use super::wire::{Chain, Extensions, Membership, ROW_FORMAT, RowPayload, author, decrypt};
use super::*;
use crate::writer::{WriterId, stored_writer, writer, writer_key, writer_value};
use crate::{
    database::DatabaseOwner,
    scoped_connection::ScopedConnection,
    storage::{bindings, collect_rows, retryable, rows},
};
#[cfg(test)]
pub(crate) use admission::MAX_REMEMBERED_PEERS;
pub use admission::MAX_UNCONFIGURED_PEERS;
pub use bundle::{MAX_BUNDLE_BYTES, MAX_BUNDLE_FRAMES, MAX_BUNDLE_ROWS, ROWS_PER_FRAME};
pub use checkpoint::{
    AuditReport, CheckpointPage, CheckpointState, CheckpointStatement, CheckpointStatus,
    CoveredMark, CustodySummary, HistoryUsage, LeftOutLog, LogPosition, MAX_SEALED_OUTCOMES,
    PruneBlock, PruneReport, PrunedPage, RebootstrapReport, ReliefRequests, ReplicaDiverged,
    RetentionLimits, RetentionPolicy, RetentionUsage, SealedOutcome, SealedOutcomes,
    SealedTransaction, SetSummary, SignedCheckpoint,
};
pub use generation::{EngineStatus, GenerationStatus};
pub use held::{CurrentValue, HeldChange, HeldField, HeldIntent, HeldKind, HeldRow, SignedVoid};
pub(crate) use held::{HeldStep, HeldTokens, HeldWalk};
pub use migrate::ProjectionPlan;
use p2panda_core::validate_backlink;
use p2panda_store::operations::LocalOperationStore;
#[cfg(feature = "qualification")]
pub use publication::CHUNK_PAGES;
pub use publication::{PUBLICATION_CHUNK_BUNDLES, Publication};
use rocky_core::{
    Blocker, BlockerKind, ClearsBy, Commitment, MAX_CLOCK_AHEAD, ResourceScope, Right,
    RowApplication, RowChange, RowFields, RowSelection, RowWrite, SqlValue, TipId, WaitReason,
};
pub use roles::{FrontierLog, RangePage, ReplicaRole, RoleConfig, ScopeFrontier, StateAdvice};
use serde::{Deserialize, Serialize};
pub use session::{SecureSession, SecureTransaction, SessionStatus, UpdateMode};
#[cfg(any(test, feature = "test-support"))]
pub use sql::ManualLeaseClock;
pub use sql::{SecureCommit, SecureRows, SecureSql};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::watch;

#[derive(Clone)]
pub struct KeyMaterial {
    pub scope: ResourceScope,
    pub generation: rocky_core::KeyEpoch,
    pub key: [u8; 32],
}
impl KeyMaterial {
    pub fn new(scope: ResourceScope, generation: u64, key: [u8; 32]) -> Self {
        Self {
            scope,
            generation: rocky_core::KeyEpoch::new(generation, &key),
            key,
        }
    }
    pub fn at(scope: ResourceScope, generation: rocky_core::KeyEpoch, key: [u8; 32]) -> Self {
        Self {
            scope,
            generation,
            key,
        }
    }
}
pub struct SecureConfig {
    pub publisher: PublicKey,
    pub manifest: SignedManifest,
    pub revocations: RevocationSet,
    pub node: PrivateKey,
    pub credentials: CredentialChain,
    pub keys: Vec<KeyMaterial>,
}
pub struct OpenConfig {
    security: SecureConfig,
    table_scopes: Option<Vec<ResourceScope>>,
    lease_clock: sql::LeaseClock,
    page_cache: PageCache,
    newest_copy: bool,
    lists_checkpoints: bool,
}
impl From<SecureConfig> for OpenConfig {
    fn from(security: SecureConfig) -> Self {
        Self {
            security,
            table_scopes: None,
            lease_clock: sql::LeaseClock::Wall,
            page_cache: PageCache::default(),
            newest_copy: true,
            lists_checkpoints: false,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageCache {
    mebibytes: std::num::NonZeroU16,
}
impl PageCache {
    pub const fn mebibytes(mebibytes: std::num::NonZeroU16) -> Self {
        Self { mebibytes }
    }
    fn kibibytes_per_schema(self) -> i64 {
        i64::from(self.mebibytes.get()) * 1024 / 2
    }
}
impl Default for PageCache {
    fn default() -> Self {
        Self::mebibytes(
            std::num::NonZeroU16::new(group::CACHE_MIB).unwrap_or(std::num::NonZeroU16::MIN),
        )
    }
}
impl SecureConfig {
    pub fn with_table_scopes(self, scopes: Vec<ResourceScope>) -> OpenConfig {
        OpenConfig {
            table_scopes: Some(scopes),
            ..self.into()
        }
    }
}
impl OpenConfig {
    pub fn with_page_cache(self, page_cache: PageCache) -> Self {
        Self { page_cache, ..self }
    }
    pub fn listing_checkpoints(self, lists_checkpoints: bool) -> Self {
        Self {
            lists_checkpoints,
            ..self
        }
    }
    pub fn possibly_restored(self) -> Self {
        Self {
            newest_copy: false,
            ..self
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_manual_lease_clock(self, clock: &ManualLeaseClock) -> Self {
        Self {
            lease_clock: clock.lease_clock(),
            ..self
        }
    }
    fn whole_tables(
        &self,
        manifest: &rocky_core::ApplicationManifest,
    ) -> Result<rocky_credentials::WholeTables, Error> {
        match &self.table_scopes {
            Some(scopes) => {
                rocky_credentials::WholeTables::new(manifest, scopes).map_err(credential)
            }
            None => config_tables(&self.security, manifest),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveStatus {
    Custody,
    PendingDependencies,
    MissingKey,
    Applied,
    Held,
    Duplicate,
    Rejected,
    Pruned,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Companion {
    Present(RowFields),
    Unavailable,
    Deleted,
}
#[derive(Clone, Debug)]
pub struct SavedRow {
    pub row: Commitment,
    pub key: BTreeMap<String, SqlValue>,
    pub values: Option<BTreeMap<String, SqlValue>>,
    pub present: bool,
}
#[derive(Clone, Debug)]
pub struct SecureSnapshot {
    pub revision: u64,
    pub rows: BTreeMap<Commitment, RowFields>,
    pub complete: bool,
}
#[derive(Clone, Debug)]
pub struct SecurePage {
    pub revision: u64,
    pub rows: BTreeMap<Commitment, RowFields>,
    pub complete: bool,
    pub next: Option<Commitment>,
}
pub const MAX_SNAPSHOT_ROWS: usize = 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 1024 * 1024;
const PAGE_CHUNK: usize = 256;
const OPENED_COMMIT: u64 = 1;
const OPENED_DURABLE: u64 = 0;
const _: () = assert!(
    OPENED_COMMIT > OPENED_DURABLE,
    "a reopened file may hold commits a crashed process never flushed, so its first commit starts ahead of the durable mark"
);
#[derive(Clone, Debug)]
pub struct CiphertextPage {
    pub frames: Vec<EncryptedFrame>,
    pub next: Option<Hash>,
    pub pruned: Vec<ResourceScope>,
    pub voids: Vec<SignedVoid>,
}
pub(crate) use rocky_core::SecureStamp as Stamp;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct AuthorKey(#[serde(with = "serde_bytes")] [u8; 32]);
impl AuthorKey {
    fn key(&self) -> Result<PublicKey, Error> {
        PublicKey::from_bytes(&self.0).map_err(|_| Error::Corrupt("author key".into()))
    }
}
impl From<PublicKey> for AuthorKey {
    fn from(key: PublicKey) -> Self {
        Self(*key.as_bytes())
    }
}

type DecodedCheckpoints = HashMap<(i64, bool), (Vec<u8>, SignedCheckpoint)>;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Materialized {
    proof: Option<moves::StoredProof>,
    #[serde(with = "serde_bytes")]
    moved_from: Option<Vec<u8>>,
    #[serde(with = "byte_fields")]
    fields: RowFields,
    #[serde(with = "byte_keys")]
    stamps: BTreeMap<Commitment, Stamp>,
    authors: stamp_authors::Authors,
    deleted: bool,
    creation: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<rocky_core::RowIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_bytes")]
    key: Option<Commitment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created: Option<Stamp>,
}
mod byte_keys {
    use super::*;
    pub(super) fn serialize<S: serde::Serializer, V: Serialize>(
        map: &BTreeMap<Commitment, V>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_map(
            map.iter()
                .map(|(key, value)| (serde_bytes::Bytes::new(key), value)),
        )
    }
    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>, V: Deserialize<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<Commitment, V>, D::Error> {
        let map = BTreeMap::<serde_bytes::ByteArray<32>, V>::deserialize(deserializer)?;
        Ok(map
            .into_iter()
            .map(|(key, value)| (key.into_array(), value))
            .collect())
    }
}
mod byte_fields {
    use super::*;
    pub(super) fn serialize<S: serde::Serializer>(
        fields: &RowFields,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_map(
            fields
                .iter()
                .map(|(key, value)| (serde_bytes::Bytes::new(key), serde_bytes::Bytes::new(value))),
        )
    }
    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<RowFields, D::Error> {
        let map = BTreeMap::<serde_bytes::ByteArray<32>, serde_bytes::ByteBuf>::deserialize(
            deserializer,
        )?;
        Ok(map
            .into_iter()
            .map(|(key, value)| (key.into_array(), value.into_vec()))
            .collect())
    }
}
type AppliedHead = (Hash, p2panda_core::Header<Extensions>);
type AppliedHeads = HashMap<ResourceScope, (TipId, Vec<AppliedHead>)>;

struct ImportSource {
    checkpoint: Commitment,
    peer: PublicKey,
}

pub(super) struct Inner<A> {
    pub(super) conn: Arc<ScopedConnection>,
    pub(super) app: Arc<A>,
    pub(super) config: SecureConfig,
    pub(super) chain: Chain,
    chains: std::sync::Mutex<HashMap<Commitment, Chain>>,
    crypto: Arc<crypto::Cache>,
    whole_tables: rocky_credentials::WholeTables,
    decoded_checkpoints: std::sync::Mutex<DecodedCheckpoints>,
    tip_frontiers: std::sync::Mutex<frontiers::Frontiers>,
    applied_heads: std::sync::Mutex<AppliedHeads>,
    latest_replayed_clock: std::sync::Mutex<Option<u64>>,
    pub(crate) readiness: blockers::Readiness,
    position_ranges: positions::PositionRangeCache,
    metadata: metadata::Metadata,
    held_refresh: std::sync::Mutex<BTreeMap<ResourceScope, held::Refreshed>>,
    given_up: std::sync::Mutex<Option<tip_observation::GivenUp>>,
    unrelieved: Option<compaction::Unrelieved>,
    author_sets: std::sync::Mutex<author_sets::Cache>,
    record_dictionary: std::sync::Mutex<records::Dictionary>,
    seeded_ledgers: std::sync::Mutex<Option<identity::SeededLedgers>>,
    #[cfg(test)]
    frontier_headers: std::sync::Mutex<tips::StoredHeaders>,
    migration_syntax: std::sync::Mutex<bulk::syntax::StoredDescriptorSyntax>,
    #[cfg(test)]
    pub(crate) replayed_transactions: AtomicU64,
    #[cfg(test)]
    pub(crate) alignment_visits: AtomicU64,
    pub(crate) alignment_rows: AtomicU64,
    #[cfg(test)]
    pub(crate) span_rows: AtomicU64,
    #[cfg(test)]
    pub(crate) finalized_expansions: AtomicU64,
    #[cfg(test)]
    frontier_queries: AtomicU64,
    #[cfg(test)]
    frontier_decodes: AtomicU64,
    #[cfg(test)]
    frontier_author_decodes: AtomicU64,
    #[cfg(test)]
    position_oracles: positions::OracleStats,
    #[cfg(test)]
    pub(crate) compare_finalization: bool,
    #[cfg(test)]
    pub(crate) reference_seal_replays: u64,
    #[cfg(test)]
    pub(crate) finalization_oracle_time: std::time::Duration,
    #[cfg(test)]
    pub(crate) finalization_time: std::time::Duration,
    node_author: Option<identity::NodeAuthor>,
    pub(crate) credential_signer: Option<PrivateKey>,
    unlisted: compaction::UnlistedGate,
    last_copies: compaction::LastCopies,
    quarantine_checkpoint_misses: std::collections::VecDeque<(Commitment, Hash)>,
    partitions: BTreeMap<ResourceScope, rocky_core::PartitionTuple>,
    pub(crate) partition_names: BTreeMap<ResourceScope, rocky_core::PartitionName>,
    pub(super) history: Vec<KeyMaterial>,
    pub(super) manifest: Commitment,
    pub(super) graphs: BTreeMap<rocky_core::Scope, Arc<rocky_credentials::TipGraph>>,
    catalog: BTreeMap<Commitment, rocky_core::ApplicationManifest>,
    path_fields: std::sync::Mutex<BTreeMap<(TipId, TipId), schemas::PathFields>>,
    graph_cache: std::sync::Mutex<tips::GraphCache>,
    listed_tips: Option<tips::ListedTips>,
    decision_path: std::sync::Mutex<replay::DecisionPath>,
    pub(super) workspace: workspace::Workspace,
    line_nodes: BTreeMap<TipId, identity::NodeAuthor>,
    line_node_failure: Option<rocky_core::LineNodeFailure>,
    lanes: std::sync::Mutex<lanes::Lanes>,
    pub(super) definition: rocky_core::ApplicationManifest,
    pub(super) engine: rocky_core::EngineIdentity,
    pub(super) tables: HashSet<Commitment>,
    pub(super) fields: HashSet<Commitment>,
    permission_fields: HashSet<Commitment>,
    domains: HashSet<rocky_core::DomainId>,
    pub(super) revision: u64,
    pub(super) authority: u64,
    authority_moves_on_commit: bool,
    membership_events: watch::Sender<()>,
    tip_inserts: watch::Sender<()>,
    public_tips_on_commit: bool,
    pub(super) authority_events: watch::Sender<u64>,
    recovery_events: watch::Sender<i64>,
    membership_revision: MembershipRevision,
    history_relief: watch::Sender<ReliefRequests>,
    relieved: ReliefRequests,
    rebuilding_tip: bool,
    opening_revocations: Option<RevocationSet>,
    tip_base: bool,
    publishing: bool,
    local: std::sync::Mutex<Option<LocalGrants>>,
    deferred_maintenance: BTreeSet<ResourceScope>,
    statistics_due: u64,
    bootstrap_intent: BTreeSet<ResourceScope>,
    bootstrap_generation: u64,
    waits: BTreeMap<Hash, WaitReason>,
    blocked: incoming::Blocked,
    elsewhere: std::sync::Mutex<elsewhere::Elsewhere>,
    settled: std::sync::Mutex<Option<BTreeSet<Hash>>>,
    #[cfg(test)]
    pending_attempts: u64,
    #[cfg(test)]
    pub(crate) pending_headers_read: AtomicU64,
    ahead: BTreeMap<Hash, (PublicKey, u64)>,
    earlier_epoch: AtomicBool,
    owed_outcomes: Arc<replay::owed::OwedOutcomes>,
    epochs_scanned: Option<TipId>,
    epochs_waiting: Option<tip_observation::EpochsWaiting>,
    rows_written: AtomicU64,
    frames_written: AtomicU64,
    applied_frames: u64,
    pending_pass: incoming::PendingPass,
    follow_pass: moves::FollowPass,
    context_epoch: AtomicU64,
    direct: BTreeSet<ResourceScope>,
    direct_on_commit: BTreeMap<ResourceScope, bool>,
    released_direct: bool,
    #[cfg(any(test, feature = "test-support"))]
    fails_to_settle_once: bool,
    import_sources: BTreeMap<ResourceScope, ImportSource>,
    import_steps: BTreeMap<PublicKey, u64>,
    rederive_marked: std::sync::atomic::AtomicBool,
    unchecked_rules: replay::UncheckedRules,
    rebuilds_waiting_at: Option<(u64, u64)>,
    pragma_free_deferral: replay::PragmaFreeDeferral,
    recompacted: Option<compaction::Recompaction>,
    local_selectors: std::sync::Mutex<Option<LocalSelectors>>,
    pub(super) notifications: watch::Sender<u64>,
    pub(super) frames: watch::Sender<()>,
    pub(super) imported: watch::Sender<u64>,
    wal: PathBuf,
    pub(super) commit: u64,
    pub(super) flusher: Arc<Flusher>,
    changes: u64,
    pub(super) wal_limits: (u64, u64),
    pub(super) limits: RetentionLimits,
    maintenance_error: Option<String>,
    maintenance: maintenance::Pass,
    maintenance_backoff: Option<(u64, u32)>,
    verified_at: BTreeMap<i64, u64>,
    pub(super) known_peers: admission::KnownPeers,
    follow_reports: compaction::FollowReports,
    #[cfg(any(test, feature = "test-support"))]
    own_entries_go_with_their_base: bool,
    finalization_observation: blockers::FinalizationObservation,
    verdict_waits: BTreeMap<rocky_core::Scope, BTreeMap<ResourceScope, Commitment>>,
    checkpoint_exports: checkpoint::ExportLeases,
    #[cfg(any(test, feature = "test-support"))]
    checkpoint_export_change: Option<tokio::sync::oneshot::Sender<()>>,
    #[cfg(test)]
    checkpoint_export_pause: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    #[cfg(test)]
    checkpoint_store_pause: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    #[cfg(test)]
    migration_storage_pause: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    #[cfg(test)]
    header_scan_pause: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    #[cfg(test)]
    held_listing_pause: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    #[cfg(test)]
    held_token_pause: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    base_transition_incremental: BTreeMap<i64, compaction::IncrementalBaseTransition>,
    #[cfg(test)]
    base_prepare_pause: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    #[cfg(test)]
    seal_finalized_hook: Option<Box<dyn FnOnce() + Send + Sync>>,
    #[cfg(test)]
    scope_compaction_hook: Option<(usize, Box<dyn FnOnce() + Send + Sync>)>,
    #[cfg(any(test, feature = "qualification"))]
    compaction_published_hook: Option<Box<dyn FnOnce() + Send + Sync>>,
    #[cfg(test)]
    stage_fault: Option<(checkpoint::Stage, usize)>,
    #[cfg(any(test, feature = "qualification"))]
    crash: std::sync::Mutex<(Option<CrashPoint>, Option<CrashPoint>)>,
    #[cfg(test)]
    publication_fault: Option<u8>,
    #[cfg(test)]
    schema_stage_pause: Option<staging::StagePause>,
    #[cfg(test)]
    plan_fault: bool,
    #[cfg(test)]
    switch_fault: bool,
    #[cfg(test)]
    withdrawal_reload_fault: bool,
    #[cfg(test)]
    stage_exit: bool,
    #[cfg(test)]
    pub(super) fail_before_commit: usize,
    #[cfg(test)]
    pub(super) fail_sql_commit: bool,
    #[cfg(test)]
    pub(super) unchecked_replayed_admission: bool,
    #[cfg(test)]
    pub(super) retry_before_commit: usize,
    #[cfg(test)]
    pub(super) group_fault: Option<group::GroupFault>,
    #[cfg(any(test, feature = "test-support"))]
    receive_gate: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    #[cfg(test)]
    pub(super) poisoned: BTreeSet<Hash>,
    #[cfg(test)]
    pub(super) group_commits: usize,
    #[cfg(test)]
    pub(super) checkpoints: usize,
    #[cfg(test)]
    pub(super) audit_global_passes: usize,
    #[cfg(test)]
    pub(super) quiesces: usize,
    #[cfg(test)]
    pub(super) audit_replayed: u64,
    #[cfg(test)]
    pub(super) quiet_pause: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    #[cfg(test)]
    pub(super) busy_hook: Option<Box<dyn FnMut(usize) + Send + Sync>>,
    pub(super) file: wal::OwnedFile,
}
pub(super) struct Flusher {
    #[cfg(any(test, feature = "qualification"))]
    measurements: LockMeasurements,
    #[cfg(test)]
    pause: std::sync::Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            std::sync::mpsc::Receiver<()>,
        )>,
    >,
    wal: PathBuf,
    durable: AtomicU64,
    #[cfg(test)]
    path: PathBuf,
    #[cfg(test)]
    flushes: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    failures: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    copy: std::sync::Mutex<Option<PathBuf>>,
}
impl Flusher {
    pub(crate) async fn run(self: Arc<Self>, commit: LockedCommit) -> Result<(), Error> {
        if self.durable() >= commit.count() {
            #[cfg(feature = "qualification")]
            self.measurements.flush(std::time::Duration::ZERO);
            return Ok(());
        }
        #[cfg(feature = "qualification")]
        let started = web_time::Instant::now();
        #[cfg(feature = "qualification")]
        let measurements = self.measurements.clone();
        let result = rocky_platform::task::spawn_blocking(move || self.flush(commit))
            .await
            .map_err(|_| Error::Closed)?;
        #[cfg(feature = "qualification")]
        measurements.flush(started.elapsed());
        result
    }

    pub(super) fn durable(&self) -> u64 {
        self.durable.load(Ordering::Acquire)
    }
    pub(super) fn flush(&self, commit: LockedCommit) -> Result<(), Error> {
        let commit = commit.count();
        if self.durable() >= commit {
            return Ok(());
        }
        #[cfg(test)]
        if self
            .failures
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(Error::Io(std::io::Error::other(
                "injected device flush failure",
            )));
        }
        #[cfg(test)]
        let armed_pause = self.pause.lock().unwrap().take();
        #[cfg(test)]
        if let Some((entered, resume)) = armed_pause {
            let _ = entered.send(());
            let _ = resume.recv();
        }
        rocky_platform::fs::sync(&self.wal).map_err(Error::Io)?;
        self.durable.fetch_max(commit, Ordering::AcqRel);
        #[cfg(test)]
        {
            self.flushes.fetch_add(1, Ordering::Relaxed);
            let directory = self
                .copy
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(directory) = directory {
                for (from, name) in [(&self.path, "copy.db"), (&self.wal, "copy.db-wal")] {
                    let to = directory.join(name);
                    match rocky_platform::fs::copy(from, &to) {
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            let _ = rocky_platform::fs::remove_file(&to);
                        }
                        Err(error) => return Err(Error::Io(error)),
                    }
                }
            }
        }
        Ok(())
    }
}
async fn flush_guard<'a, A: RowApplication>(
    inner: Guard<tokio::sync::MutexGuard<'a, Inner<A>>>,
    owner: &'a ReplicaLock<Inner<A>>,
) -> Result<Guard<tokio::sync::MutexGuard<'a, Inner<A>>>, Error> {
    let authority = inner.authority;
    let inner = flushed(inner, owner).await?;
    if inner.authority != authority {
        return Err(Error::Conflict);
    }
    Ok(inner)
}
async fn flushed<'a, A: RowApplication>(
    mut inner: Guard<tokio::sync::MutexGuard<'a, Inner<A>>>,
    owner: &'a ReplicaLock<Inner<A>>,
) -> Result<Guard<tokio::sync::MutexGuard<'a, Inner<A>>>, Error> {
    let (flusher, commit) = (inner.flusher.clone(), inner.locked_commit());
    if flusher.durable() < commit.count() {
        drop(inner);
        flusher.run(commit).await?;
        inner = owner.lock(Class::Background).await;
        let (flusher, landed_while_flushing) = (inner.flusher.clone(), inner.locked_commit());
        flusher.run(landed_while_flushing).await?;
    }
    let context = inner.quarantine_context();
    inner.recovery_events.send_if_modified(|current| {
        let changed = *current != context;
        *current = context;
        changed
    });
    Ok(inner)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Buffered<T> {
    pub value: T,
    pub commit: u64,
}
pub(super) type Grants = Arc<Vec<rocky_core::ResourceGrant>>;
type LocalGrants = ((u64, usize, u64), Grants);
pub(super) type Selectors = Arc<Vec<rocky_credentials::PartitionGrant>>;
type LocalSelectors = ((u64, u64), Selectors);

pub struct EncryptedReplica<A> {
    pub(super) inner: Arc<ReplicaLock<Inner<A>>>,
    queue: Arc<group::Queue>,
    pub(super) one_compaction: Arc<tokio::sync::Mutex<()>>,
    revisions: watch::Receiver<u64>,
    node: PublicKey,
    lease_clock: sql::LeaseClock,
    opened_sql: sql::Opened,
    observable: queries::Observable,
    sql_writing: Arc<AtomicBool>,
    held_walks: Arc<std::sync::Mutex<held::HeldWalks>>,
}
impl<A> Clone for EncryptedReplica<A> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            queue: self.queue.clone(),
            one_compaction: self.one_compaction.clone(),
            revisions: self.revisions.clone(),
            node: self.node,
            lease_clock: self.lease_clock.clone(),
            opened_sql: self.opened_sql.clone(),
            observable: self.observable.clone(),
            sql_writing: self.sql_writing.clone(),
            held_walks: self.held_walks.clone(),
        }
    }
}
impl<A> EncryptedReplica<A> {
    pub fn node_key(&self) -> PublicKey {
        self.node
    }
    pub fn sql_write_open(&self) -> bool {
        self.sql_writing.load(Ordering::Acquire)
    }
    #[cfg(any(test, feature = "qualification"))]
    pub async fn after_compaction_published(&self, hook: impl FnOnce() + Send + Sync + 'static) {
        self.inner
            .lock(Class::Background)
            .await
            .compaction_published_hook = Some(Box::new(hook));
    }
    #[cfg(any(test, feature = "qualification"))]
    pub fn lock_measurements(&self) -> LockMeasurements {
        self.inner.measurements()
    }
}
pub(super) fn clock_value(clock: u64) -> Result<SqlValue, Error> {
    i64::try_from(clock)
        .map(SqlValue::Integer)
        .map_err(|_| denied("clock beyond its bound"))
}
pub(super) fn stored_clock(clock: i64) -> Result<u64, Error> {
    u64::try_from(clock).map_err(|_| Error::Corrupt("stored clock".into()))
}
fn protocol_schema() -> impl Iterator<Item = String> {
    [
        schemas::SCHEMA,
        staging::SCHEMA,
        tips::SCHEMA,
        migrate::SCHEMA,
        rebuild::SCHEMA,
        removal::SCHEMA,
        held::SCHEMA,
        revoked_heads::SCHEMA,
        placements::SCHEMA,
        bundle::SCHEMA,
        replay::SCHEMA,
        replay::BASE_SCHEMA,
        replay::outcomes::SCHEMA,
        typed::SCHEMA,
        identity::SCHEMA,
        moves::SCHEMA,
        records::SCHEMA,
        records::SHAPE_SCHEMA,
        author_sets::SCHEMA,
        partition::SCHEMA,
        checkpoint::SCHEMA,
        checkpoint::AUDIT_MARK_SCHEMA,
        checkpoint::PULLED_SCHEMA,
        checkpoint::FAILURE_SCHEMA,
        compaction::SCHEMA,
        compaction::TRANSITION_SCHEMA,
        compaction::HISTORY_SCHEMA,
        compaction::VERDICT_SCHEMA,
        compaction::REPORT_SCHEMA,
        roles::SCHEMA,
        applied_before::SCHEMA,
        left_out_heads::SCHEMA,
        keys::SCHEMA,
        chains::SCHEMA,
        publication::SCHEMA,
        publication::INTENT_SCHEMA,
        bulk::SCHEMA,
        positions::SCHEMA,
        sync_roots::SCHEMA,
        quarantine::SCHEMA,
        authority::SCHEMA,
        lanes::SCHEMA,
    ]
    .into_iter()
    .flat_map(|schema| schema.iter().map(|sql| (*sql).to_owned()))
    .chain(positions::triggers())
}

pub async fn check_replica_format(path: &Path) -> Result<(), Error> {
    ReplicaFile::check(path).await.map(drop)
}

static SECURE_TABLES: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    let schema: Vec<_> = SCHEMA
        .iter()
        .map(|sql| (*sql).to_owned())
        .chain(protocol_schema())
        .collect();
    rocky_storage::scoped_connection::tables(&schema)
        .into_iter()
        .map(|(table, _)| table)
        .collect()
});

async fn check_replica_format_of(conn: &ScopedConnection) -> Result<(), Error> {
    rocky_storage::database::check_format_of(conn.connection()).await?;
    let tables = rows(
        conn,
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'",
    )
    .await?;
    if tables.is_empty()
        || tables
            .iter()
            .all(|row| row == &[SqlValue::Text(authority::TABLE.into())])
    {
        return Ok(());
    }
    if !tables.contains(&vec![SqlValue::Text("secure_metadata".into())]) {
        return Err(Error::Incompatible(
            "unsupported encrypted replica format".into(),
        ));
    }
    let records = rows(conn, "SELECT identity FROM secure_metadata WHERE id=1").await?;
    let Some([SqlValue::Blob(bytes)]) = records.first().map(Vec::as_slice) else {
        return Err(Error::Incompatible(
            "unsupported encrypted replica format".into(),
        ));
    };
    let (label, _, _): (String, rocky_core::TipId, PublicKey) = decode(bytes)?;
    if label != generation::FILE_IDENTITY {
        return Err(Error::Incompatible(
            "unsupported encrypted replica format".into(),
        ));
    }
    if tables.contains(&vec![SqlValue::Text("secure_typed".into())]) {
        for record in rows(conn, "SELECT descriptor FROM secure_typed").await? {
            if let [SqlValue::Blob(bytes)] = record.as_slice() {
                rocky_core::LogicalSchema::check_stored_row_identity(bytes)
                    .map_err(|error| Error::Incompatible(error.to_string()))?;
            }
        }
    }
    if tables.contains(&vec![SqlValue::Text("secure_checkpoints".into())]) {
        #[derive(Deserialize)]
        struct Format {
            format: u32,
        }
        #[derive(Deserialize)]
        struct Version {
            statement: Format,
        }
        for record in rows(
            conn,
            "SELECT signed FROM secure_checkpoints WHERE signed IS NOT NULL",
        )
        .await?
        {
            if let [SqlValue::Blob(bytes)] = record.as_slice() {
                let version: Version = p2panda_core::cbor::decode_cbor(bytes.as_slice())
                    .map_err(|_| denied("invalid checkpoint"))?;
                if version.statement.format != checkpoint::CHECKPOINT_FORMAT {
                    return Err(denied("unsupported checkpoint format"));
                }
            }
        }
    }
    for table in SECURE_TABLES.iter() {
        if !tables.contains(&vec![SqlValue::Text(table.clone())]) {
            return Err(Error::Corrupt(format!(
                "missing secure storage table {table}"
            )));
        }
    }
    positions::check_schema(conn).await?;
    compaction::check_incremental_schema(conn).await?;
    if rows(conn, "SELECT 1 FROM secure_admission_context WHERE id=1")
        .await?
        .is_empty()
    {
        return Err(Error::Corrupt(
            "admission evidence context is missing".into(),
        ));
    }
    Ok(())
}

fn config_tables(
    config: &SecureConfig,
    manifest: &rocky_core::ApplicationManifest,
) -> Result<rocky_credentials::WholeTables, Error> {
    let unpartitioned: BTreeSet<_> = manifest
        .entities
        .iter()
        .filter(|entity| {
            serde_json::from_str::<serde_json::Value>(&entity.shape)
                .ok()
                .is_some_and(|shape| shape["partition_by"].as_array().is_some_and(Vec::is_empty))
        })
        .map(|entity| entity.id)
        .collect();
    let scopes: BTreeSet<_> = config
        .keys
        .iter()
        .filter(|key| unpartitioned.contains(&key.scope.table))
        .map(|key| key.scope)
        .chain(
            config
                .credentials
                .0
                .iter()
                .flat_map(|link| link.capability.grants.iter())
                .map(|grant| grant.scope)
                .filter(|scope| unpartitioned.contains(&scope.table)),
        )
        .collect();
    rocky_credentials::WholeTables::new(manifest, &scopes.into_iter().collect::<Vec<_>>())
        .map_err(credential)
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpeningAuthority {
    Current,
    AwaitingRenewal,
}
impl OpeningAuthority {
    fn of(config: &SecureConfig, removals: &RevocationSet, time: u64) -> Result<Self, Error> {
        let chain = &config.credentials;
        if chain.expires() > time && !chain.ended_by_removals(removals).map_err(credential)? {
            return Ok(Self::Current);
        }
        if chain.holder_ended(removals).map_err(credential)? {
            return Err(denied("invalid or revoked credential"));
        }
        Ok(Self::AwaitingRenewal)
    }
    fn check_keys_at(self, chain: &CredentialChain, time: u64) -> u64 {
        match self {
            Self::Current => time,
            Self::AwaitingRenewal => time.min(chain.expires().saturating_sub(1)),
        }
    }
}

fn check_config(
    config: &SecureConfig,
    manifest: &rocky_core::ApplicationManifest,
    whole_tables: &rocky_credentials::WholeTables,
    authority: OpeningAuthority,
) -> Result<(), Error> {
    if config
        .credentials
        .database_context(config.publisher)
        .map_err(credential)?
        .scope
        .app
        != manifest.app
    {
        return Err(denied("credentials belong to another application"));
    }
    config
        .revocations
        .verify_in(
            config
                .credentials
                .database_context(config.publisher)
                .map_err(credential)?,
        )
        .map_err(credential)?;
    let time = authority.check_keys_at(&config.credentials, now()?);
    let unrevoked = RevocationSet::new();
    let policy = match authority {
        OpeningAuthority::Current => &config.revocations,
        OpeningAuthority::AwaitingRenewal => &unrevoked,
    };
    let (grants, selectors) = config
        .credentials
        .verified(config.publisher, policy, time, whole_tables)
        .map_err(credential)?
        .selectors(config.node.public_key(), policy, time)
        .map_err(credential)?;
    let mut seen_scopes = BTreeSet::new();
    let mut seen_keys = BTreeSet::new();
    let mut counts = BTreeMap::<ResourceScope, usize>::new();
    for key in &config.keys {
        let count = counts.entry(key.scope).or_default();
        *count += 1;
        if *count > 256 {
            return Err(denied("key epoch capacity reached"));
        }
        if !key.generation.valid()
            || !seen_scopes.insert((key.scope, key.generation))
            || !seen_keys.insert(key.key)
            || (!grants.iter().any(|grant| {
                grant.scope == key.scope
                    && grant.rows == RowSelection::All
                    && grant.rights.contains(&Right::Read)
            }) && !selectors.iter().any(|grant| {
                grant.domain == key.scope.domain
                    && grant.table == key.scope.table
                    && grant.rows == RowSelection::All
                    && grant.rights.contains(&Right::Read)
            }))
        {
            return Err(denied(
                "encryption key does not have whole-scope read authority",
            ));
        }
    }
    Ok(())
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn open(
        path: impl AsRef<Path>,
        app: A,
        config: impl Into<OpenConfig>,
    ) -> Result<Self, Error> {
        Self::open_configured(
            ReplicaFile::unchecked(path.as_ref()),
            app,
            config.into(),
            None,
        )
        .await
    }
    pub async fn open_following(
        path: impl AsRef<Path>,
        app: A,
        config: impl Into<OpenConfig>,
        graph: rocky_credentials::TipGraph,
        bookmark: Option<String>,
    ) -> Result<Self, Error> {
        Self::open_configured(
            ReplicaFile::unchecked(path.as_ref()),
            app,
            config.into(),
            Some((graph, bookmark)),
        )
        .await
    }
    pub async fn open_checked(
        file: ReplicaFile,
        app: A,
        config: impl Into<OpenConfig>,
        following: Option<(rocky_credentials::TipGraph, Option<String>)>,
    ) -> Result<Self, Error> {
        Self::open_configured(file, app, config.into(), following).await
    }
    async fn open_configured(
        file: ReplicaFile,
        app: A,
        config: OpenConfig,
        bootstrap: Option<(rocky_credentials::TipGraph, Option<String>)>,
    ) -> Result<Self, Error> {
        let path = file.path().to_path_buf();
        let manifest = app.manifest();
        let whole_tables = config.whole_tables(&manifest)?;
        let lease_clock = config.lease_clock;
        let page_cache = config.page_cache;
        let newest_copy = config.newest_copy;
        let unlisted = compaction::UnlistedGate::listing(config.lists_checkpoints);
        let mut config = config.security;
        let genesis = config
            .manifest
            .verify_historic(config.publisher)
            .map_err(credential)?;
        if genesis.publisher != manifest.publisher
            || genesis.app != manifest.app
            || genesis.domains != manifest.domains
        {
            return Err(denied("compiled application differs from the domain root"));
        }
        if let Some(certificate) = config.credentials.certificate() {
            config
                .revocations
                .link(certificate.clone())
                .map_err(credential)?;
        }
        let supplied = OpeningAuthority::of(&config, &config.revocations, now()?)?;
        check_config(&config, &manifest, &whole_tables, supplied)?;
        let (current, history) = keys::split(std::mem::take(&mut config.keys));
        config.keys = current;
        let wal_index = rocky_storage::database::WalIndex::hold(path.as_path())?;
        let opened = DatabaseOwner::open_read_through(path.as_path(), file.connection()?).await;
        let (owner, raw) = opened?;
        let conn = Arc::new(ScopedConnection::new(raw, None, SCHEMA));
        let mut opening = file.hand_over(&conn)?;
        if rocky_platform::fs::len(path.as_path()).is_ok_and(|len| len > 0) {
            check_replica_format_of(&conn).await?;
        }
        configure(&conn, page_cache).await?;
        statistics::plan_own_tables_without_statistics(&conn).await?;
        rows(&conn, "PRAGMA main.wal_checkpoint(TRUNCATE)").await?;
        drop(wal_index);
        let mut identity = generation::identity(
            rocky_credentials::genesis_tip(manifest.hash()),
            config.node.public_key(),
        )?;
        let mut wal = path.as_path().as_os_str().to_owned();
        wal.push("-wal");
        let (notifications, _) = watch::channel(0);
        let wal = PathBuf::from(wal);
        let flusher = Arc::new(Flusher {
            #[cfg(test)]
            pause: Default::default(),
            #[cfg(any(test, feature = "qualification"))]
            measurements: LockMeasurements::default(),
            wal: wal.clone(),
            durable: AtomicU64::new(OPENED_DURABLE),
            #[cfg(test)]
            path: path.as_path().to_path_buf(),
            #[cfg(test)]
            flushes: Default::default(),
            #[cfg(test)]
            failures: Default::default(),
            #[cfg(test)]
            copy: Default::default(),
        });
        let file = wal::OwnedFile::open(owner)?;
        let readiness = blockers::Readiness::new(&conn)?;
        let position_ranges = positions::PositionRangeCache::new(&conn)?;
        let metadata = metadata::Metadata::new(&conn)?;
        let mut inner = Inner {
            conn,
            permission_fields: app.permission_fields().into_iter().collect(),
            app: Arc::new(app),
            chain: Chain::new(config.credentials.clone())?,
            chains: Default::default(),
            crypto: Default::default(),
            decoded_checkpoints: Default::default(),
            tip_frontiers: Default::default(),
            applied_heads: Default::default(),
            latest_replayed_clock: Default::default(),
            readiness,
            position_ranges,
            metadata,
            held_refresh: Default::default(),
            given_up: Default::default(),
            unrelieved: None,
            record_dictionary: Default::default(),
            seeded_ledgers: Default::default(),
            author_sets: Default::default(),
            #[cfg(test)]
            frontier_headers: Default::default(),
            migration_syntax: Default::default(),
            #[cfg(test)]
            replayed_transactions: AtomicU64::new(0),
            #[cfg(test)]
            alignment_visits: AtomicU64::new(0),
            alignment_rows: AtomicU64::new(0),
            #[cfg(test)]
            span_rows: AtomicU64::new(0),
            #[cfg(test)]
            finalized_expansions: AtomicU64::new(0),
            #[cfg(test)]
            frontier_queries: AtomicU64::new(0),
            #[cfg(test)]
            frontier_decodes: AtomicU64::new(0),
            #[cfg(test)]
            frontier_author_decodes: AtomicU64::new(0),
            #[cfg(test)]
            position_oracles: Default::default(),
            #[cfg(test)]
            compare_finalization: true,
            #[cfg(test)]
            reference_seal_replays: 0,
            #[cfg(test)]
            finalization_oracle_time: Default::default(),
            #[cfg(test)]
            finalization_time: Default::default(),
            node_author: Some(identity::NodeAuthor::new(&config)?),
            whole_tables,
            config,
            credential_signer: None,
            unlisted,
            quarantine_checkpoint_misses: Default::default(),
            last_copies: Default::default(),
            partitions: BTreeMap::new(),
            partition_names: BTreeMap::new(),
            history,
            manifest: manifest.hash(),
            workspace: workspace::Workspace::new(rocky_credentials::genesis_tip(manifest.hash())),
            graphs: BTreeMap::new(),
            catalog: BTreeMap::new(),
            path_fields: Default::default(),
            graph_cache: Default::default(),
            listed_tips: None,
            decision_path: Default::default(),
            line_nodes: BTreeMap::new(),
            line_node_failure: None,
            lanes: Default::default(),
            tables: manifest.entities.iter().map(|item| item.id).collect(),
            fields: manifest.fields.iter().map(|item| item.id).collect(),
            domains: manifest.domains.iter().map(|item| item.domain).collect(),
            definition: manifest,
            revision: 0,
            authority: 1,
            authority_moves_on_commit: false,
            membership_events: watch::channel(()).0,
            tip_inserts: watch::channel(()).0,
            public_tips_on_commit: false,
            authority_events: watch::channel(1).0,
            recovery_events: watch::channel(0).0,
            membership_revision: MembershipRevision::default(),
            history_relief: watch::channel(ReliefRequests::default()).0,
            relieved: ReliefRequests::default(),
            rebuilding_tip: false,
            engine: rocky_core::EngineIdentity::current(),
            opening_revocations: None,
            tip_base: false,
            publishing: false,
            local: Default::default(),
            local_selectors: Default::default(),
            deferred_maintenance: BTreeSet::new(),
            statistics_due: 0,
            bootstrap_intent: BTreeSet::new(),
            bootstrap_generation: 0,
            waits: BTreeMap::new(),
            blocked: Default::default(),
            elsewhere: Default::default(),
            settled: std::sync::Mutex::new(Some(BTreeSet::new())),
            #[cfg(test)]
            pending_attempts: 0,
            #[cfg(test)]
            pending_headers_read: AtomicU64::new(0),
            ahead: BTreeMap::new(),
            earlier_epoch: AtomicBool::new(false),
            owed_outcomes: Arc::new(replay::owed::OwedOutcomes::unknown_since_the_start()),
            epochs_scanned: None,
            epochs_waiting: None,
            rows_written: AtomicU64::new(0),
            frames_written: AtomicU64::new(0),
            applied_frames: 0,
            pending_pass: Default::default(),
            follow_pass: Default::default(),
            context_epoch: AtomicU64::new(0),
            direct: BTreeSet::new(),
            direct_on_commit: BTreeMap::new(),
            released_direct: false,
            #[cfg(any(test, feature = "test-support"))]
            fails_to_settle_once: false,
            import_sources: BTreeMap::new(),
            import_steps: BTreeMap::new(),
            rederive_marked: std::sync::atomic::AtomicBool::new(true),
            unchecked_rules: Default::default(),
            rebuilds_waiting_at: None,
            pragma_free_deferral: Default::default(),
            recompacted: None,
            notifications,
            frames: watch::channel(()).0,
            imported: watch::channel(0).0,
            wal,
            commit: OPENED_COMMIT,
            flusher: flusher.clone(),
            changes: 0,
            wal_limits: (group::WAL_CHECKPOINT_BYTES, group::WAL_LIMIT_BYTES),
            file,
            limits: RetentionLimits::default(),
            maintenance_error: None,
            maintenance: Default::default(),
            maintenance_backoff: None,
            verified_at: BTreeMap::new(),
            known_peers: Default::default(),
            follow_reports: Default::default(),
            #[cfg(any(test, feature = "test-support"))]
            own_entries_go_with_their_base: false,
            finalization_observation: Default::default(),
            verdict_waits: BTreeMap::new(),
            checkpoint_exports: Default::default(),
            #[cfg(any(test, feature = "test-support"))]
            checkpoint_export_change: None,
            #[cfg(test)]
            checkpoint_export_pause: None,
            #[cfg(test)]
            checkpoint_store_pause: None,
            #[cfg(test)]
            header_scan_pause: None,
            #[cfg(test)]
            held_listing_pause: None,
            #[cfg(test)]
            migration_storage_pause: None,
            #[cfg(test)]
            held_token_pause: None,
            base_transition_incremental: Default::default(),
            #[cfg(test)]
            base_prepare_pause: None,
            #[cfg(test)]
            seal_finalized_hook: None,
            #[cfg(test)]
            scope_compaction_hook: None,
            #[cfg(any(test, feature = "qualification"))]
            compaction_published_hook: None,
            #[cfg(test)]
            stage_fault: None,
            #[cfg(any(test, feature = "qualification"))]
            crash: Default::default(),
            #[cfg(test)]
            #[cfg(test)]
            publication_fault: None,
            #[cfg(test)]
            schema_stage_pause: None,
            #[cfg(test)]
            plan_fault: false,
            #[cfg(test)]
            switch_fault: false,
            #[cfg(test)]
            withdrawal_reload_fault: false,
            #[cfg(test)]
            stage_exit: false,
            #[cfg(test)]
            fail_before_commit: 0,
            #[cfg(test)]
            fail_sql_commit: false,
            #[cfg(test)]
            unchecked_replayed_admission: false,
            #[cfg(test)]
            retry_before_commit: 0,
            #[cfg(test)]
            group_fault: None,
            #[cfg(any(test, feature = "test-support"))]
            receive_gate: None,
            #[cfg(test)]
            poisoned: BTreeSet::new(),
            #[cfg(test)]
            group_commits: 0,
            #[cfg(test)]
            checkpoints: 0,
            #[cfg(test)]
            audit_global_passes: 0,
            #[cfg(test)]
            quiesces: 0,
            #[cfg(test)]
            audit_replayed: 0,
            #[cfg(test)]
            quiet_pause: None,
            #[cfg(test)]
            busy_hook: None,
        };
        let supplied_revocations = inner.config.revocations.clone();
        transaction!(&mut inner, |inner| {
            let tables = rows(
                &inner.conn,
                "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            )
            .await?;
            let fresh = tables.is_empty()
                || tables
                    .iter()
                    .all(|row| row == &[SqlValue::Text(authority::TABLE.into())]);
            if fresh {
                for sql in SCHEMA {
                    inner.conn.execute(sql, ()).await?;
                }
                inner
                    .conn
                    .execute(
                        "INSERT INTO secure_metadata VALUES(1,?,?,0)",
                        [
                            identity.clone(),
                            inner.config.revocations.to_bytes().map_err(credential)?,
                        ],
                    )
                    .await?;
            }
            if fresh {
                for sql in protocol_schema() {
                    inner.conn.execute(sql, ()).await?;
                }
                inner
                    .conn
                    .execute(
                        "INSERT INTO secure_retained VALUES(1,0,0,0,?)",
                        [checkpoint::LtHash16::new().to_bytes()],
                    )
                    .await?;
                inner.create_admission_context().await?;
            }
            inner.last_copies.closed = !fresh
                && !rows(&inner.conn, "SELECT 1 FROM secure_closed_signers LIMIT 1")
                    .await?
                    .is_empty();
            inner.last_copies.saved = !fresh
                && !rows(&inner.conn, "SELECT 1 FROM secure_asides LIMIT 1")
                    .await?
                    .is_empty();
            for statement in sync_roots::capture_schema() {
                inner.conn.execute(statement, ()).await?;
            }
            if fresh {
                if inner.manifest != genesis.hash() && bootstrap.is_none() {
                    return Err(denied(
                        "a new replica must install its authenticated genesis first",
                    ));
                }
                inner.store_schema(&inner.definition, &[]).await?;
                inner.store_schema(&genesis, &[]).await?;
                let (grants, selectors) = inner
                    .config
                    .credentials
                    .verified(
                        inner.config.publisher,
                        &inner.config.revocations,
                        now()?,
                        inner.whole_tables(),
                    )
                    .map_err(credential)?
                    .selectors(
                        inner.config.node.public_key(),
                        &inner.config.revocations,
                        now()?,
                    )
                    .map_err(credential)?;
                let credential_domain = inner
                    .config
                    .credentials
                    .database_context(inner.config.publisher)
                    .map_err(credential)?
                    .scope;
                let scopes: BTreeSet<_> = grants
                    .iter()
                    .map(|grant| grant.scope.domain)
                    .chain(selectors.iter().map(|grant| grant.domain))
                    .chain(inner.config.keys.iter().map(|key| key.scope.domain))
                    .chain([credential_domain])
                    .collect();
                if inner.definition.domains.iter().any(|rule| {
                    !scopes.iter().any(|scope| {
                        scope.app == inner.definition.app && scope.domain == rule.domain
                    })
                }) {
                    return Err(denied(
                        "each installed domain requires an authenticated scope",
                    ));
                }
                for scope in scopes {
                    inner
                        .conn
                        .execute(
                            "INSERT INTO secure_tip_graphs VALUES(?,?)",
                            [encode(&scope)?, genesis.hash().to_vec()],
                        )
                        .await?;
                }
                if let Some((graph, bookmark)) = &bootstrap {
                    if graph.genesis_schema != genesis.hash() {
                        return Err(denied("enrollment genesis mismatch"));
                    }
                    let statements = tips::graph_statements(graph);
                    tips::verify_history(graph, inner.config.publisher, statements.iter(), |_| {
                        false
                    })?;
                    let mut graph = graph.clone();
                    graph
                        .exclude_revoked(&inner.config.revocations)
                        .map_err(credential)?;
                    let target = match bookmark {
                        Some(name) => graph
                            .bookmark(name)
                            .map_err(credential)?
                            .ok_or_else(|| denied("enrollment bookmark missing"))?,
                        None => graph.genesis(),
                    };
                    if graph.schema(target).map_err(credential)? != inner.manifest {
                        return Err(denied("enrollment schema mismatch"));
                    }
                    let mut verified = Vec::with_capacity(statements.len());
                    for statement in &statements {
                        let id = statement.id()?;
                        if inner.conn.execute("INSERT OR IGNORE INTO secure_tip_statements(digest,statement) VALUES(?,?)", [id.to_vec(), encode(statement)?]).await? != 0 {
                            verified.push(statement);
                        }
                    }
                    inner.record_verified_history(verified).await?;
                    if let Some(name) = bookmark {
                        inner.invalidate_context();
                        inner.workspace.tip = target;
                        inner.workspace.followed = Some((graph.scope, name.clone()));
                        inner.store_followed(graph.scope, name, target).await?;
                        identity = generation::identity(target, inner.config.node.public_key())?;
                    }
                }
            } else {
                inner.load_schemas().await?;
                inner.load_opening_tips(&mut opening).await?;
                opening.record_proven(inner).await?;
                let database = inner
                    .config
                    .credentials
                    .database_context(inner.config.publisher)
                    .map_err(credential)?;
                if !inner.graphs.contains_key(&database.scope) {
                    return Err(denied("credentials belong to another database"));
                }
                if inner.workspace.followed.is_some() {
                    identity =
                        generation::identity(inner.workspace.tip, inner.config.node.public_key())?;
                }
                inner
                    .load_revocations(&supplied_revocations, Some(identity.as_slice()))
                    .await?;
            }
            inner
                .conn
                .execute(
                    "UPDATE secure_metadata SET identity=? WHERE id=1",
                    [identity.clone()],
                )
                .await?;
            identity::check_node_chain(&inner.config.credentials)?;
            if !newest_copy {
                inner.mark_unconfirmed().await?;
            }
            Ok(())
        })?;
        inner.load_schemas().await?;
        inner.load_opening_tips(&mut opening).await?;
        opening.seed_comparison(&mut inner).await?;
        drop(opening);
        if !inner.schema_switching().await?
            && let Err(replay::BrokenReference(violation)) = inner.finish_or_discard_plan().await?
        {
            tracing::warn!(
                %violation,
                "a recorded projection rebuild would break a foreign key and is discarded"
            );
        }
        let time = now()?;
        let authority = OpeningAuthority::of(&inner.config, &inner.config.revocations, time)?;
        if let Some(merged) = &inner.opening_revocations {
            OpeningAuthority::of(&inner.config, merged, time)?;
        }
        inner.load_typed(authority).await?;
        inner.load_partitions().await?;
        inner.revision = inner.stored_revision().await?;
        inner.notifications.send_replace(inner.revision);
        let revisions = inner.notifications.subscribe();
        match authority {
            OpeningAuthority::Current => inner.validate_keys(&inner.local_grants(time)?)?,
            OpeningAuthority::AwaitingRenewal => {
                let chain = &inner.config.credentials;
                let original = inner.resolve_chain(
                    chain,
                    inner.config.node.public_key(),
                    &RevocationSet::new(),
                    authority.check_keys_at(chain, time),
                )?;
                inner.validate_keys(&original)?;
            }
        }
        inner.adopt_keys().await?;
        inner.load_direct().await?;
        inner.rebuild_queued_scopes().await?;
        inner.verify_open().await.map_err(|error| match error {
            Error::Corrupt(reason) => Error::Application(Box::new(ReplicaDiverged { reason })),
            error => error,
        })?;
        let opening_revocations = inner.opening_revocations.take();
        let node = inner.config.node.public_key();
        let observable = inner.workspace.queries.observable.clone();
        let replica = Self {
            inner: Arc::new(ReplicaLock::new(
                inner,
                #[cfg(any(test, feature = "qualification"))]
                flusher.measurements.clone(),
            )),
            queue: Arc::default(),
            one_compaction: Arc::default(),
            revisions,
            node,
            lease_clock,
            opened_sql: sql::Opened::default(),
            observable,
            sql_writing: Arc::default(),
            held_walks: Arc::default(),
        };
        if let Some(revocations) = opening_revocations {
            replica.learn_revocations(&revocations).await?;
        } else {
            replica.settle().await?;
        }
        Ok(replica)
    }
    #[cfg(test)]
    pub(crate) async fn maintenance_queued(&self, scope: ResourceScope) -> bool {
        self.inner
            .lock(Class::Background)
            .await
            .deferred_maintenance
            .contains(&scope)
    }
    #[cfg(test)]
    #[cfg_attr(
        target_family = "wasm",
        expect(
            dead_code,
            reason = "Flush pause hooks are exercised only by native thread tests."
        )
    )]
    pub(crate) async fn pause_flush(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (resume, resumed) = std::sync::mpsc::channel();
        *self
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .flusher
            .pause
            .lock()
            .unwrap() = Some((entered, resumed));
        (waiting, resume)
    }
    pub async fn observe_frames(&self) -> watch::Receiver<()> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .frames
            .subscribe()
    }
    pub async fn observe_public_tip_inserts(&self) -> watch::Receiver<()> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .tip_inserts
            .subscribe()
    }
    pub async fn observe_membership(&self) -> watch::Receiver<()> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .membership_events
            .subscribe()
    }
    pub async fn observe_authority(&self) -> watch::Receiver<u64> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .authority_events
            .subscribe()
    }
    pub async fn observe_recovery(&self) -> watch::Receiver<i64> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .recovery_events
            .subscribe()
    }
    pub async fn observe_history_relief(&self) -> watch::Receiver<ReliefRequests> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .history_relief
            .subscribe()
    }
    pub async fn clock_wait(&self) -> Result<Option<std::time::Duration>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let postponed = inner.postponed_repeat()?;
        let Some(stamp) = inner.ahead.values().map(|(_, stamp)| *stamp).min() else {
            return Ok(postponed);
        };
        let due = stamp.saturating_sub(MAX_CLOCK_AHEAD.as_micros() as u64);
        let ahead = std::time::Duration::from_micros(due.saturating_sub(micros()?));
        Ok(Some(
            postponed.map_or(ahead, |postponed| postponed.min(ahead)),
        ))
    }
    pub fn observe_revision(&self) -> watch::Receiver<u64> {
        self.revisions.clone()
    }
    pub async fn observe_imports(&self) -> watch::Receiver<u64> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .imported
            .subscribe()
    }
    pub async fn author(
        &self,
        handle: Commitment,
        changes: Vec<RowChange>,
        dependencies: Vec<Hash>,
    ) -> Result<EncryptedFrame, Error> {
        match self
            .author_with(handle, changes, dependencies, true)
            .await?
        {
            (group::Done::Author(frame), _) => Ok(frame),
            (group::Done::Pruned(_), _) => Err(denied(
                "mutation handle was committed before the pruned prefix",
            )),
            _ => Err(denied("missing authoring result")),
        }
    }
    pub async fn author_buffered(
        &self,
        handle: Commitment,
        changes: Vec<RowChange>,
        dependencies: Vec<Hash>,
    ) -> Result<Buffered<Hash>, Error> {
        match self
            .author_with(handle, changes, dependencies, false)
            .await?
        {
            (group::Done::Author(frame), commit) => Ok(Buffered {
                value: frame.id()?,
                commit,
            }),
            (group::Done::Pruned(value), commit) => Ok(Buffered { value, commit }),
            _ => Err(denied("missing authoring result")),
        }
    }
    async fn author_with(
        &self,
        handle: Commitment,
        changes: Vec<RowChange>,
        dependencies: Vec<Hash>,
        exposed: bool,
    ) -> Result<(group::Done, u64), Error> {
        let encoded = encode(&(&changes, &dependencies))?;
        let input = rocky_core::commitment("rocky.secure-mutation.v1", &encoded);
        let work = group::Work::Author {
            handle,
            input,
            changes,
            dependencies,
        };
        self.submit(vec![(work, encoded.len())], exposed)
            .await
            .pop()
            .unwrap_or_else(|| Err(denied("missing authoring result")))
    }
    pub async fn receive(&self, frame: EncryptedFrame) -> Result<ReceiveStatus, Error> {
        self.receive_all(vec![frame])
            .await
            .pop()
            .unwrap_or_else(|| Err(denied("missing receive result")))
    }
    pub async fn receive_all(
        &self,
        frames: Vec<EncryptedFrame>,
    ) -> Vec<Result<ReceiveStatus, Error>> {
        self.receive_with(frames, true, false)
            .await
            .into_iter()
            .map(|result| result.map(|status| status.value))
            .collect()
    }
    pub async fn receive_buffered(
        &self,
        frames: Vec<EncryptedFrame>,
    ) -> Vec<Result<Buffered<ReceiveStatus>, Error>> {
        self.receive_with(frames, false, false).await
    }
    pub(super) async fn receive_with(
        &self,
        frames: Vec<EncryptedFrame>,
        exposed: bool,
        proofs: bool,
    ) -> Vec<Result<Buffered<ReceiveStatus>, Error>> {
        let count = frames.len();
        let frames = match self.preopen(frames).await {
            Ok(frames) => frames,
            Err(error) => return (0..count).map(|_| Err(group::shared(&error))).collect(),
        };
        if let Err(error) = self.learn_carried_membership(&frames).await {
            return (0..count).map(|_| Err(group::shared(&error))).collect();
        }
        let mut work = Vec::new();
        let mut positions = Vec::new();
        let mut results: Vec<Option<Result<Buffered<ReceiveStatus>, Error>>> =
            (0..frames.len()).map(|_| None).collect();
        for (index, frame) in frames.into_iter().enumerate() {
            if let Some(membership) = &frame.migration {
                if !proofs {
                    results[index] = Some(Err(denied("proof-bearing receive required")));
                    continue;
                }
                if let Some(signed) = &membership.descriptor {
                    if signed.statement.publication != membership.publication {
                        results[index] = Some(Err(denied("migration descriptor identity")));
                        continue;
                    }
                    if let Err(error) = self.admit_migration_publication((**signed).clone()).await {
                        results[index] = Some(Err(error));
                        continue;
                    }
                }
            }
            let verified = {
                let inner = self.inner.lock(crate::replica::Class::Background).await;
                match now() {
                    Ok(time) => inner.check_migration_frame(&frame, time).await.map(|_| ()),
                    Err(error) => Err(error),
                }
            };
            if let Err(error) = verified {
                results[index] = Some(Err(error));
                continue;
            }
            let contradicted = match frame.operation_ref() {
                Ok(operation) => {
                    self.inner
                        .lock(crate::replica::Class::Background)
                        .await
                        .refuse_no_frames_contradiction_before_queueing(&operation.header)
                        .await
                }
                Err(error) => Err(error),
            };
            if let Err(error) = contradicted {
                results[index] = Some(Err(error));
                continue;
            }
            let weight = frame.weight();
            positions.push(index);
            work.push((group::Work::Receive(frame), weight));
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            let gate = self
                .inner
                .lock(crate::replica::Class::Background)
                .await
                .receive_gate
                .take();
            if let Some((reached, resume)) = gate {
                let _ = reached.send(());
                let _ = resume.await;
            }
        }
        for (index, result) in positions.into_iter().zip(self.submit(work, exposed).await) {
            results[index] = Some(match result {
                Ok((group::Done::Receive(value), commit)) => Ok(Buffered { value, commit }),
                Ok(_) => Err(denied("missing receive result")),
                Err(error) => Err(error),
            });
        }
        results
            .into_iter()
            .map(|result| result.unwrap_or_else(|| Err(denied("missing receive result"))))
            .collect()
    }
    pub async fn flush(&self) -> Result<u64, Error> {
        let (flusher, commit) = {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            (inner.flusher.clone(), inner.locked_commit())
        };
        if flusher.durable() < commit.count() {
            let flushing = flusher.clone();
            rocky_platform::task::spawn_blocking(move || flushing.flush(commit))
                .await
                .map_err(|_| Error::Closed)??;
        }
        Ok(flusher.durable())
    }
    pub async fn close(self) {
        let passive = self
            .inner
            .lock(Class::Background)
            .await
            .file
            .passive
            .clone();
        drop(self);
        passive.wait().await;
    }
    pub async fn maintain(&self) -> bool {
        loop {
            let mut inner = self.inner.lock(Class::Background).await;
            let foreign_commit_not_durable =
                inner.flusher.durable() < inner.commit && inner.maintenance.commit != inner.commit;
            if foreign_commit_not_durable {
                return false;
            }
            let Some(scope) = inner.deferred_maintenance.first().copied() else {
                inner.refresh_statistics_if_due().await;
                inner.checkpoint_if_due().await;
                return true;
            };
            if !inner.maintain(scope).await {
                inner.deferred_maintenance.remove(&scope);
            }
            drop(inner);
            rocky_platform::task::yield_now().await;
        }
    }
    pub(crate) async fn maintain_scopes(&self, mut scopes: BTreeSet<ResourceScope>) {
        while let Some(scope) = scopes.pop_first() {
            loop {
                let mut inner = self.inner.lock(Class::Background).await;
                let more = inner.maintain(scope).await;
                drop(inner);
                if !more {
                    break;
                }
                rocky_platform::task::yield_now().await;
            }
        }
    }
    pub async fn set_importing(&self, scopes: BTreeSet<ResourceScope>) {
        let mut inner = self.inner.lock(Class::Background).await;
        if inner.bootstrap_intent != scopes {
            inner.bootstrap_intent = scopes;
            inner.bootstrap_generation = inner.bootstrap_generation.wrapping_add(1);
        }
    }
    pub async fn durable_commit(&self) -> u64 {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .flusher
            .durable()
    }
    pub async fn install_key(&self, key: KeyMaterial) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        if inner
            .config
            .keys
            .iter()
            .any(|existing| existing.scope == key.scope)
        {
            return Err(denied(
                "key already installed; rotate with install_key_epoch",
            ));
        }
        let retained = collect_rows(
            inner
                .conn
                .query(
                    "SELECT generation,key_hash FROM secure_keys WHERE scope=?",
                    [encode(&key.scope)?],
                )
                .await?,
        )
        .await?;
        if let Some(record) = retained.first()
            && record
                != &vec![
                    SqlValue::Blob(encode(&key.generation)?),
                    SqlValue::Blob(rocky_core::commitment("rocky.scope-key.v1", &key.key).to_vec()),
                ]
        {
            return Err(denied("key differs from retained crypto state"));
        }
        let current = inner.local_grants(now()?)?;
        inner.config.keys.push(key);
        if let Err(error) = inner.validate_keys(&current) {
            inner.config.keys.pop();
            return Err(error);
        }
        inner.bump_authority();
        drop(inner);
        self.settle().await
    }
    #[cfg(test)]
    pub(crate) async fn forget_key(&self, scope: ResourceScope) {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.lose_keys(|key| key.scope == scope);
    }
    pub async fn handle_committed(&self, handle: Commitment) -> Result<bool, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut result = inner
            .conn
            .query(
                "SELECT 1 FROM secure_handles WHERE handle=?",
                [handle.to_vec()],
            )
            .await?;
        Ok(result.next().await?.is_some())
    }
    pub async fn receipt_status(&self, id: Hash) -> Result<ReceiveStatus, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner = flushed(inner, &self.inner).await?;
        inner.status(id).await
    }
    pub async fn learn_revocations(
        &self,
        revocations: &RevocationSet,
    ) -> Result<Vec<SignedRevocation>, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let added = inner.merge_revocations(revocations).await?;
        drop(inner);
        self.settle().await?;
        Ok(added)
    }
    pub(crate) async fn learn_session_revocations(
        &self,
        statements: Vec<SignedRevocation>,
        own: &CredentialChain,
    ) -> Result<Option<SignedRevocation>, Error> {
        let (publisher, app) = {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            (inner.config.publisher, inner.definition.app)
        };
        let time = now()?;
        let mut revoking = None;
        let mut others = Vec::new();
        for signed in statements {
            signed.verify_historic(publisher, app).map_err(credential)?;
            if !signed.live(time) {
                continue;
            }
            let single = RevocationSet::try_from(vec![signed.clone()]).map_err(credential)?;
            single
                .verify_in(own.database_context(publisher).map_err(credential)?)
                .map_err(credential)?;
            if single.revoking_holder(own).map_err(credential)?.is_some() {
                revoking.get_or_insert(signed);
            } else {
                others.push(signed);
            }
        }
        if !others.is_empty() {
            let set = RevocationSet::try_from(others).map_err(credential)?;
            self.learn_revocations(&set).await?;
        }
        Ok(revoking)
    }
    pub async fn revocations(&self) -> RevocationSet {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .config
            .revocations
            .clone()
    }
    pub async fn removals_end(&self, credentials: &CredentialChain) -> Result<bool, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        credentials
            .ended_by_removals(&inner.config.revocations)
            .map_err(credential)
    }
    pub async fn revocation_digest(&self) -> Result<Commitment, Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .revocation_digest()
    }
    #[cfg(test)]
    pub(crate) async fn inject_failure(&self, retries: usize, failures: usize) {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.retry_before_commit = retries;
        inner.fail_before_commit = failures;
    }
    #[cfg(test)]
    pub(crate) async fn retry_open_revocations_for_test(
        &self,
        supplied: RevocationSet,
    ) -> Result<RevocationSet, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.config.revocations = supplied.clone();
        transaction!(inner, |inner| {
            inner.load_revocations(&supplied, None).await?;
            inner.injected_commit_fault()?;
            Ok(())
        })?;
        Ok(inner
            .opening_revocations
            .take()
            .unwrap_or_else(|| inner.config.revocations.clone()))
    }
    #[cfg(test)]
    pub(crate) async fn inject_group_fault(&self, fault: Option<group::GroupFault>) {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .group_fault = fault;
    }
    #[cfg(any(test, feature = "test-support"))]
    pub async fn gate_next_receive(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached, at_gate) = tokio::sync::oneshot::channel();
        let (resume, resumed) = tokio::sync::oneshot::channel();
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .receive_gate = Some((reached, resumed));
        (at_gate, resume)
    }
    #[cfg(test)]
    pub(crate) async fn group_commits(&self) -> usize {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .group_commits
    }
    #[cfg(test)]
    pub(crate) async fn quiesces(&self) -> usize {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .quiesces
    }
    #[cfg(test)]
    pub(crate) async fn pause_quiet_truncation_for_test(
        &self,
        reached: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
    ) -> tokio::sync::watch::Receiver<usize> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.quiet_pause = Some((reached, resume));
        inner.workspace.queries.cursors.held_opens()
    }
    #[cfg(any(test, feature = "test-support"))]
    pub async fn preempt_reader_opens(&self, count: usize) {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .workspace
            .queries
            .cursors
            .preempt_opens(count);
    }
    #[cfg(test)]
    pub(crate) async fn checkpoints(&self) -> usize {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .checkpoints
    }
    #[cfg(test)]
    pub(crate) async fn set_wal_limits(&self, checkpoint: u64, limit: u64) {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .wal_limits = (checkpoint, limit);
    }
    #[cfg(test)]
    pub(crate) async fn set_busy_hook(&self, hook: Option<Box<dyn FnMut(usize) + Send + Sync>>) {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .busy_hook = hook;
    }
    #[cfg(test)]
    pub(crate) async fn watermark(&self) -> (u64, u64, usize) {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        (
            inner.commit,
            inner.flusher.durable(),
            inner.flusher.flushes.load(Ordering::Relaxed),
        )
    }
    #[cfg(test)]
    pub(crate) async fn copy_at_flush(&self, directory: Option<PathBuf>) {
        *self
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .flusher
            .copy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = directory;
    }
    #[cfg(test)]
    pub(crate) async fn stored_and_memory_revision(&self) -> (u64, u64) {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        (inner.stored_revision().await.unwrap(), inner.revision)
    }
    #[cfg(test)]
    pub(crate) async fn install_pulled_for_test(
        &self,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let id = inner
            .find_scope_id(scope)
            .await?
            .ok_or_else(|| denied("unknown scope"))?;
        transaction!(inner, |inner| {
            Ok(inner.install_pulled(scope, id).await?
                == checkpoint::pulled::PulledInstall::Installed)
        })
    }
    #[cfg(test)]
    pub(crate) async fn set_catalog_entry_for_test(
        &self,
        manifest: Commitment,
        definition: Option<rocky_core::ApplicationManifest>,
    ) -> Option<rocky_core::ApplicationManifest> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.invalidate_context();
        match definition {
            Some(definition) => inner.catalog.insert(manifest, definition),
            None => inner.catalog.remove(&manifest),
        }
    }
}
impl<A: RowApplication> Inner<A> {
    pub(crate) fn revocation_digest(&self) -> Result<Commitment, Error> {
        self.config.revocations.digest(now()?).map_err(credential)
    }
    pub(super) fn local_grants(&self, time: u64) -> Result<Grants, Error> {
        let key = (self.authority, self.partitions.len(), time);
        let mut local = self
            .local
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((resolved, grants)) = local.as_ref()
            && *resolved == key
        {
            return Ok(grants.clone());
        }
        let grants = Arc::new(self.resolve_chain(
            &self.config.credentials,
            self.config.node.public_key(),
            &self.config.revocations,
            time,
        )?);
        *local = Some((key, grants.clone()));
        Ok(grants)
    }
    pub(super) fn local_selectors(&self, time: u64) -> Result<Selectors, Error> {
        let key = (self.authority, time);
        let mut local = self
            .local_selectors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((resolved, selectors)) = local.as_ref()
            && *resolved == key
        {
            return Ok(selectors.clone());
        }
        let (_, selectors) = self
            .config
            .credentials
            .verified(
                self.config.publisher,
                &self.config.revocations,
                time,
                self.whole_tables(),
            )
            .map_err(credential)?
            .selectors(
                self.config.node.public_key(),
                &self.config.revocations,
                time,
            )
            .map_err(credential)?;
        let selectors = Arc::new(selectors);
        *local = Some((key, selectors.clone()));
        Ok(selectors)
    }
    pub(super) fn can_read_key(
        &self,
        scope: ResourceScope,
        grants: &[rocky_core::ResourceGrant],
    ) -> bool {
        grants.iter().any(|grant| {
            grant.scope == scope
                && grant.rows == RowSelection::All
                && grant.rights.contains(&Right::Read)
        })
    }
    fn validate_keys(&self, grants: &[rocky_core::ResourceGrant]) -> Result<(), Error> {
        let readable: BTreeSet<_> = grants
            .iter()
            .filter(|grant| grant.rows == RowSelection::All && grant.rights.contains(&Right::Read))
            .map(|grant| grant.scope)
            .collect();
        let mut scopes = BTreeSet::new();
        let mut epochs = BTreeSet::new();
        let mut secrets = BTreeSet::new();
        let mut counts = BTreeMap::<ResourceScope, usize>::new();
        for key in self.opening_keys() {
            let current = self
                .config
                .keys
                .iter()
                .find(|current| current.scope == key.scope)
                .map(|current| current.generation);
            let count = counts.entry(key.scope).or_default();
            *count += 1;
            if *count > 256 {
                return Err(denied("key epoch capacity reached"));
            }
            if !key.generation.valid()
                || !epochs.insert((key.scope, key.generation))
                || (current == Some(key.generation) && !scopes.insert(key.scope))
                || current.is_none_or(|current| current < key.generation)
                || !secrets.insert(key.key)
                || !readable.contains(&key.scope)
            {
                return Err(denied(
                    "key requires read permission for every row in its encryption scope",
                ));
            }
        }
        Ok(())
    }
    pub(super) fn verify_frame(
        &self,
        frame: &EncryptedFrame,
        time: u64,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        let reach = self.frame_reach(frame)?;
        if matches!(reach, tips::FrameReach::Unfollowed) {
            return Err(denied(
                "frame belongs to a tip this replica does not follow",
            ));
        }
        self.verify_frame_authority(frame, time)
    }
    pub(super) fn verify_frame_authority(
        &self,
        frame: &EncryptedFrame,
        time: u64,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        let header = &frame.operation_ref()?.header;
        let grants = self.verify_header_authority(header, frame.chain()?.credentials(), time)?;
        if self.needs_schema_to_hold(frame)? {
            return Err(denied("held source schema is not installed"));
        }
        Ok(grants)
    }
    fn needs_schema_to_hold(&self, frame: &EncryptedFrame) -> Result<bool, Error> {
        let header = &frame.operation_ref()?.header;
        let schema = self.manifest_of_tip(header.extensions.tip)?;
        let extension = &header.extensions;
        Ok(self
            .opening_key(extension.scope, extension.generation)
            .is_some()
            && self.definition_at(&schema).is_none()
            && self.frame_reach(frame)? == tips::FrameReach::Held
            && !self.can_hold_without_schema(frame)?)
    }
    pub(super) fn admitted_frame_authority(
        &self,
        frame: &EncryptedFrame,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        self.verify_frame_authority(frame, frame.operation_ref()?.header.timestamp / 1_000_000)
    }
    pub(super) fn historical_frame_authority(
        &self,
        frame: &EncryptedFrame,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        self.historical_authority(&frame.operation_ref()?.header, frame.chain()?)
    }
    fn historical_authority(
        &self,
        header: &p2panda_core::Header<Extensions>,
        chain: &crate::wire::Chain,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        self.header_authority(
            header,
            chain.credentials(),
            &RevocationSet::default(),
            header.timestamp / 1_000_000,
        )
    }
    pub(super) fn verify_header_authority(
        &self,
        header: &p2panda_core::Header<Extensions>,
        credentials: &CredentialChain,
        time: u64,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        self.header_authority(header, credentials, &self.config.revocations, time)
    }
    pub(super) fn standing(&self, credentials: &CredentialChain) -> Result<Standing, Error> {
        Standing::of(credentials, &self.config.revocations)
    }
    pub(super) fn written_before_departure(
        &self,
        header: &p2panda_core::Header<Extensions>,
        seal: Commitment,
        departed_at: u64,
    ) -> Result<bool, Error> {
        let revoked = self.graph_for(header.extensions.scope.domain)?.revoked();
        Ok(header.timestamp / 1_000_000 <= departed_at
            && !revoked.contains(&seal)
            && !revoked.contains(&header.extensions.tip.0))
    }
    pub(super) fn sealed_placement_authority(
        &self,
        header: &p2panda_core::Header<Extensions>,
        credentials: &CredentialChain,
        seal: Commitment,
        time: u64,
    ) -> Result<(), Error> {
        match self.standing(credentials)? {
            Standing::Unrevoked => {
                self.placement_authority(header, credentials, &self.config.revocations, time)
            }
            Standing::Departed { at } => {
                if !self.written_before_departure(header, seal, at)? {
                    return Err(denied("placement written after its author's revocation"));
                }
                self.placement_authority(
                    header,
                    credentials,
                    &RevocationSet::default(),
                    header.timestamp / 1_000_000,
                )
            }
            Standing::Distrusted => Err(denied("placement author is compromised")),
        }
    }
    fn placement_authority(
        &self,
        header: &p2panda_core::Header<Extensions>,
        credentials: &CredentialChain,
        revocations: &RevocationSet,
        time: u64,
    ) -> Result<(), Error> {
        let extension = &header.extensions;
        if !self.partitioned(extension.scope) || self.partitions.contains_key(&extension.scope) {
            return self
                .header_authority(header, credentials, revocations, time)
                .map(|_| ());
        }
        self.check_header_table(extension)?;
        if !extension.authored {
            return Err(denied("node author missing"));
        }
        self.verified_chain(credentials, revocations, time)?
            .unseen_partition_author(header.public_key, extension.scope, revocations, time)
            .map_err(credential)
    }
    fn check_header_table(&self, extension: &Extensions) -> Result<(), Error> {
        let manifest = &self.definition;
        let source = self.catalog.get(&self.manifest_of_tip(extension.tip)?);
        if extension.scope.domain.app != manifest.app
            || !self.domains.contains(&extension.scope.domain.domain)
            || source.is_some_and(|definition| {
                !definition
                    .entities
                    .iter()
                    .any(|table| table.id == extension.scope.table)
            })
        {
            return Err(denied("wrong app/domain/table/manifest"));
        }
        Ok(())
    }
    fn header_authority(
        &self,
        header: &p2panda_core::Header<Extensions>,
        credentials: &CredentialChain,
        revocations: &RevocationSet,
        time: u64,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        let extension = &header.extensions;
        self.check_header_table(extension)?;
        let partition = self.authenticated_partition(extension.scope)?;
        if !extension.authored {
            return Err(denied("node author missing"));
        }
        let verified = self.verified_chain(credentials, revocations, time)?;
        let grants = match partition {
            Some(tuple) => verified.partition_author(
                header.public_key,
                extension.scope,
                tuple,
                revocations,
                time,
            ),
            None => verified.author(header.public_key, extension.scope.table, revocations, time),
        }
        .map_err(credential)?;
        if !grants.iter().any(|grant| {
            grant.scope == extension.scope
                && grant
                    .rights
                    .iter()
                    .any(|right| [Right::Update, Right::Insert, Right::Delete].contains(right))
        }) {
            return Err(denied("no write authority for encrypted operation"));
        }
        Ok(grants)
    }
    async fn row(
        &self,
        scope: ResourceScope,
        row: Commitment,
    ) -> Result<Option<Materialized>, Error> {
        let mut result = self
            .conn
            .query(
                "SELECT fields FROM secure_row_records WHERE scope=? AND row=?",
                [encode(&scope)?, row.to_vec()],
            )
            .await?;
        match result.next().await? {
            Some(row) => {
                let bytes = row.get::<Vec<u8>>(0)?;
                Ok(Some(self.decode_record(&bytes).await?))
            }
            None => Ok(None),
        }
    }
    async fn frame(&self, id: Hash) -> Result<Option<EncryptedFrame>, Error> {
        let store = TransactionStore(self.conn.clone());
        match store.get_raw_operation(id).await? {
            Some((header, body)) => Ok(Some(
                self.stored_frame(header, body.unwrap_or_default()).await?,
            )),
            None => Ok(None),
        }
    }
    async fn status(&self, id: Hash) -> Result<ReceiveStatus, Error> {
        let mut result = self
            .conn
            .query(
                "SELECT status,header FROM secure_operations WHERE hash=?",
                [id.as_bytes().to_vec()],
            )
            .await?;
        let Some(row) = result.next().await? else {
            return match self.stub(id).await? {
                Some(_) => Ok(ReceiveStatus::Applied),
                None => Err(Error::Application(Box::new(
                    crate::network::MissingOperation,
                ))),
            };
        };
        match row.get::<String>(0)?.as_str() {
            "applied" => Ok(ReceiveStatus::Applied),
            "held" => Ok(ReceiveStatus::Held),
            "rejected" => Ok(ReceiveStatus::Rejected),
            "pending" => {
                let header: p2panda_core::Header<Extensions> = decode(&row.get::<Vec<u8>>(1)?)?;
                if self
                    .opening_key(header.extensions.scope, header.extensions.generation)
                    .is_some()
                {
                    Ok(ReceiveStatus::PendingDependencies)
                } else if self.can_read_key(header.extensions.scope, &self.local_grants(now()?)?) {
                    Ok(ReceiveStatus::MissingKey)
                } else {
                    Ok(ReceiveStatus::Custody)
                }
            }
            _ => Err(denied("invalid stored status")),
        }
    }
    async fn lookup_handle(
        &self,
        handle: Commitment,
        input: Commitment,
    ) -> Result<Option<Result<EncryptedFrame, Hash>>, Error> {
        let mut result = self
            .conn
            .query(
                "SELECT input,hash FROM secure_handles WHERE handle=?",
                [handle.to_vec()],
            )
            .await?;
        let Some(row) = result.next().await? else {
            return Ok(None);
        };
        let stored = row.get::<Vec<u8>>(0)?;
        let hash = Hash::try_from(row.get::<Vec<u8>>(1)?.as_slice())
            .map_err(|_| denied("invalid handle hash"))?;
        drop(result);
        if stored != input {
            return Err(Error::Conflict);
        }
        Ok(Some(self.frame(hash).await?.ok_or(hash)))
    }
    async fn budgeted_bytes(&self) -> Result<u64, Error> {
        let (_, bytes) = self.retained().await?;
        bytes
            .checked_sub(self.migration_bytes().await?)
            .ok_or_else(|| Error::Corrupt("migration accounting exceeds history".into()))
    }
    async fn check_budget_for_an_own_write(&self, bytes: usize) -> Result<(), Error> {
        let stop = checkpoint::own_writes_stop_at(self.limits.hard_bytes as u64);
        self.check_budget_within(bytes, stop).await
    }
    async fn check_budget(&self, incoming: usize) -> Result<(), Error> {
        self.check_budget_within(incoming, self.limits.hard_bytes as u64)
            .await
    }
    async fn check_budget_within(&self, incoming: usize, hard_bytes: u64) -> Result<(), Error> {
        if self.publishing {
            return Ok(());
        }
        let incoming = incoming as u64;
        if self
            .budgeted_bytes()
            .await?
            .checked_add(incoming)
            .is_none_or(|total| total > hard_bytes)
        {
            if incoming <= hard_bytes {
                self.history_relief
                    .send_modify(|requests| *requests = requests.next());
            }
            return Err(Error::HistoryFull);
        }
        Ok(())
    }
    pub(super) async fn note_commit(&mut self) {
        match self.conn.connection().total_changes() {
            Ok(total) if total == self.changes => {}
            Ok(total) => {
                self.changes = total;
                self.commit += 1;
            }
            Err(_) => self.commit += 1,
        }
        self.readiness.invalidate();
        self.refresh_readers().await;
    }
    #[cfg(test)]
    pub(crate) fn flush(&mut self) -> Result<(), Error> {
        self.flusher.flush(self.locked_commit())
    }
    pub(super) async fn publish_revision(&mut self) -> Result<(), Error> {
        let revision = self.stored_revision().await?;
        self.revision = revision;
        self.notifications.send_if_modified(|current| {
            let changed = *current != revision;
            *current = revision;
            changed
        });
        self.announce();
        Ok(())
    }
    pub(super) fn path(&self) -> &Path {
        self.file.path()
    }
    async fn load_revocations(
        &mut self,
        supplied: &RevocationSet,
        identity: Option<&[u8]>,
    ) -> Result<(), Error> {
        let mut metadata = self
            .conn
            .query(
                "SELECT identity,revocations FROM secure_metadata WHERE id=1",
                (),
            )
            .await?;
        let row = metadata
            .next()
            .await?
            .ok_or_else(|| denied("missing secure metadata"))?;
        if identity.is_some_and(|identity| row.get::<Vec<u8>>(0).ok().as_deref() != Some(identity))
        {
            return Err(denied("secure file identity mismatch"));
        }
        let stored = RevocationSet::from_bytes(&row.get::<Vec<u8>>(1)?).map_err(credential)?;
        stored
            .verify_in(
                self.config
                    .credentials
                    .database_context(self.config.publisher)
                    .map_err(credential)?,
            )
            .map_err(credential)?;
        let mut merged = supplied.clone();
        merged
            .merge(&stored, self.config.publisher, self.definition.app, now()?)
            .map_err(credential)?;
        self.opening_revocations = (merged != stored).then_some(merged);
        self.forget_revoked_peers(&stored).await?;
        self.invalidate_context();
        self.config.revocations = stored;
        *self
            .local
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .local_selectors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        Ok(())
    }
}

pub(super) enum Standing {
    Unrevoked,
    Departed { at: u64 },
    Distrusted,
}
impl Standing {
    fn of(credentials: &CredentialChain, revocations: &RevocationSet) -> Result<Self, Error> {
        let ending = revocations.ending(credentials).map_err(credential)?;
        if ending.iter().any(|revocation| {
            revocation.statement.mode == rocky_credentials::RevocationMode::Compromised
        }) {
            return Ok(Self::Distrusted);
        }
        Ok(ending
            .iter()
            .map(|revocation| revocation.statement.time)
            .min()
            .map_or(Self::Unrevoked, |at| Self::Departed { at }))
    }
}

enum PragmaValue {
    Text(&'static str),
    Integer(i64),
}
impl PragmaValue {
    fn sql(&self) -> SqlValue {
        match self {
            Self::Text(text) => SqlValue::Text((*text).into()),
            Self::Integer(value) => SqlValue::Integer(*value),
        }
    }
}
type CheckedPragma = (&'static str, &'static str, PragmaValue);
const COMMITS_BUFFERED_UNTIL_A_FULL_DEVICE_FLUSH: [CheckedPragma; 4] = [
    (
        "PRAGMA journal_mode=wal",
        "PRAGMA journal_mode",
        PragmaValue::Text("wal"),
    ),
    (
        "PRAGMA synchronous=NORMAL",
        "PRAGMA synchronous",
        PragmaValue::Integer(1),
    ),
    (
        "PRAGMA fullfsync=1",
        "PRAGMA fullfsync",
        PragmaValue::Integer(1),
    ),
    (
        "PRAGMA checkpoint_fullfsync=1",
        "PRAGMA checkpoint_fullfsync",
        PragmaValue::Integer(1),
    ),
];
const TYPED_TABLE_FOREIGN_KEYS_ENFORCED: (&str, &str) =
    ("PRAGMA foreign_keys=ON", "PRAGMA foreign_keys");
const REPLICA_OWNS_WAL_CHECKPOINTS_AND_BUSY_RETRIES: [(&str, &str); 2] = [
    ("PRAGMA wal_autocheckpoint=0", "PRAGMA wal_autocheckpoint"),
    ("PRAGMA busy_timeout=0", "PRAGMA busy_timeout"),
];
async fn configure(conn: &ScopedConnection, page_cache: PageCache) -> Result<(), Error> {
    for (set, read, expected) in &COMMITS_BUFFERED_UNTIL_A_FULL_DEVICE_FLUSH {
        let expected = expected.sql();
        rows(conn, set).await?;
        if rows(conn, read).await? != vec![vec![expected.clone()]] {
            return Err(Error::Durability(format!("{read} is not {expected:?}")));
        }
    }
    let (set, read) = TYPED_TABLE_FOREIGN_KEYS_ENFORCED;
    rows(conn, set).await?;
    if rows(conn, read).await? != vec![vec![SqlValue::Integer(1)]] {
        return Err(Error::Incompatible("foreign keys are not enforced".into()));
    }
    for (set, read) in REPLICA_OWNS_WAL_CHECKPOINTS_AND_BUSY_RETRIES {
        rows(conn, set).await?;
        if rows(conn, read).await? != vec![vec![SqlValue::Integer(0)]] {
            return Err(Error::Incompatible(format!("{read} is not 0")));
        }
    }
    for (name, value) in [
        ("cache_size", -page_cache.kibibytes_per_schema()),
        ("temp.cache_size", -page_cache.kibibytes_per_schema()),
        ("journal_size_limit", group::WAL_CHECKPOINT_BYTES as i64),
        ("analysis_limit", statistics::ROWS_READ_PER_INDEX),
    ] {
        rows(conn, &format!("PRAGMA {name}={value}")).await?;
    }
    Ok(())
}

impl<A: RowApplication> Inner<A> {
    async fn merged_revocations(
        &self,
        learned: &RevocationSet,
    ) -> Result<(RevocationSet, Vec<SignedRevocation>), Error> {
        let time = now()?;
        let needed = self.expired_revocations_still_needed(time).await?;
        let mut merged = self.config.revocations.clone();
        let database = (self.config.publisher, self.definition.app);
        let added = merged
            .merge_keeping(learned, database, time, &needed)
            .map_err(credential)?;
        Ok((merged, added))
    }
    async fn expired_revocations_still_needed(
        &self,
        time: u64,
    ) -> Result<BTreeSet<Commitment>, Error> {
        let mut expired = Vec::new();
        for signed in self.config.revocations.statements() {
            if !signed.live(time) {
                let alone = RevocationSet::try_from(vec![signed.clone()]).map_err(credential)?;
                expired.push((signed.id().map_err(credential)?, alone));
            }
        }
        let mut needed = BTreeSet::new();
        if expired.is_empty() {
            return Ok(needed);
        }
        for row in rows(
            &self.conn,
            "SELECT chain FROM secure_chains UNION SELECT chain FROM secure_revoked_heads",
        )
        .await?
        {
            let [SqlValue::Blob(chain)] = row.as_slice() else {
                return Err(Error::Corrupt("stored credential chain".into()));
            };
            let chain = crate::wire::Chain::from_bytes(chain)?;
            for (id, alone) in &expired {
                if alone.ends_chain(chain.credentials()).map_err(credential)? {
                    needed.insert(*id);
                }
            }
        }
        Ok(needed)
    }
    async fn merge_revocations(
        &mut self,
        revocations: &RevocationSet,
    ) -> Result<Vec<SignedRevocation>, Error> {
        revocations
            .verify_in(
                self.config
                    .credentials
                    .database_context(self.config.publisher)
                    .map_err(credential)?,
            )
            .map_err(credential)?;
        let (merged, added) = self.merged_revocations(revocations).await?;
        if merged == self.config.revocations {
            return Ok(added);
        }
        self.revise_membership();
        let authority_changed = !self.config.revocations.same_authority(&merged);
        let membership_changed = merged
            .certificates()
            .ne(self.config.revocations.certificates());
        let update = if authority_changed {
            "UPDATE secure_metadata SET revocations=?,revision=revision+1 WHERE id=1"
        } else {
            "UPDATE secure_metadata SET revocations=? WHERE id=1"
        };
        let bytes = merged.to_bytes().map_err(credential)?;
        let old_graphs = self.graphs.clone();
        let old_tip = self.workspace.tip;
        let old_author = self.node_author.clone();
        let old_nodes = self.line_nodes.clone();
        let old_followed = self.workspace.followed.clone();
        let old_revocations = self.config.revocations.clone();
        let result = transaction!(self, |inner| {
            inner.invalidate_context();
            inner.config.revocations = merged.clone();
            inner.graphs = old_graphs.clone();
            inner.workspace.tip = old_tip;
            inner.node_author = old_author.clone();
            inner.line_nodes = old_nodes.clone();
            inner.workspace.followed = old_followed.clone();
            inner.conn.execute(update, [bytes.clone()]).await?;
            if authority_changed {
                inner.resolve_revoked(&merged).await?;
                inner.move_authority_on_commit();
            }
            Ok(())
        });
        if let Err(error) = result {
            self.invalidate_context();
            self.graphs = old_graphs;
            self.workspace.tip = old_tip;
            self.node_author = old_author;
            self.line_nodes = old_nodes;
            self.workspace.followed = old_followed;
            self.config.revocations = old_revocations;
            return Err(error);
        }
        self.invalidate_context();
        self.config.revocations = merged;
        if authority_changed {
            self.publish_revision().await?;
        }
        if membership_changed {
            self.membership_events.send_replace(());
        }
        Ok(added)
    }
}
