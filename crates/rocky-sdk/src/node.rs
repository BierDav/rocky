mod repair;
mod requests;
use repair::RepairWork;
mod delivery;
mod discovery;
mod exchange;
use exchange::{Exchanged, PeerWork};
use mesh::ResolveBy;
mod health;
#[cfg(any(test, feature = "test-support"))]
mod held;
mod invitations;
mod key_sources;
mod linking;
mod listed_grants;
mod live_links;
mod managed;
mod membership;
mod mesh;
mod opening;
mod partition;
mod people;
mod recovery;
mod registry;
mod saved_keys;
mod schema_publication;
mod schemas;
mod shared;
mod status;
mod sync_pass;
#[cfg(test)]
pub(crate) use saved_keys::{Interrupted, Interruption, Step};
use sync_pass::{PassKind, PassOutcome};
mod tip_nodes;
#[cfg(any(test, feature = "test-support"))]
mod tip_probes;
mod tips;
mod write_pacing;
use crate::{
    Failure,
    bootstrap_intent::{BootstrapIntent, BootstrapIntentFile, Finished, Imports},
    domain::Domain,
    enrollment::{Contact, Settings, exchange, now},
    peer::{PeerReply, PeerRequest},
    request::Lifecycle,
    secrets::Vault,
    service::{Network, ServiceError},
    sync::{self, Upstream},
    transport::{Protocol, Stream, Transport},
};
use data_encoding::HEXLOWER;
use futures_util::{StreamExt, stream};
#[cfg(test)]
use rocky_core::SqlValue;
use rocky_core::{ResourceScope, TypedRows, commitment};
use rocky_credentials::{IdentityEnrollment, IdentityReply};
use rocky_secure::{
    CredentialChain, EncryptedReplica, Error, KeyMaterial, PrivateKey, PublicKey, RevocationSet,
    SecureSql, SqlOptions, network::link::LinkEnded, secure_node_id,
};
use serde::{Deserialize, Serialize};
pub(crate) use shared::{SettingsCell, SettingsGuard, Shared};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, RwLock, Semaphore, watch};

const INBOUND: usize = 32;
const MET: usize = 64;
const DRAIN: Duration = Duration::from_secs(5);
const IMPORT_SOURCE: Duration = Duration::from_secs(180);

tokio::task_local! {
    static SYNC_PASS: SyncGuard;
}

type PassRoutes = BTreeMap<rocky_secure::PeerId, Option<Contact>>;

const HEAD_START: Duration = Duration::from_secs(5);
const HEAD_START_WHILE_OPENING: Duration = Duration::from_secs(1);

#[derive(Clone)]
struct SyncGuard {
    node: std::sync::Weak<Node>,
    mode: crate::SyncMode,
    authority: watch::Receiver<u64>,
    targets: Arc<std::sync::Mutex<PassRoutes>>,
    dial_limit: Option<Duration>,
}

impl SyncGuard {
    fn dialing_within(self, limit: Duration) -> Self {
        Self {
            dial_limit: Some(limit),
            ..self
        }
    }
    fn head_start(&self) -> Duration {
        match self.dial_limit {
            Some(_) => HEAD_START_WHILE_OPENING,
            None => HEAD_START,
        }
    }
    async fn open_session(
        &self,
        transport: &dyn Transport,
        addresses: &[String],
        scope: rocky_core::Scope,
    ) -> Result<Stream, Failure> {
        let session = transport.session(addresses, scope);
        match self.dial_limit {
            Some(limit) => rocky_platform::time::timeout(limit, session).await?,
            None => session.await,
        }
    }
    fn current(&self, node: &Node) -> bool {
        self.mode != crate::SyncMode::Off
            && node.sync_mode() == self.mode
            && !self.authority.has_changed().unwrap_or(true)
    }
    fn stop(&self, id: rocky_secure::PeerId) -> SyncTargetChanged {
        self.targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, None);
        SyncTargetChanged
    }
    fn check<'a>(
        &self,
        node: &Node,
        target: live_links::DialTarget<'_>,
        settings: &'a Settings,
    ) -> Result<(rocky_secure::PeerId, &'a Contact), SyncTargetChanged> {
        let id = target.id();
        if !self.current(node) {
            return Err(self.stop(id));
        }
        let Some(contact) = target.checked(settings) else {
            if target.already_resolved(settings) {
                return Err(SyncTargetChanged);
            }
            return Err(self.stop(id));
        };
        let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
        let route = targets.entry(id).or_insert_with(|| Some(contact.clone()));
        if route.as_ref() != Some(contact) {
            *route = None;
            return Err(SyncTargetChanged);
        }
        Ok((id, contact))
    }
}

pub(crate) async fn check_sync_issuer(peer: PublicKey, contact: &Contact) -> Result<(), Failure> {
    let Ok(mut guard) = SYNC_PASS.try_with(Clone::clone) else {
        return Ok(());
    };
    let node = guard.node.upgrade().ok_or(SyncTargetChanged)?;
    let issuer = live_links::DialTarget::Known(peer, contact);
    node.revalidate(&mut guard, issuer, EndedChain::MayRenew)
        .await?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EndedChain {
    Stops,
    MayRenew,
}

#[derive(Debug)]
struct SyncTargetChanged;
impl std::fmt::Display for SyncTargetChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the sync target, service, mode or authority changed")
    }
}
impl std::error::Error for SyncTargetChanged {}

#[derive(Debug)]
pub struct Refused(pub String);
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Refused {}
fn refused(error: impl std::fmt::Display) -> Failure {
    Box::new(Refused(error.to_string()))
}
fn named(error: Failure) -> Failure {
    if error.is::<crate::Error>()
        || error.is::<crate::registry::RegistryFull>()
        || error.is::<crate::JoinError>()
        || error.is::<crate::InviteError>()
        || error.is::<crate::AccessError>()
    {
        error
    } else {
        refused(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncState {
    Idle,
    NetworkingDisabled,
    SchemaPublicationPending,
    Connected,
    Revoked,
    Unavailable,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct SyncStatus {
    token: u64,
    state: SyncState,
    retry: bool,
    peers: usize,
    error: Option<String>,
}
impl SyncStatus {
    fn new(state: SyncState) -> Self {
        Self {
            token: 0,
            state,
            retry: false,
            peers: 0,
            error: None,
        }
    }
    fn failed(state: SyncState, error: String, retry: bool) -> Self {
        Self {
            error: Some(error),
            retry,
            ..Self::new(state)
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Stage {
    Open,
    Draining,
    Cancelled,
}
struct Link {
    id: u64,
    transport: Arc<dyn Transport>,
    owned: bool,
    stage: watch::Sender<Stage>,
    server: std::sync::Mutex<Option<rocky_platform::task::JoinHandle<()>>>,
    synchronizer: std::sync::Mutex<Option<rocky_platform::task::JoinHandle<()>>>,
    publisher: std::sync::Mutex<Option<rocky_platform::task::JoinHandle<()>>>,
    discovery: Option<Arc<dyn crate::transport::Discovery>>,
    changes: Option<watch::Receiver<()>>,
    discoverer: std::sync::Mutex<Option<rocky_platform::task::JoinHandle<()>>>,
    active: Arc<Semaphore>,
    peer_admission: [Semaphore; 3],
    live_budget: Arc<Semaphore>,
    live_handshakes: Arc<Semaphore>,
    live: live_links::Registry,
    incoming_exchanges: std::sync::Mutex<Vec<PublicKey>>,
    served: AtomicU64,
    refused: AtomicU64,
}
struct WorkerActivity(watch::Sender<bool>);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExposedKeys {
    UnknownWithoutRegistry,
    NoneLeft,
    Replaced,
}
impl Drop for WorkerActivity {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncActivityState {
    Idle,
    Syncing,
    Bootstrapping,
}
struct SyncActivity(watch::Sender<SyncActivityState>);
impl Drop for SyncActivity {
    fn drop(&mut self) {
        self.0.send_replace(SyncActivityState::Idle);
    }
}
#[derive(Default)]
struct PeerRetry {
    short: bool,
    retry: crate::scheduling::Retry,
    pending: RepairWork,
    differs: bool,
    link: bool,
    link_retry: crate::scheduling::Retry,
    last_immediate_authority_redial: Option<rocky_platform::time::Instant>,
    generation: u64,
    work_generation: u64,
}
struct SyncFailure {
    refused: bool,
    since: Option<u64>,
}
struct Reached {
    at: u64,
    error: Option<String>,
    refused: Vec<ResourceScope>,
    waiting: Vec<ResourceScope>,
    held: Vec<ResourceScope>,
}
impl Reached {
    fn after(result: &Result<Exchanged, Failure>, at: u64) -> Self {
        let (refused, waiting, held) = match result {
            Ok(Exchanged { transfer, .. }) => (
                transfer.refused.clone(),
                transfer.waiting.clone(),
                transfer.held.clone(),
            ),
            Err(_) => (Vec::new(), Vec::new(), Vec::new()),
        };
        Self {
            at,
            error: result.as_ref().err().map(ToString::to_string),
            refused,
            waiting,
            held,
        }
    }
}

const LOCAL_SETTLE: std::time::Duration =
    std::time::Duration::from_millis(if cfg!(test) { 0 } else { 20 });
async fn settle() {
    if !LOCAL_SETTLE.is_zero() {
        rocky_platform::time::sleep(LOCAL_SETTLE).await;
    }
}
struct PublicationPace {
    window: std::time::Duration,
    last: Option<rocky_platform::time::Instant>,
}
impl PublicationPace {
    fn new(window: std::time::Duration) -> Self {
        Self { window, last: None }
    }
    fn wait_until(
        &self,
        now: rocky_platform::time::Instant,
    ) -> Option<rocky_platform::time::Instant> {
        self.last
            .map(|last| last + self.window)
            .filter(|due| *due > now)
    }
    async fn start<P: Future<Output = ()>>(&mut self, passes: &mut stream::FuturesUnordered<P>) {
        if let Some(due) = self.wait_until(rocky_platform::time::Instant::now()) {
            let window = rocky_platform::time::sleep_until(due);
            tokio::pin!(window);
            loop {
                tokio::select! {
                    biased;
                    () = &mut window => break,
                    Some(()) = passes.next(), if !passes.is_empty() => {}
                }
            }
        }
        self.last = Some(rocky_platform::time::Instant::now());
    }
}

#[cfg(test)]
struct Pause {
    reached: tokio::sync::Notify,
    open: tokio::sync::Semaphore,
}
#[cfg(test)]
impl Pause {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            reached: tokio::sync::Notify::new(),
            open: tokio::sync::Semaphore::new(0),
        })
    }
    async fn hold(&self) -> Result<(), Failure> {
        self.reached.notify_one();
        self.open.acquire().await?.forget();
        Ok(())
    }
}

pub(crate) struct Node {
    owner: std::sync::OnceLock<std::sync::Weak<Node>>,
    pub(crate) background: crate::reactor::Background,
    seals_left: AtomicBool,
    finalizing: Mutex<()>,
    finalizing_step: Mutex<()>,
    pub replica: EncryptedReplica<TypedRows>,
    domain: std::sync::RwLock<Arc<Domain>>,
    granted: std::sync::Mutex<Vec<ResourceScope>>,
    pub vault: Vault,
    pub settings: SettingsCell,
    revocation_notice: crate::enrollment::RevocationNotice,
    schema_fetch: Mutex<()>,
    schema_acquisition: std::sync::Mutex<schemas::Acquisition>,
    follow_waits: std::sync::Mutex<schemas::FollowWaits>,
    pub path: PathBuf,
    pub online: AtomicBool,
    pub lifecycle: Mutex<Lifecycle>,
    network: RwLock<Option<Arc<Link>>>,
    current: std::sync::Mutex<Option<Arc<Link>>>,
    detaching: Mutex<()>,
    links: AtomicU64,
    closing: watch::Sender<bool>,
    syncing: Mutex<()>,
    bootstrap: Mutex<()>,
    pub(crate) managed: Option<crate::managed::Active>,
    enrollment_store: std::sync::OnceLock<Arc<dyn crate::extension::AuthorityStore>>,
    redeeming: Mutex<()>,
    #[cfg(test)]
    redemption_hook: std::sync::Mutex<Option<invitations::RedemptionHook>>,
    #[cfg(test)]
    relief_pause: std::sync::Mutex<Option<Arc<Pause>>>,
    #[cfg(test)]
    registry_awaits_key: AtomicBool,
    #[cfg(test)]
    stays_in_contact: AtomicBool,
    #[cfg(test)]
    interruption: std::sync::Mutex<Option<Interruption>>,
    #[cfg(test)]
    peers_never_retry: AtomicBool,
    pub(crate) bootstrap_intent: BootstrapIntentFile,
    retry_seed: u64,
    retries: std::sync::Mutex<BTreeMap<PublicKey, PeerRetry>>,
    key_sources: std::sync::Mutex<key_sources::KeySources>,
    backoff_tip: std::sync::Mutex<Option<rocky_core::TipId>>,
    renewal_retry: std::sync::Mutex<crate::scheduling::Retry>,
    attaches_after_renewal: AtomicBool,
    resolution_retries:
        std::sync::Mutex<BTreeMap<rocky_credentials::PeerId, crate::scheduling::Retry>>,
    unlink_retries: std::sync::Mutex<BTreeMap<rocky_credentials::PeerId, crate::scheduling::Retry>>,
    unlink_delivery: Mutex<()>,
    sync_control: watch::Sender<u64>,
    pub(crate) first_pull: watch::Sender<Option<Result<(), crate::Error>>>,
    worker_running: watch::Sender<bool>,
    sync_state: watch::Sender<SyncActivityState>,
    sync_transition: Mutex<()>,
    automatic: AtomicBool,
    sync_events: watch::Sender<u64>,
    link_events: watch::Sender<()>,
    incoming_seal_check: tokio::sync::Notify,
    sync_status: watch::Sender<SyncStatus>,
    link_revision: AtomicU64,
    passes_started: AtomicU64,
    pub(crate) activity: crate::activity::Activity,
    reached: std::sync::Mutex<BTreeMap<PublicKey, Reached>>,
    met: std::sync::Mutex<BTreeMap<PublicKey, u64>>,
    link_requests: std::sync::Mutex<BTreeMap<PublicKey, crate::self_enrollment::HeldLink>>,
    listed_statements: std::sync::Mutex<listed_grants::ListedGrants>,
    clocks: std::sync::Mutex<BTreeMap<PublicKey, crate::Alert>>,
    mesh: std::sync::Mutex<BTreeMap<PublicKey, health::Held>>,
    admin_watch: std::sync::Mutex<health::AdminWatch>,
    admin_stale_after: u64,
    routine_sealing: crate::RoutineSealing,
    tip_chain: Arc<tokio::sync::Mutex<()>>,
    seal_skipped: std::sync::Mutex<Option<crate::Alert>>,
    history_near_limit: std::sync::Mutex<Option<crate::Alert>>,
    mesh_revision: watch::Sender<u64>,
    report_failing: AtomicBool,
    #[cfg(test)]
    pub(crate) reports_received: AtomicU64,
    #[cfg(test)]
    pub(crate) verified_under_settings: AtomicU64,
    learned: AtomicBool,
    exposure_decided_at: std::sync::Mutex<Option<rocky_core::Commitment>>,
    rights_notice: std::sync::Mutex<Option<PublicKey>>,
    held_rights: std::sync::Mutex<Option<people::HeldUnder>>,
    granted_devices: std::sync::Mutex<std::collections::BTreeSet<PublicKey>>,
    handover: std::sync::Mutex<std::collections::BTreeSet<PublicKey>>,
    import_sources: std::sync::Mutex<
        BTreeMap<
            ResourceScope,
            (
                Option<rocky_core::Commitment>,
                rocky_platform::time::Instant,
            ),
        >,
    >,
    sync_failures: std::sync::Mutex<BTreeMap<(PublicKey, ResourceScope), SyncFailure>>,
    choices: std::sync::Mutex<BTreeMap<PublicKey, crate::PeerChoice>>,
    topics: watch::Sender<u64>,
    announcing: AtomicBool,
    #[cfg(test)]
    pub(crate) discovery_skew: AtomicU64,
    observations: crate::status::Observations,
    node_identity: Result<PublicKey, String>,
    #[cfg(test)]
    status_clock: std::sync::Mutex<Option<(u64, rocky_platform::time::Instant)>>,
    last_reconciliation: std::sync::Mutex<Option<crate::SyncReport>>,
    last_status: std::sync::Mutex<Option<crate::DatabaseStatus>>,
    last_syncs: std::sync::Mutex<BTreeMap<PublicKey, crate::PeerReconciliation>>,
    mailbox: Mutex<Option<crate::delivery::Mailbox>>,
    declared: crate::schema::Schema,
    declared_installed: AtomicBool,
    widened: std::sync::Mutex<std::collections::BTreeSet<String>>,
    signer: Option<Arc<dyn rocky_credentials::IdentityProvider>>,
}

impl Node {
    pub fn domain(&self) -> Arc<Domain> {
        self.domain
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    pub fn new(
        replica: EncryptedReplica<TypedRows>,
        domain: Arc<Domain>,
        vault: Vault,
        settings: Settings,
        path: PathBuf,
        bootstrap_intent: BootstrapIntentFile,
    ) -> Self {
        let settings_schema = settings.schema.clone();
        bootstrap_intent.attach_replica(replica.clone());
        let revocation_notice = crate::enrollment::RevocationNotice::open(replica.clone());
        let observations = crate::status::Observations::default();
        let retry_seed = rocky_platform::entropy::random_u64();
        Self {
            #[cfg(test)]
            status_clock: Default::default(),
            node_identity: vault
                .get("node")
                .map(|key| PrivateKey::from_bytes(&key).public_key())
                .map_err(|error| error.to_string()),
            last_reconciliation: Default::default(),
            last_status: Default::default(),
            held_rights: Default::default(),
            last_syncs: Default::default(),
            mesh: Default::default(),
            link_requests: Default::default(),
            listed_statements: Default::default(),
            mesh_revision: watch::channel(0).0,
            admin_watch: Default::default(),
            admin_stale_after: crate::status::ADMIN_STALE_AFTER.as_secs(),
            routine_sealing: crate::RoutineSealing::default(),
            seal_skipped: Default::default(),
            history_near_limit: Default::default(),
            tip_chain: Default::default(),
            report_failing: AtomicBool::new(false),
            #[cfg(test)]
            reports_received: AtomicU64::new(0),
            #[cfg(test)]
            verified_under_settings: AtomicU64::new(0),
            observations,
            owner: Default::default(),
            background: Default::default(),
            seals_left: AtomicBool::new(false),
            finalizing: Mutex::new(()),
            finalizing_step: Mutex::new(()),
            replica,
            granted: std::sync::Mutex::new(settings.granted(&domain)),
            domain: std::sync::RwLock::new(domain),
            vault,
            settings: SettingsCell::new(settings),
            revocation_notice,
            path,
            online: AtomicBool::new(true),
            lifecycle: Mutex::new(Lifecycle::Active),
            network: RwLock::new(None),
            current: std::sync::Mutex::new(None),
            detaching: Mutex::new(()),
            links: AtomicU64::new(1),
            closing: watch::channel(false).0,
            syncing: Mutex::new(()),
            bootstrap: Mutex::new(()),
            managed: None,
            enrollment_store: std::sync::OnceLock::new(),
            redeeming: Mutex::new(()),
            #[cfg(test)]
            redemption_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            relief_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            registry_awaits_key: AtomicBool::new(false),
            #[cfg(test)]
            stays_in_contact: AtomicBool::new(false),
            #[cfg(test)]
            interruption: std::sync::Mutex::new(None),
            #[cfg(test)]
            peers_never_retry: AtomicBool::new(false),
            bootstrap_intent,
            retry_seed,
            retries: std::sync::Mutex::new(BTreeMap::new()),
            key_sources: Default::default(),
            backoff_tip: std::sync::Mutex::new(None),
            attaches_after_renewal: AtomicBool::new(false),
            renewal_retry: std::sync::Mutex::new(crate::scheduling::Retry::seeded(
                retry_seed, b"renewal",
            )),
            resolution_retries: std::sync::Mutex::new(BTreeMap::new()),
            unlink_retries: std::sync::Mutex::new(BTreeMap::new()),
            unlink_delivery: Mutex::new(()),
            sync_control: watch::channel(0).0,
            first_pull: watch::channel(None).0,
            worker_running: watch::channel(false).0,
            sync_state: watch::channel(SyncActivityState::Idle).0,
            sync_transition: Mutex::new(()),
            automatic: AtomicBool::new(false),
            sync_events: watch::channel(0).0,
            link_events: watch::channel(()).0,
            incoming_seal_check: Default::default(),
            link_revision: AtomicU64::new(0),
            passes_started: AtomicU64::new(0),
            sync_status: watch::channel(SyncStatus::new(SyncState::Idle)).0,
            activity: crate::activity::Activity::new(),
            reached: std::sync::Mutex::new(BTreeMap::new()),
            met: std::sync::Mutex::new(BTreeMap::new()),
            clocks: std::sync::Mutex::new(BTreeMap::new()),
            learned: AtomicBool::new(false),
            exposure_decided_at: std::sync::Mutex::new(None),
            rights_notice: std::sync::Mutex::new(None),
            granted_devices: std::sync::Mutex::new(Default::default()),
            handover: std::sync::Mutex::new(Default::default()),
            import_sources: std::sync::Mutex::new(Default::default()),
            sync_failures: Default::default(),
            choices: std::sync::Mutex::new(BTreeMap::new()),
            topics: watch::channel(0).0,
            announcing: AtomicBool::new(false),
            #[cfg(test)]
            discovery_skew: AtomicU64::new(0),
            mailbox: Mutex::new(None),
            declared: settings_schema,
            declared_installed: AtomicBool::new(false),
            signer: None,
            schema_fetch: Mutex::new(()),
            schema_acquisition: Default::default(),
            follow_waits: Default::default(),
            widened: Default::default(),
        }
    }
    pub fn with_declared(mut self, schema: crate::schema::Schema) -> Self {
        self.declared = schema;
        self
    }
    pub(crate) fn with_admin_stale_after(mut self, after: std::time::Duration) -> Self {
        self.admin_stale_after = after.as_secs();
        self
    }
    pub(crate) fn with_routine_sealing(mut self, sealing: crate::RoutineSealing) -> Self {
        self.routine_sealing = sealing;
        self
    }
    pub(crate) fn with_signer(
        mut self,
        signer: Option<Arc<dyn rocky_credentials::IdentityProvider>>,
    ) -> Self {
        self.signer = signer;
        self
    }
    pub(crate) fn signed<F: std::future::Future>(
        &self,
        call: F,
    ) -> impl std::future::Future<Output = F::Output> + use<F> {
        crate::identities::supplying(self.signer.clone(), call)
    }
    pub async fn application(&self, settings: &Settings) -> Result<crate::DeclaredSchema, Failure> {
        if self.replica.followed_bookmark().await.is_none() {
            return Ok(crate::DeclaredSchema::Ahead);
        }
        settings.application(&self.declared)
    }
    async fn removed_what_the_application_declares(&self) -> Result<Option<crate::Error>, Failure> {
        let settings = self.settings.published();
        let Some((installed, declared)) = settings.upgrade_required(&self.declared)? else {
            return Ok(None);
        };
        Ok(self
            .replica
            .followed_bookmark()
            .await
            .is_some()
            .then(|| crate::Error::schema_mismatch(installed, declared)))
    }
    pub(crate) fn behind_a_removal_it_uses(&self) -> Result<Option<crate::Error>, Failure> {
        Ok(self
            .settings
            .published()
            .upgrade_required(&self.declared)?
            .map(|(installed, declared)| crate::Error::schema_mismatch(installed, declared)))
    }
    pub(crate) async fn refuse_sql_while_declared_ahead(&self) -> Result<(), Failure> {
        if self.declared_installed.load(Ordering::Acquire) {
            return Ok(());
        }
        let settings = self.settings.published();
        if settings.application(&self.declared)? != crate::DeclaredSchema::Ahead {
            self.declared_installed.store(true, Ordering::Release);
            return Ok(());
        }
        if self.replica.followed_bookmark().await.is_none() {
            return Ok(());
        }
        Err(Box::new(crate::Error::schema_mismatch(
            settings.generation,
            self.declared.version,
        )))
    }
    pub(crate) async fn staged_switch_mismatch(&self, error: Failure) -> Failure {
        let staged = matches!(
            error.downcast_ref::<Error>(),
            Some(Error::Application(cause)) if cause.is::<rocky_secure::MigrationPending>()
        );
        if !staged {
            return error;
        }
        let installed = self.settings.lock().await.generation;
        Box::new(crate::Error::schema_mismatch(
            installed,
            self.declared.version,
        ))
    }
    pub(crate) async fn migration(
        &self,
        settings: &Settings,
        application: crate::DeclaredSchema,
    ) -> Result<Option<crate::MigrationStatus>, Failure> {
        let (mut bundles, mut published) = (0, 0);
        let mut pending = false;
        for publication in self.replica.publications().await? {
            if publication.published < publication.bundles
                || !self
                    .replica
                    .migration_checkpoint_listed(publication.id)
                    .await?
            {
                pending = true;
                bundles += publication.bundles;
                published += publication.published;
            }
        }
        if pending {
            return Ok(Some(crate::MigrationStatus::Publishing {
                bundles,
                published,
            }));
        }
        Ok((application == crate::DeclaredSchema::Ahead
            && crate::generation::migrates(&self.declared, settings.generation)
            && !settings.may_migrate(&self.domain())?)
        .then_some(crate::MigrationStatus::FullAccessRequired))
    }
    pub(crate) fn scopes(&self) -> Vec<ResourceScope> {
        self.granted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    fn unpartitioned_scopes(&self) -> Vec<ResourceScope> {
        self.scopes()
            .into_iter()
            .filter(|scope| !self.domain().partitioned_table(scope))
            .collect()
    }
    pub(crate) fn app_scopes(&self) -> Vec<ResourceScope> {
        let registry = self.domain().registry();
        self.scopes()
            .into_iter()
            .filter(|scope| *scope != registry)
            .collect()
    }

    pub fn end_waits(&self) {
        self.closing.send_replace(true);
    }
    pub(crate) async fn admit_sql(&self) -> Result<(), Failure> {
        if self.lifecycle.lock().await.is_logged_out() {
            return Err(refused("this device logged out of the domain"));
        }
        if self.own_revocation().await?.is_some() {
            return Err(Box::new(crate::Error::removed()));
        }
        self.settings.require_current()?;
        self.refuse_sql_while_declared_ahead().await
    }
    pub(crate) async fn sql_session(
        &self,
        options: SqlOptions,
    ) -> Result<SecureSql<TypedRows>, Failure> {
        self.admit_sql().await?;
        Ok(self
            .replica
            .sql_session(self.app_scopes().into_iter().collect(), options)
            .await?)
    }

    fn link_over(
        self: &Arc<Self>,
        transport: crate::transport::Connected,
        owned: bool,
    ) -> Arc<Link> {
        let _ = self.owner.set(Arc::downgrade(self));
        Arc::new(Link {
            id: self.links.fetch_add(1, Ordering::Relaxed),
            owned,
            stage: watch::channel(Stage::Open).0,
            server: std::sync::Mutex::new(None),
            synchronizer: std::sync::Mutex::new(None),
            publisher: std::sync::Mutex::new(None),
            discovery: transport.discovery,
            changes: transport.changes,
            transport: transport.transport,
            discoverer: std::sync::Mutex::new(None),
            active: Arc::new(Semaphore::new(INBOUND)),
            peer_admission: std::array::from_fn(|_| Semaphore::new(INBOUND)),
            live_budget: Arc::new(Semaphore::new(live_links::BUDGET)),
            live_handshakes: Arc::new(Semaphore::new(live_links::BUDGET)),
            live: live_links::Registry::default(),
            incoming_exchanges: Default::default(),
            served: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        })
    }
    fn install(
        self: &Arc<Self>,
        slot: &mut Option<Arc<Link>>,
        transport: crate::transport::Connected,
        owned: bool,
    ) -> Result<(), Failure> {
        let link = self.link_over(transport, owned);
        let accepts = !link.transport.dial_only();
        if accepts {
            link.transport.listen(Some(self.domain().scope), true)?;
        }
        let publisher = crate::reactor::spawn_local(
            "publish_links",
            self.signed(self.clone().publish_links(link.clone())),
        );
        *link
            .publisher
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(publisher);
        let synchronizer = crate::reactor::spawn_local(
            "synchronize",
            self.signed(self.clone().synchronize(link.clone())),
        );
        *link
            .synchronizer
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(synchronizer);
        if accepts {
            let server = crate::reactor::spawn_local(
                "accept",
                self.signed(self.clone().accept(link.clone())),
            );
            *link.server.lock().unwrap_or_else(PoisonError::into_inner) = Some(server);
        }
        if let Some(discovery) = link.discovery.clone() {
            let discoverer = crate::reactor::spawn_local(
                "discover",
                self.signed(self.clone().discover(link.clone(), discovery)),
            );
            *link
                .discoverer
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(discoverer);
        }
        self.occupy(slot, link);
        self.wake_sync();
        Ok(())
    }
    fn occupy(&self, slot: &mut Option<Arc<Link>>, link: Arc<Link>) {
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(link.clone());
        *slot = Some(link);
    }
    pub(crate) async fn link_without_accepting(self: &Arc<Self>, transport: Arc<dyn Transport>) {
        let link = self.link_over(transport.into(), false);
        self.occupy(&mut *self.network.write().await, link);
    }
    pub async fn link(
        self: &Arc<Self>,
        transport: impl Into<crate::transport::Connected>,
        owned: bool,
    ) -> Result<(), Failure> {
        self.install(&mut *self.network.write().await, transport.into(), owned)
    }
    pub async fn attach(self: &Arc<Self>, network: Network) -> Result<(), Failure> {
        let mut slot = self.network.write().await;
        if slot.is_some() {
            return Err(ServiceError::NetworkAttached.into());
        }
        if self.lifecycle.lock().await.is_logged_out() {
            return Err(refused("this device logged out of the domain"));
        }
        let issuer = self.settings.lock().await.issuer();
        let key = Settings::route_secret(&self.vault)?;
        let (transport, owned) = network.start(issuer, key).await?;
        self.install(&mut slot, transport, owned)
    }
    pub async fn detach(&self) {
        let _detaching = self.detaching.lock().await;
        let attached = self.network.read().await.clone();
        let Some(link) = attached else {
            return;
        };
        link.stage.send_replace(Stage::Draining);
        let _ = link.transport.listen(Some(self.domain().scope), false);
        let mut slot = match rocky_platform::time::timeout(DRAIN, self.network.write()).await {
            Ok(slot) => slot,
            Err(_) => {
                link.stage.send_replace(Stage::Cancelled);
                self.network.write().await
            }
        };
        *slot = None;
        self.synced(SyncStatus::new(SyncState::Idle));
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = None;
        drop(slot);
        let server = link
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(server) = server {
            let _ = server.await;
        }
        let synchronizer = link
            .synchronizer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(synchronizer) = synchronizer {
            let _ = synchronizer.await;
        }
        let publisher = link
            .publisher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(publisher) = publisher {
            let _ = publisher.await;
        }
        let discoverer = link
            .discoverer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(discoverer) = discoverer {
            let _ = discoverer.await;
        }
        link.live.wait_empty().await;
        if link.owned {
            link.transport.close().await;
        }
    }
    async fn accept(self: Arc<Self>, link: Arc<Link>) {
        let mut tasks = rocky_platform::task::JoinSet::new();
        let mut stage = link.stage.subscribe();
        loop {
            let inbound = tokio::select! {
                inbound = link.transport.accept() => inbound,
                _ = stage.wait_for(|stage| *stage != Stage::Open) => None,
            };
            let Some(incoming) = inbound else {
                break;
            };
            let protocol = incoming.protocol();
            let budget = if protocol == Protocol::Link {
                &link.live_handshakes
            } else {
                &link.active
            };
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                link.refused.fetch_add(1, Ordering::Relaxed);
                if let rocky_core::net::Incoming::Request(request) = incoming {
                    refuse_over_budget(request);
                }
                continue;
            };
            if protocol != Protocol::Link {
                link.served.fetch_add(1, Ordering::Relaxed);
            }
            let node = self.clone();
            let service = link.clone();
            crate::reactor::spawn_in(&mut tasks, "inbound", async move {
                if let rocky_core::net::Incoming::Stream(Protocol::Link, stream) = incoming {
                    let settings = node.settings.lock().await.clone();
                    use rocky_secure::network::link::AdmissionPhase;
                    let mut phase = AdmissionPhase::default();
                    let result = node
                        .admit_stream(
                            service.clone(),
                            stream,
                            None,
                            settings,
                            Some(permit),
                            &mut phase,
                        )
                        .await;
                    if phase == AdmissionPhase::Provisional {
                        return;
                    }
                    service.served.fetch_add(1, Ordering::Relaxed);
                    if let Err(error) = result {
                        let _ = node.absorb_revocations(Some(&error)).await;
                        node.activity.record_changed(
                            crate::activity::ActivityKind::LinkAdmissionFailed {
                                error: (error.to_string()).to_owned(),
                            },
                        );
                    }
                } else {
                    let _permit = permit;
                    if let rocky_core::net::Incoming::Request(request) = incoming {
                        let _ = node.serve(request).await;
                    }
                }
            });
            while tasks.try_join_next().is_some() {}
        }
        let _ = rocky_platform::time::timeout(DRAIN, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        tasks.shutdown().await;
    }
    async fn networked<T>(
        attached: Option<&Link>,
        work: impl std::future::Future<Output = Result<T, Failure>>,
    ) -> Result<T, Failure> {
        let Some(link) = attached else {
            return work.await;
        };
        let mut stage = link.stage.subscribe();
        tokio::select! {
            result = work => result,
            _ = stage.wait_for(|stage| *stage == Stage::Cancelled) => Err(ServiceError::Closed("network service").into()),
        }
    }

    pub(super) async fn own_routes(&self) -> Vec<crate::Route> {
        match self.current() {
            Some(link) => match link.transport.address().await {
                Ok(Some(address)) => crate::Route::try_from(address).into_iter().collect(),
                _ => Vec::new(),
            },
            None => Vec::new(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    async fn renew_now(&self) -> Result<(), Failure> {
        let attached = self.network.read().await;
        let transport = attached.as_ref().map(|link| &*link.transport);
        Self::networked(attached.as_deref(), async {
            self.renew(transport, true, None, false).await.map(drop)
        })
        .await
    }

    async fn contact_info(&self) -> Result<crate::ContactInfo, Failure> {
        let attached = self.network.read().await;
        let work = async {
            let transport = &*attached
                .as_ref()
                .ok_or(ServiceError::NetworkRequired("contact"))?
                .transport;
            let settings = self.settings.lock().await.clone();
            let (uri, node, routes) = settings.contact(&self.vault, transport).await?;
            Ok(crate::ContactInfo { uri, node, routes })
        };
        Self::networked(attached.as_deref(), work).await
    }

    async fn add_peer(&self, contact: &str) -> Result<PublicKey, Failure> {
        let registry = match self.registry(&*self.settings_snapshot().await).await {
            Ok(registry) => Some(registry),
            Err(error) if waits_on_blockers(&error) => None,
            Err(error) => return Err(error),
        };
        let node = self
            .configure(|settings| {
                let node = settings.add_peer(&self.vault, contact)?;
                if registry
                    .as_ref()
                    .is_some_and(|registry| registry.revoked(&node))
                {
                    return Err("the contact names a revoked device".into());
                }
                Ok(node)
            })
            .await?;
        self.reset_retry(Some(node));
        self.activity
            .record(crate::activity::ActivityKind::PeerAdded {
                peer: (node).to_owned(),
            });
        self.wake_sync();
        Ok(node)
    }

    async fn remove_peer(&self, node: PublicKey) -> Result<(), Failure> {
        self.configure(|settings| {
            settings.remove_peer(node);
            Ok(())
        })
        .await?;
        self.reached()?.remove(&node);
        self.met
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&node);
        if let Some(service) = self.current() {
            service.live.close_peer(node);
        }
        self.retries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&node);
        self.activity
            .record(crate::activity::ActivityKind::PeerRemoved {
                peer: (node).to_owned(),
            });
        self.wake_sync();
        Ok(())
    }

    pub(crate) async fn admit_request(
        &self,
        request: &crate::request::Request,
    ) -> Result<(), Failure> {
        if self.lifecycle.lock().await.is_logged_out() && !request.allowed_after_logout() {
            return Err(refused("this device logged out of the domain"));
        }
        if matches!(
            request,
            crate::request::Request::SignExtension(..)
                | crate::request::Request::DeviceCredential(_)
        ) {
            self.ensure_not_revoked().await?;
        }
        if !request.allowed_during_renewal() {
            self.require_unlocked().await?;
        }
        Ok(())
    }
    async fn require_unlocked(&self) -> Result<(), Failure> {
        let current = self.settings.require_current();
        if current.is_err() {
            self.ensure_not_revoked().await?;
        }
        current
    }
    async fn own_revocation(&self) -> Result<Option<rocky_credentials::SignedRevocation>, Failure> {
        let settings = self.settings_snapshot().await;
        self.revocation_notice.revoked(&settings).await
    }
    pub(crate) async fn refuse_removed_declarations(&self) -> Result<(), Failure> {
        match self.removed_what_the_application_declares().await? {
            Some(mismatch) => Err(mismatch.into()),
            None => Ok(()),
        }
    }
    pub(crate) async fn purge_if_removed(&self) -> Result<(), Failure> {
        if let Ok(Some(_)) = self.own_revocation().await {
            self.replica.forget_everything().await?;
            self.observations.touch();
        }
        Ok(())
    }

    fn reached(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<PublicKey, Reached>>, Failure> {
        self.reached
            .lock()
            .map_err(|_| "peer status poisoned".into())
    }
    async fn configure<T>(
        &self,
        change: impl FnOnce(&mut Settings) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let mut settings = self.settings.lock().await;
        let mut draft = settings.clone();
        let result = change(&mut draft).map_err(named)?;
        if draft.persisted_eq(&settings) {
            *settings = draft;
        } else {
            settings.commit(draft, &self.replica).await?;
        }
        *self.granted.lock().map_err(|_| "scope catalog poisoned")? =
            settings.granted(&self.domain());
        self.replica
            .set_lists_checkpoints(settings.lists_checkpoints(self.domain().scope))
            .await;
        self.observations.touch();
        Ok(result)
    }
    fn current(&self) -> Option<Arc<Link>> {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    #[cfg(any(test, feature = "test-support"))]
    async fn retention(
        &self,
        collection: &str,
        policy: Option<crate::RetentionPolicy>,
        maintain: bool,
    ) -> Result<crate::RetentionStatus, Failure> {
        let scope = self
            .domain()
            .scopes()
            .find(|(name, _)| *name == collection)
            .map(|(_, scope)| scope)
            .filter(|scope| self.scopes().contains(scope))
            .ok_or_else(|| refused("retention scope is not granted"))?;
        if let Some(policy) = policy {
            self.replica.set_retention_policy(scope, policy).await?;
        }
        if maintain {
            self.replica.prune(scope).await?;
        }
        let status = self.replica.checkpoint_status(scope).await?;
        Ok(crate::RetentionStatus {
            policy: self.replica.retention_policy(scope).await?,
            checkpoint: status,
        })
    }
    async fn bootstrap_progress(
        &self,
        intent: Option<&BootstrapIntent>,
    ) -> Result<Option<crate::BootstrapProgress>, Failure> {
        let Some(intent) = intent else {
            return Ok(None);
        };
        let totals = intent.totals();
        if totals.is_empty() {
            return Ok(None);
        }
        let (mut rows_done, mut scopes_done) = (0, 0);
        for planned in totals {
            if intent.imports().includes(&planned.scope) {
                rows_done += self
                    .replica
                    .imported_rows(planned.scope, planned.checkpoint)
                    .await?
                    .min(planned.rows);
            } else {
                rows_done += planned.rows;
                scopes_done += 1;
            }
        }
        Ok(Some(crate::BootstrapProgress {
            rows_done,
            rows_total: totals.iter().map(|planned| planned.rows).sum::<u64>(),
            scopes_done,
            scopes_total: totals.len() as u64,
        }))
    }
    async fn readiness_after(&self, after: &str) -> Result<crate::DatabaseStatus, Failure> {
        let mut revisions = self.replica.observe_revision();
        let mut imports = self.replica.observe_imports().await;
        let mut authority = self.replica.observe_authority().await;
        let mut sync_state = self.sync_state.subscribe();
        let mut closing = self.closing.subscribe();
        let mut events = self.sync_events.subscribe();
        let mut network = self.sync_status.subscribe();
        let mut observations = self.observations.subscribe();
        let mut worker = self.worker_running.subscribe();
        let mut control = self.sync_control.subscribe();
        loop {
            let mut transport = self.current().and_then(|service| service.changes.clone());
            let (time_before_status, instant_before_status) =
                (self.status_time()?, rocky_platform::time::Instant::now());
            let status = self.observed_status().await?;
            if status.token != after {
                return Ok(status);
            }
            tokio::select! {
                changed = revisions.changed() => {
                    changed.map_err(|_| ServiceError::Closed("database"))?
                }
                _ = closing.wait_for(|closing| *closing) => {
                    return Err(ServiceError::Closed("database").into());
                }
                changed = sync_state.changed() => {
                    changed.map_err(|_| ServiceError::Closed("database"))?
                }
                _ = events.changed() => {},
                _ = network.changed() => {},
                _ = observations.changed() => {},
                _ = worker.changed() => {},
                _ = authority.changed() => {},
                _ = control.changed() => {},
                _ = async { match transport.as_mut() { Some(events) => { let _ = events.changed().await; }, None => std::future::pending().await } } => {},
                changed = imports.changed() => {
                    changed.map_err(|_| ServiceError::Closed("database"))?
                }
                _ = async {
                    let settings = self.settings.lock().await;
                    let expires = std::iter::once(settings.expires()).chain(settings.revocations.statements().map(|notice| notice.expiry_day().saturating_mul(rocky_credentials::DAY))).chain(self.health_deadline(time_before_status)).chain(self.stale_deadline(time_before_status)).filter(|expires| *expires > time_before_status && *expires < rocky_credentials::NEVER / 2).min();
                    drop(settings);
                    if let Some(expires) = expires {
                        rocky_platform::time::sleep_until(instant_before_status + Duration::from_secs(expires - time_before_status)).await;
                    } else {
                        std::future::pending().await
                    }
                    Ok::<_, Failure>(())
                } => {},
            }
        }
    }
    #[cfg(test)]
    async fn revoke(&self, target: crate::enrollment::Revoke) -> Result<(), Failure> {
        self.revoke_with(target, &Root::default()).await
    }
    async fn record_ended(
        &self,
        signed: &rocky_credentials::SignedRevocation,
        identity: PublicKey,
    ) -> Result<(), Failure> {
        self.replica.logout().await;
        self.observations.touch();
        let node = PrivateKey::from_bytes(&self.vault.get("node")?).public_key();
        let statement = &signed.statement;
        if !statement.identities.contains(&identity)
            && statement
                .nodes
                .contains(&rocky_credentials::PeerId::of(node))
        {
            self.activity
                .record(crate::activity::ActivityKind::NodeUnlinked {
                    identity: (identity).to_owned(),
                    node: (node).to_owned(),
                });
        } else {
            self.activity
                .record(crate::activity::ActivityKind::IdentityRevoked {
                    identity: (identity).to_owned(),
                });
        }
        Ok(())
    }
    async fn revocation_cut(
        &self,
        target: &crate::enrollment::Revoke,
        membership: &crate::membership::Membership,
    ) -> Result<RevocationCut, Failure> {
        let graph = self.replica.tip_graph(self.domain().scope).await?;
        let (identity, lanes): (PublicKey, std::collections::BTreeSet<PublicKey>) = match *target {
            crate::enrollment::Revoke::Identity(identity)
            | crate::enrollment::Revoke::Admin(identity, _) => (
                identity,
                membership
                    .nodes(&identity)
                    .map(|linked| linked.node)
                    .collect(),
            ),
            crate::enrollment::Revoke::Node { owner, node } => (owner, [node].into()),
            crate::enrollment::Revoke::Rights { .. } => return Ok(Default::default()),
        };
        let (mut cut, dropped) = graph.proposed_cut(&identity, &lanes).map_err(refused)?;
        for lane in lanes {
            if !cut.iter().any(|cut| cut.lane == lane) {
                cut.push(graph.heads(&identity, &lane)?);
            }
        }
        cut.sort_by_key(|cut| (cut.identity, cut.lane));
        Ok((cut, dropped))
    }
    async fn revoke_with(
        &self,
        target: crate::enrollment::Revoke,
        root: &Root,
    ) -> Result<(), Failure> {
        let registry = self.registry(&*self.settings_snapshot().await).await?;
        let membership = self.membership().await?;
        let (cut, dropped) = if root.signer().is_some() {
            self.revocation_cut(&target, &membership).await?
        } else {
            Default::default()
        };
        if !dropped.is_empty() {
            self.activity
                .record(crate::activity::ActivityKind::RevocationCutDroppedStages {
                    identity: None,
                    count: dropped.len(),
                });
        }
        self.rotate_revoked(|draft| {
            draft.begin_revocation_cut(target, (&registry, &membership), root.signer(), cut)?;
            Ok(true)
        })
        .await
        .map(drop)
    }
    pub(super) async fn rotate_revoked(
        &self,
        begin: impl FnOnce(&mut Settings) -> Result<bool, Failure>,
    ) -> Result<bool, Failure> {
        let mut settings = self.settings.lock().await;
        let mut draft = settings.clone();
        let begun = begin(&mut draft).map_err(|error| -> Failure {
            if error.is::<crate::enrollment::RevocationSetFull>()
                || error.is::<crate::enrollment::PublisherRequired>()
            {
                error
            } else {
                refused(error)
            }
        })?;
        if !begun {
            if !draft.persisted_eq(&settings) {
                settings.commit(draft, &self.replica).await?;
            }
            return Ok(false);
        }
        settings.commit(draft.clone(), &self.replica).await?;
        self.check_fault(crate::database::fault::Stage::RevocationBegun)?;
        let rotation = draft
            .authority
            .as_ref()
            .and_then(|authority| authority.rotation.clone())
            .ok_or("the revocation was not begun")?;
        let keys = draft.rotate(&self.vault)?.unwrap_or_default();
        draft.drop_revoked_deliveries();
        settings.commit(draft, &self.replica).await?;
        self.apply(&mut settings, keys).await?;
        let rotated: Vec<_> = settings
            .partitions(&self.domain())?
            .into_iter()
            .filter(|partition| {
                rotation
                    .groups
                    .contains_key(&crate::groups::record_key(&partition.record.address))
            })
            .collect();
        if !rotated.is_empty() {
            self.hold_keys(&settings, &rotated).await?;
        }
        drop(settings);
        Box::pin(self.complete_revocation()).await?;
        if let Err(error) = self.seal_for_members(tips::SealMode::AllowEmpty).await {
            self.activity
                .record(crate::activity::ActivityKind::RevocationSealFailed {
                    error: (error.to_string()).to_owned(),
                });
        }
        self.push_revocations().await;
        Ok(true)
    }
    pub(super) async fn apply(
        &self,
        settings: &mut SettingsGuard<'_>,
        mut keys: Vec<(String, rocky_core::KeyEpoch, [u8; 32])>,
    ) -> Result<(), Failure> {
        let chain = settings.credentials.clone();
        #[cfg(test)]
        self.interrupted_before(Step::Credentials).await?;
        self.replica
            .learn_revocations(&settings.revocations)
            .await?;
        self.replica.renew_credentials(chain.clone()).await?;
        if let Err(error) = self.refresh_line_node(settings).await {
            self.activity
                .record_changed(crate::activity::ActivityKind::LineNodeFailed {
                    error: (error.to_string()).to_owned(),
                });
        }
        keys.sort_by_key(|(_, epoch, _)| *epoch);
        for (name, generation, key) in keys {
            let scope = self
                .domain()
                .scopes()
                .find(|(collection, _)| *collection == name)
                .map(|(_, scope)| scope)
                .ok_or("unknown collection")?;
            #[cfg(test)]
            self.interrupted_before(Step::TableKey).await?;
            self.replica
                .install_key_epoch(KeyMaterial::at(scope, generation, key))
                .await?;
        }
        Ok(())
    }
    async fn renew(
        &self,
        transport: Option<&dyn Transport>,
        learn: bool,
        first: Option<PublicKey>,
        epochs_only: bool,
    ) -> Result<bool, Failure> {
        self.renew_answered_before(None, transport, (learn, first, epochs_only))
            .await
    }
    async fn renew_answered_before(
        &self,
        deadline: Option<rocky_platform::time::Instant>,
        transport: Option<&dyn Transport>,
        (learn, first, epochs_only): (bool, Option<PublicKey>, bool),
    ) -> Result<bool, Failure> {
        self.ensure_not_revoked().await?;
        let attached = self.current();
        let transport = transport.or_else(|| attached.as_ref().map(|link| &*link.transport));
        let contacts_already_looked_up = deadline.is_some();
        if !contacts_already_looked_up && let Some(transport) = transport {
            Box::pin(self.resolve_saved_contacts(transport, ResolveBy::Request)).await;
        }
        let mut current = self.settings.lock().await.clone();
        if !epochs_only && !current.issuer() && current.require_current().is_err() {
            current.absorb_revocations(&self.replica.revocations().await)?;
            match self.known_admin_contacts(&current).await {
                Ok(admins) => {
                    current.regard_as_issuers(&admins);
                }
                Err(error) => tracing::debug!(%error, "using saved contacts for renewal"),
            }
        }
        let deferred: std::collections::BTreeSet<PublicKey> = self
            .retries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, state)| state.retry.failing() || !state.retry.ready())
            .map(|(peer, _)| *peer)
            .collect();
        let request = async {
            if epochs_only {
                current
                    .request_epochs(
                        &self.vault,
                        transport.ok_or(ServiceError::NetworkRequired("epoch delivery"))?,
                        (first, &deferred),
                    )
                    .await
            } else {
                current
                    .request_renewal(&self.vault, transport, learn, (first, &deferred))
                    .await
            }
        };
        let answered = match deadline {
            Some(deadline) => rocky_platform::time::timeout_at(deadline, request).await?,
            None => request.await,
        };
        let mut renewed = match answered {
            Ok(renewed) => renewed,
            Err(error) => {
                if let Some(revoked) = error.downcast_ref::<crate::enrollment::Revoked>() {
                    if self
                        .revocation_notice
                        .record_unless_revoked(&current, revoked.0.clone())
                        .await?
                    {
                        self.record_ended(&revoked.0, current.identity).await?;
                    }
                    self.wake_sync();
                }
                return Err(error);
            }
        };
        let admin_grant = renewed.admin_grant.take();
        let mut settings = self.settings.lock().await;
        self.ensure_not_revoked().await?;
        if !epochs_only && settings.issuer() && !current.issuer() {
            return Ok(false);
        }
        let revokes_new_authors = (!epochs_only || !settings.issuer())
            && settings.revokes_new_authors(&renewed.revocations)?;
        if revokes_new_authors {
            self.bootstrap_intent.request_checkpoint_import().await?;
        }
        if epochs_only {
            renewed.chain = settings.credentials.clone();
        }
        if !epochs_only && settings.require_current().is_err() {
            self.attaches_after_renewal.store(true, Ordering::SeqCst);
        }
        let recovering = !epochs_only && self.attaches_after_renewal.load(Ordering::SeqCst);
        if !epochs_only && renewed.contacted.is_some() {
            let mut known = self.replica.revocations().await;
            known.merge_in(&settings.revocations, settings.database_context()?, now()?)?;
            known.merge_in(&renewed.revocations, settings.database_context()?, now()?)?;
            renewed
                .chain
                .verify_database(settings.database_context()?)?;
            let time = now()?;
            self.domain()
                .verified(&renewed.chain, settings.publisher, &known, time)?
                .selectors(Settings::node_key(&self.vault)?.public_key(), &known, time)?;
        }
        let prior_credentials_pending = settings.pending_access().credentials();
        let (keys, adopted) = settings.adopt(&self.replica, &self.vault, &renewed).await?;
        self.learned.store(false, Ordering::SeqCst);
        if let Some(peer) = renewed.contacted {
            self.inbound_sync(peer);
        }
        let promoted = match admin_grant {
            Some(link) if settings.admin_links().is_none() => {
                let mut draft = (**settings).clone();
                draft
                    .install_admin_grant(&self.vault, link)
                    .map_err(refused)?;
                settings.commit(Shared::new(draft), &self.replica).await?;
                true
            }
            _ => false,
        };
        let mut changed = !epochs_only || adopted || promoted;
        if changed {
            self.apply(&mut settings, keys).await?;
            self.hold_keys(&settings, &settings.partitions(&self.domain())?)
                .await?;
            self.align_renewed_access(&mut settings, recovering, prior_credentials_pending)
                .await?;
        }
        if recovering {
            crate::database::retain(&self.replica, &settings, &self.domain()).await?;
        }
        let installed = settings.clone();
        if settings.issuer() && !promoted {
            drop(settings);
            #[cfg(test)]
            self.interrupted_before(Step::ExposureRotation).await?;
            changed |= self.rotate_exposed_keys().await? == ExposedKeys::Replaced;
            settings = self.settings.lock().await;
        }
        if !changed {
            return Ok(false);
        }
        *self.granted.lock().map_err(|_| "scope catalog poisoned")? =
            settings.granted(&self.domain());
        drop(settings);
        if recovering {
            self.restore_line_signers().await?;
            self.attaches_after_renewal.store(false, Ordering::SeqCst);
        }
        self.refresh_importing().await?;
        self.settings.access_applied(&installed);
        if self.settings.lock().await.issuer() && !promoted {
            Box::pin(self.complete_revocation()).await?;
        }
        if !epochs_only
            && !promoted
            && let Err(error) = Box::pin(self.record_self()).await
        {
            self.activity
                .record(crate::activity::ActivityKind::RegistryFailed {
                    error: (error.to_string()).to_owned(),
                });
        }
        if promoted {
            let _ = Box::pin(self.renew(None, true, None, true)).await;
            self.observations.touch();
        }
        if !epochs_only {
            self.renewal_retry().reset();
        }
        self.wake_sync();
        Ok(true)
    }
    async fn replace_keys_still_exposed(&self, retry_only: bool) {
        let replaced = async {
            let known = self.settings_snapshot().await;
            let revocations = known.revocations.digest(now()?)?;
            let decided_at = || {
                self.exposure_decided_at
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
            };
            let decided = *decided_at() == Some(revocations) && !known.rotation_unfinished();
            if retry_only && decided {
                return Ok(());
            }
            *decided_at() = None;
            match self.rotate_exposed_keys().await? {
                ExposedKeys::UnknownWithoutRegistry => return Ok(()),
                ExposedKeys::NoneLeft => {}
                ExposedKeys::Replaced => {
                    Box::pin(self.complete_revocation()).await?;
                    self.learned.store(false, Ordering::SeqCst);
                    self.wake_sync();
                }
            }
            *decided_at() = Some(revocations);
            Ok::<_, Failure>(())
        };
        if let Err(error) = replaced.await {
            self.activity
                .record_changed(crate::activity::ActivityKind::KeyReplacementFailed {
                    error: error.to_string(),
                });
        }
    }
    async fn rotate_exposed_keys(&self) -> Result<ExposedKeys, Failure> {
        let known = self.settings_snapshot().await;
        let nobody_was_revoked = known.revocations.statements().next().is_none();
        if !known.issuer()
            || (nobody_was_revoked && !known.rotation_unfinished())
            || self.revocation_notice.revoked(&known).await?.is_some()
        {
            return Ok(ExposedKeys::NoneLeft);
        }
        let Some(registry) = self.readable_registry(&known).await? else {
            return Ok(ExposedKeys::UnknownWithoutRegistry);
        };
        let mut settings = self.settings.lock().await;
        let mut draft = settings.clone();
        if !draft.rotation_unfinished() && !draft.begin_exposure_rotation(&registry)? {
            return Ok(ExposedKeys::NoneLeft);
        }
        settings.commit(draft, &self.replica).await?;
        let mut rotated = settings.clone();
        let keys = rotated
            .rotate(&self.vault)?
            .ok_or("exposure rotation intent disappeared")?;
        settings.commit(rotated, &self.replica).await?;
        self.apply(&mut settings, keys).await?;
        self.hold_keys(&settings, &settings.partitions(&self.domain())?)
            .await?;
        Ok(ExposedKeys::Replaced)
    }
    async fn logout(&self, logout: crate::Logout) -> Result<(), Failure> {
        let registry = self.registry(&*self.settings_snapshot().await).await?;
        let membership = self.membership().await?;
        let mut settings = self.settings.lock().await;
        if settings.issuer() && !settings.another_issuer(&registry, &membership) {
            return Err(refused(
                "this device holds the only known copy of the domain's publisher key and cannot log out",
            ));
        }
        self.replica.logout().await;
        settings.logged_out = true;
        settings.save(&self.replica).await?;
        *self.lifecycle.lock().await = Lifecycle::LoggedOut {
            purge_on_close: logout == crate::Logout::PurgeOnClose,
        };
        self.automatic.store(false, Ordering::SeqCst);
        self.wake_sync();
        self.vault.forget(settings.roles())?;
        Ok(())
    }

    pub(crate) async fn initial_sync(&self) -> Result<(), Failure> {
        let network = self.network.read().await;
        let link = network
            .as_ref()
            .ok_or(ServiceError::NetworkRequired("bootstrap"))?;
        let mut stage = link.stage.subscribe();
        tokio::select! {
            result = self.sync_optional(Some(&*link.transport), PassKind::Internal) => result.map(|_| ()),
            _ = stage.wait_for(|stage| *stage == Stage::Cancelled) => Err(ServiceError::Closed("network service").into()),
        }
    }

    fn record_reach(
        &self,
        peer: PublicKey,
        before: Option<Reached>,
        result: &Result<Exchanged, Failure>,
    ) {
        let (before, refused_before, waiting_before) = match before {
            Some(reached) => (Some(reached.error), reached.refused, reached.waiting),
            None => (None, Vec::new(), Vec::new()),
        };
        match result {
            Err(error) => {
                let error = error.to_string();
                if before.flatten().as_ref() != Some(&error) {
                    self.activity
                        .record(crate::activity::ActivityKind::PeerAttemptFailed {
                            peer: (peer).to_owned(),
                            error: (error).to_owned(),
                        });
                }
            }
            Ok(Exchanged { transfer, .. }) => {
                if !matches!(before, Some(None)) {
                    self.activity.record(
                        crate::activity::ActivityKind::PeerReconciliationCompleted {
                            peer: (peer).to_owned(),
                        },
                    );
                }
                let refusals_changed = transfer.refused != refused_before;
                if refusals_changed {
                    let scopes = transfer
                        .refused
                        .iter()
                        .map(|scope| self.scope_label(scope))
                        .collect();
                    self.activity
                        .record(crate::activity::ActivityKind::ScopesRefused {
                            peer: (peer).to_owned(),
                            scopes,
                        });
                }
                if transfer.waiting != waiting_before {
                    let scopes = transfer
                        .waiting
                        .iter()
                        .map(|scope| self.scope_label(scope))
                        .collect();
                    self.activity
                        .record(crate::activity::ActivityKind::ScopesWaiting {
                            peer: (peer).to_owned(),
                            scopes,
                        });
                }
                self.record_transfers(peer, transfer);
            }
        }
    }
    fn record_transfers(&self, peer: PublicKey, transfer: &sync::Transfer) {
        if transfer.scopes.is_empty() {
            return;
        }
        let scopes = transfer
            .scopes
            .iter()
            .map(|(scope, moved)| crate::activity::ActivityTransfer {
                scope: self.scope_label(scope),
                pulled: moved.pulled as u64,
                pushed: moved.pushed as u64,
                bytes: moved.bytes as u64,
            })
            .collect();
        let (pulled, pushed) = transfer
            .scopes
            .iter()
            .fold((0, 0), |(pulled, pushed), (_, moved)| {
                (pulled + moved.pulled, pushed + moved.pushed)
            });
        if pulled + pushed > 0 {
            self.activity.record(crate::activity::ActivityKind::Synced {
                peer: (peer).to_owned(),
                pulled: (pulled) as u64,
                pushed: (pushed) as u64,
                scopes,
            });
        }
        for (scope, moved) in &transfer.scopes {
            if let Some((checkpoint, superseded)) = moved.checkpoint {
                self.activity
                    .record(crate::activity::ActivityKind::CheckpointImported {
                        scope: self.scope_label(scope),
                        peer,
                        checkpoint,
                        superseded,
                    });
            }
        }
    }
    fn scope_label(&self, scope: &ResourceScope) -> crate::activity::ActivityScope {
        let domain = self.domain();
        let own = domain.scopes().find(|(_, own)| own.table == scope.table);
        crate::activity::ActivityScope {
            table: own.map(|(name, _)| name.to_owned()),
            partition: own
                .is_some_and(|(_, own)| own != *scope)
                .then_some(scope.encryption),
        }
    }
    #[cfg(test)]
    pub(crate) fn passes_started(&self) -> u64 {
        self.passes_started.load(Ordering::SeqCst)
    }
    #[cfg(test)]
    pub(crate) async fn starts_more_passes_than(&self, limit: u64) {
        let mut status = self.sync_status.subscribe();
        while self.passes_started() <= limit && status.changed().await.is_ok() {}
    }
    fn wake_sync(&self) {
        self.sync_events
            .send_modify(|event| *event = event.wrapping_add(1));
    }
    fn synced(&self, mut status: SyncStatus) {
        self.sync_status.send_modify(|current| {
            status.token = current.token.wrapping_add(1);
            *current = status;
        });
    }
    fn control_sync(&self) {
        self.sync_control
            .send_modify(|event| *event = event.wrapping_add(1));
        self.wake_sync();
    }
    fn peer_retry(&self, peer: PublicKey) -> PeerRetry {
        let identity = match &self.node_identity {
            Ok(node) => format!("{}:{peer}", node.to_hex()),
            Err(_) => format!("unavailable:{peer}"),
        };
        PeerRetry {
            retry: crate::scheduling::Retry::seeded(self.retry_seed, identity.as_bytes()),
            link_retry: crate::scheduling::Retry::seeded(self.retry_seed, identity.as_bytes()),
            ..PeerRetry::default()
        }
    }
    fn renewal_retry(&self) -> std::sync::MutexGuard<'_, crate::scheduling::Retry> {
        self.renewal_retry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    pub(super) fn reset_retry(&self, peer: Option<PublicKey>) {
        self.renewal_retry().wake();
        let mut retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
        for (node, state) in retries.iter_mut() {
            if peer.is_none_or(|peer| peer == *node) {
                state.retry.wake();
                state.link_retry.wake();
                state.short = false;
                state.generation = state.generation.wrapping_add(1);
            }
        }
    }
    fn mark_met(&self, peer: PublicKey) {
        if let Ok(at) = now() {
            let mut met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
            met.insert(peer, at);
            if met.len() > MET
                && let Some(oldest) = met.iter().min_by_key(|(_, at)| **at).map(|(node, _)| *node)
            {
                met.remove(&oldest);
            }
        }
    }
    fn inbound_sync(&self, peer: PublicKey) {
        self.mark_met(peer);
        let backed_off = self
            .retries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .is_some_and(|state| state.retry.deadline().is_some());
        if backed_off {
            self.reset_retry(Some(peer));
            self.wake_sync();
        }
    }
    fn pending_sync(&self) {
        for state in self
            .retries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values_mut()
        {
            state.request_comparison();
        }
    }
    fn pending_without_links(&self, service: &Link) {
        for (peer, state) in self
            .retries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter_mut()
        {
            if !service.live.contains(*peer) {
                state.request_comparison();
            }
        }
    }
    fn retry_deadline(&self) -> Option<rocky_platform::time::Instant> {
        let renewal = self.renewal_retry().deadline();
        if renewal.is_some() && self.settings.require_current().is_err() {
            return renewal;
        }
        let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
        let peers = retries.values();
        #[cfg(test)]
        let peers = peers.filter(|_| !self.peers_never_retry.load(Ordering::SeqCst));
        peers
            .flat_map(|state| {
                [
                    if state.pending.pending() {
                        state.retry.deadline()
                    } else {
                        None
                    },
                    if state.link {
                        state.link_retry.deadline()
                    } else {
                        None
                    },
                ]
            })
            .flatten()
            .chain(renewal)
            .chain(self.next_key_request())
            .chain(
                self.resolution_retries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .values()
                    .filter_map(crate::scheduling::Retry::deadline),
            )
            .chain(
                self.unlink_retries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .values()
                    .filter_map(crate::scheduling::Retry::deadline),
            )
            .chain(
                self.schema_acquisition
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .retry
                    .deadline(),
            )
            .min()
    }
    async fn synchronize(self: Arc<Self>, link: Arc<Link>) {
        let mut stage = link.stage.subscribe();
        let mut events = self.sync_events.subscribe();
        let mut control = self.sync_control.subscribe();
        let mut frames = self.replica.observe_frames().await;
        let mut revisions = self.replica.observe_revision();
        let mut connectivity = link.changes.clone();
        let mut link_events = self.link_events.subscribe();
        let mut retry_only = false;
        loop {
            if *stage.borrow() != Stage::Open {
                break;
            }
            control.borrow_and_update();
            let missed_queued_work = events.has_changed().unwrap_or(false);
            if missed_queued_work {
                self.pending_sync();
                retry_only = false;
            }
            events.borrow_and_update();
            if self.sync_mode() == crate::SyncMode::Live {
                self.worker_running.send_replace(true);
                let running = WorkerActivity(self.worker_running.clone());
                let result = tokio::select! {
                    biased;
                    _ = stage.wait_for(|stage| *stage != Stage::Open) => break,
                    _ = control.changed() => {
                        self.install_saved_keys().await;
                        continue;
                    }
                    result = async {
                        let attached = self.network.read().await;
                        if attached.as_ref().is_none_or(|current| current.id != link.id) {
                            return Ok(PassOutcome::idle());
                        }
                        let kind = match retry_only {
                            true => PassKind::Retry,
                            false => PassKind::Background,
                        };
                        let result = self.sync_pass(&*link.transport, kind).await;
                        self.open_links(&link).await;
                        result
                    } => result,
                };
                drop(running);
                self.pass_saw_the_ended_pauses();
                self.topics_changed();
                let status = match result {
                    Ok(outcome) => outcome.into_status(),
                    Err(error) if error.is::<crate::enrollment::Revoked>() => {
                        SyncStatus::failed(SyncState::Revoked, error.to_string(), false)
                    }
                    Err(error) => SyncStatus::failed(
                        SyncState::Unavailable,
                        error.to_string(),
                        self.retry_deadline().is_some(),
                    ),
                };
                self.synced(status);
            } else if !self.online.load(Ordering::SeqCst) {
                self.synced(SyncStatus::new(SyncState::NetworkingDisabled));
            }
            retry_only = false;
            let deadline = if self.sync_status.borrow().state == SyncState::Revoked {
                None
            } else {
                self.retry_deadline()
            };
            tokio::select! {
                _ = stage.wait_for(|stage| *stage != Stage::Open) => break,
                _ = control.changed() => {},
                changed = events.changed() => { if changed.is_err() { break; } self.pending_sync(); }
                changed = frames.changed() => { if changed.is_err() { break; } settle().await; self.pending_without_links(&link); retry_only = true; }
                changed = revisions.changed() => { if changed.is_err() { break; } settle().await; self.pending_without_links(&link); retry_only = true; }
                changed = link_events.changed() => { if changed.is_err() { break; } retry_only = true; }
                () = async {
                    match &mut connectivity {
                        Some(events) => { if events.changed().await.is_err() { connectivity = None; } },
                        None => std::future::pending().await,
                    }
                } => { self.reset_retry(None); }
                () = async {
                    match deadline {
                        Some(deadline) => rocky_platform::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                }, if self.sync_mode() == crate::SyncMode::Live => { retry_only = true; }
            }
        }
    }

    async fn sync_optional(
        &self,
        transport: Option<&dyn Transport>,
        kind: PassKind,
    ) -> Result<(crate::SyncReport, bool), Failure> {
        let result = self.reconciliation_pass(transport, kind).await;
        self.topics_changed();
        let (report, outcome) = result?;
        Ok((report, outcome.retry))
    }
    #[cfg(test)]
    async fn sync(&self, transport: &dyn Transport) -> Result<(serde_json::Value, bool), Failure> {
        let (report, retry) = self
            .sync_optional(Some(transport), PassKind::Requested)
            .await?;
        Ok((crate::test_snapshot::Snapshot::snapshot(report), retry))
    }
    async fn sync_pass(
        &self,
        transport: &dyn Transport,
        kind: PassKind,
    ) -> Result<PassOutcome, Failure> {
        self.reconciliation_pass(Some(transport), kind)
            .await
            .map(|(_, outcome)| outcome)
    }
    fn dialed(&self, settings: &Settings, backoff: bool) -> Vec<(PublicKey, Contact)> {
        let reached = self.reached.lock().unwrap_or_else(PoisonError::into_inner);
        let retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
        let needed = self.unpartitioned_scopes();
        let mut targets = settings.targets();
        let waiting = |node: &PublicKey| {
            backoff && retries.get(node).is_some_and(|state| !state.retry.ready())
        };
        targets.sort_by_cached_key(|(node, _)| {
            let meta = settings.contact_meta.get(node);
            (
                waiting(node),
                !meta.is_some_and(|meta| meta.local),
                !reached.get(node).is_some_and(|last| {
                    last.error.is_none() && needed.iter().any(|scope| last.held.contains(scope))
                }),
                !(settings.issuers.contains(node) || meta.is_some_and(|meta| meta.trusted)),
                reached.get(node).map(|last| last.at),
            )
        });
        let mut choices = self.choices.lock().unwrap_or_else(PoisonError::into_inner);
        choices.clear();
        for (index, (node, _)) in targets.iter().enumerate() {
            let meta = settings.contact_meta.get(node);
            let reason = if waiting(node) {
                crate::PeerChoice::Backoff
            } else if index >= crate::enrollment::MAX_DIALED {
                crate::PeerChoice::PassLimit
            } else if meta.is_some_and(|meta| meta.local) {
                crate::PeerChoice::SelectedLocal
            } else if reached.get(node).is_some_and(|last| {
                last.error.is_none() && needed.iter().any(|scope| last.held.contains(scope))
            }) {
                crate::PeerChoice::SelectedHolding
            } else if settings.issuers.contains(node) || meta.is_some_and(|meta| meta.trusted) {
                crate::PeerChoice::SelectedAdmin
            } else {
                crate::PeerChoice::SelectedProbe
            };
            choices.insert(*node, reason);
        }
        targets.truncate(crate::enrollment::MAX_DIALED);
        targets
    }
    async fn absorb_revocations(&self, outcome: Option<&Failure>) -> Result<(), Failure> {
        let rotates_locally = !self.settings.lock().await.renews_from_issuer();
        let registry = if rotates_locally {
            self.readable_registry(&*self.settings_snapshot().await)
                .await?
        } else {
            None
        };
        let held = self.replica.revocations().await;
        let revoking = outcome.and_then(revoked_by);
        let mut settings = self.settings.lock().await;
        let resumes = registry.is_some() && settings.rotation_unfinished();
        if !settings.lacks(&held)? && revoking.is_none() && !resumes {
            return Ok(());
        }
        let mut draft = settings.clone();
        if draft.lacks(&held)? {
            let learned = draft.absorb_revocations(&held)?;
            if learned {
                self.learned.store(true, Ordering::SeqCst);
            }
            if learned && !draft.issuer() {
                self.bootstrap_intent.request_checkpoint_import().await?;
            }
        }
        if let Some(statement) = revoking
            && self
                .revocation_notice
                .record_unless_revoked(&draft, statement.clone())
                .await?
        {
            self.record_ended(&statement, draft.identity).await?;
            self.observations.touch();
            self.wake_sync();
        }
        let rotated = match registry {
            Some(registry) => resumes || draft.begin_exposure_rotation(&registry)?,
            None => false,
        };
        settings.commit(draft, &self.replica).await?;
        if rotated {
            let mut rotation = (*settings).clone();
            let keys = rotation
                .rotate(&self.vault)?
                .ok_or("missing exposure rotation")?;
            settings.commit(rotation, &self.replica).await?;
            self.apply(&mut settings, keys).await?;
            self.hold_keys(&settings, &settings.partitions(&self.domain())?)
                .await?;
        }
        drop(settings);
        if rotated {
            Box::pin(self.complete_revocation()).await?;
        }
        self.refresh_importing().await?;
        self.sweep_deliveries().await?;
        if self.learned.load(Ordering::SeqCst) {
            self.wake_sync();
        }
        Ok(())
    }
    async fn bootstrap_pending(
        &self,
        intent: &BootstrapIntent,
    ) -> Result<Vec<ResourceScope>, Failure> {
        let pending = match intent.imports() {
            Imports::Granted => self.scopes(),
            Imports::Scopes(scopes) => scopes.clone(),
        };
        if pending.iter().any(|scope| !self.scopes().contains(scope)) {
            return Err(refused("bootstrap intent names an ungranted scope"));
        }
        let settings = self.settings.lock().await;
        let imports_checkpoint = |scope: &ResourceScope| {
            let holds_keys = settings.reads_whole(&self.domain(), scope);
            let holds_rows = !self.domain().partitioned_table(scope);
            holds_keys && holds_rows
        };
        Ok(pending.into_iter().filter(imports_checkpoint).collect())
    }
    async fn ensure_not_revoked(&self) -> Result<(), Failure> {
        match self
            .revocation_notice
            .revoked(&self.settings.published())
            .await?
        {
            Some(statement) => Err(Box::new(crate::enrollment::Revoked(statement))),
            None => Ok(()),
        }
    }
    async fn awaits_rotated_keys(&self) -> bool {
        self.learned.load(Ordering::SeqCst) || self.awaits_key_epoch().await
    }
    async fn awaits_key_epoch(&self) -> bool {
        self.replica.blockers().await.is_ok_and(|blockers| {
            blockers.iter().any(|blocker| {
                matches!(
                    blocker.kind,
                    rocky_core::BlockerKind::PendingFrames {
                        reason: rocky_core::WaitReason::OpeningKey,
                        ..
                    }
                )
            })
        })
    }
    async fn awaited_inviter(&self) -> Result<Option<PublicKey>, Failure> {
        Ok(self
            .bootstrap_intent
            .load()
            .await?
            .and_then(|intent| intent.inviter()))
    }
    pub(crate) async fn refresh_importing(&self) -> Result<(), Failure> {
        let pending = match self.bootstrap_intent.load().await? {
            Some(intent) => self.bootstrap_pending(&intent).await.unwrap_or_default(),
            None => Vec::new(),
        };
        self.replica
            .set_importing(pending.into_iter().collect())
            .await;
        Ok(())
    }
    fn keeps_import_source(
        &self,
        scope: ResourceScope,
        peer: PublicKey,
        cursor: Option<rocky_core::Commitment>,
    ) -> bool {
        let linked = self
            .current()
            .is_some_and(|service| service.live.contains(peer));
        let mut sources = self
            .import_sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !linked {
            sources.remove(&scope);
            return false;
        }
        let now = rocky_platform::time::Instant::now();
        let seen = sources.entry(scope).or_insert((cursor, now));
        if seen.0 != cursor {
            *seen = (cursor, now);
        }
        now.duration_since(seen.1) < IMPORT_SOURCE
    }
    async fn reconcile(
        &self,
        transport: &dyn Transport,
        peer: PublicKey,
        contact: &Contact,
        automatic: bool,
    ) -> Result<Exchanged, Failure> {
        let _ = self.observations.partial_transfer(&peer.to_hex());
        let mut result = self
            .reconcile_observed(transport, peer, contact, automatic)
            .await;
        if let Ok(Exchanged { transfer, .. }) = &mut result
            && let Some(cut_off) = self.observations.partial_transfer(&peer.to_hex())
        {
            transfer.add_moved_before_the_link_ended(cut_off);
        }
        if let Ok(Exchanged { transfer, .. }) = &result {
            let mut failures = self
                .sync_failures
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let unanswered =
                |scope| transfer.failed.contains(scope) || transfer.denied.contains(scope);
            for scope in transfer
                .held
                .iter()
                .chain(transfer.scopes.iter().map(|(scope, _)| scope))
            {
                if !unanswered(scope) {
                    failures.retain(|(_, known), _| known != scope);
                }
            }
            for scope in &transfer.refused {
                if !unanswered(scope) {
                    failures.remove(&(peer, *scope));
                }
            }
            for scope in transfer.failed.iter().chain(&transfer.denied) {
                failures
                    .entry((peer, *scope))
                    .and_modify(|failure| failure.refused = transfer.denied.contains(scope))
                    .or_insert_with(|| SyncFailure {
                        refused: transfer.denied.contains(scope),
                        since: now().ok(),
                    });
            }
        }
        if let Ok(exchanged) = &mut result
            && exchanged.work == PeerWork::Done
            && self.owes_retry(peer, &exchanged.transfer).await
        {
            exchanged.work = PeerWork::Owed;
        }
        result
    }
    async fn owes_retry(&self, peer: PublicKey, transfer: &sync::Transfer) -> bool {
        use rocky_core::{ClearsBy, domain_label, scope_label};
        let Ok(blockers) = self.blockers().await else {
            return false;
        };
        let served: std::collections::BTreeSet<String> = transfer
            .held
            .iter()
            .chain(transfer.scopes.iter().map(|(scope, _)| scope))
            .filter(|scope| !transfer.refused.contains(scope))
            .map(scope_label)
            .collect();
        let domain = domain_label(&self.domain().scope);
        let node = peer.to_hex();
        blockers.iter().any(|blocker| {
            let clears = match &blocker.clears_by {
                ClearsBy::AnyPeer | ClearsBy::Admin => true,
                ClearsBy::Peer { node: by } => *by == node,
                ClearsBy::LocalWork
                | ClearsBy::Application
                | ClearsBy::NoPeer
                | ClearsBy::Clock => false,
            };
            clears
                && (served.contains(&blocker.scope)
                    || (blocker.scope == domain && !served.is_empty()))
        })
    }
    async fn sync_guard(&self) -> SyncGuard {
        if let Ok(mut guard) = SYNC_PASS.try_with(Clone::clone) {
            guard.authority.borrow_and_update();
            return guard;
        }
        SyncGuard {
            node: self.owner.get().cloned().unwrap_or_default(),
            mode: self.sync_mode(),
            authority: self.replica.observe_authority().await,
            targets: Default::default(),
            dial_limit: None,
        }
    }
    async fn revalidate_retry(
        &self,
        guard: &mut SyncGuard,
        target: live_links::DialTarget<'_>,
    ) -> Result<Shared<Settings>, Failure> {
        self.revalidate(guard, target, EndedChain::Stops).await
    }
    async fn revalidate(
        &self,
        guard: &mut SyncGuard,
        target: live_links::DialTarget<'_>,
        ended_chain: EndedChain,
    ) -> Result<Shared<Settings>, Failure> {
        let changed = if guard.authority.has_changed()? {
            guard.authority.borrow_and_update();
            self.ensure_not_revoked().await?;
            Some(self.replica.revocations().await)
        } else {
            None
        };
        let settings = self.settings.lock().await.clone();
        let (id, _) = guard.check(self, target, &settings)?;
        if let Some(held) = changed
            && (held.revokes_reference(&id)
                || held.revoking_holder(&settings.credentials)?.is_some()
                || (ended_chain == EndedChain::Stops && held.ends_chain(&settings.credentials)?))
        {
            return Err(Box::new(guard.stop(id)));
        }
        Ok(settings)
    }
    async fn reconcile_observed(
        &self,
        transport: &dyn Transport,
        peer: PublicKey,
        contact: &Contact,
        automatic: bool,
    ) -> Result<Exchanged, Failure> {
        let mut result = Err("link authority kept changing during reconciliation".into());
        let mut guard = self.sync_guard().await;
        for index in 0..4 {
            if index != 0 {
                self.revalidate_retry(&mut guard, live_links::DialTarget::Known(peer, contact))
                    .await?;
            }
            let revocations = self.replica.revocation_digest().await?;
            let first_attempt_id = self.observations.next_id();
            let mut attempt = self.observations.begin(
                peer.to_hex(),
                crate::AttemptOperation::Reconcile,
                crate::AttemptStage::ResolveRoute,
            );
            result = self
                .exchange(transport, peer, contact, automatic, &mut attempt)
                .await;
            if result.is_err()
                && attempt.current_stage() == crate::AttemptStage::ResolveRoute
                && let Some(link) = self
                    .observations
                    .snapshot()
                    .into_iter()
                    .filter(|item| {
                        item.target == peer.to_hex()
                            && item.operation == crate::AttemptOperation::OpenLink
                            && item.id >= first_attempt_id
                    })
                    .max_by_key(|item| item.id)
            {
                attempt.stage(link.stage);
            }
            let failure = result
                .as_ref()
                .err()
                .map(|error| crate::status::failure(error, &attempt.current_stage()));
            attempt.finish(failure);
            if result
                .as_ref()
                .is_err_and(|error| error.is::<SyncTargetChanged>())
            {
                break;
            }
            self.absorb_revocations(result.as_ref().err()).await?;
            if result.is_err() && self.replica.revocation_digest().await? != revocations {
                result = Err(Box::new(sync::Learned));
                break;
            }
            let interrupted = result.as_ref().err().is_some_and(|error| match error
                .downcast_ref::<rocky_secure::Error>(
            ) {
                Some(rocky_secure::Error::Io(error)) => matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                ),
                Some(rocky_secure::Error::Application(cause)) => {
                    cause.is::<rocky_secure::network::link::AuthorityChanged>()
                        || matches!(
                            cause.downcast_ref::<LinkEnded>(),
                            Some(LinkEnded::Link | LinkEnded::BeforeReconcileFinish)
                        )
                }
                _ => false,
            });
            if result.is_ok() || !interrupted {
                break;
            }
        }
        let exchanged = result?;
        let met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
        let mut handover = self.handover.lock().unwrap_or_else(PoisonError::into_inner);
        handover.insert(peer);
        if handover.len() > 16
            && let Some(oldest) = handover
                .iter()
                .min_by_key(|node| (met.get(node).copied().unwrap_or_default(), **node))
                .copied()
        {
            handover.remove(&oldest);
        }
        Ok(exchanged)
    }
    pub(super) async fn request_link(
        &self,
        transport: &dyn Transport,
        peer: PublicKey,
        contact: &Contact,
        automatic: bool,
    ) -> Result<rocky_secure::network::link::channels::Handle, Failure> {
        let mut attempt = None;
        let result = self
            .request_link_observed(transport, peer, contact, automatic, &mut attempt)
            .await;
        if let Some(attempt) = attempt {
            let failure = result
                .as_ref()
                .err()
                .map(|error| crate::status::failure(error, &attempt.current_stage()));
            attempt.finish(failure);
        }
        result
    }
    async fn request_link_observed(
        &self,
        transport: &dyn Transport,
        peer: PublicKey,
        contact: &Contact,
        automatic: bool,
        attempt: &mut Option<crate::status::Attempt>,
    ) -> Result<rocky_secure::network::link::channels::Handle, Failure> {
        let addresses = contact.addresses(transport);
        let mut guard = self.sync_guard().await;
        let service = self
            .current()
            .ok_or(ServiceError::NetworkRequired("sync"))?;
        if addresses.is_empty() && !service.live.contains(peer) {
            return Err(ServiceError::no_route("the peer", transport).into());
        }
        for _ in 0..4 {
            self.revalidate_retry(&mut guard, live_links::DialTarget::Known(peer, contact))
                .await?;
            if let Some(open) = service
                .live
                .usable_link_or_dial_slot(peer, automatic)
                .await?
            {
                return Ok(open);
            }
            if automatic && service.live.registered(peer) {
                continue;
            }
            if automatic
                && self
                    .retries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&peer)
                    .is_some_and(|state| !state.retry.ready())
            {
                return Err(ServiceError::dial_failed(
                    "peer dial is deferred by backoff".into(),
                ));
            }
            let _opening = self.opening(&service, peer);
            let current_attempt = attempt.insert(self.observations.begin(
                peer.to_hex(),
                crate::AttemptOperation::OpenLink,
                crate::AttemptStage::Dial,
            ));
            let owner = self
                .owner
                .get()
                .and_then(std::sync::Weak::upgrade)
                .ok_or("network owner ended")?;
            let admitted = Box::pin(owner.dial_link(
                &service,
                transport,
                live_links::DialTarget::Known(peer, contact),
                &guard,
                current_attempt,
            ))
            .await;
            if let Err(error) = admitted {
                let changed = error.downcast_ref::<rocky_secure::Error>().is_some_and(|error| {
                    matches!(error, rocky_secure::Error::Application(cause) if cause.is::<rocky_secure::network::link::AuthorityChanged>())
                });
                if changed {
                    if let Some(attempt) = attempt.take() {
                        let failure = crate::status::failure(&error, &attempt.current_stage());
                        attempt.finish(Some(failure));
                    }
                    self.absorb_revocations(Some(&error)).await?;
                    continue;
                }
                return Err(error);
            }
            if let Some(open) = service.live.handle(peer) {
                return Ok(open);
            }
        }
        Err(Box::new(rocky_secure::Error::Application(Box::new(
            rocky_secure::network::link::AuthorityChanged,
        ))))
    }
    pub async fn serve(&self, request: rocky_core::net::Request) -> Result<(), Failure> {
        let result = async {
            let frame = crate::peer::RequestFrame::from_bytes(&request.bytes).map_err(refused)?;
            if !self.online.load(Ordering::SeqCst) || self.lifecycle.lock().await.is_logged_out() {
                return Err(refused("networking is disabled or this device logged out"));
            }
            let (_, class) = frame.request.requirements();
            let service = self.current();
            let _permit = service
                .as_ref()
                .map(|service| {
                    service.peer_admission[class as usize]
                        .try_acquire()
                        .map_err(|_| peer_admission_exhausted())
                })
                .transpose()?;
            let reply = self.answer_peer(frame.request).await?;
            Ok(reply)
        }
        .await
        .map_err(|error| crate::peer::failure(&error));
        request.respond(crate::peer::reply_bytes(result)?).await?;
        Ok(())
    }

    async fn answer_peer(&self, request: PeerRequest) -> Result<PeerReply, Failure> {
        self.settings.require_current()?;
        if matches!(
            request,
            PeerRequest::Renew(_) | PeerRequest::Epochs(_) | PeerRequest::Policy
        ) && !self.settings.lock().await.issuer()
        {
            return Err(refused("only an issuer renews devices or supplies policy"));
        }
        match request {
            PeerRequest::Renew(request) => Ok(PeerReply::Renew(
                Box::pin(self.answer_renewal(&request.to_bytes()?)).await?,
            )),
            PeerRequest::Epochs(request) => {
                let settings = self.settings.lock().await.clone();
                if !settings.issuer() {
                    return Err(refused("only an issuer supplies epochs"));
                }
                let signed = &request.request;
                signed.chain.verify_database(settings.database_context()?)?;
                signed.verify(
                    PrivateKey::from_bytes(&self.vault.get("node")?).public_key(),
                    settings.publisher,
                    (now()?, 300),
                )?;
                let mut current = self.settings.lock().await;
                if let Some(statement) = current.revoking(&request.revocations)? {
                    if self
                        .revocation_notice
                        .record_unless_revoked(&current, statement.clone())
                        .await?
                    {
                        self.record_ended(&statement, current.identity).await?;
                    }
                    return Err(Box::new(crate::enrollment::Revoked(statement)));
                }
                let mut draft = current.clone();
                if draft.absorb_revocations(&request.revocations)? {
                    self.learned.store(true, Ordering::SeqCst);
                    self.wake_sync();
                    current.commit(draft, &self.replica).await?;
                    self.apply(&mut current, Vec::new()).await?;
                    self.hold_keys(&current, &current.partitions(&self.domain())?)
                        .await?;
                }
                let reply = current.answer_epochs(&self.vault, &request.request.to_bytes()?)?;
                drop(current);
                Ok(PeerReply::Epochs(reply))
            }
            PeerRequest::Policy => {
                let mut settings = self.settings.lock().await.clone();
                settings.learn_revocations(&self.replica.revocations().await)?;
                let mut known = settings.revocations.clone();
                if let Some(ended) = self.revocation_notice.revoked(&settings).await? {
                    known.merge_in(
                        &RevocationSet::try_from(vec![ended])?,
                        settings.database_context()?,
                        now()?,
                    )?;
                }
                Ok(PeerReply::Policy(known))
            }
            PeerRequest::Identity(enrollment) => match *enrollment {
                IdentityEnrollment::Shared(request) => {
                    let mut settings = self.settings.lock().await.clone();
                    settings.bootstrap = Some(self.enrollment_bootstrap().await?);
                    settings.learn_revocations(&self.replica.revocations().await)?;
                    Ok(PeerReply::Identity(self.answer_link(&settings, request)?))
                }
                IdentityEnrollment::Installation(request) => Ok(PeerReply::Identity(
                    Box::pin(self.answer_installation(*request)).await?,
                )),
                IdentityEnrollment::Invited(request) => Ok(PeerReply::Identity(
                    Box::pin(self.answer_invitation(request)).await?,
                )),
            },
            PeerRequest::LinkEnroll(certificate) => {
                Ok(PeerReply::LinkEnroll(self.accept_link(*certificate).await?))
            }
            PeerRequest::Unlink(known) => {
                self.accept_unlink(*known).await?;
                let settings = self.settings.lock().await;
                let database = settings.database_context()?;
                let mut committed = settings.revocations.clone();
                if let Some(ended) = self.revocation_notice.revoked(&settings).await? {
                    committed.merge_in(&RevocationSet::try_from(vec![ended])?, database, now()?)?;
                }
                Ok(PeerReply::Unlink(Box::new(
                    rocky_credentials::UnlinkReply::sign(
                        committed,
                        database,
                        &Settings::node_key(&self.vault)?,
                    )?,
                )))
            }
            PeerRequest::Resolve(request) => Ok(PeerReply::Resolve(
                request.answer(&Settings::node_key(&self.vault)?)?,
            )),
            PeerRequest::TipInventory(request) => Ok(PeerReply::TipInventory(
                self.listed_inventory_page(&request).await?,
            )),
            PeerRequest::TipStatements(request) => Ok(PeerReply::TipStatements(
                self.listed_statement_page(&request).await?,
            )),
            PeerRequest::TipSchema { manifest } => Ok(PeerReply::TipSchema(
                if self.replica.private_schema().await? {
                    None
                } else {
                    self.replica.tip_schema(manifest).await?
                },
            )),
        }
    }
}

#[derive(Default)]
pub(crate) struct Root(Option<crate::identities::Loan>);
impl Root {
    pub(crate) fn lent(loan: Option<crate::identities::Loan>) -> Self {
        Self(loan)
    }
    pub(crate) fn signer(&self) -> Option<&dyn rocky_credentials::IdentityProvider> {
        self.0.as_ref().and_then(crate::identities::Loan::signer)
    }
}
fn revoked_by(error: &Failure) -> Option<rocky_credentials::SignedRevocation> {
    match error.downcast_ref::<Error>()? {
        Error::Application(error) => error
            .downcast_ref::<rocky_secure::network::Revoked>()
            .map(|revoked| (*revoked.0).clone()),
        _ => None,
    }
}
fn renewal_cannot_repair(error: &Failure) -> bool {
    match error.downcast_ref::<Error>() {
        Some(Error::Io(_)) => true,
        Some(Error::Application(cause))
            if cause.is::<rocky_secure::network::CheckpointSuperseded>()
                || cause.is::<LinkEnded>() =>
        {
            true
        }
        Some(Error::Rejected(reason)) => {
            reason.starts_with("link ") || reason.ends_with(" timeout")
        }
        _ => false,
    }
}
fn peer_admission_exhausted() -> Failure {
    Box::new(ServiceError::Unreachable(crate::service::Cause::new(
        "peer RPC admission budget".into(),
    )))
}
fn refuse_over_budget(request: rocky_core::net::Request) {
    let refused = crate::peer::reply_bytes(Err(crate::peer::failure(&peer_admission_exhausted())))
        .and_then(|bytes| request.respond_without_awaiting_delivery(bytes));
    if let Err(error) = refused {
        tracing::debug!(%error, "an over-budget peer RPC was dropped unanswered");
    }
}
pub(crate) fn typed_error(error: &Failure) -> crate::Error {
    use crate::{DenyReason, Right};
    if let Some(peer) = error.downcast_ref::<crate::peer::PeerError>() {
        return crate::peer::remote(peer);
    }
    if error.is::<crate::enrollment::Revoked>() || revoked_by(error).is_some() {
        return crate::Error::removed();
    }
    if error.is::<crate::enrollment::PublisherRequired>() {
        return crate::Error::refused(Right::Administer, DenyReason::OwnerRequired);
    }
    typed_cause(error.as_ref(), error.to_string())
}
fn typed_cause(
    error: &(dyn std::error::Error + Send + Sync + 'static),
    detail: String,
) -> crate::Error {
    use crate::ErrorKind as Kind;
    if let Some(error) = error.downcast_ref::<crate::Error>() {
        return error.clone();
    }
    let kind = if error.is::<crate::registry::RegistryFull>() {
        Kind::RegistryFull
    } else if let Some(error) = error.downcast_ref::<crate::InviteError>() {
        Kind::Invite(*error)
    } else if let Some(error) = error.downcast_ref::<crate::JoinError>() {
        Kind::Join(*error)
    } else if let Some(error) = error.downcast_ref::<crate::LinkError>() {
        Kind::Link(*error)
    } else if let Some(error) = error.downcast_ref::<crate::AccessError>() {
        Kind::Access(error.clone())
    } else if error.is::<crate::enrollment::RevocationSetFull>() {
        Kind::RevocationSetFull
    } else if error.is::<Refused>() {
        Kind::Rejected
    } else if let Some(service) = error.downcast_ref::<ServiceError>() {
        Kind::Service(service.clone())
    } else if let Some(schema) = error.downcast_ref::<crate::SchemaError>() {
        Kind::Schema(Box::new(schema.clone()))
    } else if let Some(decode) = error.downcast_ref::<crate::DecodeError>() {
        Kind::Decode(decode.clone())
    } else if let Some(refusal) = error.downcast_ref::<crate::StoreOnlyRefusal>() {
        Kind::StoreOnly(*refusal)
    } else if let Some(required) = error.downcast_ref::<crate::RolloutConfirmationRequired>() {
        Kind::RolloutConfirmation(Box::new(required.clone()))
    } else if let Some(in_use) = error.downcast_ref::<crate::RoleInUse>() {
        Kind::RoleInUse(in_use.clone())
    } else if let Some(failure) = error.downcast_ref::<rocky_core::LineNodeFailure>() {
        let blocker = rocky_core::Blocker {
            scope: String::new(),
            kind: rocky_core::BlockerKind::LineNode {
                failure: Some(failure.clone()),
            },
            clears_by: failure.clears_by(),
            since: None,
        };
        match crate::Blockers::new(vec![blocker]) {
            Some(blockers) => Kind::Blocked {
                table: None,
                blockers,
            },
            None => Kind::Internal,
        }
    } else if let Some(credentials) = error.downcast_ref::<rocky_credentials::Error>() {
        match credentials {
            rocky_credentials::Error::Provider(_) => Kind::Storage,
            _ => Kind::Rejected,
        }
    } else if error.is::<std::io::Error>() {
        Kind::Storage
    } else if let Some(error) = error.downcast_ref::<Error>() {
        return storage_error(error, detail);
    } else {
        Kind::Internal
    };
    crate::Error::new(kind, detail)
}
pub(crate) fn waits_on_blockers(error: &Failure) -> bool {
    matches!(typed_error(error).kind(), crate::ErrorKind::Blocked { .. })
}
fn storage_error(error: &Error, detail: String) -> crate::Error {
    use crate::ErrorKind as Kind;
    let kind = match error {
        Error::Application(cause) if cause.is::<rocky_secure::StoreSuperseded>() => {
            Kind::StoreSuperseded
        }
        Error::Application(cause) if cause.is::<rocky_secure::ReplicaDiverged>() => {
            Kind::ReplicaDiverged
        }
        Error::Application(cause)
            if cause.is::<LinkEnded>() || cause.is::<rocky_secure::network::MissingOperation>() =>
        {
            Kind::Rejected
        }
        Error::Application(cause) => return typed_cause(cause.as_ref(), detail),
        Error::Rejected(_) | Error::Protocol(_) => Kind::Rejected,
        Error::Blocked(blockers) => match crate::Blockers::new(blockers.clone()) {
            Some(blockers) => Kind::Blocked {
                table: None,
                blockers,
            },
            None => Kind::Internal,
        },
        Error::Incompatible(_) => Kind::UnsupportedGeneration,
        Error::Conflict => Kind::Conflict,
        Error::HistoryFull => return crate::Error::history_full(),
        Error::RetryExhausted => Kind::Busy,
        Error::Storage(_) if error.is_retryable() => Kind::Busy,
        Error::Quota { .. } => Kind::Quota,
        Error::TooLarge { limit, size, max } => Kind::TooLarge {
            limit: match limit {
                rocky_storage::Limit::Intent => crate::Limit::Intent,
                rocky_storage::Limit::Frame => crate::Limit::Frame,
            },
            size: *size,
            max: *max,
        },
        Error::Closed => Kind::Closed,
        Error::Sql(sql) => return crate::connection::sql_error(sql, detail),
        Error::Io(_)
        | Error::Storage(_)
        | Error::Corrupt(_)
        | Error::Durability(_)
        | Error::Rollback { .. } => Kind::Storage,
        Error::InjectedFailure => Kind::Internal,
    };
    crate::Error::new(kind, detail)
}
#[cfg(test)]
pub(crate) fn error(error: &Failure) -> serde_json::Value {
    let failure = typed_error(error);
    let mut value = serde_json::json!({"code": failure.code(), "retryable": failure.retryable(), "message": failure.to_string()});
    if !failure.blockers().is_empty() {
        value["blockers"] = serde_json::json!(failure.blockers());
    }
    value
}

type RevocationCut = (
    Vec<rocky_credentials::Cut>,
    Vec<(PublicKey, rocky_credentials::Head)>,
);
#[cfg(test)]
mod error_tests {
    use super::*;

    fn code(failure: Failure) -> (String, bool) {
        let value = error(&failure);
        (
            value["code"].as_str().unwrap_or_default().to_owned(),
            value["retryable"].as_bool().unwrap_or_default(),
        )
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_schema_mismatch_names_both_versions_and_who_clears_it() {
        let behind: Failure = Box::new(crate::Error::schema_mismatch(3, 2));
        assert_eq!(
            crate::Error::from_failure(&behind).kind(),
            &crate::ErrorKind::SchemaMismatch {
                installed: 3,
                declared: 2
            }
        );
        assert!(
            behind.to_string().contains("upgrade the application"),
            "{behind}"
        );
        assert_eq!(code(behind), ("schema_mismatch".into(), false));
        let ahead = crate::Error::schema_mismatch(2, 3);
        assert!(
            ahead.to_string().contains("an admin device must publish"),
            "{ahead}"
        );
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_full_history_is_its_own_kind_and_not_a_retryable_busy() {
        let full: Failure = Box::new(Error::HistoryFull);
        let typed = crate::Error::from_failure(&full);
        assert_eq!(typed.kind(), &crate::ErrorKind::HistoryFull);
        assert!(
            typed.to_string().contains("once an admin device seals"),
            "{typed}"
        );
        assert_eq!(code(full), ("history_full".into(), false));
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_superseded_store_refusal_is_typed_and_final() {
        let superseded: Failure = Box::new(Error::Application(Box::new(
            rocky_secure::StoreSuperseded {
                node: rocky_secure::PrivateKey::new().public_key(),
                scope: rocky_core::ResourceScope {
                    domain: rocky_core::Scope {
                        mesh: rocky_core::MeshId([1; 16]),
                        app: rocky_core::AppId([2; 16]),
                        domain: rocky_core::DomainId([3; 16]),
                    },
                    encryption: [4; 32],
                    table: [5; 32],
                },
                held: 2,
                reported: 4,
            },
        )));
        let typed = crate::Error::from_failure(&superseded);
        assert_eq!(typed.kind(), &crate::ErrorKind::StoreSuperseded);
        assert!(typed.to_string().contains("re-invite it as a new device"));
        assert_eq!(code(superseded), ("store_superseded".into(), false));
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_diverged_replica_is_typed_and_final() {
        let diverged: Failure = Box::new(Error::Application(Box::new(
            rocky_secure::ReplicaDiverged {
                reason: "identity ledger or summary differs from its history".into(),
            },
        )));
        let typed = crate::Error::from_failure(&diverged);
        assert_eq!(typed.kind(), &crate::ErrorKind::ReplicaDiverged);
        assert_eq!(code(diverged), ("replica_diverged".into(), false));
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn other_corruption_stays_a_storage_error() {
        let corrupt: Failure = Box::new(Error::Corrupt("damaged page".into()));
        assert_eq!(
            crate::Error::from_failure(&corrupt).kind(),
            &crate::ErrorKind::Storage
        );
    }
}
#[cfg(all(test, not(target_family = "wasm")))]
mod delivery_tests;

#[cfg(all(test, not(target_family = "wasm")))]
mod revocation_tests;
#[cfg(all(test, not(target_family = "wasm")))]
mod rights_change_tests;
#[cfg(all(test, not(target_family = "wasm")))]
mod sync_tests;
#[cfg(all(test, not(target_family = "wasm")))]
mod wide_schema_tests;
#[cfg(test)]
mod publication_pace_tests {
    use super::PublicationPace;
    use rocky_platform::time::Instant;
    use std::time::Duration;

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_pass_in_flight_keeps_running_while_a_burst_waits_out_the_window() {
        let window = Duration::from_millis(20);
        let mut pace = PublicationPace::new(window);
        let mut idle = futures_util::stream::FuturesUnordered::<std::future::Ready<()>>::new();
        pace.start(&mut idle).await;
        let burst = Instant::now();
        let ran = std::cell::Cell::new(None);
        let mut passes = futures_util::stream::FuturesUnordered::new();
        passes.push(async { ran.set(Some(Instant::now())) });
        pace.start(&mut passes).await;
        assert_eq!(
            ran.get(),
            Some(burst),
            "a pass in flight stalled until the window ended, so a replica lock handed to it stayed taken"
        );
        assert_eq!(Instant::now(), burst + window);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_lone_change_publishes_at_once_and_a_burst_waits_out_the_window() {
        let window = Duration::from_millis(20);
        let start = Instant::now();
        let mut pace = PublicationPace::new(window);
        assert_eq!(
            pace.wait_until(start),
            None,
            "the first publication starts at once"
        );
        pace.last = Some(start);
        assert_eq!(
            pace.wait_until(start + Duration::from_millis(5)),
            Some(start + window),
            "a change inside the window coalesces until the window ends"
        );
        assert_eq!(
            pace.wait_until(start + window),
            None,
            "a change after a quiet window publishes at once"
        );
    }
}
