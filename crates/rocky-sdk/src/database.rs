use crate::{
    Configuration, Failure,
    bootstrap_intent::BootstrapIntentFile,
    connection::{self, ConnectionOptions, Page, TableEvents},
    enrollment::{DEFAULT_TTL, Settings, now},
    node::{self, Node},
    pause,
    rollout::{Confirmation, RolloutImpact},
    schema::Schema,
    secrets::{FileSecretStore, SecretStore},
    service::{Network, ServiceError},
};
use rocky_secure::EncryptedReplica;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};

pub(crate) mod fault;
pub(crate) mod incarnation;
mod reads;
mod residence;

/// A new database and the keys that own it, returned once.
pub struct Created {
    /// The open database.
    pub database: Database,
    /// The offline root key; store its phrase offline, as only `make_admin` and `revoke_admin` need
    /// it.
    pub root: crate::RootKey,
    /// The owner's person key, the one `root.identity()` derives; store it in the app's secure
    /// storage and pass it to `Configuration::identity`.
    pub owner: crate::IdentityKey,
}
pub(crate) enum Install {
    Create {
        root: std::sync::Mutex<Option<Arc<dyn crate::IdentityProvider>>>,
        owner: Arc<dyn crate::IdentityProvider>,
    },
    Identity {
        contact: String,
        confirmed: Option<Arc<crate::self_enrollment::AwaitingLink>>,
    },
    Invited {
        code: crate::InvitationCode,
    },
    Installed,
    Managed(Box<crate::managed::Session>),
}
impl Install {
    pub(crate) fn create(
        root: Arc<dyn crate::IdentityProvider>,
        owner: Arc<dyn crate::IdentityProvider>,
    ) -> Self {
        Self::Create {
            root: std::sync::Mutex::new(Some(root)),
            owner,
        }
    }
    fn bootstraps_from_checkpoint(&self) -> bool {
        matches!(self, Self::Identity { .. } | Self::Invited { .. })
            || matches!(self, Self::Managed(session) if session.staging)
    }
    fn unwinds_on_failure(&self) -> bool {
        matches!(self, Self::Create { .. } | Self::Identity { .. })
    }
    fn unwinds_after(&self, error: &Failure) -> bool {
        match self {
            Self::Create { .. } => true,
            Self::Invited { .. } => {
                error.is::<crate::StoreOnlyRefusal>()
                    || error.downcast_ref::<crate::JoinError>()
                        == Some(&crate::JoinError::OtherApplication)
            }
            Self::Identity { .. } | Self::Installed | Self::Managed(_) => false,
        }
    }
    fn discards_secrets(&self) -> bool {
        matches!(self, Self::Create { .. })
    }
}
struct Setup {
    directory: PathBuf,
    schema: Option<Schema>,
    secrets: Arc<dyn SecretStore>,
    identity: Option<Arc<dyn crate::IdentityProvider>>,
    install: Install,
    confirmation: Option<String>,
    sync: crate::SyncMode,
    admin_stale_after: std::time::Duration,
    routine_sealing: crate::RoutineSealing,
    #[cfg(test)]
    expose: Option<std::sync::mpsc::Sender<std::sync::Weak<Node>>>,
}
struct Serving {
    setup: Setup,
    network: Option<Network>,
    input: mpsc::Receiver<Command>,
    cleanups: mpsc::UnboundedReceiver<Command>,
    predecessor: residence::Predecessor,
    reads: Arc<reads::Reads>,
}
struct Senders {
    input: mpsc::Sender<Command>,
    cleanup: mpsc::UnboundedSender<Command>,
    handles: residence::Handles,
    reads: Arc<reads::Reads>,
}
enum Command {
    Request(Box<crate::request::Request>),
    #[cfg(test)]
    BlockReactor(
        oneshot::Sender<()>,
        std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    ),
    Attach(Network, oneshot::Sender<Result<(), Failure>>),
    Detach(oneshot::Sender<()>),
    Close(oneshot::Sender<Result<(), String>>),
    Connect {
        options: ConnectionOptions,
        shared: Arc<Shared>,
        #[cfg(feature = "qualification")]
        queued: web_time::Instant,
        reply: oneshot::Sender<Result<Connection, Failure>>,
    },
    Sql {
        connection: u64,
        call: connection::Call,
        #[cfg(feature = "qualification")]
        queued: web_time::Instant,
        reply: oneshot::Sender<Result<connection::Reply, crate::Error>>,
    },
    Disconnect {
        connection: u64,
        #[cfg(feature = "qualification")]
        queued: web_time::Instant,
        reply: oneshot::Sender<()>,
    },
    #[cfg(feature = "qualification")]
    LockMeasurements(oneshot::Sender<rocky_secure::LockMeasurements>),
    #[cfg(feature = "qualification")]
    ReactorMeasurements(oneshot::Sender<Option<crate::ReactorMeasurements>>),
    Observe(
        Vec<String>,
        oneshot::Sender<Result<rocky_storage::observe::TableObserver, Failure>>,
    ),
    Outcome(
        crate::TransactionToken,
        oneshot::Sender<Result<Option<rocky_core::replay::TransactionOutcome>, Failure>>,
    ),
    AcknowledgeDrop(
        crate::TransactionToken,
        oneshot::Sender<Result<(), Failure>>,
    ),
    Flush(oneshot::Sender<Result<(), Failure>>),
}
type Greeting = Result<rocky_core::Scope, Failure>;
struct Hello(std::sync::Mutex<Option<oneshot::Sender<Greeting>>>);
impl Hello {
    fn new() -> (Self, oneshot::Receiver<Greeting>) {
        let (hello, greeting) = oneshot::channel();
        (Self(std::sync::Mutex::new(Some(hello))), greeting)
    }
    fn send(&self, greeting: Greeting) -> Result<(), Failure> {
        self.0
            .lock()
            .map_err(|_| "greeting poisoned")?
            .take()
            .ok_or("greeted twice")?
            .send(greeting)
            .map_err(|_| "database opener abandoned")?;
        Ok(())
    }
}

const ACTIVE_CALL_QUOTA: usize = 128;

struct Shared {
    input: mpsc::Sender<Command>,
    cleanup: mpsc::UnboundedSender<Command>,
    budget: Semaphore,
    closed: AtomicBool,
    worker: Mutex<Option<Worker>>,
    reads: Arc<reads::Reads>,
    _handles: residence::Handles,
}
impl Shared {
    async fn request<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, ServiceError> {
        let (reply, result) = oneshot::channel();
        self.input
            .send(command(reply))
            .await
            .map_err(|_| ServiceError::Closed("database"))?;
        result.await.map_err(|_| ServiceError::Closed("database"))
    }
}

/// An open database; clones share it, every call is a future the caller may drop, and `close` ends
/// it for every clone.
#[derive(Clone)]
pub struct Database {
    shared: Arc<Shared>,
    pub(crate) scope: rocky_core::Scope,
    pub(crate) previous_replica: Option<PathBuf>,
}
impl PartialEq for Database {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }
}
impl Eq for Database {}
enum Worker {
    #[cfg(not(target_family = "wasm"))]
    Thread(oneshot::Receiver<()>),
    #[cfg(any(test, target_family = "wasm"))]
    Task(rocky_platform::task::JoinHandle<()>),
}
#[cfg(all(test, not(target_family = "wasm")))]
type HeldEnd = (oneshot::Sender<()>, std::sync::mpsc::Receiver<()>);
#[cfg(all(test, not(target_family = "wasm")))]
const HELD_END_HANG_BOUND: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(all(test, not(target_family = "wasm")))]
thread_local! {
    static HOLD_END: std::cell::RefCell<Option<HeldEnd>> = const { std::cell::RefCell::new(None) };
}
impl Worker {
    #[cfg(not(target_family = "wasm"))]
    fn serving_thread(
        serving: Serving,
        claim: residence::Claim,
        hello: Hello,
    ) -> std::io::Result<Self> {
        let (end, ended) = oneshot::channel();
        #[cfg(test)]
        let held = HOLD_END.with(|hold| hold.borrow_mut().take());
        std::thread::Builder::new()
            .name("rocky-sdk".into())
            .stack_size(rocky_platform::task::THREAD_STACK)
            .spawn(move || {
                serve_on_thread(serving, &hello);
                drop(claim);
                #[cfg(test)]
                if let Some((reached, release)) = held {
                    let _ = reached.send(());
                    let _ = release.recv_timeout(HELD_END_HANG_BOUND);
                }
                let _ = end.send(());
            })?;
        Ok(Self::Thread(ended))
    }
    #[cfg(any(test, target_family = "wasm"))]
    fn local(serving: Serving, claim: residence::Claim, hello: Hello) -> std::io::Result<Self> {
        Ok(Self::Task(crate::reactor::spawn_local(
            "database",
            async move {
                if let Err(error) = run(serving, &hello).await {
                    let _ = hello.send(Err(error));
                }
                drop(claim);
            },
        )))
    }
    async fn join(&mut self) -> Result<(), Failure> {
        match self {
            #[cfg(not(target_family = "wasm"))]
            Self::Thread(ended) => {
                ended.await.map_err(|_| "database thread failed")?;
            }
            #[cfg(any(test, target_family = "wasm"))]
            Self::Task(task) => task.await.map_err(|_| "database task failed")?,
        }
        Ok(())
    }
}
impl Database {
    /// Lock timings for qualification runs.
    #[cfg(feature = "qualification")]
    pub async fn lock_measurements(&self) -> Result<rocky_secure::LockMeasurements, crate::Error> {
        Ok(self.shared.request(Command::LockMeasurements).await?)
    }
    /// Reactor timings for qualification runs.
    #[cfg(feature = "qualification")]
    pub async fn reactor_measurements(&self) -> Result<crate::ReactorMeasurements, crate::Error> {
        self.shared
            .request(Command::ReactorMeasurements)
            .await?
            .ok_or_else(|| crate::Error::internal("reactor measurement context missing"))
    }
    pub(crate) async fn launch(
        configuration: &Configuration,
        install: Install,
        confirmation: Option<String>,
    ) -> Result<Self, crate::Error> {
        #[cfg(not(target_family = "wasm"))]
        let place = Worker::serving_thread;
        #[cfg(target_family = "wasm")]
        let place = Worker::local;
        Self::launch_in(configuration, install, confirmation, place)
            .await
            .map_err(crate::Error::failed)
    }
    pub(crate) async fn launch_raw(
        configuration: &Configuration,
        install: Install,
    ) -> Result<Self, Failure> {
        #[cfg(not(target_family = "wasm"))]
        let place = Worker::serving_thread;
        #[cfg(target_family = "wasm")]
        let place = Worker::local;
        Self::launch_in(configuration, install, None, place).await
    }
    async fn launch_in(
        configuration: &Configuration,
        install: Install,
        confirmation: Option<String>,
        place: fn(Serving, residence::Claim, Hello) -> std::io::Result<Worker>,
    ) -> Result<Self, Failure> {
        let (serving, claim, senders) = Self::serving(configuration, install, confirmation)?;
        #[cfg(target_family = "wasm")]
        rocky_platform::fs::prepare(&serving.setup.directory.join("rocky.sqlite")).await?;
        let (hello, greeting) = Hello::new();
        let mut worker = place(serving, claim, hello)?;
        match greeting
            .await
            .unwrap_or_else(|_| Err("database failed to start".into()))
        {
            Ok(scope) => Ok(Self::opened(scope, senders, worker)),
            Err(error) => {
                let _ = worker.join().await;
                Err(error)
            }
        }
    }
    fn setup(
        configuration: &Configuration,
        install: Install,
        confirmation: Option<String>,
    ) -> Result<(Setup, Option<Network>), Failure> {
        let directory = configuration.directory.clone();
        if let Install::Invited { code, .. } = &install {
            if configuration.network.is_none() {
                return Err(ServiceError::NetworkRequired("join with an invitation").into());
            }
            if code.person().is_some() && configuration.identity.is_none() {
                return Err(Box::new(crate::Error::refused(
                    crate::Right::Sign,
                    crate::DenyReason::IdentityRequired,
                )));
            }
        }
        if let Install::Identity { .. } = &install
            && configuration.network.is_none()
        {
            return Err(Box::new(crate::LinkError::NetworkRequired));
        }
        if configuration.schema.is_none() && matches!(install, Install::Create { .. }) {
            return Err(crate::StoreOnlyRefusal::NeedsSchema.into());
        }
        if let (Install::Create { owner, .. }, Some(configured)) =
            (&install, &configuration.identity)
            && configured.public_key()? != owner.public_key()?
        {
            return Err(Box::new(crate::Error::new(
                crate::ErrorKind::Denied {
                    table: None,
                    need: crate::Right::Sign,
                    reason: crate::DenyReason::OwnerRequired,
                },
                "the configured identity is not the owner's person key; create without it or pass it as the owner",
            )));
        }
        let setup = Setup {
            schema: configuration
                .schema
                .as_ref()
                .map(Schema::validated)
                .transpose()?,
            secrets: configuration
                .secrets
                .clone()
                .unwrap_or_else(|| Arc::new(FileSecretStore::new(directory.join("secrets")))),
            identity: configuration.identity.clone(),
            directory,
            install,
            confirmation,
            sync: configuration.sync,
            admin_stale_after: configuration.admin_stale_after,
            routine_sealing: configuration.routine_sealing,
            #[cfg(test)]
            expose: None,
        };
        Ok((setup, configuration.network.clone()))
    }
    fn serving(
        configuration: &Configuration,
        install: Install,
        confirmation: Option<String>,
    ) -> Result<(Serving, residence::Claim, Senders), Failure> {
        let (setup, network) = Self::setup(configuration, install, confirmation)?;
        let claimed = residence::claim(&setup.directory)?;
        let (input, receiver) = mpsc::channel(32);
        let (cleanup, cleanups) = mpsc::unbounded_channel();
        let reads = Arc::new(reads::Reads::default());
        Ok((
            Serving {
                setup,
                network,
                input: receiver,
                cleanups,
                predecessor: claimed.predecessor,
                reads: reads.clone(),
            },
            claimed.claim,
            Senders {
                input,
                cleanup,
                handles: claimed.handles,
                reads,
            },
        ))
    }
    fn opened(scope: rocky_core::Scope, senders: Senders, worker: Worker) -> Self {
        Self {
            shared: Arc::new(Shared {
                input: senders.input,
                cleanup: senders.cleanup,
                budget: Semaphore::new(ACTIVE_CALL_QUOTA),
                closed: AtomicBool::new(false),
                worker: Mutex::new(Some(worker)),
                reads: senders.reads,
                _handles: senders.handles,
            }),
            scope,
            previous_replica: None,
        }
    }
    pub(crate) async fn send<T>(
        &self,
        request: impl FnOnce(oneshot::Sender<Result<T, Failure>>) -> crate::request::Request,
    ) -> Result<T, crate::Error> {
        self.send_lending(None, |_, reply| request(reply)).await
    }
    pub(crate) async fn send_rooted<T>(
        &self,
        root: Option<Arc<dyn crate::IdentityProvider>>,
        request: impl FnOnce(node::Root, oneshot::Sender<Result<T, Failure>>) -> crate::request::Request,
    ) -> Result<T, crate::Error> {
        self.send_lending(root, |loan, reply| request(node::Root::lent(loan), reply))
            .await
    }
    async fn send_lending<T>(
        &self,
        provider: Option<Arc<dyn crate::IdentityProvider>>,
        request: impl FnOnce(
            Option<crate::identities::Loan>,
            oneshot::Sender<Result<T, Failure>>,
        ) -> crate::request::Request,
    ) -> Result<T, crate::Error> {
        if self.shared.closed.load(Ordering::SeqCst) {
            return Err(ServiceError::Closed("database").into());
        }
        let _permit = self.shared.budget.try_acquire().map_err(|_| {
            crate::Error::new(
                crate::ErrorKind::Busy,
                "too many calls are pending; retry when one finishes",
            )
        })?;
        let (loan, returned) = provider.map(crate::identities::lend).unzip();
        let result = self
            .shared
            .request(|reply| Command::Request(Box::new(request(loan, reply))))
            .await;
        if let Some(returned) = returned {
            returned.released().await;
        }
        result?.map_err(crate::Error::failed)
    }
    /// Attaches a network after open; fails with `NetworkAttached` while one is attached.
    pub async fn attach(&self, network: Network) -> Result<(), crate::Error> {
        self.shared
            .request(|reply| Command::Attach(network, reply))
            .await?
            .map_err(crate::Error::failed)
    }
    /// Detaches the network, closing it only if the database started it.
    pub async fn detach(&self) -> Result<(), crate::Error> {
        Ok(self.shared.request(Command::Detach).await?)
    }
    pub(crate) async fn connect(&self, options: ConnectionOptions) -> Result<Connection, Failure> {
        self.shared
            .request(|reply| Command::Connect {
                options,
                shared: self.shared.clone(),
                #[cfg(feature = "qualification")]
                queued: web_time::Instant::now(),
                reply,
            })
            .await?
    }
    pub(crate) async fn query_once(
        &self,
        sql: String,
        params: Vec<crate::SqlValue>,
    ) -> Result<(Page, Option<Connection>), Failure> {
        if self.shared.closed.load(Ordering::SeqCst) {
            return Err(ServiceError::Closed("database").into());
        }
        let shared = self.shared.clone();
        let read = |reader: reads::Reader| async move {
            let read = reader
                .registry
                .query_once(reader.node.clone(), sql, params)
                .await
                .map(|(page, id)| (page, id.map(|id| Connection::reading(shared, id))));
            (read, ())
        };
        let unread_rows_drop_their_connection = |()| async {};
        self.shared
            .reads
            .read(read, unread_rows_drop_their_connection)
            .await
            .unwrap_or_else(|| Err(ServiceError::Closed("database").into()))
    }
    /// Whether a committed transaction applied or was dropped on replay, or `None` while undecided.
    /// `TransactionOutcome::Unknown` is final: it was decided, but this device can't learn how.
    pub async fn transaction_outcome(
        &self,
        token: crate::TransactionToken,
    ) -> Result<Option<rocky_core::replay::TransactionOutcome>, crate::Error> {
        self.shared
            .request(|reply| Command::Outcome(token, reply))
            .await?
            .map_err(crate::Error::failed)
    }
    /// Clears the `WriteDropped` alert of a dropped transaction.
    pub async fn acknowledge_drop(
        &self,
        token: crate::TransactionToken,
    ) -> Result<(), crate::Error> {
        self.shared
            .request(|reply| Command::AcknowledgeDrop(token, reply))
            .await?
            .map_err(crate::Error::failed)
    }
    /// Makes every commit returned so far durable on disk.
    pub async fn flush(&self) -> Result<(), crate::Error> {
        self.shared
            .request(Command::Flush)
            .await?
            .map_err(crate::Error::failed)
    }
    /// Streams changes to the named tables; an empty list observes all tables.
    pub async fn observe(&self, tables: &[&str]) -> Result<TableEvents, crate::Error> {
        let tables = tables.iter().map(|table| (*table).to_owned()).collect();
        let observer = self
            .shared
            .request(|reply| Command::Observe(tables, reply))
            .await?
            .map_err(crate::Error::failed)?;
        Ok(TableEvents::new(observer))
    }
    /// Closes the database for every clone, finishing pending writes.
    pub async fn close(&self) -> Result<(), crate::Error> {
        let mut held = self.shared.worker.lock().await;
        if let Some(worker) = held.as_mut() {
            self.shared.closed.store(true, Ordering::SeqCst);
            let result = self.shared.request(Command::Close).await;
            let joined = worker.join().await;
            *held = None;
            joined.map_err(crate::Error::failed)?;
            if let Ok(result) = result {
                result.map_err(|message| crate::Error::failed(message.into()))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) struct Hosted {
    pub(crate) database: Database,
    pub(crate) node: std::sync::Weak<Node>,
}
#[cfg(test)]
impl Database {
    pub(crate) async fn host(
        configuration: &Configuration,
        install: Install,
        ahead: Arc<AtomicU64>,
    ) -> Result<Hosted, Failure> {
        let (mut serving, claim, senders) = Self::serving(configuration, install, None)?;
        serving.reads.skew_with(ahead.clone());
        let (expose, exposed) = std::sync::mpsc::channel();
        serving.setup.expose = Some(expose);
        let (hello, greeting) = Hello::new();
        let task = crate::reactor::spawn_local("host", async move {
            let _claim = claim;
            let local = tokio::task::LocalSet::new();
            let mut served = std::pin::pin!(local.run_until(run(serving, &hello)));
            let result = std::future::poll_fn(|cx| {
                let seconds = ahead.load(Ordering::Relaxed);
                if seconds == 0 {
                    return served.as_mut().poll(cx);
                }
                let prior = rocky_secure::skew_clock(seconds);
                let polled = served.as_mut().poll(cx);
                rocky_secure::skew_clock(prior);
                polled
            })
            .await;
            if let Err(error) = result {
                let _ = hello.send(Err(error));
            }
        });
        let greeting = greeting
            .await
            .unwrap_or_else(|_| Err("database failed to start".into()));
        let database = Self::opened(greeting?, senders, Worker::Task(task));
        let node = exposed
            .try_recv()
            .map_err(|_| "the database exposed no node")?;
        Ok(Hosted { database, node })
    }
    async fn launch_local(
        configuration: &Configuration,
        install: Install,
    ) -> Result<Self, Failure> {
        Self::launch_in(configuration, install, None, Worker::local).await
    }
    pub(crate) async fn hold_database_thread(
        &self,
    ) -> Result<std::sync::mpsc::Sender<()>, Failure> {
        let (entered, held) = oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        self.shared
            .input
            .send(Command::BlockReactor(
                entered,
                std::sync::Mutex::new(released),
            ))
            .await
            .map_err(|_| "the database thread is gone")?;
        held.await
            .map_err(|_| "the database thread never took the hold")?;
        Ok(release)
    }
    pub(crate) async fn crash(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        if let Some(Worker::Task(task)) = self.shared.worker.lock().await.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

pub(crate) struct Connection {
    shared: Arc<Shared>,
    id: u64,
    statements: AtomicU64,
    closed: AtomicBool,
    reads_directly: bool,
}
impl Connection {
    fn reading(shared: Arc<Shared>, id: u64) -> Self {
        Self {
            shared,
            id,
            statements: AtomicU64::new(2),
            closed: AtomicBool::new(false),
            reads_directly: true,
        }
    }
    #[cfg(feature = "qualification")]
    pub(crate) fn measurement_id(&self) -> u64 {
        self.id
    }
    pub(crate) fn statement(&self) -> u64 {
        self.statements.fetch_add(1, Ordering::Relaxed)
    }
    async fn call(&self, call: connection::Call) -> Result<connection::Reply, crate::Error> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(crate::Error::closed("the connection is closed"));
        }
        let connection = self.id;
        if self.reads_directly {
            let statement = match &call {
                connection::Call::Execute { statement, .. }
                | connection::Call::Next { statement } => Some(*statement),
                _ => None,
            };
            let read = |reader: reads::Reader| async move {
                match reader.registry.get(connection) {
                    Ok(state) => {
                        let served = connection::serve(state.clone(), call).await;
                        (served, statement.map(|statement| (state, statement)))
                    }
                    Err(error) => (Err(crate::Error::failed(error)), None),
                }
            };
            let undelivered_page_ends_its_statement = |pending: Option<_>| async move {
                if let Some((state, statement)) = pending {
                    let _ = connection::serve(state, connection::Call::Finish { statement }).await;
                }
            };
            return self
                .shared
                .reads
                .read(read, undelivered_page_ends_its_statement)
                .await
                .unwrap_or_else(|| Err(ServiceError::Closed("database").into()));
        }
        self.shared
            .request(|reply| Command::Sql {
                connection,
                call,
                #[cfg(feature = "qualification")]
                queued: web_time::Instant::now(),
                reply,
            })
            .await
            .map_err(crate::Error::from)?
    }
    pub(crate) async fn execute(
        &self,
        statement: u64,
        sql: String,
        params: Vec<rocky_core::SqlValue>,
    ) -> Result<Page, crate::Error> {
        match self
            .call(connection::Call::Execute {
                statement,
                sql,
                params,
            })
            .await?
        {
            connection::Reply::Page(page) => Ok(page),
            _ => Err(crate::Error::internal(
                "the connection replied without a page",
            )),
        }
    }
    pub(crate) async fn next(&self, statement: u64) -> Result<Page, crate::Error> {
        match self.call(connection::Call::Next { statement }).await? {
            connection::Reply::Page(page) => Ok(page),
            _ => Err(crate::Error::internal(
                "the connection replied without a page",
            )),
        }
    }
    pub(crate) fn discard(&self, statement: u64) {
        let connection = self.id;
        if self.reads_directly
            && self
                .shared
                .reads
                .release_off_the_database_thread(|reader| async move {
                    if let Ok(state) = reader.registry.get(connection) {
                        let _ =
                            connection::serve(state, connection::Call::Finish { statement }).await;
                    }
                })
        {
            return;
        }
        let _ = self.shared.cleanup.send(Command::Sql {
            connection: self.id,
            call: connection::Call::Finish { statement },
            #[cfg(feature = "qualification")]
            queued: web_time::Instant::now(),
            reply: oneshot::channel().0,
        });
    }
    pub(crate) async fn finish(&self, statement: u64) -> Result<(), crate::Error> {
        self.call(connection::Call::Finish { statement })
            .await
            .map(drop)
    }
    pub(crate) async fn begin_identified(&self) -> Result<crate::TransactionToken, crate::Error> {
        match self.call(connection::Call::Begin).await? {
            connection::Reply::Token(token) => Ok(token),
            _ => Err(crate::Error::internal(
                "the connection replied without a token",
            )),
        }
    }
    #[cfg(test)]
    pub(crate) async fn in_transaction(&self) -> Result<bool, crate::Error> {
        match self.call(connection::Call::InTransaction).await? {
            connection::Reply::Flag(flag) => Ok(flag),
            _ => Err(crate::Error::internal(
                "the connection replied without its state",
            )),
        }
    }
    pub(crate) async fn close(&self) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        let _ = self
            .shared
            .input
            .send(Command::Disconnect {
                connection: self.id,
                #[cfg(feature = "qualification")]
                queued: web_time::Instant::now(),
                reply: oneshot::channel().0,
            })
            .await;
        self.closed.store(true, Ordering::SeqCst);
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        let connection = self.id;
        if !self.closed.swap(true, Ordering::SeqCst)
            && !(self.reads_directly
                && self
                    .shared
                    .reads
                    .release_off_the_database_thread(|reader| async move {
                        reader.registry.close(Some(connection));
                    }))
        {
            let _ = self.shared.cleanup.send(Command::Disconnect {
                connection: self.id,
                #[cfg(feature = "qualification")]
                queued: web_time::Instant::now(),
                reply: oneshot::channel().0,
            });
        }
    }
}

type Link = (crate::transport::Connected, bool);
type Signer = Option<Arc<dyn crate::IdentityProvider>>;

async fn identity(
    path: &Path,
    file: &rocky_secure::ReplicaFile,
    setup: &Setup,
    network: Option<Network>,
) -> Result<(Settings, Option<Link>, Signer), Failure> {
    let Setup {
        schema,
        secrets,
        install,
        ..
    } = setup;
    let exists = Settings::exists_in(file)?;
    if exists && !matches!(install, Install::Installed | Install::Managed(_)) {
        return Err(Box::new(crate::Error::database_exists()));
    }
    if !exists && matches!(install, Install::Installed) {
        return Err(Box::new(crate::Error::no_database()));
    }
    match install {
        Install::Create { root, owner } => {
            let root = root
                .lock()
                .map_err(|_| "root poisoned")?
                .take()
                .ok_or(crate::enrollment::PublisherRequired("creating a domain"))?;
            let schema = schema
                .as_ref()
                .ok_or(crate::StoreOnlyRefusal::NeedsSchema)?;
            let settings = Settings::create(schema, secrets, DEFAULT_TTL, owner.clone(), &*root)?;
            drop(root);
            let vault = settings.vault(secrets);
            let started = async {
                let Some(network) = network else {
                    return Ok(None);
                };
                let key = Settings::route_secret(&vault)?;
                Ok::<_, Failure>(Some(network.start(true, key).await?))
            }
            .await;
            match started {
                Ok(link) => Ok((settings, link, Some(owner.clone()))),
                Err(error) => {
                    if install.discards_secrets() {
                        let _ = vault.forget(settings.roles());
                    }
                    Err(error)
                }
            }
        }
        Install::Identity { contact, confirmed } => {
            let network =
                network.ok_or(ServiceError::NetworkRequired("enroll an identity's node"))?;
            let provider = setup.identity.clone().ok_or_else(|| {
                crate::Error::refused(crate::Right::Sign, crate::DenyReason::IdentityRequired)
            })?;
            let prepared = Settings::prepare_identity(path, secrets, &provider, contact)?;
            let key = Settings::route_secret(&prepared.vault)?;
            let (transport, owned) = network.start(false, key).await?;
            match Settings::enroll_identity(
                path,
                (prepared.intent, prepared.vault),
                provider.clone(),
                contact,
                &*transport,
                confirmed.clone(),
            )
            .await
            {
                Ok(settings) => Ok((settings, Some((transport, owned)), Some(provider))),
                Err(error) => {
                    if owned {
                        transport.close().await;
                    }
                    Err(error)
                }
            }
        }
        Install::Invited { code } => {
            let network =
                network.ok_or(ServiceError::NetworkRequired("join with an invitation"))?;
            let provider = setup.identity.clone().ok_or_else(|| {
                crate::Error::refused(crate::Right::Sign, crate::DenyReason::IdentityRequired)
            })?;
            let prepared = Settings::prepare_invited(path, secrets, &provider, code)?;
            let key = Settings::route_secret(&prepared.vault)?;
            let (transport, owned) = network.start(false, key).await?;
            match Settings::enroll_invited(
                (path, schema.as_ref()),
                (prepared.intent, prepared.vault),
                provider.clone(),
                code,
                &*transport,
            )
            .await
            {
                Ok(settings) => Ok((settings, Some((transport, owned)), Some(provider))),
                Err(error) => {
                    if owned {
                        transport.close().await;
                    }
                    Err(error)
                }
            }
        }
        Install::Managed(session) => {
            let provider = setup.identity.clone().ok_or_else(|| {
                crate::Error::refused(crate::Right::Sign, crate::DenyReason::IdentityRequired)
            })?;
            let network =
                network.ok_or(ServiceError::NetworkRequired("open a managed installation"))?;
            let (settings, link) = session
                .start(
                    path,
                    file,
                    schema.as_ref(),
                    secrets,
                    provider.clone(),
                    network,
                )
                .await?;
            Ok((settings, Some(link), Some(provider)))
        }
        Install::Installed => {
            let mut settings = Settings::load_from(file)?;
            if settings.logged_out {
                return Err("this device logged out; join the domain again".into());
            }
            if rocky_platform::fs::exists(crate::enrollment::Intent::path(path)) {
                crate::enrollment::Intent::finish(path)?;
            }
            let vault = settings.vault(secrets);
            let link = match network {
                Some(network) => {
                    let key = Settings::route_secret(&vault)?;
                    Some(network.start(settings.issuer(), key).await?)
                }
                None => None,
            };
            if let Some(schema) = schema
                && settings.application(schema)? == crate::DeclaredSchema::Current
                && settings.schema != *schema
            {
                settings.schema = schema.clone();
                settings.save(path).await?;
            }
            Ok((settings, link, setup.identity.clone()))
        }
    }
}

pub(crate) async fn attach(
    replica: &EncryptedReplica<rocky_core::TypedRows>,
    settings: &mut Settings,
    vault: &crate::secrets::Vault,
    domain: &crate::domain::Domain,
) -> Result<bool, Failure> {
    replica
        .install_readable_tables(domain.logical().clone(), domain.scope, domain.readers())
        .await?;
    let recovered =
        settings.recover_groups(vault, domain, &replica.retained_partitions().await?)?;
    install_group_keys(replica, settings, vault, domain).await?;
    align_role(replica, settings, domain).await?;
    replica
        .register_credential_signer(rocky_credentials::PrivateKey::from_bytes(
            &vault.get("node")?,
        ))
        .await?;
    Ok(recovered)
}

pub(crate) fn replica_role(
    settings: &Settings,
    domain: &crate::domain::Domain,
) -> rocky_secure::ReplicaRole {
    let partial = !settings.issuer() && domain.holds_partitions_only_when_granted(&settings.access);
    if partial {
        rocky_secure::ReplicaRole::Partial
    } else {
        rocky_secure::ReplicaRole::Full
    }
}
pub(crate) async fn align_role(
    replica: &EncryptedReplica<rocky_core::TypedRows>,
    settings: &Settings,
    domain: &crate::domain::Domain,
) -> Result<Option<bool>, Failure> {
    let role = replica_role(settings, domain);
    let partial = role == rocky_secure::ReplicaRole::Partial;
    let changed = replica.role().await?.role != role;
    if changed {
        replica.set_role(rocky_secure::RoleConfig { role }).await?;
    }
    if partial {
        let whole = domain.scopes().map(|(_, scope)| scope).filter(|scope| {
            !domain.partitioned_table(scope) && settings.reads_whole(domain, scope)
        });
        let granted: Vec<_> = settings
            .partitions(domain)?
            .into_iter()
            .flat_map(|partition| partition.members)
            .filter(|member| settings.reads_partition(domain, member))
            .map(|member| member.scope)
            .collect();
        for scope in whole.chain(granted) {
            if !replica.subscribed(scope).await? {
                replica.subscribe(scope).await?;
            }
        }
    }
    Ok(changed.then_some(partial))
}

async fn install_group_keys(
    replica: &EncryptedReplica<rocky_core::TypedRows>,
    settings: &Settings,
    vault: &crate::secrets::Vault,
    domain: &crate::domain::Domain,
) -> Result<(), Failure> {
    let granted = settings.granted(domain);
    let mut keys = Vec::new();
    for partition in settings.partitions(domain)? {
        for member in &partition.members {
            if granted.contains(&member.scope) {
                replica
                    .register_partition(member.scope, member.tuple.clone(), partition.record.name)
                    .await?;
            }
            if settings.reads_partition(domain, member) {
                let newest_first = partition.record.epochs.iter().rev();
                for epoch in newest_first {
                    keys.push(partition.key(vault, member, *epoch)?);
                }
            }
        }
    }
    replica.install_key_epochs(keys).await?;
    Ok(())
}

pub(crate) async fn retain(
    replica: &EncryptedReplica<rocky_core::TypedRows>,
    settings: &Settings,
    domain: &crate::domain::Domain,
) -> Result<(), Failure> {
    for scope in settings.granted(domain) {
        if replica.retention_policy(scope).await?.is_none() {
            replica
                .set_retention_policy(
                    scope,
                    rocky_secure::RetentionPolicy {
                        copies: 1,
                        window: 256,
                        ..Default::default()
                    },
                )
                .await?;
        }
    }
    Ok(())
}

const REPLAYED_INSERT_ROWS: usize = 1024;

pub(crate) async fn insert_rows(
    sql: &rocky_secure::SecureSql<rocky_core::TypedRows>,
    schema: &rocky_core::LogicalSchema,
    table: &str,
    select: &str,
) -> Result<(), rocky_secure::Error> {
    let refused = |reason: String| {
        rocky_secure::Error::Application(Box::new(rocky_core::SchemaError::Invalid(reason)))
    };
    let logical = schema
        .table(table)
        .ok_or_else(|| refused(format!("{table} is not a table")))?;
    let rows = sql.run(select, Vec::new()).await?;
    if let Some(name) = logical.partition_by.iter().find(|name| {
        !rows
            .columns
            .iter()
            .any(|column| column.eq_ignore_ascii_case(name))
    }) {
        return Err(refused(format!(
            "the rows for {table} lack its partition column {name}"
        )));
    }
    let quoted = |name: &str| format!("\"{}\"", name.replace('"', "\"\""));
    let width = rows.columns.len().max(1);
    let row = format!("({})", vec!["?"; width].join(","));
    let insert = |count: usize| {
        format!(
            "INSERT INTO {}({}) VALUES{}",
            quoted(table),
            rows.columns
                .iter()
                .map(|column| quoted(column))
                .collect::<Vec<_>>()
                .join(","),
            vec![row.as_str(); count].join(",")
        )
    };
    let batch = REPLAYED_INSERT_ROWS.min(32_766 / width).max(1);
    for chunk in rows.rows.chunks(batch) {
        sql.run(&insert(chunk.len()), chunk.concat()).await?;
    }
    Ok(())
}
async fn confirm_removals(
    setup: &Setup,
    file: &rocky_secure::ReplicaFile,
    path: &Path,
) -> Result<Option<RolloutImpact>, Failure> {
    let Some(schema) = &setup.schema else {
        return Ok(None);
    };
    let settings = Settings::load_from(file)?;
    let device = rocky_credentials::Endorsement::claimed_signer_of(&settings.credentials)
        .ok_or("the installed credentials name no device")?;
    let has_tip_schema = file
        .installed_tip_schema(settings.domain()?.scope, settings.publisher, device, None)
        .await?
        .is_some();
    if !has_tip_schema {
        return Ok(None);
    }
    let confirmation = Confirmation::Given(setup.confirmation.as_deref());
    crate::rollout::confirm(&settings, path, schema, confirmation).await
}

async fn adopt_committed_pending_schema(
    settings: &mut Settings,
    vault: &crate::secrets::Vault,
    file: &rocky_secure::ReplicaFile,
    path: &Path,
) -> Result<(), Failure> {
    let Some(pending) = settings.pending.clone() else {
        return Ok(());
    };
    let Some(bytes) = file
        .committed_schema_record(settings.domain()?.scope, pending.manifest)
        .await?
    else {
        return Ok(());
    };
    let record = crate::tip_schemas::Record::parse(&bytes)?;
    let domain = record.domain(settings, pending.manifest)?;
    settings.schema = record.schema;
    settings.generation = record.generation;
    settings.engine = record.engine;
    settings.prepare_schema(vault, &domain)?;
    settings.pending = None;
    settings.save(path).await?;
    Ok(())
}

async fn drain_migration_work(
    replica: &EncryptedReplica<rocky_core::TypedRows>,
    scope: rocky_core::Scope,
) -> Result<(), Failure> {
    replica.flush().await?;
    replica.maintain().await;
    replica.finalize_path(scope).await?;
    Ok(())
}

#[cfg(not(target_family = "wasm"))]
fn serve_on_thread(serving: Serving, hello: &Hello) {
    let result = (|| -> Result<(), Failure> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("rocky-sdk-io")
            .thread_stack_size(rocky_platform::task::THREAD_STACK)
            .enable_all()
            .build()?;
        let home = {
            let _in_runtime = runtime.enter();
            rocky_platform::task::Home::current()
        };
        serving.reads.run_on(home);
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(run(serving, hello)))
    })();
    if let Err(error) = result {
        let _ = hello.send(Err(error));
    }
}

async fn run(serving: Serving, hello: &Hello) -> Result<(), Failure> {
    let serving = run_inner(serving, hello);
    #[cfg(feature = "qualification")]
    let serving = crate::reactor::scope(crate::ReactorMeasurements::default(), serving);
    serving.await
}

async fn run_inner(serving: Serving, hello: &Hello) -> Result<(), Failure> {
    let Serving {
        setup,
        network,
        mut input,
        mut cleanups,
        predecessor,
        reads,
    } = serving;
    let directory = setup.directory.clone();
    predecessor.departed(&directory).await?;
    let replica_path = directory.join(crate::enrollment::REPLICA_FILE);
    let wal_index = rocky_storage::database::WalIndex::hold(&replica_path)?;
    let missing_database = || -> Failure {
        Box::new(
            if rocky_platform::fs::exists(crate::enrollment::Intent::path(&replica_path)) {
                crate::Error::join_unfinished()
            } else {
                crate::Error::no_database()
            },
        )
    };
    let opens_installed = matches!(setup.install, Install::Installed)
        || matches!(&setup.install, Install::Managed(session) if !session.staging);
    let unlocked = rocky_secure::ReplicaFile::check(&replica_path).await?;
    if opens_installed && !Settings::exists_in(&unlocked)? {
        return Err(missing_database());
    }
    drop(unlocked);
    rocky_platform::fs::create_dir_all(&directory)?;
    let lock = rocky_platform::fs::Owner::acquire(&directory.join(SDK_LOCK))
        .await
        .map_err(|_| "data directory is already in use")?;
    if crate::managed::selected(&directory) {
        return Err(Box::new(crate::Error::database_exists()));
    }
    let file = rocky_secure::ReplicaFile::check(&replica_path).await?;
    if opens_installed && !Settings::exists_in(&file)? {
        return Err(missing_database());
    }
    if !matches!(setup.install, Install::Managed(_))
        && file.authority_entry(crate::managed::SESSION_KEY)?.is_some()
    {
        return Err(Box::new(crate::Error::new(
            crate::ErrorKind::Rejected,
            "a managed replica requires open_managed",
        )));
    }
    let opens_installed = opens_installed
        || matches!(setup.install, Install::Managed(_)) && Settings::exists_in(&file)?;
    let bootstrap_intent = BootstrapIntentFile::in_directory(&directory);
    let path = replica_path;
    if setup.install.bootstraps_from_checkpoint() && !Settings::exists_in(&file)? {
        bootstrap_intent.request_checkpoint_import().await?;
    }
    let confirmed = if opens_installed {
        confirm_removals(&setup, &file, &path).await?
    } else {
        None
    };
    let installing = !Settings::exists_in(&file)?;
    let fresh = setup.install.unwinds_on_failure() && installing;
    let (mut settings, link, signer) = match identity(&path, &file, &setup, network).await {
        Ok(installed) => installed,
        Err(error) if installing && setup.install.unwinds_after(&error) => {
            drop(file);
            drop(wal_index);
            return Err(unwind(&directory, None, error));
        }
        Err(error) => return Err(error),
    };
    let vault = settings.vault(&setup.secrets);
    let opened = async {
        if setup.schema.is_none() && !settings.stores_only() {
            return Err(crate::StoreOnlyRefusal::ReadableAccess.into());
        }
        if (matches!(setup.install, Install::Invited { .. })
            || matches!(&setup.install, Install::Managed(_) if installing))
            && let Some(inviter) = settings.issuers.first()
        {
            bootstrap_intent.join(*inviter).await?;
        }
        if opens_installed {
            settings.check_installed()?;
        }
        let completed_interrupted_revocation = settings.rotate(&vault)?.is_some();
        if completed_interrupted_revocation {
            settings.save(&path).await?;
        }
        adopt_committed_pending_schema(&mut settings, &vault, &file, &path).await?;
        let domain = settings.domain()?;
        let config = settings.open_config(&vault, &domain)?;
        let incarnation = incarnation::Incarnation::read(&file, &vault)?;
        let config = if incarnation.vouched() {
            config
        } else {
            config.possibly_restored()
        };
        let following = match &settings.bootstrap {
            Some(bootstrap) => {
                bootstrap.verify(&settings)?;
                Some((bootstrap.graph.clone(), bootstrap.followed.clone()))
            }
            None => None,
        };
        let replica =
            EncryptedReplica::open_checked(file, domain.app.clone(), config, following).await?;
        incarnation.renew(&replica, &vault).await?;
        let locked = !replica.device_credential_valid().await;
        if locked {
            if settings.absorb_revocations(&replica.revocations().await)? {
                bootstrap_intent.request_checkpoint_import().await?;
            }
        } else {
            attach(&replica, &mut settings, &vault, &domain).await?;
            settings.bootstrap = None;
            retain(&replica, &settings, &domain).await?;
        }
        replica
            .put_authority_state(
                crate::enrollment::AUTHORITY_IDENTITY_KEY,
                &settings.to_bytes()?,
                now()?,
            )
            .await?;
        Ok::<_, Failure>((domain, replica, locked))
    }
    .await;
    drop(wal_index);
    let (domain, replica, locked) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            if let Some((transport, true)) = &link {
                transport.close().await;
            }
            if fresh {
                let created = setup
                    .install
                    .discards_secrets()
                    .then(|| (&vault, settings.roles()));
                return Err(unwind(&directory, created, error));
            }
            return Err(error);
        }
    };
    let scope = domain.scope;
    let node = Node::new(
        replica.clone(),
        domain,
        vault,
        settings,
        path.clone(),
        bootstrap_intent,
    );
    let mut node = node
        .with_signer(signer)
        .with_admin_stale_after(setup.admin_stale_after)
        .with_routine_sealing(setup.routine_sealing);
    if let Install::Managed(session) = &setup.install {
        node.managed = Some(session.active()?);
    }
    let node = Arc::new(match &setup.schema {
        Some(schema) => node.with_declared(schema.clone()),
        None => node,
    });
    node.start_in(setup.sync);
    #[cfg(test)]
    if let Some(expose) = &setup.expose {
        let _ = expose.send(Arc::downgrade(&node));
    }
    let started = async {
        if locked {
            node.opens_locked();
            node.purge_if_removed().await?;
            if opens_installed {
                node.refuse_removed_declarations().await?;
            }
            if let Some((transport, _)) = &link {
                node.signed(node.renew_while_opening(&**transport)).await?;
            }
            if node.settings.require_current().is_err() {
                node.purge_if_removed().await?;
                return Ok(true);
            }
        }
        let installed = node.settings_snapshot().await;
        replica
            .record_current_schema(
                crate::tip_schemas::Record::new(
                    &installed.schema,
                    installed.generation,
                    installed.engine,
                )
                .bytes()?,
            )
            .await?;
        node.signed(async {
            node.purge_if_removed().await?;
            node.restore_line_signers().await?;
            node.complete_revocation().await?;
            node.refresh_importing().await?;
            node.try_ensure_tip_node().await;
            if opens_installed {
                node.refuse_removed_declarations().await?;
                if node.should_meet_before_publishing().await?
                    && let Some((transport, _)) = &link
                {
                    node.meet_while_opening(transport.transport.clone()).await;
                    node.purge_if_removed().await?;
                    node.refuse_removed_declarations().await?;
                }
                let confirmation = match &confirmed {
                    Some(impact) => Confirmation::Matched(impact),
                    None => Confirmation::Given(setup.confirmation.as_deref()),
                };
                node.publish_schema_at_open(confirmation).await?;
            }
            Ok::<_, Failure>(())
        })
        .await?;
        if matches!(setup.install, Install::Create { .. }) {
            node.follow_main().await?;
            node.record_self().await?;
        }
        drain_migration_work(&replica, node.domain().scope).await?;
        fault::check(&directory, fault::Stage::Started)?;
        if matches!(setup.install, Install::Identity { .. }) {
            crate::enrollment::Intent::finish(&path)?;
        }
        Ok::<_, Failure>(false)
    }
    .await;
    let locked = match started {
        Ok(locked) => locked,
        Err(error) => {
            if let Some((transport, true)) = &link {
                transport.close().await;
            }
            return Err(if fresh {
                discard(node, replica, &directory, &setup.install, error).await
            } else {
                error
            });
        }
    };
    let networked = match link {
        Some((transport, owned)) => {
            node.link(transport, owned).await?;
            true
        }
        None => false,
    };
    node.observe_status_before_writes().await;
    let connections = Arc::new(connection::Registry::default());
    reads.serve(&node, &connections);
    if hello.send(Ok(scope)).is_err() {
        let abandoned: Failure = "database opener abandoned".into();
        let created_root_undelivered = fresh && matches!(setup.install, Install::Create { .. });
        return Err(if created_root_undelivered {
            discard(node, replica, &directory, &setup.install, abandoned).await
        } else {
            abandoned
        });
    }
    let bootstrapping = (!locked && node.bootstrap_intent.exists().await && networked)
    .then(|| {
        let joining = node.clone();
        let held = directory.clone();
        crate::reactor::spawn_local("bootstrap", node.signed(async move {
            pause::at(&held, pause::Point::Bootstrap).await;
            let result = joining.initial_sync().await;
            if let Err(error) = &result {
                tracing::debug!(%error, "initial sync failed; its bootstrap intent stays for the next sync or open");
            }
            joining.first_pull.send_replace(Some(result.map_err(crate::Error::failed)));
        }))
    });
    if bootstrapping.is_none() {
        node.first_pull.send_replace(Some(Ok(())));
    }
    let renewing = node
        .managed
        .as_ref()
        .map(|_| crate::reactor::spawn_local("installation", node.clone().refresh_installation()));
    let budget = Arc::new(Semaphore::new(ACTIVE_CALL_QUOTA));
    let mut tasks = rocky_platform::task::JoinSet::new();
    let mut shutdown = None;
    let settling = crate::reactor::spawn_local("settle_commits", settle_commits(replica.clone()));
    let recovering =
        crate::reactor::spawn_local("recovery", node.signed(node.clone().drive_recovery()));
    loop {
        let command = tokio::select! {
            command = input.recv() => match command { Some(command) => command, None => break },
            Some(command) = cleanups.recv() => command,
        };
        let node = node.clone();
        match command {
            #[cfg(test)]
            Command::BlockReactor(entered, resume) => {
                crate::reactor::spawn_in(&mut tasks, "test_blocking", async move {
                    let _ = entered.send(());
                    let _ = resume.lock().unwrap().recv();
                });
            }
            Command::Request(request) => {
                let Ok(permit) = budget.clone().try_acquire_owned() else {
                    request.fail("active call quota".into());
                    continue;
                };
                crate::reactor::spawn_in(&mut tasks, "request", async move {
                    let _permit = permit;
                    node.request(*request).await;
                });
            }
            Command::Attach(network, reply) => {
                crate::reactor::spawn_in(&mut tasks, "attach", async move {
                    let _ = reply.send(node.attach(network).await);
                });
            }
            Command::Detach(reply) => {
                crate::reactor::spawn_in(&mut tasks, "detach", async move {
                    node.detach().await;
                    node.install_saved_keys().await;
                    let _ = reply.send(());
                });
            }
            Command::Close(reply) => {
                shutdown = Some(reply);
                break;
            }
            Command::Connect {
                options,
                shared,
                #[cfg(feature = "qualification")]
                queued,
                reply,
            } => {
                let connections = connections.clone();
                crate::reactor::spawn_in(&mut tasks, "connect", async move {
                    #[cfg(feature = "qualification")]
                    let timing = crate::reactor::CallTimer::start(queued);
                    let result = connections
                        .connect(node, options)
                        .await
                        .map(|id| Connection {
                            shared,
                            id,
                            statements: AtomicU64::new(1),
                            closed: AtomicBool::new(false),
                            reads_directly: false,
                        });
                    #[cfg(feature = "qualification")]
                    if let Ok(connection) = &result {
                        timing.finish(connection.id);
                    }
                    if let Err(Ok(unread_connection)) = reply.send(result) {
                        drop(unread_connection);
                    }
                });
            }
            Command::Sql {
                connection,
                call,
                #[cfg(feature = "qualification")]
                queued,
                reply,
            } => match connections.get(connection) {
                Ok(state) => {
                    crate::reactor::spawn_in(&mut tasks, "sql", async move {
                        #[cfg(feature = "qualification")]
                        let timing = crate::reactor::CallTimer::start(queued);
                        let statement = match &call {
                            connection::Call::Execute { statement, .. }
                            | connection::Call::Next { statement } => Some(*statement),
                            _ => None,
                        };
                        let serving = connection::serve(state.clone(), call);
                        #[cfg(feature = "qualification")]
                        let serving =
                            rocky_secure::with_measurement_connection(connection, serving);
                        let result = serving.await;
                        #[cfg(feature = "qualification")]
                        timing.finish(connection);
                        if reply.send(result).is_err()
                            && let Some(statement) = statement
                        {
                            let _ =
                                connection::serve(state, connection::Call::Finish { statement })
                                    .await;
                        }
                    });
                }
                Err(error) => {
                    #[cfg(feature = "qualification")]
                    crate::reactor::CallTimer::start(queued).finish(connection);
                    drop(reply.send(Err(crate::Error::failed(error))));
                }
            },
            Command::Disconnect {
                connection,
                #[cfg(feature = "qualification")]
                queued,
                reply,
            } => {
                #[cfg(feature = "qualification")]
                let timing = crate::reactor::CallTimer::start(queued);
                connections.close(Some(connection));
                #[cfg(feature = "qualification")]
                timing.finish(connection);
                let _ = reply.send(());
            }
            #[cfg(feature = "qualification")]
            Command::LockMeasurements(reply) => {
                let _ = reply.send(node.replica.lock_measurements());
            }
            #[cfg(feature = "qualification")]
            Command::ReactorMeasurements(reply) => {
                let _ = reply.send(crate::reactor::current());
            }
            Command::Observe(tables, reply) => {
                let named: Vec<&str> = tables.iter().map(String::as_str).collect();
                let tables = (!named.is_empty()).then_some(named);
                let observed = node.settings.require_current().and_then(|()| {
                    node.replica
                        .observe_tables(tables.as_deref())
                        .map_err(Failure::from)
                });
                let _ = reply.send(observed);
            }
            Command::Flush(reply) => {
                crate::reactor::spawn_in(&mut tasks, "flush", async move {
                    let flushed = node.replica.flush().await.map(drop).map_err(Failure::from);
                    let _ = reply.send(flushed);
                });
            }
            Command::Outcome(token, reply) => {
                if let Err(error) = node.settings.require_current() {
                    let _ = reply.send(Err(error));
                    continue;
                }
                crate::reactor::spawn_in(&mut tasks, "outcome", async move {
                    let outcome = node
                        .replica
                        .transaction_outcome(token.commitment())
                        .await
                        .map_err(Failure::from);
                    let _ = reply.send(outcome);
                });
            }
            Command::AcknowledgeDrop(token, reply) => {
                if let Err(error) = node.settings.require_current() {
                    let _ = reply.send(Err(error));
                    continue;
                }
                crate::reactor::spawn_in(&mut tasks, "acknowledge drop", async move {
                    let acknowledged = node
                        .replica
                        .acknowledge_schema_drop(token.commitment())
                        .await
                        .map(drop)
                        .map_err(Failure::from);
                    let _ = reply.send(acknowledged);
                });
            }
        }
        while tasks.try_join_next().is_some() {}
    }
    reads.stop();
    pause::at(&directory, pause::Point::Teardown).await;
    for background in std::iter::once(recovering)
        .chain(bootstrapping)
        .chain(renewing)
    {
        background.abort();
        let _ = background.await;
    }
    node.release_installation().await;
    end_users_of_file(&node, &connections, &reads, &mut tasks).await;
    let purge = node.lifecycle.lock().await.purge_on_close();
    let released = Arc::into_inner(node).is_some();
    settling.abort();
    let _ = settling.await;
    let stamp = if released
        && !purge
        && let Install::Managed(session) = &setup.install
    {
        session
            .finish(&replica)
            .await
            .map_err(|error| error.to_string())
    } else {
        Ok(())
    };
    let mut result = close_file(replica).await.and(stamp);
    if !released {
        result = Err(
            "a task still held the database at close, so its directory was not purged; open and close it again"
                .into(),
        );
    }
    drop(lock);
    if purge && result.is_ok() {
        result = purge_directory(&directory).map_err(|e| e.to_string());
    }
    if let Some(reply) = shutdown {
        let _ = reply.send(result);
    }
    Ok(())
}
async fn end_users_of_file(
    node: &Node,
    connections: &connection::Registry,
    reads: &reads::Reads,
    tasks: &mut rocky_platform::task::JoinSet<()>,
) {
    node.end_waits();
    connections.close(None);
    node.detach().await;
    while tasks.join_next().await.is_some() {}
    reads.finished().await;
    node.detach().await;
    node.background.finish().await;
}
async fn close_file(replica: EncryptedReplica<rocky_core::TypedRows>) -> Result<(), String> {
    let flushed = replica.flush().await.map(drop).map_err(|e| e.to_string());
    replica.close().await;
    flushed
}
const SETTLE_QUIET: web_time::Duration = web_time::Duration::from_millis(5);
const SETTLE_MAX_WAIT: web_time::Duration = web_time::Duration::from_millis(25);

async fn settle_commits(replica: EncryptedReplica<rocky_core::TypedRows>) {
    let mut revisions = replica.observe_revision();
    revisions.mark_changed();
    let mut retry = crate::scheduling::Retry::default();
    'settle: loop {
        let deadline = retry.deadline();
        let triggered_by_change = tokio::select! {
            changed = revisions.changed() => {
                if changed.is_err() {
                    break 'settle;
                }
                true
            }
            () = async {
                match deadline {
                    Some(deadline) => rocky_platform::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => false,
        };
        if triggered_by_change {
            let max_deadline = rocky_platform::time::Instant::now() + SETTLE_MAX_WAIT;
            loop {
                let quiet_deadline =
                    (rocky_platform::time::Instant::now() + SETTLE_QUIET).min(max_deadline);
                tokio::select! {
                    changed = revisions.changed() => {
                        if changed.is_err() {
                            break 'settle;
                        }
                        if rocky_platform::time::Instant::now() >= max_deadline {
                            break;
                        }
                    }
                    () = rocky_platform::time::sleep_until(quiet_deadline) => break,
                }
            }
        }
        match replica.flush().await {
            Ok(_) if replica.maintain().await => retry.reset(),
            Ok(_) => retry.soon(),
            Err(error) => {
                tracing::warn!(%error, "background flush failed; maintenance remains queued");
                retry.failed();
            }
        }
    }
}
fn purge_directory(directory: &Path) -> Result<(), Failure> {
    remove_installation(directory)?;
    match rocky_platform::fs::remove_dir_all(directory.join("secrets")) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    for owned in [INSTALLATION_IDENTITY_FILE, SDK_LOCK] {
        rocky_platform::fs::remove_lock(&directory.join(owned))?;
    }
    Ok(rocky_platform::fs::remove_dir_if_empty(directory)?)
}
pub(crate) const SDK_LOCK: &str = "sdk";
const INSTALLATION_IDENTITY_FILE: &str = "rocky.sqlite";
const INSTALLATION_DATA_FILES: [&str; 3] = ["rocky.sqlite-wal", "rocky.sqlite-shm", "mailbox.json"];
fn remove_if_present(path: &Path) -> Result<(), Failure> {
    match rocky_platform::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}
fn remove_installation(directory: &Path) -> Result<(), Failure> {
    remove_if_present(&directory.join(INSTALLATION_IDENTITY_FILE))?;
    for name in INSTALLATION_DATA_FILES {
        remove_if_present(&directory.join(name))?;
    }
    Ok(())
}
fn unwind(
    directory: &Path,
    created: Option<(&crate::secrets::Vault, Vec<String>)>,
    error: Failure,
) -> Failure {
    if let Some((vault, roles)) = created {
        let _ = vault.forget(roles);
    }
    match remove_installation(directory) {
        Ok(()) => error,
        Err(removal) => {
            format!("{error}; the failed installation could not be removed: {removal}").into()
        }
    }
}
async fn discard(
    node: Arc<Node>,
    replica: EncryptedReplica<rocky_core::TypedRows>,
    directory: &Path,
    install: &Install,
    error: Failure,
) -> Failure {
    node.detach().await;
    let vault = node.vault.clone();
    let roles = node.settings.lock().await.roles();
    drop(node);
    drop(replica);
    let created = install.discards_secrets().then_some((&vault, roles));
    unwind(directory, created, error)
}

#[cfg(all(test, not(target_family = "wasm")))]
mod driver_tests;
#[cfg(all(test, not(target_family = "wasm")))]
mod read_tests;
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn a_removal_that_fails_on_a_data_file_already_removed_the_identity() -> Result<(), Failure> {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join(INSTALLATION_IDENTITY_FILE), b"{}")?;
        let unremovable = directory.path().join(INSTALLATION_DATA_FILES[0]);
        std::fs::create_dir(&unremovable)?;
        std::fs::write(unremovable.join("held"), b"")?;
        assert!(
            remove_installation(directory.path()).is_err(),
            "a data file that cannot be removed fails the removal"
        );
        assert!(
            !directory.path().join(INSTALLATION_IDENTITY_FILE).exists(),
            "the identity goes before any data file, so a crash leaves no domain"
        );
        Ok(())
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn close_yields_while_the_database_thread_ends() -> Result<(), Failure> {
        let directory = rocky_platform::fs::Scratch::new().await;
        let schema = crate::Schema::builder("closing", 1)
            .table(
                crate::Table::replayed("items")
                    .column(crate::Column::new("title", crate::Affinity::Text)),
            )
            .build()?;
        let (reached, reaching) = oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        HOLD_END.with(|hold| *hold.borrow_mut() = Some((reached, released)));
        let database = Configuration::new(directory.path(), &schema)?
            .create()
            .await?
            .database;
        let releasing = async {
            reaching
                .await
                .map_err(|_| -> Failure { "the database thread never ended".into() })?;
            release
                .send(())
                .map_err(|_| -> Failure { "the close blocked its executor".into() })
        };
        let (closed, released) = tokio::join!(database.close(), releasing);
        closed?;
        released?;
        Ok(())
    }

    #[cfg(not(target_family = "wasm"))]
    fn held_schema() -> &'static Schema {
        static PARSED: std::sync::LazyLock<Schema> = std::sync::LazyLock::new(|| {
            Schema::parse(r#"{"application":"held","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"title","type":"text","not_null":true}],"primary_key":["id"]}]}"#).unwrap()
        });
        &PARSED
    }

    #[cfg(not(target_family = "wasm"))]
    async fn retry_a_close_cancelled_with(close_queued: bool) -> Result<(), Failure> {
        let directory = rocky_platform::fs::Scratch::new().await;
        let configuration = Configuration::new(directory.path(), held_schema())?;
        let database = configuration.create().await?.database;
        let release = database.hold_database_thread().await?;
        if !close_queued {
            while database
                .shared
                .input
                .try_send(Command::Flush(oneshot::channel().0))
                .is_ok()
            {}
        }
        {
            let mut cancelled = std::pin::pin!(database.close());
            assert!(futures_util::poll!(cancelled.as_mut()).is_pending());
            let input = &database.shared.input;
            assert_eq!(
                input.capacity(),
                if close_queued {
                    input.max_capacity() - 1
                } else {
                    0
                },
                "the cancelled close queued its command only when the queue had room"
            );
        }
        let mut retried = std::pin::pin!(database.close());
        assert!(
            futures_util::poll!(retried.as_mut()).is_pending(),
            "a retried close returned while the database thread still held the file"
        );
        release
            .send(())
            .map_err(|_| -> Failure { "the database thread dropped its hold".into() })?;
        retried.await?;
        let reopened = configuration.open().await.map_err(|error| -> Failure {
            format!("closed, yet the file is still held: {error}").into()
        })?;
        Ok(reopened.close().await?)
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn a_close_retried_after_one_cancelled_before_queueing_waits_for_the_thread()
    -> Result<(), Failure> {
        retry_a_close_cancelled_with(false).await
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn a_close_retried_after_one_cancelled_once_queued_waits_for_the_thread()
    -> Result<(), Failure> {
        retry_a_close_cancelled_with(true).await
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn close_succeeds_only_once_a_running_bootstrap_let_go_of_the_file() -> Result<(), Failure>
    {
        let directory = rocky_platform::fs::Scratch::new().await;
        let hub = Arc::new(crate::transport::memory::Hub::default());
        let configuration = Configuration::new(directory.path(), held_schema())?
            .network(Network::Owned(hub.connector("held")));
        tokio::task::LocalSet::new()
            .run_until(async {
                let root = crate::RootKey::generate();
                let owner = Arc::new(root.identity());
                let create = Install::create(Arc::new(root), owner);
                Database::launch_local(&configuration, create)
                    .await?
                    .close()
                    .await?;
                BootstrapIntentFile::in_directory(directory.path())
                    .request_checkpoint_import()
                    .await?;
                let (bootstrapping, _never_released) =
                    pause::arm(directory.path(), pause::Point::Bootstrap);
                let database = Database::launch_local(&configuration, Install::Installed).await?;
                bootstrapping
                    .await
                    .map_err(|_| -> Failure { "the bootstrap never started".into() })?;
                database.close().await?;
                let reopened = Database::launch_local(&configuration, Install::Installed)
                    .await
                    .map_err(|error| -> Failure {
                        format!("closed, yet the file is still held: {error}").into()
                    })?;
                Ok(reopened.close().await?)
            })
            .await
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reopen_after_a_dropped_database_waits_for_its_teardown() -> Result<(), Failure> {
        let directory = rocky_platform::fs::Scratch::new().await;
        let path = directory.path().to_path_buf();
        let configuration = Configuration::new(&path, held_schema())?;
        let created = configuration.create().await?;
        let (tearing_down, finish_teardown) = pause::arm(&path, pause::Point::Teardown);
        let (succeeding, let_successor_wait) = pause::arm(&path, pause::Point::Succeeding);
        drop(created);
        tearing_down
            .await
            .map_err(|_| -> Failure { "the dropped database never tore down".into() })?;
        let reopening = tokio::spawn(async move { configuration.open().await });
        tokio::pin!(reopening);
        let reopened = tokio::select! {
            reopened = &mut reopening => reopened?,
            waiting = succeeding => {
                waiting.map_err(|_| -> Failure { "the reopen stopped waiting".into() })?;
                let _ = let_successor_wait.send(());
                let _ = finish_teardown.send(());
                reopening.await?
            }
        };
        let database = reopened.map_err(|error| -> Failure {
            format!("a reopen racing the dropped database's teardown failed: {error}").into()
        })?;
        Ok(database.close().await?)
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn reopening_reads_the_replica_through_one_checked_reader_per_lock_phase()
    -> Result<(), Failure> {
        const READ_ONLY_CONNECTIONS_PER_REOPEN: usize = 2;
        let root = rocky_platform::fs::Scratch::new().await;
        let directory = root.path().join("database");
        Configuration::new(&directory, held_schema())?
            .create()
            .await?
            .database
            .close()
            .await?;
        let replica = directory.join(crate::enrollment::REPLICA_FILE);
        let before = rocky_storage::read_only_opens::of(&replica);
        let reopened = Configuration::new(&directory, held_schema())?
            .open()
            .await?;
        assert_eq!(
            rocky_storage::read_only_opens::of(&replica) - before,
            READ_ONLY_CONNECTIONS_PER_REOPEN,
            "before and after the lock, one checked reader serves settings, incarnation and schema reads, and after the lock the replica's owner checks the file format through it"
        );
        Ok(reopened.close().await?)
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn reopening_a_crashed_directory_recovers_its_wal_once() -> Result<(), Failure> {
        rocky_storage::wal_recoveries::watch();
        let root = rocky_platform::fs::Scratch::new().await;
        let (live, crashed) = (root.path().join("live"), root.path().join("crashed"));
        let created = Configuration::new(&live, held_schema())?
            .create()
            .await?
            .database;
        fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
            std::fs::create_dir_all(to)?;
            for entry in std::fs::read_dir(from)? {
                let entry = entry?;
                let target = to.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    copy(&entry.path(), &target)?;
                } else if entry.file_name() != "rocky.sqlite-shm" {
                    std::fs::copy(entry.path(), target)?;
                }
            }
            Ok(())
        }
        copy(&live, &crashed)?;
        created.close().await?;
        let replica = crashed.join("rocky.sqlite");
        assert!(
            rocky_platform::fs::len(crashed.join("rocky.sqlite-wal"))? > 0,
            "the crash left frames to recover"
        );
        let reopened = Configuration::new(&crashed, held_schema())?.open().await?;
        assert_eq!(
            rocky_storage::wal_recoveries::of(&replica),
            1,
            "settings, format checks and the replica share one recovery"
        );
        Ok(reopened.close().await?)
    }

    #[cfg(feature = "qualification")]
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn blocking_reactor_task_and_queued_sql_call_are_attributed() -> Result<(), Failure> {
        let directory = rocky_platform::fs::Scratch::new().await;
        let schema = crate::Schema::builder("reactor_timing", 1)
            .table(
                crate::Table::replayed("items")
                    .column(crate::Column::new("title", crate::Affinity::Text)),
            )
            .build()?;
        let database = Configuration::new(directory.path(), &schema)?
            .create()
            .await?
            .database;
        let connection = database
            .connect(ConnectionOptions {
                read_only: true,
                transaction_timeout: None,
            })
            .await?;
        let measurements = database.reactor_measurements().await?;
        measurements.start();
        let (entered, waiting) = oneshot::channel();
        let (resume, resumed) = std::sync::mpsc::channel();
        database
            .shared
            .input
            .send(Command::BlockReactor(
                entered,
                std::sync::Mutex::new(resumed),
            ))
            .await?;
        waiting.await?;
        let queued = web_time::Instant::now();
        let (reply, result) = oneshot::channel();
        database
            .shared
            .input
            .send(Command::Sql {
                connection: connection.id,
                call: connection::Call::InTransaction,
                queued,
                reply,
            })
            .await?;
        let deliberate_reactor_block = std::time::Duration::from_millis(2);
        while queued.elapsed() < deliberate_reactor_block {
            std::hint::spin_loop();
        }
        resume.send(())?;
        assert!(matches!(result.await??, connection::Reply::Flag(false)));
        let snapshot = measurements.stop();
        assert!(snapshot.polls["test_blocking"].iter().any(|us| *us >= 2000));
        assert!(
            snapshot.calls[&connection.id]
                .iter()
                .any(|call| call.queue_us >= 2000)
        );
        connection.close().await;
        database.close().await?;
        Ok(())
    }

    fn queued_connection(
        input: mpsc::Sender<Command>,
        cleanup: mpsc::UnboundedSender<Command>,
        claim: &str,
    ) -> Result<Connection, Failure> {
        let shared = Arc::new(Shared {
            input,
            cleanup,
            budget: Semaphore::new(1),
            closed: AtomicBool::new(false),
            worker: Mutex::new(None),
            reads: Arc::default(),
            _handles: residence::claim(Path::new(claim))?.handles,
        });
        Ok(Connection {
            shared,
            id: 7,
            statements: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            reads_directly: false,
        })
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_close_dropped_on_a_full_request_queue_leaves_the_disconnect_to_drop() -> Result<(), Failure>
    {
        use futures_util::FutureExt;
        let (input, mut requests) = mpsc::channel(1);
        input.try_send(Command::Disconnect {
            connection: 99,
            #[cfg(feature = "qualification")]
            queued: web_time::Instant::now(),
            reply: oneshot::channel().0,
        })?;
        let (cleanup, mut cleanups) = mpsc::unbounded_channel();
        let connection = queued_connection(input, cleanup, "cancelled-close")?;
        assert!(
            connection.close().now_or_never().is_none(),
            "the close waits for room on the full request queue, and is dropped there"
        );
        drop(connection);
        assert!(
            matches!(
                cleanups.try_recv()?,
                Command::Disconnect { connection: 7, .. }
            ),
            "a close that never queued its disconnect leaves it to drop"
        );
        assert!(matches!(
            requests.try_recv()?,
            Command::Disconnect { connection: 99, .. }
        ));
        assert!(requests.try_recv().is_err());
        Ok(())
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_close_that_queued_its_disconnect_disconnects_once() -> Result<(), Failure> {
        use futures_util::FutureExt;
        let (input, mut requests) = mpsc::channel(1);
        input.try_send(Command::Disconnect {
            connection: 99,
            #[cfg(feature = "qualification")]
            queued: web_time::Instant::now(),
            reply: oneshot::channel().0,
        })?;
        let (cleanup, mut cleanups) = mpsc::unbounded_channel();
        let connection = queued_connection(input, cleanup, "queued-close")?;
        let mut closing = Box::pin(connection.close());
        assert!(
            (&mut closing).now_or_never().is_none(),
            "the close waits for room on the full request queue"
        );
        assert!(matches!(
            requests.try_recv()?,
            Command::Disconnect { connection: 99, .. }
        ));
        assert!(
            closing.now_or_never().is_some(),
            "the close completes once its disconnect is queued"
        );
        assert!(matches!(
            requests.try_recv()?,
            Command::Disconnect { connection: 7, .. }
        ));
        drop(connection);
        assert!(
            cleanups.try_recv().is_err(),
            "a queued disconnect is not sent again on drop"
        );
        assert!(requests.try_recv().is_err());
        Ok(())
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn unread_connection_reply_cleans_up_with_a_full_request_queue() -> Result<(), Failure> {
        let (input, _requests) = mpsc::channel(1);
        input.try_send(Command::Disconnect {
            connection: 99,
            #[cfg(feature = "qualification")]
            queued: web_time::Instant::now(),
            reply: oneshot::channel().0,
        })?;
        let (cleanup, mut cleanups) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            input,
            cleanup,
            budget: Semaphore::new(1),
            closed: AtomicBool::new(false),
            worker: Mutex::new(None),
            reads: Arc::default(),
            _handles: residence::claim(Path::new("unread-connection-reply"))?.handles,
        });
        let connection = Connection {
            shared,
            id: 7,
            statements: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            reads_directly: false,
        };
        let (reply, unread) = oneshot::channel::<Result<Connection, Failure>>();
        assert!(reply.send(Ok(connection)).is_ok());
        drop(unread);
        assert!(matches!(
            cleanups.try_recv()?,
            Command::Disconnect { connection: 7, .. }
        ));
        Ok(())
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_finished_transaction_queues_its_disconnect_without_waiting_for_the_database_thread()
    -> Result<(), Failure> {
        use futures_util::FutureExt;
        let (input, mut requests) = mpsc::channel(4);
        let (cleanup, mut cleanups) = mpsc::unbounded_channel();
        let connection = queued_connection(input, cleanup, "queued-disconnect")?;
        assert!(
            connection.close().now_or_never().is_some(),
            "closing must not wait for the database thread to serve the disconnect"
        );
        assert!(
            matches!(
                requests.try_recv()?,
                Command::Disconnect { connection: 7, .. }
            ),
            "the disconnect goes behind the connection's calls on the ordered request queue"
        );
        drop(connection);
        assert!(
            cleanups.try_recv().is_err(),
            "a closed connection disconnects once"
        );
        assert!(requests.try_recv().is_err());
        Ok(())
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn purge_leaves_no_installation_state_for_a_later_join() -> Result<(), Failure> {
        let directory = tempfile::tempdir()?;
        for name in [
            "rocky.sqlite",
            "rocky.sqlite-wal",
            "rocky.sqlite-shm",
            "mailbox.json",
        ] {
            std::fs::write(directory.path().join(name), b"{}")?;
        }
        std::fs::create_dir(directory.path().join("secrets"))?;
        purge_directory(directory.path())?;
        assert!(
            !directory.path().exists(),
            "a stale revocation notice left here fails every status of the next installation"
        );
        Ok(())
    }

    fn installed_files(directory: &Path) -> Vec<&'static str> {
        ["identity.json", "rocky.sqlite"]
            .into_iter()
            .filter(|name| rocky_platform::fs::exists(directory.join(name)))
            .collect()
    }
    fn stop_once_started(directory: &Path) -> Result<(), Failure> {
        fault::STOPS
            .lock()
            .map_err(|_| "poisoned")?
            .push((directory.to_path_buf(), fault::Stage::Started));
        Ok(())
    }
    fn notes() -> Result<crate::Schema, Failure> {
        crate::Schema::builder("unwound", 1)
            .table(
                crate::Table::replayed("notes")
                    .column(crate::Column::new("body", crate::Affinity::Text)),
            )
            .build()
            .map_err(Into::into)
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn a_create_failing_before_it_is_handed_out_leaves_the_directory_for_a_retry()
    -> Result<(), Failure> {
        let directory = rocky_platform::fs::Scratch::new().await;
        let config = crate::Configuration::new(directory.path(), &notes()?)?;
        stop_once_started(directory.path())?;
        let stopped = config.create().await.err().ok_or("created past the stop")?;
        assert!(stopped.to_string().contains("injected stop"), "{stopped}");
        assert_eq!(installed_files(directory.path()), Vec::<&str>::new());
        Ok(config.create().await?.database.close().await?)
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn old_database_is_refused_before_enrollment_or_database_writes() -> Result<(), Failure> {
        let schema = Schema::parse(
            r#"{"format":10,"application":"refusal","version":1,"tables":[{"name":"items","class":"replayed","columns":[{"name":"title","type":"text","not_null":true}],"primary_key":["id"]}]}"#,
        )?;
        for format in [0, 1, 2, 3, 5] {
            let directory = rocky_platform::fs::Scratch::new().await;
            let path = directory.path().join("rocky.sqlite");
            let conn = rocky_storage::sqlite::Connection::open(&path)?;
            conn.execute("CREATE TABLE secure_typed(descriptor BLOB NOT NULL)", ())
                .await?;
            conn.execute("CREATE TABLE secure_metadata(identity BLOB)", ())
                .await?;
            conn.execute(
                "INSERT INTO secure_typed VALUES(?)",
                [format!("{{\"format\":{format}}}").into_bytes()],
            )
            .await?;
            conn.execute("CREATE TABLE sentinel(value TEXT)", ())
                .await?;
            conn.execute("INSERT INTO sentinel VALUES('retained')", ())
                .await?;
            drop(conn);
            let before = rocky_platform::fs::read(&path)?;
            for create in [false, true] {
                let configuration = Configuration::new(directory.path(), &schema)?;
                let error = if create {
                    configuration.create().await.map(|created| created.database)
                } else {
                    configuration.open().await
                }
                .err()
                .ok_or("old database admitted")?
                .to_string();
                assert!(error.contains("unsupported Rocky file format"), "{error}");
                assert_eq!(rocky_platform::fs::read(&path)?, before);
                for name in [
                    "sdk.lock",
                    "identity.json",
                    "bootstrap.json",
                    "secrets",
                    "rocky.sqlite-wal",
                ] {
                    assert!(
                        !rocky_platform::fs::exists(directory.path().join(name)),
                        "{name}"
                    );
                }
            }
        }
        Ok(())
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn populated_consumer_continues_its_writer_sequence_after_reopen() -> Result<(), Failure>
    {
        let schema = Schema::parse(
            r#"{"format":10,"application":"reopen_numeric","version":1,"tables":[{"name":"items","class":"replayed","columns":[{"name":"title","type":"text","not_null":true}],"primary_key":["id"]}]}"#,
        )?;
        let directory = rocky_platform::fs::Scratch::new().await;
        let configuration = Configuration::new(directory.path(), &schema)?;
        let database = configuration.create().await?.database;
        let first_id = database
            .write(async |tx| {
                let first_id = tx.next_id("items").await?;
                tx.execute(
                    "INSERT INTO items(id,title) VALUES(?,'first')",
                    vec![first_id.sql()],
                )
                .await?;
                Ok::<_, crate::Error>(first_id)
            })
            .await?;
        database.close().await?;

        let database = configuration.open().await?;
        let rows = database
            .query("SELECT id FROM items", Vec::new())
            .await?
            .collect()
            .await?;
        let stored: rocky_sdk::RowIdentity = rows[0].get_at(0)?;
        assert_eq!(stored, first_id);
        let second_id = database
            .write(async |tx| {
                let second_id = tx.next_id("items").await?;
                tx.execute(
                    "INSERT INTO items(id,title) VALUES(?,'second')",
                    vec![second_id.sql()],
                )
                .await?;
                Ok::<_, crate::Error>(second_id)
            })
            .await?;
        assert_eq!(second_id.writer(), first_id.writer());
        assert_eq!(second_id.sequence(), first_id.sequence() + 1);
        let rows = database
            .query("SELECT id FROM items ORDER BY id", Vec::new())
            .await?
            .collect()
            .await?;
        assert_eq!(rows.len(), 2);
        let stored_second: rocky_sdk::RowIdentity = rows[1].get_at(0)?;
        assert_eq!(stored_second, second_id);
        database.close().await?;
        Ok(())
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn saturated_waits_cannot_block_close() -> Result<(), Failure> {
        let directory = rocky_platform::fs::Scratch::new().await;
        let schema = Schema::parse(
            r#"{"application":"saturation","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true}],"primary_key":["key"]}]}"#,
        )?;
        let database = Configuration::new(directory.path(), &schema)?
            .create()
            .await?
            .database;
        let status = database.status().await?;
        let mut replies = Vec::new();
        let saturating_waits_queued_before_close = ACTIVE_CALL_QUOTA + 1;
        for _ in 0..saturating_waits_queued_before_close {
            let (reply, receiver) = oneshot::channel();
            database
                .shared
                .input
                .send(Command::Request(Box::new(
                    crate::request::Request::StatusAfter(status.token.clone(), reply),
                )))
                .await?;
            replies.push(receiver);
        }
        rocky_platform::time::timeout(std::time::Duration::from_secs(5), database.close())
            .await??;
        drop(replies);
        Ok(())
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn pooled_queries_preserve_sql_errors_and_reset_query_only() -> Result<(), Failure> {
        use crate::SqlValue;
        let directory = rocky_platform::fs::Scratch::new().await;
        let schema = Schema::parse(
            r#"{"application":"poolcheck","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true}],"primary_key":["key"]}]}"#,
        )?;
        let database = Configuration::new(directory.path(), &schema)?
            .create()
            .await?
            .database;
        database
            .write(async |tx| {
                tx.execute(
                    "INSERT INTO items(key, title) VALUES (?, ?)",
                    vec![SqlValue::Text("a".into()), SqlValue::Text("first".into())],
                )
                .await
            })
            .await?;

        let rows = database
            .query(
                "SELECT title FROM items WHERE key = ?",
                vec![SqlValue::Text("a".into())],
            )
            .await?
            .collect()
            .await?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get_at::<String>(0)?, "first");

        let err = database
            .query("SELECT * FROM no_such_table", Vec::new())
            .await
            .expect_err("invalid table should fail");
        assert!(matches!(err.kind(), crate::ErrorKind::Sql { .. }), "{err}");

        let rows = database
            .query(
                "SELECT title FROM items WHERE key = ?",
                vec![SqlValue::Text("a".into())],
            )
            .await?
            .collect()
            .await?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get_at::<String>(0)?, "first");

        let conn = database
            .connect(ConnectionOptions {
                read_only: false,
                transaction_timeout: None,
            })
            .await?;
        conn.execute(
            conn.statement(),
            "PRAGMA query_only = ON".into(),
            Vec::new(),
        )
        .await?;
        conn.close().await;

        database
            .write(async |tx| {
                tx.execute(
                    "INSERT INTO items(key, title) VALUES (?, ?)",
                    vec![SqlValue::Text("b".into()), SqlValue::Text("second".into())],
                )
                .await
            })
            .await?;

        let fresh = database
            .connect(ConnectionOptions {
                read_only: false,
                transaction_timeout: None,
            })
            .await?;
        let counters = fresh
            .execute(
                fresh.statement(),
                "SELECT changes(), total_changes(), last_insert_rowid()".into(),
                Vec::new(),
            )
            .await?;
        assert_eq!(
            counters.rows,
            vec![vec![
                SqlValue::Integer(0),
                SqlValue::Integer(0),
                SqlValue::Integer(0),
            ]]
        );
        fresh.close().await;

        database.close().await?;
        Ok(())
    }
}
