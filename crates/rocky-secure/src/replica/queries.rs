use super::*;
use crate::{
    cursor::{CursorHost, CursorLimits, CursorPlan, SnapshotCursor, SnapshotRows},
    observe::{Cause, TableEvents, TableObserver},
    sql::{SqlError, Unavailable},
};

#[derive(Clone, Default)]
pub(crate) struct Touched {
    tables: BTreeSet<String>,
    causes: BTreeSet<Cause>,
    outcomes: crate::observe::Outcomes,
}
pub(super) struct Savepoint {
    name: &'static str,
    touched: Touched,
}

impl<A> Inner<A> {
    pub(super) async fn savepoint(&self, name: &'static str) -> Result<Savepoint, Error> {
        let touched = self
            .workspace
            .queries
            .touched
            .lock()
            .map_err(|_| Error::Closed)?
            .clone();
        self.conn.execute(format!("SAVEPOINT {name}"), ()).await?;
        Ok(Savepoint { name, touched })
    }

    pub(super) async fn rollback_to(&self, point: &Savepoint) -> Result<(), Error> {
        self.conn
            .execute(format!("ROLLBACK TO {}", point.name), ())
            .await?;
        self.workspace
            .queries
            .touched
            .lock()
            .map_err(|_| Error::Closed)?
            .clone_from(&point.touched);
        Ok(())
    }
}

pub(crate) type Observable = Arc<std::sync::Mutex<Option<Arc<TableEvents>>>>;
pub(crate) struct Queries {
    pub(super) cursors: Arc<CursorHost>,
    pub(super) authority: Arc<AtomicU64>,
    pub(super) events: Option<Arc<TableEvents>>,
    pub(super) observable: Observable,
    pub(super) touched: std::sync::Mutex<Touched>,
    readers: std::sync::Mutex<Vec<std::sync::Weak<ReadAccess>>>,
}
impl Default for Queries {
    fn default() -> Self {
        Self {
            cursors: CursorHost::new(),
            authority: Arc::new(AtomicU64::new(1)),
            events: None,
            observable: Observable::default(),
            touched: Default::default(),
            readers: Default::default(),
        }
    }
}
pub(super) struct ReadAccess {
    authority: u64,
    status: SessionStatus,
    state: std::sync::RwLock<Result<Arc<ReadState>, Error>>,
    pub(super) host: Arc<CursorHost>,
    current: Arc<AtomicU64>,
}
struct ReadState {
    path: PathBuf,
    epoch: u64,
    views: Vec<rocky_core::LogicalView>,
    rules: BTreeMap<String, rocky_storage::partition_sql::TablePartitions>,
    unavailable: BTreeMap<String, Error>,
}
impl ReadAccess {
    pub(super) fn current(&self, authority: u64, expires: u64) -> bool {
        self.current.load(Ordering::SeqCst) == authority
            && self.authority == authority
            && now().is_ok_and(|time| time < expires)
    }
    fn snapshot(&self) -> Result<Arc<ReadState>, Error> {
        if !self.current(self.authority, self.status.expires) {
            return Err(Error::Sql(SqlError::AuthorityChanged));
        }
        let state = self.state.read().map_err(|_| Error::Closed)?;
        state.as_ref().map(Arc::clone).map_err(group::shared)
    }
}
impl ReadState {
    fn statement(
        &self,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<rocky_storage::partition_sql::Checked, Error> {
        rocky_storage::partition_sql::check_with_views(sql, params, &self.rules, &self.views)
            .map_err(|error| Error::Sql(error.into()))
    }
    fn available(&self, tables: &BTreeSet<String>) -> Result<(), Error> {
        for table in tables {
            if let Some(error) = self.unavailable.get(&table.to_ascii_lowercase()) {
                return Err(group::shared(error));
            }
        }
        Ok(())
    }
}
enum Since {
    Anytime,
    ItsTransactionBegan,
}
#[derive(Default)]
pub(super) struct ReadsOfAWrite {
    pub always: BTreeSet<String>,
    pub unless_found: BTreeSet<String>,
}

impl<A: RowApplication> Inner<A> {
    async fn read_state(&self, status: &SessionStatus) -> Result<Arc<ReadState>, Error> {
        let mut unavailable = BTreeMap::new();
        let views = match &self.workspace.typed {
            Some(typed) => {
                let readiness = self.readiness(typed.domain).await;
                for table in &typed.tables {
                    let available = match &readiness {
                        Ok(readiness) => {
                            self.table_availability(typed, readiness, table, status, false)
                                .await
                        }
                        Err(error) => Err(group::shared(error)),
                    };
                    if let Err(error) = available {
                        unavailable.insert(table.table.sql_name.to_ascii_lowercase(), error);
                    }
                }
                typed.rows.schema().views.clone()
            }
            None => Vec::new(),
        };
        let mut epoch = self
            .conn
            .query("SELECT epoch FROM secure_read_epoch WHERE id=1", ())
            .await?;
        let epoch = epoch
            .next()
            .await?
            .ok_or_else(|| Error::Corrupt("read epoch missing".into()))?
            .get::<i64>(0)? as u64;
        Ok(Arc::new(ReadState {
            path: self.path().to_path_buf(),
            epoch,
            views,
            rules: self.partition_rules(None, status).await?,
            unavailable,
        }))
    }
    pub(super) async fn register_reader(
        &self,
        status: &SessionStatus,
        authority: u64,
    ) -> Result<Arc<ReadAccess>, Error> {
        let reader = Arc::new(ReadAccess {
            status: status.clone(),
            authority,
            state: std::sync::RwLock::new(self.read_state(status).await),
            host: self.workspace.queries.cursors.clone(),
            current: self.workspace.queries.authority.clone(),
        });
        let mut readers = self
            .workspace
            .queries
            .readers
            .lock()
            .map_err(|_| Error::Closed)?;
        readers.retain(|reader| reader.strong_count() > 0);
        readers.push(Arc::downgrade(&reader));
        Ok(reader)
    }
    pub(crate) async fn refresh_readers(&self) {
        let readers: Vec<_> = {
            let mut readers = self
                .workspace
                .queries
                .readers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            readers.retain(|reader| reader.strong_count() > 0);
            readers
                .iter()
                .filter_map(std::sync::Weak::upgrade)
                .collect()
        };
        for reader in readers {
            if reader.authority == self.authority {
                let state = self.read_state(&reader.status).await;
                if let Ok(mut current) = reader.state.write() {
                    *current = state;
                }
            }
        }
    }
}
impl Drop for Queries {
    fn drop(&mut self) {
        self.cursors.close();
    }
}

impl<A: RowApplication> Inner<A> {
    pub(super) fn start_events(&mut self) {
        if let Some(typed) = &self.workspace.typed {
            let tables = typed
                .rows
                .schema()
                .tables
                .iter()
                .map(|table| table.sql_name.clone());
            let events = match &self.workspace.queries.events {
                Some(events) if events.scope() == typed.domain => events.follow(tables),
                _ => TableEvents::new(typed.domain, tables),
            };
            if let Ok(mut observable) = self.workspace.queries.observable.lock() {
                *observable = Some(events.clone());
            }
            self.workspace.queries.events = Some(events);
        }
    }
    pub(crate) fn move_authority_on_commit(&mut self) {
        self.authority_moves_on_commit = true;
    }
    pub(crate) fn signal_commit(&mut self, committed: bool) {
        if std::mem::take(&mut self.public_tips_on_commit) && committed {
            self.tip_inserts.send_replace(());
        }
        if std::mem::take(&mut self.authority_moves_on_commit) && committed {
            self.bump_authority();
        }
    }
    pub(super) fn bump_authority(&mut self) {
        self.authority += 1;
        self.authority_events.send_replace(self.authority);
        self.workspace
            .queries
            .authority
            .store(self.authority, Ordering::SeqCst);
    }
    pub(super) fn lose_keys(&mut self, lost: impl Fn(&KeyMaterial) -> bool) {
        let mut scopes = BTreeSet::new();
        for keys in [&mut self.config.keys, &mut self.history] {
            keys.retain(|key| {
                let keep = !lost(key);
                if !keep {
                    scopes.insert(key.scope);
                }
                keep
            });
        }
        self.bump_authority();
        let (Some(events), Some(typed)) = (&self.workspace.queries.events, &self.workspace.typed)
        else {
            return;
        };
        let tables: BTreeSet<String> = scopes
            .into_iter()
            .filter_map(|scope| typed.by_scope(scope))
            .map(|projected| projected.table.sql_name.to_ascii_lowercase())
            .collect();
        if !tables.is_empty() {
            events.publish(Some(&tables), self.revision, &[Cause::Authority]);
        }
    }
    pub(super) fn touch(&self, table: &str) {
        if let Ok(mut touched) = self.workspace.queries.touched.lock() {
            touched.tables.insert(table.to_ascii_lowercase());
        }
    }
    pub(super) fn touch_dropped(
        &self,
        transaction: Commitment,
        reason: rocky_core::replay::DropReason,
    ) {
        if let Ok(mut touched) = self.workspace.queries.touched.lock() {
            touched.outcomes.dropped.insert(transaction, reason);
        }
    }
    pub(super) fn touch_sealed(&self, transaction: Commitment) {
        if let Ok(mut touched) = self.workspace.queries.touched.lock() {
            touched.outcomes.sealed.insert(transaction);
        }
    }
    pub(crate) fn cause(&self, cause: Cause) {
        if let Ok(mut touched) = self.workspace.queries.touched.lock() {
            touched.causes.insert(cause);
        }
    }
    pub(crate) fn untouch(&self) {
        if let Ok(mut touched) = self.workspace.queries.touched.lock() {
            *touched = Touched::default();
        }
    }
    pub(crate) fn touched(&self) -> bool {
        self.workspace.queries.touched.lock().is_ok_and(|touched| {
            !touched.tables.is_empty()
                || !touched.outcomes.sealed.is_empty()
                || !touched.outcomes.dropped.is_empty()
        })
    }
    pub(super) fn announce(&self) {
        let Ok(mut touched) = self.workspace.queries.touched.lock() else {
            return;
        };
        let Touched {
            tables,
            mut causes,
            outcomes,
        } = std::mem::take(&mut *touched);
        let Some(events) = &self.workspace.queries.events else {
            return;
        };
        events.publish_outcomes(self.revision, &outcomes);
        if tables.is_empty() {
            return;
        }
        if causes.is_empty() {
            causes.insert(Cause::Rebuild);
        }
        let causes: Vec<_> = causes.into_iter().collect();
        events.publish(Some(&tables), self.revision, &causes);
    }
    pub(super) async fn availability(
        &self,
        tables: &BTreeSet<String>,
        status: &SessionStatus,
    ) -> Result<(), Error> {
        self.available(tables, status, Since::Anytime).await
    }
    pub(super) async fn available_to_a_write(
        &self,
        tables: &BTreeSet<String>,
        status: &SessionStatus,
    ) -> Result<(), Error> {
        self.available(tables, status, Since::ItsTransactionBegan)
            .await
    }
    pub(super) fn reads_of_a_write(&self, sql: &str, params: &[SqlValue]) -> ReadsOfAWrite {
        let mut reads = ReadsOfAWrite::default();
        let analyzed = match crate::statement::analyze(sql, |_| None) {
            Ok(analyzed) if analyzed.kind != crate::statement::Kind::Read => analyzed,
            _ => return reads,
        };
        reads.always = analyzed.reads;
        let (Some(typed), Some(target), true) = (
            &self.workspace.typed,
            analyzed.target,
            analyzed.kind != crate::statement::Kind::Insert,
        ) else {
            return reads;
        };
        let schema = typed.rows.schema();
        let by_its_key = schema.table(&target).is_some_and(|table| {
            let key = &table.primary_key;
            rocky_storage::partition_sql::names_one_key(sql, params, &schema.views, key)
        });
        match by_its_key {
            true => reads.unless_found.insert(target),
            false => reads.always.insert(target),
        };
        reads
    }
    async fn available(
        &self,
        tables: &BTreeSet<String>,
        status: &SessionStatus,
        since: Since,
    ) -> Result<(), Error> {
        let Some(typed) = &self.workspace.typed else {
            return Ok(());
        };
        let projected: Vec<_> = tables
            .iter()
            .filter_map(|name| {
                typed
                    .tables
                    .iter()
                    .find(|table| table.table.sql_name.eq_ignore_ascii_case(name))
            })
            .collect();
        if projected.is_empty() {
            return Ok(());
        }
        let readiness = self.readiness(typed.domain).await?;
        let nothing_waits =
            matches!(since, Since::ItsTransactionBegan) && readiness.nothing_waits();
        for projected in projected {
            self.table_availability(typed, &readiness, projected, status, nothing_waits)
                .await?;
        }
        Ok(())
    }
    async fn table_availability(
        &self,
        typed: &typed::Typed,
        readiness: &blockers::DomainReadiness,
        projected: &typed::Projected,
        status: &SessionStatus,
        nothing_waits: bool,
    ) -> Result<(), Error> {
        let scope = projected.scope;
        blockers::refuse(self.readable_in(readiness, scope).await?)?;
        if typed.partitioned(projected) || !status.scopes.contains(&scope) {
            return Ok(());
        }
        let keyed = self.config.keys.iter().any(|key| key.scope == scope);
        let reason = if !keyed {
            Unavailable::KeyMissing
        } else if !status.readable.contains(&scope) {
            return Ok(());
        } else if !self.holds(scope).await? {
            Unavailable::NotHeld
        } else if nothing_waits {
            return Ok(());
        } else if self.restoring(scope).await?
            || (self.engine_matches() && self.pending_leaves_incomplete(scope).await?)
        {
            Unavailable::Incomplete {
                blockers: self.incomplete_blockers(readiness, &[scope]).await?,
            }
        } else {
            return Ok(());
        };
        Err(Error::Sql(SqlError::Unavailable {
            table: projected.table.sql_name.clone(),
            reason,
        }))
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub fn observe_tables(&self, tables: Option<&[&str]>) -> Result<TableObserver, Error> {
        let events = self
            .observable
            .lock()
            .map_err(|_| Error::Closed)?
            .clone()
            .ok_or_else(|| Error::Incompatible("no typed tables are installed".into()))?;
        let labels: Option<Vec<(String, String)>> = tables.map(|tables| {
            tables
                .iter()
                .map(|table| (table.to_string(), table.to_string()))
                .collect()
        });
        let mut observer = TableObserver::new();
        events.register(&observer, labels.as_deref())?;
        observer.registered_at(events.scope(), *self.revisions.borrow());
        Ok(observer)
    }
}

const READ_ATTEMPTS: usize = 16;

impl<A: RowApplication> SecureSql<A> {
    #[cfg(test)]
    pub(crate) fn read_epoch(&self) -> Option<u64> {
        let state = self.reads.state.read().ok()?;
        state.as_ref().ok().map(|state| state.epoch)
    }
    pub fn catalog(&self) -> Vec<crate::capture::CatalogTable> {
        self.plan.catalog(
            |table| Some(table.name.to_ascii_lowercase()),
            |index| self.writable.contains(&index),
        )
    }
    pub async fn cursor(
        &self,
        sql: &str,
        params: Vec<SqlValue>,
        limits: CursorLimits,
    ) -> Result<SnapshotCursor, Error> {
        let mut conflicts = 0;
        loop {
            match self.open_statement(sql, &params, limits).await {
                Err(Error::Conflict) if conflicts < READ_ATTEMPTS => {
                    conflicts += 1;
                    self.wait_out_conflict().await;
                }
                result => return result,
            }
        }
    }
    async fn open_statement(
        &self,
        sql: &str,
        params: &[SqlValue],
        limits: CursorLimits,
    ) -> Result<SnapshotCursor, Error> {
        let readiness = self.reads.snapshot()?;
        let checked = readiness.statement(sql, params)?;
        let analyzed = self.read_statement(&checked.sql)?;
        self.open_cursor(
            &readiness,
            analyzed.sql,
            checked.params,
            &analyzed.tables,
            limits,
        )
        .await
    }
    async fn wait_out_conflict(&self) {
        drop(
            self.session
                .replica
                .inner
                .lock(crate::replica::Class::Interactive)
                .await,
        );
    }
    pub async fn snapshot(&self, limits: CursorLimits) -> Result<SnapshotCursor, Error> {
        let mut conflicts = 0;
        loop {
            let readiness = self.reads.snapshot()?;
            match self
                .open_cursor(
                    &readiness,
                    "SELECT 1".into(),
                    Vec::new(),
                    &BTreeSet::new(),
                    limits,
                )
                .await
            {
                Err(Error::Conflict) if conflicts < READ_ATTEMPTS => {
                    conflicts += 1;
                    self.wait_out_conflict().await;
                }
                result => return result,
            }
        }
    }
    pub async fn snapshot_rows(
        &self,
        snapshot: &mut SnapshotCursor,
        sql: &str,
        params: Vec<SqlValue>,
    ) -> Result<SnapshotRows, Error> {
        let readiness = self.reads.snapshot()?;
        let checked = readiness.statement(sql, &params)?;
        let analyzed = self.read_statement(&checked.sql)?;
        readiness.available(&analyzed.tables)?;
        snapshot
            .run(analyzed.sql, checked.params, self.options.result_bytes)
            .await
    }
    fn read_statement(&self, sql: &str) -> Result<crate::statement::Analyzed, Error> {
        let analyzed = crate::statement::analyze(sql, |_| None)
            .map_err(|rejection| Error::Sql(SqlError::engine(&rejection.into())))?;
        if analyzed.kind != crate::statement::Kind::Read {
            return Err(Error::Sql(SqlError::Unsupported(
                "a cursor only reads".into(),
            )));
        }
        Ok(analyzed)
    }
    async fn open_cursor(
        &self,
        readiness: &ReadState,
        sql: String,
        params: Vec<SqlValue>,
        tables: &BTreeSet<String>,
        limits: CursorLimits,
    ) -> Result<SnapshotCursor, Error> {
        readiness.available(tables)?;
        let plan = {
            let authority = self.reads.current.clone();
            let (opened, expires) = (self.session.authority, self.session.status.expires);
            let readable: Vec<String> = self
                .plan
                .tables
                .iter()
                .map(|table| table.physical.clone())
                .collect();
            CursorPlan {
                path: readiness.path.clone(),
                epoch: Some((
                    "SELECT epoch FROM secure_read_epoch WHERE id=1".into(),
                    readiness.epoch,
                )),
                sql,
                params,
                readable,
                revision: Some("SELECT revision FROM secure_metadata WHERE id=1".into()),
                limits,
                guard: Arc::new(move || {
                    let current = authority.load(Ordering::SeqCst) == opened;
                    if current && now().is_ok_and(|time| time < expires) {
                        Ok(())
                    } else {
                        Err(Error::Sql(SqlError::AuthorityChanged))
                    }
                }),
            }
        };
        SnapshotCursor::open(&self.reads.host, self.cursors.clone(), plan).await
    }
}
