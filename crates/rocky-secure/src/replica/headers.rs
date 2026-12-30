use super::*;
use rocky_core::Scope;
use rocky_credentials::TipGraph;

pub(crate) const HEADER_ROWS: usize = if cfg!(test) { 2 } else { 256 };
pub(super) const SCAN_PASSES: usize = 3;
const TABLES: [&str; 3] = ["secure_operations", "secure_voids", "secure_held_frames"];

pub(super) struct ScannedHeader {
    pub(super) author: Option<WriterId>,
    extensions: Extensions,
}
impl ScannedHeader {
    pub(super) fn new(header: p2panda_core::Header<Extensions>) -> Self {
        Self {
            author: header.extensions.author(&header.public_key),
            extensions: header.extensions,
        }
    }
}
impl std::ops::Deref for ScannedHeader {
    type Target = Extensions;
    fn deref(&self) -> &Extensions {
        &self.extensions
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HeaderSource {
    Retained,
    HeldFrame,
}

pub(super) struct HeaderScan {
    domain: Scope,
    writes: Arc<crate::sqlite::Writes>,
    tables: Vec<String>,
    versions: Vec<u64>,
    authority: u64,
    tip: TipId,
    graph: Option<Arc<TipGraph>>,
    table: usize,
    after: Vec<u8>,
}

impl HeaderScan {
    pub(super) fn start<A: RowApplication>(
        inner: &Inner<A>,
        domain: Scope,
        frames: bool,
    ) -> Result<Self, Error> {
        let tables: Vec<String> = TABLES[..if frames { 3 } else { 2 }]
            .iter()
            .map(|table| {
                inner
                    .conn
                    .names()
                    .physical(table)
                    .unwrap_or(table)
                    .to_owned()
            })
            .collect();
        let writes = inner
            .conn
            .connection()
            .watch_writes(tables.iter().map(|table| (table.clone(), true)))?;
        Ok(Self {
            domain,
            versions: tables
                .iter()
                .map(|table| writes.table_count(table))
                .collect(),
            writes,
            tables,
            authority: inner.authority,
            tip: inner.workspace.tip,
            graph: inner.graphs.get(&domain).cloned(),
            table: 0,
            after: Vec::new(),
        })
    }
    pub(super) fn check<A: RowApplication>(&self, inner: &Inner<A>) -> Result<(), Error> {
        let same_graph = match (&self.graph, inner.graphs.get(&self.domain)) {
            (Some(start), Some(current)) => Arc::ptr_eq(start, current),
            (None, None) => true,
            _ => false,
        };
        if self.authority != inner.authority
            || self.tip != inner.workspace.tip
            || !same_graph
            || self
                .tables
                .iter()
                .zip(&self.versions)
                .any(|(table, version)| self.writes.table_count(table) != *version)
        {
            return Err(Error::RetryExhausted);
        }
        Ok(())
    }
    pub(super) async fn page<A: RowApplication>(
        &mut self,
        inner: &Inner<A>,
    ) -> Result<Option<(HeaderSource, Vec<ScannedHeader>)>, Error> {
        self.check(inner)?;
        if self.table == self.tables.len() {
            return Ok(None);
        }
        let (source, column) = match self.table {
            2 => (HeaderSource::HeldFrame, "frame"),
            _ => (HeaderSource::Retained, "header"),
        };
        let table = TABLES[self.table];
        let records = collect_rows(
            inner
                .conn
                .query(
                    &format!(
                        "SELECT hash,{column} FROM {table} WHERE hash>? ORDER BY hash LIMIT ?"
                    ),
                    bindings(vec![
                        SqlValue::Blob(self.after.clone()),
                        SqlValue::Integer(HEADER_ROWS as i64),
                    ]),
                )
                .await?,
        )
        .await?;
        #[cfg(any(test, feature = "qualification"))]
        inner
            .flusher
            .measurements
            .work(super::lock::WorkUnit::DomainHeader, records.len() as u64);
        let short = records.len() < HEADER_ROWS;
        let mut headers = Vec::new();
        for record in records {
            let [SqlValue::Blob(hash), SqlValue::Blob(bytes)] = record.as_slice() else {
                return Err(Error::Corrupt("domain header".into()));
            };
            let header = ScannedHeader::new(match source {
                HeaderSource::Retained => decode::<p2panda_core::Header<Extensions>>(bytes)?,
                HeaderSource::HeldFrame => decode::<EncryptedFrame>(bytes)?
                    .operation_ref()?
                    .header
                    .clone(),
            });
            self.after.clone_from(hash);
            if header.scope.domain == self.domain {
                headers.push(header);
            }
        }
        if short {
            self.table += 1;
            self.after.clear();
        }
        Ok(Some((source, headers)))
    }
}

pub(super) struct HeaderPaths {
    pub(super) graph: Arc<TipGraph>,
    paths: tips::SealPaths,
}

impl HeaderPaths {
    pub(super) fn new<A: RowApplication>(inner: &Inner<A>, scope: Scope) -> Result<Self, Error> {
        Ok(Self {
            graph: inner.scope_graph(scope)?,
            paths: tips::SealPaths::followed(inner.followed_path(scope)?, inner.workspace.tip),
        })
    }

    pub(super) fn visible<A: RowApplication>(
        &mut self,
        header: &ScannedHeader,
        author: WriterId,
    ) -> Result<bool, Error> {
        self.paths
            .admits::<A>(&self.graph, header.tip, author, header.author_sequence)
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub(super) async fn fold_headers<S, T>(
        &self,
        domain: Scope,
        begin: impl Fn(&Inner<A>, &TipGraph) -> Result<S, Error>,
        mut visit: impl AsyncFnMut(
            &mut Inner<A>,
            &mut S,
            &mut HeaderPaths,
            Vec<ScannedHeader>,
        ) -> Result<(), Error>,
        finish: impl AsyncFnOnce(&mut Inner<A>, S, Arc<TipGraph>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.fold_scan(
            domain,
            false,
            |inner| {
                let paths = HeaderPaths::new(inner, domain)?;
                Ok((begin(inner, &paths.graph)?, paths))
            },
            async |inner, (state, paths), _, headers| visit(inner, state, paths, headers).await,
            async |inner, (state, paths)| finish(inner, state, paths.graph).await,
        )
        .await
    }
    pub(super) async fn fold_scan<S, T>(
        &self,
        domain: Scope,
        frames: bool,
        begin: impl Fn(&Inner<A>) -> Result<S, Error>,
        mut visit: impl AsyncFnMut(
            &mut Inner<A>,
            &mut S,
            HeaderSource,
            Vec<ScannedHeader>,
        ) -> Result<(), Error>,
        finish: impl AsyncFnOnce(&mut Inner<A>, S) -> Result<T, Error>,
    ) -> Result<T, Error> {
        for pass in 0..=SCAN_PASSES {
            match self
                .scan_pass(domain, frames, pass == SCAN_PASSES, &begin, &mut visit)
                .await
            {
                Ok((mut inner, state)) => return finish(&mut inner, state).await,
                Err(Error::RetryExhausted) if pass < SCAN_PASSES => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::RetryExhausted)
    }
    async fn scan_pass<S>(
        &self,
        domain: Scope,
        frames: bool,
        single: bool,
        begin: &impl Fn(&Inner<A>) -> Result<S, Error>,
        visit: &mut impl AsyncFnMut(
            &mut Inner<A>,
            &mut S,
            HeaderSource,
            Vec<ScannedHeader>,
        ) -> Result<(), Error>,
    ) -> Result<(lock::Guard<tokio::sync::MutexGuard<'_, Inner<A>>>, S), Error> {
        let mut inner = self.inner.lock(Class::Background).await;
        let mut scan = HeaderScan::start(&inner, domain, frames)?;
        let mut state = begin(&inner)?;
        #[cfg(any(test, feature = "qualification"))]
        if single {
            inner
                .flusher
                .measurements
                .work(lock::WorkUnit::ScanFallback, 1);
        }
        loop {
            if !single {
                drop(inner);
                rocky_platform::task::yield_now().await;
                inner = self.inner.lock(Class::Background).await;
            }
            match scan.page(&inner).await? {
                Some((source, headers)) => visit(&mut inner, &mut state, source, headers).await?,
                None => return Ok((inner, state)),
            }
            #[cfg(test)]
            if !single && let Some((reached, resume)) = inner.header_scan_pause.take() {
                drop(inner);
                let _ = reached.send(());
                let _ = resume.await;
                inner = self.inner.lock(Class::Background).await;
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn pause_header_scan_for_test(
        &self,
        reached: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
    ) {
        self.inner.lock(Class::Background).await.header_scan_pause = Some((reached, resume));
    }
}
