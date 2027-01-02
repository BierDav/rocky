use super::*;
use rocky_core::Scope;
use rocky_credentials::TipGraph;
use std::collections::VecDeque;

pub(crate) const HEADER_ROWS: usize = if cfg!(test) { 2 } else { 256 };
pub(super) const SCAN_PASSES: usize = 3;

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

#[derive(Default)]
pub(super) struct Settled {
    pub(super) everywhere: BTreeMap<WriterId, u64>,
    pub(super) only_up_to: BTreeMap<ResourceScope, BTreeMap<WriterId, u64>>,
}
impl Settled {
    fn first_open(&self, scope: ResourceScope, author: WriterId) -> u64 {
        let after = |marks: &BTreeMap<WriterId, u64>| {
            marks
                .get(&author)
                .map_or(0, |settled| settled.saturating_add(1))
        };
        let everywhere = after(&self.everywhere);
        self.only_up_to
            .get(&scope)
            .map_or(everywhere, |marks| everywhere.min(after(marks)))
    }
}

pub(super) struct OpenWrites {
    spans: VecDeque<OpenSpan>,
    with_pending: bool,
}
struct OpenSpan {
    scope: ResourceScope,
    author: WriterId,
    after: [SqlValue; 4],
}
impl OpenSpan {
    fn starting_at(scope: ResourceScope, author: WriterId, first: u64) -> Result<Self, Error> {
        let first = i64::try_from(first).map_err(|_| denied("author sequence overflow"))?;
        Ok(Self {
            scope,
            author,
            after: [
                SqlValue::Integer(first),
                SqlValue::Integer(-1),
                SqlValue::Integer(-1),
                SqlValue::Blob(Vec::new()),
            ],
        })
    }
    fn read(&mut self, row: &[SqlValue]) -> Result<ScannedHeader, Error> {
        let [
            SqlValue::Integer(sequence),
            SqlValue::Integer(kind),
            SqlValue::Integer(pending),
            SqlValue::Blob(hash),
            SqlValue::Blob(bytes),
        ] = row
        else {
            return Err(Error::Corrupt("a listed write has no header".into()));
        };
        let header: p2panda_core::Header<Extensions> = decode(bytes)?;
        let same_hash = header.hash().as_bytes().as_slice() == hash;
        let header = ScannedHeader::new(header);
        if !same_hash
            || header.scope != self.scope
            || header.author != Some(self.author)
            || i64::try_from(header.author_sequence) != Ok(*sequence)
        {
            return Err(Error::Corrupt(
                "a listed write differs from its header".into(),
            ));
        }
        self.after = [
            SqlValue::Integer(*sequence),
            SqlValue::Integer(*kind),
            SqlValue::Integer(*pending),
            SqlValue::Blob(hash.clone()),
        ];
        Ok(header)
    }
}

const OPEN_WRITES: &str = "SELECT p.sequence,p.kind,p.pending,p.hash,CASE p.kind WHEN 0 THEN (SELECT o.header FROM secure_operations o WHERE o.hash=p.hash) ELSE (SELECT v.header FROM secure_voids v WHERE v.hash=p.hash) END FROM secure_position_sources p WHERE p.scope=? AND p.author=? AND (p.sequence,p.kind,p.pending,p.hash)>(?,?,?,?) AND p.kind<>2 AND p.pending<=? ORDER BY p.sequence,p.kind,p.pending,p.hash LIMIT ?";

impl<A: RowApplication> Inner<A> {
    pub(super) async fn open_writes(
        &self,
        domain: Scope,
        settled: &Settled,
        with_pending: bool,
    ) -> Result<OpenWrites, Error> {
        let mut open = BTreeMap::new();
        for range in self.position_ranges(domain).await?.iter() {
            let first = settled.first_open(range.scope, range.author());
            if range.holds_writes() && range.end >= first {
                open.insert((range.scope, range.author()), first);
            }
        }
        Ok(OpenWrites {
            spans: open
                .into_iter()
                .map(|((scope, author), first)| OpenSpan::starting_at(scope, author, first))
                .collect::<Result<_, _>>()?,
            with_pending,
        })
    }
    async fn page_of_open_writes(
        &self,
        open: &mut OpenWrites,
    ) -> Result<Vec<ScannedHeader>, Error> {
        let mut headers = Vec::new();
        while headers.len() < HEADER_ROWS
            && let Some(span) = open.spans.front_mut()
        {
            let room = HEADER_ROWS - headers.len();
            let mut values = vec![
                SqlValue::Blob(encode(&span.scope)?),
                crate::writer::writer_value(span.author),
            ];
            values.extend(span.after.iter().cloned());
            values.push(SqlValue::Integer(i64::from(open.with_pending)));
            values.push(SqlValue::Integer(room as i64));
            let records =
                collect_rows(self.conn.query(OPEN_WRITES, bindings(values)).await?).await?;
            for record in &records {
                headers.push(span.read(record)?);
            }
            if records.len() < room {
                open.spans.pop_front();
            }
        }
        Ok(headers)
    }
    async fn page_of_held_frames(
        &self,
        after: &mut Option<Vec<u8>>,
    ) -> Result<Vec<ScannedHeader>, Error> {
        let Some(last) = after.as_ref() else {
            return Ok(Vec::new());
        };
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT hash,frame FROM secure_held_frames WHERE hash>? ORDER BY hash LIMIT ?",
                    bindings(vec![
                        SqlValue::Blob(last.clone()),
                        SqlValue::Integer(HEADER_ROWS as i64),
                    ]),
                )
                .await?,
        )
        .await?;
        let mut headers = Vec::new();
        *after = None;
        for record in &records {
            let [SqlValue::Blob(hash), SqlValue::Blob(bytes)] = record.as_slice() else {
                return Err(Error::Corrupt("domain header".into()));
            };
            let frame = decode::<EncryptedFrame>(bytes)?;
            headers.push(ScannedHeader::new(frame.operation_ref()?.header.clone()));
            if records.len() == HEADER_ROWS {
                *after = Some(hash.clone());
            }
        }
        Ok(headers)
    }
}

pub(super) enum HeaderSource {
    Open(OpenWrites),
    HeldFrames { after: Option<Vec<u8>> },
}
impl HeaderSource {
    pub(super) fn held_frames() -> Self {
        Self::HeldFrames {
            after: Some(Vec::new()),
        }
    }
    fn tables(&self) -> &'static [&'static str] {
        match self {
            Self::Open(_) => &[
                "secure_operations",
                "secure_voids",
                "secure_position_sources",
            ],
            Self::HeldFrames { .. } => &["secure_held_frames"],
        }
    }
}

pub(super) struct HeaderScan {
    domain: Scope,
    source: HeaderSource,
    writes: Arc<crate::sqlite::Writes>,
    tables: Vec<String>,
    versions: Vec<u64>,
    authority: u64,
    tip: TipId,
    graph: Option<Arc<TipGraph>>,
}

impl HeaderScan {
    pub(super) fn start<A: RowApplication>(
        inner: &Inner<A>,
        domain: Scope,
        source: HeaderSource,
    ) -> Result<Self, Error> {
        let tables: Vec<String> = source
            .tables()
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
            source,
            versions: tables
                .iter()
                .map(|table| writes.table_count(table))
                .collect(),
            writes,
            tables,
            authority: inner.authority,
            tip: inner.workspace.tip,
            graph: inner.graphs.get(&domain).cloned(),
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
    ) -> Result<Option<Vec<ScannedHeader>>, Error> {
        self.check(inner)?;
        let mut headers = match &mut self.source {
            HeaderSource::Open(open) => inner.page_of_open_writes(open).await?,
            HeaderSource::HeldFrames { after } => inner.page_of_held_frames(after).await?,
        };
        #[cfg(any(test, feature = "qualification"))]
        inner
            .flusher
            .measurements
            .work(super::lock::WorkUnit::DomainHeader, headers.len() as u64);
        if headers.is_empty() {
            return Ok(None);
        }
        headers.retain(|header| header.scope.domain == self.domain);
        Ok(Some(headers))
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
        begin: impl AsyncFn(&Inner<A>, &TipGraph) -> Result<(S, Settled), Error>,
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
            async |inner| {
                let paths = HeaderPaths::new(inner, domain)?;
                let (state, settled) = begin(inner, &paths.graph).await?;
                let open = inner.open_writes(domain, &settled, true).await?;
                Ok(((state, paths), HeaderSource::Open(open)))
            },
            async |inner, (state, paths), headers| visit(inner, state, paths, headers).await,
            async |inner, (state, paths)| finish(inner, state, paths.graph).await,
        )
        .await
    }
    pub(super) async fn fold_scan<S, T>(
        &self,
        domain: Scope,
        begin: impl AsyncFn(&Inner<A>) -> Result<(S, HeaderSource), Error>,
        mut visit: impl AsyncFnMut(&mut Inner<A>, &mut S, Vec<ScannedHeader>) -> Result<(), Error>,
        finish: impl AsyncFnOnce(&mut Inner<A>, S) -> Result<T, Error>,
    ) -> Result<T, Error> {
        for pass in 0..=SCAN_PASSES {
            match self
                .scan_pass(domain, pass == SCAN_PASSES, &begin, &mut visit)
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
        single: bool,
        begin: &impl AsyncFn(&Inner<A>) -> Result<(S, HeaderSource), Error>,
        visit: &mut impl AsyncFnMut(&mut Inner<A>, &mut S, Vec<ScannedHeader>) -> Result<(), Error>,
    ) -> Result<(lock::Guard<tokio::sync::MutexGuard<'_, Inner<A>>>, S), Error> {
        let mut inner = self.inner.lock(Class::Background).await;
        let (mut state, source) = begin(&inner).await?;
        let mut scan = HeaderScan::start(&inner, domain, source)?;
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
                Some(headers) => visit(&mut inner, &mut state, headers).await?,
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
