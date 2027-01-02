use super::*;
use rocky_core::Scope;
use rocky_credentials::SignedSeal;

pub(super) const SCHEMA: &[&str] = &[
    "CREATE TABLE secure_position_sources(hash BLOB NOT NULL,kind INTEGER NOT NULL,scope BLOB NOT NULL,author BLOB NOT NULL,sequence INTEGER NOT NULL,signer BLOB NOT NULL,tip BLOB NOT NULL,log_sequence INTEGER NOT NULL,pending INTEGER NOT NULL,applied INTEGER NOT NULL,PRIMARY KEY(hash,kind)) WITHOUT ROWID",
    "CREATE INDEX secure_position_sources_seal ON secure_position_sources(scope,tip,author,sequence,kind,hash)",
    "CREATE INDEX secure_position_sources_domain ON secure_position_sources(scope,author,sequence,kind,pending)",
    "CREATE INDEX secure_position_sources_endpoint ON secure_position_sources(scope,author,signer,log_sequence) WHERE kind<>2",
    "CREATE INDEX secure_position_sources_log ON secure_position_sources(scope,signer,tip,author,applied,log_sequence)",
    "CREATE TABLE secure_position_ranges(scope BLOB NOT NULL,author BLOB NOT NULL,kind INTEGER NOT NULL,pending INTEGER NOT NULL,start INTEGER NOT NULL,end INTEGER NOT NULL,CHECK(start<=end),PRIMARY KEY(scope,author,kind,pending,start)) WITHOUT ROWID",
    "CREATE TABLE secure_log_ranges(scope BLOB NOT NULL,author BLOB NOT NULL,tip BLOB NOT NULL,applied INTEGER NOT NULL,domain_author BLOB NOT NULL,delta INTEGER NOT NULL,start INTEGER NOT NULL,end INTEGER NOT NULL,CHECK(start<=end),PRIMARY KEY(scope,author,tip,applied,domain_author,delta,start)) WITHOUT ROWID",
];

pub(super) fn triggers() -> Vec<String> {
    let mut statements = Vec::new();
    for event in ["INSERT", "DELETE", "UPDATE"] {
        for log in [false, true] {
            let mut body = String::new();
            if event != "INSERT" {
                body.push_str(&range_write(log, true));
            }
            if event != "DELETE" {
                body.push_str(&range_write(log, false));
            }
            let prefix = if log {
                "secure_position_logs"
            } else {
                "secure_positions"
            };
            let guard = if log {
                format!(
                    "WHEN {}.kind<>2",
                    if event == "DELETE" { "OLD" } else { "NEW" }
                )
            } else {
                String::new()
            };
            statements.push(format!("CREATE TRIGGER {prefix}_{} AFTER {event} ON secure_position_sources {guard} BEGIN {body} END",event.to_ascii_lowercase()));
        }
    }
    for (kind, table) in [
        (0, "secure_operations"),
        (1, "secure_voids"),
        (2, "secure_placements"),
    ] {
        statements.push(format!("CREATE TRIGGER secure_positions_delete_{kind} AFTER DELETE ON {table} BEGIN DELETE FROM secure_position_sources WHERE hash=OLD.hash AND kind={kind}; END"));
    }
    statements.push("CREATE TRIGGER secure_positions_status AFTER UPDATE OF status ON secure_operations WHEN OLD.status<>NEW.status BEGIN UPDATE secure_position_sources SET pending=(NEW.status='pending'),applied=(NEW.status IN ('applied','abandoned','held')) WHERE hash=NEW.hash AND kind=0; END".into());
    statements
}

pub(super) async fn check_schema(conn: &ScopedConnection) -> Result<(), Error> {
    let mut actual = BTreeMap::new();
    for row in rows(
        conn,
        "SELECT name,sql FROM sqlite_schema WHERE name GLOB 'secure_position*' OR name='secure_log_ranges'",
    )
    .await?
    {
        let [SqlValue::Text(name), SqlValue::Text(sql)] = row.as_slice() else {
            return Err(Error::Corrupt("position schema object".into()));
        };
        actual.insert(name.clone(), sql.clone());
    }
    let expected: BTreeMap<_, _> = SCHEMA
        .iter()
        .map(|sql| (*sql).to_owned())
        .chain(triggers())
        .map(|sql| {
            (
                sql.split_whitespace()
                    .nth(2)
                    .unwrap_or_default()
                    .split('(')
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
                sql,
            )
        })
        .collect();
    if actual != expected {
        return Err(Error::Corrupt(
            "position schema differs from current format".into(),
        ));
    }
    Ok(())
}

fn range_write(log: bool, remove: bool) -> String {
    let r = if remove { "OLD" } else { "NEW" };
    let (table, coordinates, x) = if log {
        (
            "secure_log_ranges",
            vec![
                ("scope", "scope"),
                ("author", "signer"),
                ("tip", "tip"),
                ("applied", "applied"),
                ("domain_author", "author"),
                ("delta", "sequence-{r}.log_sequence"),
            ],
            "log_sequence",
        )
    } else {
        (
            "secure_position_ranges",
            vec![
                ("scope", "scope"),
                ("author", "author"),
                ("kind", "kind"),
                ("pending", "pending"),
            ],
            "sequence",
        )
    };
    let coordinates: Vec<_> = coordinates
        .into_iter()
        .map(|(column, field)| (column, format!("{r}.{}", field.replace("{r}", r))))
        .collect();
    let columns = coordinates
        .iter()
        .map(|(column, _)| *column)
        .collect::<Vec<_>>()
        .join(",");
    let values = coordinates
        .iter()
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let bucket = coordinates
        .iter()
        .map(|(column, value)| format!("{column}=({value})"))
        .collect::<Vec<_>>()
        .join(" AND ");
    let x = format!("{r}.{x}");
    let seek_from_last_range_at_or_before_x = format!(
        "start>=coalesce((SELECT max(start) FROM {table} WHERE {bucket} AND start<=({x})),({x}))"
    );
    if !remove {
        return format!(
            "INSERT OR REPLACE INTO {table}({columns},start,end) SELECT {values},min(coalesce(min(start),{x}),{x}),max(coalesce(max(end),{x}),{x}) FROM {table} WHERE {bucket} AND {seek_from_last_range_at_or_before_x} AND end>=({x})-1 AND start<=({x})+1; DELETE FROM {table} WHERE {bucket} AND start>({x}) AND start<=({x})+1;"
        );
    }
    let duplicate = if log {
        "scope=OLD.scope AND signer=OLD.signer AND tip=OLD.tip AND applied=OLD.applied AND author=OLD.author AND sequence-log_sequence=OLD.sequence-OLD.log_sequence AND log_sequence=OLD.log_sequence AND kind<>2"
    } else {
        "scope=OLD.scope AND author=OLD.author AND sequence=OLD.sequence AND kind=OLD.kind AND pending=OLD.pending"
    };
    let guard = format!(
        "NOT EXISTS(SELECT 1 FROM secure_position_sources WHERE {duplicate} AND NOT(hash=OLD.hash AND kind=OLD.kind))"
    );
    format!(
        "INSERT INTO {table}({columns},start,end) SELECT {values},({x})+1,end FROM {table} WHERE {bucket} AND {seek_from_last_range_at_or_before_x} AND start<=({x}) AND end>({x}) AND {guard}; UPDATE {table} SET end=({x})-1 WHERE {bucket} AND {seek_from_last_range_at_or_before_x} AND start<({x}) AND end>=({x}) AND {guard}; DELETE FROM {table} WHERE {bucket} AND start=({x}) AND {guard};"
    )
}

const INSERT_POSITION_SOURCE: &str = "INSERT INTO secure_position_sources VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(hash,kind) DO NOTHING";

pub(crate) async fn insert(
    conn: &ScopedConnection,
    header: &p2panda_core::Header<Extensions>,
    kind: i64,
    pending: bool,
    applied: bool,
) -> Result<(), Error> {
    let e = &header.extensions;
    let author = e
        .author(&header.public_key)
        .ok_or_else(|| denied("node author missing"))?;
    let sequence =
        i64::try_from(e.author_sequence).map_err(|_| denied("author sequence overflow"))?;
    let log_sequence =
        i64::try_from(header.seq_num).map_err(|_| denied("log sequence overflow"))?;
    conn.execute(
        INSERT_POSITION_SOURCE,
        bindings(vec![
            SqlValue::Blob(header.hash().as_bytes().to_vec()),
            SqlValue::Integer(kind),
            SqlValue::Blob(encode(&e.scope)?),
            writer_value(author),
            SqlValue::Integer(sequence),
            SqlValue::Blob(header.public_key.as_bytes().to_vec()),
            SqlValue::Blob(e.tip.0.to_vec()),
            SqlValue::Integer(log_sequence),
            SqlValue::Integer(i64::from(pending)),
            SqlValue::Integer(i64::from(applied)),
        ]),
    )
    .await?;
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Runs(pub(super) BTreeMap<u64, u64>);
impl Runs {
    pub(super) fn insert(&mut self, mut start: u64, mut end: u64) {
        if let Some((&a, &b)) = self.0.range(..=start).next_back()
            && b.saturating_add(1) >= start
        {
            start = a;
            end = end.max(b);
            self.0.remove(&a);
        }
        while let Some((&a, &b)) = self.0.range(start..).next() {
            if a > end.saturating_add(1) {
                break;
            }
            end = end.max(b);
            self.0.remove(&a);
        }
        self.0.insert(start, end);
    }
    fn union(mut intervals: Vec<(u64, u64)>) -> Self {
        intervals.sort_unstable();
        let mut merged = Vec::<(u64, u64)>::with_capacity(intervals.len());
        for (start, end) in intervals {
            match merged.last_mut() {
                Some((_, last)) if last.saturating_add(1) >= start => *last = (*last).max(end),
                _ => merged.push((start, end)),
            }
        }
        Self(merged.into_iter().collect())
    }
    pub(super) fn through(&self, mut next: u64) -> u64 {
        for (&start, &end) in &self.0 {
            if start > next {
                break;
            }
            if end >= next {
                next = end.saturating_add(1);
            }
        }
        next
    }
    pub(super) fn end_of(&self, at: u64) -> Option<u64> {
        self.0
            .range(..=at)
            .next_back()
            .map(|(_, &end)| end)
            .filter(|end| *end >= at)
    }
    #[cfg(test)]
    fn expand(&self) -> BTreeSet<u64> {
        self.0.iter().flat_map(|(a, b)| *a..=*b).collect()
    }
}

#[derive(Default)]
struct LogRuns {
    on_the_path: Runs,
    retained: Runs,
    settled: Runs,
}
impl LogRuns {
    fn insert(&mut self, (start, end): (u64, u64), on_the_path: Option<u64>, applied: bool) {
        self.retained.insert(start, end);
        if let Some(last) = on_the_path {
            self.on_the_path.insert(start, last);
        }
        let first_elsewhere = on_the_path.map_or(start, |last| last + 1);
        if applied {
            self.settled.insert(start, end);
        } else if first_elsewhere <= end {
            self.settled.insert(first_elsewhere, end);
        }
    }
    fn reach(&self, start: u64) -> (u64, u64) {
        let retained = self.retained.through(start);
        let held = self
            .on_the_path
            .0
            .range(..retained)
            .next_back()
            .map_or(start, |(_, last)| start.max(last + 1));
        (held, self.settled.through(start).min(held))
    }
}

#[derive(Clone)]
pub(super) struct PositionRange {
    pub(super) scope: ResourceScope,
    author: WriterId,
    kind: i64,
    pending: bool,
    pub(super) start: u64,
    pub(super) end: u64,
}
impl PositionRange {
    pub(super) fn author(&self) -> WriterId {
        self.author
    }
    pub(super) fn holds_writes(&self) -> bool {
        self.kind != 2
    }
    pub(super) fn sequences(&self) -> std::ops::RangeInclusive<u64> {
        self.start..=self.end
    }
}
type DomainRanges = BTreeMap<Scope, Arc<[PositionRange]>>;
type RangeGroups = BTreeMap<crate::sqlite::BlobKey, Arc<[PositionRange]>>;
const REREAD_GROUPS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct RangeMark {
    writes: u64,
    data_version: i64,
    schema_version: i64,
}
impl RangeMark {
    fn same_database(&self, other: &Self) -> bool {
        self.data_version == other.data_version && self.schema_version == other.schema_version
    }
}

struct RangeSnapshot {
    mark: RangeMark,
    groups: RangeGroups,
    domains: DomainRanges,
}
impl RangeSnapshot {
    fn new(mark: RangeMark, groups: RangeGroups) -> Self {
        let mut domains = BTreeMap::<Scope, Vec<PositionRange>>::new();
        for ranges in groups.values() {
            if let Some(first) = ranges.first() {
                domains
                    .entry(first.scope.domain)
                    .or_default()
                    .extend(ranges.iter().cloned());
            }
        }
        Self {
            mark,
            groups,
            domains: domains
                .into_iter()
                .map(|(domain, ranges)| (domain, ranges.into()))
                .collect(),
        }
    }
    fn of(&self, domain: Scope) -> Arc<[PositionRange]> {
        self.domains
            .get(&domain)
            .cloned()
            .unwrap_or_else(|| Arc::new([]))
    }
}

pub(super) struct PositionRangeCache {
    writes: Arc<crate::sqlite::Writes>,
    changed: Arc<crate::sqlite::ChangedKeys>,
    table: String,
    cached: std::sync::Mutex<Option<RangeSnapshot>>,
    #[cfg(test)]
    pub(super) stats: RangeCacheStats,
    #[cfg(test)]
    reread_pause: std::sync::Mutex<Option<ReadPause>>,
}
#[cfg(test)]
type ReadPause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);
#[cfg(test)]
#[derive(Default)]
pub(super) struct RangeCacheStats {
    pub(super) hits: AtomicU64,
    pub(super) scans: AtomicU64,
    pub(super) kept: AtomicU64,
    pub(super) reread: AtomicU64,
}
impl PositionRangeCache {
    pub(super) fn new(conn: &ScopedConnection) -> Result<Self, Error> {
        let table = conn
            .names()
            .physical("secure_position_ranges")
            .unwrap_or("secure_position_ranges")
            .to_owned();
        Ok(Self {
            writes: conn.connection().watch_writes([(table.clone(), true)])?,
            changed: conn
                .connection()
                .watch_changed_keys(table.clone(), [0, 1], REREAD_GROUPS)?,
            table,
            cached: Default::default(),
            #[cfg(test)]
            stats: Default::default(),
            #[cfg(test)]
            reread_pause: Default::default(),
        })
    }
    fn cached(&self) -> std::sync::MutexGuard<'_, Option<RangeSnapshot>> {
        self.cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    async fn mark(&self, conn: &ScopedConnection) -> Result<RangeMark, Error> {
        let writes = self.writes.table_count(&self.table);
        let row = rows(
            conn,
            "SELECT d.data_version,s.schema_version FROM pragma_data_version d,pragma_schema_version s",
        )
        .await?;
        let [
            SqlValue::Integer(data_version),
            SqlValue::Integer(schema_version),
        ] = row.first().map(Vec::as_slice).unwrap_or_default()
        else {
            return Err(Error::Corrupt("database versions".into()));
        };
        Ok(RangeMark {
            writes,
            data_version: *data_version,
            schema_version: *schema_version,
        })
    }
}

fn position_range(
    scope: ResourceScope,
    author: &[u8],
    kind: i64,
    pending: i64,
    (start, end): (i64, i64),
) -> Result<PositionRange, Error> {
    let (start, end) = interval(start, end)?;
    Ok(PositionRange {
        scope,
        author: stored_writer(author)?,
        kind,
        pending: pending != 0,
        start,
        end,
    })
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn position_ranges(
        &self,
        domain: Scope,
    ) -> Result<Arc<[PositionRange]>, Error> {
        let cache = &self.position_ranges;
        let before = cache.mark(&self.conn).await?;
        let committed = self.conn.is_autocommit()?;
        let cached = cache.cached().take();
        match cached {
            Some(snapshot) if snapshot.mark == before => {
                #[cfg(test)]
                cache.stats.hits.fetch_add(1, Ordering::Relaxed);
                let ranges = snapshot.of(domain);
                *cache.cached() = Some(snapshot);
                return Ok(ranges);
            }
            Some(snapshot) if snapshot.mark.same_database(&before) => {
                let changed = match committed {
                    true => cache.changed.take(),
                    false => cache.changed.peek(),
                };
                if let Some(changed) = changed
                    && let Some(ranges) = self
                        .reread_position_ranges(snapshot, changed, (before, committed), domain)
                        .await?
                {
                    return Ok(ranges);
                }
            }
            _ => {}
        }
        if committed {
            cache.changed.take();
        }
        #[cfg(test)]
        cache.stats.scans.fetch_add(1, Ordering::Relaxed);
        let mut groups = BTreeMap::<crate::sqlite::BlobKey, Vec<PositionRange>>::new();
        let mut decoded = BTreeMap::<Vec<u8>, ResourceScope>::new();
        for row in rows(
            &self.conn,
            "SELECT scope,author,kind,pending,start,end FROM secure_position_ranges",
        )
        .await?
        {
            let [
                SqlValue::Blob(scope),
                SqlValue::Blob(author),
                SqlValue::Integer(kind),
                SqlValue::Integer(pending),
                SqlValue::Integer(start),
                SqlValue::Integer(end),
            ] = row.as_slice()
            else {
                return Err(Error::Corrupt("position range".into()));
            };
            let resource = match decoded.get(scope.as_slice()) {
                Some(resource) => *resource,
                None => {
                    let fresh: ResourceScope = decode(scope)?;
                    decoded.insert(scope.clone(), fresh);
                    fresh
                }
            };
            groups
                .entry((scope.clone(), author.clone()))
                .or_default()
                .push(position_range(
                    resource,
                    author,
                    *kind,
                    *pending,
                    (*start, *end),
                )?);
        }
        let fresh = RangeSnapshot::new(
            before,
            groups
                .into_iter()
                .map(|(key, ranges)| (key, ranges.into()))
                .collect(),
        );
        let ranges = fresh.of(domain);
        if committed && cache.mark(&self.conn).await? == before {
            #[cfg(test)]
            cache.stats.kept.fetch_add(1, Ordering::Relaxed);
            *cache.cached() = Some(fresh);
        }
        Ok(ranges)
    }
    async fn reread_position_ranges(
        &self,
        snapshot: RangeSnapshot,
        changed: std::collections::BTreeSet<crate::sqlite::BlobKey>,
        (before, committed): (RangeMark, bool),
        domain: Scope,
    ) -> Result<Option<Arc<[PositionRange]>>, Error> {
        let cache = &self.position_ranges;
        #[cfg(test)]
        let pause = cache
            .reread_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        #[cfg(test)]
        if let Some((entered, resume)) = pause {
            let _ = entered.send(());
            let _ = resume.await;
        }
        let mut groups = snapshot.groups.clone();
        for key in changed {
            let ranges = self.position_range_group(&key).await?;
            match ranges.is_empty() {
                true => groups.remove(&key),
                false => groups.insert(key, ranges),
            };
            #[cfg(test)]
            cache.stats.reread.fetch_add(1, Ordering::Relaxed);
        }
        let fresh = RangeSnapshot::new(before, groups);
        let ranges = fresh.of(domain);
        match committed {
            true if cache.mark(&self.conn).await? == before => *cache.cached() = Some(fresh),
            true => return Ok(None),
            false => *cache.cached() = Some(snapshot),
        }
        Ok(Some(ranges))
    }
    async fn position_range_group(
        &self,
        (scope, author): &crate::sqlite::BlobKey,
    ) -> Result<Arc<[PositionRange]>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT kind,pending,start,end FROM secure_position_ranges WHERE scope=? AND author=? ORDER BY kind,pending,start",
                    bindings(vec![
                        SqlValue::Blob(scope.clone()),
                        SqlValue::Blob(author.clone()),
                    ]),
                )
                .await?,
        )
        .await?;
        if records.is_empty() {
            return Ok(Arc::new([]));
        }
        let resource: ResourceScope = decode(scope)?;
        records
            .iter()
            .map(|record| match record.as_slice() {
                [
                    SqlValue::Integer(kind),
                    SqlValue::Integer(pending),
                    SqlValue::Integer(start),
                    SqlValue::Integer(end),
                ] => position_range(resource, author, *kind, *pending, (*start, *end)),
                _ => Err(Error::Corrupt("position range".into())),
            })
            .collect()
    }
}

pub(super) struct LogSpan {
    pub(super) signer: PublicKey,
    pub(super) author: WriterId,
    pub(super) first: u64,
    pub(super) last: u64,
    pub(super) position: u64,
}

type Positions = (
    BTreeMap<WriterId, Runs>,
    BTreeMap<(ResourceScope, WriterId), u64>,
);

impl<A: RowApplication> Inner<A> {
    pub(super) async fn accounted_positions(
        &self,
        domain: Scope,
        close: bool,
    ) -> Result<BTreeMap<WriterId, Runs>, Error> {
        let custody = self.custody_scopes(now()?)?;
        let scopes = self.readiness_scopes(domain).await?;
        let ready: BTreeSet<_> = scopes.iter().map(|(scope, _)| *scope).collect();
        let based = self.base_frontiers(domain, &scopes, &custody).await?;
        let mut accounted = BTreeMap::<WriterId, Vec<(u64, u64)>>::new();
        for range in self.position_ranges(domain).await?.iter() {
            let (scope, author, start, mut end) =
                (range.scope, range.author, range.start, range.end);
            if !close && self.awaits_application(range, &ready) {
                let elsewhere = self.pending_elsewhere(range).await?;
                accounted.entry(author).or_default().extend(elsewhere);
                continue;
            }
            if range.kind == 2 && custody.contains(&scope) {
                match based.get(&(scope, author)) {
                    Some(covered) if *covered >= start => end = end.min(*covered),
                    _ => continue,
                }
            }
            accounted.entry(author).or_default().push((start, end));
        }
        Ok(accounted
            .into_iter()
            .map(|(author, intervals)| (author, Runs::union(intervals)))
            .collect())
    }
    fn awaits_application(&self, range: &PositionRange, ready: &BTreeSet<ResourceScope>) -> bool {
        range.pending && ready.contains(&range.scope) && self.has_scope_key(range.scope)
    }
    async fn pending_elsewhere(&self, range: &PositionRange) -> Result<Vec<(u64, u64)>, Error> {
        let corrupt = || Error::Corrupt("pending log range".into());
        let stored = |sequence: u64| i64::try_from(sequence).map_err(|_| corrupt());
        let graph = self.graph_for(range.scope.domain)?;
        let mut elsewhere = Vec::new();
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT tip,start+delta,end+delta FROM secure_log_ranges WHERE scope=? AND domain_author=? AND applied=0 AND start+delta<=? AND end+delta>=?",
                    bindings(vec![
                        SqlValue::Blob(encode(&range.scope)?),
                        writer_value(range.author),
                        SqlValue::Integer(stored(range.end)?),
                        SqlValue::Integer(stored(range.start)?),
                    ]),
                )
                .await?,
        )
        .await?
        {
            let [
                SqlValue::Blob(tip),
                SqlValue::Integer(start),
                SqlValue::Integer(end),
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            let (start, end) = interval(*start, *end)?;
            let (start, end) = (start.max(range.start), end.min(range.end));
            let path = self.path_to(
                graph,
                TipId(checkpoint::row_of(tip)?),
                self.workspace.tip,
            )?;
            match path.admitted_through(range.author, (start, end))? {
                Some(last) if last >= end => {}
                Some(last) => elsewhere.push((last + 1, end)),
                None => elsewhere.push((start, end)),
            }
        }
        Ok(elsewhere)
    }
    pub(super) async fn held_positions(
        &self,
        domain: Scope,
        scopes: &[(ResourceScope, Option<i64>)],
        held_scopes: &BTreeSet<ResourceScope>,
    ) -> Result<Positions, Error> {
        let ready: BTreeSet<_> = scopes.iter().map(|(scope, _)| *scope).collect();
        let based = self.base_frontiers(domain, scopes, held_scopes).await?;
        let mut held = BTreeMap::<WriterId, Vec<(u64, u64)>>::new();
        let mut last = BTreeMap::<(ResourceScope, WriterId), u64>::new();
        for range in self.position_ranges(domain).await?.iter() {
            let (scope, author, start, mut end) =
                (range.scope, range.author, range.start, range.end);
            if self.awaits_application(range, &ready) {
                let elsewhere = self.pending_elsewhere(range).await?;
                if let Some(&(_, end)) = elsewhere.iter().max_by_key(|(_, end)| *end) {
                    last.entry((scope, author))
                        .and_modify(|n| *n = (*n).max(end))
                        .or_insert(end);
                    held.entry(author).or_default().extend(elsewhere);
                }
                continue;
            }
            if range.kind == 2 && held_scopes.contains(&scope) && ready.contains(&scope) {
                match based.get(&(scope, author)) {
                    Some(covered) if *covered >= start => end = end.min(*covered),
                    _ => continue,
                }
            }
            held.entry(author).or_default().push((start, end));
            if range.kind != 2 && ready.contains(&scope) {
                last.entry((scope, author))
                    .and_modify(|n| *n = (*n).max(end))
                    .or_insert(end);
            }
        }
        let held: BTreeMap<WriterId, Runs> = held
            .into_iter()
            .map(|(author, intervals)| (author, Runs::union(intervals)))
            .collect();
        let result = (held, last);
        #[cfg(test)]
        {
            let _oracle = self.position_oracles.start();
            let scan = self
                .scan_held_positions(domain, scopes, held_scopes)
                .await?;
            let expanded = (
                result.0.iter().map(|(a, r)| (*a, r.expand())).collect(),
                result.1.clone(),
            );
            if expanded != scan {
                return Err(Error::Corrupt("position index differs from headers".into()));
            }
        }
        Ok(result)
    }

    pub(super) async fn other_table_positions(
        &self,
        scope: ResourceScope,
    ) -> Result<BTreeMap<WriterId, Runs>, Error> {
        let mut positions = BTreeMap::<WriterId, Vec<(u64, u64)>>::new();
        for range in self
            .position_ranges(scope.domain)
            .await?
            .iter()
            .filter(|range| range.scope != scope)
        {
            positions
                .entry(range.author)
                .or_default()
                .push((range.start, range.end));
        }
        Ok(positions
            .into_iter()
            .map(|(author, ranges)| (author, Runs::union(ranges)))
            .collect())
    }

    pub(super) async fn contiguous_position(
        &self,
        scope: ResourceScope,
        author: WriterId,
    ) -> Result<u64, Error> {
        let keyed = self.has_scope_key(scope);
        let mut last = 0;
        for log in self.frontier(scope).await?.logs {
            let through = if keyed { log.applied } else { log.held };
            if through == 0 {
                continue;
            }
            let mut rows = self.conn.query(
                "SELECT sequence FROM secure_position_sources WHERE scope=? AND author=? AND signer=? AND log_sequence<? AND kind<>2 ORDER BY log_sequence DESC LIMIT 1",
                bindings(vec![SqlValue::Blob(encode(&scope)?), writer_value(author), SqlValue::Blob(log.author.as_bytes().to_vec()), SqlValue::Integer(i64::try_from(through).unwrap_or(i64::MAX))]),
            ).await?;
            if let Some(row) = rows.next().await? {
                let position = u64::try_from(row.get::<i64>(0)?)
                    .map_err(|_| Error::Corrupt("log position".into()))?;
                last = last.max(position);
            }
        }
        Ok(last)
    }

    pub(in crate::replica) async fn log_spans(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<LogSpan>, Error> {
        let spans = collect_rows(self.conn.query(
            "SELECT author,domain_author,start,end,start+delta FROM secure_log_ranges WHERE scope=?",
            [encode(&scope)?],
        ).await?).await?;
        #[cfg(test)]
        self.span_rows
            .fetch_add(spans.len() as u64, Ordering::Relaxed);
        spans
            .into_iter()
            .map(|row| {
                let [
                    SqlValue::Blob(signer),
                    SqlValue::Blob(author),
                    SqlValue::Integer(start),
                    SqlValue::Integer(end),
                    SqlValue::Integer(position),
                ] = row.as_slice()
                else {
                    return Err(Error::Corrupt("log span".into()));
                };
                let (first, last) = interval(*start, *end)?;
                Ok(LogSpan {
                    signer: crate::writer::writer_key(stored_writer(signer)?)?,
                    author: stored_writer(author)?,
                    first,
                    last,
                    position: u64::try_from(*position)
                        .map_err(|_| Error::Corrupt("log position".into()))?,
                })
            })
            .collect()
    }

    pub(super) async fn pending_at(
        &self,
        scope: ResourceScope,
        seal: &SignedSeal,
        frontier: &[rocky_credentials::AuthorMark],
    ) -> Result<bool, Error> {
        let any = self
            .position_ranges(scope.domain)
            .await?
            .iter()
            .any(|range| {
                range.scope == scope
                    && range.kind == 0
                    && range.pending
                    && frontier
                        .iter()
                        .any(|mark| mark.author == range.author && range.start <= mark.sequence)
            });
        if !any {
            return Ok(false);
        }
        let corrupt = || Error::Corrupt("pending log range".into());
        let graph = self.graph_for(scope.domain)?;
        let blob = encode(&scope)?;
        let mut paths = self.sealed_paths(seal)?;
        for row in collect_rows(self.conn.query("SELECT DISTINCT tip,domain_author,start+delta,end+delta FROM secure_log_ranges WHERE scope=? AND applied=0", [blob.clone()]).await?).await? {
            let [SqlValue::Blob(tip), SqlValue::Blob(author), SqlValue::Integer(start), SqlValue::Integer(end)] = row.as_slice() else { return Err(corrupt()) };
            let (first, end) = interval(*start, *end)?;
            let covered = paths
                .path::<A>(graph, TipId(checkpoint::row_of(tip)?))?
                .admitted_through(stored_writer(author)?, (first, end))?;
            if let Some(last) = covered {
                let pending = collect_rows(self.conn.query("SELECT 1 FROM secure_position_sources WHERE scope=? AND tip=? AND author=? AND sequence BETWEEN ? AND ? AND kind=0 AND pending=1 LIMIT 1", bindings(vec![
                    SqlValue::Blob(blob.clone()),
                    SqlValue::Blob(tip.clone()),
                    SqlValue::Blob(author.clone()),
                    SqlValue::Integer(i64::try_from(first).map_err(|_| corrupt())?),
                    SqlValue::Integer(i64::try_from(last).map_err(|_| corrupt())?),
                ])).await?).await?;
                if !pending.is_empty() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    pub(in crate::replica) async fn deferred_at(
        &self,
        scope: ResourceScope,
        seal: &SignedSeal,
    ) -> Result<bool, Error> {
        let mut deferred = false;
        if !self.has_scope_key(scope) {
            for mark in self.resolved_frontier(seal)?.iter() {
                if !collect_rows(self.conn.query("SELECT 1 FROM secure_position_ranges WHERE scope=? AND author=? AND kind=0 AND start<=? LIMIT 1",bindings(vec![SqlValue::Blob(encode(&scope)?),writer_value(mark.author),SqlValue::Integer(i64::try_from(mark.sequence).unwrap_or(i64::MAX))])).await?).await?.is_empty() { deferred=true; break; }
            }
        }
        #[cfg(test)]
        {
            let _oracle = self.position_oracles.start();
            if deferred != self.scan_deferred_at(scope, seal).await? {
                return Err(Error::Corrupt("deferred index differs from headers".into()));
            }
        }
        Ok(deferred)
    }

    pub(crate) async fn compute_tip_frontier(
        &self,
        scope: ResourceScope,
    ) -> Result<ScopeFrontier, Error> {
        #[cfg(test)]
        self.frontier_queries.fetch_add(1, Ordering::Relaxed);
        let mut positions = BTreeMap::<[u8; 32], LogRuns>::new();
        let graph = self.graph_for(scope.domain)?;
        let mut paths =
            tips::SealPaths::followed(self.followed_path(scope.domain)?, self.workspace.tip);
        for row in collect_rows(self.conn.query("SELECT author,tip,applied,domain_author,delta,start,end FROM secure_log_ranges WHERE scope=?", [encode(&scope)?]).await?).await? {
            let [SqlValue::Blob(author),SqlValue::Blob(tip),SqlValue::Integer(applied),SqlValue::Blob(domain_author),SqlValue::Integer(delta),SqlValue::Integer(start),SqlValue::Integer(end)] = row.as_slice() else { return Err(Error::Corrupt("log range".into())); };
            let author: [u8; 32] = author.as_slice().try_into().map_err(|_| Error::Corrupt("log range signer".into()))?;
            let tip = TipId(tip.as_slice().try_into().map_err(|_| Error::Corrupt("log range tip".into()))?);
            let domain_author = stored_writer(domain_author)?;
            let (start, end) = interval(*start,*end)?;
            let shifted = |n: u64, delta: i128| -> Result<u64, Error> { u64::try_from(i128::from(n) + delta).map_err(|_| Error::Corrupt("log range coordinates".into())) };
            let delta = i128::from(*delta);
            let on_the_path = match paths.path::<A>(graph, tip)?.admitted_through(domain_author, (shifted(start, delta)?, shifted(end, delta)?))? {
                Some(last) => Some(shifted(last, -delta)?),
                None => None,
            };
            positions.entry(author).or_default().insert((start, end), on_the_path, *applied != 0);
        }
        let mut starts = BTreeMap::new();
        if let Some(id) = self.find_scope_id(scope).await? {
            for (author, prefix) in self.pruned_logs(id).await? {
                starts.insert(*author.as_bytes(), prefix + 1);
            }
        }
        let mut logs = Vec::new();
        for author in positions
            .keys()
            .chain(starts.keys())
            .copied()
            .collect::<BTreeSet<_>>()
        {
            let start = starts.get(&author).copied().unwrap_or(0);
            let (held, applied) = positions
                .get(&author)
                .map_or((start, start), |runs| runs.reach(start));
            if held > 0 {
                #[cfg(test)]
                self.frontier_author_decodes.fetch_add(1, Ordering::Relaxed);
                let author = PublicKey::from_bytes(&author)
                    .map_err(|_| Error::Corrupt("log range signer".into()))?;
                logs.push(FrontierLog {
                    author,
                    held,
                    applied,
                });
            }
        }
        let frontier = ScopeFrontier { scope, logs };
        frontier.validate()?;
        #[cfg(test)]
        {
            let _oracle = self.position_oracles.start();
            if frontier != self.scan_tip_frontier(scope).await? {
                return Err(Error::Corrupt("frontier index differs from headers".into()));
            }
        }
        Ok(frontier)
    }
}

pub(super) struct AuthorRange {
    pub(super) tip: TipId,
    pub(super) author: WriterId,
    pub(super) sequences: (u64, u64),
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn author_ranges(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<AuthorRange>, Error> {
        collect_rows(
            self.conn
                .query(
                    "SELECT DISTINCT tip,domain_author,start+delta,end+delta FROM secure_log_ranges WHERE scope=?",
                    [encode(&scope)?],
                )
                .await?,
        )
        .await?
        .iter()
        .map(|row| match row.as_slice() {
            [
                SqlValue::Blob(tip),
                SqlValue::Blob(author),
                SqlValue::Integer(start),
                SqlValue::Integer(end),
            ] => Ok(AuthorRange {
                tip: TipId(checkpoint::row_of(tip)?),
                author: stored_writer(author)?,
                sequences: interval(*start, *end)?,
            }),
            _ => Err(Error::Corrupt("log range".into())),
        })
        .collect()
    }
    pub(super) async fn retained_tips(&self, domain: Scope) -> Result<BTreeSet<TipId>, Error> {
        let mut tips = BTreeSet::new();
        for row in collect_rows(
            self.conn
                .query("SELECT DISTINCT scope,tip FROM secure_log_ranges", ())
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(scope), SqlValue::Blob(tip)] = row.as_slice() else {
                return Err(Error::Corrupt("log range".into()));
            };
            if decode::<ResourceScope>(scope)?.domain == domain {
                tips.insert(TipId(checkpoint::row_of(tip)?));
            }
        }
        #[cfg(test)]
        {
            let _oracle = self.position_oracles.start();
            let mut scanned = BTreeSet::new();
            for row in rows(
                &self.conn,
                "SELECT header FROM secure_operations UNION ALL SELECT header FROM secure_voids",
            )
            .await?
            {
                let [SqlValue::Blob(header)] = row.as_slice() else {
                    return Err(Error::Corrupt("retained header".into()));
                };
                let header: p2panda_core::Header<Extensions> = decode(header)?;
                if header.extensions.scope.domain == domain {
                    scanned.insert(header.extensions.tip);
                }
            }
            if tips != scanned {
                return Err(Error::Corrupt("retained tips differ from headers".into()));
            }
        }
        Ok(tips)
    }
}

fn interval(start: i64, end: i64) -> Result<(u64, u64), Error> {
    if start < 0 || end < start {
        return Err(Error::Corrupt("position interval".into()));
    }
    Ok((start as u64, end as u64))
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn audit_positions(&self) -> Result<(), Error> {
        check_schema(&self.conn).await?;
        #[cfg(test)]
        let _oracle = self.position_oracles.start();
        let mut expected = ExpectedRanges::default();
        let (mut retained, mut same) = (0, true);
        let hash = || ("s.hash", "?", vec![SqlValue::Blob(Vec::new())]);
        let place = vec![
            SqlValue::Blob(Vec::new()),
            SqlValue::Blob(Vec::new()),
            SqlValue::Integer(-1),
        ];
        for (kind, table, status, (key, marks, mut after)) in [
            (0, "secure_operations", "s.status", hash()),
            (1, "secure_voids", "'applied'", hash()),
            (
                2,
                "secure_placements",
                "'placement'",
                ("s.domain,s.author,s.sequence", "?,?,?", place),
            ),
        ] {
            let page = format!(
                "SELECT s.hash,s.header,{status},p.*,{key} FROM {table} s LEFT JOIN secure_position_sources p ON p.hash=s.hash AND p.kind={kind} WHERE ({key})>({marks}) ORDER BY {key} LIMIT {AUDITED_POSITIONS}"
            );
            loop {
                let records =
                    collect_rows(self.conn.query(&page, bindings(after.clone())).await?).await?;
                for record in &records {
                    let [
                        SqlValue::Blob(hash),
                        SqlValue::Blob(header),
                        SqlValue::Text(status),
                        rest @ ..,
                    ] = record.as_slice()
                    else {
                        return Err(Error::Corrupt("position source header".into()));
                    };
                    #[cfg(test)]
                    self.position_oracles
                        .decodes
                        .fetch_add(1, Ordering::Relaxed);
                    let source = position_source(hash, header, kind, status)?;
                    expected.insert(&source)?;
                    let (listed, next) = rest
                        .split_at_checked(source.len())
                        .ok_or_else(|| Error::Corrupt("position source columns".into()))?;
                    same &= listed == source.as_slice();
                    after = next.to_vec();
                }
                if kind != 2 {
                    retained += records.len() as i64;
                }
                if records.len() < AUDITED_POSITIONS {
                    break;
                }
            }
        }
        let listed = rows(
            &self.conn,
            "SELECT (SELECT COUNT(*) FROM secure_position_sources)-(SELECT COUNT(DISTINCT hash) FROM secure_placements)",
        )
        .await?;
        if !same || listed != [[SqlValue::Integer(retained)]] {
            return Err(Error::Corrupt(
                "position sources differ from headers".into(),
            ));
        }
        let ExpectedRanges { domain, logs } = expected;
        for (table, width, expected) in [
            ("secure_position_ranges", 4, domain),
            ("secure_log_ranges", 6, logs),
        ] {
            let mut actual = BTreeMap::new();
            for row in rows(&self.conn, &format!("SELECT * FROM {table}")).await? {
                if row.len() != width + 2 {
                    return Err(Error::Corrupt("position range columns".into()));
                }
                let [SqlValue::Integer(start), SqlValue::Integer(end)] = &row[width..] else {
                    return Err(Error::Corrupt("position audit interval".into()));
                };
                let (start, end) = interval(*start, *end)?;
                let runs = actual
                    .entry(index_key(&row[..width])?)
                    .or_insert_with(Runs::default);
                runs.0.insert(start, end);
            }
            if actual != expected {
                return Err(Error::Corrupt(format!("{table} differs from headers")));
            }
        }
        Ok(())
    }
}

const AUDITED_POSITIONS: usize = if cfg!(test) { 3 } else { 256 };

fn position_source(
    hash: &[u8],
    bytes: &[u8],
    kind: i64,
    status: &str,
) -> Result<[SqlValue; 10], Error> {
    let number = |value: u64, what: &str| {
        i64::try_from(value)
            .map(SqlValue::Integer)
            .map_err(|_| Error::Corrupt(format!("position source {what}")))
    };
    let header: p2panda_core::Header<Extensions> = decode(bytes)?;
    if header.hash().as_bytes().as_slice() != hash {
        return Err(Error::Corrupt("position source hash".into()));
    }
    let e = &header.extensions;
    let author = e
        .author(&header.public_key)
        .ok_or_else(|| Error::Corrupt("position source author".into()))?;
    let applied = matches!(status, "applied" | "held" | "abandoned");
    Ok([
        SqlValue::Blob(hash.to_vec()),
        SqlValue::Integer(kind),
        SqlValue::Blob(encode(&e.scope)?),
        writer_value(author),
        number(e.author_sequence, "sequence")?,
        SqlValue::Blob(header.public_key.as_bytes().to_vec()),
        SqlValue::Blob(e.tip.0.to_vec()),
        number(header.seq_num, "log sequence")?,
        SqlValue::Integer(i64::from(status == "pending")),
        SqlValue::Integer(i64::from(applied)),
    ])
}

#[derive(Default)]
struct ExpectedRanges {
    domain: BTreeMap<Vec<IndexValue>, Runs>,
    logs: BTreeMap<Vec<IndexValue>, Runs>,
}
impl ExpectedRanges {
    fn insert(&mut self, source: &[SqlValue; 10]) -> Result<(), Error> {
        let [
            _,
            SqlValue::Integer(kind),
            scope,
            author,
            SqlValue::Integer(sequence),
            signer,
            tip,
            SqlValue::Integer(log_sequence),
            pending,
            applied,
        ] = source
        else {
            return Err(Error::Corrupt("position source".into()));
        };
        self.domain
            .entry(index_key(&[
                scope.clone(),
                author.clone(),
                SqlValue::Integer(*kind),
                pending.clone(),
            ])?)
            .or_default()
            .insert(*sequence as u64, *sequence as u64);
        if *kind != 2 {
            self.logs
                .entry(index_key(&[
                    scope.clone(),
                    signer.clone(),
                    tip.clone(),
                    applied.clone(),
                    author.clone(),
                    SqlValue::Integer(sequence - log_sequence),
                ])?)
                .or_default()
                .insert(*log_sequence as u64, *log_sequence as u64);
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum IndexValue {
    Integer(i64),
    Blob(Vec<u8>),
}
fn index_key(values: &[SqlValue]) -> Result<Vec<IndexValue>, Error> {
    values
        .iter()
        .map(|v| match v {
            SqlValue::Integer(n) => Ok(IndexValue::Integer(*n)),
            SqlValue::Blob(b) => Ok(IndexValue::Blob(b.clone())),
            _ => Err(Error::Corrupt("position index key".into())),
        })
        .collect()
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct OracleStats {
    pub(super) scans: AtomicU64,
    pub(super) decodes: AtomicU64,
    nanos: AtomicU64,
}
#[cfg(test)]
impl OracleStats {
    pub(super) fn start(&self) -> OracleTimer<'_> {
        self.scans.fetch_add(1, Ordering::Relaxed);
        OracleTimer {
            stats: self,
            start: web_time::Instant::now(),
        }
    }
}
#[cfg(test)]
pub(super) struct OracleTimer<'a> {
    stats: &'a OracleStats,
    start: web_time::Instant,
}
#[cfg(test)]
impl Drop for OracleTimer<'_> {
    fn drop(&mut self) {
        self.stats
            .nanos
            .fetch_add(self.start.elapsed().as_nanos() as u64, Ordering::Relaxed);
    }
}

#[cfg(test)]
pub(crate) type RangeRow = (ResourceScope, WriterId, i64, bool, u64, u64);
#[cfg(test)]
impl<A: RowApplication> Inner<A> {
    pub(crate) async fn position_ranges_for_test(
        &self,
        domain: Scope,
    ) -> Result<Vec<RangeRow>, Error> {
        Ok(self
            .position_ranges(domain)
            .await?
            .iter()
            .map(|r| (r.scope, r.author, r.kind, r.pending, r.start, r.end))
            .collect())
    }
    pub(crate) async fn scanned_position_ranges_for_test(
        &self,
        domain: Scope,
    ) -> Result<Vec<RangeRow>, Error> {
        let mut ranges = Vec::new();
        for row in rows(
            &self.conn,
            "SELECT scope,author,kind,pending,start,end FROM secure_position_ranges",
        )
        .await?
        {
            let [
                SqlValue::Blob(scope),
                SqlValue::Blob(author),
                SqlValue::Integer(kind),
                SqlValue::Integer(pending),
                SqlValue::Integer(start),
                SqlValue::Integer(end),
            ] = row.as_slice()
            else {
                return Err(Error::Corrupt("position range".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            if scope.domain == domain {
                let (start, end) = interval(*start, *end)?;
                ranges.push((
                    scope,
                    stored_writer(author)?,
                    *kind,
                    *pending != 0,
                    start,
                    end,
                ));
            }
        }
        Ok(ranges)
    }
    pub(crate) fn pause_position_reread_for_test(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (entered, reached) = tokio::sync::oneshot::channel();
        let (resume, resumed) = tokio::sync::oneshot::channel();
        *self
            .position_ranges
            .reread_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((entered, resumed));
        (reached, resume)
    }
    pub(crate) fn position_range_cache_for_test(&self) -> [u64; 4] {
        let stats = &self.position_ranges.stats;
        [&stats.hits, &stats.scans, &stats.kept, &stats.reread]
            .map(|count| count.load(Ordering::Relaxed))
    }
    pub(crate) async fn audit_positions_for_test(&self) -> Result<(), Error> {
        self.audit_positions().await
    }
    pub(crate) async fn position_scope_id_for_test(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<i64>, Error> {
        self.find_scope_id(scope).await
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod source_scan_tests {
    #[test]
    fn position_tables_have_one_writer_module() {
        fn check(dir: &std::path::Path) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    if path.file_name().unwrap() != "tests" {
                        check(&path);
                    }
                } else if path.extension().is_some_and(|e| e == "rs")
                    && path.file_name().unwrap() != "positions.rs"
                    && path.file_name().unwrap() != "tests.rs"
                {
                    let source = rocky_platform::fs::read_to_string(&path)
                        .unwrap()
                        .to_ascii_uppercase();
                    for literal in source.split('"') {
                        for table in [
                            "SECURE_POSITION_RANGES",
                            "SECURE_EXISTENCE_COUNTS",
                            "SECURE_LOG_RANGES",
                            "SECURE_POSITION_SOURCES",
                        ] {
                            if !literal.contains(table) {
                                continue;
                            }
                            for verb in [
                                "INSERT INTO ",
                                "INSERT OR IGNORE INTO ",
                                "INSERT OR REPLACE INTO ",
                                "UPDATE ",
                                "DELETE FROM ",
                            ] {
                                assert!(
                                    !literal.contains(&format!("{verb}{table}")),
                                    "position write outside positions.rs: {}",
                                    path.display()
                                );
                            }
                        }
                    }
                }
            }
        }
        check(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    }
}

#[cfg(test)]
mod conflict_tests {
    use super::{INSERT_POSITION_SOURCE, SCHEMA, triggers};

    fn ranges_after_two_adjacent_positions(insert: &str) -> Vec<(i64, i64)> {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let source_triggers = triggers()
            .into_iter()
            .filter(|sql| sql.contains(" ON secure_position_sources "));
        for statement in SCHEMA
            .iter()
            .map(|sql| (*sql).to_owned())
            .chain(source_triggers)
        {
            db.execute_batch(&statement).unwrap();
        }
        for sequence in [0i64, 1] {
            db.execute(
                insert,
                rusqlite::params![
                    vec![sequence as u8; 32],
                    0,
                    vec![1u8],
                    vec![2u8; 32],
                    sequence,
                    vec![2u8; 32],
                    vec![3u8; 32],
                    sequence,
                    0,
                    1
                ],
            )
            .unwrap();
        }
        let mut ranges = db
            .prepare("SELECT start,end FROM secure_position_ranges ORDER BY start")
            .unwrap();
        ranges
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn an_upsert_that_does_nothing_on_conflict_still_runs_the_range_merge_trigger() {
        assert_eq!(
            ranges_after_two_adjacent_positions(INSERT_POSITION_SOURCE),
            [(0, 1)]
        );
        let or_ignore = INSERT_POSITION_SOURCE
            .replace("INSERT INTO", "INSERT OR IGNORE INTO")
            .replace(" ON CONFLICT(hash,kind) DO NOTHING", "");
        assert_ne!(
            ranges_after_two_adjacent_positions(&or_ignore),
            [(0, 1)],
            "OR IGNORE overrides the trigger's INSERT OR REPLACE and leaves the ranges unmerged"
        );
    }
}

#[cfg(test)]
mod runs_tests {
    use super::Runs;

    #[test]
    fn a_union_of_intervals_holds_what_inserting_them_one_by_one_holds() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        for round in 0..500 {
            let intervals: Vec<(u64, u64)> = (0..next(40))
                .map(|_| {
                    let start = next(120);
                    (start, start + next(6))
                })
                .chain((round % 3 == 0).then_some((u64::MAX - 1, u64::MAX)))
                .chain((round % 3 == 0).then_some((u64::MAX - 2, u64::MAX - 2)))
                .chain((round % 3 == 0).then_some((u64::MAX, u64::MAX)))
                .collect();
            let mut inserted = Runs::default();
            for (start, end) in &intervals {
                inserted.insert(*start, *end);
            }
            assert_eq!(
                Runs::union(intervals.clone()),
                inserted,
                "round {round}: {intervals:?}"
            );
        }
    }
}
