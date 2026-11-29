use crate::{
    Context, Failure,
    local::{READ_INTERVAL, ReadKind, paced_reads},
    measure::{Pacer, Samples},
    workload::{self, SplitMix},
};
use rocky_sdk::{Database, SyncMode};
use serde_json::json;
use std::{
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

const ARRIVAL_TIMEOUT: Duration = Duration::from_secs(120);
const RECHECK: Duration = Duration::from_millis(20);
const NOTIFY_GRACE: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const CONVERGE_CHANGES: u64 = 1000;
const LATENCY_INTERVAL: Duration = Duration::from_millis(50);
const IMPORT_ROWS: u64 = 10_000;

struct Pair {
    issuer: Database,
    joiner: Database,
}

impl Pair {
    fn open(context: &Context, mode: SyncMode) -> Result<Self, Failure> {
        let issuer = context.block_on(context.fixture.open_copy(
            &context.directory("issuer"),
            Some(workload::loopback()),
            mode,
        ))?;
        let joiner =
            context.block_on(workload::join(&issuer, &context.directory("joiner"), mode))?;
        let rows = context.fixture.rows;
        context.block_on(wait_for_count(&joiner, rows))?;
        Ok(Self { issuer, joiner })
    }
    fn close(self, context: &Context) -> Result<(), Failure> {
        context.block_on(self.joiner.close())?;
        context.block_on(self.issuer.close())?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Arrival {
    Count(u64),
    Row(u64),
}

impl Arrival {
    async fn reached(self, database: &Database) -> Result<bool, Failure> {
        match self {
            Self::Count(rows) => Ok(workload::count(database).await? >= rows),
            Self::Row(n) => workload::has_row(database, n).await,
        }
    }
}

async fn wait_for_count(database: &Database, rows: u64) -> Result<(), Failure> {
    wait_until(database, Arrival::Count(rows)).await
}

async fn wait_until(database: &Database, arrival: Arrival) -> Result<(), Failure> {
    let mut events = database.observe(&["entries"]).await?;
    let deadline = Instant::now() + ARRIVAL_TIMEOUT;
    loop {
        match arrival.reached(database).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) if is_retryable(&error) => {}
            Err(error) => return Err(error),
        }
        if Instant::now() > deadline {
            return Err(format!("rows did not arrive in {ARRIVAL_TIMEOUT:?}").into());
        }
        if let Ok(Err(error)) = tokio::time::timeout(RECHECK, events.next()).await {
            return Err(error.into());
        }
    }
}

fn is_retryable(error: &Failure) -> bool {
    error
        .downcast_ref::<rocky_sdk::Error>()
        .is_some_and(|error| {
            matches!(
                error.kind(),
                rocky_sdk::ErrorKind::Blocked { .. } | rocky_sdk::ErrorKind::Busy
            )
        })
}

async fn present(database: &Database, low: u64, high: u64) -> Result<Vec<u64>, Failure> {
    database
        .query(
            "SELECT n FROM entries WHERE n >= ? AND n < ? ORDER BY n",
            vec![workload::integer(low), workload::integer(high)],
        )
        .await?
        .collect()
        .await?
        .iter()
        .map(|row| Ok(u64::try_from(row.get::<i64>("n")?)?))
        .collect()
}

#[derive(Clone, Copy)]
struct Seen {
    queried: Instant,
    at: Instant,
    by_timeout: bool,
}

struct Round {
    low: u64,
    seen: Vec<Option<Seen>>,
    missing: usize,
    events: Vec<Instant>,
    complete: Option<tokio::sync::oneshot::Sender<()>>,
    settled: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Round {
    fn first_event(&self, from: Instant) -> Option<Instant> {
        let first = self.events.partition_point(|event| *event < from);
        self.events.get(first).copied()
    }
    fn notice(&self, seen: &Seen) -> Notice {
        let deadline = seen.at + NOTIFY_GRACE;
        let after = self.first_event(seen.at).filter(|event| *event <= deadline);
        let during = self
            .first_event(seen.queried)
            .is_some_and(|event| event < seen.at);
        match (after, during) {
            (_, true) => Notice::DuringQuery {
                confirmed: after.is_some(),
            },
            (Some(event), false) => Notice::After(event - seen.at),
            (None, false) => Notice::Never,
        }
    }
    fn settle(&mut self) {
        if self.missing > 0 {
            return;
        }
        if let Some(complete) = self.complete.take() {
            let _ = complete.send(());
        }
        let unnotified = self
            .seen
            .iter()
            .flatten()
            .any(|seen| seen.by_timeout && self.first_event(seen.at).is_none());
        if !unnotified && let Some(settled) = self.settled.take() {
            let _ = settled.send(());
        }
    }
}

#[derive(Clone, Copy)]
enum Notice {
    After(Duration),
    DuringQuery { confirmed: bool },
    Never,
}

struct Arrived {
    seen: Vec<Seen>,
    notices: Vec<Notice>,
}

struct Waiting {
    complete: tokio::sync::oneshot::Receiver<()>,
    settled: tokio::sync::oneshot::Receiver<()>,
}

#[derive(Default)]
struct Retries {
    count: u64,
    last: String,
}

#[derive(Default)]
struct Signals {
    pending: Option<Instant>,
    last: Option<Instant>,
}

#[derive(Clone, Default)]
struct Arrivals {
    round: Arc<Mutex<Option<Round>>>,
    retries: Arc<Mutex<Retries>>,
    signals: Arc<Mutex<Signals>>,
}

impl Arrivals {
    fn signalled(&self) {
        if let Ok(mut signals) = self.signals.lock() {
            signals.pending.get_or_insert_with(Instant::now);
        }
    }
    fn unsignalled(&self, polled: Instant) {
        if let Ok(mut signals) = self.signals.lock()
            && signals.pending.is_some_and(|at| at < polled)
        {
            signals.pending = None;
        }
    }
    fn delivered(&self) -> Result<Instant, Failure> {
        let mut signals = self.signals.lock().map_err(|_| "signals poisoned")?;
        let at = signals.pending.take().unwrap_or_else(Instant::now);
        signals.last = Some(at);
        Ok(at)
    }
    fn signalled_since(&self, from: Instant) -> Result<bool, Failure> {
        let signals = self.signals.lock().map_err(|_| "signals poisoned")?;
        Ok(signals.pending.is_some() || signals.last.is_some_and(|at| at >= from))
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Option<Round>>, Failure> {
        self.round.lock().map_err(|_| "arrivals poisoned".into())
    }
    fn expect(&self, low: u64, count: u64) -> Result<Waiting, Failure> {
        let (complete, completed) = tokio::sync::oneshot::channel();
        let (settle, settled) = tokio::sync::oneshot::channel();
        let count = usize::try_from(count)?;
        *self.lock()? = Some(Round {
            low,
            seen: vec![None; count],
            missing: count,
            events: Vec::new(),
            complete: Some(complete),
            settled: Some(settle),
        });
        Ok(Waiting {
            complete: completed,
            settled,
        })
    }
    fn take(&self) -> Result<Arrived, Failure> {
        let round = self.lock()?.take().ok_or("no round")?;
        let seen: Vec<Seen> = round
            .seen
            .iter()
            .map(|seen| seen.ok_or_else(|| Failure::from("a change never arrived")))
            .collect::<Result<_, _>>()?;
        let notices = seen.iter().map(|seen| round.notice(seen)).collect();
        Ok(Arrived { seen, notices })
    }
    fn missing(&self) -> Result<Vec<u64>, Failure> {
        Ok(self.lock()?.as_ref().map_or_else(Vec::new, |round| {
            (round.low..)
                .zip(&round.seen)
                .filter(|(_, seen)| seen.is_none())
                .map(|(n, _)| n)
                .collect()
        }))
    }
    fn unresolved(&self) -> Result<Option<(u64, u64)>, Failure> {
        Ok(self.lock()?.as_ref().and_then(|round| {
            let first = round.seen.iter().position(Option::is_none)?;
            let last = round.seen.iter().rposition(Option::is_none)?;
            Some((round.low + first as u64, round.low + last as u64 + 1))
        }))
    }
    fn event(&self, at: Instant) -> Result<(), Failure> {
        if let Some(round) = self.lock()?.as_mut() {
            round.events.push(at);
            round.settle();
        }
        Ok(())
    }
    fn retried(&self, error: &Failure) -> Result<(), Failure> {
        let mut retries = self.retries.lock().map_err(|_| "retries poisoned")?;
        retries.count += 1;
        retries.last = error.to_string();
        Ok(())
    }
    fn retried_queries(&self) -> Result<u64, Failure> {
        Ok(self.retries.lock().map_err(|_| "retries poisoned")?.count)
    }
    fn retries(&self) -> Result<String, Failure> {
        let retries = self.retries.lock().map_err(|_| "retries poisoned")?;
        Ok(match retries.count {
            0 => "no query was retried".into(),
            count => format!(
                "{count} queries were retried, the last after: {}",
                retries.last
            ),
        })
    }
    fn mark(&self, numbers: &[u64], seen: Seen) -> Result<(), Failure> {
        let mut guard = self.lock()?;
        let Some(round) = guard.as_mut() else {
            return Ok(());
        };
        for number in numbers {
            let Some(offset) = number.checked_sub(round.low) else {
                continue;
            };
            if let Some(slot) = round.seen.get_mut(usize::try_from(offset)?)
                && slot.is_none()
            {
                *slot = Some(seen);
                round.missing -= 1;
            }
        }
        round.settle();
        Ok(())
    }
}

#[derive(Default)]
struct Recheck {
    found: usize,
    during_query: usize,
    unconfirmed: usize,
    never: usize,
    delay: Samples,
}

impl Recheck {
    fn add(&mut self, seen: &[Seen], notices: &[Notice]) {
        for (seen, notice) in seen.iter().zip(notices) {
            if !seen.by_timeout {
                continue;
            }
            self.found += 1;
            match *notice {
                Notice::After(delay) => self.delay.push(delay),
                Notice::DuringQuery { confirmed } => {
                    self.during_query += 1;
                    self.unconfirmed += usize::from(!confirmed);
                }
                Notice::Never => self.never += 1,
            }
        }
    }
    fn annotate(&self, mut extra: serde_json::Value) -> serde_json::Value {
        extra["found_by_timeout"] = json!(self.found);
        extra["event_during_query"] = json!(self.during_query);
        extra["unconfirmed"] = json!(self.unconfirmed);
        extra["never_notified"] = json!(self.never);
        extra
    }
}

fn bounded<F: Future>(
    context: &Context,
    limit: Duration,
    future: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    context.block_on(async { tokio::time::timeout(limit, future).await })
}

type Watcher = tokio::task::JoinHandle<Result<(), Failure>>;

async fn drain(
    mut events: rocky_sdk::TableEvents,
    arrivals: Arrivals,
    woken: Arc<tokio::sync::Notify>,
) -> Result<(), Failure> {
    loop {
        let mut next = std::pin::pin!(events.next());
        std::future::poll_fn(|cx| {
            let polled = Instant::now();
            let waker = std::task::Waker::from(Arc::new(Stamp {
                inner: cx.waker().clone(),
                arrivals: arrivals.clone(),
            }));
            let poll = next
                .as_mut()
                .poll(&mut std::task::Context::from_waker(&waker));
            if poll.is_pending() {
                arrivals.unsignalled(polled);
            }
            poll
        })
        .await?;
        arrivals.event(arrivals.delivered()?)?;
        woken.notify_one();
    }
}

struct Stamp {
    inner: std::task::Waker,
    arrivals: Arrivals,
}

impl std::task::Wake for Stamp {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.arrivals.signalled();
        self.inner.wake_by_ref();
    }
}

async fn recheck(
    database: Database,
    arrivals: Arrivals,
    woken: Arc<tokio::sync::Notify>,
) -> Result<(), Failure> {
    loop {
        let waited = Instant::now();
        let timed_out = tokio::time::timeout(RECHECK, woken.notified())
            .await
            .is_err();
        let by_timeout = timed_out && !arrivals.signalled_since(waited)?;
        let Some((low, high)) = arrivals.unresolved()? else {
            continue;
        };
        let queried = Instant::now();
        match present(&database, low, high).await {
            Ok(numbers) => arrivals.mark(
                &numbers,
                Seen {
                    queried,
                    at: Instant::now(),
                    by_timeout,
                },
            )?,
            Err(error) if is_retryable(&error) => arrivals.retried(&error)?,
            Err(error) => return Err(error),
        }
    }
}

fn watch(context: &Context, database: &Database, arrivals: Arrivals) -> Result<Watcher, Failure> {
    let events = context.block_on(database.observe(&["entries"]))?;
    let woken = Arc::new(tokio::sync::Notify::new());
    let draining = drain(events, arrivals.clone(), woken.clone());
    let rechecking = recheck(database.clone(), arrivals, woken);
    Ok(context.runtime.spawn(async move {
        tokio::try_join!(draining, rechecking)?;
        Ok(())
    }))
}

struct Watched<'a> {
    context: &'a Context,
    pair: &'a Pair,
    arrivals: Arrivals,
    watcher: Watcher,
}

impl Watched<'_> {
    fn await_round(&mut self, waiting: Waiting) -> Result<Arrived, Failure> {
        let context = self.context;
        match bounded(context, ARRIVAL_TIMEOUT, waiting.complete) {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err("the round was replaced".into()),
            Err(_) => return Err(self.stalled()),
        }
        let _ = bounded(context, NOTIFY_GRACE, waiting.settled);
        self.arrivals.take()
    }
    fn stalled(&mut self) -> Failure {
        let context = self.context;
        let missing = self.arrivals.missing().unwrap_or_default();
        let (low, high) = (
            missing.first().copied().unwrap_or_default(),
            missing.last().copied().unwrap_or_default(),
        );
        let watcher = if self.watcher.is_finished() {
            match context.block_on(&mut self.watcher) {
                Ok(Ok(())) => "the watcher returned".into(),
                Ok(Err(error)) => format!("the watcher failed: {error}"),
                Err(error) => format!("the watcher panicked: {error}"),
            }
        } else {
            format!(
                "the watcher still runs and {}",
                self.arrivals.retries().unwrap_or_default()
            )
        };
        let joiner = &self.pair.joiner;
        let count = |database: &Database| match bounded(
            context,
            PROBE_TIMEOUT,
            present(database, low, high + 1),
        ) {
            Ok(Ok(numbers)) => format!(
                "holds {} of them",
                missing
                    .iter()
                    .filter(|n| numbers.binary_search(n).is_ok())
                    .count()
            ),
            Ok(Err(error)) => format!("could not count them: {error}"),
            Err(_) => format!("did not answer a count in {PROBE_TIMEOUT:?}"),
        };
        let before = count(joiner);
        for (name, database) in [("A", &self.pair.issuer), ("B", joiner)] {
            match bounded(context, PROBE_TIMEOUT, database.status()) {
                Ok(Ok(status)) => eprintln!(
                    "stalled status of {name}: {}",
                    serde_json::to_string(&status).unwrap_or_default()
                ),
                Ok(Err(error)) => eprintln!("stalled status of {name} failed: {error}"),
                Err(_) => eprintln!("stalled status of {name} did not answer"),
            }
        }
        let sync = match bounded(context, PROBE_TIMEOUT, joiner.sync_now()) {
            Ok(Ok(report)) => format!("sync_now on B reported {report}"),
            Ok(Err(error)) => format!("sync_now on B failed: {error}"),
            Err(_) => format!("sync_now on B did not return in {PROBE_TIMEOUT:?}"),
        };
        let after = count(joiner);
        format!(
            "the watcher had not seen {} changes in {low}..={high} after {ARRIVAL_TIMEOUT:?}; \
             {watcher}; a direct query on B {before}; {sync}; afterwards B {after}",
            missing.len()
        )
        .into()
    }
    fn finish(self) {
        self.watcher.abort();
    }
}

pub fn sync(context: &Context) -> Result<(), Failure> {
    let pair = Pair::open(context, SyncMode::Live)?;
    let arrivals = Arrivals::default();
    let watcher = watch(context, &pair.joiner, arrivals.clone())?;
    let mut watched = Watched {
        context,
        pair: &pair,
        arrivals: arrivals.clone(),
        watcher,
    };
    let seed = context.seed;
    let mut next = context.fixture.rows + 1_000_000;
    let changes = if context.quick { 100 } else { CONVERGE_CHANGES };
    let rounds = context.scaled(4).max(2);
    let mut total = Samples::default();
    let mut per_change = Samples::default();
    let mut commits = Samples::default();
    let mut recheck = Recheck::default();
    for round in 0..rounds {
        let waiting = arrivals.expect(next, changes)?;
        let mut started = Vec::new();
        for number in next..next + changes {
            started.push(Instant::now());
            context.block_on(workload::insert_one(&pair.issuer, seed, number))?;
        }
        let committed = started[0].elapsed();
        let arrived = watched.await_round(waiting)?;
        next += changes;
        if round == 0 {
            continue;
        }
        recheck.add(&arrived.seen, &arrived.notices);
        let last = arrived
            .seen
            .iter()
            .map(|seen| seen.at)
            .max()
            .ok_or("no arrivals")?;
        total.push(last - started[0]);
        commits.push(committed);
        for (start, seen) in started.iter().zip(&arrived.seen) {
            per_change.push(seen.at.saturating_duration_since(*start));
        }
    }
    let converge_seconds = total.summary()["p50"].as_f64().unwrap_or(0.0) / 1e6;
    let extra = recheck.annotate(json!({
        "rows": context.fixture.rows,
        "changes": changes,
        "measured_changes": per_change.len(),
        "retried_queries": arrivals.retried_queries()?,
    }));
    let mut total_extra = extra.clone();
    total_extra["ops_per_s"] = json!(if converge_seconds > 0.0 {
        (changes as f64 / converge_seconds).round()
    } else {
        0.0
    });
    let report = &context.report;
    let variant = format!("changes_{changes}");
    report.emit("sync_converge", &variant, "total", &total, total_extra);
    report.emit(
        "sync_converge",
        &variant,
        "per_change",
        &per_change,
        extra.clone(),
    );
    report.emit(
        "sync_converge",
        &variant,
        "issuer_commits",
        &commits,
        extra.clone(),
    );
    report.emit(
        "sync_converge",
        &variant,
        "recheck_to_event",
        &recheck.delay,
        extra,
    );

    let warmup = context.scaled(20) as u64;
    let samples = context.scaled(200) as u64;
    let waiting = arrivals.expect(next, warmup + samples)?;
    let mut pacer = Pacer::new(LATENCY_INTERVAL);
    let mut scheduled = Vec::new();
    for number in next..next + warmup + samples {
        scheduled.push(pacer.wait());
        context.block_on(workload::insert_one(&pair.issuer, seed, number))?;
    }
    let arrived = watched.await_round(waiting)?;
    let skip = usize::try_from(warmup)?;
    let mut latency = Samples::default();
    for (start, seen) in scheduled.iter().zip(&arrived.seen).skip(skip) {
        latency.push(seen.at.saturating_duration_since(*start));
    }
    let mut recheck = Recheck::default();
    recheck.add(&arrived.seen[skip..], &arrived.notices[skip..]);
    let extra = recheck.annotate(
        json!({ "rows": context.fixture.rows, "interval_us": LATENCY_INTERVAL.as_micros(), "retried_queries": arrivals.retried_queries()? }),
    );
    report.emit(
        "sync_latency",
        "paced_20_per_s",
        "latency",
        &latency,
        extra.clone(),
    );
    report.emit(
        "sync_latency",
        "paced_20_per_s",
        "recheck_to_event",
        &recheck.delay,
        extra,
    );
    watched.finish();
    pair.close(context)
}

pub fn bootstrap(context: &Context) -> Result<(), Failure> {
    let issuer = context.block_on(context.fixture.open_copy(
        &context.directory("issuer"),
        Some(workload::loopback()),
        SyncMode::Live,
    ))?;
    let rows = context.fixture.rows;
    let mut join = Samples::default();
    let mut readable = Samples::default();
    let mut close = Samples::default();
    for sample in 0..context.scaled(3).max(1) {
        let directory = context.directory(&format!("joiner-{sample}"));
        let joining = context.block_on(workload::Joining::prepare(
            &issuer,
            &directory,
            SyncMode::Live,
        ))?;
        let started = Instant::now();
        let joiner = context.block_on(joining.join())?;
        let joined = Instant::now();
        context.block_on(wait_for_count(&joiner, rows))?;
        readable.push(started.elapsed());
        join.push(joined - started);
        let closing = Instant::now();
        context.block_on(joiner.close())?;
        close.push(closing.elapsed());
        std::fs::remove_dir_all(directory)?;
    }
    let extra = json!({ "rows": rows });
    let report = &context.report;
    report.emit("bootstrap", "default", "join", &join, extra.clone());
    report.emit("bootstrap", "default", "readable", &readable, extra.clone());
    report.emit("bootstrap", "default", "close", &close, extra);
    context.block_on(issuer.close())?;
    Ok(())
}

pub fn read_import(context: &Context) -> Result<(), Failure> {
    let pair = Pair::open(context, SyncMode::Manual)?;
    let ids = context.block_on(workload::ids(&pair.joiner))?;
    let mut rng = SplitMix::new(context.seed);
    let rounds = context.scaled(12).max(2);
    let mut next = context.fixture.rows + 1_000_000;
    let mut expected = context.fixture.rows;
    let mut imports = Samples::default();
    let mut latency = [Samples::default(), Samples::default()];
    let mut service = [Samples::default(), Samples::default()];
    let import_rows = if context.quick {
        IMPORT_ROWS / 10
    } else {
        IMPORT_ROWS
    };
    for round in 0..rounds {
        context.block_on(workload::insert_range(
            &pair.issuer,
            context.seed,
            next,
            next + import_rows,
        ))?;
        next += import_rows;
        expected += import_rows;
        let joiner = pair.joiner.clone();
        let last = next - 1;
        let finished = Arc::new(OnceLock::new());
        let (began, beginning) = tokio::sync::oneshot::channel();
        let import = context.runtime.spawn({
            let finished = finished.clone();
            async move {
                let started = Instant::now();
                let _ = began.send(started);
                let outcome = async {
                    joiner.sync_now().await?;
                    wait_until(&joiner, Arrival::Row(last)).await?;
                    Ok::<_, Failure>(Instant::now())
                }
                .await;
                let _ = finished.set(outcome.as_ref().ok().copied());
                outcome.map(|end| end - started)
            }
        });
        let started = context
            .block_on(beginning)
            .map_err(|_| "import ended before it began")?;
        let kind = if round % 2 == 0 {
            ReadKind::Point
        } else {
            ReadKind::List
        };
        let reads = paced_reads(
            context,
            (&pair.joiner, &ids),
            kind,
            &mut rng,
            Pacer::starting(started, READ_INTERVAL),
            0,
            |_, slot| match finished.get() {
                Some(Some(finished)) => slot >= *finished,
                Some(None) => true,
                None => false,
            },
        )?;
        imports.push(context.block_on(import)??);
        let count = context.block_on(workload::count(&pair.joiner))?;
        if count != expected {
            return Err(format!("import left {count} rows, expected {expected}").into());
        }
        let slot = round % 2;
        for value in reads.latency.values() {
            latency[slot].push(*value);
        }
        for value in reads.service.values() {
            service[slot].push(*value);
        }
    }
    let extra = json!({ "rows": context.fixture.rows, "import_rows": import_rows, "interval_us": READ_INTERVAL.as_micros() });
    let report = &context.report;
    for (slot, kind) in [ReadKind::Point, ReadKind::List].into_iter().enumerate() {
        report.emit(
            kind.scenario(),
            "import",
            "latency",
            &latency[slot],
            extra.clone(),
        );
        report.emit(
            kind.scenario(),
            "import",
            "service",
            &service[slot],
            extra.clone(),
        );
    }
    let seconds = imports.summary()["p50"].as_f64().unwrap_or(0.0) / 1e6;
    let mut import_extra = extra;
    import_extra["ops_per_s"] = json!(if seconds > 0.0 {
        (import_rows as f64 / seconds).round()
    } else {
        0.0
    });
    report.emit(
        "sync_import",
        &format!("rows_{import_rows}"),
        "duration",
        &imports,
        import_extra,
    );
    pair.close(context)
}
