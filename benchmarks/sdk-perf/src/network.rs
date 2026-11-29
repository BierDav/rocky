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
            Err(error) if is_blocked(&error) => {}
            Err(error) => return Err(error),
        }
        if Instant::now() > deadline {
            return Err(format!("rows did not arrive in {ARRIVAL_TIMEOUT:?}").into());
        }
        let _ = tokio::time::timeout(RECHECK, events.next()).await;
    }
}

fn is_blocked(error: &Failure) -> bool {
    error
        .downcast_ref::<rocky_sdk::Error>()
        .is_some_and(|error| matches!(error.kind(), rocky_sdk::ErrorKind::Blocked { .. }))
}

#[derive(Clone, Copy)]
struct Seen {
    at: Instant,
    by_timeout: bool,
}

struct Round {
    low: u64,
    seen: Vec<Option<Seen>>,
    missing: usize,
    complete: Option<tokio::sync::oneshot::Sender<()>>,
}

#[derive(Clone, Default)]
struct Arrivals(Arc<Mutex<Option<Round>>>);

impl Arrivals {
    fn expect(&self, low: u64, count: u64) -> Result<tokio::sync::oneshot::Receiver<()>, Failure> {
        let (complete, completed) = tokio::sync::oneshot::channel();
        let count = usize::try_from(count)?;
        *self.0.lock().map_err(|_| "arrivals poisoned")? = Some(Round {
            low,
            seen: vec![None; count],
            missing: count,
            complete: Some(complete),
        });
        Ok(completed)
    }
    fn take(&self) -> Result<Vec<Seen>, Failure> {
        let round = self
            .0
            .lock()
            .map_err(|_| "arrivals poisoned")?
            .take()
            .ok_or("no round")?;
        round
            .seen
            .into_iter()
            .map(|seen| seen.ok_or_else(|| Failure::from("a change never arrived")))
            .collect()
    }
    fn missing(&self) -> Result<usize, Failure> {
        Ok(self
            .0
            .lock()
            .map_err(|_| "arrivals poisoned")?
            .as_ref()
            .map_or(0, |round| round.missing))
    }
    fn unresolved(&self) -> Result<Option<(u64, u64)>, Failure> {
        Ok(self
            .0
            .lock()
            .map_err(|_| "arrivals poisoned")?
            .as_ref()
            .and_then(|round| {
                let first = round.seen.iter().position(Option::is_none)?;
                let last = round.seen.iter().rposition(Option::is_none)?;
                Some((round.low + first as u64, round.low + last as u64 + 1))
            }))
    }
    fn mark(&self, numbers: &[u64], seen: Seen) -> Result<(), Failure> {
        let mut guard = self.0.lock().map_err(|_| "arrivals poisoned")?;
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
        if round.missing == 0
            && let Some(complete) = round.complete.take()
        {
            let _ = complete.send(());
        }
        Ok(())
    }
}

fn found_by_timeout(seen: &[Seen]) -> usize {
    seen.iter().filter(|seen| seen.by_timeout).count()
}

fn watch(
    context: &Context,
    database: &Database,
    arrivals: Arrivals,
) -> Result<tokio::task::JoinHandle<Result<(), Failure>>, Failure> {
    let database = database.clone();
    let mut events = context.block_on(database.observe(&["entries"]))?;
    Ok(context.runtime.spawn(async move {
        loop {
            let by_timeout = tokio::time::timeout(RECHECK, events.next()).await.is_err();
            let Some((low, high)) = arrivals.unresolved()? else {
                continue;
            };
            let rows = database
                .query(
                    "SELECT n FROM entries WHERE n >= ? AND n < ?",
                    vec![workload::integer(low), workload::integer(high)],
                )
                .await?
                .collect()
                .await?;
            let at = Instant::now();
            let numbers: Vec<u64> = rows
                .iter()
                .map(|row| {
                    row.get::<i64>("n")
                        .map_err(Failure::from)
                        .and_then(|n| Ok(u64::try_from(n)?))
                })
                .collect::<Result<_, _>>()?;
            arrivals.mark(&numbers, Seen { at, by_timeout })?;
        }
    }))
}

fn await_round(
    context: &Context,
    arrivals: &Arrivals,
    completed: tokio::sync::oneshot::Receiver<()>,
) -> Result<(), Failure> {
    match context.block_on(async { tokio::time::timeout(ARRIVAL_TIMEOUT, completed).await }) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err("watcher ended".into()),
        Err(_) => Err(format!(
            "{} changes had not arrived after {ARRIVAL_TIMEOUT:?}",
            arrivals.missing()?
        )
        .into()),
    }
}

pub fn sync(context: &Context) -> Result<(), Failure> {
    let pair = Pair::open(context, SyncMode::Live)?;
    let arrivals = Arrivals::default();
    let watcher = watch(context, &pair.joiner, arrivals.clone())?;
    let seed = context.seed;
    let mut next = context.fixture.rows + 1_000_000;
    let changes = if context.quick { 100 } else { CONVERGE_CHANGES };
    let rounds = context.scaled(4).max(2);
    let mut total = Samples::default();
    let mut per_change = Samples::default();
    let mut commits = Samples::default();
    let mut by_timeout = 0;
    for round in 0..rounds {
        let completed = arrivals.expect(next, changes)?;
        let mut started = Vec::new();
        for number in next..next + changes {
            started.push(Instant::now());
            context.block_on(workload::insert_one(&pair.issuer, seed, number))?;
        }
        let committed = started[0].elapsed();
        await_round(context, &arrivals, completed)?;
        let seen = arrivals.take()?;
        next += changes;
        if round == 0 {
            continue;
        }
        by_timeout += found_by_timeout(&seen);
        let last = seen.iter().map(|seen| seen.at).max().ok_or("no arrivals")?;
        total.push(last - started[0]);
        commits.push(committed);
        for (start, seen) in started.iter().zip(&seen) {
            per_change.push(seen.at.saturating_duration_since(*start));
        }
    }
    let converge_seconds = total.summary()["p50"].as_f64().unwrap_or(0.0) / 1e6;
    let extra = json!({
        "rows": context.fixture.rows,
        "changes": changes,
        "found_by_timeout": by_timeout,
        "measured_changes": per_change.len(),
    });
    let mut total_extra = extra.clone();
    total_extra["ops_per_s"] = json!(if converge_seconds > 0.0 {
        (changes as f64 / converge_seconds).round()
    } else {
        0.0
    });
    let report = &context.report;
    report.emit(
        "sync_converge",
        &format!("changes_{changes}"),
        "total",
        &total,
        total_extra,
    );
    report.emit(
        "sync_converge",
        &format!("changes_{changes}"),
        "per_change",
        &per_change,
        extra.clone(),
    );
    report.emit(
        "sync_converge",
        &format!("changes_{changes}"),
        "issuer_commits",
        &commits,
        extra,
    );

    let warmup = context.scaled(20) as u64;
    let samples = context.scaled(200) as u64;
    let completed = arrivals.expect(next, warmup + samples)?;
    let mut pacer = Pacer::new(LATENCY_INTERVAL);
    let mut scheduled = Vec::new();
    for number in next..next + warmup + samples {
        scheduled.push(pacer.wait());
        context.block_on(workload::insert_one(&pair.issuer, seed, number))?;
    }
    await_round(context, &arrivals, completed)?;
    let seen = arrivals.take()?;
    let measured = &seen[usize::try_from(warmup)?..];
    let mut latency = Samples::default();
    for (start, seen) in scheduled
        .iter()
        .skip(seen.len() - measured.len())
        .zip(measured)
    {
        latency.push(seen.at.saturating_duration_since(*start));
    }
    report.emit(
        "sync_latency",
        "paced_20_per_s",
        "latency",
        &latency,
        json!({ "rows": context.fixture.rows, "interval_us": LATENCY_INTERVAL.as_micros(), "found_by_timeout": found_by_timeout(measured) }),
    );
    watcher.abort();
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
