use crate::{
    Context, Failure,
    measure::{Pacer, Samples, rate},
    workload::{self, ACCOUNTS, SplitMix},
};
use rocky_sdk::{ChangeCause, Configuration, Database, RowIdentity, SyncMode};
use serde_json::json;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const COMMIT_INTERVAL: Duration = Duration::from_millis(20);
const PACED_WRITER_INTERVAL: Duration = Duration::from_millis(25);
pub const READ_INTERVAL: Duration = Duration::from_millis(20);
const EVENT_TIMEOUT: Duration = Duration::from_secs(10);

pub fn open_local(context: &Context) -> Result<(Database, Vec<RowIdentity>), Failure> {
    let database = context.block_on(context.fixture.open_copy(
        &context.directory("local"),
        None,
        SyncMode::Live,
    ))?;
    let ids = context.block_on(workload::ids(&database))?;
    Ok((database, ids))
}

pub fn commit_small(context: &Context) -> Result<(), Failure> {
    let (database, ids) = open_local(context)?;
    let mut rng = SplitMix::new(context.seed);
    let mut next_row = context.fixture.rows + 1_000_000;
    let variants = [
        ("update", context.scaled(50), context.scaled(500)),
        ("insert", context.scaled(50), context.scaled(500)),
        ("update_flush", context.scaled(5), context.scaled(40)),
    ];
    for (variant, warmup, samples) in variants {
        let mut latency = Samples::default();
        let mut pacer = Pacer::new(COMMIT_INTERVAL);
        for index in 0..warmup + samples {
            let id = &ids[rng.index(ids.len())];
            let amount = workload::fresh_amount();
            let scheduled = if variant == "update_flush" {
                std::thread::sleep(COMMIT_INTERVAL);
                Instant::now()
            } else {
                pacer.wait()
            };
            match variant {
                "insert" => {
                    context.block_on(workload::insert_one(&database, context.seed, next_row))?;
                    next_row += 1;
                }
                "update_flush" => context.block_on(async {
                    workload::update(&database, id, amount).await?;
                    database.flush().await.map_err(Failure::from)
                })?,
                _ => context.block_on(workload::update(&database, id, amount))?,
            }
            if index >= warmup {
                latency.push(scheduled.elapsed());
            }
        }
        context.report.emit(
            "commit_small",
            variant,
            "latency",
            &latency,
            json!({ "rows": context.fixture.rows, "interval_us": COMMIT_INTERVAL.as_micros() }),
        );
    }
    context.block_on(database.close())?;
    Ok(())
}

pub fn commit_to_event(context: &Context) -> Result<(), Failure> {
    let (database, ids) = open_local(context)?;
    let mut events = context.block_on(database.observe(&["entries"]))?;
    let (arrivals, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let observer = context.runtime.spawn(async move {
        while let Ok(change) = events.next().await {
            if change.causes.contains(&ChangeCause::Local) && arrivals.send(Instant::now()).is_err()
            {
                break;
            }
        }
    });
    let mut rng = SplitMix::new(context.seed);
    let warmup = context.scaled(50);
    let samples = context.scaled(500);
    let mut commit = Samples::default();
    let mut event = Samples::default();
    let mut reread = Samples::default();
    let mut pacer = Pacer::new(COMMIT_INTERVAL);
    for index in 0..warmup + samples {
        let id = &ids[rng.index(ids.len())];
        let amount = workload::fresh_amount();
        while arrived.try_recv().is_ok() {}
        let scheduled = pacer.wait();
        context.block_on(workload::update(&database, id, amount))?;
        let committed = Instant::now();
        let notified = context
            .block_on(async { tokio::time::timeout(EVENT_TIMEOUT, arrived.recv()).await })?
            .ok_or("observer ended")?;
        context.block_on(async {
            let rows = database
                .query(
                    "SELECT amount FROM entries WHERE id = ?",
                    vec![rocky_sdk::IntoSqlValue::into_sql_value(id)],
                )
                .await?
                .collect()
                .await?;
            let seen: i64 = rows.first().ok_or("row vanished")?.get("amount")?;
            if u64::try_from(seen)? == amount {
                Ok::<_, Failure>(())
            } else {
                Err("re-read after the event missed the commit".into())
            }
        })?;
        if index >= warmup {
            commit.push(committed - scheduled);
            event.push(notified.saturating_duration_since(scheduled));
            reread.push(scheduled.elapsed());
        }
    }
    let extra = json!({ "rows": context.fixture.rows, "interval_us": COMMIT_INTERVAL.as_micros() });
    let report = &context.report;
    report.emit(
        "commit_to_event",
        "update",
        "commit",
        &commit,
        extra.clone(),
    );
    report.emit("commit_to_event", "update", "event", &event, extra.clone());
    report.emit("commit_to_event", "update", "event_reread", &reread, extra);
    observer.abort();
    context.block_on(database.close())?;
    Ok(())
}

#[derive(Clone, Copy)]
pub enum ReadKind {
    Point,
    List,
}

impl ReadKind {
    pub fn scenario(self) -> &'static str {
        match self {
            Self::Point => "read_point",
            Self::List => "read_list_50",
        }
    }
    pub fn once(
        self,
        context: &Context,
        database: &Database,
        ids: &[RowIdentity],
        rng: &mut SplitMix,
    ) -> Result<(), Failure> {
        match self {
            Self::Point => {
                context.block_on(workload::read_point(database, &ids[rng.index(ids.len())]))
            }
            Self::List => {
                let rows = context.block_on(workload::read_list(database, rng.below(ACCOUNTS)))?;
                if (1..=50).contains(&rows) {
                    Ok(())
                } else {
                    Err(format!("list read returned {rows} rows").into())
                }
            }
        }
    }
}

pub struct PacedReads {
    pub latency: Samples,
    pub service: Samples,
}

pub fn paced_reads(
    context: &Context,
    (database, ids): (&Database, &[RowIdentity]),
    kind: ReadKind,
    rng: &mut SplitMix,
    mut pacer: Pacer,
    warmup: usize,
    done: impl Fn(usize, Instant) -> bool,
) -> Result<PacedReads, Failure> {
    let mut reads = PacedReads {
        latency: Samples::default(),
        service: Samples::default(),
    };
    let mut index = 0;
    while !done(reads.latency.len(), pacer.upcoming()) {
        let scheduled = pacer.wait();
        let started = Instant::now();
        kind.once(context, database, ids, rng)?;
        if done(reads.latency.len(), scheduled) {
            break;
        }
        if index >= warmup {
            reads.latency.push(scheduled.elapsed());
            reads.service.push(started.elapsed());
        }
        index += 1;
    }
    Ok(reads)
}

struct Writer {
    stop: Arc<AtomicBool>,
    commits: Arc<AtomicUsize>,
    busy: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<Result<(), Failure>>,
    started: Instant,
}

impl Writer {
    fn start(
        context: &Context,
        database: &Database,
        ids: &[RowIdentity],
        seed: u64,
        interval: Option<Duration>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let commits = Arc::new(AtomicUsize::new(0));
        let busy = Arc::new(AtomicUsize::new(0));
        let task = context.runtime.spawn({
            let (stop, commits, busy, database, ids) = (
                stop.clone(),
                commits.clone(),
                busy.clone(),
                database.clone(),
                ids.to_vec(),
            );
            async move {
                let mut rng = SplitMix::new(seed);
                let mut ticks = interval.map(|interval| {
                    let mut ticks = tokio::time::interval(interval);
                    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    ticks
                });
                while !stop.load(Ordering::Relaxed) {
                    if let Some(ticks) = ticks.as_mut() {
                        ticks.tick().await;
                    }
                    let id = &ids[rng.index(ids.len())];
                    match workload::update(&database, id, workload::fresh_amount()).await {
                        Ok(()) => commits.fetch_add(1, Ordering::Relaxed),
                        Err(error) if is_busy(&error) => busy.fetch_add(1, Ordering::Relaxed),
                        Err(error) => return Err(error),
                    };
                }
                Ok(())
            }
        });
        Self {
            stop,
            commits,
            busy,
            task,
            started: Instant::now(),
        }
    }
    fn stop(self, context: &Context) -> Result<(f64, usize), Failure> {
        self.stop.store(true, Ordering::Relaxed);
        let elapsed = self.started.elapsed();
        context.block_on(self.task)??;
        Ok((
            rate(self.commits.load(Ordering::Relaxed), elapsed),
            self.busy.load(Ordering::Relaxed),
        ))
    }
}

pub fn read(context: &Context) -> Result<(), Failure> {
    let (database, ids) = open_local(context)?;
    let mut rng = SplitMix::new(context.seed);
    let warmup = context.scaled(50);
    let samples = context.scaled(750);
    let closed_samples = context.scaled(2000);
    let base = json!({ "rows": context.fixture.rows, "interval_us": READ_INTERVAL.as_micros() });
    for kind in [ReadKind::Point, ReadKind::List] {
        let idle = paced_reads(
            context,
            (&database, &ids),
            kind,
            &mut rng,
            Pacer::new(READ_INTERVAL),
            warmup,
            |n, _| n >= samples,
        )?;
        context.report.emit(
            kind.scenario(),
            "idle",
            "latency",
            &idle.latency,
            base.clone(),
        );

        let mut closed = Samples::default();
        for _ in 0..warmup {
            kind.once(context, &database, &ids, &mut rng)?;
        }
        let started = Instant::now();
        for _ in 0..closed_samples {
            let read = Instant::now();
            kind.once(context, &database, &ids, &mut rng)?;
            closed.push(read.elapsed());
        }
        let ops = rate(closed_samples, started.elapsed());
        context.report.emit(
            kind.scenario(),
            "idle_closed",
            "latency",
            &closed,
            json!({ "rows": context.fixture.rows, "ops_per_s": ops }),
        );
    }
    context.block_on(database.close())?;
    for (active, refused, interval) in [
        (
            "writer_paced_fresh",
            "writer_paced_fresh_refused",
            Some(PACED_WRITER_INTERVAL),
        ),
        ("writer_fresh", "writer_fresh_refused", None),
    ] {
        for kind in [ReadKind::Point, ReadKind::List] {
            let (database, ids) = open_local(context)?;
            let writer = Writer::start(context, &database, &ids, context.seed + 7, interval);
            let contended = paced_reads(
                context,
                (&database, &ids),
                kind,
                &mut rng,
                Pacer::new(READ_INTERVAL),
                warmup,
                |n, _| n >= samples,
            )?;
            let (commits, busy) = writer.stop(context)?;
            context.block_on(database.close())?;
            let variant = if busy == 0 { active } else { refused };
            let mut extra = base.clone();
            extra["writer_commits_per_s"] = json!(commits);
            extra["writer_busy"] = json!(busy);
            if let Some(interval) = interval {
                extra["writer_interval_us"] = json!(interval.as_micros());
            }
            let scenario = kind.scenario();
            context.report.emit(
                scenario,
                variant,
                "latency",
                &contended.latency,
                extra.clone(),
            );
            context
                .report
                .emit(scenario, variant, "service", &contended.service, extra);
        }
    }
    Ok(())
}

pub fn writes_sustained(context: &Context) -> Result<(), Failure> {
    let (database, ids) = open_local(context)?;
    let warmup = context.scaled_duration(Duration::from_secs(1));
    let measured = context.scaled_duration(Duration::from_secs(10));
    for writers in [1_u64, 4] {
        let started = Instant::now();
        let measuring = started + warmup;
        let deadline = measuring + measured;
        let tasks: Vec<_> = (0..writers)
            .map(|writer| {
                let (database, ids) = (database.clone(), ids.clone());
                let seed = context.seed + 100 + writer;
                context.runtime.spawn(async move {
                    let mut rng = SplitMix::new(seed);
                    let mut latency = Samples::default();
                    let mut busy = 0_usize;
                    loop {
                        let begun = Instant::now();
                        if begun >= deadline {
                            break;
                        }
                        let id = &ids[rng.index(ids.len())];
                        match workload::update(&database, id, workload::fresh_amount()).await {
                            Ok(()) if begun >= measuring && Instant::now() <= deadline => {
                                latency.push(begun.elapsed());
                            }
                            Ok(()) => {}
                            Err(error) if is_busy(&error) => busy += 1,
                            Err(error) => return Err(error),
                        }
                    }
                    Ok::<_, Failure>((latency, busy))
                })
            })
            .collect();
        let mut latency = Samples::default();
        let mut busy = 0;
        for task in tasks {
            let (samples, refused) = context.block_on(task)??;
            for sample in samples.values() {
                latency.push(*sample);
            }
            busy += refused;
        }
        let ops = rate(latency.len(), measured);
        context.report.emit(
            "writes_sustained",
            &format!("writers_{writers}"),
            "latency",
            &latency,
            json!({ "rows": context.fixture.rows, "ops_per_s": ops, "busy": busy, "seconds": measured.as_secs_f64() }),
        );
    }
    context.block_on(database.close())?;
    Ok(())
}

fn is_busy(error: &Failure) -> bool {
    error
        .downcast_ref::<rocky_sdk::Error>()
        .is_some_and(|error| matches!(error.kind(), rocky_sdk::ErrorKind::Busy))
}

pub fn open(context: &Context) -> Result<(), Failure> {
    let (database, ids) = open_local(context)?;
    context.block_on(database.close())?;
    let directory = context.directory("local");
    let configuration = Configuration::new(&directory, &workload::schema()?)?
        .identity(context.fixture.owner()?)
        .sync(SyncMode::Live);
    let mut rng = SplitMix::new(context.seed);
    let mut variants = vec![("reopen", context.scaled(10))];
    if context.drop_caches {
        variants.push(("open_cold", context.scaled(5)));
    } else {
        eprintln!("open_cold skipped: pass --drop-caches to measure it");
    }
    for (scenario, samples) in variants {
        let mut open = Samples::default();
        let mut readable = Samples::default();
        let mut close = Samples::default();
        for _ in 0..samples {
            if scenario == "open_cold" {
                drop_page_cache()?;
            }
            let started = Instant::now();
            let database = context.block_on(configuration.open())?;
            let opened = Instant::now();
            context.block_on(workload::read_point(&database, &ids[rng.index(ids.len())]))?;
            readable.push(started.elapsed());
            open.push(opened - started);
            let closing = Instant::now();
            context.block_on(database.close())?;
            close.push(closing.elapsed());
        }
        let extra = json!({
            "rows": context.fixture.rows,
            "page_cache": if scenario == "open_cold" { "dropped" } else { "warm" },
        });
        let report = &context.report;
        report.emit(scenario, "default", "open", &open, extra.clone());
        report.emit(scenario, "default", "readable", &readable, extra.clone());
        report.emit(scenario, "default", "close", &close, extra);
    }
    Ok(())
}

fn drop_page_cache() -> Result<(), Failure> {
    let status = std::process::Command::new("sudo")
        .args([
            "-n",
            "sh",
            "-c",
            "sync && echo 3 > /proc/sys/vm/drop_caches",
        ])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err("dropping the page cache needs passwordless sudo".into())
    }
}
