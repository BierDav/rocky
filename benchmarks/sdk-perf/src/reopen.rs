use crate::{
    Context, Failure,
    measure::Samples,
    rebootstrap::{schema, wait_for_note, wait_for_row},
    workload::{self, SplitMix},
};
use rocky_sdk::{
    BlockerKind, Configuration, Database, FrameReplay, IdentityKey, PersonId, SyncMode,
};
use serde_json::json;
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

const WRITERS: usize = 32;
const ROWS_PER_WRITER: u64 = 4;
const SPREAD_COMMITS: u64 = 8_000;
const BUSY_RETRIES: usize = 20;
const BULK_STEP: u64 = 20_000;
const IDENTITY: &str = "identity-phrase";
const IDLE_WINDOW: Duration = Duration::from_secs(10);
const IDLE_CPU: Duration = Duration::from_millis(1_500);
const POLL: Duration = Duration::from_millis(50);
const SETTLE_LIMIT: Duration = Duration::from_secs(600);
const SEAL_ROUNDS: u64 = 32;
const AUTHOR_WEIGHTS: [u64; 5] = [718, 154, 144, 39, 4];
const PENDING_SPREAD_COMMITS: u64 = 320;
const AUTHORED_COMMITS: u64 = 320;
const PENDING_COMMITS: u64 = 1_059;
const QUIET_FOR: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Default)]
struct Written {
    row: Option<u64>,
    note: Option<u64>,
}

async fn all_arrived(database: &Database, written: &[Written]) -> Result<(), Failure> {
    for each in written {
        arrived(database, *each).await?;
    }
    Ok(())
}

async fn arrived(database: &Database, written: Written) -> Result<(), Failure> {
    if let Some(row) = written.row {
        wait_for_row(database, row).await?;
    }
    if let Some(note) = written.note {
        wait_for_note(database, note).await?;
    }
    Ok(())
}

async fn spread(
    database: &Database,
    seed: u64,
    first: u64,
    commits: u64,
) -> Result<Written, Failure> {
    let mut written = Written::default();
    for commit in 0..commits {
        if commit.is_multiple_of(1_000) {
            eprintln!("seed-rebootstrap: {commit} of {commits} spread commits");
        }
        let n = first + commit + 1;
        let is_note = commit.is_multiple_of(3);
        for attempt in 0.. {
            let written = if is_note {
                let value = workload::integer(n);
                database
                    .write(async |tx| {
                        tx.execute("INSERT INTO notes(n) VALUES(?)", vec![value])
                            .await
                    })
                    .await
                    .map(drop)
                    .map_err(Failure::from)
            } else {
                workload::insert_one(database, seed, n).await
            };
            match written {
                Ok(()) => break,
                Err(error) if attempt < BUSY_RETRIES && busy(&error) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => return Err(error),
            }
        }
        if is_note {
            written.note = Some(n);
        } else {
            written.row = Some(n);
        }
    }
    Ok(written)
}

fn busy(error: &Failure) -> bool {
    error
        .downcast_ref::<rocky_sdk::Error>()
        .is_some_and(|error| matches!(error.kind(), rocky_sdk::ErrorKind::Busy))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Rebootstrap,
    Pending,
}

impl Shape {
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "rebootstrap" => Some(Self::Rebootstrap),
            "pending" => Some(Self::Pending),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Rebootstrap => "rebootstrap",
            Self::Pending => "pending",
        }
    }
    fn seals(self) -> u64 {
        match self {
            Self::Rebootstrap => 0,
            Self::Pending => SEAL_ROUNDS,
        }
    }
    fn spread_commits(self) -> u64 {
        match self {
            Self::Rebootstrap => SPREAD_COMMITS,
            Self::Pending => PENDING_SPREAD_COMMITS,
        }
    }
}

struct Authors {
    devices: Vec<Database>,
    next: u64,
}

impl Authors {
    async fn join(
        owner: &Database,
        work: &Path,
        schema: &rocky_sdk::Schema,
        next: u64,
    ) -> Result<Self, Failure> {
        let mut devices = Vec::new();
        for author in 0..AUTHOR_WEIGHTS.len() {
            devices.push(
                workload::join_with(
                    owner,
                    &work.join(format!("author{author}")),
                    SyncMode::Live,
                    schema,
                )
                .await?,
            );
        }
        Ok(Self { devices, next })
    }
    async fn write(&mut self, seed: u64, commits: u64) -> Result<Vec<Written>, Failure> {
        let total: u64 = AUTHOR_WEIGHTS.iter().sum();
        let mut written = Vec::new();
        for (device, weight) in self.devices.iter().zip(AUTHOR_WEIGHTS) {
            let share = (commits * weight).div_ceil(total);
            written.push(spread(device, seed, self.next, share).await?);
            self.next += share;
        }
        Ok(written)
    }
    async fn close(self) -> Result<(), Failure> {
        for device in self.devices {
            device.close().await?;
        }
        Ok(())
    }
}

pub async fn seed(root: &Path, rows: u64, seed: u64, shape: Shape) -> Result<(), Failure> {
    if root.exists() {
        return Err(format!("{} exists", root.display()).into());
    }
    std::fs::create_dir_all(root)?;
    let work = root.join("seeding");
    let schema = schema()?;
    let created = Configuration::new(work.join("owner"), &schema)?
        .network(workload::loopback())
        .sync(SyncMode::Live)
        .create()
        .await?;
    let owner = created.database;
    let root_key: Arc<dyn rocky_sdk::IdentityProvider> = Arc::new(created.root);
    let mut last = rows;
    for writer in 0..WRITERS {
        let device = workload::join_with(
            &owner,
            &work.join(format!("writer{writer}")),
            SyncMode::Live,
            &schema,
        )
        .await?;
        for _ in 0..ROWS_PER_WRITER {
            last += 1;
            workload::insert_one(&device, seed, last).await?;
        }
        wait_for_row(&owner, last).await?;
        device.close().await?;
    }
    let mut first = 0;
    while first < rows {
        let end = (first + BULK_STEP).min(rows);
        workload::insert_range(&owner, seed, first, end).await?;
        first = end;
        eprintln!("seed-rebootstrap: {end} of {rows} bulk rows");
    }
    owner.seal().await?;
    let phrase = IdentityKey::generate();
    std::fs::write(root.join(IDENTITY), phrase.phrase())?;
    let invitation = owner
        .invite(rocky_sdk::Invite::new(rocky_sdk::Access::Full))
        .await?;
    let promoted = Configuration::new(root.join("replica"), &schema)?
        .network(workload::loopback())
        .identity(Arc::new(phrase))
        .sync(SyncMode::Live)
        .join(&invitation.code)
        .await?;
    wait_for_row(&promoted, last).await?;
    eprintln!("seed-rebootstrap: promoted device joined");
    let mut authors = match shape {
        Shape::Rebootstrap => None,
        Shape::Pending => {
            Some(Authors::join(&owner, &work, &schema, last + shape.spread_commits() + 1).await?)
        }
    };
    let rounds = shape.seals().max(1);
    let mut next = last;
    for round in 0..rounds {
        let commits = shape.spread_commits() / rounds;
        let mut written = vec![spread(&owner, seed, next, commits).await?];
        next += commits;
        if let Some(authors) = authors.as_mut() {
            written.extend(authors.write(seed, AUTHORED_COMMITS / rounds).await?);
            all_arrived(&owner, &written).await?;
        }
        all_arrived(&promoted, &written).await?;
        if round < shape.seals() {
            owner.seal().await?;
            eprintln!("seed-rebootstrap: seal {} of {}", round + 1, shape.seals());
        }
    }
    eprintln!("seed-rebootstrap: spread history arrived");
    let person = promoted.me().await?.person;
    owner
        .make_admin(PersonId::new(person.key()), root_key)
        .await?;
    promoted.renew().await?;
    if let Some(mut authors) = authors {
        promoted.set_sync(SyncMode::Off).await?;
        let written = authors.write(seed, PENDING_COMMITS).await?;
        all_arrived(&owner, &written).await?;
        promoted.set_sync(SyncMode::Live).await?;
        quiet(&promoted).await?;
        authors.close().await?;
    }
    promoted.set_sync(SyncMode::Off).await?;
    owner.close().await?;
    let status = promoted.status().await?;
    eprintln!("seed-rebootstrap: blockers {:?}", status.blockers());
    if !peers_rebootstrap(&status) {
        return Err("the promoted device reports no Peers SealRebootstrap blocker".into());
    }
    promoted.flush().await?;
    promoted.close().await?;
    std::fs::remove_dir_all(&work)?;
    std::fs::write(
        root.join("fixture.json"),
        json!({
            "rows": rows,
            "seed": seed,
            "shape": shape.name(),
            "spread_commits": shape.spread_commits(),
            "writers": WRITERS,
            "seals": shape.seals(),
            "authors": authors_written(shape),
        })
        .to_string(),
    )?;
    Ok(())
}

fn authors_written(shape: Shape) -> serde_json::Value {
    match shape {
        Shape::Rebootstrap => json!(null),
        Shape::Pending => json!({
            "weights": AUTHOR_WEIGHTS,
            "authored_commits": AUTHORED_COMMITS,
            "pending_commits": PENDING_COMMITS,
        }),
    }
}

async fn quiet(database: &Database) -> Result<(), Failure> {
    let started = Instant::now();
    let mut last = None;
    let mut since = Instant::now();
    while since.elapsed() < QUIET_FOR {
        let observed = format!("{:?}", database.tip_status().await?.devices);
        if last.as_ref() != Some(&observed) {
            last = Some(observed);
            since = Instant::now();
        }
        if started.elapsed() > SETTLE_LIMIT {
            return Err(format!("the promoted device kept changing for {SETTLE_LIMIT:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(())
}

fn peers_rebootstrap(status: &rocky_sdk::DatabaseStatus) -> bool {
    status.blockers().iter().any(|blocker| {
        matches!(
            blocker.kind,
            BlockerKind::SealRebootstrap {
                replay: FrameReplay::Peers,
                ..
            }
        )
    })
}

struct Usage {
    cpu: Duration,
    rchar: u64,
    read_bytes: u64,
}

fn usage() -> Result<Usage, Failure> {
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .ok_or("unexpected /proc/self/stat")?
        .1
        .split_whitespace()
        .collect();
    let ticks = |index: usize| -> Result<u64, Failure> {
        Ok(fields.get(index).ok_or("short /proc/self/stat")?.parse()?)
    };
    let cpu = Duration::from_millis((ticks(11)? + ticks(12)?) * 10);
    let io = std::fs::read_to_string("/proc/self/io")?;
    let field = |name: &str| -> Result<u64, Failure> {
        Ok(io
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .ok_or("missing /proc/self/io field")?
            .trim()
            .parse()?)
    };
    Ok(Usage {
        cpu,
        rchar: field("rchar:")?,
        read_bytes: field("read_bytes:")?,
    })
}

fn settled(started: Instant) -> Result<Instant, Failure> {
    let mut window: Vec<(Instant, Duration)> = Vec::new();
    loop {
        let now = Instant::now();
        let cpu = usage()?.cpu;
        window.push((now, cpu));
        window.retain(|(at, _)| now.duration_since(*at) <= IDLE_WINDOW);
        if let Some((oldest, oldest_cpu)) = window.first()
            && now.duration_since(*oldest) + POLL >= IDLE_WINDOW
            && cpu.saturating_sub(*oldest_cpu) <= IDLE_CPU
        {
            return Ok(*oldest);
        }
        if started.elapsed() > SETTLE_LIMIT {
            return Err(format!("the replica did not settle in {SETTLE_LIMIT:?}").into());
        }
        std::thread::sleep(POLL);
    }
}

fn directory_bytes(directory: &Path) -> Result<u64, Failure> {
    let mut total = 0;
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        total += if entry.file_type()?.is_dir() {
            directory_bytes(&entry.path())?
        } else {
            entry.metadata()?.len()
        };
    }
    Ok(total)
}

fn kib(bytes: u64) -> Duration {
    Duration::from_micros(bytes / 1024)
}

pub fn open_rebootstrap(context: &Context) -> Result<(), Failure> {
    let root = &context.fixture.root;
    let identity = Arc::new(IdentityKey::from_phrase(
        std::fs::read_to_string(root.join(IDENTITY))?.trim(),
    )?);
    let directory = context.fixture.copy_to(&context.directory("replica"))?;
    let file_bytes = directory_bytes(&directory)?;
    let configuration = Configuration::new(&directory, &schema()?)?
        .identity(identity)
        .sync(SyncMode::Live);
    let mut rng = SplitMix::new(context.seed);
    for variant in ["first", "again"] {
        let before = usage()?;
        let started = Instant::now();
        let database = context.block_on(configuration.open())?;
        let opened = started.elapsed();
        let n = rng.below(context.fixture.rows);
        if !context.block_on(workload::has_row(&database, n))? {
            return Err(format!("row {n} is missing after the reopen").into());
        }
        let readable = started.elapsed();
        let status = context.block_on(database.status())?;
        let status_at = started.elapsed();
        if !peers_rebootstrap(&status) {
            return Err("the reopened replica reports no Peers SealRebootstrap blocker".into());
        }
        let settled_at = settled(started)?.duration_since(started);
        let after = usage()?;
        let ready_status = context.block_on(database.status())?;
        let blockers: Vec<String> = ready_status
            .blockers()
            .iter()
            .map(ToString::to_string)
            .collect();
        let extra = json!({
            "rows": context.fixture.rows,
            "file_bytes": file_bytes,
            "rchar_bytes": after.rchar - before.rchar,
            "read_bytes": after.read_bytes - before.read_bytes,
            "cpu_ms": (after.cpu - before.cpu).as_millis(),
            "blockers": blockers,
        });
        let report = &context.report;
        let one = |value: Duration| {
            let mut samples = Samples::default();
            samples.push(value);
            samples
        };
        report.emit(
            "open_rebootstrap",
            variant,
            "open",
            &one(opened),
            extra.clone(),
        );
        report.emit(
            "open_rebootstrap",
            variant,
            "readable",
            &one(readable),
            extra.clone(),
        );
        report.emit(
            "open_rebootstrap",
            variant,
            "status",
            &one(status_at),
            extra.clone(),
        );
        report.emit(
            "open_rebootstrap",
            variant,
            "settled",
            &one(settled_at),
            extra.clone(),
        );
        report.emit(
            "open_rebootstrap",
            variant,
            "cpu",
            &one(after.cpu - before.cpu),
            extra.clone(),
        );
        let mut bytes = extra.clone();
        bytes["unit"] = json!("KiB");
        report.emit(
            "open_rebootstrap",
            variant,
            "rchar",
            &one(kib(after.rchar - before.rchar)),
            bytes,
        );
        context.block_on(database.close())?;
    }
    Ok(())
}
