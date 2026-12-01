use crate::{
    Context, Failure,
    measure::{Pacer, Samples},
    workload::{self, SplitMix},
};
use rocky_sdk::{
    Affinity, BlockerKind, Column, Configuration, Database, DatabaseStatus, PersonId, RowIdentity,
    Schema, SyncMode, Table,
};
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const COMMIT_INTERVAL: Duration = Duration::from_millis(20);
const OWNER_ROWS: u64 = 1_000;
const WRITERS: usize = 32;
const ROWS_PER_WRITER: u64 = 4;
const SETTLE: Duration = Duration::from_secs(300);
const SPREAD_COMMITS: u64 = 4_000;

pub fn schema() -> Result<Schema, rocky_sdk::Error> {
    Schema::builder("sdkperf", 1)
        .table(workload::entries())
        .table(Table::replayed("notes").column(Column::new("n", Affinity::Integer).required()))
        .build()
}

async fn spread_history(owner: &Database, seed: u64, first: u64) -> Result<u64, Failure> {
    let mut last = first;
    for commit in 0..SPREAD_COMMITS {
        last += 1;
        if commit.is_multiple_of(2) {
            workload::insert_one(owner, seed, last).await?;
        } else {
            let n = workload::integer(last);
            owner
                .write(async |tx| tx.execute("INSERT INTO notes(n) VALUES(?)", vec![n]).await)
                .await?;
        }
    }
    Ok(last)
}

pub async fn wait_for_note(database: &Database, n: u64) -> Result<(), Failure> {
    let deadline = Instant::now() + SETTLE;
    loop {
        let rows = database
            .query(
                "SELECT 1 FROM notes WHERE n = ?",
                vec![workload::integer(n)],
            )
            .await?
            .collect()
            .await?;
        if !rows.is_empty() {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!("note {n} did not arrive in {SETTLE:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub fn rebootstrap_waits(status: &DatabaseStatus) -> bool {
    status
        .blockers()
        .iter()
        .any(|blocker| matches!(blocker.kind, BlockerKind::SealRebootstrap { .. }))
}

pub async fn wait_for_row(database: &Database, n: u64) -> Result<(), Failure> {
    let deadline = Instant::now() + SETTLE;
    while !workload::has_row(database, n).await.unwrap_or(false) {
        if Instant::now() > deadline {
            return Err(format!("row {n} did not arrive in {SETTLE:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

struct Promoted {
    database: Database,
    ids: Vec<RowIdentity>,
    writers: usize,
}

async fn promoted(context: &Context) -> Result<Promoted, Failure> {
    let schema = schema()?;
    let created = Configuration::new(context.directory("owner"), &schema)?
        .network(workload::loopback())
        .sync(SyncMode::Live)
        .create()
        .await?;
    let owner = created.database;
    let root: Arc<dyn rocky_sdk::IdentityProvider> = Arc::new(created.root);
    workload::insert_range(&owner, context.seed, 0, OWNER_ROWS).await?;
    let writers = context.scaled(WRITERS);
    let mut last = OWNER_ROWS;
    for writer in 0..writers {
        let device = workload::join_with(
            &owner,
            &context.directory(&format!("writer{writer}")),
            SyncMode::Live,
            &schema,
        )
        .await?;
        for _ in 0..ROWS_PER_WRITER {
            last += 1;
            workload::insert_one(&device, context.seed, last).await?;
        }
        wait_for_row(&owner, last).await?;
        device.close().await?;
    }
    owner.seal().await?;
    let promoted = workload::join_with(
        &owner,
        &context.directory("promoted"),
        SyncMode::Live,
        &schema,
    )
    .await?;
    wait_for_row(&promoted, last).await?;
    let spread = spread_history(&owner, context.seed, last).await?;
    wait_for_note(
        &promoted,
        spread - u64::from(!SPREAD_COMMITS.is_multiple_of(2)),
    )
    .await?;
    wait_for_row(
        &promoted,
        spread - u64::from(SPREAD_COMMITS.is_multiple_of(2)),
    )
    .await?;
    let person = promoted.me().await?.person;
    owner.make_admin(PersonId::new(person.key()), root).await?;
    promoted.renew().await?;
    promoted.set_sync(SyncMode::Off).await?;
    owner.close().await?;
    if !rebootstrap_waits(&promoted.status().await?) {
        return Err("the promoted device reports no SealRebootstrap blocker".into());
    }
    let ids = workload::ids(&promoted).await?;
    Ok(Promoted {
        database: promoted,
        ids,
        writers,
    })
}

pub fn commit_rebootstrap(context: &Context) -> Result<(), Failure> {
    let Promoted {
        database,
        ids,
        writers,
    } = context.block_on(promoted(context))?;
    let mut rng = SplitMix::new(context.seed);
    let warmup = context.scaled(50);
    let samples = context.scaled(500);
    let mut latency = Samples::default();
    let mut service = Samples::default();
    let mut pacer = Pacer::new(COMMIT_INTERVAL);
    eprintln!("commit_rebootstrap: measuring");
    for index in 0..warmup + samples {
        let id = &ids[rng.index(ids.len())];
        let amount = workload::fresh_amount();
        let scheduled = pacer.wait();
        let started = Instant::now();
        context.block_on(workload::update(&database, id, amount))?;
        if index >= warmup {
            latency.push(scheduled.elapsed());
            service.push(started.elapsed());
        }
    }
    if !rebootstrap_waits(&context.block_on(database.status())?) {
        return Err("the SealRebootstrap blocker cleared while committing".into());
    }
    let extra = json!({
        "rows": ids.len(),
        "writers": writers,
        "spread_commits": SPREAD_COMMITS,
        "interval_us": COMMIT_INTERVAL.as_micros(),
    });
    let report = &context.report;
    report.emit(
        "commit_rebootstrap",
        "update",
        "latency",
        &latency,
        extra.clone(),
    );
    report.emit("commit_rebootstrap", "update", "service", &service, extra);
    context.block_on(database.close())?;
    Ok(())
}
