use super::{Hub, Member, PHONE, Pair, WATCH};
use crate::{
    Failure, SqlValue, SyncMode, params,
    transport::memory::distance::{Path, Traffic},
};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

const SEED: u64 = 41;
const ROWS: usize = 1024;
const PROFILES: [(u64, u64); 6] = [(20, 1), (20, 10), (100, 1), (100, 10), (300, 1), (300, 10)];

async fn update(member: &Member, key: usize, title: &str) -> Result<(), Failure> {
    let count = member
        .database()?
        .write(async |tx| {
            tx.execute(
                "UPDATE items SET title = ? WHERE key = ?",
                params![title, key.to_string()],
            )
            .await
        })
        .await?;
    assert_eq!(count, 1);
    Ok(())
}

async fn rows(member: &Member) -> Result<Vec<Vec<SqlValue>>, Failure> {
    let rows = member
        .database()?
        .query("SELECT key, title FROM items ORDER BY key", params![])
        .await?
        .collect()
        .await?;
    Ok(rows.iter().map(|row| row.values().to_vec()).collect())
}

impl Pair {
    async fn history(&mut self, seals: usize, size: usize) -> Result<(), Failure> {
        let phone = self.phone.database()?;
        for start in (0..size).step_by(32) {
            phone
                .write(async |tx| {
                    for key in start..(start + 32).min(size) {
                        tx.execute(
                            "INSERT INTO items(key, title) VALUES(?, ?)",
                            params![key.to_string(), format!("inventory {key:0120}")],
                        )
                        .await?;
                    }
                    Ok::<_, Failure>(())
                })
                .await?;
        }
        let owner = self
            .phone
            .running
            .as_ref()
            .and_then(|running| running.node.upgrade())
            .ok_or("phone stopped")?;
        let scope = owner.domain().scope;
        let before = owner.replica.tip_graph(scope).await?.seals().len();
        for index in 0..seals {
            if index != 0 {
                update(&self.phone, index % size, &format!("restock {index:0120}")).await?;
            }
            assert!(phone.seal().await?, "seal {index}");
        }
        let after = owner.replica.tip_graph(scope).await?.seals().len();
        assert_eq!(after - before, seals);
        drop(owner);
        self.watch.open(&self.hub).await?;
        let mut passes = 0;
        for _ in 0..seals.max(32) {
            self.watch.sync().await?;
            passes += 1;
            if self.watch.database()?.status().await?.blockers().is_empty()
                && self.watch.database()?.compaction().await?.finalized
                    == phone.compaction().await?.finalized
                && rows(&self.watch).await? == rows(&self.phone).await?
            {
                break;
            }
        }
        assert!(self.watch.database()?.status().await?.blockers().is_empty());
        assert_eq!(rows(&self.watch).await?, rows(&self.phone).await?);
        assert_eq!(
            self.watch.database()?.compaction().await?.finalized,
            phone.compaction().await?.finalized
        );
        println!(
            "history seals={after} passes={passes} rows={} statement_bytes={}",
            rows(&self.phone).await?.len(),
            phone.history_usage().await?.tip_statements
        );
        self.watch.close().await?;
        self.phone.close().await
    }

    async fn sample(
        &self,
        root: &std::path::Path,
        rtt: u64,
        mbps: u64,
        gap: usize,
    ) -> Result<(), Failure> {
        let hub = Arc::new(Hub::seeded(SEED));
        let mut phone = self.phone.copy_closed(root)?;
        let mut watch = self.watch.copy_closed(root)?;
        phone.open(&hub).await?;
        let mut reconnect = async |case: &str, both: bool| -> Result<(), Failure> {
            let path = hub.set_distance(
                WATCH,
                PHONE,
                Duration::from_millis(rtt / 2),
                Some(mbps * 1_000_000),
            );
            watch.open(&hub).await?;
            if both {
                update(&watch, 1, "checked").await?;
            }
            let started = Instant::now();
            let mut failure = None;
            for _ in 0..32 {
                let result = watch.database()?.sync_now().await;
                let elapsed = started.elapsed();
                match result {
                    Ok(report)
                        if report.complete()
                            && watch.database()?.status().await?.blockers().is_empty()
                            && rows(&watch).await? == rows(&phone).await? =>
                    {
                        record(case, rtt, mbps, path.take(), elapsed, gap);
                        return watch.close().await;
                    }
                    Ok(report) => failure = Some(report.to_string()),
                    Err(error) => failure = Some(error.to_string()),
                }
            }
            Err(format!("{case} {rtt}ms {mbps}Mbit/s did not converge: {failure:?}").into())
        };
        if gap == 0 {
            reconnect("idle", false).await?;
            update(&phone, 0, "delivered").await?;
            reconnect("one", false).await?;
            update(&phone, 2, "ordered").await?;
            reconnect("both", true).await?;
            let path = hub.set_distance(
                WATCH,
                PHONE,
                Duration::from_millis(rtt / 2),
                Some(mbps * 1_000_000),
            );
            watch.open(&hub).await?;
            publication(&phone, &watch, &hub, &path, rtt, mbps).await?;
            watch.close().await?;
        } else {
            reconnect(&format!("gap-{gap}"), false).await?;
        }
        phone.close().await
    }
}

async fn drained(hub: &Hub) -> Result<(), Failure> {
    let mut written = hub.written();
    loop {
        match tokio::time::timeout(Duration::from_secs(1), written.changed()).await {
            Err(_) => return Ok(()),
            Ok(result) => result?,
        }
    }
}

async fn publication(
    phone: &Member,
    watch: &Member,
    hub: &Hub,
    path: &Path,
    rtt: u64,
    mbps: u64,
) -> Result<(), Failure> {
    for device in [phone, watch] {
        device.database()?.set_sync(SyncMode::Live).await?;
    }
    drained(hub).await?;
    assert!(
        watch
            .database()?
            .status()
            .await?
            .peers()
            .iter()
            .any(|peer| peer.connected)
    );
    let before = hub.counts();
    let mut changes = watch.database()?.observe(&["items"]).await?;
    path.take();
    let started = Instant::now();
    update(phone, 3, "shipped").await?;
    changes.next().await?;
    drained(hub).await?;
    let traffic = path.take();
    let elapsed = traffic.last_arrival.ok_or("no delivery")? - started;
    record("open", rtt, mbps, traffic, elapsed, 0);
    assert_eq!(hub.counts(), before, "the live stream was replaced");
    assert_eq!(rows(watch).await?, rows(phone).await?);
    Ok(())
}

fn record(case: &str, rtt: u64, mbps: u64, traffic: Traffic, elapsed: Duration, gap: usize) {
    let [up, down] = traffic.bytes;
    let trips = traffic.round_trips();
    println!(
        "link {case} {rtt} {mbps} {trips} {up} {down} {}",
        elapsed.as_millis()
    );
    let (max_trips, max_bytes) = match case {
        "idle" => (2, 18 * 1024),
        "one" => (3, 28 * 1024),
        "both" => (3, 36 * 1024),
        "open" => (2, 10 * 1024),
        _ => ((6 + gap.div_ceil(16)).min(20), 24 * 1024 + gap * 2048),
    };
    if (rtt, mbps, gap) == (100, 10, 1_000) {
        assert!(trips <= 5, "{case} {traffic:?}");
        assert!(elapsed <= Duration::from_millis(1500), "{case} {elapsed:?}");
    }
    if (rtt, mbps, gap) == (100, 10, 10_000) {
        assert!(elapsed <= Duration::from_secs(12), "{case} {elapsed:?}");
    }
    assert!((1..=max_trips).contains(&trips), "{case} {traffic:?}");
    assert!(
        up > 0 && down > 0 && up + down <= max_bytes,
        "{case} {traffic:?}"
    );
}

async fn measure(
    seals: usize,
    size: usize,
    gaps: &[usize],
    profiles: &[(u64, u64)],
) -> Result<(), Failure> {
    let _seeded = rocky_platform::entropy::simulation::seed(SEED);
    println!("link case rtt_ms mbit_s trips watch_tx phone_tx simulated_ms");
    let root = tempfile::tempdir()?;
    let mut pair = Pair::paired(root.path()).await?;
    pair.history(seals, size).await?;
    let mut previous = 0;
    let mut peak = None;
    for &gap in gaps {
        if gap > previous {
            pair.phone.open(&pair.hub).await?;
            for index in previous..gap {
                update(&pair.phone, index % size, &format!("sold {index}")).await?;
            }
            pair.phone.close().await?;
            previous = gap;
        }
        for &(rtt, mbps) in profiles {
            let sample = tempfile::tempdir()?;
            rocky_secure::network::take_row_window_peak();
            pair.sample(sample.path(), rtt, mbps, gap).await?;
            let (pages, bytes) = rocky_secure::network::take_row_window_peak();
            if gap >= 1000 {
                println!("row window gap={gap} pages={pages} reserved_bytes={bytes}");
                assert!((1..=24).contains(&pages) && (1..=1024 * 1024).contains(&bytes));
                assert_eq!(*peak.get_or_insert((pages, bytes)), (pages, bytes));
            }
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn small_sync_costs_stay_within_trip_and_byte_budgets() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(measure(3, 32, &[0, 10], &[(100, 1)]))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_thousand_writes_stay_within_trip_and_link_time_budgets() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(measure(3, 32, &[1_000], &[(100, 10)]))
        .await
}

#[tokio::test(start_paused = true)]
#[ignore = "slow link matrix, set ROCKY_LINK_SEALS to select one history"]
async fn slow_link_matrix() -> Result<(), Failure> {
    let histories = match std::env::var("ROCKY_LINK_SEALS") {
        Ok(value) => vec![value.parse()?],
        Err(_) => vec![100, 2000],
    };
    for seals in histories {
        tokio::task::LocalSet::new()
            .run_until(measure(seals, ROWS, &[0, 1000, 10_000], &PROFILES))
            .await?;
    }
    Ok(())
}
