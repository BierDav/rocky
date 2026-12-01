use crate::common::{self, Device};
use rocky_sdk::{HistoryStatus, Network, transport::memory::Hub};
use serde_json::json;
use std::{path::Path, sync::Arc};

type Failure = Box<dyn std::error::Error + Send + Sync>;

const ROWS: u8 = 24;
const WRITES_PER_ROUND: usize = 140;

async fn history(device: &Device) -> HistoryStatus {
    device
        .database
        .status()
        .await
        .expect("status")
        .history()
        .clone()
}

fn seal_snapshots(directory: &Path) -> Result<i64, Failure> {
    let db = rusqlite::Connection::open_with_flags(
        directory.join("rocky.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    Ok(db.query_row(
        "SELECT count(DISTINCT seal) FROM secure_replayed_snapshots",
        [],
        |row| row.get(0),
    )?)
}

struct Writer {
    keys: Vec<String>,
}

impl Writer {
    async fn new(device: &Device) -> Self {
        let mut keys = Vec::new();
        for handle in 0..ROWS {
            keys.push(device.add(handle, &format!("row {handle}")).await);
        }
        Self { keys }
    }
    async fn round(&self, device: &Device, round: usize, writes: usize) {
        for write in 0..writes {
            let key = &self.keys[write % self.keys.len()];
            device
                .set(
                    0,
                    key,
                    "title",
                    json!(format!("round {round} write {write}")),
                )
                .await;
        }
    }
}

async fn sync_all(devices: &[&Device]) {
    for _ in 0..2 {
        for device in devices {
            device.sync().await.expect("sync");
        }
    }
}

async fn joined(
    root: &Path,
    name: &str,
    hub: &Arc<Hub>,
    admin: &Device,
) -> Result<Device, Failure> {
    Device::join(
        &root.join(name),
        &admin.invite().await,
        Network::Owned(hub.connector(name)),
    )
    .await
}

fn plateaus(samples: &[u64]) -> bool {
    let third = samples.len() / 3;
    let middle = samples[third..2 * third].iter().max().copied().unwrap_or(0);
    let last = samples[2 * third..].iter().max().copied().unwrap_or(0);
    last <= middle + middle / 4
}

#[tokio::test(flavor = "multi_thread")]
async fn steady_writes_keep_history_bounded_on_admins_and_members() -> Result<(), Failure> {
    let root = crate::support::small_directory()?;
    let hub = Arc::new(Hub::default());
    let a = Device::create(
        &root.path().join("a"),
        Some(Network::Owned(hub.connector("a"))),
    )
    .await?;
    let b = joined(root.path(), "b", &hub, &a).await?;
    let c = joined(root.path(), "c", &hub, &a).await?;
    let devices = [&a, &b, &c];
    let writers = [
        Writer::new(&a).await,
        Writer::new(&b).await,
        Writer::new(&c).await,
    ];
    sync_all(&devices).await;
    let rounds = 12;
    let mut retained = [vec![], vec![], vec![]];
    for round in 0..rounds {
        for (index, device) in devices.iter().enumerate() {
            writers[index]
                .round(device, round, WRITES_PER_ROUND / devices.len())
                .await;
        }
        sync_all(&devices).await;
        for (index, device) in devices.iter().enumerate() {
            retained[index].push(history(device).await.retained_bytes);
        }
    }
    for (index, device) in devices.iter().enumerate() {
        let status = history(device).await;
        assert!(status.finalized_seal.is_some(), "{index}: {status:?}");
        assert_eq!(
            status.compacted_seal, status.finalized_seal,
            "device {index} compacts every seal it finalizes: {status:?}"
        );
        assert_eq!(status.failure, None, "{index}");
        assert!(status.retained_bytes < status.hard_limit_bytes);
        assert!(
            plateaus(&retained[index]),
            "device {index} retains a plateau, not linear growth: {:?}",
            retained[index]
        );
    }
    for name in ["a", "b", "c"] {
        let snapshots = seal_snapshots(&root.path().join(name))?;
        assert!(
            snapshots <= 3,
            "{name} releases seal snapshots beyond SEAL_SNAPSHOTS: {snapshots}"
        );
    }
    assert_eq!(a.items().await, b.items().await);
    assert_eq!(a.items().await, c.items().await);
    for device in devices {
        device.close().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lagging_member_catches_up_from_a_seal_base_after_routine_compaction()
-> Result<(), Failure> {
    let root = crate::support::small_directory()?;
    let hub = Arc::new(Hub::default());
    let a = Device::create(
        &root.path().join("a"),
        Some(Network::Owned(hub.connector("a"))),
    )
    .await?;
    let b = joined(root.path(), "b", &hub, &a).await?;
    let c = joined(root.path(), "c", &hub, &a).await?;
    let writer = Writer::new(&a).await;
    sync_all(&[&a, &b, &c]).await;
    c.close().await;
    for round in 0..4 {
        writer.round(&a, round, WRITES_PER_ROUND).await;
        sync_all(&[&a, &b]).await;
    }
    for device in [&a, &b] {
        let status = history(device).await;
        assert!(status.compacted_seal.is_some(), "{status:?}");
        assert_eq!(status.compacted_seal, status.finalized_seal);
    }
    let pruned = snap_pruned(&a).await;
    assert!(
        pruned,
        "routine compaction pruned history the lagging member never saw"
    );
    let c = Device::open(
        &root.path().join("c"),
        Some(Network::Owned(hub.connector("c"))),
    )
    .await?;
    common::introduce(&a, &c).await;
    for _ in 0..3 {
        c.sync().await.expect("catch up");
    }
    assert_eq!(a.items().await, c.items().await);
    c.add(200, "after catching up").await;
    sync_all(&[&c, &a, &b]).await;
    assert_eq!(a.items().await, c.items().await);
    assert_eq!(b.items().await, c.items().await);
    for device in [&a, &b, &c] {
        device.close().await;
    }
    Ok(())
}

async fn snap_pruned(device: &Device) -> bool {
    let status = device.database.retention("items").await.expect("retention");
    !status.checkpoint.pruned_prefix.is_empty()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replica_that_never_compacts_still_syncs_with_ones_that_do() -> Result<(), Failure> {
    let root = crate::support::small_directory()?;
    let hub = Arc::new(Hub::default());
    let a = Device::create(
        &root.path().join("a"),
        Some(Network::Owned(hub.connector("a"))),
    )
    .await?;
    let b = joined(root.path(), "b", &hub, &a).await?;
    let old = joined(root.path(), "old", &hub, &a).await?;
    old.database.hold_routine_compaction(true).await?;
    let devices = [&a, &b, &old];
    let writers = [
        Writer::new(&a).await,
        Writer::new(&b).await,
        Writer::new(&old).await,
    ];
    sync_all(&devices).await;
    for round in 0..4 {
        for (index, device) in devices.iter().enumerate() {
            writers[index]
                .round(device, round, WRITES_PER_ROUND / devices.len())
                .await;
        }
        sync_all(&devices).await;
    }
    let old_status = history(&old).await;
    assert!(old_status.finalized_seal.is_some());
    assert_eq!(
        old_status.compacted_seal, None,
        "the held replica behaves like a release without routine compaction"
    );
    for device in [&a, &b] {
        let status = history(device).await;
        assert_eq!(status.compacted_seal, status.finalized_seal, "{status:?}");
    }
    assert_eq!(a.items().await, old.items().await);
    assert_eq!(b.items().await, old.items().await);
    old.add(201, "from the old replica").await;
    a.add(202, "from a compacting replica").await;
    sync_all(&devices).await;
    assert_eq!(a.items().await, old.items().await);
    assert_eq!(b.items().await, old.items().await);
    for device in devices {
        device.close().await;
    }
    Ok(())
}
