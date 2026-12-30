use super::*;
use rocky_credentials::{
    SEAL_FORMAT, SealAction, SealStatement, SignedSeal,
    testing::{HistoryWork, measure_history, take_history_work},
};
use rocky_secure::TipStatement;

async fn extend(owner: &Node, count: usize) -> Result<Vec<TipStatement>, Failure> {
    let history = extend_bookmark(owner, "main", count).await?;
    let graph = owner.replica.shared_tip_graph(owner.domain().scope).await?;
    assert_eq!(
        graph.bookmark("main")?,
        Some(owner.replica.followed_tip().await)
    );
    Ok(history)
}

async fn extend_bookmark(
    owner: &Node,
    name: &str,
    count: usize,
) -> Result<Vec<TipStatement>, Failure> {
    let scope = owner.domain().scope;
    let schema = owner.domain().manifest().hash();
    let signer = owner
        .hold_chain(owner.tip_signer(scope).await?, scope)
        .await?;
    let graph = owner.replica.shared_tip_graph(scope).await?;
    let mut held = graph.bookmark(name)?;
    let mut tip = held.unwrap_or_else(|| graph.genesis());
    let mut history = Vec::new();
    for _ in 0..count {
        let seal: SignedSeal = signer.endorse(SealStatement {
            format: SEAL_FORMAT,
            scope,
            tip,
            advances: Vec::new(),
            abandoned: Vec::new(),
            action: SealAction::Continue { schema },
        })?;
        let next = seal.successor()?.ok_or("continuation")?;
        history.push(TipStatement::Seal(seal));
        history.push(Node::bookmark_move(&signer, scope, name, held, Some(next))?);
        held = Some(next);
        tip = next;
    }
    owner.replica.publish_tip_statements(&history).await?;
    Ok(history)
}

#[tokio::test]
async fn history_cost_one_candidate_and_constant_signed_bytes_per_seal() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = enrolled(&root.path().join("owner"), &hub, "owner", None).await?;
            owner.follow_main().await?;
            let scope = owner.domain().scope;
            let mut work = Vec::new();
            for seals in [10, 1000] {
                let existing = owner.replica.tip_graph(scope).await?.seals().len();
                extend(&owner, seals - existing).await?;
                let old = owner.replica.tip_graph(scope).await?;
                assert_eq!(old.seals().len(), seals);
                assert!(old.seals().iter().all(|seal| seal.link.is_some()));
                measure_history();
                owner.seal_followed(scope).await?;
                let cost = take_history_work();
                println!(
                    "history-cost seal history={seals} bytes={} graphs={}",
                    cost.statement_bytes, cost.graph_copies
                );
                work.push(cost);
                let graph = owner.replica.tip_graph(scope).await?;
                assert_eq!(graph.seals().len(), seals + 1);
                assert_eq!(
                    graph.bookmark("main")?,
                    Some(owner.replica.followed_tip().await)
                );
                assert_eq!(old.seals().len(), seals);
            }
            owner.detach().await;
            assert_eq!(work[0].statement_bytes, work[1].statement_bytes);
            assert!(work.iter().all(|cost| cost.graph_copies == 1));
            Ok(())
        })
        .await
}

async fn seal_writes(owner: &Node, count: usize) -> Result<Vec<TipStatement>, Failure> {
    let scope = owner.domain().scope;
    let mut batch = Vec::new();
    for _ in 0..count {
        let sequence = owner.replica.shared_tip_graph(scope).await?.seals().len() + 1;
        add_numbered(owner, sequence as i64).await?;
        owner.seal_followed(scope).await?;
        let graph = owner.replica.shared_tip_graph(scope).await?;
        batch.push(TipStatement::Seal(
            graph.seals().last().ok_or("seal")?.clone(),
        ));
        batch.push(TipStatement::Bookmark(
            graph.moves().last().ok_or("move")?.clone(),
        ));
    }
    Ok(batch)
}

async fn written_seals(owner: &Node, device: &Node, count: usize) -> Result<(), Failure> {
    let batch = seal_writes(owner, count).await?;
    device.replica.receive_tip_statements(&batch).await?;
    let transport = change_driven::transport(device).await?;
    device.sync_pass(&*transport, PassKind::Requested).await?;
    Ok(())
}

async fn idle(
    device: &Node,
    owner: &Node,
) -> Result<(HistoryWork, rocky_secure::HistoryCost), Failure> {
    let transport = change_driven::transport(device).await?;
    let scope = owner.domain().scope;
    let graph = owner.replica.tip_graph(scope).await?;
    assert_eq!(device.replica.tip_graph(scope).await?, graph);
    let writes = graph.seals().len();
    for node in [device, owner] {
        assert_eq!(
            listing::count(node, "items").await?,
            vec![vec![SqlValue::Integer(writes as i64)]]
        );
    }
    measure_history();
    rocky_secure::HistoryCost::take();
    let outcome = device.sync_pass(&*transport, PassKind::Requested).await?;
    let cost = rocky_secure::HistoryCost::take();
    let work = take_history_work();
    assert_eq!(outcome.status.state, SyncState::Connected);
    assert!(!outcome.retry);
    assert_eq!(device.replica.tip_graph(scope).await?, graph);
    assert_eq!(owner.replica.tip_graph(scope).await?, graph);
    println!(
        "history-cost idle seals={} moves={} graphs={}",
        graph.seals().len(),
        work.moves,
        work.graph_copies
    );
    println!(
        "history-r1 writes={writes} headers={} probes={} reads={}",
        cost.schema_headers, cost.path_probes, cost.schema_reads
    );
    assert!(cost.schema_headers >= 2 * writes);
    Ok((work, cost))
}

#[tokio::test]
async fn history_cost_whole_idle_pass_with_equal_peers() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = enrolled(&root.path().join("owner"), &hub, "owner", None).await?;
            owner.follow_main().await?;
            let device = enrolled(
                &root.path().join("device"),
                &hub,
                "device",
                Some((&owner, crate::Access::Full)),
            )
            .await?;
            listing::joined(&device, &owner).await?;
            {
                let mut settings = device.settings.lock().await;
                settings.bootstrap = None;
                settings.save(&device.replica).await?;
            }
            for node in [&owner, &device] {
                node.replica
                    .set_retention_policy(
                        node.app_scopes()[0],
                        rocky_secure::RetentionPolicy {
                            window: 128,
                            ..Default::default()
                        },
                    )
                    .await?;
                node.replica
                    .record_current_schema(
                        crate::tip_schemas::Record::new(
                            &node.declared,
                            node.declared.version,
                            rocky_core::EngineIdentity::current(),
                        )
                        .bytes()?,
                    )
                    .await?;
            }
            let mut costs = Vec::new();
            for seals in [16, 32] {
                let previous = owner
                    .replica
                    .shared_tip_graph(owner.domain().scope)
                    .await?
                    .seals()
                    .len();
                written_seals(&owner, &device, seals - previous).await?;
                costs.push(idle(&device, &owner).await?);
                written_seals(&owner, &device, 1).await?;
                costs.push(idle(&device, &owner).await?);
            }
            owner.detach().await;
            device.detach().await;
            for (_, cost) in &costs {
                assert_eq!(cost.path_probes, cost.schema_headers);
                assert_eq!(cost.schema_reads, 2);
            }
            let costs: Vec<_> = costs.into_iter().map(|(work, _)| work).collect();
            for pair in [[costs[0], costs[2]], [costs[1], costs[3]]] {
                assert!(pair[0].moves > 0);
                assert!(pair[1].moves <= 2 * pair[0].moves);
            }
            assert!(costs.iter().all(|cost| cost.graph_copies == 0));
            Ok(())
        })
        .await
}

#[tokio::test]
async fn history_cost_real_writes_are_sealed_without_walking_the_path() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = enrolled(&root.path().join("owner"), &hub, "owner", None).await?;
            owner.follow_main().await?;
            let scope = owner.domain().scope;
            let mut measurements = Vec::new();
            for writes in 1..=33 {
                add_numbered(&owner, writes as i64).await?;
                rocky_secure::HistoryCost::take();
                assert!(owner.seal_written().await?);
                let cost = rocky_secure::HistoryCost::take();
                if matches!(writes, 1 | 2 | 17 | 33) {
                    println!(
                        "history-r2 writes={writes} headers={} cut_hops={} all_hops={}",
                        cost.cut_headers, cost.cut_hops, cost.frame_hops
                    );
                }
                assert_eq!(cost.cut_headers, writes);
                let graph = owner.replica.shared_tip_graph(scope).await?;
                let seal = graph.seals().last().ok_or("seal")?;
                assert_eq!(seal.statement.advances.len(), 1);
                assert_eq!(seal.statement.advances[0].sequence, writes as u64 - 1);
                measurements.push((writes, cost));
            }
            owner.detach().await;
            for (writes, cost) in measurements {
                assert_eq!(cost.cut_hops, 0);
                assert!(cost.frame_hops <= 16 * writes, "{cost:?}");
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn history_cost_startup_releases_a_committed_migration_without_rechecking_old_rows()
-> Result<(), Failure> {
    use crate::{
        Affinity, Column, Configuration, Database, SyncMode, Table,
        database::{Install, fault},
    };
    tokio::task::LocalSet::new()
        .run_until(async {
            let directory = tempfile::tempdir()?;
            let keys = Arc::new(MemoryKeys::default());
            let root = Arc::new(crate::RootKey::generate());
            let identity: Arc<dyn crate::IdentityProvider> = Arc::new(root.identity());
            let configuration = |schema: &Schema| -> Result<_, Failure> {
                Ok(Configuration::new(directory.path(), schema)?
                    .secrets(keys.clone())
                    .identity(identity.clone())
                    .sync(SyncMode::Manual))
            };
            let v1 = configuration(&Schema::parse(SCHEMA)?)?;
            let v2 = configuration(
                &Schema::builder("sync", 2)
                    .table(
                        Table::replayed("items")
                            .column(Column::new("key", Affinity::Text).required())
                            .column(Column::new("title", Affinity::Text).required())
                            .column(Column::new("note", Affinity::Text))
                            .primary_key(["key"]),
                    )
                    .migration(2, ["UPDATE items SET note=title"])
                    .build()?,
            )?;
            let hosted =
                Database::host(&v1, Install::create(root, identity.clone()), Arc::default())
                    .await?;
            let node = hosted.node.upgrade().ok_or("created node")?;
            let scope = node.domain().scope;
            for key in 1..=8 {
                add(&node, key).await?;
                node.seal_followed(scope).await?;
            }
            drop(node);
            hosted.database.close().await?;
            fault::STOPS
                .lock()
                .map_err(|_| "poisoned fault")?
                .push((directory.path().to_owned(), fault::Stage::MigrationEndorsed));
            let stopped = Database::host(&v2, Install::Installed, Arc::default())
                .await
                .err()
                .ok_or("migration failed to stop")?;
            assert!(
                stopped.to_string().contains("MigrationEndorsed"),
                "{stopped}"
            );
            rocky_secure::HistoryCost::take();
            let recovered = Database::host(&v2, Install::Installed, Arc::default()).await?;
            let work = rocky_secure::HistoryCost::take();
            let node = recovered.node.upgrade().ok_or("recovered node")?;
            let graph = node.replica.shared_tip_graph(scope).await?;
            let rows = graph.seals().len()
                + graph.moves().len()
                + graph.openings().len()
                + graph.checkpoints().len();
            println!(
                "history-r3 rows={rows} decodes={} historic={} current={}",
                work.stored_decodes, work.historic_checks, work.current_checks
            );
            assert!(
                graph
                    .seals()
                    .iter()
                    .any(|seal| seal.statement.action == SealAction::Close)
            );
            assert_eq!(graph.openings().len(), 1);
            assert!(node.replica.staged_schema().await?.is_none());
            assert_eq!(
                read_rows(&node, "SELECT count(*) FROM items WHERE note=title").await?,
                vec![vec![SqlValue::Integer(8)]]
            );
            drop(node);
            recovered.database.close().await?;
            assert_eq!(work.current_checks, 3);
            assert_eq!(work.stored_decodes, rows);
            assert_eq!(work.historic_checks, rows);
            Ok(())
        })
        .await
}

#[tokio::test]
async fn history_cost_startup_keeps_only_one_raw_statement_in_flight() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(measure_raw_history())
        .await
}

async fn measure_raw_history() -> Result<(), Failure> {
    use crate::{Configuration, Database, SyncMode, database::Install};
    let directory = tempfile::tempdir()?;
    let root = Arc::new(crate::RootKey::generate());
    let identity: Arc<dyn crate::IdentityProvider> = Arc::new(root.identity());
    let configuration = Configuration::new(directory.path(), &Schema::parse(SCHEMA)?)?
        .secrets(Arc::new(MemoryKeys::default()))
        .identity(identity.clone())
        .sync(SyncMode::Manual);
    let mut hosted = Database::host(
        &configuration,
        Install::create(root, identity),
        Arc::default(),
    )
    .await?;
    let mut measured = Vec::new();
    let mut previous = 0;
    for writes in [8, 32] {
        let node = hosted.node.upgrade().ok_or("created node")?;
        for key in previous + 1..=writes {
            add(&node, key).await?;
            node.seal_followed(node.domain().scope).await?;
        }
        previous = writes;
        let mut after = None;
        let mut sizes = Vec::new();
        loop {
            let page = node.replica.tip_statements(after, 32).await?;
            let Some(last) = page.last() else {
                break;
            };
            after = Some(last.id()?);
            for statement in page {
                sizes.push(rocky_credentials::encode(&statement)?.len() + 32);
            }
        }
        drop(node);
        hosted.database.close().await?;
        rocky_secure::HistoryCost::take();
        hosted = Database::host(&configuration, Install::Installed, Arc::default()).await?;
        let work = rocky_secure::HistoryCost::take();
        let largest = sizes.iter().copied().max().ok_or("history")?;
        let bytes = sizes.iter().sum::<usize>();
        println!(
            "history-r4 rows={} raw_bytes={bytes} largest={largest} scans={} read={} peak={} decodes={} historic={}",
            sizes.len(),
            work.raw_scans,
            work.raw_read,
            work.peak_raw,
            work.stored_decodes,
            work.historic_checks
        );
        assert_eq!(work.stored_decodes, sizes.len().min(64));
        assert_eq!(work.historic_checks, sizes.len().min(64));
        assert_eq!(work.raw_scans, 0);
        assert!(work.raw_read <= bytes.min(64 * largest));
        measured.push((work.peak_raw, largest));
    }
    hosted.database.close().await?;
    for (peak, largest) in measured {
        assert!(
            peak <= 2 * largest,
            "{peak} raw bytes with a largest row of {largest}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn history_cost_each_migration_opening_is_checked_once_on_reopen() -> Result<(), Failure> {
    use crate::{Affinity, Column, Configuration, Database, SyncMode, Table, database::Install};
    tokio::task::LocalSet::new()
        .run_until(async {
            let directory = tempfile::tempdir()?;
            let root = Arc::new(crate::RootKey::generate());
            let identity: Arc<dyn crate::IdentityProvider> = Arc::new(root.identity());
            let keys = Arc::new(MemoryKeys::default());
            let configuration = |schema: &Schema| -> Result<_, Failure> {
                Ok(Configuration::new(directory.path(), schema)?
                    .secrets(keys.clone())
                    .identity(identity.clone())
                    .sync(SyncMode::Manual))
            };
            let v1 = configuration(&Schema::parse(SCHEMA)?)?;
            let hosted =
                Database::host(&v1, Install::create(root, identity.clone()), Arc::default())
                    .await?;
            let node = hosted.node.upgrade().ok_or("created node")?;
            let scope = node.domain().scope;
            add(&node, 1).await?;
            drop(node);
            hosted.database.close().await?;
            let mut measurements = Vec::new();
            for version in 2..=9 {
                let mut table = Table::replayed("items")
                    .column(Column::new("key", Affinity::Text).required())
                    .column(Column::new("title", Affinity::Text).required())
                    .primary_key(["key"]);
                let mut schema = Schema::builder("sync", version);
                for step in 2..=version {
                    table = table.column(Column::new(format!("note{step}"), Affinity::Text));
                    schema = schema.migration(step, [format!("UPDATE items SET note{step}=title")]);
                }
                let config = configuration(&schema.table(table).build()?)?;
                let hosted = Database::host(&config, Install::Installed, Arc::default()).await?;
                hosted.database.close().await?;
                if !matches!(version, 5 | 9) {
                    continue;
                }
                measure_history();
                let hosted = Database::host(&config, Install::Installed, Arc::default()).await?;
                let work = take_history_work();
                let node = hosted.node.upgrade().ok_or("reopened node")?;
                let count = node.replica.shared_tip_graph(scope).await?.openings().len();
                println!(
                    "history-r10 openings={count} visits={} historic={}",
                    work.opening_visits, work.historic_openings
                );
                assert_eq!(count, version as usize - 1);
                assert_eq!(
                    read_rows(
                        &node,
                        &format!("SELECT count(*) FROM items WHERE note{version}=title")
                    )
                    .await?,
                    vec![vec![SqlValue::Integer(1)]]
                );
                measurements.push((count, work));
                drop(node);
                hosted.database.close().await?;
            }
            for (count, work) in measurements {
                assert_eq!(work.opening_visits, count);
                assert_eq!(work.historic_openings, count);
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn history_cost_reopening_checks_as_much_after_3000_seals_as_after_300() -> Result<(), Failure>
{
    reopen_after_seals("side", 1, [300, 3000]).await
}

#[tokio::test]
async fn history_cost_an_opening_settles_each_missed_seal_with_the_same_work() -> Result<(), Failure>
{
    reopen_after_seals("main", 2, [50, 500]).await
}

#[tokio::test]
#[ignore = "minutes: the first opening settles thousands of unsettled seals one by one"]
async fn history_cost_reopening_after_3000_followed_seals() -> Result<(), Failure> {
    reopen_after_seals("main", 2, [300, 3000]).await
}

#[tokio::test]
async fn history_cost_a_returning_device_settles_each_written_seal_with_the_same_work()
-> Result<(), Failure> {
    return_after_seals([20, 160], 16_000).await
}

#[tokio::test]
#[ignore = "minutes: the owner writes and seals thousands of times"]
async fn history_cost_a_device_returning_after_3000_written_seals() -> Result<(), Failure> {
    return_after_seals([300, 3000], 70_000).await
}

async fn return_after_seals(sizes: [usize; 2], steps_per_seal: usize) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut measured = Vec::new();
            for seals in sizes {
                let root = tempfile::tempdir()?;
                let hub = Arc::new(Hub::default());
                let owner = enrolled(&root.path().join("owner"), &hub, "owner", None).await?;
                owner.follow_main().await?;
                let device = enrolled(
                    &root.path().join("device"),
                    &hub,
                    "device",
                    Some((&owner, crate::Access::Full)),
                )
                .await?;
                listing::joined(&device, &owner).await?;
                let mut batch = seal_writes(&owner, seals - 1).await?;
                rocky_secure::HistoryCost::take();
                batch.extend(seal_writes(&owner, 1).await?);
                let sealed = rocky_secure::HistoryCost::take();
                let transport = change_driven::transport(&device).await?;
                let steps = rocky_storage::sqlite::steps();
                let started = std::time::Instant::now();
                device.replica.receive_tip_statements(&batch).await?;
                let learned = rocky_secure::HistoryCost::take();
                device.sync_pass(&*transport, PassKind::Requested).await?;
                let elapsed = started.elapsed();
                let steps = (rocky_storage::sqlite::steps() - steps) as usize;
                let work = rocky_secure::HistoryCost::take();
                device.replica.finalize_path(owner.domain().scope).await?;
                let after_its_seal = seal_writes(&owner, 1).await?;
                device
                    .replica
                    .receive_tip_statements(&after_its_seal)
                    .await?;
                rocky_secure::HistoryCost::take();
                device.sync_pass(&*transport, PassKind::Requested).await?;
                let late = rocky_secure::HistoryCost::take();
                assert_eq!(
                    listing::count(&device, "items").await?,
                    vec![vec![SqlValue::Integer(seals as i64 + 1)]]
                );
                let visits =
                    [learned, work].map(|cost| cost.settled_visits + cost.path_visits);
                println!(
                    "history-r12 seals={seals} visits={visits:?} hops={:?} late_write_hops={} last_seal_hops={} last_seal_cut_hops={} steps={steps} sync_us={}",
                    [learned.frame_hops, work.frame_hops],
                    late.frame_hops,
                    sealed.frame_hops,
                    sealed.cut_hops,
                    elapsed.as_micros()
                );
                assert!(
                    late.frame_hops <= 32,
                    "{seals} seals: {} hops for one write that arrived after its seal",
                    late.frame_hops
                );
                measured.push((seals, visits, learned.frame_hops + work.frame_hops, steps));
                device.detach().await;
                owner.detach().await;
            }
            for (seals, visits, hops, steps) in measured {
                assert!(
                    visits.iter().sum::<usize>() <= 60 * seals,
                    "{seals} seals: {visits:?} visits"
                );
                assert!(hops <= 16 * seals, "{seals} seals: {hops} hops");
                assert!(steps <= steps_per_seal * seals, "{seals} seals: {steps} steps");
            }
            Ok(())
        })
        .await
}

async fn reopen_after_seals(
    bookmark: &str,
    openings: usize,
    sizes: [usize; 2],
) -> Result<(), Failure> {
    use crate::{Configuration, Database, SyncMode, database::Install};
    tokio::task::LocalSet::new()
        .run_until(async {
            let directory = tempfile::tempdir()?;
            let root = Arc::new(crate::RootKey::generate());
            let identity: Arc<dyn crate::IdentityProvider> = Arc::new(root.identity());
            let configuration = Configuration::new(directory.path(), &Schema::parse(SCHEMA)?)?
                .secrets(Arc::new(MemoryKeys::default()))
                .identity(identity.clone())
                .sync(SyncMode::Manual);
            let mut hosted = Database::host(
                &configuration,
                Install::create(root, identity),
                Arc::default(),
            )
            .await?;
            let mut reopened = Vec::new();
            for seals in sizes {
                let node = hosted.node.upgrade().ok_or("created node")?;
                let scope = node.domain().scope;
                let existing = node.replica.shared_tip_graph(scope).await?.seals().len();
                extend_bookmark(&node, bookmark, seals - existing).await?;
                let bytes = node.replica.history_usage().await?.tip_statements;
                drop(node);
                hosted.database.close().await?;
                for opening in 0..openings {
                    if opening > 0 {
                        hosted.database.close().await?;
                    }
                    rocky_secure::HistoryCost::take();
                    let steps = rocky_storage::sqlite::steps();
                    let started = std::time::Instant::now();
                    hosted = Database::host(&configuration, Install::Installed, Arc::default()).await?;
                    let elapsed = started.elapsed();
                    let work = rocky_secure::HistoryCost::take();
                    let steps = (rocky_storage::sqlite::steps() - steps) as usize;
                    println!(
                        "history-r11 bookmark={bookmark} opening={opening} seals={seals} bytes={bytes} scans={} read={} decodes={} historic={} blocks={} block_bytes={} settled_visits={} path_visits={} hops={} steps={steps} open_us={}",
                        work.raw_scans,
                        work.raw_read,
                        work.stored_decodes,
                        work.historic_checks,
                        work.blocks_read,
                        work.block_bytes,
                        work.settled_visits,
                        work.path_visits,
                        work.frame_hops,
                        elapsed.as_micros()
                    );
                    reopened.push((seals, bytes, work, steps));
                }
            }
            hosted.database.close().await?;
            for (seals, bytes, work, steps) in &reopened {
                assert!(
                    work.settled_visits + work.path_visits <= 60 * seals,
                    "{seals} seals: {work:?}"
                );
                assert!(work.frame_hops <= 8 * seals, "{seals} seals: {work:?}");
                assert!(*steps <= 20_000 * seals, "{seals} seals: {steps} steps");
                assert_eq!(work.raw_scans, 0);
                assert_eq!(work.stored_decodes, 64);
                assert!(work.raw_read < 64 * 4096);
                assert!((1..=1 + seals / 16).contains(&work.blocks_read));
                assert_eq!(work.block_signatures, 1);
                assert!((work.block_bytes as u64) < *bytes / 2);
            }
            assert!(
                reopened
                    .iter()
                    .all(|(_, _, work, _)| work.historic_checks == 64)
            );
            Ok(())
        })
        .await
}
