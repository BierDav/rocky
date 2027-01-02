use super::pruned_peers::{base, offered, rebootstrap, serve};
use super::*;
use crate::tests::exchange_graphs;

async fn tag(replica: &Replica, key: &str) {
    identity_insert(
        &session(replica).await,
        "INSERT INTO tags(key,label) VALUES(?,'tag')",
        vec![text(key)],
    )
    .await
    .unwrap();
}

async fn first_page(lineage: &Lineage, source: &Replica, device: &Replica, key: &PrivateKey) {
    let scope = lineage.scope("items");
    let signed = offered(source, lineage, key, scope).await;
    let id = signed.id().unwrap();
    device.begin_rebootstrap(signed).await.unwrap();
    let page = source
        .checkpoint_page(
            key.public_key(),
            &lineage.credentials(3, key),
            scope,
            id,
            None,
            4096,
        )
        .await
        .unwrap();
    assert!(page.next.is_some());
    device.stage_checkpoint_page(page).await.unwrap();
    assert!(!device.imports_directly(scope).await);
}

async fn assert_prefix(device: &Replica, scope: ResourceScope, installed: Commitment, rows: i64) {
    assert_eq!(base(device, scope).await, Some(installed));
    assert!(
        !device
            .checkpoint_status(scope)
            .await
            .unwrap()
            .pruned_prefix
            .is_empty()
    );
    assert_eq!(scalar(device, "SELECT count(*) FROM items").await, rows);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_peer_with_only_the_suffix_preserves_the_installed_prefix_across_reopen() {
    subscribed_after_finalization(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_table_subscribed_after_finalization_resumes_its_listed_replacement() {
    subscribed_after_finalization(true).await;
}

async fn subscribed_after_finalization(listed: bool) {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [host_key, archive_key, suffix_key, key] = std::array::from_fn(|_| PrivateKey::new());
    let host = open(&lineage, &dir, "host", &host_key).await;
    let archive = open(&lineage, &dir, "archive", &archive_key).await;
    let suffix = open(&lineage, &dir, "suffix", &suffix_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &host).await;
    exchange_graphs(&host, &suffix, lineage.domain).await;
    tag(&suffix, "second").await;
    insert(&suffix, "last", "suffix").await;
    let size = if listed { 100_000 } else { 1000 };
    for n in 0..8 {
        insert(&host, &n.to_string(), &n.to_string().repeat(size)).await;
    }
    seal(&lineage, &host).await;
    host.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &host).await;
    exchange_graphs(&host, &archive, lineage.domain).await;
    import_checkpoint(&lineage, &host, &archive, &archive_key, items).await;
    exchange_graphs(&host, &suffix, lineage.domain).await;
    sync(&lineage, &suffix, &host, &host_key).await;
    sync_scope(&lineage, &suffix, &host, &host_key, tags).await;
    let second = seal(&lineage, &host).await.id().unwrap();
    host.compact(lineage.domain, 0).await.unwrap();
    if listed {
        list_checkpoints(&lineage, &host).await;
    }
    for peer in [&suffix, &archive] {
        exchange_graphs(&host, peer, lineage.domain).await;
    }
    device
        .set_role(crate::RoleConfig {
            role: crate::ReplicaRole::Partial,
        })
        .await
        .unwrap();
    device.subscribe(tags).await.unwrap();
    exchange_graphs(&host, &device, lineage.domain).await;
    import_checkpoint(&lineage, &host, &device, &key, tags).await;
    device.finalize_path(lineage.domain).await.unwrap();
    assert!(
        device
            .finalized_through(lineage.domain, second)
            .await
            .unwrap()
    );
    device.subscribe(items).await.unwrap();
    let installed = import_checkpoint(&lineage, &archive, &device, &key, items).await;
    if listed {
        assert!(
            device
                .wanted_seals(lineage.domain)
                .await
                .unwrap()
                .is_empty()
        );
        let checkpoint = offered(&host, &lineage, &key, items).await.id().unwrap();
        let mut previous = 0;
        for _ in 0..6 {
            device.drop_abandoned_imports().await.unwrap();
            planning_session(&lineage, (&device, &key), (&host, &host_key), items, false).await;
            if base(&device, items).await == Some(checkpoint) {
                break;
            }
            let rows = device.imported_rows(items, checkpoint).await.unwrap();
            assert!(rows > previous, "still at {rows} rows");
            previous = rows;
        }
        assert!(previous > 0);
        assert_prefix(&device, items, checkpoint, 9).await;
        assert_eq!(titles(&device).await, titles(&host).await);
        return;
    }
    first_page(&lineage, &host, &device, &key).await;
    let progress = device.rebootstrap_progress(items).await.unwrap();
    assert_prefix(&device, items, installed, 8).await;
    assert!(
        device
            .seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .iter()
            .any(|need| need.scope == items && need.replay == crate::FrameReplay::Peers)
    );
    assert!(
        suffix
            .checkpoint_status(items)
            .await
            .unwrap()
            .pruned_prefix
            .is_empty()
    );
    assert_eq!(
        suffix
            .frontier(items)
            .await
            .unwrap()
            .logs
            .iter()
            .map(|log| log.held)
            .sum::<u64>(),
        1
    );
    rebootstrap(&lineage, (&device, &key), (&suffix, &suffix_key))
        .await
        .unwrap();
    assert_prefix(&device, items, installed, 8).await;
    assert_eq!(device.rebootstrap_progress(items).await.unwrap(), progress);
    device.close().await;
    let device = open(&lineage, &dir, "device", &key).await;
    assert_prefix(&device, items, installed, 8).await;
    sync(&lineage, &suffix, &device, &key).await;
    device.finalize_path(lineage.domain).await.unwrap();
    assert_prefix(&device, items, installed, 9).await;
    assert!(
        device
            .finalized_through(lineage.domain, second)
            .await
            .unwrap()
    );
    assert_eq!(titles(&device).await, titles(&host).await);
    assert!(
        device
            .seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_pruned_base_finalizes_and_compacts_while_a_wanted_replacement_is_staged() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [host_key, key] = std::array::from_fn(|_| PrivateKey::new());
    let host = open(&lineage, &dir, "host", &host_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let items = lineage.scope("items");
    follow_main(&lineage, &host).await;
    for n in 0..8 {
        insert(&host, &n.to_string(), &format!("{n:0>1000}")).await;
    }
    seal(&lineage, &host).await;
    host.compact(lineage.domain, 0).await.unwrap();
    exchange_graphs(&host, &device, lineage.domain).await;
    let installed = import_checkpoint(&lineage, &host, &device, &key, items).await;
    import_checkpoint(&lineage, &host, &device, &key, lineage.scope("tags")).await;
    device.finalize_path(lineage.domain).await.unwrap();
    insert(&host, "next", "sealed").await;
    let second = seal(&lineage, &host).await.id().unwrap();
    host.compact(lineage.domain, 0).await.unwrap();
    exchange_graphs(&host, &device, lineage.domain).await;
    first_page(&lineage, &host, &device, &key).await;
    device.want_seal(lineage.domain, second).await.unwrap();
    device.set_importing([items].into()).await;
    sync(&lineage, &host, &device, &key).await;
    device.drop_unneeded_import(items).await.unwrap();
    assert_prefix(&device, items, installed, 9).await;
    device.finalize_path(lineage.domain).await.unwrap();
    assert!(
        device
            .finalized_through(lineage.domain, second)
            .await
            .unwrap()
    );
    assert!(
        device
            .snapshot_page(items, None, 32)
            .await
            .unwrap()
            .complete
    );
    assert!(device.blockers().await.unwrap().is_empty());
    assert!(device.incomplete_imports().await.unwrap().is_empty());
    assert!(device.has_open_import(&[items]).await.unwrap());
    assert_eq!(
        device.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(second)
    );
    assert!(device.rebootstrap_progress(items).await.unwrap().is_some());
    let reader = PrivateKey::new();
    let available = offered(&device, &lineage, &reader, items).await;
    assert_eq!(available.statement.seal, Some(second));
    assert!(
        device
            .seal_checkpoint_offer(
                reader.public_key(),
                &lineage.credentials(3, &reader),
                items,
                second
            )
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        device
            .wanted_seals(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
    device.drop_abandoned_imports().await.unwrap();
    assert_eq!(device.rebootstrap_progress(items).await.unwrap(), None);
}

async fn alternating_peers(compact_first: bool) {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [host_key, other_key, key] = std::array::from_fn(|_| PrivateKey::new());
    let host = open(&lineage, &dir, "host", &host_key).await;
    let other = open(&lineage, &dir, "other", &other_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let items = lineage.scope("items");
    follow_main(&lineage, &host).await;
    insert(&host, "initial", "first").await;
    seal(&lineage, &host).await;
    for (peer, peer_key) in [(&device, &key), (&other, &other_key)] {
        exchange_graphs(&host, peer, lineage.domain).await;
        sync(&lineage, &host, peer, peer_key).await;
        peer.finalize_path(lineage.domain).await.unwrap();
    }
    if compact_first {
        assert!(
            device
                .compact(lineage.domain, 0)
                .await
                .unwrap()
                .compacted
                .is_some()
        );
    }
    for n in 0..7 {
        insert(&host, &n.to_string(), &"x".repeat(100_000)).await;
    }
    tag(&host, "missing").await;
    let wanted = seal(&lineage, &host).await.id().unwrap();
    for peer in [&device, &other] {
        exchange_graphs(&host, peer, lineage.domain).await;
    }
    sync(&lineage, &host, &other, &other_key).await;
    sync(&lineage, &other, &device, &key).await;
    host.compact(lineage.domain, 0).await.unwrap();
    device.want_seal(lineage.domain, wanted).await.unwrap();
    let mut previous = 0;
    for _ in 0..6 {
        let (client, server) = crate::network::link::testing::sessions(
            (&device, key.clone(), lineage.credentials(3, &key)),
            (&host, host_key.clone(), lineage.credentials(3, &host_key)),
        )
        .await
        .unwrap();
        let mut client = client.with_budget(600 * 1024);
        let (report, ()) = tokio::join!(
            async {
                let report = client
                    .pull_wanted_seals_for_scopes(&device, &[items])
                    .await
                    .unwrap();
                client.close().await.unwrap();
                report
            },
            serve(server, &host)
        );
        assert!(report.failed.is_empty(), "{report:?}");
        if !report.exhausted {
            break;
        }
        let progress = device.rebootstrap_progress(items).await.unwrap();
        let (checkpoint, Some(_), false) = progress.unwrap() else {
            panic!("no page")
        };
        let downloaded = device.imported_rows(items, checkpoint).await.unwrap();
        assert!(downloaded > previous);
        previous = downloaded;
        sync(&lineage, &other, &device, &key).await;
        device.drop_unneeded_import(items).await.unwrap();
        device.drop_abandoned_imports().await.unwrap();
        assert_eq!(device.rebootstrap_progress(items).await.unwrap(), progress);
    }
    assert!(previous > 0);
    assert!(
        !device
            .seal_pull_scopes(lineage.domain, wanted)
            .await
            .unwrap()
            .contains(&items)
    );
    sync_scope(&lineage, &host, &device, &key, lineage.scope("tags")).await;
    device.finalize_path(lineage.domain).await.unwrap();
    assert!(
        device
            .finalized_through(lineage.domain, wanted)
            .await
            .unwrap()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn alternating_peers_resume_the_wanted_table_while_another_table_is_missing() {
    alternating_peers(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn alternating_peers_resume_a_wanted_table_after_an_earlier_compaction() {
    alternating_peers(true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn random_page_interruptions_between_seals_leave_both_tables_recoverable() {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    let mut random = StdRng::seed_from_u64(0x5ea1_2629);
    let lineage = Lineage::pinned(50);
    let dir = Scratch::new().await;
    let [writer, full_key, suffix_key, key] =
        [51, 52, 53, 54].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let source = open(&lineage, &dir, "source", &writer).await;
    let full = open(&lineage, &dir, "full", &full_key).await;
    let suffix = open(&lineage, &dir, "suffix", &suffix_key).await;
    let mut device = open(&lineage, &dir, "device", &key).await;
    let tables = [lineage.scope("items"), lineage.scope("tags")];
    follow_main(&lineage, &source).await;
    for peer in [&full, &suffix, &device] {
        exchange_graphs(&source, peer, lineage.domain).await;
    }
    for scope in tables {
        source
            .set_retention_policy(
                scope,
                crate::RetentionPolicy {
                    copies: 0,
                    window: 0,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
    for n in 0..14 {
        let title = format!("{n:0>1500}");
        insert(&source, &n.to_string(), &title).await;
        tag(&source, &title).await;
    }
    let first = seal(&lineage, &source).await.id().unwrap();
    for scope in tables {
        sync_scope(&lineage, &source, &full, &full_key, scope).await;
    }
    full.finalize_path(lineage.domain).await.unwrap();
    assert!(full.finalized_through(lineage.domain, first).await.unwrap());
    source.compact(lineage.domain, 0).await.unwrap();
    exchange_graphs(&source, &device, lineage.domain).await;
    sync(&lineage, &full, &device, &key).await;
    for scope in tables {
        assert!(
            !source
                .checkpoint_status(scope)
                .await
                .unwrap()
                .pruned_prefix
                .is_empty()
        );
        assert!(
            full.checkpoint_status(scope)
                .await
                .unwrap()
                .pruned_prefix
                .is_empty()
        );
        let signed = offered(&source, &lineage, &key, scope).await;
        device.begin_rebootstrap(signed).await.unwrap();
    }
    let credentials = lineage.credentials(3, &key);
    let mut last = first;
    for round in 0..4 {
        let mut order = tables;
        if random.random() {
            order.reverse();
        }
        for scope in order {
            for _ in 0..random.random_range(1..=3) {
                let Some((id, cursor, false)) = device.rebootstrap_progress(scope).await.unwrap()
                else {
                    break;
                };
                let page = source
                    .checkpoint_page(key.public_key(), &credentials, scope, id, cursor, 4096)
                    .await
                    .unwrap();
                device.stage_checkpoint_page(page).await.unwrap();
            }
            if random.random() {
                device.close().await;
                device = open(&lineage, &dir, "device", &key).await;
            }
        }
        insert(&suffix, &format!("extra{round}"), "later").await;
        tag(&suffix, &format!("later{round}")).await;
        exchange_graphs(&full, &suffix, lineage.domain).await;
        for scope in order {
            sync_scope(&lineage, &suffix, &full, &full_key, scope).await;
        }
        last = seal(&lineage, &full).await.id().unwrap();
        for peer in [&device, &source, &suffix] {
            exchange_graphs(&full, peer, lineage.domain).await;
        }
        sync_scope(&lineage, &suffix, &device, &key, order[0]).await;
        device.drop_abandoned_imports().await.unwrap();
        device.finalize_path(lineage.domain).await.unwrap();
    }
    let tags = tables[1];
    {
        let (mut client, server) = crate::network::link::testing::sessions(
            (&device, key.clone(), lineage.credentials(3, &key)),
            (&source, writer.clone(), lineage.credentials(3, &writer)),
        )
        .await
        .unwrap();
        let (result, ()) = tokio::join!(
            async {
                let result = client.rebootstrap(&device, tags, 4096).await;
                client.close().await.unwrap();
                result
            },
            serve(server, &source)
        );
        result.unwrap();
    }
    for scope in tables {
        sync_scope(&lineage, &suffix, &device, &key, scope).await;
    }
    let (mut client, server) = crate::network::link::testing::sessions(
        (&device, key.clone(), lineage.credentials(3, &key)),
        (&full, full_key.clone(), lineage.credentials(3, &full_key)),
    )
    .await
    .unwrap();
    let ((), ()) = tokio::join!(
        async {
            client.pull_placements(&device).await.unwrap();
            client.close().await.unwrap();
        },
        serve(server, &full)
    );
    device.finalize_path(lineage.domain).await.unwrap();
    assert!(
        device
            .finalized_through(lineage.domain, last)
            .await
            .unwrap(),
        "{:?} {:?}",
        device.compaction_status(lineage.domain).await.unwrap(),
        device.blockers().await.unwrap()
    );
    device.drop_abandoned_imports().await.unwrap();
    assert_eq!(titles(&device).await, titles(&full).await);
    let sql = "SELECT key,label FROM tags ORDER BY key";
    assert_eq!(select(&device, sql).await, select(&full, sql).await);
    for scope in tables {
        assert!(
            device
                .snapshot_page(scope, None, 32)
                .await
                .unwrap()
                .complete
        );
        assert!(device.rebootstrap_progress(scope).await.unwrap().is_none());
    }
}

pub(super) async fn planning_session(
    lineage: &Lineage,
    (device, key): (&Replica, &PrivateKey),
    (source, source_key): (&Replica, &PrivateKey),
    scope: ResourceScope,
    wanted: bool,
) -> usize {
    let (client, mut server) = crate::network::link::testing::sessions(
        (device, key.clone(), lineage.credentials(3, key)),
        (
            source,
            source_key.clone(),
            lineage.credentials(3, source_key),
        ),
    )
    .await
    .unwrap();
    let mut client = client.with_budget(600 * 1024);
    let ((), pages) = tokio::join!(
        async {
            let report = if wanted {
                client.pull_wanted_seals_for_scopes(device, &[scope]).await
            } else {
                client.rebootstrap_scopes_at_seals(device, &[scope]).await
            }
            .unwrap();
            assert!(report.failed.is_empty(), "{report:?}");
            client.close().await.unwrap();
        },
        server.serve_counting_pages(source)
    );
    pages
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Schedule {
    Alternating,
    Disconnect,
    Grouped,
    AcrossBatches,
    Control,
}
async fn competing_offers(wanted: bool, schedule: Schedule) {
    let mut lineage = Lineage::pinned(190);
    let dir = Scratch::new().await;
    let [a_key, b_key, key] = [191, 192, 193].map(|n| PrivateKey::from_bytes(&[n; 32]));
    if !wanted {
        lineage.only_reads = Some((key.public_key(), "items"));
    }
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &a).await;
    let (rows, size) = match schedule {
        Schedule::Control | Schedule::Grouped => (6, 28_000),
        Schedule::AcrossBatches => (20, 70_000),
        _ => (7, 100_000),
    };
    for n in 0..rows {
        insert(&a, &n.to_string(), &"x".repeat(size)).await;
    }
    tag(&a, "one").await;
    let seal = seal(&lineage, &a).await.id().unwrap();
    exchange_graphs(&a, &b, lineage.domain).await;
    for scope in [items, tags] {
        sync_scope(&lineage, &a, &b, &b_key, scope).await;
    }
    for source in [&a, &b] {
        assert_eq!(
            source.compact(lineage.domain, 0).await.unwrap().compacted,
            Some(seal)
        );
        list_checkpoints(&lineage, source).await;
        exchange_graphs(source, &device, lineage.domain).await;
    }
    let first = offered(&a, &lineage, &key, items).await.id().unwrap();
    let second = offered(&b, &lineage, &key, items).await.id().unwrap();
    assert_ne!(first, second);
    if schedule == Schedule::Control {
        let mut left = offered(&a, &lineage, &key, items).await.statement;
        let right = offered(&b, &lineage, &key, items).await.statement;
        assert_ne!(left.handles, right.handles);
        left.handles = right.handles;
        assert_eq!(left, right);
        let mut cuts = Vec::new();
        for (source, id, quota) in [
            (&a, first, 248 * 1024),
            (&b, second, 248 * 1024),
            (&b, second, 40 * 1024),
        ] {
            let page = source
                .checkpoint_page(
                    key.public_key(),
                    &lineage.credentials(3, &key),
                    items,
                    id,
                    None,
                    quota,
                )
                .await
                .unwrap();
            cuts.push(page.next.unwrap());
        }
        assert_eq!(cuts[0], cuts[1]);
        assert_ne!(cuts[0], cuts[2]);
    }
    if wanted {
        sync(&lineage, &a, &device, &key).await;
        device.want_seal(lineage.domain, seal).await.unwrap();
        assert!(
            device
                .seal_pull_scopes(lineage.domain, seal)
                .await
                .unwrap()
                .contains(&items)
        );
    } else {
        import_checkpoint(&lineage, &a, &device, &key, tags).await;
    }
    let mut sessions = 0;
    for pass in 0..10 {
        let from_a = match schedule {
            Schedule::Alternating => pass % 2 == 0,
            Schedule::Disconnect => pass == 0,
            Schedule::Grouped => matches!(pass % 4, 0 | 3),
            Schedule::AcrossBatches => pass < 9,
            Schedule::Control => true,
        };
        let source = if from_a { (&a, &a_key) } else { (&b, &b_key) };
        planning_session(&lineage, (&device, &key), source, items, wanted).await;
        sessions += 1;
        if pass == 0 {
            assert!(
                matches!(device.rebootstrap_progress(items).await.unwrap(), Some((id, Some(_), false)) if id == first)
            );
        }
        if !device
            .seal_pull_scopes(lineage.domain, seal)
            .await
            .unwrap()
            .contains(&items)
            && !device.imports_directly(items).await
        {
            break;
        }
    }
    assert!(
        device.rebootstrap_progress(items).await.unwrap().is_none(),
        "a download must finish"
    );
    assert!(
        !device
            .seal_pull_scopes(lineage.domain, seal)
            .await
            .unwrap()
            .contains(&items)
    );
    if matches!(schedule, Schedule::Control | Schedule::Grouped) {
        assert_eq!(sessions, 2);
    }
    if !wanted {
        let expected = if matches!(schedule, Schedule::Control)
            || (schedule == Schedule::Alternating && sessions % 2 == 1)
        {
            first
        } else {
            second
        };
        assert_eq!(base(&device, items).await, Some(expected));
        let source = if expected == second {
            (&b, &b_key)
        } else {
            (&a, &a_key)
        };
        planning_session(&lineage, (&device, &key), source, items, false).await;
        assert_eq!(titles(&device).await, titles(&a).await);
        device.close().await;
        verify_relay(&lineage, &dir, &key, items, seal, expected).await;
    }
}

async fn verify_relay(
    lineage: &Lineage,
    dir: &Scratch,
    key: &PrivateKey,
    items: ResourceScope,
    seal: Commitment,
    expected: Commitment,
) {
    let device = open(lineage, dir, "device", key).await;
    let next_key = PrivateKey::from_bytes(&[202; 32]);
    let next = open(lineage, dir, "next", &next_key).await;
    exchange_graphs(&device, &next, lineage.domain).await;
    let credentials = lineage.credentials(3, &next_key);
    device
        .admit_peer(
            next_key.public_key(),
            &credentials,
            next.followed_tip().await,
        )
        .await
        .unwrap();
    let exact = device
        .requested_seal_checkpoint(next_key.public_key(), &credentials, items, seal)
        .await
        .unwrap();
    let ordinary = device
        .checkpoint_offer(next_key.public_key(), &credentials, items)
        .await
        .unwrap();
    assert_eq!(
        (
            exact.map(|signed| signed.id().unwrap()),
            ordinary.as_ref().map(|signed| signed.id().unwrap())
        ),
        (Some(expected), Some(expected))
    );
    let mut first = device
        .checkpoint_page(
            next_key.public_key(),
            &credentials,
            items,
            expected,
            None,
            248 * 1024,
        )
        .await
        .unwrap();
    let foreign = first.source.is_some();
    if foreign && next.rebootstrap_progress(items).await.unwrap().is_none() {
        next.begin_rebootstrap(ordinary.unwrap()).await.unwrap();
        let mut wrong = first.clone();
        wrong.origin = expected;
        assert!(next.stage_checkpoint_page(wrong).await.is_err());
        first.source = None;
        assert!(next.stage_checkpoint_page(first).await.is_err());
        assert_eq!(next.imported_rows(items, expected).await.unwrap(), 0);
    }
    let (mut client, mut server) = crate::network::link::testing::sessions(
        (&next, next_key.clone(), credentials),
        (&device, key.clone(), lineage.credentials(3, key)),
    )
    .await
    .unwrap();
    tokio::join!(
        async {
            let report = client.rebootstrap(&next, items, 248 * 1024).await.unwrap();
            assert_eq!(report.checkpoint, expected);
            client.close().await.unwrap();
        },
        server.serve_counting_pages(&device)
    );
    if foreign {
        assert_eq!(server.sent_counts.checkpoint_origins, 1);
    }
    assert_eq!(next.scope_base_seal(items).await, Some(seal));
    let query = "SELECT key,title,note FROM items ORDER BY key";
    assert_eq!(select(&next, query).await, select(&device, query).await);
    next.close().await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn alternating_signers_finish_the_same_wanted_seal() {
    competing_offers(true, Schedule::Alternating).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn alternating_signers_finish_the_same_listed_repair() {
    competing_offers(false, Schedule::Alternating).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_alternate_signer_takes_over_when_the_first_disappears() {
    competing_offers(true, Schedule::Disconnect).await;
    competing_offers(false, Schedule::Disconnect).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn successive_automatic_seal_requests_do_not_displace_a_completed_table_each_pass() {
    successive_seals(Requests::Automatic).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_explicit_request_for_an_earlier_seal_survives_a_newer_automatic_request() {
    successive_seals(Requests::Explicit).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn partial_archives_resume_independently_of_repairs_after_reopening() {
    successive_seals(Requests::Partial).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_displaced_download_doubles_the_sessions_without_progress() {
    successive_seals(Requests::Displaced).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Requests {
    Automatic,
    Explicit,
    Partial,
    Displaced,
}
async fn successive_seals(requests: Requests) {
    let explicit = matches!(requests, Requests::Explicit | Requests::Partial);
    let lineage = Lineage::pinned(198);
    let dir = Scratch::new().await;
    let [host_key, archive_key, key] = [199, 200, 201].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let host = open(&lineage, &dir, "host", &host_key).await;
    let archive = open(&lineage, &dir, "archive", &archive_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let items = lineage.scope("items");
    follow_main(&lineage, &host).await;
    tag(&host, "known").await;
    sync_scope(&lineage, &host, &device, &key, lineage.scope("tags")).await;
    insert(&host, "initial", "row").await;
    tag(&host, "missing").await;
    let initial = seal(&lineage, &host).await.id().unwrap();
    host.compact(lineage.domain, 0).await.unwrap();
    exchange_graphs(&host, &device, lineage.domain).await;
    import_checkpoint(&lineage, &host, &device, &key, items).await;
    if matches!(requests, Requests::Partial | Requests::Displaced) {
        for n in 0..6 {
            insert(&host, &n.to_string(), &"x".repeat(28_000)).await;
        }
    }
    insert(&host, "second", "row").await;
    let first = seal(&lineage, &host).await.id().unwrap();
    sync(&lineage, &host, &device, &key).await;
    assert!(
        device
            .wanted_seals(lineage.domain)
            .await
            .unwrap()
            .contains(&first)
    );
    host.compact(lineage.domain, 0).await.unwrap();
    exchange_graphs(&host, &archive, lineage.domain).await;
    import_checkpoint(&lineage, &host, &archive, &archive_key, items).await;
    if explicit {
        device.want_seal(lineage.domain, first).await.unwrap();
    }
    device.close().await;
    let device = open(&lineage, &dir, "device", &key).await;
    insert(&host, "third", "row").await;
    let second = seal(&lineage, &host).await.id().unwrap();
    sync(&lineage, &host, &device, &key).await;
    host.compact(lineage.domain, 0).await.unwrap();
    exchange_graphs(&host, &archive, lineage.domain).await;
    assert!(
        device
            .wanted_seals(lineage.domain)
            .await
            .unwrap()
            .contains(&second)
    );
    assert_eq!(
        device
            .wanted_seals(lineage.domain)
            .await
            .unwrap()
            .contains(&first),
        explicit
    );
    let mut device = device;
    if requests == Requests::Displaced {
        let older = offered(&archive, &lineage, &key, items).await;
        let newer = offered(&host, &lineage, &key, items).await;
        for (index, (source, current, other)) in [
            (&archive, &older, &newer),
            (&host, &newer, &older),
            (&archive, &older, &newer),
        ]
        .into_iter()
        .enumerate()
        {
            device.begin_seal_pull(current.clone()).await.unwrap();
            let page = source
                .checkpoint_page(
                    key.public_key(),
                    &lineage.credentials(3, &key),
                    items,
                    current.id().unwrap(),
                    None,
                    248 * 1024,
                )
                .await
                .unwrap();
            device.stage_checkpoint_page(page).await.unwrap();
            for attempt in 0..(1 << index) {
                for _ in 0..2 {
                    assert!(
                        device
                            .defer_competing_checkpoint(other, [attempt; 32])
                            .await
                            .unwrap()
                    );
                }
            }
            device.close().await;
            device = open(&lineage, &dir, "device", &key).await;
            assert!(
                !device
                    .defer_competing_checkpoint(other, [9; 32])
                    .await
                    .unwrap()
            );
        }
        return;
    }
    if requests == Requests::Partial {
        device.want_seal(lineage.domain, initial).await.unwrap();
        assert!(
            device
                .wanted_seals(lineage.domain)
                .await
                .unwrap()
                .contains(&initial)
        );
        assert!(
            device
                .seal_pull_scopes(lineage.domain, initial)
                .await
                .unwrap()
                .is_empty()
        );
    }
    let mut pages = Vec::new();
    let passes = if requests == Requests::Partial { 3 } else { 2 };
    for pass in 0..passes {
        for source in [(&archive, &archive_key), (&host, &host_key)] {
            pages.push(planning_session(&lineage, (&device, &key), source, items, true).await);
        }
        if pass == 0 {
            device.close().await;
            device = open(&lineage, &dir, "device", &key).await;
        }
    }
    if explicit {
        assert_eq!(pages[0], 1);
        for id in [first, second] {
            assert!(
                device
                    .wanted_seals(lineage.domain)
                    .await
                    .unwrap()
                    .contains(&id)
            );
        }
    }
    assert!(pages[1] > 0, "{pages:?}");
    assert!(
        device
            .seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .iter()
            .any(|need| need.scope == lineage.scope("tags")),
        "{pages:?}"
    );
    if requests == Requests::Partial {
        assert_eq!(&pages[..4], &[1, 1, 1, 1], "{pages:?}");
    }
    assert_eq!(&pages[pages.len() - 2..], &[0, 0], "{pages:?}");
    if explicit {
        assert!(
            !device
                .seal_pull_scopes(lineage.domain, first)
                .await
                .unwrap()
                .contains(&items)
        );
    }
    assert!(
        !device
            .seal_pull_scopes(lineage.domain, second)
            .await
            .unwrap()
            .contains(&items)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn grouped_signers_complete_a_two_session_want() {
    competing_offers(true, Schedule::Control).await;
    competing_offers(true, Schedule::Grouped).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn grouped_signers_complete_a_two_session_repair() {
    competing_offers(false, Schedule::Control).await;
    competing_offers(false, Schedule::Grouped).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_relay_resumes_inside_its_stored_signed_page_after_a_quota_change() {
    let mut lineage = Lineage::pinned(194);
    let dir = Scratch::new().await;
    let [writer_key, relay_key, key] = [195, 196, 197].map(|n| PrivateKey::from_bytes(&[n; 32]));
    lineage.only_reads = Some((key.public_key(), "items"));
    let writer = open(&lineage, &dir, "writer", &writer_key).await;
    let relay = open(&lineage, &dir, "relay", &relay_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let items = lineage.scope("items");
    follow_main(&lineage, &writer).await;
    for n in 0..6 {
        insert(&writer, &n.to_string(), &"x".repeat(28_000)).await;
    }
    let sealed = seal(&lineage, &writer).await.id().unwrap();
    writer.compact(lineage.domain, 0).await.unwrap();
    for target in [&relay, &device] {
        exchange_graphs(&writer, target, lineage.domain).await;
    }
    let id = import_checkpoint(&lineage, &writer, &relay, &relay_key, items).await;
    device
        .begin_rebootstrap(offered(&writer, &lineage, &key, items).await)
        .await
        .unwrap();
    let credentials = lineage.credentials(3, &key);
    let page = writer
        .checkpoint_page(key.public_key(), &credentials, items, id, None, 40 * 1024)
        .await
        .unwrap();
    let mut after = page.next;
    device.stage_checkpoint_page(page).await.unwrap();
    device.close().await;
    let device = open(&lineage, &dir, "device", &key).await;
    let signed = offered(&relay, &lineage, &key, items).await;
    assert_eq!(signed.id().unwrap(), id);
    while after.is_some() {
        let page = relay
            .checkpoint_page(key.public_key(), &credentials, items, id, after, 248 * 1024)
            .await
            .unwrap();
        after = page.next;
        device.stage_checkpoint_page(page).await.unwrap();
    }
    device.finish_rebootstrap(items).await.unwrap();
    assert_eq!(titles(&device).await, titles(&writer).await);
    device.close().await;
    verify_relay(&lineage, &dir, &key, items, sealed, id).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn losing_the_link_before_a_replacements_first_page_keeps_the_prior_cursor() {
    interrupted_replacement(true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn exhausting_the_budget_before_a_replacements_first_page_keeps_the_prior_cursor() {
    interrupted_replacement(false).await;
}

async fn interrupted_replacement(disconnect: bool) {
    let lineage = Lineage::pinned(206);
    let dir = Scratch::new().await;
    let [host_key, archive_key, mid_key, key] =
        [207, 208, 209, 210].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let host = open(&lineage, &dir, "host", &host_key).await;
    let archive = open(&lineage, &dir, "archive", &archive_key).await;
    let middle = open(&lineage, &dir, "middle", &mid_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &host).await;
    insert(&host, "old", "base").await;
    seal(&lineage, &host).await;
    host.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &host).await;
    exchange_graphs(&host, &archive, lineage.domain).await;
    import_checkpoint(&lineage, &host, &archive, &archive_key, items).await;
    for n in 0..6 {
        insert(&host, &n.to_string(), &"x".repeat(28_000)).await;
    }
    tag(&host, "known").await;
    seal(&lineage, &host).await;
    host.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &host).await;
    exchange_graphs(&host, &middle, lineage.domain).await;
    let large = import_checkpoint(&lineage, &host, &middle, &mid_key, items).await;
    super::super::generations::write(&host, "UPDATE items SET title='small'").await;
    tag(&host, "recent").await;
    let final_seal = seal(&lineage, &host).await.id().unwrap();
    host.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &host).await;
    device
        .set_role(crate::RoleConfig {
            role: crate::ReplicaRole::Partial,
        })
        .await
        .unwrap();
    device.subscribe(tags).await.unwrap();
    for peer in [&device, &middle, &archive] {
        exchange_graphs(&host, peer, lineage.domain).await;
    }
    import_checkpoint(&lineage, &host, &device, &key, tags).await;
    device.finalize_path(lineage.domain).await.unwrap();
    assert!(
        device
            .finalized_through(lineage.domain, final_seal)
            .await
            .unwrap()
    );
    device.subscribe(items).await.unwrap();
    import_checkpoint(&lineage, &archive, &device, &key, items).await;
    let small = offered(&host, &lineage, &key, items).await.id().unwrap();
    let needs = device.seal_rebootstraps(lineage.domain).await.unwrap();
    assert!(
        needs.iter().any(|need| need.scope == items
            && need.listed.contains(&large)
            && need.listed.contains(&small)),
        "{needs:?}"
    );
    let from_middle = (&middle, &mid_key);
    assert_eq!(
        planning_session(&lineage, (&device, &key), from_middle, items, false).await,
        1
    );
    let before = device.rebootstrap_progress(items).await.unwrap();
    assert!(matches!(before,Some((id,Some(_),false)) if id==large));
    assert_eq!(
        planning_session(&lineage, (&device, &key), (&host, &host_key), items, false).await,
        0
    );
    let (client, server) = crate::network::link::testing::sessions(
        (&device, key.clone(), lineage.credentials(3, &key)),
        (&host, host_key.clone(), lineage.credentials(3, &host_key)),
    )
    .await
    .unwrap();
    let mut client = client.with_budget(if disconnect { 600 * 1024 } else { 200 * 1024 });
    client.disconnect_before_pull = disconnect;
    let scopes = [items];
    let result = tokio::select! {
        result = client.rebootstrap_scopes_at_seals(&device,&scopes) => result,
        () = serve(server,&host) => panic!("worker ended first"),
    };
    if disconnect {
        assert!(
            matches!(result,Err(Error::Application(ref cause)) if cause.is::<crate::network::link::LinkEnded>()),
            "{result:?}"
        );
    } else {
        assert!(result.unwrap().exhausted);
    }
    drop(client);
    device.drop_abandoned_imports().await.unwrap();
    device.close().await;
    let device = open(&lineage, &dir, "device", &key).await;
    let retained = device.rebootstrap_progress(items).await.unwrap();
    planning_session(&lineage, (&device, &key), from_middle, items, false).await;
    assert_eq!(
        (retained, base(&device, items).await),
        (before, Some(large))
    );
    planning_session(&lineage, (&device, &key), (&host, &host_key), items, false).await;
    assert_eq!(base(&device, items).await, Some(small));
    assert_eq!(titles(&device).await, titles(&host).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_page_origin_is_sent_once_across_staging_batches() {
    competing_offers(false, Schedule::AcrossBatches).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn relay_pages_fit_with_a_full_list_of_sealed_outcomes() {
    let mut lineage = Lineage::pinned(221);
    let dir = Scratch::new().await;
    let [a_key, b_key, key] = [222, 223, 224].map(|n| PrivateKey::from_bytes(&[n; 32]));
    lineage.only_reads = Some((key.public_key(), "items"));
    let a = open(&lineage, &dir, "a", &a_key).await;
    let b = open(&lineage, &dir, "b", &b_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let items = lineage.scope("items");
    follow_main(&lineage, &a).await;
    exchange_graphs(&a, &b, lineage.domain).await;
    for n in 0..crate::MAX_SEALED_OUTCOMES {
        let row = n.to_string();
        insert(&a, &row, "a").await;
        insert(&b, &row, "b").await;
        if (n + 1) % 16 == 0 {
            sync(&lineage, &b, &a, &a_key).await;
            sync(&lineage, &a, &b, &b_key).await;
        }
    }
    super::super::generations::write(&a, "DELETE FROM items WHERE key NOT IN ('0','1','2','3')")
        .await;
    for n in 0..4 {
        update(&a, &n.to_string(), &"x".repeat(113 * 1024)).await;
        session(&a)
            .await
            .run(
                "UPDATE items SET note=? WHERE key=?",
                vec![text(&"y".repeat(112 * 1024)), text(&n.to_string())],
            )
            .await
            .unwrap();
    }
    let sealed = seal(&lineage, &a).await.id().unwrap();
    sync(&lineage, &a, &b, &b_key).await;
    for source in [&a, &b] {
        assert_eq!(
            source.compact(lineage.domain, 0).await.unwrap().compacted,
            Some(sealed)
        );
        list_checkpoints(&lineage, source).await;
        exchange_graphs(source, &device, lineage.domain).await;
    }
    let first = offered(&a, &lineage, &key, items).await;
    let last = offered(&b, &lineage, &key, items).await;
    for offer in [&first, &last] {
        assert_eq!(
            offer.statement.outcomes.listed.len(),
            crate::MAX_SEALED_OUTCOMES
        );
        assert_eq!(offer.statement.rows.count, 4);
    }
    let first_id = first.id().unwrap();
    let last_id = last.id().unwrap();
    assert_ne!(first_id, last_id);
    let statement_size = first.to_bytes().unwrap().len();
    let quota = 248 * 1024;
    assert!(statement_size < quota);
    device.begin_rebootstrap(first).await.unwrap();
    let credentials = lineage.credentials(3, &key);
    let mut cursor = None;
    for _ in 0..2 {
        let page = a
            .checkpoint_page(
                key.public_key(),
                &credentials,
                items,
                first_id,
                cursor,
                quota,
            )
            .await
            .unwrap();
        let size = encode(&page).unwrap().len();
        assert!(
            size <= quota && size + statement_size > quota,
            "{size} + {statement_size}"
        );
        cursor = page.next;
        assert!(cursor.is_some());
        device.stage_checkpoint_page(page).await.unwrap();
    }
    let (mut client, mut server) = crate::network::link::testing::sessions(
        (&device, key.clone(), credentials),
        (&b, b_key.clone(), lineage.credentials(3, &b_key)),
    )
    .await
    .unwrap();
    tokio::join!(
        async {
            let report = client.rebootstrap(&device, items, quota).await.unwrap();
            assert_eq!(report.checkpoint, last_id);
            client.close().await.unwrap();
        },
        server.serve_counting_pages(&b)
    );
    assert_eq!(server.sent_counts.checkpoint_pages, 2);
    let query = "SELECT key,title,note FROM items ORDER BY key";
    assert_eq!(select(&device, query).await, select(&b, query).await);
    device.close().await;
    let device = open(&lineage, &dir, "device", &key).await;
    let next_key = PrivateKey::from_bytes(&[202; 32]);
    let next = open(&lineage, &dir, "next", &next_key).await;
    exchange_graphs(&device, &next, lineage.domain).await;
    let (mut client, server) = crate::network::link::testing::sessions(
        (&next, next_key.clone(), lineage.credentials(3, &next_key)),
        (&device, key.clone(), lineage.credentials(3, &key)),
    )
    .await
    .unwrap();
    let (result, ()) = tokio::join!(
        async {
            let result = client.rebootstrap(&next, items, quota).await;
            drop(client);
            result
        },
        server.serve_until_origin(&device)
    );
    assert!(
        matches!(&result, Err(Error::Io(_)) | Err(Error::Closed))
            || matches!(&result,Err(Error::Application(cause)) if cause.is::<crate::network::link::LinkEnded>()),
        "{result:?}"
    );
    assert_eq!(next.imported_rows(items, last_id).await.unwrap(), 0);
    assert_eq!(
        next.rebootstrap_progress(items).await.unwrap(),
        Some((last_id, None, false))
    );
    next.close().await;
    let next = open(&lineage, &dir, "next", &next_key).await;
    let (mut client, server) = crate::network::link::testing::sessions(
        (&next, next_key.clone(), lineage.credentials(3, &next_key)),
        (&device, key.clone(), lineage.credentials(3, &key)),
    )
    .await
    .unwrap();
    let mut server =
        server.with_budget(last.to_bytes().unwrap().len() + statement_size + 300 * 1024);
    tokio::join!(
        async {
            let partial = client
                .bootstrap_scope(&next, items, quota)
                .await
                .unwrap()
                .unwrap();
            assert!(partial.catch_up.exhausted && partial.rebootstrap.is_none());
            client.close().await.unwrap();
        },
        server.serve_counting_pages(&device)
    );
    assert_eq!(server.sent_counts.checkpoint_pages, 1);
    assert_eq!(server.sent_counts.checkpoint_origins, 1);
    assert_eq!(next.imported_rows(items, last_id).await.unwrap(), 1);
    next.close().await;
    let next = open(&lineage, &dir, "next", &next_key).await;
    assert_eq!(next.imported_rows(items, last_id).await.unwrap(), 1);
    next.close().await;
    device.close().await;
    verify_relay(&lineage, &dir, &key, items, sealed, last_id).await;
    let next = open(&lineage, &dir, "next", &next_key).await;
    let final_key = PrivateKey::from_bytes(&[225; 32]);
    let final_device = open(&lineage, &dir, "final", &final_key).await;
    exchange_graphs(&next, &final_device, lineage.domain).await;
    let (mut client, mut server) = crate::network::link::testing::sessions(
        (
            &final_device,
            final_key.clone(),
            lineage.credentials(3, &final_key),
        ),
        (&next, next_key.clone(), lineage.credentials(3, &next_key)),
    )
    .await
    .unwrap();
    tokio::join!(
        async {
            let report = client
                .rebootstrap(&final_device, items, quota)
                .await
                .unwrap();
            assert_eq!(report.checkpoint, last_id);
            client.close().await.unwrap();
        },
        server.serve_counting_pages(&next)
    );
    assert_eq!(server.sent_counts.checkpoint_origins, 1);
    assert_eq!(server.sent_counts.checkpoint_pages, 4);
    assert_eq!(select(&final_device, query).await, select(&b, query).await);
    assert_eq!(final_device.scope_base_seal(items).await, Some(sealed));
}

struct MixedRelay {
    lineage: Lineage,
    _dir: Scratch,
    keys: [PrivateKey; 4],
    b: Replica,
    relay: Replica,
    next: Replica,
    earlier: (crate::SignedCheckpoint, crate::CheckpointPage),
    mixed: Commitment,
}

async fn relay_with_pages_of_two_signers(seed: u8) -> MixedRelay {
    const ONE_ROW: usize = 40 * 1024;
    let mut lineage = Lineage::pinned(seed);
    let dir = Scratch::new().await;
    let keys = [1, 2, 3, 4].map(|n| PrivateKey::from_bytes(&[seed + n; 32]));
    let [a_key, b_key, relay_key, next_key] = &keys;
    lineage.only_reads = Some((relay_key.public_key(), "items"));
    let a = open(&lineage, &dir, "a", a_key).await;
    let b = open(&lineage, &dir, "b", b_key).await;
    let relay = open(&lineage, &dir, "relay", relay_key).await;
    let next = open(&lineage, &dir, "next", next_key).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    let credentials = lineage.credentials(3, next_key);
    follow_main(&lineage, &a).await;
    for n in 0..6 {
        insert(&a, &n.to_string(), &"x".repeat(28_000)).await;
    }
    let mut earlier = None;
    for pass in 0..2 {
        if pass == 1 {
            insert(&a, "later", "row").await;
        }
        let sealed = seal(&lineage, &a).await.id().unwrap();
        exchange_graphs(&a, &b, lineage.domain).await;
        for scope in [items, tags] {
            sync_scope(&lineage, &a, &b, b_key, scope).await;
        }
        for source in [&a, &b] {
            assert_eq!(
                source.compact(lineage.domain, 0).await.unwrap().compacted,
                Some(sealed)
            );
        }
        if pass == 0 {
            exchange_graphs(&a, &next, lineage.domain).await;
            let signed = offered(&a, &lineage, next_key, items).await;
            let page = a
                .checkpoint_page(
                    next_key.public_key(),
                    &credentials,
                    items,
                    signed.id().unwrap(),
                    None,
                    ONE_ROW,
                )
                .await
                .unwrap();
            assert!(page.next.is_some());
            earlier = Some((signed, page));
        }
    }
    exchange_graphs(&a, &relay, lineage.domain).await;
    let relay_credentials = lineage.credentials(3, relay_key);
    let [from_a, from_b] = [
        offered(&a, &lineage, relay_key, items).await.statement,
        offered(&b, &lineage, relay_key, items).await.statement,
    ];
    let same_download = |base: &crate::CheckpointStatement| {
        (
            (base.seal, base.tip, base.schema, base.state.clone()),
            (base.rows, base.creations, base.moves),
            (base.tombstones, base.identities.clone()),
        )
    };
    assert_eq!(
        same_download(&from_a),
        same_download(&from_b),
        "two bases of one seal continue each other's download"
    );
    let mut mixed = None;
    for (source, quota) in [(&a, ONE_ROW), (&b, 248 * 1024)] {
        let signed = offered(source, &lineage, relay_key, items).await;
        let id = signed.id().unwrap();
        relay
            .begin_import(
                signed,
                false,
                crate::replica::checkpoint::DownloadStart::Resume,
            )
            .await
            .unwrap();
        let (_, mut after, _) = relay.rebootstrap_progress(items).await.unwrap().unwrap();
        assert_eq!(after.is_some(), mixed.is_some());
        loop {
            let page = source
                .checkpoint_page(
                    relay_key.public_key(),
                    &relay_credentials,
                    items,
                    id,
                    after,
                    quota,
                )
                .await
                .unwrap();
            after = page.next;
            relay.stage_checkpoint_page(page).await.unwrap();
            if mixed.is_none() || after.is_none() {
                break;
            }
        }
        mixed = Some(id);
    }
    relay.finish_rebootstrap(items).await.unwrap();
    exchange_graphs(&relay, &next, lineage.domain).await;
    MixedRelay {
        lineage,
        _dir: dir,
        keys,
        b,
        relay,
        next,
        earlier: earlier.unwrap(),
        mixed: mixed.unwrap(),
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_page_refused_until_approval_keeps_its_origin_for_the_next_attempt_of_the_session() {
    let mixed = relay_with_pages_of_two_signers(226).await;
    let (lineage, relay, next) = (&mixed.lineage, &mixed.relay, &mixed.next);
    let [_, _, relay_key, next_key] = &mixed.keys;
    let items = lineage.scope("items");
    let (signed, page) = mixed.earlier;
    next.begin_rebootstrap(signed).await.unwrap();
    next.stage_checkpoint_page(page).await.unwrap();
    assert!(next.imports_directly(items).await);
    next.set_lists_checkpoints(true).await;
    let (mut client, mut server) = crate::network::link::testing::sessions(
        (next, next_key.clone(), lineage.credentials(3, next_key)),
        (relay, relay_key.clone(), lineage.credentials(3, relay_key)),
    )
    .await
    .unwrap();
    tokio::join!(
        async {
            for _ in 0..2 {
                let refused = client
                    .bootstrap_scope(next, items, crate::network::MAX_PAGE_BYTES)
                    .await;
                assert!(
                    matches!(&refused, Err(error) if crate::network::refuses_candidate(error)),
                    "{refused:?}"
                );
            }
            assert!(next.approve_checkpoint(mixed.mixed).await.unwrap());
            let imported = client
                .bootstrap_scope(next, items, crate::network::MAX_PAGE_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(imported.rebootstrap.unwrap().checkpoint, mixed.mixed);
            client.close().await.unwrap();
        },
        server.serve_counting_pages(relay)
    );
    assert_eq!(server.sent_counts.checkpoint_origins, 1);
    assert_eq!(titles(next).await, titles(relay).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_origin_whose_page_timed_out_is_sent_again_in_the_same_session() {
    let mixed = relay_with_pages_of_two_signers(230).await;
    let (lineage, relay, next) = (&mixed.lineage, &mixed.relay, &mixed.next);
    let [_, _, relay_key, next_key] = &mixed.keys;
    let items = lineage.scope("items");
    next.set_lists_checkpoints(true).await;
    let (mut client, mut server) = crate::network::link::testing::sessions(
        (next, next_key.clone(), lineage.credentials(3, next_key)),
        (relay, relay_key.clone(), lineage.credentials(3, relay_key)),
    )
    .await
    .unwrap();
    tokio::join!(
        async {
            let interrupted = client
                .bootstrap_scope(next, items, crate::network::MAX_PAGE_BYTES)
                .await;
            assert!(
                matches!(&interrupted, Err(Error::Application(cause)) if matches!(
                    cause.downcast_ref::<crate::network::RequestRefusal>(),
                    Some(crate::network::RequestRefusal::Unavailable)
                )),
                "{interrupted:?}"
            );
            let imported = client
                .bootstrap_scope(next, items, crate::network::MAX_PAGE_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(imported.rebootstrap.unwrap().checkpoint, mixed.mixed);
            client.close().await.unwrap();
        },
        server.serve_timing_out_after_the_first_origin(relay)
    );
    assert_eq!(server.sent_counts.checkpoint_origins, 2);
    assert_eq!(titles(next).await, titles(relay).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_kept_export_is_offered_no_longer_once_a_signer_of_its_pages_is_removed() {
    let mixed = relay_with_pages_of_two_signers(231).await;
    let (lineage, relay, next) = (&mixed.lineage, &mixed.relay, &mixed.next);
    let [a_key, _, relay_key, next_key] = &mixed.keys;
    let items = lineage.scope("items");
    let credentials = lineage.credentials(3, next_key);
    let old = offered(relay, lineage, next_key, items).await;
    assert_eq!(old.id().unwrap(), mixed.mixed);
    next.begin_rebootstrap(old).await.unwrap();
    let first = relay
        .checkpoint_page(
            next_key.public_key(),
            &credentials,
            items,
            mixed.mixed,
            None,
            248 * 1024,
        )
        .await
        .unwrap();
    assert!(first.source.is_some() && first.next.is_some());
    next.stage_checkpoint_page(first).await.unwrap();
    insert(&mixed.b, "newest", "row").await;
    seal(lineage, &mixed.b).await;
    mixed.b.compact(lineage.domain, 0).await.unwrap();
    for peer in [relay, next] {
        exchange_graphs(&mixed.b, peer, lineage.domain).await;
    }
    let newer = import_checkpoint(lineage, &mixed.b, relay, relay_key, items).await;
    assert_eq!(
        offered(relay, lineage, next_key, items).await.id().unwrap(),
        mixed.mixed
    );
    let removal = super::revoked_signers::node_revocation(
        lineage,
        a_key,
        rocky_credentials::RevocationMode::Lost,
        Vec::new(),
    );
    relay.learn_revocations(&removal).await.unwrap();
    let refused = relay
        .checkpoint_page(
            next_key.public_key(),
            &credentials,
            items,
            mixed.mixed,
            None,
            248 * 1024,
        )
        .await;
    assert!(
        matches!(&refused, Err(Error::Application(cause)) if cause.is::<crate::network::CheckpointSourceChanged>()),
        "{refused:?}"
    );
    assert_eq!(
        offered(relay, lineage, next_key, items).await.id().unwrap(),
        newer
    );
    assert_eq!(
        import_checkpoint(lineage, relay, next, next_key, items).await,
        newer
    );
    assert_eq!(titles(next).await, titles(relay).await);
}

async fn idle_checkpoint_requests(
    lineage: &Lineage,
    (device, key): (&Replica, &PrivateKey),
    (source, source_key): (&Replica, &PrivateKey),
) -> (usize, Vec<(ResourceScope, Commitment)>) {
    let (mut client, mut server) = crate::network::link::testing::sessions(
        (device, key.clone(), lineage.credentials(3, key)),
        (
            source,
            source_key.clone(),
            lineage.credentials(3, source_key),
        ),
    )
    .await
    .unwrap();
    let (requests, ()) = tokio::join!(
        async {
            assert!(client.rebootstrap_at_seals(device).await.unwrap());
            let alignment = client.sent_counts.seal_offers.len();
            assert!(client.pull_wanted_seals(device).await.unwrap());
            let requests = (
                alignment
                    + client.sent_counts.checkpoint_offers
                    + client.sent_counts.checkpoint_requests,
                client.sent_counts.seal_offers.split_off(alignment),
            );
            client.close().await.unwrap();
            requests
        },
        async { while server.serve_once(source).await.is_ok() {} }
    );
    requests
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_idle_peer_past_an_automatic_bookmark_wish_stops_requesting_exact_bases() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [host_key, key] = [PrivateKey::new(), PrivateKey::new()];
    let host = open(&lineage, &dir, "host", &host_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let items = lineage.scope("items");
    let tags = lineage.scope("tags");
    let wanted = missing_tag_at_bookmark(&lineage, &host, &device, &key).await;
    sync_scope(&lineage, &host, &device, &key, tags).await;
    device.finalize_path(lineage.domain).await.unwrap();
    insert(&host, "tail", "after the seal").await;
    sync(&lineage, &host, &device, &key).await;
    assert!(
        device
            .finalized_through(lineage.domain, wanted)
            .await
            .unwrap()
    );
    assert_eq!(
        device.held_seal(lineage.domain, wanted).await.unwrap(),
        None
    );
    assert!(
        device
            .seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(titles(&host).await, titles(&device).await);
    let pass = || idle_checkpoint_requests(&lineage, (&device, &key), (&host, &host_key));
    let first = pass().await;
    let second = pass().await;
    assert_eq!(first, (0, Vec::new()));
    assert_eq!(second, (0, Vec::new()));
    assert!(
        device
            .wanted_seals(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
    device.want_seal(lineage.domain, wanted).await.unwrap();
    let (other, requests) = pass().await;
    assert_eq!(other, 0);
    assert_eq!(
        requests.into_iter().collect::<BTreeSet<_>>(),
        [(items, wanted), (tags, wanted)].into()
    );
    assert_eq!(device.wanted_seals(lineage.domain).await.unwrap(), [wanted]);
    let before = crate::network::link::scope_token(&host, items)
        .await
        .unwrap();
    host.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        before,
        crate::network::link::scope_token(&host, items)
            .await
            .unwrap()
    );
    assert!(pass().await.0 > 0);
    assert!(
        device
            .wanted_seals(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
}

async fn missing_tag_at_bookmark(
    lineage: &Lineage,
    host: &Replica,
    device: &Replica,
    key: &PrivateKey,
) -> Commitment {
    let items = lineage.scope("items");
    let tags = lineage.scope("tags");
    follow_main(lineage, host).await;
    tag(host, "known").await;
    sync_scope(lineage, host, device, key, tags).await;
    insert(host, "initial", "row").await;
    seal(lineage, host).await;
    host.compact(lineage.domain, 0).await.unwrap();
    exchange_graphs(host, device, lineage.domain).await;
    import_checkpoint(lineage, host, device, key, items).await;
    tag(host, "missing").await;
    insert(host, "second", "row").await;
    let wanted = seal(lineage, host).await.id().unwrap();
    sync(lineage, host, device, key).await;
    assert_eq!(
        device.scheduled_seals().await.unwrap(),
        [(lineage.domain, wanted, false)]
    );
    wanted
}

async fn stage_and_withdraw_a_schema(lineage: &Lineage, device: &Replica, key: &PrivateKey) {
    let domain = lineage.domain;
    let source = device.followed_tip().await;
    let mut statement = sign_seal(
        lineage,
        source,
        device.seal_frontier(domain, false).await.unwrap(),
    )
    .into_statement();
    statement.action = SealAction::Continue {
        schema: lineage.definition(2).hash(),
    };
    let staged = SignedSeal::sign(statement, lineage.publisher()).unwrap();
    let target = staged.successor().unwrap().unwrap();
    let id = staged.id().unwrap();
    let publication = rocky_core::commitment("test.withdraw.bookmark", &target.0);
    device
        .stage_schema(crate::SchemaStage {
            publication,
            scope: domain,
            bookmark: "main".into(),
            source,
            target,
            from_version: 3,
            statements: vec![
                TipStatement::Seal(staged),
                bookmark(lineage, Some(source), target),
            ],
            program: vec![],
            parents: vec![],
        })
        .await
        .unwrap();
    assert_eq!(device.followed_tip().await, source);
    assert_eq!(
        device.scheduled_seals().await.unwrap(),
        [(domain, id, false)]
    );
    device
        .withdraw_staged_schema(
            publication,
            lineage.app(3),
            crate::SchemaConfig {
                security: lineage.config(3, key),
                tables: Some(lineage.projection(3)),
            },
        )
        .await
        .unwrap();
}

async fn pass_after_a_withdrawn_stage(
    compacted: bool,
    catch_up: bool,
) -> (Vec<(rocky_core::Scope, Commitment, bool)>, i64) {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [host_key, key] = [PrivateKey::new(), PrivateKey::new()];
    let host = open(&lineage, &dir, "host", &host_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let wanted = missing_tag_at_bookmark(&lineage, &host, &device, &key).await;
    let domain = lineage.domain;
    let tags = lineage.scope("tags");
    assert!(!device.seal_rebootstraps(domain).await.unwrap().is_empty());
    stage_and_withdraw_a_schema(&lineage, &device, &key).await;
    assert_eq!(
        device.scheduled_seals().await.unwrap(),
        [(domain, wanted, false)],
        "the device asks for the base it lacks, not for the withdrawn one"
    );
    if compacted {
        host.compact(domain, 0).await.unwrap();
    }
    let (mut client, mut server) = crate::network::link::testing::sessions(
        (&device, key.clone(), lineage.credentials(3, &key)),
        (&host, host_key.clone(), lineage.credentials(3, &host_key)),
    )
    .await
    .unwrap();
    tokio::join!(
        async {
            assert!(client.pull_wanted_seals(&device).await.unwrap());
            if catch_up {
                client
                    .catch_up(&device, tags, MAX_SECURE_FRAME / 2)
                    .await
                    .unwrap();
            }
            client.close().await.unwrap();
        },
        async { while server.serve_once(&host).await.is_ok() {} }
    );
    device.finalize_path(domain).await.unwrap();
    assert_eq!(
        device.frontier(tags).await.unwrap(),
        host.frontier(tags).await.unwrap()
    );
    (
        device.scheduled_seals().await.unwrap(),
        scalar(&device, "SELECT count(*) FROM tags WHERE key='missing'").await,
    )
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn withdrawing_a_staged_seal_does_not_block_the_missing_tag_pass() {
    assert_eq!(pass_after_a_withdrawn_stage(false, true).await, (vec![], 1));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn withdrawing_a_staged_seal_asks_again_for_the_base_the_device_lacks() {
    assert_eq!(pass_after_a_withdrawn_stage(true, false).await, (vec![], 1));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_leftover_automatic_wish_for_an_absent_seal_is_retired_on_opened_store() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let device = open(&lineage, &dir, "device", &key).await;
    follow_main(&lineage, &device).await;
    device
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            "INSERT INTO secure_wanted_seals(domain,seal,automatic) VALUES(?,?,1)",
            [encode(&lineage.domain).unwrap(), vec![42u8; 32]],
        )
        .await
        .unwrap();
    device.close().await;
    let device = open(&lineage, &dir, "device", &key).await;
    assert!(device.scheduled_seals().await.unwrap().is_empty());
    assert_eq!(
        scalar(&device, "SELECT count(*) FROM secure_wanted_seals").await,
        0
    );
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(start_paused = true)]
async fn a_checkpoint_window_outlives_one_request_while_pages_advance() {
    paced_checkpoint(2).await;
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(start_paused = true)]
async fn a_single_checkpoint_page_outlives_one_request_while_fragments_advance() {
    paced_checkpoint(5).await;
}

#[cfg(not(target_family = "wasm"))]
async fn paced_checkpoint(seconds_per_fragment: u64) {
    use crate::network::link::{Message, channels::Packet, testing};

    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [writer, reader] = std::array::from_fn(|_| PrivateKey::new());
    let source = open(&lineage, &dir, "source", &writer).await;
    let target = open(&lineage, &dir, "target", &reader).await;
    let scope = lineage.scope("items");
    follow_main(&lineage, &source).await;
    for key in ["a", "b", "c", "d"] {
        insert(&source, key, &"x".repeat(112 * 1024)).await;
        session(&source)
            .await
            .run(
                "UPDATE items SET note=? WHERE key=?",
                vec![text(&"y".repeat(112 * 1024)), text(key)],
            )
            .await
            .unwrap();
    }
    seal(&lineage, &source).await;
    source.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &source).await;
    exchange_graphs(&source, &target, lineage.domain).await;

    let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
    let (dialed, accepted) = testing::links(
        near,
        far,
        (&target, reader.clone(), lineage.credentials(3, &reader)),
        (&source, writer.clone(), lineage.credentials(3, &writer)),
    )
    .await;
    let (near, far) = testing::greeted((dialed.unwrap(), &target), (accepted.unwrap(), &source))
        .await
        .unwrap();
    let (mut near, mut far) = (near.channels, far.channels);
    let mut client = near.handle.open_announced().await.unwrap();
    let opening = near.outgoing.recv().await.unwrap().into_frame();
    let mut server = far.accept(opening).unwrap().unwrap();
    let forward = async {
        loop {
            tokio::select! {
                packet = near.outgoing.recv() => {
                    far.accept(packet.unwrap().into_frame()).unwrap();
                }
                packet = far.outgoing.recv() => {
                    let frame = packet.unwrap().into_frame();
                    if matches!(frame.message, Message::Channel(Packet::Data { .. })) {
                        tokio::time::sleep(std::time::Duration::from_secs(seconds_per_fragment)).await;
                    }
                    near.accept(frame).unwrap();
                }
            }
        }
    };
    tokio::select! {
        result = client.rebootstrap(&target, scope, 248 * 1024) => { result.unwrap(); }
        result = server.serve(&source) => panic!("serving ended during the pull: {result:?}"),
        () = forward => unreachable!(),
    }
    assert_eq!(client.sent_counts.checkpoint_requests, 1);
    assert_eq!(server.sent_counts.checkpoint_pages, 4);
    let query = "SELECT key,title,note FROM items ORDER BY key";
    assert_eq!(select(&target, query).await, select(&source, query).await);
}
