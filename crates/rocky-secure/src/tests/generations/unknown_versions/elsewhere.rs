use super::*;
use crate::tests::{compaction, exchange_graphs, stored_frames};

const SOURCE: usize = Skipped::READER;
const TARGET: usize = Skipped::WINNER;
const FRAMES: &str = "SELECT header,body FROM secure_operations ORDER BY sequence";

async fn meet(apart: &UnknownVersion) {
    exchange_graphs(
        &apart.devices[SOURCE],
        &apart.devices[TARGET],
        apart.lineage.domain,
    )
    .await;
    apart.follow(TARGET, SHARED).await;
}

async fn pull(apart: &UnknownVersion) -> usize {
    let (mut client, mut server) = apart.sessions(TARGET, SOURCE).await;
    let (served, frames) = tokio::join!(server.serve_to_end(&apart.devices[SOURCE]), async {
        let report = client
            .catch_up(
                &apart.devices[TARGET],
                apart.lineage.scope("items"),
                crate::MAX_SECURE_FRAME / 2,
            )
            .await
            .unwrap();
        client.close().await.unwrap();
        report.frames
    });
    served.unwrap();
    frames
}

#[tokio::test]
async fn a_live_write_after_a_held_backlink_is_final_at_its_seal() {
    let apart = same_signer_after_held_writes(true, 1).await;
    meet(&apart).await;
    let (source, other) = (&apart.devices[SOURCE], &apart.devices[TARGET]);
    let domain = apart.lineage.domain;
    crate::CLOCK_SKEW.with(|skew| skew.set(2));
    let competing = identity_insert(
        &session(other).await,
        "INSERT INTO items(key,title) VALUES('later','conflict')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    let txn = other.transaction_of(competing.handle);
    for received in source.receive_all(competing.frames).await {
        received.unwrap();
    }
    let expected = titles(source).await;
    assert_eq!(
        expected,
        [vec![text("later"), text("on the shared version")]]
    );
    apart.lineage.publish(source, SHARED).await.unwrap();
    source.finalize_path(domain).await.unwrap();
    let status = source.compaction_status(domain).await.unwrap();
    assert_eq!(status.waiting, None);
    assert_eq!(scalar(source,"SELECT count(*) FROM secure_replayed r JOIN secure_applied a ON a.hash=r.hash WHERE r.sealed=1").await,2);
    assert_eq!(titles(source).await, expected);
    assert_eq!(
        source.transaction_outcome(txn).await.unwrap(),
        Some(rocky_core::replay::TransactionOutcome::Dropped {
            reason: rocky_core::replay::DropReason::Constraint,
            sealed: true
        })
    );
}

#[tokio::test]
async fn dropping_a_held_change_does_not_break_the_range() {
    let apart = same_signer_after_held_writes(true, 1).await;
    let source = &apart.devices[SOURCE];
    let change = source.held_changes().await.unwrap().remove(0);
    source.drop_held(change.id).await.unwrap();
    assert_eq!(apart.held(SOURCE).await, 0);
    meet(&apart).await;
    assert_eq!(pull(&apart).await, 2);
    assert_eq!(titles(&apart.devices[TARGET]).await, titles(source).await);
    assert_eq!(pull(&apart).await, 0);
}

#[tokio::test]
async fn the_range_includes_a_backlink_the_receiver_cannot_open() {
    let (apart, excluded) = missing_old_key(1).await;
    meet(&apart).await;
    let (source, target) = (&apart.devices[SOURCE], &apart.devices[TARGET]);
    let items = apart.lineage.scope("items");
    source
        .install_key_epoch(KeyMaterial::new(items, 1, [40; 32]))
        .await
        .unwrap();
    assert_eq!(apart.held(SOURCE).await, 1);
    target.logout().await;
    target
        .install_key_epoch(KeyMaterial::new(items, 2, [7; 32]))
        .await
        .unwrap();
    assert_eq!(pull(&apart).await, 2);
    assert_eq!(
        target.receipt_status(excluded).await.unwrap(),
        crate::ReceiveStatus::MissingKey
    );
    assert_eq!(titles(target).await, titles(source).await);
    assert_eq!(pull(&apart).await, 0);
}

#[tokio::test]
async fn a_reader_without_the_old_key_forwards_the_live_suffix() {
    let (apart, _) = missing_old_key(1).await;
    meet(&apart).await;
    let target = &apart.devices[TARGET];
    target
        .install_key_epoch(KeyMaterial::new(apart.lineage.scope("items"), 2, [7; 32]))
        .await
        .unwrap();
    assert_eq!(pull(&apart).await, 2);
    assert_eq!(apart.held(TARGET).await, 1);
    assert_eq!(titles(target).await, titles(&apart.devices[SOURCE]).await);
    assert_eq!(pull(&apart).await, 0);
}

#[tokio::test]
async fn equal_peers_with_a_held_prefix_need_no_more_row_exchanges() {
    let apart = same_signer_after_held_writes(true, 1).await;
    meet(&apart).await;
    apart.catches_up(TARGET, SOURCE).await;
    let items = apart.lineage.scope("items");
    let target = &apart.devices[TARGET];
    let frontier = target.frontier(items).await.unwrap();
    assert_eq!(
        frontier,
        apart.devices[SOURCE].frontier(items).await.unwrap()
    );
    assert_eq!(frontier.logs[0].held, 2);
    let mut changed = 0;
    for _ in 0..3 {
        let (mut client, mut server) = apart.sessions(TARGET, SOURCE).await;
        let (served, exchange) = tokio::join!(server.serve_to_end(&apart.devices[SOURCE]), async {
            let exchange = client.changed_scopes(target, &[items]).await.unwrap();
            client.close().await.unwrap();
            exchange
        });
        served.unwrap();
        assert!(exchange.refused.is_empty() && exchange.importing.is_empty());
        changed += exchange.changed.len();
    }
    println!(
        "equal peers: {changed} changed scopes in 3 comparisons, frontier {:?}",
        frontier.logs
    );
    assert_eq!(changed, 0);
}

#[tokio::test]
async fn a_missing_old_key_on_another_line_is_no_pending_blocker() {
    let (apart, _) = missing_old_key(1).await;
    let source = &apart.devices[SOURCE];
    let blockers = source.blockers().await.unwrap();
    assert!(
        blockers
            .iter()
            .all(|b| !matches!(b.kind, crate::BlockerKind::PendingFrames { .. })),
        "{blockers:?}"
    );
}

async fn seal_after_missing_key(apart: &UnknownVersion) -> Commitment {
    let source = &apart.devices[SOURCE];
    let lineage = &apart.lineage;
    source
        .install_key_epoch(KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]))
        .await
        .unwrap();
    let tip = source.followed_tip().await;
    lineage.publish(source, SHARED).await.unwrap();
    let graph = source.tip_graph(lineage.domain).await.unwrap();
    let seal = graph.seal(tip).unwrap().unwrap();
    assert!(!seal.statement.advances.is_empty());
    source.finalize_path(lineage.domain).await.unwrap();
    seal.id().unwrap()
}

#[tokio::test]
async fn a_missing_old_key_on_another_line_does_not_stop_a_seal_after_an_anchor() {
    let (apart, _) = missing_old_key(1).await;
    let source = &apart.devices[SOURCE];
    {
        let inner = source.inner.lock(crate::replica::Class::Background).await;
        let scope = inner
            .position_scope_id_for_test(apart.lineage.scope("items"))
            .await
            .unwrap()
            .unwrap();
        inner
            .conn
            .execute(
                "INSERT OR IGNORE INTO secure_seal_anchors(scope,frontier) VALUES(?,?)",
                crate::storage::bindings(vec![
                    SqlValue::Integer(scope),
                    SqlValue::Blob(
                        crate::encode(&Vec::<rocky_credentials::AuthorMark>::new()).unwrap(),
                    ),
                ]),
            )
            .await
            .unwrap();
    }
    let seal = seal_after_missing_key(&apart).await;
    let status = source
        .compaction_status(apart.lineage.domain)
        .await
        .unwrap();
    assert_eq!((status.finalized, status.waiting), (Some(seal), None));
    assert_eq!(
        source
            .compact(apart.lineage.domain, 0)
            .await
            .unwrap()
            .compacted,
        Some(seal)
    );
}

#[tokio::test]
async fn importing_a_base_past_a_held_write_keeps_its_frame() {
    let (apart, excluded) = missing_old_key(1).await;
    meet(&apart).await;
    let (source, target) = (&apart.devices[SOURCE], &apart.devices[TARGET]);
    let lineage = &apart.lineage;
    let items = lineage.scope("items");
    target
        .install_key_epoch(KeyMaterial::new(items, 2, [7; 32]))
        .await
        .unwrap();
    for received in target
        .receive_all(stored_frames(source, FRAMES).await)
        .await
    {
        received.unwrap();
    }
    let kept = target.held_changes().await.unwrap();
    assert_eq!(kept.len(), 1);
    let seal = seal_after_missing_key(&apart).await;
    let report = source.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(seal), "{report:?}");
    exchange_graphs(source, target, lineage.domain).await;
    let key = &apart.keys[TARGET];
    let credentials = lineage.credentials(SHARED, key);
    let report = compaction::import_checkpoint_with(credentials, source, target, key, items).await;
    assert_eq!(target.held_changes().await.unwrap(), kept, "{report:?}");
    assert_eq!(
        target.receipt_status(excluded).await.unwrap(),
        crate::ReceiveStatus::Held
    );
    assert_eq!(report.superseded, 1);
    assert_eq!(titles(source).await, titles(target).await);
}

#[tokio::test]
async fn reading_and_receiving_do_not_walk_an_unrelated_missing_key_run() {
    let (apart, _) = missing_old_key(500).await;
    meet(&apart).await;
    let source = &apart.devices[SOURCE];
    let target = &apart.devices[TARGET];
    let items = apart.lineage.scope("items");
    target
        .install_key_epoch(KeyMaterial::new(items, 2, [7; 32]))
        .await
        .unwrap();
    let unrelated = apart.frames_of_an_item(TARGET).await;
    let headers = async || {
        source
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .pending_headers_read
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let start = headers().await;
    assert_eq!(titles(source).await.len(), 1);
    let reads = headers().await - start;
    let start = source.pending_attempts().await;
    for received in source.receive_all(unrelated).await {
        received.unwrap();
    }
    let attempts = source.pending_attempts().await - start;
    println!(
        "500 elsewhere: {reads} pending headers read, {attempts} attempts to receive one independent write"
    );
    assert_eq!(scalar(source, WAITING).await, 500);
    assert_eq!((reads, attempts), (0, 1));
}

#[tokio::test]
async fn a_custody_only_relay_forwards_both_sides_of_a_held_backlink() {
    let mut apart = same_signer_after_held_writes(false, 1).await;
    meet(&apart).await;
    let last = apart.a_new_device_joins_the_line_of(TARGET).await;
    let lineage = &apart.lineage;
    let [source, relay, reader] = [SOURCE, TARGET, last].map(|i| &apart.devices[i]);
    let items = lineage.scope("items");
    let mut custody = lineage.credentials(SHARED, &apart.keys[TARGET]);
    let mut capability = custody.0[0].capability.clone();
    for grant in &mut capability.grants {
        grant.rights = [Right::Custody].into();
    }
    custody.0[0] = SignedCapability::sign(capability, lineage.publisher()).unwrap();
    relay.renew_credentials(custody.clone()).await.unwrap();
    for (from, to, key, credentials) in [
        (source, relay, &apart.keys[TARGET], custody),
        (
            relay,
            reader,
            &apart.keys[last],
            lineage.credentials(SHARED, &apart.keys[last]),
        ),
    ] {
        let peer = key.public_key();
        from.admit_peer(peer, &credentials, to.followed_tip().await)
            .await
            .unwrap();
        let frontier = to.frontier(items).await.unwrap();
        let page = from
            .range_page(peer, &credentials, &frontier, None, crate::MAX_SECURE_FRAME)
            .await
            .unwrap();
        assert_eq!(page.frames.len(), 2);
        for received in to.receive_all(page.frames).await {
            received.unwrap();
        }
        assert_eq!(to.frontier(items).await.unwrap().logs[0].held, 2);
    }
    assert_eq!(titles(reader).await, titles(source).await);
}
