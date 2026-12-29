use super::super::replica::checkpoint::Stage;
use super::*;
use crate::storage::rows;
use network::NativeSession;
use rocky_core::SqlValue;
use std::collections::BTreeMap;
use std::path::Path;

type Replica = EncryptedReplica<Employees>;

fn id(index: u16) -> [u8; 32] {
    let mut row = [7; 32];
    row[..2].copy_from_slice(&index.to_be_bytes());
    row
}
fn handle(index: u16) -> [u8; 32] {
    let mut handle = [9; 32];
    handle[..2].copy_from_slice(&index.to_be_bytes());
    handle
}
fn insert(f: &Fixture, index: u16, name: &str) -> Vec<RowChange> {
    vec![RowChange {
        scope: f.public,
        row: id(index),
        before: None,
        after: Some(f.app().name(name)),
    }]
}
fn update(f: &Fixture, index: u16, before: &str, after: Option<&str>) -> Vec<RowChange> {
    vec![RowChange {
        scope: f.public,
        row: id(index),
        before: Some(f.app().name(before)),
        after: after.map(|name| f.app().name(name)),
    }]
}
async fn open(f: &Fixture, path: &Path, node: &PrivateKey) -> (Replica, CredentialChain) {
    let config = f.config(node, f.full(), &[f.public]);
    let credentials = config.credentials.clone();
    (
        EncryptedReplica::open(path, f.app(), config).await.unwrap(),
        credentials,
    )
}
async fn share_graph(
    f: &Fixture,
    source: &Replica,
    (target, key, credentials): (&Replica, &PrivateKey, &CredentialChain),
) {
    exchange_graphs(source, target, f.public.domain).await;
    source
        .admit_peer(key.public_key(), credentials, target.followed_tip().await)
        .await
        .unwrap();
}
async fn introduce(
    server: &Replica,
    client: &Replica,
    key: &PrivateKey,
    credentials: &CredentialChain,
) {
    server
        .admit_peer(key.public_key(), credentials, client.followed_tip().await)
        .await
        .unwrap();
}
async fn sync(
    f: &Fixture,
    source: &Replica,
    target: (&Replica, &PrivateKey, &CredentialChain),
) -> Vec<ResourceScope> {
    share_graph(f, source, target).await;
    let (replica, key, credentials) = target;
    let mut cursor = None;
    loop {
        let page = source
            .transfer_page(
                key.public_key(),
                credentials,
                &[f.public],
                cursor,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        let pruned = page.pruned;
        let ids: Vec<_> = page
            .frames
            .iter()
            .map(|frame| frame.id().unwrap())
            .collect();
        for (id, status) in ids.into_iter().zip(replica.receive_all(page.frames).await) {
            let status = status.unwrap();
            let acknowledged_by_delivering_pass = status == ReceiveStatus::Duplicate;
            if acknowledged_by_delivering_pass {
                continue;
            }
            let applied = matches!(status, ReceiveStatus::Applied | ReceiveStatus::Pruned);
            source
                .acknowledge(key.public_key(), credentials, id, applied)
                .await
                .unwrap();
        }
        cursor = page.next;
        if cursor.is_none() {
            return pruned;
        }
    }
}
async fn all_rows(f: &Fixture, replica: &Replica) -> BTreeMap<Commitment, RowFields> {
    let mut rows = BTreeMap::new();
    let mut cursor = None;
    loop {
        let page = replica
            .snapshot_page(f.public, cursor, MAX_SNAPSHOT_ROWS)
            .await
            .unwrap();
        assert_eq!(
            page.complete,
            !replica.imports_directly(f.public).await,
            "only a direct import exposes a partial table"
        );
        rows.extend(page.rows);
        cursor = page.next;
        if cursor.is_none() {
            return rows;
        }
    }
}
async fn compacted(f: &Fixture, replica: &Replica) -> SignedCheckpoint {
    seal_and_compact(replica, &f.publisher, f.public.domain).await;
    replica.checkpoint(f.public).await.unwrap()
}
async fn count(replica: &Replica, sql: &str) -> i64 {
    match rows(
        &replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .conn,
        sql,
    )
    .await
    .unwrap()[0][0]
    {
        rocky_core::SqlValue::Integer(count) => count,
        _ => panic!("not a count"),
    }
}
fn policy(required: &[&PrivateKey], behind: &[&PrivateKey]) -> RetentionPolicy {
    RetentionPolicy {
        required: required
            .iter()
            .map(|key| rocky_credentials::PeerId::of(key.public_key()))
            .collect(),
        behind: behind
            .iter()
            .map(|key| rocky_credentials::PeerId::of(key.public_key()))
            .collect(),
        copies: 1,
        window: 0,
    }
}

async fn finalized_compacted<A: rocky_core::RowApplication>(
    replica: &EncryptedReplica<A>,
) -> Vec<Vec<SqlValue>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    rows(&inner.conn, "SELECT compacted FROM secure_finalized")
        .await
        .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_base_at_a_seal_binds_the_scope_and_survives_a_failed_compaction() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("a.db");
    let node = PrivateKey::new();
    let (mut replica, _) = open(&f, &path, &node).await;
    for index in 0..40 {
        replica
            .author_buffered(handle(index), insert(&f, index, "new"), vec![])
            .await
            .unwrap();
    }
    replica
        .author_buffered(handle(1000), update(&f, 3, "new", Some("edited")), vec![])
        .await
        .unwrap();
    replica
        .author(handle(1001), update(&f, 4, "new", None), vec![])
        .await
        .unwrap();
    let expected = all_rows(&f, &replica).await;
    assert!(
        matches!(replica.checkpoint(f.public).await, Err(Error::Rejected(_))),
        "no base forms anywhere but at a seal"
    );
    let genesis = replica.followed_tip().await;
    seal_main(&replica, &f.publisher, f.public.domain).await;
    replica.inject_stage_fault(Stage::Compact, 0).await;
    assert!(matches!(
        replica.compact(f.public.domain, 0).await,
        Err(Error::InjectedFailure)
    ));
    drop(replica);
    replica = open(&f, &path, &node).await.0;
    replica.audit(f.public).await.unwrap();
    assert_eq!(all_rows(&f, &replica).await, expected);
    assert!(
        replica.checkpoint(f.public).await.is_err(),
        "a failed compaction rolls the scope's base back"
    );
    assert_eq!(
        finalized_compacted(&replica).await,
        [vec![SqlValue::Integer(0)]],
        "the seal is marked compacted only with its last scope"
    );
    replica.compact(f.public.domain, 0).await.unwrap();
    assert_eq!(
        finalized_compacted(&replica).await,
        [vec![SqlValue::Integer(1)]]
    );
    let signed = replica.checkpoint(f.public).await.unwrap();
    let statement = &signed.statement;
    assert_eq!(signed.signer(), node.public_key());
    assert_eq!(statement.tip, genesis);
    assert!(statement.seal.is_some());
    assert_eq!(statement.schema, 1);
    assert_eq!(statement.revocations, crate::tests::unrevoked());
    assert_eq!(statement.key_epoch().unwrap().generation, 1);
    assert_eq!((statement.sequence, statement.previous), (1, None));
    assert_eq!(statement.frontier.len(), 1);
    assert_eq!(statement.frontier[0].author, node.public_key());
    assert_eq!(statement.frontier[0].sequence, 41);
    assert_eq!(statement.operations, 42);
    assert_eq!(
        statement.clock, statement.frontier[0].clock,
        "a checkpoint's hybrid clock is its last frame's"
    );
    assert_eq!(
        (statement.rows.count, statement.tombstones),
        (39, 0),
        "compaction keeps live rows only; the deleted row is dead at the seal"
    );
    assert_eq!(statement.creations.count, 39);
    assert_eq!(statement.handles.count, 42);
    assert_eq!(
        (statement.custody.superseded, statement.custody.sole.count),
        (0, 42),
        "without acknowledgments every covered operation is a sole copy"
    );
    let report = replica.audit(f.public).await.unwrap();
    assert_eq!(report.checkpoint, Some(signed.id().unwrap()));
    assert_eq!((report.rows, report.replayed), (39, 0));
    replica.compact(f.public.domain, 0).await.unwrap();
    assert_eq!(
        replica.checkpoint(f.public).await.unwrap().id().unwrap(),
        signed.id().unwrap(),
        "compacting with nothing new keeps the same base"
    );
    replica
        .author(handle(1002), insert(&f, 400, "later"), vec![])
        .await
        .unwrap();
    assert_eq!(replica.audit(f.public).await.unwrap().replayed, 1);
    seal_and_compact(&replica, &f.publisher, f.public.domain).await;
    let next = replica.checkpoint(f.public).await.unwrap();
    assert_eq!(next.statement.sequence, 2);
    assert_eq!(
        next.statement.previous,
        Some(signed.id().unwrap()),
        "the next seal's base follows the last in the chain"
    );
    assert_eq!(next.statement.rows.count, 40);
    drop(replica);
    let replica = open(&f, &path, &node).await.0;
    assert_eq!(replica.audit(f.public).await.unwrap().replayed, 0);
    assert_eq!(all_rows(&f, &replica).await.len(), 40);
    assert_eq!(
        replica.companion(f.public, id(4)).await.unwrap(),
        Companion::Unavailable,
        "compaction released the row that was dead at the seal"
    );
}

async fn import_no_frames(
    f: &Fixture,
    source: &Replica,
    (target, key, credentials): (&Replica, &PrivateKey, &CredentialChain),
) -> SignedCheckpoint {
    source
        .admit_peer(key.public_key(), credentials, target.followed_tip().await)
        .await
        .unwrap();
    let offered = source
        .checkpoint_offer(key.public_key(), credentials, f.private)
        .await
        .unwrap()
        .expect("a no-frames base");
    assert!(offered.statement.no_frames());
    assert_eq!(offered.statement.key_epoch(), None);
    crate::tests::assert_signed_empty(&offered);
    target.begin_rebootstrap(offered.clone()).await.unwrap();
    let (_, cursor, complete) = target
        .rebootstrap_progress(f.private)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((cursor, complete), (None, true));
    let report = target.finish_rebootstrap(f.private).await.unwrap();
    assert_eq!(report.checkpoint, offered.id().unwrap());
    assert_eq!(report.superseded, 0);
    assert!(target.key_epochs(f.private).await.is_empty());
    offered
}

const PUBLIC_BASE: &str = "scope=(SELECT MIN(id) FROM secure_scope_state)";

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pruning_needs_a_verified_checkpoint_acknowledgments_and_custody() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("a.db");
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (mut a, _) = open(&f, &path, &a_key).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    for index in 0..20 {
        a.author_buffered(handle(index), insert(&f, index, "new"), vec![])
            .await
            .unwrap();
    }
    let blocked = |block| PruneReport {
        pruned: 0,
        blocked: Some(block),
    };
    assert_eq!(
        a.prune(f.public).await.unwrap(),
        blocked(PruneBlock::NoCheckpoint)
    );
    compacted(&f, &a).await;
    let (commit, durable, _) = a.watermark().await;
    assert_eq!(
        commit, durable,
        "the base is flushed before any operation it covers may go"
    );
    assert_eq!(
        a.prune(f.public).await.unwrap(),
        blocked(PruneBlock::NoPolicy)
    );
    a.set_retention_policy(f.public, policy(&[], &[]))
        .await
        .unwrap();
    assert!(
        matches!(
            a.prune(f.public).await.unwrap(),
            PruneReport {
                pruned: 0,
                blocked: Some(PruneBlock::SoleCopy { .. })
            }
        ),
        "without custody evidence nobody holds another copy"
    );
    a.set_retention_policy(f.public, policy(&[&b_key], &[]))
        .await
        .unwrap();
    assert!(matches!(
        a.prune(f.public).await.unwrap().blocked,
        Some(PruneBlock::Unacknowledged { peer, .. }) if peer == rocky_credentials::PeerId::of(b_key.public_key())
    ));
    assert!(sync(&f, &a, (&b, &b_key, &b_credentials)).await.is_empty());
    let signed = {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        let stored = rows(
            &inner.conn,
            &format!("SELECT signed FROM secure_checkpoints WHERE {PUBLIC_BASE}"),
        )
        .await
        .unwrap();
        let rocky_core::SqlValue::Blob(signed) = stored[0][0].clone() else {
            panic!("missing checkpoint");
        };
        let mut tampered = SignedCheckpoint::from_bytes(&signed).unwrap();
        tampered.statement.operations += 1;
        inner
            .conn
            .execute(
                format!("UPDATE secure_checkpoints SET signed=?1 WHERE {PUBLIC_BASE}"),
                [tampered.to_bytes().unwrap()],
            )
            .await
            .unwrap();
        signed
    };
    assert!(
        matches!(a.prune(f.public).await, Err(Error::Corrupt(_))),
        "a checkpoint that no longer verifies blocks pruning"
    );
    assert!(matches!(a.audit(f.public).await, Err(Error::Corrupt(_))));
    assert_eq!(
        count(&a, "SELECT COUNT(*) FROM secure_operations").await,
        20
    );
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            format!("UPDATE secure_checkpoints SET signed=?1 WHERE {PUBLIC_BASE}"),
            [signed],
        )
        .await
        .unwrap();
    let measurements = a.lock_measurements();
    measurements.start();
    a.inject_stage_fault(Stage::Prune, 1).await;
    assert!(matches!(
        a.prune(f.public).await,
        Err(Error::InjectedFailure)
    ));
    let measured = measurements.stop();
    let candidates: Vec<_> = measured
        .holders
        .values()
        .flat_map(|holder| {
            holder
                .units
                .get("prune_candidate")
                .into_iter()
                .flatten()
                .map(|(count, _)| *count)
        })
        .collect();
    assert_eq!(candidates, [8, 8]);
    drop(a);
    a = open(&f, &path, &a_key).await.0;
    assert_eq!(
        count(&a, "SELECT COUNT(*) FROM secure_operations").await,
        12,
        "a failure in the second batch keeps the first one pruned and the file whole"
    );
    a.audit(f.public).await.unwrap();
    assert_eq!(
        a.prune(f.public).await.unwrap(),
        PruneReport {
            pruned: 12,
            blocked: None
        }
    );
    assert_eq!(
        a.prune(f.public).await.unwrap(),
        PruneReport {
            pruned: 0,
            blocked: None
        }
    );
    for table in [
        "secure_operations",
        "secure_outbox",
        "secure_ack",
        "secure_applied",
    ] {
        assert_eq!(count(&a, &format!("SELECT COUNT(*) FROM {table}")).await, 0);
    }
    let status = a.checkpoint_status(f.public).await.unwrap();
    assert_eq!(status.pruned_prefix, vec![(a_key.public_key(), 19)]);
    assert_eq!(
        (status.covered, status.uncovered, status.retained_bytes),
        (0, 0, 0)
    );
    drop(a);
    a = open(&f, &path, &a_key).await.0;
    assert_eq!(a.audit(f.public).await.unwrap().operations, 0);
    assert_eq!(
        all_rows(&f, &a).await.len(),
        20,
        "the pruned file reopens with its rows"
    );
    let frame = a
        .author(handle(500), update(&f, 7, "new", Some("after")), vec![])
        .await
        .unwrap();
    assert_eq!(
        frame.operation().unwrap().header.seq_num,
        20,
        "the pruned file continues its log"
    );
    let late = frame.id().unwrap();
    assert_eq!(b.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    a.acknowledge(b_key.public_key(), &b_credentials, late, true)
        .await
        .unwrap();
    assert_eq!(all_rows(&f, &a).await, all_rows(&f, &b).await);
    a.rebuild_projection(f.public).await.unwrap();
    assert_eq!(all_rows(&f, &a).await, all_rows(&f, &b).await);
    a.audit(f.public).await.unwrap();
    let mut windowed = policy(&[], &[]);
    windowed.window = 1;
    a.set_retention_policy(f.public, windowed).await.unwrap();
    a.author(handle(501), update(&f, 8, "new", Some("after")), vec![])
        .await
        .unwrap();
    sync(&f, &a, (&b, &b_key, &b_credentials)).await;
    seal_main(&a, &f.publisher, f.public.domain).await;
    assert_eq!(a.compact(f.public.domain, 0).await.unwrap().pruned, 1);
    assert_eq!(
        count(&a, "SELECT COUNT(*) FROM secure_operations").await,
        1,
        "the retained window keeps the newest covered operation"
    );
    a.audit(f.public).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_solo_replica_prunes_when_its_policy_asks_for_no_other_copy() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("solo.db");
    let key = PrivateKey::new();
    let (solo, _) = open(&f, &path, &key).await;
    for index in 0..20 {
        solo.author_buffered(handle(index), insert(&f, index, "new"), vec![])
            .await
            .unwrap();
    }
    let before = solo
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .checked_sync_root(Some(f.public))
        .await;
    compacted(&f, &solo).await;
    let based = solo
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .checked_sync_root(Some(f.public))
        .await;
    assert_ne!(before, based);
    assert_eq!(RetentionPolicy::default().copies, 1);
    solo.set_retention_policy(f.public, RetentionPolicy::default())
        .await
        .unwrap();
    assert!(
        matches!(
            solo.prune(f.public).await.unwrap(),
            PruneReport {
                pruned: 0,
                blocked: Some(PruneBlock::SoleCopy { .. })
            }
        ),
        "the default policy keeps every operation on a replica nobody acknowledged"
    );
    let no_other_copy = RetentionPolicy {
        copies: 0,
        ..RetentionPolicy::default()
    };
    solo.set_retention_policy(f.public, no_other_copy)
        .await
        .unwrap();
    assert_eq!(
        solo.prune(f.public).await.unwrap(),
        PruneReport {
            pruned: 20,
            blocked: None
        },
        "an explicit zero-copy policy prunes without custody evidence"
    );
    assert_eq!(
        count(&solo, "SELECT COUNT(*) FROM secure_operations").await,
        0
    );
    solo.audit(f.public).await.unwrap();
    let pruned = solo
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .checked_sync_root(Some(f.public))
        .await;
    assert_ne!(based, pruned);
    drop(solo);
    let solo = open(&f, &path, &key).await.0;
    assert_eq!(
        solo.inner
            .lock(crate::replica::Class::Background)
            .await
            .checked_sync_root(Some(f.public))
            .await,
        pruned
    );
    solo.audit(f.public).await.unwrap();
    assert_eq!(all_rows(&f, &solo).await.len(), 20);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn late_frames_and_retried_handles_from_before_the_pruned_prefix_do_nothing() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, a_credentials) = open(&f, &dir.path().join("a.db"), &a_key).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    let created = a
        .author(handle(1), insert(&f, 1, "alive"), vec![])
        .await
        .unwrap();
    a.author(handle(2), insert(&f, 2, "kept"), vec![])
        .await
        .unwrap();
    sync(&f, &a, (&b, &b_key, &b_credentials)).await;
    let concurrent_edit_reaching_a_after_prune = b
        .author(handle(3), update(&f, 1, "alive", Some("edited")), vec![])
        .await
        .unwrap();
    let deleted = a
        .author(handle(4), update(&f, 1, "alive", None), vec![])
        .await
        .unwrap();
    sync(&f, &a, (&b, &b_key, &b_credentials)).await;
    compacted(&f, &a).await;
    a.set_retention_policy(f.public, policy(&[&b_key], &[]))
        .await
        .unwrap();
    assert_eq!(a.prune(f.public).await.unwrap().pruned, 3);
    let before = a.snapshot(f.public).await.unwrap().rows;
    for late_frame in [&created, &deleted] {
        assert_eq!(
            a.receive(late_frame.clone()).await.unwrap(),
            ReceiveStatus::Pruned
        );
    }
    assert_eq!(
        a.receive(concurrent_edit_reaching_a_after_prune)
            .await
            .unwrap(),
        ReceiveStatus::PendingDependencies,
        "an edit naming a creation compaction released with the dead row waits"
    );
    assert_eq!(a.snapshot(f.public).await.unwrap().rows, before);
    assert_eq!(count(&a, "SELECT COUNT(*) FROM secure_operations").await, 1);
    let operations = count(&a, "SELECT COUNT(*) FROM secure_handles").await;
    assert!(
        matches!(
            a.author(handle(1), insert(&f, 1, "alive"), vec![]).await,
            Err(Error::Rejected(message)) if message.contains("before the pruned prefix")
        ),
        "a retried handle from before the pruned prefix never authors again"
    );
    assert_eq!(
        a.author_buffered(handle(1), insert(&f, 1, "alive"), vec![])
            .await
            .unwrap()
            .value,
        created.id().unwrap()
    );
    assert_eq!(
        a.lookup_mutation(handle(1)).await.unwrap(),
        Some(created.id().unwrap())
    );
    assert!(matches!(
        a.author_buffered(handle(1), insert(&f, 1, "other"), vec![])
            .await,
        Err(Error::Conflict)
    ));
    assert_eq!(
        count(&a, "SELECT COUNT(*) FROM secure_handles").await,
        operations
    );
    assert_eq!(count(&a, "SELECT COUNT(*) FROM secure_operations").await, 1);
    assert_eq!(a.snapshot(f.public).await.unwrap().rows, before);
    a.acknowledge(
        b_key.public_key(),
        &b_credentials,
        created.id().unwrap(),
        true,
    )
    .await
    .unwrap();
    sync(&f, &b, (&a, &a_key, &a_credentials)).await;
    assert_eq!(
        all_rows(&f, &a).await,
        all_rows(&f, &b).await,
        "a peer converges with the pruned replica"
    );
    a.audit(f.public).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn handles_beyond_the_window_are_forgotten_once_pruned() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, _) = open(&f, &dir.path().join("a.db"), &a_key).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    a.set_retention_limits(RetentionLimits {
        handles: 1,
        ..RetentionLimits::default()
    })
    .await
    .unwrap();
    a.author(handle(1), insert(&f, 1, "first"), vec![])
        .await
        .unwrap();
    a.author(handle(2), insert(&f, 2, "second"), vec![])
        .await
        .unwrap();
    a.author(handle(3), insert(&f, 3, "third"), vec![])
        .await
        .unwrap();
    assert_eq!(
        count(&a, "SELECT COUNT(*) FROM secure_handles").await,
        3,
        "handles stay while their operations are retained"
    );
    sync(&f, &a, (&b, &b_key, &b_credentials)).await;
    compacted(&f, &a).await;
    a.set_retention_policy(f.public, policy(&[&b_key], &[]))
        .await
        .unwrap();
    assert_eq!(a.prune(f.public).await.unwrap().pruned, 3);
    assert_eq!(
        count(&a, "SELECT COUNT(*) FROM secure_handles").await,
        1,
        "only the newest handle survives pruning"
    );
    a.audit(f.public).await.unwrap();
    assert_eq!(a.lookup_mutation(handle(1)).await.unwrap(), None);
    assert!(matches!(
        a.author(handle(3), insert(&f, 3, "third"), vec![]).await,
        Err(Error::Rejected(message)) if message.contains("before the pruned prefix")
    ));
    a.author(handle(1), insert(&f, 4, "fourth"), vec![])
        .await
        .unwrap();
    assert_eq!(
        count(&a, "SELECT COUNT(*) FROM secure_operations").await,
        1,
        "a forgotten handle authors again"
    );
}

async fn serve(mut session: NativeSession, source: &Replica) {
    while session.serve_once(source).await.is_ok() {}
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn offline_replica_learns_it_is_behind_and_rebootstraps_with_its_local_edits() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let (a, a_credentials) = open(&f, &dir.path().join("a.db"), &keys[0]).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &keys[1]).await;
    let c_path = dir.path().join("c.db");
    let (mut c, c_credentials) = open(&f, &c_path, &keys[2]).await;
    for index in 0..5 {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    sync(&f, &a, (&b, &keys[1], &b_credentials)).await;
    sync(&f, &a, (&c, &keys[2], &c_credentials)).await;
    for index in 5..45 {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    a.author_buffered(handle(101), insert(&f, 300, "from a"), vec![])
        .await
        .unwrap();
    sync(&f, &a, (&b, &keys[1], &b_credentials)).await;
    let signed = compacted(&f, &a).await;
    a.set_retention_policy(f.public, policy(&[&keys[1]], &[&keys[2]]))
        .await
        .unwrap();
    assert_eq!(a.prune(f.public).await.unwrap().pruned, 46);
    a.author(handle(102), update(&f, 0, "base", Some("after")), vec![])
        .await
        .unwrap();
    a.author(handle(100), update(&f, 2, "base", None), vec![])
        .await
        .unwrap();
    let unsent_edits = [
        (handle(200), update(&f, 3, "base", Some("local"))),
        (handle(201), insert(&f, 301, "from c")),
        (handle(202), update(&f, 2, "base", Some("lost"))),
    ];
    let mut local = Vec::new();
    for (handle, changes) in unsent_edits {
        local.push(
            c.author(handle, changes, vec![])
                .await
                .unwrap()
                .id()
                .unwrap(),
        );
    }
    let insert_colliding_with_a = c
        .author(handle(203), insert(&f, 300, "from c"), vec![])
        .await
        .unwrap()
        .id()
        .unwrap();
    share_graph(&f, &a, (&b, &keys[1], &b_credentials)).await;
    let pruned_prefix = a
        .pruned_page(keys[1].public_key(), &b_credentials, f.public, None)
        .await
        .unwrap();
    assert_eq!(pruned_prefix.logs, vec![(keys[0].public_key(), 45)]);
    assert!(
        !b.behind_pruned(&pruned_prefix).await.unwrap(),
        "a peer that acknowledged everything is not behind"
    );
    assert_eq!(
        sync(&f, &a, (&b, &keys[1], &b_credentials)).await,
        vec![f.public]
    );
    assert_eq!(all_rows(&f, &a).await, all_rows(&f, &b).await);
    assert!(
        c.behind_pruned(&pruned_prefix).await.unwrap(),
        "an offline peer learns it is behind the pruned prefix"
    );
    let quota = 8192;
    let before = all_rows(&f, &c).await;
    for fault in [Some((Stage::Import, 1)), Some((Stage::Switch, 0)), None] {
        let (near, far) = network::link::testing::connected().await;
        let (session, served) = network::link::testing::sessions_over(
            near,
            far,
            (&c, keys[2].clone(), c_credentials.clone()),
            (&a, keys[0].clone(), a_credentials.clone()),
        )
        .await
        .unwrap();
        let client = async {
            let mut session = session;
            session.sync_tip_graph(&c).await.unwrap();
            if c.followed_bookmark().await.is_none() {
                c.follow_bookmark(f.public.domain, "main").await.unwrap();
            }
            session.sync_tip_graph(&c).await.unwrap();
            let pulled = session
                .catch_up(&c, f.public, MAX_SECURE_FRAME / 2)
                .await
                .unwrap();
            assert!(pulled.behind, "over the link the peer is told it is behind");
            assert_eq!(
                all_rows(&f, &c).await,
                before,
                "no frame is received into a gap"
            );
            if let Some((stage, skip)) = fault {
                c.inject_stage_fault(stage, skip).await;
            }
            session.rebootstrap(&c, f.public, quota).await
        };
        let (report, ()) = tokio::join!(client, serve(served, &a));
        let Some(_) = fault else {
            let report = report.unwrap();
            assert_eq!(report.checkpoint, signed.id().unwrap());
            assert_eq!(report.superseded, 5);
            assert_eq!(report.reapplied, local);
            assert_eq!(report.pending, vec![]);
            assert_eq!(report.rejected.len(), 1);
            assert_eq!(report.rejected[0].0, insert_colliding_with_a);
            assert!(
                report.rejected[0].1.contains("behind the finalized seal"),
                "an insert colliding with a row created before the seal comes too late"
            );
            break;
        };
        assert!(matches!(report, Err(Error::InjectedFailure)));
        drop(c);
        c = open(&f, &c_path, &keys[2]).await.0;
        c.audit(f.public).await.unwrap();
        assert_eq!(
            all_rows(&f, &c).await,
            before,
            "a failed import leaves the old state"
        );
        assert!(c.rebootstrap_progress(f.public).await.unwrap().is_some());
    }
    assert_eq!(c.rebootstrap_progress(f.public).await.unwrap(), None);
    c.audit(f.public).await.unwrap();
    import_no_frames(&f, &a, (&c, &keys[2], &c_credentials)).await;
    assert!(!c.behind_pruned(&pruned_prefix).await.unwrap());
    sync(&f, &a, (&c, &keys[2], &c_credentials)).await;
    sync(&f, &c, (&a, &keys[0], &a_credentials)).await;
    let rows = all_rows(&f, &a).await;
    assert_eq!(rows, all_rows(&f, &c).await);
    assert_eq!(rows.len(), 46);
    assert_eq!(rows[&id(0)], f.app().name("after"));
    assert_eq!(rows[&id(3)], f.app().name("local"));
    assert_eq!(rows[&id(301)], f.app().name("from c"));
    assert_eq!(rows[&id(300)], f.app().name("from a"));
    assert!(
        !rows.contains_key(&id(2)),
        "an edit of a row deleted after the seal does not revive it"
    );
    assert_eq!(
        c.author_buffered(handle(200), update(&f, 3, "base", Some("local")), vec![])
            .await
            .unwrap()
            .value,
        local[0],
        "local handles survive rebootstrap, so no edit is authored twice"
    );
    assert_eq!(
        c.lookup_mutation(handle(203)).await.unwrap(),
        Some(insert_colliding_with_a)
    );
    drop(c);
    let c = open(&f, &c_path, &keys[2]).await.0;
    c.audit(f.public).await.unwrap();
    a.audit(f.public).await.unwrap();
    assert_eq!(all_rows(&f, &c).await, rows);
    let next = compacted(&f, &c).await;
    assert_eq!(next.statement.sequence, 2);
    assert_eq!(
        next.statement.previous,
        Some(signed.id().unwrap()),
        "a rebootstrapped replica checkpoints on top of the imported base"
    );
    assert_eq!(next.signer(), keys[2].public_key());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_signer_is_offered_its_own_base_but_keeps_the_one_it_has() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, a_credentials) = open(&f, &dir.path().join("a.db"), &a_key).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    a.author(handle(1), insert(&f, 1, "retained"), vec![])
        .await
        .unwrap();
    let original = compacted(&f, &a).await;
    share_graph(&f, &a, (&b, &b_key, &b_credentials)).await;
    b.begin_rebootstrap(original.clone()).await.unwrap();
    let page = a
        .checkpoint_page(
            b_key.public_key(),
            &b_credentials,
            f.public,
            original.id().unwrap(),
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    assert!(page.next.is_none());
    b.stage_checkpoint_page(page).await.unwrap();
    b.finish_rebootstrap(f.public).await.unwrap();
    introduce(&b, &a, &a_key, &a_credentials).await;
    let offered = b
        .checkpoint_offer(a_key.public_key(), &a_credentials, f.public)
        .await
        .unwrap()
        .expect("a signer that lost its base can only be repaired with an older one");
    assert_eq!(offered.id().unwrap(), original.id().unwrap());
    assert!(
        !a.takes_offer(&offered).await.unwrap(),
        "a device whose base stands doesn't import its own signature"
    );
    let c_key = PrivateKey::new();
    let reader_grants = f
        .full()
        .into_iter()
        .map(|mut grant| {
            grant
                .rights
                .retain(|right| matches!(right, Right::Read | Right::Custody));
            grant
        })
        .collect();
    let config = f.config(&c_key, reader_grants, &[f.public]);
    let c_credentials = config.credentials.clone();
    let c = EncryptedReplica::open(dir.path().join("c.db"), f.app(), config)
        .await
        .unwrap();
    share_graph(&f, &a, (&c, &c_key, &c_credentials)).await;
    c.begin_rebootstrap(original.clone()).await.unwrap();
    let page = a
        .checkpoint_page(
            c_key.public_key(),
            &c_credentials,
            f.public,
            original.id().unwrap(),
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    c.stage_checkpoint_page(page).await.unwrap();
    c.finish_rebootstrap(f.public).await.unwrap();
    introduce(&c, &a, &a_key, &a_credentials).await;
    share_graph(&f, &b, (&c, &b_key, &b_credentials)).await;
    introduce(&c, &b, &b_key, &b_credentials).await;
    for (peer, credentials) in [(&a_key, &a_credentials), (&b_key, &b_credentials)] {
        let forwarded = c
            .checkpoint_offer(peer.public_key(), credentials, f.public)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            forwarded.id().unwrap(),
            original.id().unwrap(),
            "a read-only holder serves the base onward unchanged"
        );
    }
    assert!(a.begin_rebootstrap(original).await.is_err());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn rebootstrap_refuses_unverifiable_checkpoints() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, c_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, _) = open(&f, &dir.path().join("a.db"), &a_key).await;
    let (c, c_credentials) = open(&f, &dir.path().join("c.db"), &c_key).await;
    for index in 0..40 {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    c.author(handle(50), insert(&f, 50, "mine"), vec![])
        .await
        .unwrap();
    let signed = compacted(&f, &a).await;
    share_graph(&f, &a, (&c, &c_key, &c_credentials)).await;
    let before = all_rows(&f, &c).await;
    let mut changed_after_signing = signed.clone();
    changed_after_signing.statement.rows.count += 1;
    assert!(c.begin_rebootstrap(changed_after_signing).await.is_err());
    assert!(
        a.begin_rebootstrap(signed.clone()).await.is_err(),
        "a replica does not import its own checkpoint"
    );
    let checkpoint = signed.id().unwrap();
    let page = a
        .checkpoint_page(
            c_key.public_key(),
            &c_credentials,
            f.public,
            checkpoint,
            None,
            4096,
        )
        .await
        .unwrap();
    assert!(page.next.is_some());
    assert!(
        c.stage_checkpoint_page(page.clone()).await.is_err(),
        "a page that belongs to no import is refused"
    );
    c.begin_rebootstrap(signed.clone()).await.unwrap();
    assert!(c.finish_rebootstrap(f.public).await.is_err());
    let mut out_of_order = page.clone();
    out_of_order.after = page.next;
    assert!(c.stage_checkpoint_page(out_of_order).await.is_err());
    let mut truncated = page.clone();
    truncated.next = None;
    assert!(c.stage_checkpoint_page(truncated).await.is_err());
    c.stage_checkpoint_page(page).await.unwrap();
    assert!(c.finish_rebootstrap(f.public).await.is_err());
    assert_eq!(all_rows(&f, &c).await, before);
    c.audit(f.public).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compaction_at_seals_keeps_retained_bytes_bounded_then_backpressure() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, _) = open(&f, &dir.path().join("a.db"), &a_key).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    let frame = a
        .author(handle(0), insert(&f, 0, "first"), vec![])
        .await
        .unwrap();
    let size = frame.operation().unwrap().header.to_bytes().len() + frame.body_bytes().len();
    a.set_retention_limits(RetentionLimits {
        hard_bytes: 40 * size,
        ..RetentionLimits::default()
    })
    .await
    .unwrap();
    a.set_retention_policy(f.public, policy(&[&b_key], &[]))
        .await
        .unwrap();
    let mut peak = 0;
    crate::tests::check_frontier_cache(&a, f.public).await;
    for index in 1..80 {
        a.author_buffered(handle(index), insert(&f, index, "row"), vec![])
            .await
            .unwrap();
        if index % 10 == 0 {
            sync(&f, &a, (&b, &b_key, &b_credentials)).await;
            seal_and_compact(&a, &f.publisher, f.public.domain).await;
        }
        peak = peak.max(a.checkpoint_status(f.public).await.unwrap().retained_bytes);
    }
    let status = a.checkpoint_status(f.public).await.unwrap();
    assert_eq!(status.maintenance_error, None);
    assert!(
        peak <= 40 * size as u64,
        "with an acknowledging peer, periodic compaction keeps history inside the bound: {peak}"
    );
    assert!(status.checkpoint.unwrap().statement.operations > 60);
    assert!(!status.pruned_prefix.is_empty());
    crate::tests::check_frontier_cache(&a, f.public).await;
    assert!(count(&a, "SELECT COUNT(*) FROM secure_operations").await < 40);
    a.audit(f.public).await.unwrap();
    let mut refused = None;
    for index in 80..200 {
        if let Err(error) = a
            .author_buffered(handle(index), insert(&f, index, "row"), vec![])
            .await
        {
            refused = Some((index, error));
            break;
        }
    }
    let (index, error) = refused.expect("without acknowledgments the hard bound refuses");
    assert!(
        matches!(error, Error::HistoryFull) && error.is_retryable(),
        "the hard bound answers with a retryable error instead of losing anything"
    );
    assert_eq!(a.lookup_mutation(handle(index)).await.unwrap(), None);
    crate::tests::check_frontier_cache(&a, f.public).await;
    assert!(a.checkpoint_status(f.public).await.unwrap().retained_bytes <= 40 * size as u64);
    sync(&f, &a, (&b, &b_key, &b_credentials)).await;
    seal_main(&a, &f.publisher, f.public.domain).await;
    assert!(a.compact(f.public.domain, 0).await.unwrap().pruned > 0);
    a.author(handle(index), insert(&f, index, "row"), vec![])
        .await
        .unwrap();
    sync(&f, &a, (&b, &b_key, &b_credentials)).await;
    assert_eq!(all_rows(&f, &a).await, all_rows(&f, &b).await);
    assert_eq!(
        all_rows(&f, &a).await.len(),
        index as usize + 1,
        "once acknowledgments release the bound, the refused handle commits once"
    );
    a.audit(f.public).await.unwrap();
    b.audit(f.public).await.unwrap();
}

fn public_block<'a>(f: &Fixture, report: &'a crate::CompactReport) -> Option<&'a PruneBlock> {
    report
        .blocked
        .iter()
        .find(|(scope, _)| *scope == f.public)
        .map(|(_, block)| block)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_only_replica_prunes_its_sole_copies_so_a_full_history_takes_writes_again() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("only.db");
    let key = PrivateKey::new();
    let (only, _) = open(&f, &path, &key).await;
    let frame = only
        .author(handle(0), insert(&f, 0, "first"), vec![])
        .await
        .unwrap();
    let size = frame.operation().unwrap().header.to_bytes().len() + frame.body_bytes().len();
    let hard_bytes = 20 * size;
    only.set_retention_limits(RetentionLimits {
        hard_bytes,
        ..RetentionLimits::default()
    })
    .await
    .unwrap();
    only.set_retention_policy(f.public, RetentionPolicy::default())
        .await
        .unwrap();
    let mut written: u16 = 1;
    for _ in 0..3 {
        let refused = loop {
            match only
                .author_buffered(handle(written), insert(&f, written, "row"), vec![])
                .await
            {
                Ok(_) => written += 1,
                Err(error) => break error,
            }
            assert!(written < 100, "the hard bound never refused a write");
        };
        assert!(matches!(refused, Error::HistoryFull), "{refused:?}");
        assert!(
            only.retention_usage().await.unwrap().relief_requested,
            "a refused write that fits the limit on its own asks for relief"
        );
        seal_main(&only, &f.publisher, f.public.domain).await;
        let shared = only.compact(f.public.domain, 0).await.unwrap();
        assert_eq!(shared.pruned, 0);
        assert!(
            matches!(public_block(&f, &shared), Some(PruneBlock::SoleCopy { .. })),
            "a replica that may have peers keeps operations no other copy holds: {shared:?}"
        );
        assert!(matches!(
            only.author_buffered(handle(written), insert(&f, written, "row"), vec![])
                .await,
            Err(Error::HistoryFull)
        ));
        let alone = only
            .compact_as_only_replica(
                f.public.domain,
                only.membership_revision().await,
                only.relief_requests().await,
            )
            .await
            .unwrap();
        assert!(
            alone.pruned > 0 && public_block(&f, &alone).is_none(),
            "{alone:?}"
        );
        assert!(!only.retention_usage().await.unwrap().relief_requested);
        assert!(only.retained_bytes().await.unwrap() * 2 < hard_bytes as u64);
    }
    assert!(
        u64::from(written) * size as u64 > 2 * hard_bytes as u64,
        "the only replica wrote more history than its hard bound"
    );
    assert_eq!(all_rows(&f, &only).await.len(), usize::from(written));
    only.audit(f.public).await.unwrap();

    let other = PrivateKey::new();
    only.set_retention_policy(f.public, policy(&[&other], &[]))
        .await
        .unwrap();
    only.author_buffered(handle(written), insert(&f, written, "row"), vec![])
        .await
        .unwrap();
    seal_main(&only, &f.publisher, f.public.domain).await;
    let required = only
        .compact_as_only_replica(
            f.public.domain,
            only.membership_revision().await,
            only.relief_requests().await,
        )
        .await
        .unwrap();
    assert!(
        matches!(
            public_block(&f, &required),
            Some(PruneBlock::Unacknowledged { peer, .. }) if *peer == rocky_credentials::PeerId::of(other.public_key())
        ),
        "an explicitly required peer still holds back pruning: {required:?}"
    );
    drop(only);
    let only = open(&f, &path, &key).await.0;
    only.audit(f.public).await.unwrap();
    assert_eq!(all_rows(&f, &only).await.len(), usize::from(written) + 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_only_replica_keeps_its_sole_copies_and_relief_request_once_membership_changes_after_its_claim()
 {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (only, _) = open(&f, &dir.path().join("only.db"), &PrivateKey::new()).await;
    only.set_retention_policy(f.public, RetentionPolicy::default())
        .await
        .unwrap();
    for index in 0..40 {
        only.author_buffered(handle(index), insert(&f, index, "row"), vec![])
            .await
            .unwrap();
    }
    seal_main(&only, &f.publisher, f.public.domain).await;
    let full = only.retention_usage().await.unwrap().budgeted_bytes;
    only.set_retention_limits(RetentionLimits {
        hard_bytes: usize::try_from(full).unwrap(),
        ..RetentionLimits::default()
    })
    .await
    .unwrap();
    assert!(matches!(
        only.author_buffered(handle(40), insert(&f, 40, "row"), vec![])
            .await,
        Err(Error::HistoryFull)
    ));
    assert!(only.retention_usage().await.unwrap().relief_requested);
    let claimed = only.membership_revision().await;
    only.put_authority_state("joined", b"another device", 0)
        .await
        .unwrap();
    assert_ne!(only.membership_revision().await, claimed);
    let lapsed = only
        .compact_as_only_replica(f.public.domain, claimed, only.relief_requests().await)
        .await
        .unwrap();
    assert_eq!(lapsed.pruned, 0, "{lapsed:?}");
    assert!(
        matches!(public_block(&f, &lapsed), Some(PruneBlock::SoleCopy { .. })),
        "an authority change after the claim restores the copies rule: {lapsed:?}"
    );
    assert!(
        only.retention_usage().await.unwrap().relief_requested,
        "a compaction whose claim lapsed leaves the refused write's relief request for the next pass"
    );
    let current = only
        .compact_as_only_replica(
            f.public.domain,
            only.membership_revision().await,
            only.relief_requests().await,
        )
        .await
        .unwrap();
    assert!(
        current.pruned > 0 && public_block(&f, &current).is_none(),
        "{current:?}"
    );
    assert!(!only.retention_usage().await.unwrap().relief_requested);
    only.author_buffered(handle(40), insert(&f, 40, "row"), vec![])
        .await
        .unwrap();
    only.audit(f.public).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_only_replica_compaction_leaves_a_write_refused_after_its_seal_waiting_for_relief() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (only, _) = open(&f, &dir.path().join("only.db"), &PrivateKey::new()).await;
    only.set_retention_policy(f.public, RetentionPolicy::default())
        .await
        .unwrap();
    for index in 0..40 {
        only.author_buffered(handle(index), insert(&f, index, "row"), vec![])
            .await
            .unwrap();
    }
    let full = only.retention_usage().await.unwrap().budgeted_bytes;
    only.set_retention_limits(RetentionLimits {
        hard_bytes: usize::try_from(full).unwrap(),
        ..RetentionLimits::default()
    })
    .await
    .unwrap();
    let refused = |index| only.author_buffered(handle(index), insert(&f, index, "row"), vec![]);
    assert!(matches!(refused(40).await, Err(Error::HistoryFull)));
    let relieving = only.relief_requests().await;
    seal_main(&only, &f.publisher, f.public.domain).await;
    assert!(matches!(refused(41).await, Err(Error::HistoryFull)));
    let relieved = only
        .compact_as_only_replica(f.public.domain, only.membership_revision().await, relieving)
        .await
        .unwrap();
    assert!(relieved.pruned > 0, "{relieved:?}");
    assert!(
        only.retention_usage().await.unwrap().relief_requested,
        "a write refused after the compaction chose its seal still waits for relief"
    );
    only.compact_as_only_replica(
        f.public.domain,
        only.membership_revision().await,
        only.relief_requests().await,
    )
    .await
    .unwrap();
    assert!(!only.retention_usage().await.unwrap().relief_requested);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_only_replica_prunes_operations_inside_its_retention_window() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (only, _) = open(&f, &dir.path().join("only.db"), &PrivateKey::new()).await;
    let written: u16 = 40;
    let wider_than_written = RetentionPolicy {
        copies: 0,
        window: 4 * usize::from(written),
        ..RetentionPolicy::default()
    };
    only.set_retention_policy(f.public, wider_than_written)
        .await
        .unwrap();
    for index in 0..written {
        only.author_buffered(handle(index), insert(&f, index, "row"), vec![])
            .await
            .unwrap();
    }
    seal_main(&only, &f.publisher, f.public.domain).await;
    let shared = only.compact(f.public.domain, 0).await.unwrap();
    assert_eq!(
        shared.pruned, 0,
        "a replica that may have peers keeps its window: {shared:?}"
    );
    let retained = only.retained_bytes().await.unwrap();
    let alone = only
        .compact_as_only_replica(
            f.public.domain,
            only.membership_revision().await,
            only.relief_requests().await,
        )
        .await
        .unwrap();
    assert!(
        alone.pruned >= u64::from(written) && public_block(&f, &alone).is_none(),
        "the only replica prunes everything its checkpoint covers: {alone:?}"
    );
    assert!(only.retained_bytes().await.unwrap() < retained);
    assert_eq!(all_rows(&f, &only).await.len(), usize::from(written));
    only.audit(f.public).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn late_copy_of_a_pruned_dependency_releases_a_waiting_frame() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, a_credentials) = open(&f, &dir.path().join("a.db"), &a_key).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    a.author(handle(1), insert(&f, 1, "one"), vec![])
        .await
        .unwrap();
    let named = a
        .author(handle(2), update(&f, 1, "one", Some("two")), vec![])
        .await
        .unwrap();
    a.author(handle(3), insert(&f, 2, "tip"), vec![])
        .await
        .unwrap();
    sync(&f, &a, (&b, &b_key, &b_credentials)).await;
    let dependent_naming_old_operation = b
        .author(
            handle(4),
            insert(&f, 3, "depends"),
            vec![named.id().unwrap()],
        )
        .await
        .unwrap();
    compacted(&f, &a).await;
    a.set_retention_policy(f.public, policy(&[&b_key], &[]))
        .await
        .unwrap();
    assert_eq!(a.prune(f.public).await.unwrap().pruned, 3);
    assert_eq!(
        a.receive(dependent_naming_old_operation).await.unwrap(),
        ReceiveStatus::PendingDependencies,
        "a pruned dependency is indistinguishable from a missing one"
    );
    assert_eq!(a.checkpoint_status(f.public).await.unwrap().pending, 1);
    sync(&f, &b, (&a, &a_key, &a_credentials)).await;
    assert_eq!(
        a.checkpoint_status(f.public).await.unwrap().pending,
        0,
        "a pass from the peer that still holds the dependency settles the frame"
    );
    assert_eq!(all_rows(&f, &a).await, all_rows(&f, &b).await);
    a.audit(f.public).await.unwrap();
}

const CRASH_STEPS: [&str; 4] = ["compact", "prune", "import", "switch"];
fn crash_keys() -> (Fixture, [PrivateKey; 3]) {
    (
        Fixture::with_publisher(PrivateKey::from_bytes(&[41; 32])),
        [42, 43, 44].map(|byte| PrivateKey::from_bytes(&[byte; 32])),
    )
}
async fn crash_rebootstrap(
    f: &Fixture,
    source: &Replica,
    target: (&Replica, &PrivateKey, &CredentialChain),
) -> Result<RebootstrapReport, Error> {
    share_graph(f, source, target).await;
    let (replica, key, credentials) = target;
    let signed = source.checkpoint(f.public).await?;
    let checkpoint = signed.id()?;
    let (mut after, mut complete) = match replica.rebootstrap_progress(f.public).await? {
        Some((staged, cursor, complete)) if staged == checkpoint => (cursor, complete),
        _ => {
            replica.begin_rebootstrap(signed).await?;
            (None, false)
        }
    };
    while !complete {
        let page = source
            .checkpoint_page(
                key.public_key(),
                credentials,
                f.public,
                checkpoint,
                after,
                4096,
            )
            .await?;
        (after, complete) = (page.next, page.next.is_none());
        replica.stage_checkpoint_page(page).await?;
    }
    replica.finish_rebootstrap(f.public).await
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
#[ignore = "invoked by process_exit_inside_any_checkpoint_step_leaves_a_file_that_opens_and_audits"]
async fn checkpoint_crash_child() {
    let dir = std::env::var("ROCKY_CHECKPOINT_CRASH_DIR").unwrap();
    let step = std::env::var("ROCKY_CHECKPOINT_CRASH_STEP").unwrap();
    let dir = Path::new(&dir);
    let (f, keys) = crash_keys();
    let (a, _) = open(&f, &dir.join("a.db"), &keys[0]).await;
    let (b, b_credentials) = open(&f, &dir.join("b.db"), &keys[1]).await;
    let (c, c_credentials) = open(&f, &dir.join("c.db"), &keys[2]).await;
    for index in 0..40 {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    a.author(handle(100), update(&f, 3, "base", Some("edited")), vec![])
        .await
        .unwrap();
    sync(&f, &a, (&b, &keys[1], &b_credentials)).await;
    a.set_retention_policy(f.public, policy(&[&keys[1]], &[&keys[2]]))
        .await
        .unwrap();
    c.author(handle(900), insert(&f, 900, "unsent"), vec![])
        .await
        .unwrap();
    let target = (&c, &keys[2], &c_credentials);
    match step.as_str() {
        "compact" => {
            seal_main(&a, &f.publisher, f.public.domain).await;
            a.inject_stage_exit(Stage::Compact, 0).await;
            let _ = a.compact(f.public.domain, 0).await;
        }
        "prune" => {
            seal_main(&a, &f.publisher, f.public.domain).await;
            a.inject_stage_exit(Stage::Prune, 1).await;
            let _ = a.compact(f.public.domain, 0).await;
        }
        "import" | "switch" => {
            compacted(&f, &a).await;
            if step == "import" {
                c.inject_stage_exit(Stage::Import, 1).await;
            } else {
                c.inject_stage_exit(Stage::Switch, 0).await;
            }
            let _ = crash_rebootstrap(&f, &a, target).await;
        }
        other => panic!("unknown crash step {other}"),
    }
    panic!("the injected fault at {step} did not exit the process");
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn process_exit_inside_any_checkpoint_step_leaves_a_file_that_opens_and_audits() {
    for step in CRASH_STEPS {
        let dir = Scratch::new().await;
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::checkpoint::checkpoint_crash_child",
                "--ignored",
            ])
            .env("ROCKY_CHECKPOINT_CRASH_DIR", dir.path())
            .env(
                crate::tests::LIFETIME_START,
                crate::tests::lifetime().0.to_string(),
            )
            .env("ROCKY_CHECKPOINT_CRASH_STEP", step)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(super::CRASH_EXIT_CODE), "{step}");
        let (f, keys) = crash_keys();
        let (a, a_credentials) = open(&f, &dir.path().join("a.db"), &keys[0]).await;
        let (c, c_credentials) = open(&f, &dir.path().join("c.db"), &keys[2]).await;
        for replica in [&a, &c] {
            replica.audit(f.public).await.unwrap();
        }
        let rows = all_rows(&f, &a).await;
        assert_eq!(rows.len(), 40, "{step}");
        assert_eq!(rows[&id(3)], f.app().name("edited"), "{step}");
        assert_eq!(all_rows(&f, &c).await.len(), 1, "{step}");
        assert_eq!(
            c.rebootstrap_progress(f.public).await.unwrap().is_some(),
            matches!(step, "import" | "switch"),
            "{step}"
        );
        compacted(&f, &a).await;
        assert_eq!(
            a.prune(f.public).await.unwrap().blocked,
            None,
            "the work interrupted at {step} completes from what was committed"
        );
        assert_eq!(
            count(&a, "SELECT COUNT(*) FROM secure_operations").await,
            0,
            "{step}"
        );
        let report = crash_rebootstrap(&f, &a, (&c, &keys[2], &c_credentials))
            .await
            .unwrap();
        assert_eq!(report.reapplied.len(), 1, "{step}");
        assert!(report.rejected.is_empty(), "{step}");
        import_no_frames(&f, &a, (&c, &keys[2], &c_credentials)).await;
        sync(&f, &c, (&a, &keys[0], &a_credentials)).await;
        let rows = all_rows(&f, &a).await;
        assert_eq!(rows.len(), 41, "{step}");
        assert_eq!(rows, all_rows(&f, &c).await, "{step}");
        for replica in [&a, &c] {
            replica.audit(f.public).await.unwrap();
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn bootstrap_refuses_a_valid_checkpoint_signed_by_a_read_only_device() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let writer_key = PrivateKey::new();
    let reader_key = PrivateKey::new();
    let target_key = PrivateKey::new();
    let (writer, _) = open(&f, &dir.path().join("writer.db"), &writer_key).await;
    writer
        .author(handle(1), insert(&f, 1, "base"), vec![])
        .await
        .unwrap();
    let reader_config = f.config(
        &reader_key,
        vec![grant(f.public, &[Right::Read, Right::Custody], &[])],
        &[f.public],
    );
    let reader_credentials = reader_config.credentials.clone();
    let reader = EncryptedReplica::open(dir.path().join("reader.db"), f.app(), reader_config)
        .await
        .unwrap();
    sync(&f, &writer, (&reader, &reader_key, &reader_credentials)).await;
    let signed = compacted(&f, &reader).await;
    assert_eq!(signed.signer(), reader_key.public_key());
    assert_eq!(signed.statement.rows.count, 1);
    let (target, target_credentials) = open(&f, &dir.path().join("target.db"), &target_key).await;
    share_graph(&f, &reader, (&target, &target_key, &target_credentials)).await;
    let error = target.begin_rebootstrap(signed).await.unwrap_err();
    assert!(error.to_string().contains("write authority"));
    assert!(
        target
            .rebootstrap_progress(f.public)
            .await
            .unwrap()
            .is_none()
    );
    assert!(all_rows(&f, &target).await.is_empty());
    assert!(
        reader
            .checkpoint_offer(target_key.public_key(), &target_credentials, f.public)
            .await
            .unwrap()
            .is_none(),
        "a reader offers no base it lacks the authority to sign"
    );
    let signed = compacted(&f, &writer).await;
    share_graph(&f, &writer, (&target, &target_key, &target_credentials)).await;
    target.begin_rebootstrap(signed).await.unwrap();
    assert!(
        target
            .rebootstrap_progress(f.public)
            .await
            .unwrap()
            .is_some(),
        "the same rows from a writer pass authority and stage normally"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checkpoint_signer_expiry_is_checked_at_the_controlled_admission_clock() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let writer_key = PrivateKey::new();
    let target_key = PrivateKey::new();
    let (writer, _) = open(&f, &dir.path().join("writer.db"), &writer_key).await;
    let (target, _) = open(&f, &dir.path().join("target.db"), &target_key).await;
    writer
        .author(handle(1), insert(&f, 1, "base"), vec![])
        .await
        .unwrap();
    let signed = compacted(&f, &writer).await;
    let expires = writer
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .config
        .credentials
        .expires();
    target
        .verify_checkpoint_at_for_test(&signed, expires - 1)
        .await
        .unwrap();
    assert!(
        target
            .verify_checkpoint_at_for_test(&signed, expires)
            .await
            .is_err()
    );
    assert!(
        target
            .rebootstrap_progress(f.public)
            .await
            .unwrap()
            .is_none()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn maintenance_waits_for_a_scope_being_imported() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a, _) = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let (b, _) = open(&f, &dir.path().join("b.db"), &PrivateKey::new()).await;
    a.author(handle(0), insert(&f, 0, "source"), vec![])
        .await
        .unwrap();
    let signed = compacted(&f, &a).await;
    b.author(handle(1), insert(&f, 1, "held"), vec![])
        .await
        .unwrap();
    b.begin_rebootstrap(signed).await.unwrap();
    for index in 2..6 {
        b.author(handle(index), insert(&f, index, "row"), vec![])
            .await
            .unwrap();
    }
    b.maintain_checkpoint_for_test(f.public).await;
    let status = b.checkpoint_status(f.public).await.unwrap();
    assert!(status.checkpoint.is_none());
    let (c, _) = open(&f, &dir.path().join("c.db"), &PrivateKey::new()).await;
    c.set_importing([f.public].into()).await;
    assert!(
        c.inner
            .lock(crate::replica::Class::Background)
            .await
            .import_incomplete(f.public)
            .await
            .unwrap(),
        "the owner's intent holds back a scope that holds no rows yet"
    );
    c.author(handle(7), insert(&f, 7, "own"), vec![])
        .await
        .unwrap();
    assert!(
        !c.inner
            .lock(crate::replica::Class::Background)
            .await
            .import_incomplete(f.public)
            .await
            .unwrap()
    );
}

async fn page_of(
    source: &Replica,
    peer: (&PrivateKey, &CredentialChain),
    signed: &SignedCheckpoint,
    after: Option<Commitment>,
) -> CheckpointPage {
    source
        .checkpoint_page(
            peer.0.public_key(),
            peer.1,
            signed.statement.scope,
            signed.id().unwrap(),
            after,
            4096,
        )
        .await
        .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_fresh_import_shows_each_verified_page_and_resumes_after_reopen() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, _) = open(&f, &dir.path().join("a.db"), &a_key).await;
    for index in 0..40 {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    let signed = compacted(&f, &a).await;
    let path = dir.path().join("b.db");
    let (b, b_credentials) = open(&f, &path, &b_key).await;
    share_graph(&f, &a, (&b, &b_key, &b_credentials)).await;
    b.begin_rebootstrap(signed.clone()).await.unwrap();
    let revisions = b.observe_revision();
    let first = page_of(&a, (&b_key, &b_credentials), &signed, None).await;
    let next = first.next;
    b.stage_checkpoint_page(first).await.unwrap();
    assert!(revisions.has_changed().unwrap());
    let shown = all_rows(&f, &b).await;
    assert!(!shown.is_empty() && shown.len() < 40, "{}", shown.len());
    let source = all_rows(&f, &a).await;
    assert!(
        shown
            .iter()
            .all(|(row, fields)| source.get(row) == Some(fields))
    );
    b.audit(f.public).await.unwrap();
    drop(b);
    let (b, _) = open(&f, &path, &b_key).await;
    let (_, cursor, complete) = b.rebootstrap_progress(f.public).await.unwrap().unwrap();
    assert_eq!((cursor, complete), (next, false));
    assert_eq!(all_rows(&f, &b).await, shown);
    let mut after = cursor;
    while let Some(cursor) = after {
        let page = page_of(&a, (&b_key, &b_credentials), &signed, Some(cursor)).await;
        after = page.next;
        b.stage_checkpoint_page(page).await.unwrap();
    }
    let report = b.finish_rebootstrap(f.public).await.unwrap();
    assert_eq!(report.checkpoint, signed.id().unwrap());
    import_no_frames(&f, &a, (&b, &b_key, &b_credentials)).await;
    assert_eq!(all_rows(&f, &b).await, all_rows(&f, &a).await);
    let status = b.checkpoint_status(f.public).await.unwrap();
    assert_eq!(
        status.checkpoint.unwrap().id().unwrap(),
        signed.id().unwrap()
    );
    b.audit(f.public).await.unwrap();
    drop(b);
    open(&f, &path, &b_key)
        .await
        .0
        .audit(f.public)
        .await
        .unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_tampered_checkpoint_page_is_refused_before_anything_is_stored() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, _) = open(&f, &dir.path().join("a.db"), &a_key).await;
    for index in 0..40 {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    let signed = compacted(&f, &a).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    share_graph(&f, &a, (&b, &b_key, &b_credentials)).await;
    b.begin_rebootstrap(signed.clone()).await.unwrap();
    let first = page_of(&a, (&b_key, &b_credentials), &signed, None).await;
    let second = page_of(&a, (&b_key, &b_credentials), &signed, first.next).await;
    let key = [11; 32];
    let mut changed = first.clone();
    crate::replica::checkpoint::forge_page(&mut changed, &key, |rows| {
        rows[0].1 = rows[1].1.clone();
    });
    let mut dropped = first.clone();
    crate::replica::checkpoint::forge_page(&mut dropped, &key, |rows| {
        rows.remove(1);
    });
    let mut reordered = first.clone();
    crate::replica::checkpoint::forge_page(&mut reordered, &key, |rows| rows.swap(0, 1));
    let mut second_rows_in_first_place = first.clone();
    second_rows_in_first_place.rows = second.rows.clone();
    for forged in [changed, dropped, reordered, second_rows_in_first_place] {
        assert!(b.stage_checkpoint_page(forged).await.is_err());
        assert!(all_rows(&f, &b).await.is_empty());
        let (_, cursor, _) = b.rebootstrap_progress(f.public).await.unwrap().unwrap();
        assert_eq!(cursor, None);
    }
    let before = crate::tests::compaction::audit::snapshot(&b).await;
    for defect in 0..7 {
        let mut malformed = first.clone();
        crate::replica::checkpoint::forge_page_legend(
            &mut malformed,
            &key,
            &a_key,
            |legend, creations, _origins| match defect {
                0 => legend.clear(),
                1 => legend.push(legend[0].clone()),
                2 => legend.push("a".into()),
                3 => creations.clear(),
                4 => creations.push(creations[0]),
                5 => creations.swap(0, 1),
                _ => {
                    creations.push(Hash::new(b"unused page creation"));
                    creations.sort();
                }
            },
        );
        assert!(
            b.stage_checkpoint_page(malformed).await.is_err(),
            "legend defect {defect}"
        );
        assert_eq!(crate::tests::compaction::audit::snapshot(&b).await, before);
    }
    b.stage_checkpoint_page(first).await.unwrap();
    assert!(!all_rows(&f, &b).await.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_direct_page_never_overwrites_an_existing_row() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, _) = open(&f, &dir.path().join("a.db"), &a_key).await;
    for index in 0..20 {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    let signed = compacted(&f, &a).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    share_graph(&f, &a, (&b, &b_key, &b_credentials)).await;
    b.begin_rebootstrap(signed.clone()).await.unwrap();
    let first = page_of(&a, (&b_key, &b_credentials), &signed, None).await;
    let cursor = first.next;
    assert!(cursor.is_some());
    b.stage_checkpoint_page(first).await.unwrap();
    let mut page = page_of(&a, (&b_key, &b_credentials), &signed, cursor).await;
    let mut duplicate = Vec::new();
    crate::replica::checkpoint::forge_page(&mut page, &[11; 32], |rows| {
        duplicate = rows.last().unwrap().0.clone();
    });
    {
        let inner = b.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute(
                "INSERT INTO secure_rows SELECT scope,?,fields FROM secure_rows WHERE scope=(SELECT id FROM secure_scope_state WHERE scope=?) LIMIT 1",
                crate::storage::bindings(vec![
                    SqlValue::Blob(duplicate),
                    SqlValue::Blob(encode(&f.public).unwrap()),
                ]),
            )
            .await
            .unwrap();
    }
    let before = crate::tests::compaction::audit::snapshot(&b).await;
    assert!(matches!(
        b.stage_checkpoint_page(page).await,
        Err(Error::Corrupt(_))
    ));
    assert_eq!(crate::tests::compaction::audit::snapshot(&b).await, before);
    assert_eq!(
        b.rebootstrap_progress(f.public).await.unwrap().unwrap().1,
        cursor
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checkpoint_creation_clocks_agree_within_and_across_pages() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, _) = open(&f, &dir.path().join("a.db"), &a_key).await;
    a.author_buffered(
        handle(0),
        (0..24)
            .flat_map(|index| insert(&f, index, "base"))
            .collect(),
        vec![],
    )
    .await
    .unwrap();
    let signed = compacted(&f, &a).await;
    for direct in [true, false] {
        let (b, credentials) = open(&f, &dir.path().join(format!("b-{direct}.db")), &b_key).await;
        if !direct {
            b.author_buffered(handle(100), insert(&f, 100, "local"), vec![])
                .await
                .unwrap();
        }
        share_graph(&f, &a, (&b, &b_key, &credentials)).await;
        b.begin_rebootstrap(signed.clone()).await.unwrap();
        let first = page_of(&a, (&b_key, &credentials), &signed, None).await;
        assert!(first.next.is_some());
        let mut conflicting = first.clone();
        crate::replica::checkpoint::forge_page_clocks(&mut conflicting, &[11; 32], &a_key, false);
        let before = crate::tests::compaction::audit::snapshot(&b).await;
        assert!(
            b.stage_checkpoint_page(conflicting)
                .await
                .unwrap_err()
                .to_string()
                .contains("checkpoint creation clocks disagree")
        );
        assert_eq!(crate::tests::compaction::audit::snapshot(&b).await, before);
        let cursor = first.next;
        b.stage_checkpoint_page(first).await.unwrap();
        let mut second = page_of(&a, (&b_key, &credentials), &signed, cursor).await;
        crate::replica::checkpoint::forge_page_clocks(&mut second, &[11; 32], &a_key, true);
        let before = crate::tests::compaction::audit::snapshot(&b).await;
        assert!(
            b.stage_checkpoint_page(second)
                .await
                .unwrap_err()
                .to_string()
                .contains("checkpoint creation clocks disagree")
        );
        assert_eq!(crate::tests::compaction::audit::snapshot(&b).await, before);
        let mut after = cursor;
        while let Some(cursor) = after {
            let page = page_of(&a, (&b_key, &credentials), &signed, Some(cursor)).await;
            after = page.next;
            b.stage_checkpoint_page(page).await.unwrap();
        }
        b.finish_rebootstrap(f.public).await.unwrap();
        b.audit(f.public).await.unwrap();
        assert_eq!(
            count(&b, "SELECT count(*) FROM secure_checkpoint_stubs").await,
            1
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_import_asks_for_the_next_page_while_it_stores_the_current_one() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, a_credentials) = open(&f, &dir.path().join("a.db"), &a_key).await;
    for index in 0..40 {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    compacted(&f, &a).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    share_graph(&f, &a, (&b, &b_key, &b_credentials)).await;
    let (mut session, mut serving) = network::link::testing::sessions(
        (&b, b_key.clone(), b_credentials),
        (&a, a_key.clone(), a_credentials),
    )
    .await
    .unwrap();
    b.inject_stage_fault(Stage::Import, 0).await;
    let (pages, imported) = tokio::join!(serving.serve_counting_pages(&a), async {
        let imported = session.bootstrap_scope(&b, f.public, 4096).await;
        drop_like_a_failed_sync(session);
        imported
    });
    assert!(
        matches!(imported, Err(Error::InjectedFailure)),
        "{:?}",
        imported.err()
    );
    assert_eq!(pages, 1);
    assert!(all_rows(&f, &b).await.is_empty());
    let (_, cursor, _) = b.rebootstrap_progress(f.public).await.unwrap().unwrap();
    assert_eq!(
        cursor, None,
        "the failed page was not stored, so the import resumes from it"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_import_that_cannot_store_its_pages_leaves_its_session_usable() {
    const ROWS: u16 = 320;
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, a_credentials) = open(&f, &dir.path().join("a.db"), &a_key).await;
    for index in 0..ROWS {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    compacted(&f, &a).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    share_graph(&f, &a, (&b, &b_key, &b_credentials)).await;
    let (mut session, mut serving) = network::link::testing::sessions(
        (&b, b_key.clone(), b_credentials),
        (&a, a_key.clone(), a_credentials),
    )
    .await
    .unwrap();
    b.inject_stage_fault(Stage::Import, 0).await;
    let (pulls, imported) = tokio::join!(serving.serve_counting_pages(&a), async {
        let failed = session.bootstrap_scope(&b, f.public, 4096).await;
        assert!(matches!(failed, Err(Error::InjectedFailure)));
        let imported = session.bootstrap_scope(&b, f.public, 4096).await;
        drop_like_a_failed_sync(session);
        imported
    });
    imported.unwrap();
    assert!(
        pulls > 5,
        "the first import must fail with a request open: {pulls}"
    );
    assert_eq!(all_rows(&f, &b).await.len(), usize::from(ROWS));
}

struct OneAnsweredPull {
    imported: Result<(), Error>,
    served_pages: usize,
    staged_pages: i64,
    staged: Option<(Option<Commitment>, bool)>,
    shown: usize,
}

const ONE_PULL_ROWS: u16 = 160;

async fn import_over_one_answered_pull(stage_fault: bool) -> OneAnsweredPull {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, a_credentials) = open(&f, &dir.path().join("a.db"), &a_key).await;
    let name = "n".repeat(200);
    for index in 0..ONE_PULL_ROWS {
        a.author_buffered(handle(index), insert(&f, index, &name), vec![])
            .await
            .unwrap();
    }
    compacted(&f, &a).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    share_graph(&f, &a, (&b, &b_key, &b_credentials)).await;
    let (mut session, serving) = network::link::testing::sessions(
        (&b, b_key.clone(), b_credentials),
        (&a, a_key.clone(), a_credentials),
    )
    .await
    .unwrap();
    if stage_fault {
        b.inject_stage_fault(Stage::Import, 0).await;
    }
    let (imported, served_pages) = tokio::join!(
        async {
            let imported = session.bootstrap_scope(&b, f.public, 4096).await;
            drop_like_a_failed_sync(session);
            imported
        },
        serving.serve_pulls(&a, 1)
    );
    OneAnsweredPull {
        imported: imported.map(drop),
        served_pages,
        staged_pages: count(&b, "SELECT count(*) FROM secure_rebootstrap_pages").await,
        staged: b
            .rebootstrap_progress(f.public)
            .await
            .unwrap()
            .map(|(_, cursor, complete)| (cursor, complete)),
        shown: all_rows(&f, &b).await.len(),
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pages_received_before_a_link_ends_are_staged_so_the_import_resumes_after_them() {
    let pull = import_over_one_answered_pull(false).await;
    assert!(pull.imported.is_err(), "{:?}", pull.imported);
    let (cursor, complete) = pull.staged.unwrap();
    assert!(!complete, "the first pull must leave pages to fetch");
    assert!(cursor.is_some());
    assert_eq!(
        pull.staged_pages,
        i64::try_from(pull.served_pages).unwrap(),
        "every page of the one answered pull is staged although the link ended before a full batch"
    );
    assert!(
        pull.shown > 0 && pull.shown < usize::from(ONE_PULL_ROWS),
        "{}",
        pull.shown
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_failed_pull_reports_its_own_error_when_staging_its_received_pages_also_fails() {
    let pull = import_over_one_answered_pull(true).await;
    assert!(
        matches!(
            pull.imported,
            Err(Error::Io(ref error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
        ),
        "the retry decision needs the pull's error, not the staging fault: {:?}",
        pull.imported
    );
    assert_eq!(pull.staged, Some((None, false)));
    assert_eq!(pull.staged_pages, 0);
    assert_eq!(pull.shown, 0);
}

fn drop_like_a_failed_sync(session: NativeSession) {
    drop(session);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn writes_during_a_fresh_import_apply_over_its_rows_after_the_switch() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, _) = open(&f, &dir.path().join("a.db"), &a_key).await;
    for index in 0..40 {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    let signed = compacted(&f, &a).await;
    let later = a
        .author(handle(41), insert(&f, 41, "later"), vec![])
        .await
        .unwrap();
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &b_key).await;
    share_graph(&f, &a, (&b, &b_key, &b_credentials)).await;
    b.begin_rebootstrap(signed.clone()).await.unwrap();
    let mut after = None;
    let first = page_of(&a, (&b_key, &b_credentials), &signed, after).await;
    after = first.next;
    b.stage_checkpoint_page(first).await.unwrap();
    b.receive(later).await.unwrap();
    let shown = b
        .snapshot_page(f.public, None, MAX_SNAPSHOT_ROWS)
        .await
        .unwrap();
    assert!(
        !shown.complete && !shown.rows.contains_key(&id(41)),
        "the source's later frame waits, so reads report the scope incomplete"
    );
    b.author(handle(50), insert(&f, 50, "local"), vec![])
        .await
        .unwrap();
    let shown = b
        .snapshot_page(f.public, None, MAX_SNAPSHOT_ROWS)
        .await
        .unwrap();
    assert!(
        shown.rows.contains_key(&id(50)),
        "a local write applies at once during the import"
    );
    while let Some(cursor) = after {
        let page = page_of(&a, (&b_key, &b_credentials), &signed, Some(cursor)).await;
        after = page.next;
        b.stage_checkpoint_page(page).await.unwrap();
    }
    let report = b.finish_rebootstrap(f.public).await.unwrap();
    assert_eq!(report.reapplied.len(), 1);
    import_no_frames(&f, &a, (&b, &b_key, &b_credentials)).await;
    let rows = all_rows(&f, &b).await;
    assert_eq!(rows.len(), 42);
    assert!(rows.contains_key(&id(41)) && rows.contains_key(&id(50)));
    b.audit(f.public).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_imported_checkpoint_is_served_onward_with_its_signer_pages() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let (a, _) = open(&f, &dir.path().join("a.db"), &keys[0]).await;
    let (b, b_credentials) = open(&f, &dir.path().join("b.db"), &keys[1]).await;
    let (c, c_credentials) = open(&f, &dir.path().join("c.db"), &keys[2]).await;
    for index in 0..40 {
        a.author_buffered(handle(index), insert(&f, index, "base"), vec![])
            .await
            .unwrap();
    }
    let signed = compacted(&f, &a).await;
    for (source, target, peer) in [
        (&a, &b, (&keys[1], &b_credentials)),
        (&b, &c, (&keys[2], &c_credentials)),
    ] {
        share_graph(&f, source, (target, peer.0, peer.1)).await;
        target.begin_rebootstrap(signed.clone()).await.unwrap();
        let mut after = None;
        loop {
            let page = page_of(source, peer, &signed, after).await;
            after = page.next;
            target.stage_checkpoint_page(page).await.unwrap();
            if after.is_none() {
                break;
            }
        }
        target.finish_rebootstrap(f.public).await.unwrap();
        let empty = import_no_frames(&f, source, (target, peer.0, peer.1)).await;
        assert_eq!(
            empty.id().unwrap(),
            a.checkpoint(f.private).await.unwrap().id().unwrap(),
            "a keyless relay serves the original no-frames statement"
        );
    }
    assert_eq!(all_rows(&f, &c).await, all_rows(&f, &a).await);
    c.audit(f.public).await.unwrap();
    c.audit(f.private).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unpartitioned_checkpoint_preserves_other_tables_selector_grants() {
    let fixture = Fixture::new();
    let directory = Scratch::new().await;
    let node = PrivateKey::new();
    let principal = PrivateKey::new();
    let root = crate::credentials::Authority::owner(&fixture.publisher)
        .issue_person(
            principal.public_key(),
            rocky_credentials::Granted {
                grants: fixture.full(),
                partitions: vec![crate::credentials::PartitionGrant {
                    domain: fixture.private.domain,
                    table: fixture.private.table,
                    selector: rocky_core::PartitionSelector(
                        [(
                            fixture.app().field("salary"),
                            rocky_core::PartitionSelection::Any,
                        )]
                        .into(),
                    ),
                    rows: RowSelection::All,
                    rights: [Right::Read].into(),
                    fields: [fixture.app().field("salary")].into_iter().collect(),
                }],
                ..Default::default()
            },
            crate::tests::validity(),
        )
        .unwrap();
    let mut config = fixture.config(&node, fixture.full(), &[fixture.public]);
    config.credentials = CredentialChain(vec![root])
        .complete(&principal, &node)
        .unwrap();
    let replica =
        EncryptedReplica::open(directory.path().join("mixed.sqlite"), fixture.app(), config)
            .await
            .unwrap();
    replica
        .author(handle(1), insert(&fixture, 1, "base"), vec![])
        .await
        .unwrap();
    let signed = compacted(&fixture, &replica).await;
    replica
        .verify_checkpoint_at_for_test(&signed, now().unwrap())
        .await
        .unwrap();
    assert_eq!(signed.signer(), node.public_key());
}

mod no_frames;

mod audit;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checkpoint_pages_travel_in_windows_of_four_and_install_in_order() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let (a, a_credentials) = open(&f, &dir.path().join("window-a.db"), &a_key).await;
    let name = "w".repeat(200);
    for index in 0..48 {
        a.author_buffered(handle(index), insert(&f, index, &name), vec![])
            .await
            .unwrap();
    }
    compacted(&f, &a).await;
    let (b, b_credentials) = open(&f, &dir.path().join("window-b.db"), &b_key).await;
    share_graph(&f, &a, (&b, &b_key, &b_credentials)).await;
    let (mut client, mut server) = network::link::testing::sessions(
        (&b, b_key.clone(), b_credentials),
        (&a, a_key, a_credentials),
    )
    .await
    .unwrap();
    let ((pulled, requests), served) = tokio::join!(
        async {
            let report = client.rebootstrap(&b, f.public, 4096).await.unwrap();
            let requests = client.sent_counts.checkpoint_requests;
            client.close().await.unwrap();
            (report, requests)
        },
        server.serve_to_end(&a)
    );
    served.unwrap();
    assert!(
        server.sent_counts.checkpoint_pages > 4,
        "{:?}",
        server.sent_counts
    );
    assert_eq!(requests, server.sent_counts.checkpoint_pages.div_ceil(4));
    assert_eq!(
        a.checkpoint_offer(
            b_key.public_key(),
            &f.credentials(&b_key, f.full()),
            f.public
        )
        .await
        .unwrap()
        .unwrap()
        .id()
        .unwrap(),
        pulled.checkpoint
    );
    assert_eq!(all_rows(&f, &a).await, all_rows(&f, &b).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_partial_page_resumes_with_smaller_pages_and_is_served_onward() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let (a, _) = open(&f, &dir.path().join("prefix-a.db"), &keys[0]).await;
    let name = "prefix".repeat(32);
    for index in 1..=24 {
        a.author(handle(index), insert(&f, index, &name), vec![])
            .await
            .unwrap();
    }
    let signed = compacted(&f, &a).await;
    let checkpoint = signed.id().unwrap();
    let (b, credentials) = open(&f, &dir.path().join("prefix-b.db"), &keys[1]).await;
    share_graph(&f, &a, (&b, &keys[1], &credentials)).await;
    b.begin_rebootstrap(signed.clone()).await.unwrap();
    let page = a
        .checkpoint_page(
            keys[1].public_key(),
            &credentials,
            f.public,
            checkpoint,
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    assert!(page.next.is_none_or(|next| next > id(8)));
    b.inject_stage_fault(Stage::Import, 1).await;
    assert!(matches!(
        b.stage_checkpoint_page(page).await,
        Err(Error::InjectedFailure)
    ));
    assert_eq!(b.imported_rows(f.public, checkpoint).await.unwrap(), 8);
    assert_eq!(
        b.rebootstrap_progress(f.public).await.unwrap().unwrap().1,
        None
    );
    let mut cursor = None;
    loop {
        let page = a
            .checkpoint_page(
                keys[1].public_key(),
                &credentials,
                f.public,
                checkpoint,
                cursor,
                4096,
            )
            .await
            .unwrap();
        if cursor.is_none() {
            assert!(page.next.is_some_and(|next| next < id(8)));
        }
        cursor = page.next;
        b.stage_checkpoint_page(page).await.unwrap();
        if cursor.is_none() {
            break;
        }
    }
    b.finish_rebootstrap(f.public).await.unwrap();
    assert_eq!(all_rows(&f, &b).await, all_rows(&f, &a).await);
    b.audit(f.public).await.unwrap();
    let (c, credentials) = open(&f, &dir.path().join("prefix-c.db"), &keys[2]).await;
    share_graph(&f, &b, (&c, &keys[2], &credentials)).await;
    c.begin_rebootstrap(signed).await.unwrap();
    let mut cursor = None;
    loop {
        let page = b
            .checkpoint_page(
                keys[2].public_key(),
                &credentials,
                f.public,
                checkpoint,
                cursor,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        cursor = page.next;
        c.stage_checkpoint_page(page).await.unwrap();
        if cursor.is_none() {
            break;
        }
    }
    c.finish_rebootstrap(f.public).await.unwrap();
    assert_eq!(all_rows(&f, &c).await, all_rows(&f, &a).await);
    c.audit(f.public).await.unwrap();
}

async fn export_during(
    source: &Replica,
    peer: (&PrivateKey, &CredentialChain),
    signed: &SignedCheckpoint,
    change: impl std::future::Future<Output = ()>,
) -> Result<CheckpointPage, Error> {
    let export = source.checkpoint_page(
        peer.0.public_key(),
        peer.1,
        signed.statement.scope,
        signed.id().unwrap(),
        None,
        MAX_SECURE_FRAME,
    );
    change_during_checkpoint_export(source, export, change).await
}

async fn change_during_checkpoint_export<T: std::fmt::Debug>(
    source: &Replica,
    export: impl std::future::Future<Output = T>,
    change: impl std::future::Future<Output = ()>,
) -> T {
    let (reached, waiting) = tokio::sync::oneshot::channel();
    let (resume, paused) = tokio::sync::oneshot::channel();
    source
        .pause_checkpoint_export_for_test(reached, paused)
        .await;
    tokio::pin!(export);
    tokio::select! {
        result = &mut export => panic!("export ended before the pause: {result:?}"),
        reached = waiting => reached.unwrap(),
    }
    change.await;
    resume.send(()).unwrap();
    export.await
}

async fn checkpoint_for_export(f: &Fixture, source: &Replica, rows: u16) -> SignedCheckpoint {
    for index in 1..=rows {
        source
            .author_buffered(handle(index), insert(f, index, "export"), vec![])
            .await
            .unwrap();
    }
    compacted(f, source).await
}

struct CheckpointRelay {
    origin: Replica,
    replica: Replica,
    node: PrivateKey,
    credentials: CredentialChain,
    signed: SignedCheckpoint,
}

impl CheckpointRelay {
    async fn open(f: &Fixture, dir: &Scratch, rows: u16) -> Self {
        let (origin, _) = open(f, &dir.path().join("origin.db"), &PrivateKey::new()).await;
        let node = PrivateKey::new();
        let (replica, credentials) = open(f, &dir.path().join("relay.db"), &node).await;
        let signed = checkpoint_for_export(f, &origin, rows).await;
        let checkpoint = signed.id().unwrap();
        share_graph(f, &origin, (&replica, &node, &credentials)).await;
        replica.begin_rebootstrap(signed.clone()).await.unwrap();
        let mut after = None;
        loop {
            let page = origin
                .checkpoint_page(
                    node.public_key(),
                    &credentials,
                    f.public,
                    checkpoint,
                    after,
                    MAX_SECURE_FRAME,
                )
                .await
                .unwrap();
            after = page.next;
            replica.stage_checkpoint_page(page).await.unwrap();
            if after.is_none() {
                break;
            }
        }
        replica.finish_rebootstrap(f.public).await.unwrap();
        Self {
            origin,
            replica,
            node,
            credentials,
            signed,
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checkpoint_export_finishes_the_first_window_during_an_unrelated_install() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let relay = CheckpointRelay::open(&f, &dir, ONE_PULL_ROWS).await;
    let checkpoint = relay.signed.id().unwrap();
    let peer = PrivateKey::new();
    let (target, credentials) = open(&f, &dir.path().join("target.db"), &peer).await;
    share_graph(&f, &relay.replica, (&target, &peer, &credentials)).await;
    assert!(relay.replica.checkpoint(f.private).await.is_err());
    let (mut client, server) = network::link::testing::sessions(
        (&target, peer, credentials),
        (
            &relay.replica,
            relay.node.clone(),
            relay.credentials.clone(),
        ),
    )
    .await
    .unwrap();

    let serving = change_during_checkpoint_export(
        &relay.replica,
        server.serve_pulls(&relay.replica, 1),
        async {
            assert_eq!(
                target.rebootstrap_progress(f.public).await.unwrap(),
                Some((checkpoint, None, false))
            );
            import_no_frames(
                &f,
                &relay.origin,
                (&relay.replica, &relay.node, &relay.credentials),
            )
            .await;
            assert!(relay.replica.checkpoint(f.private).await.is_ok());
        },
    );
    let (imported, served) = tokio::join!(
        async {
            let imported = client.bootstrap_scope(&target, f.public, 4096).await;
            drop(client);
            imported
        },
        serving
    );
    assert!(matches!(imported, Err(Error::Io(_))), "{imported:?}");
    assert_eq!(served, 4, "every page of the first window is served");
    assert_eq!(
        count(&target, "SELECT count(*) FROM secure_rebootstrap_pages").await,
        4
    );
    assert!(
        matches!(target.rebootstrap_progress(f.public).await.unwrap(), Some((staged, Some(_), false)) if staged == checkpoint),
        "the staging cursor advances across the first window"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checkpoint_export_refuses_a_changed_stored_signer_page() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let relay = CheckpointRelay::open(&f, &dir, 24).await;
    let peer = PrivateKey::new();
    let (target, credentials) = open(&f, &dir.path().join("target.db"), &peer).await;
    share_graph(&f, &relay.replica, (&target, &peer, &credentials)).await;

    let exported = export_during(&relay.replica, (&peer, &credentials), &relay.signed, async {
        let mut inner = relay.replica.inner.lock(crate::replica::Class::Background).await;
        let removed = inner.conn.execute(
            "DELETE FROM secure_checkpoint_pages WHERE after=X'' AND scope=(SELECT id FROM secure_scope_state WHERE scope=?)",
            [encode(&f.public).unwrap()],
        ).await.unwrap();
        assert_eq!(removed, 1);
        inner.note_commit().await;
    })
    .await;
    assert!(
        matches!(&exported, Err(Error::Application(cause)) if cause.is::<crate::network::CheckpointSourceChanged>()),
        "the export used a signer page that was removed during the export"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checkpoint_import_finishes_after_the_serving_scope_compacts_again() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a, _) = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let signed = checkpoint_for_export(&f, &a, 40).await;
    let checkpoint = signed.id().unwrap();
    let expected = all_rows(&f, &a).await;
    a.author(handle(41), insert(&f, 41, "later"), vec![])
        .await
        .unwrap();
    seal_main(&a, &f.publisher, f.public.domain).await;
    let peer = PrivateKey::new();
    let (b, credentials) = open(&f, &dir.path().join("b.db"), &peer).await;
    share_graph(&f, &a, (&b, &peer, &credentials)).await;
    b.begin_rebootstrap(signed).await.unwrap();
    let first = a
        .checkpoint_page(
            peer.public_key(),
            &credentials,
            f.public,
            checkpoint,
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    let mut after = Some(first.next.expect("the first page leaves rows to pull"));
    b.stage_checkpoint_page(first).await.unwrap();

    let export = a.checkpoint_page(
        peer.public_key(),
        &credentials,
        f.public,
        checkpoint,
        after,
        MAX_SECURE_FRAME,
    );
    let second = change_during_checkpoint_export(&a, export, async {
        a.compact(f.public.domain, 0).await.unwrap();
    })
    .await
    .unwrap();
    after = Some(
        second
            .next
            .expect("another page follows the interrupted page"),
    );
    b.stage_checkpoint_page(second).await.unwrap();
    let replaced = a.checkpoint(f.public).await.unwrap().id().unwrap();
    assert_ne!(replaced, checkpoint);
    let offered = a
        .checkpoint_offer(peer.public_key(), &credentials, f.public)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(offered.id().unwrap(), checkpoint);

    let newcomer = PrivateKey::new();
    let (c, fresh) = open(&f, &dir.path().join("c.db"), &newcomer).await;
    share_graph(&f, &a, (&c, &newcomer, &fresh)).await;
    let offered = a
        .checkpoint_offer(newcomer.public_key(), &fresh, f.public)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(offered.id().unwrap(), replaced);
    assert!(matches!(
        a.checkpoint_page(newcomer.public_key(), &fresh, f.public, checkpoint, after, MAX_SECURE_FRAME).await,
        Err(Error::Application(cause)) if cause.is::<crate::network::CheckpointSuperseded>()
    ));

    while after.is_some() {
        let page = a
            .checkpoint_page(
                peer.public_key(),
                &credentials,
                f.public,
                checkpoint,
                after,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        after = page.next;
        b.stage_checkpoint_page(page).await.unwrap();
    }
    assert_eq!(
        b.finish_rebootstrap(f.public).await.unwrap().checkpoint,
        checkpoint
    );
    assert_eq!(all_rows(&f, &b).await, expected);
    let offered = a
        .checkpoint_offer(peer.public_key(), &credentials, f.public)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(offered.id().unwrap(), replaced);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checkpoint_export_refuses_an_untracked_source_change_for_its_scope() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let source_key = PrivateKey::new();
    let (a, source_credentials) = open(&f, &dir.path().join("a.db"), &source_key).await;
    let signed = checkpoint_for_export(&f, &a, 24).await;
    let peer = PrivateKey::new();
    let (b, credentials) = open(&f, &dir.path().join("b.db"), &peer).await;
    share_graph(&f, &a, (&b, &peer, &credentials)).await;
    let mut statement = signed.statement.clone();
    statement.previous = Some(signed.id().unwrap());
    statement.sequence += 1;
    let replacement = SignedCheckpoint::sign(statement, &source_key, source_credentials).unwrap();

    let exported = export_during(&a, (&peer, &credentials), &signed, async {
        let mut inner = a.inner.lock(crate::replica::Class::Background).await;
        inner.conn.execute(
            "UPDATE secure_checkpoints SET sequence=sequence+1,signed=?1 WHERE scope=(SELECT id FROM secure_scope_state WHERE scope=?2)",
            [replacement.to_bytes().unwrap(), encode(&f.public).unwrap()],
        ).await.unwrap();
        inner.note_commit().await;
    })
    .await;
    assert!(
        matches!(&exported, Err(Error::Application(cause)) if cause.is::<crate::network::CheckpointSourceChanged>()),
        "{exported:?}"
    );
    assert_eq!(
        a.checkpoint(f.public).await.unwrap().id().unwrap(),
        replacement.id().unwrap()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checkpoint_export_refuses_a_peer_revoked_during_the_export() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a, _) = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let signed = checkpoint_for_export(&f, &a, 24).await;
    let peer = PrivateKey::new();
    let (b, credentials) = open(&f, &dir.path().join("b.db"), &peer).await;
    share_graph(&f, &a, (&b, &peer, &credentials)).await;
    let revocations = revoking(
        &f.publisher,
        f.public.domain.app,
        &[credentials.principal().unwrap()],
        &[],
    );

    let exported = export_during(&a, (&peer, &credentials), &signed, async {
        assert_eq!(a.learn_revocations(&revocations).await.unwrap().len(), 1);
    })
    .await;
    assert!(
        matches!(&exported, Err(Error::Application(cause)) if cause.is::<crate::network::CheckpointSourceChanged>()),
        "{exported:?}"
    );
    assert!(
        a.checkpoint_page(
            peer.public_key(),
            &credentials,
            f.public,
            signed.id().unwrap(),
            None,
            MAX_SECURE_FRAME
        )
        .await
        .is_err()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checkpoint_preflight_validates_only_its_scope_and_authority() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a, _) = open(
        &f,
        &dir.path().join("preflight-source.db"),
        &PrivateKey::new(),
    )
    .await;
    for index in 1..=12 {
        a.author(handle(index), insert(&f, index, "preflight"), vec![])
            .await
            .unwrap();
    }
    let signed = compacted(&f, &a).await;
    for interference in ["metadata", "scope", "authority"] {
        let peer = PrivateKey::new();
        let (b, credentials) = open(
            &f,
            &dir.path().join(format!("preflight-{interference}.db")),
            &peer,
        )
        .await;
        share_graph(&f, &a, (&b, &peer, &credentials)).await;
        b.begin_rebootstrap(signed.clone()).await.unwrap();
        let page = a
            .checkpoint_page(
                peer.public_key(),
                &credentials,
                f.public,
                signed.id().unwrap(),
                None,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        let (reached, waiting) = tokio::sync::oneshot::channel();
        let (resume, paused) = tokio::sync::oneshot::channel();
        b.pause_checkpoint_store_for_test(reached, paused).await;
        let staging = b.stage_checkpoint_page(page.clone());
        let change = async {
            waiting.await.unwrap();
            let mut inner = b.inner.lock(crate::replica::Class::Background).await;
            match interference {
                "scope" => {
                    inner
                        .conn
                        .execute("UPDATE secure_rebootstrap SET sets=sets", ())
                        .await
                        .unwrap();
                }
                "authority" => {
                    inner.authority += 1;
                }
                _ => {
                    inner
                        .conn
                        .execute(
                            "UPDATE secure_metadata SET revision=revision+1 WHERE id=1",
                            (),
                        )
                        .await
                        .unwrap();
                    inner.invalidate_context();
                }
            }
            inner.note_commit().await;
            drop(inner);
            resume.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(staging, change);
        if interference != "metadata" {
            assert!(matches!(result, Err(Error::RetryExhausted)));
            assert_eq!(
                b.imported_rows(f.public, signed.id().unwrap())
                    .await
                    .unwrap(),
                0
            );
            b.stage_checkpoint_page(page).await.unwrap();
        } else {
            result.unwrap();
        }
        b.finish_rebootstrap(f.public).await.unwrap();
        assert_eq!(all_rows(&f, &b).await, all_rows(&f, &a).await);
        b.audit(f.public).await.unwrap();
    }
}
