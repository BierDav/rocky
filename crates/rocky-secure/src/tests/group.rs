use super::*;
use crate::replica::group::GroupFault;
use crate::storage::rows;
use rocky_core::{RowApplication, SqlValue};
use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn insert(f: &Fixture, row: u8) -> Vec<RowChange> {
    vec![change(
        f.public,
        row,
        None,
        Some(f.app().name(&format!("row-{row}"))),
    )]
}
async fn open(
    f: &Fixture,
    path: &std::path::Path,
    node: &PrivateKey,
) -> EncryptedReplica<Employees> {
    EncryptedReplica::open(path, f.app(), f.config(node, f.full(), &[f.public]))
        .await
        .unwrap()
}
async fn frames(replica: &EncryptedReplica<Employees>, f: &Fixture, node: &PrivateKey) -> usize {
    let credentials = f.credentials(node, f.full());
    let mut count = 0;
    let mut cursor = None;
    loop {
        let page = replica
            .transfer_page(
                node.public_key(),
                &credentials,
                &[f.public],
                cursor,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        count += page.frames.len();
        cursor = page.next;
        if cursor.is_none() {
            return count;
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn open_verifies_buffered_commits_full_flushes_manual_checkpoints_and_no_busy_timeout() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    for (pragma, expected) in [
        ("PRAGMA journal_mode", SqlValue::Text("wal".into())),
        ("PRAGMA synchronous", SqlValue::Integer(1)),
        ("PRAGMA fullfsync", SqlValue::Integer(1)),
        ("PRAGMA checkpoint_fullfsync", SqlValue::Integer(1)),
        ("PRAGMA wal_autocheckpoint", SqlValue::Integer(0)),
        ("PRAGMA busy_timeout", SqlValue::Integer(0)),
        ("PRAGMA foreign_keys", SqlValue::Integer(1)),
    ] {
        assert_eq!(
            rows(&inner.conn, pragma).await.unwrap(),
            vec![vec![expected]],
            "{pragma}"
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_configured_page_cache_sizes_the_writer_connection() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let cache = async |path: &std::path::Path, page_cache: Option<crate::PageCache>| {
        let config: crate::OpenConfig = f.config(&node, f.full(), &[f.public]).into();
        let config = match page_cache {
            Some(page_cache) => config.with_page_cache(page_cache),
            None => config,
        };
        let replica = EncryptedReplica::open(path, f.app(), config).await.unwrap();
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        let mut sizes = Vec::new();
        for pragma in ["PRAGMA cache_size", "PRAGMA temp.cache_size"] {
            sizes.extend(rows(&inner.conn, pragma).await.unwrap());
        }
        sizes
    };
    let server = crate::PageCache::mebibytes(std::num::NonZeroU16::new(512).unwrap());
    assert_eq!(
        cache(&dir.path().join("server.db"), Some(server)).await,
        vec![vec![SqlValue::Integer(-256 * 1024)]; 2],
        "half of the budget for the main schema and half for temporary tables, in KiB"
    );
    assert_eq!(
        cache(&dir.path().join("default.db"), None).await,
        vec![
            vec![SqlValue::Integer(
                -i64::from(crate::replica::group::CACHE_MIB) * 512
            )];
            2
        ]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn explicit_wal_flush_covers_buffered_writes_without_changing_contents() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("a.db");
    let replica = open(&f, &path, &PrivateKey::new()).await;
    let buffered = replica
        .author_buffered([1; 32], insert(&f, 1), vec![])
        .await
        .unwrap();
    assert!(replica.durable_commit().await < buffered.commit);
    let wal = path.with_extension("db-wal");
    let contents = rocky_platform::fs::read(&wal).unwrap();
    #[cfg(windows)]
    assert_eq!(
        std::fs::File::open(&wal)
            .unwrap()
            .sync_all()
            .unwrap_err()
            .raw_os_error(),
        Some(5)
    );
    assert!(replica.flush().await.unwrap() >= buffered.commit);
    assert_eq!(rocky_platform::fs::read(wal).unwrap(), contents);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn concurrent_authors_share_one_flush_and_keep_their_own_frames() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = open(&f, &dir.path().join("a.db"), &node).await;
    let mut observer = replica.observe_revision();
    let before = replica.group_commits().await;
    let mut tasks = rocky_platform::task::JoinSet::new();
    for row in 1..=8u8 {
        let (replica, changes) = (replica.clone(), insert(&f, row));
        tasks.spawn(async move {
            let frame = replica.author([row; 32], changes, vec![]).await;
            (row, frame)
        });
    }
    let mut authored = BTreeMap::new();
    while let Some(result) = tasks.join_next().await {
        let (row, frame) = result.unwrap();
        authored.insert(row, frame.unwrap());
    }
    let commits = replica.group_commits().await - before;
    assert_eq!(commits, 4);
    assert_eq!(replica.watermark().await.2, 1);
    let sequences: BTreeSet<_> = authored
        .values()
        .map(|frame| frame.operation().unwrap().header.seq_num)
        .collect();
    assert_eq!(sequences, (0..8).collect());
    for (row, frame) in &authored {
        let again = replica
            .author([*row; 32], insert(&f, *row), vec![])
            .await
            .unwrap();
        assert_eq!(
            again.to_bytes().unwrap(),
            frame.to_bytes().unwrap(),
            "each caller got the frame stored for its own handle"
        );
    }
    assert!(observer.has_changed().unwrap());
    assert_eq!(*observer.borrow_and_update(), 8);
    let snapshot = replica.snapshot(f.public).await.unwrap();
    assert_eq!(snapshot.revision, 8);
    for row in 1..=8u8 {
        assert_eq!(
            snapshot.rows[&[row; 32]],
            f.app().name(&format!("row-{row}"))
        );
    }
    assert_eq!(frames(&replica, &f, &node).await, 8);
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exposed_results_arrive_while_other_leaders_and_readers_run_during_the_flush() {
    const AUTHORS: u8 = 48;
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = open(&f, &dir.path().join("a.db"), &node).await;
    let mut tasks = rocky_platform::task::JoinSet::new();
    for row in 1..=AUTHORS {
        let (replica, changes, scope) = (replica.clone(), insert(&f, row), f.public);
        tasks.spawn(async move {
            let frame = replica.author([row; 32], changes, vec![]).await.unwrap();
            let durable = replica.durable_commit().await;
            let rows = replica.snapshot(scope).await.unwrap().rows.len();
            (frame.operation().unwrap().header.seq_num, durable, rows)
        });
    }
    let mut sequences = BTreeSet::new();
    while let Some(result) = tasks.join_next().await {
        let (sequence, durable, rows) = result.unwrap();
        assert!(
            durable > 0 && rows > 0,
            "a returned frame is covered by the watermark and a reader beside the writers sees committed state"
        );
        sequences.insert(sequence);
    }
    assert_eq!(sequences, (0..u64::from(AUTHORS)).collect());
    let (commit, durable, flushes) = replica.watermark().await;
    assert!(durable >= commit);
    assert!(flushes <= usize::from(AUTHORS));
    assert_eq!(frames(&replica, &f, &node).await, usize::from(AUTHORS));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn failing_request_in_a_group_rolls_back_alone() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = open(&f, &dir.path().join("a.db"), &node).await;
    let before = replica.group_commits().await;
    replica.inject_failure(0, 1).await;
    let conflicting = vec![change(
        f.public,
        2,
        Some(f.app().name("missing")),
        Some(f.app().name("row-2")),
    )];
    let (first, second, third) = tokio::join!(
        replica.author([1; 32], insert(&f, 1), vec![]),
        replica.author([2; 32], conflicting, vec![]),
        replica.author([3; 32], insert(&f, 3), vec![]),
    );
    assert!(
        matches!(first, Err(Error::InjectedFailure)),
        "the first request fails before its savepoint is released"
    );
    assert!(matches!(second, Err(Error::Conflict)));
    assert_eq!(third.unwrap().operation().unwrap().header.seq_num, 0);
    assert_eq!(replica.group_commits().await - before, 2);
    let snapshot = replica.snapshot(f.public).await.unwrap();
    assert_eq!(snapshot.rows.len(), 1);
    assert_eq!(snapshot.revision, 1);
    let retried = replica
        .author([1; 32], insert(&f, 1), vec![])
        .await
        .unwrap();
    assert_eq!(
        retried.operation().unwrap().header.seq_num,
        1,
        "a failed handle was not recorded, so its retry commits once"
    );
    assert_eq!(frames(&replica, &f, &node).await, 2);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn nothing_is_observable_when_the_group_does_not_commit() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let node = PrivateKey::new();
    let replica = open(&f, &dir.path().join("a.db"), &node).await;
    let observer = replica.observe_revision();
    replica
        .inject_group_fault(Some(GroupFault::FailBeforeCommit))
        .await;
    let (first, second) = tokio::join!(
        replica.author([1; 32], insert(&f, 1), vec![]),
        replica.author([2; 32], insert(&f, 2), vec![]),
    );
    assert!(first.is_err() && second.is_err());
    assert!(!observer.has_changed().unwrap());
    assert!(replica.snapshot(f.public).await.unwrap().rows.is_empty());
    assert_eq!(frames(&replica, &f, &node).await, 0);
    let (stored, memory) = replica.stored_and_memory_revision().await;
    assert_eq!((stored, memory), (0, 0));
    assert_eq!(replica.group_commits().await, 0);
    replica.inject_group_fault(None).await;
    let frame = replica
        .author([2; 32], insert(&f, 2), vec![])
        .await
        .unwrap();
    assert_eq!(frame.operation().unwrap().header.seq_num, 0);

    let target_key = PrivateKey::new();
    let target = open(&f, &dir.path().join("b.db"), &target_key).await;
    let observer = target.observe_revision();
    target
        .inject_group_fault(Some(GroupFault::FailBeforeCommit))
        .await;
    assert!(target.receive(frame.clone()).await.is_err());
    assert!(
        !observer.has_changed().unwrap(),
        "an incoming frame whose group does not commit is not observable"
    );
    assert!(target.receipt_status(frame.id().unwrap()).await.is_err());
    assert_eq!(frames(&target, &f, &target_key).await, 0);
    target.inject_group_fault(None).await;
    assert_eq!(target.receive(frame).await.unwrap(), ReceiveStatus::Applied);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_frame_without_its_chain_does_not_refuse_the_writes_in_its_group() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let source = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let mut page = Vec::new();
    for row in 1..=3u8 {
        let written = source.author([row; 32], insert(&f, row), vec![]).await;
        page.push(written.unwrap());
    }
    let mut without_its_chain = page[2].clone();
    without_its_chain.take_chain();
    page.insert(1, without_its_chain);
    let target = open(&f, &dir.path().join("b.db"), &PrivateKey::new()).await;
    let before = target.group_commits().await;

    let received = target.receive_all(page).await;
    let accepted: Vec<bool> = received.iter().map(Result::is_ok).collect();
    assert_eq!(accepted, [true, false, true, true]);
    assert_eq!(target.group_commits().await - before, 1, "one group");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_received_page_shares_one_flush_and_refuses_frames_alone() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let source = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let mut page = Vec::new();
    for row in 1..=10u8 {
        page.push(
            source
                .author([row; 32], insert(&f, row), vec![])
                .await
                .unwrap(),
        );
    }
    let mut body = page[3].body_bytes().to_vec();
    let last = body.len() - 1;
    body[last] ^= 1;
    let tampered = page[3].with_body(body);
    page.insert(4, tampered);
    let target_key = PrivateKey::new();
    let target = open(&f, &dir.path().join("b.db"), &target_key).await;
    let before = target.group_commits().await;
    let statuses = target.receive_all(page).await;
    assert_eq!(
        target.group_commits().await - before,
        10_usize.div_ceil(crate::replica::group::RECEIVE_REQUESTS)
    );
    assert_eq!(target.watermark().await.2, 1);
    assert_eq!(statuses.len(), 11);
    for (index, status) in statuses.into_iter().enumerate() {
        if index == 4 {
            assert!(status.is_err());
        } else {
            assert_eq!(status.unwrap(), ReceiveStatus::Applied);
        }
    }
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 10);
    assert_eq!(frames(&target, &f, &target_key).await, 10);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_ready_received_frame_never_exposes_pending_custody_to_a_reader() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let source = open(&f, &dir.path().join("ready-source.db"), &PrivateKey::new()).await;
    let target = open(&f, &dir.path().join("ready-target.db"), &PrivateKey::new()).await;
    let frame = source.author([1; 32], insert(&f, 1), vec![]).await.unwrap();
    let hash = frame.id().unwrap();
    let receiver = target.clone();
    let receiving = rocky_platform::task::spawn(async move { receiver.receive(frame).await });
    let mut observed = false;
    loop {
        let inner = target.inner.lock(crate::replica::Class::Background).await;
        let stored = crate::storage::collect_rows(
            inner
                .conn
                .query(
                    "SELECT status FROM secure_operations WHERE hash=?",
                    [hash.as_bytes().to_vec()],
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        if !stored.is_empty() {
            assert_eq!(
                stored,
                vec![vec![SqlValue::Text("applied".into())]],
                "ready custody became visible before application"
            );
            observed = true;
        }
        drop(inner);
        if receiving.is_finished() {
            break;
        }
        rocky_platform::task::yield_now().await;
    }
    assert_eq!(receiving.await.unwrap().unwrap(), ReceiveStatus::Applied);
    assert!(observed);
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn busy_file_retries_whole_transaction_then_reports_exhaustion() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("a.db");
    let node = PrivateKey::new();
    let replica = open(&f, &path, &node).await;
    let blocker = rocky_storage::files::raw(&path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let seen = attempts.clone();
    let held = std::sync::Mutex::new(Some(blocker));
    replica
        .set_busy_hook(Some(Box::new(move |attempt| {
            seen.fetch_add(1, Ordering::SeqCst);
            if attempt == 2
                && let Some(blocker) = held.lock().unwrap().take()
            {
                blocker.execute_batch("COMMIT").unwrap();
            }
        })))
        .await;
    let frame = replica
        .author([1; 32], insert(&f, 1), vec![])
        .await
        .unwrap();
    assert_eq!(frame.operation().unwrap().header.seq_num, 0);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    let blocker = rocky_storage::files::raw(&path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    attempts.store(0, Ordering::SeqCst);
    let mut observer = replica.observe_revision();
    assert_eq!(*observer.borrow_and_update(), 1);
    let refused = replica.author([2; 32], insert(&f, 2), vec![]).await;
    assert!(matches!(refused, Err(Error::RetryExhausted)), "{refused:?}");
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        crate::storage::TRANSACTION_ATTEMPTS
    );
    assert!(!observer.has_changed().unwrap());
    drop(blocker);
    let frame = replica
        .author([2; 32], insert(&f, 2), vec![])
        .await
        .unwrap();
    assert_eq!(frame.operation().unwrap().header.seq_num, 1);
    assert_eq!(frames(&replica, &f, &node).await, 2);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn wal_stays_bounded_under_sustained_authoring() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("a.db");
    let node = PrivateKey::new();
    let replica = open(&f, &path, &node).await;
    let (checkpoint, limit) = (64 * 1024, 256 * 1024);
    replica.set_wal_limits(checkpoint, limit).await;
    let wal = dir.path().join("a.db-wal");
    let mut largest = 0;
    for index in 0..200u32 {
        let row = rocky_core::commitment("rocky.test.row", &index.to_le_bytes());
        replica
            .author(
                row,
                vec![RowChange {
                    scope: f.public,
                    row,
                    before: None,
                    after: Some(f.app().name(&format!("row-{index}"))),
                }],
                vec![],
            )
            .await
            .unwrap();
        largest = largest.max(rocky_platform::fs::len(&wal).unwrap());
    }
    assert!(replica.checkpoints().await > 0);
    assert!(
        largest <= limit + ONE_GROUP_AFTER_THE_LAST_CHECK,
        "WAL reached {largest} bytes"
    );
    replica.optimize().await;
    drop(replica);
    assert!(
        rocky_platform::fs::len(&wal).unwrap_or(0) == 0,
        "closing the connections checkpoints and removes the WAL"
    );
    let replica = open(&f, &path, &node).await;
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 200);
}

const ONE_GROUP_AFTER_THE_LAST_CHECK: u64 = 128 * 1024;

const CRASH_PHASES: [&str; 3] = ["inside-group", "before-commit", "after-commit"];

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
#[ignore = "invoked by process_exit_inside_a_group_leaves_each_handle_whole_or_absent"]
async fn group_crash_child() {
    let path = std::env::var("ROCKY_GROUP_CRASH_PATH").unwrap();
    let fault = match std::env::var("ROCKY_GROUP_CRASH_PHASE").unwrap().as_str() {
        "inside-group" => GroupFault::ExitAfterRequests(1),
        "before-commit" => GroupFault::ExitBeforeCommit,
        _ => GroupFault::ExitAfterCommit,
    };
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[41; 32]));
    let replica = open(&f, path.as_ref(), &PrivateKey::from_bytes(&[42; 32])).await;
    replica.inject_group_fault(Some(fault)).await;
    let _ = tokio::join!(
        replica.author([1; 32], insert(&f, 1), vec![]),
        replica.author([2; 32], insert(&f, 2), vec![]),
        replica.author([3; 32], insert(&f, 3), vec![]),
        replica.author([4; 32], insert(&f, 4), vec![]),
    );
    panic!("the injected group fault did not exit the process");
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn process_exit_inside_a_group_leaves_each_handle_whole_or_absent() {
    for phase in CRASH_PHASES {
        let dir = Scratch::new().await;
        let path = dir.path().join("crash.db");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::group::group_crash_child", "--ignored"])
            .env("ROCKY_GROUP_CRASH_PATH", &path)
            .env(super::LIFETIME_START, super::lifetime().0.to_string())
            .env("ROCKY_GROUP_CRASH_PHASE", phase)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(super::CRASH_EXIT_CODE), "{phase}");
        let f = Fixture::with_publisher(PrivateKey::from_bytes(&[41; 32]));
        let node = PrivateKey::from_bytes(&[42; 32]);
        let replica = open(&f, &path, &node).await;
        let committed = phase == "after-commit";
        let expected = if committed { 2 } else { 0 };
        let snapshot = replica.snapshot(f.public).await.unwrap();
        assert_eq!(snapshot.rows.len(), expected, "{phase}");
        assert_eq!(snapshot.revision, expected as u64, "{phase}");
        assert_eq!(frames(&replica, &f, &node).await, expected, "{phase}");
        let mut sequences = BTreeSet::new();
        for row in 1..=4u8 {
            let frame = replica
                .author([row; 32], insert(&f, row), vec![])
                .await
                .unwrap();
            sequences.insert(frame.operation().unwrap().header.seq_num);
        }
        assert_eq!(
            sequences,
            (0..4).collect(),
            "after a crash {phase}, retrying every handle yields one gapless operation each"
        );
        assert_eq!(frames(&replica, &f, &node).await, 4, "{phase}");
    }
}
#[test]
fn public_futures_are_send() {
    let _: fn(EncryptedReplica<Employees>, Fixture, EncryptedFrame) = |replica, f, frame| {
        fn send<T: Send>(_: T) {}
        send(replica.author([1; 32], insert(&f, 1), vec![]));
        send(replica.receive(frame.clone()));
        send(replica.receive_all(vec![frame]));
        send(replica.learn_revocations(&f.policy.clone()));
    };
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn buffered_commits_are_flushed_before_they_leave_the_device() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&f, &dir.path().join("a.db"), &a_key).await;
    let b = open(&f, &dir.path().join("b.db"), &b_key).await;
    let covered = async |replica: &EncryptedReplica<Employees>| {
        let (commit, durable, _) = replica.watermark().await;
        durable >= commit
    };
    let first = a
        .author_buffered([1; 32], insert(&f, 1), vec![])
        .await
        .unwrap();
    assert!(!covered(&a).await);
    assert!(a.durable_commit().await < first.commit);
    let page = a
        .transfer_page(
            b_key.public_key(),
            &f.credentials(&b_key, f.full()),
            &[f.public],
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    assert!(covered(&a).await, "a transfer page flushes before it reads");
    assert!(a.durable_commit().await >= first.commit);
    assert_eq!(page.frames[0].id().unwrap(), first.value);
    let received = b.receive_buffered(page.frames.clone()).await;
    assert_eq!(received[0].as_ref().unwrap().value, ReceiveStatus::Applied);
    assert!(!covered(&b).await);
    assert_eq!(
        b.receipt_status(first.value).await.unwrap(),
        ReceiveStatus::Applied
    );
    assert!(
        covered(&b).await,
        "a buffered receipt is covered once a status is read for the sender"
    );
    a.author_buffered([2; 32], insert(&f, 2), vec![])
        .await
        .unwrap();
    assert!(!covered(&a).await);
    a.acknowledge(
        b_key.public_key(),
        &f.credentials(&b_key, f.full()),
        first.value,
        true,
    )
    .await
    .unwrap();
    assert!(
        covered(&a).await,
        "recording a peer's acknowledgment flushes before the peer hears back"
    );
    let buffered = a
        .author_buffered([3; 32], insert(&f, 3), vec![])
        .await
        .unwrap();
    assert!(!covered(&a).await);
    let frame = a.author([3; 32], insert(&f, 3), vec![]).await.unwrap();
    assert_eq!(
        frame.id().unwrap(),
        buffered.value,
        "the handle keeps its buffered operation"
    );
    assert!(covered(&a).await, "`author` returns only flushed frames");
    let page = a
        .transfer_page(
            b_key.public_key(),
            &f.credentials(&b_key, f.full()),
            &[f.public],
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    assert!(
        page.frames
            .iter()
            .any(|page| page.id().unwrap() == frame.id().unwrap())
    );
    for status in b.receive_all(page.frames).await {
        status.unwrap();
    }
    assert!(
        covered(&b).await,
        "`receive_all` answers only after its receipts are flushed"
    );
    assert_eq!(
        b.receipt_status(frame.id().unwrap()).await.unwrap(),
        ReceiveStatus::Applied
    );
    let (_, _, flushes) = a.watermark().await;
    let commits = a.group_commits().await;
    let (one, two, three) = tokio::join!(
        a.author_buffered([4; 32], insert(&f, 4), vec![]),
        a.author([5; 32], insert(&f, 5), vec![]),
        a.author_buffered([6; 32], insert(&f, 6), vec![]),
    );
    assert!(one.is_ok() && two.is_ok() && three.is_ok());
    assert_eq!(a.group_commits().await - commits, 2);
    assert_eq!(
        a.watermark().await.2 - flushes,
        1,
        "exposed and buffered requests share one flush across their commits"
    );
    assert!(covered(&a).await);
}

pub(super) fn lose_unflushed(copy: &std::path::Path, path: &std::path::Path) {
    let wal = std::path::PathBuf::from(format!("{}-wal", path.display()));
    let shm = std::path::PathBuf::from(format!("{}-shm", path.display()));
    rocky_platform::fs::copy(copy.join("copy.db"), path).unwrap();
    let _ = rocky_platform::fs::remove_file(&wal);
    let _ = rocky_platform::fs::remove_file(&shm);
    if rocky_platform::fs::exists(copy.join("copy.db-wal")) {
        rocky_platform::fs::copy(copy.join("copy.db-wal"), &wal).unwrap();
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn power_loss_keeps_everything_exposed_and_drops_only_unexposed_work() {
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[61; 32]));
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::from_bytes(&[62; 32]), PrivateKey::new());
    let (a_copy, b_copy) = (dir.path().join("a-copy"), dir.path().join("b-copy"));
    rocky_platform::fs::create_dir_all(&a_copy).unwrap();
    rocky_platform::fs::create_dir_all(&b_copy).unwrap();
    let (a_path, b_path) = (dir.path().join("a.db"), dir.path().join("b.db"));
    let a = open(&f, &a_path, &a_key).await;
    let b = open(&f, &b_path, &b_key).await;
    a.copy_at_flush(Some(a_copy.clone())).await;
    b.copy_at_flush(Some(b_copy.clone())).await;
    let pull = async |from: &EncryptedReplica<Employees>, to: &EncryptedReplica<Employees>| {
        let page = from
            .transfer_page(
                b_key.public_key(),
                &f.credentials(&b_key, f.full()),
                &[f.public],
                None,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        to.receive_all(page.frames).await
    };
    a.author_buffered([1; 32], insert(&f, 1), vec![])
        .await
        .unwrap();
    let exposed = a.author([2; 32], insert(&f, 2), vec![]).await.unwrap();
    for status in pull(&a, &b).await {
        assert_eq!(status.unwrap(), ReceiveStatus::Applied);
    }
    let lost = a
        .author_buffered([3; 32], insert(&f, 3), vec![])
        .await
        .unwrap();
    a.author_buffered([4; 32], insert(&f, 4), vec![])
        .await
        .unwrap();
    let c_key = PrivateKey::new();
    let c = open(&f, &dir.path().join("c.db"), &c_key).await;
    let other = c.author([9; 32], insert(&f, 9), vec![]).await.unwrap();
    let unacknowledged_receipt = &b.receive_buffered(vec![other.clone()]).await[0];
    unacknowledged_receipt.as_ref().unwrap();
    drop((a, b));
    lose_unflushed(&a_copy, &a_path);
    lose_unflushed(&b_copy, &b_path);

    let a = open(&f, &a_path, &a_key).await;
    let b = open(&f, &b_path, &b_key).await;
    let rows = a.snapshot(f.public).await.unwrap();
    assert_eq!(rows.rows.len(), 2, "unexposed rows 3 and 4 are lost");
    assert!(
        rows.rows.contains_key(&[1; 32]) && rows.rows.contains_key(&[2; 32]),
        "buffered row 1 survives, covered by the flush that exposes row 2"
    );
    assert_eq!(rows.revision, 2);
    assert_eq!(b.snapshot(f.public).await.unwrap().rows.len(), 2);
    assert!(
        b.receipt_status(other.id().unwrap()).await.is_err(),
        "an unacknowledged receipt is lost"
    );
    assert_eq!(
        a.author([2; 32], insert(&f, 2), vec![])
            .await
            .unwrap()
            .to_bytes()
            .unwrap(),
        exposed.to_bytes().unwrap(),
        "an exposed handle keeps its frame"
    );
    let retried = a.author([3; 32], insert(&f, 3), vec![]).await.unwrap();
    assert_eq!(retried.operation().unwrap().header.seq_num, 2);
    assert_ne!(retried.id().unwrap(), lost.value);
    assert_eq!(
        a.author([3; 32], insert(&f, 3), vec![])
            .await
            .unwrap()
            .id()
            .unwrap(),
        retried.id().unwrap(),
        "a lost handle commits exactly once"
    );
    assert_eq!(frames(&a, &f, &a_key).await, 3);
    let statuses: Vec<_> = pull(&a, &b).await.into_iter().map(Result::unwrap).collect();
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == ReceiveStatus::Applied)
            .count(),
        1,
        "the sender re-offers what the peer lost, without a fork"
    );
    assert_eq!(b.receive(other).await.unwrap(), ReceiveStatus::Applied);
    let (a_rows, b_rows) = (
        a.snapshot(f.public).await.unwrap().rows,
        b.snapshot(f.public).await.unwrap().rows,
    );
    assert_eq!(a_rows.len(), 3);
    assert!(
        a_rows
            .iter()
            .all(|(row, fields)| b_rows.get(row) == Some(fields))
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn incoming_frames_cache_their_chain_after_membership_learning_and_revocations_miss() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let author = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let member = open(&f, &dir.path().join("b.db"), &PrivateKey::new()).await;
    let first = author
        .author([71; 32], insert(&f, 1), vec![])
        .await
        .unwrap();
    let second = author
        .author([72; 32], insert(&f, 2), vec![])
        .await
        .unwrap();
    let third = author
        .author([73; 32], insert(&f, 3), vec![])
        .await
        .unwrap();
    let chain = first.chain().unwrap().credentials().clone();
    let before = member.crypto_stats(&chain).await.unwrap();
    assert_eq!(
        member.receive(first.clone()).await.unwrap(),
        ReceiveStatus::Applied
    );
    let after = member.crypto_stats(&chain).await.unwrap();
    assert_eq!(after.0, before.0 + 1);
    assert!(after.1 > before.1);
    member
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .local_grants(crate::now().unwrap() + 1)
        .unwrap();
    assert_eq!(
        member.receive(second).await.unwrap(),
        ReceiveStatus::Applied
    );
    let cached = member.crypto_stats(&chain).await.unwrap();
    assert_eq!(
        cached,
        (after.0 + 1, after.1),
        "once membership settles, a new frame of this author reuses the verified chain"
    );
    assert_eq!(
        member.receive(first.clone()).await.unwrap(),
        ReceiveStatus::Duplicate
    );
    assert_eq!(member.crypto_stats(&chain).await.unwrap(), cached);
    let revoked = revoking(
        &f.publisher,
        f.app().manifest().app,
        &[],
        &[first.chain().unwrap().credentials().0[0].id().unwrap()],
    );
    member.learn_revocations(&revoked).await.unwrap();
    assert!(member.receive(third).await.is_err());
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_paused_group_flush_leaves_the_replica_and_executor_available() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let (entered, resume) = replica.pause_flush().await;
    let author = replica.author([91; 32], insert(&f, 1), vec![]);
    tokio::pin!(author);
    tokio::select! {
        result = &mut author => panic!("reply preceded the flush: {result:?}"),
        result = entered => result.unwrap(),
    }
    let available = rocky_platform::time::timeout(
        std::time::Duration::ZERO,
        replica.inner.lock(crate::replica::Class::Background),
    )
    .await
    .is_ok();
    resume.send(()).unwrap();
    assert!(available, "fsync held the replica lock");
    assert!(author.await.is_ok());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_failure_between_group_steps_keeps_committed_handles_retryable() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("steps.db"), &PrivateKey::new()).await;
    let initial_commit = replica.watermark().await.0;
    replica
        .inject_group_fault(Some(GroupFault::FailAfterCommits(2)))
        .await;
    let mut tasks = rocky_platform::task::JoinSet::new();
    for row in 1u8..=8 {
        let replica = replica.clone();
        let changes = insert(&f, row);
        tasks.spawn(async move { (row, replica.author([row; 32], changes, vec![]).await) });
    }
    let mut committed = BTreeMap::new();
    let mut failed = 0;
    while let Some(result) = tasks.join_next().await {
        let (row, result) = result.unwrap();
        match result {
            Ok(frame) => {
                committed.insert(row, frame.id().unwrap());
            }
            Err(Error::InjectedFailure) => failed += 1,
            Err(error) => panic!("unexpected step failure: {error}"),
        }
    }
    assert_eq!(committed.len(), 4);
    assert_eq!(failed, 4);
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 4);
    let (commit, durable, flushes) = replica.watermark().await;
    assert!(durable >= initial_commit + 2 && durable <= commit);
    assert_eq!(flushes, 1);
    replica.inject_group_fault(None).await;
    for row in 1u8..=8 {
        let frame = replica
            .author([row; 32], insert(&f, row), vec![])
            .await
            .unwrap();
        if let Some(expected) = committed.get(&row) {
            assert_eq!(&frame.id().unwrap(), expected);
        }
    }
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 8);
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_passive_checkpoint_runs_while_the_replica_is_held() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("passive.db"), &PrivateKey::new()).await;
    replica
        .author_buffered([1; 32], insert(&f, 1), vec![])
        .await
        .unwrap();
    replica.set_wal_limits(0, u64::MAX).await;
    let mut inner = replica.inner.lock(crate::replica::Class::Background).await;
    let before = inner.file.passive.completed();
    let (started, ready) = tokio::sync::oneshot::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    inner
        .file
        .passive
        .pause(crate::replica::Hold::Checkpointing, started, paused);
    inner.checkpoint_if_due().await;
    ready.await.unwrap();
    let (scheduled, polled) = tokio::sync::oneshot::channel();
    rocky_platform::task::spawn(async move {
        scheduled.send(()).unwrap();
    });
    polled.await.unwrap();
    assert_eq!(inner.file.passive.completed(), before);
    resume.send(()).unwrap();
    inner.file.passive.wait().await;
    assert_eq!(inner.file.passive.completed(), before + 1);
    inner.checkpoint_if_due().await;
    inner.file.passive.wait().await;
    assert_eq!(
        inner.file.passive.completed(),
        before + 1,
        "a second check at the same WAL size runs no other checkpoint"
    );
}

#[cfg(not(target_family = "wasm"))]
struct HeldCheckpoint {
    replica: EncryptedReplica<Employees>,
    passive: Arc<crate::replica::Passive>,
    resume: std::sync::mpsc::Sender<()>,
    before: usize,
}
#[cfg(not(target_family = "wasm"))]
async fn hold_passive_checkpoint(
    f: &Fixture,
    path: &std::path::Path,
    node: &PrivateKey,
    at: crate::replica::Hold,
) -> HeldCheckpoint {
    let replica = open(f, path, node).await;
    replica
        .author_buffered([1; 32], insert(f, 1), vec![])
        .await
        .unwrap();
    replica.set_wal_limits(0, u64::MAX).await;
    let mut inner = replica.inner.lock(crate::replica::Class::Background).await;
    let passive = inner.file.passive.clone();
    let before = passive.completed();
    let (started, ready) = tokio::sync::oneshot::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    passive.pause(at, started, paused);
    inner.checkpoint_if_due().await;
    ready.await.unwrap();
    drop(inner);
    HeldCheckpoint {
        replica,
        passive,
        resume,
        before,
    }
}
#[cfg(not(target_family = "wasm"))]
async fn reopen(
    f: &Fixture,
    path: &std::path::Path,
    node: &PrivateKey,
) -> Result<EncryptedReplica<Employees>, Error> {
    EncryptedReplica::open(path, f.app(), f.config(node, f.full(), &[f.public])).await
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn dropping_a_replica_skips_its_unstarted_passive_checkpoint_and_releases_the_file_at_once() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("queued.db");
    let node = PrivateKey::new();
    let held = hold_passive_checkpoint(&f, &path, &node, crate::replica::Hold::Queued).await;
    drop(held.replica);
    let reopened = reopen(&f, &path, &node).await;
    assert!(
        reopened.is_ok(),
        "a checkpoint that has not started must not keep the dropped replica's file: {:?}",
        reopened.as_ref().err()
    );
    held.resume.send(()).unwrap();
    held.passive.wait().await;
    assert_eq!(
        held.passive.completed(),
        held.before,
        "a checkpoint still waiting to run when its replica closes is skipped"
    );
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn dropping_a_replica_lends_its_file_to_a_running_passive_checkpoint_without_waiting() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("dropped.db");
    let node = PrivateKey::new();
    let held = hold_passive_checkpoint(&f, &path, &node, crate::replica::Hold::Checkpointing).await;
    drop(held.replica);
    assert_eq!(
        held.passive.completed(),
        held.before,
        "dropping the replica returns while its checkpoint still runs"
    );
    let refused = reopen(&f, &path, &node)
        .await
        .err()
        .map(|error| error.to_string());
    assert!(
        refused
            .as_deref()
            .is_some_and(|error| error.contains("already open")),
        "the running checkpoint keeps the file until it finishes: {refused:?}"
    );
    held.resume.send(()).unwrap();
    held.passive.wait().await;
    assert_eq!(held.passive.completed(), held.before + 1);
    let reopened = reopen(&f, &path, &node).await;
    assert!(
        reopened.is_ok(),
        "the file is released once the running checkpoint finishes: {:?}",
        reopened.as_ref().err()
    );
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn closing_a_replica_waits_for_its_running_passive_checkpoint_to_release_the_file() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("closed.db");
    let node = PrivateKey::new();
    let held = hold_passive_checkpoint(&f, &path, &node, crate::replica::Hold::Checkpointing).await;
    let closing = rocky_platform::task::spawn(held.replica.close());
    while !held.passive.stopped() {
        rocky_platform::task::yield_now().await;
    }
    assert!(
        !closing.is_finished(),
        "close returns only after the running checkpoint finishes"
    );
    held.resume.send(()).unwrap();
    closing.await.unwrap();
    assert_eq!(held.passive.completed(), held.before + 1);
    let reopened = reopen(&f, &path, &node).await;
    assert!(
        reopened.is_ok(),
        "a closed replica's file reopens at once: {:?}",
        reopened.as_ref().err()
    );
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_passive_checkpoint_the_runtime_never_runs_still_lets_the_replica_close() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("unrun.db"), &PrivateKey::new()).await;
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let passive = inner.file.passive.clone();
    let flusher = inner.flusher.clone();
    drop(inner);
    let stopped = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let handle = stopped.handle().clone();
    stopped.shutdown_background();
    {
        let _entered = handle.enter();
        passive.schedule_past_every_mark(flusher);
    }
    let closing = tokio::task::unconstrained(replica.close());
    let mut closing = std::pin::pin!(closing);
    assert!(
        closing
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_ready(),
        "a checkpoint dropped before it ran must not leave the replica waiting for it"
    );
    assert_eq!(passive.completed(), 0);
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_wal_over_its_limit_truncates_after_a_running_passive_checkpoint() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("passive-truncate.db");
    let held = hold_passive_checkpoint(
        &f,
        &path,
        &PrivateKey::new(),
        crate::replica::Hold::Checkpointing,
    )
    .await;
    let mut inner = held
        .replica
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    inner.wal_limits = (0, 0);
    let before = inner.checkpoints;
    {
        let truncation = inner.checkpoint_if_due();
        tokio::pin!(truncation);
        std::future::poll_fn(|context| {
            assert!(
                truncation.as_mut().poll(context).is_pending(),
                "a truncation over the limit waits for the passive checkpoint instead of giving up busy"
            );
            std::task::Poll::Ready(())
        })
        .await;
        held.resume.send(()).unwrap();
        truncation.await;
    }
    assert_eq!(held.passive.completed(), held.before + 1);
    assert_eq!(inner.checkpoints, before + 1);
    assert_eq!(
        rocky_platform::fs::len(dir.path().join("passive-truncate.db-wal")).unwrap(),
        0,
        "the WAL is truncated once the passive checkpoint ends"
    );
}

#[cfg(not(target_family = "wasm"))]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn reopening_after_a_crash_recovers_the_wal_once_and_truncates_it() {
    rocky_storage::wal_recoveries::watch();
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let (live, crashed) = (dir.path().join("live"), dir.path().join("crashed"));
    rocky_platform::fs::create_dir_all(&live).unwrap();
    rocky_platform::fs::create_dir_all(&crashed).unwrap();
    let replica = open(&f, &live.join("replica.db"), &key).await;
    for row in 1..=64 {
        replica
            .author_buffered([row; 32], insert(&f, row), vec![])
            .await
            .unwrap();
    }
    replica.flush().await.unwrap();
    for file in ["replica.db", "replica.db-wal"] {
        rocky_platform::fs::copy(live.join(file), crashed.join(file)).unwrap();
    }
    let path = crashed.join("replica.db");
    let wal = crashed.join("replica.db-wal");
    let crashed_wal = rocky_platform::fs::len(&wal).unwrap();
    assert!(crashed_wal > 0, "the crash left frames to recover");
    assert_eq!(rocky_storage::wal_recoveries::of(&path), 0);
    let reopened = open(&f, &path, &key).await;
    assert_eq!(
        rocky_storage::wal_recoveries::of(&path),
        1,
        "the format checks, the owner and the replica's connections share one recovery"
    );
    let opened_wal = rocky_platform::fs::len(&wal).unwrap();
    assert!(
        opened_wal < crashed_wal / 4,
        "the open truncates the recovered frames and keeps only its own: {opened_wal} of {crashed_wal} bytes"
    );
    drop(reopened);
    drop(replica);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_truncating_checkpoint_waits_for_the_replica_writer() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("truncate.db"), &PrivateKey::new()).await;
    replica
        .author_buffered([1; 32], insert(&f, 1), vec![])
        .await
        .unwrap();
    replica.flush().await.unwrap();
    replica.set_wal_limits(0, 0).await;
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let before = inner.checkpoints;
    let (started, ready) = tokio::sync::oneshot::channel();
    let target = replica.clone();
    let task = rocky_platform::task::spawn(async move {
        started.send(()).unwrap();
        target.maintain().await
    });
    ready.await.unwrap();
    rocky_platform::task::yield_now().await;
    assert!(!task.is_finished());
    assert_eq!(inner.checkpoints, before);
    drop(inner);
    assert!(task.await.unwrap());
    assert_eq!(replica.checkpoints().await, before + 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pending_discovery_and_application_are_bounded_across_log_heads() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let target = staged_heads(&f, &dir, "heads", 4).await;
    let mut revision = target.observe_revision();
    let mut applied = 0;
    let mut steps = 0;
    loop {
        crate::sqlite::trace_statements(true);
        let more = target.pending_step_for_test().await.unwrap();
        let trace = crate::sqlite::trace_statements(false);
        assert!(
            trace
                .iter()
                .filter(|sql| sql
                    .starts_with("SELECT sequence,hash,scope,author FROM secure_operations"))
                .count()
                <= 1
        );
        assert!(
            trace
                .iter()
                .all(|sql| !sql.contains("min(sequence) AS sequence")
                    && !sql.ends_with("FROM secure_quarantine"))
        );
        let next = *revision.borrow_and_update();
        assert!(next - applied <= 1, "more than one application in a step");
        applied = next;
        steps += 1;
        assert!(steps < 100);
        if !more {
            break;
        }
    }
    assert!(steps > 4);
    assert_eq!(applied, 4);
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 4);
}

async fn staged_heads(
    f: &Fixture,
    dir: &Scratch,
    name: &str,
    heads: u8,
) -> EncryptedReplica<Employees> {
    let mut frames = Vec::new();
    for row in 1..=heads {
        let source = open(
            f,
            &dir.path().join(format!("{name}-{row}.db")),
            &PrivateKey::new(),
        )
        .await;
        frames.push(
            source
                .author([row; 32], insert(f, row), vec![])
                .await
                .unwrap(),
        );
    }
    let target = open(
        f,
        &dir.path().join(format!("{name}.db")),
        &PrivateKey::new(),
    )
    .await;
    target
        .stage_bundle_before_apply_for_test(&frames)
        .await
        .unwrap();
    target
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn received_frames_revisit_only_the_frames_they_may_ready() {
    const LOGS: u8 = 6;
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let target = open(&f, &dir.path().join("target.db"), &PrivateKey::new()).await;
    let mut firsts = Vec::new();
    for log in 1..=LOGS {
        let source = open(
            &f,
            &dir.path().join(format!("{log}.db")),
            &PrivateKey::new(),
        )
        .await;
        firsts.push(
            source
                .author([log; 32], insert(&f, log), vec![])
                .await
                .unwrap(),
        );
        let second = source
            .author([log + 100; 32], insert(&f, log + 100), vec![])
            .await
            .unwrap();
        assert_eq!(
            target.receive(second).await.unwrap(),
            ReceiveStatus::PendingDependencies
        );
    }
    let source = open(&f, &dir.path().join("other.db"), &PrivateKey::new()).await;
    let learns_its_authors_certificate = source
        .author([50; 32], insert(&f, 50), vec![])
        .await
        .unwrap();
    assert_eq!(
        target
            .receive(learns_its_authors_certificate)
            .await
            .unwrap(),
        ReceiveStatus::Applied
    );
    let other = source
        .author([51; 32], insert(&f, 51), vec![])
        .await
        .unwrap();
    let before = target.pending_attempts().await;
    assert_eq!(target.receive(other).await.unwrap(), ReceiveStatus::Applied);
    assert_eq!(target.pending_attempts().await - before, 1);
    for first in firsts {
        let before = target.pending_attempts().await;
        assert_eq!(target.receive(first).await.unwrap(), ReceiveStatus::Applied);
        assert_eq!(
            target.pending_attempts().await - before,
            2,
            "attempts only the frame itself and the one frame that waited for it"
        );
    }
    assert_eq!(
        target.snapshot(f.public).await.unwrap().rows.len(),
        usize::from(2 * LOGS + 2)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn stored_work_invalidates_pending_discovery_before_application() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let target = staged_heads(&f, &dir, "invalidated", 3).await;
    assert!(target.pending_step_for_test().await.unwrap());
    assert!(target.pending_step_for_test().await.unwrap());
    let source = open(&f, &dir.path().join("late.db"), &PrivateKey::new()).await;
    let late = source.author([4; 32], insert(&f, 4), vec![]).await.unwrap();
    target
        .stage_bundle_before_apply_for_test(&[late])
        .await
        .unwrap();
    let revision = target.observe_revision();
    let after_store = *revision.borrow();
    for _ in 0..2 {
        assert!(target.pending_step_for_test().await.unwrap());
        assert_eq!(
            *revision.borrow(),
            after_store,
            "old discovered heads are discarded before any application can use them"
        );
    }
    target.settle().await.unwrap();
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 4);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn local_writes_between_pending_steps_do_not_restart_the_pass() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let target = staged_heads(&f, &dir, "interleaved", 3).await;
    let mut steps = 0u8;
    while target.pending_step_for_test().await.unwrap() {
        steps += 1;
        assert!(steps < 100, "the pending pass never finished");
        target
            .author_buffered([100 + steps; 32], insert(&f, 100 + steps), vec![])
            .await
            .unwrap();
    }
    let rows = target.snapshot(f.public).await.unwrap().rows.len();
    assert_eq!(rows, 3 + usize::from(steps));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pending_discovery_resumes_after_reopening() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let source = open(&f, &dir.path().join("resume-source.db"), &PrivateKey::new()).await;
    let frames = vec![
        source.author([1; 32], insert(&f, 1), vec![]).await.unwrap(),
        source.author([2; 32], insert(&f, 2), vec![]).await.unwrap(),
    ];
    let path = dir.path().join("resume.db");
    let node = PrivateKey::new();
    let target = open(&f, &path, &node).await;
    target
        .stage_bundle_before_apply_for_test(&frames)
        .await
        .unwrap();
    assert!(target.pending_step_for_test().await.unwrap());
    drop(target);
    let target = open(&f, &path, &node).await;
    target.settle().await.unwrap();
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 2);
    for frame in frames {
        assert_eq!(
            target.receipt_status(frame.id().unwrap()).await.unwrap(),
            ReceiveStatus::Applied
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn receive_steps_isolate_indivisible_frames_and_keep_one_flush() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let source = open(
        &f,
        &dir.path().join("bounded-source.db"),
        &PrivateKey::new(),
    )
    .await;
    let target = open(
        &f,
        &dir.path().join("bounded-target.db"),
        &PrivateKey::new(),
    )
    .await;
    let limit = crate::replica::group::RECEIVE_REQUESTS;
    let mut page = Vec::new();
    for row in 1..=limit as u8 {
        page.push(
            source
                .author([row; 32], insert(&f, row), vec![])
                .await
                .unwrap(),
        );
    }
    page.push(
        source
            .author(
                [100; 32],
                [insert(&f, 100), insert(&f, 101)].concat(),
                vec![],
            )
            .await
            .unwrap(),
    );
    for row in limit as u8 + 1..=2 * limit as u8 {
        page.push(
            source
                .author([row; 32], insert(&f, row), vec![])
                .await
                .unwrap(),
        );
    }
    let measurements = target.lock_measurements();
    measurements.start();
    let before = target.group_commits().await;
    let statuses = target.receive_all(page).await;
    assert!(
        statuses
            .into_iter()
            .all(|status| matches!(status, Ok(ReceiveStatus::Applied)))
    );
    assert_eq!(target.group_commits().await - before, 3);
    assert_eq!(target.watermark().await.2, 1);
    assert_eq!(
        target.snapshot(f.public).await.unwrap().rows.len(),
        2 * limit + 2
    );
    let measured = measurements.stop();
    let mut received: Vec<_> = measured
        .holders
        .values()
        .flat_map(|holder| {
            holder
                .units
                .get("received_frame")
                .into_iter()
                .flatten()
                .map(|(count, _)| *count)
        })
        .collect();
    received.sort_unstable();
    assert_eq!(received, [1, limit as u64, limit as u64]);
    let oversized: usize = measured
        .holders
        .values()
        .map(|holder| holder.oversized_request_us.len())
        .sum();
    assert_eq!(
        oversized, 1,
        "ordinary grouped frames are not oversized requests"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn receive_retry_keeps_committed_steps_and_resumes_the_failed_suffix() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let source = open(&f, &dir.path().join("retry-source.db"), &PrivateKey::new()).await;
    let target = open(&f, &dir.path().join("retry-target.db"), &PrivateKey::new()).await;
    let limit = crate::replica::group::RECEIVE_REQUESTS;
    let mut page = Vec::new();
    for row in 1..=2 * limit as u8 + 1 {
        page.push(
            source
                .author([row; 32], insert(&f, row), vec![])
                .await
                .unwrap(),
        );
    }
    target
        .inject_group_fault(Some(GroupFault::FailAfterCommits(1)))
        .await;
    let statuses = target.receive_all(page.clone()).await;
    assert!(
        statuses[..limit]
            .iter()
            .all(|status| matches!(status, Ok(ReceiveStatus::Applied)))
    );
    assert!(statuses[limit..].iter().all(Result::is_err));
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), limit);
    target.inject_group_fault(None).await;
    let statuses = target.receive_all(page).await;
    assert!(
        statuses[..limit]
            .iter()
            .all(|status| matches!(status, Ok(ReceiveStatus::Duplicate)))
    );
    assert!(
        statuses[limit..]
            .iter()
            .all(|status| matches!(status, Ok(ReceiveStatus::Applied)))
    );
    assert_eq!(
        target.snapshot(f.public).await.unwrap().rows.len(),
        2 * limit + 1
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn reclamation_releases_between_page_steps_and_resumes_after_reopen() {
    use crate::replica::group::{RECLAIM_PAGES, RECLAIM_STEP};
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("reclamation.db");
    let node = PrivateKey::new();
    let replica = open(&f, &path, &node).await;
    replica
        .author([1; 32], insert(&f, 1), vec![])
        .await
        .unwrap();
    {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute("CREATE TABLE reclamation_fixture(bytes BLOB)", ())
            .await
            .unwrap();
        inner.conn.execute(format!("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<{}) INSERT INTO reclamation_fixture SELECT zeroblob(4096) FROM n", RECLAIM_STEP + RECLAIM_PAGES), ()).await.unwrap();
        inner
            .conn
            .execute("DROP TABLE reclamation_fixture", ())
            .await
            .unwrap();
    }
    let free = |replica: EncryptedReplica<Employees>| async move {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        let result = rows(&inner.conn, "PRAGMA freelist_count").await.unwrap();
        let [SqlValue::Integer(free)] = result[0].as_slice() else {
            panic!("free pages")
        };
        *free
    };
    let initial = free(replica.clone()).await;
    assert!(initial > RECLAIM_STEP + RECLAIM_PAGES);
    let measurements = replica.lock_measurements();
    measurements.start();
    replica.reclaim_free_pages_for_test().await;
    let remaining = free(replica.clone()).await;
    assert!((1..=RECLAIM_STEP).contains(&(initial - remaining)));
    assert!(
        remaining >= RECLAIM_PAGES,
        "fixture must cross several steps"
    );
    let measured = measurements.stop();
    let counts: Vec<_> = measured
        .holders
        .values()
        .flat_map(|holder| {
            holder
                .units
                .get("reclaimed_page")
                .into_iter()
                .flatten()
                .map(|(count, _)| *count)
        })
        .collect();
    assert_eq!(counts, [(initial - remaining) as u64]);
    drop(replica);
    let replica = open(&f, &path, &node).await;
    let mut previous = free(replica.clone()).await;
    assert!(
        previous <= remaining,
        "open may reclaim the durable remainder before returning"
    );
    while previous >= RECLAIM_PAGES {
        replica.reclaim_free_pages_for_test().await;
        let next = free(replica.clone()).await;
        assert!((1..=RECLAIM_STEP).contains(&(previous - next)));
        previous = next;
    }
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 1);
}
