use super::*;
use crate::network::link::{Greeting, Link};
use std::sync::atomic::{AtomicBool, Ordering};

async fn create(replica: &EncryptedReplica<TypedRows>, both: &[ResourceScope], rows: usize) {
    let session = sql(replica, both).await;
    for key in 1..=rows {
        insert(
            &session,
            "INSERT INTO items VALUES(?,'item',0)",
            vec![text(&format!("k{key}"))],
        )
        .await
        .unwrap();
    }
}
async fn tick(replica: &EncryptedReplica<TypedRows>, both: &[ResourceScope], rows: usize) {
    let session = sql(replica, both).await;
    for key in 1..=rows {
        let ticked = session
            .run(
                "UPDATE items SET done=1 WHERE key=?",
                vec![text(&format!("k{key}"))],
            )
            .await
            .unwrap();
        assert_eq!(ticked.changes, 1);
    }
}
async fn pull(
    source: &EncryptedReplica<TypedRows>,
    target: &EncryptedReplica<TypedRows>,
    scope: ResourceScope,
) -> crate::network::CatchUp {
    let mut total = crate::network::CatchUp::default();
    for _ in 0..16 {
        let report = pull_once(source, target, scope).await;
        assert!(!report.behind);
        total.frames += report.frames;
        total.pages += report.pages;
        total.bytes += report.bytes;
        total.lag = report.lag;
        if !report.exhausted {
            return total;
        }
        assert!(report.frames > 0, "exhausted session made no progress");
    }
    panic!("catch-up did not finish within 16 sessions")
}
async fn pull_once(
    source: &EncryptedReplica<TypedRows>,
    target: &EncryptedReplica<TypedRows>,
    scope: ResourceScope,
) -> crate::network::CatchUp {
    let config = |replica: &EncryptedReplica<TypedRows>| {
        let replica = replica.clone();
        async move {
            let inner = replica.inner.lock(crate::replica::Class::Background).await;
            (inner.config.node.clone(), inner.config.credentials.clone())
        }
    };
    let (source_node, source_credentials) = config(source).await;
    let (target_node, target_credentials) = config(target).await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = {
        let source = source.clone();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    listener.set_nonblocking(true).unwrap();
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let (stream, _) = listener.accept().await.unwrap();
                    stream.set_nodelay(true).unwrap();
                    let admitted =
                        Link::open(stream, &source, source_node, source_credentials, None)
                            .await
                            .unwrap();
                    let (link, _) = admitted.ready(&source, &Greeting::default()).await.unwrap();
                    let (served, mut incoming) = tokio::sync::mpsc::channel(1);
                    let driven = rocky_platform::task::spawn(link.drive(served));
                    let mut session = incoming.recv().await.unwrap();
                    session.serve(&source).await.unwrap();
                    let _client_may_leave_before_it_reads_our_end = driven.await.unwrap();
                    session.close().await.unwrap();
                })
        })
    };
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let admitted = Link::open(
        stream,
        target,
        target_node,
        target_credentials,
        Some(PeerId::of(source_node_key(source).await)),
    )
    .await
    .unwrap();
    let (link, _) = admitted.ready(target, &Greeting::default()).await.unwrap();
    let handle = link.channels.handle.clone();
    let driven = rocky_platform::task::spawn(link.drive(tokio::sync::mpsc::channel(1).0));
    let mut session = handle.open().await.unwrap();
    let report = session
        .catch_up(target, scope, MAX_SECURE_FRAME / 2)
        .await
        .unwrap();
    session.close().await.unwrap();
    driven.abort();
    rocky_platform::task::spawn_blocking(move || server.join().unwrap())
        .await
        .unwrap();
    report
}
async fn source_node_key(replica: &EncryptedReplica<TypedRows>) -> PublicKey {
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .config
        .node
        .public_key()
}

async fn catch_up_beside_a_writer(operations: usize) -> usize {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let (creator, updater) = loop {
        let (creator, updater) = (PrivateKey::new(), PrivateKey::new());
        if updater.public_key() < creator.public_key() {
            break (creator, updater);
        }
    };
    let rows = operations / 2;
    let source = t
        .open(&dir.path().join("creator.db"), &creator, t.full(), &both)
        .await;
    create(&source, &both, rows).await;
    let editor = t
        .open(&dir.path().join("updater.db"), &updater, t.full(), &both)
        .await;
    assert_eq!(pull(&source, &editor, t.items).await.frames, rows);
    tick(&editor, &both, rows).await;
    let reader = t
        .open(
            &dir.path().join("reader.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let session = sql(&reader, &both).await;
    let mut frames = reader.observe_frames().await;
    let done = AtomicBool::new(false);
    let completed = tokio::sync::Notify::new();
    let catch_up = async {
        let report = pull(&editor, &reader, t.items).await;
        assert_eq!(report.frames, operations);
        assert_eq!(report.lag, 0);
        done.store(true, Ordering::SeqCst);
        completed.notify_one();
    };
    let writer = async {
        let mut writes = 0;
        let mut incoming = 0;
        while !done.load(Ordering::SeqCst) {
            tokio::select! {
                () = completed.notified() => break,
                changed = frames.changed() => changed.unwrap(),
            }
            incoming += 1;
            if incoming % RECEIPTS_PER_QUEUED_WRITE != 0 {
                continue;
            }
            insert(
                &session,
                "INSERT INTO salaries VALUES(?,1)",
                vec![text(&format!("w{writes}"))],
            )
            .await
            .unwrap();
            writes += 1;
            rocky_platform::task::yield_now().await;
        }
        writes
    };
    let ((), writes) = tokio::join!(catch_up, writer);
    let applied = select(&session, "SELECT count(*),sum(done) FROM items").await;
    assert_eq!(
        applied,
        vec![vec![
            SqlValue::Integer(rows as i64),
            SqlValue::Integer(rows as i64)
        ]],
        "every operation applied exactly once: one row per key, each ticked"
    );
    assert_eq!(
        rows_of(&reader, "SELECT sum(applied) FROM secure_scope_state").await,
        vec![vec![SqlValue::Integer((operations + writes) as i64)]]
    );
    writes
}

const RECEIPTS_PER_QUEUED_WRITE: usize = 2;

const SIX_RECEIVE_PAGES_OF_OPERATIONS: usize = 6 * 32;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_writer_commits_during_a_catch_up() {
    assert!(catch_up_beside_a_writer(SIX_RECEIVE_PAGES_OF_OPERATIONS).await > 0);
}

fn limit_apply_transactions(transactions: Option<usize>) {
    crate::APPLY_BUDGET.with(|budget| budget.set(transactions));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_interrupted_catch_up_resumes_and_applies_every_operation_once() {
    interrupted_catch_up(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn retrying_a_receipt_resumes_an_interrupted_catch_up_without_reopening() {
    interrupted_catch_up(true).await;
}

async fn interrupted_catch_up(retry_receipt: bool) {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let (creator, updater) = loop {
        let (creator, updater) = (PrivateKey::new(), PrivateKey::new());
        if updater.public_key() < creator.public_key() {
            break (creator, updater);
        }
    };
    let rows = 4;
    let source = t
        .open(&dir.path().join("creator.db"), &creator, t.full(), &both)
        .await;
    create(&source, &both, rows).await;
    let editor = t
        .open(&dir.path().join("updater.db"), &updater, t.full(), &both)
        .await;
    assert_eq!(pull(&source, &editor, t.items).await.frames, rows);
    tick(&editor, &both, rows).await;
    let mut updater_ticks_then_creations_in_log_order = crate::tests::stored_frames(
        &editor,
        "SELECT header,body FROM secure_operations ORDER BY author,sequence",
    )
    .await;
    assert_eq!(updater_ticks_then_creations_in_log_order.len(), 2 * rows);
    let first = updater_ticks_then_creations_in_log_order.remove(rows);
    assert_eq!(first.operation().unwrap().header.seq_num, 0);

    let reader_node = PrivateKey::new();
    let path = dir.path().join("reader.db");
    let reader_credentials = t.credentials(&reader_node, t.full());
    let open = || {
        EncryptedReplica::open(
            &path,
            t.app(),
            SecureConfig {
                publisher: t.publisher.public_key(),
                manifest: t.manifest.clone(),
                revocations: t.policy.clone(),
                node: reader_node.clone(),
                credentials: reader_credentials.clone(),
                keys: both.iter().map(|scope| t.key(*scope)).collect(),
            },
        )
    };
    let reader = open().await.unwrap();
    reader
        .install_tables(
            t.schema.clone(),
            t.domain,
            [
                ("items".to_string(), t.items.encryption),
                ("salaries".to_string(), t.salaries.encryption),
            ]
            .into(),
        )
        .await
        .unwrap();
    for status in reader
        .receive_all(updater_ticks_then_creations_in_log_order)
        .await
    {
        assert_eq!(
            status.unwrap(),
            ReceiveStatus::PendingDependencies,
            "without the first creation every other operation waits"
        );
    }
    limit_apply_transactions(Some(0));
    assert!(
        reader.receive(first.clone()).await.is_err(),
        "receipt commits custody, then the injected fault stops before application"
    );
    let mut current = retry_receipt.then_some(reader);
    let mut interruptions = 1;
    loop {
        limit_apply_transactions(Some(1));
        let resumed = if let Some(reader) = current.take() {
            match reader.receive(first.clone()).await {
                Ok(ReceiveStatus::Duplicate) => Ok(reader),
                Ok(status) => panic!("retried receipt: {status:?}"),
                Err(error) => {
                    current = Some(reader);
                    Err(error)
                }
            }
        } else {
            open().await
        };
        match resumed {
            Err(Error::InjectedFailure) => interruptions += 1,
            Err(error) => panic!("{error}"),
            Ok(reader) => {
                limit_apply_transactions(None);
                let rows = rows as i64;
                assert_eq!(
                    rows_of(&reader, "SELECT count(*),sum(done) FROM items").await,
                    vec![vec![SqlValue::Integer(rows), SqlValue::Integer(rows)]]
                );
                assert_eq!(
                    rows_of(
                        &reader,
                        "SELECT count(*) FROM secure_operations WHERE status<>'applied'"
                    )
                    .await,
                    vec![vec![SqlValue::Integer(0)]]
                );
                assert_eq!(
                    rows_of(&reader, "SELECT sum(applied) FROM secure_scope_state").await,
                    vec![vec![SqlValue::Integer(2 * rows)]],
                    "each application counts once in its scope"
                );
                break;
            }
        }
    }
    assert!(
        interruptions >= 7,
        "the eight operations take separate application transactions: {interruptions} interruptions"
    );
}
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn sql_commits_between_pending_steps_do_not_restart_the_pass() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let creator = PrivateKey::new();
    let source = t
        .open(&dir.path().join("creator.db"), &creator, t.full(), &both)
        .await;
    create(&source, &both, 3).await;
    let frames = crate::tests::stored_frames(
        &source,
        "SELECT header,body FROM secure_operations ORDER BY author,sequence",
    )
    .await;
    let reader = t
        .open(
            &dir.path().join("reader.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    reader
        .stage_bundle_before_apply_for_test(&frames)
        .await
        .unwrap();
    let session = sql(&reader, &both).await;
    let mut steps = 0;
    while reader.pending_step_for_test().await.unwrap() {
        steps += 1;
        assert!(steps < 100, "the pending pass never finished");
        insert(
            &session,
            "INSERT INTO salaries VALUES(?,1)",
            vec![text(&format!("w{steps}"))],
        )
        .await
        .unwrap();
    }
    assert_eq!(
        rows_of(
            &reader,
            "SELECT count(*) FROM secure_operations WHERE status<>'applied'"
        )
        .await,
        vec![vec![SqlValue::Integer(0)]]
    );
}
async fn rows_of(replica: &EncryptedReplica<TypedRows>, sql: &str) -> Vec<Vec<SqlValue>> {
    crate::storage::rows(
        &replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .conn,
        sql,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn row_stream_cuts_reopen_at_the_durable_prefix() {
    use crate::network::RowCut;

    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let writer = PrivateKey::new();
    let source = t
        .open(&dir.path().join("source.db"), &writer, t.full(), &both)
        .await;
    create(&source, &both, 26).await;
    let frames = crate::tests::stored_frames(
        &source,
        "SELECT header,body FROM secure_operations ORDER BY sequence",
    )
    .await;
    let quota = frames.iter().map(EncryptedFrame::weight).max().unwrap();
    assert!(frames.iter().all(|frame| frame.weight() * 2 > quota));
    let reference = t
        .open(
            &dir.path().join("reference.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    assert_eq!(
        pull(&source, &reference, t.items).await.frames,
        frames.len()
    );
    let outcomes =
        "SELECT hash,txn,dropped,sealed,violated,deciding_seal FROM secure_replayed ORDER BY hash";
    let rows = "SELECT key,title,done FROM items ORDER BY key";
    let expected_rows = rows_of(&reference, rows).await;
    let expected_outcomes = rows_of(&reference, outcomes).await;
    assert_eq!(expected_outcomes.len(), frames.len());
    let expected_blockers = reference.blockers().await.unwrap();
    for (cut, prefix) in [
        (RowCut::Page(1), 0),
        (RowCut::Page(3), 2),
        (RowCut::Commit(3), 3),
        (RowCut::BeforeCredit, 24),
        (RowCut::AfterCredit, 24),
        (RowCut::Page(26), 25),
        (RowCut::BeforeHeld, 26),
    ] {
        let path = dir.path().join(format!("cut-{cut:?}.db"));
        let key = PrivateKey::new();
        let receiver = t.open(&path, &key, t.full(), &both).await;
        let (mut client, mut server) = crate::network::link::testing::sessions(
            (&receiver, key.clone(), t.credentials(&key, t.full())),
            (&source, writer.clone(), t.credentials(&writer, t.full())),
        )
        .await
        .unwrap();
        client.sent_counts.row_cut = Some(cut);
        let (caught, _) = tokio::join!(
            client.catch_up(&receiver, t.items, quota),
            server.serve_to_end(&source)
        );
        assert!(
            matches!(caught, Err(Error::InjectedFailure)),
            "{cut:?} {caught:?}"
        );
        assert_eq!(client.sent_counts.acknowledgments, 0);
        assert!(
            source
                .recorded_frontier(key.public_key(), t.items)
                .await
                .unwrap()
                .is_none_or(|held| held.logs.is_empty()),
            "credit acknowledged a prefix"
        );
        drop(client);
        drop(server);
        receiver.close().await;
        let resumed = t.open(&path, &key, t.full(), &both).await;
        assert_eq!(rows_of(&resumed, rows).await.len(), prefix, "{cut:?}");
        assert_eq!(
            pull(&source, &resumed, t.items).await.frames,
            frames.len() - prefix,
            "{cut:?}"
        );
        assert_eq!(rows_of(&resumed, rows).await, expected_rows);
        assert_eq!(rows_of(&resumed, outcomes).await, expected_outcomes);
        assert_eq!(resumed.blockers().await.unwrap(), expected_blockers);
        assert_eq!(
            rows_of(&resumed, "SELECT sum(applied) FROM secure_scope_state").await,
            vec![vec![SqlValue::Integer(frames.len() as i64)]]
        );
    }
}

#[tokio::test]
async fn row_streams_fill_both_directions_on_one_stream_and_on_lanes() {
    use crate::network::{SessionStream, link::testing};

    for split in [false, true] {
        let t = Typed::new();
        let dir = Scratch::new().await;
        let scopes = [t.items, t.salaries];
        let (a, b) = (PrivateKey::new(), PrivateKey::new());
        let left = t
            .open(&dir.path().join("left.db"), &a, t.full(), &scopes)
            .await;
        let right = t
            .open(&dir.path().join("right.db"), &b, t.full(), &scopes)
            .await;
        create(&left, &scopes, 30).await;
        let editor = sql(&right, &scopes).await;
        for key in 1..=30 {
            insert(
                &editor,
                "INSERT INTO items VALUES(?,'other',0)",
                vec![text(&format!("r{key}"))],
            )
            .await
            .unwrap();
        }
        let mut quota = 0;
        for replica in [&left, &right] {
            for frame in
                crate::tests::stored_frames(replica, "SELECT header,body FROM secure_operations")
                    .await
            {
                quota = quota.max(frame.weight());
            }
        }
        let (near, far) = tokio::io::duplex(8192);
        let (dialed, accepted) = testing::links(
            near,
            far,
            (&left, a.clone(), t.credentials(&a, t.full())),
            (&right, b.clone(), t.credentials(&b, t.full())),
        )
        .await;
        let (mut ab, mut ba) =
            testing::greeted((dialed.unwrap(), &left), (accepted.unwrap(), &right))
                .await
                .unwrap();
        if split {
            let lanes = || -> (Box<dyn SessionStream>, Box<dyn SessionStream>) {
                let (near, far) = tokio::io::duplex(8192);
                (Box::new(near), Box::new(far))
            };
            let (near, far) = (0..4).map(|_| lanes()).unzip();
            ab.attach_lanes(near).unwrap();
            ba.attach_lanes(far).unwrap();
        }
        let (tx_left, mut on_left) = tokio::sync::mpsc::channel(1);
        let (tx_right, mut on_right) = tokio::sync::mpsc::channel(1);
        let from_left = ab.channels.handle.clone();
        let from_right = ba.channels.handle.clone();
        let driving_left = rocky_platform::task::spawn(ab.drive(tx_left));
        let driving_right = rocky_platform::task::spawn(ba.drive(tx_right));
        let take_left = from_left.open_announced().await.unwrap();
        let take_right = from_right.open_announced().await.unwrap();
        let mut give_left = on_left.recv().await.unwrap();
        let mut give_right = on_right.recv().await.unwrap();
        let (left_page, release_left) = left.gate_next_receive().await;
        let (right_page, release_right) = right.gate_next_receive().await;
        let exchange = async |mut session: crate::network::NativeSession,
                              replica: &EncryptedReplica<TypedRows>| {
            let report = session.catch_up(replica, t.items, quota).await.unwrap();
            assert_eq!(report.frames, 30);
            assert_eq!(session.sent_counts.credits, 1);
            session.close().await.unwrap();
        };
        let (served_left, served_right, (), (), ()) = tokio::join!(
            give_left.serve_to_end(&left),
            give_right.serve_to_end(&right),
            exchange(take_left, &left),
            exchange(take_right, &right),
            async {
                left_page.await.unwrap();
                right_page.await.unwrap();
                release_left.send(()).unwrap();
                release_right.send(()).unwrap();
            }
        );
        served_left.unwrap();
        served_right.unwrap();
        driving_left.abort();
        driving_right.abort();
        let rows = "SELECT key,title,done FROM items ORDER BY key";
        let merged = rows_of(&left, rows).await;
        assert_eq!(merged.len(), 60);
        assert_eq!(merged, rows_of(&right, rows).await);
        assert_eq!(
            left.blockers().await.unwrap(),
            right.blockers().await.unwrap()
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum InterleavedRecord {
    Verdict,
    Outcome,
}

async fn replay_work(count: usize, two_tables: bool, record: Option<InterleavedRecord>) -> u64 {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let open = |name: &'static str| {
        let (t, dir) = (&t, &dir);
        async move {
            t.open(&dir.path().join(name), &PrivateKey::new(), t.full(), &both)
                .await
        }
    };
    let earlier = open("first.db").await;
    let later = open("last.db").await;
    let writer = sql(&earlier, &both).await;
    let competing = sql(&later, &both).await;
    for key in 1..=count {
        let saved = crate::CLOCK_SKEW.with(|skew| skew.replace(2 * key as u64));
        let value = text(&format!("k{key}"));
        writer.run("BEGIN", vec![]).await.unwrap();
        writer
            .run("INSERT INTO items VALUES(?,'first',1)", vec![value.clone()])
            .await
            .unwrap();
        if two_tables {
            writer
                .run("INSERT INTO salaries VALUES(?,1)", vec![value.clone()])
                .await
                .unwrap();
        }
        writer.run("COMMIT", vec![]).await.unwrap();
        crate::CLOCK_SKEW.with(|skew| skew.set(2 * key as u64 + 1));
        let row = if record.is_some() {
            text(&format!("other{key}"))
        } else {
            value
        };
        let inserted = insert(
            &competing,
            "INSERT INTO items VALUES(?,'later',0)",
            vec![row],
        )
        .await
        .unwrap();
        if let Some(record) = record {
            use crate::wire::RowPayload;
            use rocky_core::replay::{OutcomeRecord, SealVerdict, SealVerdicts};
            let transaction = later.transaction_of(inserted.committed.unwrap().handle);
            let engine = "test".to_string();
            let encoded = match record {
                InterleavedRecord::Verdict => RowPayload::seal_verdicts(SealVerdicts {
                    seal: [key as u8; 32],
                    engine,
                    verdicts: [(transaction, SealVerdict::Applied)].into(),
                }),
                InterleavedRecord::Outcome => RowPayload::outcome_record(OutcomeRecord {
                    transaction,
                    engine,
                    after_seal: None,
                    replayed: vec![(0, Vec::new())],
                    linked: None,
                    dropped: None,
                }),
            }
            .unwrap();
            earlier
                .append_record_for_test(t.items, encoded)
                .await
                .unwrap();
        }
        crate::CLOCK_SKEW.with(|skew| skew.set(saved));
    }
    let by_position = "SELECT o.header,o.body FROM secure_operations o JOIN secure_applied a ON a.hash=o.hash ORDER BY a.position";
    let incoming = crate::tests::stored_frames(&earlier, by_position).await;
    let tail = crate::tests::stored_frames(&later, by_position).await;
    let reference = open("reference.db").await;
    let batched = open("batched.db").await;
    for frame in &tail {
        for replica in [&reference, &batched] {
            replica.receive(frame.clone()).await.unwrap();
        }
    }
    for frame in &incoming {
        reference.receive(frame.clone()).await.unwrap();
    }
    let work = async || {
        batched
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .replayed_transactions
            .load(Ordering::Relaxed)
    };
    batched
        .inject_group_fault(Some(crate::replica::group::GroupFault::SliceAfter(
            usize::MAX,
        )))
        .await;
    let before = work().await;
    for receipt in batched.receive_all(incoming).await {
        receipt.unwrap();
    }
    let executed = work().await - before;
    for query in [
        "SELECT * FROM items ORDER BY key",
        "SELECT * FROM salaries ORDER BY key",
        "SELECT hash,txn,era,dropped,sealed,violated,deciding_seal,undo FROM secure_replayed ORDER BY hash",
        "SELECT scope,rows,tombstones,digest FROM secure_scope_state ORDER BY scope",
    ] {
        assert_eq!(
            rows_of(&batched, query).await,
            rows_of(&reference, query).await,
            "{query}"
        );
    }
    assert_eq!(
        rows_of(&batched, "SELECT sum(done) FROM items").await,
        vec![vec![SqlValue::Integer(count as i64)]]
    );
    if let Some(record) = record {
        let table = match record {
            InterleavedRecord::Verdict => "secure_seal_verdicts",
            InterleavedRecord::Outcome => "secure_outcomes",
        };
        let records = format!("SELECT * FROM {table} ORDER BY 1,2");
        let actual = rows_of(&batched, &records).await;
        assert!(actual.len() >= count);
        assert_eq!(actual, rows_of(&reference, &records).await);
    }
    executed
}

#[tokio::test]
async fn one_receive_call_replays_the_interleaved_tail_once() {
    for two_tables in [false, true] {
        let small = replay_work(8, two_tables, None).await;
        let large = replay_work(16, two_tables, None).await;
        assert_eq!((small, large), (16, 32), "two tables: {two_tables}");
    }
}

#[tokio::test]
async fn verdicts_and_outcomes_do_not_replay_the_rest_of_the_tail() {
    for record in [InterleavedRecord::Verdict, InterleavedRecord::Outcome] {
        let small = replay_work(8, false, Some(record)).await;
        let large = replay_work(16, false, Some(record)).await;
        println!("interleaved {record:?} replayed {small} and {large}");
        assert_eq!((small, large), (16, 32), "{record:?}");
    }
}

#[tokio::test]
async fn a_crash_in_a_receive_batch_never_commits_a_rewound_tail() {
    use crate::CrashPoint;
    let t = Typed::new();
    let dir = Scratch::new().await;
    let scopes = [t.items];
    let earlier = t
        .open(
            &dir.path().join("source.db"),
            &PrivateKey::new(),
            t.full(),
            &scopes,
        )
        .await;
    create(&earlier, &scopes, 3).await;
    let incoming = crate::tests::stored_frames(
        &earlier,
        "SELECT header,body FROM secure_operations ORDER BY sequence",
    )
    .await;
    for point in [
        CrashPoint::Rewind,
        CrashPoint::Apply,
        CrashPoint::Redo,
        CrashPoint::GroupBeforeCommit,
        CrashPoint::GroupAfterCommit,
    ] {
        let path = dir.path().join(format!("{point:?}.db"));
        let node = PrivateKey::new();
        let target = t.open(&path, &node, t.full(), &scopes).await;
        create(&target, &scopes, 4).await;
        target.arm_crash(Some(point)).await;
        let receipts = target.receive_all(incoming.clone()).await;
        assert!(receipts.iter().any(Result::is_err), "{point:?}");
        assert_eq!(target.crashed().await, Some(point));
        target.close().await;
        let target = t.open(&path, &node, t.full(), &scopes).await;
        assert_eq!(
            rows_of(&target, "SELECT count(*) FROM items").await,
            vec![vec![SqlValue::Integer(4)]]
        );
        for receipt in target.receive_all(incoming.clone()).await {
            receipt.unwrap();
        }
        assert_eq!(target.unsealed_replayed_transactions().await.unwrap(), 7);
        assert_eq!(
            rows_of(
                &target,
                "SELECT count(*) FROM secure_replayed WHERE dropped='constraint'"
            )
            .await,
            vec![vec![SqlValue::Integer(3)]]
        );
        target.audit(t.items).await.unwrap();
    }
}

#[tokio::test]
async fn a_quarantined_frame_does_not_split_the_ready_stream() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let scopes = [t.items];
    let open = |name: &'static str| {
        let (t, dir) = (&t, &dir);
        async move {
            t.open(
                &dir.path().join(name),
                &PrivateKey::new(),
                t.full(),
                &scopes,
            )
            .await
        }
    };
    let (source, bad, target) = (
        open("source.db").await,
        open("bad.db").await,
        open("target.db").await,
    );
    let writer = sql(&source, &scopes).await;
    let other = sql(&bad, &scopes).await;
    let mut frames = Vec::new();
    for index in 0..1000 {
        let session = if index == 500 { &other } else { &writer };
        let committed = insert(
            session,
            "INSERT INTO items VALUES(?,'ok',0)",
            vec![text(&index.to_string())],
        )
        .await
        .unwrap()
        .committed
        .unwrap();
        frames.extend(committed.frames);
    }
    target
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .poisoned
        .insert(frames[500].id().unwrap());
    create(&target, &scopes, 2).await;
    target
        .inject_group_fault(Some(crate::replica::group::GroupFault::SliceAfter(
            usize::MAX,
        )))
        .await;
    for status in target.receive_all(frames).await {
        status.unwrap();
    }
    assert_eq!(
        rows_of(&target, "SELECT count(*) FROM secure_quarantine").await,
        vec![vec![SqlValue::Integer(1)]]
    );
    assert_eq!(
        rows_of(&target, "SELECT count(*) FROM items").await,
        vec![vec![SqlValue::Integer(1001)]]
    );
    let inner = target.inner.lock(crate::replica::Class::Background).await;
    assert_eq!(inner.replayed_transactions.load(Ordering::Relaxed), 1001);
}

#[tokio::test]
async fn one_batch_checks_for_orphans_only_after_its_tail_is_back() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let scopes = [t.items];
    let source = t
        .open(
            &dir.path().join("source.db"),
            &PrivateKey::new(),
            t.full(),
            &scopes,
        )
        .await;
    let target = t
        .open(
            &dir.path().join("target.db"),
            &PrivateKey::new(),
            t.full(),
            &scopes,
        )
        .await;
    create(&source, &scopes, 8).await;
    create(&target, &scopes, 2).await;
    let frames = crate::tests::stored_frames(
        &source,
        "SELECT header,body FROM secure_operations ORDER BY sequence",
    )
    .await;
    target
        .inject_group_fault(Some(crate::replica::group::GroupFault::SliceAfter(
            usize::MAX,
        )))
        .await;
    crate::sqlite::trace_statements(true);
    let replies = target.receive_all(frames).await;
    let statements = crate::sqlite::trace_statements(false);
    for status in replies {
        assert_eq!(status.unwrap(), ReceiveStatus::Applied);
    }
    let checks = statements
        .iter()
        .filter(|sql| sql.contains("FROM pragma_foreign_key_check"))
        .count();
    assert_eq!(checks, 1);
}

#[tokio::test]
async fn a_refused_merged_redo_retries_in_the_receiving_call() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let scopes = [t.items];
    let source = t
        .open(
            &dir.path().join("source.db"),
            &PrivateKey::new(),
            t.full(),
            &scopes,
        )
        .await;
    let target = t
        .open(
            &dir.path().join("target.db"),
            &PrivateKey::new(),
            t.full(),
            &scopes,
        )
        .await;
    create(&source, &scopes, 3).await;
    create(&target, &scopes, 2).await;
    let frames = crate::tests::stored_frames(
        &source,
        "SELECT header,body FROM secure_operations ORDER BY sequence",
    )
    .await;
    target
        .inject_group_fault(Some(crate::replica::group::GroupFault::RefuseTail))
        .await;
    for status in target.receive_all(frames).await {
        assert_eq!(status.unwrap(), ReceiveStatus::Applied);
    }
    assert_eq!(target.unsealed_replayed_transactions().await.unwrap(), 5);
    assert!(target.blockers().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_receive_yields_between_complete_slices() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let scopes = [t.items];
    let source = t
        .open(
            &dir.path().join("source.db"),
            &PrivateKey::new(),
            t.full(),
            &scopes,
        )
        .await;
    let target = t
        .open(
            &dir.path().join("target.db"),
            &PrivateKey::new(),
            t.full(),
            &scopes,
        )
        .await;
    create(&source, &scopes, 7).await;
    let frames = crate::tests::stored_frames(
        &source,
        "SELECT header,body FROM secure_operations ORDER BY sequence",
    )
    .await;
    target
        .inject_group_fault(Some(crate::replica::group::GroupFault::SliceAfter(3)))
        .await;
    let before = target.group_commits().await;
    for status in target.receive_all(frames).await {
        assert_eq!(status.unwrap(), ReceiveStatus::Applied);
    }
    assert_eq!(target.group_commits().await - before, 3);
    assert_eq!(target.unsealed_replayed_transactions().await.unwrap(), 7);
}

async fn connected_writers(count: usize, restart: bool) -> u64 {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let scopes = [t.items];
    let open = |name: &'static str| {
        let (t, dir) = (&t, &dir);
        async move {
            t.open(
                &dir.path().join(name),
                &PrivateKey::new(),
                t.full(),
                &scopes,
            )
            .await
        }
    };
    let (b, c, d) = (open("b.db").await, open("c.db").await, open("d.db").await);
    let writers = [sql(&b, &scopes).await, sql(&c, &scopes).await];
    let mut logs = [Vec::new(), Vec::new()];
    for index in 0..count {
        let author = index % 2;
        let key = if index % 10 == 0 {
            format!("k{}", index + 1)
        } else {
            format!("seen{index}")
        };
        let mut commit = insert(
            &writers[author],
            "INSERT INTO items VALUES(?,'seen',1)",
            vec![text(&key)],
        )
        .await
        .unwrap()
        .committed
        .unwrap();
        let frame = commit.frames.remove(0);
        let peer = [&c, &b][author];
        assert_eq!(
            peer.receive(frame.clone()).await.unwrap(),
            ReceiveStatus::Applied
        );
        logs[author].push(frame);
    }
    create(&d, &scopes, count).await;
    let own = crate::tests::stored_frames(
        &d,
        "SELECT header,body FROM secure_operations ORDER BY sequence",
    )
    .await;
    for frame in own {
        assert_eq!(b.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    }
    d.inject_group_fault(Some(crate::replica::group::GroupFault::SliceAfter(
        usize::MAX,
    )))
    .await;
    let work = async || {
        d.inner
            .lock(crate::replica::Class::Background)
            .await
            .replayed_transactions
            .load(Ordering::Relaxed)
    };
    let before = work().await;
    if restart {
        for log in logs {
            d.stage_bundle_before_apply_for_test(&log).await.unwrap();
        }
        d.settle().await.unwrap();
    } else {
        for log in logs {
            for page in log.chunks(32) {
                for status in d.receive_all(page.to_vec()).await {
                    assert_ne!(status.unwrap(), ReceiveStatus::Rejected);
                }
            }
        }
    }
    let executed = work().await - before;
    for query in [
        "SELECT * FROM items ORDER BY key",
        "SELECT hash,txn,era,dropped,sealed,violated,deciding_seal,undo FROM secure_replayed ORDER BY hash",
        "SELECT scope,rows,tombstones,digest,applied FROM secure_scope_state ORDER BY scope",
    ] {
        assert_eq!(
            rows_of(&d, query).await,
            rows_of(&b, query).await,
            "{query}"
        );
    }
    assert_eq!(
        d.frontier(t.items).await.unwrap(),
        b.frontier(t.items).await.unwrap()
    );
    assert!(d.blockers().await.unwrap().is_empty());
    executed
}

#[tokio::test]
async fn connected_authors_share_the_rewind_of_each_page() {
    let small = connected_writers(300, false).await;
    let large = connected_writers(600, false).await;
    println!("connected authors at 300 and 600: {small} and {large}");
    for (count, work) in [(300_u64, small), (600, large)] {
        let pages = (count / 2).div_ceil(32);
        assert!(
            work <= count * (pages + 2),
            "{count} arrivals replayed {work} transactions"
        );
    }
}

#[tokio::test]
async fn settling_stored_connected_authors_uses_a_single_rewind() {
    assert_eq!(connected_writers(32, true).await, 64);
}
