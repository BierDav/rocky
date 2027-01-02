use super::*;
use network::NativeSession;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

type Replica = EncryptedReplica<Employees>;
const QUOTA: usize = MAX_SECURE_FRAME / 2;

fn department(f: &Fixture, index: u8) -> ResourceScope {
    ResourceScope {
        encryption: rocky_core::commitment("roles.department.v1", &[index]),
        ..f.public
    }
}
fn departments(f: &Fixture, count: u8) -> Vec<ResourceScope> {
    (0..count).map(|index| department(f, index)).collect()
}
fn key_of(scope: &ResourceScope) -> [u8; 32] {
    rocky_core::commitment("roles.key.v1", &scope.encryption)
}
struct Node {
    key: PrivateKey,
    credentials: CredentialChain,
    replica: Replica,
}
async fn open_node(
    f: &Fixture,
    path: &Path,
    key: &PrivateKey,
    granted: &[ResourceScope],
    keyed: &[ResourceScope],
) -> Node {
    let grants = granted
        .iter()
        .map(|scope| {
            grant(
                *scope,
                &[
                    Right::Read,
                    Right::Insert,
                    Right::Update,
                    Right::Delete,
                    Right::Custody,
                ],
                &[f.app().field("display_name")],
            )
        })
        .collect();
    let credentials = f.credentials(key, grants);
    let config = SecureConfig {
        publisher: f.publisher.public_key(),
        manifest: f.manifest.clone(),
        revocations: f.policy.clone(),
        node: key.clone(),
        credentials: credentials.clone(),
        keys: keyed
            .iter()
            .map(|scope| KeyMaterial::new(*scope, 1, key_of(scope)))
            .collect(),
    };
    Node {
        key: key.clone(),
        credentials,
        replica: EncryptedReplica::open(path, f.app(), config).await.unwrap(),
    }
}
fn row(index: u32) -> [u8; 32] {
    let mut row = [5; 32];
    row[..4].copy_from_slice(&index.to_be_bytes());
    row
}
fn handle(node: &Node, index: u32) -> [u8; 32] {
    let mut bytes = node.key.public_key().as_bytes().to_vec();
    bytes.extend(index.to_le_bytes());
    rocky_core::commitment("roles.handle.v1", &bytes)
}
fn insert_handle(node: &Node, scope: ResourceScope, start: u32) -> [u8; 32] {
    let mut bytes = scope.encryption.to_vec();
    bytes.extend(start.to_le_bytes());
    bytes.extend(node.key.public_key().as_bytes());
    rocky_core::commitment("roles.insert.v1", &bytes)
}
async fn insert(
    f: &Fixture,
    node: &Node,
    scope: ResourceScope,
    range: std::ops::Range<u32>,
    per: u32,
) {
    let mut start = range.start;
    while start < range.end {
        let guard = node
            .replica
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        let mut pending = rocky_platform::task::JoinSet::new();
        for _ in 0..64 {
            if start == range.end {
                break;
            }
            let end = (start + per).min(range.end);
            let changes = (start..end)
                .map(|index| RowChange {
                    scope,
                    row: row(index),
                    before: None,
                    after: Some(f.app().name(&format!("row {index}"))),
                })
                .collect();
            let handle = insert_handle(node, scope, start);
            let replica = node.replica.clone();
            let mut request =
                Box::pin(async move { replica.author_buffered(handle, changes, vec![]).await });
            std::future::poll_fn(|cx| {
                assert!(
                    request.as_mut().poll(cx).is_pending(),
                    "a shared transaction enqueues in log order before the next request starts"
                );
                std::task::Poll::Ready(())
            })
            .await;
            pending.spawn(request);
            start = end;
        }
        drop(guard);
        while let Some(result) = pending.join_next().await {
            result.unwrap().unwrap();
        }
    }
}
async fn rename(f: &Fixture, node: &Node, scope: ResourceScope, index: u32, from: &str, to: &str) {
    node.replica
        .author(
            handle(node, 900_000 + index),
            vec![RowChange {
                scope,
                row: row(index),
                before: Some(f.app().name(from)),
                after: Some(f.app().name(to)),
            }],
            vec![],
        )
        .await
        .unwrap();
}
async fn all_rows(replica: &Replica, scope: ResourceScope) -> BTreeMap<Commitment, RowFields> {
    let mut rows = BTreeMap::new();
    let mut cursor = None;
    loop {
        let page = replica
            .snapshot_page(scope, cursor, MAX_SNAPSHOT_ROWS)
            .await
            .unwrap();
        rows.extend(page.rows);
        cursor = page.next;
        if cursor.is_none() {
            return rows;
        }
    }
}
async fn stored_rows(replica: &Replica, scope: ResourceScope) -> i64 {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let mut result = inner
        .conn
        .query(
            "SELECT COUNT(*) FROM secure_row_records WHERE scope=?",
            [encode(&scope).unwrap()],
        )
        .await
        .unwrap();
    result.next().await.unwrap().unwrap().get::<i64>(0).unwrap()
}
async fn connect(
    node: &Node,
    server: &Node,
) -> (NativeSession, rocky_platform::task::JoinHandle<()>) {
    connect_with(node, server, MAX_SECURE_BYTES).await
}
async fn exchange_tips_before_rows_move(node: &Node, server: &Node) {
    let domain = *server
        .replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .graphs
        .keys()
        .next()
        .unwrap();
    exchange_graphs(&node.replica, &server.replica, domain).await;
}

async fn connect_with(
    node: &Node,
    server: &Node,
    budget: usize,
) -> (NativeSession, rocky_platform::task::JoinHandle<()>) {
    exchange_tips_before_rows_move(node, server).await;
    let (near, far) = network::link::testing::connected().await;
    let (session, mut served) = network::link::testing::sessions_over(
        near,
        far,
        (&node.replica, node.key.clone(), node.credentials.clone()),
        (
            &server.replica,
            server.key.clone(),
            server.credentials.clone(),
        ),
    )
    .await
    .unwrap();
    let replica = server.replica.clone();
    let task = rocky_platform::task::spawn(async move {
        loop {
            if let Err(error) = served.serve_once(&replica).await {
                let disconnected = matches!(error, Error::Io(_));
                if !disconnected {
                    eprintln!("server: {error}");
                }
                return;
            }
        }
    });
    (session.with_budget(budget), task)
}
fn partial() -> RoleConfig {
    RoleConfig {
        role: ReplicaRole::Partial,
    }
}
fn keep_one_copy() -> RetentionPolicy {
    RetentionPolicy {
        required: Default::default(),
        behind: Default::default(),
        copies: 1,
        window: 0,
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn range_sync_pages_by_frontier_and_rebootstraps_behind_a_pruned_gap() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scope = department(&f, 0);
    let full = open_node(
        &f,
        &dir.path().join("full.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    let device = open_node(
        &f,
        &dir.path().join("device.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    insert(&f, &full, scope, 0..400, 4).await;

    let (mut session, server) = connect(&device, &full).await;
    let pass = session
        .catch_up(&device.replica, scope, QUOTA)
        .await
        .unwrap();
    assert!(!pass.behind);
    assert_eq!((pass.frames, pass.lag), (100, 0));
    assert!(
        pass.pages >= 4,
        "a page carries at most 32 of the 100 frames"
    );
    assert_eq!(session.sent_counts.ranges, 1);
    assert_eq!(session.sent_counts.acknowledgments, 1);
    let again = session
        .catch_up(&device.replica, scope, QUOTA)
        .await
        .unwrap();
    assert_eq!(
        (again.frames, again.pages),
        (0, 1),
        "nothing is sent twice in the next pass"
    );
    assert_eq!(
        all_rows(&device.replica, scope).await,
        all_rows(&full.replica, scope).await
    );
    assert_eq!(
        device.replica.frontier(scope).await.unwrap(),
        full.replica.frontier(scope).await.unwrap()
    );

    compacted_base(&full.replica, &f.publisher, scope).await;
    full.replica
        .set_retention_policy(scope, keep_one_copy())
        .await
        .unwrap();
    full.replica.let_own_entries_go_with_their_base().await;
    let report = full.replica.prune(scope).await.unwrap();
    assert_eq!(
        (report.pruned, report.blocked),
        (100, None),
        "the device's frontier acknowledgment lets the full node prune"
    );
    drop(session);
    server.await.unwrap();

    let late = open_node(
        &f,
        &dir.path().join("late.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    insert(&f, &full, scope, 400..420, 4).await;
    let (mut session, server) = connect(&late, &full).await;
    assert!(
        session
            .catch_up(&late.replica, scope, QUOTA)
            .await
            .unwrap()
            .behind,
        "a fresh replica is behind the pruned gap"
    );
    assert!(late.replica.frontier(scope).await.unwrap().logs.is_empty());
    let synced = session
        .sync_scope(&late.replica, scope, QUOTA)
        .await
        .unwrap();
    assert!(
        synced.rebootstrap.is_some(),
        "a replica behind the pruned gap rebootstraps first"
    );
    assert_eq!(synced.catch_up.frames, 5);
    assert_eq!(
        all_rows(&late.replica, scope).await,
        all_rows(&full.replica, scope).await
    );
    drop(session);
    server.await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_partial_replica_holds_only_its_subscription() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scopes = departments(&f, 20);
    let full = open_node(
        &f,
        &dir.path().join("full.db"),
        &PrivateKey::new(),
        &scopes,
        &scopes,
    )
    .await;
    let device = open_node(
        &f,
        &dir.path().join("device.db"),
        &PrivateKey::new(),
        &scopes,
        &scopes,
    )
    .await;
    device.replica.set_role(partial()).await.unwrap();
    device.replica.subscribe(scopes[3]).await.unwrap();
    for scope in &scopes {
        insert(&f, &full, *scope, 0..20, 5).await;
    }
    let (mut session, server) = connect(&device, &full).await;
    let held: Vec<_> = device
        .replica
        .subscriptions()
        .await
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(held, vec![scopes[3]]);
    for scope in &held {
        session
            .sync_scope(&device.replica, *scope, QUOTA)
            .await
            .unwrap();
    }
    assert_eq!(all_rows(&device.replica, scopes[3]).await.len(), 20);
    let refused = session.catch_up(&device.replica, scopes[4], QUOTA).await;
    assert!(
        refused.is_err(),
        "frames of an unsubscribed scope are refused"
    );
    drop(session);
    server.await.unwrap();
    for scope in scopes.iter().filter(|scope| **scope != scopes[3]) {
        assert_eq!(
            stored_rows(&device.replica, *scope).await,
            0,
            "frames of an unsubscribed scope are not stored"
        );
        let page = device
            .replica
            .snapshot_page(*scope, None, 16)
            .await
            .unwrap();
        assert!(!page.complete && page.rows.is_empty());
    }
    let outside = device
        .replica
        .author(
            [1; 32],
            vec![RowChange {
                scope: scopes[5],
                row: row(1),
                before: None,
                after: Some(f.app().name("x")),
            }],
            vec![],
        )
        .await;
    assert!(
        outside.is_err(),
        "a partial replica cannot author outside its subscription"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn range_positions_past_the_stored_range_are_refused() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scope = department(&f, 0);
    let full = open_node(
        &f,
        &dir.path().join("full.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    let device = open_node(
        &f,
        &dir.path().join("device.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    insert(&f, &full, scope, 0..2, 1).await;
    let (session, server) = connect(&device, &full).await;
    let author = full.replica.frontier(scope).await.unwrap().logs[0].author;
    let page = |logs: Vec<FrontierLog>, after| {
        let (full, device) = (&full, &device);
        async move {
            full.replica
                .range_page(
                    device.key.public_key(),
                    &device.credentials,
                    &ScopeFrontier { scope, logs },
                    after,
                    QUOTA,
                )
                .await
        }
    };
    assert_eq!(page(vec![], None).await.unwrap().frames.len(), 2);
    for after in [u64::MAX, i64::MAX as u64] {
        assert!(matches!(
            page(vec![], Some((author, after))).await,
            Err(Error::Rejected(_))
        ));
    }
    let held = u64::MAX;
    assert!(matches!(
        page(
            vec![FrontierLog {
                author,
                held,
                applied: 0
            }],
            None
        )
        .await,
        Err(Error::Rejected(_))
    ));
    drop(session);
    server.await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn interrupted_transfers_resume_and_a_replacement_full_node_converges() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scopes = departments(&f, 3);
    let full_key = PrivateKey::new();
    let full_path = dir.path().join("full.db");
    let full = open_node(&f, &full_path, &full_key, &scopes, &scopes).await;
    let device = open_node(
        &f,
        &dir.path().join("device.db"),
        &PrivateKey::new(),
        &scopes,
        &scopes,
    )
    .await;
    device.replica.set_role(partial()).await.unwrap();
    device.replica.subscribe(scopes[0]).await.unwrap();
    device.replica.subscribe(scopes[1]).await.unwrap();
    for scope in &scopes {
        insert(&f, &full, *scope, 0..200, 2).await;
    }
    compacted_base(&full.replica, &f.publisher, scopes[1]).await;
    full.replica
        .set_retention_policy(scopes[1], keep_one_copy())
        .await
        .unwrap();
    let reader = open_node(
        &f,
        &dir.path().join("reader.db"),
        &PrivateKey::new(),
        &scopes,
        &scopes,
    )
    .await;
    let (mut session, server) = connect(&reader, &full).await;
    session
        .catch_up(&reader.replica, scopes[1], QUOTA)
        .await
        .unwrap();
    drop(session);
    server.await.unwrap();
    assert_eq!(
        full.replica.prune(scopes[1]).await.unwrap().pruned,
        100,
        "another reader acknowledged everything, so the full node prunes scope 1"
    );

    let (mut session, server) = connect(&device, &full).await;
    let frontier = device.replica.frontier(scopes[0]).await.unwrap();
    let page = full
        .replica
        .range_page(
            device.key.public_key(),
            &device.credentials,
            &frontier,
            None,
            QUOTA,
        )
        .await
        .unwrap();
    device.replica.receive_all(page.frames).await;
    server.abort();
    let _ = server.await;
    assert!(
        session
            .catch_up(&device.replica, scopes[0], QUOTA)
            .await
            .is_err(),
        "the full node died after one range page"
    );
    drop(session);
    let (session, server) = connect(&device, &full).await;
    let signed = full
        .replica
        .checkpoint_offer(device.key.public_key(), &device.credentials, scopes[1])
        .await
        .unwrap()
        .unwrap();
    device
        .replica
        .begin_rebootstrap(signed.clone())
        .await
        .unwrap();
    let rows = full
        .replica
        .checkpoint_page(
            device.key.public_key(),
            &device.credentials,
            scopes[1],
            signed.id().unwrap(),
            None,
            QUOTA,
        )
        .await
        .unwrap();
    device.replica.stage_checkpoint_page(rows).await.unwrap();
    server.abort();
    let _ = server.await;
    drop(session);
    let (_, cursor, complete) = device
        .replica
        .rebootstrap_progress(scopes[1])
        .await
        .unwrap()
        .unwrap();
    assert!(
        cursor.is_some() && !complete,
        "the full node died midway through serving a checkpoint"
    );
    for scope in &scopes[..2] {
        assert!(device.replica.audit(*scope).await.is_ok());
    }
    let full = full.replica;
    drop(full);

    let full = open_node(&f, &full_path, &full_key, &scopes, &scopes).await;
    assert!(full.replica.audit(scopes[0]).await.is_ok());
    let (mut session, server) = connect(&device, &full).await;
    for scope in &scopes[..2] {
        session
            .sync_scope(&device.replica, *scope, QUOTA)
            .await
            .unwrap();
    }
    drop(session);
    server.await.unwrap();
    let imported = crate::tests::import_needed_bases(
        &full.replica,
        &device.replica,
        &device.key,
        &device.credentials,
        scopes[0].domain,
    )
    .await;
    assert_eq!(
        imported
            .iter()
            .map(|signed| signed.statement.scope)
            .collect::<Vec<_>>(),
        vec![scopes[0]],
        "scope 0 came as frames beside scope 1's pruned positions, so its state at the seal is the full node's verified base"
    );
    assert_eq!(
        imported[0].id().unwrap(),
        full.replica
            .checkpoint(scopes[0])
            .await
            .unwrap()
            .id()
            .unwrap()
    );
    for scope in &scopes[..2] {
        assert_eq!(
            all_rows(&device.replica, *scope).await,
            all_rows(&full.replica, *scope).await,
            "both transfers resume after the full node restarts from its file"
        );
    }

    let replacement = open_node(
        &f,
        &dir.path().join("replacement.db"),
        &PrivateKey::new(),
        &scopes,
        &scopes,
    )
    .await;
    let (mut session, server) = connect(&replacement, &full).await;
    for scope in scopes.iter().copied() {
        session
            .sync_scope(&replacement.replica, scope, QUOTA)
            .await
            .unwrap();
    }
    drop(session);
    server.await.unwrap();
    let imported = crate::tests::import_needed_bases(
        &full.replica,
        &replacement.replica,
        &replacement.key,
        &replacement.credentials,
        scopes[0].domain,
    )
    .await;
    let needed: BTreeSet<_> = imported
        .iter()
        .map(|signed| signed.statement.scope)
        .collect();
    assert!(needed.contains(&scopes[0]));
    assert!(
        needed.is_subset(&BTreeSet::from([scopes[0], scopes[2]])),
        "only scopes that came as frames beside scope 1's pruned positions take verified bases"
    );
    for signed in &imported {
        assert_eq!(
            signed.id().unwrap(),
            full.replica
                .checkpoint(signed.statement.scope)
                .await
                .unwrap()
                .id()
                .unwrap()
        );
    }
    for scope in &scopes {
        assert_eq!(
            all_rows(&replacement.replica, *scope).await,
            all_rows(&full.replica, *scope).await,
            "a replacement full node starts from the existing one"
        );
    }
    rename(&f, &device, scopes[0], 3, "row 3", "moved").await;
    device.replica.set_role(partial()).await.unwrap();
    let (mut session, server) = connect(&device, &replacement).await;
    assert_eq!(
        session
            .push(&device.replica, scopes[0], QUOTA)
            .await
            .unwrap()
            .frames,
        1
    );
    session
        .sync_scope(&device.replica, scopes[0], QUOTA)
        .await
        .unwrap();
    drop(session);
    server.await.unwrap();
    assert_eq!(
        all_rows(&device.replica, scopes[0]).await,
        all_rows(&replacement.replica, scopes[0]).await,
        "the device continues against the replacement"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_far_behind_replica_catches_up_while_both_sides_keep_writing() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scopes = departments(&f, 2);
    let full = open_node(
        &f,
        &dir.path().join("full.db"),
        &PrivateKey::new(),
        &scopes,
        &scopes,
    )
    .await;
    let device = open_node(
        &f,
        &dir.path().join("device.db"),
        &PrivateKey::new(),
        &scopes,
        &scopes,
    )
    .await;
    device.replica.set_role(partial()).await.unwrap();
    device.replica.subscribe(scopes[0]).await.unwrap();
    device.replica.subscribe(scopes[1]).await.unwrap();
    const CATCH_UP_ROWS: u32 = 128;
    insert(&f, &full, scopes[0], 0..CATCH_UP_ROWS, 1).await;
    let (mut session, server) = connect(&device, &full).await;
    let done = std::sync::atomic::AtomicBool::new(false);
    let writes = |node: &'static str, replica: Replica, key: PrivateKey, scope| {
        let done = &done;
        let f = &f;
        async move {
            let mut count = 0u32;
            let mut slowest = std::time::Duration::ZERO;
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let started = web_time::Instant::now();
                let mut handle = key.public_key().as_bytes().to_vec();
                handle.extend(count.to_le_bytes());
                replica
                    .author_buffered(
                        rocky_core::commitment("roles.concurrent.v1", &handle),
                        vec![RowChange {
                            scope,
                            row: row(10_000 + count),
                            before: None,
                            after: Some(f.app().name(node)),
                        }],
                        vec![],
                    )
                    .await
                    .unwrap();
                slowest = slowest.max(started.elapsed());
                count += 1;
                rocky_platform::task::yield_now().await;
            }
            (count, slowest)
        }
    };
    let catch_up = async {
        let pass = session
            .catch_up(&device.replica, scopes[0], QUOTA)
            .await
            .unwrap();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        pass
    };
    let (pass, (local, local_slowest), (remote, remote_slowest)) = tokio::join!(
        catch_up,
        writes(
            "device",
            device.replica.clone(),
            device.key.clone(),
            scopes[1]
        ),
        writes("full", full.replica.clone(), full.key.clone(), scopes[1]),
    );
    assert!(
        pass.frames >= CATCH_UP_ROWS as usize && pass.pages >= (CATCH_UP_ROWS / 32) as usize,
        "catch-up pages are bounded"
    );
    assert!(
        local > 0 && remote > 0,
        "neither side's writes waited for the whole transfer: {local} {remote}"
    );
    eprintln!(
        "writes during catch-up: device {local} (slowest {local_slowest:?}), full {remote} (slowest {remote_slowest:?})"
    );
    session
        .catch_up(&device.replica, scopes[0], QUOTA)
        .await
        .unwrap();
    drop(session);
    server.await.unwrap();
    assert_eq!(
        all_rows(&device.replica, scopes[0]).await,
        all_rows(&full.replica, scopes[0]).await
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_sync_larger_than_a_session_continues_on_the_next() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scope = department(&f, 0);
    let full = open_node(
        &f,
        &dir.path().join("full.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    let reader = open_node(
        &f,
        &dir.path().join("reader.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    let device = open_node(
        &f,
        &dir.path().join("device.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    insert(&f, &full, scope, 0..500, 1).await;
    let (mut session, server) = connect(&reader, &full).await;
    session
        .catch_up(&reader.replica, scope, QUOTA)
        .await
        .unwrap();
    drop(session);
    server.await.unwrap();
    compacted_base(&full.replica, &f.publisher, scope).await;
    full.replica
        .set_retention_policy(scope, keep_one_copy())
        .await
        .unwrap();
    full.replica.let_own_entries_go_with_their_base().await;
    assert_eq!(
        full.replica.prune(scope).await.unwrap().pruned,
        500,
        "history behind the checkpoint is pruned"
    );
    let frames_after_the_checkpoint = 500..2000;
    insert(&f, &full, scope, frames_after_the_checkpoint, 1).await;
    let mut sessions = 0;
    let mut rebootstrapped = false;
    loop {
        let (mut session, server) = connect_with(&device, &full, 1 << 20).await;
        let synced = session
            .sync_scope(&device.replica, scope, QUOTA)
            .await
            .unwrap();
        drop(session);
        server.await.unwrap();
        sessions += 1;
        assert!(sessions <= 8, "bounded sync made insufficient progress");
        rebootstrapped |= synced.rebootstrap.is_some();
        if !synced.catch_up.exhausted {
            break;
        }
    }
    assert!(sessions > 1 && rebootstrapped, "{sessions}");
    assert_eq!(
        all_rows(&device.replica, scope).await,
        all_rows(&full.replica, scope).await
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn range_export_fences_appends_and_stops_when_the_base_changes() {
    use crate::replica::roles::RangeExport;

    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scope = department(&f, 0);
    let source = open_node(
        &f,
        &dir.path().join("source.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    let reader = open_node(
        &f,
        &dir.path().join("reader.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    insert(&f, &source, scope, 0..65, 1).await;
    let (mut session, server) = connect(&reader, &source).await;
    let lower = reader.replica.frontier(scope).await.unwrap();
    let upper = source.replica.frontier(scope).await.unwrap();
    let mut export = RangeExport::start(&source.replica, lower.clone())
        .await
        .unwrap();
    let peer = reader.key.public_key();
    let mut positions = Vec::new();
    loop {
        let page = export
            .page(&source.replica, peer, &reader.credentials, QUOTA)
            .await
            .unwrap();
        assert_eq!(page.frontier, upper);
        positions.extend(
            page.frames
                .iter()
                .map(|frame| frame.operation_ref().unwrap().header.seq_num),
        );
        if page.next.is_none() {
            break;
        }
        if positions.len() == 32 {
            insert(&f, &source, scope, 65..66, 1).await;
        }
    }
    assert_eq!(positions, (0..65).collect::<Vec<_>>());
    assert_eq!(
        source.replica.frontier(scope).await.unwrap().logs[0].held,
        66
    );
    let mut export = RangeExport::start(&source.replica, lower).await.unwrap();
    assert!(
        export
            .page(&source.replica, peer, &reader.credentials, QUOTA)
            .await
            .unwrap()
            .next
            .is_some()
    );
    session
        .catch_up(&reader.replica, scope, QUOTA)
        .await
        .unwrap();
    compacted_base(&source.replica, &f.publisher, scope).await;
    source
        .replica
        .set_retention_policy(scope, keep_one_copy())
        .await
        .unwrap();
    let held = reader.replica.frontier(scope).await.unwrap();
    source
        .replica
        .acknowledge_frontier(peer, &reader.credentials, &held)
        .await
        .unwrap();
    source.replica.let_own_entries_go_with_their_base().await;
    assert_eq!(source.replica.prune(scope).await.unwrap().pruned, 66);
    assert!(matches!(
        export
            .page(&source.replica, peer, &reader.credentials, QUOTA)
            .await,
        Err(Error::Conflict) | Ok(RangePage { behind: true, .. })
    ));
    drop(session);
    server.await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn row_upload_uses_the_receivers_current_frontier_across_credit_refills() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scope = department(&f, 0);
    let source = open_node(
        &f,
        &dir.path().join("source.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    let reader = open_node(
        &f,
        &dir.path().join("reader.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    insert(&f, &source, scope, 0..30, 1).await;
    let frames = crate::tests::stored_frames(
        &source.replica,
        "SELECT header,body FROM secure_operations ORDER BY sequence",
    )
    .await;
    let quota = frames.iter().map(EncryptedFrame::weight).max().unwrap();
    let stale = reader.replica.frontier(scope).await.unwrap();
    for frame in &frames[..3] {
        reader.replica.receive(frame.clone()).await.unwrap();
    }
    let (mut client, server) = connect(&source, &reader).await;
    let pushed = client
        .push_beyond(&source.replica, scope, Some(stale), quota)
        .await
        .unwrap();
    assert_eq!(pushed.frames, 27);
    assert!(!pushed.behind && !pushed.exhausted);
    assert_eq!(
        all_rows(&reader.replica, scope).await,
        all_rows(&source.replica, scope).await
    );
    assert_eq!(
        source
            .replica
            .recorded_frontier(reader.key.public_key(), scope)
            .await
            .unwrap(),
        Some(reader.replica.frontier(scope).await.unwrap())
    );
    drop(client);
    server.await.unwrap();
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(start_paused = true)]
async fn row_stream_pull_outlives_one_request_with_verified_progress() {
    paced_stream(false, false).await;
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(start_paused = true)]
async fn row_stream_upload_outlives_one_request_with_verified_progress() {
    paced_stream(true, false).await;
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(start_paused = true)]
async fn row_stream_compaction_between_windows_keeps_the_session() {
    paced_stream(false, true).await;
    paced_stream(true, true).await;
}

#[cfg(not(target_family = "wasm"))]
async fn paced_stream(upload: bool, compact: bool) {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scope = department(&f, 0);
    let source = open_node(
        &f,
        &dir.path().join("source.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    let reader = open_node(
        &f,
        &dir.path().join("reader.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    let seals = if compact { 16 } else { 0 };
    for index in 0..seals {
        insert(&f, &source, scope, index..index + 1, 1).await;
        seal_main(&source.replica, &f.publisher, scope.domain).await;
    }
    insert(&f, &source, scope, seals..400, 1).await;
    exchange_tips_before_rows_move(&reader, &source).await;
    let frames = crate::tests::stored_frames(
        &source.replica,
        "SELECT header,body FROM secure_operations ORDER BY sequence",
    )
    .await;
    let quota = frames.iter().map(EncryptedFrame::weight).max().unwrap();
    assert!(frames.iter().all(|frame| frame.weight() * 2 > quota));
    let (caller, responder) = if upload {
        (&source, &reader)
    } else {
        (&reader, &source)
    };
    let (mut client, mut server) = network::link::testing::sessions(
        (
            &caller.replica,
            caller.key.clone(),
            caller.credentials.clone(),
        ),
        (
            &responder.replica,
            responder.key.clone(),
            responder.credentials.clone(),
        ),
    )
    .await
    .unwrap();
    let started = tokio::time::Instant::now();
    let mut gate = reader.replica.gate_next_receive().await;
    let paced = async {
        let mut earlier = None;
        for index in 1..=frames.len() {
            let (arrived, release) = gate;
            arrived.await.unwrap();
            gate = reader.replica.gate_next_receive().await;
            if compact && index.is_multiple_of(24) {
                let keep = seals as usize - index / 24;
                let report = source.replica.compact(scope.domain, keep).await.unwrap();
                assert_ne!(report.compacted, earlier, "keep={keep} {report:?}");
                earlier = report.compacted;
            }
            tokio::time::advance(std::time::Duration::from_millis(600)).await;
            release.send(()).unwrap();
        }
    };
    let exchange = async {
        let count = if upload {
            let pushed = client.push(&source.replica, scope, quota).await.unwrap();
            assert!(!pushed.exhausted);
            pushed.frames
        } else {
            let pulled = client.trade(&reader.replica, scope, quota).await.unwrap();
            assert!(!pulled.exhausted);
            assert_eq!(client.sent_counts.ranges, 1 + seals as usize);
            pulled.frames
        };
        assert_eq!(count, frames.len());
        assert_eq!(
            client.peer_frontier(&caller.replica, scope).await.unwrap(),
            source.replica.frontier(scope).await.unwrap()
        );
        client.close().await.unwrap();
    };
    let ((), served, ()) = tokio::join!(exchange, server.serve_to_end(&responder.replica), paced);
    served.unwrap();
    if upload {
        assert_eq!(server.sent_counts.ranges, 1 + seals as usize);
    }
    assert!(started.elapsed() >= std::time::Duration::from_secs(240));
    assert_eq!(
        all_rows(&reader.replica, scope).await,
        all_rows(&source.replica, scope).await
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn row_export_ignores_checkpoint_maintenance_in_another_scope() {
    use crate::replica::roles::RangeExport;

    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scopes = [department(&f, 0), department(&f, 1)];
    let [scope, other] = scopes;
    let source = open_node(
        &f,
        &dir.path().join("source.db"),
        &PrivateKey::new(),
        &scopes,
        &scopes,
    )
    .await;
    let reader = open_node(
        &f,
        &dir.path().join("reader.db"),
        &PrivateKey::new(),
        &scopes,
        &scopes,
    )
    .await;
    insert(&f, &source, scope, 0..65, 1).await;
    insert(&f, &source, other, 65..66, 1).await;
    compacted_base(&source.replica, &f.publisher, other).await;
    link_up(&source.replica, &reader.replica, scope.domain).await;
    let lower = reader.replica.frontier(scope).await.unwrap();
    let mut export = RangeExport::start(&source.replica, lower).await.unwrap();
    let mut frames = 0;
    for _ in 0..3 {
        {
            let inner = source
                .replica
                .inner
                .lock(crate::replica::Class::Background)
                .await;
            let affected = inner.conn.execute(
                "UPDATE secure_checkpoints SET signed=signed WHERE scope=(SELECT id FROM secure_scope_state WHERE scope=?)",
                [encode(&other).unwrap()],
            ).await.unwrap();
            assert_eq!(affected, 1);
        }
        let page = export
            .page(
                &source.replica,
                reader.key.public_key(),
                &reader.credentials,
                QUOTA,
            )
            .await
            .unwrap();
        frames += page.frames.len();
    }
    assert_eq!(frames, 65);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn row_stream_pruned_after_a_window_rechecks_the_committed_prefix() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let scope = department(&f, 0);
    let source = open_node(
        &f,
        &dir.path().join("source.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    let reader = open_node(
        &f,
        &dir.path().join("reader.db"),
        &PrivateKey::new(),
        &[scope],
        &[scope],
    )
    .await;
    insert(&f, &source, scope, 0..10, 1).await;
    compacted_base(&source.replica, &f.publisher, scope).await;
    source
        .replica
        .set_retention_policy(scope, keep_one_copy())
        .await
        .unwrap();
    insert(&f, &source, scope, 10..30, 1).await;
    let frames =
        crate::tests::stored_frames(&source.replica, "SELECT header,body FROM secure_operations")
            .await;
    let quota = frames.iter().map(EncryptedFrame::weight).max().unwrap();
    let (mut client, server) = connect(&reader, &source).await;
    let mut gate = reader.replica.gate_next_receive().await;
    let prune = async {
        for index in 1..=24 {
            let (arrived, release) = gate;
            arrived.await.unwrap();
            gate = reader.replica.gate_next_receive().await;
            if index == 24 {
                let held = reader.replica.durable_frontier(scope).await.unwrap();
                source
                    .replica
                    .acknowledge_frontier(reader.key.public_key(), &reader.credentials, &held)
                    .await
                    .unwrap();
                assert_eq!(source.replica.prune(scope).await.unwrap().pruned, 10);
            }
            release.send(()).unwrap();
        }
        drop(gate.1);
    };
    let (caught, ()) = tokio::join!(client.catch_up(&reader.replica, scope, quota), prune);
    let caught = caught.unwrap();
    assert!(!caught.behind && !caught.exhausted, "{caught:?}");
    assert_eq!((caught.frames, client.sent_counts.ranges), (30, 2));
    assert_eq!(
        all_rows(&reader.replica, scope).await,
        all_rows(&source.replica, scope).await
    );
    drop(client);
    server.await.unwrap();
}
