use crate::common;
mod link_gate;
use crate::support::snapshot as snap;
use common::{Device, Failure};
use rocky_sdk::{Network, transport::memory::Hub};
use serde_json::json;
use std::sync::Arc;

fn leave_only_the_pruned_issuer_to_serve_c(hub: &Hub) {
    hub.set_down("b", "c", true);
}

async fn retry_after_restoring_authority(device: &Device) {
    snap::ok(device.database.set_sync(rocky_sdk::SyncMode::Manual)).await;
}

async fn end_backoff_by_going_online(device: &Device) {
    snap::ok(device.database.set_sync(rocky_sdk::SyncMode::Off)).await;
    snap::ok(device.database.set_sync(rocky_sdk::SyncMode::Manual)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn retention_defaults_preserve_sole_copies_and_configuration_survives_reopen()
-> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let device = Device::create(root.path(), None).await?;
    let default = snap::ok(device.database.retention("items")).await;
    assert_eq!(
        default["policy"],
        json!({"required": [], "behind": [], "copies": 1, "window": 256})
    );
    device.add(1, "sole copy").await;
    device.seal_and_compact().await;
    let policy = json!({"required": [], "behind": [], "copies": 1, "window": 0});
    let status = snap::ok(async {
        device
            .database
            .set_retention(
                "items",
                serde_json::from_value::<rocky_sdk::inspection::RetentionPolicy>(json!(policy))
                    .expect("typed fixture"),
            )
            .await?;
        device.database.maintain_retention("items").await
    })
    .await;
    assert_eq!(status["covered"], 1);
    assert_eq!(status["pruned_prefix"], json!([]));
    assert!(
        snap::observe(
            device.database.set_retention(
                "missing",
                serde_json::from_value::<rocky_sdk::inspection::RetentionPolicy>(json!(policy))
                    .expect("typed fixture")
            )
        )
        .await
        .is_err()
    );
    assert!(
        snap::observe(
            device.database.set_retention_limits(
                serde_json::from_value::<rocky_sdk::inspection::RetentionLimits>(
                    json!({"hard_bytes": 0, "handles": 1})
                )
                .expect("typed fixture")
            )
        )
        .await
        .is_err()
    );
    device.close().await;
    let device = Device::open(root.path(), None).await?;
    assert_eq!(
        snap::ok(device.database.retention("items")).await["policy"],
        policy
    );
    assert_eq!(device.titles().await, ["sole copy"]);
    device.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn behind_pruned_sync_restores_the_base_and_preserves_unsent_work() -> Result<(), Failure> {
    let root = crate::support::small_directory()?;
    let hub = Arc::new(Hub::default());
    let a = Device::create(
        &root.path().join("a"),
        Some(Network::Owned(hub.connector("a"))),
    )
    .await?;
    a.add(1, "base").await;
    let b = Device::join(
        &root.path().join("b"),
        &a.invite().await,
        Network::Owned(hub.connector("b")),
    )
    .await?;
    let c = Device::join(
        &root.path().join("c"),
        &a.invite().await,
        Network::Owned(hub.connector("c")),
    )
    .await?;
    b.sync().await.expect("initial sync");
    c.sync().await.expect("initial sync");
    leave_only_the_pruned_issuer_to_serve_c(&hub);
    c.add(99, "unsent").await;
    for handle in 2..=12 {
        a.add(handle, &format!("row {handle}")).await;
    }
    b.sync().await.expect("custody sync");
    a.seal_and_compact().await;
    let status = snap::ok(async {
        a.database
            .set_retention(
                "items",
                serde_json::from_value::<rocky_sdk::inspection::RetentionPolicy>(json!({
                    "required": [], "behind": [], "copies": 1, "window": 0
                }))
                .expect("typed fixture"),
            )
            .await?;
        a.database.maintain_retention("items").await
    })
    .await;
    assert!(
        !status["pruned_prefix"]
            .as_array()
            .expect("pruned_prefix")
            .is_empty()
    );
    a.add(13, "tail").await;
    common::introduce(&a, &c).await;
    a.sync().await.expect("push to a behind peer");
    let behind = c.node().await;
    assert_eq!(
        a.peer(&behind).await["attempts"]
            .as_array()
            .ok_or("attempts")?
            .iter()
            .rev()
            .find(|attempt| attempt["operation"] == "reconcile")
            .ok_or("reconciliation")?["outcome"],
        "completed",
        "pushing to a peer behind the pruned prefix skips the scope and the pass succeeds"
    );
    let activity = snap::ok(a.database.activity(0)).await;
    assert!(
        activity["events"]
            .as_array()
            .ok_or("events")?
            .iter()
            .any(|event| event["kind"] == "scopes_waiting"
                && event["peer"] == behind
                && event["scopes"][0]["table"] == "items"),
        "{activity}"
    );
    c.sync().await.expect("rebootstrap and publish");
    assert_eq!(a.items().await, c.items().await);
    assert!(c.titles().await.contains(&"unsent".to_owned()));
    assert!(c.titles().await.contains(&"tail".to_owned()));
    let status = snap::ok(c.database.retention("items")).await;
    assert!(
        !status["pruned_prefix"]
            .as_array()
            .expect("imported pruned_prefix")
            .is_empty()
    );
    c.add(99, "unsent").await;
    assert_eq!(a.items().await, c.items().await);
    c.close().await;
    let c = Device::open(&root.path().join("c"), None).await?;
    assert_eq!(a.items().await, c.items().await);
    c.close().await;
    b.close().await;
    a.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn join_restores_large_rows_across_checkpoint_pages() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let a = Device::create(
        &root.path().join("a"),
        Some(Network::Owned(hub.connector("a"))),
    )
    .await?;
    for handle in 0..40 {
        a.add(handle, &format!("{handle}:{}", "x".repeat(12_000)))
            .await;
    }
    a.seal_and_compact().await;
    let b = Device::join(
        &root.path().join("b"),
        &a.invite().await,
        Network::Owned(hub.connector("b")),
    )
    .await?;
    b.sync().await.expect("join sync");
    assert_eq!(b.titles().await.len(), 40);
    b.close().await;
    a.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn post_revocation_join_reads_earlier_rows_without_rotated_out_keys() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let a = Device::create(
        &root.path().join("a"),
        Some(Network::Owned(hub.connector("a"))),
    )
    .await?;
    a.add(1, "before revocation").await;
    let revoked = Device::join(
        &root.path().join("revoked"),
        &a.invite().await,
        Network::Owned(hub.connector("revoked")),
    )
    .await?;
    revoked.sync().await.expect("initial bootstrap");
    snap::ok(a.database.remove(rocky_sdk::PersonId::new(snap::public_key(
        &(revoked.identity().await),
    ))))
    .await;
    a.seal_and_compact().await;
    let member_path = root.path().join("member");
    let member = Device::join(
        &member_path,
        &a.invite_as(rocky_sdk::Access::Read).await,
        Network::Owned(hub.connector("member")),
    )
    .await?;
    member
        .sync()
        .await
        .expect("checkpoint join under current policy");
    assert_eq!(member.titles().await, ["before revocation"]);
    assert!(common::authority_bytes(&member_path, "bootstrap")?.is_none());
    let identity = common::authority_json(&member_path, "identity")?;
    assert_eq!(
        identity["keys"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|epoch| epoch["generation"].clone())
            .collect::<Vec<_>>(),
        vec![json!(2)]
    );
    let file = rusqlite::Connection::open(member_path.join("rocky.sqlite"))?;
    let imported: i64 = file.query_row("SELECT COUNT(*) FROM secure_replayed_base", [], |row| {
        row.get(0)
    })?;
    assert_eq!(imported, 1);
    let history: i64 = file.query_row("SELECT COUNT(*) FROM secure_operations", [], |row| {
        row.get(0)
    })?;
    assert_eq!(
        history, 0,
        "earlier ciphertext was replaced by the checkpoint"
    );
    snap::ok(async {
        member.database.renew().await?;
        snap::device(&member.database).await
    })
    .await;
    let renewed = common::authority_json(&member_path, "identity")?;
    assert_eq!(
        renewed["keys"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|epoch| epoch["generation"].clone())
            .collect::<Vec<_>>(),
        vec![json!(2)]
    );
    a.add(2, "tail").await;
    member.sync().await.expect("ordinary tail sync");
    assert_eq!(member.titles().await, ["before revocation", "tail"]);
    assert!(common::exchange_failed(&revoked.sync().await));
    member.close().await;
    let member = Device::open(&member_path, None).await?;
    assert_eq!(member.titles().await, ["before revocation", "tail"]);
    member.close().await;
    revoked.close().await;
    a.close().await;
    Ok(())
}

struct Gate {
    inner: Arc<dyn rocky_sdk::transport::Transport>,
    allowed: tokio::sync::watch::Sender<bool>,
    attempts: tokio::sync::watch::Sender<u64>,
    refuse: Arc<std::sync::atomic::AtomicBool>,
    max_attempts: Arc<std::sync::atomic::AtomicU64>,
    pause_on_attempt: Arc<std::sync::atomic::AtomicU64>,
}
impl rocky_sdk::transport::Transport for Gate {
    fn request<'a>(
        &'a self,
        addresses: &'a [String],
        scope: rocky_core::Scope,
        request: &'a [u8],
    ) -> rocky_core::net::BoxFuture<'a, Result<Vec<u8>, Failure>> {
        self.inner.request(addresses, scope, request)
    }
    fn session<'a>(
        &'a self,
        addresses: &'a [String],
        scope: rocky_core::Scope,
    ) -> rocky_core::net::BoxFuture<'a, Result<rocky_core::net::Stream, Failure>> {
        Box::pin(async move {
            let stream = self.inner.session(addresses, scope).await?;
            Ok(rocky_sdk::transport::Stream::new(link_gate::LinkGate::new(
                stream, self,
            )))
        })
    }
    fn schemes(&self) -> &[&str] {
        self.inner.schemes()
    }
    fn dial_only(&self) -> bool {
        self.inner.dial_only()
    }
    fn address(&self) -> rocky_sdk::transport::BoxFuture<'_, Result<Option<String>, Failure>> {
        self.inner.address()
    }
    fn connect<'a>(
        &'a self,
        address: &'a str,
        protocol: rocky_sdk::transport::Protocol,
        scope: Option<rocky_core::Scope>,
    ) -> rocky_sdk::transport::BoxFuture<'a, Result<rocky_sdk::transport::Stream, Failure>> {
        Box::pin(async move {
            let stream = self.inner.connect(address, protocol, scope).await?;
            if protocol == rocky_sdk::transport::Protocol::Link {
                return Ok(rocky_sdk::transport::Stream::new(link_gate::LinkGate::new(
                    stream, self,
                )));
            }
            Ok(stream)
        })
    }
    fn accept(&self) -> rocky_sdk::transport::BoxFuture<'_, Option<rocky_core::net::Incoming>> {
        self.inner.accept()
    }
    fn listen(&self, scope: Option<rocky_core::Scope>, listening: bool) -> Result<(), Failure> {
        self.inner.listen(scope, listening)
    }
    fn close(&self) -> rocky_sdk::transport::BoxFuture<'_, ()> {
        self.inner.close()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn status_separates_bootstrap_progress_and_reconciliation_and_resumes_a_failed_join()
-> Result<(), Failure> {
    use rocky_sdk::transport::{Connector, Transport};
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let a = Device::create(
        &root.path().join("a"),
        Some(Network::Owned(hub.connector("a"))),
    )
    .await?;
    a.add(1, "base").await;
    let gate = Arc::new(Gate {
        inner: hub
            .connector("member")
            .start(false, [7; 32])
            .await?
            .transport,
        allowed: tokio::sync::watch::channel(false).0,
        attempts: tokio::sync::watch::channel(0).0,
        refuse: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        max_attempts: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
        pause_on_attempt: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
    });
    let mut attempts = gate.attempts.subscribe();
    let path = root.path().join("member");
    let member =
        Device::start_join(&path, &a.invite().await, Network::Borrowed(gate.clone())).await?;
    attempts.wait_for(|count| *count > 0).await?;
    let mut changes = member.database.status_changes();
    let status = snap::ok(changes.next()).await;
    assert_eq!(status["data"]["bootstrap_pending"], true);
    gate.allowed.send_replace(true);
    member.sync().await.expect("finish join");
    let ready = snap::ok(changes.next()).await;
    assert_eq!(ready["data"]["bootstrap_pending"], false);
    gate.allowed.send_replace(false);
    let previous = *attempts.borrow_and_update();
    let mut sync = Box::pin(member.sync());
    tokio::select! {
        result = &mut sync => panic!("ordinary sync finished before the status gate: {result:?}"),
        changed = attempts.wait_for(|count| *count > previous) => { changed?; }
    }
    let status = snap::ok(member.database.status()).await;
    assert_eq!(status["network"]["reconciling"], true);
    gate.allowed.send_replace(true);
    sync.await.expect("ordinary sync");
    member.close().await;
    gate.close().await;

    let gate = Arc::new(Gate {
        inner: hub
            .connector("retry")
            .start(false, [8; 32])
            .await?
            .transport,
        allowed: tokio::sync::watch::channel(true).0,
        attempts: tokio::sync::watch::channel(0).0,
        refuse: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        max_attempts: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
        pause_on_attempt: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
    });
    let path = root.path().join("retry");
    let failure = Device::join(&path, &a.invite().await, Network::Borrowed(gate.clone()))
        .await
        .err()
        .ok_or("an interrupted first pull returned a device")?;
    let failure = failure.downcast::<rocky_sdk::Error>()?;
    assert!(matches!(
        failure.kind(),
        rocky_sdk::ErrorKind::JoinIncomplete { .. }
    ));
    assert!(failure.blockers().iter().any(|b| matches!(
        b.kind,
        rocky_sdk::BlockerKind::AwaitingInviter | rocky_sdk::BlockerKind::BootstrapMarker
    )));
    let retry = Device::open(&path, None).await?;
    assert_eq!(
        snap::ok(retry.database.status()).await["data"]["bootstrap_pending"],
        true,
        "an enrolled device whose every sync failed keeps its checkpoint intent across reopen"
    );
    gate.refuse
        .store(false, std::sync::atomic::Ordering::SeqCst);
    retry
        .database
        .attach(Network::Borrowed(gate.clone()))
        .await?;
    retry.sync().await.expect("resume checkpoint-first join");
    assert_eq!(
        snap::ok(retry.database.status()).await["data"]["bootstrap_pending"],
        false
    );
    assert_eq!(retry.titles().await, ["base"]);
    retry.close().await;
    gate.close().await;
    a.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_stays_pending_until_it_meets_its_inviter() -> Result<(), Failure> {
    use rocky_sdk::transport::{Connector, Transport};
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let a_path = root.path().join("a");
    let a = Device::create(&a_path, Some(Network::Owned(hub.connector("a")))).await?;
    a.add(1, "base").await;
    let b = Device::join(
        &root.path().join("b"),
        &a.invite().await,
        Network::Owned(hub.connector("b")),
    )
    .await?;
    b.sync().await.expect("b joins");
    let gate = Arc::new(Gate {
        inner: hub
            .connector("gated")
            .start(false, [9; 32])
            .await?
            .transport,
        allowed: tokio::sync::watch::channel(true).0,
        attempts: tokio::sync::watch::channel(0).0,
        refuse: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        max_attempts: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
        pause_on_attempt: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
    });
    let c_path = root.path().join("c");
    let c = Device::start_join(&c_path, &a.invite().await, Network::Borrowed(gate.clone())).await?;
    c.close().await;
    gate.close().await;
    a.close().await;
    let c = Device::open(&c_path, Some(Network::Owned(hub.connector("c")))).await?;
    c.add_peer(&b.contact().await).await.expect("c knows b");
    let _ = c.sync().await;
    assert_eq!(c.titles().await, ["base"]);
    let status = snap::ok(c.database.status()).await;
    assert_eq!(
        status["data"]["bootstrap_pending"], true,
        "a join enrolled by A with no exchange with it stays pending after B's checkpoint"
    );

    let a = Device::open(&a_path, Some(Network::Owned(hub.connector("a")))).await?;
    c.sync().await.expect("c meets its inviter");
    assert_eq!(
        snap::ok(c.database.status()).await["data"]["bootstrap_pending"],
        false
    );
    for device in [c, b, a] {
        device.close().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_that_learns_a_revocation_before_meeting_its_inviter_still_waits_for_it()
-> Result<(), Failure> {
    use rocky_sdk::transport::{Connector, Transport};
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let a_path = root.path().join("a");
    let a = Device::create(&a_path, Some(Network::Owned(hub.connector("a")))).await?;
    let inviter = a.node().await;
    a.add(1, "base").await;
    let b = Device::join(
        &root.path().join("b"),
        &a.invite().await,
        Network::Owned(hub.connector("b")),
    )
    .await?;
    b.sync().await.expect("b joins");
    let d = Device::join(
        &root.path().join("d"),
        &a.invite().await,
        Network::Owned(hub.connector("d")),
    )
    .await?;
    d.sync().await.expect("d joins");
    let gate = Arc::new(Gate {
        inner: hub
            .connector("gated")
            .start(false, [11; 32])
            .await?
            .transport,
        allowed: tokio::sync::watch::channel(true).0,
        attempts: tokio::sync::watch::channel(0).0,
        refuse: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        max_attempts: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
        pause_on_attempt: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
    });
    let c_path = root.path().join("c");
    let c = Device::start_join(&c_path, &a.invite().await, Network::Borrowed(gate.clone())).await?;
    c.close().await;
    gate.close().await;
    snap::ok(a.database.remove(rocky_sdk::PersonId::new(snap::public_key(
        &d.identity().await,
    ))))
    .await;
    a.add(2, "after enrolment").await;
    b.sync().await.expect("b learns the revocation from a");
    d.close().await;
    a.close().await;

    let c = Device::open(&c_path, Some(Network::Owned(hub.connector("c")))).await?;
    c.add_peer(&b.contact().await).await.expect("c knows b");
    let _ = c.sync().await;
    assert_eq!(
        c.database
            .status()
            .await?
            .authority()
            .revocations
            .statements,
        1,
        "c learns the revocation from b before it meets its inviter"
    );
    let status = snap::ok(c.database.status()).await;
    assert_eq!(
        status["data"]["bootstrap_pending"], true,
        "a revocation learned from b must not end the wait for the inviter: {status}"
    );
    let intent = common::authority_json(&c_path, "bootstrap")?;
    assert_eq!(intent["inviter"], inviter, "{intent}");

    let a = Device::open(&a_path, Some(Network::Owned(hub.connector("a")))).await?;
    c.sync().await.expect("c meets its inviter");
    assert_eq!(
        snap::ok(c.database.status()).await["data"]["bootstrap_pending"],
        false
    );
    assert_eq!(c.titles().await, ["after enrolment", "base"]);
    for device in [c, b, a] {
        device.close().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn renewal_after_missed_key_epochs_uses_a_checkpoint_without_acquiring_old_keys()
-> Result<(), Failure> {
    let root = crate::support::small_directory()?;
    let hub = Arc::new(Hub::default());
    let a = Device::create(
        &root.path().join("a"),
        Some(Network::Owned(hub.connector("a"))),
    )
    .await?;
    a.add(1, "epoch one").await;
    let b_path = root.path().join("b");
    let b = Device::join(
        &b_path,
        &a.invite().await,
        Network::Owned(hub.connector("b")),
    )
    .await?;
    b.sync().await.expect("initial join");
    for (name, handle, title) in [("c", 2, "epoch two"), ("d", 3, "epoch three")] {
        let revoked = Device::join(
            &root.path().join(name),
            &a.invite().await,
            Network::Owned(hub.connector(name)),
        )
        .await?;
        revoked.sync().await.expect("join");
        snap::ok(a.database.remove(rocky_sdk::PersonId::new(snap::public_key(
            &(revoked.identity().await),
        ))))
        .await;
        a.add(handle, title).await;
        revoked.close().await;
    }
    a.seal_and_compact().await;
    snap::ok(async {
        b.database.renew().await?;
        snap::device(&b.database).await
    })
    .await;
    assert_eq!(
        snap::ok(b.database.status()).await["data"]["bootstrap_pending"],
        true
    );
    let identity = common::authority_json(&b_path, "identity")?;
    assert_eq!(
        identity["keys"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|epoch| epoch["generation"].clone())
            .collect::<Vec<_>>(),
        vec![json!(1), json!(3)]
    );
    b.sync().await.expect("checkpoint refresh after renewal");
    assert_eq!(a.items().await, b.items().await);
    assert_eq!(b.titles().await.len(), 3);
    assert_eq!(
        snap::ok(b.database.status()).await["data"]["bootstrap_pending"],
        false
    );
    b.close().await;
    a.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupted_parallel_join_preserves_pending_scopes_after_reopen() -> Result<(), Failure> {
    use rocky_sdk::transport::{Connector, Transport};
    use std::sync::atomic::Ordering;
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let schema = noted_shopping();
    let a_path = root.path().join("a");
    let a = Device::new(
        crate::common::configuration(
            &a_path,
            &schema,
            None,
            None,
            Some(Network::Owned(hub.connector("a"))),
        )
        .create()
        .await?,
    )?;
    a.add(1, "first scope").await;
    snap::ok(snap::mutate(
        &a.database,
        vec![2; 32],
        snap::Action::Create {
            table: "notes".to_owned(),
            values: vec![("body".to_owned(), snap::field(json!("second scope")))],
        },
        None,
        None,
    ))
    .await;
    a.seal_and_compact().await;
    let gate = Arc::new(Gate {
        inner: hub
            .connector("member")
            .start(false, [9; 32])
            .await?
            .transport,
        allowed: tokio::sync::watch::channel(true).0,
        attempts: tokio::sync::watch::channel(0).0,
        refuse: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        max_attempts: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        pause_on_attempt: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
    });
    let mut attempts = gate.attempts.subscribe();
    let path = root.path().join("member");
    let invitation = a.invite_as(rocky_sdk::Access::Full).await;
    let member = Device::new(
        crate::common::configuration(
            &path,
            &schema,
            None,
            None,
            Some(Network::Borrowed(gate.clone())),
        )
        .fixture_person()
        .start_join(&invitation)
        .await?,
    )?;
    attempts.wait_for(|count| *count >= 2).await?;
    assert!(common::exchange_failed(&member.sync().await));
    let progress = common::authority_json(&path, "bootstrap")?;
    let pending = progress["imports"]["scopes"]
        .as_array()
        .expect("pending scopes")
        .clone();
    assert!(
        (1..=2).contains(&pending.len()),
        "losing the transport while imports overlap interrupts one or both scopes: {pending:?}"
    );
    member.close().await;
    let member = Device::new(
        crate::common::configuration(&path, &schema, None, None, None)
            .open()
            .await?,
    )?;
    assert_eq!(
        snap::ok(member.database.status()).await["data"]["bootstrap_pending"],
        true
    );
    let reopened = common::authority_json(&path, "bootstrap")?;
    assert_eq!(
        reopened["imports"]["scopes"].as_array(),
        Some(&pending),
        "the interrupted scopes stay pending across an offline reopen"
    );
    let before = *attempts.borrow_and_update();
    gate.max_attempts.store(u64::MAX, Ordering::SeqCst);
    member
        .database
        .attach(Network::Borrowed(gate.clone()))
        .await?;
    let resumed = member.sync().await.expect("resume the remaining scopes");
    assert!(*attempts.borrow() > before);
    assert_eq!(
        snap::ok(member.database.status()).await["data"]["bootstrap_pending"],
        false,
        "resume report: {resumed:?}"
    );
    assert!(common::authority_bytes(&path, "bootstrap")?.is_none());
    assert_eq!(member.titles().await, ["first scope"]);
    member.close().await;
    gate.close().await;
    a.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intent_naming_an_unmet_inviter_keeps_the_bootstrap_pending_until_that_inviter_is_revoked()
-> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let schema = noted_shopping();
    let a_path = root.path().join("a");
    let a = Device::new(
        crate::common::configuration(
            &a_path,
            &schema,
            None,
            None,
            Some(Network::Owned(hub.connector("a"))),
        )
        .create()
        .await?,
    )?;
    a.add(1, "base").await;
    let invitation = a.invite_as(rocky_sdk::Access::Read).await;
    let c = Device::new(
        crate::common::configuration(
            &root.path().join("unmet"),
            &schema,
            None,
            None,
            Some(Network::Owned(hub.connector("unmet"))),
        )
        .fixture_person()
        .join(&invitation)
        .await?,
    )?;
    c.sync().await.expect("join");
    let unmet_inviter = c.node().await;
    let unmet_identity = c.identity().await;
    c.close().await;

    let path = root.path().join("member");
    let invitation = a.invite_as(rocky_sdk::Access::Full).await;
    let member = Device::new(
        crate::common::configuration(
            &path,
            &schema,
            None,
            None,
            Some(Network::Owned(hub.connector("member"))),
        )
        .fixture_person()
        .join(&invitation)
        .await?,
    )?;
    member.sync().await.expect("join");
    member.close().await;
    let intent_awaiting_an_unmet_inviter = format!(
        r#"{{"version":2,"imports":{{"scopes":[]}},"totals":[],"inviter":"{unmet_inviter}"}}"#
    );
    common::write_authority(
        &path,
        "bootstrap",
        intent_awaiting_an_unmet_inviter.as_bytes(),
    )
    .await?;
    let member = Device::new(
        crate::common::configuration(
            &path,
            &schema,
            None,
            None,
            Some(Network::Owned(hub.connector("member"))),
        )
        .open()
        .await?,
    )?;
    let _ = member.sync().await;
    assert_eq!(
        common::authority_bytes(&path, "bootstrap")?
            .map(String::from_utf8)
            .transpose()?,
        Some(intent_awaiting_an_unmet_inviter),
        "a bootstrap that completes without meeting the named inviter keeps waiting for it"
    );
    assert_eq!(
        snap::ok(member.database.status()).await["data"]["bootstrap_pending"],
        true,
        "an intent naming an inviter the node has not met keeps the bootstrap pending"
    );

    snap::ok(
        a.database
            .remove(rocky_sdk::PersonId::new(snap::public_key(&unmet_identity))),
    )
    .await;
    snap::ok(async {
        member.database.renew().await?;
        snap::device(&member.database).await
    })
    .await;
    retry_after_restoring_authority(&member).await;
    member.sync().await.expect("fresh intent under epoch 2");
    assert_eq!(
        snap::ok(member.database.status()).await["data"]["bootstrap_pending"],
        false,
        "once the unmet inviter is revoked, renewal resets all scopes and the bootstrap clears"
    );
    assert_eq!(member.titles().await, ["base"]);
    member.close().await;
    a.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intent_without_offers_reports_no_progress() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    Device::create(root.path(), None).await?.close().await;
    common::write_authority(
        root.path(),
        "bootstrap",
        br#"{"version":2,"imports":{"scopes":[]},"totals":[],"inviter":null}"#,
    )
    .await?;
    let device = Device::open(root.path(), None).await?;
    let status = snap::ok(device.database.status()).await;
    assert_eq!(status["data"]["bootstrap_pending"], true);
    assert!(status["data"]["bootstrap"].is_null(), "{status}");
    device.close().await;
    Ok(())
}

async fn cut_join(
    directory: &std::path::Path,
    code: &rocky_sdk::InvitationCode,
    network: Network,
) -> Result<Device, Failure> {
    let device = Device::start_join(directory, code, network).await?;
    let _ = device.database.first_pull_result().await;
    assert!(device.database.status().await?.bootstrapping());
    Ok(device)
}

#[tokio::test(flavor = "multi_thread")]
async fn join_progress_only_grows_to_its_total() -> Result<(), Failure> {
    const STEP: usize = 8 * 1024;
    const INTO_THE_IMPORT: usize = 160 * 1024;
    let root = crate::support::small_directory()?;
    let hub = Arc::new(Hub::default());
    let a = Device::create(
        &root.path().join("a"),
        Some(Network::Owned(hub.connector("a"))),
    )
    .await?;
    for handle in 0..40 {
        a.add(handle, &format!("{handle}:{}", "x".repeat(12_000)))
            .await;
    }
    a.seal_and_compact().await;
    let invitation = a.invite().await;
    hub.hold_cut
        .store(true, std::sync::atomic::Ordering::SeqCst);
    hub.cut_after(Some(0));
    let mut written = hub.written();
    let step = |written: &mut tokio::sync::watch::Receiver<usize>| {
        let spent = *written.borrow_and_update() + STEP;
        hub.cut_after(Some(STEP));
        spent
    };
    let step_unless_cut = |written: &mut tokio::sync::watch::Receiver<usize>| {
        if hub.hold_cut.load(std::sync::atomic::Ordering::SeqCst) {
            step(written)
        } else {
            usize::MAX
        }
    };
    let joining = tokio::spawn({
        let (directory, network) = (root.path().join("b"), hub.connector("b"));
        async move { cut_join(&directory, &invitation, Network::Owned(network)).await }
    });
    tokio::pin!(joining);
    let b = loop {
        if *written.borrow() >= INTO_THE_IMPORT {
            hub.hold_cut
                .store(false, std::sync::atomic::Ordering::SeqCst);
            hub.cut_after(Some(0));
        }
        let spent = step_unless_cut(&mut written);
        tokio::select! {
            joined = &mut joining => break joined??,
            held = written.wait_for(|total| *total >= spent) => {
                held.expect("the hub outlives the join");
            }
        }
    };
    hub.hold_cut
        .store(true, std::sync::atomic::Ordering::SeqCst);
    hub.cut_after(Some(0));
    let stepped = async {
        let mut seen = Vec::new();
        let mut changes = b.database.status_changes();
        let mut status = snap::ok(changes.next()).await;
        while status["data"]["bootstrap_pending"] == true {
            seen.push(status["data"]["bootstrap"].clone());
            let spent = step(&mut written);
            loop {
                tokio::select! {
                    held = written.wait_for(|total| *total >= spent) => {
                        held.expect("the hub outlives the join");
                        break;
                    }
                    watched = snap::ok(changes.next()) => {
                        if watched["data"]["bootstrap_pending"] != true {
                            break;
                        }
                    }
                }
            }
            status = snap::ok(b.database.status()).await;
        }
        hub.cut_after(None);
        (seen, status)
    };
    let (synced, (seen, ready)) = tokio::join!(b.sync(), stepped);
    synced.expect("join sync");
    assert!(ready["data"]["bootstrap"].is_null(), "{ready}");
    let progress: Vec<_> = seen.iter().filter(|progress| !progress.is_null()).collect();
    assert!(
        !progress.is_empty(),
        "a join held between byte steps is observed mid-import: {seen:?}"
    );
    let total = progress[0]["rows_total"].clone();
    assert!(total.as_u64().is_some_and(|total| total >= 40), "{total}");
    for pair in progress.windows(2) {
        assert_eq!(pair[1]["rows_total"], total);
        assert!(pair[0]["rows_done"].as_u64() <= pair[1]["rows_done"].as_u64());
        assert!(pair[1]["rows_done"].as_u64() <= total.as_u64());
    }
    assert_eq!(b.titles().await.len(), 40);
    b.close().await;
    a.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cut_join_resumes_its_pages_and_keeps_edits_from_both_sides() -> Result<(), Failure> {
    let root = crate::support::small_directory()?;
    let hub = Arc::new(Hub::default());
    let a = Device::create(
        &root.path().join("a"),
        Some(Network::Owned(hub.connector("a"))),
    )
    .await?;
    for handle in 0..60 {
        a.add(handle, &format!("{handle}:{}", "x".repeat(12_000)))
            .await;
    }
    a.seal_and_compact().await;
    const STEP: usize = 8 * 1024;
    const INTO_THE_IMPORT: usize = 480 * 1024;
    let invitation = a.invite().await;
    hub.hold_cut
        .store(true, std::sync::atomic::Ordering::SeqCst);
    hub.cut_after(Some(0));
    let mut written = hub.written();
    let directory = root.path().join("b");
    let joining = cut_join(&directory, &invitation, Network::Owned(hub.connector("b")));
    tokio::pin!(joining);
    let b = Arc::new(loop {
        if *written.borrow_and_update() >= INTO_THE_IMPORT {
            hub.hold_cut
                .store(false, std::sync::atomic::Ordering::SeqCst);
            hub.cut_after(Some(0));
        } else {
            hub.cut_after(Some(STEP));
        }
        tokio::select! {
            joined = &mut joining => break joined?,
            changed = written.changed() => changed.expect("the hub outlives the join"),
        }
    });
    a.add(200, "edited on a while cut").await;
    b.add(201, "edited on b while cut").await;
    let paused = snap::ok(b.database.status()).await;
    assert_eq!(paused["data"]["bootstrap_pending"], true);
    let done = paused["data"]["bootstrap"]["rows_done"]
        .as_u64()
        .expect("progress");
    assert!(done > 0, "{paused}");
    hub.cut_after(None);
    let observer = {
        let b = b.clone();
        tokio::spawn(async move {
            let mut seen = Vec::new();
            let mut changes = b.database.status_changes();
            let mut status = snap::ok(changes.next()).await;
            while status["data"]["bootstrap_pending"] == true {
                seen.push(status["data"]["bootstrap"].clone());
                status = snap::ok(changes.next()).await;
            }
            seen
        })
    };
    end_backoff_by_going_online(&b).await;
    b.sync().await.expect("resume the join");
    for progress in observer
        .await?
        .iter()
        .filter(|progress| !progress.is_null())
    {
        assert!(
            progress["rows_done"].as_u64() >= Some(done),
            "restarted: {progress}"
        );
        assert_eq!(
            progress["rows_total"],
            paused["data"]["bootstrap"]["rows_total"]
        );
    }
    crate::support::peerless_ok(a.sync_now().await).expect("a pulls b's edit");
    for device in [&*b, &a] {
        let rows = snap::ok(snap::read(
            &device.database,
            "SELECT title FROM items WHERE length(title) < 100 ORDER BY title",
            Vec::new(),
        ))
        .await["rows"]
            .clone();
        let titles: Vec<_> = rows
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row[0]["value"].as_str())
            .collect();
        assert_eq!(titles, ["edited on a while cut", "edited on b while cut"]);
    }
    b.close().await;
    a.close().await;
    Ok(())
}

async fn bootstrap_markers(device: &Device) -> Result<Vec<String>, Failure> {
    Ok(device
        .database
        .status()
        .await?
        .blockers()
        .into_iter()
        .filter(|blocker| blocker.kind == rocky_core::BlockerKind::BootstrapMarker)
        .map(|blocker| blocker.scope)
        .collect())
}

async fn owes_the_registry(device: &Device) -> Result<(), Failure> {
    let owed = bootstrap_markers(device).await?;
    let roster = device.database.people().await;
    let Err(error) = &roster else {
        panic!(
            "a registry no admin answered for reads as {:?} instead of unavailable",
            roster.map(|people| people.len())
        );
    };
    let rocky_sdk::ErrorKind::Blocked { table, blockers } = error.kind() else {
        panic!("people waits on the registry, found {error}");
    };
    assert_eq!(table.as_deref(), Some("issuer_registry"));
    let [blocker] = &blockers[..] else {
        panic!("one registry blocker: {blockers:?}");
    };
    assert_eq!(blocker.kind, rocky_core::BlockerKind::BootstrapMarker);
    assert_eq!(blocker.clears_by, rocky_core::ClearsBy::Admin);
    assert!(
        owed.contains(&blocker.scope),
        "readiness keeps the registry's bootstrap marker: {owed:?} {blocker:?}"
    );
    Ok(())
}

async fn link_owner_device(
    directory: &std::path::Path,
    hub: &Arc<Hub>,
    name: &str,
    owner_path: &std::path::Path,
    owner: &Device,
) -> Result<Device, Failure> {
    let linked = Device::new(
        common::link(
            common::configuration(
                directory,
                common::parsed_schema(),
                None,
                None,
                Some(Network::Owned(hub.connector(name))),
            ),
            common::external_identity(owner_path),
            &owner.contact().await,
            &owner.database,
        )
        .await?,
    )?;
    assert!(linked.database.me().await?.admin);
    Ok(linked)
}

#[tokio::test(flavor = "multi_thread")]
async fn bootstrap_marker_survives_peers_that_cannot_read_the_scope() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let a_path = root.path().join("a");
    let a = Device::create(&a_path, Some(Network::Owned(hub.connector("a")))).await?;
    a.add(1, "base").await;
    let p = Device::join(
        &root.path().join("p"),
        &a.invite().await,
        Network::Owned(hub.connector("p")),
    )
    .await?;
    p.sync().await.expect("p finishes its join at a");
    let me = p.database.me().await?;
    assert!(!me.admin, "p cannot read the registry");
    let invited = me.person;
    assert!(
        a.database
            .people()
            .await?
            .iter()
            .any(|person| person.id == invited)
    );
    let b = link_owner_device(&root.path().join("b"), &hub, "b", &a_path, &a).await?;
    a.close().await;

    b.add_peer(&p.contact().await).await.expect("b knows p");
    b.sync().await.expect("b syncs with p while a is away");
    assert_eq!(b.titles().await, ["base"], "b imports what p reads");
    owes_the_registry(&b).await?;

    let a = Device::open(&a_path, Some(Network::Owned(hub.connector("a")))).await?;
    b.sync().await.expect("b meets a");
    assert_eq!(bootstrap_markers(&b).await?, Vec::<String>::new());
    assert!(
        b.database
            .people()
            .await?
            .iter()
            .any(|person| person.id == invited),
        "b lists the person a invited once it imports a's registry"
    );
    for device in [b, p, a] {
        device.close().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn linked_admins_still_importing_the_registry_do_not_clear_each_others_marker()
-> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let a_path = root.path().join("a");
    let a = Device::create(&a_path, Some(Network::Owned(hub.connector("a")))).await?;
    let p = Device::join(
        &root.path().join("p"),
        &a.invite().await,
        Network::Owned(hub.connector("p")),
    )
    .await?;
    p.sync().await.expect("p finishes its join at a");
    let invited = p.database.me().await?.person;
    p.close().await;
    let b = link_owner_device(&root.path().join("b"), &hub, "b", &a_path, &a).await?;
    hub.set_down("a", "b", true);
    let c = link_owner_device(&root.path().join("c"), &hub, "c", &a_path, &a).await?;
    a.close().await;
    hub.set_down("a", "b", false);

    common::introduce(&b, &c).await;
    for device in [&b, &c, &b] {
        device
            .sync()
            .await
            .expect("the linked devices sync with each other while a is away");
    }
    for device in [&b, &c] {
        owes_the_registry(device).await?;
    }

    let a = Device::open(&a_path, Some(Network::Owned(hub.connector("a")))).await?;
    for device in [&b, &c] {
        device.sync().await.expect("a linked device meets a");
        assert_eq!(bootstrap_markers(device).await?, Vec::<String>::new());
        assert!(
            device
                .database
                .people()
                .await?
                .iter()
                .any(|person| person.id == invited),
            "a linked device lists the person a invited once it imports a's registry"
        );
    }
    for device in [b, c, a] {
        device.close().await;
    }
    Ok(())
}

fn noted_shopping() -> rocky_sdk::Schema {
    common::build(
        common::shopping(1).table(common::items()).table(
            rocky_sdk::Table::replayed("notes")
                .column(common::required("key", rocky_sdk::Affinity::Text))
                .column(common::required("body", rocky_sdk::Affinity::Text))
                .primary_key(["key"]),
        ),
    )
}
