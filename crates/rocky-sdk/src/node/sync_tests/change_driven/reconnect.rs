use super::*;
use rocky_secure::network::link::channels::Traffic;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Creator,
    Member,
}

#[derive(Debug)]
struct Cost {
    bytes: usize,
    frames: [usize; 2],
    passes: [u64; 2],
    traffic: [Traffic; 2],
}

impl Cost {
    fn report(&self, dialer: Side, writer: Option<Side>) {
        let [a, b] = &self.traffic;
        println!(
            "reconnect dialer={dialer:?} writer={writer:?} bytes={} frames={:?} passes={:?} reconciles={:?} admitted={:?} queried={:?} trades={:?} ranges={:?} rows={:?} published={:?} families={:?}",
            self.bytes,
            self.frames,
            self.passes,
            [a.reconciliations, b.reconciliations],
            [a.admitted_scopes, b.admitted_scopes],
            [a.queried_scopes, b.queried_scopes],
            [a.trades, b.trades],
            [a.ranges, b.ranges],
            [a.row_frames, b.row_frames],
            [a.published_frames, b.published_frames],
            [&a.families, &b.families]
        );
    }

    fn assert_single_exchange(&self, writer: Option<Side>) {
        let [a, b] = &self.traffic;
        let edits = usize::from(writer.is_some());
        assert!(self.bytes <= 73_000 + 9_000 * edits, "{self:?}");
        if writer.is_none() {
            assert_eq!(
                self.frames.iter().sum::<usize>(),
                23,
                "an empty reconciliation needs no channel"
            );
        }
        assert!(
            self.frames.iter().sum::<usize>() <= 30 + 12 * edits,
            "{self:?}"
        );
        assert!(
            self.passes.iter().all(|count| (1..=4).contains(count)),
            "{self:?}"
        );
        assert_eq!([a.admitted_scopes, b.admitted_scopes], [55, 55]);
        assert_eq!([a.reconciliations, b.reconciliations], [1, 1]);
        assert_eq!(
            a.queried_scopes + b.queried_scopes,
            0,
            "fresh admission already compared every shared scope"
        );
        assert_eq!(
            a.trades + b.trades,
            edits,
            "each changed scope is planned once"
        );
        assert_eq!(a.ranges + b.ranges, edits);
        assert_eq!(
            a.row_frames + b.row_frames + a.published_frames + b.published_frames,
            edits,
            "received rows must not echo"
        );
    }
}

fn many_tables() -> Result<Schema, Failure> {
    let mut schema: Value = serde_json::from_str(SCHEMA)?;
    let table = schema["tables"][0].clone();
    schema["tables"] = Value::Array(
        (0..55)
            .map(|i| {
                let mut next = table.clone();
                if i != 0 {
                    next["name"] = json!(format!("table_{i}"));
                }
                next
            })
            .collect(),
    );
    Schema::parse(&schema.to_string()).map_err(Into::into)
}

async fn quiescent_pair(nodes: [&Node; 2], hub: &Hub) -> Result<(), Failure> {
    let mut previous = None;
    let mut quiet = 0;
    for _ in 0..320 {
        for _ in 0..512 {
            tokio::task::yield_now().await;
        }
        let totals = (
            *hub.written().borrow(),
            nodes.map(|node| node.passes_started.load(Ordering::SeqCst)),
        );
        if nodes.iter().all(|node| {
            !*node.worker_running.borrow()
                && node.current().is_some_and(|s| {
                    s.live.len() == 1 && s.live.is_idle() && !s.live.publishing_or_receiving()
                })
        }) && previous == Some(totals)
        {
            quiet += 1;
            if quiet == 5 {
                return Ok(());
            }
        } else {
            quiet = 0;
        }
        previous = Some(totals);
        tokio::time::advance(Duration::from_millis(101)).await;
    }
    Err("pair did not drain its live work".into())
}

async fn measure(dialer: Side, writer: Option<Side>) -> Result<Cost, Failure> {
    let _random = rocky_platform::entropy::simulation::seed(41);
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::seeded(41));
    let schema = many_tables()?;
    let creator = enrolled_schema(&root.path().join("owner"), &hub, "owner", None, &schema).await?;
    let member = enrolled_schema(
        &root.path().join("member"),
        &hub,
        "member",
        Some((&creator, crate::Access::Full)),
        &schema,
    )
    .await?;
    let nodes = [creator.as_ref(), member.as_ref()];
    targets(&creator, std::slice::from_ref(&member)).await?;
    targets(&member, std::slice::from_ref(&creator)).await?;
    add(&creator, 1).await?;
    start(&creator, true).await?;
    start(&member, true).await?;
    quiescent_pair(nodes, &hub).await?;
    assert_eq!(rows(&member).await?, ["1"]);
    let (a, b) = tokio::join!(start(&creator, false), start(&member, false));
    a?;
    b?;
    if let Some(side) = writer {
        add(
            if side == Side::Creator {
                &creator
            } else {
                &member
            },
            2,
        )
        .await?;
    }
    for _ in 0..4 {
        tokio::time::advance(Duration::from_millis(100)).await;
        for _ in 0..512 {
            tokio::task::yield_now().await;
        }
    }
    let [owner, guest] = nodes.map(|node| node.current().unwrap());
    assert_eq!([owner.live.len(), guest.live.len()], [0, 0]);
    assert_eq!(nodes.map(|node| node.scopes().len()), [56, 55]);
    let messages = || ["owner", "member"].map(|name| hub.link_messages(name));
    let passes = || nodes.map(|node| node.passes_started.load(Ordering::SeqCst));
    let before = (messages(), passes(), hub.counts()[1]);
    let path = hub.set_distance("owner", "member", Duration::from_millis(100), None);
    let (calling, answering) = match dialer {
        Side::Creator => (&creator, &member),
        Side::Member => (&member, &creator),
    };
    for node in nodes {
        node.reached()?.clear();
    }
    answering.start_in(crate::SyncMode::Live);
    start(calling, true).await?;
    quiescent_pair(nodes, &hub).await?;
    let bytes = path.take().bytes.iter().sum();
    let frames = messages();
    let counts = passes();
    let cost = Cost {
        bytes,
        frames: std::array::from_fn(|i| frames[i] - before.0[i]),
        passes: std::array::from_fn(|i| counts[i] - before.1[i]),
        traffic: [
            owner.live.traffic().pop().unwrap(),
            guest.live.traffic().pop().unwrap(),
        ],
    };
    cost.report(dialer, writer);
    assert_eq!(hub.counts()[1] - before.2, 1);
    assert_eq!(
        owner.live.dialed(member.replica.node_key()),
        Some(dialer == Side::Creator)
    );
    assert_eq!(rows(&creator).await?, rows(&member).await?);
    assert_eq!(
        rows(&creator).await?.len(),
        1 + usize::from(writer.is_some())
    );
    for scope in member.app_scopes() {
        assert_eq!(
            creator.replica.frontier(scope).await?,
            member.replica.frontier(scope).await?
        );
    }
    let registry = creator.domain().registry();
    for (node, peer) in [(&creator, &member), (&member, &creator)] {
        let reached = node.reached()?;
        let report = reached
            .get(&peer.replica.node_key())
            .ok_or("missing peer result")?;
        assert_eq!(report.held.len(), 55);
        assert_eq!(
            report.refused.contains(&registry),
            node.replica.node_key() == creator.replica.node_key()
        );
    }
    creator.detach().await;
    member.detach().await;
    Ok(cost)
}

#[tokio::test(start_paused = true)]
async fn live_reconnect_uses_one_comparison_and_transfers_each_row_once() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut costs = Vec::new();
            for dialer in [Side::Creator, Side::Member] {
                for writer in [None, Some(Side::Creator), Some(Side::Member)] {
                    costs.push((measure(dialer, writer).await?, writer));
                }
            }
            for (cost, writer) in costs {
                cost.assert_single_exchange(writer);
            }
            Ok(())
        })
        .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Between {
    Nothing,
    Write,
    Authority,
    Replacement,
    LaterPass,
    PendingRepair,
    Hint,
    Control,
    Retry,
    Disconnect,
    Due,
    Progress,
    During,
    DialFailed,
    Broken,
}

pub(super) async fn dial_again(caller: &Arc<Node>, peer: PublicKey) -> Result<(), Failure> {
    let service = caller.current().ok_or("service")?;
    let contact = caller.settings.lock().await.peers[&peer].clone();
    let mut attempt = caller.observations.begin(
        peer.to_hex(),
        crate::AttemptOperation::OpenLink,
        crate::AttemptStage::Dial,
    );
    caller
        .dial_link(
            &service,
            &*service.transport,
            crate::node::live_links::DialTarget::Known(peer, &contact),
            &caller.sync_guard().await,
            &mut attempt,
        )
        .await?;
    attempt.finish(None);
    Ok(())
}

async fn admission_race(between: Between) -> Result<(), Failure> {
    let _random = rocky_platform::entropy::simulation::seed(42);
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::seeded(42));
    let caller = enrolled(&root.path().join("a"), &hub, "a", None).await?;
    let receiver = enrolled(
        &root.path().join("b"),
        &hub,
        "b",
        Some((&caller, crate::Access::Full)),
    )
    .await?;
    targets(&caller, std::slice::from_ref(&receiver)).await?;
    targets(&receiver, std::slice::from_ref(&caller)).await?;
    add(&caller, 1).await?;
    start(&caller, true).await?;
    start(&receiver, true).await?;
    quiescent_pair([&caller, &receiver], &hub).await?;
    let (a, b) = tokio::join!(start(&caller, false), start(&receiver, false));
    a?;
    b?;
    let peer = caller.replica.node_key();
    let other = PrivateKey::new().public_key();
    let scope = receiver.app_scopes()[0];
    let service = receiver.current().ok_or("service")?;
    let blocking = (caller.syncing.lock().await, receiver.syncing.lock().await);
    caller.start_in(crate::SyncMode::Live);
    receiver.start_in(crate::SyncMode::Live);
    {
        let mut retries = receiver.retries.lock().unwrap();
        let mut state = receiver.peer_retry(peer);
        if between == Between::PendingRepair {
            state.repair_scopes(&[scope]);
        }
        if matches!(between, Between::Due | Between::DialFailed) {
            state.request_comparison();
            state.retry.failed();
            state.link_retry.failed();
        }
        retries.insert(peer, state);
        retries.entry(other).or_default().repair_scopes(&[scope]);
    }
    let mut wake = receiver.link_events.subscribe();
    let before = receiver.passes_started.load(Ordering::SeqCst);
    if between == Between::Due {
        tokio::time::advance(Duration::from_secs(2)).await;
        receiver.reached()?.clear();
        receiver.check_due_redial(peer).await?;
        caller.start_in(crate::SyncMode::Manual);
        receiver.start_in(crate::SyncMode::Manual);
        drop(blocking);
        caller.detach().await;
        receiver.detach().await;
        return Ok(());
    }
    let global = receiver.sync_events.subscribe();
    let gate = (between == Between::During).then(|| {
        crate::node::live_links::ScopeReadGate::arm(
            &service.live,
            crate::node::live_links::ScopeReadSite::LinkOpen,
            scope,
        )
    });
    let dialing = dial_again(&caller, receiver.replica.node_key());
    let request = async {
        if let Some(gate) = gate {
            gate.entered.acquire().await.unwrap().forget();
            receiver.pending_sync();
            gate.resume.add_permits(1);
        }
    };
    let (result, ()) = tokio::join!(dialing, request);
    result?;
    wake.changed().await?;
    if between == Between::Broken {
        hub.sever_links("a");
        until(|| {
            !service.live.registered(peer)
                && !caller
                    .current()
                    .unwrap()
                    .live
                    .registered(receiver.replica.node_key())
        })
        .await;
        wake.borrow_and_update();
        dial_again(&caller, receiver.replica.node_key()).await?;
        wake.changed().await?;
    }
    if matches!(between, Between::DialFailed | Between::Broken) {
        assert!(
            !global.has_changed()?,
            "a returning peer must not wake unrelated peers"
        );
    }
    let id = service.live.id(peer).ok_or("link id")?;
    let handle = service.live.handle(peer).ok_or("handle")?;
    assert_eq!(receiver.passes_started.load(Ordering::SeqCst), before);
    assert_eq!(
        service.live.scheduled_comparison(peer),
        !matches!(between, Between::PendingRepair | Between::During),
        "{between:?}"
    );
    let settle = receiver.delayed_success(peer).await?;
    match between {
        Between::Nothing
        | Between::PendingRepair
        | Between::During
        | Between::DialFailed
        | Between::Broken => {}
        Between::Due => unreachable!(),
        Between::Progress => {
            {
                let mut retries = receiver.retries.lock().unwrap();
                let state = retries.get_mut(&peer).unwrap();
                for _ in 0..4 {
                    state.link_retry.failed();
                }
                state.link_retry.wake();
            }
            let failed = receiver.interrupted_import(peer).await?;
            hub.sever_links("a");
            until(|| !service.live.registered(peer)).await;
            failed();
            let retries = receiver.retries.lock().unwrap();
            let state = &retries[&peer];
            let retry = state
                .retry
                .deadline()
                .ok_or("missing retry after import progress")?;
            let backoff = state
                .link_retry
                .deadline()
                .ok_or("missing backoff for the interrupted link")?;
            assert!(
                retry < backoff,
                "import progress must shorten the reconciliation retry"
            );
            assert!(matches!(state.pending, RepairWork::All));
        }
        Between::Write => add(&receiver, 2).await?,
        Between::Authority => {
            let chain = receiver.settings.lock().await.credentials.clone();
            receiver.replica.renew_credentials(chain).await?;
            assert!(!service.live.contains(peer));
        }
        Between::Replacement => {
            dial_again(&caller, receiver.replica.node_key()).await?;
            until(|| service.live.id(peer).is_some_and(|new| new != id)).await;
        }
        Between::LaterPass => {
            receiver.passes_started.fetch_add(1, Ordering::SeqCst);
        }
        Between::Hint => {
            let mut changed = receiver.signal_token(&[scope]).await?;
            changed[0] ^= 1;
            receiver
                .changed_signal(peer, &[scope], changed, false)
                .await?;
        }
        Between::Control => receiver.control_sync(),
        Between::Retry => receiver.reset_retry(Some(peer)),
        Between::Disconnect => {
            hub.sever_links("a");
            until(|| !service.live.registered(peer)).await;
        }
    }
    receiver.passes_started.fetch_add(1, Ordering::SeqCst);
    let take = || receiver.take_admission(&service.live, peer, Some(id), &handle, true);
    assert_eq!(
        take().await?.is_some(),
        matches!(
            between,
            Between::Nothing | Between::Broken | Between::DialFailed
        ),
        "{between:?}"
    );
    assert!(take().await?.is_none());
    if between == Between::Replacement {
        let new = service.live.id(peer);
        assert!(
            receiver
                .take_admission(&service.live, peer, new, &handle, true)
                .await?
                .is_none()
        );
        assert!(service.live.has_admission(peer));
    }
    if matches!(
        between,
        Between::Nothing | Between::Hint | Between::Disconnect
    ) {
        settle();
    }
    {
        let retries = receiver.retries.lock().unwrap();
        let independent = &retries
            .get(&other)
            .ok_or("lost independent repair")?
            .pending;
        if between == Between::During {
            assert!(
                matches!(independent, RepairWork::All),
                "the global comparison includes the other peer's repair"
            );
        } else {
            assert!(
                independent
                    .selected()
                    .is_some_and(|scopes| scopes.contains(&scope)),
                "independent scoped repair changed during {between:?}"
            );
        }
        if between == Between::Nothing {
            assert!(!retries[&peer].pending.pending());
        }
        if matches!(between, Between::Hint | Between::PendingRepair) {
            assert!(matches!(retries[&peer].pending, RepairWork::All));
        }
        if between == Between::Disconnect {
            let state = &retries[&peer];
            assert!(state.link_retry.deadline().is_some());
            assert!(!state.retry.ready());
        }
    }
    caller.start_in(crate::SyncMode::Manual);
    receiver.start_in(crate::SyncMode::Manual);
    drop(blocking);
    caller.detach().await;
    receiver.detach().await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn live_reconnect_requires_the_same_link_pass_and_work() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            for between in [
                Between::Nothing,
                Between::Write,
                Between::Authority,
                Between::Replacement,
                Between::LaterPass,
                Between::PendingRepair,
                Between::Hint,
                Between::Control,
                Between::Retry,
                Between::Disconnect,
            ] {
                admission_race(between).await?;
            }
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn reconnect_a_due_redial_records_the_winning_exchange() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(admission_race(Between::Due)))
        .await
}

#[tokio::test(start_paused = true)]
async fn reconnect_an_interrupted_import_retries_before_the_link_backoff() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(admission_race(Between::Progress)))
        .await
}

#[tokio::test(start_paused = true)]
async fn reconnect_new_work_during_the_greeting_requires_a_new_comparison() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(admission_race(Between::During)))
        .await
}

#[tokio::test(start_paused = true)]
async fn reconnect_a_failed_dial_does_not_invalidate_the_next_comparison() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(admission_race(Between::DialFailed)))
        .await
}

#[tokio::test(start_paused = true)]
async fn reconnect_a_broken_connection_can_reuse_the_next_comparison() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(admission_race(Between::Broken)))
        .await
}

#[tokio::test]
async fn reconnect_a_late_deposit_reaches_the_link_even_with_both_passes_paused()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            late_deposit("during").await?;
            late_deposit("quiet").await
        })
        .await
}

async fn late_deposit(name: &str) -> Result<(), Failure> {
    use crate::node::delivery::Port;
    use rocky_secure::network::Deliveries;
    const LATE_DELIVERY: &str = r#"{"application":"late_delivery","version":1,"format":10,"tables":[
        {"name":"notes","class":"replayed","columns":[{"name":"key","type":"text","not_null":true}],"primary_key":["key"]},
        {"name":"items","class":"replayed","columns":[{"name":"list","type":"text","not_null":true},{"name":"key","type":"text","not_null":true}],"primary_key":["list","key"],"partition_by":["list"]}]}"#;
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let schema = Schema::parse(LATE_DELIVERY)?;
    let sender = enrolled_schema(&root.path().join("a"), &hub, "a", None, &schema).await?;
    let mailbox = enrolled_schema(
        &root.path().join("m"),
        &hub,
        "m",
        Some((&sender, crate::Access::Store)),
        &schema,
    )
    .await?;
    let recipient = enrolled_schema(
        &root.path().join("r"),
        &hub,
        "r",
        Some((&sender, crate::Access::Full)),
        &schema,
    )
    .await?;
    targets(&mailbox, std::slice::from_ref(&recipient)).await?;
    let target = crate::PartitionTarget::Table {
        table: "items".into(),
        values: vec![SqlValue::Text(name.into())],
    };
    sender.create_partition(&target).await?;
    let peer = recipient.replica.node_key();
    let chain = recipient.settings.lock().await.credentials.clone();
    let custodian = mailbox.replica.node_key();
    let custodian_chain = mailbox.settings.lock().await.credentials.clone();
    let sender_chain = sender.settings.lock().await.credentials.clone();
    let outbox = Port {
        node: &sender,
        serving: false,
    }
    .outgoing(custodian, &custodian_chain)
    .await?;
    assert!(
        outbox
            .deposits
            .iter()
            .any(|letter| letter.recipient() == peer)
    );
    let deposit = async {
        let refused = Port {
            node: &mailbox,
            serving: true,
        }
        .deposit(sender.replica.node_key(), &sender_chain, outbox.deposits)
        .await?;
        assert!(refused.iter().all(Option::is_none), "{refused:?}");
        Ok::<_, Failure>(())
    };
    let paused = (mailbox.syncing.lock().await, recipient.syncing.lock().await);
    mailbox.start_in(crate::SyncMode::Live);
    recipient.start_in(crate::SyncMode::Live);
    let service = mailbox.current().ok_or("mailbox service")?;
    assert!(!mailbox.keeps_deliveries_for(peer, &chain).await?);
    if name == "during" {
        let notes = recipient
            .domain()
            .scope_of("notes")
            .ok_or("missing notes scope")?;
        let gate = crate::node::live_links::ScopeReadGate::arm(
            &service.live,
            crate::node::live_links::ScopeReadSite::LinkOpen,
            notes,
        );
        let mut opening = Box::pin(dial_again(&mailbox, peer));
        tokio::select! {
            result = &mut opening => { result?; return Err("missed greeting gate".into()); }
            permit = gate.entered.acquire() => {
                permit?.forget();
                let authority = mailbox.replica.observe_authority().await;
                deposit.await?;
                assert!(mailbox.keeps_deliveries_for(peer, &chain).await?, "no saved deposit for this recipient");
                assert!(!authority.has_changed()?);
                gate.resume.add_permits(1);
                opening.await?;
            }
        }
    } else {
        dial_again(&mailbox, peer).await?;
        tokio::time::timeout(
            Duration::from_secs(10),
            until(|| service.live.published_once(peer) && !service.live.publishing_or_receiving()),
        )
        .await
        .map_err(|_| "mailbox never finished the initial empty scan")?;
        deposit.await?;
    }
    let mut changed = recipient.sync_events.subscribe();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if !recipient.partition_status(&target).await?.epochs.is_empty() {
                return Ok::<_, Failure>(());
            }
            changed.changed().await?;
        }
    })
    .await
    .map_err(|_| format!("the live link did not hand over the saved deposit for {name}"))??;
    recipient.start_in(crate::SyncMode::Manual);
    mailbox.start_in(crate::SyncMode::Manual);
    drop(paused);
    sender.detach().await;
    mailbox.detach().await;
    recipient.detach().await;
    Ok(())
}

#[tokio::test]
async fn admission_omits_the_partition_template_from_both_offers() -> Result<(), Failure> {
    tokio::task::LocalSet::new().run_until(async {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let schema = Schema::parse(r#"{"application":"offers","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true}],"primary_key":["key"]},{"name":"parts","class":"replayed","columns":[{"name":"list","type":"text","not_null":true},{"name":"key","type":"text","not_null":true}],"primary_key":["list","key"],"partition_by":["list"]}]}"#)?;
        let a = enrolled_schema(&root.path().join("a"), &hub, "a", None, &schema).await?;
        let b = enrolled_schema(&root.path().join("b"), &hub, "b", Some((&a,crate::Access::Full)), &schema).await?;
        targets(&b, std::slice::from_ref(&a)).await?;
        let domain = a.domain();
        let items = domain.scope_of("items").ok_or("items")?;
        let template = domain.scope_of("parts").ok_or("parts")?;
        hub.record("b");
        dial_again(&b, a.replica.node_key()).await?;
        let transcript = hub.transcript("b");
        let offered = |scope: ResourceScope| transcript.windows(scope.encryption.len()).any(|bytes| bytes == scope.encryption);
        assert!(offered(items));
        assert!(!offered(template), "the template has no registered tuple");
        b.detach().await;
        a.detach().await;
        Ok(())
    }).await
}
