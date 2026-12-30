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
}

async fn dial_again(caller: &Arc<Node>, peer: PublicKey) -> Result<(), Failure> {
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
        retries.insert(peer, state);
        retries.entry(other).or_default().repair_scopes(&[scope]);
    }
    let mut wake = receiver.link_events.subscribe();
    let before = receiver.passes_started.load(Ordering::SeqCst);
    dial_again(&caller, receiver.replica.node_key()).await?;
    wake.changed().await?;
    let id = service.live.id(peer).ok_or("link id")?;
    let handle = service.live.handle(peer).ok_or("handle")?;
    assert_eq!(receiver.passes_started.load(Ordering::SeqCst), before);
    assert_eq!(
        service.live.scheduled_comparison(peer),
        between != Between::PendingRepair,
        "{between:?}"
    );
    let settle = receiver.delayed_success(peer).await?;
    match between {
        Between::Nothing | Between::PendingRepair => {}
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
        between == Between::Nothing,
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
        assert!(retries[&other].pending.selected().unwrap().contains(&scope));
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
