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
        assert_eq!([a.admitted_scopes, b.admitted_scopes], [55, 55]);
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
