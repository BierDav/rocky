use super::*;
use rocky_credentials::{
    SEAL_FORMAT, SealAction, SealStatement, SignedSeal,
    testing::{HistoryWork, measure_history, take_history_work},
};
use rocky_secure::TipStatement;

async fn extend(owner: &Node, count: usize) -> Result<Vec<TipStatement>, Failure> {
    let scope = owner.domain().scope;
    let schema = owner.domain().manifest().hash();
    let signer = owner
        .hold_chain(owner.tip_signer(scope).await?, scope)
        .await?;
    let mut tip = owner.replica.followed_tip().await;
    let mut history = Vec::new();
    for _ in 0..count {
        let seal: SignedSeal = signer.endorse(SealStatement {
            format: SEAL_FORMAT,
            scope,
            tip,
            advances: Vec::new(),
            abandoned: Vec::new(),
            action: SealAction::Continue { schema },
        })?;
        let next = seal.successor()?.ok_or("continuation")?;
        history.push(TipStatement::Seal(seal));
        history.push(Node::bookmark_move(
            &signer,
            scope,
            "main",
            Some(tip),
            Some(next),
        )?);
        tip = next;
    }
    owner.replica.publish_tip_statements(&history).await?;
    assert_eq!(owner.replica.followed_tip().await, tip);
    Ok(history)
}

#[tokio::test]
async fn history_cost_one_candidate_and_constant_signed_bytes_per_seal() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = enrolled(&root.path().join("owner"), &hub, "owner", None).await?;
            owner.follow_main().await?;
            let scope = owner.domain().scope;
            let mut work = Vec::new();
            for seals in [10, 1000] {
                let existing = owner.replica.tip_graph(scope).await?.seals().len();
                extend(&owner, seals - existing).await?;
                let old = owner.replica.tip_graph(scope).await?;
                assert_eq!(old.seals().len(), seals);
                assert!(old.seals().iter().all(|seal| seal.link.is_some()));
                measure_history();
                owner.seal_followed(scope).await?;
                let cost = take_history_work();
                println!(
                    "history-cost seal history={seals} bytes={} graphs={}",
                    cost.statement_bytes, cost.graph_copies
                );
                work.push(cost);
                let graph = owner.replica.tip_graph(scope).await?;
                assert_eq!(graph.seals().len(), seals + 1);
                assert_eq!(
                    graph.bookmark("main")?,
                    Some(owner.replica.followed_tip().await)
                );
                assert_eq!(old.seals().len(), seals);
            }
            owner.detach().await;
            assert_eq!(work[0].statement_bytes, work[1].statement_bytes);
            assert!(work.iter().all(|cost| cost.graph_copies == 1));
            Ok(())
        })
        .await
}

async fn idle(device: &Node, owner: &Node) -> Result<HistoryWork, Failure> {
    let transport = change_driven::transport(device).await?;
    let scope = owner.domain().scope;
    let graph = owner.replica.tip_graph(scope).await?;
    assert_eq!(device.replica.tip_graph(scope).await?, graph);
    measure_history();
    let outcome = device.sync_pass(&*transport, false, false).await?;
    let work = take_history_work();
    assert_eq!(outcome.status.state, SyncState::Connected);
    assert!(!outcome.retry);
    assert_eq!(device.replica.tip_graph(scope).await?, graph);
    assert_eq!(owner.replica.tip_graph(scope).await?, graph);
    println!(
        "history-cost idle seals={} moves={} graphs={}",
        graph.seals().len(),
        work.moves,
        work.graph_copies
    );
    Ok(work)
}

#[tokio::test]
async fn history_cost_whole_idle_pass_with_equal_peers() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = enrolled(&root.path().join("owner"), &hub, "owner", None).await?;
            owner.follow_main().await?;
            let device = enrolled(
                &root.path().join("device"),
                &hub,
                "device",
                Some((&owner, crate::Access::Full)),
            )
            .await?;
            listing::joined(&device, &owner).await?;
            {
                let mut settings = device.settings.lock().await;
                settings.bootstrap = None;
                settings.save(&device.replica).await?;
            }
            let mut costs = Vec::new();
            for seals in [16, 32] {
                let previous = owner
                    .replica
                    .tip_graph(owner.domain().scope)
                    .await?
                    .seals()
                    .len();
                let history = extend(&owner, seals - previous).await?;
                device.replica.receive_tip_statements(&history).await?;
                let transport = change_driven::transport(&device).await?;
                device.sync_pass(&*transport, false, false).await?;
                costs.push(idle(&device, &owner).await?);
                let change = extend(&owner, 1).await?;
                device.replica.receive_tip_statements(&change).await?;
                costs.push(idle(&device, &owner).await?);
            }
            owner.detach().await;
            device.detach().await;
            for pair in [[costs[0], costs[2]], [costs[1], costs[3]]] {
                assert!(pair[0].moves > 0);
                assert!(pair[1].moves <= 2 * pair[0].moves);
            }
            assert!(costs.iter().all(|cost| cost.graph_copies == 0));
            Ok(())
        })
        .await
}
