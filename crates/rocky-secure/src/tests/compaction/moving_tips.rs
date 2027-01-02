use super::pruned_peers::serve;
use super::*;
use crate::network;

const QUOTA: usize = MAX_SECURE_FRAME / 2;

#[derive(Clone, Copy, Debug)]
enum Moves {
    Giver,
    Taker,
}

#[derive(Clone, Copy, Debug)]
enum Pull {
    Only,
    WithOwnWrites,
}

async fn pull_while_the_tip_moves(moves: Moves, pull: Pull) -> (Vec<String>, i64) {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let giver = open(&lineage, &dir, "giver", &keys[0]).await;
    follow_main(&lineage, &giver).await;
    let taker = open(&lineage, &dir, "taker", &keys[1]).await;
    crate::tests::exchange_graphs(&giver, &taker, lineage.domain).await;
    insert(&giver, "row", "waits at the giver").await;
    let items = lineage.scope("items");
    let mut outcomes = Vec::new();
    for pass in 0..4 {
        let (mut client, server) = network::link::testing::sessions(
            (&taker, keys[1].clone(), lineage.credentials(3, &keys[1])),
            (&giver, keys[0].clone(), lineage.credentials(3, &keys[0])),
        )
        .await
        .unwrap();
        if matches!(pull, Pull::WithOwnWrites) {
            insert(&taker, &format!("own {pass}"), "sent along").await;
        }
        let (outcome, ()) = tokio::join!(
            async {
                client.sync_tip_graph(&taker).await.unwrap();
                let moving = match moves {
                    Moves::Giver => &giver,
                    Moves::Taker => &taker,
                };
                insert(moving, &format!("pass {pass}"), "sealed meanwhile").await;
                seal(&lineage, moving).await;
                let outcome = match client.changed_scopes(&taker, &[items]).await {
                    Err(error) => format!("asking failed: {error}"),
                    Ok(exchange) if exchange.changed.is_empty() => format!("{exchange:?}"),
                    Ok(_) => {
                        let pulled = match pull {
                            Pull::Only => client.sync_scope(&taker, items, QUOTA).await.map(drop),
                            Pull::WithOwnWrites => {
                                if matches!(moves, Moves::Giver) {
                                    insert(&giver, &format!("again {pass}"), "sealed again").await;
                                    seal(&lineage, &giver).await;
                                }
                                client.trade(&taker, items, QUOTA).await.map(drop)
                            }
                        };
                        match pulled {
                            Ok(()) => "pulled".into(),
                            Err(error) => format!("pull failed: {error}"),
                        }
                    }
                };
                drop(client);
                outcome
            },
            serve(server, &giver)
        );
        outcomes.push(outcome);
    }
    let received = scalar(&taker, "SELECT count(*) FROM items WHERE key='row'").await;
    (outcomes, received)
}

async fn every_move_leaves_the_row_reachable(pull: Pull) {
    let mut without = Vec::new();
    for moves in [Moves::Giver, Moves::Taker] {
        let (outcomes, received) = pull_while_the_tip_moves(moves, pull).await;
        if received == 0 {
            without.push((moves, outcomes));
        }
    }
    assert!(without.is_empty(), "never got the row: {without:#?}");
}

#[tokio::test]
async fn a_device_whose_peer_seals_during_every_pass_still_gets_its_rows() {
    every_move_leaves_the_row_reachable(Pull::Only).await;
}

#[tokio::test]
async fn a_device_that_sends_its_writes_along_still_gets_its_rows_while_the_peer_seals() {
    every_move_leaves_the_row_reachable(Pull::WithOwnWrites).await;
}
