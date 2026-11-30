use super::super::generations::{identity_insert, session};
use super::*;
use crate::network::{self, NativeSession};

async fn serve(mut session: NativeSession, source: &Replica) {
    while session.serve_once(source).await.is_ok() {}
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_peer_holding_the_scope_at_the_followed_seal_clears_a_peers_rebootstrap_after_it_pruned()
{
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let signer = open(&lineage, &dir, "signer", &keys[0]).await;
    follow_main(&lineage, &signer).await;
    insert(&signer, "one", "one").await;
    identity_insert(
        &session(&signer).await,
        "INSERT INTO tags(key,label) VALUES('one','tagged')",
        vec![],
    )
    .await
    .unwrap();
    seal(&lineage, &signer).await;
    signer.compact(lineage.domain, 0).await.unwrap();
    let pruned = open(&lineage, &dir, "pruned", &keys[1]).await;
    crate::tests::exchange_graphs(&signer, &pruned, lineage.domain).await;
    for table in ["items", "tags"] {
        import_checkpoint(&lineage, &signer, &pruned, &keys[1], lineage.scope(table)).await;
    }
    let joiner = open(&lineage, &dir, "joiner", &keys[2]).await;
    crate::tests::exchange_graphs(&pruned, &joiner, lineage.domain).await;
    import_checkpoint(&lineage, &pruned, &joiner, &keys[2], lineage.scope("items")).await;
    let tags = lineage.scope("tags");
    let needs = joiner.seal_rebootstraps(lineage.domain).await.unwrap();
    let need = needs.iter().find(|need| need.scope == tags).unwrap();
    assert_eq!(need.replay, crate::FrameReplay::Peers);
    assert!(need.listed.is_empty());

    let (mut client, server) = network::link::testing::sessions(
        (&joiner, keys[2].clone(), lineage.credentials(3, &keys[2])),
        (&pruned, keys[1].clone(), lineage.credentials(3, &keys[1])),
    )
    .await
    .unwrap();
    tokio::join!(
        async {
            client.sync_tip_graph(&joiner).await.unwrap();
            assert!(client.rebootstrap_at_seals(&joiner).await.unwrap());
            client.close().await.unwrap();
        },
        serve(server, &pruned)
    );
    assert!(
        joiner
            .seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .iter()
            .all(|need| need.scope != tags),
        "the peer holds tags verified at the followed seal"
    );
}
