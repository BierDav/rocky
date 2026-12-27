use super::*;
use crate::tests::{exchange_graphs, stored_frames};

#[tokio::test]
async fn historical_writers_survive_sparse_seals_ranges_reopen_and_bootstrap() {
    const AUTHORS: usize = 271;
    let lineage = Lineage::pinned(30);
    let dir = Scratch::new().await;
    let key = PrivateKey::from_bytes(&[31; 32]);
    let peer = PrivateKey::from_bytes(&[32; 32]);
    let scope = lineage.scope("items");
    let source = open(&lineage, &dir, "source", &key).await;
    follow_main(&lineage, &source).await;
    insert(&source, "source", "original").await;
    let mut frames = Vec::new();
    for index in 1..AUTHORS {
        let scratch = Scratch::new().await;
        let writer = PrivateKey::from_bytes(&rocky_core::commitment(
            "test.historical-writer",
            &(index as u64).to_le_bytes(),
        ));
        let author = open(&lineage, &scratch, "writer", &writer).await;
        insert(&author, &index.to_string(), "historical").await;
        frames.extend(stored_frames(&author, "SELECT header,body FROM secure_operations").await);
        author.close().await;
    }
    assert_eq!(frames.len(), AUTHORS - 1);
    for batch in frames.chunks(32) {
        for status in source.receive_all(batch.to_vec()).await {
            status.unwrap();
        }
    }
    assert_eq!(titles(&source).await.len(), AUTHORS);
    let mut request = source.frontier(scope).await.unwrap();
    assert_eq!(request.logs.len(), AUTHORS);
    let last = request.logs.pop().unwrap();
    let credentials = lineage.credentials(3, &peer);
    source
        .admit_peer(peer.public_key(), &credentials, source.followed_tip().await)
        .await
        .unwrap();
    let page = source
        .range_page(
            peer.public_key(),
            &credentials,
            &request,
            None,
            crate::network::MAX_PAGE_BYTES,
        )
        .await
        .unwrap();
    assert_eq!(page.frames.len(), 1);
    assert_eq!(
        page.frames[0].operation_ref().unwrap().header.public_key,
        last.author
    );
    let first = seal(&lineage, &source).await;
    assert_eq!(first.statement.advances.len(), AUTHORS);
    let report = source.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(first.id().unwrap()), "{report:?}");
    insert(&source, "later", "only one advance").await;
    let tip = source.followed_tip().await;
    let marks = source.seal_frontier(lineage.domain, false).await.unwrap();
    let advances = source
        .seal_contents(lineage.domain, tip, false)
        .await
        .unwrap()
        .advances;
    assert!(matches!(
        source
            .seal_contents(lineage.domain, first.statement.tip, false)
            .await,
        Err(Error::Conflict)
    ));
    assert_eq!(advances.len(), 1);
    let second = publish_seal(&lineage, &source, sign_seal(&lineage, tip, advances)).await;
    let report = source.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(second.id().unwrap()), "{report:?}");
    source.close().await;
    let source = open(&lineage, &dir, "source", &key).await;
    let graph = source.tip_graph(lineage.domain).await.unwrap();
    let reopened = graph.seal_by_id(second.id().unwrap()).unwrap();
    assert_eq!(reopened.to_bytes().unwrap(), second.to_bytes().unwrap());
    assert_eq!(graph.seal_frontier(reopened).unwrap().as_ref(), marks);
    let target = open(&lineage, &dir, "target", &peer).await;
    exchange_graphs(&source, &target, lineage.domain).await;
    import_checkpoint(&lineage, &source, &target, &peer, lineage.scope("tags")).await;
    let signed = source
        .checkpoint_offer(peer.public_key(), &credentials, scope)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(signed.statement.identities.len(), AUTHORS);
    assert_eq!(signed.statement.frontier.len(), AUTHORS);
    assert_eq!(
        import_checkpoint(&lineage, &source, &target, &peer, scope).await,
        signed.id().unwrap()
    );
    let expected = titles(&source).await;
    assert_eq!(expected.len(), AUTHORS + 1);
    assert_eq!(titles(&target).await, expected);
    assert_eq!(
        target
            .checkpoint_status(scope)
            .await
            .unwrap()
            .pruned_prefix
            .len(),
        AUTHORS
    );
    assert_eq!(
        target.frontier(scope).await.unwrap(),
        source.frontier(scope).await.unwrap()
    );
    assert_eq!(
        target.receive(frames.pop().unwrap()).await.unwrap(),
        crate::ReceiveStatus::Pruned
    );
    assert_eq!(titles(&target).await, expected);
}

#[tokio::test]
async fn an_empty_advance_never_excuses_an_inherited_missing_frame() {
    let lineage = Lineage::pinned(40);
    let dir = Scratch::new().await;
    let key = PrivateKey::from_bytes(&[41; 32]);
    let peer = PrivateKey::from_bytes(&[42; 32]);
    let source = open(&lineage, &dir, "source", &key).await;
    let target = open(&lineage, &dir, "target", &peer).await;
    follow_main(&lineage, &source).await;
    insert(&source, "missing", "must be recovered").await;
    let first = seal(&lineage, &source).await;
    let tip = source.followed_tip().await;
    let advances = source
        .seal_contents(lineage.domain, tip, false)
        .await
        .unwrap()
        .advances;
    assert!(advances.is_empty());
    let last = publish_seal(&lineage, &source, sign_seal(&lineage, tip, advances)).await;
    exchange_graphs(&source, &target, lineage.domain).await;
    let author = first.statement.advances[0].author;
    assert!(target.blockers().await.unwrap().iter().any(|blocker|
        matches!(&blocker.kind, crate::BlockerKind::MissingFrames { gap } if gap.author == author && gap.from == 0 && gap.through == 0)
    ));
    let request = crate::PlacementRequest {
        seal: last.id().unwrap(),
        author,
        from: 0,
        to: 0,
    };
    let page = source
        .placement_page(peer.public_key(), &lineage.credentials(3, &peer), request)
        .await
        .unwrap();
    assert_eq!(page.headers.len(), 1);
    target.configure_peers([key.public_key()]).await;
    target
        .receive_placements_from(key.public_key(), request, page)
        .await
        .unwrap();
    let gap = async || {
        target
            .blockers()
            .await
            .unwrap()
            .into_iter()
            .find(|b| matches!(b.kind, crate::BlockerKind::MissingFrames { .. }))
            .unwrap()
    };
    assert_eq!(
        gap().await.clears_by,
        crate::ClearsBy::AnyPeer,
        "a different seal is not evidence"
    );
    let request = crate::PlacementRequest {
        seal: first.id().unwrap(),
        ..request
    };
    let page = source
        .placement_page(peer.public_key(), &lineage.credentials(3, &peer), request)
        .await
        .unwrap();
    assert_eq!(
        target
            .receive_placements_from(key.public_key(), request, page)
            .await
            .unwrap()
            .stored,
        0
    );
    assert_eq!(
        gap().await.clears_by,
        crate::ClearsBy::Peer {
            node: key.public_key().to_hex()
        }
    );
    assert!(
        target
            .compact(lineage.domain, 0)
            .await
            .unwrap()
            .finalized
            .is_none()
    );
    sync(&lineage, &source, &target, &peer).await;
    target.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        target
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .finalized,
        Some(last.id().unwrap())
    );
    assert_eq!(titles(&target).await, titles(&source).await);
}
