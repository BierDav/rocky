use super::*;

async fn stage(f: &HeldPrefix) {
    let (_, keeper) = f.keeper.as_ref().unwrap();
    let scope = f.lineage.scope("items");
    let credentials = f.lineage.credentials(3, &f.key);
    keeper
        .admit_peer(
            f.key.public_key(),
            &credentials,
            f.replica.followed_tip().await,
        )
        .await
        .unwrap();
    let offered = keeper
        .checkpoint_offer(f.key.public_key(), &credentials, scope)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(offered.statement.frontier.len(), 1);
    assert_eq!(offered.statement.frontier[0].author, f.key.public_key());
    let checkpoint = offered.id().unwrap();
    f.replica.begin_rebootstrap(offered).await.unwrap();
    let mut after = None;
    loop {
        let page = keeper
            .checkpoint_page(
                f.key.public_key(),
                &credentials,
                scope,
                checkpoint,
                after,
                64 * 1024,
            )
            .await
            .unwrap();
        after = page.next;
        f.replica.stage_checkpoint_page(page).await.unwrap();
        if after.is_none() {
            break;
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_verified_lower_prefix_anchors_a_held_and_signed_void_suffix() {
    let mut f = HeldPrefix::with_anchor(2, 3).await;
    let scope = f.lineage.scope("items");
    f.replica.receive(f.frames[4].clone()).await.unwrap();
    let void = crate::SignedVoid::sign(&f.key, vec![f.frames[3].header_bytes().to_vec()]).unwrap();
    assert!(f.replica.receive_voids(&[void]).await[0].is_ok());
    stage(&f).await;
    f.waits().await;
    f.replica.finish_rebootstrap(scope).await.unwrap();
    f.waits().await;
    f = f.reopen().await;
    f.waits().await;
    f.replica.receive(f.frames[2].clone()).await.unwrap();
    let before = held(&f.replica).await;
    f.replica.restored(scope).await.unwrap();
    assert_eq!(
        scalar(&f.replica, "SELECT count(*) FROM secure_restoration_guards").await,
        0
    );
    assert_eq!(held(&f.replica).await, before);
    assert_eq!(
        scalar(&f.replica, "SELECT count(*) FROM secure_applied").await,
        0
    );
    assert_eq!(
        titles(&f.replica).await,
        vec![
            vec![text("base0"), text("installed prefix")],
            vec![text("base1"), text("installed prefix")]
        ]
    );
    f.replica.audit(scope).await.unwrap();
    insert(&f.replica, "new", "target line").await;
    f = f.reopen().await;
    f.replica.audit(scope).await.unwrap();
    assert_eq!(titles(&f.replica).await.len(), 3);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_exact_verified_installed_endpoint_covers_its_dropped_frames() {
    let mut f = HeldPrefix::with_anchor(3, 0).await;
    let scope = f.lineage.scope("items");
    stage(&f).await;
    f.waits().await;
    assert_eq!(
        scalar(&f.replica, "SELECT count(*) FROM secure_operations").await,
        0
    );
    f.replica.finish_rebootstrap(scope).await.unwrap();
    let hash_at_sequence_one = f.frames[1].id().unwrap().as_bytes().to_vec();
    f.replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            "UPDATE secure_restoration_guards SET sequence=1,hash=? WHERE scope=?",
            [hash_at_sequence_one, crate::encode(&scope).unwrap()],
        )
        .await
        .unwrap();
    super::negatives::preserved(&f, false).await;
    f.replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            "UPDATE secure_restoration_guards SET sequence=2,hash=? WHERE scope=?",
            [
                f.frames[2].id().unwrap().as_bytes().to_vec(),
                crate::encode(&scope).unwrap(),
            ],
        )
        .await
        .unwrap();
    f.replica.restored(scope).await.unwrap();
    assert_eq!(
        scalar(&f.replica, "SELECT count(*) FROM secure_restoration_guards").await,
        0
    );
    assert_eq!(
        scalar(&f.replica, "SELECT count(*) FROM secure_operations").await,
        0
    );
    assert_eq!(titles(&f.replica).await.len(), 3);
    f.replica.audit(scope).await.unwrap();
    let (_, keeper) = f.keeper.as_ref().unwrap();
    let sibling_needing_its_own_target_state_before_writes = f.lineage.scope("tags");
    import_checkpoint(
        &f.lineage,
        keeper,
        &f.replica,
        &f.key,
        sibling_needing_its_own_target_state_before_writes,
    )
    .await;
    f = f.reopen().await;
    insert(&f.replica, "new", "after exact installed endpoint").await;
    f.replica.audit(scope).await.unwrap();
    assert_eq!(titles(&f.replica).await.len(), 4);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_held_suffix_cannot_stand_in_for_an_absent_sealed_insert() {
    let f = HeldPrefix::with_anchor(1, 1).await;
    let (keeper_key, keeper) = f.keeper.as_ref().unwrap();
    let lineage = &f.lineage;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    let [peer_key, key] = [186, 187].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let peer = open(lineage, &f.directory, "peer", &peer_key).await;
    let device = open(lineage, &f.directory, "device", &key).await;
    for target in [&peer, &device] {
        crate::tests::exchange_graphs(keeper, target, lineage.domain).await;
    }
    import_checkpoint(lineage, keeper, &device, &key, tags).await;
    let needs_insert = async || {
        device
            .seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .iter()
            .any(|need| need.scope == items && need.replay == crate::FrameReplay::Peers)
    };
    assert!(needs_insert().await);
    for (target, target_key, source, source_key) in [
        (&peer, &peer_key, keeper, keeper_key),
        (&device, &key, &peer, &peer_key),
    ] {
        let (mut client, server) = crate::network::link::testing::sessions(
            (
                target,
                target_key.clone(),
                lineage.credentials(3, target_key),
            ),
            (
                source,
                source_key.clone(),
                lineage.credentials(3, source_key),
            ),
        )
        .await
        .unwrap();
        tokio::join!(
            async {
                client
                    .sync_held_changes(target, &[items], MAX_SECURE_FRAME / 2)
                    .await
                    .unwrap();
                client.close().await.unwrap();
            },
            super::super::pruned_peers::serve(server, source)
        );
        assert_eq!(target.held_changes().await.unwrap().len(), 1);
        assert!(target.frontier(items).await.unwrap().logs.is_empty());
    }
    let probe = peer
        .pruned_page(key.public_key(), &lineage.credentials(3, &key), items, None)
        .await;
    assert!(
        matches!(probe, Err(Error::Application(ref cause)) if cause.downcast_ref::<crate::network::RequestRefusal>() == Some(&crate::network::RequestRefusal::Unavailable)),
        "{probe:?}"
    );
    assert!(needs_insert().await);
    device.receive(f.frames[0].clone()).await.unwrap();
    device
        .finish_seal_rebootstrap(lineage.domain)
        .await
        .unwrap();
    assert!(!needs_insert().await);
    assert_eq!(
        titles(&device).await,
        vec![vec![text("base0"), text("installed prefix")]]
    );
}
