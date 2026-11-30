use super::super::generations::{identity_insert, session};
use super::*;
use crate::network::{self, NativeSession};

async fn serve(mut session: NativeSession, source: &Replica) {
    while session.serve_once(source).await.is_ok() {}
}

async fn rebootstrap(
    lineage: &Lineage,
    (target, target_key): (&Replica, &PrivateKey),
    (source, source_key): (&Replica, &PrivateKey),
) -> Result<bool, Error> {
    let (mut client, server) = network::link::testing::sessions(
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
    let (outcome, ()) = tokio::join!(
        async {
            client.sync_tip_graph(target).await.unwrap();
            let outcome = client.rebootstrap_at_seals(target).await;
            client.sync_tip_graph(target).await.unwrap();
            client.close().await.unwrap();
            outcome
        },
        serve(server, source)
    );
    outcome
}

async fn sync_scope(
    lineage: &Lineage,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) {
    target
        .receive_tip_statements(&source.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    let credentials = lineage.credentials(3, key);
    source
        .admit_peer(key.public_key(), &credentials, target.followed_tip().await)
        .await
        .unwrap();
    let mut after = None;
    loop {
        let frontier = target.frontier(scope).await.unwrap();
        let page = source
            .range_page(
                key.public_key(),
                &credentials,
                &frontier,
                after,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        for status in target.receive_voids(&page.voids).await {
            status.unwrap();
        }
        for status in target.receive_all(page.frames).await {
            status.unwrap();
        }
        after = page.next;
        if after.is_none() {
            return;
        }
    }
}

async fn need(
    replica: &Replica,
    lineage: &Lineage,
    scope: ResourceScope,
) -> Option<SealRebootstrap> {
    replica
        .seal_rebootstraps(lineage.domain)
        .await
        .unwrap()
        .into_iter()
        .find(|need| need.scope == scope)
}

async fn base(replica: &Replica, scope: ResourceScope) -> Option<Commitment> {
    replica
        .checkpoint_status(scope)
        .await
        .unwrap()
        .checkpoint
        .map(|signed| signed.id().unwrap())
}

async fn offered(
    source: &Replica,
    lineage: &Lineage,
    key: &PrivateKey,
    scope: ResourceScope,
) -> SignedCheckpoint {
    let credentials = lineage.credentials(3, key);
    source
        .admit_peer(key.public_key(), &credentials, source.followed_tip().await)
        .await
        .unwrap();
    source
        .checkpoint_offer(key.public_key(), &credentials, scope)
        .await
        .unwrap()
        .unwrap()
}

fn hex(bytes: &Commitment) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn awaiting(replica: &Replica) -> Vec<(String, rocky_core::ClearsBy)> {
    let mut held: Vec<_> = replica
        .blockers()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|blocker| match blocker.kind {
            crate::BlockerKind::UnlistedCheckpoint { checkpoint, .. } => {
                Some((checkpoint, blocker.clears_by))
            }
            _ => None,
        })
        .collect();
    held.sort();
    held
}

async fn tag(replica: &Replica, key: &str) {
    identity_insert(
        &session(replica).await,
        &format!("INSERT INTO tags(key,label) VALUES('{key}','tagged')"),
        vec![],
    )
    .await
    .unwrap();
}

struct Joiner {
    lineage: Lineage,
    _dir: Scratch,
    keys: [PrivateKey; 3],
    sealed: SignedSeal,
    signer: Replica,
    pruned: Replica,
    joiner: Replica,
}

async fn joiner_without_tags(rivalled: bool) -> Joiner {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let signer = open(&lineage, &dir, "signer", &keys[0]).await;
    follow_main(&lineage, &signer).await;
    insert(&signer, "one", "one").await;
    tag(&signer, "one").await;
    let sealed = match rivalled {
        true => rivalled_seal(&lineage, &signer).await,
        false => seal(&lineage, &signer).await,
    };
    signer.compact(lineage.domain, 0).await.unwrap();
    let pruned = open(&lineage, &dir, "pruned", &keys[1]).await;
    crate::tests::exchange_graphs(&signer, &pruned, lineage.domain).await;
    for table in ["items", "tags"] {
        import_checkpoint(&lineage, &signer, &pruned, &keys[1], lineage.scope(table)).await;
    }
    let joiner = open(&lineage, &dir, "joiner", &keys[2]).await;
    crate::tests::exchange_graphs(&pruned, &joiner, lineage.domain).await;
    import_checkpoint(&lineage, &pruned, &joiner, &keys[2], lineage.scope("items")).await;
    let need = need(&joiner, &lineage, lineage.scope("tags"))
        .await
        .unwrap();
    assert_eq!(need.replay, crate::FrameReplay::Peers);
    assert!(need.listed.is_empty());
    Joiner {
        lineage,
        _dir: dir,
        keys,
        sealed,
        signer,
        pruned,
        joiner,
    }
}

impl Joiner {
    async fn rebootstrap(&self) -> Result<bool, Error> {
        rebootstrap(
            &self.lineage,
            (&self.joiner, &self.keys[2]),
            (&self.pruned, &self.keys[1]),
        )
        .await
    }
    async fn tags_need(&self) -> Option<SealRebootstrap> {
        need(&self.joiner, &self.lineage, self.lineage.scope("tags")).await
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_peer_holding_the_scope_at_the_followed_seal_clears_a_peers_rebootstrap_after_it_pruned()
{
    let joined = joiner_without_tags(false).await;
    assert!(joined.rebootstrap().await.unwrap());
    assert_eq!(
        joined.tags_need().await,
        None,
        "the peer holds tags verified at the followed seal"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_refused_offer_leaves_the_need_and_the_sync_with_that_peer_working() {
    let joined = joiner_without_tags(false).await;
    let tags = joined.lineage.scope("tags");
    joined
        .joiner
        .install_key_epoch(KeyMaterial::new(tags, 2, [77; 32]))
        .await
        .unwrap();
    assert!(joined.rebootstrap().await.unwrap());
    assert!(joined.rebootstrap().await.unwrap());
    assert!(
        joined.tags_need().await.is_some(),
        "a checkpoint under an older key epoch restores nothing"
    );
    assert_eq!(
        joined.joiner.rebootstrap_progress(tags).await.unwrap(),
        None
    );
    assert!(awaiting(&joined.joiner).await.is_empty());
}

async fn tag_count(replica: &Replica, key: &str) -> usize {
    select(replica, &format!("SELECT key FROM tags WHERE key='{key}'"))
        .await
        .len()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_admin_worker_waits_for_approval_of_an_unlisted_checkpoint_and_the_workers_converge() {
    let joined = joiner_without_tags(false).await;
    let tags = joined.lineage.scope("tags");
    let candidate = offered(&joined.pruned, &joined.lineage, &joined.keys[2], tags)
        .await
        .id()
        .unwrap();
    joined.joiner.set_lists_checkpoints(true).await;
    assert!(joined.rebootstrap().await.unwrap());
    assert!(
        joined.tags_need().await.is_some(),
        "the listing replica waits"
    );
    assert_eq!(
        awaiting(&joined.joiner).await,
        vec![(hex(&candidate), rocky_core::ClearsBy::Application)]
    );
    assert!(!joined.joiner.approve_checkpoint([9; 32]).await.unwrap());
    assert!(joined.rebootstrap().await.unwrap());
    assert!(
        joined.tags_need().await.is_some(),
        "only an approval clears it"
    );
    assert!(joined.joiner.approve_checkpoint(candidate).await.unwrap());
    assert!(joined.rebootstrap().await.unwrap());
    assert_eq!(joined.tags_need().await, None);
    assert_eq!(base(&joined.joiner, tags).await, Some(candidate));
    assert!(awaiting(&joined.joiner).await.is_empty());
    assert_eq!(tag_count(&joined.joiner, "one").await, 1);
    tag(&joined.joiner, "two").await;
    for (worker, key) in [
        (&joined.signer, &joined.keys[0]),
        (&joined.pruned, &joined.keys[1]),
    ] {
        sync_scope(&joined.lineage, &joined.joiner, worker, key, tags).await;
        assert_eq!(tag_count(worker, "two").await, 1, "the workers converge");
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_repair_whose_seal_leaves_the_path_while_staged_does_not_install() {
    let joined = joiner_without_tags(true).await;
    let (lineage, joiner) = (&joined.lineage, &joined.joiner);
    let tags = lineage.scope("tags");
    let key = &joined.keys[2];
    let credentials = lineage.credentials(3, key);
    let signed = offered(&joined.pruned, lineage, key, tags).await;
    let checkpoint = signed.id().unwrap();
    assert_eq!(
        joiner.unlisted_repair(&signed).await.unwrap(),
        crate::replica::UnlistedRepair::Allowed
    );
    joiner.begin_rebootstrap(signed).await.unwrap();
    let mut after = None;
    loop {
        let page = joined
            .pruned
            .checkpoint_page(
                key.public_key(),
                &credentials,
                tags,
                checkpoint,
                after,
                64 * 1024,
            )
            .await
            .unwrap();
        after = page.next;
        joiner.stage_checkpoint_page(page).await.unwrap();
        if after.is_none() {
            break;
        }
    }
    let (_, statements) = rival(lineage, &joined.sealed);
    joiner.receive_tip_statements(&statements).await.unwrap();
    let refused = joiner.finish_rebootstrap(tags).await;
    assert!(
        matches!(&refused, Err(error) if network::refuses_candidate(error)),
        "{refused:?}"
    );
    assert_eq!(joiner.rebootstrap_progress(tags).await.unwrap(), None);
    assert_eq!(base(joiner, tags).await, None);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn two_checkpoints_at_one_seal_restore_from_the_first_peer_or_the_approved_one() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys: [PrivateKey; 6] = std::array::from_fn(|_| PrivateKey::new());
    let first = open(&lineage, &dir, "first", &keys[0]).await;
    let second = open(&lineage, &dir, "second", &keys[1]).await;
    follow_main(&lineage, &first).await;
    insert(&first, "one", "one").await;
    tag(&first, "one").await;
    for table in ["items", "tags"] {
        sync_scope(&lineage, &first, &second, &keys[1], lineage.scope(table)).await;
    }
    second
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    seal(&lineage, &first).await;
    crate::tests::exchange_graphs(&first, &second, lineage.domain).await;
    first.compact(lineage.domain, 0).await.unwrap();
    second.compact(lineage.domain, 0).await.unwrap();
    let tags = lineage.scope("tags");
    let mut peers = Vec::new();
    for (index, source) in [(2, &first), (3, &second)] {
        let peer = open(&lineage, &dir, &format!("peer{index}"), &keys[index]).await;
        crate::tests::exchange_graphs(source, &peer, lineage.domain).await;
        for table in ["items", "tags"] {
            import_checkpoint(&lineage, source, &peer, &keys[index], lineage.scope(table)).await;
        }
        peers.push(peer);
    }
    let mut ids = Vec::new();
    for peer in &peers {
        ids.push(offered(peer, &lineage, &keys[4], tags).await.id().unwrap());
    }
    assert_ne!(
        ids[0], ids[1],
        "each signer's checkpoint at the seal differs"
    );
    let mut joiners = Vec::new();
    for index in [4, 5] {
        let joiner = open(&lineage, &dir, &format!("joiner{index}"), &keys[index]).await;
        crate::tests::exchange_graphs(&peers[0], &joiner, lineage.domain).await;
        import_checkpoint(
            &lineage,
            &peers[0],
            &joiner,
            &keys[index],
            lineage.scope("items"),
        )
        .await;
        assert!(need(&joiner, &lineage, tags).await.is_some());
        joiners.push(joiner);
    }

    let automatic = &joiners[0];
    for (peer, key) in [(&peers[0], &keys[2]), (&peers[1], &keys[3])] {
        assert!(
            rebootstrap(&lineage, (automatic, &keys[4]), (peer, key))
                .await
                .unwrap()
        );
    }
    assert_eq!(need(automatic, &lineage, tags).await, None);
    assert_eq!(
        base(automatic, tags).await,
        Some(ids[0]),
        "the first peer's checkpoint restores and the second one at the same seal is no newer"
    );

    let listing = &joiners[1];
    listing.set_lists_checkpoints(true).await;
    for (peer, key) in [(&peers[0], &keys[2]), (&peers[1], &keys[3])] {
        assert!(
            rebootstrap(&lineage, (listing, &keys[5]), (peer, key))
                .await
                .unwrap()
        );
    }
    let mut expected = vec![
        (hex(&ids[0]), rocky_core::ClearsBy::Application),
        (hex(&ids[1]), rocky_core::ClearsBy::Application),
    ];
    expected.sort();
    assert_eq!(awaiting(listing).await, expected, "both candidates surface");
    assert!(listing.approve_checkpoint(ids[1]).await.unwrap());
    assert!(
        rebootstrap(&lineage, (listing, &keys[5]), (&peers[0], &keys[2]))
            .await
            .unwrap()
    );
    assert!(
        need(listing, &lineage, tags).await.is_some(),
        "the approval names the second peer's checkpoint only"
    );
    assert!(
        rebootstrap(&lineage, (listing, &keys[5]), (&peers[1], &keys[3]))
            .await
            .unwrap()
    );
    assert_eq!(need(listing, &lineage, tags).await, None);
    assert_eq!(base(listing, tags).await, Some(ids[1]));
}

fn requiring(peer: &PrivateKey) -> crate::RetentionPolicy {
    crate::RetentionPolicy {
        required: std::collections::BTreeSet::from([rocky_credentials::PeerId::of(
            peer.public_key(),
        )]),
        behind: std::collections::BTreeSet::new(),
        copies: 1,
        window: 0,
    }
}

struct Rivals {
    lineage: Lineage,
    _dir: Scratch,
    keys: [PrivateKey; 2],
    a: Replica,
    b: Replica,
}

async fn off_path_base(compact_at_winner: bool) -> Rivals {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "x", "kept").await;
    super::churn(&a, super::RIVAL_CHURN, "c").await;
    sync(&lineage, &a, &b, &keys[1]).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    if !compact_at_winner {
        seal(&lineage, &a).await;
        crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
        b.admit_peer(
            keys[0].public_key(),
            &lineage.credentials(3, &keys[0]),
            a.followed_tip().await,
        )
        .await
        .unwrap();
        for table in ["items", "tags"] {
            b.set_retention_policy(lineage.scope(table), requiring(&keys[0]))
                .await
                .unwrap();
            b.acknowledge_frontier(
                keys[0].public_key(),
                &lineage.credentials(3, &keys[0]),
                &a.frontier(lineage.scope(table)).await.unwrap(),
            )
            .await
            .unwrap();
        }
        assert!(b.compact(lineage.domain, 0).await.unwrap().pruned > 0);
        insert(&a, "w", "between").await;
    }
    insert(&a, "y", "late").await;
    let sealed = loop {
        let tip = a.followed_tip().await;
        let frontier = a.seal_frontier(lineage.domain, false).await.unwrap();
        let signed = sign_seal(&lineage, tip, frontier);
        if super::lower_rival(&lineage, &signed).is_some() {
            break publish_seal(&lineage, &a, signed).await;
        }
        delete(&a, "y").await;
        insert(&a, "y", "late").await;
    };
    sync(&lineage, &a, &b, &keys[1]).await;
    for table in ["items", "tags"] {
        a.set_retention_policy(lineage.scope(table), requiring(&keys[1]))
            .await
            .unwrap();
        a.acknowledge_frontier(
            keys[1].public_key(),
            &lineage.credentials(3, &keys[1]),
            &b.frontier(lineage.scope(table)).await.unwrap(),
        )
        .await
        .unwrap();
    }
    assert!(a.compact(lineage.domain, 0).await.unwrap().pruned > 0);
    b.admit_peer(
        keys[0].public_key(),
        &lineage.credentials(3, &keys[0]),
        a.followed_tip().await,
    )
    .await
    .unwrap();
    b.acknowledge_frontier(
        keys[0].public_key(),
        &lineage.credentials(3, &keys[0]),
        &a.frontier(lineage.scope("items")).await.unwrap(),
    )
    .await
    .unwrap();
    let (winner, statements) = super::rival(&lineage, &sealed);
    b.receive_tip_statements(&statements).await.unwrap();
    if compact_at_winner {
        for table in ["items", "tags"] {
            b.set_retention_policy(lineage.scope(table), requiring(&keys[0]))
                .await
                .unwrap();
        }
        let report = b.compact(lineage.domain, 0).await.unwrap();
        assert_eq!(report.compacted, Some(winner.id().unwrap()));
        assert!(report.pruned > 0);
    }
    a.receive_tip_statements(&b.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    let need = need(&a, &lineage, lineage.scope("items")).await.unwrap();
    assert_eq!(need.replay, crate::FrameReplay::Peers);
    assert!(need.listed.is_empty());
    Rivals {
        lineage,
        _dir: dir,
        keys,
        a,
        b,
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_off_path_base_with_own_rows_restores_from_a_peer_that_pruned_at_the_winning_seal() {
    let Rivals {
        lineage,
        _dir,
        keys,
        a,
        b,
    } = off_path_base(true).await;
    let scope = lineage.scope("items");
    let before = a.frontier(scope).await.unwrap();
    assert!(
        rebootstrap(&lineage, (&a, &keys[0]), (&b, &keys[1]))
            .await
            .unwrap()
    );
    assert_eq!(need(&a, &lineage, scope).await, None);
    sync(&lineage, &b, &a, &keys[0]).await;
    let caught_up = a.frontier(scope).await.unwrap();
    assert!(
        before.logs.iter().all(|log| caught_up
            .logs
            .iter()
            .any(|held| held.author == log.author && held.held >= log.held)),
        "held {before:?} caught up {caught_up:?}"
    );
    b.acknowledge_frontier(
        keys[0].public_key(),
        &lineage.credentials(3, &keys[0]),
        &caught_up,
    )
    .await
    .unwrap();
    let regressions = b.lane_alerts().await.unwrap().regressions;
    assert!(regressions.is_empty(), "{regressions:?}");
    insert(&a, "z", "authored after the restore").await;
    let (a_titles, b_titles) = (titles(&a).await, titles(&b).await);
    assert!(
        b_titles.iter().all(|row| a_titles.contains(row)),
        "{a_titles:?} holds {b_titles:?}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_peer_checkpoint_older_than_the_off_path_base_is_not_imported() {
    let Rivals {
        lineage,
        _dir,
        keys,
        a,
        b,
    } = off_path_base(false).await;
    let scope = lineage.scope("items");
    let held = base(&a, scope).await;
    assert!(held.is_some());
    assert!(base(&b, scope).await.is_some());
    assert!(
        rebootstrap(&lineage, (&a, &keys[0]), (&b, &keys[1]))
            .await
            .unwrap()
    );
    assert_eq!(
        base(&a, scope).await,
        held,
        "the older checkpoint is not imported"
    );
    assert!(need(&a, &lineage, scope).await.is_some());
}
