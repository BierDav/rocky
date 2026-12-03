use super::*;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_node_that_follows_no_bookmark_pulls_the_seal_it_wants() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "a", "one").await;
    sync(&lineage, &a, &b, &keys[1]).await;
    insert(&a, "b", "two").await;
    let first = seal(&lineage, &a).await.id().unwrap();
    a.compact(lineage.domain, 0).await.unwrap();
    b.receive_tip_statements(&a.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    assert_eq!(b.followed_bookmark().await, None);
    b.want_seal(lineage.domain, first).await.unwrap();
    eprintln!(
        "DBG scopes {:?}",
        b.seal_pull_scopes(lineage.domain, first).await
    );
    let (near, far) = crate::network::link::testing::connected().await;
    let (session, mut served) = crate::network::link::testing::sessions_over(
        near,
        far,
        (&b, keys[1].clone(), lineage.credentials(3, &keys[1])),
        (&a, keys[0].clone(), lineage.credentials(3, &keys[0])),
    )
    .await
    .unwrap();
    let pull = async {
        let mut session = session;
        session.pull_wanted_seals(&b).await.unwrap()
    };
    let (pulled, ()) = tokio::join!(pull, async { while served.serve_once(&a).await.is_ok() {} });
    assert!(pulled);
    assert_eq!(
        b.held_seal(lineage.domain, first).await.unwrap(),
        Some(crate::HeldSeal::Checkpoint),
        "a node asks for a seal before it follows the bookmark that starts from it"
    );
    assert!(b.wanted_seals(lineage.domain).await.unwrap().is_empty());
    assert_eq!(
        b.missing_bookmark_start(lineage.domain, "main")
            .await
            .unwrap(),
        None
    );
}

async fn pull_wanted(
    lineage: &Lineage,
    keys: &[PrivateKey; 2],
    target: &Replica,
    source: &Replica,
) {
    let (near, far) = crate::network::link::testing::connected().await;
    let (session, mut served) = crate::network::link::testing::sessions_over(
        near,
        far,
        (target, keys[0].clone(), lineage.credentials(3, &keys[0])),
        (source, keys[1].clone(), lineage.credentials(3, &keys[1])),
    )
    .await
    .unwrap();
    let pull = async {
        let mut session = session;
        session.pull_wanted_seals(target).await.unwrap()
    };
    let (pulled, ()) = tokio::join!(pull, async {
        while served.serve_once(source).await.is_ok() {}
    });
    assert!(pulled);
}

async fn pulled_scopes(replica: &Replica) -> i64 {
    scalar(replica, "SELECT count(*) FROM secure_pulled").await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_pulled_checkpoint_behind_the_pruned_prefix_is_refused_and_dropped_across_reopen() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let scope = lineage.scope("items");
    follow_main(&lineage, &a).await;
    insert(&a, "a", "one").await;
    sync(&lineage, &a, &b, &keys[1]).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let first = seal(&lineage, &a).await.id().unwrap();
    sync(&lineage, &a, &b, &keys[1]).await;
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(first)
    );
    a.want_seal(lineage.domain, first).await.unwrap();
    pull_wanted(&lineage, &keys, &a, &b).await;
    assert_eq!(pulled_scopes(&a).await, 1);
    a.set_retention_policy(
        scope,
        crate::RetentionPolicy {
            required: std::collections::BTreeSet::from([rocky_credentials::PeerId::of(
                keys[1].public_key(),
            )]),
            behind: std::collections::BTreeSet::new(),
            copies: 1,
            window: 0,
        },
    )
    .await
    .unwrap();
    insert(&a, "b", "two").await;
    delete(&a, "a").await;
    let second = seal(&lineage, &a).await.id().unwrap();
    sync(&lineage, &a, &b, &keys[1]).await;
    a.acknowledge_frontier(
        keys[1].public_key(),
        &lineage.credentials(3, &keys[1]),
        &b.frontier(scope).await.unwrap(),
    )
    .await
    .unwrap();
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(second));
    assert!(report.pruned > 0);
    assert_eq!(
        pulled_scopes(&a).await,
        1,
        "the pulled checkpoint at the first seal now sits behind the pruned prefix"
    );

    drop(a);
    let a = lineage
        .reopen(&dir.path().join("a.db"), &keys[0], 3, 3)
        .await
        .unwrap();
    a.flush().await.unwrap();
    a.maintain().await;
    a.finalize_path(lineage.domain).await.unwrap();
    assert!(
        a.wanted_seals(lineage.domain)
            .await
            .unwrap()
            .contains(&first),
        "the seal stays wanted until an install refuses it"
    );
    assert!(
        !a.install_pulled_for_test(scope).await.unwrap(),
        "installing refuses the stale pulled checkpoint instead of failing"
    );
    assert_eq!(pulled_scopes(&a).await, 0, "the refusal drops it");
    assert!(
        !a.wanted_seals(lineage.domain)
            .await
            .unwrap()
            .contains(&first),
        "the refusal retires the seal it was pulled for"
    );
    pull_wanted(&lineage, &keys, &a, &b).await;
    insert(&b, "c", "three").await;
    sync(&lineage, &b, &a, &keys[0]).await;
    let third = seal(&lineage, &a).await.id().unwrap();
    sync(&lineage, &a, &b, &keys[1]).await;
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(third)
    );
    a.want_seal(lineage.domain, third).await.unwrap();
    pull_wanted(&lineage, &keys, &a, &b).await;
    assert_eq!(pulled_scopes(&a).await, 1, "a newer seal pulls");
    assert!(
        a.install_pulled_for_test(scope).await.unwrap(),
        "a checkpoint at the pruned prefix or later installs"
    );
    a.audit(scope).await.unwrap();
    drop(a);
    let a = lineage
        .reopen(&dir.path().join("a.db"), &keys[0], 3, 3)
        .await
        .unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    a.audit(scope).await.unwrap();
    assert_eq!(
        titles(&a).await,
        vec![vec![text("b"), text("two")], vec![text("c"), text("three")]]
    );
}
