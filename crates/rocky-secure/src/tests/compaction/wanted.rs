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

pub(super) async fn pull_wanted(
    lineage: &Lineage,
    keys: &[PrivateKey; 2],
    target: &Replica,
    source: &Replica,
) -> bool {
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
    pulled
}

pub(super) async fn pulled_seal(replica: &Replica, scope: ResourceScope) -> Option<Commitment> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let records = crate::storage::collect_rows(
        inner
            .conn
            .query(
                "SELECT p.seal FROM secure_pulled p JOIN secure_scope_state s ON s.id=p.scope WHERE s.scope=?",
                [encode(&scope).unwrap()],
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    records.first().map(|record| match record.as_slice() {
        [SqlValue::Blob(seal)] => Commitment::from(<[u8; 32]>::try_from(seal.as_slice()).unwrap()),
        other => panic!("{other:?}"),
    })
}

async fn tag(replica: &Replica, key: &str, item: &str) {
    let id = select(
        replica,
        &format!("SELECT id FROM items WHERE key='{key}'", key = item),
    )
    .await
    .remove(0)
    .remove(0);
    identity_insert(
        &session(replica).await,
        "INSERT INTO tags(key,label,item,also) VALUES(?,'l',?,?)",
        vec![text(key), id.clone(), id],
    )
    .await
    .unwrap();
}

async fn sync_both(lineage: &Lineage, source: &Replica, target: &Replica, key: &PrivateKey) {
    for table in ["items", "tags"] {
        sync_scope(lineage, source, target, key, lineage.scope(table)).await;
    }
}

async fn start(lineage: &Lineage, dir: &Scratch, key: &PrivateKey) -> Result<Replica, Error> {
    let replica = lineage.reopen(&dir.path().join("a.db"), key, 3, 3).await?;
    replica.flush().await?;
    replica.maintain().await;
    replica.finalize_path(lineage.domain).await?;
    Ok(replica)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn startup_refuses_a_pulled_checkpoint_behind_the_pruned_prefix_that_a_linked_cut_needs() {
    let mut lineage = Lineage::new();
    lineage.linked = true;
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &a).await;
    insert(&a, "p", "parent").await;
    tag(&a, "t", "p").await;
    sync_both(&lineage, &a, &b, &keys[1]).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let first = seal(&lineage, &a).await.id().unwrap();
    sync_both(&lineage, &a, &b, &keys[1]).await;
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(first)
    );
    a.want_seal(lineage.domain, first).await.unwrap();
    assert!(pull_wanted(&lineage, &keys, &a, &b).await);
    assert_eq!(pulled_seal(&a, tags).await, Some(first));

    for scope in [items, tags] {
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
    }
    insert(&a, "q", "second").await;
    tag(&a, "u", "q").await;
    let second = seal(&lineage, &a).await.id().unwrap();
    sync_both(&lineage, &a, &b, &keys[1]).await;
    for scope in [items, tags] {
        a.acknowledge_frontier(
            keys[1].public_key(),
            &lineage.credentials(3, &keys[1]),
            &b.frontier(scope).await.unwrap(),
        )
        .await
        .unwrap();
    }
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(second));
    assert!(report.pruned > 0);
    assert_eq!(
        pulled_seal(&a, tags).await,
        Some(first),
        "the pulled checkpoint at the first seal now sits behind the pruned prefix"
    );

    insert(&b, "r", "third").await;
    tag(&b, "v", "r").await;
    let third = seal(&lineage, &b).await.id().unwrap();
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(third)
    );
    list_checkpoints(&lineage, &b).await;
    a.receive_tip_statements(&b.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    import_checkpoint(&lineage, &b, &a, &keys[0], items).await;
    let needs = a.seal_rebootstraps(lineage.domain).await.unwrap();
    assert_eq!(
        needs
            .iter()
            .map(|need| (need.scope, need.replay))
            .collect::<Vec<_>>(),
        vec![(tags, crate::FrameReplay::Never)],
        "the parent's later base leaves the child waiting for a checkpoint at that seal"
    );

    drop(a);
    let a = start(&lineage, &dir, &keys[0])
        .await
        .expect("startup refuses the stale pulled checkpoint instead of failing");
    assert_eq!(pulled_seal(&a, tags).await, None, "the refusal drops it");
    let wanted = a.wanted_seals(lineage.domain).await.unwrap();
    assert!(
        !wanted.contains(&first),
        "the refusal retires the seal it was pulled for"
    );
    assert!(
        wanted.contains(&third),
        "the replica wants the bookmark's seal instead"
    );

    a.receive_tip_statements(&b.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    assert!(pull_wanted(&lineage, &keys, &a, &b).await);
    assert!(
        !a.wanted_seals(lineage.domain)
            .await
            .unwrap()
            .contains(&first),
        "no later sync asks for the refused seal again"
    );
    assert!(
        a.seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .is_empty(),
        "the checkpoint at the bookmark's seal settles the child"
    );
    sync_both(&lineage, &b, &a, &keys[0]).await;
    for scope in [items, tags] {
        a.audit(scope).await.unwrap();
    }
    drop(a);
    let a = start(&lineage, &dir, &keys[0]).await.unwrap();
    for scope in [items, tags] {
        a.audit(scope).await.unwrap();
    }
    assert_eq!(
        select(&a, "SELECT key FROM tags ORDER BY key").await,
        vec![vec![text("t")], vec![text("u")], vec![text("v")]]
    );
}
