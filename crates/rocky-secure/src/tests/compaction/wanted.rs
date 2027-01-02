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
    a.let_own_entries_go_with_their_base().await;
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

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unavailable_exact_seal_cannot_hide_a_later_available_snapshot() {
    exact_seal_queue(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_partly_held_exact_seal_waits_without_starving_a_later_snapshot() {
    exact_seal_queue(true).await;
}

async fn exact_seal_queue(partial: bool) {
    let lineage = Lineage::pinned(211);
    let dir = Scratch::new().await;
    let [key, host_key, archive_key] = [212, 213, 214].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let host = open(&lineage, &dir, "host", &host_key).await;
    let archive = open(&lineage, &dir, "archive", &archive_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &host).await;
    insert(&host, "p", "first").await;
    sync(&lineage, &host, &device, &key).await;
    passive_tag(&host, "known").await;
    sync_scope(&lineage, &host, &device, &key, tags).await;
    passive_tag(&host, "t").await;
    let first = seal(&lineage, &host).await.id().unwrap();
    host.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&host, &archive, lineage.domain).await;
    for table in [items, tags] {
        import_checkpoint(&lineage, &host, &archive, &archive_key, table).await;
    }
    device
        .receive_tip_statements(&crate::tests::all_tip_statements(&host).await)
        .await
        .unwrap();
    device.want_seal(lineage.domain, first).await.unwrap();
    if partial {
        assert_eq!(
            super::passive::planning_session(
                &lineage,
                (&device, &key),
                (&host, &host_key),
                items,
                true
            )
            .await,
            1
        );
        assert_eq!(
            device
                .seal_pull_scopes(lineage.domain, first)
                .await
                .unwrap(),
            vec![tags]
        );
    }
    insert(&host, "q", "second").await;
    passive_tag(&host, "u").await;
    let second = seal(&lineage, &host).await.id().unwrap();
    host.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&host, &archive, lineage.domain).await;
    device
        .receive_tip_statements(&crate::tests::all_tip_statements(&host).await)
        .await
        .unwrap();
    device.want_seal(lineage.domain, second).await.unwrap();
    assert!(device.followed_bookmark().await.is_none());
    if partial {
        let single_key = PrivateKey::from_bytes(&[219; 32]);
        let single = open(&lineage, &dir, "single", &single_key).await;
        crate::tests::exchange_graphs(&host, &single, lineage.domain).await;
        import_checkpoint(&lineage, &host, &single, &single_key, items).await;
        let mut requests = Vec::new();
        for supplier in [(&single, &single_key), (&archive, &archive_key)]
            .into_iter()
            .cycle()
            .take(4)
        {
            requests.push(
                super::passive::planning_session(&lineage, (&device, &key), supplier, items, true)
                    .await,
            );
        }
        assert_eq!(&requests[2..], &[0, 0], "{requests:?}");
    }
    host.close().await;
    let host = open(&lineage, &dir, "host", &host_key).await;
    for _ in 0..3 {
        assert!(pull_wanted(&lineage, &[key.clone(), host_key.clone()], &device, &host).await);
    }
    device.close().await;
    let device = open(&lineage, &dir, "device", &key).await;
    assert_eq!(
        device.held_seal(lineage.domain, second).await.unwrap(),
        Some(crate::HeldSeal::Checkpoint)
    );
    assert_eq!(
        device.wanted_seals(lineage.domain).await.unwrap(),
        vec![first]
    );
    for _ in 0..3 {
        assert!(
            pull_wanted(
                &lineage,
                &[key.clone(), archive_key.clone()],
                &device,
                &archive
            )
            .await
        );
    }
    assert_eq!(
        device.held_seal(lineage.domain, first).await.unwrap(),
        Some(crate::HeldSeal::Checkpoint)
    );
    assert!(
        device
            .wanted_seals(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
}
async fn passive_tag(replica: &Replica, key: &str) {
    identity_insert(
        &session(replica).await,
        "INSERT INTO tags(key,label) VALUES(?,'l')",
        vec![text(key)],
    )
    .await
    .unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_revoked_exact_request_is_retired_and_cannot_be_queued_again() {
    use rocky_credentials::testing::UntrustedIssuer as _;
    use rocky_credentials::{Authority, CredentialChain, DatabaseContext};
    let lineage = Lineage::pinned(215);
    let dir = Scratch::new().await;
    let [key, host_key, issuer] = [216, 217, 218].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let device = open(&lineage, &dir, "device", &key).await;
    let host = open(&lineage, &dir, "host", &host_key).await;
    follow_main(&lineage, &host).await;
    insert(&host, "p", "first").await;
    sync(&lineage, &host, &device, &key).await;
    let authority = Authority::owner_in(
        lineage.publisher(),
        DatabaseContext {
            publisher: lineage.publisher().public_key(),
            scope: lineage.domain,
        },
    )
    .unwrap();
    let chain = CredentialChain(vec![
        authority
            .issue_untrusted_issuer(issuer.public_key(), crate::tests::validity())
            .unwrap(),
    ]);
    let statement = sign_seal(
        &lineage,
        host.followed_tip().await,
        host.seal_frontier(lineage.domain, false).await.unwrap(),
    )
    .statement
    .clone();
    let rival = SignedSeal::endorse(
        statement,
        rocky_credentials::testing::lane_for(&issuer, &chain),
        &chain,
    )
    .unwrap();
    let first = rival.id().unwrap();
    for peer in [&device, &host] {
        peer.receive_tip_statements(&[TipStatement::Seal(rival.clone())])
            .await
            .unwrap();
    }
    device.want_seal(lineage.domain, first).await.unwrap();
    let revoked = crate::tests::revoking(
        lineage.publisher(),
        lineage.domain.app,
        &[issuer.public_key()],
        &[],
    );
    device.learn_revocations(&revoked).await.unwrap();
    host.learn_revocations(&revoked).await.unwrap();
    assert!(
        device
            .tip_graph(lineage.domain)
            .await
            .unwrap()
            .revoked()
            .contains(&first)
    );
    let sealed = seal(&lineage, &host).await;
    let second = sealed.id().unwrap();
    host.compact(lineage.domain, 0).await.unwrap();
    let moved = bookmark(
        &lineage,
        Some(sealed.statement.tip),
        sealed.successor().unwrap().unwrap(),
    );
    device
        .receive_tip_statements(&[TipStatement::Seal(sealed), moved])
        .await
        .unwrap();
    device.want_seal(lineage.domain, second).await.unwrap();
    assert_eq!(
        device.wanted_seals(lineage.domain).await.unwrap(),
        vec![second]
    );
    assert!(device.want_seal(lineage.domain, first).await.is_err());
    assert!(pull_wanted(&lineage, &[key, host_key], &device, &host).await);
    assert_eq!(
        device.held_seal(lineage.domain, second).await.unwrap(),
        Some(crate::HeldSeal::Checkpoint)
    );
}
