use super::*;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_provisional_write_keeps_its_schema_through_exchange_and_reopen() {
    let pair = Pair::new().await;
    let f = &pair.f;
    let lane = Lane::new(f);
    let genesis = pair.a.followed_tip().await;
    let branch = lane.seal_and_follow(f, &pair.a, lane.first()).await;
    let provisional = TipId(id(&branch[0]));
    let rival = lane.moves(f, genesis, 3);
    pair.a.receive_tip_statements(&branch).await.unwrap();
    pair.learn(&lane.cut(f, &rival[2])).await;
    let write = insert(f, &pair.a, 1, "while waiting").await;
    assert_eq!(
        write.operation().unwrap().header.extensions.tip,
        provisional
    );
    pair.a.receive_tip_statements(&rival).await.unwrap();
    assert_eq!(pair.a.followed_tip().await, genesis);
    assert!(pair.session(false).await);
    let bob = &pair.keys[1];
    let (held, _) = pair
        .a
        .held_frame_page(
            bob.public_key(),
            &f.credentials(bob, f.full()),
            f.public,
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].to_bytes().unwrap(), write.to_bytes().unwrap());
    pair.b.receive_held_frames(held).await.unwrap();
    let schema = f.app().definition();
    for device in [&pair.a, &pair.b] {
        assert!(
            device
                .required_schemas()
                .await
                .unwrap()
                .contains(&(provisional, schema.hash()))
        );
        device
            .install_tip_schema(provisional, schema.clone(), b"verified".to_vec())
            .await
            .unwrap();
    }
    let pair = pair.reopen().await;
    assert_eq!(pair.b.held_changes().await.unwrap().len(), 1);
    assert_eq!(
        pair.target_graph().await.schema_any(provisional).unwrap(),
        schema.hash()
    );
    assert_eq!(pair.b.followed_tip().await, genesis);
    assert!(
        pair.b
            .snapshot(pair.f.public)
            .await
            .unwrap()
            .rows
            .is_empty()
    );
}

fn remove(f: &Fixture, lane: &Lane, mut cuts: Vec<rocky_credentials::Cut>) -> RevocationSet {
    cuts.sort();
    let signed = SignedRevocation::sign_in(
        rocky_credentials::Revocation {
            app: f.public.domain.app,
            issuer: f.publisher.public_key(),
            time: now().unwrap(),
            nodes: Default::default(),
            identities: [lane.identity.public_key()].into(),
            capabilities: Default::default(),
            cut: cuts,
            mode: rocky_credentials::RevocationMode::Lost,
        },
        &f.publisher,
        &CredentialChain::default(),
        rocky_credentials::DatabaseContext {
            publisher: f.publisher.public_key(),
            scope: f.public.domain,
        },
    )
    .unwrap();
    RevocationSet::try_from(vec![signed]).unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn complementary_cut_heads_meet_despite_an_older_complete_cut() {
    let pair = Pair::new().await;
    let f = &pair.f;
    let lane = Lane::new(f);
    let genesis = pair.a.followed_tip().await;
    let shared = lane.moves(f, genesis, 1);
    let left = lane.movement(f, "left", None, genesis, after(&shared[0]));
    let right = lane.movement(f, "right", None, genesis, after(&shared[0]));
    for (device, head) in [(&pair.a, &left), (&pair.b, &right)] {
        device.receive_tip_statements(&shared).await.unwrap();
        device
            .receive_tip_statements(std::slice::from_ref(head))
            .await
            .unwrap();
    }
    pair.learn(&lane.cut(f, &shared[0])).await;
    let mut both = lane.head(&left);
    both.statements.extend(lane.head(&right).statements);
    both.statements.sort();
    pair.learn(&remove(f, &lane, vec![both])).await;
    assert_eq!(pair.target_graph().await.bookmark("right").unwrap(), None);
    assert!(pair.session(true).await);
    for device in [&pair.a, &pair.b] {
        let graph = device.tip_graph(f.public.domain).await.unwrap();
        for name in ["left", "right"] {
            assert_eq!(graph.bookmark(name).unwrap(), Some(genesis));
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_later_winning_seal_does_not_make_its_own_predecessor_unreachable() {
    let pair = Pair::new().await;
    let f = &pair.f;
    let genesis = pair.a.followed_tip().await;
    advance(f, &pair.a).await;
    let tip = pair.a.followed_tip().await;
    let closer = Lane::new(f);
    let first = closer.moves(f, genesis, 1);
    pair.a.receive_tip_statements(&first).await.unwrap();
    let close = closer
        .seal(f, &pair.a, SealAction::Close, after(&first[0]))
        .await;
    let admin = Lane::new(f);
    let back = admin.movement(f, "main", Some(tip), genesis, admin.first());
    let winner = admin
        .seal(f, &pair.a, SealAction::Close, after(&back))
        .await;
    pair.a
        .receive_tip_statements(&[close.clone(), back.clone()])
        .await
        .unwrap();
    pair.a
        .receive_tip_statements(std::slice::from_ref(&winner))
        .await
        .unwrap();
    pair.learn(&closer.cut(f, &first[0])).await;
    let graph = pair.a.tip_graph(f.public.domain).await.unwrap();
    assert_eq!(graph.seal(tip).unwrap().unwrap().id().unwrap(), id(&winner));
    assert!(pair.session(false).await);
    let received = listed(&pair.b).await;
    for statement in [&back, &winner, &close] {
        assert!(received.contains(&id(statement)), "missing {statement:?}");
    }
    assert_eq!(pair.b.followed_tip().await, genesis);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_third_peer_cannot_erase_a_partial_history_while_another_lane_is_missing() {
    let pair = Pair::new().await;
    let f = &pair.f;
    let lane = Lane::new(f);
    let sibling = lane.second_node();
    let genesis = pair.a.followed_tip().await;
    let short = lane.moves(f, genesis, 3);
    let long = sibling.moves_after(f, "long", genesis, 80, sibling.first());
    pair.a.receive_tip_statements(&short).await.unwrap();
    pair.a.receive_tip_statements(&long).await.unwrap();
    pair.b.receive_tip_statements(&short[..1]).await.unwrap();
    pair.learn(&lane.cut(f, &short[0])).await;
    let pending = remove(
        f,
        &lane,
        vec![lane.head(&short[2]), sibling.head(long.last().unwrap())],
    );
    pair.learn(&pending).await;
    assert!(
        !connect(
            f,
            (&pair.b, &pair.keys[1]),
            (&pair.a, &pair.keys[0]),
            64 * 1024
        )
        .await
    );
    assert!(
        pair.target_graph()
            .await
            .moves()
            .iter()
            .any(|m| m.id().unwrap() == id(&short[2]))
    );
    let other = PrivateKey::new();
    let c = open(f, &pair.dir.path().join("c.db"), &other).await;
    assert!(connect(f, (&pair.b, &pair.keys[1]), (&c, &other), MAX_SECURE_BYTES).await);
    assert!(
        pair.target_graph()
            .await
            .moves()
            .iter()
            .any(|m| m.id().unwrap() == id(&short[2])),
        "the third peer erased the prefix"
    );
    let pair = pair.catch_up(false).await;
    assert_eq!(
        pair.target_graph().await.bookmark("kept-2").unwrap(),
        Some(genesis)
    );
}

fn holders_of_one_node(f: &Fixture) -> [Lane; 2] {
    let key = PrivateKey::new();
    std::array::from_fn(|_| {
        let (identity, chain) = trusted_lane(f);
        let node = chain.clone().certify(&identity, &key).unwrap();
        Lane {
            identity,
            key: key.clone(),
            chain,
            node,
        }
    })
}

fn contest(f: &Fixture) -> (Lane, RevocationSet, RevocationSet) {
    let holders = holders_of_one_node(f);
    let mut contested = RevocationSet::default();
    for holder in &holders {
        contested
            .link(holder.node.certificate().unwrap().clone())
            .unwrap();
    }
    let [retained, other] = holders;
    let unlink = other
        .node
        .unlink(
            &other.identity,
            f.public.domain.app,
            now().unwrap(),
            other.key.public_key(),
        )
        .unwrap();
    (
        retained,
        contested,
        RevocationSet::try_from(vec![unlink]).unwrap(),
    )
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn two_new_certificates_resolve_the_same_graph_before_or_after_the_statements() {
    for authority in [false, true] {
        let pair = Pair::new().await;
        let f = &pair.f;
        let (lane, contested, _) = contest(f);
        let genesis = pair.a.followed_tip().await;
        let advance = lane.seal_and_follow(f, &pair.a, lane.first()).await;
        pair.a.receive_tip_statements(&advance).await.unwrap();
        assert_ne!(pair.a.followed_tip().await, genesis);
        for device in [&pair.a, &pair.b] {
            if authority {
                device
                    .commit_authority_state(
                        &[("test", Some(b"ok"))],
                        now().unwrap(),
                        Some(&contested),
                    )
                    .await
                    .unwrap();
            } else {
                device.learn_revocations(&contested).await.unwrap();
            }
        }
        pair.b.receive_tip_statements(&advance).await.unwrap();
        assert_eq!(pair.b.followed_tip().await, genesis);
        assert_eq!(pair.view(&pair.a).await, pair.view(&pair.b).await);
        assert_eq!(
            pair.a.tip_graph(f.public.domain).await.unwrap(),
            pair.target_graph().await
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unlink_restores_the_other_holders_statements_after_a_contested_exchange() {
    let pair = Pair::new().await;
    let (lane, contested, unlink) = contest(&pair.f);
    let genesis = pair.a.followed_tip().await;
    pair.learn(&contested).await;
    let branch = lane.seal_and_follow(&pair.f, &pair.a, lane.first()).await;
    pair.a.receive_tip_statements(&branch).await.unwrap();
    assert_eq!(pair.a.followed_tip().await, genesis);
    assert!(pair.session(true).await);
    pair.learn(&unlink).await;
    for device in [&pair.a, &pair.b] {
        assert_eq!(device.followed_tip().await, TipId(id(&branch[0])));
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_new_certificate_contests_a_node_while_its_removal_waits_for_the_cut_head() {
    let pair = Pair::new().await;
    let f = &pair.f;
    let genesis = pair.a.followed_tip().await;
    let [retained, removed] = holders_of_one_node(f);
    let withheld = removed.movement(f, "last", None, genesis, removed.first());
    pair.learn(&removed.unlinked_at(f, &withheld)).await;
    let branch = retained.seal_and_follow(f, &pair.a, retained.first()).await;
    let tip = TipId(id(&branch[0]));
    let mut certificate = RevocationSet::default();
    certificate
        .link(retained.node.certificate().unwrap().clone())
        .unwrap();
    pair.a.receive_tip_statements(&branch).await.unwrap();
    assert_eq!(pair.a.followed_tip().await, tip);
    pair.learn(&certificate).await;
    pair.b.receive_tip_statements(&branch).await.unwrap();
    assert_eq!(pair.b.followed_tip().await, genesis);
    assert_eq!(pair.view(&pair.a).await, pair.view(&pair.b).await);
    let pair = pair.reopen().await;
    for device in [&pair.a, &pair.b] {
        device
            .receive_tip_statements(std::slice::from_ref(&withheld))
            .await
            .unwrap();
        assert_eq!(device.followed_tip().await, tip);
    }
}

async fn canonical_graph(device: &Replica, f: &Fixture) -> rocky_credentials::TipGraph {
    let mut graph = device.tip_graph(f.public.domain).await.unwrap();
    graph.moves_mut().sort_by_key(|item| item.id().unwrap());
    graph.seals_mut().sort_by_key(|item| item.id().unwrap());
    graph
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn histories_converge_across_random_arrival_orders_and_reopens() {
    use rand::{RngExt, SeedableRng, rngs::StdRng, seq::SliceRandom};
    for seed in 0..12 {
        let mut rng = StdRng::seed_from_u64(seed);
        let pair = Pair::new().await;
        let f = &pair.f;
        let c_key = PrivateKey::new();
        let path = pair.dir.path().join("third.db");
        let mut c = open(f, &path, &c_key).await;
        main(f, &c).await;
        let genesis = c.followed_tip().await;
        let (holder, contested, unlink) = contest(f);
        let branch = holder.seal_and_follow(f, &c, holder.first()).await;
        let mut expected = listed(&c).await.into_iter().collect::<BTreeSet<_>>();
        expected.extend(branch.iter().map(id));
        let mut statements = vec![branch.to_vec()];
        let mut changes = vec![contested, unlink];
        for i in 0..3 {
            let lane = Lane::new(f);
            let n = rng.random_range(3..10);
            let records = lane.moves_after(f, &format!("lane-{i}"), genesis, n, lane.first());
            let cut = rng.random_range(0..n - 1);
            changes.push(lane.cut(f, &records[cut]));
            expected.extend(records.iter().map(id));
            statements.push(records);
        }
        let keys = [&pair.keys[0], &pair.keys[1], &c_key];
        enum Event {
            Receive(usize, usize),
            Learn(usize, usize),
            Sync(usize, usize),
            Reopen,
        }
        let mut events = vec![Event::Reopen];
        for i in 0..statements.len() {
            events.push(Event::Receive(rng.random_range(0..3), i));
        }
        for i in 0..changes.len() {
            for device in 0..3 {
                events.push(Event::Learn(device, i));
            }
        }
        for _ in 0..6 {
            let from = rng.random_range(0..3);
            events.push(Event::Sync(from, (from + rng.random_range(1..3)) % 3));
        }
        events.shuffle(&mut rng);
        for event in events {
            let devices = [&pair.a, &pair.b, &c];
            match event {
                Event::Receive(d, i) => {
                    let mut batch = statements[i].clone();
                    batch.shuffle(&mut rng);
                    devices[d].receive_tip_statements(&batch).await.unwrap();
                }
                Event::Learn(d, i) => {
                    devices[d].learn_revocations(&changes[i]).await.unwrap();
                }
                Event::Sync(a, b) => {
                    assert!(
                        connect(
                            f,
                            (devices[a], keys[a]),
                            (devices[b], keys[b]),
                            MAX_SECURE_BYTES
                        )
                        .await
                    );
                }
                Event::Reopen => {
                    c.close().await;
                    c = open(f, &path, &c_key).await;
                }
            }
        }
        let devices = [(&pair.a, keys[0]), (&pair.b, keys[1]), (&c, keys[2])];
        let mut order = [0, 1, 2];
        order.shuffle(&mut rng);
        let [a, b, c] = order.map(|i| devices[i]);
        for (from, to) in [(a, b), (b, c), (c, a)] {
            assert!(connect(f, from, to, MAX_SECURE_BYTES).await);
        }
        let all: Vec<_> = expected.into_iter().collect();
        let graph = canonical_graph(a.0, f).await;
        for (device, _) in devices {
            assert_eq!(listed(device).await, all, "seed {seed}");
            assert_eq!(canonical_graph(device, f).await, graph, "seed {seed}");
            assert_eq!(
                device.followed_tip().await,
                TipId(id(&branch[0])),
                "seed {seed}"
            );
        }
    }
}
