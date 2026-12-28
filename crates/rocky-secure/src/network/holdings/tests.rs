use super::*;
use crate::replica::roles::FrontierReply;
use crate::tests::group_sync_measurement::fixture::Fixture;
use rocky_core::{Right, TypedRows};

type Replica = EncryptedReplica<TypedRows>;

async fn pair<C: RowApplication, S: RowApplication>(
    client: &EncryptedReplica<C>,
    server: &EncryptedReplica<S>,
) -> (NativeSession, NativeSession) {
    let (cn, cc) = {
        let i = client.inner.lock(crate::replica::Class::Background).await;
        (i.config.node.clone(), i.config.credentials.clone())
    };
    let (sn, sc) = {
        let i = server.inner.lock(crate::replica::Class::Background).await;
        (i.config.node.clone(), i.config.credentials.clone())
    };
    super::link::testing::sessions((client, cn, cc), (server, sn, sc))
        .await
        .unwrap()
}

async fn open(f: &Fixture, dir: &std::path::Path, name: &str, rights: &[Right]) -> Replica {
    f.open(
        &dir.join(name),
        PrivateKey::new(),
        f.grants(None, rights),
        vec![],
    )
    .await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unshared_partition_does_not_end_held_recovery_of_other_scopes() {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let client = open(&f, root.path(), "client.db", &[Right::Read]).await;
    let server = open(&f, root.path(), "server.db", &[Right::Read]).await;
    let private = f.scope("customers", 1);
    let shared = f.scope("customers", 2);
    for value in [1, 2] {
        for replica in [&client, &server] {
            replica
                .register_partition(
                    f.scope("customers", value),
                    f.tuple("customers", value),
                    crate::tests::PARTITION_NAME,
                )
                .await
                .unwrap();
        }
        client.install_key(f.key("customers", value)).await.unwrap();
    }
    server.install_key(f.key("customers", 2)).await.unwrap();
    let (mut c, mut s) = pair(&client, &server).await;
    let ((), served) = tokio::join!(
        async {
            assert!(
                !c.sync_held_changes(&client, &[private], 8192)
                    .await
                    .unwrap()
            );
            assert!(!c.offered.contains(&private));
            assert!(!c.sync_held_changes(&client, &[shared], 8192).await.unwrap());
            assert!(c.offered.contains(&shared));
            c.close().await.unwrap();
        },
        s.serve_to_end(&server)
    );
    served.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn held_partition_proofs_cross_tips_without_admitting_current_rows() {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let client = open(&f, root.path(), "client.db", &[Right::Read]).await;
    let server = open(&f, root.path(), "server.db", &[Right::Read]).await;
    let scope = f.scope("customers", 1);
    for replica in [&client, &server] {
        replica
            .register_partition(scope, f.tuple("customers", 1), crate::tests::PARTITION_NAME)
            .await
            .unwrap();
        replica.install_key(f.key("customers", 1)).await.unwrap();
    }
    let (mut c, mut s) = pair(&client, &server).await;
    assert!(c.follows_same_tip(&client).await);
    let (node, credentials) = {
        let inner = client.inner.lock(crate::replica::Class::Background).await;
        (
            inner.config.node.public_key(),
            inner.config.credentials.clone(),
        )
    };
    server
        .admit_peer(node, &credentials, rocky_core::TipId([71; 32]))
        .await
        .unwrap();
    let (node, credentials) = {
        let inner = server.inner.lock(crate::replica::Class::Background).await;
        (
            inner.config.node.public_key(),
            inner.config.credentials.clone(),
        )
    };
    client
        .admit_peer(node, &credentials, rocky_core::TipId([71; 32]))
        .await
        .unwrap();
    assert!(
        !c.follows_same_tip(&client).await,
        "a link's reported tip may differ while its metadata is being reconciled"
    );
    let ((), served) = tokio::join!(
        async {
            assert!(!c.sync_held_changes(&client, &[scope], 8192).await.unwrap());
            assert!(c.catch_up(&client, scope, 8192).await.is_err());
            c.close().await.unwrap();
        },
        s.serve_to_end(&server)
    );
    served.unwrap();
}

async fn refusal(client: &Replica, server: &Replica, message: Message) -> (String, u64, u64) {
    let (mut c, mut s) = pair(client, server).await;
    c.send(message).await.unwrap();
    let before = s.sent;
    s.serve_once(server).await.unwrap();
    let messages = s.sent - before;
    let error = c.answered().await.err().expect("refusal").to_string();
    let count = c.received;
    let (left, right) = tokio::join!(s.close(), c.close());
    left.unwrap();
    right.unwrap();
    (error, messages, count)
}

async fn acknowledged(
    client: &Replica,
    server: &Replica,
    frontier: ScopeFrontier,
) -> (u64, Option<ScopeFrontier>) {
    let scope = frontier.scope;
    let (mut c, mut s) = pair(client, server).await;
    c.tell(RowMessage::Held { frontier }).await.unwrap();
    let before = s.sent;
    s.serve_once(server).await.unwrap();
    let messages = s.sent - before;
    let recorded = server.recorded_frontier(s.peer, scope).await.unwrap();
    let (left, right) = tokio::join!(s.close(), c.close());
    left.unwrap();
    right.unwrap();
    (messages, recorded)
}

async fn offer_refusal(
    client: &Replica,
    server: &Replica,
    scope: ResourceScope,
) -> (String, u64, u64) {
    let (mut c, mut s) = pair(client, server).await;
    let before = s.sent;
    let scopes = [scope];
    let (offers, served) = tokio::join!(c.checkpoint_offers(&scopes), s.serve_once(server));
    served.unwrap();
    let messages = s.sent - before;
    let error = offers
        .unwrap()
        .pop()
        .expect("one offer per scope")
        .expect_err("refusal")
        .to_string();
    let count = c.received;
    let (left, right) = tokio::join!(s.close(), c.close());
    left.unwrap();
    right.unwrap();
    (error, messages, count)
}

fn requests(scope: ResourceScope) -> Vec<Message> {
    let frontier = ScopeFrontier {
        scope,
        logs: Vec::new(),
    };
    vec![
        RowMessage::Range {
            frontier,
            state: false,
            budget: MAX_SECURE_BYTES,
            quota: 1024,
        }
        .into(),
        RowMessage::Push {
            scope,
            frames: Vec::new(),
            voids: Vec::new(),
        }
        .into(),
        RowMessage::FrontierQuery { scope }.into(),
        RowMessage::RevokedHeadsQuery {
            scope,
            heads: Vec::new(),
        }
        .into(),
        CheckpointMessage::Pruned { scope, after: None }.into(),
        CheckpointMessage::SealOffer {
            scope,
            seal: [0; 32],
        }
        .into(),
        CheckpointMessage::CheckpointPull {
            scope,
            checkpoint: [0; 32],
            after: None,
            quota: 1024,
            window: 4,
            budget: MAX_SECURE_BYTES,
        }
        .into(),
    ]
}

fn member_knows_the_tuple(custody: bool) -> bool {
    !custody
}
async fn transcript_case(custody: bool) {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let server = open(
        &f,
        root.path(),
        "server.db",
        if custody {
            &[Right::Custody]
        } else {
            &[Right::Read]
        },
    )
    .await;
    let member = open(&f, root.path(), "member.db", &[Right::Read]).await;
    let scope = f.scope("customers", 1);
    server
        .register_partition(scope, f.tuple("customers", 1), crate::tests::PARTITION_NAME)
        .await
        .unwrap();
    if !custody {
        server.install_key(f.key("customers", 1)).await.unwrap();
    }
    server.subscribe(scope).await.unwrap();
    server.subscribe(f.scope("products", 0)).await.unwrap();
    if member_knows_the_tuple(custody) {
        member
            .register_partition(scope, f.tuple("customers", 1), crate::tests::PARTITION_NAME)
            .await
            .unwrap();
    }
    let unknown = ResourceScope {
        encryption: [203; 32],
        ..scope
    };
    let (node, credentials) = {
        let inner = member.inner.lock(crate::replica::Class::Background).await;
        (inner.config.node.clone(), inner.config.credentials.clone())
    };
    for (known, missing) in requests(scope).into_iter().zip(requests(unknown)) {
        let known = refusal(&member, &server, known).await;
        let missing = refusal(&member, &server, missing).await;
        assert_eq!(known, missing);
        assert!(known.0.contains("request not permitted"));
        assert_eq!(known.1, 1);
    }
    for scope in [scope, unknown] {
        let frontier = ScopeFrontier {
            scope,
            logs: Vec::new(),
        };
        assert_eq!(
            acknowledged(&member, &server, frontier).await,
            (0, None),
            "an acknowledgment gets no answer, so it cannot tell a known partition from an unknown one"
        );
    }
    let known = offer_refusal(&member, &server, scope).await;
    assert_eq!(known, offer_refusal(&member, &server, unknown).await);
    assert!(known.0.contains("request not permitted"));
    assert_eq!(known.1, 1);
    assert!(
        server
            .held_scopes(node.public_key(), &credentials, None)
            .await
            .unwrap()
            .0
            .contains(&scope)
    );
    let (mut c, mut s) = pair(&member, &server).await;
    for asked in [scope, unknown] {
        c.send(FrontierMessage::FrontiersQuery {
            frontiers: vec![ScopeFrontier {
                scope: asked,
                logs: vec![],
            }],
            partitions: vec![],
            proofs: vec![],
        })
        .await
        .unwrap();
        s.serve_once(&server).await.unwrap();
        let FrontierMessage::Frontiers { states } = c.reply().await.unwrap() else {
            panic!("frontiers reply")
        };
        assert!(matches!(states.as_slice(), [FrontierReply::Refused(scope)] if *scope == asked));
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn every_reader_request_hides_an_unproved_partition() {
    transcript_case(false).await;
}
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn every_custody_request_hides_an_unproved_partition() {
    transcript_case(true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn proofs_are_session_bound_bounded_and_remembered() {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let server = open(&f, root.path(), "server.db", &[Right::Read]).await;
    let member = open(&f, root.path(), "member.db", &[Right::Read]).await;
    let scope = f.scope("customers", 1);
    f.keys(&server, 1, &["customers"]).await;
    let opened_before_member_holds_partition = pair(&member, &server).await;
    f.keys(&member, 1, &["customers"]).await;
    server.subscribe(scope).await.unwrap();
    f.keys(&server, 2, &["customers"]).await;
    server.subscribe(f.scope("customers", 2)).await.unwrap();
    let (mut c, mut s) = pair(&member, &server).await;
    let captured = member.holding_proofs(c.binding, &[scope]).await.unwrap();
    let (mut c2, mut s2) = opened_before_member_holds_partition;
    let query = |proofs| FrontierMessage::FrontiersQuery {
        frontiers: vec![ScopeFrontier {
            scope,
            logs: vec![],
        }],
        partitions: vec![],
        proofs,
    };
    c.send(query(captured.clone())).await.unwrap();
    s.serve_once(&server).await.unwrap();
    let FrontierMessage::Frontiers { states } = c.reply().await.unwrap() else {
        panic!("frontiers")
    };
    assert!(matches!(states.as_slice(), [FrontierReply::Held(_)]));
    let before = s.sent;
    c.send(RowMessage::FrontierQuery { scope }).await.unwrap();
    s.serve_once(&server).await.unwrap();
    assert!(matches!(
        c.reply::<RowMessage>().await.unwrap(),
        RowMessage::Frontier { .. }
    ));
    assert_eq!(
        s.sent - before,
        1,
        "a later raw scoped request needs no proof or extra message"
    );
    c2.send(query(captured.clone())).await.unwrap();
    s2.serve_once(&server).await.unwrap();
    let FrontierMessage::Frontiers { states } = c2.reply().await.unwrap() else {
        panic!("frontiers")
    };
    assert!(matches!(states.as_slice(), [FrontierReply::Refused(_)]));
    let proof = captured[0].1[0].clone();
    c2.send(query(vec![(scope, vec![proof; 5])])).await.unwrap();
    s2.serve_once(&server).await.unwrap();
    assert!(matches!(c2.reply::<FrontierMessage>().await,
        Err(Error::Application(cause)) if cause.downcast_ref::<RequestRefusal>() == Some(&RequestRefusal::NotPermitted)));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn retained_siblings_and_previous_generations_prove_but_fresh_peers_refuse() {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let retained = open(&f, root.path(), "retained.db", &[Right::Read]).await;
    let fresh = open(&f, root.path(), "fresh.db", &[Right::Read]).await;
    let member = open(&f, root.path(), "member.db", &[Right::Read]).await;
    let scope = f.scope("customers", 1);
    for replica in [&retained, &fresh, &member] {
        replica
            .register_partition(scope, f.tuple("customers", 1), crate::tests::PARTITION_NAME)
            .await
            .unwrap();
    }
    let mut sibling_keys = [[11; 32], [12; 32]];
    sibling_keys.sort_by_key(|key| rocky_core::KeyEpoch::new(2, key));
    let newest = sibling_keys[1];
    for (generation, key) in [(1, [10; 32]), (2, sibling_keys[0]), (2, newest)] {
        retained
            .install_key_epoch(KeyMaterial::new(scope, generation, key))
            .await
            .unwrap();
    }
    fresh
        .install_key_epoch(KeyMaterial::new(scope, 2, newest))
        .await
        .unwrap();
    let previous_generation_then_losing_sibling = [(1, [10; 32]), (2, sibling_keys[0])];
    for (generation, key) in previous_generation_then_losing_sibling {
        member
            .install_key_epoch(KeyMaterial::new(scope, generation, key))
            .await
            .unwrap();
        if generation == 2 {
            member
                .retire_key_epoch(scope, rocky_core::KeyEpoch::new(1, &[10; 32]))
                .await
                .unwrap();
        }
        for (server, accepted) in [(&retained, true), (&fresh, false)] {
            let (mut c, mut s) = pair(&member, server).await;
            let serve = s.serve_to_end(server);
            let ask = async {
                let exchange = c.changed_scopes(&member, &[scope]).await.unwrap();
                assert_eq!(exchange.refused.is_empty(), accepted);
                c.close().await.unwrap();
            };
            let (served, ()) = tokio::join!(serve, ask);
            served.unwrap();
        }
    }
    for generation in 3..=7 {
        member
            .install_key_epoch(KeyMaterial::new(scope, generation, [generation as u8; 32]))
            .await
            .unwrap();
    }
    let proofs = member.holding_proofs([1; 32], &[scope]).await.unwrap();
    assert_eq!(proofs[0].1.len(), 4);
    assert!(proofs[0].1.windows(2).all(|p| p[0].epoch > p[1].epoch));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn custody_tuple_offers_relay_only_with_both_grants() {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let writer = f
        .open(
            &root.path().join("writer.db"),
            PrivateKey::new(),
            f.grants(None, &[Right::Read, Right::Insert]),
            vec![],
        )
        .await;
    let custody = open(&f, root.path(), "custody.db", &[Right::Custody]).await;
    let stranger = f
        .open(
            &root.path().join("stranger.db"),
            PrivateKey::new(),
            f.grants(Some(&[2]), &[Right::Custody]),
            vec![],
        )
        .await;
    let scope = f.scope("customers", 1);
    f.keys(&writer, 1, &["customers"]).await;
    f.insert(&writer, 1, &["customers"], [1; 32]).await;
    let (mut c, mut s) = pair(&writer, &custody).await;
    let serve = s.serve_to_end(&custody);
    let ask = async {
        c.changed_scopes(&writer, &[scope]).await.unwrap();
        assert_eq!(
            c.push(&writer, scope, MAX_SECURE_FRAME / 2)
                .await
                .unwrap()
                .frames,
            1
        );
        c.close().await.unwrap();
    };
    let (served, ()) = tokio::join!(serve, ask);
    served.unwrap();
    assert!(custody.key_epochs(scope).await.is_empty());
    let (mut c, mut s) = pair(&custody, &writer).await;
    let serve = s.serve_to_end(&writer);
    let ask = async {
        assert!(
            c.changed_scopes(&custody, &[scope])
                .await
                .unwrap()
                .refused
                .is_empty(),
            "custody asks the reader with its tuple and grant, without any reader key"
        );
        c.close().await.unwrap();
    };
    let (served, ()) = tokio::join!(serve, ask);
    served.unwrap();
    let (mut c, mut s) = pair(&writer, &stranger).await;
    let serve = s.serve_to_end(&stranger);
    let ask = async {
        assert_eq!(
            c.changed_scopes(&writer, &[scope]).await.unwrap().refused,
            vec![scope]
        );
        c.close().await.unwrap();
    };
    let (served, ()) = tokio::join!(serve, ask);
    served.unwrap();
    for server in [&writer, &custody] {
        let (mut c, mut s) = pair(&stranger, server).await;
        let key = f.key("customers", 1);
        c.send(FrontierMessage::FrontiersQuery {
            frontiers: vec![ScopeFrontier {
                scope,
                logs: vec![],
            }],
            partitions: vec![(scope, f.tuple("customers", 1), crate::tests::PARTITION_NAME)],
            proofs: vec![(
                scope,
                vec![HoldingProof {
                    epoch: key.generation,
                    value: key_proof(&key, c.binding).unwrap(),
                }],
            )],
        })
        .await
        .unwrap();
        s.serve_once(server).await.unwrap();
        let FrontierMessage::Frontiers { states } = c.reply().await.unwrap() else {
            panic!("frontiers")
        };
        assert!(matches!(states.as_slice(), [FrontierReply::Refused(_)]));
    }
    let inner = stranger.inner.lock(crate::replica::Class::Background).await;
    let registered = crate::storage::rows(&inner.conn, "SELECT scope FROM secure_partitions")
        .await
        .unwrap();
    assert!(registered.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn frontier_acknowledgments_require_proved_custody() {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let writer = f
        .open(
            &root.path().join("writer.db"),
            PrivateKey::new(),
            f.grants(None, &[Right::Read, Right::Insert]),
            vec![],
        )
        .await;
    let member = open(&f, root.path(), "member.db", &[Right::Read]).await;
    f.keys(&writer, 1, &["customers"]).await;
    member
        .register_partition(
            f.scope("customers", 1),
            f.tuple("customers", 1),
            crate::tests::PARTITION_NAME,
        )
        .await
        .unwrap();
    f.insert(&writer, 1, &["customers"], [1; 32]).await;
    let scope = f.scope("customers", 1);
    let unproved = writer.frontier(scope).await.unwrap();
    assert_eq!(
        acknowledged(&member, &writer, unproved).await,
        (0, None),
        "an acknowledgment without proved custody is dropped without a record"
    );
    f.keys(&member, 1, &["customers"]).await;
    let (mut c, mut s) = pair(&member, &writer).await;
    let (served, ()) = tokio::join!(s.serve_to_end(&writer), async {
        assert_eq!(
            c.catch_up(&member, scope, 16 * 1024).await.unwrap().frames,
            1
        );
        c.close().await.unwrap();
    });
    served.unwrap();
    assert_eq!(
        member.frontier(scope).await.unwrap(),
        writer.frontier(scope).await.unwrap(),
        "a reader that proves the partition receives and acknowledges its frontier"
    );
    let reader = member
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .config
        .node
        .public_key();
    assert_eq!(
        writer.recorded_frontier(reader, scope).await.unwrap(),
        Some(writer.frontier(scope).await.unwrap()),
        "the writer records what a proved reader acknowledges"
    );
}

async fn first_graph_sync_asks_the_peer(client: &Replica, server: &Replica) -> bool {
    let end = async |replica: &Replica| {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        (inner.config.node.clone(), inner.config.credentials.clone())
    };
    let ((client_key, client_chain), (server_key, server_chain)) =
        (end(client).await, end(server).await);
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (dialed, accepted) = link::testing::links(
        near,
        far,
        (client, client_key, client_chain),
        (server, server_key, server_chain),
    )
    .await;
    let (near, far) =
        link::testing::greeted((dialed.unwrap(), client), (accepted.unwrap(), server))
            .await
            .unwrap();
    let comparison = near.comparison.clone();
    let (mut c, mut s) = link::testing::opened(near, far).await.unwrap();
    let before = c.sent;
    let (served, asked) = tokio::join!(s.serve_to_end(server), async {
        c.sync_tip_graph_since(client, &comparison).await.unwrap();
        let asked = c.sent > before;
        c.close().await.unwrap();
        asked
    });
    served.unwrap();
    asked
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn only_graphs_that_were_equal_at_the_handshake_are_not_compared_again() {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let client = open(&f, root.path(), "client.db", &[Right::Read]).await;
    let server = open(&f, root.path(), "server.db", &[Right::Read]).await;
    let _they_learn_each_others_certificates =
        first_graph_sync_asks_the_peer(&client, &server).await;
    let known_to_one = rocky_credentials::BookmarkMoveStatement {
        format: rocky_credentials::BOOKMARK_MOVE_FORMAT,
        scope: f.domain,
        name: "new".into(),
        from: None,
        to: Some(client.followed_tip().await),
    };
    let known_to_one =
        rocky_credentials::SignedBookmarkMove::sign(known_to_one, &f.publisher).unwrap();
    client
        .receive_tip_statements(&[TipStatement::Bookmark(known_to_one)])
        .await
        .unwrap();
    assert!(
        first_graph_sync_asks_the_peer(&client, &server).await,
        "a statement stored while the handshake reconciled the graphs would be taken for a shared one"
    );
    assert!(!first_graph_sync_asks_the_peer(&client, &server).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_link_records_what_the_peer_holds_however_many_partitions_are_level() {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let rights = [Right::Read, Right::Insert];
    let writer = open(&f, root.path(), "writer.db", &rights).await;
    let reader = open(&f, root.path(), "reader.db", &[Right::Read]).await;
    for partition in 0..=link::SIGNAL_SCOPES as i64 {
        for replica in [&writer, &reader] {
            f.keys(replica, partition, &["customers"]).await;
        }
    }
    for frame in f.insert(&writer, 1, &["customers"], [1; 32]).await {
        reader.receive(frame).await.unwrap();
    }
    let (reading, writing) = pair(&reader, &writer).await;
    let scope = f.scope("customers", 1);
    for (replica, peer) in [(&reader, reading.peer), (&writer, writing.peer)] {
        assert_eq!(
            replica.recorded_frontier(peer, scope).await.unwrap(),
            Some(replica.frontier(scope).await.unwrap()),
            "a restored device may write again only once a peer's state is recorded"
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checkpoint_planning_recovers_all_offers_from_an_oversized_batch() {
    use crate::replica::{CoveredMark, LogPosition};
    use crate::storage::bindings;
    use rocky_core::SqlValue;

    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let server = open(&f, root.path(), "server.db", &[Right::Read, Right::Insert]).await;
    let client = open(&f, root.path(), "client.db", &[Right::Read]).await;
    server.install_key(f.key("products", 0)).await.unwrap();
    let mut scopes = Vec::new();
    for partition in 1..=49 {
        f.keys(&server, partition, &["customers"]).await;
        f.keys(&client, partition, &["customers"]).await;
        f.insert(&server, partition, &["customers"], [partition as u8; 32])
            .await;
        scopes.push(f.scope("customers", partition));
    }
    crate::tests::seal_and_compact(&server, &f.publisher, f.domain).await;
    crate::tests::exchange_graphs(&server, &client, f.domain).await;

    let mut frontier = (1..=23)
        .map(|seed| LogPosition {
            author: PrivateKey::from_bytes(&[seed; 32]).public_key(),
            sequence: 10_000,
            hash: Hash::from_bytes([seed; 32]),
            clock: 10_000,
        })
        .collect::<Vec<_>>();
    frontier.sort_by_key(|head| head.author);
    let mut identities = frontier
        .iter()
        .map(|head| CoveredMark {
            author: crate::writer::writer(&head.author),
            signer: head.author,
            sequence: head.sequence,
            own: head.sequence,
        })
        .collect::<Vec<_>>();
    identities.sort_by_key(|mark| mark.author);

    let mut expected = Vec::new();
    let mut offers = Vec::new();
    for scope in &scopes {
        let mut statement = server.checkpoint(*scope).await.unwrap().statement;
        statement.frontier.clone_from(&frontier);
        statement.identities.clone_from(&identities);
        let inner = server.inner.lock(crate::replica::Class::Background).await;
        let signed = SignedCheckpoint::sign(
            statement,
            &inner.config.node,
            inner.config.credentials.clone(),
        )
        .unwrap();
        inner
            .conn
            .execute(
                "UPDATE secure_checkpoints SET signed=? WHERE scope=(SELECT id FROM secure_scope_state WHERE scope=?)",
                bindings(vec![SqlValue::Blob(signed.to_bytes().unwrap()), SqlValue::Blob(encode(scope).unwrap())]),
            )
            .await
            .unwrap();
        expected.push(Some((signed.id().unwrap(), signed.statement.rows.count)));
        offers.push(checkpoints::CheckpointOfferReply::Offered(Some(Box::new(
            signed,
        ))));
    }

    let (mut c, mut s) = pair(&client, &server).await;
    let oversized = s
        .send(CheckpointMessage::Offers { offers })
        .await
        .unwrap_err();
    assert!(
        oversized
            .to_string()
            .contains("native checkpoints frame quota")
    );
    let (planned, served) = tokio::join!(
        async {
            let planned = c.offered_rows(&client, &scopes).await;
            c.close().await.unwrap();
            planned
        },
        s.serve_to_end(&server)
    );
    served.unwrap();
    assert_eq!(
        planned
            .unwrap()
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
        expected
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_no_frames_partition_base_moves_by_its_tuple_and_stays_hidden() {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let server = open(&f, root.path(), "server.db", &[Right::Read, Right::Insert]).await;
    let scope = f.scope("customers", 1);
    server
        .register_partition(scope, f.tuple("customers", 1), crate::tests::PARTITION_NAME)
        .await
        .unwrap();
    server.install_key(f.key("products", 0)).await.unwrap();
    crate::tests::seal_and_compact(&server, &f.publisher, f.domain).await;
    let base = server.checkpoint(scope).await.unwrap();
    assert!(base.statement.no_frames());
    assert_eq!(base.statement.partition, Some(f.tuple("customers", 1)));
    let sealed = base.statement.seal.unwrap();
    let no_frames: Vec<_> = crate::storage::rows(
        &server
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .conn,
        "SELECT signed FROM secure_checkpoints",
    )
    .await
    .unwrap()
    .into_iter()
    .filter_map(|row| match &row[0] {
        rocky_core::SqlValue::Blob(bytes) => Some(SignedCheckpoint::from_bytes(bytes).unwrap()),
        _ => None,
    })
    .filter(|signed| signed.statement.no_frames())
    .map(|signed| signed.statement.scope)
    .collect();
    assert_eq!(no_frames, vec![scope]);
    let custodian = open(&f, root.path(), "custodian.db", &[Right::Custody]).await;
    custodian
        .register_partition(scope, f.tuple("customers", 1), crate::tests::PARTITION_NAME)
        .await
        .unwrap();
    crate::tests::exchange_graphs(&server, &custodian, f.domain).await;
    let (node, credentials) = {
        let inner = custodian
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        (
            inner.config.node.public_key(),
            inner.config.credentials.clone(),
        )
    };
    server
        .admit_peer(node, &credentials, custodian.followed_tip().await)
        .await
        .unwrap();
    let offered = server
        .checkpoint_offer(node, &credentials, scope)
        .await
        .unwrap()
        .expect("a no-frames partition base");
    assert_eq!(offered.id().unwrap(), base.id().unwrap());
    let at_seal = server
        .seal_checkpoint_offer(node, &credentials, scope, sealed)
        .await
        .unwrap()
        .expect("the same base at its seal");
    assert_eq!(at_seal.id().unwrap(), base.id().unwrap());
    custodian.begin_rebootstrap(offered).await.unwrap();
    custodian.finish_rebootstrap(scope).await.unwrap();
    assert_eq!(
        custodian.checkpoint(scope).await.unwrap().id().unwrap(),
        base.id().unwrap(),
        "a custodian that proves the tuple imports it, by either offer"
    );
    assert!(custodian.key_epochs(scope).await.is_empty());
    let member = open(&f, root.path(), "member.db", &[Right::Read]).await;
    let unknown = ResourceScope {
        encryption: [203; 32],
        ..scope
    };
    let known = offer_refusal(&member, &server, scope).await;
    assert_eq!(
        known,
        offer_refusal(&member, &server, unknown).await,
        "a reader that guesses the tuple learns nothing a missing scope hides"
    );
    assert!(known.0.contains("request not permitted"));
    assert_eq!(known.1, 1);
    let sealed_offer = |scope| {
        CheckpointMessage::SealOffer {
            scope,
            seal: sealed,
        }
        .into()
    };
    let known = refusal(&member, &server, sealed_offer(scope)).await;
    assert_eq!(
        known,
        refusal(&member, &server, sealed_offer(unknown)).await,
        "a reader that guesses the tuple learns nothing a missing scope hides"
    );
    assert!(known.0.contains("request not permitted"));
    assert_eq!(known.1, 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_refused_scope_does_not_end_the_request_channel() {
    let root = rocky_platform::fs::Scratch::new().await;
    let f = Fixture::new(1);
    let server = open(&f, root.path(), "server.db", &[Right::Read, Right::Insert]).await;
    let client = open(&f, root.path(), "client.db", &[Right::Read]).await;
    f.keys(&server, 1, &["customers"]).await;
    f.keys(&client, 1, &["customers"]).await;
    let allowed = f.scope("customers", 1);
    let refused = f.scope("customers", 2);
    let (mut c, mut s) = pair(&client, &server).await;
    let (served, ()) = tokio::join!(s.serve_to_end(&server), async {
        c.send(RowMessage::Range {
            frontier: ScopeFrontier {
                scope: refused,
                logs: vec![],
            },
            state: false,
            budget: MAX_SECURE_BYTES,
            quota: 8192,
        })
        .await
        .unwrap();
        let error = c.answered().await.err().unwrap();
        assert!(matches!(error, Error::Application(cause) if cause.is::<RequestRefusal>()));
        assert!(!c.catch_up(&client, allowed, 8192).await.unwrap().behind);
        c.close().await.unwrap();
    });
    served.unwrap();
}
