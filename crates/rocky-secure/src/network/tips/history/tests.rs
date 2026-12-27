use super::*;
use crate::tests::{Fixture, revocations::open};
use rocky_credentials::{BOOKMARK_MOVE_FORMAT, BookmarkMoveStatement, SignedBookmarkMove};
use rocky_platform::fs::Scratch;

async fn exchange_known_history(reordered: bool) {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&f, &dir, "source.db", &alice).await;
    let b = open(&f, &dir, "target.db", &bob).await;
    let tip = a.followed_tip().await;
    let (mut left, mut right) = link::testing::sessions(
        (&a, alice.clone(), f.credentials(&alice, f.full())),
        (&b, bob.clone(), f.credentials(&bob, f.full())),
    )
    .await
    .unwrap();
    let mut graph: Vec<_> = (0..65)
        .map(|number| {
            let statement = TipStatement::Bookmark(
                SignedBookmarkMove::sign(
                    BookmarkMoveStatement {
                        format: BOOKMARK_MOVE_FORMAT,
                        scope: f.public.domain,
                        name: format!("shared-{number}"),
                        from: None,
                        to: Some(tip),
                    },
                    &f.publisher,
                )
                .unwrap(),
            );
            (statement.id().unwrap(), statement)
        })
        .collect();
    graph.sort_by_key(|(id, _)| *id);
    let last = graph.len() - 1;
    let (id, statement) = &graph[last].clone();
    let ids: Vec<_> = graph.iter().map(|(id, _)| *id).collect();
    if reordered {
        let mut different = ids[..last].to_vec();
        different.swap(0, 1);
        left.remaining = 20 * 1024;
        right.remaining = left.remaining;
        let (offered, asked) = tokio::join!(
            left.ordered_difference(true, &ids, &ids),
            right.ordered_difference(false, &ids[..last], &different),
        );
        assert_eq!(offered.unwrap().sending, [*id].into());
        assert_eq!(asked.unwrap().wanted, [*id].into());
    } else {
        for replica in [&a, &b] {
            replica
                .receive_tip_statements(std::slice::from_ref(statement))
                .await
                .unwrap();
        }
        let sending = Difference {
            sending: [*id].into(),
            more: true,
            ..Default::default()
        };
        let wanting = Difference {
            wanted: [*id].into(),
            more: true,
            ..Default::default()
        };
        let (sent, received) = tokio::join!(
            left.exchange_history(&a, true, &ids, Some(sending)),
            right.exchange_history(&b, false, &ids[..last], Some(wanting)),
        );
        for result in [sent, received] {
            assert!(
                matches!(&result, Err(Error::Application(cause)) if cause.is::<link::HistoryAdvanced>()),
                "{result:?}"
            );
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_reordered_window_of_shared_ids_does_not_hide_the_next_missing_statement() {
    exchange_known_history(true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_batch_another_peer_just_supplied_counts_as_progress() {
    exchange_known_history(false).await;
}

async fn remove_during_push(followed: bool) {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&f, &dir, "pusher.db", &alice).await;
    let b = open(&f, &dir, "server.db", &bob).await;
    let peer = f.credentials(&alice, f.full());
    let revoked = crate::tests::revoking(
        &f.publisher,
        f.public.domain.app,
        &[peer.principal().unwrap()],
        &[],
    );
    let (_client, mut server) = link::testing::sessions(
        (&a, alice.clone(), peer),
        (&b, bob.clone(), f.credentials(&bob, f.full())),
    )
    .await
    .unwrap();
    let tip = a.followed_tip().await;
    if !followed {
        let item = TipStatement::Bookmark(
            SignedBookmarkMove::sign(
                BookmarkMoveStatement {
                    format: BOOKMARK_MOVE_FORMAT,
                    scope: f.public.domain,
                    name: "before-removal".into(),
                    from: None,
                    to: Some(tip),
                },
                &f.publisher,
            )
            .unwrap(),
        );
        server
            .answer_tips(
                &b,
                TipMessage::Push {
                    statements: vec![item],
                    last: false,
                },
            )
            .await
            .unwrap();
    }
    b.learn_revocations(&revoked).await.unwrap();
    assert!(
        b.tip_graph_allowed(&server.presented, &server.credentials)
            .await
            .is_err()
    );
    let before = b.admitted_tip(alice.public_key()).await;
    let message = if followed {
        TipMessage::Followed(rocky_core::TipId([45; 32]))
    } else {
        TipMessage::Push {
            statements: vec![],
            last: true,
        }
    };
    let result = server.answer_tips(&b, message).await;
    assert!(b.tip_statements(None, 32).await.unwrap().is_empty());
    assert_eq!(b.admitted_tip(alice.public_key()).await, before);
    assert!(result.is_err());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_removal_between_push_pages_stops_the_commit() {
    remove_during_push(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_removal_before_followed_stops_peer_admission() {
    remove_during_push(true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn scope_tokens_retain_constant_bytes_per_scope_as_history_grows() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir, "tokens.db", &PrivateKey::new()).await;
    let tip = replica.followed_tip().await;
    let scopes = [f.public; 8];
    link::SCOPE_TOKEN_BYTES.set(0);
    let before = link::scope_tokens(&replica, &scopes).await.unwrap();
    let empty = link::SCOPE_TOKEN_BYTES.replace(0);
    let items: Vec<_> = (0..64)
        .map(|i| {
            TipStatement::Bookmark(
                SignedBookmarkMove::sign(
                    BookmarkMoveStatement {
                        format: BOOKMARK_MOVE_FORMAT,
                        scope: f.public.domain,
                        name: format!("token-{i}"),
                        from: None,
                        to: Some(tip),
                    },
                    &f.publisher,
                )
                .unwrap(),
            )
        })
        .collect();
    replica.receive_tip_statements(&items).await.unwrap();
    let after = link::scope_tokens(&replica, &scopes).await.unwrap();
    assert_ne!(before, after);
    assert!(link::SCOPE_TOKEN_BYTES.get() <= empty + 32 * scopes.len());
}
