use super::*;
use rocky_credentials::{
    AuthorMark, BOOKMARK_MOVE_FORMAT, BookmarkMoveStatement, SEAL_FORMAT, SealAction,
    SealStatement, SignedBookmarkMove, SignedSeal, SignedTipOpening, TIP_OPENING_FORMAT,
    TipOpeningStatement,
};

async fn ids(replica: &EncryptedReplica<Employees>) -> Vec<Commitment> {
    let mut ids = Vec::new();
    let mut after = None;
    loop {
        let page = replica.tip_statements(after, 32).await.unwrap();
        let last = page.len() < 32;
        for statement in page {
            ids.push(statement.id().unwrap());
        }
        after = ids.last().copied();
        if last {
            return ids;
        }
    }
}

fn movement(
    f: &Fixture,
    name: &str,
    from: Option<rocky_core::TipId>,
    to: rocky_core::TipId,
) -> TipStatement {
    TipStatement::Bookmark(
        SignedBookmarkMove::sign(
            BookmarkMoveStatement {
                format: BOOKMARK_MOVE_FORMAT,
                scope: f.public.domain,
                name: name.into(),
                from,
                to: Some(to),
            },
            &f.publisher,
        )
        .unwrap(),
    )
}
fn seal(f: &Fixture, sequence: u64) -> SignedSeal {
    let manifest = f
        .manifest
        .verify_historic(f.publisher.public_key())
        .unwrap()
        .hash();
    SignedSeal::sign(
        SealStatement {
            format: SEAL_FORMAT,
            scope: f.public.domain,
            tip: rocky_credentials::genesis_tip(manifest),
            advances: vec![AuthorMark {
                author: rocky_core::WriterId::from_bytes([1; 32]),
                sequence,
            }],
            abandoned: Vec::new(),
            action: SealAction::Continue { schema: manifest },
        },
        &f.publisher,
    )
    .unwrap()
}
fn opening(f: &Fixture, seal: &SignedSeal, variant: u32) -> SignedTipOpening {
    opening_into(
        f,
        seal,
        rocky_core::commitment("rocky.test.opening-schema", &variant.to_le_bytes()),
    )
}
fn opening_into(
    f: &Fixture,
    seal: &SignedSeal,
    schema: rocky_core::Commitment,
) -> SignedTipOpening {
    SignedTipOpening::sign(
        TipOpeningStatement {
            format: TIP_OPENING_FORMAT,
            schema,
            scope: f.public.domain,
            seal: seal.id().unwrap(),
        },
        &f.publisher,
    )
    .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_existing_link_refreshes_graph_pages_and_both_followed_tip_claims() {
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "refresh-a.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "refresh-b.db", &bob).await;
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    let (mut client, mut server) =
        crate::network::link::testing::requests((right.unwrap(), &b), (left.unwrap(), &a))
            .await
            .unwrap();
    let genesis = a.followed_tip().await;
    let seal = (0..256)
        .map(|sequence| seal(&f, sequence))
        .find(|seal| seal.id().unwrap()[0] >= 192)
        .unwrap();
    let seal_id = seal.id().unwrap();
    let successor = seal.successor().unwrap().unwrap();
    let mut statements = Vec::new();
    for variant in 1..=256 {
        let opened = opening(&f, &seal, variant);
        if opened.id().unwrap() < seal_id {
            statements.push(TipStatement::Opening(opened));
        }
        if statements.len() == 32 {
            break;
        }
    }
    assert_eq!(statements.len(), 32);
    statements.extend([
        TipStatement::Seal(seal),
        movement(&f, "main", None, genesis),
        movement(&f, "main", Some(genesis), successor),
    ]);
    a.receive_tip_statements(&statements).await.unwrap();
    a.follow_bookmark(f.public.domain, "main").await.unwrap();
    b.receive_tip_statements(&[movement(&f, "late-bookmark", None, genesis)])
        .await
        .unwrap();
    let (synced, served) = tokio::join!(
        async {
            client.sync_tip_graph(&b).await?;
            client.close().await
        },
        server.serve_to_end(&a),
    );
    synced.unwrap();
    served.unwrap();
    assert_eq!(ids(&a).await, ids(&b).await);
    assert_eq!(
        a.inner
            .lock(crate::replica::Class::Background)
            .await
            .peer_tip(bob.public_key()),
        Some(genesis)
    );
    assert_eq!(
        b.inner
            .lock(crate::replica::Class::Background)
            .await
            .peer_tip(alice.public_key()),
        Some(successor)
    );
    assert_eq!(
        a.tip_graph(f.public.domain)
            .await
            .unwrap()
            .bookmark("late-bookmark")
            .unwrap(),
        Some(genesis)
    );
}

const LATE_DIGEST_FIRST_BYTE: u8 = 192;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn graph_handshake_verifies_dependencies_across_digest_sorted_pages() {
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "a.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "b.db", &bob).await;
    let seal = (0..256)
        .map(|sequence| seal(&f, sequence))
        .find(|seal| seal.id().unwrap()[0] >= LATE_DIGEST_FIRST_BYTE)
        .unwrap();
    let seal_id = seal.id().unwrap();
    let mut statements = vec![TipStatement::Seal(seal.clone())];
    for variant in 1..=256 {
        let opened = opening(&f, &seal, variant);
        if opened.id().unwrap() < seal_id {
            statements.push(TipStatement::Opening(opened));
        }
        if statements.len() == 33 {
            break;
        }
    }
    assert_eq!(statements.len(), 33);
    a.receive_tip_statements(&statements).await.unwrap();
    let page = a.tip_statements(None, 32).await.unwrap();
    assert!(page.iter().all(|s| matches!(s, TipStatement::Opening(_))));
    let before = b.snapshot(f.public).await.unwrap();
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    let (_left, _right) = (left.unwrap(), right.unwrap());
    assert_eq!(ids(&a).await, ids(&b).await);
    assert_eq!(b.snapshot(f.public).await.unwrap().rows, before.rows);
    drop(b);
    let b = super::revocations::open(&f, &dir, "b.db", &bob).await;
    assert_eq!(
        b.tip_graph(f.public.domain).await.unwrap().openings().len(),
        32
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn different_followed_tips_exchange_graph_union_and_refresh_peer_tips() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "a.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "b.db", &bob).await;
    let genesis = a.followed_tip().await;
    let seal = seal(&f, 0);
    let successor = seal.successor().unwrap().unwrap();
    let opened = opening_into(
        &f,
        &seal,
        f.manifest
            .verify_historic(f.publisher.public_key())
            .unwrap()
            .hash(),
    );
    let branch = opened.tip().unwrap();
    let common = [
        movement(&f, "main", None, genesis),
        TipStatement::Seal(seal),
        TipStatement::Opening(opened),
        movement(&f, "main", Some(genesis), successor),
        movement(&f, "dev", None, branch),
    ];
    for replica in [&a, &b] {
        replica.receive_tip_statements(&common).await.unwrap();
    }
    a.follow_bookmark(f.public.domain, "main").await.unwrap();
    b.follow_bookmark(f.public.domain, "dev").await.unwrap();
    a.receive_tip_statements(&[movement(&f, "release", None, successor)])
        .await
        .unwrap();
    b.receive_tip_statements(&[movement(&f, "draft", None, branch)])
        .await
        .unwrap();
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    let (_left, _right) = (left.unwrap(), right.unwrap());
    assert_ne!(a.followed_tip().await, b.followed_tip().await);
    assert_eq!(ids(&a).await, ids(&b).await);
    assert_eq!(
        a.inner
            .lock(crate::replica::Class::Background)
            .await
            .peer_tip(bob.public_key()),
        Some(branch)
    );
    assert_eq!(
        b.inner
            .lock(crate::replica::Class::Background)
            .await
            .peer_tip(alice.public_key()),
        Some(successor)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_forged_graph_record_refuses_the_handshake_without_installing_its_prefix() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "a.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "b.db", &bob).await;
    let genesis = a.followed_tip().await;
    a.receive_tip_statements(&[movement(&f, "valid", None, genesis)])
        .await
        .unwrap();
    let mut forged = movement(&f, "original", None, genesis);
    let TipStatement::Bookmark(moved) = &mut forged else {
        panic!("bookmark fixture");
    };
    moved.statement.name = "forged".into();
    let bypassing_sender_admission = a.inner.lock(crate::replica::Class::Background).await;
    bypassing_sender_admission
        .conn
        .execute(
            "INSERT INTO secure_tip_statements(digest,statement) VALUES(?,?)",
            [forged.id().unwrap().to_vec(), encode(&forged).unwrap()],
        )
        .await
        .unwrap();
    drop(bypassing_sender_admission);
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    assert!(left.is_err());
    assert!(
        right.is_err(),
        "the receiving peer verifies a record the sender stored without admission"
    );
    assert!(ids(&b).await.is_empty());
    assert!(b.snapshot(f.public).await.unwrap().rows.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_stalled_request_lane_does_not_hold_control_or_another_lane() {
    use crate::network::link::{CloseReason, Frame, Message, channels::Packet, testing};
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "lane-a.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "lane-b.db", &bob).await;
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    let (mut left, mut right) = testing::greeted((left.unwrap(), &a), (right.unwrap(), &b))
        .await
        .unwrap();
    let mut near: Vec<Box<dyn network::SessionStream>> = Vec::new();
    let mut far: Vec<Box<dyn network::SessionStream>> = Vec::new();
    for _ in 0..4 {
        let (a, b) = tokio::io::duplex(1);
        near.push(Box::new(a));
        far.push(Box::new(b));
    }
    left.attach_lanes(near).unwrap();
    let frame_overflowing_an_unread_one_byte_lane = Frame {
        channel: 2,
        through: Vec::new(),
        direction: false,
        message: Message::Channel(Packet::Data {
            generation: 0,
            bytes: vec![1; 8192],
            last: true,
        }),
    };
    left.writer
        .send(frame_overflowing_an_unread_one_byte_lane)
        .await
        .unwrap();
    left.writer
        .send(Frame {
            channel: 4,
            through: Vec::new(),
            direction: false,
            message: Message::Channel(Packet::Open { generation: 0 }),
        })
        .await
        .unwrap();
    left.writer
        .send(Frame::new(
            false,
            Message::Close {
                reason: CloseReason::Detached,
            },
        ))
        .await
        .unwrap();
    let control = rocky_platform::time::timeout(
        std::time::Duration::from_millis(500),
        right.reader.receive(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        matches!(control.message, Message::Close { .. }),
        "control is delivered while the peer reads none of the added lanes"
    );
    right.attach_lanes(far).unwrap();
    left.writer
        .send(Frame {
            channel: 3,
            through: Vec::new(),
            direction: false,
            message: Message::Channel(Packet::Open { generation: 1 }),
        })
        .await
        .unwrap();
    let mut found = false;
    let mut pushed = false;
    for _ in 0..3 {
        let frame = right.reader.receive().await.unwrap();
        found |= frame.channel == 3;
        pushed |= frame.channel == 4;
    }
    assert!(found && pushed);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn graph_reconciliation_sends_only_missing_statements_and_none_when_unchanged() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "difference-a.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "difference-b.db", &bob).await;
    let tip = a.followed_tip().await;
    let common: Vec<_> = (0..65)
        .map(|i| movement(&f, &format!("shared-{i}"), None, tip))
        .collect();
    a.receive_tip_statements(&common).await.unwrap();
    b.receive_tip_statements(&common).await.unwrap();
    a.receive_tip_statements(&[movement(&f, "only-a", None, tip)])
        .await
        .unwrap();
    b.receive_tip_statements(&[movement(&f, "only-b", None, tip)])
        .await
        .unwrap();
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    let (left, right) = (left.unwrap(), right.unwrap());
    assert_eq!((left.statements_sent, right.statements_sent), (1, 1));
    assert_eq!(ids(&a).await, ids(&b).await);
    let (mut client, mut server) = network::link::testing::requests((right, &b), (left, &a))
        .await
        .unwrap();
    let ((), served) = tokio::join!(
        async {
            client.sync_tip_graph(&b).await.unwrap();
            assert_eq!(client.sent_counts.statements, 0);
            client.close().await.unwrap();
        },
        server.serve_to_end(&a)
    );
    served.unwrap();
    assert_eq!(server.sent_counts.statements, 0);
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    assert_eq!(
        (
            left.unwrap().statements_sent,
            right.unwrap().statements_sent
        ),
        (0, 0)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn tip_history_larger_than_one_handshake_survives_reconnects_and_restarts() {
    use super::revocations::{insert, open};
    use crate::network::link::testing::{links_with_budget, requests};

    const BUDGET: usize = 24 * 1024;
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&f, &dir, "source.db", &alice).await;
    let mut b = open(&f, &dir, "behind.db", &bob).await;
    insert(&a, &f, 1, "shared after catch-up").await;
    let mut tip = a.followed_tip().await;
    let mut history = Vec::new();
    let mut statement = seal(&f, 1).into_statement();
    statement.advances.clear();
    for _ in 0..256 {
        statement.tip = tip;
        let signed = SignedSeal::sign(statement.clone(), &f.publisher).unwrap();
        tip = signed.successor().unwrap().unwrap();
        history.push(TipStatement::Seal(signed));
    }
    assert!(
        history
            .iter()
            .map(|s| encode(s).unwrap().len())
            .sum::<usize>()
            > 3 * BUDGET
    );
    a.receive_tip_statements(&history).await.unwrap();
    let expected = ids(&a).await;
    let mut progress = vec![0];
    for _ in 0..32 {
        let (dialed, accepted) = links_with_budget(
            (&b, bob.clone(), f.credentials(&bob, f.full())),
            (&a, alice.clone(), f.credentials(&alice, f.full())),
            BUDGET,
        )
        .await;
        for error in [dialed.as_ref().err(), accepted.as_ref().err()]
            .into_iter()
            .flatten()
        {
            assert!(
                matches!(error, Error::Application(cause) if cause.is::<network::link::HistoryAdvanced>()),
                "{error:?}"
            );
        }
        if let (Ok(dialed), Ok(accepted)) = (dialed, accepted) {
            assert!(progress.len() >= 4, "{progress:?}");
            assert_eq!(ids(&b).await, expected);
            let (mut client, mut server) = requests((dialed, &b), (accepted, &a)).await.unwrap();
            let ((), served) = tokio::join!(
                async {
                    client
                        .catch_up(&b, f.public, MAX_SECURE_FRAME / 2)
                        .await
                        .unwrap();
                    client.close().await.unwrap();
                },
                server.serve_to_end(&a),
            );
            served.unwrap();
            assert_eq!(
                b.snapshot(f.public).await.unwrap().rows,
                a.snapshot(f.public).await.unwrap().rows
            );
            return;
        }
        let learned = ids(&b).await;
        progress.push(learned.len());
        b.close().await;
        b = open(&f, &dir, "behind.db", &bob).await;
        assert_eq!(ids(&b).await, learned);
        if progress.len() >= 4 {
            assert!(
                progress.windows(2).all(|pair| pair[0] < pair[1]),
                "a full session must leave verified history for the next one: {progress:?}"
            );
        }
    }
    panic!("did not finish receiving the history: {progress:?}");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn both_peers_can_lack_more_than_one_session_of_tip_history() {
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[72; 32]));
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "left.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "right.db", &bob).await;
    let genesis = a.followed_tip().await;
    let mut expected = Vec::new();
    for (node, name) in [(&a, "left"), (&b, "right")] {
        let local: Vec<_> = (0..160)
            .map(|number| movement(&f, &format!("{name}-{number}"), None, genesis))
            .collect();
        node.receive_tip_statements(&local).await.unwrap();
        expected.extend(ids(node).await);
    }
    expected.sort_unstable();
    for attempt in 0..64 {
        let before = ids(&a).await.len() + ids(&b).await.len();
        let (dialed, accepted) = network::link::testing::links_with_budget(
            (&b, bob.clone(), f.credentials(&bob, f.full())),
            (&a, alice.clone(), f.credentials(&alice, f.full())),
            24 * 1024,
        )
        .await;
        let (left, right) = (ids(&a).await, ids(&b).await);
        assert!(left.len() + right.len() > before);
        if dialed.is_ok() && accepted.is_ok() {
            assert!(attempt > 1);
            assert_eq!(left, expected);
            assert_eq!(right, expected);
            return;
        }
        for result in [dialed, accepted] {
            let error = result.err().unwrap();
            assert!(
                matches!(&error, Error::Application(cause) if cause.is::<network::link::HistoryAdvanced>()),
                "{error:?}"
            );
        }
    }
    panic!("the two histories did not converge");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_full_sized_statement_fits_a_history_page() {
    use crate::replica::tips::MAX_TIP_STATEMENT_BYTES;
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "wide.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "empty.db", &bob).await;
    let mut statement = seal(&f, 1).into_statement();
    statement.advances = (0..8192_u64)
        .map(|i| {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&i.to_be_bytes());
            AuthorMark {
                author: rocky_core::WriterId::from_bytes(bytes),
                sequence: 1,
            }
        })
        .collect();
    let mut lower = 0;
    let mut upper = statement.advances.len();
    while lower < upper {
        let mid = lower + (upper - lower).div_ceil(2);
        let mut candidate = statement.clone();
        candidate.advances.truncate(mid);
        if SignedSeal::sign(candidate, &f.publisher)
            .is_ok_and(|s| TipStatement::Seal(s).id().is_ok())
        {
            lower = mid;
        } else {
            upper = mid - 1;
        }
    }
    statement.advances.truncate(lower);
    let largest = TipStatement::Seal(SignedSeal::sign(statement, &f.publisher).unwrap());
    assert!(encode(&largest).unwrap().len() > MAX_TIP_STATEMENT_BYTES - 128);
    a.receive_tip_statements(&[largest]).await.unwrap();
    let (dialed, accepted) = network::link::testing::links_with_budget(
        (&b, bob.clone(), f.credentials(&bob, f.full())),
        (&a, alice.clone(), f.credentials(&alice, f.full())),
        MAX_TIP_STATEMENT_BYTES / 2,
    )
    .await;
    for result in [dialed, accepted] {
        let error = result.err().unwrap();
        assert!(
            matches!(&error, Error::Rejected(reason) if reason == "no tip history progress"),
            "{error:?}"
        );
    }
    assert!(ids(&b).await.is_empty());
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    drop((left.unwrap(), right.unwrap()));
    assert_eq!(ids(&a).await, ids(&b).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn missing_tip_ancestry_refuses_the_handshake_instead_of_silently_truncating_history() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
    let genesis = a.followed_tip().await;
    let kept = movement(&f, "kept", None, genesis);
    let parent = seal(&f, 1);
    let child = opening(&f, &parent, 3);
    let branch = movement(&f, "branch", None, child.tip().unwrap());
    a.receive_tip_statements(&[
        kept,
        TipStatement::Seal(parent.clone()),
        TipStatement::Opening(child),
        branch,
    ])
    .await
    .unwrap();
    {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute(
                "DELETE FROM secure_tip_statements WHERE digest=?",
                [parent.id().unwrap().to_vec()],
            )
            .await
            .unwrap();
    }
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    assert!(
        matches!(left, Err(Error::Corrupt(reason)) if reason.contains("missing or cyclic dependencies"))
    );
    assert!(right.is_err());
    assert!(ids(&b).await.is_empty());
}

async fn damage(replica: &EncryptedReplica<Employees>, id: Commitment, bytes: Vec<u8>) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let changed = inner
        .conn
        .execute(
            "UPDATE secure_tip_statements SET statement=? WHERE digest=?",
            [bytes, id.to_vec()],
        )
        .await
        .unwrap();
    assert_eq!(changed, 1);
}

async fn stored_bytes(replica: &EncryptedReplica<Employees>, id: Commitment) -> Vec<u8> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let rows = inner
        .conn
        .connection()
        .rows(
            "SELECT statement FROM secure_tip_statements WHERE digest=?",
            [id.to_vec()],
        )
        .unwrap();
    match rows.first().map(Vec::as_slice) {
        Some([crate::sqlite::Value::Blob(bytes)]) => bytes.clone(),
        other => panic!("{other:?}"),
    }
}

fn damaged_forms(genuine: &TipStatement, another: &TipStatement) -> [Vec<u8>; 4] {
    let mut signature = encode(genuine).unwrap();
    *signature.last_mut().unwrap() ^= 1;
    let decoded: TipStatement = rocky_credentials::decode_bounded(&signature, 64 * 1024).unwrap();
    assert_ne!(decoded.id().unwrap(), genuine.id().unwrap());
    [vec![0; 9], Vec::new(), encode(another).unwrap(), signature]
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_damaged_statement_reaches_a_peer_intact_and_is_restored() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
    let genesis = a.followed_tip().await;
    let statements: Vec<_> = (0..5)
        .map(|i| movement(&f, &format!("new-{i}"), None, genesis))
        .collect();
    a.receive_tip_statements(&statements).await.unwrap();
    for (statement, bytes) in statements
        .iter()
        .zip(damaged_forms(&statements[3], &statements[4]))
    {
        damage(&a, statement.id().unwrap(), bytes).await;
    }
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    assert_eq!(left.unwrap().statements_sent, statements.len());
    assert_eq!(right.unwrap().statements_sent, 0);
    assert_eq!(ids(&b).await, ids(&a).await);
    for statement in &statements {
        let id = statement.id().unwrap();
        for replica in [&a, &b] {
            assert_eq!(stored_bytes(replica, id).await, encode(statement).unwrap());
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn every_page_of_stored_statements_replaces_damaged_ones() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = super::revocations::open(&f, &dir, "source.db", &PrivateKey::new()).await;
    let genesis = a.followed_tip().await;
    let mut statements = vec![
        movement(&f, "first", None, genesis),
        movement(&f, "second", None, genesis),
        movement(&f, "third", None, genesis),
    ];
    statements.sort_by_key(|statement| statement.id().unwrap());
    a.receive_tip_statements(&statements).await.unwrap();
    let wanted: Vec<_> = statements.iter().map(|s| s.id().unwrap()).collect();
    let reversed: Vec<_> = wanted.iter().rev().copied().collect();
    let encoded =
        |page: &[TipStatement]| page.iter().map(|s| encode(s).unwrap()).collect::<Vec<_>>();
    for bytes in damaged_forms(&statements[1], &statements[2]) {
        damage(&a, wanted[1], bytes.clone()).await;
        let listed = a.listed_tip_statements(&wanted).await.unwrap();
        assert_eq!(encoded(&listed), encoded(&statements));
        assert_eq!(stored_bytes(&a, wanted[1]).await, encoded(&statements)[1]);

        damage(&a, wanted[1], bytes.clone()).await;
        let mut requested = a.tip_statements_by_id(&reversed).await.unwrap();
        requested.reverse();
        assert_eq!(encoded(&requested), encoded(&statements));
        assert_eq!(stored_bytes(&a, wanted[1]).await, encoded(&statements)[1]);

        damage(&a, wanted[1], bytes).await;
        let page = a.tip_statements(None, 32).await.unwrap();
        assert_eq!(encoded(&page), encoded(&statements));
        assert_eq!(stored_bytes(&a, wanted[1]).await, encoded(&statements)[1]);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_damaged_statement_is_sent_intact_even_if_it_cannot_be_written_back() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = super::revocations::open(&f, &dir, "source.db", &PrivateKey::new()).await;
    let statement = movement(&f, "first", None, a.followed_tip().await);
    let id = statement.id().unwrap();
    a.receive_tip_statements(std::slice::from_ref(&statement))
        .await
        .unwrap();
    damage(&a, id, vec![0; 9]).await;
    let run = async |sql: &'static str| {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        inner.conn.connection().run_now(sql).unwrap();
    };
    run("CREATE TRIGGER refuse BEFORE UPDATE ON secure_tip_statements BEGIN SELECT RAISE(ABORT,'refused'); END").await;
    let sent = a.listed_tip_statements(&[id]).await.unwrap();
    assert_eq!(encode(&sent[0]).unwrap(), encode(&statement).unwrap());
    assert_eq!(stored_bytes(&a, id).await, vec![0; 9]);
    run("DROP TRIGGER refuse").await;
    a.listed_tip_statements(&[id]).await.unwrap();
    assert_eq!(stored_bytes(&a, id).await, encode(&statement).unwrap());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_damaged_statement_without_a_genuine_copy_never_leaves_the_device() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = super::revocations::open(&f, &dir, "source.db", &PrivateKey::new()).await;
    let genesis = a.followed_tip().await;
    let (held, unknown) = (
        movement(&f, "held", None, genesis),
        movement(&f, "unknown", None, genesis),
    );
    a.receive_tip_statements(std::slice::from_ref(&held))
        .await
        .unwrap();
    let (held_id, unknown_id) = (held.id().unwrap(), unknown.id().unwrap());
    {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute(
                "INSERT INTO secure_tip_statements(digest,statement) VALUES(?,x'00')",
                [unknown_id.to_vec()],
            )
            .await
            .unwrap();
    }
    for bytes in damaged_forms(&unknown, &held) {
        damage(&a, unknown_id, bytes.clone()).await;
        for refused in [
            a.listed_tip_statements(&[unknown_id]).await,
            a.tip_statements_by_id(&[held_id, unknown_id]).await,
            a.tip_statements(None, 32).await,
        ] {
            assert!(matches!(refused, Err(Error::Corrupt(_))), "{refused:?}");
        }
        assert_eq!(stored_bytes(&a, unknown_id).await, bytes);
        assert_eq!(a.tip_statements_by_id(&[held_id]).await.unwrap().len(), 1);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_handshake_reads_only_the_statements_the_peer_lacks() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
    let genesis = a.followed_tip().await;
    let shared: Vec<_> = (0..80)
        .map(|i| movement(&f, &format!("shared-{i}"), None, genesis))
        .collect();
    for replica in [&a, &b] {
        replica.receive_tip_statements(&shared).await.unwrap();
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute("UPDATE secure_tip_statements SET statement=x'00'", ())
            .await
            .unwrap();
    }
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    drop((left.unwrap(), right.unwrap()));
    a.receive_tip_statements(&[movement(&f, "new", None, genesis)])
        .await
        .unwrap();
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    assert_eq!(left.unwrap().statements_sent, 1);
    assert_eq!(right.unwrap().statements_sent, 0);
    let graph = b.tip_graph(f.public.domain).await.unwrap();
    assert_eq!(graph.bookmark("new").unwrap(), Some(genesis));
    assert_eq!(graph.moves().len(), shared.len() + 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_interrupted_history_commit_keeps_the_previous_step_across_reopen() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
    let tip = a.followed_tip().await;
    let records: Vec<_> = (0..2001)
        .map(|i| movement(&f, &format!("step-{i}"), None, tip))
        .collect();
    a.receive_tip_statements(&records).await.unwrap();
    b.inner.lock(crate::replica::Class::Background).await.conn.execute(
        "CREATE TEMP TRIGGER stop_between_steps BEFORE INSERT ON secure_tip_statements WHEN (SELECT count(*) FROM secure_tip_statements) >= 2000 BEGIN SELECT RAISE(ABORT,'cut after a committed step'); END",()
    ).await.unwrap();
    let (_, failed) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    assert!(failed.is_err());
    b.close().await;
    let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
    let saved = ids(&b).await.len();
    assert!((1..=2000).contains(&saved));
    let (sent, received) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    assert_eq!(sent.unwrap().statements_sent, records.len() - saved);
    received.unwrap();
    assert_eq!(ids(&b).await, ids(&a).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_bookmark_only_prefix_signals_publication_once_after_commit() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = super::revocations::open(&f, &dir, "prefix.db", &PrivateKey::new()).await;
    let mut changes = a.observe_public_tip_inserts().await;
    let membership = a.observe_membership().await;
    let tip = a.followed_tip().await;
    let records = [movement(&f, "prefix", None, tip)];
    assert_eq!(a.receive_tip_statements(&records).await.unwrap(), 1);
    assert!(changes.has_changed().unwrap());
    assert!(!membership.has_changed().unwrap());
    changes.borrow_and_update();
    assert_eq!(ids(&a).await, [records[0].id().unwrap()]);
    assert_eq!(a.receive_tip_statements(&records).await.unwrap(), 0);
    assert!(!changes.has_changed().unwrap());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn ordered_fallback_decodes_only_the_outgoing_prefix() {
    use crate::replica::tips::LISTED_BYTES;
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
    let tip = a.followed_tip().await;
    let history: Vec<_> = (0..4097)
        .map(|i| movement(&f, &format!("entry-{i}"), None, tip))
        .collect();
    a.receive_tip_statements(&history).await.unwrap();
    LISTED_BYTES.set(0);
    let (dialed, accepted) = network::link::testing::links_with_budget(
        (&b, bob.clone(), f.credentials(&bob, f.full())),
        (&a, alice.clone(), f.credentials(&alice, f.full())),
        24 * 1024,
    )
    .await;
    for result in [dialed, accepted] {
        assert!(
            matches!(result, Err(Error::Application(cause)) if cause.is::<network::link::HistoryAdvanced>())
        );
    }
    let decoded = LISTED_BYTES.get();
    let mut sent = 0;
    let mut after = None;
    loop {
        let page = b.tip_statements(after, 32).await.unwrap();
        if page.is_empty() {
            break;
        }
        for item in page {
            after = Some(item.id().unwrap());
            sent += encode(&item).unwrap().len();
        }
    }
    assert!(sent > 0);
    assert!(decoded <= sent, "decoded {decoded} bytes to send {sent}");
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(start_paused = true)]
async fn slow_admission_keeps_history_across_consecutive_deadlines() {
    use crate::network::link::Link;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
    let mut statement = seal(&f, 1).into_statement();
    statement.advances = (1..=48)
        .map(|writer| AuthorMark {
            author: rocky_core::WriterId::from_bytes([writer; 32]),
            sequence: 1,
        })
        .collect();
    let history: Vec<_> = (1..=4097)
        .map(|sequence| {
            statement.advances[0].sequence = sequence;
            TipStatement::Seal(SignedSeal::sign(statement.clone(), &f.publisher).unwrap())
        })
        .collect();
    let bytes = history[..4096]
        .iter()
        .map(|record| encode(record).unwrap().len())
        .sum::<usize>();
    assert!((6 * 1024 * 1024..MAX_SECURE_BYTES / 2).contains(&bytes));
    a.receive_tip_statements(&history).await.unwrap();
    let mut held = 0;
    for _ in 0..2 {
        let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
        let (near, source) = tokio::io::duplex(8192);
        let (far, target) = tokio::io::duplex(8192);
        let (mut from_a, mut to_a) = tokio::io::split(source);
        let (mut from_b, mut to_b) = tokio::io::split(target);
        let transfer = async {
            let mut chunk = [0; 8192];
            while let Ok(n) = from_a.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                tokio::time::advance(std::time::Duration::from_secs_f64(
                    n as f64 / (24.0 * 1024.0),
                ))
                .await;
                if to_b.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
            }
            std::future::pending::<()>().await
        };
        let reverse = async {
            let _ = tokio::io::copy(&mut from_b, &mut to_a).await;
            std::future::pending::<()>().await
        };
        let attempts = async {
            tokio::join!(
                Link::open(
                    near,
                    &a,
                    alice.clone(),
                    f.credentials(&alice, f.full()),
                    None
                ),
                Link::open(
                    far,
                    &b,
                    bob.clone(),
                    f.credentials(&bob, f.full()),
                    Some(PeerId::of(alice.public_key()))
                ),
            )
        };
        tokio::select! {
            (_, received) = attempts => {
                let error = received.err().expect("the history exceeds the deadline");
                assert!(error.to_string().contains("link admission timeout"), "{error}");
            }
            () = transfer => unreachable!(),
            () = reverse => unreachable!(),
        }
        b.close().await;
        let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
        let current = ids(&b).await.len();
        assert!(
            current > held,
            "a deadline left the same {held} statements on disk"
        );
        assert!(current < history.len());
        held = current;
        b.close().await;
    }
    let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
    let (sent, received) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    assert_eq!(sent.unwrap().statements_sent, history.len() - held);
    received.unwrap();
    assert_eq!(ids(&a).await, ids(&b).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn ordering_one_new_checkpoint_listing_visits_only_that_record() {
    use crate::replica::tips::ORDER_VISITS;
    use rocky_credentials::{
        CHECKPOINT_RECORD_FORMAT, CheckpointRecordStatement, SignedCheckpointRecord,
    };
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
    let tip = a.followed_tip().await;
    let parent = seal(&f, 1);
    let sealed = parent.id().unwrap();
    let mut shared = vec![TipStatement::Seal(parent)];
    let mut previous = 1;
    let mut visits = Vec::new();
    for count in [100, 10_000] {
        shared.extend((previous..count).map(|i| movement(&f, &format!("entry-{i}"), None, tip)));
        for replica in [&a, &b] {
            replica.receive_tip_statements(&shared).await.unwrap();
        }
        let listing = SignedCheckpointRecord::sign(
            CheckpointRecordStatement {
                format: CHECKPOINT_RECORD_FORMAT,
                scope: f.public.domain,
                seal: sealed,
                table: f.public,
                checkpoint: [visits.len() as u8; 32],
                signer: alice.public_key(),
                rows: 1,
            },
            &f.publisher,
        )
        .unwrap();
        let id = listing.id().unwrap();
        a.receive_tip_statements(&[TipStatement::Checkpoint(Box::new(listing))])
            .await
            .unwrap();
        ORDER_VISITS.set(0);
        let (sent, received) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
        assert_eq!(sent.unwrap().statements_sent, 1);
        assert_eq!(received.unwrap().statements_sent, 0);
        visits.push(ORDER_VISITS.get());
        assert_eq!(b.tip_statements_by_id(&[id]).await.unwrap().len(), 1);
        shared.clear();
        previous = count + 1;
    }
    assert_eq!(visits, [1, 1]);
}

fn straight_batch(
    f: &Fixture,
    mut tip: rocky_core::TipId,
    start: u64,
    count: u64,
) -> Vec<TipStatement> {
    let mut statements = Vec::new();
    for sequence in start..start + count {
        let mut body = seal(f, sequence).into_statement();
        body.tip = tip;
        let signed = SignedSeal::sign(body, &f.publisher).unwrap();
        tip = signed.successor().unwrap().unwrap();
        statements.push(TipStatement::Seal(signed));
    }
    statements
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_existing_link_checks_both_directions_in_path_order() {
    use rocky_credentials::testing::{measure_history, take_history_work};
    let mut measurements = Vec::new();
    for push in [false, true] {
        for count in [64, 128] {
            let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
            let dir = Scratch::new().await;
            let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
            let a = super::revocations::open(&f, &dir, "refresh-a.db", &alice).await;
            let b = super::revocations::open(&f, &dir, "refresh-b.db", &bob).await;
            let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
            let (mut client, mut server) =
                crate::network::link::testing::requests((right.unwrap(), &b), (left.unwrap(), &a))
                    .await
                    .unwrap();
            let (sender, receiver) = if push { (&b, &a) } else { (&a, &b) };
            let batch = straight_batch(&f, sender.followed_tip().await, 1, count);
            let last = rocky_core::TipId(batch.last().unwrap().id().unwrap());
            sender.receive_tip_statements(&batch).await.unwrap();
            measure_history();
            let (synced, served) = tokio::join!(
                async {
                    client.sync_tip_graph(&b).await?;
                    client.close().await
                },
                server.serve_to_end(&a),
            );
            synced.unwrap();
            served.unwrap();
            let work = take_history_work();
            assert_eq!(ids(&a).await, ids(&b).await);
            let next = straight_batch(&f, last, count + 1, 1);
            measure_history();
            receiver.receive_tip_statements(&next).await.unwrap();
            let single = take_history_work();
            println!(
                "history-r11 push={push} seals={count} checks={} folds={} single={}",
                work.seal_checks, work.frontier_folds, single.frontier_folds
            );
            assert_eq!(work.seal_checks, count as usize * 2);
            assert_eq!(single.seal_checks, 2);
            measurements.push((count, work, single));
        }
    }
    for (count, work, single) in measurements {
        assert!(work.frontier_folds <= count as usize * 2);
        assert!(single.frontier_folds <= 2);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_racing_batch_filters_duplicates_and_rechecks_invalid_advances() {
    use rocky_credentials::testing::{measure_history, take_history_work};
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
    let dir = Scratch::new().await;
    let replica = super::revocations::open(&f, &dir, "batch.db", &PrivateKey::new()).await;
    let genesis = replica.followed_tip().await;
    let mut batch = straight_batch(&f, genesis, 1, 96);
    let parent = batch[0].clone();
    let last = rocky_core::TipId(batch[95].id().unwrap());
    batch.push(batch[63].clone());
    batch.sort_by_key(|statement| statement.id().unwrap());
    let preview = replica.preview_tip_statements(&batch).await.unwrap();
    replica.receive_tip_statements(&[parent]).await.unwrap();
    measure_history();
    assert_eq!(replica.publish_tip_candidate(preview).await.unwrap(), 95);
    let work = take_history_work();
    println!(
        "history-r11 refreshed checks={} folds={}",
        work.seal_checks, work.frontier_folds
    );
    assert_eq!(work.seal_checks, 97 + 95);
    assert!(work.frontier_folds <= 4 * 97);
    let before = ids(&replica).await;
    let mut regression = straight_batch(&f, last, 95, 2);
    regression.reverse();
    assert!(replica.receive_tip_statements(&regression).await.is_err());
    assert_eq!(ids(&replica).await, before);
    let added = straight_batch(&f, last, 97, 1);
    measure_history();
    assert_eq!(replica.receive_tip_statements(&added).await.unwrap(), 1);
    assert_eq!(take_history_work().frontier_folds, 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_two_more_seals_on_an_existing_link_ignore_the_shared_prefix() {
    use rocky_credentials::testing::{measure_history, take_history_work};
    let mut folds = Vec::new();
    for shared in [256, 512] {
        let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
        let dir = Scratch::new().await;
        let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
        let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
        let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
        let batch = straight_batch(&f, a.followed_tip().await, 1, shared + 2);
        let (prefix, added) = batch.split_at(shared as usize);
        for replica in [&a, &b] {
            replica.receive_tip_statements(prefix).await.unwrap();
        }
        let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
        let (mut client, mut server) =
            crate::network::link::testing::requests((right.unwrap(), &b), (left.unwrap(), &a))
                .await
                .unwrap();
        a.receive_tip_statements(added).await.unwrap();
        measure_history();
        let (synced, served) = tokio::join!(
            async {
                client.sync_tip_graph(&b).await?;
                client.close().await
            },
            server.serve_to_end(&a),
        );
        synced.unwrap();
        served.unwrap();
        let work = take_history_work();
        println!("history-h4 existing shared={shared} new=2 {work:?}");
        assert_eq!(ids(&a).await, ids(&b).await);
        assert_eq!(work.seal_checks, 4);
        folds.push(work.frontier_folds);
    }
    assert_eq!(folds, [2, 2]);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_chunked_handshake_folds_only_the_received_seals() {
    use rocky_credentials::testing::{measure_history, take_history_work};
    let mut folds = Vec::new();
    for added in [200, 400] {
        let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
        let dir = Scratch::new().await;
        let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
        let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
        let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
        let batch = straight_batch(&f, a.followed_tip().await, 1, 100 + added);
        a.receive_tip_statements(&batch).await.unwrap();
        b.receive_tip_statements(&batch[..100]).await.unwrap();
        measure_history();
        let (sent, received) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
        let work = take_history_work();
        println!("history-h4 handshake shared=100 new={added} {work:?}");
        assert_eq!(sent.unwrap().statements_sent, added as usize);
        received.unwrap();
        assert_eq!(ids(&a).await, ids(&b).await);
        assert_eq!(work.seal_checks, 2 * added as usize);
        assert_eq!(work.graph_copies, 1);
        folds.push(work.frontier_folds);
    }
    assert_eq!(folds, [200, 400]);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_overlapping_batch_keeps_the_checked_parent() {
    use rocky_credentials::testing::{measure_history, take_history_work};
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
    let dir = Scratch::new().await;
    let replica = super::revocations::open(&f, &dir, "batch.db", &PrivateKey::new()).await;
    let batch = straight_batch(&f, replica.followed_tip().await, 1, 257);
    replica.receive_tip_statements(&batch[..256]).await.unwrap();
    measure_history();
    assert_eq!(
        replica.receive_tip_statements(&batch[255..]).await.unwrap(),
        1
    );
    let work = take_history_work();
    println!("history-h4 overlap shared=256 new=1 {work:?}");
    assert_eq!(ids(&replica).await.len(), batch.len());
    assert_eq!(work.graph_copies, 1);
    assert_eq!(work.frontier_folds, 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_one_late_seal_after_a_long_catch_up_does_not_walk_it() {
    use rocky_credentials::testing::{measure_history, take_history_work};
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    for shared in [256_usize, 512] {
        let name = format!("late-{shared}.db");
        let mut replica = super::revocations::open(&f, &dir, &name, &key).await;
        let batch = straight_batch(&f, replica.followed_tip().await, 1, shared as u64);
        replica.receive_tip_statements(&batch).await.unwrap();
        for reopened in [false, true] {
            if reopened {
                drop(replica);
                replica = super::revocations::open(&f, &dir, &name, &key).await;
            }
            let behind = if reopened { 3 } else { 2 };
            let parent = rocky_core::TipId(batch[shared - behind].id().unwrap());
            let late = straight_batch(&f, parent, 2 * shared as u64, 1);
            measure_history();
            assert_eq!(replica.receive_tip_statements(&late).await.unwrap(), 1);
            let work = take_history_work();
            println!("history-late shared={shared} reopened={reopened} {work:?}");
            assert!(work.frontier_folds <= 64, "{work:?}");
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_reversed_forks_reuse_each_checked_parent_and_keep_its_marks() {
    use rocky_credentials::testing::{measure_history, take_history_work};
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
    let dir = Scratch::new().await;
    let replica = super::revocations::open(&f, &dir, "forks.db", &PrivateKey::new()).await;
    let prefix = straight_batch(&f, replica.followed_tip().await, 1, 96);
    replica.receive_tip_statements(&prefix).await.unwrap();
    let earlier = rocky_core::TipId(prefix[31].id().unwrap());
    let last = rocky_core::TipId(prefix[95].id().unwrap());
    let mut batch = straight_batch(&f, last, 97, 64);
    for start in [40, 50, 60] {
        batch.extend(straight_batch(&f, earlier, start, 8));
    }
    batch.reverse();
    measure_history();
    assert_eq!(
        replica.receive_tip_statements(&batch).await.unwrap(),
        batch.len()
    );
    let work = take_history_work();
    println!("history-h4 forks shared=96 new={} {work:?}", batch.len());
    assert_eq!(work.seal_checks, 2 * batch.len());
    assert!(work.frontier_folds <= 32 + batch.len());
    let before = ids(&replica).await;
    for (parent, regressed) in [(earlier, 31), (last, 95)] {
        let mut invalid = straight_batch(&f, parent, regressed, 2);
        invalid.reverse();
        assert!(replica.receive_tip_statements(&invalid).await.is_err());
        assert_eq!(ids(&replica).await, before);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_an_inspected_preview_with_duplicates_keeps_the_base_index() {
    use rocky_credentials::testing::{measure_history, take_history_work};
    let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
    let dir = Scratch::new().await;
    let replica = super::revocations::open(&f, &dir, "preview.db", &PrivateKey::new()).await;
    let batch = straight_batch(&f, replica.followed_tip().await, 1, 130);
    replica.receive_tip_statements(&batch[..128]).await.unwrap();
    let preview = replica.preview_tip_statements(&batch[127..]).await.unwrap();
    let last = rocky_core::TipId(batch[129].id().unwrap());
    let graph = preview.graph(f.public.domain).unwrap();
    assert_eq!(graph.seals().len(), 131);
    graph.schema_any(last).unwrap();
    measure_history();
    assert_eq!(replica.publish_tip_candidate(preview).await.unwrap(), 2);
    let work = take_history_work();
    println!("history-h4 preview shared=128 new=2 {work:?}");
    assert_eq!(work.frontier_folds, 2);
    assert_eq!(work.seal_checks, 5);
    assert_eq!(ids(&replica).await.len(), batch.len());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn unchanged_comparisons_do_not_visit_old_statement_ids() {
    use crate::replica::tips::{LISTED_IDS, TOKEN_IDS};
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
    let tip = a.followed_tip().await;
    let mut previous = 0;
    let mut visits = Vec::new();
    for count in [10, 1_000, 10_000] {
        let added: Vec<_> = (previous..count)
            .map(|index| movement(&f, &format!("entry-{index}"), None, tip))
            .collect();
        for replica in [&a, &b] {
            assert_eq!(
                replica.receive_tip_statements(&added).await.unwrap(),
                count - previous
            );
        }
        for pass in 0..2 {
            LISTED_IDS.set(0);
            TOKEN_IDS.set(0);
            let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
            assert_eq!(left.unwrap().statements_sent, 0);
            assert_eq!(right.unwrap().statements_sent, 0);
            crate::network::link::scope_token(&a, f.public)
                .await
                .unwrap();
            if pass == 1 {
                visits.push((LISTED_IDS.get(), TOKEN_IDS.get()));
            }
        }
        previous = count;
    }
    assert_eq!(visits, [(0, 0); 3]);
    a.close().await;
    b.close().await;
    let a = super::revocations::open(&f, &dir, "source.db", &alice).await;
    let b = super::revocations::open(&f, &dir, "target.db", &bob).await;
    LISTED_IDS.set(0);
    TOKEN_IDS.set(0);
    let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
    assert_eq!(left.unwrap().statements_sent, 0);
    assert_eq!(right.unwrap().statements_sent, 0);
    assert_eq!((LISTED_IDS.get(), TOKEN_IDS.get()), (0, 0));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn comparison_roots_follow_only_committed_public_records_and_writes() {
    async fn stored(replica: &EncryptedReplica<Employees>) -> Vec<Vec<rocky_core::SqlValue>> {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        crate::storage::rows(
            &inner.conn,
            "SELECT scope,entries,digest FROM secure_sync_roots ORDER BY scope",
        )
        .await
        .unwrap()
    }
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let mut a = super::revocations::open(&f, &dir, "roots.db", &key).await;
    let addition = [movement(&f, "first", None, a.followed_tip().await)];
    let empty = stored(&a).await;
    a.fail_publication_after(3).await;
    assert!(a.receive_tip_statements(&addition).await.is_err());
    assert_eq!(stored(&a).await, empty);
    assert_eq!(a.receive_tip_statements(&addition).await.unwrap(), 1);
    let listed = stored(&a).await;
    assert_ne!(listed, empty);
    assert_eq!(a.receive_tip_statements(&addition).await.unwrap(), 0);
    assert_eq!(stored(&a).await, listed);
    use crate::replica::sync_roots::{CHANGES, RECOUNTED, ROOT_ROWS};
    CHANGES.set(0);
    RECOUNTED.set(0);
    ROOT_ROWS.set(0);
    let frame = super::revocations::insert(&a, &f, 1, "one").await;
    assert_eq!(RECOUNTED.get(), 0);
    assert!((1..=3).contains(&CHANGES.get()));
    assert_eq!(ROOT_ROWS.get(), 1);
    let written = stored(&a).await;
    assert_ne!(written, listed);
    assert_eq!(a.receive(frame).await.unwrap(), ReceiveStatus::Duplicate);
    assert_eq!(stored(&a).await, written);
    for damage in [
        &["UPDATE secure_sync_roots SET digest=zeroblob(32)"][..],
        &["DELETE FROM secure_sync_roots"],
        &[
            "DELETE FROM secure_sync_stamps",
            "DELETE FROM secure_sync_roots",
        ],
    ] {
        for statement in damage {
            a.inner
                .lock(crate::replica::Class::Background)
                .await
                .conn
                .execute(*statement, ())
                .await
                .unwrap();
        }
        a.close().await;
        a = super::revocations::open(&f, &dir, "roots.db", &key).await;
        assert_eq!(stored(&a).await, written);
    }
}

mod comparison;
mod late_reply;
