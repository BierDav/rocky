use super::*;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_to_a_removed_table_applies_once_its_path_returns() {
    round_trip(false).await;
    round_trip(true).await;
}

async fn round_trip(removed: bool) {
    let lineage = Lineage::pinned(131);
    let dir = Scratch::new().await;
    let identity = PrivateKey::from_bytes(&[132; 32]);
    let keys = [133, 134].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let path = dir.path().join("alice.db");
    let mut alice = lineage
        .open_certified(&path, (&identity, &keys[0]), 3, Some(lineage.projection(3)))
        .await
        .unwrap();
    let dave = lineage
        .open(
            &dir.path().join("dave.db"),
            &keys[1],
            3,
            Some(lineage.projection(3)),
        )
        .await
        .unwrap();
    follow_main(&lineage, &alice).await;
    crate::tests::exchange_graphs(&alice, &dave, lineage.domain).await;
    identity_insert(
        &session(&dave).await,
        "INSERT INTO tags(key,label) VALUES('late','restored')",
        vec![],
    )
    .await
    .unwrap();
    let frames = super::super::switches::authored(&dave, &keys[1]).await;
    assert_eq!(frames.len(), 1);
    let frame = &frames[0];
    let op = frame.operation().unwrap();
    let author = op.header.extensions.author(&op.header.public_key).unwrap();
    assert_eq!(
        (op.header.seq_num, op.header.extensions.author_sequence),
        (0, 0)
    );
    if removed {
        alice.receive(frame.clone()).await.unwrap();
        assert_eq!(scalar(&alice, "SELECT count(*) FROM tags").await, 1);
    }
    let first = super::super::super::compaction::sign_seal(
        &lineage,
        alice.followed_tip().await,
        vec![rocky_credentials::AuthorMark {
            author,
            sequence: 0,
        }],
    );
    let first_id = first.id().unwrap();
    let next = first.successor().unwrap().unwrap();
    let from = alice.followed_tip().await;
    alice
        .publish_tip_statements(&[
            TipStatement::Seal(first),
            bookmark(&lineage, Some(from), next),
        ])
        .await
        .unwrap();
    alice
        .publish_tip_statements(&open_dev(&lineage, first_id, 4))
        .await
        .unwrap();
    alice.follow_bookmark(lineage.domain, "dev").await.unwrap();
    lineage.install_required(&alice).await;
    let dev = alice
        .tip_graph(lineage.domain)
        .await
        .unwrap()
        .bookmark("dev")
        .unwrap()
        .unwrap();
    let security = || retaining_tags(&lineage, &identity, &keys[0]);
    alice
        .switch_schema(
            dev,
            lineage.app(4),
            crate::SchemaConfig {
                security: security(),
                tables: Some(lineage.projection(4)),
            },
        )
        .await
        .unwrap();
    let scope = lineage.scope("tags");
    if !removed {
        alice.receive(frame.clone()).await.unwrap();
    }
    drop(alice);
    alice = lineage.open_with(&path, security(), 4, None).await.unwrap();
    alice.audit(lineage.scope("items")).await.unwrap();
    if removed {
        let revoked = crate::tests::compaction::revoked_signers::node_revocation(
            &lineage,
            &keys[1],
            rocky_credentials::RevocationMode::Lost,
            Vec::new(),
        );
        alice.learn_revocations(&revoked).await.unwrap();
    }
    follow(&lineage, &alice, (&identity, &keys[0]), "main", 3).await;
    let restored = vec![vec![text("late"), text("restored")]];
    assert_eq!(select(&alice, "SELECT key,label FROM tags").await, restored);
    alice.rebuild_projection(scope).await.unwrap();
    alice.audit(scope).await.unwrap();
    if !removed {
        alice.receive(frame.clone()).await.unwrap();
    }
    assert_eq!(
        select(&alice, "SELECT key,label FROM tags").await,
        restored,
        "a duplicate changes nothing"
    );
    drop(alice);
    let alice = lineage
        .open_certified(&path, (&identity, &keys[0]), 3, None)
        .await
        .unwrap();
    alice.audit(scope).await.unwrap();
    assert_eq!(select(&alice, "SELECT key,label FROM tags").await, restored);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_returning_table_keeps_both_answers_of_a_shared_seal() {
    use crate::tests::compaction::open;
    use rocky_core::replay::{DropReason, TransactionOutcome};
    let lineage = Lineage::pinned(141);
    let dir = Scratch::new().await;
    let [
        identity,
        alice_key,
        main_key,
        first_key,
        second_key,
        offline_key,
    ] = [142, 143, 144, 145, 146, 147].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let path = dir.path().join("alice.db");
    let alice = lineage
        .open_certified(
            &path,
            (&identity, &alice_key),
            3,
            Some(lineage.projection(3)),
        )
        .await
        .unwrap();
    let main = open(&lineage, &dir, "main", &main_key).await;
    let mut writes = Vec::new();
    for (label, key) in [
        ("offline", &offline_key),
        ("first", &first_key),
        ("second", &second_key),
    ] {
        let writer = open(&lineage, &dir, label, key).await;
        follow_main(&lineage, &writer).await;
        let commit = identity_insert(
            &session(&writer).await,
            "INSERT INTO tags(key,label) VALUES('t',?)",
            vec![text(label)],
        )
        .await
        .unwrap()
        .committed
        .unwrap();
        writes.push((writer.transaction_of(commit.handle), commit.frames));
    }
    for reader in [&alice, &main] {
        follow_main(&lineage, reader).await;
        for (_, frames) in &writes[1..] {
            for result in reader.receive_all(frames.clone()).await {
                result.unwrap();
            }
        }
    }
    let shared = seal(&lineage, &alice).await.id().unwrap();
    crate::tests::exchange_graphs(&alice, &main, lineage.domain).await;
    let applied = Some(TransactionOutcome::Applied { sealed: true });
    let dropped = Some(TransactionOutcome::Dropped {
        reason: DropReason::Constraint,
        sealed: true,
    });
    for reader in [&alice, &main] {
        reader.finalize_path(lineage.domain).await.unwrap();
        assert_eq!(
            reader.transaction_outcome(writes[1].0).await.unwrap(),
            applied
        );
        assert_eq!(
            reader.transaction_outcome(writes[2].0).await.unwrap(),
            dropped
        );
    }
    alice
        .publish_tip_statements(&open_dev(&lineage, shared, 4))
        .await
        .unwrap();
    alice.follow_bookmark(lineage.domain, "dev").await.unwrap();
    lineage.install_required(&alice).await;
    let dev = alice
        .tip_graph(lineage.domain)
        .await
        .unwrap()
        .bookmark("dev")
        .unwrap()
        .unwrap();
    let security = || retaining_tags(&lineage, &identity, &alice_key);
    alice
        .switch_schema(
            dev,
            lineage.app(4),
            crate::SchemaConfig {
                security: security(),
                tables: Some(lineage.projection(4)),
            },
        )
        .await
        .unwrap();
    drop(alice);
    let alice = lineage.open_with(&path, security(), 4, None).await.unwrap();
    assert_eq!(
        alice.transaction_outcome(writes[1].0).await.unwrap(),
        applied
    );
    assert_eq!(
        alice.transaction_outcome(writes[2].0).await.unwrap(),
        dropped
    );
    follow(&lineage, &alice, (&identity, &alice_key), "main", 3).await;
    assert_eq!(
        alice.transaction_outcome(writes[1].0).await.unwrap(),
        applied
    );
    assert_eq!(
        alice.transaction_outcome(writes[2].0).await.unwrap(),
        dropped
    );
    for reader in [&alice, &main] {
        for result in reader.receive_all(writes[0].1.clone()).await {
            result.unwrap();
        }
        assert_eq!(
            select(reader, "SELECT label FROM tags").await,
            vec![vec![text("first")]]
        );
        assert_eq!(
            reader.transaction_outcome(writes[1].0).await.unwrap(),
            applied
        );
        assert_eq!(
            reader.transaction_outcome(writes[2].0).await.unwrap(),
            dropped
        );
        reader.audit(lineage.scope("tags")).await.unwrap();
    }
}

fn retaining_tags(lineage: &Lineage, identity: &PrivateKey, key: &PrivateKey) -> SecureConfig {
    let mut config = lineage.config(4, key);
    let reader_authority_kept_past_the_table_removal = lineage.certified(3, identity, key);
    config.credentials = reader_authority_kept_past_the_table_removal;
    config.manifest = lineage.manifest(3);
    config
        .keys
        .push(crate::KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]));
    config
}
