use super::*;
use crate::tests::revocations::{insert, open};
use crate::{
    network::link::PublicationView,
    replica::sync_roots::{CHANGES, RECOUNTED, ROOT_ROWS},
};

fn view(f: &Fixture, node: &PrivateKey, grants: Vec<ResourceGrant>) -> PublicationView {
    let chain = f.credentials(node, grants);
    PublicationView::new(
        node.public_key(),
        chain.clone(),
        chain.expires(),
        [f.public].into_iter(),
        [1; 32],
    )
    .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pair_view_recounts_reports_rights_expiry_and_only_proved_scope_writes() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob, other) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = EncryptedReplica::open(
        dir.path().join("view.db"),
        f.app(),
        f.config(&alice, f.full(), &[f.public, f.private]),
    )
    .await
    .unwrap();
    let public = f
        .full()
        .into_iter()
        .filter(|grant| grant.scope == f.public)
        .collect::<Vec<_>>();
    let peer = bob.public_key();
    let credentials = f.credentials(&bob, public.clone());
    let pair = view(&f, &bob, public);
    let initial = pair.check_full(&a).await.unwrap();
    let token = network::link::scope_token(&a, f.public).await.unwrap();
    a.author(
        [9; 32],
        vec![change(f.private, 9, None, Some(f.app().salary("100")))],
        vec![],
    )
    .await
    .unwrap();
    assert_eq!(pair.check_full(&a).await, Some(initial));
    assert_eq!(
        network::link::scope_token(&a, f.public).await.unwrap(),
        token
    );
    let hidden = view(&f, &bob, vec![f.full().remove(1)]);
    assert!(hidden.check_full(&a).await.is_none());
    let custody = view(&f, &bob, vec![grant(f.public, &[Right::Custody], &[])]);
    assert_ne!(custody.check_full(&a).await.unwrap(), initial);
    insert(&a, &f, 1, "one").await;
    let written = pair.check_full(&a).await.unwrap();
    assert_ne!(written, initial);
    let mut report = a.frontier(f.public).await.unwrap();
    let complete = report.clone();
    report.logs[0].applied = 0;
    a.acknowledge_frontier(peer, &credentials, &report)
        .await
        .unwrap();
    let held = pair.check_full(&a).await.unwrap();
    assert_ne!(held, written);
    a.acknowledge_frontier(peer, &credentials, &complete)
        .await
        .unwrap();
    let applied = pair.check_full(&a).await.unwrap();
    assert_ne!(applied, held);
    a.acknowledge_frontier(
        other.public_key(),
        &f.credentials(&other, f.full()),
        &complete,
    )
    .await
    .unwrap();
    assert_eq!(pair.check_full(&a).await, Some(applied));
    a.install_key_epoch(KeyMaterial::new(f.public, 2, [77; 32]))
        .await
        .unwrap();
    let rotated = pair.check_full(&a).await.unwrap();
    assert_ne!(rotated, applied);
    crate::CLOCK_SKEW.set(credentials.expires() - now().unwrap());
    assert!(pair.check_full(&a).await.is_none());
    crate::CLOCK_SKEW.set(0);
    assert_eq!(pair.check_full(&a).await, Some(rotated));
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute("UPDATE secure_sync_roots SET lanes=zeroblob(2048)", ())
        .await
        .unwrap();
    assert_eq!(pair.check_full(&a).await, Some(rotated));
    a.merge_restoration_for_test(f.public, (-1, None))
        .await
        .unwrap();
    assert!(pair.check_full(&a).await.is_none());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pair_view_distinguishes_signed_heads_at_equal_positions_and_restored_backups() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let pair = view(&f, &bob, f.full());
    let a = open(&f, &dir, "a.db", &alice).await;
    let empty = pair.check_full(&a).await.unwrap();
    a.close().await;
    rocky_platform::fs::copy(dir.path().join("a.db"), dir.path().join("backup.db")).unwrap();
    let a = open(&f, &dir, "a.db", &alice).await;
    let fork = open(&f, &dir, "fork.db", &alice).await;
    insert(&a, &f, 1, "one").await;
    insert(&fork, &f, 1, "two").await;
    assert_eq!(
        a.frontier(f.public).await.unwrap(),
        fork.frontier(f.public).await.unwrap()
    );
    let original = pair.check_full(&a).await.unwrap();
    let other = pair.check_full(&fork).await.unwrap();
    assert_ne!(original, other);
    let restored = open(&f, &dir, "backup.db", &alice).await;
    assert_ne!(original, empty);
    assert_eq!(pair.check_full(&restored).await, Some(empty));
    let frame = insert(&a, &f, 2, "void").await;
    let target = open(&f, &dir, "void.db", &PrivateKey::new()).await;
    let before = pair.check_full(&target).await.unwrap();
    let signed = SignedVoid::sign(&alice, vec![frame.header_bytes().to_vec()]).unwrap();
    for received in target.receive_voids(&[signed]).await {
        received.unwrap();
    }
    assert_ne!(pair.check_full(&target).await.unwrap(), before);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pair_view_counts_only_changed_leaves_and_preserves_a_relisted_base() {
    const STATEMENTS_IN_ONE_HISTORY_COMMIT: usize = 2_000;
    use rocky_credentials::{
        CHECKPOINT_RECORD_FORMAT, CheckpointRecordStatement, SignedCheckpointRecord,
    };
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&f, &dir, "a.db", &alice).await;
    let pair = view(&f, &bob, f.full());
    let tip = a.followed_tip().await;
    let mut previous = 0;
    for count in [10, 1_000, 10_000] {
        let added = (previous..count)
            .map(|i| movement(&f, &format!("mark-{i}"), None, tip))
            .collect::<Vec<_>>();
        let before = pair.check_full(&a).await.unwrap();
        CHANGES.set(0);
        RECOUNTED.set(0);
        for commit in added.chunks(STATEMENTS_IN_ONE_HISTORY_COMMIT) {
            a.receive_tip_statements(commit).await.unwrap();
        }
        assert_eq!(CHANGES.get(), count - previous);
        assert_eq!(RECOUNTED.get(), 0);
        assert_ne!(pair.check_full(&a).await.unwrap(), before);
        ROOT_ROWS.set(0);
        RECOUNTED.set(0);
        let same = pair.read(&a).await.unwrap();
        assert!(same.same_inputs(pair.read(&a).await.unwrap()));
        assert_eq!((ROOT_ROWS.get(), RECOUNTED.get()), (0, 0));
        previous = count;
    }
    CHANGES.set(0);
    RECOUNTED.set(0);
    ROOT_ROWS.set(0);
    insert(&a, &f, 1, "base").await;
    assert_eq!(RECOUNTED.get(), 0);
    assert!((1..=3).contains(&CHANGES.get()));
    assert_eq!(ROOT_ROWS.get(), 1);
    let written = pair.check_full(&a).await.unwrap();
    let statements = seal_and_compact(&a, &f.publisher, f.public.domain).await;
    let seal = statements
        .iter()
        .find_map(|statement| match statement {
            TipStatement::Seal(seal) => Some(seal.id().unwrap()),
            _ => None,
        })
        .unwrap();
    a.admit_peer(
        bob.public_key(),
        &f.credentials(&bob, f.full()),
        a.followed_tip().await,
    )
    .await
    .unwrap();
    let based = pair.check_full(&a).await.unwrap();
    assert_ne!(based, written);
    let listing = SignedCheckpointRecord::sign(
        CheckpointRecordStatement {
            format: CHECKPOINT_RECORD_FORMAT,
            scope: f.public.domain,
            seal,
            table: f.public,
            checkpoint: a.checkpoint(f.public).await.unwrap().id().unwrap(),
            signer: alice.public_key(),
            rows: 1,
        },
        &f.publisher,
    )
    .unwrap();
    let addition = [TipStatement::Checkpoint(Box::new(listing))];
    a.receive_tip_statements(&addition).await.unwrap();
    let listed = pair.check_full(&a).await.unwrap();
    assert_ne!(listed, based);
    a.receive_tip_statements(&addition).await.unwrap();
    assert_eq!(pair.check_full(&a).await, Some(listed));
}
