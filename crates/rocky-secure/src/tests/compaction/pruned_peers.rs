use super::super::generations::{identity_insert, session};
use super::*;
use crate::network::{self, NativeSession};

const QUOTA: usize = MAX_SECURE_FRAME / 2;

pub(in crate::tests) async fn serve(mut session: NativeSession, source: &Replica) {
    while session.serve_once(source).await.is_ok() {}
}

pub(super) async fn rebootstrap(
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

async fn quarantine_latest(source: &Replica, target: &Replica) -> Hash {
    let frame = crate::tests::stored_frames(
        source,
        "SELECT header,body FROM secure_operations ORDER BY rowid DESC LIMIT 1",
    )
    .await
    .pop()
    .unwrap();
    let hash = frame.id().unwrap();
    target
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .poisoned
        .insert(hash);
    for result in target.receive_all(vec![frame]).await {
        result.unwrap();
    }
    hash
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_over_a_quarantined_frame_waits_for_an_admin_listed_checkpoint() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "source", &a_key).await;
    let b = open(&lineage, &dir, "target", &b_key).await;
    follow_main(&lineage, &a).await;
    insert(&a, "stuck", "quarantined").await;
    let seal = seal(&lineage, &a).await.id().unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();

    let scope = lineage.scope("items");
    let missing = b.compaction_status(lineage.domain).await.unwrap();
    assert!(
        missing
            .waiting
            .unwrap()
            .contains("missing frames of author")
    );
    let hash = quarantine_latest(&a, &b).await;
    b.recover_locally().await.unwrap();

    let reason = format!(
        "seal {} covers quarantined frame of author {} at sequence 0 in scope {}. No admin-listed checkpoint at or after this seal qualifies for quarantine recovery.",
        Hash::from_bytes(seal),
        crate::writer::writer(&a_key.public_key()),
        rocky_core::scope_label(&scope),
    );
    let report = b.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.finalized, None);
    assert_eq!(report.compacted, None);
    assert_eq!(report.pruned, 0);
    assert_eq!(report.waiting.as_deref(), Some(reason.as_str()));
    assert!(b.blockers().await.unwrap().iter().any(|blocker| {
        blocker.clears_by == crate::ClearsBy::Admin
            && blocker.kind
                == crate::BlockerKind::FinalizationWaiting {
                    reason: reason.clone(),
                }
    }));
    assert!(need(&b, &lineage, scope).await.is_none());
    assert!(b.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    assert!(b.listed_replacements(scope).await.unwrap().is_empty());
    assert_ne!(
        b.receipt_status(hash).await.unwrap(),
        ReceiveStatus::Applied
    );

    assert!(titles(&b).await.is_empty());
    assert!(!b.snapshot(scope).await.unwrap().complete);
    insert(&b, "local", "written during quarantine").await;
    assert_eq!(
        titles(&b).await,
        vec![vec![text("local"), text("written during quarantine")]],
    );
    assert_eq!(
        b.compaction_status(lineage.domain).await.unwrap().waiting,
        Some(reason)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_later_admin_listed_checkpoint_recovers_a_seal_over_a_quarantined_frame() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "source", &a_key).await;
    let b = open(&lineage, &dir, "target", &b_key).await;
    follow_main(&lineage, &a).await;
    insert(&a, "initial", "first seal").await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    sync(&lineage, &a, &b, &b_key).await;
    let first = seal(&lineage, &a).await.id().unwrap();
    assert_eq!(
        a.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(first)
    );
    list_checkpoints(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    let scope = lineage.scope("items");
    let older = offered(&a, &lineage, &b_key, scope).await;
    assert_eq!(older.statement.seal, Some(first));

    insert(&a, "stuck", "second seal").await;
    let hash = quarantine_latest(&a, &b).await;
    assert!(need(&b, &lineage, scope).await.is_none());
    b.finalize_path(lineage.domain).await.unwrap();
    seal(&lineage, &a).await;
    insert(&a, "later", "third seal").await;
    let later = seal(&lineage, &a).await.id().unwrap();
    sync(&lineage, &a, &b, &b_key).await;
    assert_eq!(
        a.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(later)
    );
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    let current = offered(&a, &lineage, &b_key, scope).await;
    assert_eq!(current.statement.seal, Some(later));
    assert!(b.begin_rebootstrap(older).await.is_err());
    assert!(b.begin_rebootstrap(current.clone()).await.is_err());
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().finalized,
        Some(first)
    );

    let mut statement = current.statement.clone();
    statement.frontier.clear();
    let incomplete =
        SignedCheckpoint::sign(statement, &a_key, lineage.credentials(3, &a_key)).unwrap();
    publish_checkpoint_listing(&lineage, &a, &incomplete).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    assert_eq!(
        b.listed_replacements(scope).await.unwrap(),
        vec![incomplete.id().unwrap()]
    );
    assert!(!b.quarantine_replacement_allowed(&incomplete).await.unwrap());
    assert!(b.listed_replacements(scope).await.unwrap().is_empty());
    assert!(
        b.compaction_status(lineage.domain)
            .await
            .unwrap()
            .waiting
            .unwrap()
            .contains("No admin-listed checkpoint at or after this seal qualifies")
    );

    list_checkpoints(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    let checkpoint = current.id().unwrap();
    assert_eq!(
        b.listed_replacements(scope).await.unwrap(),
        vec![checkpoint]
    );
    assert!(need(&b, &lineage, scope).await.is_none());
    assert_ne!(
        b.receipt_status(hash).await.unwrap(),
        ReceiveStatus::Applied
    );

    let (mut client, server) = network::link::testing::sessions(
        (&b, b_key.clone(), lineage.credentials(3, &b_key)),
        (&a, a_key.clone(), lineage.credentials(3, &a_key)),
    )
    .await
    .unwrap();
    tokio::join!(
        async {
            assert!(client.replace_with_listed(&b, scope).await.unwrap());
            client.close().await.unwrap();
        },
        serve(server, &a)
    );
    assert_eq!(base(&b, scope).await, Some(checkpoint));
    assert_eq!(
        scalar(
            &b,
            "SELECT count(*) FROM secure_operations WHERE status='pending'"
        )
        .await,
        0
    );
    assert_eq!(
        titles(&b).await,
        vec![
            vec![text("initial"), text("first seal")],
            vec![text("later"), text("third seal")],
            vec![text("stuck"), text("second seal")],
        ],
    );
    assert!(need(&b, &lineage, scope).await.is_none());
    let report = b.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.waiting, None);
    assert_eq!(report.finalized, Some(later));
    assert_eq!(report.compacted, Some(later));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_quarantined_frame_that_applies_locally_clears_the_seal_wait() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "source", &a_key).await;
    let b = open(&lineage, &dir, "target", &b_key).await;
    follow_main(&lineage, &a).await;
    insert(&a, "retry", "applies locally").await;
    let cut = seal(&lineage, &a).await.id().unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let hash = quarantine_latest(&a, &b).await;
    assert!(b.blockers().await.unwrap().iter().any(|blocker| {
        blocker.clears_by == crate::ClearsBy::Admin
            && matches!(blocker.kind, crate::BlockerKind::FinalizationWaiting { .. })
    }));

    {
        let mut inner = b.inner.lock(crate::replica::Class::Background).await;
        assert!(inner.poisoned.remove(&hash));
        inner
            .conn
            .execute(
                "UPDATE secure_quarantine SET last_seen=0 WHERE hash=?",
                [hash.as_bytes().to_vec()],
            )
            .await
            .unwrap();
    }
    b.recover_locally().await.unwrap();
    assert_eq!(
        b.receipt_status(hash).await.unwrap(),
        ReceiveStatus::Applied
    );
    assert_eq!(
        titles(&b).await,
        vec![vec![text("retry"), text("applies locally")]]
    );
    assert!(
        !b.blockers().await.unwrap().iter().any(|blocker| {
            matches!(blocker.kind, crate::BlockerKind::FinalizationWaiting { .. })
        })
    );
    assert_eq!(base(&b, lineage.scope("items")).await, None);
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().finalized,
        Some(cut)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_later_listed_checkpoint_must_cover_quarantine_even_when_an_earlier_seal_is_next() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key, c_key) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "source", &a_key).await;
    let b = open(&lineage, &dir, "target", &b_key).await;
    let c = open(&lineage, &dir, "later-writer", &c_key).await;
    follow_main(&lineage, &a).await;
    insert(&a, "first", "missing on target").await;
    let first = seal(&lineage, &a).await.id().unwrap();
    crate::tests::exchange_graphs(&a, &c, lineage.domain).await;
    c.follow_bookmark(lineage.domain, "main").await.unwrap();
    insert(&c, "later", "quarantined on target").await;
    sync(&lineage, &c, &a, &a_key).await;
    let later = seal(&lineage, &a).await.id().unwrap();
    assert_eq!(
        a.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(later)
    );

    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let hash = quarantine_latest(&c, &b).await;
    let status = b.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.finalized, None);
    let waiting = status.waiting.unwrap();
    assert!(waiting.contains("missing frames of author"));
    assert!(waiting.contains(&Hash::from_bytes(first).to_hex()));

    let scope = lineage.scope("items");
    let current = offered(&a, &lineage, &b_key, scope).await;
    assert_eq!(current.statement.seal, Some(later));
    let mut statement = current.statement.clone();
    let count = statement.frontier.len();
    statement
        .frontier
        .retain(|log| log.author != c_key.public_key());
    assert_eq!(statement.frontier.len() + 1, count);
    let incomplete =
        SignedCheckpoint::sign(statement, &a_key, lineage.credentials(3, &a_key)).unwrap();
    publish_checkpoint_listing(&lineage, &a, &incomplete).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;

    assert_eq!(
        b.listed_replacements(scope).await.unwrap(),
        vec![incomplete.id().unwrap()]
    );
    assert!(network::refuses_candidate(
        &b.begin_rebootstrap(incomplete).await.unwrap_err()
    ));
    assert!(b.listed_replacements(scope).await.unwrap().is_empty());
    assert!(b.rebootstrap_progress(scope).await.unwrap().is_none());
    assert_ne!(
        b.receipt_status(hash).await.unwrap(),
        ReceiveStatus::Applied
    );
}

async fn publish_checkpoint_listing(
    lineage: &Lineage,
    source: &Replica,
    signed: &SignedCheckpoint,
) {
    let record = SignedCheckpointRecord::sign(
        rocky_credentials::CheckpointRecordStatement {
            format: rocky_credentials::CHECKPOINT_RECORD_FORMAT,
            scope: lineage.domain,
            seal: signed.statement.seal.unwrap(),
            table: signed.statement.scope,
            checkpoint: signed.id().unwrap(),
            signer: signed.signer(),
            rows: signed.statement.rows.count,
        },
        lineage.publisher(),
    )
    .unwrap();
    source
        .publish_tip_statements(&[TipStatement::Checkpoint(Box::new(record))])
        .await
        .unwrap();
}

pub(super) async fn base(replica: &Replica, scope: ResourceScope) -> Option<Commitment> {
    replica
        .checkpoint_status(scope)
        .await
        .unwrap()
        .checkpoint
        .map(|signed| signed.id().unwrap())
}

pub(super) async fn offered(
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

fn checkpoint_id(bytes: &Commitment) -> rocky_core::CheckpointId {
    (*bytes).into()
}

async fn awaiting(replica: &Replica) -> Vec<(rocky_core::CheckpointId, rocky_core::ClearsBy)> {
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
    _signer: Replica,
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
        _signer: signer,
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
async fn a_listing_replica_with_an_empty_scope_restores_a_peers_need_without_a_blocker() {
    let joined = joiner_without_tags(false).await;
    let tags = joined.lineage.scope("tags");
    let candidate = offered(&joined.pruned, &joined.lineage, &joined.keys[2], tags)
        .await
        .id()
        .unwrap();
    joined.joiner.set_lists_checkpoints(true).await;
    assert!(joined.rebootstrap().await.unwrap());
    assert_eq!(joined.tags_need().await, None);
    assert_eq!(base(&joined.joiner, tags).await, Some(candidate));
    assert!(awaiting(&joined.joiner).await.is_empty());
    assert_eq!(tag_count(&joined.joiner, "one").await, 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_admin_holding_rows_waits_for_approval_of_an_unlisted_checkpoint_and_converges() {
    let Rivals {
        lineage,
        _dir,
        keys,
        a,
        b,
    } = off_path_base(true).await;
    let items = lineage.scope("items");
    let candidate = base(&b, items).await.unwrap();
    a.set_lists_checkpoints(true).await;
    assert!(
        rebootstrap(&lineage, (&a, &keys[0]), (&b, &keys[1]))
            .await
            .unwrap()
    );
    assert!(
        need(&a, &lineage, items).await.is_some(),
        "the listing replica waits"
    );
    assert_eq!(
        awaiting(&a).await,
        vec![(checkpoint_id(&candidate), rocky_core::ClearsBy::Application)]
    );
    assert!(!a.approve_checkpoint([9; 32]).await.unwrap());
    assert!(
        rebootstrap(&lineage, (&a, &keys[0]), (&b, &keys[1]))
            .await
            .unwrap()
    );
    assert!(
        need(&a, &lineage, items).await.is_some(),
        "only an approval clears it"
    );
    assert!(a.approve_checkpoint(candidate).await.unwrap());
    assert!(
        rebootstrap(&lineage, (&a, &keys[0]), (&b, &keys[1]))
            .await
            .unwrap()
    );
    assert_eq!(need(&a, &lineage, items).await, None);
    assert_eq!(base(&a, items).await, Some(candidate));
    assert!(awaiting(&a).await.is_empty());
    sync(&lineage, &b, &a, &keys[0]).await;
    insert(&a, "z", "authored after the approval").await;
    sync(&lineage, &a, &b, &keys[1]).await;
    assert_eq!(titles(&a).await, titles(&b).await, "the replicas converge");
}

async fn stage_repair(joined: &Joiner) -> Commitment {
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
            return checkpoint;
        }
    }
}

async fn refuses_once_off_path(lineage: &Lineage, joiner: &Replica, sealed: &SignedSeal) {
    let tags = lineage.scope("tags");
    let (_, statements) = rival(lineage, sealed);
    joiner.receive_tip_statements(&statements).await.unwrap();
    let refused = joiner.finish_rebootstrap(tags).await;
    assert!(
        matches!(&refused, Err(error) if network::refuses_candidate(error)),
        "{refused:?}"
    );
    assert_eq!(joiner.rebootstrap_progress(tags).await.unwrap(), None);
    assert_eq!(base(joiner, tags).await, None);
}

async fn read_blockers(replica: &Replica, table: &str) -> Vec<crate::BlockerKind> {
    match session(replica)
        .await
        .run(&format!("SELECT key FROM {table}"), vec![])
        .await
    {
        Err(Error::Blocked(blockers)) => blockers.into_iter().map(|blocker| blocker.kind).collect(),
        other => panic!("{other:?}"),
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_newly_held_candidate_shows_in_the_next_read_of_its_scope() {
    let rivals = off_path_base(true).await;
    let (lineage, a) = (&rivals.lineage, &rivals.a);
    let signed = offered(&rivals.b, lineage, &rivals.keys[0], lineage.scope("items")).await;
    a.set_lists_checkpoints(true).await;
    let unlisted = |kinds: &[crate::BlockerKind]| {
        kinds
            .iter()
            .any(|kind| matches!(kind, crate::BlockerKind::UnlistedCheckpoint { .. }))
    };
    assert!(!unlisted(&read_blockers(a, "items").await));
    assert_eq!(
        a.unlisted_repair(&signed).await.unwrap(),
        crate::replica::UnlistedRepair::AwaitsApproval
    );
    assert!(unlisted(&read_blockers(a, "items").await));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn held_candidates_past_the_limit_evict_the_earliest_arrival() {
    let joined = joiner_without_tags(false).await;
    let tags = joined.lineage.scope("tags");
    let signed = offered(&joined.pruned, &joined.lineage, &joined.keys[2], tags).await;
    let mut variants: Vec<_> = (0..5)
        .map(|sequence| {
            let mut variant = signed.clone();
            variant.statement.sequence = 1000 + sequence;
            variant
        })
        .collect();
    variants.sort_by_key(|variant| variant.id().unwrap());
    for variant in &variants {
        joined.joiner.hold_unlisted_for_test(variant).await;
    }
    let newest: Vec<_> = variants[1..]
        .iter()
        .map(|variant| variant.id().unwrap())
        .collect();
    assert_eq!(joined.joiner.held_unlisted_for_test(tags).await, newest);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_repair_whose_seal_leaves_the_path_while_staged_does_not_install() {
    let joined = joiner_without_tags(true).await;
    stage_repair(&joined).await;
    refuses_once_off_path(&joined.lineage, &joined.joiner, &joined.sealed).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_staged_repair_resumed_after_a_restart_does_not_install_once_its_seal_left_the_path() {
    let joined = joiner_without_tags(true).await;
    let checkpoint = stage_repair(&joined).await;
    let Joiner {
        lineage,
        _dir,
        keys,
        sealed,
        joiner,
        ..
    } = joined;
    drop(joiner);
    let joiner = lineage
        .reopen(&_dir.path().join("joiner.db"), &keys[2], 3, 3)
        .await
        .unwrap();
    let staged = joiner
        .rebootstrap_progress(lineage.scope("tags"))
        .await
        .unwrap();
    assert_eq!(staged.map(|(staged, _, _)| staged), Some(checkpoint));
    refuses_once_off_path(&lineage, &joiner, &sealed).await;
}

struct TwoSigners {
    lineage: Lineage,
    dir: Scratch,
    keys: [PrivateKey; 7],
    first: Replica,
    peers: Vec<Replica>,
    ids: Vec<Commitment>,
}

async fn two_signers_at_one_seal() -> TwoSigners {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys: [PrivateKey; 7] = std::array::from_fn(|_| PrivateKey::new());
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
    TwoSigners {
        lineage,
        dir,
        keys,
        first,
        peers,
        ids,
    }
}

impl TwoSigners {
    async fn joiner(&self, index: usize) -> Replica {
        let lineage = &self.lineage;
        let joiner = open(
            lineage,
            &self.dir,
            &format!("joiner{index}"),
            &self.keys[index],
        )
        .await;
        crate::tests::exchange_graphs(&self.peers[0], &joiner, lineage.domain).await;
        import_checkpoint(
            lineage,
            &self.peers[0],
            &joiner,
            &self.keys[index],
            lineage.scope("items"),
        )
        .await;
        assert!(
            need(&joiner, lineage, lineage.scope("tags"))
                .await
                .is_some()
        );
        joiner
    }
    async fn rebootstrap(&self, joiner: (&Replica, usize), peer: usize) -> bool {
        rebootstrap(
            &self.lineage,
            (joiner.0, &self.keys[joiner.1]),
            (&self.peers[peer], &self.keys[peer + 2]),
        )
        .await
        .unwrap()
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn two_checkpoints_at_one_seal_restore_from_the_first_peer() {
    let two = two_signers_at_one_seal().await;
    let (lineage, ids) = (&two.lineage, &two.ids);
    let tags = lineage.scope("tags");
    let joiner = two.joiner(4).await;
    for peer in [0, 1] {
        assert!(two.rebootstrap((&joiner, 4), peer).await);
    }
    assert_eq!(need(&joiner, lineage, tags).await, None);
    assert_eq!(
        base(&joiner, tags).await,
        Some(ids[0]),
        "the first peer's checkpoint restores and the second one at the same seal is no newer"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_worker_restores_an_unlisted_checkpoint_even_while_another_is_listed() {
    let two = two_signers_at_one_seal().await;
    let (lineage, ids) = (&two.lineage, &two.ids);
    let tags = lineage.scope("tags");
    let records = list_checkpoints(lineage, &two.first).await;
    let joiner = two.joiner(6).await;
    joiner.receive_tip_statements(&records).await.unwrap();
    assert_eq!(
        need(&joiner, lineage, tags).await.unwrap().listed,
        vec![ids[0]]
    );
    assert!(two.rebootstrap((&joiner, 6), 1).await);
    assert_eq!(need(&joiner, lineage, tags).await, None);
    assert_eq!(base(&joiner, tags).await, Some(ids[1]));
    assert!(
        awaiting(&joiner).await.is_empty(),
        "a worker takes the repair the rows path would take too"
    );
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
        if let Some(seal) = super::seal_with_rival(&lineage, &a).await {
            break seal;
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

async fn pull_held_back(rivals: &Rivals) -> (Option<Commitment>, Commitment) {
    let Rivals {
        lineage,
        keys,
        a,
        b,
        ..
    } = rivals;
    let scope = lineage.scope("items");
    let held = base(a, scope).await;
    let winner = b
        .checkpoint_status(scope)
        .await
        .unwrap()
        .checkpoint
        .unwrap();
    a.set_lists_checkpoints(true).await;
    a.want_seal(lineage.domain, winner.statement.seal.unwrap())
        .await
        .unwrap();
    let (mut client, server) = network::link::testing::sessions(
        (a, keys[0].clone(), lineage.credentials(3, &keys[0])),
        (b, keys[1].clone(), lineage.credentials(3, &keys[1])),
    )
    .await
    .unwrap();
    let (pulled, ()) = tokio::join!(
        async {
            let pulled = client.pull_wanted_seals(a).await.unwrap();
            client.close().await.unwrap();
            pulled
        },
        serve(server, b)
    );
    assert!(pulled);
    (held, winner.id().unwrap())
}

async fn holds_back(
    replica: &Replica,
    lineage: &Lineage,
    held: Option<Commitment>,
    winner: Commitment,
) {
    let scope = lineage.scope("items");
    assert_eq!(
        base(replica, scope).await,
        held,
        "the pulled checkpoint is held back"
    );
    assert!(need(replica, lineage, scope).await.is_some());
    assert_eq!(
        awaiting(replica).await,
        vec![(checkpoint_id(&winner), rocky_core::ClearsBy::Application)]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_listing_replica_holds_back_an_unlisted_checkpoint_pulled_for_its_seal() {
    let rivals = off_path_base(true).await;
    let (held, winner) = pull_held_back(&rivals).await;
    holds_back(&rivals.a, &rivals.lineage, held, winner).await;
    rivals.a.recover_locally().await.unwrap();
    holds_back(&rivals.a, &rivals.lineage, held, winner).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_listing_replica_reopened_still_holds_back_its_pulled_checkpoint_through_recovery() {
    let rivals = off_path_base(true).await;
    let (held, winner) = pull_held_back(&rivals).await;
    let Rivals {
        lineage,
        _dir,
        keys,
        a,
        ..
    } = rivals;
    drop(a);
    let a = lineage
        .reopen_listing(&_dir.path().join("a.db"), &keys[0])
        .await
        .unwrap();
    a.recover_locally().await.unwrap();
    holds_back(&a, &lineage, held, winner).await;
}

struct Behind {
    lineage: Lineage,
    _dir: Scratch,
    keys: [PrivateKey; 3],
    signer: Replica,
    history: Replica,
    listing: Replica,
    checkpoint: Commitment,
}

async fn listing_behind_a_pruned_prefix() -> Behind {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let signer = open(&lineage, &dir, "signer", &keys[0]).await;
    let history = open(&lineage, &dir, "history", &keys[1]).await;
    let listing = open(&lineage, &dir, "listing", &keys[2]).await;
    follow_main(&lineage, &signer).await;
    insert(&signer, "one", "one").await;
    sync(&lineage, &signer, &listing, &keys[2]).await;
    listing
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    super::churn(&signer, super::RIVAL_CHURN, "c").await;
    insert(&signer, "two", "two").await;
    sync(&lineage, &signer, &history, &keys[1]).await;
    seal(&lineage, &signer).await;
    let scope = lineage.scope("items");
    let mut policy = requiring(&keys[1]);
    policy
        .behind
        .insert(rocky_credentials::PeerId::of(keys[2].public_key()));
    signer.set_retention_policy(scope, policy).await.unwrap();
    signer
        .admit_peer(
            keys[1].public_key(),
            &lineage.credentials(3, &keys[1]),
            signer.followed_tip().await,
        )
        .await
        .unwrap();
    signer
        .acknowledge_frontier(
            keys[1].public_key(),
            &lineage.credentials(3, &keys[1]),
            &signer.frontier(scope).await.unwrap(),
        )
        .await
        .unwrap();
    assert!(signer.compact(lineage.domain, 0).await.unwrap().pruned > 0);
    listing.set_lists_checkpoints(true).await;
    let (mut client, server) = network::link::testing::sessions(
        (&listing, keys[2].clone(), lineage.credentials(3, &keys[2])),
        (&signer, keys[0].clone(), lineage.credentials(3, &keys[0])),
    )
    .await
    .unwrap();
    let (refused, ()) = tokio::join!(
        async {
            client.sync_tip_graph(&listing).await.unwrap();
            assert!(
                client
                    .catch_up(&listing, scope, QUOTA)
                    .await
                    .unwrap()
                    .behind
            );
            let refused = client.rebootstrap(&listing, scope, QUOTA).await;
            client.close().await.unwrap();
            refused
        },
        serve(server, &signer)
    );
    assert!(
        matches!(&refused, Err(error) if network::refuses_candidate(error)),
        "{refused:?}"
    );
    let checkpoint = base(&signer, scope).await.unwrap();
    assert_eq!(
        awaiting(&listing).await,
        vec![(
            checkpoint_id(&checkpoint),
            rocky_core::ClearsBy::Application
        )]
    );
    Behind {
        lineage,
        _dir: dir,
        keys,
        signer,
        history,
        listing,
        checkpoint,
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_held_back_import_behind_a_pruned_prefix_stops_blocking_once_the_checkpoint_is_listed() {
    let behind = listing_behind_a_pruned_prefix().await;
    let records = list_checkpoints(&behind.lineage, &behind.signer).await;
    behind
        .listing
        .receive_tip_statements(&records)
        .await
        .unwrap();
    assert!(awaiting(&behind.listing).await.is_empty());
    assert!(
        !behind
            .listing
            .approve_checkpoint(behind.checkpoint)
            .await
            .unwrap()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_held_back_import_behind_a_pruned_prefix_stops_blocking_once_frames_catch_up() {
    let behind = listing_behind_a_pruned_prefix().await;
    let (lineage, keys) = (&behind.lineage, &behind.keys);
    let scope = lineage.scope("items");
    assert!(
        behind
            .listing
            .approve_checkpoint(behind.checkpoint)
            .await
            .unwrap()
    );
    crate::tests::exchange_graphs(&behind.signer, &behind.history, lineage.domain).await;
    behind
        .history
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    let (mut client, server) = network::link::testing::sessions(
        (
            &behind.listing,
            keys[2].clone(),
            lineage.credentials(3, &keys[2]),
        ),
        (
            &behind.history,
            keys[1].clone(),
            lineage.credentials(3, &keys[1]),
        ),
    )
    .await
    .unwrap();
    let ((), ()) = tokio::join!(
        async {
            client.sync_tip_graph(&behind.listing).await.unwrap();
            let caught_up = client
                .catch_up(&behind.listing, scope, QUOTA)
                .await
                .unwrap();
            assert!(!caught_up.behind);
            client.close().await.unwrap();
        },
        serve(server, &behind.history)
    );
    assert_eq!(titles(&behind.listing).await.len(), 2);
    assert!(awaiting(&behind.listing).await.is_empty());
    let again = offered(&behind.signer, lineage, &keys[2], scope).await;
    let refused = behind.listing.begin_rebootstrap(again).await;
    assert!(
        matches!(&refused, Err(error) if network::refuses_candidate(error)),
        "an approval ends with the hold it named: {refused:?}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_approval_outlives_a_catch_up_that_left_the_gap_open() {
    let behind = listing_behind_a_pruned_prefix().await;
    let (lineage, keys) = (&behind.lineage, &behind.keys);
    let scope = lineage.scope("items");
    assert!(
        behind
            .listing
            .approve_checkpoint(behind.checkpoint)
            .await
            .unwrap()
    );
    let key = PrivateKey::new();
    let stranger = open(lineage, &behind._dir, "stranger", &key).await;
    crate::tests::exchange_graphs(&behind.signer, &stranger, lineage.domain).await;
    stranger
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    sync(lineage, &behind.listing, &stranger, &key).await;
    let (mut client, server) = network::link::testing::sessions(
        (
            &behind.listing,
            keys[2].clone(),
            lineage.credentials(3, &keys[2]),
        ),
        (&stranger, key.clone(), lineage.credentials(3, &key)),
    )
    .await
    .unwrap();
    let ((), ()) = tokio::join!(
        async {
            client.sync_tip_graph(&behind.listing).await.unwrap();
            let caught_up = client
                .catch_up(&behind.listing, scope, QUOTA)
                .await
                .unwrap();
            assert!(!caught_up.behind);
            client.close().await.unwrap();
        },
        serve(server, &stranger)
    );
    assert_eq!(
        awaiting(&behind.listing).await,
        vec![(
            checkpoint_id(&behind.checkpoint),
            rocky_core::ClearsBy::Application
        )],
        "the gap is still open"
    );
    let again = offered(&behind.signer, lineage, &keys[2], scope).await;
    behind.listing.begin_rebootstrap(again).await.unwrap();
}

async fn query(replica: &Replica, sql: &str, scope: ResourceScope) -> Vec<Vec<SqlValue>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::collect_rows(
        inner
            .conn
            .query(sql, [encode(&scope).unwrap()])
            .await
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn ledger(replica: &Replica, scope: ResourceScope) -> Vec<Vec<SqlValue>> {
    query(
        replica,
        "SELECT author,signer,sequence FROM secure_identity_ledger WHERE scope=? ORDER BY author",
        scope,
    )
    .await
}

async fn own_marks(replica: &Replica, scope: ResourceScope) -> Vec<(Vec<u8>, i64)> {
    query(
        replica,
        "SELECT author,sequence FROM secure_identity_own WHERE scope=? ORDER BY author",
        scope,
    )
    .await
    .into_iter()
    .map(|record| match record.as_slice() {
        [SqlValue::Blob(author), SqlValue::Integer(sequence)] => (author.clone(), *sequence),
        other => panic!("{other:?}"),
    })
    .collect()
}

async fn wind_back(replica: &Replica, scope: ResourceScope, author: &[u8], sequence: i64) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    for sql in [
        "UPDATE secure_identity_marks SET sequence=? WHERE scope=? AND author=?",
        "UPDATE secure_identity_own SET sequence=? WHERE scope=? AND author=?",
        "UPDATE secure_identity_ledger SET sequence=? WHERE scope=? AND author=?",
    ] {
        inner
            .conn
            .execute(
                sql,
                crate::storage::bindings(vec![
                    SqlValue::Integer(sequence),
                    SqlValue::Blob(encode(&scope).unwrap()),
                    SqlValue::Blob(author.to_vec()),
                ]),
            )
            .await
            .unwrap();
    }
}

async fn dropped(replica: &Replica, hash: Hash) -> Option<String> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    match crate::storage::collect_rows(
        inner
            .conn
            .query(
                "SELECT dropped FROM secure_replayed WHERE hash=?",
                [hash.as_bytes().to_vec()],
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap()
    .first()
    .map(Vec::as_slice)
    {
        Some([SqlValue::Text(reason)]) => Some(reason.clone()),
        _ => None,
    }
}

async fn reborn_on(replica: &Replica, scope: ResourceScope) -> Hash {
    let before = own_marks(replica, scope).await;
    insert(replica, "r", "first birth").await;
    let after = own_marks(replica, scope).await;
    let (author, sequence) = after
        .into_iter()
        .find(|mark| !before.contains(mark))
        .expect("the insert raised its author's mark");
    delete(replica, "r").await;
    wind_back(replica, scope, &author, sequence - 1).await;
    let operations = "SELECT hash FROM secure_operations WHERE scope=? ORDER BY hash";
    let earlier = query(replica, operations, scope).await;
    insert(replica, "z", "second birth of r's identity").await;
    let mut added: Vec<_> = query(replica, operations, scope)
        .await
        .into_iter()
        .filter(|record| !earlier.contains(record))
        .collect();
    let (Some(record), None) = (added.pop(), added.pop()) else {
        panic!("one operation");
    };
    let [SqlValue::Blob(hash)] = record.as_slice() else {
        panic!("{record:?}");
    };
    assert_eq!(
        own_marks(replica, scope)
            .await
            .into_iter()
            .find(|(held, _)| *held == author),
        Some((author, sequence)),
        "the forged insert reuses r's identity"
    );
    Hash::from_bytes(hash.as_slice().try_into().unwrap())
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn births_applied_while_an_off_path_pruned_base_waits_keep_admission_and_reopen() {
    let Rivals {
        lineage,
        _dir: dir,
        keys,
        a,
        b,
    } = off_path_base(true).await;
    let scope = lineage.scope("items");
    let path = dir.path().join("a.db");
    insert(&b, "n", "new").await;
    let second_birth = reborn_on(&b, scope).await;
    sync(&lineage, &b, &a, &keys[0]).await;
    assert!(need(&a, &lineage, scope).await.is_some());
    assert!(
        !ledger(&a, scope).await.is_empty(),
        "births applied while the base waits stay in the ledger"
    );
    assert_eq!(
        dropped(&a, second_birth).await.as_deref(),
        Some("admission"),
        "a second birth of an identity born while the base waits is refused"
    );
    drop(a);
    let a = lineage.reopen(&path, &keys[0], 3, 3).await.unwrap();
    assert!(
        rebootstrap(&lineage, (&a, &keys[0]), (&b, &keys[1]))
            .await
            .unwrap()
    );
    assert_eq!(need(&a, &lineage, scope).await, None);
    sync(&lineage, &b, &a, &keys[0]).await;
    assert_eq!(
        dropped(&a, second_birth).await.as_deref(),
        Some("admission"),
        "the restored base refuses the second birth alike"
    );
    insert(&a, "after", "the restore").await;
    a.audit(scope).await.unwrap();
    drop(a);
    let a = lineage.reopen(&path, &keys[0], 3, 3).await.unwrap();
    a.audit(scope).await.unwrap();
    let held = titles(&a).await;
    for row in [["n", "new"], ["after", "the restore"]] {
        assert!(held.contains(&row.map(text).to_vec()), "{held:?}");
    }
    assert!(!held.iter().any(|row| row[0] == text("z")), "{held:?}");
}

async fn identity_marks(replica: &Replica, scope: ResourceScope) -> Vec<Vec<SqlValue>> {
    query(
        replica,
        "SELECT author,signer,sequence FROM secure_identity_marks WHERE scope=? ORDER BY author",
        scope,
    )
    .await
}

async fn leave_the_ledger_beta25_folded(
    replica: &Replica,
    scope: ResourceScope,
    when_the_wait_began: &[Vec<SqlValue>],
) -> Vec<Vec<SqlValue>> {
    let folded: Vec<_> = identity_marks(replica, scope)
        .await
        .into_iter()
        .filter(|mark| !when_the_wait_began.contains(mark))
        .collect();
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner
        .conn
        .execute(
            "DELETE FROM secure_identity_ledger WHERE scope=?",
            [encode(&scope).unwrap()],
        )
        .await
        .unwrap();
    for mark in &folded {
        let mut row = vec![SqlValue::Blob(encode(&scope).unwrap())];
        row.extend(mark.iter().cloned());
        inner
            .conn
            .execute(
                "INSERT INTO secure_identity_ledger VALUES(?,?,?,?)",
                crate::storage::bindings(row),
            )
            .await
            .unwrap();
    }
    folded
}

async fn births_while_the_base_waits() -> (Rivals, Vec<Vec<SqlValue>>) {
    let rivals = off_path_base(true).await;
    let scope = rivals.lineage.scope("items");
    let when_the_wait_began = identity_marks(&rivals.a, scope).await;
    assert!(need(&rivals.a, &rivals.lineage, scope).await.is_some());
    insert(&rivals.b, "n", "new").await;
    insert(&rivals.b, "m", "more").await;
    sync(&rivals.lineage, &rivals.b, &rivals.a, &rivals.keys[0]).await;
    (rivals, when_the_wait_began)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn open_repairs_the_ledger_an_earlier_version_folded_while_the_base_waited() {
    let (
        Rivals {
            lineage,
            _dir: dir,
            keys,
            a,
            b,
        },
        when_the_wait_began,
    ) = births_while_the_base_waits().await;
    let scope = lineage.scope("items");
    let path = dir.path().join("a.db");
    let canonical = ledger(&a, scope).await;
    let folded = leave_the_ledger_beta25_folded(&a, scope, &when_the_wait_began).await;
    assert!(!folded.is_empty(), "births arrived while the base waited");
    assert_ne!(
        ledger(&a, scope).await,
        canonical,
        "the earlier version cleared the ledger when the wait began and folded only later births, so it lacks the base's identities"
    );
    drop(a);
    let a = lineage.reopen(&path, &keys[0], 3, 3).await.unwrap();
    assert_eq!(
        ledger(&a, scope).await,
        canonical,
        "open rebuilds the waiting ledger from its history"
    );
    a.flush().await.unwrap();
    a.maintain().await;
    a.finalize_path(lineage.domain).await.unwrap();
    assert!(
        rebootstrap(&lineage, (&a, &keys[0]), (&b, &keys[1]))
            .await
            .unwrap()
    );
    assert_eq!(need(&a, &lineage, scope).await, None);
    sync(&lineage, &b, &a, &keys[0]).await;
    insert(&a, "after", "the restore").await;
    a.audit(scope).await.unwrap();
    drop(a);
    let a = lineage.reopen(&path, &keys[0], 3, 3).await.unwrap();
    a.audit(scope).await.unwrap();
    let held = titles(&a).await;
    for row in [["n", "new"], ["m", "more"], ["after", "the restore"]] {
        assert!(held.contains(&row.map(text).to_vec()), "{held:?}");
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn open_refuses_a_waiting_ledger_that_holds_more_than_its_history() {
    let (
        Rivals {
            lineage,
            _dir: dir,
            keys,
            a,
            b: _b,
        },
        _,
    ) = births_while_the_base_waits().await;
    let scope = lineage.scope("items");
    let path = dir.path().join("a.db");
    let canonical = ledger(&a, scope).await;
    {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        for table in [
            "secure_identity_ledger",
            "secure_identity_marks",
            "secure_identity_own",
        ] {
            inner
                .conn
                .execute(
                    &format!("UPDATE {table} SET sequence=sequence+1 WHERE scope=?"),
                    [encode(&scope).unwrap()],
                )
                .await
                .unwrap();
        }
    }
    assert_ne!(ledger(&a, scope).await, canonical);
    drop(a);
    let refused = lineage.reopen(&path, &keys[0], 3, 3).await.err();
    let reason = diverged(refused.as_ref());
    assert!(
        reason.starts_with(&format!(
            "identity ledger or summary differs from its history: scope {}, author ",
            crate::scope_label(&scope)
        )),
        "a waiting ledger above its history is reported, not rebuilt: {reason}"
    );
    let [stored, recomputed] = [" stored ", " recomputed "].map(|label| {
        reason
            .split(label)
            .nth(1)
            .and_then(|rest| rest.split([',', ' ']).next())
            .and_then(|mark| mark.split_once('@'))
            .unwrap_or_else(|| panic!("{reason} names its {label} mark"))
    });
    assert_eq!(stored.1, recomputed.1, "{reason}");
    assert_eq!(
        stored.1.len(),
        8,
        "a signer is named by a short prefix: {reason}"
    );
    assert_eq!(
        stored.0.parse::<u64>().unwrap(),
        recomputed.0.parse::<u64>().unwrap() + 1,
        "{reason}"
    );
}

fn diverged(refused: Option<&Error>) -> String {
    match refused {
        Some(Error::Application(cause)) => cause
            .downcast_ref::<crate::ReplicaDiverged>()
            .unwrap_or_else(|| panic!("a diverged replica is typed: {cause}"))
            .reason
            .clone(),
        other => panic!("a diverged replica is typed: {other:?}"),
    }
}

async fn summary(replica: &Replica, scope: ResourceScope) -> Vec<Vec<SqlValue>> {
    query(
        replica,
        "SELECT author,sequence FROM secure_identity_summary WHERE scope=? ORDER BY author",
        scope,
    )
    .await
}

async fn edit(replica: &Replica, sql: &str, scope: ResourceScope, author: &[u8]) {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    inner
        .conn
        .execute(sql, [encode(&scope).unwrap(), author.to_vec()])
        .await
        .unwrap();
}

fn sequence_of(marks: &[Vec<SqlValue>], author: &[u8]) -> Option<i64> {
    marks.iter().find_map(|mark| match mark.as_slice() {
        [SqlValue::Blob(held), .., SqlValue::Integer(sequence)] if held == author => {
            Some(*sequence)
        }
        _ => None,
    })
}

fn summarized_author(ledger: &[Vec<SqlValue>], summary: &[Vec<SqlValue>]) -> Vec<u8> {
    summary
        .iter()
        .find_map(|mark| match mark.as_slice() {
            [SqlValue::Blob(author), SqlValue::Integer(_)]
                if sequence_of(ledger, author).is_some_and(|held| held > 1) =>
            {
                Some(author.clone())
            }
            _ => None,
        })
        .expect("the restored base summarizes an author whose ledger mark exceeds 1")
}

enum Stale {
    Lowered,
    Missing,
    SummaryBelowLedger,
}

async fn a_restored_scope_reopens_after(stale: Stale) {
    let (
        Rivals {
            lineage,
            _dir: dir,
            keys,
            a,
            b,
        },
        _,
    ) = births_while_the_base_waits().await;
    let scope = lineage.scope("items");
    let path = dir.path().join("a.db");
    a.flush().await.unwrap();
    a.maintain().await;
    a.finalize_path(lineage.domain).await.unwrap();
    assert!(
        rebootstrap(&lineage, (&a, &keys[0]), (&b, &keys[1]))
            .await
            .unwrap()
    );
    sync(&lineage, &b, &a, &keys[0]).await;
    assert_eq!(
        need(&a, &lineage, scope).await,
        None,
        "the scope no longer waits"
    );
    let canonical = ledger(&a, scope).await;
    let summarized = summary(&a, scope).await;
    let author = summarized_author(&canonical, &summarized);
    match stale {
        Stale::Lowered => {
            edit(
                &a,
                "UPDATE secure_identity_ledger SET sequence=sequence-1 WHERE scope=? AND author=?",
                scope,
                &author,
            )
            .await;
        }
        Stale::Missing => {
            edit(
                &a,
                "DELETE FROM secure_identity_ledger WHERE scope=? AND author=?",
                scope,
                &author,
            )
            .await;
        }
        Stale::SummaryBelowLedger => {
            edit(
                &a,
                "UPDATE secure_identity_summary SET sequence=1 WHERE scope=? AND author=?",
                scope,
                &author,
            )
            .await;
        }
    }
    let summarized = summary(&a, scope).await;
    drop(a);
    let a = lineage.reopen(&path, &keys[0], 3, 3).await.unwrap();
    assert_eq!(
        ledger(&a, scope).await,
        canonical,
        "open rebuilds a ledger below its history although the scope does not wait"
    );
    assert_eq!(
        summary(&a, scope).await,
        summarized,
        "open leaves the summary as it was"
    );
    for mark in &summarized {
        let [SqlValue::Blob(held), SqlValue::Integer(sequence)] = mark.as_slice() else {
            panic!("{mark:?}");
        };
        assert!(
            sequence_of(&canonical, held).is_some_and(|ledger| ledger >= *sequence),
            "the repaired ledger covers every summarized author"
        );
    }
    a.audit(scope).await.unwrap();
    insert(&a, "after", "the repair").await;
    drop(a);
    let a = lineage.reopen(&path, &keys[0], 3, 3).await.unwrap();
    a.audit(scope).await.unwrap();
    let held = titles(&a).await;
    for row in [["n", "new"], ["m", "more"], ["after", "the repair"]] {
        assert!(held.contains(&row.map(text).to_vec()), "{held:?}");
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn open_repairs_a_lowered_ledger_mark_of_a_scope_that_no_longer_waits() {
    a_restored_scope_reopens_after(Stale::Lowered).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn open_repairs_a_missing_ledger_mark_of_a_summarized_author() {
    a_restored_scope_reopens_after(Stale::Missing).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_summary_below_its_ledger_mark_does_not_refuse_open() {
    a_restored_scope_reopens_after(Stale::SummaryBelowLedger).await;
}

async fn ledger_rebuilds(replica: &Replica) -> Vec<Vec<SqlValue>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::collect_rows(
        inner
            .conn
            .query("SELECT scope FROM secure_rebuild_scopes", ())
            .await
            .unwrap(),
    )
    .await
    .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn open_clears_the_ledger_of_a_queued_scope_without_a_key_and_reseeds_it_with_the_key() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let a = open(&lineage, &dir, "a", &key).await;
    follow_main(&lineage, &a).await;
    tag(&a, "first").await;
    tag(&a, "second").await;
    let scope = lineage.scope("tags");
    let canonical = ledger(&a, scope).await;
    assert!(!canonical.is_empty());
    {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute(
                "INSERT INTO secure_rebuild_scopes VALUES(?)",
                [encode(&scope).unwrap()],
            )
            .await
            .unwrap();
    }
    drop(a);
    let path = dir.path().join("a.db");
    let a = lineage
        .reopen_without_key(&path, &key, scope)
        .await
        .unwrap();
    assert!(
        ledger(&a, scope).await.is_empty(),
        "a queued scope holds no ledger until its key returns"
    );
    assert_eq!(ledger_rebuilds(&a).await.len(), 1);
    drop(a);
    let a = lineage.reopen(&path, &key, 3, 3).await.unwrap();
    assert!(ledger_rebuilds(&a).await.is_empty());
    assert_eq!(
        ledger(&a, scope).await,
        canonical,
        "the returned key reseeds the ledger from history"
    );
    a.audit(scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn open_without_a_key_keeps_the_ledger_of_a_scope_not_queued_for_a_rebuild() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let a = open(&lineage, &dir, "a", &key).await;
    follow_main(&lineage, &a).await;
    tag(&a, "first").await;
    tag(&a, "second").await;
    let scope = lineage.scope("tags");
    let canonical = ledger(&a, scope).await;
    assert!(!canonical.is_empty());
    drop(a);
    let path = dir.path().join("a.db");
    let a = lineage
        .reopen_without_key(&path, &key, scope)
        .await
        .unwrap();
    assert_eq!(
        ledger(&a, scope).await,
        canonical,
        "nothing reseeds an unqueued scope when its key returns"
    );
    assert!(ledger_rebuilds(&a).await.is_empty());
    drop(a);
    let a = lineage.reopen(&path, &key, 3, 3).await.unwrap();
    assert_eq!(ledger(&a, scope).await, canonical);
    a.audit(scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn queuing_a_scope_for_a_rebuild_clears_its_ledger() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let a = open(&lineage, &dir, "a", &key).await;
    follow_main(&lineage, &a).await;
    tag(&a, "first").await;
    let scope = lineage.scope("tags");
    assert!(!ledger(&a, scope).await.is_empty());
    {
        let mut inner = a.inner.lock(crate::replica::Class::Background).await;
        transaction!(inner, |inner| inner.queue_rebuild(scope).await).unwrap();
    }
    assert!(ledger(&a, scope).await.is_empty());
    assert_eq!(ledger_rebuilds(&a).await.len(), 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rewind_while_the_base_waits_leaves_a_ledger_that_matches_its_history() {
    let Rivals {
        lineage,
        _dir: dir,
        keys,
        a,
        b,
    } = off_path_base(true).await;
    let scope = lineage.scope("items");
    let key = PrivateKey::new();
    let c = open(&lineage, &dir, "c", &key).await;
    c.receive_tip_statements(&b.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    c.follow_bookmark(lineage.domain, "main").await.unwrap();
    sync(&lineage, &b, &c, &key).await;
    insert(&b, "early", "from b").await;
    insert(&c, "late", "from c").await;
    sync(&lineage, &c, &a, &keys[0]).await;
    a.arm_crash(Some(crate::CrashPoint::Rewind)).await;
    deliver_once(&lineage, &b, &a, &keys[0], scope).await;
    assert_eq!(
        a.crashed().await,
        Some(crate::CrashPoint::Rewind),
        "b's earlier frame rewinds c's later one"
    );
    sync(&lineage, &b, &a, &keys[0]).await;
    assert!(need(&a, &lineage, scope).await.is_some());
    assert_eq!(
        ledger(&a, scope).await,
        identity_marks(&a, scope).await,
        "the rewound ledger keeps the base's identities and every retained birth"
    );
    drop(a);
    let a = lineage
        .reopen(&dir.path().join("a.db"), &keys[0], 3, 3)
        .await
        .unwrap();
    assert_eq!(ledger(&a, scope).await, identity_marks(&a, scope).await);
    assert!(
        rebootstrap(&lineage, (&a, &keys[0]), (&b, &keys[1]))
            .await
            .unwrap()
    );
    sync(&lineage, &c, &b, &keys[1]).await;
    sync(&lineage, &b, &a, &keys[0]).await;
    a.restored(scope).await.unwrap();
    a.audit(scope).await.unwrap();
    let held = titles(&a).await;
    for row in [["early", "from b"], ["late", "from c"]] {
        assert!(held.contains(&row.map(text).to_vec()), "{held:?}");
    }
}

async fn deliver_once(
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
    let page = source
        .range_page(
            key.public_key(),
            &credentials,
            &target.frontier(scope).await.unwrap(),
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    let _a_crashed_receive_rolls_back = target.receive_all(page.frames).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn the_latest_base_can_serve_another_peer_after_a_key_change_without_a_snapshot() {
    let joined = joiner_without_tags(false).await;
    let domain = joined.lineage.domain;
    let tags = joined.lineage.scope("tags");
    let source = &joined.pruned;
    source.finalize_path(domain).await.unwrap();
    let before = import_checkpoint(
        &joined.lineage,
        &joined._signer,
        source,
        &joined.keys[1],
        tags,
    )
    .await;
    let hex: String = encode(&tags)
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let id = scalar(
        source,
        &format!("SELECT id FROM secure_scope_state WHERE scope=X'{hex}'"),
    )
    .await;
    assert_eq!(
        scalar(
            source,
            &format!("SELECT count(*) FROM secure_replayed_seals WHERE scope={id}")
        )
        .await,
        0
    );
    assert!(!source.unserved_bases(domain).await.unwrap());
    for replica in [source, &joined.joiner] {
        replica
            .install_key_epoch(KeyMaterial::new(tags, 2, [77; 32]))
            .await
            .unwrap();
    }
    assert!(source.unserved_bases(domain).await.unwrap());
    assert!(joined.tags_need().await.is_some());
    source.compact(domain, 0).await.unwrap();
    assert!(!source.unserved_bases(domain).await.unwrap());
    let after = offered(source, &joined.lineage, &joined.keys[2], tags).await;
    assert_ne!(before, after.id().unwrap());
    assert_eq!(after.statement.seal, Some(joined.sealed.id().unwrap()));
    assert!(joined.rebootstrap().await.unwrap());
    assert_eq!(joined.tags_need().await, None);
    assert_eq!(tag_count(&joined.joiner, "one").await, 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_later_quarantine_does_not_keep_an_obsolete_import_at_a_covered_seal() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&lineage, &dir, "source", &a_key).await;
    let b = open(&lineage, &dir, "target", &b_key).await;
    follow_main(&lineage, &a).await;
    for row in 0..8 {
        insert(&a, &row.to_string(), &format!("{row:0>1000}")).await;
    }
    let cut = seal(&lineage, &a).await.id().unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    sync(&lineage, &a, &b, &b_key).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let scope = lineage.scope("items");
    let base = offered(&a, &lineage, &b_key, scope).await;
    let id = base.id().unwrap();
    b.begin_rebootstrap(base).await.unwrap();
    let page = a
        .checkpoint_page(
            b_key.public_key(),
            &lineage.credentials(3, &b_key),
            scope,
            id,
            None,
            4096,
        )
        .await
        .unwrap();
    assert!(page.next.is_some());
    b.stage_checkpoint_page(page).await.unwrap();
    assert!(!b.imports_directly(scope).await);
    insert(&a, "later", "after the cut").await;
    let hash = quarantine_latest(&a, &b).await;
    b.drop_unneeded_import(scope).await.unwrap();
    assert_eq!(
        b.rebootstrap_progress(scope).await.unwrap(),
        None,
        "the quarantine is past this checkpoint"
    );
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().finalized,
        Some(cut)
    );
    assert_ne!(
        b.receipt_status(hash).await.unwrap(),
        ReceiveStatus::Applied
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unpruned_peer_missing_sealed_positions_cannot_reset_a_losing_base() {
    let race = off_path_base(true).await;
    let items = race.lineage.scope("items");
    let empty_key = PrivateKey::new();
    let empty = open(&race.lineage, &race._dir, "empty", &empty_key).await;
    crate::tests::exchange_graphs(&race.b, &empty, race.lineage.domain).await;
    empty
        .follow_bookmark(race.lineage.domain, "main")
        .await
        .unwrap();
    let before = base(&race.a, items).await.unwrap();
    assert!(
        empty
            .checkpoint_status(items)
            .await
            .unwrap()
            .pruned_prefix
            .is_empty()
    );
    assert!(empty.frontier(items).await.unwrap().logs.is_empty());
    rebootstrap(
        &race.lineage,
        (&race.a, &race.keys[0]),
        (&empty, &empty_key),
    )
    .await
    .unwrap();
    assert_eq!(base(&race.a, items).await, Some(before));
    assert!(
        !race
            .a
            .checkpoint_status(items)
            .await
            .unwrap()
            .pruned_prefix
            .is_empty()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_worker_retaining_a_revoked_writers_log_serves_a_checkpoint_instead() {
    recover_revoked_tag(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn dropped_links_before_the_pull_do_not_exclude_the_only_repair() {
    recover_revoked_tag(true).await;
}

async fn recover_revoked_tag(drop_links: bool) {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let [writer_key, worker_key, key] = std::array::from_fn(|_| PrivateKey::new());
    let writer = open(&lineage, &dir, "writer", &writer_key).await;
    let worker = open(&lineage, &dir, "worker", &worker_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &worker).await;
    crate::tests::exchange_graphs(&worker, &writer, lineage.domain).await;
    insert(&worker, "item", "one").await;
    tag(&writer, "one").await;
    sync_scope(&lineage, &writer, &worker, &worker_key, tags).await;
    seal(&lineage, &worker).await;
    worker.compact(lineage.domain, 0).await.unwrap();
    let revoked = super::revoked_signers::node_revocation(
        &lineage,
        &writer_key,
        rocky_credentials::RevocationMode::Lost,
        Vec::new(),
    );
    for peer in [&worker, &device] {
        peer.learn_revocations(&revoked).await.unwrap();
    }
    assert!(
        worker
            .checkpoint_status(tags)
            .await
            .unwrap()
            .pruned_prefix
            .is_empty()
    );
    assert_eq!(tag_count(&worker, "one").await, 1);
    crate::tests::exchange_graphs(&worker, &device, lineage.domain).await;
    import_checkpoint(&lineage, &worker, &device, &key, items).await;
    let candidate = offered(&worker, &lineage, &key, tags).await.id().unwrap();
    assert_eq!(
        need(&device, &lineage, tags).await.unwrap().replay,
        crate::FrameReplay::Peers
    );
    assert!(
        device
            .wanted_seals(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
    let device = if drop_links {
        for _ in 0..crate::IMPORT_ATTEMPTS {
            let (mut client, server) = network::link::testing::sessions(
                (&device, key.clone(), lineage.credentials(3, &key)),
                (
                    &worker,
                    worker_key.clone(),
                    lineage.credentials(3, &worker_key),
                ),
            )
            .await
            .unwrap();
            client.disconnect_before_pull = true;
            let error = tokio::select! {
                result = client.rebootstrap_at_seals(&device) => result.unwrap_err(),
                () = serve(server,&worker) => panic!("worker ended first"),
            };
            assert!(
                matches!(error, Error::Application(ref cause) if cause.is::<network::link::LinkEnded>()),
                "{error:?}"
            );
            assert_eq!(client.sent_counts.checkpoint_requests, 1);
            assert_eq!(device.drop_abandoned_imports().await.unwrap(), vec![tags]);
        }
        device.close().await;
        open(&lineage, &dir, "device", &key).await
    } else {
        device
    };
    let failures = device.import_failures(tags, candidate).await.unwrap();
    for _ in 0..2 {
        assert!(
            rebootstrap(&lineage, (&device, &key), (&worker, &worker_key))
                .await
                .unwrap()
        );
        sync_scope(&lineage, &worker, &device, &key, tags).await;
    }
    assert_eq!((failures, base(&device, tags).await), (0, Some(candidate)));
    assert_eq!(tag_count(&device, "one").await, 1);
    assert!(need(&device, &lineage, tags).await.is_none());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn replaying_only_a_peers_writes_settles_a_lost_compaction_after_the_last_range() {
    let lineage = Lineage::pinned(113);
    let dir = Scratch::new().await;
    let [writer_key, key] = [114, 115].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let writer = open(&lineage, &dir, "writer", &writer_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &writer).await;
    insert(&writer, "first", "retained").await;
    churn(&writer, RIVAL_CHURN, "c").await;
    let lost = rivalled_seal(&lineage, &writer).await;
    crate::tests::exchange_graphs(&writer, &device, lineage.domain).await;
    sync(&lineage, &writer, &device, &key).await;
    device
        .set_retention_policy(
            items,
            crate::RetentionPolicy {
                copies: 0,
                window: 0,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(device.compact(lineage.domain, 0).await.unwrap().pruned > 0);
    let (winner, statements) = rival(&lineage, &lost);
    writer.receive_tip_statements(&statements).await.unwrap();
    writer.compact(lineage.domain, 0).await.unwrap();
    device.receive_tip_statements(&statements).await.unwrap();
    import_checkpoint(&lineage, &writer, &device, &key, tags).await;
    assert_eq!(
        need(&device, &lineage, items).await.unwrap().replay,
        crate::FrameReplay::Peers
    );
    let (mut client, server) = network::link::testing::sessions(
        (&device, key.clone(), lineage.credentials(3, &key)),
        (
            &writer,
            writer_key.clone(),
            lineage.credentials(3, &writer_key),
        ),
    )
    .await
    .unwrap();
    tokio::join!(
        async {
            assert!(client.rebootstrap_at_seals(&device).await.unwrap());
            assert!(base(&device, items).await.is_none());
            let moved = client.trade(&device, items, QUOTA).await.unwrap();
            assert!(moved.frames > 0);
            client.close().await.unwrap();
        },
        serve(server, &writer)
    );
    assert!(
        device
            .seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
    device.finalize_path(lineage.domain).await.unwrap();
    let status = device.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.rebootstrap, None, "{status:?}");
    assert_eq!(status.finalized, Some(winner.id().unwrap()));
    assert_eq!(titles(&device).await, titles(&writer).await);
}

async fn relay_with_a_tag_proven_only_by_the_receiver(complete: bool) {
    let lineage = Lineage::pinned(113);
    let dir = Scratch::new().await;
    let [mut writer_key, key, mut tag_key, relay_key] =
        [114, 115, 116, 117].map(|n| PrivateKey::from_bytes(&[n; 32]));
    if writer_key.public_key() < tag_key.public_key() {
        std::mem::swap(&mut tag_key, &mut writer_key);
    }
    let writer = open(&lineage, &dir, "writer", &writer_key).await;
    let tagger = open(&lineage, &dir, "tagger", &tag_key).await;
    let relay = open(&lineage, &dir, "relay", &relay_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    relay
        .set_role(crate::RoleConfig {
            role: crate::ReplicaRole::Partial,
        })
        .await
        .unwrap();
    relay.subscribe(items).await.unwrap();
    follow_main(&lineage, &writer).await;
    for peer in [&tagger, &relay, &device] {
        crate::tests::exchange_graphs(&writer, peer, lineage.domain).await;
    }
    tag(&tagger, "only").await;
    for (peer, peer_key) in [(&writer, &writer_key), (&device, &key)] {
        sync_scope(&lineage, &tagger, peer, peer_key, tags).await;
    }
    insert(&writer, "first", "retained").await;
    churn(&writer, RIVAL_CHURN, "c").await;
    let lost = rivalled_seal(&lineage, &writer).await;
    sync(&lineage, &writer, &device, &key).await;
    device
        .set_retention_policy(
            items,
            crate::RetentionPolicy {
                copies: 0,
                window: 0,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(device.compact(lineage.domain, 0).await.unwrap().pruned > 0);
    assert!(
        device
            .checkpoint_status(tags)
            .await
            .unwrap()
            .pruned_prefix
            .is_empty()
    );
    let old = base(&device, items).await.unwrap();
    let (winner, statements) = rival(&lineage, &lost);
    let [tag_mark, item_mark] = winner.statement.advances.as_slice() else {
        panic!("one writer per table")
    };
    assert_eq!(
        tag_mark.author,
        crate::writer::writer(&tag_key.public_key())
    );
    assert_eq!(tag_mark.sequence, 0);
    if complete {
        sync(&lineage, &writer, &relay, &relay_key).await;
    } else {
        let writes = crate::tests::stored_frames(
            &writer,
            "SELECT header,body FROM secure_operations ORDER BY sequence",
        )
        .await;
        for frame in writes
            .into_iter()
            .filter(|frame| frame.scope().unwrap() == items)
            .take(item_mark.sequence as usize)
        {
            relay.receive(frame).await.unwrap();
        }
    }
    writer.receive_tip_statements(&statements).await.unwrap();
    crate::tests::exchange_graphs(&writer, &relay, lineage.domain).await;
    assert_eq!(
        scalar(&relay, "SELECT count(*) FROM secure_placements").await,
        0
    );
    assert!(relay.frontier(tags).await.unwrap().logs.is_empty());
    assert!(base(&relay, items).await.is_none());
    writer.compact(lineage.domain, 0).await.unwrap();
    device.receive_tip_statements(&statements).await.unwrap();
    import_checkpoint(&lineage, &writer, &device, &key, tags).await;
    assert!(scalar(&device, "SELECT count(*) FROM secure_placements").await > 0);
    assert_eq!(
        need(&device, &lineage, items).await.unwrap().replay,
        crate::FrameReplay::Peers
    );
    for _ in 0..2 {
        let (mut client, server) = network::link::testing::sessions(
            (&device, key.clone(), lineage.credentials(3, &key)),
            (
                &relay,
                relay_key.clone(),
                lineage.credentials(3, &relay_key),
            ),
        )
        .await
        .unwrap();
        tokio::join!(
            async {
                assert!(client.rebootstrap_at_seals(&device).await.unwrap());
                client.trade(&device, items, QUOTA).await.unwrap();
                client.close().await.unwrap();
            },
            serve(server, &relay)
        );
    }
    device.close().await;
    let device = open(&lineage, &dir, "device", &key).await;
    if complete {
        device.finalize_path(lineage.domain).await.unwrap();
        let status = device.compaction_status(lineage.domain).await.unwrap();
        assert_eq!(status.rebootstrap, None, "{status:?}");
        assert_eq!(status.finalized, Some(winner.id().unwrap()));
        assert_eq!(titles(&device).await, titles(&writer).await);
    } else {
        assert_eq!(base(&device, items).await, Some(old));
        assert!(need(&device, &lineage, items).await.is_some());
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn relay_history_combines_with_the_receivers_proof_of_a_tag() {
    relay_with_a_tag_proven_only_by_the_receiver(true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn relay_history_missing_an_item_cannot_reset_the_base_despite_a_proven_tag() {
    relay_with_a_tag_proven_only_by_the_receiver(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn idle_placement_after_an_import_skips_the_retained_log_ranges() {
    let lineage = Lineage::pinned(120);
    let dir = Scratch::new().await;
    let [writer_key, key] = [121, 122].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let writer = open(&lineage, &dir, "writer", &writer_key).await;
    let device = open(&lineage, &dir, "device", &key).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &writer).await;
    insert(&writer, "p", "first").await;
    tag(&writer, "p").await;
    seal(&lineage, &writer).await;
    writer.compact(lineage.domain, 0).await.unwrap();
    crate::tests::exchange_graphs(&writer, &device, lineage.domain).await;
    for table in [items, tags] {
        import_checkpoint(&lineage, &writer, &device, &key, table).await;
    }
    device.finalize_path(lineage.domain).await.unwrap();
    let mut counts = Vec::new();
    for start in [0, 8] {
        for i in start..start + 8 {
            insert(&writer, &i.to_string(), "row").await;
            tag(&writer, &i.to_string()).await;
        }
        for table in [items, tags] {
            sync_scope(&lineage, &writer, &device, &key, table).await;
        }
        assert!(scalar(&device, "SELECT count(*) FROM secure_log_ranges").await >= 2 * (start + 8));
        assert!(device.wanted_placements().await.unwrap().is_empty());
        let counter = async || {
            device
                .inner
                .lock(crate::replica::Class::Background)
                .await
                .span_rows
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let before = counter().await;
        for _ in 0..2 {
            assert!(device.wanted_placements().await.unwrap().is_empty());
        }
        counts.push(counter().await - before);
    }
    assert_eq!(counts, [0, 0]);
}
