use super::generations::{Lineage, identity_insert, select, session, text};
use super::*;
use crate::TipStatement;
use rocky_core::{Commitment, ResourceScope, SqlValue, TipId, TypedRows};
use rocky_credentials::{
    AuthorMark, BOOKMARK_MOVE_FORMAT, BookmarkMoveStatement, SEAL_FORMAT, SealAction,
    SealStatement, SignedBookmarkMove, SignedCheckpointRecord, SignedSeal,
};

pub(super) type Replica = EncryptedReplica<TypedRows>;

pub(super) fn assert_empty_checkpoint(signed: &crate::SignedCheckpoint, seal: Commitment) {
    signed.verify_signature().unwrap();
    let statement = &signed.statement;
    assert_eq!(statement.seal, Some(seal));
    assert_eq!(statement.operations, 0);
    assert_eq!(statement.rows.count, 0);
    assert_eq!(statement.tombstones, 0);
    assert_eq!(statement.creations.count, 0);
    assert_eq!(
        statement.key_epoch(),
        Some(rocky_core::KeyEpoch::new(1, &[41; 32]))
    );
}

pub(super) async fn open(
    lineage: &Lineage,
    dir: &Scratch,
    name: &str,
    key: &PrivateKey,
) -> Replica {
    lineage
        .open(
            &dir.path().join(format!("{name}.db")),
            key,
            3,
            Some(lineage.projection(3)),
        )
        .await
        .unwrap()
}
pub(super) fn bookmark(lineage: &Lineage, from: Option<TipId>, to: TipId) -> TipStatement {
    TipStatement::Bookmark(
        SignedBookmarkMove::sign(
            BookmarkMoveStatement {
                format: BOOKMARK_MOVE_FORMAT,
                scope: lineage.domain,
                name: "main".into(),
                from,
                to: Some(to),
            },
            lineage.publisher(),
        )
        .unwrap(),
    )
}
pub(super) async fn follow_main(lineage: &Lineage, replica: &Replica) {
    let genesis = replica.followed_tip().await;
    replica
        .publish_tip_statements(&[bookmark(lineage, None, genesis)])
        .await
        .unwrap();
    replica
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
}
pub(super) fn sign_seal(lineage: &Lineage, tip: TipId, frontier: Vec<AuthorMark>) -> SignedSeal {
    let contents = crate::SealContents {
        advances: frontier,
        abandoned: Vec::new(),
    };
    sign_contents(lineage, tip, contents)
}
pub(super) fn sign_contents(
    lineage: &Lineage,
    tip: TipId,
    crate::SealContents {
        advances,
        abandoned,
    }: crate::SealContents,
) -> SignedSeal {
    SignedSeal::sign(
        SealStatement {
            format: SEAL_FORMAT,
            scope: lineage.domain,
            tip,
            advances,
            abandoned,
            action: SealAction::Continue {
                schema: lineage.definition(3).hash(),
            },
        },
        lineage.publisher(),
    )
    .unwrap()
}
pub(super) async fn seal(lineage: &Lineage, replica: &Replica) -> SignedSeal {
    let tip = replica.followed_tip().await;
    let frontier = replica.seal_frontier(lineage.domain, false).await.unwrap();
    publish_seal(lineage, replica, sign_seal(lineage, tip, frontier)).await
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn seal_matching(
    lineage: &Lineage,
    replica: &Replica,
    accepts: impl Fn(Commitment) -> bool,
) -> SignedSeal {
    for attempt in 0..256 {
        let tip = replica.followed_tip().await;
        let frontier = replica.seal_frontier(lineage.domain, false).await.unwrap();
        let seal = sign_seal(lineage, tip, frontier);
        if accepts(seal.id().unwrap()) {
            return publish_seal(lineage, replica, seal).await;
        }
        insert(replica, &format!("n{attempt}"), "more").await;
    }
    panic!("no winning sibling")
}

pub(super) async fn publish_seal(
    lineage: &Lineage,
    replica: &Replica,
    seal: SignedSeal,
) -> SignedSeal {
    let tip = seal.statement.tip;
    let next = seal.successor().unwrap().unwrap();
    replica
        .publish_tip_statements(&[
            TipStatement::Seal(seal.clone()),
            bookmark(lineage, Some(tip), next),
        ])
        .await
        .unwrap();
    seal
}
pub(super) async fn insert(replica: &Replica, key: &str, title: &str) {
    identity_insert(
        &session(replica).await,
        "INSERT INTO items(key,title) VALUES(?,?)",
        vec![text(key), text(title)],
    )
    .await
    .unwrap();
}
pub(super) async fn delete(replica: &Replica, key: &str) {
    session(replica)
        .await
        .run("DELETE FROM items WHERE key=?", vec![text(key)])
        .await
        .unwrap();
}
const RIVAL_CHURN: usize = 12;

async fn churn(replica: &Replica, cycles: usize, prefix: &str) {
    for cycle in 0..cycles {
        let key = format!("{prefix}{cycle}");
        insert(replica, &key, "churn").await;
        delete(replica, &key).await;
    }
}
pub(super) async fn scalar(replica: &Replica, sql: &str) -> i64 {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    match crate::storage::rows(&inner.conn, sql)
        .await
        .unwrap()
        .first()
        .map(Vec::as_slice)
    {
        Some([SqlValue::Integer(value)]) => *value,
        other => panic!("{other:?}"),
    }
}
async fn stored(replica: &Replica) -> (i64, i64) {
    (
        scalar(replica, "SELECT count(*) FROM secure_replayed_base").await,
        0,
    )
}
pub(super) async fn titles(replica: &Replica) -> Vec<Vec<SqlValue>> {
    select(replica, "SELECT key,title FROM items ORDER BY key").await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn rows_as_large_as_one_write_travel_in_checkpoints_and_through_a_relay() {
    let nearly_a_whole_write = "x".repeat(crate::network::MAX_PAGE_BYTES - 4096);
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let source = open(&lineage, &dir, "source", &keys[0]).await;
    follow_main(&lineage, &source).await;
    insert(&source, "a", "small").await;
    insert(&source, "b", &nearly_a_whole_write).await;
    insert(&source, "c", "small").await;
    insert(&source, "d", &nearly_a_whole_write).await;
    let sealed = seal(&lineage, &source).await.id().unwrap();
    let report = source.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(sealed), "{report:?}");

    let mut holder = source;
    for (name, key) in [("relay", &keys[1]), ("reader", &keys[2])] {
        let next = open(&lineage, &dir, name, key).await;
        next.publish_tip_statements(&holder.tip_statements(None, 32).await.unwrap())
            .await
            .unwrap();
        next.follow_bookmark(lineage.domain, "main").await.unwrap();
        import_checkpoint(&lineage, &holder, &next, key, lineage.scope("items")).await;
        assert_eq!(titles(&next).await, titles(&holder).await);
        holder = next;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compacting_at_a_seal_leaves_only_live_rows_and_survives_reopen() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = open(&lineage, &dir, "alice", &key).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "live", "kept").await;
    churn(&replica, 8, "a").await;
    assert_eq!(stored(&replica).await, (0, 0));
    let first = seal(&lineage, &replica).await;
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.waiting, None);
    assert_eq!(
        report.finalized,
        Some(first.id().unwrap()),
        "the maintenance step after a seal finalizes it"
    );
    assert_eq!(report.compacted, Some(first.id().unwrap()));
    assert_eq!(stored(&replica).await, (1, 0));
    assert_eq!(
        titles(&replica).await,
        vec![vec![text("live"), text("kept")]]
    );

    churn(&replica, 8, "b").await;
    insert(&replica, "later", "after the seal").await;
    let second = seal(&lineage, &replica).await;
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        report.compacted,
        Some(second.id().unwrap()),
        "the next seal compacts writes after the first"
    );
    assert_eq!(stored(&replica).await, (2, 0));
    let expected = vec![
        vec![text("later"), text("after the seal")],
        vec![text("live"), text("kept")],
    ];
    assert_eq!(titles(&replica).await, expected);
    drop(replica);
    let replica = open(&lineage, &dir, "alice", &key).await;
    assert_eq!(titles(&replica).await, expected);
    let status = replica.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.compacted, Some(second.id().unwrap()));
    assert!(status.uncompacted.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checking_served_bases_again_reuses_the_verified_checkpoint_chain() {
    use rocky_credentials::testing::chain_verifications_on_this_thread;
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "served", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "live", "kept").await;
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    assert!(!replica.unserved_bases(lineage.domain).await.unwrap());
    let before = chain_verifications_on_this_thread();
    for _ in 0..3 {
        assert!(!replica.unserved_bases(lineage.domain).await.unwrap());
    }
    assert_eq!(
        chain_verifications_on_this_thread(),
        before,
        "each pass checks every served base without verifying its chain again"
    );
}

pub(super) async fn sync(lineage: &Lineage, source: &Replica, target: &Replica, key: &PrivateKey) {
    sync_scope(lineage, source, target, key, lineage.scope("items")).await;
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
async fn update(replica: &Replica, key: &str, title: &str) {
    session(replica)
        .await
        .run(
            "UPDATE items SET title=? WHERE key=?",
            vec![text(title), text(key)],
        )
        .await
        .unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compacted_and_uncompacted_devices_apply_late_frames_across_two_seals_alike() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "x", "original").await;
    insert(&a, "y", "doomed").await;
    for (replica, key) in [(&b, &keys[1]), (&c, &keys[2])] {
        sync(&lineage, &a, replica, key).await;
        replica
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
    }
    let offline_on_genesis = &c;
    update(offline_on_genesis, "x", "late edit").await;
    update(offline_on_genesis, "y", "edit of a deleted row").await;
    insert(offline_on_genesis, "z", "late insert").await;
    delete(&a, "y").await;
    seal(&lineage, &a).await;
    insert(&a, "w", "between the seals").await;
    seal(&lineage, &a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    let compacted = a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(compacted.waiting, None);
    assert!(compacted.compacted.is_some());
    b.finalize_path(lineage.domain)
        .await
        .expect("finishing the path, as maintenance finalizes one seal per step");
    let status = b.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.finalized, compacted.finalized);
    assert_eq!(status.compacted, None);
    assert_eq!(status.uncompacted.len(), 2);
    c.receive_tip_statements(&a.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    sync(&lineage, &c, &a, &keys[0]).await;
    sync(&lineage, &c, &b, &keys[1]).await;
    let expected = vec![
        vec![text("w"), text("between the seals")],
        vec![text("x"), text("late edit")],
        vec![text("z"), text("late insert")],
    ];
    assert_eq!(titles(&a).await, expected);
    assert_eq!(
        titles(&b).await,
        expected,
        "late offline frames walk both seals and apply alike on a compacted and an uncompacted device"
    );
    sync(&lineage, &a, &c, &keys[2]).await;
    assert_eq!(
        titles(&c).await,
        expected,
        "the offline writer, back online, follows main to the same rows"
    );
}

async fn sealed_eras(replica: &Replica) -> std::collections::BTreeMap<Commitment, i64> {
    replica
        .replayed_positions()
        .await
        .unwrap()
        .into_iter()
        .filter(|(_, (_, sealed))| *sealed)
        .map(|(transaction, ((era, _), _))| (transaction, era))
        .collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_scope_held_after_compaction_places_writes_in_the_era_of_their_first_seal() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "x", "first").await;
    identity_insert(
        &session(&a).await,
        "INSERT INTO tags(key,label) VALUES(?,?)",
        vec![text("t"), text("before the first seal")],
    )
    .await
    .unwrap();
    seal(&lineage, &a).await;
    insert(&a, "y", "between the seals").await;
    seal(&lineage, &a).await;

    let j = lineage
        .open_scoped(&dir.path().join("j.db"), &keys[1], false, &["items"])
        .await
        .unwrap();
    crate::tests::exchange_graphs(&a, &j, lineage.domain).await;
    sync(&lineage, &a, &j, &keys[1]).await;
    j.finalize_path(lineage.domain).await.unwrap();
    assert!(
        j.compact(lineage.domain, 0)
            .await
            .unwrap()
            .compacted
            .is_some()
    );
    drop(j);
    let j = open(&lineage, &dir, "j", &keys[1]).await;
    sync_scope(&lineage, &a, &j, &keys[1], lineage.scope("tags")).await;
    j.finalize_path(lineage.domain).await.unwrap();

    a.finalize_path(lineage.domain).await.unwrap();
    let expected = sealed_eras(&a).await;
    let placed = sealed_eras(&j).await;
    assert_eq!(placed.len(), 3, "{placed:?}");
    for (transaction, era) in &placed {
        assert_eq!(
            expected.get(transaction),
            Some(era),
            "a seal compacted away before its scope was held still decides the era of the writes it covers"
        );
    }
}

fn lower_rival(lineage: &Lineage, seal: &SignedSeal) -> Option<SignedSeal> {
    let latest = seal.statement.advances.last()?.sequence;
    (1..=latest)
        .map(|fewer| {
            let mut statement = seal.statement.clone();
            statement.advances.last_mut().unwrap().sequence = latest - fewer;
            SignedSeal::sign(statement, lineage.publisher()).unwrap()
        })
        .find(|rival| rival.id().unwrap() < seal.id().unwrap())
}
async fn unpublished_seal_with_rival(lineage: &Lineage, replica: &Replica) -> Option<SignedSeal> {
    let tip = replica.followed_tip().await;
    let advances = replica
        .seal_contents(lineage.domain, tip, false)
        .await
        .unwrap()
        .advances;
    let seal = sign_seal(lineage, tip, advances);
    let rival = lower_rival(lineage, &seal)?;
    let mark = rival.statement.advances.last()?;
    let graph = replica.tip_graph(lineage.domain).await.unwrap();
    if let Some(parent) = graph.parent_seal(tip).unwrap()
        && graph
            .seal_frontier(parent)
            .unwrap()
            .iter()
            .any(|prior| prior.author == mark.author && prior.sequence > mark.sequence)
    {
        return None;
    }
    Some(seal)
}
async fn seal_with_rival(lineage: &Lineage, replica: &Replica) -> Option<SignedSeal> {
    let seal = unpublished_seal_with_rival(lineage, replica).await?;
    Some(publish_seal(lineage, replica, seal).await)
}
async fn rivalled_seal(lineage: &Lineage, replica: &Replica) -> SignedSeal {
    let seal = churn_until_a_seal_has_a_rival(lineage, replica).await;
    publish_seal(lineage, replica, seal).await
}
async fn churn_until_a_seal_has_a_rival(lineage: &Lineage, replica: &Replica) -> SignedSeal {
    for attempt in 0.. {
        if let Some(seal) = unpublished_seal_with_rival(lineage, replica).await {
            return seal;
        }
        churn(replica, 1, &format!("rival{attempt}-")).await;
    }
    unreachable!()
}
fn rival(lineage: &Lineage, seal: &SignedSeal) -> (SignedSeal, Vec<TipStatement>) {
    let rival = lower_rival(lineage, seal).expect("a rival with a lower digest");
    let next = rival.successor().unwrap().unwrap();
    let statements = vec![
        TipStatement::Seal(rival.clone()),
        bookmark(lineage, Some(seal.statement.tip), next),
    ];
    (rival, statements)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_left_uncompacted_that_loses_is_rebuilt_and_a_compacted_one_rebootstraps() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = open(&lineage, &dir, "keep", &key).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "a", "first").await;
    churn(&replica, RIVAL_CHURN, "c").await;
    let first = seal(&lineage, &replica).await;
    insert(&replica, "b", "second").await;
    let second = rivalled_seal(&lineage, &replica).await;
    let report = replica.compact(lineage.domain, 1).await.unwrap();
    assert_eq!(report.finalized, Some(second.id().unwrap()));
    assert_eq!(report.compacted, Some(first.id().unwrap()));
    let (winner, statements) = rival(&lineage, &second);
    replica.receive_tip_statements(&statements).await.unwrap();
    assert_eq!(
        replica.followed_tip().await,
        winner.successor().unwrap().unwrap(),
        "a device whose uncompacted seal loses ends on the winner"
    );
    let status = replica.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.rebootstrap, None);
    assert_eq!(
        status.compacted,
        Some(first.id().unwrap()),
        "the device rebuilds from its base at the first seal"
    );
    assert_eq!(
        titles(&replica).await,
        vec![
            vec![text("a"), text("first")],
            vec![text("b"), text("second")]
        ]
    );
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(winner.id().unwrap()));

    insert(&replica, "c", "third").await;
    churn(&replica, RIVAL_CHURN, "d").await;
    let third = rivalled_seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let (winner, statements) = rival(&lineage, &third);
    replica.receive_tip_statements(&statements).await.unwrap();
    assert_eq!(
        replica.followed_tip().await,
        winner.successor().unwrap().unwrap()
    );
    let status = replica.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(
        status.rebootstrap,
        Some(third.id().unwrap()),
        "with nothing left uncompacted, a winning rival needs a rebootstrap"
    );
    let refused = session(&replica)
        .await
        .run("DELETE FROM items WHERE key=?", vec![text("a")])
        .await;
    assert!(
        refused
            .as_ref()
            .is_err_and(|error| error.to_string().contains("rebootstrap")),
        "writes are refused while a rebootstrap is needed: {refused:?}"
    );
    let scope = lineage.scope("items");
    let needs = replica.seal_rebootstraps(lineage.domain).await.unwrap();
    assert_eq!(
        needs,
        vec![crate::SealRebootstrap {
            scope,
            listed: Vec::new(),
            replay: crate::FrameReplay::Local,
            alignment: None,
        }],
        "with no checkpoint listed at the winner, a device holding every frame replays them"
    );
    replica.replay_at_seals(scope, true).await.unwrap();
    let status = replica.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(
        (status.rebootstrap, status.compacted),
        (None, None),
        "a reset replays retained frames without waiting for another incoming frame"
    );
    let expected = vec![
        vec![text("a"), text("first")],
        vec![text("b"), text("second")],
        vec![text("c"), text("third")],
    ];
    assert_eq!(titles(&replica).await, expected);
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(winner.id().unwrap()));
    insert(&replica, "d", "after the rebootstrap").await;
    assert_eq!(titles(&replica).await.len(), 4);
}

pub(super) async fn import_checkpoint(
    lineage: &Lineage,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) -> Commitment {
    import_checkpoint_report(lineage, source, target, key, scope)
        .await
        .checkpoint
}
pub(super) async fn import_checkpoint_report(
    lineage: &Lineage,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) -> crate::RebootstrapReport {
    let credentials = lineage.credentials(3, key);
    import_checkpoint_with(credentials, source, target, key, scope).await
}
pub(super) async fn import_checkpoint_with(
    credentials: rocky_credentials::CredentialChain,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) -> crate::RebootstrapReport {
    let checkpoint = stage_checkpoint_with(credentials, source, target, key, scope).await;
    let report = target.finish_rebootstrap(scope).await.unwrap();
    assert_eq!(report.checkpoint, checkpoint);
    report
}
pub(super) async fn meets_a_third_device(
    lineage: &Lineage,
    replica: &Replica,
    third: &Replica,
    _scopes: &[ResourceScope],
) {
    crate::tests::exchange_graphs(replica, third, lineage.domain).await;
}
async fn stage_checkpoint_with(
    credentials: rocky_credentials::CredentialChain,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) -> Commitment {
    source
        .admit_peer(key.public_key(), &credentials, target.followed_tip().await)
        .await
        .unwrap();
    let offered = source
        .checkpoint_offer(key.public_key(), &credentials, scope)
        .await
        .unwrap()
        .expect("a checkpoint at a seal");
    let checkpoint = offered.id().unwrap();
    target.begin_rebootstrap(offered).await.unwrap();
    let mut after = None;
    loop {
        let page = source
            .checkpoint_page(
                key.public_key(),
                &credentials,
                scope,
                checkpoint,
                after,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        after = page.next;
        target.stage_checkpoint_page(page).await.unwrap();
        if after.is_none() {
            break;
        }
    }
    checkpoint
}
pub(super) async fn last_operation(replica: &Replica, scope: ResourceScope) -> Hash {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let records = crate::storage::collect_rows(
        inner
            .conn
            .query(
                "SELECT hash FROM secure_operations WHERE scope=? ORDER BY sequence DESC LIMIT 1",
                [encode(&scope).unwrap()],
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    let [SqlValue::Blob(hash)] = records[0].as_slice() else {
        panic!("operation");
    };
    Hash::from_bytes(hash.as_slice().try_into().unwrap())
}
pub(super) async fn live_mark(
    replica: &Replica,
    scope: ResourceScope,
    author: crate::writer::WriterId,
) -> u64 {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let records = crate::storage::collect_rows(
        inner
            .conn
            .query(
                "SELECT sequence FROM secure_identity_marks WHERE scope=? AND author=?",
                crate::storage::bindings(vec![
                    SqlValue::Blob(encode(&scope).unwrap()),
                    crate::writer::writer_value(author),
                ]),
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    match records.first().map(Vec::as_slice) {
        Some([SqlValue::Integer(sequence)]) => u64::try_from(*sequence).unwrap(),
        None => 0,
        other => panic!("{other:?}"),
    }
}
pub(super) async fn list_checkpoints(lineage: &Lineage, replica: &Replica) -> Vec<TipStatement> {
    let records: Vec<TipStatement> = replica
        .unlisted_checkpoints(lineage.domain)
        .await
        .unwrap()
        .into_iter()
        .map(|statement| {
            TipStatement::Checkpoint(Box::new(
                SignedCheckpointRecord::sign(statement, lineage.publisher()).unwrap(),
            ))
        })
        .collect();
    replica.publish_tip_statements(&records).await.unwrap();
    assert!(
        replica
            .unlisted_checkpoints(lineage.domain)
            .await
            .unwrap()
            .is_empty()
    );
    records
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_compacted_seal_that_loses_rebootstraps_from_a_checkpoint_the_graph_lists() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "x", "kept").await;
    churn(&a, RIVAL_CHURN, "c").await;
    sync(&lineage, &a, &b, &keys[1]).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    insert(&a, "y", "late").await;
    let sealed_with_a_birth_last_so_the_rival_excludes_a_newer_identity = loop {
        if let Some(seal) = seal_with_rival(&lineage, &a).await {
            break seal;
        }
        delete(&a, "y").await;
        insert(&a, "y", "late").await;
    };
    let sealed = sealed_with_a_birth_last_so_the_rival_excludes_a_newer_identity;
    a.compact(lineage.domain, 0).await.unwrap();
    sync(&lineage, &a, &b, &keys[1]).await;
    let (winner, statements) = rival(&lineage, &sealed);
    b.receive_tip_statements(&statements).await.unwrap();
    let report = b.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(winner.id().unwrap()));
    let records = list_checkpoints(&lineage, &b).await;
    assert_eq!(records.len(), 2);

    a.receive_tip_statements(&b.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    let status = a.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(
        status.rebootstrap,
        Some(sealed.id().unwrap()),
        "learning the winner and its record, the compacted seal lost"
    );
    let graph = a.tip_graph(lineage.domain).await.unwrap();
    let listed = graph.checkpoints_at(winner.id().unwrap()).unwrap();
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .all(|record| record.statement.signer == keys[1].public_key())
    );
    let scope = lineage.scope("items");
    let needs = a.seal_rebootstraps(lineage.domain).await.unwrap();
    assert_eq!(needs.len(), 2);
    for need in &needs {
        let record = listed
            .iter()
            .find(|record| record.statement.table == need.scope)
            .unwrap();
        assert_eq!(need.listed, vec![record.statement.checkpoint]);
    }
    let listed_items = listed
        .iter()
        .find(|record| record.statement.table == scope)
        .unwrap();
    let tags = lineage.scope("tags");
    b.admit_peer(
        keys[0].public_key(),
        &lineage.credentials(3, &keys[0]),
        a.followed_tip().await,
    )
    .await
    .unwrap();
    let empty = b
        .checkpoint_offer(
            keys[0].public_key(),
            &lineage.credentials(3, &keys[0]),
            tags,
        )
        .await
        .unwrap()
        .unwrap();
    assert_empty_checkpoint(&empty, winner.id().unwrap());
    let imported_empty = import_checkpoint(&lineage, &b, &a, &keys[0], tags).await;
    assert_eq!(imported_empty, empty.id().unwrap());
    assert_eq!(scalar(&a, "SELECT count(*) FROM tags").await, 0);

    let offered = b
        .checkpoint_offer(
            keys[0].public_key(),
            &lineage.credentials(3, &keys[0]),
            scope,
        )
        .await
        .unwrap()
        .unwrap();
    let [mark] = offered.statement.identities.as_slice() else {
        panic!("{:?}", offered.statement.identities);
    };
    let late = live_mark(&a, scope, mark.author).await;
    assert!(
        mark.sequence < late,
        "the winner's marks cover only identities its own state created: {mark:?} {late}"
    );
    let y = last_operation(&a, scope).await;
    let report = import_checkpoint_report(&lineage, &b, &a, &keys[0], scope).await;
    assert_eq!(report.checkpoint, listed_items.statement.checkpoint);
    assert!(report.rejected.is_empty(), "{:?}", report.rejected);
    assert!(
        report.reapplied.contains(&y),
        "frames the winner left out apply again on top as late frames: {report:?}"
    );
    assert_eq!(live_mark(&a, scope, mark.author).await, late);
    assert!(a.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    let status = a.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.rebootstrap, None);
    assert_eq!(titles(&a).await, titles(&b).await);
    assert_eq!(
        titles(&a).await,
        vec![vec![text("x"), text("kept")], vec![text("y"), text("late")]]
    );
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.waiting, None);
    assert_eq!(
        report.compacted,
        Some(winner.id().unwrap()),
        "it finalizes from the imported base and compacts at the winner"
    );
    insert(&a, "z", "after").await;
    assert_eq!(titles(&a).await.len(), 3);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_pruned_device_whose_compacted_seal_loses_replays_frames_from_a_peer() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    follow_main(&lineage, &a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let scope = lineage.scope("items");
    a.set_retention_policy(
        scope,
        crate::RetentionPolicy {
            required: BTreeSet::from([rocky_credentials::PeerId::of(keys[1].public_key())]),
            behind: BTreeSet::new(),
            copies: 1,
            window: 0,
        },
    )
    .await
    .unwrap();
    insert(&a, "x", "kept").await;
    churn(&a, RIVAL_CHURN, "c").await;
    insert(&a, "y", "late").await;
    let sealed = rivalled_seal(&lineage, &a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    a.acknowledge_frontier(
        keys[1].public_key(),
        &lineage.credentials(3, &keys[1]),
        &b.frontier(scope).await.unwrap(),
    )
    .await
    .unwrap();
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert!(report.pruned > 0);
    let (_, statements) = rival(&lineage, &sealed);
    b.receive_tip_statements(&statements).await.unwrap();
    a.receive_tip_statements(&statements).await.unwrap();
    let needs = a.seal_rebootstraps(lineage.domain).await.unwrap();
    assert_eq!(needs.len(), 2);
    assert_eq!(
        needs
            .iter()
            .find(|need| need.scope == scope)
            .unwrap()
            .replay,
        crate::FrameReplay::Peers
    );
    let tags = lineage.scope("tags");
    assert_eq!(
        needs.iter().find(|need| need.scope == tags).unwrap().replay,
        crate::FrameReplay::Local
    );
    a.replay_at_seals(tags, false).await.unwrap();
    assert!(
        a.seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .iter()
            .all(|need| need.scope != tags)
    );
    drop(a);
    let a = lineage
        .reopen(&dir.path().join("a.db"), &keys[0], 3, 3)
        .await
        .unwrap();
    assert!(
        a.seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .iter()
            .all(|need| need.scope != tags)
    );
    assert_eq!(scalar(&a, "SELECT count(*) FROM tags").await, 0);
    assert!(
        a.replay_at_seals(scope, false)
            .await
            .is_err_and(|error| error.to_string().contains("peer")),
        "pruned frames must come from a peer"
    );
    let keep_what_it_holds = true;
    a.replay_at_seals(scope, keep_what_it_holds).await.unwrap();
    let label = crate::scope_label(&scope);
    let waiting = a.blockers().await.unwrap();
    use super::blockers::assert_named;
    assert_named(
        &waiting,
        &label,
        |kind| *kind == crate::BlockerKind::RestorationGuard,
        crate::ClearsBy::AnyPeer,
    );
    let refusal = super::blockers::refused(
        identity_insert(
            &session(&a).await,
            "INSERT INTO items(key,title) VALUES(?,?)",
            vec![text("r"), text("refused")],
        )
        .await,
    );
    assert_named(
        &refusal,
        &label,
        |kind| matches!(kind, crate::BlockerKind::SealRebootstrap { .. }),
        crate::ClearsBy::AnyPeer,
    );
    assert!(
        refusal.iter().all(|blocker| waiting.contains(blocker)) && !refusal.is_empty(),
        "{refusal:?} in {waiting:?}"
    );
    assert_eq!(scalar(&a,"SELECT count(*) FROM secure_seal_anchors a JOIN secure_scope_state s ON s.id=a.scope WHERE s.scope=(SELECT scope FROM secure_restoration_guards LIMIT 1)").await,0);
    assert!(
        a.compaction_status(lineage.domain)
            .await
            .unwrap()
            .waiting
            .is_some()
    );
    sync(&lineage, &b, &a, &keys[0]).await;
    a.restored(scope).await.unwrap();
    assert_eq!(
        a.compaction_status(lineage.domain)
            .await
            .unwrap()
            .rebootstrap,
        None
    );
    let cleared = a.blockers().await.unwrap();
    assert!(
        cleared.iter().all(|blocker| !matches!(
            blocker.kind,
            crate::BlockerKind::RestorationGuard
                | crate::BlockerKind::LostCompaction
                | crate::BlockerKind::SealRebootstrap { .. }
                | crate::BlockerKind::PendingFrames { .. }
        )),
        "{cleared:?}"
    );
    assert_eq!(titles(&a).await, titles(&b).await);
    assert_eq!(
        titles(&a).await,
        vec![vec![text("x"), text("kept")], vec![text("y"), text("late")]]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compaction_at_seals_plateaus_under_insert_delete_churn() {
    let lineage = Lineage::pinned(121);
    let dir = Scratch::new().await;
    let keys = [122, 123].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    follow_main(&lineage, &a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let scope = lineage.scope("items");
    let mut limits = a.retention_limits().await;
    limits.handles = 4;
    a.set_retention_limits(limits).await.unwrap();
    a.set_retention_policy(
        scope,
        crate::RetentionPolicy {
            required: BTreeSet::from([rocky_credentials::PeerId::of(keys[1].public_key())]),
            behind: BTreeSet::new(),
            copies: 1,
            window: 0,
        },
    )
    .await
    .unwrap();
    let empty_seal = seal(&lineage, &a).await.id().unwrap();
    a.compact(lineage.domain, 0).await.unwrap();
    insert(&a, "live", "kept").await;
    let mut plateau = None;
    let mut admission: Option<receipts::Accounting> = None;
    for cycle in 1..=64 {
        churn(&a, 1, &format!("cycle{cycle}-")).await;
        if ![16, 64].contains(&cycle) {
            continue;
        }
        seal(&lineage, &a).await;
        sync(&lineage, &a, &b, &keys[1]).await;
        a.acknowledge_frontier(
            keys[1].public_key(),
            &lineage.credentials(3, &keys[1]),
            &b.frontier(scope).await.unwrap(),
        )
        .await
        .unwrap();
        let report = a.compact(lineage.domain, 0).await.unwrap();
        assert_eq!(report.blocked, Vec::new());
        assert!(report.pruned > 0);
        let verified = crate::storage::collect_rows(
            a.inner
                .lock(crate::replica::Class::Background)
                .await
                .conn
                .query(
                    "SELECT s.scope,b.position,f.seal,c.signed FROM secure_seal_bounds b JOIN secure_scope_state s ON s.id=b.scope JOIN secure_finalized f ON f.depth=b.depth JOIN secure_checkpoints c ON c.scope=s.id",
                    (),
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        let [record] = verified.as_slice() else {
            panic!("one current verification bound for the unchanged empty scope")
        };
        assert_eq!(
            record[0],
            SqlValue::Blob(encode(&lineage.scope("tags")).unwrap())
        );
        assert_eq!(record[1], SqlValue::Integer(0));
        assert_eq!(
            record[2],
            SqlValue::Blob(report.compacted.unwrap().to_vec())
        );
        let SqlValue::Blob(bytes) = &record[3] else {
            panic!("signed empty base")
        };
        let empty = crate::SignedCheckpoint::from_bytes(bytes).unwrap();
        assert_eq!(empty.statement.scope, lineage.scope("tags"));
        assert_empty_checkpoint(&empty, empty_seal);
        let counts = (
            stored(&a).await,
            scalar(&a, "SELECT count(*) FROM secure_stubs").await,
            scalar(&a, "SELECT count(*) FROM secure_operations").await,
            scalar(&a, "SELECT count(*) FROM secure_applied").await,
            scalar(&a, "SELECT count(*) FROM secure_handles").await,
            scalar(&a, "SELECT count(*) FROM secure_finalized").await,
            scalar(
                &a,
                "SELECT (SELECT count(*) FROM secure_seal_bounds)+(SELECT count(*) FROM secure_seal_drops)",
            )
            .await,
        );
        println!("seal compaction churn: cycles={cycle}; {counts:?}");
        assert_eq!(
            counts,
            ((1, 0), 0, 0, 0, 4, 1, 1),
            "one live base row and the latest empty-scope proof remain"
        );
        if let Some(previous) = plateau {
            assert_eq!(previous, counts);
        }
        plateau = Some(counts);
        let measured = receipts::accounting(&a, &dir.path().join("a.db"), cycle).await;
        if let Some(previous) = admission {
            assert_eq!(
                measured.entries, previous.entries,
                "replayed inserts are no births, so admission evidence does not grow"
            );
            assert_eq!(measured.grants, previous.grants);
            assert_eq!(measured.chains, previous.chains);
            assert_eq!(measured.bounded, previous.bounded);
            assert_eq!(measured.logical_bytes, previous.logical_bytes);
        }
        admission = Some(measured);
    }
    assert_eq!(titles(&a).await, vec![vec![text("live"), text("kept")]]);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pruning_at_seals_bounds_replayed_rows_and_keeps_own_outcomes() {
    let lineage = Lineage::pinned(131);
    let dir = Scratch::new().await;
    let keys = [132, 133].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    follow_main(&lineage, &a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let scope = lineage.scope("items");
    a.set_retention_policy(
        scope,
        crate::RetentionPolicy {
            required: BTreeSet::from([rocky_credentials::PeerId::of(keys[1].public_key())]),
            behind: BTreeSet::new(),
            copies: 1,
            window: 0,
        },
    )
    .await
    .unwrap();
    let first = identity_insert(
        &session(&a).await,
        "INSERT INTO items(key,title) VALUES(?,?)",
        vec![text("first"), text("kept")],
    )
    .await
    .unwrap()
    .committed
    .expect("a replicated commit")
    .handle;
    let first = a.transaction_of(first);
    let sealed_applied = Some(rocky_core::replay::TransactionOutcome::Applied { sealed: true });
    let replayed = "SELECT count(*) FROM secure_replayed";
    let mut plateau = None;
    let mut placed = std::collections::BTreeMap::new();
    for round in 1..=6 {
        churn(&a, 6, &format!("round{round}-")).await;
        insert(&a, &format!("live{round}"), "kept").await;
        assert!(scalar(&a, replayed).await >= 13);
        seal(&lineage, &a).await;
        sync(&lineage, &a, &b, &keys[1]).await;
        a.acknowledge_frontier(
            keys[1].public_key(),
            &lineage.credentials(3, &keys[1]),
            &b.frontier(scope).await.unwrap(),
        )
        .await
        .unwrap();
        placed.extend(a.replayed_positions().await.unwrap());
        let report = a.compact(lineage.domain, 0).await.unwrap();
        assert_eq!(report.blocked, Vec::new());
        assert!(report.pruned > 0);
        let pruned = a.pruned_sealed_positions(lineage.domain).await.unwrap();
        for (transaction, position) in &pruned {
            assert_eq!(
                position,
                &crate::PrunedPosition::At(placed[transaction].0.clone()),
                "a pruned write reports the place its seal gave it"
            );
        }
        assert!(pruned.contains_key(&first));
        a.audit(scope).await.unwrap();
        let remaining = (
            scalar(&a, replayed).await,
            scalar(&a, "SELECT count(*) FROM secure_replayed WHERE sealed=0").await,
            scalar(&a, "SELECT count(*) FROM secure_operations").await,
        );
        assert_eq!(
            remaining,
            (1, 0, 0),
            "only the latest replayed clock outlives the pruned operations of round {round}"
        );
        if let Some(previous) = plateau {
            assert_eq!(previous, remaining);
        }
        plateau = Some(remaining);
        assert_eq!(
            a.transaction_outcome(first).await.unwrap(),
            sealed_applied,
            "a pruned own transaction still reports its sealed outcome"
        );
    }
    assert!(
        scalar(
            &a,
            "SELECT count(*) FROM secure_kept_outcomes WHERE sealed=1 AND based=0"
        )
        .await
            > 0
    );
    drop(a);
    let a = lineage
        .reopen(&dir.path().join("a.db"), &keys[0], 3, 3)
        .await
        .unwrap();
    a.audit(scope).await.unwrap();
    assert_eq!(a.transaction_outcome(first).await.unwrap(), sealed_applied);
    insert(&a, "after", "reopen").await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    a.audit(scope).await.unwrap();
    let mut expected = vec![
        vec![text("after"), text("reopen")],
        vec![text("first"), text("kept")],
    ];
    expected.extend((1..=6).map(|round| vec![text(&format!("live{round}")), text("kept")]));
    expected.sort_by(|left, right| format!("{left:?}").cmp(&format!("{right:?}")));
    let mut held = titles(&a).await;
    held.sort_by(|left, right| format!("{left:?}").cmp(&format!("{right:?}")));
    assert_eq!(held, expected);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn rebuilding_from_a_base_preserves_the_outcome_between_pruning_and_retirement() {
    let lineage = Lineage::pinned(131);
    let dir = Scratch::new().await;
    let key = PrivateKey::from_bytes(&[132; 32]);
    let replica = open(&lineage, &dir, "writer", &key).await;
    follow_main(&lineage, &replica).await;
    let scope = lineage.scope("items");
    replica
        .set_retention_policy(
            scope,
            crate::RetentionPolicy {
                copies: 0,
                ..crate::RetentionPolicy::default()
            },
        )
        .await
        .unwrap();
    let written = identity_insert(
        &session(&replica).await,
        "INSERT INTO items(key,title) VALUES('first','kept')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    let token = replica.transaction_of(written.handle);
    let applied = Some(rocky_core::replay::TransactionOutcome::Applied { sealed: true });
    seal(&lineage, &replica).await;
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.pruned, 1);
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_replayed").await,
        1
    );
    assert_eq!(replica.transaction_outcome(token).await.unwrap(), applied);
    replica.mark_rederive_for_test(scope).await.unwrap();
    replica.rederive().await.unwrap();
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_replayed_rederive").await,
        0
    );
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_replayed").await,
        0,
        "a pruned frame can return with the same hash"
    );
    assert_eq!(
        scalar(
            &replica,
            "SELECT count(*) FROM secure_kept_outcomes WHERE deciding_seal IS NOT NULL"
        )
        .await,
        1
    );
    assert_eq!(replica.transaction_outcome(token).await.unwrap(), applied);
    assert_eq!(
        titles(&replica).await,
        vec![vec![text("first"), text("kept")]]
    );
    insert(&replica, "second", "later").await;
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_replayed").await,
        1
    );
    drop(replica);
    let reopened = lineage
        .reopen(&dir.path().join("writer.db"), &key, 3, 3)
        .await
        .unwrap();
    assert_eq!(reopened.transaction_outcome(token).await.unwrap(), applied);
    reopened.audit(scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pruning_drains_a_replayed_backlog_larger_than_a_step_on_an_idle_scope() {
    let lineage = Lineage::pinned(134);
    let dir = Scratch::new().await;
    let a = open(&lineage, &dir, "a", &PrivateKey::from_bytes(&[135; 32])).await;
    follow_main(&lineage, &a).await;
    let scope = lineage.scope("items");
    churn(&a, 2 * crate::replica::checkpoint::STEP_OPERATIONS, "held-").await;
    insert(&a, "live", "kept").await;
    seal(&lineage, &a).await;
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.pruned, 0, "no policy prunes nothing");
    let replayed = "SELECT count(*) FROM secure_replayed";
    let held = scalar(&a, replayed).await;
    assert!(held > 2 * crate::replica::checkpoint::STEP_OPERATIONS as i64);
    let hold = |sealed: i64| {
        let a = &a;
        async move {
            let inner = a.inner.lock(crate::replica::Class::Background).await;
            inner
                .conn
                .execute(&format!("UPDATE secure_replayed SET sealed={sealed}"), ())
                .await
                .unwrap();
        }
    };
    hold(0).await;
    a.set_retention_policy(
        scope,
        crate::RetentionPolicy {
            copies: 0,
            ..crate::RetentionPolicy::default()
        },
    )
    .await
    .unwrap();
    let report = a.prune(scope).await.unwrap();
    assert_eq!(report.blocked, None);
    assert!(report.pruned > 0);
    assert_eq!(scalar(&a, "SELECT count(*) FROM secure_applied").await, 0);
    assert_eq!(
        scalar(&a, replayed).await,
        held,
        "a guard holds every replayed row whose operation is pruned"
    );
    hold(1).await;
    assert_eq!(
        a.prune(scope).await.unwrap(),
        crate::PruneReport {
            pruned: 0,
            blocked: None
        }
    );
    assert_eq!(
        scalar(&a, replayed).await,
        1,
        "an idle scope drains a released backlog of several steps in one prune"
    );
    a.audit(scope).await.unwrap();
    assert_eq!(titles(&a).await, vec![vec![text("live"), text("kept")]]);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn changing_one_table_keeps_the_other_base_observer_and_session_untouched() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "alice", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "a", "before").await;
    identity_insert(
        &session(&replica).await,
        "INSERT INTO tags(key,label) VALUES('tag','kept')",
        vec![],
    )
    .await
    .unwrap();
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let tags = lineage.scope("tags");
    let before = replica.checkpoint(tags).await.unwrap();
    update(&replica, "a", "after").await;
    seal(&lineage, &replica).await;
    let session = session(&replica).await;
    let mut observer = replica.observe_tables(Some(&["tags"])).unwrap();
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        replica.checkpoint(tags).await.unwrap().to_bytes().unwrap(),
        before.to_bytes().unwrap()
    );
    assert!(
        observer
            .try_next()
            .unwrap()
            .is_none_or(|change| change.tables.is_empty())
    );
    let rows = session.run("SELECT label FROM tags", vec![]).await.unwrap();
    assert_eq!(rows.rows, vec![vec![text("kept")]]);
}

mod abandoned_imports;
mod anchors;
pub(in crate::tests) mod audit;
#[cfg(not(target_family = "wasm"))]
mod author_history;
mod bounded;
mod carried_ledgers;
mod cascades;
mod deferred;
mod eligibility;
mod identities;
mod lost_bases;
#[cfg(not(target_family = "wasm"))]
mod measurement;
mod moving_tips;
mod open_members;
mod outdated_bases;
mod own;
mod own_frames;
mod partial_reads;
mod passive;
pub(super) mod pruned_peers;
mod readiness;
mod receipts;
mod relief;
pub(super) mod revoked_signers;
mod scope_local;
mod settled_visits;
mod staged_batches;
mod staged_switches;
mod wanted;

mod restoration;

mod state_advice;

mod incremental;

#[tokio::test]
async fn losing_access_after_sealing_an_unacknowledged_write_preserves_the_decision() {
    access_loss(false).await;
}

#[tokio::test]
async fn losing_access_before_learning_the_seal_leaves_the_drop_open() {
    access_loss(true).await;
}

async fn access_loss(before_learning_seal: bool) {
    let lineage = Lineage::pinned(170);
    let dir = Scratch::new().await;
    let [a, b] = [PrivateKey::new(), PrivateKey::new()];
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    for replica in [&writer, &reader] {
        follow_main(&lineage, replica).await;
    }
    let commit = identity_insert(
        &session(&writer).await,
        "INSERT INTO tags(key,label) VALUES('tag','t')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    let txn = writer.transaction_of(commit.handle);
    for frame in commit.frames {
        reader.receive(frame).await.unwrap();
    }
    seal(&lineage, &reader).await;
    if before_learning_seal {
        reader.finalize_path(lineage.domain).await.unwrap();
        writer
            .renew_credentials(lineage.credentials_over(&a, &["items"]))
            .await
            .unwrap();
        writer
            .receive_tip_statements(&all_tip_statements(&reader).await)
            .await
            .unwrap();
        assert_eq!(
            reader.transaction_outcome(txn).await.unwrap(),
            Some(rocky_core::replay::TransactionOutcome::Applied { sealed: true })
        );
        assert_eq!(
            writer.transaction_outcome(txn).await.unwrap(),
            Some(rocky_core::replay::TransactionOutcome::Dropped {
                reason: rocky_core::replay::DropReason::Admission,
                sealed: false
            })
        );
        return;
    }
    writer
        .receive_tip_statements(&all_tip_statements(&reader).await)
        .await
        .unwrap();
    let applied = Some(rocky_core::replay::TransactionOutcome::Applied { sealed: true });
    for replica in [&writer, &reader] {
        replica.finalize_path(lineage.domain).await.unwrap();
        assert_eq!(replica.transaction_outcome(txn).await.unwrap(), applied);
    }
    let mut config = lineage.config(3, &a);
    config.credentials = lineage.credentials_over(&a, &["items"]);
    config
        .keys
        .retain(|key| key.scope == lineage.scope("items"));
    writer
        .renew_credentials(config.credentials.clone())
        .await
        .unwrap();
    assert_eq!(writer.transaction_outcome(txn).await.unwrap(), applied);
    assert!(writer.schema_drops().await.unwrap().is_empty());
    drop((writer, reader));
    let writer = lineage
        .open_with(&dir.path().join("writer.db"), config, 3, None)
        .await
        .unwrap();
    let reader = open(&lineage, &dir, "reader", &b).await;
    for replica in [&writer, &reader] {
        assert_eq!(replica.transaction_outcome(txn).await.unwrap(), applied);
        assert!(replica.schema_drops().await.unwrap().is_empty());
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn sealed_outcome_lookups_share_a_single_bookmark_walk() {
    use rocky_credentials::testing::bookmark_walks_on_this_thread;
    let lineage = Lineage::pinned(171);
    let dir = Scratch::new().await;
    let key = PrivateKey::from_bytes(&[172; 32]);
    let replica = open(&lineage, &dir, "writer", &key).await;
    follow_main(&lineage, &replica).await;
    let mut tokens = Vec::new();
    for index in 0..8 {
        let written = identity_insert(
            &session(&replica).await,
            "INSERT INTO items(key,title) VALUES(?,'sealed')",
            vec![text(&index.to_string())],
        )
        .await
        .unwrap()
        .committed
        .unwrap();
        tokens.push(replica.transaction_of(written.handle));
        seal(&lineage, &replica).await;
        replica.finalize_path(lineage.domain).await.unwrap();
    }
    let before = bookmark_walks_on_this_thread();
    for token in &tokens {
        assert_eq!(
            replica.transaction_outcome(*token).await.unwrap(),
            Some(rocky_core::replay::TransactionOutcome::Applied { sealed: true })
        );
    }
    let walks = bookmark_walks_on_this_thread() - before;
    assert!(walks <= 1, "{walks} walks for the same bookmark");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn publishing_and_finalizing_one_seal_compare_each_move_once_per_walk() {
    use rocky_credentials::testing::{
        bookmark_moves_on_this_thread, bookmark_walks_on_this_thread,
    };
    let lineage = Lineage::pinned(190);
    let dir = Scratch::new().await;
    let a = open(&lineage, &dir, "a", &PrivateKey::from_bytes(&[191; 32])).await;
    follow_main(&lineage, &a).await;
    let counts = || {
        (
            bookmark_walks_on_this_thread(),
            bookmark_moves_on_this_thread(),
        )
    };
    let mut work = Vec::new();
    for depth in 0..=16 {
        insert(&a, &depth.to_string(), "row").await;
        let before = counts();
        let seal = seal(&lineage, &a).await;
        let published = counts();
        a.finalize_path(lineage.domain).await.unwrap();
        let finalized = counts();
        if matches!(depth, 4 | 16) {
            assert_eq!(
                a.compaction_status(lineage.domain).await.unwrap().finalized,
                Some(seal.id().unwrap())
            );
            let moves = a.tip_graph(lineage.domain).await.unwrap().moves().len() as u64;
            work.push((
                moves,
                published.0 - before.0,
                published.1 - before.1,
                finalized.0 - published.0,
                finalized.1 - published.1,
            ));
        }
    }
    for &(moves, walks, compared, final_walks, final_compared) in &work {
        eprintln!(
            "{moves} moves, publication {walks} walks and {compared} comparisons, finalization {final_walks} walks and {final_compared} comparisons"
        );
        assert!(
            walks > 0 && compared > 0 && compared <= walks * moves,
            "{work:?}"
        );
        assert_eq!((final_walks, final_compared), (0, 0), "{work:?}");
    }
}
