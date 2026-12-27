mod decisions;
mod mixed;

use super::*;
use crate::tests::{compaction, generations::identity_insert};
use rocky_core::replay::{DropReason, TransactionOutcome};
use rocky_credentials::{
    AuthorMark, BookmarkMoveStatement, SignedBookmarkMove, SignedTipOpening, TipOpeningStatement,
};

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[seed; 32])
}

async fn insert_tag(replica: &Replica) -> (Commitment, EncryptedFrame) {
    let commit = identity_insert(
        &session(replica).await,
        "INSERT INTO tags(key,label) VALUES('tag','t')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    (replica.transaction_of(commit.handle), only(commit.frames))
}

async fn hold(reader: &Replica, stage: &SchemaStage, frames: Vec<EncryptedFrame>) {
    reader
        .receive_tip_statements(&stage.statements[..1])
        .await
        .unwrap();
    for received in reader.receive_all(frames).await {
        assert_eq!(received.unwrap(), ReceiveStatus::Held);
    }
}

async fn migrate(lineage: &Lineage, reader: &Replica, key: &PrivateKey, stage: &SchemaStage) {
    lineage
        .follow(reader, lineage.config(3, key), 3, &stage.statements)
        .await
        .unwrap();
    assert_eq!(reader.followed_tip().await, stage.target);
}

async fn logged_pair(
    lineage: &Lineage,
    writer: (&Replica, &PrivateKey),
    reader: (&Replica, &PrivateKey),
) -> (Commitment, Vec<EncryptedFrame>) {
    let (txn, item, tag) = write_pair(lineage, writer.0).await;
    let frames = frames_by(lineage, writer, reader).await;
    for intent in [item, tag] {
        assert!(frames.iter().any(|frame| hash(frame) == hash(&intent)));
        assert!(
            frames
                .iter()
                .any(|frame| frame.operation_ref().unwrap().header.backlink == Some(hash(&intent)))
        );
    }
    (txn, frames)
}

#[tokio::test]
async fn migration_replays_the_writers_log_including_backlinked_outcomes() {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b] = [83, 84].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    let (txn, frames) = logged_pair(&lineage, (&writer, &a), (&reader, &b)).await;
    let stage = super::super::staging::candidate(&lineage, &reader).await;
    hold(&reader, &stage, frames).await;
    migrate(&lineage, &reader, &b, &stage).await;
    assert_eq!(items(&reader).await.len(), 1);
    assert_eq!(scalar(&reader, "SELECT count(*) FROM tags").await, 1);
    assert_eq!(
        reader.transaction_outcome(txn).await.unwrap(),
        Some(TransactionOutcome::Applied { sealed: false })
    );
    assert_eq!(
        scalar(
            &reader,
            "SELECT count(*) FROM secure_operations WHERE status<>'applied'"
        )
        .await,
        0
    );
}

async fn expires_soon(lineage: &Lineage, writer: &Replica, a: &PrivateKey) -> u64 {
    let person = rocky_core::commitment("lineage.user", a.public_key().as_bytes());
    let expires = crate::now().unwrap() + 3600;
    let credentials = lineage.certified_until(
        2,
        &PrivateKey::from_bytes(&person),
        a,
        None,
        None,
        Some(expires),
    );
    writer.renew_credentials(credentials).await.unwrap();
    expires
}

#[tokio::test]
async fn credentials_valid_on_arrival_can_expire_before_migration() {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b, c] = [83, 84, 85].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let early = open(&lineage, &dir, "early", &b).await;
    let late = open(&lineage, &dir, "late", &c).await;
    let expires = expires_soon(&lineage, &writer, &a).await;
    let (txn, frame) = insert_tag(&writer).await;
    let stage = super::super::staging::candidate(&lineage, &early).await;
    for reader in [&early, &late] {
        hold(reader, &stage, vec![frame.clone()]).await;
    }
    assert!(crate::now().unwrap() < expires);
    migrate(&lineage, &early, &b, &stage).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(7200));
    assert!(crate::now().unwrap() > expires);
    assert_eq!(late.receive(frame).await.unwrap(), ReceiveStatus::Duplicate);
    migrate(&lineage, &late, &c, &stage).await;
    for reader in [&early, &late] {
        assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 1);
        assert_eq!(
            reader.transaction_outcome(txn).await.unwrap(),
            Some(TransactionOutcome::Applied { sealed: false })
        );
    }
}

fn seal_at_two(
    lineage: &Lineage,
    tip: rocky_core::TipId,
    advances: Vec<AuthorMark>,
    action: SealAction,
) -> SignedSeal {
    let mut statement = sign_seal(lineage, tip, advances).into_statement();
    statement.action = action;
    SignedSeal::sign(statement, lineage.publisher()).unwrap()
}

fn continuation(lineage: &Lineage) -> SealAction {
    SealAction::Continue {
        schema: lineage.definition(2).hash(),
    }
}

#[tokio::test]
async fn checkpoint_then_hold_preserves_an_applied_half_without_its_sibling() {
    checkpoint_an_applied_half(false).await;
    checkpoint_an_applied_half(true).await;
}

async fn checkpoint_an_applied_half(already_held: bool) {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b, c] = [83, 84, 85].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let issuer = open(&lineage, &dir, "issuer", &b).await;
    let mut config = lineage.config(2, &c);
    let items = lineage.scope("items");
    config.keys.retain(|k| k.scope != items);
    let reader = lineage
        .open_with(&dir.path().join("reader.db"), config, 2, None)
        .await
        .unwrap();
    follow_main(&lineage, &reader).await;
    let tags = lineage.scope("tags");
    identity_insert(
        &session(&issuer).await,
        "INSERT INTO tags(key,label) VALUES('base','base')",
        vec![],
    )
    .await
    .unwrap();
    receive(&lineage, (&issuer, &b), (&reader, &c)).await;
    let first = seal_at_two(
        &lineage,
        issuer.followed_tip().await,
        issuer.seal_frontier(lineage.domain, false).await.unwrap(),
        continuation(&lineage),
    );
    publish_seal(&lineage, &issuer, first).await;
    let history = crate::tests::all_tip_statements(&issuer).await;
    for replica in [&reader, &writer] {
        replica.receive_tip_statements(&history).await.unwrap();
    }
    issuer.finalize_path(lineage.domain).await.unwrap();
    reader.finalize_path(lineage.domain).await.unwrap();
    assert!(
        issuer
            .compact(lineage.domain, 0)
            .await
            .unwrap()
            .compacted
            .is_some()
    );
    let (_, _, tag) = write_pair(&lineage, &writer).await;
    let tag_hash = hash(&tag);
    assert_eq!(reader.receive(tag).await.unwrap(), ReceiveStatus::Applied);
    let count = "SELECT count(*) FROM tags WHERE key='tag'";
    assert_eq!(scalar(&reader, count).await, 1);
    let stage = super::super::staging::candidate(&lineage, &issuer).await;
    reader
        .receive_tip_statements(&stage.statements[..1])
        .await
        .unwrap();
    if already_held {
        assert_eq!(reader.held_changes().await.unwrap().len(), 1);
    }
    let report =
        compaction::import_checkpoint_with(lineage.credentials(2, &c), &issuer, &reader, &c, tags)
            .await;
    assert!(!report.reapplied.contains(&tag_hash));
    assert_eq!(scalar(&reader, count).await, 0);
    assert_eq!(scalar(&reader, "SELECT count(*) FROM secure_applied a JOIN secure_operations o ON o.hash=a.hash WHERE o.status='held'").await,0);
    assert_eq!(reader.held_changes().await.unwrap().len(), 1);
    reader
        .install_key(KeyMaterial::new(items, 1, [40; 32]))
        .await
        .unwrap();
    migrate(&lineage, &reader, &c, &stage).await;
    assert_eq!(scalar(&reader, count).await, 1);
}

#[tokio::test]
async fn removed_table_decisions_are_final_only_on_the_deciding_path() {
    removed_table_decisions(false).await;
}

#[tokio::test]
async fn a_pending_schema_uses_the_resolved_bookmark_for_finality() {
    removed_table_decisions(true).await;
}

async fn removed_table_decisions(pending: bool) {
    let lineage = Lineage::pinned(86);
    let dir = Scratch::new().await;
    let [x, t, a, b] = [80, 81, 82, 83].map(key);
    let earlier = open_at_the_sealed_schema(&lineage, &dir, "x", &x).await;
    let later = open_at_the_sealed_schema(&lineage, &dir, "t", &t).await;
    let one = open_at_the_sealed_schema(&lineage, &dir, "a", &a).await;
    let both = open_at_the_sealed_schema(&lineage, &dir, "b", &b).await;
    let (_, first) = insert_tag(&earlier).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(2));
    let (txn, second) = insert_tag(&later).await;
    one.receive(second.clone()).await.unwrap();
    both.receive(first.clone()).await.unwrap();
    both.receive(second).await.unwrap();
    let mut histories = Vec::new();
    for (reader, k) in [(&one, &a), (&both, &b)] {
        let decided = seal(&lineage, reader).await;
        reader.finalize_path(lineage.domain).await.unwrap();
        if k.public_key() == a.public_key() {
            reader.receive(first.clone()).await.unwrap();
        }
        let history = lineage.publish(reader, 4).await.unwrap();
        let mut config = lineage.config(4, k);
        config.credentials = lineage.credentials(3, k);
        lineage.follow(reader, config, 4, &history).await.unwrap();
        histories.push((decided.id().unwrap(), history));
    }
    let answers = |sealed| {
        [
            TransactionOutcome::Applied { sealed },
            TransactionOutcome::Dropped {
                reason: DropReason::Constraint,
                sealed,
            },
        ]
    };
    let readers = [&one, &both];
    if pending {
        let winner = usize::from(histories[1].0 < histories[0].0);
        histories[winner].1 = lineage.publish(readers[winner], 5).await.unwrap();
    }
    for (i, reader) in readers.iter().enumerate() {
        assert_eq!(
            reader.transaction_outcome(txn).await.unwrap(),
            Some(answers(true)[i])
        );
        reader
            .receive_tip_statements(&histories[1 - i].1)
            .await
            .unwrap();
    }
    for (i, reader) in readers.iter().enumerate() {
        let won = histories[i].0 < histories[1 - i].0;
        assert_eq!(
            reader.transaction_outcome(txn).await.unwrap(),
            Some(answers(won)[i])
        );
    }
    drop((one, both));
    for (i, (name, k)) in [("a", &a), ("b", &b)].into_iter().enumerate() {
        let mut config = lineage.config(4, k);
        config.credentials = lineage.credentials(3, k);
        config.manifest = lineage.config(3, k).manifest;
        let reader = EncryptedReplica::open(
            &dir.path().join(format!("{name}.db")),
            lineage.app(4),
            config,
        )
        .await
        .unwrap();
        assert_eq!(reader.pending_schema().await.unwrap().is_some(), pending);
        let won = histories[i].0 < histories[1 - i].0;
        assert_eq!(
            reader.transaction_outcome(txn).await.unwrap(),
            Some(answers(won)[i])
        );
    }
}

fn ranked_rival(cover: Option<AuthorMark>, wins: bool) -> (Lineage, SignedSeal) {
    (1..=64)
        .find_map(|seed| {
            let lineage = Lineage::pinned(seed);
            let tip = rocky_credentials::genesis_tip(lineage.definition(2).hash());
            let close = seal_at_two(&lineage, tip, vec![], SealAction::Close);
            let action = if cover.is_some() {
                SealAction::Close
            } else {
                continuation(&lineage)
            };
            let rival = seal_at_two(&lineage, tip, cover.into_iter().collect(), action);
            ((rival.id().unwrap() < close.id().unwrap()) == wins).then_some((lineage, rival))
        })
        .expect("a ranked rival of the empty close")
}

#[tokio::test]
async fn a_winning_continuation_of_the_same_tip_replays_excluded_writes() {
    winning_continuation(false).await;
}

#[tokio::test]
async fn retrying_a_committed_graph_after_a_flush_failure_finishes_settlement() {
    winning_continuation(true).await;
}

async fn winning_continuation(retry: bool) {
    let (lineage, rival) = ranked_rival(None, true);
    let dir = Scratch::new().await;
    let [a, b] = [83, 84].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    let (_, frame) = insert_tag(&writer).await;
    let stage = super::super::staging::candidate(&lineage, &reader).await;
    assert_eq!(stage.source, rival.statement.tip);
    hold(&reader, &stage, vec![frame]).await;
    let next = rival.successor().unwrap().unwrap();
    let statements = [
        TipStatement::Seal(rival),
        bookmark(&lineage, Some(stage.source), next),
    ];
    if retry {
        reader.fail_flushes(1).await;
        assert!(reader.receive_tip_statements(&statements).await.is_err());
        assert_eq!(reader.followed_tip().await, next);
        assert_eq!(
            scalar(
                &reader,
                "SELECT count(*) FROM secure_operations WHERE status='pending'"
            )
            .await,
            1
        );
        assert!(
            reader
                .frontier(lineage.scope("tags"))
                .await
                .unwrap()
                .logs
                .iter()
                .all(|log| log.applied == 0)
        );
    }
    reader.receive_tip_statements(&statements).await.unwrap();
    assert_eq!(reader.followed_tip().await, next);
    assert_eq!(scalar(&reader, "SELECT count(*) FROM tags").await, 1);
    assert!(reader.held_changes().await.unwrap().is_empty());
}

#[tokio::test]
async fn following_a_same_schema_bookmark_settles_sql_before_returning() {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b] = [83, 84].map(key);
    let writer = open_at_the_sealed_schema(&lineage, &dir, "writer", &a).await;
    let reader = open_at_the_sealed_schema(&lineage, &dir, "reader", &b).await;
    let root = writer.followed_tip().await;
    seal(&lineage, &writer).await;
    let (_, frame) = insert_tag(&writer).await;
    let from = writer.followed_tip().await;
    let signed = sign_seal(
        &lineage,
        from,
        writer.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let (opening, dev) = dev_opening(&lineage, &signed, 3);
    writer
        .receive_tip_statements(&[
            TipStatement::Seal(signed),
            opening,
            dev,
            bookmark(&lineage, Some(from), root),
        ])
        .await
        .unwrap();
    reader
        .receive_tip_statements(&crate::tests::all_tip_statements(&writer).await)
        .await
        .unwrap();
    assert_eq!(reader.followed_tip().await, root);
    reader.receive_held_frames(vec![frame]).await.unwrap();
    assert_eq!(reader.held_changes().await.unwrap().len(), 1);
    reader.follow_bookmark(lineage.domain, "dev").await.unwrap();
    assert_eq!(scalar(&reader, "SELECT count(*) FROM tags").await, 1);
}

#[tokio::test]
async fn a_held_change_stays_listed_until_its_opening_epoch_returns() {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b] = [83, 84].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    let epoch = KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]);
    let (txn, frame) = insert_tag(&writer).await;
    let stage = super::super::staging::candidate(&lineage, &reader).await;
    hold(&reader, &stage, vec![frame]).await;
    drop(reader);
    let reader = EncryptedReplica::open(
        &dir.path().join("reader.db"),
        lineage.app(2),
        rotated(&lineage, &b, 2, false),
    )
    .await
    .unwrap();
    lineage
        .follow(
            &reader,
            rotated(&lineage, &b, 3, false),
            3,
            &stage.statements,
        )
        .await
        .unwrap();
    assert_eq!(reader.transaction_outcome(txn).await.unwrap(), None);
    let listed = reader.held_changes().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, txn);
    reader.install_key_epoch(epoch).await.unwrap();
    assert_eq!(scalar(&reader, "SELECT count(*) FROM tags").await, 1);
    assert!(reader.held_changes().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_competing_close_covering_the_current_tip_skips_an_unknown_epoch() {
    let [a, b] = [83, 84].map(key);
    let (lineage, rival) = ranked_rival(
        Some(AuthorMark {
            author: writer_of(&a),
            sequence: 0,
        }),
        true,
    );
    let dir = Scratch::new().await;
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    writer
        .install_key_epoch(KeyMaterial::new(lineage.scope("tags"), 2, [7; 32]))
        .await
        .unwrap();
    let (_, frame) = insert_tag(&writer).await;
    let stage = super::super::staging::candidate(&lineage, &reader).await;
    reader
        .receive_tip_statements(&stage.statements[..1])
        .await
        .unwrap();
    reader
        .receive_tip_statements(&[TipStatement::Seal(rival.clone())])
        .await
        .unwrap();
    assert_eq!(reader.followed_tip().await, rival.statement.tip);
    assert_eq!(
        reader
            .tip_graph(lineage.domain)
            .await
            .unwrap()
            .seal(stage.source)
            .unwrap(),
        Some(&rival)
    );
    reader.receive_held_frames(vec![frame]).await.unwrap();
    assert_eq!(
        scalar(&reader, "SELECT count(*) FROM secure_operations").await,
        0
    );
}

#[tokio::test]
async fn a_held_page_takes_a_write_that_counts_again_on_the_current_tip() {
    let (lineage, rival) = ranked_rival(None, true);
    let [a, b] = [83, 84].map(key);
    for readable in [true, false] {
        let dir = Scratch::new().await;
        let writer = open(&lineage, &dir, "writer", &a).await;
        let reader = open(&lineage, &dir, "reader", &b).await;
        if !readable {
            writer
                .install_key_epoch(KeyMaterial::new(lineage.scope("tags"), 2, [7; 32]))
                .await
                .unwrap();
        }
        let (_, frame) = insert_tag(&writer).await;
        let stage = super::super::staging::candidate(&lineage, &reader).await;
        reader
            .receive_tip_statements(&stage.statements[..1])
            .await
            .unwrap();
        reader
            .receive_tip_statements(&[TipStatement::Seal(rival.clone())])
            .await
            .unwrap();
        assert_eq!(reader.followed_tip().await, stage.source);
        reader
            .receive_held_frames(vec![frame.clone()])
            .await
            .unwrap();
        assert_eq!(
            scalar(&reader, "SELECT count(*) FROM tags").await,
            i64::from(readable)
        );
        if !readable {
            reader
                .install_key_epoch(KeyMaterial::new(lineage.scope("tags"), 2, [7; 32]))
                .await
                .unwrap();
            reader.receive_held_frames(vec![frame]).await.unwrap();
            assert_eq!(scalar(&reader, "SELECT count(*) FROM tags").await, 1);
        }
        assert!(reader.held_changes().await.unwrap().is_empty());
    }
}

fn rotated(lineage: &Lineage, node: &PrivateKey, version: u32, restored: bool) -> SecureConfig {
    let mut config = lineage.config(version, node);
    config.manifest = lineage.config(2, node).manifest;
    let tags = lineage.scope("tags");
    if !restored {
        config.keys.retain(|key| key.scope != tags);
    }
    config.keys.push(KeyMaterial::new(tags, 2, [7; 32]));
    config
}

#[tokio::test]
async fn a_cached_empty_listing_retries_a_new_clock_wait_after_its_deadline() {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b] = [83, 84].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    let (_, first) = insert_tag(&writer).await;
    reader.receive(first).await.unwrap();
    let stage = super::super::staging::candidate(&lineage, &reader).await;
    reader
        .receive_tip_statements(&stage.statements[..1])
        .await
        .unwrap();
    assert!(reader.held_changes().await.unwrap().is_empty());
    crate::CLOCK_SKEW.with(|skew| skew.set(3600));
    let late = identity_insert(
        &session(&writer).await,
        "INSERT INTO tags(key,label) VALUES('late','t')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    assert_eq!(
        reader.receive(only(late.frames)).await.unwrap(),
        ReceiveStatus::PendingDependencies
    );
    crate::CLOCK_SKEW.with(|skew| skew.set(3600));
    let listed = reader.held_changes().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, writer.transaction_of(late.handle));
}

fn pinned_bookmark(lineage: &Lineage, name: &str, tip: rocky_core::TipId) -> TipStatement {
    TipStatement::Bookmark(
        SignedBookmarkMove::sign(
            BookmarkMoveStatement {
                format: rocky_credentials::BOOKMARK_MOVE_FORMAT,
                scope: lineage.domain,
                name: name.into(),
                from: None,
                to: Some(tip),
            },
            lineage.publisher(),
        )
        .unwrap(),
    )
}

fn opening(
    lineage: &Lineage,
    seal: &SignedSeal,
    version: u32,
) -> (TipStatement, rocky_core::TipId) {
    let opening = SignedTipOpening::sign(
        TipOpeningStatement {
            format: rocky_credentials::TIP_OPENING_FORMAT,
            scope: lineage.domain,
            seal: seal.id().unwrap(),
            schema: lineage.definition(version).hash(),
        },
        lineage.publisher(),
    )
    .unwrap();
    let target = opening.tip().unwrap();
    (TipStatement::Opening(opening), target)
}

fn dev_opening(lineage: &Lineage, seal: &SignedSeal, version: u32) -> (TipStatement, TipStatement) {
    let (opening, target) = opening(lineage, seal, version);
    (opening, pinned_bookmark(lineage, "dev", target))
}

#[tokio::test]
async fn returning_to_a_continuation_replays_a_previously_positioned_write() {
    return_after_losing_line(false).await;
}

#[tokio::test]
async fn removing_the_writer_before_or_after_returning_keeps_prior_admission() {
    return_after_losing_line(true).await;
}

async fn return_after_losing_line(remove: bool) {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b, c] = [83, 84, 85].map(key);
    let writer = open_at_the_sealed_schema(&lineage, &dir, "writer", &a).await;
    let early = open_at_the_sealed_schema(&lineage, &dir, "early", &b).await;
    let late = open_at_the_sealed_schema(&lineage, &dir, "late", &c).await;
    let root = writer.followed_tip().await;
    seal(&lineage, &writer).await;
    let (txn, frame) = insert_tag(&writer).await;
    let from = writer.followed_tip().await;
    let signed = sign_seal(
        &lineage,
        from,
        writer.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let mut changes = vec![
        TipStatement::Seal(signed.clone()),
        bookmark(&lineage, Some(from), root),
    ];
    if remove {
        let (opening, dev) = dev_opening(&lineage, &signed, 3);
        changes.extend([opening, dev]);
    } else {
        changes.push(pinned_bookmark(&lineage, "dev", from));
    }
    let history = crate::tests::all_tip_statements(&writer).await;
    let revoked = compaction::revoked_signers::node_revocation(
        &lineage,
        &a,
        rocky_credentials::RevocationMode::Lost,
        Vec::new(),
    );
    for (i, reader) in [&early, &late].into_iter().enumerate() {
        reader.receive_tip_statements(&history).await.unwrap();
        if remove || i == 0 {
            reader.receive(frame.clone()).await.unwrap();
            assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 1);
        }
        reader.receive_tip_statements(&changes).await.unwrap();
        assert_eq!(reader.followed_tip().await, root);
        if !remove && i == 1 {
            reader
                .receive_held_frames(vec![frame.clone()])
                .await
                .unwrap();
        }
        assert_eq!(reader.held_changes().await.unwrap().len(), 1);
        assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 0);
        if remove && i == 0 {
            reader.learn_revocations(&revoked).await.unwrap();
        }
        reader.follow_bookmark(lineage.domain, "dev").await.unwrap();
        if remove && i == 1 {
            reader.learn_revocations(&revoked).await.unwrap();
        }
        assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 1);
        assert!(reader.held_changes().await.unwrap().is_empty());
        assert_eq!(
            reader.transaction_outcome(txn).await.unwrap(),
            Some(TransactionOutcome::Applied { sealed: false })
        );
    }
}

fn rival_history(lineage: &Lineage, rival: &SignedSeal) -> [TipStatement; 4] {
    let (opening, dev) = dev_opening(lineage, rival, 2);
    [
        TipStatement::Seal(rival.clone()),
        bookmark(
            lineage,
            Some(rival.statement.tip),
            rival.successor().unwrap().unwrap(),
        ),
        opening,
        dev,
    ]
}

#[tokio::test]
async fn a_return_waiting_for_a_key_survives_another_bookmark_switch() {
    let (lineage, rival) = ranked_rival(None, true);
    let dir = Scratch::new().await;
    let [a, b] = [83, 84].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    let (txn, frame) = insert_tag(&writer).await;
    let stage = super::super::staging::candidate(&lineage, &reader).await;
    hold(&reader, &stage, vec![frame.clone()]).await;
    drop(reader);
    let reader = EncryptedReplica::open(
        &dir.path().join("reader.db"),
        lineage.app(2),
        rotated(&lineage, &b, 2, false),
    )
    .await
    .unwrap();
    reader
        .receive_tip_statements(&rival_history(&lineage, &rival))
        .await
        .unwrap();
    for name in ["main", "dev", "main"] {
        reader.follow_bookmark(lineage.domain, name).await.unwrap();
        let held = reader.held_changes().await.unwrap();
        assert_eq!(held.len(), 1, "{name}");
        assert_eq!(held[0].id, txn);
    }
    reader
        .install_key_epoch(KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]))
        .await
        .unwrap();
    reader.receive(frame).await.unwrap();
    assert_eq!(scalar(&reader, "SELECT count(*) FROM tags").await, 1);
    assert!(reader.held_changes().await.unwrap().is_empty());
}

async fn sync_tables(
    lineage: &Lineage,
    (client, c): (&Replica, &PrivateKey),
    (server, s): (&Replica, &PrivateKey),
) {
    let (mut link, mut serving) = crate::network::link::testing::sessions(
        (client, c.clone(), lineage.credentials(2, c)),
        (server, s.clone(), lineage.credentials(2, s)),
    )
    .await
    .unwrap();
    let scopes = ["tags", "items"].map(|table| lineage.scope(table));
    let quota = MAX_SECURE_FRAME / 2;
    let (served, ()) = tokio::join!(serving.serve_to_end(server), async {
        assert!(
            !link
                .sync_held_changes(client, &scopes, quota)
                .await
                .unwrap()
        );
        for scope in scopes {
            link.trade(client, scope, quota).await.unwrap();
            link.push(client, scope, quota).await.unwrap();
        }
        link.close().await.unwrap();
    });
    served.unwrap();
}

#[tokio::test]
async fn an_unfollowed_held_frame_does_not_block_unrelated_rows() {
    let (lineage, rival) = ranked_rival(None, true);
    let dir = Scratch::new().await;
    let [a, b, c] = [83, 84, 85].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let source = open(&lineage, &dir, "source", &b).await;
    let reader = open(&lineage, &dir, "reader", &c).await;
    let (_, frame) = insert_tag(&writer).await;
    let stage = super::super::staging::candidate(&lineage, &source).await;
    hold(&source, &stage, vec![frame.clone()]).await;
    for replica in [&source, &reader] {
        replica
            .receive_tip_statements(&rival_history(&lineage, &rival))
            .await
            .unwrap();
        replica
            .follow_bookmark(lineage.domain, "dev")
            .await
            .unwrap();
    }
    source
        .register_line_node(lineage.next_line_node(2, &b))
        .await
        .unwrap();
    insert(&source, "live", "unrelated").await;
    reader.receive_held_frames(vec![frame]).await.unwrap();
    sync_tables(&lineage, (&reader, &c), (&source, &b)).await;
    assert_eq!(items(&reader).await.len(), 1);
    assert_eq!(scalar(&reader, "SELECT count(*) FROM tags").await, 0);
}

#[tokio::test]
async fn a_sealed_write_does_not_wait_for_a_write_its_close_left_out() {
    for left_out_arrives_first in [true, false] {
        let lineage = Lineage::pinned(82);
        let dir = Scratch::new().await;
        let [a, b, c] = [83, 84, 85].map(key);
        let early = open(&lineage, &dir, "early", &a).await;
        let closer = open(&lineage, &dir, "closer", &b).await;
        let reader = open(&lineage, &dir, "reader", &c).await;
        insert(&early, "first", "never delivered").await;
        let (_, left_out) = insert_tag(&early).await;
        assert_eq!(
            closer.receive(left_out.clone()).await.unwrap(),
            ReceiveStatus::Applied
        );
        let commit = identity_insert(
            &session(&closer).await,
            "INSERT INTO tags(key,label) VALUES('own','sealed')",
            vec![],
        )
        .await
        .unwrap()
        .committed
        .unwrap();
        let txn = closer.transaction_of(commit.handle);
        let sealed = only(commit.frames);
        assert!(
            sealed
                .operation_ref()
                .unwrap()
                .header
                .previous
                .contains(&hash(&left_out))
        );
        let stage = super::super::staging::candidate(&lineage, &closer).await;
        let TipStatement::Seal(close) = &stage.statements[0] else {
            unreachable!("a stage opens with its close")
        };
        let covered = &close.statement.advances;
        assert!(covered.iter().any(|mark| mark.author == writer_of(&b)));
        assert!(covered.iter().all(|mark| mark.author != writer_of(&a)));
        reader
            .receive_tip_statements(&stage.statements[..1])
            .await
            .unwrap();
        let deliveries = if left_out_arrives_first {
            [
                (&left_out, ReceiveStatus::Held),
                (&sealed, ReceiveStatus::Applied),
            ]
        } else {
            [
                (&sealed, ReceiveStatus::Applied),
                (&left_out, ReceiveStatus::Held),
            ]
        };
        for (frame, status) in deliveries {
            assert_eq!(reader.receive(frame.clone()).await.unwrap(), status);
        }
        assert_eq!(
            crate::tests::generations::select(&reader, "SELECT key,label FROM tags").await,
            vec![vec![text("own"), text("sealed")]]
        );
        assert!(matches!(
            reader.transaction_outcome(txn).await.unwrap(),
            Some(TransactionOutcome::Applied { .. })
        ));
    }
}

#[tokio::test]
async fn a_sealed_write_does_not_wait_for_the_key_of_a_write_its_close_left_out() {
    let mut views = Vec::new();
    for knows_the_left_out_write in [true, false] {
        let lineage = Lineage::pinned(82);
        let dir = Scratch::new().await;
        let [a, b, c] = [83, 84, 85].map(key);
        let tags = lineage.scope("tags");
        let early = open(&lineage, &dir, "early", &a).await;
        let closer = open(&lineage, &dir, "closer", &b).await;
        drop(open(&lineage, &dir, "reader", &c).await);
        let reader = EncryptedReplica::open(
            &dir.path().join("reader.db"),
            lineage.app(2),
            rotated(&lineage, &c, 2, false),
        )
        .await
        .unwrap();
        insert(&early, "first", "never delivered").await;
        let (_, left_out) = insert_tag(&early).await;
        closer.receive(left_out.clone()).await.unwrap();
        closer
            .install_key_epoch(KeyMaterial::new(tags, 2, [7; 32]))
            .await
            .unwrap();
        let commit = identity_insert(
            &session(&closer).await,
            "INSERT INTO tags(key,label) VALUES('own','sealed')",
            vec![],
        )
        .await
        .unwrap()
        .committed
        .unwrap();
        let txn = closer.transaction_of(commit.handle);
        let sealed = only(commit.frames);
        let stage = super::super::staging::candidate(&lineage, &closer).await;
        if knows_the_left_out_write {
            assert_eq!(
                reader.receive(left_out.clone()).await.unwrap(),
                ReceiveStatus::MissingKey
            );
        }
        reader
            .receive_tip_statements(&stage.statements[..1])
            .await
            .unwrap();
        assert_eq!(
            reader.receive(sealed).await.unwrap(),
            ReceiveStatus::Applied,
            "knows_the_left_out_write={knows_the_left_out_write}"
        );
        let view = async || {
            (
                crate::tests::generations::select(&reader, "SELECT key,label FROM tags").await,
                reader.transaction_outcome(txn).await.unwrap(),
            )
        };
        let without_the_key = view().await;
        assert_eq!(without_the_key.0, vec![vec![text("own"), text("sealed")]]);
        reader
            .install_key_epoch(KeyMaterial::new(tags, 1, [41; 32]))
            .await
            .unwrap();
        reader.receive(left_out.clone()).await.unwrap();
        assert_eq!(
            reader.receipt_status(hash(&left_out)).await.unwrap(),
            ReceiveStatus::Held
        );
        assert_eq!(view().await, without_the_key);
        views.push(without_the_key);
    }
    assert_eq!(views[0], views[1]);
}

#[tokio::test]
async fn a_visible_write_stays_applied_while_the_schema_of_the_winning_line_is_missing() {
    let [a, b, c, d] = [83, 84, 85, 86].map(key);
    for winner_continues_first in [false, true] {
        let (lineage, root, lost, won) = (1..=64)
            .find_map(|seed| {
                let lineage = Lineage::pinned(seed);
                let root = rocky_credentials::genesis_tip(lineage.definition(2).hash());
                let seen = AuthorMark {
                    author: writer_of(&a),
                    sequence: 0,
                };
                let lost = seal_at_two(&lineage, root, vec![seen], continuation(&lineage));
                let action = match winner_continues_first {
                    true => continuation(&lineage),
                    false => SealAction::Close,
                };
                let won = seal_at_two(&lineage, root, vec![], action);
                (won.id().unwrap() < lost.id().unwrap()).then_some((lineage, root, lost, won))
            })
            .expect("a seal without the write that wins");
        let mut winning = vec![TipStatement::Seal(won.clone())];
        let closed = match won.successor().unwrap() {
            Some(next) => {
                let closed = seal_at_two(&lineage, next, vec![], SealAction::Close);
                winning.push(TipStatement::Seal(closed.clone()));
                closed
            }
            None => won,
        };
        let (opened, target) = opening(&lineage, &closed, 3);
        winning.extend([opened, bookmark(&lineage, Some(root), target)]);
        let lost_line = lost.successor().unwrap().unwrap();
        let losing = [
            TipStatement::Seal(lost),
            bookmark(&lineage, Some(root), lost_line),
        ];
        let dir = Scratch::new().await;
        let writer = open(&lineage, &dir, "writer", &a).await;
        let mut waiting = open(&lineage, &dir, "waiting", &b).await;
        let late = open(&lineage, &dir, "late", &c).await;
        let direct = open(&lineage, &dir, "direct", &d).await;
        let (txn, frame) = insert_tag(&writer).await;
        waiting.receive(frame.clone()).await.unwrap();
        for reader in [&waiting, &late] {
            reader.receive_tip_statements(&losing).await.unwrap();
            assert_eq!(reader.followed_tip().await, lost_line);
            reader.receive_tip_statements(&winning).await.unwrap();
            assert_eq!(reader.followed_tip().await, lost_line);
            assert!(reader.pending_schema().await.unwrap().is_some());
        }
        assert_eq!(
            late.receive(frame.clone()).await.unwrap(),
            ReceiveStatus::Applied
        );
        let assert_applied = async |reader: &Replica, moment: &str| {
            let moment = format!("{moment}, winner_continues_first={winner_continues_first}");
            assert!(reader.held_changes().await.unwrap().is_empty(), "{moment}");
            assert_eq!(
                scalar(reader, "SELECT count(*) FROM tags").await,
                1,
                "{moment}"
            );
            let positioned = "SELECT count(*) FROM secure_applied a JOIN secure_operations o ON o.hash=a.hash WHERE o.status='applied'";
            assert_eq!(scalar(reader, positioned).await, 1, "{moment}");
        };
        for reader in [&waiting, &late] {
            assert_applied(reader, "waiting").await;
            for name in ["first", "second"] {
                reader
                    .receive_tip_statements(&[pinned_bookmark(&lineage, name, root)])
                    .await
                    .unwrap();
                assert_applied(reader, name).await;
            }
        }
        drop(waiting);
        waiting = EncryptedReplica::open(
            &dir.path().join("waiting.db"),
            lineage.app(2),
            lineage.config(2, &b),
        )
        .await
        .unwrap();
        assert_applied(&waiting, "reopened").await;
        lineage
            .follow(&direct, lineage.config(3, &d), 3, &winning)
            .await
            .unwrap();
        direct.receive(frame).await.unwrap();
        for (reader, key) in [(&waiting, &b), (&late, &c)] {
            lineage
                .follow(reader, lineage.config(3, key), 3, &[])
                .await
                .unwrap();
        }
        for reader in [&waiting, &late, &direct] {
            assert_eq!(reader.followed_tip().await, target);
            assert_applied(reader, "installed").await;
            assert_eq!(
                reader.transaction_outcome(txn).await.unwrap(),
                direct.transaction_outcome(txn).await.unwrap()
            );
        }
    }
}

#[tokio::test]
async fn an_unchanged_second_sync_sends_no_settled_held_frames() {
    let (lineage, rival) = ranked_rival(None, true);
    let dir = Scratch::new().await;
    let [a, b, c] = [83, 84, 85].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let source = open(&lineage, &dir, "source", &b).await;
    let reader = open(&lineage, &dir, "reader", &c).await;
    let (_, frame) = insert_tag(&writer).await;
    let stage = super::super::staging::candidate(&lineage, &source).await;
    hold(&source, &stage, vec![frame.clone()]).await;
    for replica in [&source, &reader] {
        replica
            .receive_tip_statements(&rival_history(&lineage, &rival))
            .await
            .unwrap();
    }
    reader.receive(frame).await.unwrap();
    sync_tables(&lineage, (&reader, &c), (&source, &b)).await;
    for replica in [&source, &reader] {
        assert!(replica.held_changes().await.unwrap().is_empty());
        assert_eq!(scalar(replica, "SELECT count(*) FROM tags").await, 1);
        assert_eq!(scalar(replica, "SELECT count(*) FROM secure_held").await, 0);
    }
    let ends = [source.lock_measurements(), reader.lock_measurements()];
    for measurements in &ends {
        measurements.start();
    }
    sync_tables(&lineage, (&reader, &c), (&source, &b)).await;
    for measurements in ends {
        let measured = measurements.stop();
        let visited: u64 = measured
            .holders
            .values()
            .flat_map(|holder| holder.units.get("held_page_record").into_iter().flatten())
            .map(|(count, _)| *count)
            .sum();
        assert_eq!(visited, 0);
    }
}

#[tokio::test]
async fn a_close_on_another_bookmark_removes_writes_on_the_pinned_tip() {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b, c] = [83, 84, 85].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let early = open(&lineage, &dir, "early", &b).await;
    let late = open(&lineage, &dir, "late", &c).await;
    let (_, frame) = insert_tag(&writer).await;
    let stage = super::super::staging::candidate(&lineage, &late).await;
    for (i, reader) in [&early, &late].into_iter().enumerate() {
        reader
            .receive_tip_statements(&[pinned_bookmark(&lineage, "closed", stage.source)])
            .await
            .unwrap();
        reader
            .follow_bookmark(lineage.domain, "closed")
            .await
            .unwrap();
        if i == 0 {
            reader.receive(frame.clone()).await.unwrap();
        }
        reader
            .receive_tip_statements(&stage.statements)
            .await
            .unwrap();
        if i == 1 {
            reader.receive(frame.clone()).await.unwrap();
        }
        assert_eq!(reader.followed_tip().await, stage.source);
        assert_eq!(reader.held_changes().await.unwrap().len(), 1);
        assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 0);
    }
}

#[tokio::test]
async fn a_write_waiting_for_its_predecessor_survives_a_bookmark_round_trip() {
    let (lineage, rival) = ranked_rival(None, true);
    let dir = Scratch::new().await;
    let [a, b] = [83, 84].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    for replica in [&writer, &reader] {
        replica
            .receive_tip_statements(&rival_history(&lineage, &rival))
            .await
            .unwrap();
    }
    let (_, first) = insert_tag(&writer).await;
    let next = identity_insert(
        &session(&writer).await,
        "INSERT INTO tags(key,label) VALUES('next','t')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    let second = only(next.frames);
    assert_eq!(
        reader.receive(second.clone()).await.unwrap(),
        ReceiveStatus::PendingDependencies
    );
    reader.follow_bookmark(lineage.domain, "dev").await.unwrap();
    reader
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    reader.receive(first).await.unwrap();
    reader.receive(second).await.unwrap();
    assert_eq!(scalar(&reader, "SELECT count(*) FROM tags").await, 2);
    assert!(reader.held_changes().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_prepared_schema_cannot_undo_a_removal_learned_before_installation() {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b, c] = [83, 84, 85].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let early = open(&lineage, &dir, "early", &b).await;
    let late = open(&lineage, &dir, "late", &c).await;
    let (_, frame) = insert_tag(&writer).await;
    let stage = super::super::staging::candidate(&lineage, &early).await;
    let revoked = compaction::revoked_signers::node_revocation(
        &lineage,
        &a,
        rocky_credentials::RevocationMode::Lost,
        Vec::new(),
    );
    for (reader, k, stale) in [(&early, &b, true), (&late, &c, false)] {
        hold(reader, &stage, vec![frame.clone()]).await;
        let mut config = lineage.config(3, k);
        reader.learn_revocations(&revoked).await.unwrap();
        let learned = reader.revocations().await;
        if !stale {
            config.revocations = learned.clone();
        }
        lineage
            .follow(reader, config, 3, &stage.statements)
            .await
            .unwrap();
        assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 0);
        assert!(reader.revocations().await == learned);
        assert!(reader.held_changes().await.unwrap().is_empty());
        assert_eq!(
            scalar(reader, "SELECT count(*) FROM secure_held_frames").await,
            0
        );
    }
}

#[tokio::test]
async fn closing_after_rotation_without_the_earlier_key() {
    close_after_rotation(false).await;
}

#[tokio::test]
async fn rebuilding_after_rotation_waits_for_the_key_of_the_surviving_row() {
    close_after_rotation(true).await;
}

async fn close_after_rotation(kept: bool) {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b] = [83, 84].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let reader = open(&lineage, &dir, "reader", &b).await;
    if kept {
        identity_insert(
            &session(&reader).await,
            "INSERT INTO tags(key,label) VALUES('keep','t')",
            vec![],
        )
        .await
        .unwrap();
    }
    let stage = super::super::staging::candidate(&lineage, &reader).await;
    let (txn, frame) = insert_tag(&writer).await;
    assert_eq!(reader.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    let tags = lineage.scope("tags");
    let current = KeyMaterial::new(tags, 2, [7; 32]);
    reader.install_key_epoch(current.clone()).await.unwrap();
    reader.logout().await;
    reader.install_key(current).await.unwrap();
    reader
        .receive_tip_statements(&stage.statements[..1])
        .await
        .unwrap();
    reader
        .install_key_epoch(KeyMaterial::new(tags, 1, [41; 32]))
        .await
        .unwrap();
    let held = reader.held_changes().await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].id, txn);
    assert_eq!(
        scalar(&reader, "SELECT count(*) FROM tags WHERE key='tag'").await,
        0
    );
    assert_eq!(
        scalar(&reader, "SELECT count(*) FROM tags WHERE key='keep'").await,
        i64::from(kept)
    );
}

#[tokio::test]
async fn revoking_a_losing_continuation_removes_its_late_writes_from_the_winner() {
    revoked_continuation(ReaderState::Open, Removal::AfterTheHistory).await;
}

#[tokio::test]
async fn a_late_write_the_winner_sealed_stays_after_its_losing_signer_is_revoked() {
    revoked_continuation(ReaderState::Finalized, Removal::AfterTheHistory).await;
}

#[tokio::test]
async fn a_late_write_in_a_compacted_base_stays_after_its_losing_signer_is_revoked() {
    revoked_continuation(ReaderState::Compacted, Removal::AfterTheHistory).await;
}

#[tokio::test]
async fn revoking_a_losing_signer_preserves_another_writers_standing_constraint_drop() {
    revoked_continuation(ReaderState::Conflict, Removal::AfterTheHistory).await;
}

async fn seal_leaving_out(
    lineage: &Lineage,
    replica: &Replica,
    left_out: &[AuthorMark],
) -> (SignedSeal, TipStatement) {
    let tip = replica.followed_tip().await;
    let mut contents = replica
        .seal_contents(lineage.domain, tip, false)
        .await
        .unwrap();
    contents.abandoned = left_out.to_vec();
    let seal = compaction::sign_contents(lineage, tip, contents);
    publish_seal(lineage, replica, seal.clone()).await;
    let next = seal.successor().unwrap().unwrap();
    (seal, bookmark(lineage, Some(tip), next))
}

#[tokio::test]
async fn a_seal_keeps_a_later_write_of_a_lost_tip_whose_first_write_was_left_out() {
    let lineage = Lineage::pinned(89);
    let dir = Scratch::new().await;
    let admin = key(83);
    let writer = open_at_the_sealed_schema(&lineage, &dir, "writer", &key(84)).await;
    let aware = open_at_the_sealed_schema(&lineage, &dir, "aware", &key(85)).await;
    let unaware = open_at_the_sealed_schema(&lineage, &dir, "unaware", &key(86)).await;
    let root = writer.followed_tip().await;
    let winner = sign_seal(&lineage, root, vec![]);
    let target = winner.successor().unwrap().unwrap();
    let credentials = lineage.admin_credentials(&admin, None);
    let loser = SignedSeal::endorse_linked(
        winner.statement.clone(),
        rocky_credentials::Signer::node(&admin, &credentials).unwrap(),
        &credentials.capabilities(),
        Some(rocky_credentials::ChainLink::first(admin.public_key())),
    )
    .unwrap();
    publish_seal(&lineage, &writer, loser.clone()).await;
    let (first, first_frame) = insert_tag(&writer).await;
    let second = identity_insert(
        &session(&writer).await,
        "INSERT INTO tags(key,label) VALUES('later','kept')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    let (second, second_frame) = (writer.transaction_of(second.handle), only(second.frames));
    let statements = [
        TipStatement::Seal(loser),
        TipStatement::Seal(winner),
        bookmark(&lineage, Some(root), target),
    ];
    let removal = crate::tests::revoking(
        lineage.publisher(),
        lineage.domain.app,
        &[credentials.principal().unwrap()],
        &[],
    );
    for reader in [&aware, &unaware] {
        reader.receive_tip_statements(&statements).await.unwrap();
        reader.receive(first_frame.clone()).await.unwrap();
        assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 1);
    }
    aware.learn_revocations(&removal).await.unwrap();
    assert_eq!(aware.held_changes().await.unwrap()[0].id, first);
    let header = &first_frame.operation_ref().unwrap().header;
    let left_out = AuthorMark {
        author: header.extensions.author(&header.public_key).unwrap(),
        sequence: header.extensions.author_sequence,
    };
    let (leaves_out, moved) = seal_leaving_out(&lineage, &aware, &[left_out]).await;
    unaware
        .receive_tip_statements(&[TipStatement::Seal(leaves_out), moved])
        .await
        .unwrap();
    unaware.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        unaware.receive(second_frame.clone()).await.unwrap(),
        ReceiveStatus::Applied
    );
    let (keeps, moved) = seal_leaving_out(&lineage, &unaware, &[]).await;
    aware
        .receive_tip_statements(&[TipStatement::Seal(keeps), moved])
        .await
        .unwrap();
    aware.receive(second_frame).await.unwrap();
    unaware.learn_revocations(&removal).await.unwrap();
    for reader in [&aware, &unaware] {
        reader.finalize_path(lineage.domain).await.unwrap();
        let held = reader.held_changes().await.unwrap();
        assert_eq!(
            held.iter().map(|change| change.id).collect::<Vec<_>>(),
            [first]
        );
        assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 1);
        assert_eq!(
            scalar(reader, "SELECT count(*) FROM tags WHERE key='later'").await,
            1
        );
        assert_eq!(
            reader.transaction_outcome(second).await.unwrap(),
            Some(TransactionOutcome::Applied { sealed: true })
        );
        reader.audit(lineage.scope("tags")).await.unwrap();
    }
    assert_eq!(
        aware.transaction_outcome(first).await.unwrap(),
        unaware.transaction_outcome(first).await.unwrap()
    );
    let tags = lineage.scope("tags");
    assert_eq!(
        aware.frontier(tags).await.unwrap(),
        unaware.frontier(tags).await.unwrap()
    );
}

#[tokio::test]
async fn a_late_write_the_winner_sealed_stays_when_a_new_device_learns_the_removal_first() {
    revoked_continuation(ReaderState::Finalized, Removal::BeforeTheHistory).await;
}

#[tokio::test]
async fn a_late_write_the_winner_sealed_stays_when_the_removal_cuts_off_the_losing_seal() {
    revoked_continuation(ReaderState::Finalized, Removal::CutBeforeTheRace).await;
}

#[tokio::test]
async fn a_late_write_in_a_compacted_base_stays_when_the_removal_cuts_off_the_losing_seal() {
    revoked_continuation(ReaderState::Compacted, Removal::CutBeforeTheRace).await;
}

#[tokio::test]
async fn a_removal_that_cuts_off_the_losing_seal_preserves_a_standing_constraint_drop() {
    revoked_continuation(ReaderState::Conflict, Removal::CutBeforeTheRace).await;
}

#[derive(PartialEq)]
enum Removal {
    AfterTheHistory,
    BeforeTheHistory,
    CutBeforeTheRace,
}

async fn seal_leaving_out(
    lineage: &Lineage,
    replica: &Replica,
    left_out: &[AuthorMark],
) -> (SignedSeal, TipStatement) {
    let tip = replica.followed_tip().await;
    let mut contents = replica
        .seal_contents(lineage.domain, tip, false)
        .await
        .unwrap();
    contents.abandoned = left_out.to_vec();
    let seal = compaction::sign_contents(lineage, tip, contents);
    publish_seal(lineage, replica, seal.clone()).await;
    let next = seal.successor().unwrap().unwrap();
    (seal, bookmark(lineage, Some(tip), next))
}

#[derive(Clone, Copy, PartialEq)]
enum BeforeLearning {
    Nothing,
    Finalizes,
    Compacts,
}

#[tokio::test]
async fn a_later_seal_takes_in_both_writes_of_a_lost_tip_although_one_was_named() {
    later_write_after_a_named_one(BeforeLearning::Nothing).await;
}

#[tokio::test]
async fn a_named_write_is_final_in_a_later_seal_finalized_before_the_removal_is_known() {
    later_write_after_a_named_one(BeforeLearning::Finalizes).await;
}

#[tokio::test]
async fn a_named_write_stays_in_a_base_compacted_before_the_removal_is_known() {
    later_write_after_a_named_one(BeforeLearning::Compacts).await;
}

#[tokio::test]
async fn a_write_named_on_the_followed_line_is_taken_in_by_the_seal_that_covers_it() {
    let lineage = Lineage::pinned(89);
    let dir = Scratch::new().await;
    let writer = open_at_the_sealed_schema(&lineage, &dir, "writer", &key(84)).await;
    let names = open_at_the_sealed_schema(&lineage, &dir, "names", &key(85)).await;
    let applied = open_at_the_sealed_schema(&lineage, &dir, "applied", &key(86)).await;
    let (first, first_frame) = insert_tag(&writer).await;
    applied.receive(first_frame.clone()).await.unwrap();
    let header = &first_frame.operation_ref().unwrap().header;
    let named = AuthorMark {
        author: header.extensions.author(&header.public_key).unwrap(),
        sequence: header.extensions.author_sequence,
    };
    let (names_it, moved) = seal_leaving_out(&lineage, &names, &[named]).await;
    for replica in [&writer, &applied] {
        replica
            .receive_tip_statements(&[TipStatement::Seal(names_it.clone()), moved.clone()])
            .await
            .unwrap();
        replica.finalize_path(lineage.domain).await.unwrap();
        assert_eq!(scalar(replica, "SELECT count(*) FROM tags").await, 0);
    }
    let second = identity_insert(
        &session(&writer).await,
        "INSERT INTO tags(key,label) VALUES('later','kept')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    let (second, second_frame) = (writer.transaction_of(second.handle), only(second.frames));
    applied.receive(second_frame.clone()).await.unwrap();
    let (covers, moved) = seal_leaving_out(&lineage, &applied, &[]).await;
    assert!(
        covers
            .statement
            .advances
            .iter()
            .any(|mark| mark.author == named.author && mark.sequence > named.sequence)
    );
    for replica in [&writer, &names] {
        replica
            .receive_tip_statements(&[TipStatement::Seal(covers.clone()), moved.clone()])
            .await
            .unwrap();
    }
    names.receive(first_frame).await.unwrap();
    names.receive(second_frame).await.unwrap();
    let tags = lineage.scope("tags");
    for replica in [&writer, &names, &applied] {
        replica.finalize_path(lineage.domain).await.unwrap();
        assert_eq!(scalar(replica, "SELECT count(*) FROM tags").await, 2);
        for write in [first, second] {
            assert_eq!(
                replica.transaction_outcome(write).await.unwrap(),
                Some(TransactionOutcome::Applied { sealed: true })
            );
        }
        replica.audit(tags).await.unwrap();
        assert_eq!(
            replica.frontier(tags).await.unwrap(),
            names.frontier(tags).await.unwrap()
        );
    }
}

async fn later_write_after_a_named_one(before: BeforeLearning) {
    let lineage = Lineage::pinned(89);
    let dir = Scratch::new().await;
    let admin = key(83);
    let writer = open_at_the_sealed_schema(&lineage, &dir, "writer", &key(84)).await;
    let aware = open_at_the_sealed_schema(&lineage, &dir, "aware", &key(85)).await;
    let unaware = open_at_the_sealed_schema(&lineage, &dir, "unaware", &key(86)).await;
    let root = writer.followed_tip().await;
    let winner = sign_seal(&lineage, root, vec![]);
    let target = winner.successor().unwrap().unwrap();
    let credentials = lineage.admin_credentials(&admin, None);
    let loser = SignedSeal::endorse_linked(
        winner.statement.clone(),
        rocky_credentials::Signer::node(&admin, &credentials).unwrap(),
        &credentials.capabilities(),
        Some(rocky_credentials::ChainLink::first(admin.public_key())),
    )
    .unwrap();
    publish_seal(&lineage, &writer, loser.clone()).await;
    let (first, first_frame) = insert_tag(&writer).await;
    let second = identity_insert(
        &session(&writer).await,
        "INSERT INTO tags(key,label) VALUES('later','kept')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    let (second, second_frame) = (writer.transaction_of(second.handle), only(second.frames));
    let statements = [
        TipStatement::Seal(loser),
        TipStatement::Seal(winner),
        bookmark(&lineage, Some(root), target),
    ];
    let removal = crate::tests::revoking(
        lineage.publisher(),
        lineage.domain.app,
        &[credentials.principal().unwrap()],
        &[],
    );
    for reader in [&aware, &unaware] {
        reader.receive_tip_statements(&statements).await.unwrap();
        reader.receive(first_frame.clone()).await.unwrap();
        assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 1);
    }
    aware.learn_revocations(&removal).await.unwrap();
    assert_eq!(aware.held_changes().await.unwrap()[0].id, first);
    let header = &first_frame.operation_ref().unwrap().header;
    let left_out = AuthorMark {
        author: header.extensions.author(&header.public_key).unwrap(),
        sequence: header.extensions.author_sequence,
    };
    let (leaves_out, moved) = seal_leaving_out(&lineage, &aware, &[left_out]).await;
    unaware
        .receive_tip_statements(&[TipStatement::Seal(leaves_out), moved])
        .await
        .unwrap();
    unaware.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        unaware.receive(second_frame.clone()).await.unwrap(),
        ReceiveStatus::Applied
    );
    let (keeps, moved) = seal_leaving_out(&lineage, &unaware, &[]).await;
    if before != BeforeLearning::Nothing {
        unaware.finalize_path(lineage.domain).await.unwrap();
        assert_eq!(scalar(&unaware, "SELECT count(*) FROM tags").await, 2);
        assert_eq!(
            unaware.transaction_outcome(first).await.unwrap(),
            Some(TransactionOutcome::Applied { sealed: true })
        );
    }
    if before == BeforeLearning::Compacts {
        let compacted = unaware.compact(lineage.domain, 0).await.unwrap().compacted;
        assert_eq!(compacted, Some(keeps.id().unwrap()));
    }
    aware
        .receive_tip_statements(&[TipStatement::Seal(keeps), moved])
        .await
        .unwrap();
    aware.receive(second_frame).await.unwrap();
    unaware.learn_revocations(&removal).await.unwrap();
    for reader in [&aware, &unaware] {
        reader.finalize_path(lineage.domain).await.unwrap();
        assert!(reader.held_changes().await.unwrap().is_empty());
        assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 2);
        for write in [first, second] {
            assert_eq!(
                reader.transaction_outcome(write).await.unwrap(),
                Some(TransactionOutcome::Applied { sealed: true })
            );
        }
        reader.audit(lineage.scope("tags")).await.unwrap();
    }
    let tags = lineage.scope("tags");
    assert_eq!(
        aware.frontier(tags).await.unwrap(),
        unaware.frontier(tags).await.unwrap()
    );
}

enum ReaderState {
    Open,
    Finalized,
    Compacted,
    Conflict,
}

async fn revoked_continuation(state: ReaderState, removal: Removal) {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [admin, c, d, e] = [83, 84, 85, 86].map(key);
    let writer = open_at_the_sealed_schema(&lineage, &dir, "writer", &c).await;
    let early = open_at_the_sealed_schema(&lineage, &dir, "early", &d).await;
    let late = open_at_the_sealed_schema(&lineage, &dir, "late", &e).await;
    let root = writer.followed_tip().await;
    let winner = sign_seal(&lineage, root, vec![]);
    let target = winner.successor().unwrap().unwrap();
    let credentials = lineage.admin_credentials(&admin, None);
    let loser = SignedSeal::endorse_linked(
        winner.statement.clone(),
        rocky_credentials::Signer::node(&admin, &credentials).unwrap(),
        &credentials.capabilities(),
        Some(rocky_credentials::ChainLink::first(admin.public_key())),
    )
    .unwrap();
    let lost = loser.successor().unwrap().unwrap();
    publish_seal(&lineage, &writer, loser.clone()).await;
    let (txn, frame) = insert_tag(&writer).await;
    let statements = [
        TipStatement::Seal(loser),
        TipStatement::Seal(winner),
        bookmark(&lineage, Some(root), target),
    ];
    let identity = credentials.principal().unwrap();
    let revoked = crate::tests::signed_removal(
        lineage.publisher(),
        rocky_credentials::Revocation {
            app: lineage.domain.app,
            issuer: lineage.publisher().public_key(),
            time: crate::tests::now().unwrap(),
            nodes: Default::default(),
            identities: [identity].into(),
            capabilities: Default::default(),
            cut: match removal {
                Removal::CutBeforeTheRace => vec![rocky_credentials::Cut {
                    identity,
                    lane: admin.public_key(),
                    statements: Vec::new(),
                }],
                Removal::AfterTheHistory | Removal::BeforeTheHistory => Vec::new(),
            },
            mode: rocky_credentials::RevocationMode::Lost,
        },
    );
    if !matches!(state, ReaderState::Open) {
        for reader in [&early, &late] {
            reader.receive_tip_statements(&statements).await.unwrap();
            reader.finalize_path(lineage.domain).await.unwrap();
            assert_eq!(
                reader.receive(frame.clone()).await.unwrap(),
                ReceiveStatus::Applied
            );
        }
        let conflict = if matches!(state, ReaderState::Conflict) {
            let other = open_at_the_sealed_schema(&lineage, &dir, "other", &key(87)).await;
            other.receive_tip_statements(&statements).await.unwrap();
            crate::CLOCK_SKEW.with(|skew| skew.set(1));
            let (token, later) = insert_tag(&other).await;
            crate::CLOCK_SKEW.with(|skew| skew.set(0));
            assert!(
                later.operation_ref().unwrap().header.timestamp
                    > frame.operation_ref().unwrap().header.timestamp
            );
            for reader in [&early, &late] {
                reader.receive(later.clone()).await.unwrap();
            }
            Some((token, later))
        } else {
            None
        };
        let shared = seal(&lineage, &early).await;
        crate::tests::exchange_graphs(&early, &late, lineage.domain).await;
        early.finalize_path(lineage.domain).await.unwrap();
        assert_eq!(
            early.transaction_outcome(txn).await.unwrap(),
            Some(TransactionOutcome::Applied { sealed: true })
        );
        assert_eq!(
            late.transaction_outcome(txn).await.unwrap(),
            Some(TransactionOutcome::Applied { sealed: false })
        );
        let dropped = Some(TransactionOutcome::Dropped {
            reason: DropReason::Constraint,
            sealed: true,
        });
        if let Some((token, _)) = &conflict {
            assert_eq!(early.transaction_outcome(*token).await.unwrap(), dropped);
        }
        if matches!(state, ReaderState::Compacted) {
            let compacted = early.compact(lineage.domain, 0).await.unwrap();
            assert_eq!(compacted.compacted, Some(shared.id().unwrap()));
            assert_eq!(compacted.pruned, 0);
            let base = early.checkpoint(lineage.scope("tags")).await.unwrap();
            assert_eq!(base.statement.seal, Some(shared.id().unwrap()));
            assert_eq!(base.statement.rows.count, 1);
        }
        let applied = Some(TransactionOutcome::Applied { sealed: true });
        for reader in [&early, &late] {
            assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 1);
            reader.learn_revocations(&revoked).await.unwrap();
            assert_eq!(
                reader.followed_tip().await,
                shared.successor().unwrap().unwrap()
            );
            reader.finalize_path(lineage.domain).await.unwrap();
        }
        let newcomer = open_at_the_sealed_schema(&lineage, &dir, "newcomer", &key(88)).await;
        if removal != Removal::AfterTheHistory {
            newcomer.learn_revocations(&revoked).await.unwrap();
        }
        crate::tests::exchange_graphs(&early, &newcomer, lineage.domain).await;
        newcomer.learn_revocations(&revoked).await.unwrap();
        newcomer.receive(frame.clone()).await.unwrap();
        if let Some((_, later)) = &conflict {
            newcomer.receive(later.clone()).await.unwrap();
        }
        newcomer.finalize_path(lineage.domain).await.unwrap();
        drop((early, late, newcomer));
        for (name, key) in [("early", &d), ("late", &e), ("newcomer", &key(88))] {
            let reader = lineage
                .reopen(&dir.path().join(format!("{name}.db")), key, 3, 3)
                .await
                .unwrap();
            reader.finalize_path(lineage.domain).await.unwrap();
            assert!(reader.held_changes().await.unwrap().is_empty(), "{name}");
            assert_eq!(
                scalar(&reader, "SELECT count(*) FROM tags").await,
                1,
                "{name}"
            );
            assert_eq!(
                reader.transaction_outcome(txn).await.unwrap(),
                applied,
                "{name}"
            );
            if let Some((token, _)) = &conflict {
                assert_eq!(
                    reader.transaction_outcome(*token).await.unwrap(),
                    dropped,
                    "{name}"
                );
            }
            reader.audit(lineage.scope("tags")).await.unwrap();
        }
        return;
    }
    for (i, reader) in [&early, &late].into_iter().enumerate() {
        reader.receive_tip_statements(&statements).await.unwrap();
        assert_eq!(reader.followed_tip().await, target);
        assert_eq!(
            reader
                .tip_graph(lineage.domain)
                .await
                .unwrap()
                .late_anchor(lost)
                .unwrap(),
            root
        );
        if i == 0 {
            reader.receive(frame.clone()).await.unwrap();
            assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 1);
        }
        reader.learn_revocations(&revoked).await.unwrap();
        assert_eq!(reader.followed_tip().await, target);
        assert_eq!(
            reader
                .tip_graph(lineage.domain)
                .await
                .unwrap()
                .late_anchor(lost)
                .unwrap(),
            lost
        );
        if i == 1 {
            reader.receive(frame.clone()).await.unwrap();
        }
    }
    for reader in [&late, &early] {
        assert_eq!(scalar(reader, "SELECT count(*) FROM tags").await, 0);
        assert_eq!(reader.held_changes().await.unwrap()[0].id, txn);
    }
}
