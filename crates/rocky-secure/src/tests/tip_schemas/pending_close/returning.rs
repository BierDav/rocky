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
    let mut statement = sign_seal(lineage, tip, advances).statement;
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
    compaction::import_checkpoint_with(lineage.credentials(2, &c), &issuer, &reader, &c, tags)
        .await;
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
    reader
        .receive_tip_statements(&[
            TipStatement::Seal(rival),
            bookmark(&lineage, Some(stage.source), next),
        ])
        .await
        .unwrap();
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
    let opening = SignedTipOpening::sign(
        TipOpeningStatement {
            format: rocky_credentials::TIP_OPENING_FORMAT,
            scope: lineage.domain,
            seal: signed.id().unwrap(),
            schema: lineage.definition(3).hash(),
        },
        lineage.publisher(),
    )
    .unwrap();
    let dev = SignedBookmarkMove::sign(
        BookmarkMoveStatement {
            format: rocky_credentials::BOOKMARK_MOVE_FORMAT,
            scope: lineage.domain,
            name: "dev".into(),
            from: None,
            to: Some(opening.tip().unwrap()),
        },
        lineage.publisher(),
    )
    .unwrap();
    writer
        .receive_tip_statements(&[
            TipStatement::Seal(signed),
            TipStatement::Opening(opening),
            TipStatement::Bookmark(dev),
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
async fn shuffled_held_logs_converge_across_restarts_expiry_and_a_competing_seal() {
    use rand::{SeedableRng, rngs::StdRng, seq::SliceRandom};
    #[derive(Debug, Clone, Copy)]
    enum Event {
        Expire,
        Restore,
        Restart,
        Rival,
        Migrate,
    }
    let (lineage, rival) = ranked_rival(None, false);
    let dir = Scratch::new().await;
    let [a, b] = [83, 84].map(key);
    let writer = open(&lineage, &dir, "writer", &a).await;
    let issuer = open(&lineage, &dir, "issuer", &b).await;
    let expires = expires_soon(&lineage, &writer, &a).await;
    let (txn, mut frames) = logged_pair(&lineage, (&writer, &a), (&issuer, &b)).await;
    let stage = super::super::staging::candidate(&lineage, &issuer).await;
    let rival = TipStatement::Seal(rival);
    let mut rng = StdRng::seed_from_u64(239);
    let mut reference = None;
    let mut final_seal: Option<Vec<TipStatement>> = None;
    for seed in 0..24 {
        crate::CLOCK_SKEW.with(|skew| skew.set(0));
        let node = key(100 + seed);
        let name = format!("reader{seed}");
        let path = dir.path().join(format!("{name}.db"));
        let reader = open(&lineage, &dir, &name, &node).await;
        frames.shuffle(&mut rng);
        hold(&reader, &stage, frames.clone()).await;
        assert!(crate::now().unwrap() < expires);
        assert_eq!(reader.held_changes().await.unwrap()[0].intents.len(), 2);
        drop(reader);
        let mut version = 2;
        let mut restored = false;
        let reopen = |version, restored| {
            EncryptedReplica::open(
                &path,
                lineage.app(version),
                rotated(&lineage, &node, version, restored),
            )
        };
        let mut reader = reopen(version, restored).await.unwrap();
        let mut order = [
            Event::Expire,
            Event::Restore,
            Event::Restart,
            Event::Rival,
            Event::Migrate,
        ];
        order.shuffle(&mut rng);
        for event in order {
            match event {
                Event::Expire => crate::CLOCK_SKEW.with(|skew| skew.set(7200)),
                Event::Restore => {
                    reader
                        .install_key_epoch(KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]))
                        .await
                        .unwrap();
                    restored = true;
                }
                Event::Restart => {
                    drop(reader);
                    reader = reopen(version, restored).await.unwrap();
                }
                Event::Rival => {
                    reader
                        .receive_tip_statements(std::slice::from_ref(&rival))
                        .await
                        .unwrap();
                }
                Event::Migrate => {
                    version = 3;
                    lineage
                        .follow(
                            &reader,
                            rotated(&lineage, &node, version, restored),
                            version,
                            &stage.statements,
                        )
                        .await
                        .unwrap();
                }
            }
        }
        assert_eq!(reader.followed_tip().await, stage.target, "{order:?}");
        if let Some(statements) = &final_seal {
            reader.receive_tip_statements(statements).await.unwrap();
        } else {
            let mut frontier = reader.seal_frontier(lineage.domain, false).await.unwrap();
            frontier.retain(|mark| mark.author == writer_of(&a));
            assert_eq!(frontier.len(), 1);
            let decision = sign_seal(&lineage, stage.target, frontier);
            publish_seal(&lineage, &reader, decision).await;
            final_seal = Some(crate::tests::all_tip_statements(&reader).await);
        }
        finalizes_without_waiting(&lineage, &reader).await;
        drop(reader);
        let reader = reopen(version, restored).await.unwrap();
        assert!(reader.held_changes().await.unwrap().is_empty(), "{order:?}");
        let rows=crate::tests::generations::select(&reader,"SELECT items.id,items.key,title,note,rank,tags.id,tags.key,label FROM items CROSS JOIN tags").await;
        let answer = reader.transaction_outcome(txn).await.unwrap();
        assert_eq!(rows.len(), 1, "{order:?}");
        assert_eq!(
            answer,
            Some(TransactionOutcome::Applied { sealed: true }),
            "{order:?}"
        );
        let state = (rows, answer);
        assert_eq!(
            reference.get_or_insert_with(|| state.clone()),
            &state,
            "{order:?}"
        );
    }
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
