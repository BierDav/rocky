use super::super::compaction::{self, Replica, bookmark, insert, sign_seal};
use super::super::generations::{identity_insert, text, write};
use super::pending_close::*;
use super::replay_order::Devices;
use super::*;
use rocky_core::Commitment;
use rocky_core::replay::TransactionOutcome;

const APPLIED: Option<TransactionOutcome> = Some(TransactionOutcome::Applied { sealed: true });

async fn insert_tagged(replica: &Replica, row: &str) -> Commitment {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    for (statement, values) in [
        (
            "INSERT INTO items(key,title) VALUES(?,?)",
            vec![text(row), text("tagged")],
        ),
        (
            "INSERT INTO tags(key,label) VALUES(?,?)",
            vec![text(row), text("beside")],
        ),
    ] {
        identity_insert(&sql, statement, values).await.unwrap();
    }
    let committed = sql.run("COMMIT", vec![]).await.unwrap().committed.unwrap();
    replica.transaction_of(committed.handle)
}

struct TagsOnly {
    replica: Replica,
    key: PrivateKey,
}

impl TagsOnly {
    async fn beside<const N: usize>(devices: &Devices<N>) -> Self {
        let key = PrivateKey::new();
        let replica = devices
            .lineage
            .open_scoped(&devices.dir.path().join("tags.db"), &key, false, &["tags"])
            .await
            .unwrap();
        let partial = Self { replica, key };
        partial.learn_tips(&devices.replicas[0]).await;
        partial
            .replica
            .follow_bookmark(devices.lineage.domain, "main")
            .await
            .unwrap();
        partial
    }
    async fn learn_tips(&self, source: &Replica) {
        self.replica
            .receive_tip_statements(&source.tip_statements(None, 32).await.unwrap())
            .await
            .unwrap();
    }
    async fn pull(&self, lineage: &Lineage, source: &Replica) {
        self.learn_tips(source).await;
        let tags = lineage.scope("tags");
        let credentials = lineage.credentials(3, &self.key);
        source
            .admit_peer(
                self.key.public_key(),
                &credentials,
                self.replica.followed_tip().await,
            )
            .await
            .unwrap();
        let frames = source
            .range_page(
                self.key.public_key(),
                &credentials,
                &self.replica.frontier(tags).await.unwrap(),
                None,
                crate::MAX_SECURE_FRAME,
            )
            .await
            .unwrap()
            .frames
            .into_iter()
            .filter(|frame| frame.scope().unwrap() == tags)
            .collect();
        for status in self.replica.receive_all(frames).await {
            assert_ne!(status.unwrap(), ReceiveStatus::Rejected);
        }
        for request in self.replica.wanted_placements().await.unwrap() {
            let page = source
                .placement_page(self.key.public_key(), &credentials, request)
                .await
                .unwrap();
            self.replica
                .receive_placements(request, page)
                .await
                .unwrap();
        }
        self.replica.finalize_path(lineage.domain).await.unwrap();
    }
    async fn waiting(&self, lineage: &Lineage) -> Option<String> {
        self.replica
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .waiting
    }
}

#[tokio::test]
async fn a_partial_holder_seals_what_the_full_holders_seal_and_not_an_older_outcome() {
    let (full, writer, stale) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    let lineage = &devices.lineage;
    let partial = TagsOnly::beside(&devices).await;
    insert(&devices.replicas[writer], "shared", "from b").await;
    let transaction = insert_tagged(&devices.replicas[full], "shared").await;
    for target in [full, stale] {
        devices.send(writer, target).await;
    }
    devices.send(full, stale).await;
    assert_ne!(
        devices.replicas[full]
            .transaction_outcome(transaction)
            .await
            .unwrap(),
        Some(TransactionOutcome::Applied { sealed: false }),
        "the earlier insert of the same key wins before the seal"
    );
    for source in [full, stale] {
        partial.pull(lineage, &devices.replicas[source]).await;
    }
    let tip = devices.replicas[full].followed_tip().await;
    let frontier = devices.without(&devices.frontier(full).await, writer);
    devices.publish(tip, frontier).await;
    partial.pull(lineage, &devices.replicas[stale]).await;
    let waiting = partial.waiting(lineage).await.unwrap();
    assert!(
        waiting.starts_with(crate::replica::VERDICT_WAITS),
        "{waiting}"
    );
    devices.finalize(full, &[]).await;
    partial.pull(lineage, &devices.replicas[full]).await;
    assert_eq!(partial.waiting(lineage).await, None);
    for replica in [&devices.replicas[full], &partial.replica] {
        assert_eq!(
            replica.transaction_outcome(transaction).await.unwrap(),
            APPLIED
        );
    }
}

#[tokio::test]
async fn a_finalized_losing_seal_does_not_decide_a_transaction_at_the_winning_one() {
    const SIGNED_PAIRS: usize = 64;
    let (sealer, writer, other) = (0, 1, 2);
    for _ in 0..SIGNED_PAIRS {
        let devices = Devices::<3>::following_main().await;
        let lineage = &devices.lineage;
        insert(&devices.replicas[writer], "shared", "from b").await;
        let transaction = insert_tagged(&devices.replicas[sealer], "shared").await;
        devices.send(writer, sealer).await;
        for author in [sealer, writer] {
            devices.send(author, other).await;
        }
        let full = devices.frontier(sealer).await;
        let tip = devices.replicas[sealer].followed_tip().await;
        let loser = sign_seal(lineage, tip, devices.without(&full, writer));
        let winner = sign_seal(lineage, tip, full);
        if winner.id().unwrap() > loser.id().unwrap() {
            continue;
        }
        devices.finalize(sealer, &[TipStatement::Seal(loser)]).await;
        let rival = [
            TipStatement::Seal(winner.clone()),
            bookmark(lineage, Some(tip), winner.successor().unwrap().unwrap()),
        ];
        for replica in [sealer, other] {
            devices.finalize(replica, &rival).await;
        }
        assert_eq!(devices.titles(sealer).await, devices.titles(other).await);
        let outcome = async |replica: usize| {
            devices.replicas[replica]
                .transaction_outcome(transaction)
                .await
                .unwrap()
        };
        assert_eq!(outcome(sealer).await, outcome(other).await);
        assert_ne!(outcome(sealer).await, APPLIED);
        return;
    }
    panic!("no winner with a lower id");
}

#[tokio::test]
async fn an_older_record_under_this_devices_own_key_does_not_change_what_a_seal_decides() {
    let (author, writer) = (0, 1);
    let devices = Devices::<2>::following_main().await;
    let lineage = &devices.lineage;
    let own_key = &devices.keys[author];
    let partial = TagsOnly::beside(&devices).await;
    insert(&devices.replicas[writer], "shared", "from b").await;
    let transaction = insert_tagged(&devices.replicas[author], "shared").await;
    let restored = compaction::open(lineage, &devices.dir, "restored", own_key).await;
    compaction::follow_main(lineage, &restored).await;
    let everything_was_seen = async || {
        let peer = &devices.replicas[writer];
        let (node, credentials) = {
            let inner = peer.inner.lock(crate::replica::Class::Background).await;
            (
                inner.config.node.public_key(),
                inner.config.credentials.clone(),
            )
        };
        for table in ["items", "tags"] {
            let known = devices.replicas[author]
                .frontier(lineage.scope(table))
                .await
                .unwrap();
            restored
                .acknowledge_frontier(node, &credentials, &known)
                .await
                .unwrap();
        }
    };
    everything_was_seen().await;
    receive(
        lineage,
        (&devices.replicas[author], own_key),
        (&restored, own_key),
    )
    .await;
    devices.send(writer, author).await;
    let older_records = frames_by(
        lineage,
        (&devices.replicas[author], own_key),
        (&restored, own_key),
    )
    .await;
    let conflicting = frames_by(
        lineage,
        (&devices.replicas[writer], &devices.keys[writer]),
        (&restored, own_key),
    )
    .await;
    assert!(
        !older_records.is_empty(),
        "the author recorded the conflict"
    );
    let seal = sign_seal(
        lineage,
        restored.followed_tip().await,
        restored.seal_frontier(lineage.domain, false).await.unwrap(),
    );
    let tip = restored.followed_tip().await;
    restored
        .receive_tip_statements(&[
            TipStatement::Seal(seal.clone()),
            bookmark(lineage, Some(tip), seal.successor().unwrap().unwrap()),
        ])
        .await
        .unwrap();
    everything_was_seen().await;
    for frames in [older_records, conflicting] {
        for status in restored.receive_all(frames).await {
            status.unwrap();
        }
    }
    restored.finalize_path(lineage.domain).await.unwrap();
    partial.pull(lineage, &restored).await;
    assert_eq!(partial.waiting(lineage).await, None);
    for replica in [&restored, &partial.replica] {
        assert_eq!(
            replica.transaction_outcome(transaction).await.unwrap(),
            APPLIED
        );
    }
}

#[tokio::test]
async fn a_table_restored_past_a_seal_still_leaves_its_transaction_out_of_that_seal() {
    let (sealer, tagger, editor, rival, restored) = (0, 1, 2, 3, 4);
    let devices = Devices::<5>::following_main().await;
    let lineage = &devices.lineage;
    insert(&devices.replicas[sealer], "shared", "first").await;
    for target in [editor, rival] {
        devices.send(sealer, target).await;
    }
    identity_insert(
        &session(&devices.replicas[tagger]).await,
        "INSERT INTO tags(key,label) VALUES(?,?)",
        vec![text("uncovered"), text("tag")],
    )
    .await
    .unwrap();
    devices.send(tagger, editor).await;
    let sql = session(&devices.replicas[editor]).await;
    for statement in [
        "BEGIN",
        "UPDATE items SET title='from the transaction' WHERE key='shared'",
        "UPDATE tags SET label='from the transaction' WHERE key='uncovered'",
        "COMMIT",
    ] {
        sql.run(statement, vec![]).await.unwrap();
    }
    write(
        &devices.replicas[rival],
        "UPDATE items SET title='from the rival' WHERE key='shared'",
    )
    .await;
    for author in [tagger, editor, rival] {
        devices.send(author, sealer).await;
    }
    let tip = devices.replicas[sealer].followed_tip().await;
    let full = devices.frontier(sealer).await;
    let next = devices.publish(tip, devices.without(&full, tagger)).await;
    devices.finalize(sealer, &[]).await;
    devices.publish(next, full).await;
    devices.finalize(sealer, &[]).await;
    let source = &devices.replicas[sealer];
    let items = frames_of(
        lineage,
        source,
        (&devices.replicas[restored], &devices.keys[restored]),
    )
    .await
    .into_iter()
    .filter(|frame| frame.scope().unwrap() == lineage.scope("items"))
    .collect::<Vec<_>>();
    source.compact(lineage.domain, 0).await.unwrap();
    compaction::list_checkpoints(lineage, source).await;
    let target = &devices.replicas[restored];
    target
        .receive_tip_statements(&source.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    compaction::import_checkpoint(
        lineage,
        source,
        target,
        &devices.keys[restored],
        lineage.scope("tags"),
    )
    .await;
    for status in target.receive_all(items).await {
        status.unwrap();
    }
    target.finalize_path(lineage.domain).await.unwrap();
    let sealed_everywhere = source.replayed_positions().await.unwrap();
    for (transaction, (position, sealed)) in target.replayed_positions().await.unwrap() {
        if sealed {
            assert_eq!(sealed_everywhere[&transaction].0.0, position.0);
        }
    }
}

#[tokio::test]
async fn one_pass_over_two_seals_announces_what_each_of_them_sealed() {
    let writer = 0;
    let devices = Devices::<1>::following_main().await;
    let replica = &devices.replicas[writer];
    let mut events = replica.observe_tables(None).unwrap();
    let mut transactions = Vec::new();
    for row in ["first", "second"] {
        transactions.push(insert_tagged(replica, row).await);
        let tip = replica.followed_tip().await;
        devices.publish(tip, devices.frontier(writer).await).await;
    }
    devices.finalize(writer, &[]).await;
    let announced = events.try_next().unwrap().unwrap().sealed;
    for transaction in transactions {
        assert!(announced.contains(&transaction));
    }
}

#[tokio::test]
async fn compaction_without_a_log_identity_keeps_the_verdicts_owed() {
    let devices = Devices::<1>::following_main().await;
    let lineage = &devices.lineage;
    let partial = TagsOnly::beside(&devices).await;
    let full = &devices.replicas[0];
    let transaction = insert_tagged(full, "shared").await;
    let tip = devices
        .publish(full.followed_tip().await, devices.frontier(0).await)
        .await;
    partial.pull(lineage, full).await;
    insert(full, "later", "another seal").await;
    devices.publish(tip, devices.frontier(0).await).await;
    full.lose_node_author().await;
    full.compact(lineage.domain, 0).await.unwrap();
    full.select_line_node_unchecked(crate::LineNode {
        credentials: lineage.credentials(3, &devices.keys[0]),
        key: devices.keys[0].clone(),
    })
    .await
    .unwrap();
    devices.finalize(0, &[]).await;
    partial.pull(lineage, full).await;
    assert_eq!(partial.waiting(lineage).await, None);
    assert_eq!(
        partial
            .replica
            .transaction_outcome(transaction)
            .await
            .unwrap(),
        APPLIED
    );
}

#[tokio::test]
async fn a_verdict_that_arrives_after_its_tip_closed_still_decides_the_seal() {
    let devices = Devices::<1>::following_main().await;
    let lineage = &devices.lineage;
    let partial = TagsOnly::beside(&devices).await;
    let full = &devices.replicas[0];
    let transaction = insert_tagged(full, "shared").await;
    let covered = devices.frontier(0).await;
    let tip = devices.publish(full.followed_tip().await, covered).await;
    partial.pull(lineage, full).await;
    assert!(partial.waiting(lineage).await.is_some());
    let mut close = sign_seal(lineage, tip, Vec::new()).into_statement();
    close.action = rocky_credentials::SealAction::Close;
    let close = rocky_credentials::SignedSeal::sign(close, lineage.publisher()).unwrap();
    partial
        .replica
        .receive_tip_statements(&[TipStatement::Seal(close)])
        .await
        .unwrap();
    devices.finalize(0, &[]).await;
    partial.pull(lineage, full).await;
    assert_eq!(partial.waiting(lineage).await, None);
    assert_eq!(
        partial
            .replica
            .transaction_outcome(transaction)
            .await
            .unwrap(),
        APPLIED
    );
}

#[tokio::test]
async fn a_device_missing_the_key_of_one_member_does_not_decide_the_transaction_alone() {
    let (full, writer, keyless) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    let lineage = &devices.lineage;
    let items = lineage.scope("items");
    insert(&devices.replicas[writer], "shared", "from b").await;
    let transaction = insert_tagged(&devices.replicas[full], "shared").await;
    let without_the_writer = devices.frontier(full).await;
    for author in [writer, full] {
        devices.send(author, keyless).await;
    }
    let key = lineage
        .config(3, &devices.keys[keyless])
        .keys
        .into_iter()
        .find(|key| key.scope == items)
        .unwrap();
    devices.replicas[keyless].forget_key(items).await;
    devices
        .publish(
            devices.replicas[full].followed_tip().await,
            without_the_writer,
        )
        .await;
    for replica in [full, keyless] {
        devices.finalize(replica, &[]).await;
    }
    devices.replicas[keyless].install_key(key).await.unwrap();
    devices.send(full, keyless).await;
    devices.finalize(keyless, &[]).await;
    for replica in [full, keyless] {
        assert_eq!(
            devices.replicas[replica]
                .transaction_outcome(transaction)
                .await
                .unwrap(),
            APPLIED
        );
    }
}
