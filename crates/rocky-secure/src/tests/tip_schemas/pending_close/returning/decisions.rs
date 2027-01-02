use super::*;
use crate::tests::generations::select;

#[tokio::test]
async fn sealed_writes_return_in_author_order() {
    return_in_order([0, 1], false, true).await;
}

#[tokio::test]
async fn sealed_writes_return_in_reverse_order() {
    return_in_order([1, 0], false, true).await;
}

#[tokio::test]
async fn a_sealed_constraint_drop_returns_before_the_row_that_won() {
    return_in_order([1, 0], true, true).await;
}

#[tokio::test]
async fn a_decision_on_another_line_returns_as_an_open_write() {
    return_in_order([0, 1], false, false).await;
}

async fn return_in_order(order: [usize; 2], conflict: bool, on_path: bool) {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let [a, b, c, d] = [83, 84, 85, 86].map(key);
    let one = open_at_the_sealed_schema(&lineage, &dir, "a", &a).await;
    let two = open_at_the_sealed_schema(&lineage, &dir, "b", &b).await;
    let reference = open_at_the_sealed_schema(&lineage, &dir, "reference", &c).await;
    let reader = open_at_the_sealed_schema(&lineage, &dir, "reader", &d).await;
    let first = insert_tag(&one).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(2));
    let name = if conflict { "tag" } else { "other" };
    let commit = identity_insert(
        &session(&two).await,
        "INSERT INTO tags(key,label) VALUES(?,'second')",
        vec![text(name)],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    let writes = [
        first,
        (two.transaction_of(commit.handle), only(commit.frames)),
    ];
    for replica in [&reader, &reference] {
        for (_, frame) in &writes {
            replica.receive(frame.clone()).await.unwrap();
        }
    }
    let contents = reader.seal_frontier(lineage.domain, false).await.unwrap();
    let seal = sign_seal(&lineage, reader.followed_tip().await, contents);
    if on_path {
        for replica in [&reader, &reference] {
            publish_seal(&lineage, replica, seal.clone()).await;
            replica.finalize_path(lineage.domain).await.unwrap();
        }
    }
    let applied = Some(TransactionOutcome::Applied { sealed: on_path });
    let dropped = Some(TransactionOutcome::Dropped {
        reason: DropReason::Constraint,
        sealed: true,
    });
    let expected = [applied, if conflict { dropped } else { applied }];
    for (i, (txn, _)) in writes.iter().enumerate() {
        assert_eq!(
            reference.transaction_outcome(*txn).await.unwrap(),
            expected[i]
        );
    }
    {
        let inner = reader.inner.lock(crate::replica::Class::Background).await;
        inner.conn.execute("DELETE FROM tags", ()).await.unwrap();
        for (_, frame) in &writes {
            let hash = hash(frame).as_bytes().to_vec();
            if !on_path {
                inner.conn.execute("UPDATE secure_replayed SET sealed=1,deciding_seal=?,undo=NULL WHERE hash=?",[seal.id().unwrap().to_vec(),hash.clone()]).await.unwrap();
            }
            for set_aside in [
                "DELETE FROM secure_applied WHERE hash=?",
                "UPDATE secure_operations SET status='held' WHERE hash=?",
            ] {
                inner.conn.execute(set_aside, [hash.clone()]).await.unwrap();
            }
        }
        if on_path && conflict {
            inner.conn.execute("CREATE TEMP TRIGGER never_reopen BEFORE INSERT ON secure_replayed WHEN NEW.sealed=0 BEGIN SELECT RAISE(ABORT,'a returning decision became open'); END",()).await.unwrap();
        }
    }
    let graph_change = pinned_bookmark(&lineage, "elsewhere", reader.followed_tip().await);
    crate::replica::DEFER_FRAME
        .scope(
            hash(&writes[order[1]].1),
            reader.receive_tip_statements(&[graph_change]),
        )
        .await
        .unwrap();
    assert_eq!(
        reader
            .transaction_outcome(writes[order[0]].0)
            .await
            .unwrap(),
        expected[order[0]]
    );
    reader.settle().await.unwrap();
    let rows = "SELECT id,key,label FROM tags ORDER BY key";
    assert_eq!(select(&reader, rows).await, select(&reference, rows).await);
    for (i, (txn, _)) in writes.iter().enumerate() {
        assert_eq!(reader.transaction_outcome(*txn).await.unwrap(), expected[i]);
    }
    assert_eq!(
        scalar(
            &reader,
            "SELECT count(*) FROM secure_operations WHERE status='pending'"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn an_open_insert_stays_when_an_earlier_write_arrives_beside_a_later_insert_set_aside() {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let one = open_at_the_sealed_schema(&lineage, &dir, "a", &key(83)).await;
    let two = open_at_the_sealed_schema(&lineage, &dir, "b", &key(84)).await;
    let reader = open_at_the_sealed_schema(&lineage, &dir, "reader", &key(85)).await;
    let mut writes = Vec::new();
    for (replica, name, skew) in [(&two, "earlier", 0), (&one, "open", 2), (&one, "aside", 3)] {
        crate::CLOCK_SKEW.with(|clock| clock.set(skew));
        let commit = identity_insert(
            &session(replica).await,
            "INSERT INTO tags(key,label) VALUES(?,'t')",
            vec![text(name)],
        )
        .await
        .unwrap()
        .committed
        .unwrap();
        writes.push((replica.transaction_of(commit.handle), only(commit.frames)));
    }
    let [(_, earlier), (open, its_frame), (_, aside)] = writes.try_into().unwrap();
    for frame in [its_frame, aside.clone()] {
        reader.receive(frame).await.unwrap();
    }
    {
        let inner = reader.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute("DELETE FROM tags WHERE key='aside'", ())
            .await
            .unwrap();
        for set_aside in [
            "UPDATE secure_replayed SET sealed=1,deciding_seal=zeroblob(32),undo=NULL WHERE hash=?",
            "DELETE FROM secure_applied WHERE hash=?",
            "UPDATE secure_operations SET status='held' WHERE hash=?",
        ] {
            inner
                .conn
                .execute(set_aside, [hash(&aside).as_bytes().to_vec()])
                .await
                .unwrap();
        }
    }
    reader.receive(earlier).await.unwrap();
    assert_eq!(
        reader.transaction_outcome(open).await.unwrap(),
        Some(TransactionOutcome::Applied { sealed: false })
    );
    assert_eq!(
        select(&reader, "SELECT key FROM tags ORDER BY key").await,
        [[text("earlier")], [text("open")]]
    );
}

#[tokio::test]
async fn returning_sealed_updates_of_one_row_keep_replay_order() {
    let lineage = Lineage::pinned(82);
    let dir = Scratch::new().await;
    let one = open_at_the_sealed_schema(&lineage, &dir, "a", &key(83)).await;
    let two = open_at_the_sealed_schema(&lineage, &dir, "b", &key(84)).await;
    let reader = open_at_the_sealed_schema(&lineage, &dir, "reader", &key(85)).await;
    let (_, initial) = insert_tag(&one).await;
    for replica in [&two, &reader] {
        replica.receive(initial.clone()).await.unwrap();
    }
    let mut updates = Vec::new();
    for (replica, label, skew) in [(&one, "first", 1), (&two, "second", 2)] {
        crate::CLOCK_SKEW.with(|clock| clock.set(skew));
        let commit = session(replica)
            .await
            .run("UPDATE tags SET label=? WHERE key='tag'", vec![text(label)])
            .await
            .unwrap()
            .committed
            .unwrap();
        let frame = only(commit.frames);
        reader.receive(frame.clone()).await.unwrap();
        updates.push((replica.transaction_of(commit.handle), hash(&frame)));
    }
    let signed = seal(&lineage, &reader).await;
    reader.finalize_path(lineage.domain).await.unwrap();
    let rows = "SELECT id,key,label FROM tags ORDER BY key";
    let expected = select(&reader, rows).await;
    assert_eq!(expected[0][2], text("second"));
    let decided = Some(TransactionOutcome::Applied { sealed: true });
    for (txn, _) in &updates {
        assert_eq!(reader.transaction_outcome(*txn).await.unwrap(), decided);
    }
    {
        let inner = reader.inner.lock(crate::replica::Class::Background).await;
        inner
            .conn
            .execute("UPDATE tags SET label='t'", ())
            .await
            .unwrap();
        for (_, hash) in &updates {
            for sql in [
                "DELETE FROM secure_applied WHERE hash=?",
                "UPDATE secure_operations SET status='held' WHERE hash=?",
            ] {
                inner
                    .conn
                    .execute(sql, [hash.as_bytes().to_vec()])
                    .await
                    .unwrap();
            }
        }
    }
    let graph_change = pinned_bookmark(&lineage, "elsewhere", reader.followed_tip().await);
    crate::replica::DEFER_FRAME
        .scope(updates[0].1, reader.receive_tip_statements(&[graph_change]))
        .await
        .unwrap();
    assert_eq!(
        reader.transaction_outcome(updates[1].0).await.unwrap(),
        decided
    );
    reader.settle().await.unwrap();
    assert_eq!(select(&reader, rows).await, expected);
    for (txn, _) in updates {
        assert_eq!(reader.transaction_outcome(txn).await.unwrap(), decided);
    }
    assert_eq!(
        reader
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .finalized,
        Some(signed.id().unwrap())
    );
}
