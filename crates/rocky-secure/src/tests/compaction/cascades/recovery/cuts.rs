use super::*;

const FINAL: Option<TransactionOutcome> = Some(TransactionOutcome::Applied { sealed: true });

async fn decided_by(replica: &Replica, token: Commitment, seal: Commitment) {
    assert_eq!(replica.transaction_outcome(token).await.unwrap(), FINAL);
    let records = stored(
        replica,
        &format!(
            "SELECT deciding_seal FROM secure_replayed WHERE sealed=1 AND txn=X'{}'",
            hex(&token)
        ),
    )
    .await;
    assert_eq!(records, vec![vec![SqlValue::Blob(seal.to_vec())]]);
}

async fn restart(
    lineage: &Lineage,
    dir: &Scratch,
    key: &PrivateKey,
    replica: Replica,
    token: Commitment,
    seal: Commitment,
) -> Replica {
    decided_by(&replica, token, seal).await;
    let replica = reopen(lineage, dir, replica, key).await;
    decided_by(&replica, token, seal).await;
    replica
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn losing_the_second_shared_seal_keeps_the_first_decision() {
    earlier_fork(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn the_first_seal_still_precedes_an_older_offline_insert_after_two_losses() {
    earlier_fork(true).await;
}

async fn earlier_fork(conflict: bool) {
    let lineage = Lineage::pinned(201);
    let dir = Scratch::new().await;
    let keys = [202, 203, 204].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    for replica in [&a, &b, &c] {
        follow_main(&lineage, replica).await;
    }
    let offline = identity_insert(
        &session(&c).await,
        "INSERT INTO items(key,title) VALUES('x','offline')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    let late = c.transaction_of(offline.handle);
    insert(&a, "clock", "later").await;
    let token = insert_x(&a).await;
    let first = seal(&lineage, &a).await.id().unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    sync(&lineage, &a, &b, &keys[1]).await;
    b.finalize_path(lineage.domain).await.unwrap();
    decided_by(&b, token, first).await;
    insert(&a, "u", "between").await;
    churn(&a, RIVAL_CHURN, "middle").await;
    let second = rivalled_seal(&lineage, &a).await;
    a.finalize_path(lineage.domain).await.unwrap();
    churn(&a, RIVAL_CHURN, "tail").await;
    let last = rivalled_seal(&lineage, &a).await;
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(last.id().unwrap()));
    assert_eq!(report.pruned, 0);
    let (near, near_statements) = rival(&lineage, &last);
    let (earlier, earlier_statements) = rival(&lineage, &second);
    b.receive_tip_statements(&earlier_statements).await.unwrap();
    a.receive_tip_statements(&near_statements).await.unwrap();
    for need in a.seal_rebootstraps(lineage.domain).await.unwrap() {
        assert_eq!(need.replay, crate::FrameReplay::Local);
        a.replay_at_seals(need.scope, false).await.unwrap();
    }
    assert!(a.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    a.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        a.compaction_status(lineage.domain).await.unwrap().finalized,
        Some(near.id().unwrap())
    );
    decided_by(&a, token, first).await;
    if conflict {
        for frame in offline.frames {
            assert_eq!(a.receive(frame).await.unwrap(), ReceiveStatus::Applied);
        }
        assert_eq!(
            select(&a, "SELECT title FROM items WHERE key='x'").await,
            vec![vec![text("mine")]]
        );
    }
    a.receive_tip_statements(&earlier_statements).await.unwrap();
    if conflict {
        assert_eq!(
            select(&a, "SELECT title FROM items WHERE key='x'").await,
            vec![vec![text("mine")]]
        );
    }
    let a = restart(&lineage, &dir, &keys[0], a, token, first).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    for replica in [&a, &b] {
        replica.finalize_path(lineage.domain).await.unwrap();
        assert_eq!(
            replica
                .compaction_status(lineage.domain)
                .await
                .unwrap()
                .finalized,
            Some(earlier.id().unwrap())
        );
        decided_by(replica, token, first).await;
    }
    let end = seal(&lineage, &a).await.id().unwrap();
    sync(&lineage, &a, &b, &keys[1]).await;
    for replica in [&a, &b] {
        replica.finalize_path(lineage.domain).await.unwrap();
        assert_eq!(
            replica
                .compaction_status(lineage.domain)
                .await
                .unwrap()
                .finalized,
            Some(end)
        );
        decided_by(replica, token, first).await;
        if conflict {
            assert_eq!(
                replica.transaction_outcome(late).await.unwrap(),
                sealed_drop()
            );
        }
        replica.audit(lineage.scope("items")).await.unwrap();
    }
    assert_eq!(titles(&a).await, titles(&b).await);
}

async fn standalone_tag(replica: &Replica, key: &str) -> Commitment {
    let rows = identity_insert(
        &session(replica).await,
        "INSERT INTO tags(key,label) VALUES(?,'tag')",
        vec![text(key)],
    )
    .await
    .unwrap();
    transaction(replica, rows).await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn resetting_a_pruned_table_preserves_another_tables_cut_at_every_restart() {
    let lineage = Lineage::pinned(205);
    let dir = Scratch::new().await;
    let keys = [206, 207].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    for replica in [&a, &b] {
        follow_main(&lineage, replica).await;
    }
    let token = standalone_tag(&a, "first").await;
    insert(&a, "initial", "shared").await;
    let shared = seal(&lineage, &a).await.id().unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    standalone_tag(&a, "second").await;
    churn(&a, RIVAL_CHURN, "after").await;
    for scope in [items, tags] {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    let lost = rivalled_seal(&lineage, &a).await;
    copies(&a, items, 0).await;
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert!(report.pruned > 0);
    let (winner, statements) = rival(&lineage, &lost);
    b.receive_tip_statements(&statements).await.unwrap();
    b.finalize_path(lineage.domain).await.unwrap();
    a.receive_tip_statements(&statements).await.unwrap();
    let a = restart(&lineage, &dir, &keys[0], a, token, shared).await;
    let needs = a.seal_rebootstraps(lineage.domain).await.unwrap();
    for (scope, replay) in [
        (tags, crate::FrameReplay::Local),
        (items, crate::FrameReplay::Peers),
    ] {
        assert!(
            needs
                .iter()
                .any(|need| need.scope == scope && need.replay == replay && need.listed.is_empty()),
            "{needs:?}"
        );
    }
    a.replay_at_seals(tags, false).await.unwrap();
    let a = restart(&lineage, &dir, &keys[0], a, token, shared).await;
    a.replay_at_seals(items, true).await.unwrap();
    let a = restart(&lineage, &dir, &keys[0], a, token, shared).await;
    sync(&lineage, &b, &a, &keys[0]).await;
    let a = restart(&lineage, &dir, &keys[0], a, token, shared).await;
    a.restored(items).await.unwrap();
    let a = restart(&lineage, &dir, &keys[0], a, token, shared).await;
    assert!(a.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    let a = restart(&lineage, &dir, &keys[0], a, token, shared).await;
    a.finalize_path(lineage.domain).await.unwrap();
    let a = restart(&lineage, &dir, &keys[0], a, token, shared).await;
    for replica in [&a, &b] {
        assert_eq!(
            replica
                .compaction_status(lineage.domain)
                .await
                .unwrap()
                .finalized,
            Some(winner.id().unwrap())
        );
        decided_by(replica, token, shared).await;
        replica.audit(items).await.unwrap();
        replica.audit(tags).await.unwrap();
    }
    assert_eq!(titles(&a).await, titles(&b).await);
    let sql = "SELECT key,label FROM tags ORDER BY key";
    assert_eq!(select(&a, sql).await, select(&b, sql).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn installing_an_older_listed_base_preserves_the_later_shared_cut() {
    install_ancestor(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn installing_an_older_base_replays_a_sealed_delete_before_its_replacement() {
    install_ancestor(true).await;
}

async fn install_ancestor(replacing: bool) {
    let lineage = Lineage::pinned(208);
    let dir = Scratch::new().await;
    let keys = [209, 210].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let items = lineage.scope("items");
    for replica in [&a, &b] {
        follow_main(&lineage, replica).await;
    }
    insert(&a, if replacing { "x" } else { "base" }, "early").await;
    let base = seal(&lineage, &a).await.id().unwrap();
    sync(&lineage, &a, &b, &keys[1]).await;
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(base)
    );
    list_checkpoints(&lineage, &b).await;
    let checkpoint = b.checkpoint(items).await.unwrap().id().unwrap();
    let (token, retained, deleted) = if replacing {
        let c_key = PrivateKey::from_bytes(&[211; 32]);
        let d_key = PrivateKey::from_bytes(&[212; 32]);
        let c = open(&lineage, &dir, "c", &c_key).await;
        let d = open(&lineage, &dir, "d", &d_key).await;
        follow_main(&lineage, &c).await;
        follow_main(&lineage, &d).await;
        sync(&lineage, &a, &d, &d_key).await;
        crate::tests::exchange_graphs(&a, &c, lineage.domain).await;
        let deletion = session(&d)
            .await
            .run("DELETE FROM items WHERE key='x'", vec![])
            .await
            .unwrap()
            .committed
            .unwrap();
        let prior = d.transaction_of(deletion.handle);
        crate::CLOCK_SKEW.with(|skew| skew.set(1));
        let insertion = identity_insert(
            &session(&c).await,
            "INSERT INTO items(key,title) VALUES('x','mine')",
            vec![],
        )
        .await
        .unwrap()
        .committed
        .unwrap();
        crate::CLOCK_SKEW.with(|skew| skew.set(0));
        let token = c.transaction_of(insertion.handle);
        let retained = insertion.frames[0].id().unwrap();
        let removed = deletion.frames[0].id().unwrap();
        assert!(
            deletion.frames[0].operation_ref().unwrap().header.timestamp
                < insertion.frames[0]
                    .operation_ref()
                    .unwrap()
                    .header
                    .timestamp
        );
        for received in a.receive_all(insertion.frames).await {
            received.unwrap();
        }
        for received in a.receive_all(deletion.frames).await {
            received.unwrap();
        }
        let position = |hash: Hash| {
            format!(
                "SELECT position FROM secure_applied WHERE hash=X'{}'",
                hex(hash.as_bytes())
            )
        };
        assert!(scalar(&a, &position(retained)).await < scalar(&a, &position(removed)).await);
        assert_eq!(
            select(&a, "SELECT title FROM items WHERE key='x'").await,
            [vec![text("mine")]]
        );
        (token, retained, Some(prior))
    } else {
        (insert_x(&a).await, last_operation(&a, items).await, None)
    };
    let shared = seal(&lineage, &a).await.id().unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    churn(&a, RIVAL_CHURN, "lost").await;
    let lost = rivalled_seal(&lineage, &a).await;
    assert_eq!(a.compact(lineage.domain, 0).await.unwrap().pruned, 0);
    let (winner, statements) = rival(&lineage, &lost);
    a.receive_tip_statements(&statements).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    assert!(
        a.seal_rebootstraps(lineage.domain)
            .await
            .unwrap()
            .iter()
            .any(|need| need.scope == items && need.listed.contains(&checkpoint))
    );
    decided_by(&a, token, shared).await;
    if let Some(prior) = deleted {
        decided_by(&a, prior, shared).await;
    }
    let report = import_checkpoint_report(&lineage, &b, &a, &keys[0], items).await;
    assert_eq!(report.checkpoint, checkpoint);
    assert!(report.rejected.is_empty(), "{report:?}");
    assert!(report.reapplied.contains(&retained), "{report:?}");
    let a = restart(&lineage, &dir, &keys[0], a, token, shared).await;
    for need in a.seal_rebootstraps(lineage.domain).await.unwrap() {
        a.replay_at_seals(need.scope, false).await.unwrap();
    }
    assert!(a.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    let a = restart(&lineage, &dir, &keys[0], a, token, shared).await;
    a.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        a.compaction_status(lineage.domain).await.unwrap().finalized,
        Some(winner.id().unwrap())
    );
    decided_by(&a, token, shared).await;
    if let Some(prior) = deleted {
        decided_by(&a, prior, shared).await;
        assert_eq!(
            select(&a, "SELECT title FROM items WHERE key='x'").await,
            [vec![text("mine")]]
        );
    }
    a.audit(items).await.unwrap();
}

async fn retitle(replica: &Replica, title: &str) -> crate::SecureCommit {
    session(replica)
        .await
        .run("UPDATE items SET title=? WHERE key='x'", vec![text(title)])
        .await
        .unwrap()
        .committed
        .unwrap()
}

#[tokio::test]
async fn a_sealed_write_waiting_while_an_older_base_installs_keeps_its_place() {
    let lineage = Lineage::pinned(213);
    let dir = Scratch::new().await;
    let keys = [214, 215, 216].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    let items = lineage.scope("items");
    for replica in [&a, &b, &c] {
        follow_main(&lineage, replica).await;
    }
    insert(&a, "x", "first").await;
    let base = seal(&lineage, &a).await.id().unwrap();
    for (replica, key) in [(&b, &keys[1]), (&c, &keys[2])] {
        sync(&lineage, &a, replica, key).await;
    }
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(base)
    );
    list_checkpoints(&lineage, &b).await;
    let checkpoint = b.checkpoint(items).await.unwrap().id().unwrap();

    let unsealed = retitle(&c, "written first, sealed later").await;
    crate::CLOCK_SKEW.with(|skew| skew.set(1));
    let sealed = retitle(&a, "written later, sealed first").await;
    let token = a.transaction_of(sealed.handle);
    let waits = sealed.frames[0].id().unwrap();
    let deciding = seal(&lineage, &a).await.id().unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    for received in a.receive_all(unsealed.frames).await {
        received.unwrap();
    }
    let title = "SELECT title FROM items WHERE key='x'";
    let expected = [vec![text("written first, sealed later")]];
    assert_eq!(select(&a, title).await, expected);
    let era = sealed_eras(&a).await[&token];

    churn(&a, RIVAL_CHURN, "lost").await;
    let lost = rivalled_seal(&lineage, &a).await;
    assert_eq!(a.compact(lineage.domain, 0).await.unwrap().pruned, 0);
    let (winner, statements) = rival(&lineage, &lost);
    a.receive_tip_statements(&statements).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    let import = import_checkpoint_report(&lineage, &b, &a, &keys[0], items);
    let report = crate::replica::DEFER_FRAME.scope(waits, import).await;
    assert_eq!(report.checkpoint, checkpoint);
    assert!(report.pending.contains(&waits), "{report:?}");
    a.settle().await.unwrap();
    let a = reopen(&lineage, &dir, a, &keys[0]).await;
    for need in a.seal_rebootstraps(lineage.domain).await.unwrap() {
        a.replay_at_seals(need.scope, false).await.unwrap();
    }
    assert!(a.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    assert_eq!(
        select(&a, title).await,
        expected,
        "the rows are the same as before the older base"
    );
    decided_by(&a, token, deciding).await;
    a.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        a.compaction_status(lineage.domain).await.unwrap().finalized,
        Some(winner.id().unwrap())
    );
    decided_by(&a, token, deciding).await;
    assert_eq!(
        sealed_eras(&a).await[&token],
        era,
        "a write stays in the era of the first seal that covers it"
    );
    assert_eq!(select(&a, title).await, expected);
    a.audit(items).await.unwrap();
}

#[derive(Clone, Copy, PartialEq)]
enum RestoresFrom {
    AnOlderBase,
    OneOlderBaseBeforeARestart,
    TheFirstWrite,
}

#[derive(Clone, Copy, PartialEq)]
enum Writes {
    OneTable,
    TwoTables,
}

#[tokio::test]
async fn a_pruned_write_returns_to_its_era_after_an_older_base_installs() {
    pruned_write_returns(RestoresFrom::AnOlderBase, Writes::OneTable).await;
}

#[tokio::test]
async fn a_pruned_write_returns_to_its_era_after_a_replay_from_the_first_write() {
    pruned_write_returns(RestoresFrom::TheFirstWrite, Writes::OneTable).await;
}

#[tokio::test]
async fn a_pruned_transaction_returns_to_its_era_after_older_bases_install() {
    pruned_write_returns(RestoresFrom::AnOlderBase, Writes::TwoTables).await;
}

#[tokio::test]
async fn a_pruned_transaction_returns_to_its_era_after_a_replay_from_the_first_write() {
    pruned_write_returns(RestoresFrom::TheFirstWrite, Writes::TwoTables).await;
}

#[tokio::test]
async fn a_returned_write_keeps_its_era_when_its_cuts_wait_across_a_restart() {
    pruned_write_returns(RestoresFrom::OneOlderBaseBeforeARestart, Writes::OneTable).await;
}

#[tokio::test]
async fn a_returned_transaction_keeps_its_era_when_half_of_it_waits_across_a_restart() {
    pruned_write_returns(RestoresFrom::OneOlderBaseBeforeARestart, Writes::TwoTables).await;
}

const UNPROVEN_CUTS: &str = "SELECT COUNT(*) FROM secure_seal_bounds WHERE position IS NULL";

async fn label(replica: &Replica, key: &str) {
    identity_insert(
        &session(replica).await,
        "INSERT INTO tags(key,label) VALUES(?,'label')",
        vec![text(key)],
    )
    .await
    .unwrap();
}

async fn retitle_and_label(replica: &Replica, title: &str) -> crate::SecureCommit {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    sql.run("UPDATE items SET title=? WHERE key='x'", vec![text(title)])
        .await
        .unwrap();
    identity_insert(
        &sql,
        "INSERT INTO tags(key,label) VALUES('with the title','label')",
        vec![],
    )
    .await
    .unwrap();
    let committed = sql.run("COMMIT", vec![]).await.unwrap().committed;
    committed.unwrap()
}

async fn pruned_write_returns(from: RestoresFrom, writes: Writes) {
    let lineage = Lineage::pinned(217);
    let dir = Scratch::new().await;
    let keys = [218, 219, 220].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    let scopes = [lineage.scope("items"), lineage.scope("tags")];
    for replica in [&a, &b, &c] {
        follow_main(&lineage, replica).await;
    }
    insert(&a, "x", "first").await;
    label(&a, "first").await;
    let base = seal(&lineage, &a).await.id().unwrap();
    for (replica, key) in [(&b, &keys[1]), (&c, &keys[2])] {
        for scope in scopes {
            sync_scope(&lineage, &a, replica, key, scope).await;
        }
    }
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(base)
    );
    list_checkpoints(&lineage, &b).await;

    let later_era = retitle(&c, "written first, sealed later").await;
    crate::CLOCK_SKEW.with(|skew| skew.set(1));
    let later = "written later, sealed first";
    let earlier_era = match writes {
        Writes::OneTable => retitle(&a, later).await,
        Writes::TwoTables => retitle_and_label(&a, later).await,
    };
    let token = a.transaction_of(earlier_era.handle);
    let deciding = seal(&lineage, &a).await.id().unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    let era = sealed_eras(&a).await[&token];
    for between in ["second cleaned cut", "third cleaned cut"] {
        insert(&a, between, "sealed").await;
        label(&a, between).await;
        seal(&lineage, &a).await;
        a.finalize_path(lineage.domain).await.unwrap();
    }
    for scope in scopes {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
        copies(&a, scope, 0).await;
    }
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert!(report.pruned > 0, "{report:?}");
    let deciding_cut = format!(
        "SELECT COUNT(*) FROM secure_seal_bounds WHERE seal=X'{}'",
        hex(&deciding)
    );
    assert_eq!(scalar(&a, &deciding_cut).await, 0, "the cut is cleaned up");
    for scope in scopes {
        copies(&a, scope, 64).await;
    }
    for replica in [&a, &b] {
        for received in replica.receive_all(later_era.frames.clone()).await {
            received.unwrap();
        }
    }
    seal(&lineage, &a).await;
    a.finalize_path(lineage.domain).await.unwrap();
    let title = "SELECT title FROM items WHERE key='x'";
    let expected = [vec![text("written first, sealed later")]];
    assert_eq!(select(&a, title).await, expected);

    label(&a, "lost").await;
    churn(&a, RIVAL_CHURN, "lost").await;
    let lost = rivalled_seal(&lineage, &a).await;
    assert_eq!(a.compact(lineage.domain, 0).await.unwrap().pruned, 0);
    let (winner, statements) = rival(&lineage, &lost);
    a.receive_tip_statements(&statements).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    let a = if from == RestoresFrom::OneOlderBaseBeforeARestart {
        let needs = a.seal_rebootstraps(lineage.domain).await.unwrap();
        for scope in scopes {
            assert!(
                needs
                    .iter()
                    .any(|need| need.scope == scope && !need.listed.is_empty()),
                "{needs:?}"
            );
        }
        import_checkpoint(&lineage, &b, &a, &keys[0], scopes[0]).await;
        assert!(scalar(&a, UNPROVEN_CUTS).await > 0);
        let a = reopen(&lineage, &dir, a, &keys[0]).await;
        assert!(scalar(&a, UNPROVEN_CUTS).await > 0);
        assert_eq!(a.transaction_outcome(token).await.unwrap(), FINAL);
        receive(&a, &earlier_era).await;
        assert_eq!(a.transaction_outcome(token).await.unwrap(), FINAL);
        import_checkpoint(&lineage, &b, &a, &keys[0], scopes[0]).await;
        assert_eq!(
            a.transaction_outcome(token).await.unwrap(),
            FINAL,
            "taking the same base again does not take the answer back"
        );
        sync_scope(&lineage, &b, &a, &keys[0], scopes[0]).await;
        assert_eq!(a.transaction_outcome(token).await.unwrap(), FINAL);
        a
    } else {
        a
    };
    for need in a.seal_rebootstraps(lineage.domain).await.unwrap() {
        if from != RestoresFrom::TheFirstWrite && !need.listed.is_empty() {
            import_checkpoint(&lineage, &b, &a, &keys[0], need.scope).await;
        }
    }
    for need in a.seal_rebootstraps(lineage.domain).await.unwrap() {
        a.replay_at_seals(need.scope, need.replay == crate::FrameReplay::Peers)
            .await
            .unwrap();
    }
    for scope in scopes {
        sync_scope(&lineage, &b, &a, &keys[0], scope).await;
    }
    a.settle().await.unwrap();
    for scope in scopes {
        a.restored(scope).await.unwrap();
    }
    assert!(a.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    assert_eq!(
        select(&a, title).await,
        expected,
        "the rows are the same as before the recovery"
    );
    a.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        a.compaction_status(lineage.domain).await.unwrap().finalized,
        Some(winner.id().unwrap())
    );
    assert_eq!(a.transaction_outcome(token).await.unwrap(), FINAL);
    assert_eq!(
        sealed_eras(&a).await[&token],
        era,
        "a write stays in the era of the first seal that covers it"
    );
    assert_eq!(select(&a, title).await, expected);
    for scope in scopes {
        a.audit(scope).await.unwrap();
    }
}

async fn relabel_first(replica: &Replica, label: &str) -> crate::SecureCommit {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    sql.run(
        "UPDATE tags SET label=? WHERE key='first'",
        vec![text(label)],
    )
    .await
    .unwrap();
    let committed = sql.run("COMMIT", vec![]).await.unwrap().committed;
    committed.unwrap()
}

async fn receive(replica: &Replica, commit: &crate::SecureCommit) {
    for received in replica.receive_all(commit.frames.clone()).await {
        received.unwrap();
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Meanwhile {
    Nothing,
    TheIncompleteTableInstallsFirst,
    TheDeviceStopsFollowingTheTable,
    ANewerSealArrivesWithoutItsWrite,
}

#[tokio::test]
async fn no_seal_is_final_while_a_table_on_an_older_base_lacks_its_pruned_writes() {
    older_base_lacks_pruned_writes(Meanwhile::Nothing).await;
}

#[tokio::test]
async fn a_complete_table_does_not_wait_for_the_pruned_writes_of_another() {
    older_base_lacks_pruned_writes(Meanwhile::TheIncompleteTableInstallsFirst).await;
}

#[tokio::test]
async fn a_newer_seal_without_its_write_holds_no_earlier_seal_up() {
    older_base_lacks_pruned_writes(Meanwhile::ANewerSealArrivesWithoutItsWrite).await;
}

#[tokio::test]
async fn a_table_the_device_stops_following_holds_no_seal_up() {
    older_base_lacks_pruned_writes(Meanwhile::TheDeviceStopsFollowingTheTable).await;
}

async fn older_base_lacks_pruned_writes(meanwhile: Meanwhile) {
    let lineage = Lineage::pinned(221);
    let dir = Scratch::new().await;
    let keys = [222, 223, 224].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    for replica in [&a, &b, &c] {
        follow_main(&lineage, replica).await;
    }
    insert(&a, "x", "first").await;
    label(&a, "first").await;
    seal(&lineage, &a).await;
    for (replica, key) in [(&b, &keys[1]), (&c, &keys[2])] {
        for scope in [items, tags] {
            sync_scope(&lineage, &a, replica, key, scope).await;
        }
    }
    b.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &b).await;

    let sealed_last = relabel_first(&c, "written first, sealed last").await;
    crate::CLOCK_SKEW.with(|skew| skew.set(1));
    let sealed_first = relabel_first(&b, "written last, sealed first").await;
    receive(&a, &sealed_first).await;
    insert(&a, "with the first label", "sealed").await;
    seal(&lineage, &a).await;
    receive(&a, &sealed_last).await;
    receive(&b, &sealed_last).await;
    insert(&a, "with the last label", "sealed").await;
    let shared = seal(&lineage, &a).await.id().unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    let labels = "SELECT key,label FROM tags";
    let expected = [vec![text("first"), text("written first, sealed last")]];
    assert_eq!(select(&a, labels).await, expected);
    for scope in [items, tags] {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    copies(&a, items, 64).await;
    copies(&a, tags, 0).await;
    churn(&a, RIVAL_CHURN, "lost").await;
    if meanwhile == Meanwhile::ANewerSealArrivesWithoutItsWrite {
        sync_scope(&lineage, &a, &b, &keys[1], items).await;
    }
    let lost = rivalled_seal(&lineage, &a).await;
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(lost.id().unwrap()));
    assert!(report.pruned > 0, "{report:?}");
    let shared_cuts = format!(
        "SELECT COUNT(*) FROM secure_seal_bounds WHERE seal=X'{}'",
        hex(&shared)
    );
    assert_eq!(
        scalar(&a, &shared_cuts).await,
        1,
        "only the table that kept its writes"
    );

    let (winner, statements) = rival(&lineage, &lost);
    let winner = winner.id().unwrap();
    a.receive_tip_statements(&statements).await.unwrap();
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    let mut bases = [items, tags];
    if meanwhile == Meanwhile::TheIncompleteTableInstallsFirst {
        bases.reverse();
    }
    for scope in bases {
        import_checkpoint(&lineage, &b, &a, &keys[0], scope).await;
    }
    a.finish_seal_rebootstrap(lineage.domain).await.unwrap();
    let titles = "SELECT COUNT(*) FROM items WHERE title='sealed'";
    let both = [vec![SqlValue::Integer(2)]];
    assert_eq!(select(&a, titles).await, both, "this table is complete");
    let scans = crate::replica::LISTING_SCANS.get();
    for returned in [None, Some(&sealed_first)] {
        if let Some(returned) = returned {
            receive(&a, returned).await;
        }
        a.finalize_path(lineage.domain).await.unwrap();
        let status = a.compaction_status(lineage.domain).await.unwrap();
        assert_ne!(status.finalized, Some(winner));
        assert!(status.waiting.is_some(), "{status:?}");
        let compacted = a.compact(lineage.domain, 0).await.unwrap().compacted;
        assert_ne!(compacted, Some(winner));
        let needs = a.seal_rebootstraps(lineage.domain).await.unwrap();
        let need = needs.iter().find(|need| need.scope == tags).unwrap();
        assert!(need.listed.is_empty(), "no base newer than its own");
        session(&a).await.run(labels, vec![]).await.unwrap_err();
        assert_eq!(select(&a, titles).await, both);
    }
    assert_eq!(
        crate::replica::LISTING_SCANS.get(),
        scans,
        "writes alone do not search the whole path for bases again"
    );

    if meanwhile == Meanwhile::ANewerSealArrivesWithoutItsWrite {
        b.finalize_path(lineage.domain).await.unwrap();
        let newest = relabel_first(&b, "newest").await;
        let newer = seal(&lineage, &b).await.id().unwrap();
        crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
        receive(&a, &sealed_last).await;
        assert_eq!(select(&a, labels).await, expected);
        a.finalize_path(lineage.domain).await.unwrap();
        let status = a.compaction_status(lineage.domain).await.unwrap();
        assert_eq!(status.finalized, Some(winner), "{status:?}");
        assert!(status.waiting.is_some(), "{status:?}");
        receive(&a, &newest).await;
        a.finalize_path(lineage.domain).await.unwrap();
        let status = a.compaction_status(lineage.domain).await.unwrap();
        assert_eq!(status.finalized, Some(newer), "{status:?}");
        assert_eq!(
            select(&a, labels).await,
            [vec![text("first"), text("newest")]]
        );
        for scope in [items, tags] {
            a.audit(scope).await.unwrap();
        }
        return;
    }
    if meanwhile == Meanwhile::TheDeviceStopsFollowingTheTable {
        let partial = crate::RoleConfig {
            role: crate::ReplicaRole::Partial,
        };
        a.set_role(partial).await.unwrap();
        a.subscribe(items).await.unwrap();
        a.finalize_path(lineage.domain).await.unwrap();
        let status = a.compaction_status(lineage.domain).await.unwrap();
        assert_eq!(status.finalized, Some(winner), "{status:?}");
        a.subscribe(tags).await.unwrap();
        session(&a).await.run(labels, vec![]).await.unwrap_err();
    }
    receive(&a, &sealed_last).await;
    assert_eq!(
        select(&a, labels).await,
        expected,
        "the first read after the last write returned"
    );
    a.finalize_path(lineage.domain).await.unwrap();
    let status = a.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.finalized, Some(winner));
    assert_eq!(scalar(&a, UNPROVEN_CUTS).await, 0);
    assert_eq!(select(&a, labels).await, expected);
    for scope in [items, tags] {
        a.audit(scope).await.unwrap();
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn returning_to_a_released_snapshot_rebuilds_it_before_compaction() {
    let lineage = Lineage::pinned(211);
    let dir = Scratch::new().await;
    let key = PrivateKey::from_bytes(&[212; 32]);
    let a = open(&lineage, &dir, "a", &key).await;
    follow_main(&lineage, &a).await;
    let token = insert_x(&a).await;
    let shared = seal(&lineage, &a).await.id().unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    churn(&a, RIVAL_CHURN, "later").await;
    let lost = rivalled_seal(&lineage, &a).await;
    a.finalize_path(lineage.domain).await.unwrap();
    insert(&a, "tail", "unsealed after fork").await;
    seal(&lineage, &a).await;
    a.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        scalar(
            &a,
            &format!(
                "SELECT count(*) FROM secure_replayed_seals WHERE seal=X'{}'",
                hex(&shared)
            )
        )
        .await,
        0
    );
    let (_, statements) = rival(&lineage, &lost);
    a.receive_tip_statements(&statements).await.unwrap();
    let a = restart(&lineage, &dir, &key, a, token, shared).await;
    let report = a.compact(lineage.domain, 1).await.unwrap();
    assert_eq!(report.compacted, Some(shared), "{report:?}");
    let base = a.checkpoint(lineage.scope("items")).await.unwrap();
    assert_eq!(base.statement.seal, Some(shared));
    assert_eq!(base.statement.rows.count, 1);
    a.audit(lineage.scope("items")).await.unwrap();
}
