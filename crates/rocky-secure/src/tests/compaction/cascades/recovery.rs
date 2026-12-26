use super::*;

async fn seal_that_beats(lineage: &Lineage, replica: &Replica, losing: Commitment) -> SignedSeal {
    for attempt in 0..256 {
        let tip = replica.followed_tip().await;
        let frontier = replica.seal_frontier(lineage.domain, false).await.unwrap();
        let seal = sign_seal(lineage, tip, frontier);
        if seal.id().unwrap() < losing {
            return publish_seal(lineage, replica, seal).await;
        }
        insert(replica, &format!("n{attempt}"), "more").await;
    }
    panic!("no winning sibling")
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn the_base_of_a_winning_seal_may_drop_a_write_the_lost_seal_had_applied() {
    let mut lineage = Lineage::pinned(146);
    lineage.linked = true;
    let dir = Scratch::new().await;
    let keys = [147, 148].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &a).await;
    insert(&a, "p", "parent").await;
    insert(&a, "q", "other").await;
    for scope in [items, tag_scope] {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    delete(&a, "p").await;
    let late = tag(&b, "t", "p").await;
    let kept = tag(&b, "u", "q").await;
    sync_scope(&lineage, &b, &a, &keys[0], tag_scope).await;
    let applied = Some(TransactionOutcome::Applied { sealed: true });
    let losing = seal(&lineage, &b).await.id().unwrap();
    b.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(b.transaction_outcome(late).await.unwrap(), applied);
    let winner = seal_that_beats(&lineage, &a, losing).await.id().unwrap();
    a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(a.transaction_outcome(late).await.unwrap(), sealed_drop());
    let listed = list_checkpoints(&lineage, &a).await;
    crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
    b.receive_tip_statements(&listed).await.unwrap();
    for scope in [items, tag_scope] {
        import_checkpoint(&lineage, &a, &b, &keys[1], scope).await;
    }
    b.finish_seal_rebootstrap(lineage.domain).await.unwrap();
    b.finalize_path(lineage.domain).await.unwrap();
    let status = b.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.finalized, Some(winner));
    for device in [&a, &b] {
        assert_eq!(
            device.transaction_outcome(late).await.unwrap(),
            sealed_drop()
        );
        assert_eq!(device.transaction_outcome(kept).await.unwrap(), applied);
        assert_eq!(tags(device).await, tagged(&[("u", "q")]));
        device.audit(items).await.unwrap();
        device.audit(tag_scope).await.unwrap();
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn replaying_one_table_after_a_lost_seal_keeps_the_pruned_outcomes_of_another() {
    let lineage = Lineage::pinned(143);
    let dir = Scratch::new().await;
    let keys = [144, 145].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let admin = open(&lineage, &dir, "admin", &keys[0]).await;
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    follow_main(&lineage, &admin).await;
    identity_insert(
        &session(&admin).await,
        "INSERT INTO tags(key,label) VALUES('t','label')",
        vec![],
    )
    .await
    .unwrap();
    let written = identity_insert(
        &session(&admin).await,
        "INSERT INTO items(key,title) VALUES('a','first')",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap();
    let token = admin.transaction_of(written.handle);

    let peer = open(&lineage, &dir, "peer", &keys[1]).await;
    crate::tests::exchange_graphs(&admin, &peer, lineage.domain).await;
    for scope in [items, tags] {
        sync_scope(&lineage, &admin, &peer, &keys[1], scope).await;
        copies(&admin, scope, 0).await;
    }
    let losing = seal(&lineage, &admin).await;
    let report = admin.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(losing.id().unwrap()));
    let applied = Some(rocky_core::replay::TransactionOutcome::Applied { sealed: true });
    assert_eq!(admin.transaction_outcome(token).await.unwrap(), applied);

    insert(&peer, "b", "rival").await;
    let winner = seal_that_beats(&lineage, &peer, losing.id().unwrap()).await;
    peer.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &peer).await;
    crate::tests::exchange_graphs(&peer, &admin, lineage.domain).await;
    assert_pruned_record(&admin, token).await;
    admin.replay_at_seals(tags, true).await.unwrap();
    assert!(
        admin.transaction_outcome(token).await.unwrap().is_some(),
        "the items outcome outlives the replay of tags"
    );
    import_checkpoint(&lineage, &peer, &admin, &keys[0], items).await;
    sync_scope(&lineage, &peer, &admin, &keys[0], tags).await;
    admin.restored(tags).await.unwrap();
    admin.finish_seal_rebootstrap(lineage.domain).await.unwrap();
    assert_eq!(
        admin
            .checkpoint_status(items)
            .await
            .unwrap()
            .checkpoint
            .unwrap()
            .statement
            .seal,
        Some(winner.id().unwrap())
    );
    assert_eq!(admin.transaction_outcome(token).await.unwrap(), applied);
    assert_eq!(admin.blockers().await.unwrap(), Vec::new());
    admin.audit(items).await.unwrap();
    admin.audit(tags).await.unwrap();
}

async fn assert_pruned_record(replica: &Replica, token: Commitment) {
    let txn = hex(&token);
    let pruned = format!(
        "SELECT COUNT(*) FROM secure_replayed r WHERE txn=X'{txn}' AND NOT EXISTS(SELECT 1 FROM secure_applied WHERE hash=r.hash) AND NOT EXISTS(SELECT 1 FROM secure_operations WHERE hash=r.hash) AND NOT EXISTS(SELECT 1 FROM secure_kept_outcomes WHERE hash=r.hash)"
    );
    assert_eq!(scalar(replica, &pruned).await, 1);
}

async fn copies(replica: &Replica, scope: ResourceScope, copies: usize) {
    replica
        .set_retention_policy(
            scope,
            crate::RetentionPolicy {
                copies,
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

enum EarlierDecision {
    UnchangedBase,
    RetainedFrame,
    PrunedFrame,
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_lost_seal_leaves_the_decisions_of_the_seals_before_it_alone() {
    beyond_horizon(EarlierDecision::UnchangedBase).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_retained_frame_keeps_its_decision_before_the_winning_bases_horizon() {
    beyond_horizon(EarlierDecision::RetainedFrame).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_pruned_write_keeps_its_decision_after_compacting_the_shared_ancestor_away() {
    beyond_horizon(EarlierDecision::PrunedFrame).await;
}

async fn beyond_horizon(earlier: EarlierDecision) {
    let local = matches!(earlier, EarlierDecision::UnchangedBase);
    let retained = matches!(earlier, EarlierDecision::RetainedFrame);
    let mut lineage = Lineage::pinned(149);
    lineage.linked = true;
    lineage.coded = local;
    let dir = Scratch::new().await;
    let keys = [150, 151, 152].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    for replica in [&a, &b, &c] {
        follow_main(&lineage, replica).await;
    }
    insert(&a, "p", "parent").await;
    insert(&a, "q", "other").await;
    let first = tag(&a, "first", "q").await;
    for scope in [items, tag_scope] {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    if retained {
        seal(&lineage, &a).await;
        crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
        b.finalize_path(lineage.domain).await.unwrap();
    }
    let (deleting, key) = if retained {
        (&b, &keys[1])
    } else {
        (&a, &keys[0])
    };
    for scope in [items, tag_scope] {
        sync_scope(&lineage, deleting, &c, &keys[2], scope).await;
    }
    delete(deleting, "p").await;
    insert(&c, "clock", "later").await;
    for late in 0..=crate::MAX_SEALED_OUTCOMES {
        tag(&c, &format!("late{late}"), "p").await;
    }
    for scope in [items, tag_scope] {
        sync_scope(&lineage, &c, deleting, key, scope).await;
    }
    if !retained {
        seal(&lineage, &a).await;
        for scope in [items, tag_scope] {
            sync_scope(&lineage, &a, &b, &keys[1], scope).await;
        }
        b.finalize_path(lineage.domain).await.unwrap();
    }
    copies(&a, items, 64).await;
    copies(&a, tag_scope, if retained { 64 } else { 0 }).await;
    let parent = a
        .compact(lineage.domain, 0)
        .await
        .unwrap()
        .compacted
        .unwrap();
    let losing = if local {
        let boards = lineage.scope("boards");
        copies(&a, boards, 64).await;
        for i in 0..RIVAL_CHURN {
            board(&a, &format!("b{i}"), "new").await;
        }
        rivalled_seal(&lineage, &a).await
    } else {
        insert(&a, "loser", "child").await;
        seal(&lineage, &a).await
    };
    let report = a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(losing.id().unwrap()));
    assert_eq!(
        scalar(
            &a,
            &format!(
                "SELECT COUNT(*) FROM secure_finalized WHERE seal=X'{}'",
                hex(&parent)
            )
        )
        .await,
        0
    );
    let txn = hex(&first);
    let record = if retained {
        "secure_replayed r JOIN secure_operations o ON o.hash=r.hash"
    } else {
        "secure_kept_outcomes r"
    };
    assert_eq!(
        scalar(
            &a,
            &format!(
                "SELECT COUNT(*) FROM {record} WHERE r.txn=X'{txn}' AND r.deciding_seal=X'{}'",
                hex(&parent)
            )
        )
        .await,
        1
    );
    let applied = Some(TransactionOutcome::Applied { sealed: true });
    assert_eq!(a.transaction_outcome(first).await.unwrap(), applied);
    if local {
        let base = a
            .checkpoint_status(tag_scope)
            .await
            .unwrap()
            .checkpoint
            .unwrap()
            .statement;
        assert_eq!(base.seal, Some(parent));
        assert!(base.outcomes.horizon.is_some());
        let (_, statements) = rival(&lineage, &losing);
        a.receive_tip_statements(&statements).await.unwrap();
        let needs = a.seal_rebootstraps(lineage.domain).await.unwrap();
        assert!(!needs.is_empty());
        for need in needs {
            assert_eq!(need.replay, crate::FrameReplay::Local);
            a.replay_at_seals(need.scope, false).await.unwrap();
        }
    } else {
        insert(&b, "winner", "child").await;
        seal_that_beats(&lineage, &b, losing.id().unwrap()).await;
        b.compact(lineage.domain, 0).await.unwrap();
        list_checkpoints(&lineage, &b).await;
        let base = b
            .checkpoint_status(tag_scope)
            .await
            .unwrap()
            .checkpoint
            .unwrap()
            .statement;
        assert!(base.outcomes.horizon.is_some());
        crate::tests::exchange_graphs(&a, &b, lineage.domain).await;
        let needs = a.seal_rebootstraps(lineage.domain).await.unwrap();
        let need = needs.iter().find(|need| need.scope == tag_scope).unwrap();
        assert_eq!(
            need.replay,
            if retained {
                crate::FrameReplay::Local
            } else {
                crate::FrameReplay::Peers
            }
        );
        assert!(!need.listed.is_empty());
        for scope in [items, tag_scope] {
            import_checkpoint(&lineage, &b, &a, &keys[0], scope).await;
        }
        assert_eq!(a.transaction_outcome(first).await.unwrap(), applied);
    }
    assert!(a.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    assert_eq!(
        a.transaction_outcome(first).await.unwrap(),
        applied,
        "the first seal still decides it, though the base no longer lists that far back"
    );
    assert_eq!(tags(&a).await, tagged(&[("first", "q")]));
    a.audit(items).await.unwrap();
    a.audit(tag_scope).await.unwrap();
}

async fn placements(lineage: &Lineage, source: &Replica, target: &Replica, key: &PrivateKey) {
    for request in target.wanted_placements().await.unwrap() {
        let page = source
            .placement_page(key.public_key(), &lineage.credentials(3, key), request)
            .await
            .unwrap();
        target.receive_placements(request, page).await.unwrap();
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_partial_replica_rechecks_a_child_approved_only_by_the_lost_seal() {
    let mut lineage = Lineage::pinned(153);
    lineage.linked = true;
    lineage.coded = true;
    let dir = Scratch::new().await;
    let keys = [154, 155, 156].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = lineage
        .open_scoped(
            &dir.path().join("c.db"),
            &keys[2],
            false,
            &["items", "tags"],
        )
        .await
        .unwrap();
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    for replica in [&a, &b, &c] {
        follow_main(&lineage, replica).await;
    }
    insert(&a, "p", "parent").await;
    sync_scope(&lineage, &a, &b, &keys[1], items).await;
    delete(&a, "p").await;
    insert(&b, "clock", "later").await;
    let parent = item_id(&b, "p").await;
    let sql = session(&b).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    identity_insert(
        &sql,
        "INSERT INTO tags(key,label,item,also) VALUES('t','child',?,?)",
        vec![parent.clone(), parent],
    )
    .await
    .unwrap();
    sql.run(
        "INSERT INTO boards(key,title) VALUES('b','elsewhere')",
        vec![],
    )
    .await
    .unwrap();
    let child = transaction(&b, sql.run("COMMIT", vec![]).await.unwrap()).await;
    for scope in [items, tag_scope, lineage.scope("boards")] {
        sync_scope(&lineage, &b, &a, &keys[0], scope).await;
    }
    let lost = seal(&lineage, &b).await.id().unwrap();
    b.finalize_path(lineage.domain).await.unwrap();
    for scope in [items, tag_scope] {
        sync_scope(&lineage, &b, &c, &keys[2], scope).await;
    }
    placements(&lineage, &b, &c, &keys[2]).await;
    let report = c.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(lost), "{report:?}");
    assert_eq!(
        c.transaction_outcome(child).await.unwrap(),
        Some(TransactionOutcome::Applied { sealed: true })
    );
    assert_eq!(tags(&c).await, tagged(&[("t", "p")]));
    sync_scope(&lineage, &a, &c, &keys[2], items).await;
    assert!(tags(&c).await.is_empty());
    let winner = seal_that_beats(&lineage, &a, lost).await.id().unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(a.transaction_outcome(child).await.unwrap(), sealed_drop());
    c.receive_tip_statements(&all_tip_statements(&a).await)
        .await
        .unwrap();
    let needs = c.seal_rebootstraps(lineage.domain).await.unwrap();
    assert_eq!(needs.len(), 2, "{needs:?}");
    for need in needs {
        assert_eq!(need.replay, crate::FrameReplay::Local);
        c.replay_at_seals(need.scope, false).await.unwrap();
    }
    assert!(c.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    for scope in [items, tag_scope] {
        sync_scope(&lineage, &a, &c, &keys[2], scope).await;
    }
    placements(&lineage, &a, &c, &keys[2]).await;
    c.finalize_path(lineage.domain).await.unwrap();
    let status = c.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.finalized, Some(winner), "{status:?}");
    assert_eq!(c.transaction_outcome(child).await.unwrap(), sealed_drop());
    assert_eq!(tags(&c).await, tags(&a).await);
    assert_eq!(titles(&c).await, titles(&a).await);
    c.audit(tag_scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_lost_drop_on_an_unreadable_table_cannot_override_the_winning_application() {
    let lineage = Lineage::pinned(157);
    let dir = Scratch::new().await;
    let keys = [158, 159, 160].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    let (items, tag_scope) = (lineage.scope("items"), lineage.scope("tags"));
    for replica in [&a, &b, &c] {
        follow_main(&lineage, replica).await;
    }
    identity_insert(
        &session(&a).await,
        "INSERT INTO tags(key,label) VALUES('t','earlier')",
        vec![],
    )
    .await
    .unwrap();
    insert(&b, "clock", "later").await;
    let sql = session(&b).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    identity_insert(
        &sql,
        "INSERT INTO items(key,title) VALUES('i','mine')",
        vec![],
    )
    .await
    .unwrap();
    identity_insert(
        &sql,
        "INSERT INTO tags(key,label) VALUES('t','mine')",
        vec![],
    )
    .await
    .unwrap();
    let token = transaction(&b, sql.run("COMMIT", vec![]).await.unwrap()).await;
    drop(sql);
    for scope in [items, tag_scope] {
        sync_scope(&lineage, &b, &a, &keys[0], scope).await;
        sync_scope(&lineage, &b, &c, &keys[2], scope).await;
    }
    let lost = seal(&lineage, &a).await.id().unwrap();
    a.finalize_path(lineage.domain).await.unwrap();
    for scope in [items, tag_scope] {
        sync_scope(&lineage, &a, &b, &keys[1], scope).await;
    }
    assert_eq!(
        b.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(lost)
    );
    assert_eq!(b.transaction_outcome(token).await.unwrap(), sealed_drop());
    let credentials = lineage.credentials_over(&keys[1], &["items"]);
    b.renew_credentials(credentials.clone()).await.unwrap();
    assert_eq!(b.transaction_outcome(token).await.unwrap(), sealed_drop());
    let winner = seal_that_beats(&lineage, &c, lost).await.id().unwrap();
    c.compact(lineage.domain, 0).await.unwrap();
    let applied = Some(TransactionOutcome::Applied { sealed: true });
    assert_eq!(c.transaction_outcome(token).await.unwrap(), applied);
    list_checkpoints(&lineage, &c).await;
    crate::tests::exchange_graphs(&c, &b, lineage.domain).await;
    import_checkpoint_with(credentials, &c, &b, &keys[1], items).await;
    assert!(b.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    b.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        b.compaction_status(lineage.domain).await.unwrap().finalized,
        Some(winner)
    );
    drop(b);
    let b = lineage
        .open_scoped(&dir.path().join("b.db"), &keys[1], false, &["items"])
        .await
        .unwrap();
    assert_eq!(titles(&b).await, titles(&c).await);
    assert_eq!(b.transaction_outcome(token).await.unwrap(), applied);
}

async fn insert_x(replica: &Replica) -> Commitment {
    transaction(
        replica,
        identity_insert(
            &session(replica).await,
            "INSERT INTO items(key,title) VALUES('x','mine')",
            vec![],
        )
        .await
        .unwrap(),
    )
    .await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_second_winner_can_reverse_an_imported_decision_before_finalization() {
    let lineage = Lineage::pinned(161);
    let dir = Scratch::new().await;
    let keys = [162, 163, 164].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    let items = lineage.scope("items");
    for replica in [&a, &b, &c] {
        follow_main(&lineage, replica).await;
    }
    insert(&c, "x", "earlier").await;
    insert(&a, "clock", "later").await;
    let token = insert_x(&a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    sync(&lineage, &a, &c, &keys[2]).await;
    let lost = seal(&lineage, &a).await.id().unwrap();
    assert_eq!(
        a.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(lost)
    );
    insert(&b, "extra", "first winner").await;
    let first = seal_that_beats(&lineage, &b, lost).await.id().unwrap();
    b.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &b).await;
    import_both(&lineage, &b, &a, &keys[0]).await;
    let a = reopen(&lineage, &dir, a, &keys[0]).await;
    assert!(a.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    let status = a.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.compacted, None);
    assert_eq!(
        scalar(&a, "SELECT COUNT(*) FROM secure_compaction_lost").await,
        0
    );
    let first_outcome = a.transaction_outcome(token).await.unwrap();
    let a = reopen(&lineage, &dir, a, &keys[0]).await;
    let next = seal_that_beats(&lineage, &c, first).await.id().unwrap();
    c.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(c.transaction_outcome(token).await.unwrap(), sealed_drop());
    list_checkpoints(&lineage, &c).await;
    import_both(&lineage, &c, &a, &keys[0]).await;
    assert!(a.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    a.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        a.compaction_status(lineage.domain).await.unwrap().finalized,
        Some(next)
    );
    assert_eq!(titles(&a).await, titles(&c).await);
    assert_eq!(a.transaction_outcome(token).await.unwrap(), sealed_drop());
    assert_eq!(
        first_outcome,
        Some(TransactionOutcome::Applied { sealed: true })
    );
    a.audit(items).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn importing_the_winner_keeps_a_pruned_peer_outcome_before_retirement() {
    let lineage = Lineage::pinned(165);
    let dir = Scratch::new().await;
    let keys = [166, 167, 168].map(|seed| PrivateKey::from_bytes(&[seed; 32]));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    let c = open(&lineage, &dir, "c", &keys[2]).await;
    let items = lineage.scope("items");
    for replica in [&a, &b, &c] {
        follow_main(&lineage, replica).await;
    }
    let token = insert_x(&a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    sync(&lineage, &a, &c, &keys[2]).await;
    copies(&c, items, 0).await;
    let lost = seal(&lineage, &c).await.id().unwrap();
    assert_eq!(
        c.compact(lineage.domain, 0).await.unwrap().compacted,
        Some(lost)
    );
    assert_pruned_record(&c, token).await;
    insert(&b, "extra", "rival").await;
    seal_that_beats(&lineage, &b, lost).await;
    b.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &b).await;
    import_both(&lineage, &b, &c, &keys[2]).await;
    assert!(c.finish_seal_rebootstrap(lineage.domain).await.unwrap());
    c.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(titles(&c).await, titles(&b).await);
    assert_eq!(
        c.transaction_outcome(token).await.unwrap(),
        Some(TransactionOutcome::Applied { sealed: true })
    );
}
