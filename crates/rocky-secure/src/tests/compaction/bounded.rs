use super::*;
use crate::replica::CrashPoint;

const WRITES_PAST_STARVATION_YIELDS: usize = crate::replica::lock::STARVATION_YIELDS as usize + 4;

async fn populate(replica: &Replica, count: usize) {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    for index in 0..count {
        identity_insert(
            &sql,
            "INSERT INTO items(key,title) VALUES(?,?)",
            vec![text(&format!("k{index:04}")), text("sealed")],
        )
        .await
        .unwrap();
    }
    sql.run("COMMIT", vec![]).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn base_preparation_keeps_reads_and_successful_writes_available() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "bounded", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    let count = Replica::BASE_TRANSITION_ROWS * 2 + 1;
    populate(&replica, count).await;
    let sealed = seal(&lineage, &replica).await;
    replica.finalize_path(lineage.domain).await.unwrap();
    let measurements = replica.lock_measurements();
    measurements.start();
    let (reached, resume) = replica.pause_base_prepare().await;
    let compact = replica.compact(lineage.domain, 0);
    let interleave = async {
        reached.await.unwrap();
        assert_eq!(titles(&replica).await.len(), count);
        for index in 0..WRITES_PAST_STARVATION_YIELDS {
            insert(&replica, &format!("live{index}"), "after seal").await;
        }
        update(&replica, "k0000", "after seal").await;
        assert_eq!(
            titles(&replica).await.len(),
            count + WRITES_PAST_STARVATION_YIELDS,
            "writes during an unlocked compaction step succeed"
        );
        resume.send(()).unwrap();
    };
    let (report, ()) = tokio::join!(compact, interleave);
    assert_eq!(report.unwrap().compacted, Some(sealed.id().unwrap()));
    let checkpoint = replica.checkpoint(lineage.scope("items")).await.unwrap();
    assert_eq!(
        checkpoint.statement.rows.count, count as u64,
        "writes during an unlocked step do not extend the immutable source cut"
    );
    assert_eq!(
        titles(&replica).await.len(),
        count + WRITES_PAST_STARVATION_YIELDS
    );
    replica.audit(lineage.scope("items")).await.unwrap();
    let measured = measurements.stop();
    let mut hashed = 0;
    let mut publications = 0;
    for holder in measured.holders.values() {
        for (unit, samples) in &holder.units {
            match unit.as_str() {
                "transition_hash_row" => {
                    assert!(
                        samples
                            .iter()
                            .all(|(work, _)| *work <= Replica::BASE_TRANSITION_ROWS as u64)
                    );
                    hashed += samples.iter().map(|(work, _)| work).sum::<u64>();
                }
                "transition_cleanup_row" => assert!(
                    samples
                        .iter()
                        .all(|(work, _)| *work <= Replica::BASE_TRANSITION_ROWS as u64)
                ),
                "transition_publication" => {
                    publications += samples.iter().map(|(work, _)| work).sum::<u64>()
                }
                _ => {}
            }
        }
    }
    assert_eq!(hashed, count as u64);
    assert!(publications > 0);
    assert!(measured.interactive_steps.iter().all(|steps| *steps <= 1));
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_base_transition").await,
        0
    );
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_replayed_base_rows").await,
        0
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn base_metadata_preparation_is_bounded_per_acquisition() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "bounded-metadata", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    populate(&replica, Replica::BASE_TRANSITION_ROWS * 2 + 3).await;
    seal(&lineage, &replica).await;
    replica.finalize_path(lineage.domain).await.unwrap();
    for index in 0..=Replica::BASE_TRANSITION_ROWS {
        insert(&replica, &format!("after the seal {index}"), "unsealed").await;
    }
    let measurements = replica.lock_measurements();
    measurements.start();
    replica.compact(lineage.domain, 0).await.unwrap();
    let measured = measurements.stop();
    assert!(
        measured
            .holders
            .values()
            .any(|holder| holder.units.contains_key("transition_history_record")),
        "base history was not prepared in steps"
    );
    for holder in measured.holders.values() {
        for (unit, samples) in &holder.units {
            if matches!(
                unit.as_str(),
                "transition_history_record"
                    | "transition_identity_record"
                    | "transition_ledger_record"
                    | "transition_outcome_record"
                    | "left_out_position"
            ) {
                assert!(
                    samples
                        .iter()
                        .all(|(work, _)| *work <= Replica::BASE_TRANSITION_ROWS as u64),
                    "{unit} exceeded one bounded acquisition"
                );
            }
        }
    }
    replica.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn interrupted_base_steps_resume_without_mixed_or_double_applied_state() {
    for point in [
        CrashPoint::BasePrepare,
        CrashPoint::BasePrepared,
        CrashPoint::Compact,
        CrashPoint::BasePublished,
        CrashPoint::BaseCleanup,
        CrashPoint::BaseCleaned,
    ] {
        let lineage = Lineage::new();
        let dir = Scratch::new().await;
        let key = PrivateKey::new();
        let replica = open(&lineage, &dir, "crash", &key).await;
        follow_main(&lineage, &replica).await;
        populate(&replica, Replica::BASE_TRANSITION_ROWS + 1).await;
        seal(&lineage, &replica).await;
        replica.compact(lineage.domain, 0).await.unwrap();
        let old = replica.checkpoint(lineage.scope("items")).await.unwrap();
        session(&replica)
            .await
            .run("UPDATE items SET title='new'", vec![])
            .await
            .unwrap();
        let latest = seal(&lineage, &replica).await;
        replica.finalize_path(lineage.domain).await.unwrap();
        let expected = titles(&replica).await;
        replica.arm_crash(Some(point)).await;
        assert!(
            matches!(
                replica.compact(lineage.domain, 0).await,
                Err(Error::InjectedFailure)
            ),
            "{point:?}"
        );
        assert_eq!(replica.crashed().await, Some(point));
        let current = replica.checkpoint(lineage.scope("items")).await.unwrap();
        assert!(
            current.id().unwrap() == old.id().unwrap()
                || current.statement.seal == Some(latest.id().unwrap()),
            "the selector and signed checkpoint agree at {point:?}"
        );
        assert_eq!(titles(&replica).await, expected);
        replica.audit(lineage.scope("items")).await.unwrap();
        drop(replica);
        let replica = open(&lineage, &dir, "crash", &key).await;
        replica.compact(lineage.domain, 0).await.unwrap();
        assert_eq!(titles(&replica).await, expected);
        let current = replica.checkpoint(lineage.scope("items")).await.unwrap();
        assert_eq!(current.statement.seal, Some(latest.id().unwrap()));
        assert_eq!(
            current.statement.rows.count,
            (Replica::BASE_TRANSITION_ROWS + 1) as u64
        );
        replica.audit(lineage.scope("items")).await.unwrap();
        assert_eq!(
            scalar(&replica, "SELECT count(*) FROM secure_base_transition").await,
            0
        );
        assert_eq!(
            scalar(&replica, "SELECT count(*) FROM secure_base_cleanup").await,
            0
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unchanged_base_never_uses_a_partially_retired_snapshot_after_reopen() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = open(&lineage, &dir, "unchanged", &key).await;
    follow_main(&lineage, &replica).await;
    populate(&replica, Replica::BASE_TRANSITION_ROWS + 1).await;
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let before = replica.checkpoint(lineage.scope("items")).await.unwrap();
    seal(&lineage, &replica).await;
    replica.finalize_path(lineage.domain).await.unwrap();
    replica.arm_crash(Some(CrashPoint::BaseCleaned)).await;
    assert!(matches!(
        replica.compact(lineage.domain, 0).await,
        Err(Error::InjectedFailure)
    ));
    assert!(scalar(&replica, "SELECT count(*) FROM secure_replayed_seal_rows r WHERE NOT EXISTS(SELECT 1 FROM secure_replayed_seals s WHERE s.scope=r.scope AND s.seal=r.seal AND s.version=r.version)").await > 0);
    drop(replica);
    let replica = open(&lineage, &dir, "unchanged", &key).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let after = replica.checkpoint(lineage.scope("items")).await.unwrap();
    assert_eq!(after.id().unwrap(), before.id().unwrap());
    assert_eq!(
        after.statement.rows.count,
        (Replica::BASE_TRANSITION_ROWS + 1) as u64
    );
    replica.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn re_finalization_preserves_a_selected_generation_and_invalidates_preparation() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "versions", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    populate(&replica, Replica::BASE_TRANSITION_ROWS + 1).await;
    let sealed = seal(&lineage, &replica).await.id().unwrap();
    replica.compact(lineage.domain, 0).await.unwrap();
    let checkpoint = replica.checkpoint(lineage.scope("items")).await.unwrap();
    replica
        .retake_seal_rows(lineage.scope("items"), sealed)
        .await;
    assert!(scalar(&replica, "SELECT count(*) FROM secure_replayed_base_source b JOIN secure_replayed_seals s ON s.scope=b.scope AND s.seal=b.seal WHERE s.version<>b.version").await > 0);
    replica.audit(lineage.scope("items")).await.unwrap();
    let (reached, resume) = replica.pause_base_prepare().await;
    let (result, ()) = tokio::join!(replica.compact(lineage.domain, 0), async {
        reached.await.unwrap();
        replica
            .retake_seal_rows(lineage.scope("items"), sealed)
            .await;
        replica.audit(lineage.scope("items")).await.unwrap();
        resume.send(()).unwrap();
    });
    result.unwrap();
    assert_eq!(
        replica
            .checkpoint(lineage.scope("items"))
            .await
            .unwrap()
            .id()
            .unwrap(),
        checkpoint.id().unwrap()
    );
    replica.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn linked_bases_publish_atomically_across_failure_and_reopen() {
    let mut lineage = Lineage::new();
    lineage.linked = true;
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = open(&lineage, &dir, "linked", &key).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "parent", "first").await;
    let id = select(&replica, "SELECT id FROM items").await[0][0].clone();
    identity_insert(
        &session(&replica).await,
        "INSERT INTO tags(key,label,item,also) VALUES('child','kept',?,?)",
        vec![id.clone(), id],
    )
    .await
    .unwrap();
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    let old_items = replica
        .checkpoint(lineage.scope("items"))
        .await
        .unwrap()
        .id()
        .unwrap();
    let old_tags = replica
        .checkpoint(lineage.scope("tags"))
        .await
        .unwrap()
        .id()
        .unwrap();
    delete(&replica, "parent").await;
    let latest = rivalled_seal(&lineage, &replica).await;
    replica.finalize_path(lineage.domain).await.unwrap();
    replica.arm_crash(Some(CrashPoint::Compact)).await;
    assert!(matches!(
        replica.compact(lineage.domain, 0).await,
        Err(Error::InjectedFailure)
    ));
    assert_eq!(
        replica
            .checkpoint(lineage.scope("items"))
            .await
            .unwrap()
            .id()
            .unwrap(),
        old_items
    );
    assert_eq!(
        replica
            .checkpoint(lineage.scope("tags"))
            .await
            .unwrap()
            .id()
            .unwrap(),
        old_tags
    );
    replica.arm_crash(Some(CrashPoint::BasePublished)).await;
    assert!(matches!(
        replica.compact(lineage.domain, 0).await,
        Err(Error::InjectedFailure)
    ));
    drop(replica);
    let replica = open(&lineage, &dir, "linked", &key).await;
    assert_eq!(
        replica
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .compacted,
        Some(latest.id().unwrap())
    );
    for scope in [lineage.scope("items"), lineage.scope("tags")] {
        let checkpoint = replica.checkpoint(scope).await.unwrap();
        assert_eq!(checkpoint.statement.seal, Some(latest.id().unwrap()));
        assert_eq!(checkpoint.statement.rows.count, 0);
        replica.audit(scope).await.unwrap();
    }
    let (_, statements) = rival(&lineage, &latest);
    replica.receive_tip_statements(&statements).await.unwrap();
    assert_eq!(
        replica
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .rebootstrap,
        Some(latest.id().unwrap())
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_old_cleanup_depth_preserves_current_uncompacted_snapshots() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "retirement", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "first", "base").await;
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    insert(&replica, "second", "new cut").await;
    let latest = seal(&lineage, &replica).await;
    replica.finalize_path(lineage.domain).await.unwrap();
    let pending = scalar(&replica, "SELECT count(*) FROM secure_replayed_seals s JOIN secure_finalized f ON f.seal=s.seal WHERE f.compacted=0").await;
    assert!(pending > 0);
    let past_every_depth = i64::MAX;
    replica
        .cleanup_bases_through(lineage.scope("items"), past_every_depth)
        .await;
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_replayed_seals s JOIN secure_finalized f ON f.seal=s.seal WHERE f.compacted=0").await,
        pending,
        "depth alone does not retire the replacement path's input"
    );
    replica.compact(lineage.domain, 0).await.unwrap();
    let checkpoint = replica.checkpoint(lineage.scope("items")).await.unwrap();
    assert_eq!(checkpoint.statement.seal, Some(latest.id().unwrap()));
    assert_eq!(checkpoint.statement.rows.count, 2);
    replica.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_imported_replayed_base_switches_a_page_of_rows_at_a_time() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    let b = open(&lineage, &dir, "b", &keys[1]).await;
    follow_main(&lineage, &a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    b.follow_bookmark(lineage.domain, "main").await.unwrap();
    let count = 3 * crate::replica::checkpoint::STEP_ROWS;
    populate(&a, count).await;
    seal(&lineage, &a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    list_checkpoints(&lineage, &a).await;
    sync(&lineage, &a, &b, &keys[1]).await;
    let items = lineage.scope("items");
    let credentials = lineage.credentials(3, &keys[1]);
    a.admit_peer(keys[1].public_key(), &credentials, b.followed_tip().await)
        .await
        .unwrap();
    let offered = a
        .checkpoint_offer(keys[1].public_key(), &credentials, items)
        .await
        .unwrap()
        .unwrap();
    let checkpoint = offered.id().unwrap();
    b.begin_rebootstrap(offered).await.unwrap();
    let mut after = None;
    loop {
        let page = a
            .checkpoint_page(
                keys[1].public_key(),
                &credentials,
                items,
                checkpoint,
                after,
                64 * 1024,
            )
            .await
            .unwrap();
        after = page.next;
        b.stage_checkpoint_page(page).await.unwrap();
        if after.is_none() {
            break;
        }
    }
    crate::replica::take_held_at_once();
    assert_eq!(
        b.finish_rebootstrap(items).await.unwrap().checkpoint,
        checkpoint
    );
    let largest = crate::replica::take_held_at_once();
    assert!(
        largest > 0 && largest <= crate::replica::checkpoint::STEP_ROWS,
        "{largest}"
    );
    assert_eq!(titles(&b).await.len(), count);
    assert_eq!(
        scalar(&b, "SELECT count(*) FROM secure_replayed_base_rows").await,
        count as i64
    );
    b.audit(items).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn uncompacted_seals_keep_a_bounded_number_of_row_snapshots() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "snapshots", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    populate(&replica, 3).await;
    let mut seals = Vec::new();
    for round in 0..5 {
        insert(&replica, &format!("r{round}"), "sealed").await;
        seals.push(seal(&lineage, &replica).await.id().unwrap());
        replica.finalize_path(lineage.domain).await.unwrap();
    }
    assert_eq!(
        scalar(
            &replica,
            "SELECT count(DISTINCT seal) FROM secure_replayed_seals"
        )
        .await,
        crate::replica::replay::SEAL_SNAPSHOTS
    );
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_replayed_seal_rows").await,
        15,
        "only the newest snapshots' rows stay"
    );
    let report = replica.compact(lineage.domain, 2).await.unwrap();
    assert_eq!(
        report.compacted, None,
        "a base never moves to a seal whose rows were released"
    );
    let report = replica.compact(lineage.domain, 1).await.unwrap();
    assert_eq!(report.compacted, Some(seals[3]));
    replica.audit(lineage.scope("items")).await.unwrap();
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(seals[4]));
    replica.audit(lineage.scope("items")).await.unwrap();
    assert_eq!(titles(&replica).await.len(), 8);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn finalizing_takes_rows_and_open_undo_a_page_at_a_time() {
    use crate::replica::checkpoint::{STEP_OPERATIONS, STEP_ROWS};
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "pages", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    let count = 3 * STEP_ROWS;
    populate(&replica, count).await;
    let sealed = seal(&lineage, &replica).await.id().unwrap();
    for index in 0..2 * STEP_OPERATIONS {
        update(&replica, &format!("k{index:04}"), "after seal").await;
    }
    update(&replica, "k0000", "twice after seal").await;
    delete(&replica, &format!("k{:04}", count - 1)).await;
    insert(&replica, "late", "after seal").await;
    crate::replica::take_held_at_once();
    replica.finalize_path(lineage.domain).await.unwrap();
    let largest = crate::replica::take_held_at_once();
    assert!(
        largest > 0 && largest <= STEP_ROWS.max(STEP_OPERATIONS),
        "{largest}"
    );
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_seal_undone").await,
        0
    );
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_replayed_seal_rows").await,
        count as i64,
        "each open member's row is taken as the seal saw it"
    );
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(sealed));
    let checkpoint = replica.checkpoint(lineage.scope("items")).await.unwrap();
    assert_eq!(checkpoint.statement.rows.count, count as u64);
    replica
        .audit(lineage.scope("items"))
        .await
        .expect("replaying the open members over the taken rows reaches the live rows");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn incremental_base_digest_matches_full_across_mutations_prune_and_reopen() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = open(&lineage, &dir, "incremental", &key).await;
    follow_main(&lineage, &replica).await;
    let initial = Replica::BASE_TRANSITION_ROWS * 3 + 5;
    populate(&replica, initial).await;
    seal(&lineage, &replica).await;
    replica.finalize_path(lineage.domain).await.unwrap();
    replica.compact(lineage.domain, 0).await.unwrap();
    replica.audit(lineage.scope("items")).await.unwrap();

    for index in 0..3 {
        insert(&replica, &format!("added{index}"), "new").await;
    }
    update(&replica, "k0000", "updated0").await;
    update(&replica, "k0001", "updated1").await;
    for index in 2..6 {
        delete(&replica, &format!("k{index:04}")).await;
    }
    seal(&lineage, &replica).await;
    replica.finalize_path(lineage.domain).await.unwrap();

    let measurements = replica.lock_measurements();
    measurements.start();
    replica.compact(lineage.domain, 0).await.unwrap();
    let measured = measurements.stop();
    let hashed: u64 = measured
        .holders
        .values()
        .flat_map(|holder| holder.units.get("transition_hash_row"))
        .flatten()
        .map(|(work, _)| *work)
        .sum();
    assert_eq!(
        hashed,
        3 + 2 * 2 + 4,
        "incremental compaction must hash only changed rows"
    );
    replica.audit(lineage.scope("items")).await.unwrap();
    let checkpoint = replica.checkpoint(lineage.scope("items")).await.unwrap();
    assert_eq!(checkpoint.statement.rows.count, (initial + 3 - 4) as u64);

    replica
        .set_retention_policy(
            lineage.scope("items"),
            crate::RetentionPolicy {
                copies: 0,
                window: 0,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    update(&replica, "k0006", "after prune").await;
    delete(&replica, "k0007").await;
    insert(&replica, "after_prune", "new").await;
    seal(&lineage, &replica).await;
    replica.finalize_path(lineage.domain).await.unwrap();
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert!(report.pruned > 0);
    replica.audit(lineage.scope("items")).await.unwrap();

    update(&replica, "k0008", "before crash").await;
    delete(&replica, "k0009").await;
    seal(&lineage, &replica).await;
    replica.finalize_path(lineage.domain).await.unwrap();
    replica.arm_crash(Some(CrashPoint::BasePrepare)).await;
    assert!(replica.compact(lineage.domain, 0).await.is_err());
    drop(replica);

    let reopened = open(&lineage, &dir, "incremental", &key).await;
    reopened.compact(lineage.domain, 0).await.unwrap();
    reopened.audit(lineage.scope("items")).await.unwrap();

    insert(&reopened, "after_reopen", "new").await;
    update(&reopened, "k0010", "after reopen").await;
    seal(&lineage, &reopened).await;
    reopened.finalize_path(lineage.domain).await.unwrap();
    let measurements = reopened.lock_measurements();
    measurements.start();
    reopened.compact(lineage.domain, 0).await.unwrap();
    let measured = measurements.stop();
    let hashed: u64 = measured
        .holders
        .values()
        .flat_map(|holder| holder.units.get("transition_hash_row"))
        .flatten()
        .map(|(work, _)| *work)
        .sum();
    assert_eq!(
        hashed,
        1 + 2,
        "compaction after reopen resumes incremental hashing on subsequent seals"
    );
    reopened.audit(lineage.scope("items")).await.unwrap();
}
