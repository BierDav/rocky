use super::*;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn failed_incremental_finalization_rolls_back_rows_positions_drops_and_revision() {
    let lineage = Lineage::pinned(205);
    let dir = Scratch::new().await;
    let replica = open(
        &lineage,
        &dir,
        "rollback",
        &PrivateKey::from_bytes(&[206; 32]),
    )
    .await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "live", "original").await;
    insert(&replica, "dead", "original").await;
    delete(&replica, "dead").await;
    let frontier = replica.seal_frontier(lineage.domain, false).await.unwrap();
    let tip = replica.followed_tip().await;
    update(&replica, "live", "excluded").await;
    let scope = lineage.scope("items");
    replica.defer_finalization_for_test(scope, true).await;
    publish_seal(&lineage, &replica, sign_seal(&lineage, tip, frontier)).await;
    replica.defer_finalization_for_test(scope, false).await;
    let before = super::audit::snapshot(&replica).await;
    replica.inject_failure(0, 1).await;
    assert!(matches!(
        replica.finalize_path(lineage.domain).await,
        Err(Error::InjectedFailure)
    ));
    assert_eq!(super::audit::snapshot(&replica).await, before);
    replica.finalize_path(lineage.domain).await.unwrap();
    assert_eq!(
        titles(&replica).await,
        vec![vec![text("live"), text("excluded")]]
    );
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_finalization_rows").await,
        0
    );
    replica.audit(scope).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn compacting_the_compacted_seal_again_waits_for_a_write() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "again", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "one", "one").await;
    seal(&lineage, &replica).await;
    crate::replica::take_compacted_to();
    let first = replica.compact(lineage.domain, 0).await.unwrap();
    assert!(first.compacted.is_some());
    assert_eq!(crate::replica::take_compacted_to(), 1);
    let unchanged = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        crate::replica::take_compacted_to(),
        0,
        "nothing written since the seal was compacted, so it is not compacted again"
    );
    assert_eq!(unchanged.compacted, first.compacted);
    assert_eq!(unchanged.finalized, first.finalized);
    insert(&replica, "two", "two").await;
    let after_write = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        crate::replica::take_compacted_to(),
        1,
        "a write since the last compaction compacts the seal again"
    );
    assert_eq!(after_write.compacted, first.compacted);
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(crate::replica::take_compacted_to(), 0);
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .invalidate_context();
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        crate::replica::take_compacted_to(),
        1,
        "a changed replica context compacts the seal again"
    );
    replica.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_while_compaction_is_unlocked_compacts_the_seal_again() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "unlocked", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "one", "one").await;
    seal(&lineage, &replica).await;
    replica.compact(lineage.domain, 0).await.unwrap();
    crate::replica::take_compacted_to();
    replica.bump_authority_for_test().await;
    let (reached, resume) = replica.pause_base_prepare().await;
    let compact = replica.compact(lineage.domain, 0);
    let interleave = async {
        reached.await.unwrap();
        insert(&replica, "two", "two").await;
        resume.send(()).unwrap();
    };
    let (report, ()) = tokio::join!(compact, interleave);
    report.unwrap();
    assert_eq!(
        crate::replica::take_compacted_to(),
        1,
        "a credential change compacts the seal again"
    );
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        crate::replica::take_compacted_to(),
        1,
        "a write made while the last compaction was unlocked compacts the seal again"
    );
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(crate::replica::take_compacted_to(), 0);
    replica.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_committed_sql_write_keeps_the_replica_context_and_a_rolled_back_one_drops_it() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "kept", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "one", "one").await;
    let before = replica.context_epoch().await;
    insert(&replica, "two", "two").await;
    assert_eq!(
        replica.context_epoch().await,
        before,
        "a committed SQL write keeps the caches it wrote through"
    );
    let rolled_back = session(&replica).await;
    rolled_back.run("BEGIN", vec![]).await.unwrap();
    rolled_back
        .run(
            "UPDATE items SET title=? WHERE key=?",
            vec![text("dropped"), text("one")],
        )
        .await
        .unwrap();
    rolled_back.run("ROLLBACK", vec![]).await.unwrap();
    assert_ne!(
        replica.context_epoch().await,
        before,
        "a rolled-back SQL write drops what it may have cached"
    );
    insert(&replica, "three", "three").await;
    assert_eq!(
        titles(&replica).await,
        vec![
            vec![text("one"), text("one")],
            vec![text("three"), text("three")],
            vec![text("two"), text("two")],
        ]
    );
    replica.audit(lineage.scope("items")).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_base_compacted_after_committed_sql_writes_replaces_the_remembered_one() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "rebased", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    let items = lineage.scope("items");
    insert(&replica, "one", "one").await;
    let first = seal(&lineage, &replica).await.id().unwrap();
    replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(replica.scope_base_seal(items).await, Some(first));
    assert!(replica.blockers().await.unwrap().is_empty());
    insert(&replica, "two", "two").await;
    assert_eq!(replica.scope_base_seal(items).await, Some(first));
    let second = seal(&lineage, &replica).await.id().unwrap();
    let report = replica.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(report.compacted, Some(second));
    assert_eq!(
        replica.scope_base_seal(items).await,
        Some(second),
        "the base read after a committed write and a compaction is the new one"
    );
    assert!(replica.blockers().await.unwrap().is_empty());
    replica.audit(items).await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_expired_delegated_revocation_compacts_the_seal_again() {
    use rocky_credentials::testing::UntrustedIssuer as _;
    use rocky_credentials::{DAY, LIFETIME_SKEW, MAX_CHAIN_LIFETIME};
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let replica = open(&lineage, &dir, "expiring", &PrivateKey::new()).await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "one", "one").await;
    seal(&lineage, &replica).await;
    let time = now().unwrap() + DAY - MAX_CHAIN_LIFETIME - LIFETIME_SKEW;
    let issuer = PrivateKey::new();
    let chain = CredentialChain(vec![
        rocky_credentials::Authority::owner_in(
            lineage.publisher(),
            rocky_credentials::DatabaseContext {
                publisher: lineage.publisher().public_key(),
                scope: lineage.domain,
            },
        )
        .unwrap()
        .issue_untrusted_issuer(
            issuer.public_key(),
            rocky_credentials::Validity {
                issued_at: time,
                lifetime: std::time::Duration::from_secs(MAX_CHAIN_LIFETIME),
                clock_skew: std::time::Duration::from_secs(LIFETIME_SKEW),
            },
        )
        .unwrap(),
    ]);
    let revocation = rocky_credentials::SignedRevocation::sign(
        rocky_credentials::Revocation {
            app: lineage.domain.app,
            issuer: issuer.public_key(),
            time,
            nodes: BTreeSet::new(),
            identities: [PrivateKey::new().public_key()].into(),
            capabilities: BTreeSet::new(),
            cut: Default::default(),
            mode: rocky_credentials::RevocationMode::Lost,
        },
        rocky_credentials::testing::lane_for(&issuer, &chain),
        &chain,
    )
    .unwrap();
    let expiry = revocation.expiry_day() * DAY;
    replica
        .learn_revocations(&RevocationSet::try_from(vec![revocation]).unwrap())
        .await
        .unwrap();
    let items = lineage.scope("items");
    replica.compact(lineage.domain, 0).await.unwrap();
    replica.compact(lineage.domain, 0).await.unwrap();
    crate::replica::take_compacted_to();
    let live = replica.revocation_digest().await.unwrap();
    assert_eq!(
        replica
            .checkpoint(items)
            .await
            .unwrap()
            .statement
            .revocations,
        live
    );

    crate::CLOCK_SKEW.with(|skew| skew.set(expiry - now().unwrap()));
    let expired = replica.revocation_digest().await.unwrap();
    replica.compact(lineage.domain, 0).await.unwrap();
    let compacted = crate::replica::take_compacted_to();
    let signed = replica
        .checkpoint(items)
        .await
        .unwrap()
        .statement
        .revocations;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    assert_ne!(expired, live, "the delegated revocation has expired");
    assert_eq!(
        compacted, 1,
        "an expired revocation changes the base, so the seal is compacted again"
    );
    assert_eq!(
        signed, expired,
        "the base names the revocations in effect after the expiry"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum History {
    Ordinary,
    RemovedDevice,
    AbandonedLog,
    LostTableKey,
}

async fn count_seal_replays(seals: usize, offline: usize, history: History) -> (u64, u64) {
    use std::sync::atomic::Ordering;
    let lineage = Lineage::pinned(207);
    let dir = Scratch::new().await;
    let key = PrivateKey::from_bytes(&[208; 32]);
    let writer = open(
        &lineage,
        &dir,
        "writer",
        &PrivateKey::from_bytes(&[209; 32]),
    )
    .await;
    let reader = open(&lineage, &dir, "reader", &key).await;
    follow_main(&lineage, &writer).await;
    crate::tests::exchange_graphs(&writer, &reader, lineage.domain).await;
    let former = PrivateKey::from_bytes(&[216; 32]);
    if history == History::RemovedDevice {
        let removed = super::revoked_signers::node_revocation(
            &lineage,
            &former,
            rocky_credentials::RevocationMode::Lost,
            Vec::new(),
        );
        reader.learn_revocations(&removed).await.unwrap();
    }
    if history == History::LostTableKey {
        let mut inner = reader.inner.lock(crate::replica::Class::Background).await;
        let tags = lineage.scope("tags");
        let key = inner
            .config
            .keys
            .iter()
            .find(|key| key.scope == tags)
            .unwrap()
            .clone();
        inner.record_key(&key).await.unwrap();
        inner.config.keys.retain(|key| key.scope != tags);
    }
    for n in 0..offline {
        insert(&reader, &format!("offline{n}"), "offline").await;
    }
    let mut last = None;
    for n in 0..seals {
        for row in 0..30 {
            insert(&writer, &format!("at{n}_{row}"), "online").await;
        }
        last = if n == 0 && history == History::AbandonedLog {
            let tip = writer.followed_tip().await;
            let advances = writer.seal_frontier(lineage.domain, false).await.unwrap();
            let abandoned = vec![AuthorMark {
                author: crate::writer::writer(&former.public_key()),
                sequence: 0,
            }];
            let signed = sign_contents(
                &lineage,
                tip,
                crate::SealContents {
                    advances,
                    abandoned,
                },
            );
            publish_seal(&lineage, &writer, signed).await.id().ok()
        } else {
            seal(&lineage, &writer).await.id().ok()
        };
        writer.finalize_path(lineage.domain).await.unwrap();
    }
    crate::tests::exchange_graphs(&writer, &reader, lineage.domain).await;
    let frames = crate::tests::stored_frames(&writer,
        "SELECT o.header,o.body FROM secure_operations o JOIN secure_applied a ON a.hash=o.hash ORDER BY a.position").await;
    reader
        .stage_bundle_before_apply_for_test(&frames)
        .await
        .unwrap();
    reader.settle().await.unwrap();
    let work = async || {
        let inner = reader.inner.lock(crate::replica::Class::Background).await;
        (
            inner.reference_seal_replays,
            inner.replayed_transactions.load(Ordering::Relaxed),
        )
    };
    let (reference, actual) = work().await;
    reader.finalize_path(lineage.domain).await.unwrap();
    let (reference_after, actual_after) = work().await;
    let counts = (reference_after - reference, actual_after - actual);
    assert_eq!(
        reader
            .compaction_status(lineage.domain)
            .await
            .unwrap()
            .finalized,
        last
    );
    assert_eq!(titles(&reader).await.len(), seals * 30 + offline);
    assert_eq!(
        reader.unsealed_replayed_transactions().await.unwrap(),
        offline as u64
    );
    assert_eq!(
        scalar(
            &reader,
            "SELECT count(DISTINCT seal) FROM secure_replayed_seals"
        )
        .await,
        2
    );
    reader.audit(lineage.scope("items")).await.unwrap();
    println!(
        "seal replays seals={seals} offline={offline} history={history:?} reference={} actual={}",
        counts.0, counts.1
    );
    counts
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn seals_over_an_ordered_open_suffix_only_change_eras() {
    for count in [2, 4] {
        let (reference, actual) = count_seal_replays(count, 0, History::Ordinary).await;
        assert!(reference > 0);
        assert_eq!(actual, 0);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn seals_crossing_offline_writes_keep_each_prefix_of_the_reference() {
    let (reference, actual) = count_seal_replays(3, 5, History::Ordinary).await;
    assert!(reference > 0);
    assert_eq!(actual, reference);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn old_removals_abandonments_and_lost_keys_leave_ordered_seals_cheap() {
    for history in [
        History::RemovedDevice,
        History::AbandonedLog,
        History::LostTableKey,
    ] {
        let (reference, actual) = count_seal_replays(3, 0, history).await;
        assert!(reference > 0, "{history:?}");
        assert_eq!(actual, 0, "{history:?}");
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_ordered_tail_still_loses_an_abandoned_or_revoked_write() {
    for removed in [false, true] {
        let lineage = Lineage::pinned(217);
        let dir = Scratch::new().await;
        let keys = [218, 219].map(|n| PrivateKey::from_bytes(&[n; 32]));
        let reader = open(&lineage, &dir, "reader", &keys[0]).await;
        let peer = open(&lineage, &dir, "peer", &keys[1]).await;
        follow_main(&lineage, &reader).await;
        crate::tests::exchange_graphs(&reader, &peer, lineage.domain).await;
        insert(&reader, "first", "covered").await;
        let advances = reader.seal_frontier(lineage.domain, false).await.unwrap();
        sync(&lineage, &reader, &peer, &keys[1]).await;
        insert(&peer, "later", "left out").await;
        sync(&lineage, &peer, &reader, &keys[0]).await;
        assert_eq!(titles(&reader).await.len(), 2);
        let abandoned = if removed {
            let revoked = super::revoked_signers::node_revocation(
                &lineage,
                &keys[1],
                rocky_credentials::RevocationMode::Lost,
                Vec::new(),
            );
            reader.learn_revocations(&revoked).await.unwrap();
            Vec::new()
        } else {
            vec![AuthorMark {
                author: crate::writer::writer(&keys[1].public_key()),
                sequence: 0,
            }]
        };
        let tip = reader.followed_tip().await;
        let signed = sign_contents(
            &lineage,
            tip,
            crate::SealContents {
                advances,
                abandoned,
            },
        );
        let next = signed.successor().unwrap().unwrap();
        let id = signed.id().unwrap();
        reader
            .receive_tip_statements(&[
                TipStatement::Seal(signed),
                bookmark(&lineage, Some(tip), next),
            ])
            .await
            .unwrap();
        reader.finalize_path(lineage.domain).await.unwrap();
        assert!(reader.finalized_through(lineage.domain, id).await.unwrap());
        assert_eq!(
            titles(&reader).await,
            [vec![text("first"), text("covered")]]
        );
        assert_eq!(
            scalar(
                &reader,
                "SELECT count(*) FROM secure_replayed WHERE sealed=0 AND dropped='admission'"
            )
            .await,
            1
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_ordered_tail_waits_for_its_missing_key_and_retries_the_same_cut() {
    let lineage = Lineage::pinned(220);
    let dir = Scratch::new().await;
    let replica = open(
        &lineage,
        &dir,
        "missing",
        &PrivateKey::from_bytes(&[221; 32]),
    )
    .await;
    follow_main(&lineage, &replica).await;
    insert(&replica, "covered", "covered").await;
    let frontier = replica.seal_frontier(lineage.domain, false).await.unwrap();
    insert(&replica, "later", "later").await;
    let items = lineage.scope("items");
    let tip = replica.followed_tip().await;
    let sealed = publish_seal(&lineage, &replica, sign_seal(&lineage, tip, frontier)).await;
    replica.logout().await;
    replica
        .install_key_epoch(crate::KeyMaterial::new(items, 2, [60; 32]))
        .await
        .unwrap();
    replica
        .install_key(crate::KeyMaterial::new(lineage.scope("tags"), 1, [41; 32]))
        .await
        .unwrap();
    replica.finalize_path(lineage.domain).await.unwrap();
    let status = replica.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.waiting.as_deref(), Some(crate::replica::KEY_WAITS));
    assert_eq!(status.finalized, None);
    replica
        .install_key_epoch(crate::KeyMaterial::new(items, 1, [40; 32]))
        .await
        .unwrap();
    replica.finalize_path(lineage.domain).await.unwrap();
    assert!(
        replica
            .finalized_through(lineage.domain, sealed.id().unwrap())
            .await
            .unwrap()
    );
    assert_eq!(replica.unsealed_replayed_transactions().await.unwrap(), 1);
    assert_eq!(titles(&replica).await.len(), 2);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn each_committed_cut_preserves_the_order_of_the_remaining_writes() {
    let lineage = Lineage::pinned(210);
    let dir = Scratch::new().await;
    let writer = open(
        &lineage,
        &dir,
        "writer",
        &PrivateKey::from_bytes(&[211; 32]),
    )
    .await;
    let reader = open(
        &lineage,
        &dir,
        "reader",
        &PrivateKey::from_bytes(&[212; 32]),
    )
    .await;
    follow_main(&lineage, &writer).await;
    crate::tests::exchange_graphs(&writer, &reader, lineage.domain).await;
    insert(&reader, "a", "offline").await;
    for key in ["b", "c"] {
        insert(&writer, key, key).await;
        seal(&lineage, &writer).await;
        writer.finalize_path(lineage.domain).await.unwrap();
    }
    crate::tests::exchange_graphs(&writer, &reader, lineage.domain).await;
    let frames = crate::tests::stored_frames(&writer,
        "SELECT o.header,o.body FROM secure_operations o JOIN secure_applied a ON a.hash=o.hash ORDER BY a.position").await;
    reader
        .stage_bundle_before_apply_for_test(&frames)
        .await
        .unwrap();
    reader.settle().await.unwrap();

    let order = async || {
        let inner = reader.inner.lock(crate::replica::Class::Background).await;
        crate::storage::rows(&inner.conn, "SELECT a.hash FROM secure_applied a JOIN secure_replayed r ON r.hash=a.hash ORDER BY a.position").await.unwrap()
    };
    let initial = order().await;
    let [a, b, c] = initial.as_slice() else {
        panic!("expected one offline and two received writes")
    };
    reader.finalize_one_cut_for_test(lineage.domain).await;
    assert_eq!(order().await, [b.clone(), a.clone(), c.clone()]);
    assert_eq!(reader.unsealed_replayed_transactions().await.unwrap(), 2);
    reader.finalize_one_cut_for_test(lineage.domain).await;
    assert_eq!(order().await, [b.clone(), c.clone(), a.clone()]);
    assert_eq!(reader.unsealed_replayed_transactions().await.unwrap(), 1);
    reader.audit(lineage.scope("items")).await.unwrap();
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn reset_plans_match_one_cut_at_a_time_on_two_thousand_histories() {
    compare_resets_across_schemas().await;
    let lineage = Lineage::pinned(213);
    let dir = Scratch::new().await;
    let keys = [214, 215].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let writer = open(&lineage, &dir, "writer", &keys[0]).await;
    let peer = open(&lineage, &dir, "peer", &keys[1]).await;
    follow_main(&lineage, &writer).await;
    crate::tests::exchange_graphs(&writer, &peer, lineage.domain).await;
    for n in 1..=8 {
        insert(&peer, &format!("peer{n}"), "remote").await;
        sync(&lineage, &peer, &writer, &keys[0]).await;
        let sql = session(&writer).await;
        sql.run("BEGIN", vec![]).await.unwrap();
        for table in ["items", "tags"] {
            let value = if table == "items" { "title" } else { "label" };
            identity_insert(
                &sql,
                &format!("INSERT INTO {table}(key,{value}) VALUES(?,?)"),
                vec![text(&format!("local{n}")), text("local")],
            )
            .await
            .unwrap();
        }
        sql.run("COMMIT", vec![]).await.unwrap();
        if n == 1 {
            let tip = writer.followed_tip().await;
            let mut advances = writer.seal_frontier(lineage.domain, false).await.unwrap();
            let remote = crate::writer::writer(&keys[1].public_key());
            let at = advances
                .iter()
                .position(|mark| mark.author == remote)
                .unwrap();
            let abandoned = vec![advances.remove(at)];
            let signed = sign_contents(
                &lineage,
                tip,
                crate::SealContents {
                    advances,
                    abandoned,
                },
            );
            let next = signed.successor().unwrap().unwrap();
            writer
                .receive_tip_statements(&[
                    TipStatement::Seal(signed),
                    bookmark(&lineage, Some(tip), next),
                ])
                .await
                .unwrap();
        } else {
            seal(&lineage, &writer).await;
        }
        writer.finalize_path(lineage.domain).await.unwrap();
        crate::tests::exchange_graphs(&writer, &peer, lineage.domain).await;
        if n == 4 || n == 8 {
            writer
                .compare_reset_histories(lineage.scope("items"), 1000)
                .await;
        }
    }
}

#[cfg(not(target_family = "wasm"))]
async fn compare_resets_across_schemas() {
    let lineage = Lineage::pinned(222);
    let dir = Scratch::new().await;
    let keys = [223, 224].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let local = lineage
        .open(&dir.path().join("local.db"), &keys[0], 1, None)
        .await
        .unwrap();
    let peer = lineage
        .open(&dir.path().join("peer.db"), &keys[1], 1, None)
        .await
        .unwrap();
    follow_main(&lineage, &local).await;
    crate::tests::exchange_graphs(&local, &peer, lineage.domain).await;

    insert(&local, "first", "first").await;
    let first = local.seal_frontier(lineage.domain, false).await.unwrap();
    for key in ["second", "void", "after"] {
        insert(&local, key, key).await;
    }
    insert(&peer, "peer", "independent").await;
    let frames = crate::tests::stored_frames(
        &peer,
        "SELECT header,body FROM secure_operations ORDER BY sequence",
    )
    .await;
    let remote = frames[0].operation_ref().unwrap();
    assert!(remote.header.previous.is_empty() && remote.header.backlink.is_none());
    let remote_hash = remote.hash;
    for status in local.receive_all(frames).await {
        status.unwrap();
    }
    insert(&local, "dependent", "both").await;
    let own = crate::writer::writer(&keys[0].public_key());
    let second = local
        .seal_frontier(lineage.domain, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|mark| mark.author == own)
        .collect();
    for advances in [first, second] {
        let tip = local.followed_tip().await;
        let signed = SignedSeal::sign(
            SealStatement {
                format: SEAL_FORMAT,
                scope: lineage.domain,
                tip,
                advances,
                abandoned: Vec::new(),
                action: SealAction::Continue {
                    schema: lineage.definition(1).hash(),
                },
            },
            lineage.publisher(),
        )
        .unwrap();
        let next = signed.successor().unwrap().unwrap();
        local
            .receive_tip_statements(&[
                TipStatement::Seal(signed),
                bookmark(&lineage, Some(tip), next),
            ])
            .await
            .unwrap();
    }
    local.finalize_path(lineage.domain).await.unwrap();
    assert!(
        lineage
            .advance(&local, lineage.config(3, &keys[0]), 3)
            .await
            .unwrap()
    );
    insert(&local, "new", "after schema switch").await;
    seal(&lineage, &local).await;
    local.finalize_path(lineage.domain).await.unwrap();
    local
        .compare_reset_segments(lineage.scope("items"), own, remote_hash)
        .await;
}

#[derive(Debug, PartialEq, Eq)]
struct LinkedPage {
    replayed_on_receipt: u64,
    finalized_on_receipt: i64,
    replayed_at_seals: u64,
    finalized: i64,
}

async fn count_replays_of_linked_seals(
    later_seals_known: bool,
    first_page: usize,
) -> [LinkedPage; 2] {
    use std::sync::atomic::Ordering;
    let mut lineage = Lineage::pinned(220);
    lineage.linked = true;
    let dir = Scratch::new().await;
    let keys = [221, 222].map(|n| PrivateKey::from_bytes(&[n; 32]));
    let writer = open(&lineage, &dir, "writer", &keys[0]).await;
    let reader = open(&lineage, &dir, "reader", &keys[1]).await;
    follow_main(&lineage, &writer).await;
    let mut last = None;
    for n in 0..4 {
        for row in 0..30 {
            insert(&writer, &format!("at{n}_{row}"), "online").await;
        }
        last = seal(&lineage, &writer).await.id().ok();
        if later_seals_known || n == 1 {
            crate::tests::exchange_graphs(&writer, &reader, lineage.domain).await;
        }
    }
    let frames = crate::tests::stored_frames(
        &writer,
        "SELECT o.header,o.body FROM secure_operations o JOIN secure_applied a ON a.hash=o.hash ORDER BY a.position",
    )
    .await;
    assert_eq!(frames.len(), 120);
    let state = async || {
        let replayed = {
            let inner = reader.inner.lock(crate::replica::Class::Background).await;
            inner.replayed_transactions.load(Ordering::Relaxed)
        };
        let finalized = scalar(&reader, "SELECT count(*) FROM secure_finalized").await;
        (replayed, finalized)
    };
    let (first, rest) = frames.split_at(first_page);
    let mut pages = Vec::new();
    for frames in [first, rest] {
        if !pages.is_empty() {
            crate::tests::exchange_graphs(&writer, &reader, lineage.domain).await;
        }
        let before = state().await;
        for status in reader.receive_all(frames.to_vec()).await {
            status.unwrap();
        }
        let received = state().await;
        reader.finalize_path(lineage.domain).await.unwrap();
        let sealed = state().await;
        pages.push(LinkedPage {
            replayed_on_receipt: received.0 - before.0,
            finalized_on_receipt: received.1,
            replayed_at_seals: sealed.0 - received.0,
            finalized: sealed.1,
        });
    }
    let status = reader.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.finalized, last);
    println!("linked seal replays known={later_seals_known} page={first_page}: {pages:?}");
    pages.try_into().unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn linked_seals_replay_open_writes_only_while_a_later_known_seal_lacks_writes() {
    let counted = [
        count_replays_of_linked_seals(true, 75).await,
        count_replays_of_linked_seals(true, 105).await,
        count_replays_of_linked_seals(false, 105).await,
    ];
    assert_eq!(
        counted.map(|pages| pages.map(|page| page.replayed_at_seals)),
        [[15, 0], [60, 0], [0, 0]]
    );
}
