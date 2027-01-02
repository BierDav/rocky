use super::*;

async fn switches_and_writes(history: WinnersHistory) {
    let mut line = LostLine::with_the_write_at(&[HELPER], history).await;
    line.everyone_hears_every_seal().await;
    for _ in 0..3 {
        line.passes(MEMBER, WINNER).await;
    }
    assert!(
        !line.lost_its_base(MEMBER).await,
        "the winning line must be usable"
    );
    assert_eq!(line.copies(MEMBER, ONLY_THERE).await, 0);
    assert_eq!(line.copies(MEMBER, "on the path").await, 1);
    let expected = vec![(1, vec![line.names(LOSER)])];
    assert_eq!(line.last_copies(MEMBER).await, expected);
    line.devices.restart(MEMBER).await;
    assert_eq!(line.last_copies(MEMBER).await, expected);
    if line.at(MEMBER).line_node_needed().await {
        line.takes_a_line_key(MEMBER).await;
    }
    line.append(MEMBER, &["items"], "<after>", "after switching")
        .await;
    assert_eq!(line.copies(MEMBER, "after switching").await, 1);
    line.seal(MEMBER).await;
    assert_eq!(line.last_copies(MEMBER).await, expected);
    line.everyone_passes(&[MEMBER, WINNER, HELPER]).await;
    for device in [MEMBER, WINNER, HELPER] {
        line.at(device)
            .finalize_path(line.lineage.domain)
            .await
            .unwrap();
    }
    line.agree(
        &[MEMBER, WINNER, HELPER],
        &[ONLY_THERE, "on the path", "after switching"],
    )
    .await;
    assert!(line.last_copies(MEMBER).await.is_empty());
}

#[tokio::test]
async fn import_keeps_the_difference_across_restart_and_restores_from_entries() {
    switches_and_writes(WinnersHistory::Deleted).await;
}

#[tokio::test]
async fn peer_replay_keeps_the_difference_across_restart_and_restores_from_entries() {
    switches_and_writes(WinnersHistory::Kept).await;
}

#[tokio::test]
async fn a_sleeper_before_the_first_seal_catches_up_through_the_relay_alone() {
    let mut line = LostLine::kept_only_in_bases(WinnersHistory::Deleted).await;
    let sleeper = line.keys.len();
    line.devices.keys.push(PrivateKey::new());
    line.devices.replicas.push(None);
    line.devices.start(sleeper).await;
    follow_main(&line.lineage, line.at(sleeper)).await;
    line.everyone_hears_every_seal().await;
    line.only_listed_bases_count_for_the_holders().await;
    line.append(WINNER, &["items"], "<later>", "after the seal")
        .await;
    for _ in 0..3 {
        line.passes(MEMBER, WINNER).await;
        line.passes(sleeper, MEMBER).await;
    }
    for key in ["common", "on the path", "after the seal"] {
        assert_eq!(line.copies(sleeper, key).await, 1, "{key}");
    }
    assert_eq!(line.copies(sleeper, ONLY_THERE).await, 0);
    assert_eq!(
        line.last_copies(MEMBER).await,
        [(1, vec![line.names(LOSER)])]
    );
}

#[tokio::test]
async fn a_closed_signer_still_checks_the_exact_endpoint_after_an_empty_reset() {
    let mut line = LostLine::with_the_write_at(&[HELPER], WinnersHistory::Deleted).await;
    let key = line.keys[LOSER].clone();
    let held = line
        .at(LOSER)
        .frontier(line.items())
        .await
        .unwrap()
        .held(key.public_key());
    let sql = format!(
        "SELECT header,body FROM secure_operations {}",
        line.position(usize::try_from(held - 1).unwrap())
    );
    let [original] =
        <[_; 1]>::try_from(crate::tests::stored_frames(line.at(HELPER), &sql).await).unwrap();
    line.everyone_hears_every_seal().await;
    line.passes(LOSER, WINNER).await;
    line.devices.restart(LOSER).await;
    let replica = line.at(LOSER);
    assert!(replica.line_node_needed().await);
    assert_eq!(
        replica
            .merge_restoration_for_test(line.items(), (-1, None))
            .await
            .unwrap(),
        Some((-1, None))
    );
    let mut wrong = original.operation_ref().unwrap().header.clone();
    wrong.timestamp += 1;
    wrong.sign(&key);
    let refused = replica
        .receive(original.with_header(wrong.to_bytes()))
        .await
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("unknown operation from local signing identity"),
        "{refused}"
    );
    replica.receive(original).await.unwrap();
    replica.restored(line.items()).await.unwrap();
    assert_eq!(line.copies(LOSER, ONLY_THERE).await, 1);
    assert!(replica.copies_set_aside().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_retained_tail_waits_for_the_gap_while_the_author_uses_a_fresh_key() {
    let line = LostLine::with_the_write_at(&[HELPER], WinnersHistory::Deleted).await;
    for key in ["second", "third"] {
        line.append(LOSER, &["items"], "<tail>", key).await;
        assert_eq!(line.copies(LOSER, key).await, 1);
    }
    line.everyone_hears_every_seal().await;
    line.passes(LOSER, WINNER).await;
    assert!(!line.lost_its_base(LOSER).await);
    assert_eq!(line.copies(LOSER, "second").await, 0);
    let saved = line.at(LOSER).copies_set_aside().await.unwrap();
    assert!(
        matches!(
            saved.as_slice(),
            [crate::Blocker {
                kind: crate::BlockerKind::LastCopy {
                    entries: 1,
                    waiting: 2,
                    ..
                },
                ..
            }]
        ),
        "{saved:?}"
    );
    assert!(line.at(LOSER).line_node_needed().await);
    line.takes_a_line_key(LOSER).await;
    line.append(LOSER, &["items"], "<new>", "new signer").await;
    assert_eq!(line.copies(LOSER, "new signer").await, 1);
    line.everyone_passes(&[LOSER, WINNER, HELPER]).await;
    line.agree(
        &[LOSER, WINNER, HELPER],
        &[ONLY_THERE, "second", "third", "new signer"],
    )
    .await;
}

#[tokio::test]
async fn an_own_edit_of_a_losing_row_allows_the_next_write_and_returns_with_the_row() {
    let line = LostLine::with_the_write_at(&[HELPER], WinnersHistory::Deleted).await;
    let edit = "UPDATE items SET title='edited' WHERE key=?";
    session(line.at(MEMBER))
        .await
        .run(edit, vec![text(ONLY_THERE)])
        .await
        .unwrap();
    let edited = format!("SELECT count(*) FROM items WHERE key='{ONLY_THERE}' AND title='edited'");
    assert_eq!(scalar(line.at(MEMBER), &edited).await, 1);
    line.everyone_hears_every_seal().await;
    line.passes(MEMBER, WINNER).await;
    assert!(!line.lost_its_base(MEMBER).await);
    if line.at(MEMBER).line_node_needed().await {
        line.takes_a_line_key(MEMBER).await;
    }
    line.append(MEMBER, &["items"], "<fresh>", "after the edit")
        .await;
    assert_eq!(line.copies(MEMBER, "after the edit").await, 1);
    line.everyone_passes(&[MEMBER, WINNER, HELPER]).await;
    for device in [MEMBER, WINNER, HELPER] {
        assert_eq!(scalar(line.at(device), &edited).await, 1);
        assert_eq!(line.copies(device, "after the edit").await, 1);
    }
}

#[tokio::test]
async fn a_device_writes_at_once_although_its_kept_entry_follows_a_missing_one() {
    let line = set_up(Setup {
        helper_writes: true,
        member_writes_behind_it: true,
        ..Setup::default()
    })
    .await;
    let held = async |device: usize, which: &str| {
        let author = line.names(device);
        let count =
            format!("SELECT count(*) FROM secure_operations WHERE author=x'{author}' AND {which}");
        scalar(line.at(MEMBER), &count).await
    };
    let pending = "status='pending'";
    assert_eq!(held(HELPER, "true").await, 0);
    assert_eq!(held(MEMBER, pending).await, 0);
    line.passes(MEMBER, WINNER).await;
    assert!(!line.lost_its_base(MEMBER).await);
    let saved = line.at(MEMBER).copies_set_aside().await.unwrap();
    assert!(
        matches!(
            saved.as_slice(),
            [crate::Blocker {
                kind: crate::BlockerKind::LastCopy {
                    entries: 1,
                    waiting: 1,
                    ..
                },
                ..
            }]
        ),
        "{saved:?}"
    );
    assert_eq!(held(MEMBER, pending).await, 1);
    assert!(line.at(MEMBER).line_node_needed().await);
    line.takes_a_line_key(MEMBER).await;
    insert(line.at(MEMBER), "at once", "written at once").await;
    assert_eq!(line.copies(MEMBER, "at once").await, 1);
    let everyone = [WINNER, LOSER, MEMBER, HELPER];
    line.everyone_passes(&everyone).await;
    line.agree(&everyone, &[ONLY_THERE, BEHIND_IT, "at once"])
        .await;
    assert!(line.last_copies(MEMBER).await.is_empty());
}

#[tokio::test]
async fn the_saved_page_reports_a_deletion_an_edit_and_the_winners_own_row() {
    let line = set_up(Setup {
        deleted: true,
        ..Setup::default()
    })
    .await;
    line.only_listed_bases_count_for_the_holders().await;
    let relay = line.at(MEMBER);
    let common = {
        let inner = relay.inner.lock(crate::replica::Class::Background).await;
        crate::storage::rows(&inner.conn, "SELECT title FROM items WHERE key='common'")
            .await
            .unwrap()
    };
    line.passes(MEMBER, WINNER).await;
    let [copy] = <[_; 1]>::try_from(relay.copies_set_aside().await.unwrap()).unwrap();
    let rows = relay.rows_set_aside(&copy, None).await.unwrap();
    assert_eq!(rows.len(), 4, "{rows:?}");
    let missing = rows
        .iter()
        .filter(|row| row.values.is_none())
        .collect::<Vec<_>>();
    assert_eq!(missing.len(), 2);
    assert!(missing.iter().all(|row| row.present && !row.key.is_empty()));
    assert_ne!(missing[0].key, missing[1].key);
    let edited = rows
        .iter()
        .find(|row| {
            row.values.as_ref().and_then(|values| values.get("key")) == Some(&text("common"))
        })
        .unwrap();
    assert!(edited.present);
    assert_eq!(edited.values.as_ref().unwrap()["title"], common[0][0]);
    assert!(rows.iter().any(|row| !row.present
        && row.values.as_ref().and_then(|values| values.get("key")) == Some(&text(ONLY_THERE))));
    assert!(
        relay
            .rows_set_aside(&copy, rows.last().map(|row| row.row))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(relay.give_up_last_copy(&copy).await.unwrap());
    assert!(relay.rows_set_aside(&copy, None).await.is_err());
    assert_eq!(
        scalar(relay, "SELECT count(*) FROM secure_aside_rows").await,
        0
    );
}

#[tokio::test]
async fn losing_read_access_purges_the_saved_values() {
    let line = LostLine::kept_only_in_bases(WinnersHistory::Deleted).await;
    line.everyone_hears_every_seal().await;
    line.passes(MEMBER, WINNER).await;
    let relay = line.at(MEMBER);
    let [copy] = <[_; 1]>::try_from(relay.copies_set_aside().await.unwrap()).unwrap();
    relay.forget_scope_for_test(line.items()).await;
    assert!(relay.rows_set_aside(&copy, None).await.is_err());
    assert_eq!(
        scalar(relay, "SELECT count(*) FROM secure_aside_rows").await,
        0
    );
}

#[tokio::test]
async fn each_of_two_successive_losing_seals_keeps_its_own_rows() {
    let devices = Devices::following_main(3).await;
    let domain = devices.lineage.domain;
    let items = devices.lineage.scope("items");
    let mut order = Vec::new();
    for index in 0..3 {
        let device = devices.at(index);
        device.let_own_entries_go_with_their_base().await;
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
        insert(device, "key", &format!("from {index}")).await;
        let seal = devices.seal(index).await.id().unwrap();
        assert!(devices.compact(index).await.pruned > 0);
        order.push((seal, index));
    }
    order.sort_unstable();
    let holder = order[2].1;
    let relay = devices.at(holder);
    for (_, index) in order[..2].iter().rev() {
        let winner = devices.at(*index);
        let listed = crate::tests::compaction::list_checkpoints(&devices.lineage, winner).await;
        crate::tests::exchange_graphs(winner, relay, domain).await;
        relay.receive_tip_statements(&listed).await.unwrap();
        import_checkpoint(
            &devices.lineage,
            winner,
            relay,
            &devices.keys[holder],
            items,
        )
        .await;
        import_checkpoint(
            &devices.lineage,
            winner,
            relay,
            &devices.keys[holder],
            devices.lineage.scope("tags"),
        )
        .await;
        relay.finish_seal_rebootstrap(domain).await.unwrap();
        relay.finalize_path(domain).await.unwrap();
    }
    let copies = relay.copies_set_aside().await.unwrap();
    assert_eq!(copies.len(), 2);
    for (copy, (_, index)) in copies.iter().zip(order[1..].iter().rev()) {
        let saved = relay.rows_set_aside(copy, None).await.unwrap();
        assert!(saved.iter().any(
            |row| row.values.as_ref().and_then(|values| values.get("title"))
                == Some(&text(&format!("from {index}")))
        ));
    }
    assert!(relay.give_up_last_copy(&copies[0]).await.unwrap());
    assert_eq!(relay.copies_set_aside().await.unwrap(), copies[1..]);
    assert!(!relay.give_up_last_copy(&copies[0]).await.unwrap());
}

#[tokio::test]
async fn the_size_check_rolls_back_the_switch_and_keeps_the_losing_base() {
    let line = LostLine::kept_only_in_bases(WinnersHistory::Deleted).await;
    line.only_listed_bases_count_for_the_holders().await;
    let member = line.at(MEMBER);
    let key = &line.keys[MEMBER];
    let items = line.items();
    crate::tests::compaction::stage_checkpoint_with(
        line.lineage.credentials(3, key),
        line.at(WINNER),
        member,
        key,
        items,
    )
    .await;
    member.set_aside_limit(1).await;
    let refused = member.finish_rebootstrap(items).await;
    assert!(
        matches!(&refused,Err(Error::Application(error)) if error.is::<crate::network::LastCopyKept>()),
        "{refused:?}"
    );
    assert_eq!(
        scalar(member, "SELECT count(*) FROM secure_asides").await,
        0
    );
    assert_eq!(
        scalar(member, "SELECT count(*) FROM secure_aside_rows").await,
        0
    );
    assert_eq!(rows_of_the_write(&line, MEMBER).await, 1);
    let blockers = member.blockers().await.unwrap();
    let copy = blockers
        .iter()
        .find(|blocker| {
            matches!(
                blocker.kind,
                crate::BlockerKind::LastCopy {
                    saved: false,
                    entries: 1,
                    ..
                }
            )
        })
        .unwrap();
    assert!(member.give_up_last_copy(copy).await.unwrap());
    member.finish_rebootstrap(items).await.unwrap();
    assert_eq!(rows_of_the_write(&line, MEMBER).await, 0);
}

#[tokio::test]
async fn a_failed_peer_reset_leaves_only_the_old_checkpoint() {
    let mut line = LostLine::kept_only_in_bases(WinnersHistory::Kept).await;
    line.everyone_hears_every_seal().await;
    let member = line.at(MEMBER);
    member
        .inject_stage_fault(crate::replica::checkpoint::Stage::Settle, 0)
        .await;
    assert!(matches!(
        member.replay_at_seals(line.items(), true).await,
        Err(Error::InjectedFailure)
    ));
    line.devices.restart(MEMBER).await;
    assert!(line.lost_its_base(MEMBER).await);
    assert_eq!(rows_of_the_write(&line, MEMBER).await, 1);
    let member = line.at(MEMBER);
    assert!(member.copies_set_aside().await.unwrap().is_empty());
    assert_eq!(
        scalar(member, "SELECT count(*) FROM secure_aside_rows").await,
        0
    );
    member.replay_at_seals(line.items(), true).await.unwrap();
    assert_eq!(rows_of_the_write(&line, MEMBER).await, 0);
    assert_eq!(member.copies_set_aside().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_checkpoint_after_a_reset_reduces_the_whole_copy_to_its_difference() {
    let line = set_up(Setup {
        deleted: true,
        unchanged: true,
        ..Setup::default()
    })
    .await;
    let member = line.at(MEMBER);
    let items = line.items();
    member.restart_scope_for_test(items).await;
    let rows = "SELECT count(*) FROM secure_aside_rows";
    assert_eq!(scalar(member, rows).await, 3);
    line.only_listed_bases_count_for_the_holders().await;
    import_checkpoint(
        &line.lineage,
        line.at(WINNER),
        member,
        &line.keys[MEMBER],
        items,
    )
    .await;
    line.passes(MEMBER, WINNER).await;
    assert_eq!(scalar(member, rows).await, 4);
    assert_eq!(
        scalar(
            member,
            "SELECT count(*) FROM secure_aside_rows WHERE image IS NULL AND lookup IS NOT NULL"
        )
        .await,
        2
    );
    let [copy] = <[_; 1]>::try_from(member.copies_set_aside().await.unwrap()).unwrap();
    let saved = member.rows_set_aside(&copy, None).await.unwrap();
    assert!(
        saved
            .iter()
            .all(|row| row.values.as_ref().and_then(|v| v.get("key")) != Some(&text("unchanged")))
    );
}

#[tokio::test]
async fn a_rival_seal_with_all_other_entries_held_here_saves_nothing() {
    let line = set_up(Setup {
        entries_each_holder_retains: 1,
        ..Setup::default()
    })
    .await;
    assert_eq!(entries_of_the_loser_in_items(&line, MEMBER).await, 1);
    line.only_listed_bases_count_for_the_holders().await;
    let member = line.at(MEMBER);
    import_checkpoint(
        &line.lineage,
        line.at(WINNER),
        member,
        &line.keys[MEMBER],
        line.items(),
    )
    .await;
    assert!(!line.lost_its_base(MEMBER).await);
    assert_eq!(rows_of_the_write(&line, MEMBER).await, 1);
    assert_eq!(
        scalar(member, "SELECT count(*) FROM secure_asides").await,
        0
    );
    assert_eq!(
        scalar(member, "SELECT count(*) FROM secure_aside_rows").await,
        0
    );
}
