use super::*;

const AFTER_THE_SEAL: &str = "UPDATE items SET title=title||'<after the seal>' WHERE key='a'";

#[derive(Clone, Copy, PartialEq, Eq)]
enum LateDevice {
    FinalizesLate,
    ImportsTheBase,
}

async fn a_write_no_seal_decided_about_stays(late: LateDevice) {
    let mut world = World::with_two_rows_in_each_table().await;
    let left_out = "UPDATE items SET title=title||'<left out>' WHERE key='b'";
    world.run(PLAIN, left_out).await;
    let covered = "UPDATE tags SET label=label||'<covered>' WHERE key='b'";
    world.run(SEALER, covered).await;
    let covered = world.newest(SEALER, "tags").await;
    let unseen = |device| {
        if device == IMPORTER {
            vec![covered]
        } else {
            vec![]
        }
    };
    for device in 0..DEVICES {
        world.give(device, &unseen(device)).await;
    }
    let mut first = world.devices.contents(SEALER).await;
    first.advances = world.devices.without(&first.advances, PLAIN);
    world.publish(first).await;
    for device in 0..DEVICES {
        world.finalize(device).await;
    }
    world.run(REMOVED, AFTER_THE_SEAL).await;
    for device in READERS {
        world.give(device, &unseen(device)).await;
    }
    assert!(world.waiting(IMPORTER).await.is_some());
    let accepted = vec![text("a"), text("+<after the seal>")];
    assert!(world.rows(IMPORTER).await.contains(&accepted));
    world.remove_the_removed().await;

    if late == LateDevice::ImportsTheBase {
        world.import(SEALER, IMPORTER).await;
    }
    world.give(IMPORTER, &[]).await;
    world.finalize(IMPORTER).await;
    let rows = world.everyone_reads_the_same().await;
    assert!(rows.contains(&accepted), "{rows:?}");
    world.settle(&[]).await;
    world.seal(&[]).await;
    assert_eq!(world.everyone_reads_the_same().await, rows);
}

#[tokio::test]
async fn a_late_finalization_keeps_a_write_no_seal_decided_about() {
    a_write_no_seal_decided_about_stays(LateDevice::FinalizesLate).await;
}

#[tokio::test]
async fn an_import_keeps_a_write_no_seal_decided_about() {
    a_write_no_seal_decided_about_stays(LateDevice::ImportsTheBase).await;
}

#[tokio::test]
async fn a_rebuild_after_a_removal_keeps_the_covered_writes() {
    let mut world = World::with_two_rows_in_each_table().await;
    world.run(REMOVED, AFTER_THE_SEAL).await;
    world.settle(&[]).await;
    world.seal(&[]).await;
    world.remove_the_removed().await;
    let before = world.everyone_reads_the_same().await;
    assert!(before.contains(&vec![text("a"), text("+<after the seal>")]));
    for device in READERS {
        {
            let class = crate::replica::Class::Background;
            let inner = world.replica(device).inner.lock(class).await;
            let without_images = "DELETE FROM secure_replayed_seals";
            inner.conn.execute(without_images, ()).await.unwrap();
        }
        for table in TABLES {
            let scope = world.devices.lineage.scope(table);
            let marked = world.replica(device).mark_rederive_for_test(scope).await;
            marked.unwrap();
        }
        world.replica(device).rederive().await.unwrap();
    }
    assert_eq!(world.everyone_reads_the_same().await, before);
}

#[tokio::test]
async fn a_device_that_only_has_the_header_of_an_abandoned_write_seals_like_the_others() {
    let mut world = World::with_two_rows_in_each_table().await;
    let gap = world.add(ACTIVE, "tags", "gap", "arrives later").await;
    let behind = "UPDATE items SET title=title||'<active>' WHERE key='a'";
    world.run(ACTIVE, behind).await;
    let left_out = world.newest(ACTIVE, "items").await;
    world.give_all_but(&[gap, left_out]).await;
    world.give(REMOVED, &[gap]).await;
    let authors = crate::wire::MAX_PREVIOUS;
    let plain = &world.devices.keys[PLAIN];
    crowd_out_older_heads(&world.devices.lineage, world.replica(PLAIN), plain, authors).await;
    world.capture(PLAIN).await;
    let lost = world.add(REMOVED, "tags", "gone", "nobody has this").await;
    let edit = "UPDATE items SET title=title||'<removed>' WHERE key='a'";
    world.run(REMOVED, edit).await;
    let abandoned = world.newest(REMOVED, "items").await;
    for device in READERS {
        let withheld = if device == IMPORTER {
            [gap, lost, abandoned]
        } else {
            [gap, lost, lost]
        };
        world.give(device, &withheld).await;
    }
    let edit = "UPDATE items SET title=title||'<plain>' WHERE key='a'";
    world.run(PLAIN, edit).await;
    let on_top = &world.frames.last().unwrap().frame;
    let names = |written: usize| {
        let named = &on_top.operation_ref().unwrap().header.previous;
        named.contains(&world.frames[written].frame.id().unwrap())
    };
    assert!(names(abandoned) && !names(left_out));
    let on_top_hash = on_top.id().unwrap();
    world.remove_the_removed().await;
    world.settle(&[gap, lost, abandoned]).await;
    let kept = "SELECT COUNT(*) FROM secure_revoked_heads";
    assert_eq!(scalar(world.replica(IMPORTER), kept).await, 1);
    world.seal(&[gap, lost, abandoned]).await;

    let finalized = world.finalized_writes(PLAIN).await;
    let on_top = SqlValue::Blob(on_top_hash.as_bytes().to_vec());
    assert!(
        finalized.contains(&vec![on_top]),
        "the edit on top is final"
    );
    for device in READERS {
        let found = world.finalized_writes(device).await;
        assert_eq!(found, finalized, "device {device}");
    }
    world.settle(&[lost, abandoned]).await;
    world.seal(&[lost, abandoned]).await;
    world.everyone_reads_the_same().await;
}

#[tokio::test]
async fn a_removed_authors_write_on_a_losing_line_holds_nothing_back() {
    let mut world = World::with_two_rows_in_each_table().await;
    let unlike = "UPDATE items SET title=title||'<plain>' WHERE key='b'";
    world.run(PLAIN, unlike).await;
    world.give_all_but(&[]).await;
    let tip = world.replica(SEALER).followed_tip().await;
    let everything = world.devices.contents(SEALER).await;
    let mut less = everything.clone();
    less.advances = world.devices.without(&less.advances, PLAIN);
    let rivals = [everything, less].map(|contents| {
        let seal = compaction::sign_contents(&world.devices.lineage, tip, contents);
        let next = seal.successor().unwrap().unwrap();
        let bookmark = bookmark(&world.devices.lineage, Some(tip), next);
        (next, [TipStatement::Seal(seal), bookmark])
    });
    for (_, seal) in &rivals {
        let received = world.replica(ACTIVE).receive_tip_statements(seal).await;
        received.unwrap();
    }
    let winner = world.replica(ACTIVE).followed_tip().await;
    let (won, beaten): (Vec<_>, Vec<_>) = rivals.iter().partition(|(next, _)| *next == winner);
    for (_, seal) in &beaten {
        for device in [SEALER, REMOVED, PLAIN, IMPORTER] {
            let received = world.replica(device).receive_tip_statements(seal).await;
            received.unwrap();
            world.finalize(device).await;
        }
    }
    let lost = world.add(REMOVED, "tags", "gone", "nobody has this").await;
    world.run(REMOVED, AFTER_THE_SEAL).await;
    world.give(PLAIN, &[lost]).await;
    let above = "UPDATE items SET title=title||'<above>' WHERE key='a'";
    world.run(PLAIN, above).await;
    world.give_all_but(&[lost]).await;
    for (_, seal) in &won {
        for device in [SEALER, REMOVED, PLAIN, IMPORTER] {
            let received = world.replica(device).receive_tip_statements(seal).await;
            received.unwrap();
        }
    }
    world.settle(&[lost]).await;
    world.remove_the_removed().await;
    world.settle(&[lost]).await;
    world.seal(&[lost]).await;
    let another = "UPDATE items SET title=title||'<another>' WHERE key='a'";
    world.run(PLAIN, another).await;
    world.settle(&[lost]).await;
    world.seal(&[lost]).await;

    world.everyone_reads_the_same().await;
    world.nothing_is_held_back().await;
}

#[tokio::test]
async fn a_write_is_marked_as_applied_before_only_while_it_waits() {
    let world = World::with_two_rows_in_each_table().await;
    let marked = "SELECT COUNT(*) FROM secure_applied_before";
    let one = "(SELECT MIN(hash) FROM secure_operations)";
    let waits = format!("UPDATE secure_operations SET status='pending' WHERE hash={one}");
    let applies = format!("UPDATE secure_operations SET status='applied' WHERE hash={one}");
    let goes = format!("DELETE FROM secure_operations WHERE hash={one}");
    for (change, expected) in [(&waits, 1), (&applies, 0), (&waits, 1), (&goes, 0)] {
        {
            let class = crate::replica::Class::Background;
            let inner = world.replica(PLAIN).inner.lock(class).await;
            inner.conn.execute(change, ()).await.unwrap();
        }
        assert_eq!(
            scalar(world.replica(PLAIN), marked).await,
            expected,
            "{change}"
        );
    }
}
