use super::full_history::{seals_on, spent};
use super::listing::{contact_of, exchange, joined, owned, promote};
use super::retention::{cap_history, retain_by_default, schema_with_notes};
use super::*;
use crate::{Affinity, Column, Table};

const TABLES_PER_BATCH: usize = 8;
const OPERATIONS_WORTH_A_RELIEF_SEAL: u64 = 64;

async fn add_rows(
    node: &Node,
    table: &str,
    batch: &str,
    rows: usize,
    title: &str,
) -> Result<(), Failure> {
    let sql = node.sql_session(SqlOptions::default()).await?;
    sql.run("BEGIN", Vec::new()).await?;
    let insert = format!("INSERT INTO {table}(key,title) VALUES(?,?)");
    for row in 0..rows {
        let key = SqlValue::Text(format!("{batch} {row}"));
        sql.run(&insert, vec![key, SqlValue::Text(title.into())])
            .await?;
    }
    sql.commit(commitment("rocky.sdk.mutation.v1", batch.as_bytes()))
        .await?;
    Ok(())
}

async fn write_eight_intents_and_their_outcomes(node: &Node, batch: &str) -> Result<(), Failure> {
    let sql = node.sql_session(SqlOptions::default()).await?;
    sql.run("BEGIN", Vec::new()).await?;
    for table in 0..TABLES_PER_BATCH {
        let insert = format!("INSERT INTO items{table}(key,title) VALUES(?,'Milk')");
        sql.run(&insert, vec![SqlValue::Text(batch.into())]).await?;
    }
    sql.commit(commitment("rocky.sdk.mutation.v1", batch.as_bytes()))
        .await?;
    Ok(())
}

fn batched_schema() -> Result<Schema, Failure> {
    let table = |name| {
        Table::replayed(name)
            .column(Column::new("key", Affinity::Text).required())
            .column(Column::new("title", Affinity::Text).required())
            .primary_key(["key"])
    };
    let mut schema = Schema::builder("sync", 1).table(table(String::from("notes")));
    for index in 0..TABLES_PER_BATCH {
        schema = schema.table(table(format!("items{index}")));
    }
    Ok(schema.build()?)
}

async fn relief_waits(admin: &Node) -> Result<(), Failure> {
    for _ in 0..8 {
        admin.recover_locally().await?;
        if !admin.relief_is_worth_a_pass().await? {
            let usage = admin.replica.retention_usage().await?;
            assert!(usage.relief_due(), "{usage:?}");
            return Ok(());
        }
    }
    Err("relief never waits".into())
}

async fn fill_with_a_table_nobody_else_keeps(admin: &Node, other: &Node) -> Result<(), Failure> {
    for node in [admin, other] {
        retain_by_default(node).await?;
    }
    let more_copies_than_there_are = crate::RetentionPolicy {
        copies: 8,
        window: 256,
        ..Default::default()
    };
    let notes = admin.domain().scope_of("notes").ok_or("notes")?;
    admin
        .replica
        .set_retention_policy(notes, more_copies_than_there_are)
        .await?;
    let long = "x".repeat(8_000);
    for batch in 0..32 {
        add_rows(admin, "notes", &format!("note {batch}"), 10, &long).await?;
    }
    admin.seal_followed(admin.domain().scope).await?;
    both_hold_everything(admin, other).await?;
    cap_history(admin, |budgeted| budgeted * 4 / 3).await?;
    relief_waits(admin).await
}

async fn both_hold_everything(admin: &Node, other: &Node) -> Result<(), Failure> {
    let (peer, contact) = contact_of(other, admin).await?;
    for _ in 0..2 {
        exchange(other, (peer, &contact)).await?;
    }
    Ok(())
}

async fn unsealed(admin: &Node) -> Result<rocky_secure::NewlySealed, Failure> {
    Ok(admin.replica.newly_sealed(admin.domain().scope).await?)
}

async fn routine_makes_no_seal_due(admin: &Node) -> Result<(), Failure> {
    let before = seals_on(admin).await?;
    assert!(admin.seal_routinely().await.is_none());
    assert_eq!(seals_on(admin).await?, before);
    Ok(())
}

async fn short_link_closed(admin: &Node, other: &Node) -> Result<(), Failure> {
    let service = admin.current().ok_or("service")?;
    let peer = other.replica.node_key();
    for _ in 0..100_000 {
        if !service.live.registered(peer) {
            return Ok(());
        }
        tokio::task::yield_now().await;
    }
    Err("the incoming link never closed".into())
}

async fn recover_between_contacts(
    recovery: &mut (impl Future<Output = ()> + Unpin),
    seconds: u64,
) -> Result<(), Failure> {
    tokio::select! {
        () = recovery => Err("recovery stopped".into()),
        () = tokio::time::sleep(Duration::from_secs(seconds)) => Ok(()),
    }
}

#[tokio::test]
async fn an_inbound_only_admin_seals_routinely_once_per_short_contact() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _clock = rocky_platform::entropy::simulation::seed(99);
            tokio::time::pause();
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (admin, _key) =
                owned(&root.path().join("admin"), &hub, &Schema::parse(SCHEMA)?).await?;
            admin.follow_main().await?;
            let member = enrolled(
                &root.path().join("member"),
                &hub,
                "member",
                Some((&admin, crate::Access::Full)),
            )
            .await?;
            joined(&member, &admin).await?;
            let (peer, contact) = contact_of(&member, &admin).await?;
            let mut recovery = Box::pin(admin.clone().drive_recovery());
            recover_between_contacts(&mut recovery, 3).await?;
            let before = seals_on(&admin).await?;
            let batch = crate::RoutineSealing::DEFAULT_TRANSACTIONS.get();
            let registry = admin.replica.unsealed_replayed_transactions().await?;
            assert_eq!(
                registry, 1,
                "redeeming the invitation wrote the issuer registry"
            );
            for key in registry..batch - 1 {
                add_numbered(&admin, key as i64).await?;
            }
            assert_eq!(unsealed(&admin).await?.transactions, batch - 1);
            exchange(&member, (peer, &contact)).await?;
            short_link_closed(&admin, &member).await?;
            recover_between_contacts(&mut recovery, 3).await?;
            assert_eq!(seals_on(&admin).await?, before);
            add_numbered(&admin, batch as i64).await?;
            assert!(!admin.replica.retention_usage().await?.relief_due());
            assert_eq!(unsealed(&admin).await?.transactions, batch);
            recover_between_contacts(&mut recovery, 3).await?;
            assert_eq!(
                seals_on(&admin).await?,
                before,
                "the first contact was consumed"
            );
            exchange(&member, (peer, &contact)).await?;
            short_link_closed(&admin, &member).await?;
            assert_eq!(
                seals_on(&admin).await?,
                before,
                "the link must finish before recovery runs"
            );
            recover_between_contacts(&mut recovery, 3).await?;
            assert_eq!(
                seals_on(&admin).await?,
                before + 1,
                "an inbound exchange triggers routine sealing"
            );
            drop(recovery);
            admin.detach().await;
            member.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_admin_full_of_a_kept_table_seals_what_relief_can_free_of_the_others()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _wall_clock_follows_tokio_time = rocky_platform::entropy::simulation::seed(98);
            tokio::time::pause();
            let root = tempfile::tempdir()?;
            let (admin, other) = manual_pair(root.path(), &batched_schema()?).await?;

            let quiet = spent(admin.relief_is_worth_a_pass()).await?;
            println!("full-admin quiet event, nothing unsealed: {quiet:?}");
            for batch in 0..3 {
                write_eight_intents_and_their_outcomes(&admin, &format!("first {batch}")).await?;
            }
            assert_eq!(unsealed(&admin).await?.operations, 48);
            assert!(!admin.relief_is_worth_a_pass().await?);
            let quiet = spent(admin.relief_is_worth_a_pass()).await?;
            println!("full-admin quiet event, 48 operations unsealed: {quiet:?}");

            let before = seals_on(&admin).await?;
            let mut recovery = Box::pin(admin.clone().drive_recovery());
            recover_between_contacts(&mut recovery, 600).await?;
            assert_eq!(seals_on(&admin).await?, before, "48 operations are too few");

            let mut batches = 0;
            let refused = loop {
                match write_eight_intents_and_their_outcomes(
                    &admin,
                    &format!("until full {batches}"),
                )
                .await
                {
                    Ok(()) => batches += 1,
                    Err(refused) => break refused,
                }
            };
            assert_eq!(
                crate::Error::from_failure(&refused).kind(),
                &crate::ErrorKind::HistoryFull
            );
            let sealable = unsealed(&admin).await?;
            println!("full-admin at the limit: {sealable:?}");
            assert!(sealable.operations >= OPERATIONS_WORTH_A_RELIEF_SEAL);
            assert!(sealable.transactions < 128);
            assert!(sealable.bytes < admin.replica.retention_usage().await?.hard_bytes / 4);
            routine_makes_no_seal_due(&admin).await?;
            relief_waits(&admin).await?;
            assert_eq!(
                seals_on(&admin).await?,
                before,
                "no contact before the exchange"
            );
            let quiet = spent(admin.relief_is_worth_a_pass()).await?;
            println!("full-admin quiet event, write refused without contact: {quiet:?}");
            both_hold_everything(&admin, &other).await?;
            short_link_closed(&admin, &other).await?;
            assert_eq!(
                seals_on(&admin).await?,
                before,
                "the link must finish before recovery runs"
            );

            recover_between_contacts(&mut recovery, 3).await?;
            assert_eq!(
                seals_on(&admin).await?,
                before + 1,
                "a short incoming exchange is contact"
            );
            let mut accepted = false;
            for attempt in 0..8 {
                if write_eight_intents_and_their_outcomes(&admin, &format!("again {attempt}"))
                    .await
                    .is_ok()
                {
                    accepted = true;
                    break;
                }
                both_hold_everything(&admin, &other).await?;
                short_link_closed(&admin, &other).await?;
                recover_between_contacts(&mut recovery, 3).await?;
            }
            let seals = seals_on(&admin).await? - before;
            println!("full-admin accepted={accepted} seals={seals}");
            assert!(accepted, "a relief seal frees what the other device holds");
            assert_eq!(seals, 1);

            recover_between_contacts(&mut recovery, 60).await?;
            let attempts = admin.replica.lock_measurements().relief_attempts();
            let statements = rocky_storage::sqlite::statements();
            recover_between_contacts(&mut recovery, 600).await?;
            let statements = rocky_storage::sqlite::statements() - statements;
            println!("full-admin statements in ten quiet minutes: {statements}");
            assert_eq!(
                admin.replica.lock_measurements().relief_attempts(),
                attempts
            );
            assert_eq!(statements, 0, "no pass runs while nothing happens");
            assert_eq!(seals_on(&admin).await? - before, 1);
            drop(recovery);
            admin.detach().await;
            other.detach().await;
            Ok(())
        })
        .await
}

async fn manual_pair(
    root: &std::path::Path,
    schema: &Schema,
) -> Result<(Arc<Node>, Arc<Node>), Failure> {
    let hub = Arc::new(Hub::default());
    let (admin, _key) = owned(&root.join("admin"), &hub, schema).await?;
    admin.follow_main().await?;
    let invited = Some((&admin, crate::Access::Full));
    let other = enrolled_schema(&root.join("other"), &hub, "other", invited, schema).await?;
    joined(&other, &admin).await?;
    change_driven::targets(&admin, std::slice::from_ref(&other)).await?;
    fill_with_a_table_nobody_else_keeps(&admin, &other).await?;
    assert_eq!(admin.sync_mode(), crate::SyncMode::Manual);
    is_linked_to(&admin, other.replica.node_key(), false).await?;
    Ok((admin, other))
}

async fn refuse_next_write(admin: &Node) -> Result<(), Failure> {
    let refused = add_rows(admin, "notes", "refused", 1, "full")
        .await
        .err()
        .ok_or("the history should be full")?;
    assert_eq!(
        crate::Error::from_failure(&refused).kind(),
        &crate::ErrorKind::HistoryFull
    );
    assert!(admin.replica.retention_usage().await?.relief_requested);
    Ok(())
}

#[tokio::test]
async fn a_full_admin_seals_after_its_own_short_sync() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let (admin, other) = manual_pair(root.path(), &batched_schema()?).await?;
            let retained = admin.replica.retained_bytes().await?;
            for batch in 0..4 {
                write_eight_intents_and_their_outcomes(&admin, &format!("item {batch}")).await?;
            }
            let count = unsealed(&admin).await?;
            assert_eq!((count.transactions, count.operations), (4, 64));
            assert_eq!(
                count.bytes,
                admin.replica.retained_bytes().await? - retained
            );
            let limit = cap_history(&admin, |bytes| bytes * 8 / 7).await?;
            assert!(count.bytes < limit / 4);
            refuse_next_write(&admin).await?;
            let before = seals_on(&admin).await?;
            relief_waits(&admin).await?;
            assert_eq!(
                seals_on(&admin).await?,
                before,
                "the previous contact has ended"
            );
            admin.sync_once().await?;
            assert_eq!(
                seals_on(&admin).await?,
                before + 1,
                "a short sync is contact"
            );
            both_hold_everything(&admin, &other).await?;
            relief_waits(&admin).await?;
            write_eight_intents_and_their_outcomes(&admin, "fits").await?;
            assert_eq!(seals_on(&admin).await?, before + 1);
            admin.detach().await;
            other.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn large_writes_need_one_relief_seal_after_a_refusal_even_below_64_operations()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let (admin, other) = manual_pair(root.path(), &schema_with_notes()?).await?;
            let before = seals_on(&admin).await?;
            let long = "x".repeat(8_000);
            for batch in 0..4 {
                add_rows(&admin, "notes", &format!("large {batch}"), 10, &long).await?;
            }
            let count = unsealed(&admin).await?;
            let limit = cap_history(&admin, |bytes| bytes * 8 / 7).await?;
            assert_eq!(count.operations, 4);
            assert!(count.bytes >= limit.div_ceil(16) && count.bytes < limit / 4);
            admin.sync_once().await?;
            assert_eq!(seals_on(&admin).await?, before, "no refusal yet");
            refuse_next_write(&admin).await?;
            admin.sync_once().await?;
            assert_eq!(
                seals_on(&admin).await?,
                before + 1,
                "large writes deserve relief"
            );
            for _ in 0..3 {
                refuse_next_write(&admin).await?;
                admin.sync_once().await?;
                assert_eq!(seals_on(&admin).await?, before + 1, "nothing new to cover");
            }
            admin.detach().await;
            other.detach().await;
            Ok(())
        })
        .await
}

async fn is_linked_to(node: &Node, peer: PublicKey, linked: bool) -> Result<(), Failure> {
    for _ in 0..100_000 {
        if node.current().is_some_and(|link| link.live.contains(peer)) == linked {
            return Ok(());
        }
        tokio::task::yield_now().await;
    }
    Err(format!("the live link never became {linked}").into())
}

#[tokio::test]
async fn relief_waiting_on_a_lower_admin_seals_once_only_a_member_is_linked() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let schema = batched_schema()?;
            let (owner, key) = owned(&root.path().join("owner"), &hub, &schema).await?;
            owner.follow_main().await?;
            let invited = || Some((&owner, crate::Access::Full));
            let path = root.path().join("second");
            let second = enrolled_schema(&path, &hub, "second", invited(), &schema).await?;
            promote(&owner, &key, &second).await?;
            joined(&second, &owner).await?;
            let path = root.path().join("member");
            let member = enrolled_schema(&path, &hub, "member", invited(), &schema).await?;
            for (node, peer) in [(&owner, &second), (&second, &owner)] {
                change_driven::targets(node, std::slice::from_ref(peer)).await?;
                let peer = peer.replica.node_key();
                node.configure(|settings| {
                    settings.regard_as_issuers(&[peer].into());
                    Ok(())
                })
                .await?;
            }
            let (higher, lower) = if owner.replica.node_key() > second.replica.node_key() {
                (&owner, &second)
            } else {
                (&second, &owner)
            };
            fill_with_a_table_nobody_else_keeps(higher, lower).await?;
            joined(&member, higher).await?;
            change_driven::targets(higher, std::slice::from_ref(&member)).await?;
            change_driven::targets(&member, std::slice::from_ref(higher)).await?;
            for node in [higher, lower, &member] {
                enable(node).await?;
            }
            for peer in [lower, &member] {
                is_linked_to(higher, peer.replica.node_key(), true).await?;
            }
            for node in [higher, lower, &member] {
                node.automatic.store(false, Ordering::SeqCst);
            }
            relief_waits(higher).await?;
            for batch in 0..5 {
                write_eight_intents_and_their_outcomes(higher, &format!("item {batch}")).await?;
            }
            assert!(unsealed(higher).await?.operations >= OPERATIONS_WORTH_A_RELIEF_SEAL);
            routine_makes_no_seal_due(higher).await?;
            is_linked_to(higher, lower.replica.node_key(), true).await?;
            relief_waits(higher).await?;
            let before = seals_on(higher).await?;

            lower.detach().await;
            is_linked_to(higher, lower.replica.node_key(), false).await?;
            is_linked_to(higher, member.replica.node_key(), true).await?;
            assert_eq!(
                member.replica.followed_tip().await,
                higher.replica.followed_tip().await
            );
            assert!(
                higher.relief_is_worth_a_pass().await?,
                "the seal is now up to this device"
            );
            higher.recover_locally().await?;
            assert_eq!(seals_on(higher).await?, before + 1);
            relief_waits(higher).await?;
            assert_eq!(seals_on(higher).await?, before + 1);
            higher.detach().await;
            member.detach().await;
            Ok(())
        })
        .await
}
