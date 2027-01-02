use super::*;
use crate::{
    Partition, SqlValue,
    node::{Interrupted, Interruption, Step},
};

const DAY: Duration = Duration::from_secs(86400);
const TWO_TABLES_AND_A_LIST: &str = r#"{"application":"simulation","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true}],"primary_key":["key"]},{"name":"notes","class":"replayed","columns":[{"name":"key","type":"text","not_null":true}],"primary_key":["key"]},{"name":"parts","class":"replayed","columns":[{"name":"list","type":"text","not_null":true},{"name":"key","type":"text","not_null":true}],"primary_key":["list","key"],"partition_by":["list"],"partition_group":"list"}],"roles":[{"name":"items_only","tables":[{"table":"items","access":"read"}]}]}"#;

#[derive(Clone, Copy, Debug)]
enum By {
    ChangingTheMode,
    Detaching,
}

impl Household {
    async fn reader_drops_its_pass(
        &self,
        by: By,
        before: Step,
        after_as_many: usize,
    ) -> Result<(), Failure> {
        let reached = Arc::new(tokio::sync::Notify::new());
        self.reader_node()?.interrupt(Interruption {
            before,
            after_as_many,
            how: Interrupted::PassIsDropped(reached.clone()),
        });
        let reader = self.reader.database()?;
        reader.set_sync(SyncMode::Live).await?;
        tokio::time::timeout(Duration::from_secs(600), reached.notified()).await?;
        self.reader_reaches(&[]);
        match by {
            By::ChangingTheMode => reader.set_sync(SyncMode::Manual).await?,
            By::Detaching => reader.detach().await?,
        }
        Ok(())
    }
    async fn reader_has_the_writes_of_both_tables(&self) -> Result<(), Failure> {
        self.second_replaces_the_key_and_writes().await?;
        self.second_writes_a_note().await?;
        self.reader_gets_the_writes_from_the_relay().await;
        self.reader_reaches(&["second"]);
        Ok(())
    }
    async fn assert_the_reader_reads_both_tables(&self) -> Result<(), Failure> {
        assert_eq!(self.reader.keys().await?, NEW);
        assert_eq!(self.notes_of_the_reader().await?, 1);
        Ok(())
    }
    fn second_node(&self) -> Result<Arc<crate::node::Node>, Failure> {
        let running = self.second.running.as_ref().ok_or("not running")?;
        Ok(running.node.upgrade().ok_or("closed")?)
    }
}

#[tokio::test(start_paused = true)]
async fn a_dropped_pass_leaves_no_saved_table_key_uninstalled() -> Result<(), Failure> {
    for (by, before, after_as_many) in [
        (By::ChangingTheMode, Step::Credentials, 0),
        (By::ChangingTheMode, Step::TableKey, 0),
        (By::ChangingTheMode, Step::TableKey, 1),
        (By::Detaching, Step::TableKey, 1),
    ] {
        for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
            let root = tempfile::tempdir()?;
            let household = Household::whose_admins_are_apart(root.path(), TWO_TABLES).await?;
            household.reader_has_the_writes_of_both_tables().await?;
            household
                .reader_drops_its_pass(by, before, after_as_many)
                .await?;
            rounds(&[&household.reader]).await;
            household.assert_the_reader_reads_both_tables().await?;
            household.close().await
        })
        .await
        .map_err(|error| format!("{by:?} {before:?} {after_as_many}: {error}"))?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_key_whose_writes_failed_to_settle_keeps_no_other_key_out() -> Result<(), Failure> {
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), TWO_TABLES).await?;
        household.reader_has_the_writes_of_both_tables().await?;
        let node = household.reader_node()?;
        node.interrupt(Interruption {
            before: Step::TableKey,
            after_as_many: 0,
            how: Interrupted::SettlingFails,
        });
        let _ = household.reader.sync().await;
        assert!(!node.still_to_interrupt());
        drop(node);
        household.reader_reaches(&[]);
        rounds(&[&household.reader]).await;
        household.assert_the_reader_reads_both_tables().await?;
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_dropped_pass_leaves_no_saved_key_of_a_list_uninstalled() -> Result<(), Failure> {
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), SCHEMA).await?;
        let list = Partition::new("list", vec![SqlValue::Text("fresh".into())]);
        let admin = household.second.database()?;
        admin.create_partition(&list).await?;
        rounds(&[&household.second, &household.relay, &household.reader]).await;
        household.second_replaces_the_key_and_writes().await?;
        household.second.write_part("fresh", "part", 1).await?;
        household.reader_gets_the_writes_from_the_relay().await;
        household.reader_reaches(&["second"]);
        household
            .reader_drops_its_pass(By::ChangingTheMode, Step::TableKey, 0)
            .await?;
        rounds(&[&household.reader]).await;
        assert_eq!(household.reader.keys().await?, NEW);
        let reader = household.reader.database()?;
        let parts = reader.query("SELECT key FROM parts", Vec::new()).await?;
        assert_eq!(parts.collect().await?.len(), 1);
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_renewal_saved_by_a_dropped_pass_counts_without_an_admin() -> Result<(), Failure> {
    const LIFETIME: Duration = Duration::from_secs(crate::enrollment::DEFAULT_TTL);
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), SCHEMA).await?;
        household.reader.write("new", 1).await?;
        simulation::pass(LIFETIME / 2 + DAY);
        household
            .reader_drops_its_pass(By::ChangingTheMode, Step::Credentials, 0)
            .await?;
        rounds(&[&household.reader]).await;
        simulation::pass(LIFETIME / 2);
        assert_eq!(household.reader.keys().await?, NEW);
        household.reader.write("newer", 2).await?;
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_logged_out_device_gets_no_saved_key_back() -> Result<(), Failure> {
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..2], async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), TWO_TABLES).await?;
        let node = household.reader_node()?;
        assert_eq!(node.table_keys_installed().await, 2);
        let secrets = household.reader.secrets();
        let reader = household.reader.database()?;
        reader.logout(crate::Logout::KeepData).await?;
        household.reader.keep_secrets(&secrets)?;
        node.install_saved_keys().await;
        assert_eq!(node.table_keys_installed().await, 0);
        drop(node);
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn an_opening_pass_that_runs_out_of_time_installs_its_saved_keys() -> Result<(), Failure> {
    use crate::transport::Connector as _;
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), TWO_TABLES).await?;
        household.reader_has_the_writes_of_both_tables().await?;
        household.reader.database()?.detach().await?;
        let node = household.reader_node()?;
        node.interrupt(Interruption {
            before: Step::TableKey,
            after_as_many: 1,
            how: Interrupted::PassIsDropped(Arc::new(tokio::sync::Notify::new())),
        });
        let transport = household
            .hub
            .connector("reader")
            .start(false, [0; 32])
            .await?;
        node.meet_while_opening(transport.transport.clone()).await;
        transport.transport.close().await;
        assert!(!node.still_to_interrupt());
        drop(node);
        household.reader_reaches(&[]);
        household.assert_the_reader_reads_both_tables().await?;
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_dropped_renewal_adds_the_new_table_to_sync_without_reopening() -> Result<(), Failure> {
    const LIFETIME: Duration = Duration::from_secs(crate::enrollment::DEFAULT_TTL);
    for before in [Step::Credentials, Step::TableKey] {
        for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
            let root = tempfile::tempdir()?;
            let role = Access::Role(crate::RoleName::from_static("items_only"));
            let household = Household::with_reader_access(root.path(), TWO_TABLES, role).await?;
            let reader = household.reader_node()?;
            assert_eq!(reader.app_scopes().len(), 1);
            let person = household.reader.database()?.me().await?.person;
            household.reader_reaches(&[]);
            household
                .second
                .database()?
                .set_access(person, Access::Full)
                .await?;
            household.second_writes_a_note().await?;
            rounds(&[&household.relay]).await;
            simulation::pass(LIFETIME / 2 + DAY);
            household.reader_reaches(&["second"]);
            household
                .reader_drops_its_pass(By::ChangingTheMode, before, 0)
                .await?;
            assert_eq!(reader.table_keys_installed().await, 2);
            assert_eq!(reader.app_scopes().len(), 2);
            drop(reader);
            rounds(&[&household.reader]).await;
            assert_eq!(household.notes_of_the_reader().await?, 1);
            household.close().await
        })
        .await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_saved_list_key_is_current_before_any_write_needs_it() -> Result<(), Failure> {
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), SCHEMA).await?;
        let list = Partition::new("list", vec![SqlValue::Text("fresh".into())]);
        household.second.database()?.create_partition(&list).await?;
        rounds(&[&household.second, &household.relay, &household.reader]).await;
        let reader = household.reader_node()?;
        let domain = reader.domain();
        let before = reader.settings_snapshot().await.partitions(&domain)?;
        assert_eq!(before.len(), 1);
        household.second_replaces_the_key_and_writes().await?;
        household.reader_gets_the_writes_from_the_relay().await;
        household.reader_reaches(&["second"]);
        household
            .reader_drops_its_pass(By::ChangingTheMode, Step::TableKey, 0)
            .await?;
        assert_eq!(household.reader.keys().await?, NEW);
        assert!(reader.replica.awaited_keys().await?.is_empty());
        let after = reader.settings_snapshot().await.partitions(&domain)?;
        let current = after[0].record.current().ok_or("no saved list key")?;
        assert_ne!(before[0].record.current(), Some(current));
        let saved = after[0]
            .members
            .iter()
            .map(|member| (member.scope, current))
            .collect();
        assert!(reader.replica.uninstalled_keys(saved).await.is_empty());
        drop(reader);
        household.reader.write_part("fresh", "part", 1).await?;
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn logout_purges_the_directory_after_a_pass_was_interrupted() -> Result<(), Failure> {
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let mut household = Household::whose_admins_are_apart(root.path(), TWO_TABLES).await?;
        household.reader_has_the_writes_of_both_tables().await?;
        household
            .reader_drops_its_pass(By::ChangingTheMode, Step::TableKey, 1)
            .await?;
        let directory = &household.reader.directory;
        assert!(directory.is_dir());
        household
            .reader
            .database()?
            .logout(crate::Logout::PurgeOnClose)
            .await?;
        household.reader.close().await?;
        assert!(!household.reader.directory.exists());
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_new_list_before_repair_does_not_skip_attaching_widened_tables() -> Result<(), Failure> {
    const LIFETIME: Duration = Duration::from_secs(crate::enrollment::DEFAULT_TTL);
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let role = Access::Role(crate::RoleName::from_static("items_only"));
        let household =
            Household::with_reader_access(root.path(), TWO_TABLES_AND_A_LIST, role).await?;
        let reader = household.reader_node()?;
        assert_eq!(reader.app_scopes().len(), 1);
        let person = household.reader.database()?.me().await?.person;
        let reader_contact = household.reader.contact().await?;
        household
            .second
            .database()?
            .add_peer(&reader_contact)
            .await?;
        household.reader_reaches(&[]);
        household
            .second
            .database()?
            .set_access(person, Access::Full)
            .await?;
        household.second_writes_a_note().await?;
        rounds(&[&household.relay]).await;
        simulation::pass(LIFETIME / 2 + DAY);
        household.reader_reaches(&["second"]);
        reader.interrupt(Interruption {
            before: Step::TableKey,
            after_as_many: 0,
            how: Interrupted::SettlingFails,
        });
        assert!(household.reader.database()?.renew().await.is_err());
        assert!(!reader.still_to_interrupt());
        assert_eq!(reader.app_scopes().len(), 1);
        assert!(household.notes_of_the_reader().await.is_err());
        let list = Partition::new("list", vec![SqlValue::Text("fresh".into())]);
        household.second.database()?.create_partition(&list).await?;
        household.second.sync().await?;
        assert_eq!(reader.app_scopes().len(), 4);
        assert!(household.notes_of_the_reader().await.is_err());
        drop(reader);
        household.reader_reaches(&[]);
        rounds(&[&household.reader]).await;
        assert_eq!(household.notes_of_the_reader().await?, 1);
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_list_saved_during_exposure_rotation_stays_pending_for_repair() -> Result<(), Failure> {
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), SCHEMA).await?;
        simulation::pass(Duration::from_secs(60));
        let second = household.second_node()?;
        let reached = Arc::new(tokio::sync::Notify::new());
        let resume = Arc::new(tokio::sync::Notify::new());
        second.interrupt(Interruption {
            before: Step::ExposureRotation,
            after_as_many: 0,
            how: Interrupted::Paused {
                reached: reached.clone(),
                resume: resume.clone(),
            },
        });
        let admin = household.second.database()?.clone();
        let renew = tokio::task::spawn_local(async move { admin.renew().await });
        tokio::time::timeout(Duration::from_secs(600), reached.notified()).await?;
        let list = Partition::new("list", vec![SqlValue::Text("fresh".into())]);
        second.interrupt(Interruption {
            before: Step::ListKey,
            after_as_many: 0,
            how: Interrupted::Fail,
        });
        assert!(
            household
                .second
                .database()?
                .create_partition(&list)
                .await
                .is_err()
        );
        assert!(!second.still_to_interrupt());
        let domain = second.domain();
        let saved: std::collections::BTreeSet<_> = second
            .settings_snapshot()
            .await
            .partitions(&domain)?
            .into_iter()
            .flat_map(|partition| {
                let current = partition.record.current();
                partition
                    .members
                    .into_iter()
                    .filter_map(move |member| Some((member.scope, current?)))
            })
            .collect();
        assert_eq!(saved.len(), 1);
        let held = second.replica.held_key_epochs().await;
        assert!(saved.iter().all(|key| !held.contains(key)));
        resume.notify_one();
        renew.await??;
        rounds(&[&household.second]).await;
        let held = second.replica.held_key_epochs().await;
        assert!(saved.iter().all(|key| held.contains(key)));
        drop(second);
        household.second.write_part("fresh", "part", 1).await?;
        household.close().await
    })
    .await
}
