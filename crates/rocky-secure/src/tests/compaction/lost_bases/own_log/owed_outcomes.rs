use super::*;

impl Devices {
    async fn reopen_possibly_restored(&mut self, device: usize) {
        self.replicas[device].take().unwrap().close().await;
        let config = self.lineage.config(3, &self.keys[device]);
        let config = crate::OpenConfig::from(config).possibly_restored();
        let path = self.dir.path().join("emptied.db");
        let replica = EncryptedReplica::open(&path, self.lineage.app(3), config);
        self.replicas[device] = Some(replica.await.unwrap());
    }
    pub(super) async fn pull_scope(&self, source: usize, target: usize, scope: ResourceScope) {
        let statements = crate::tests::all_tip_statements(self.at(source)).await;
        self.at(target)
            .receive_tip_statements(&statements)
            .await
            .unwrap();
        let key = &self.keys[target];
        let credentials = self.lineage.credentials(3, key);
        let tip = self.at(target).followed_tip().await;
        let admitted = self
            .at(source)
            .admit_peer(key.public_key(), &credentials, tip);
        admitted.await.unwrap();
        let mut after = None;
        loop {
            let frontier = self.at(target).frontier(scope).await.unwrap();
            let page = self.at(source).range_page(
                key.public_key(),
                &credentials,
                &frontier,
                after,
                MAX_SECURE_FRAME,
            );
            let page = page.await.unwrap();
            for status in self.at(target).receive_all(page.frames).await {
                status.unwrap();
            }
            after = page.next;
            if after.is_none() {
                return;
            }
        }
    }
    async fn report_frontier(&self, holder: usize, target: usize, scope: ResourceScope) {
        let key = &self.keys[holder];
        let credentials = self.lineage.credentials(3, key);
        let held = self.at(holder).frontier(scope).await.unwrap();
        self.at(target)
            .acknowledge_frontier(key.public_key(), &credentials, &held)
            .await
            .unwrap();
    }
    async fn owes_only_in_items(&mut self, (writes, owes, unseen): (usize, usize, usize)) {
        let [items, tags] = self.scopes();
        insert(self.at(unseen), "unseen", "arrives last").await;
        self.receive_by(&[unseen], (unseen, owes), items).await;
        let builds_on_unseen = session(self.at(owes)).await;
        let update = "UPDATE items SET title='own' WHERE key='unseen'";
        builds_on_unseen.run(update, vec![]).await.unwrap();
        self.receive_by(&[owes], (owes, writes), items).await;
        insert_over_two_tables(self.at(writes), "both").await;
        self.lose_store(owes).await;
        self.report_frontiers(writes, owes).await;
        self.receive_by(&[owes], (writes, owes), items).await;
        for scope in [items, tags] {
            self.receive_by(&[writes], (writes, owes), scope).await;
        }
        assert_eq!(self.records_in_log(owes, tags).await, 1);
        assert_eq!(self.records_in_log(owes, items).await, 0);
    }
    async fn owes_nothing_so_far(&self, device: usize) {
        let domain = self.lineage.domain;
        self.at(device).finalize_path(domain).await.unwrap();
        assert!(!self.at(device).owed_outcomes().await.any());
    }
}

async fn own_frames(devices: &Devices, device: usize) -> i64 {
    let node = devices.keys[device].public_key().to_hex();
    let own = format!("SELECT count(*) FROM secure_operations WHERE author=x'{node}'");
    scalar(devices.at(device), &own).await
}

async fn taken(replica: &Replica) {
    while replica.owed_outcomes().await.any() {
        rocky_platform::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_table_lost_after_a_clean_pass_still_leaves_its_outcome_owed() {
    let (writes, returns) = (0, 1);
    let devices = Devices::following_main(2).await;
    let [items, tags] = devices.scopes();
    insert(devices.at(returns), "own", "only a peer has it").await;
    insert_over_two_tables(devices.at(writes), "both").await;
    devices
        .receive_by(&[returns], (returns, writes), items)
        .await;
    devices.owes_nothing_so_far(returns).await;
    devices.at(returns).drop_local_history_for_test(items).await;
    for scope in [items, tags] {
        devices
            .receive_by(&[writes], (writes, returns), scope)
            .await;
    }
    assert_eq!(devices.records_in_log(returns, items).await, 0);
    devices
        .receive_by(&[returns], (writes, returns), items)
        .await;
    let domain = devices.lineage.domain;
    devices.at(returns).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(returns, items).await, 1);
}

#[tokio::test]
async fn a_table_proven_after_a_pass_that_waited_states_its_outcome() {
    let (seals, writes, unproven) = (0, 1, 2);
    let devices = Devices::following_main(3).await;
    let domain = devices.lineage.domain;
    let [items, tags] = devices.scopes();
    insert(devices.at(seals), "sealed", "one table").await;
    devices.meet(&[seals, writes, unproven]).await;
    devices.seal(seals).await;
    devices.meet(&[seals, writes, unproven]).await;
    devices.owes_nothing_so_far(unproven).await;
    devices
        .at(unproven)
        .drop_local_history_for_test(items)
        .await;
    insert_over_two_tables(devices.at(writes), "open").await;
    for scope in [items, tags] {
        devices
            .receive_by(&[writes], (writes, unproven), scope)
            .await;
    }
    devices.at(unproven).finalize_path(domain).await.unwrap();
    assert_eq!(devices.outcomes_missing_from(unproven, unproven).await, 1);
    devices.receive_by(&[seals], (seals, unproven), items).await;
    devices.at(unproven).finalize_path(domain).await.unwrap();
    assert_eq!(devices.status(unproven).await.waiting, None);
    assert_eq!(devices.outcomes_missing_from(unproven, unproven).await, 0);
}

#[tokio::test]
async fn an_outcome_decided_behind_an_unfollowed_schema_is_stated_after_the_switch() {
    let (announces, switches, writes) = (0, 1, 2);
    let mut devices = Devices {
        lineage: Lineage::new(),
        dir: Scratch::new().await,
        keys: (0..3).map(|_| PrivateKey::new()).collect(),
        replicas: Vec::new(),
    };
    for (device, key) in devices.keys.iter().enumerate() {
        let path = devices.dir.path().join(format!("d{device}.db"));
        let projection = Some(devices.lineage.projection(2));
        let replica = devices.lineage.open(&path, key, 2, projection).await;
        let replica = replica.unwrap();
        follow_main(&devices.lineage, &replica).await;
        devices.replicas.push(Some(replica));
    }
    devices.owes_nothing_so_far(switches).await;
    let statements = devices.lineage.publish(devices.at(announces), 3).await;
    let statements = statements.unwrap();
    let replica = devices.at(switches);
    replica.receive_tip_statements(&statements).await.unwrap();
    insert_over_two_tables(devices.at(writes), "left out").await;
    let key = &devices.keys[switches];
    let credentials = devices.lineage.credentials(2, key);
    let source = devices.at(writes);
    let tip = replica.followed_tip().await;
    source
        .admit_peer(key.public_key(), &credentials, tip)
        .await
        .unwrap();
    for scope in devices.scopes() {
        let frontier = replica.frontier(scope).await.unwrap();
        let page = source.range_page(
            key.public_key(),
            &credentials,
            &frontier,
            None,
            MAX_SECURE_FRAME,
        );
        for status in replica.receive_all(page.await.unwrap().frames).await {
            status.unwrap();
        }
    }
    assert_eq!(devices.outcomes_missing_from(switches, switches).await, 1);
    let config = devices.lineage.config(3, key);
    let followed = devices.lineage.follow(replica, config, 3, &statements);
    assert!(followed.await.unwrap());
    let domain = devices.lineage.domain;
    replica.finalize_path(domain).await.unwrap();
    assert_eq!(devices.outcomes_missing_from(switches, switches).await, 0);
}

#[tokio::test]
async fn a_seal_between_taking_and_stating_changes_no_outcome() {
    let (writes, returns) = (0, 1);
    let devices = Devices::owing_outcomes((writes, returns), 12).await;
    let domain = devices.lineage.domain;
    let replica = devices.at(returns);
    let pass = replica.finalize_path(domain);
    tokio::pin!(pass);
    tokio::select! {
        biased;
        () = taken(replica) => {},
        done = &mut pass => panic!("{done:?} before the seal"),
    }
    let sealed = seal(&devices.lineage, devices.at(writes)).await;
    devices.at(writes).finalize_path(domain).await.unwrap();
    let statements = crate::tests::all_tip_statements(devices.at(writes)).await;
    replica.receive_tip_statements(&statements).await.unwrap();
    replica.compact(domain, 0).await.unwrap();
    assert_eq!(
        devices.status(returns).await.finalized,
        Some(sealed.id().unwrap())
    );
    pass.await.unwrap();
    devices.meet(&[writes, returns]).await;
    let stated = own_frames(&devices, returns).await;
    devices.meet(&[writes, returns]).await;
    assert_eq!(own_frames(&devices, returns).await, stated);
    assert_eq!(devices.rows(writes).await, devices.rows(returns).await);
    for device in [writes, returns] {
        assert_eq!(devices.at(device).outcome_divergences().await.unwrap(), []);
        let alerts = devices.at(device).lane_alerts().await.unwrap();
        assert_eq!(alerts, crate::LaneAlerts::default());
    }
}

#[tokio::test]
async fn an_outcome_turned_over_between_taking_and_stating_is_stated_once() {
    let (writes, returns, first) = (0, 1, 2);
    let mut devices = Devices::following_main(3).await;
    let [items, tags] = devices.scopes();
    insert(devices.at(first), "shared", "first").await;
    insert(devices.at(writes), "earlier", "raises the clock").await;
    insert_over_two_tables(devices.at(writes), "shared").await;
    insert(devices.at(returns), "own", "only a peer has it").await;
    devices
        .receive_by(&[returns], (returns, writes), items)
        .await;
    devices.lose_store(returns).await;
    devices.report_frontiers(writes, returns).await;
    for scope in [items, tags] {
        devices
            .receive_by(&[writes], (writes, returns), scope)
            .await;
    }
    devices
        .receive_by(&[returns], (writes, returns), items)
        .await;
    let domain = devices.lineage.domain;
    let replica = devices.at(returns);
    let pass = replica.finalize_path(domain);
    tokio::pin!(pass);
    tokio::select! {
        biased;
        () = taken(replica) => {},
        done = &mut pass => panic!("{done:?} before the earlier write"),
    }
    devices.receive_by(&[first], (first, returns), items).await;
    let label = "SELECT label FROM tags WHERE key='shared'";
    assert!(select(replica, label).await.is_empty(), "turned over");
    let stated = own_frames(&devices, returns).await;
    pass.await.unwrap();
    assert_eq!(own_frames(&devices, returns).await, stated);
    assert_eq!(devices.outcomes_missing_from(returns, returns).await, 0);
}

#[tokio::test]
async fn a_partial_device_does_not_repeat_the_drop_it_follows() {
    let (first, both, only_tags) = (0, 1, 2);
    let mut devices = Devices::following_main(3).await;
    let [items, tags] = devices.scopes();
    insert(devices.at(first), "shared", "first").await;
    insert(devices.at(both), "earlier", "raises the clock").await;
    insert_over_two_tables(devices.at(both), "shared").await;
    devices.reopen_with_only_tags(only_tags).await;
    devices.receive_by(&[first], (first, both), items).await;
    devices.pull_scope(both, only_tags, tags).await;
    let keys = "SELECT key FROM tags";
    assert_eq!(select(devices.at(only_tags), keys).await.len(), 0);
    let stated = own_frames(&devices, only_tags).await;
    let domain = devices.lineage.domain;
    devices.at(only_tags).finalize_path(domain).await.unwrap();
    assert_eq!(own_frames(&devices, only_tags).await, stated);
}

#[tokio::test]
async fn a_transaction_of_a_removed_table_is_not_stated() {
    let (announces, switches, writes) = (0, 1, 2);
    let devices = Devices::following_main(3).await;
    let statements = devices.lineage.publish(devices.at(announces), 5).await;
    let statements = statements.unwrap();
    let replica = devices.at(switches);
    replica.receive_tip_statements(&statements).await.unwrap();
    insert_over_two_tables(devices.at(writes), "left out").await;
    for scope in devices.scopes() {
        devices
            .receive_by(&[writes], (writes, switches), scope)
            .await;
    }
    let key = &devices.keys[switches];
    let config = devices.lineage.config(5, key);
    let followed = devices.lineage.follow(replica, config, 5, &statements);
    assert!(followed.await.unwrap());
    let dropped = "SELECT count(*) FROM secure_replayed WHERE sealed=0 AND dropped='schema'";
    assert!(scalar(replica, dropped).await > 0);
    let domain = devices.lineage.domain;
    replica.finalize_path(domain).await.unwrap();
    assert_eq!(own_frames(&devices, switches).await, 0);
}

#[tokio::test]
async fn a_transaction_not_admitted_here_is_not_stated() {
    let (writes, learns) = (0, 1);
    let devices = Devices::following_main(2).await;
    insert_over_two_tables(devices.at(writes), "both").await;
    for scope in devices.scopes() {
        devices.receive_by(&[writes], (writes, learns), scope).await;
    }
    let stated = own_frames(&devices, learns).await;
    {
        let inner = devices
            .at(learns)
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        let as_a_replay_without_the_right_records_it =
            "UPDATE secure_replayed SET dropped='admission' WHERE members>1";
        let recorded = inner
            .conn
            .execute(as_a_replay_without_the_right_records_it, ())
            .await;
        recorded.unwrap();
    }
    let domain = devices.lineage.domain;
    devices.at(learns).finalize_path(domain).await.unwrap();
    assert_eq!(own_frames(&devices, learns).await, stated);
}

#[tokio::test]
async fn a_table_unproven_at_the_newest_seal_waits_with_an_age() {
    let (a, b) = (0, 1);
    let devices = Devices::following_main(2).await;
    let domain = devices.lineage.domain;
    let [items, _] = devices.scopes();
    insert(devices.at(a), "sealed", "one table").await;
    devices.meet(&[a, b]).await;
    devices.seal(a).await;
    devices.meet(&[a, b]).await;
    devices.at(b).drop_local_history_for_test(items).await;
    let begins = crate::now().unwrap() - 60;
    for time in [begins, begins + 30] {
        devices.at(b).finalize_path_at(domain, time).await.unwrap();
        let blockers = devices.at(b).blockers().await.unwrap();
        let since = blockers.iter().find_map(|blocker| blocker.since);
        assert_eq!(since, Some(begins), "{blockers:?}");
    }
}

#[tokio::test]
async fn a_table_it_only_reads_does_not_hold_back_an_owed_outcome() {
    let (writes, limited) = (0, 1);
    let raises_the_clock = 2;
    let mut devices = Devices::following_main(1).await;
    let [items, tags] = devices.scopes();
    devices.keys.push(PrivateKey::new());
    devices.replicas.push(None);
    devices.lineage.only_reads = Some((devices.keys[limited].public_key(), "tags"));
    devices.start(limited).await;
    follow_main(&devices.lineage, devices.at(limited)).await;
    devices.keys.push(PrivateKey::new());
    devices.replicas.push(None);
    devices.start(raises_the_clock).await;
    follow_main(&devices.lineage, devices.at(raises_the_clock)).await;
    for key in ["one", "two", "three"] {
        insert(devices.at(raises_the_clock), key, "raises the clock").await;
    }
    let raised = (raises_the_clock, limited);
    devices.receive_by(&[raises_the_clock], raised, items).await;
    insert(devices.at(limited), "own", "only a peer has it").await;
    devices
        .receive_by(&[limited], (limited, writes), items)
        .await;
    insert_over_two_tables(devices.at(writes), "owed").await;
    devices.lose_store(limited).await;
    devices.report_frontiers(writes, limited).await;
    devices.receive_by(&[raises_the_clock], raised, items).await;
    for scope in [items, tags] {
        devices
            .receive_by(&[writes], (writes, limited), scope)
            .await;
    }
    assert_eq!(devices.outcomes_missing_from(limited, limited).await, 1);
    devices.reopen_possibly_restored(limited).await;
    devices.report_frontier(writes, limited, items).await;
    devices
        .receive_by(&[limited], (writes, limited), items)
        .await;
    insert_over_two_tables(devices.at(writes), "fresh").await;
    for scope in [items, tags] {
        devices
            .receive_by(&[writes], (writes, limited), scope)
            .await;
    }
    assert_eq!(
        devices.outcomes_missing_from(limited, limited).await,
        1,
        "a new transaction is stated in the one log it may write"
    );
    let domain = devices.lineage.domain;
    devices.at(limited).finalize_path(domain).await.unwrap();
    assert_eq!(
        devices.outcomes_missing_from(limited, limited).await,
        0,
        "and so is the owed one"
    );
    assert!(
        !devices.at(limited).owed_outcomes().await.any(),
        "no pass waits for a log it never writes"
    );
}

#[tokio::test]
async fn an_outcome_that_a_seal_turns_over_is_stated_again() {
    let (both, seals, only_tags) = (0, 1, 2);
    let mut devices = Devices::following_main(3).await;
    let [items, tags] = devices.scopes();
    insert_over_two_tables(devices.at(both), "shared").await;
    for key in ["one", "two"] {
        insert(devices.at(seals), key, "raises the clock").await;
    }
    insert(devices.at(seals), "shared", "sealed without the other").await;
    devices.reopen_with_only_tags(only_tags).await;
    devices.receive_by(&[both], (both, only_tags), tags).await;
    devices.receive_by(&[seals], (seals, both), items).await;
    let label = "SELECT label FROM tags WHERE key='shared'";
    assert_eq!(select(devices.at(both), label).await.len(), 1);
    devices.owes_nothing_so_far(both).await;
    let sealed = devices.seal(seals).await;
    publish_seal(&devices.lineage, devices.at(both), sealed.clone()).await;
    let domain = devices.lineage.domain;
    for _ in 0..3 {
        devices.at(both).finalize_path(domain).await.unwrap();
    }
    assert_eq!(
        devices.status(both).await.finalized,
        Some(sealed.id().unwrap())
    );
    assert_eq!(
        select(devices.at(both), label).await.len(),
        0,
        "the sealed insert owns the key"
    );
    devices.pull_scope(both, only_tags, tags).await;
    assert_eq!(
        select(devices.at(only_tags), label).await.len(),
        0,
        "the partial device follows the new outcome"
    );
}

#[tokio::test]
async fn an_unproven_table_keeps_a_pass_from_taking_its_outcomes() {
    let (seals, writes, unproven) = (0, 1, 2);
    let devices = Devices::following_main(3).await;
    let domain = devices.lineage.domain;
    let [items, tags] = devices.scopes();
    insert(devices.at(seals), "sealed", "one table").await;
    devices.meet(&[seals, writes, unproven]).await;
    devices.seal(seals).await;
    devices.meet(&[seals, writes, unproven]).await;
    devices
        .at(unproven)
        .drop_local_history_for_test(items)
        .await;
    insert_over_two_tables(devices.at(writes), "open").await;
    for scope in [items, tags] {
        devices
            .receive_by(&[writes], (writes, unproven), scope)
            .await;
    }
    devices.at(unproven).finalize_path(domain).await.unwrap();
    assert_eq!(devices.outcomes_missing_from(unproven, unproven).await, 1);
    assert_eq!(devices.at(unproven).takes_owed_outcomes().await, 0);
    assert!(devices.at(unproven).owed_outcomes().await.any());
}

#[tokio::test]
async fn a_finalized_seal_is_reported_although_an_owed_outcome_fails() {
    let (writes, owes) = (0, 1);
    let devices = Devices::following_main(2).await;
    let [items, tags] = devices.scopes();
    let domain = devices.lineage.domain;
    insert(devices.at(writes), "sealed", "one table").await;
    let tip = devices.at(writes).followed_tip().await;
    let covered = devices.at(writes).seal_frontier(domain, false).await;
    let seal = sign_seal(&devices.lineage, tip, covered.unwrap());
    insert_over_two_tables(devices.at(writes), "open").await;
    let replica = devices.at(owes);
    replica.lose_node_author().await;
    for scope in [items, tags] {
        devices.receive_by(&[writes], (writes, owes), scope).await;
    }
    devices
        .execute(owes, "CREATE TRIGGER outcomes_fail BEFORE INSERT ON secure_outcomes BEGIN SELECT RAISE(ABORT,'this outcome fails'); END")
        .await;
    devices.signs_again(owes).await;
    publish_seal(&devices.lineage, replica, seal).await;
    assert_eq!(replica.finalize_arrived(domain).await.unwrap(), 1);
    replica.finalize_arrived(domain).await.unwrap_err();
    devices.execute(owes, "DROP TRIGGER outcomes_fail").await;
    replica.finalize_arrived(domain).await.unwrap();
    assert_eq!(devices.outcomes_missing_from(owes, owes).await, 0);
}

#[tokio::test]
async fn a_log_that_only_a_report_makes_ready_gets_its_outcomes() {
    let (writes, owes) = (0, 1);
    let mut devices = Devices::owing_outcomes((writes, owes), 3).await;
    let domain = devices.lineage.domain;
    let [items, _] = devices.scopes();
    devices.reopen_possibly_restored(owes).await;
    devices.at(owes).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(owes, items).await, 0);
    devices.report_frontiers(writes, owes).await;
    devices.at(owes).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(owes, items).await, 3);
}

#[tokio::test]
async fn an_owed_log_is_found_after_the_own_record_returned_first() {
    let (writes, owes, unseen) = (0, 1, 2);
    let mut devices = Devices::following_main(3).await;
    let domain = devices.lineage.domain;
    let [items, tags] = devices.scopes();
    devices.owes_only_in_items((writes, owes, unseen)).await;
    devices.receive_by(&[owes], (owes, writes), tags).await;

    devices.replicas[owes].take().unwrap().close().await;
    let key = &devices.keys[owes];
    let emptied_again = open(&devices.lineage, &devices.dir, "emptied again", key).await;
    follow_main(&devices.lineage, &emptied_again).await;
    devices.replicas[owes] = Some(emptied_again);
    devices.owes_nothing_so_far(owes).await;
    devices.report_frontiers(writes, owes).await;
    devices.receive_by(&[unseen], (unseen, owes), items).await;
    for author in [owes, writes] {
        for scope in [items, tags] {
            devices.receive_by(&[author], (writes, owes), scope).await;
        }
    }
    devices.at(owes).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(owes, items).await, 1);
    assert_eq!(devices.records_in_log(owes, tags).await, 1);
}

#[tokio::test]
async fn a_regained_write_right_leaves_no_log_without_the_outcome() {
    let (writes, limited) = (0, 1);
    let mut devices = Devices::following_main(2).await;
    let domain = devices.lineage.domain;
    let [items, tags] = devices.scopes();
    let reader = devices.keys[limited].clone();
    devices.lineage.only_reads = Some((reader.public_key(), "tags"));
    let narrowed = devices.lineage.credentials(3, &reader);
    let renewed = devices.at(limited).renew_credentials(narrowed).await;
    renewed.unwrap();
    insert_over_two_tables(devices.at(writes), "both").await;
    for scope in [items, tags] {
        devices
            .receive_by(&[writes], (writes, limited), scope)
            .await;
    }
    devices.owes_nothing_so_far(limited).await;
    assert_eq!(devices.records_in_log(limited, items).await, 1);
    assert_eq!(devices.records_in_log(limited, tags).await, 0);
    devices.lineage.only_reads = None;
    let full = devices.lineage.credentials(3, &reader);
    devices.at(limited).renew_credentials(full).await.unwrap();
    devices.at(limited).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(limited, items).await, 1);
    assert_eq!(devices.records_in_log(limited, tags).await, 1);
}

#[tokio::test]
async fn a_changed_signing_key_states_the_outcomes_again() {
    let (writes, changes) = (0, 1);
    let mut devices = Devices::following_main(2).await;
    let domain = devices.lineage.domain;
    insert_over_two_tables(devices.at(writes), "both").await;
    for scope in devices.scopes() {
        devices
            .receive_by(&[writes], (writes, changes), scope)
            .await;
    }
    devices.owes_nothing_so_far(changes).await;
    devices.keys[changes] = PrivateKey::new();
    devices.signs_again(changes).await;
    devices.at(changes).finalize_path(domain).await.unwrap();
    for log in devices.scopes() {
        assert_eq!(devices.records_in_log(changes, log).await, 1);
    }
}

#[tokio::test]
async fn a_log_that_lacks_an_unproven_outcome_does_not_count_as_complete() {
    let (writes, owes, unseen, seals) = (0, 1, 2, 3);
    let devices = Devices::following_main(4).await;
    let domain = devices.lineage.domain;
    let [items, tags] = devices.scopes();
    insert(devices.at(seals), "sealed", "one table").await;
    devices.meet(&[seals, writes, owes, unseen]).await;
    devices.seal(seals).await;
    devices.meet(&[seals, writes, owes, unseen]).await;
    insert(devices.at(unseen), "unseen", "arrives last").await;
    devices.receive_by(&[unseen], (unseen, owes), items).await;
    let builds_on_unseen = session(devices.at(owes)).await;
    let update = "UPDATE items SET title='own' WHERE key='unseen'";
    builds_on_unseen.run(update, vec![]).await.unwrap();
    devices.receive_by(&[owes], (owes, writes), items).await;
    devices.at(owes).drop_local_history_for_test(items).await;
    devices.receive_by(&[seals], (seals, owes), items).await;
    devices.receive_by(&[owes], (writes, owes), items).await;
    insert_over_two_tables(devices.at(writes), "both").await;
    for scope in [items, tags] {
        devices.receive_by(&[writes], (writes, owes), scope).await;
    }
    devices.at(owes).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(owes, tags).await, 1);
    assert_eq!(devices.records_in_log(owes, items).await, 0);

    devices.at(owes).drop_local_history_for_test(items).await;
    for (author, holder) in [(unseen, unseen), (owes, writes), (writes, writes)] {
        devices.receive_by(&[author], (holder, owes), items).await;
    }
    devices.at(owes).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(owes, items).await, 0);
    assert!(devices.at(owes).owed_outcomes().await.any());
    devices.receive_by(&[seals], (seals, owes), items).await;
    devices.at(owes).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(owes, items).await, 1);
    assert_eq!(devices.records_in_log(owes, tags).await, 1);
}
