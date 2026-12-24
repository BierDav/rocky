use super::*;

async fn insert_over_two_tables(replica: &Replica, key: &str) {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    for statement in [
        "INSERT INTO items(key,title) VALUES(?,'both')",
        "INSERT INTO tags(key,label) VALUES(?,'both')",
    ] {
        identity_insert(&sql, statement, vec![text(key)])
            .await
            .unwrap();
    }
    sql.run("COMMIT", vec![]).await.unwrap();
}

impl Devices {
    async fn owing_outcomes((writes, owes): (usize, usize), count: i64) -> Self {
        let mut devices = Self::following_main(2).await;
        let [items, tags] = devices.scopes();
        insert(devices.at(owes), "own", "only a peer has it").await;
        for number in 0..count {
            insert_over_two_tables(devices.at(writes), &number.to_string()).await;
        }
        devices.receive_by(&[owes], (owes, writes), items).await;
        devices.lose_store(owes).await;
        devices.report_frontiers(writes, owes).await;
        for scope in [items, tags] {
            devices.receive_by(&[writes], (writes, owes), scope).await;
        }
        devices.receive_by(&[owes], (writes, owes), items).await;
        assert_eq!(devices.records_in_log(owes, tags).await, count);
        assert_eq!(devices.records_in_log(owes, items).await, 0);
        devices
    }
    async fn execute(&self, device: usize, sql: &str) {
        let inner = self
            .at(device)
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        inner.conn.execute(sql, ()).await.unwrap();
    }
    async fn signs_again(&self, device: usize) {
        let key = self.keys[device].clone();
        let credentials = self.lineage.credentials(3, &key);
        self.at(device)
            .select_line_node_unchecked(crate::LineNode { credentials, key })
            .await
            .unwrap();
    }
    async fn rolls_back_to_an_older_copy(&mut self, device: usize, witness: usize) {
        let [items, _] = self.scopes();
        self.replicas[device].take().unwrap().close().await;
        for suffix in ["", "-wal"] {
            let store = |name: &str| self.dir.path().join(format!("{name}.db{suffix}"));
            let current = store(&format!("d{device}"));
            if rocky_platform::fs::exists(&current) {
                rocky_platform::fs::copy(current, store("older")).unwrap();
            }
        }
        self.start(device).await;
        for key in ["later", "and later"] {
            insert(self.at(device), key, "not in the older copy").await;
        }
        self.receive_by(&[device], (device, witness), items).await;
        self.replicas[device].take().unwrap().close().await;
        let older = open(&self.lineage, &self.dir, "older", &self.keys[device]).await;
        self.replicas[device] = Some(older);
        self.report_frontiers(witness, device).await;
        let alerts = self.at(device).lane_alerts().await.unwrap();
        assert_eq!(alerts.superseded.len(), 1);
    }
}

#[tokio::test]
async fn a_retired_store_still_reads_an_earlier_write_behind_a_known_transaction() {
    let (witness, earlier, retired) = (0, 1, 2);
    let mut devices = Devices::following_main(3).await;
    let [items, tags] = devices.scopes();
    insert(devices.at(earlier), "earlier", "arrives late").await;
    insert_over_two_tables(devices.at(retired), "known").await;
    for scope in [items, tags] {
        devices
            .receive_by(&[retired], (retired, witness), scope)
            .await;
    }
    devices.rolls_back_to_an_older_copy(retired, witness).await;
    devices
        .receive_by(&[earlier], (earlier, retired), items)
        .await;
    let read = titles(devices.at(retired)).await;
    assert!(read.iter().any(|row| row[0] == text("earlier")), "{read:?}");
}

#[tokio::test]
async fn a_retired_store_reads_a_new_transaction_and_owes_no_outcome_for_it() {
    let (writes, retired) = (0, 1);
    let mut devices = Devices::following_main(2).await;
    let scopes = devices.scopes();
    insert(devices.at(retired), "own", "known").await;
    devices
        .receive_by(&[retired], (retired, writes), scopes[0])
        .await;
    devices.rolls_back_to_an_older_copy(retired, writes).await;
    insert_over_two_tables(devices.at(writes), "new").await;
    for scope in scopes {
        devices
            .receive_by(&[retired, writes], (writes, retired), scope)
            .await;
    }
    let label = "SELECT label FROM tags WHERE key='new'";
    assert_eq!(
        select(devices.at(retired), label).await,
        vec![vec![text("both")]]
    );
    let domain = devices.lineage.domain;
    devices.at(retired).finalize_path(domain).await.unwrap();
    let owes = devices.at(retired).owed_outcomes().await;
    assert!(!owes.any());
}

#[tokio::test]
async fn a_seal_finalized_while_the_own_log_returns_is_stated_once_it_is_back() {
    let (writes, returns) = (0, 1);
    let mut devices = Devices::following_main(2).await;
    let [items, tags] = devices.scopes();
    insert_over_two_tables(devices.at(writes), "sealed").await;
    let tip = devices.at(writes).followed_tip().await;
    let domain = devices.lineage.domain;
    let without_own = devices.at(writes).seal_frontier(domain, false).await;
    let covering = sign_seal(&devices.lineage, tip, without_own.unwrap());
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
    for device in [writes, returns] {
        publish_seal(&devices.lineage, devices.at(device), covering.clone()).await;
    }
    let node = devices.keys[returns].public_key().to_hex();
    let stated = format!("SELECT count(*) FROM secure_seal_verdicts WHERE publisher=x'{node}'");
    let unstated_seals = "SELECT count(*) FROM secure_unstated_seals";
    devices.at(returns).finalize_path(domain).await.unwrap();
    let finalized = devices.status(returns).await.finalized;
    assert_eq!(finalized, Some(covering.id().unwrap()));
    assert_eq!(scalar(devices.at(returns), &stated).await, 0);
    assert_eq!(scalar(devices.at(returns), unstated_seals).await, 1);
    devices.at(writes).finalize_path(domain).await.unwrap();
    devices.pull(writes, returns).await;
    assert_eq!(scalar(devices.at(returns), unstated_seals).await, 0);
    assert!(scalar(devices.at(returns), &stated).await > 0);
}

#[tokio::test]
async fn a_verdict_known_before_its_seal_finalizes_waits_for_the_own_log() {
    let (writes, uncovered, returns) = (0, 1, 2);
    let mut devices = Devices::following_main(3).await;
    let [_, tags] = devices.scopes();
    let tag = "INSERT INTO tags(key,label) VALUES(?,'one table')";
    insert_over_two_tables(devices.at(writes), "waits for a full holder").await;
    let inserts = session(devices.at(uncovered)).await;
    identity_insert(&inserts, tag, vec![text("uncovered")])
        .await
        .unwrap();
    devices
        .receive_by(&[uncovered], (uncovered, writes), tags)
        .await;
    insert_over_two_tables(devices.at(writes), "builds on the uncovered insert").await;
    let tip = devices.at(writes).followed_tip().await;
    let domain = devices.lineage.domain;
    let through_its_last_tags_frame = AuthorMark {
        author: crate::writer::writer(&devices.keys[writes].public_key()),
        sequence: 6,
    };
    let seal = sign_seal(&devices.lineage, tip, vec![through_its_last_tags_frame]);
    let writes_own = session(devices.at(returns)).await;
    identity_insert(&writes_own, tag, vec![text("only a peer has it")])
        .await
        .unwrap();
    devices
        .receive_by(&[returns], (returns, writes), tags)
        .await;
    devices.replicas[returns].take().unwrap().close().await;
    let key = &devices.keys[returns];
    let path = devices.dir.path().join("lost.db");
    let partial = devices.lineage.open_scoped(&path, key, false, &["tags"]);
    let partial = partial.await.unwrap();
    follow_main(&devices.lineage, &partial).await;
    devices.replicas[returns] = Some(partial);
    devices.report_frontiers(writes, returns).await;
    for author in [uncovered, writes] {
        devices.receive_by(&[author], (author, returns), tags).await;
    }
    for device in [writes, returns] {
        publish_seal(&devices.lineage, devices.at(device), seal.clone()).await;
    }
    let node = devices.keys[returns].public_key().to_hex();
    let stated = format!("SELECT count(*) FROM secure_seal_verdicts WHERE publisher=x'{node}'");
    devices.at(returns).finalize_path(domain).await.unwrap();
    devices.fetch_placements(writes, returns).await;
    let waiting = devices.status(returns).await.waiting.unwrap();
    assert!(
        waiting.starts_with(crate::replica::VERDICT_WAITS),
        "{waiting}"
    );
    assert_eq!(scalar(devices.at(returns), &stated).await, 0);
    devices
        .receive_by(&[returns], (writes, returns), tags)
        .await;
    devices.at(returns).finalize_path(domain).await.unwrap();
    assert_eq!(scalar(devices.at(returns), &stated).await, 1);
}

#[tokio::test]
async fn an_outcome_that_cannot_be_stated_holds_back_no_other() {
    let (writes, returns) = (0, 1);
    let devices = Devices::owing_outcomes((writes, returns), 3).await;
    let [items, _] = devices.scopes();
    let first = "(SELECT MIN(txn) FROM secure_replayed WHERE members>1)";
    let fails = format!(
        "CREATE TRIGGER one_outcome_fails BEFORE INSERT ON secure_outcomes WHEN NEW.txn={first} BEGIN SELECT RAISE(ABORT,'this outcome fails'); END"
    );
    devices.execute(returns, &fails).await;
    let domain = devices.lineage.domain;
    let failed = devices.at(returns).finalize_path(domain).await.unwrap_err();
    assert!(
        failed.to_string().contains("this outcome fails"),
        "{failed}"
    );
    assert_eq!(devices.records_in_log(returns, items).await, 2);
    devices
        .execute(returns, "DROP TRIGGER one_outcome_fails")
        .await;
    devices.at(returns).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(returns, items).await, 3);
}

#[tokio::test]
async fn a_full_history_still_states_what_a_seal_decided() {
    let (seals, full) = (0, 1);
    let devices = Devices::following_main(2).await;
    devices
        .append(seals, &["items", "tags"], "<common>", "common")
        .await;
    devices.meet(&[seals, full]).await;
    let held = devices.at(full).retained_bytes().await.unwrap();
    let limits = crate::RetentionLimits {
        hard_bytes: held as usize,
        ..Default::default()
    };
    devices.at(full).set_retention_limits(limits).await.unwrap();
    seal(&devices.lineage, devices.at(full)).await;
    let domain = devices.lineage.domain;
    devices.at(full).finalize_path(domain).await.unwrap();
    let stated = "SELECT count(*) FROM secure_seal_verdicts";
    assert!(scalar(devices.at(full), stated).await > 0);
}

#[tokio::test]
async fn an_outcome_decided_before_its_table_is_proven_is_stated_afterwards() {
    let (writes, unproven) = (0, 1);
    let devices = Devices::following_main(2).await;
    let domain = devices.lineage.domain;
    let [items, _] = devices.scopes();
    insert(devices.at(writes), "sealed", "one table").await;
    devices.pull(writes, unproven).await;
    devices.seal(writes).await;
    devices.pull(writes, unproven).await;
    devices
        .at(unproven)
        .drop_local_history_for_test(items)
        .await;
    insert_over_two_tables(devices.at(writes), "open").await;
    devices.pull(writes, unproven).await;
    devices.at(unproven).finalize_path(domain).await.unwrap();
    assert_eq!(devices.status(unproven).await.waiting, None);
    assert_eq!(devices.transactions(unproven).await.len(), 2);
    assert_eq!(devices.outcomes_missing_from(unproven, unproven).await, 0);
}

#[tokio::test]
async fn an_outcome_decided_without_a_signing_key_is_stated_once_there_is_one() {
    let (writes, signs_later) = (0, 1);
    let devices = Devices::following_main(2).await;
    let domain = devices.lineage.domain;
    let replica = devices.at(signs_later);
    replica.finalize_path(domain).await.unwrap();
    replica.lose_node_author().await;
    insert_over_two_tables(devices.at(writes), "new").await;
    for scope in devices.scopes() {
        devices
            .receive_by(&[writes], (writes, signs_later), scope)
            .await;
    }
    replica.finalize_path(domain).await.unwrap();
    assert_eq!(
        devices
            .outcomes_missing_from(signs_later, signs_later)
            .await,
        1
    );
    devices.signs_again(signs_later).await;
    replica.finalize_path(domain).await.unwrap();
    assert_eq!(
        devices
            .outcomes_missing_from(signs_later, signs_later)
            .await,
        0
    );
}

#[tokio::test]
async fn a_dropped_pass_still_owes_the_outcomes_it_took() {
    let (writes, owes) = (0, 1);
    let devices = Devices::owing_outcomes((writes, owes), 3).await;
    let [items, _] = devices.scopes();
    let domain = devices.lineage.domain;
    let still_owes = devices.at(owes).owed_outcomes().await;
    let mut pass = Box::pin(devices.at(owes).finalize_path(domain));
    while still_owes.any() {
        let polled = std::future::poll_fn(|context| {
            std::task::Poll::Ready(pass.as_mut().poll(context).is_ready())
        });
        assert!(
            !polled.await,
            "the pass gives way after it took the outcomes"
        );
        rocky_platform::task::yield_now().await;
    }
    drop(pass);
    assert_eq!(devices.records_in_log(owes, items).await, 0);
    devices.at(owes).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(owes, items).await, 3);
}

#[tokio::test]
async fn a_failed_flush_leaves_the_outcomes_of_later_steps_owed() {
    let (writes, owes) = (0, 1);
    let more_than_one_step = 9;
    let devices = Devices::owing_outcomes((writes, owes), more_than_one_step).await;
    let [items, _] = devices.scopes();
    let domain = devices.lineage.domain;
    devices.at(owes).fail_flushes(1).await;
    devices.at(owes).finalize_path(domain).await.unwrap_err();
    assert_eq!(devices.records_in_log(owes, items).await, 8);
    devices.at(owes).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(owes, items).await, 9);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WhileOneLogWaits {
    Nothing,
    Restarts,
    TheDecisionChanges,
    TheDecisionChangesFromWhatBothLogsState,
}

async fn a_waiting_log_holds_back_only_its_own_record(meanwhile: WhileOneLogWaits) {
    let (writes_both, returns, only_tags, writes_first, writes_unseen) = (0, 1, 2, 3, 4);
    let mut devices = Devices::following_main(5).await;
    let domain = devices.lineage.domain;
    let [items, tags] = devices.scopes();
    devices
        .append(writes_first, &["items"], "<first>", "shared")
        .await;
    devices
        .append(writes_both, &["items", "tags"], "<both>", "shared")
        .await;
    let stated_before = meanwhile == WhileOneLogWaits::TheDecisionChangesFromWhatBothLogsState;
    if stated_before {
        devices.pull(writes_both, returns).await;
    }
    let its_log = if stated_before {
        vec![items, tags]
    } else {
        vec![items]
    };
    insert(devices.at(writes_unseen), "unseen", "arrives last").await;
    devices.pull(writes_unseen, returns).await;
    let builds_on_unseen = session(devices.at(returns)).await;
    let update = "UPDATE items SET title='own' WHERE key='unseen'";
    builds_on_unseen.run(update, vec![]).await.unwrap();
    for scope in &its_log {
        devices
            .receive_by(&[returns], (returns, writes_both), *scope)
            .await;
    }
    devices.reopen_with_only_tags(only_tags).await;
    devices
        .receive_by(&[writes_both], (writes_both, only_tags), tags)
        .await;
    devices.lose_store(returns).await;
    devices.report_frontiers(writes_both, returns).await;
    for scope in its_log {
        devices
            .receive_by(&[returns], (writes_both, returns), scope)
            .await;
    }

    let changes = stated_before || meanwhile == WhileOneLogWaits::TheDecisionChanges;
    let in_items = i64::from(stated_before);
    if !changes {
        devices
            .receive_by(&[writes_first], (writes_first, returns), items)
            .await;
    }
    for scope in [items, tags] {
        devices
            .receive_by(&[writes_both], (writes_both, returns), scope)
            .await;
    }
    assert_eq!(devices.records_in_log(returns, tags).await, 1);
    if changes {
        devices
            .receive_by(&[writes_first], (writes_first, returns), items)
            .await;
        assert_eq!(devices.records_in_log(returns, tags).await, 2);
    }
    let in_tags = 1 + i64::from(changes);
    assert_eq!(devices.records_in_log(returns, items).await, in_items);
    let read_tags = "SELECT key FROM tags";
    assert_eq!(select(devices.at(only_tags), read_tags).await.len(), 1);
    devices
        .receive_by(&[returns], (returns, only_tags), tags)
        .await;
    assert!(
        select(devices.at(only_tags), read_tags).await.is_empty(),
        "{meanwhile:?}: the partial device drops its row while the own write waits"
    );

    if meanwhile == WhileOneLogWaits::Restarts {
        devices.at(returns).finalize_path(domain).await.unwrap();
        devices.replicas[returns].take().unwrap().close().await;
        let key = &devices.keys[returns];
        let restarted = open(&devices.lineage, &devices.dir, "emptied", key).await;
        devices.replicas[returns] = Some(restarted);
    }
    devices.at(returns).finalize_path(domain).await.unwrap();
    assert_eq!(devices.records_in_log(returns, items).await, in_items);
    devices
        .receive_by(&[writes_unseen], (writes_unseen, returns), items)
        .await;
    for pass in 0..3 {
        devices.at(returns).finalize_path(domain).await.unwrap();
        for (log, records) in [(items, in_items + 1), (tags, in_tags)] {
            assert_eq!(
                devices.records_in_log(returns, log).await,
                records,
                "{meanwhile:?}: pass {pass}"
            );
        }
    }
    assert!(!devices.at(returns).owed_outcomes().await.any());
}

#[tokio::test]
async fn an_outcome_reaches_a_ready_log_while_another_waits() {
    a_waiting_log_holds_back_only_its_own_record(WhileOneLogWaits::Nothing).await;
}

#[tokio::test]
async fn a_log_that_waited_through_a_restart_still_gets_its_outcome() {
    a_waiting_log_holds_back_only_its_own_record(WhileOneLogWaits::Restarts).await;
}

#[tokio::test]
async fn a_log_that_waited_gets_only_the_newest_decision() {
    a_waiting_log_holds_back_only_its_own_record(WhileOneLogWaits::TheDecisionChanges).await;
}

#[tokio::test]
async fn a_log_that_waited_with_the_opposite_outcome_is_corrected() {
    a_waiting_log_holds_back_only_its_own_record(
        WhileOneLogWaits::TheDecisionChangesFromWhatBothLogsState,
    )
    .await;
}
