use super::*;

mod handed_positions;
mod kept_below_a_base;
mod last_copy;
mod own_log;
mod safe_seal;
mod split_transaction;
mod stored_reports;
mod unknown_verdicts;

const NEVER_COMPACTS: usize = 3;
const DEVICES: usize = 4;
const PAIRS: usize = 64;

struct Devices {
    lineage: Lineage,
    dir: Scratch,
    keys: Vec<PrivateKey>,
    replicas: Vec<Option<Replica>>,
}

impl Devices {
    async fn following_main(count: usize) -> Self {
        let mut devices = Self {
            lineage: Lineage::new(),
            dir: Scratch::new().await,
            keys: (0..count).map(|_| PrivateKey::new()).collect(),
            replicas: (0..count).map(|_| None).collect(),
        };
        for device in 0..count {
            devices.start(device).await;
            follow_main(&devices.lineage, devices.at(device)).await;
        }
        devices
    }
    fn scopes(&self) -> [ResourceScope; 2] {
        ["items", "tags"].map(|table| self.lineage.scope(table))
    }
    async fn start(&mut self, device: usize) {
        let name = format!("d{device}");
        let replica = open(&self.lineage, &self.dir, &name, &self.keys[device]).await;
        for scope in self.scopes() {
            let set = replica.set_retention_policy(scope, crate::RetentionPolicy::default());
            set.await.unwrap();
        }
        self.replicas[device] = Some(replica);
    }
    async fn restart(&mut self, device: usize) {
        self.replicas[device].take().unwrap().close().await;
        self.start(device).await;
    }
    fn at(&self, device: usize) -> &Replica {
        self.replicas[device].as_ref().unwrap()
    }
    async fn append(&self, device: usize, tables: &[&str], write: &str, key: &str) {
        let session = session(self.at(device)).await;
        session.run("BEGIN", vec![]).await.unwrap();
        for table in tables {
            let column = if *table == "items" { "title" } else { "label" };
            let statement = format!("INSERT INTO {table}(key,{column}) VALUES(?,?)");
            let values = vec![text(key), text(write)];
            let inserted = identity_insert(&session, &statement, values).await;
            if inserted.is_err() {
                session.run("ROLLBACK", vec![]).await.unwrap();
                return;
            }
            let statement = format!("UPDATE {table} SET {column}={column}||? WHERE key='common'");
            session.run(&statement, vec![text(write)]).await.unwrap();
        }
        session.run("COMMIT", vec![]).await.unwrap();
    }
    async fn rows(&self, device: usize) -> Vec<Vec<SqlValue>> {
        let mut rows = titles(self.at(device)).await;
        rows.extend(select(self.at(device), "SELECT key,label FROM tags ORDER BY key").await);
        rows
    }
    async fn seal(&self, device: usize) -> SignedSeal {
        let sealed = seal(&self.lineage, self.at(device)).await;
        self.at(device)
            .finalize_path(self.lineage.domain)
            .await
            .unwrap();
        sealed
    }
    async fn pull(&self, source: usize, target: usize) {
        self.try_pull(source, target).await.unwrap();
    }
    async fn try_pull(&self, source: usize, target: usize) -> Result<(), Error> {
        for (from, to) in [(source, target), (target, source)] {
            let statements = crate::tests::all_tip_statements(self.at(from)).await;
            self.at(to).receive_tip_statements(&statements).await?;
        }
        let key = &self.keys[target];
        let credentials = self.lineage.credentials(3, key);
        self.at(source)
            .admit_peer(
                key.public_key(),
                &credentials,
                self.at(target).followed_tip().await,
            )
            .await?;
        for _ in [
            "a transaction's first table",
            "and the tables it waited for",
        ] {
            for scope in self.scopes() {
                let mut after = None;
                loop {
                    let frontier = self.at(target).frontier(scope).await?;
                    let page = self
                        .at(source)
                        .range_page(
                            key.public_key(),
                            &credentials,
                            &frontier,
                            after,
                            MAX_SECURE_FRAME,
                        )
                        .await?;
                    for status in self.at(target).receive_voids(&page.voids).await {
                        status?;
                    }
                    for status in self.at(target).receive_all(page.frames).await {
                        status?;
                    }
                    after = page.next;
                    if after.is_none() {
                        break;
                    }
                }
            }
        }
        self.at(target).finalize_path(self.lineage.domain).await?;
        for scope in self.scopes() {
            let frontier = self.at(target).frontier(scope).await?;
            self.at(source)
                .acknowledge_frontier(key.public_key(), &credentials, &frontier)
                .await?;
        }
        Ok(())
    }
    async fn fetch_placements(&self, source: usize, target: usize) {
        let peer = self.keys[target].public_key();
        let credentials = self.lineage.credentials(3, &self.keys[target]);
        for request in self.at(target).wanted_placements().await.unwrap() {
            let page = self.at(source).placement_page(peer, &credentials, request);
            let page = page.await.unwrap();
            let received = self.at(target).receive_placements(request, page).await;
            received.unwrap();
        }
        let finalized = self.at(target).finalize_path(self.lineage.domain).await;
        finalized.unwrap();
    }
    async fn finish_replay(&self, source: usize, target: usize, scope: ResourceScope) {
        self.fetch_placements(source, target).await;
        let replica = self.at(target);
        replica.restored(scope).await.unwrap();
        let finished = replica.finish_seal_rebootstrap(self.lineage.domain).await;
        finished.unwrap();
    }
    async fn recover_with_peers(&self, recovering: &[usize], everyone: &[usize]) {
        for device in recovering {
            let replica = self.at(*device);
            let needs = replica.seal_rebootstraps(self.lineage.domain).await;
            for need in needs.unwrap() {
                let from_peers = need.replay == crate::FrameReplay::Peers;
                let replayed = replica.replay_at_seals(need.scope, from_peers).await;
                replayed.unwrap();
            }
        }
        self.meet(everyone).await;
        for device in recovering {
            for scope in self.scopes() {
                self.finish_replay(NEVER_COMPACTS, *device, scope).await;
            }
        }
        self.meet(everyone).await;
    }
    async fn meet(&self, devices: &[usize]) {
        for _ in ["what each one wrote", "what the others passed on"] {
            for source in devices {
                for target in devices.iter().filter(|target| *target != source) {
                    self.pull(*source, *target).await;
                }
            }
        }
    }
    async fn compact(&self, device: usize) -> crate::CompactReport {
        self.at(device)
            .compact(self.lineage.domain, 0)
            .await
            .unwrap()
    }
    async fn status(&self, device: usize) -> crate::CompactionStatus {
        self.at(device)
            .compaction_status(self.lineage.domain)
            .await
            .unwrap()
    }
    async fn transactions(&self, device: usize) -> Vec<rocky_core::Commitment> {
        let inner = self
            .at(device)
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        crate::storage::rows(&inner.conn, "SELECT DISTINCT txn FROM secure_replayed")
            .await
            .unwrap()
            .iter()
            .map(|row| match row.as_slice() {
                [SqlValue::Blob(txn)] => txn.as_slice().try_into().unwrap(),
                other => panic!("{other:?}"),
            })
            .collect()
    }
    async fn outcomes_missing_from(&self, stating: usize, observer: usize) -> i64 {
        let node = self.keys[stating].public_key().to_hex();
        let unstated = format!(
            "SELECT count(DISTINCT txn) FROM secure_replayed WHERE sealed=0 AND members>1 AND txn NOT IN (SELECT txn FROM secure_outcomes WHERE publisher=x'{node}')"
        );
        scalar(self.at(observer), &unstated).await
    }
    async fn records_in_log(&self, device: usize, log: ResourceScope) -> i64 {
        let node = self.keys[device].public_key().to_hex();
        let scope: String = encode(&log)
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let records = format!(
            "SELECT count(*) FROM secure_operations WHERE author=x'{node}' AND scope=x'{scope}' AND status='applied' AND hash NOT IN (SELECT hash FROM secure_replayed)"
        );
        scalar(self.at(device), &records).await
    }
    async fn receive_by(&self, authors: &[usize], pair: (usize, usize), scope: ResourceScope) {
        self.receive_first_by(usize::MAX, authors, pair, scope)
            .await;
    }
    async fn receive_first_by(
        &self,
        count: usize,
        authors: &[usize],
        (source, target): (usize, usize),
        scope: ResourceScope,
    ) {
        let key = &self.keys[target];
        let credentials = self.lineage.credentials(3, key);
        let tip = self.at(target).followed_tip().await;
        let admitted = self
            .at(source)
            .admit_peer(key.public_key(), &credentials, tip);
        admitted.await.unwrap();
        let frontier = self.at(target).frontier(scope).await.unwrap();
        let page = self.at(source).range_page(
            key.public_key(),
            &credentials,
            &frontier,
            None,
            MAX_SECURE_FRAME,
        );
        let mut frames = page.await.unwrap().frames;
        frames.retain(|frame| {
            let author = frame.operation_ref().unwrap().header.public_key;
            authors
                .iter()
                .any(|index| self.keys[*index].public_key() == author)
        });
        assert!(!frames.is_empty());
        frames.truncate(count);
        for status in self.at(target).receive_all(frames).await {
            status.unwrap();
        }
    }
    async fn lose_store(&mut self, device: usize) {
        self.replicas[device].take().unwrap().close().await;
        let emptied = open(&self.lineage, &self.dir, "emptied", &self.keys[device]).await;
        follow_main(&self.lineage, &emptied).await;
        self.replicas[device] = Some(emptied);
    }
    async fn reopen_with_only_tags(&mut self, device: usize) {
        let [items, _] = self.scopes();
        let mut config = self.lineage.config(3, &self.keys[device]);
        config.keys.retain(|key| key.scope != items);
        self.replicas[device].take().unwrap().close().await;
        let path = self.dir.path().join("only tags.db");
        let projection = Some(self.lineage.projection(3));
        let partial = self.lineage.open_with(&path, config, 3, projection);
        let partial = partial.await.unwrap();
        follow_main(&self.lineage, &partial).await;
        self.replicas[device] = Some(partial);
    }
    async fn report_frontiers(&self, holder: usize, target: usize) {
        let key = &self.keys[holder];
        let credentials = self.lineage.credentials(3, key);
        for scope in self.scopes() {
            let held = self.at(holder).frontier(scope).await.unwrap();
            self.at(target)
                .acknowledge_frontier(key.public_key(), &credentials, &held)
                .await
                .unwrap();
        }
    }
    async fn agree_with_the_one_that_never_compacts(&self, devices: &[usize], context: &str) {
        let expected = self.rows(NEVER_COMPACTS).await;
        let mut outcomes = Vec::new();
        for transaction in self.transactions(NEVER_COMPACTS).await {
            let outcome = self.at(NEVER_COMPACTS).transaction_outcome(transaction);
            outcomes.push((transaction, outcome.await.unwrap()));
        }
        let newest = self.status(NEVER_COMPACTS).await.finalized;
        for device in devices {
            let context = format!("{context}, device {device}");
            let status = self.status(*device).await;
            assert_eq!(status.rebootstrap, None, "{context}");
            assert_eq!(status.finalized, newest, "{context}");
            assert_eq!(self.rows(*device).await, expected, "{context}");
            for (transaction, outcome) in &outcomes {
                let known = self.at(*device).transaction_outcome(*transaction).await;
                if let Some(known) = known.unwrap() {
                    assert_eq!(Some(known), *outcome, "{context}");
                }
            }
        }
    }
}

#[tokio::test]
async fn a_table_is_proven_at_the_last_finalized_seal_while_a_newer_one_waits() {
    let (a, b, witness) = (0, 1, 2);
    let everyone = [a, b, witness];
    let devices = Devices::following_main(3).await;
    let domain = devices.lineage.domain;
    let tags = devices.lineage.scope("tags");
    for (table, key) in [("items", "common"), ("tags", "common"), ("tags", "second")] {
        devices.append(a, &[table], "<first>", key).await;
    }
    devices.meet(&everyone).await;
    devices.seal(a).await;
    devices.meet(&everyone).await;
    devices.compact(a).await;
    devices.append(a, &["items"], "<items>", "only items").await;
    devices.meet(&everyone).await;
    devices.seal(a).await;
    devices.meet(&everyone).await;

    for table in ["items", "tags"] {
        devices.append(a, &[table], "<late>", "not yet at b").await;
    }
    devices.seal(a).await;
    let statements = crate::tests::all_tip_statements(devices.at(a)).await;
    let told = devices.at(b).receive_tip_statements(&statements).await;
    told.unwrap();
    import_checkpoint(
        &devices.lineage,
        devices.at(a),
        devices.at(b),
        &devices.keys[b],
        tags,
    )
    .await;
    devices.at(b).finalize_path(domain).await.unwrap();
    assert_eq!(
        devices.at(b).seal_rebootstraps(domain).await.unwrap(),
        [],
        "a table with nothing new at the last seal needs no peer"
    );
    devices.meet(&everyone).await;
    assert_eq!(devices.rows(b).await, devices.rows(witness).await);
}

#[tokio::test]
async fn a_replay_from_peers_applies_no_write_twice() {
    let (a, b) = (0, 1);
    let everyone = [a, b];
    let devices = Devices::following_main(2).await;
    let tags = devices.lineage.scope("tags");
    devices.append(a, &["tags"], "<first>", "common").await;
    let session = session(devices.at(a)).await;
    let only_updates = "UPDATE tags SET label=label||'+' WHERE key='common'";
    session.run(only_updates, vec![]).await.unwrap();
    devices.meet(&everyone).await;
    devices.seal(a).await;
    devices.meet(&everyone).await;

    devices.at(b).replay_from_peers_for_test(tags).await;
    devices.pull(a, b).await;
    devices.finish_replay(a, b, tags).await;
    assert_eq!(devices.rows(b).await, devices.rows(a).await);
    for transaction in devices.transactions(a).await {
        let [ours, theirs] =
            [b, a].map(|device| devices.at(device).transaction_outcome(transaction));
        assert_eq!(ours.await.unwrap(), theirs.await.unwrap());
    }
}

#[tokio::test]
async fn a_replay_states_its_outcomes_once_its_own_log_is_back() {
    let (a, b, member) = (0, 1, 2);
    let everyone = [a, b, member, NEVER_COMPACTS];
    for _ in 0..PAIRS {
        let mut devices = Devices::following_main(DEVICES).await;
        let domain = devices.lineage.domain;
        let items = devices.lineage.scope("items");
        for table in ["items", "tags"] {
            devices.append(a, &[table], "<common>", "common").await;
        }
        devices
            .append(member, &["items"], "<member>", "own log")
            .await;
        devices.meet(&everyone).await;
        devices.seal(a).await;
        devices.meet(&everyone).await;
        assert!(devices.compact(member).await.pruned > 0);

        for table in ["items", "tags"] {
            devices.append(b, &[table], "<b>", "on the lost line").await;
        }
        let lost = devices.seal(b).await.id().unwrap();
        devices.at(b).compact(domain, 0).await.unwrap();
        devices.append(a, &["items"], "<a>", "on the path").await;
        if devices.seal(a).await.id().unwrap() > lost {
            continue;
        }
        crate::tests::exchange_graphs(devices.at(b), devices.at(member), domain).await;
        import_checkpoint(
            &devices.lineage,
            devices.at(b),
            devices.at(member),
            &devices.keys[member],
            items,
        )
        .await;
        devices
            .append(NEVER_COMPACTS, &["items", "tags"], "<both>", "unsealed")
            .await;
        devices.pull(NEVER_COMPACTS, member).await;
        devices.meet(&everyone).await;
        devices.restart(member).await;
        let needs = devices.at(member).seal_rebootstraps(domain).await.unwrap();
        let [need] = needs.as_slice() else {
            panic!("only the table with the imported base replays: {needs:?}");
        };
        assert_eq!(
            (need.scope, need.replay),
            (items, crate::FrameReplay::Peers)
        );
        devices
            .append(NEVER_COMPACTS, &["items", "tags"], "<both>", "meanwhile")
            .await;
        devices.recover_with_peers(&[b, member], &everyone).await;
        for observer in everyone {
            assert_eq!(
                devices.outcomes_missing_from(member, observer).await,
                0,
                "device {observer} learns what the replaying device decided"
            );
        }
        devices
            .agree_with_the_one_that_never_compacts(&everyone, "after the replay")
            .await;
        return;
    }
    unreachable!("half of all pairs rank either way");
}

#[tokio::test]
async fn a_seal_waits_for_the_rows_that_only_a_lost_base_covers() {
    let (a, b, member) = (0, 1, 2);
    let everyone = [a, b, member, NEVER_COMPACTS];
    for _ in 0..PAIRS {
        let devices = Devices::following_main(DEVICES).await;
        let domain = devices.lineage.domain;
        let items = devices.lineage.scope("items");
        devices
            .append(a, &["items", "tags"], "<common>", "common")
            .await;
        devices.meet(&everyone).await;
        devices.seal(a).await;
        devices.meet(&everyone).await;
        assert!(devices.compact(member).await.pruned > 0);

        devices
            .append(a, &["items"], "<a>", "shared by both lines")
            .await;
        devices.seal(a).await;
        for device in [b, member] {
            devices.pull(a, device).await;
        }
        devices
            .append(b, &["items"], "<b>", "on the lost line")
            .await;
        let lost = devices.seal(b).await.id().unwrap();
        devices.at(b).compact(domain, 0).await.unwrap();
        devices.append(a, &["items"], "<a>", "on the path").await;
        let winner = devices.seal(a).await.id().unwrap();
        if winner > lost {
            continue;
        }
        crate::tests::exchange_graphs(devices.at(b), devices.at(member), domain).await;
        import_checkpoint(
            &devices.lineage,
            devices.at(b),
            devices.at(member),
            &devices.keys[member],
            items,
        )
        .await;
        for device in everyone {
            let later = format!("later by {device}");
            devices.append(device, &["items"], "<later>", &later).await;
        }
        devices.meet(&everyone).await;
        assert_eq!(devices.status(a).await.finalized, Some(winner));
        assert_ne!(devices.status(member).await.finalized, Some(winner));
        let needs = devices.at(member).seal_rebootstraps(domain).await.unwrap();
        assert!(
            needs
                .iter()
                .any(|need| need.replay == crate::FrameReplay::Peers),
            "the rows of the lost base are only at peers"
        );
        devices.recover_with_peers(&[b, member], &everyone).await;
        devices
            .agree_with_the_one_that_never_compacts(&everyone, "after the replay")
            .await;
        return;
    }
    unreachable!("half of all pairs rank either way");
}

#[tokio::test]
async fn a_full_history_still_states_the_outcome_of_what_it_received() {
    let (a, b) = (0, 1);
    let everyone = [a, b];
    let devices = Devices::following_main(2).await;
    devices
        .append(a, &["items", "tags"], "<common>", "common")
        .await;
    devices.meet(&everyone).await;
    let before = devices.at(a).retained_bytes().await.unwrap();
    devices
        .append(a, &["items", "tags"], "<both>", "in both")
        .await;
    let received = devices.at(a).retained_bytes().await.unwrap() - before;
    let held = devices.at(b).retained_bytes().await.unwrap();
    let limits = crate::RetentionLimits {
        hard_bytes: (held + received) as usize,
        ..Default::default()
    };
    devices.at(b).set_retention_limits(limits).await.unwrap();
    let later_frames_wait_for_relief = devices.try_pull(a, b).await;
    assert!(matches!(
        later_frames_wait_for_relief,
        Ok(()) | Err(Error::HistoryFull)
    ));
    assert_eq!(devices.rows(b).await, devices.rows(a).await);
    let retained = devices.at(b).retained_bytes().await.unwrap();
    assert!(
        retained > held + received,
        "its own outcome record is stored"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BeforeItsLogReturns {
    Nothing,
    LosesOneTable,
    Restarts,
    ItsLogStatesTheOpposite,
    ItsWriteWaitsForAnother,
    FillsItsHistory,
}

async fn a_device_with_a_lost_store_states_what_it_decided(before: BeforeItsLogReturns) {
    let (writes_both, returns, only_tags, writes_first, writes_unseen) = (0, 1, 2, 3, 4);
    let mut devices = Devices::following_main(5).await;
    let [items, tags] = devices.scopes();
    devices
        .append(writes_first, &["items"], "<first>", "shared")
        .await;
    devices
        .append(writes_both, &["items", "tags"], "<both>", "shared")
        .await;
    if before == BeforeItsLogReturns::ItsLogStatesTheOpposite {
        devices.pull(writes_both, returns).await;
        assert_eq!(devices.outcomes_missing_from(returns, returns).await, 0);
    }
    if before == BeforeItsLogReturns::ItsWriteWaitsForAnother {
        devices
            .append(writes_unseen, &["items"], "<unseen>", "unseen")
            .await;
        devices.pull(writes_unseen, returns).await;
    }
    devices
        .append(returns, &["items"], "<later>", "later in the order")
        .await;
    let its_log = match before {
        BeforeItsLogReturns::ItsLogStatesTheOpposite => vec![items, tags],
        _ => vec![items],
    };
    for scope in &its_log {
        devices
            .receive_by(&[returns], (returns, writes_both), *scope)
            .await;
    }

    devices.reopen_with_only_tags(only_tags).await;
    devices
        .receive_by(&[writes_both], (writes_both, only_tags), tags)
        .await;

    if before == BeforeItsLogReturns::LosesOneTable {
        let lost = devices.at(returns).drop_local_history_for_test(items).await;
        assert_eq!(lost, 1);
    } else {
        devices.lose_store(returns).await;
        devices.report_frontiers(writes_both, returns).await;
    }
    devices
        .receive_by(&[writes_first], (writes_first, returns), items)
        .await;
    for scope in [items, tags] {
        devices
            .receive_by(&[writes_both], (writes_both, returns), scope)
            .await;
    }
    let finalize = async |devices: &Devices| {
        let domain = devices.lineage.domain;
        devices.at(returns).finalize_path(domain).await.unwrap();
    };
    finalize(&devices).await;
    let count_of_tags = "SELECT key FROM tags";
    assert_eq!(select(devices.at(returns), count_of_tags).await.len(), 0);
    assert_eq!(select(devices.at(only_tags), count_of_tags).await.len(), 1);
    let only_one_log_is_away = before == BeforeItsLogReturns::LosesOneTable;
    let unstated = i64::from(!only_one_log_is_away);
    assert_eq!(
        devices.outcomes_missing_from(returns, returns).await,
        unstated
    );
    assert_eq!(devices.records_in_log(returns, items).await, 0);

    if before == BeforeItsLogReturns::Restarts {
        devices.replicas[returns].take().unwrap().close().await;
        let restarted = open(
            &devices.lineage,
            &devices.dir,
            "emptied",
            &devices.keys[returns],
        );
        devices.replicas[returns] = Some(restarted.await);
        finalize(&devices).await;
        assert_eq!(devices.outcomes_missing_from(returns, returns).await, 1);
    }
    for scope in &its_log {
        devices
            .receive_by(&[returns], (writes_both, returns), *scope)
            .await;
    }
    if before == BeforeItsLogReturns::ItsWriteWaitsForAnother {
        finalize(&devices).await;
        assert_eq!(
            devices.outcomes_missing_from(returns, returns).await,
            0,
            "a log that is ready states the outcome without the other"
        );
        assert_eq!(devices.records_in_log(returns, tags).await, 1);
        assert_eq!(devices.records_in_log(returns, items).await, 0);
        devices
            .receive_by(&[writes_unseen], (writes_unseen, returns), items)
            .await;
    }
    if before == BeforeItsLogReturns::FillsItsHistory {
        let held = devices.at(returns).retained_bytes().await.unwrap();
        let limits = crate::RetentionLimits {
            hard_bytes: held as usize,
            ..Default::default()
        };
        devices
            .at(returns)
            .set_retention_limits(limits)
            .await
            .unwrap();
    }
    finalize(&devices).await;
    assert_eq!(devices.outcomes_missing_from(returns, returns).await, 0);
    assert!(devices.records_in_log(returns, items).await > 0);
    let own_frames = async |devices: &Devices| {
        let node = devices.keys[returns].public_key().to_hex();
        let own = format!("SELECT count(*) FROM secure_operations WHERE author=x'{node}'");
        scalar(devices.at(returns), &own).await
    };
    let stated = own_frames(&devices).await;
    for _ in 0..3 {
        finalize(&devices).await;
    }
    assert_eq!(
        own_frames(&devices).await,
        stated,
        "an outcome is stated once"
    );
    devices
        .receive_by(&[returns], (returns, only_tags), tags)
        .await;
    assert_eq!(
        select(devices.at(only_tags), count_of_tags).await,
        select(devices.at(returns), count_of_tags).await,
        "{before:?}: the partial device follows the stated outcome without a seal"
    );
}

#[tokio::test]
async fn an_outcome_decided_while_the_own_log_returns_reaches_a_partial_device() {
    a_device_with_a_lost_store_states_what_it_decided(BeforeItsLogReturns::Nothing).await;
}

#[tokio::test]
async fn a_restart_while_the_own_log_returns_loses_no_owed_outcome() {
    a_device_with_a_lost_store_states_what_it_decided(BeforeItsLogReturns::Restarts).await;
}

#[tokio::test]
async fn a_full_history_still_states_an_owed_outcome() {
    a_device_with_a_lost_store_states_what_it_decided(BeforeItsLogReturns::FillsItsHistory).await;
}

#[tokio::test]
async fn an_outcome_that_the_returned_log_states_differently_is_corrected() {
    a_device_with_a_lost_store_states_what_it_decided(BeforeItsLogReturns::ItsLogStatesTheOpposite)
        .await;
}

#[tokio::test]
async fn an_owed_outcome_waits_for_no_log_but_its_own() {
    a_device_with_a_lost_store_states_what_it_decided(BeforeItsLogReturns::ItsWriteWaitsForAnother)
        .await;
}

#[tokio::test]
async fn an_outcome_decided_while_one_tables_own_log_returns_is_stated_later() {
    a_device_with_a_lost_store_states_what_it_decided(BeforeItsLogReturns::LosesOneTable).await;
}

#[tokio::test]
async fn a_waiting_seal_keeps_its_age_while_a_table_is_unproven() {
    let (a, b, witness) = (0, 1, 2);
    let everyone = [a, b, witness];
    let devices = Devices::following_main(3).await;
    let domain = devices.lineage.domain;
    let [items, _] = devices.scopes();
    devices
        .append(a, &["items", "tags"], "<first>", "common")
        .await;
    devices.meet(&everyone).await;
    devices.seal(a).await;
    devices.meet(&everyone).await;
    for table in ["items", "tags"] {
        devices.append(a, &[table], "<late>", "not yet at b").await;
    }
    devices.seal(a).await;
    let statements = crate::tests::all_tip_statements(devices.at(a)).await;
    let told = devices.at(b).receive_tip_statements(&statements).await;
    told.unwrap();
    devices.at(b).drop_local_history_for_test(items).await;
    let begins = crate::now().unwrap() - 60;
    for time in [begins, begins + 30] {
        devices.at(b).finalize_path_at(domain, time).await.unwrap();
        let blockers = devices.at(b).blockers().await.unwrap();
        let since = blockers.iter().find_map(|blocker| blocker.since);
        assert_eq!(since, Some(begins), "the same wait keeps its age");
    }
}
