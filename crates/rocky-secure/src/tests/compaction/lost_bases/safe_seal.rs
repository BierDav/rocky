use super::super::{pruned_peers::rebootstrap, revoked_signers::node_revocation};
use super::*;
use rocky_credentials::{ChainLink, Cut, Head, RevocationMode, RevocationSet, Signer};

pub(super) const AUTHOR: usize = 0;
pub(super) const PEER: usize = 1;
pub(super) const AWAY: usize = 2;
pub(super) const EVERYONE: [usize; 3] = [AUTHOR, PEER, AWAY];
const WRITES: usize = 6;

impl Devices {
    pub(super) async fn that_know_each_other(count: usize) -> Self {
        let devices = Self::following_main(count).await;
        let all: Vec<_> = (0..count).collect();
        devices.link(&all, &all).await;
        devices
    }
    async fn link(&self, linked: &[usize], told: &[usize]) {
        let mut known = RevocationSet::new();
        for device in linked {
            let inner = self
                .at(*device)
                .inner
                .lock(crate::replica::Class::Background);
            let certificate = inner
                .await
                .config
                .credentials
                .certificate()
                .unwrap()
                .clone();
            known.link(certificate).unwrap();
        }
        for device in told {
            self.at(*device).learn_revocations(&known).await.unwrap();
        }
    }
    pub(super) async fn report_what_they_follow(&self, reporting: &[usize], to: usize) {
        for device in reporting {
            let tip = self.at(*device).followed_tip().await;
            self.report(*device, tip, to).await.unwrap();
        }
    }
    pub(super) async fn greet(&self, device: usize, tip: TipId, to: usize) -> Result<(), Error> {
        let key = &self.keys[device];
        let credentials = self.lineage.credentials(3, key);
        let greeted = self.at(to).admit_peer(key.public_key(), &credentials, tip);
        greeted.await
    }
    pub(super) async fn report(&self, device: usize, tip: TipId, to: usize) -> Result<(), Error> {
        self.greet(device, tip, to).await?;
        let node = self.keys[device].public_key();
        self.at(to).knows_all_members_of(node).await
    }
    pub(super) async fn entries_of(&self, author: usize, at: usize) -> i64 {
        let author = self.keys[author].public_key().to_hex();
        let stored = format!("SELECT COUNT(*) FROM secure_operations WHERE author=x'{author}'");
        scalar(self.at(at), &stored).await
    }
    async fn writes_both_tables_apart(&self, device: usize) {
        for table in ["items", "tags"] {
            self.append(device, &[table], "<first>", "common").await;
        }
    }
    async fn is_refused(&self, device: usize, key: &str) -> bool {
        let session = session(self.at(device)).await;
        session.run("BEGIN", vec![]).await.unwrap();
        let insert = "INSERT INTO items(key,title) VALUES(?,?)";
        let inserted = identity_insert(&session, insert, vec![text(key), text("<own>")]).await;
        inserted.unwrap();
        session.run("COMMIT", vec![]).await.is_err()
    }
    async fn both_write(&self, label: &str) {
        for device in [AUTHOR, PEER] {
            for write in 0..WRITES {
                let key = format!("{label} {device} {write}");
                self.append(device, &["items"], "<write>", &key).await;
            }
        }
    }
    pub(super) async fn sealed_while_one_is_away() -> Self {
        let devices = Self::that_know_each_other(EVERYONE.len()).await;
        devices.writes_both_tables_apart(AUTHOR).await;
        devices.meet(&EVERYONE).await;
        devices.both_write("one").await;
        devices.meet(&[AUTHOR, PEER]).await;
        devices.seal(AUTHOR).await;
        devices.meet(&[AUTHOR, PEER]).await;
        devices.report_what_they_follow(&[PEER, AWAY], AUTHOR).await;
        devices
    }
    async fn relieves(&self, device: usize) -> crate::CompactReport {
        let replica = self.at(device);
        let relieving = replica.relief_requests().await;
        let relieved = replica.relieve_history(self.lineage.domain, relieving);
        relieved.await.unwrap()
    }
    pub(super) async fn limit(&self, device: usize, limit: impl Fn(u64) -> u64) {
        let replica = self.at(device);
        let used = replica.retention_usage().await.unwrap().budgeted_bytes;
        let hard_bytes = usize::try_from(limit(used)).unwrap();
        let limits = replica.retention_limits().await;
        let limits = crate::RetentionLimits {
            hard_bytes,
            ..limits
        };
        replica.set_retention_limits(limits).await.unwrap();
    }
    async fn all_follow_a_seal_of_what_was_written(&self) -> i64 {
        self.writes_both_tables_apart(AUTHOR).await;
        self.both_write("one").await;
        self.meet(&EVERYONE).await;
        self.seal(AUTHOR).await;
        self.meet(&EVERYONE).await;
        self.report_what_they_follow(&[PEER], AUTHOR).await;
        let written = self.entries_of(AUTHOR, AUTHOR).await;
        self.compact(AUTHOR).await;
        assert_eq!(
            self.entries_of(AUTHOR, AUTHOR).await,
            written,
            "one device hasn't confirmed"
        );
        written
    }
    async fn everyone_holds_all_again(&self, expected: usize) {
        for _ in ["their own entries", "and those of each other"] {
            for target in EVERYONE {
                for source in EVERYONE.into_iter().filter(|source| *source != target) {
                    let [to, from] =
                        [target, source].map(|device| (self.at(device), &self.keys[device]));
                    rebootstrap(&self.lineage, to, from).await.unwrap();
                }
            }
            self.meet(&EVERYONE).await;
            self.finish_their_sessions().await;
        }
        let newest = self.status(AWAY).await.finalized;
        for device in EVERYONE {
            let status = self.status(device).await;
            assert_eq!(status.rebootstrap, None, "device {device}");
            assert_eq!(status.finalized, newest, "device {device}");
            assert_eq!(self.at(device).blockers().await.unwrap(), []);
        }
        let rows = self.rows(AWAY).await;
        assert_eq!(rows.len(), expected, "{rows:?}");
        for device in [AUTHOR, PEER] {
            assert_eq!(self.rows(device).await, rows, "device {device}");
        }
    }
    async fn finish_their_sessions(&self) {
        for device in EVERYONE {
            for source in EVERYONE.into_iter().filter(|source| *source != device) {
                self.fetch_placements(source, device).await;
            }
            self.finish_session(device).await;
        }
    }
    async fn finish_session(&self, device: usize) {
        for scope in self.scopes() {
            self.at(device).restored(scope).await.unwrap();
        }
        let domain = self.lineage.domain;
        let finished = self.at(device).finish_seal_rebootstrap(domain).await;
        finished.unwrap();
        self.at(device).finalize_path(domain).await.unwrap();
    }
    pub(super) async fn import_bases(&self, source: usize, target: usize) {
        for scope in self.scopes() {
            let (from, to) = (self.at(source), self.at(target));
            let key = &self.keys[target];
            import_checkpoint_report(&self.lineage, from, to, key, scope).await;
        }
        self.finish_session(target).await;
    }
    pub(super) async fn list_a_checkpoint(&self, device: usize) {
        self.compact(device).await;
        let domain = self.lineage.domain;
        let unlisted = self.at(device).unlisted_checkpoints(domain).await;
        let statement = unlisted.unwrap().into_iter().next().unwrap();
        let key = &self.keys[device];
        let credentials = self.lineage.admin_credentials(key, None);
        let listed = SignedCheckpointRecord::endorse_linked(
            statement,
            Signer::node(key, &credentials).unwrap(),
            &credentials.capabilities(),
            Some(ChainLink::first(key.public_key())),
        );
        let listed = TipStatement::Checkpoint(Box::new(listed.unwrap()));
        let publishes = self.at(device).publish_tip_statements(&[listed]).await;
        publishes.unwrap();
    }
    async fn pass_on_through_the_peer(&self) {
        for pair in [[AUTHOR, PEER], [PEER, AWAY], [AUTHOR, PEER]] {
            self.meet(&pair).await;
        }
    }
}

#[tokio::test]
async fn a_device_that_never_writes_confirms_through_the_outcomes_it_signs() {
    let devices = Devices::that_know_each_other(EVERYONE.len()).await;
    let below = devices.all_follow_a_seal_of_what_was_written().await;
    devices
        .append(AUTHOR, &["items", "tags"], "<second>", "in two tables")
        .await;
    devices.pass_on_through_the_peer().await;
    assert!(devices.entries_of(AWAY, AUTHOR).await > 0);
    devices.seal(AUTHOR).await;
    devices.meet(&[AUTHOR, PEER]).await;
    devices.report_what_they_follow(&[PEER], AUTHOR).await;
    let written = devices.entries_of(AUTHOR, AUTHOR).await;
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, written - below);
}

#[tokio::test]
async fn a_device_met_through_another_confirms_although_it_wrote_again_after_the_seal() {
    let devices = Devices::that_know_each_other(EVERYONE.len()).await;
    let below = devices.all_follow_a_seal_of_what_was_written().await;
    devices
        .append(AWAY, &["items"], "<away>", "under the seal")
        .await;
    devices.append(AUTHOR, &["items"], "<own>", "kept").await;
    devices.pass_on_through_the_peer().await;
    devices.seal(AUTHOR).await;
    devices.meet(&[AUTHOR, PEER]).await;
    devices
        .append(AWAY, &["items"], "<away>", "after the seal")
        .await;
    devices.pass_on_through_the_peer().await;
    devices.report_what_they_follow(&[PEER], AUTHOR).await;
    let written = devices.entries_of(AUTHOR, AUTHOR).await;
    assert!(written > below);
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, written - below);
}

#[tokio::test]
async fn an_admin_that_never_writes_confirms_through_the_checkpoint_it_lists() {
    let devices = Devices::that_know_each_other(EVERYONE.len()).await;
    devices.all_follow_a_seal_of_what_was_written().await;
    devices.list_a_checkpoint(AWAY).await;
    devices.pass_on_through_the_peer().await;
    devices.report_what_they_follow(&[PEER], AUTHOR).await;
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, 0);
}

#[tokio::test]
async fn nothing_is_safe_while_a_removal_names_a_statement_that_is_missing() {
    let devices = Devices::sealed_while_one_is_away().await;
    let key = &devices.keys[AWAY];
    let credentials = devices.lineage.admin_credentials(key, None);
    let tip = devices.at(AWAY).followed_tip().await;
    let link = ChainLink::first(key.public_key());
    let moved = SignedBookmarkMove::endorse_linked(
        BookmarkMoveStatement {
            format: BOOKMARK_MOVE_FORMAT,
            scope: devices.lineage.domain,
            name: "other".into(),
            from: None,
            to: Some(tip),
        },
        Signer::node(key, &credentials).unwrap(),
        &credentials.capabilities(),
        Some(link),
    )
    .unwrap();
    let cut = Cut {
        identity: credentials.capabilities().0[0].capability.subject,
        lane: link.lane,
        statements: vec![Head {
            sequence: link.sequence,
            id: moved.id().unwrap(),
        }],
    };
    let removal = node_revocation(&devices.lineage, key, RevocationMode::Lost, vec![cut]);
    for device in [AUTHOR, PEER] {
        let learns = devices.at(device).learn_revocations(&removal).await;
        learns.unwrap();
    }
    let written = devices.entries_of(AUTHOR, AUTHOR).await;
    devices.report_what_they_follow(&[PEER], AUTHOR).await;
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, written);

    let arrives = [TipStatement::Bookmark(moved)];
    let received = devices.at(AUTHOR).receive_tip_statements(&arrives).await;
    received.unwrap();
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, 0);
}

#[tokio::test]
async fn a_device_names_who_has_not_confirmed_once_its_history_is_half_full() {
    let devices = Devices::sealed_while_one_is_away().await;
    let named_by = async |device: usize| -> Vec<_> {
        let awaited = devices.at(device).devices_holding_back_relief().await;
        awaited.unwrap().iter().map(|device| device.node).collect()
    };
    let holding_back = async || named_by(AUTHOR).await;
    assert_eq!(holding_back().await, []);
    devices.limit(AUTHOR, |used| used * 2).await;
    let away = devices.keys[AWAY].public_key();
    assert_eq!(holding_back().await, [away]);
    devices.meet(&EVERYONE).await;
    devices.limit(AWAY, |used| used * 2).await;
    assert_eq!(devices.entries_of(AWAY, AWAY).await, 0);
    assert_eq!(named_by(AWAY).await, [], "a reader waits for nobody");
    devices.report_what_they_follow(&[AWAY], AUTHOR).await;
    devices
        .limit(AUTHOR, |used| used.div_ceil(2).max(1) * 2)
        .await;
    assert_eq!(holding_back().await, []);
}

#[tokio::test]
async fn an_author_keeps_its_entries_until_every_device_follows_their_seal() {
    let devices = Devices::sealed_while_one_is_away().await;
    let written = devices.entries_of(AUTHOR, AUTHOR).await;
    assert!(devices.entries_of(PEER, AUTHOR).await > 0);
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, written);
    assert_eq!(
        devices.entries_of(PEER, AUTHOR).await,
        0,
        "the entries of others need no safe seal"
    );

    devices.meet(&EVERYONE).await;
    devices.report_what_they_follow(&[PEER, AWAY], AUTHOR).await;
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, 0);
}

#[tokio::test]
async fn an_author_deletes_exactly_what_the_earliest_followed_seal_covers() {
    let devices = Devices::that_know_each_other(EVERYONE.len()).await;
    devices.both_write("one").await;
    devices.meet(&EVERYONE).await;
    devices.seal(AUTHOR).await;
    devices.meet(&EVERYONE).await;
    let below = devices.entries_of(AUTHOR, AUTHOR).await;
    devices.both_write("two").await;
    devices.meet(&[AUTHOR, PEER]).await;
    devices.seal(AUTHOR).await;
    devices.meet(&[AUTHOR, PEER]).await;
    let written = devices.entries_of(AUTHOR, AUTHOR).await;
    devices.report_what_they_follow(&[PEER, AWAY], AUTHOR).await;
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, written - below);
}

#[tokio::test]
async fn a_new_device_makes_earlier_reports_too_old_to_count() {
    let devices = Devices::following_main(EVERYONE.len()).await;
    devices.link(&[AUTHOR, PEER], &[AUTHOR, PEER]).await;
    devices.both_write("one").await;
    devices.meet(&[AUTHOR, PEER]).await;
    devices.report_what_they_follow(&[PEER], AUTHOR).await;
    devices.seal(AUTHOR).await;
    devices.link(&EVERYONE, &EVERYONE).await;
    devices.meet(&[AUTHOR, PEER]).await;
    let written = devices.entries_of(AUTHOR, AUTHOR).await;
    devices.report_what_they_follow(&[PEER], AUTHOR).await;
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, written);
    devices.meet(&EVERYONE).await;
    devices.report_what_they_follow(&[AWAY], AUTHOR).await;
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, 0);
}

#[tokio::test]
async fn a_safe_seal_stays_safe_after_a_restart() {
    let mut devices = Devices::sealed_while_one_is_away().await;
    devices.meet(&EVERYONE).await;
    devices.report_what_they_follow(&[PEER, AWAY], AUTHOR).await;
    devices.restart(AUTHOR).await;
    devices.report_frontiers(PEER, AUTHOR).await;
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, 0);
}

#[tokio::test]
async fn relief_takes_own_entries_of_an_unsafe_seal_only_when_own_writes_would_stop() {
    let devices = Devices::sealed_while_one_is_away().await;
    devices.relieves(AUTHOR).await;
    devices.limit(AUTHOR, |used| used * 8 / 6).await;
    devices.relieves(AUTHOR).await;
    assert_eq!(devices.entries_of(PEER, AUTHOR).await, 0);
    let written = devices.entries_of(AUTHOR, AUTHOR).await;
    devices.limit(AUTHOR, |used| used * 8 / 6).await;
    assert_eq!(devices.relieves(AUTHOR).await.pruned, 0);
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, written);

    devices.limit(AUTHOR, |used| used * 16 / 15).await;
    assert!(devices.relieves(AUTHOR).await.pruned > 0);
    let left = devices.entries_of(AUTHOR, AUTHOR).await;
    assert!(0 < left && left < written, "{left} of {written} are left");
    assert_eq!(devices.rows(AUTHOR).await, devices.rows(PEER).await);
}

#[tokio::test]
async fn a_full_device_still_receives_after_its_own_writes_stop() {
    let devices = Devices::that_know_each_other(2).await;
    devices
        .append(AUTHOR, &["items"], "<first>", "common")
        .await;
    devices.meet(&[AUTHOR, PEER]).await;
    devices.append(PEER, &["items"], "<peer>", "received").await;
    devices.limit(AUTHOR, |used| used * 32).await;
    let mut writes = 0..1_000;
    while let Some(write) = writes.next()
        && !devices.is_refused(AUTHOR, &format!("own {write}")).await
    {}
    assert!(!writes.is_empty());
    let usage = devices.at(AUTHOR).retention_usage().await.unwrap();
    assert!(usage.budgeted_bytes <= usage.hard_bytes / 8 * 7);
    devices.pull(PEER, AUTHOR).await;
    assert!(devices.entries_of(PEER, AUTHOR).await > 0);
}

#[tokio::test]
async fn entries_kept_by_their_author_return_after_a_rival_seal_won() {
    for _ in 0..PAIRS {
        let devices = Devices::that_know_each_other(EVERYONE.len()).await;
        devices.writes_both_tables_apart(AWAY).await;
        devices.meet(&EVERYONE).await;
        devices.seal(AWAY).await;
        devices.meet(&EVERYONE).await;
        devices.both_write("apart").await;
        devices.meet(&[AUTHOR, PEER]).await;
        let lost = devices.seal(AUTHOR).await.id().unwrap();
        devices.meet(&[AUTHOR, PEER]).await;
        devices.append(AWAY, &["items"], "<away>", "rival").await;
        if devices.seal(AWAY).await.id().unwrap() > lost {
            continue;
        }
        for device in EVERYONE {
            devices.compact(device).await;
        }
        assert_eq!(devices.entries_of(AUTHOR, PEER).await, 0);
        let expected = devices.rows(AUTHOR).await.len() + 1;
        devices.everyone_holds_all_again(expected).await;
        return;
    }
    unreachable!("half of all pairs rank either way");
}

#[derive(Clone, Copy, Debug)]
enum Entries {
    Applied,
    WaitingAfterARestart,
}

impl Devices {
    async fn author_imported_a_base_over_its_entries(entries: Entries) -> Self {
        let devices = Self::sealed_while_one_is_away().await;
        devices.compact(PEER).await;
        let importing = devices.at(AUTHOR);
        if let Entries::WaitingAfterARestart = entries {
            for scope in devices.scopes() {
                importing.restart_scope_for_test(scope).await;
            }
        }
        let written = devices.entries_of(AUTHOR, AUTHOR).await;
        devices.import_bases(PEER, AUTHOR).await;
        assert_eq!(
            devices.entries_of(AUTHOR, AUTHOR).await,
            written,
            "{entries:?}"
        );
        assert_eq!(devices.entries_of(PEER, AUTHOR).await, 0, "{entries:?}");
        assert_eq!(devices.rows(AUTHOR).await, devices.rows(PEER).await);
        assert_eq!(importing.blockers().await.unwrap(), [], "{entries:?}");
        devices
    }
}

#[tokio::test]
async fn an_import_leaves_an_author_its_entries_until_their_seal_is_safe() {
    for entries in [Entries::Applied, Entries::WaitingAfterARestart] {
        let mut devices = Devices::author_imported_a_base_over_its_entries(entries).await;
        let written = devices.entries_of(AUTHOR, AUTHOR).await;
        devices.restart(AUTHOR).await;
        devices.compact(AUTHOR).await;
        assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, written);
        assert_eq!(devices.rows(AUTHOR).await, devices.rows(PEER).await);

        devices.meet(&EVERYONE).await;
        devices.report_what_they_follow(&[PEER, AWAY], AUTHOR).await;
        devices.compact(AUTHOR).await;
        assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, 0, "{entries:?}");
        devices.import_bases(PEER, AWAY).await;
        devices
            .append(AUTHOR, &["items", "tags"], "<later>", "later")
            .await;
        devices.meet(&EVERYONE).await;
        for device in [PEER, AWAY] {
            assert_eq!(devices.rows(device).await, devices.rows(AUTHOR).await);
        }
    }
}

#[tokio::test]
async fn entries_kept_below_an_imported_base_return_after_a_rival_seal_won() {
    for entries in [Entries::Applied, Entries::WaitingAfterARestart] {
        let mut found = false;
        for _ in 0..PAIRS {
            let devices = Devices::author_imported_a_base_over_its_entries(entries).await;
            let tip = devices.at(AWAY).followed_tip().await;
            let domain = devices.lineage.domain;
            let graph = devices.at(AUTHOR).tip_graph(domain).await.unwrap();
            let lost = graph.seal(tip).unwrap().unwrap().id().unwrap();
            devices.append(AWAY, &["items"], "<away>", "rival").await;
            if devices.seal(AWAY).await.id().unwrap() > lost {
                continue;
            }
            found = true;
            devices.compact(AWAY).await;
            let expected = devices.rows(AUTHOR).await.len() + 1;
            devices.everyone_holds_all_again(expected).await;
            break;
        }
        assert!(found, "half of all pairs rank either way");
    }
}

#[tokio::test]
async fn an_entry_that_an_imported_base_settles_counts_as_decided_by_that_base() {
    let devices = Devices::that_know_each_other(EVERYONE.len()).await;
    let importing = devices.at(AUTHOR);
    for table in ["items", "tags"] {
        devices.append(AUTHOR, &[table], "<author>", "own").await;
    }
    devices.meet(&[AUTHOR, PEER]).await;
    devices.append(PEER, &["items"], "<peer>", "first").await;
    devices.seal(PEER).await;
    devices.append(PEER, &["items"], "<peer>", "later").await;
    let of_the_base = devices.seal(PEER).await.id().unwrap();
    devices.compact(PEER).await;
    let domain = devices.lineage.domain;
    crate::tests::exchange_graphs(devices.at(PEER), importing, domain).await;
    devices.import_bases(PEER, AUTHOR).await;
    let inner = importing
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    let author = devices.keys[AUTHOR].public_key().to_hex();
    let decided = ["secure_replayed", "secure_kept_outcomes"]
        .map(|table| format!("SELECT sealed,deciding_seal FROM {table} WHERE author=x'{author}'"));
    let decided = decided.join(" UNION ");
    assert_eq!(
        crate::storage::rows(&inner.conn, &decided).await.unwrap(),
        [[SqlValue::Integer(1), SqlValue::Blob(of_the_base.to_vec())]]
    );
}
