use super::*;
use crate::tests::compaction::revoked_signers::node_revocation;

const HELPER: usize = KEEPS_ENTRIES;
const SECOND_HELPER: usize = 4;
const ENDED: usize = 4;
const NEW_KEY: usize = 5;
const ALSO_ONLY_THERE: &str = "on the lost line too";
const BEHIND_IT: &str = "behind the lost write";
const QUOTA: usize = MAX_SECURE_FRAME / 2;

mod given_up;
mod set_aside;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    Removed,
    Replaced,
}

#[derive(Clone, Copy, Debug, Default)]
struct Setup {
    ended: Option<Ended>,
    deleted: bool,
    unchanged: bool,
    helpers_start_from_a_base: bool,
    both_holders_write: bool,
    further_writes: usize,
    helper_writes: bool,
    entries_each_holder_retains: usize,
    writes_with_a_line_key: bool,
    member_writes_behind_it: bool,
}

#[derive(Clone, Copy, Debug)]
enum PutBack {
    TheEntry,
    OnlyThatItIsVoid,
}

async fn set_up(setup: Setup) -> LostLine {
    for _ in 0..PAIRS {
        let mut devices = Devices::following_main(6).await;
        if !setup.member_writes_behind_it {
            for device in [WINNER, LOSER, MEMBER] {
                let replica = devices.at(device);
                replica.let_own_entries_go_with_their_base().await;
            }
        }
        let everyone = [0, 1, 2, 3, 4, 5];
        devices
            .append(WINNER, &["items", "tags"], "<common>", "common")
            .await;
        if setup.unchanged {
            insert(devices.at(WINNER), "unchanged", "unchanged").await;
        }
        if setup.deleted {
            devices
                .append(WINNER, &["items"], "<before>", "removed")
                .await;
        }
        if setup.ended.is_some() {
            devices
                .append(ENDED, &["items"], "<ended>", "by an ended key")
                .await;
        }
        if setup.ended == Some(Ended::Replaced) {
            devices
                .append(NEW_KEY, &["items"], "<new>", "by the new key")
                .await;
        }
        devices.meet(&everyone).await;
        devices.seal(WINNER).await;
        devices.meet(&everyone).await;
        if setup.helpers_start_from_a_base {
            for helper in [HELPER, SECOND_HELPER] {
                assert!(devices.compact(helper).await.pruned > 0);
            }
        }

        let author = if setup.helper_writes { HELPER } else { LOSER };
        let mut writer = author;
        if setup.writes_with_a_line_key {
            let key = devices.takes_a_line_key(author).await;
            writer = devices.keys.len();
            devices.keys.push(key);
        }
        devices
            .append(author, &["items"], "<lost>", ONLY_THERE)
            .await;
        if setup.deleted {
            delete(devices.at(author), "removed").await;
        }
        for further in 0..setup.further_writes {
            let key = format!("further {further}");
            devices.append(author, &["items"], "<further>", &key).await;
        }
        let hands_on = if setup.helper_writes {
            (HELPER, LOSER)
        } else {
            (LOSER, HELPER)
        };
        devices.pull(hands_on.0, hands_on.1).await;
        if setup.both_holders_write {
            devices
                .append(MEMBER, &["items"], "<member>", ALSO_ONLY_THERE)
                .await;
            devices.pull(MEMBER, SECOND_HELPER).await;
        }
        devices.pull(LOSER, MEMBER).await;
        if setup.member_writes_behind_it {
            insert(devices.at(MEMBER), BEHIND_IT, "another row").await;
        }
        devices.pull(MEMBER, LOSER).await;
        let lost = devices.seal(LOSER).await.id().unwrap();
        devices.pull(LOSER, MEMBER).await;
        devices.pull(MEMBER, LOSER).await;
        devices
            .append(WINNER, &["items"], "<winner>", "on the path")
            .await;
        if devices.seal(WINNER).await.id().unwrap() > lost {
            continue;
        }
        devices.compact(WINNER).await;
        for holder in HOLDERS {
            let policy = crate::RetentionPolicy {
                window: setup.entries_each_holder_retains,
                ..crate::RetentionPolicy::default()
            };
            let items = devices.lineage.scope("items");
            let set = devices.at(holder).set_retention_policy(items, policy);
            set.await.unwrap();
            devices.compact(holder).await;
        }
        let line = LostLine {
            devices,
            author: writer,
        };
        line.everyone_hears_every_seal().await;
        return line;
    }
    unreachable!("half of all pairs rank either way");
}

impl Devices {
    pub(super) async fn takes_a_line_key(&self, device: usize) -> PrivateKey {
        let own = self.keys[device].public_key();
        let user = rocky_core::commitment("lineage.user", own.as_bytes());
        let user = PrivateKey::from_bytes(&user);
        let replica = self.at(device);
        let node = replica.enroll_line_node(&user).await.unwrap();
        let key = node.key.clone();
        replica.register_line_node(node).await.unwrap();
        key
    }
}

impl LostLine {
    fn items(&self) -> ResourceScope {
        self.lineage.scope("items")
    }
    async fn passes(&self, client: usize, server: usize) -> crate::network::CatchUp {
        let link = |device: usize| {
            let key = &self.keys[device];
            let credentials = self.lineage.credentials(3, key);
            (self.at(device), key.clone(), credentials)
        };
        let sessions = crate::network::link::testing::sessions(link(client), link(server)).await;
        let (mut session, other_end) = sessions.unwrap();
        let replica = self.at(client);
        let (items, ()) = tokio::join!(
            async {
                session.sync_tip_graph(replica).await.unwrap();
                session.rebootstrap_at_seals(replica).await.unwrap();
                let scopes = self.scopes();
                session.changed_scopes(replica, &scopes).await.unwrap();
                let mut items = None;
                for scope in scopes {
                    let mut pulled = session.trade(replica, scope, QUOTA).await.unwrap();
                    let known = pulled.peer.take();
                    session
                        .push_beyond(replica, scope, known, QUOTA)
                        .await
                        .unwrap();
                    if pulled.behind {
                        let restored = session.bootstrap_scope(replica, scope, QUOTA).await;
                        assert!(
                            restored
                                .as_ref()
                                .err()
                                .is_none_or(crate::network::refuses_candidate),
                            "{restored:?}"
                        );
                    }
                    items.get_or_insert(pulled);
                }
                session.sync_tip_graph(replica).await.unwrap();
                session.close().await.unwrap();
                items.unwrap()
            },
            serve(other_end, self.at(server))
        );
        items
    }
    async fn everyone_passes(&self, devices: &[usize]) {
        for _ in ["what each one has", "what the others passed on", "the rest"] {
            for client in devices {
                for server in devices.iter().filter(|server| *server != client) {
                    self.passes(*client, *server).await;
                }
            }
        }
    }
    async fn lost_its_base(&self, device: usize) -> bool {
        let inner = self
            .at(device)
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        inner.lost_its_base(self.items()).await.unwrap()
    }
    async fn last_copies(&self, device: usize) -> Vec<(u64, Vec<String>)> {
        let mut blockers = self.at(device).blockers().await.unwrap();
        blockers.extend(self.at(device).copies_set_aside().await.unwrap());
        blockers
            .into_iter()
            .filter_map(|blocker| match blocker.kind {
                crate::BlockerKind::LastCopy {
                    entries, writers, ..
                } => Some((entries, writers)),
                _ => None,
            })
            .collect()
    }
    fn names(&self, device: usize) -> String {
        self.keys[device].public_key().to_hex()
    }
    async fn copies(&self, device: usize, key: &str) -> usize {
        let rows = titles(self.at(device)).await;
        rows.iter().filter(|row| row[0] == text(key)).count()
    }
    async fn only_listed_bases_count_for_the_holders(&self) {
        for holder in HOLDERS {
            self.at(holder).set_lists_checkpoints(true).await;
        }
        crate::tests::compaction::list_checkpoints(&self.lineage, self.at(WINNER)).await;
        self.everyone_hears_every_seal().await;
    }
    fn position(&self, sequence: usize) -> String {
        let scope: String = encode(&self.items())
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let author = self.names(LOSER);
        format!("WHERE author=x'{author}' AND sequence={sequence} AND scope=x'{scope}'")
    }
    async fn puts_back(&self, sequence: usize, what: PutBack) {
        let (table, columns, kind) = match what {
            PutBack::TheEntry => ("secure_operations", "*", 0),
            PutBack::OnlyThatItIsVoid => {
                let columns = "scope,author,sequence,hash,header,NULL";
                ("secure_voids", columns, 1)
            }
        };
        let position = self.position(sequence);
        let indexed = format!(
            "hash,{kind},scope,author,sequence,signer,tip,log_sequence,pending,applied FROM secure_position_sources WHERE kind=0 AND hash=(SELECT hash FROM secure_operations {position})"
        );
        let class = crate::replica::Class::Background;
        for (table, source) in [
            (
                table,
                format!("{columns} FROM secure_operations {position}"),
            ),
            ("secure_position_sources", indexed),
        ] {
            let inner = self.at(HELPER).inner.lock(class).await;
            let query = format!("SELECT {source}");
            let found = crate::storage::rows(&inner.conn, &query).await.unwrap();
            drop(inner);
            let [values] = <[_; 1]>::try_from(found).unwrap();
            let places = vec!["?"; values.len()].join(",");
            let insert = format!("INSERT INTO {table} VALUES({places})");
            let inner = self.at(LOSER).inner.lock(class).await;
            let values = crate::storage::bindings(values);
            inner.conn.execute(&insert, values).await.unwrap();
        }
    }
    async fn winner_seals_again(&self) {
        self.append(WINNER, &["items"], "<next>", "under the next seal")
            .await;
        self.seal(WINNER).await;
        self.everyone_hears_every_seal().await;
    }
    async fn agree(&self, devices: &[usize], writes: &[&str]) {
        let expected = self.rows(devices[0]).await;
        for device in devices {
            assert_eq!(self.rows(*device).await, expected, "device {device}");
            for write in writes {
                let copies = self.copies(*device, write).await;
                assert_eq!(copies, 1, "device {device} has {write} once");
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dials {
    TheStoppedOne,
    TheOthers,
}

async fn passes_on_what_the_others_write(dials: Dials) {
    let line = LostLine::kept_only_in_bases(WinnersHistory::Kept).await;
    let [stopped, one_side, other_side] = [LOSER, WINNER, NEVER_COMPACTS];
    line.everyone_hears_every_seal().await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    line.holders_keep_the_write_and_say_so().await;
    let meets = async |device: usize| match dials {
        Dials::TheStoppedOne => line.passes(stopped, device).await.behind,
        Dials::TheOthers => line.passes(device, stopped).await.behind,
    };
    for device in [one_side, other_side] {
        meets(device).await;
    }
    line.append(one_side, &["items"], "<one>", "from one side")
        .await;
    line.append(other_side, &["items"], "<other>", "from the other side")
        .await;
    for device in [one_side, other_side, one_side] {
        let behind = meets(device).await;
        assert_eq!(behind, dials == Dials::TheOthers, "{dials:?}, {device}");
    }
    for device in [one_side, other_side] {
        for write in ["on the path", "from one side", "from the other side"] {
            let copies = line.copies(device, write).await;
            assert_eq!(copies, 1, "{dials:?}: device {device} has {write}");
        }
        assert_eq!(line.copies(device, ONLY_THERE).await, 0);
        let blockers = line.at(device).blockers().await.unwrap();
        let lacks = crate::BlockerKind::OnlyInPeersBase {
            peer: line.names(stopped),
            entries: 1,
            writers: vec![line.names(LOSER)],
        };
        assert!(
            blockers.iter().any(|blocker| blocker.kind == lacks),
            "{dials:?}: device {device} says what it still lacks: {blockers:?}"
        );
    }
    line.holders_keep_the_write_and_say_so().await;
}

#[tokio::test]
async fn a_stopped_device_passes_on_what_the_others_write() {
    passes_on_what_the_others_write(Dials::TheOthers).await;
}

#[tokio::test]
async fn a_stopped_device_that_dials_passes_on_what_the_others_write() {
    passes_on_what_the_others_write(Dials::TheStoppedOne).await;
}

#[tokio::test]
async fn a_stopped_device_ends_its_pages_without_starting_over() {
    let line = LostLine::kept_only_in_bases(WinnersHistory::Kept).await;
    line.everyone_hears_every_seal().await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    line.passes(NEVER_COMPACTS, LOSER).await;
    line.append(WINNER, &["items"], "<one>", "from one side")
        .await;
    line.passes(WINNER, LOSER).await;
    let (stopped, asks) = (line.at(LOSER), &line.keys[NEVER_COMPACTS]);
    let credentials = line.lineage.credentials(3, asks);
    let held = line
        .at(NEVER_COMPACTS)
        .durable_frontier(line.items())
        .await
        .unwrap();
    let mut export = crate::replica::roles::RangeExport::start(stopped, held)
        .await
        .unwrap();
    let mut behind = Vec::new();
    for _ in ["the entries", "the end"] {
        let page = export
            .page(stopped, asks.public_key(), &credentials, QUOTA)
            .await
            .unwrap();
        behind.push((page.is_empty(), page.behind, page.next.is_some()));
    }
    assert_eq!(behind, [(false, false, true), (true, true, false)]);
}

async fn returns_beside_a_helper_with_entries_of(ended: Ended) {
    let line = set_up(Setup {
        ended: Some(ended),
        ..Setup::default()
    })
    .await;
    let removal = node_revocation(
        &line.lineage,
        &line.keys[ENDED],
        rocky_credentials::RevocationMode::Lost,
        Vec::new(),
    );
    let stay = [WINNER, LOSER, MEMBER, HELPER];
    for device in stay {
        let learned = line.at(device).learn_revocations(&removal).await;
        learned.unwrap();
    }
    line.holders_try_every_peer().await;
    for holder in HOLDERS {
        line.passes(holder, HELPER).await;
        line.passes(holder, WINNER).await;
        assert!(
            !line.lost_its_base(holder).await,
            "{ended:?}: device {holder} takes the winning base again"
        );
        assert!(line.last_copies(holder).await.is_empty());
    }
    line.everyone_passes(&stay).await;
    line.agree(&stay, &[ONLY_THERE]).await;
}

#[tokio::test]
async fn a_helper_with_an_old_removed_device_log_can_restore_the_missing_entry() {
    returns_beside_a_helper_with_entries_of(Ended::Removed).await;
}

#[tokio::test]
async fn a_helper_with_an_old_replaced_key_log_can_restore_the_missing_entry() {
    returns_beside_a_helper_with_entries_of(Ended::Replaced).await;
}

#[tokio::test]
async fn entries_at_one_peer_and_the_listed_base_at_another_are_enough() {
    let line = set_up(Setup {
        helpers_start_from_a_base: true,
        ..Setup::default()
    })
    .await;
    line.only_listed_bases_count_for_the_holders().await;
    for holder in HOLDERS {
        line.passes(holder, WINNER).await;
        assert!(!line.lost_its_base(holder).await);
        assert_eq!(
            line.last_copies(holder).await,
            [(1, vec![line.names(LOSER)])]
        );
    }
    for holder in HOLDERS {
        line.passes(holder, HELPER).await;
        line.passes(holder, WINNER).await;
        assert!(!line.lost_its_base(holder).await, "device {holder}");
        assert!(line.last_copies(holder).await.is_empty());
    }
}

#[tokio::test]
async fn two_peers_that_each_keep_a_part_are_enough_together() {
    let line = set_up(Setup {
        helpers_start_from_a_base: true,
        both_holders_write: true,
        ..Setup::default()
    })
    .await;
    for holder in HOLDERS {
        line.passes(holder, WINNER).await;
        line.passes(holder, HELPER).await;
        line.passes(holder, WINNER).await;
        assert!(
            !line.lost_its_base(holder).await,
            "the winning base is usable with one part still missing"
        );
        assert_eq!(
            line.last_copies(holder).await,
            [(1, vec![line.names(MEMBER)])],
            "device {holder} names only the part nobody else has"
        );
    }
    for holder in HOLDERS {
        line.passes(holder, SECOND_HELPER).await;
        line.passes(holder, WINNER).await;
        assert!(!line.lost_its_base(holder).await, "device {holder}");
    }
    let everyone = [WINNER, LOSER, MEMBER, HELPER, SECOND_HELPER];
    line.everyone_passes(&everyone).await;
    line.agree(&everyone, &[ONLY_THERE, ALSO_ONLY_THERE]).await;
}

#[tokio::test]
async fn a_kept_table_stays_readable_when_the_next_seal_arrives() {
    let line = LostLine::kept_only_in_bases(WinnersHistory::Deleted).await;
    line.everyone_hears_every_seal().await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    line.winner_seals_again().await;
    line.holders_keep_the_write_and_say_so().await;
    for holder in HOLDERS {
        let replica = line.at(holder);
        let class = crate::replica::Class::Background;
        replica.inner.lock(class).await.invalidate_frontiers();
    }
    line.holders_keep_the_write_and_say_so().await;
    line.holders_try_every_peer().await;
    line.holders_keep_the_write_and_say_so().await;
}

#[tokio::test]
async fn only_positions_that_are_really_missing_count() {
    let line = set_up(Setup {
        further_writes: 3,
        ..Setup::default()
    })
    .await;
    line.fill_aside_budget().await;
    let counted = async || {
        let keeps = line.at(LOSER).keeps_its_lost_base(line.items(), None).await;
        assert!(keeps.unwrap());
        line.last_copies(LOSER).await
    };
    let [(everything, writers)] = <[_; 1]>::try_from(counted().await).unwrap();
    assert!(writers.contains(&line.names(LOSER)));
    line.puts_back(1, PutBack::TheEntry).await;
    assert_eq!(counted().await, [(everything - 1, writers.clone())]);
    line.puts_back(2, PutBack::OnlyThatItIsVoid).await;
    assert_eq!(counted().await, [(everything - 2, writers)]);
}

#[tokio::test]
async fn an_interrupted_switch_recovers_both_the_rows_and_the_aside_together() {
    let mut line = set_up(Setup {
        helpers_start_from_a_base: true,
        ..Setup::default()
    })
    .await;
    line.only_listed_bases_count_for_the_holders().await;
    let key = line.keys[MEMBER].clone();
    let credentials = line.lineage.credentials(3, &key);
    let (winner, items) = (line.at(WINNER), line.items());
    crate::tests::compaction::stage_checkpoint_with(
        credentials,
        winner,
        line.at(MEMBER),
        &key,
        items,
    )
    .await;
    line.at(MEMBER)
        .inject_stage_fault(crate::replica::checkpoint::Stage::Switch, 0)
        .await;
    assert!(matches!(
        line.at(MEMBER).finish_rebootstrap(items).await,
        Err(Error::InjectedFailure)
    ));
    line.devices.restart(MEMBER).await;
    assert!(line.lost_its_base(MEMBER).await);
    assert_eq!(rows_of_the_write(&line, MEMBER).await, 1);
    assert!(line.at(MEMBER).copies_set_aside().await.unwrap().is_empty());
    line.at(MEMBER).set_lists_checkpoints(true).await;
    line.at(MEMBER).finish_rebootstrap(items).await.unwrap();
    line.devices.restart(MEMBER).await;
    assert_eq!(
        line.last_copies(MEMBER).await,
        [(1, vec![line.names(LOSER)])]
    );
    assert!(!line.lost_its_base(MEMBER).await);
}

#[tokio::test]
async fn two_holders_that_ask_each_other_at_the_same_moment_both_keep_the_write() {
    let line = LostLine::kept_only_in_bases(WinnersHistory::Deleted).await;
    line.everyone_hears_every_seal().await;
    for _ in ["the first pass", "a later pass"] {
        tokio::join!(line.restarts(LOSER, MEMBER), line.restarts(MEMBER, LOSER));
        tokio::join!(line.restarts(LOSER, WINNER), line.restarts(MEMBER, WINNER));
    }
    for holder in HOLDERS {
        assert_eq!(
            line.last_copies(holder).await,
            [(1, vec![line.names(LOSER)])]
        );
    }
}

#[tokio::test]
async fn two_holders_that_each_retain_a_part_let_go_at_the_same_moment_without_a_loss() {
    let line = set_up(Setup {
        both_holders_write: true,
        entries_each_holder_retains: 1,
        ..Setup::default()
    })
    .await;
    tokio::join!(line.restarts(LOSER, MEMBER), line.restarts(MEMBER, LOSER));
    for holder in HOLDERS {
        assert!(
            line.lost_its_base(holder).await,
            "the common row needs a base"
        );
    }
    tokio::join!(line.restarts(LOSER, WINNER), line.restarts(MEMBER, WINNER));
    for holder in HOLDERS {
        assert!(!line.lost_its_base(holder).await, "device {holder}");
    }
    let everyone = [WINNER, LOSER, MEMBER];
    line.everyone_passes(&everyone).await;
    line.agree(&everyone, &[ONLY_THERE, ALSO_ONLY_THERE]).await;
}
