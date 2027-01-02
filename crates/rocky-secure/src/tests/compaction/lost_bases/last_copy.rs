use super::super::pruned_peers::{rebootstrap, serve};
use super::*;

mod beside_others;

const WINNER: usize = 0;
const LOSER: usize = 1;
const MEMBER: usize = 2;
const KEEPS_ENTRIES: usize = NEVER_COMPACTS;
const HOLDERS: [usize; 2] = [LOSER, MEMBER];
const ONLY_THERE: &str = "on the lost line";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WinnersHistory {
    Deleted,
    Kept,
}

struct LostLine {
    devices: Devices,
    author: usize,
}

impl std::ops::Deref for LostLine {
    type Target = Devices;
    fn deref(&self) -> &Devices {
        &self.devices
    }
}

impl LostLine {
    async fn kept_only_in_bases(history: WinnersHistory) -> Self {
        Self::with_the_write_at(&[], history).await
    }
    async fn with_the_write_at(also: &[usize], history: WinnersHistory) -> Self {
        for _ in 0..PAIRS {
            let devices = Devices::following_main(DEVICES).await;
            for device in [WINNER, LOSER, MEMBER] {
                devices
                    .at(device)
                    .let_own_entries_go_with_their_base()
                    .await;
            }
            let everyone = [WINNER, LOSER, MEMBER, KEEPS_ENTRIES];
            devices
                .append(WINNER, &["items", "tags"], "<common>", "common")
                .await;
            devices.meet(&everyone).await;
            devices.seal(WINNER).await;
            devices.meet(&everyone).await;

            devices
                .append(LOSER, &["items"], "<loser>", ONLY_THERE)
                .await;
            for device in also {
                devices.pull(LOSER, *device).await;
            }
            devices.pull(LOSER, MEMBER).await;
            let lost = devices.seal(LOSER).await.id().unwrap();
            devices.pull(LOSER, MEMBER).await;
            devices.pull(MEMBER, LOSER).await;
            devices
                .append(WINNER, &["items"], "<winner>", "on the path")
                .await;
            if devices.seal(WINNER).await.id().unwrap() > lost {
                continue;
            }
            if history == WinnersHistory::Deleted {
                devices.compact(WINNER).await;
            }
            for holder in HOLDERS {
                devices.compact(holder).await;
                assert_eq!(entries_of_the_loser_in_items(&devices, holder).await, 0);
            }
            return Self {
                devices,
                author: LOSER,
            };
        }
        unreachable!("half of all pairs rank either way");
    }
    async fn everyone_hears_every_seal(&self) {
        let domain = self.lineage.domain;
        for source in [WINNER, LOSER, MEMBER] {
            for target in [WINNER, LOSER, MEMBER] {
                if source != target {
                    crate::tests::exchange_graphs(self.at(source), self.at(target), domain).await;
                }
            }
        }
    }
    async fn restarts(&self, target: usize, source: usize) -> bool {
        let [to, from] = [target, source].map(|device| (self.at(device), &self.keys[device]));
        rebootstrap(&self.lineage, to, from).await.unwrap()
    }
    async fn asks_for_writes(&self, target: usize, source: usize) -> bool {
        let link = |device: usize| {
            let key = &self.keys[device];
            let credentials = self.lineage.credentials(3, key);
            (self.at(device), key.clone(), credentials)
        };
        let sessions = crate::network::link::testing::sessions(link(target), link(source)).await;
        let (mut client, server) = sessions.unwrap();
        let items = self.lineage.scope("items");
        let (behind, ()) = tokio::join!(
            async {
                client.sync_tip_graph(self.at(target)).await.unwrap();
                let pulled = client.catch_up(self.at(target), items, MAX_SECURE_FRAME / 2);
                let behind = pulled.await.unwrap().behind;
                client.close().await.unwrap();
                behind
            },
            serve(server, self.at(source))
        );
        behind
    }
    async fn fill_aside_budget(&self) {
        for holder in HOLDERS {
            self.at(holder).set_aside_limit(0).await;
        }
    }
    async fn holders_try_every_peer(&self) {
        for _ in ["the first pass", "a later pass"] {
            for (target, source) in [
                (LOSER, WINNER),
                (MEMBER, WINNER),
                (LOSER, MEMBER),
                (MEMBER, LOSER),
            ] {
                self.restarts(target, source).await;
            }
        }
    }
    async fn holders_keep_the_write_and_say_so(&self) {
        self.holders_keep_their_copy(&HOLDERS).await;
    }
    async fn holders_keep_their_copy(&self, holders: &[usize]) {
        for holder in holders.iter().copied() {
            assert_eq!(rows_of_the_write(self, holder).await, 1, "device {holder}");
            let rows = titles(self.at(holder)).await;
            assert!(
                rows.iter().any(|row| row[0] == text(ONLY_THERE)),
                "device {holder} still reads its table: {rows:?}"
            );
            let blockers = self.at(holder).blockers().await.unwrap();
            let items = crate::scope_label(&self.lineage.scope("items"));
            let writer = self.keys[self.author].public_key().to_hex();
            assert!(
                blockers.iter().any(|blocker| blocker.scope == items
                    && matches!(
                        &blocker.kind,
                        crate::BlockerKind::LastCopy { entries, writers, .. }
                            if *entries > 0 && writers.contains(&writer)
                    )),
                "device {holder} names what it keeps: {blockers:?}"
            );
            let session = session(self.at(holder)).await;
            let refused = identity_insert(
                &session,
                "INSERT INTO items(key,title) VALUES(?,?)",
                vec![text("later"), text("later")],
            );
            assert!(refused.await.is_err(), "device {holder} takes no new write");
        }
    }
}

async fn entries_of_the_loser_in_items(devices: &Devices, device: usize) -> i64 {
    let author = devices.keys[LOSER].public_key().to_hex();
    let scope: String = encode(&devices.lineage.scope("items"))
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let retained = format!(
        "SELECT count(*) FROM secure_operations WHERE author=x'{author}' AND scope=x'{scope}'"
    );
    scalar(devices.at(device), &retained).await
}

async fn rows_of_the_write(devices: &Devices, device: usize) -> i64 {
    let stored = format!("SELECT count(*) FROM items WHERE key='{ONLY_THERE}'");
    scalar(devices.at(device), &stored).await
}

#[tokio::test]
async fn without_space_both_holders_keep_the_last_copy_instead_of_importing_the_winning_base() {
    let line = LostLine::kept_only_in_bases(WinnersHistory::Deleted).await;
    line.everyone_hears_every_seal().await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    line.holders_keep_the_write_and_say_so().await;
}

#[tokio::test]
async fn a_table_beside_the_last_copy_stays_readable() {
    let line = LostLine::kept_only_in_bases(WinnersHistory::Deleted).await;
    line.everyone_hears_every_seal().await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    for holder in HOLDERS {
        let tags = select(line.at(holder), "SELECT key FROM tags ORDER BY key").await;
        assert_eq!(tags, [[text("common")]], "device {holder}");
    }
}

#[tokio::test]
async fn without_space_both_holders_keep_the_last_copy_instead_of_replaying_from_a_peer_without_it()
{
    let line = LostLine::kept_only_in_bases(WinnersHistory::Kept).await;
    line.everyone_hears_every_seal().await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    line.holders_keep_the_write_and_say_so().await;
}

#[tokio::test]
async fn the_last_copy_outlives_a_process_restart_between_two_passes() {
    let mut line = LostLine::kept_only_in_bases(WinnersHistory::Deleted).await;
    line.everyone_hears_every_seal().await;
    for holder in HOLDERS {
        line.devices.restart(holder).await;
    }
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    for holder in HOLDERS {
        line.devices.restart(holder).await;
    }
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    line.holders_keep_the_write_and_say_so().await;
}

#[tokio::test]
async fn a_stopped_table_stays_readable_while_its_switch_is_tried_again() {
    let line = LostLine::kept_only_in_bases(WinnersHistory::Deleted).await;
    line.everyone_hears_every_seal().await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    let before = titles(line.at(MEMBER)).await;
    line.holders_keep_their_copy(&[MEMBER]).await;
    line.at(MEMBER).set_aside_limit(1).await;
    line.holders_keep_their_copy(&[MEMBER]).await;
    assert_eq!(titles(line.at(MEMBER)).await, before);
}

#[tokio::test]
async fn holders_restart_once_a_peer_with_the_entries_turns_up() {
    let line = LostLine::with_the_write_at(&[KEEPS_ENTRIES], WinnersHistory::Deleted).await;
    line.everyone_hears_every_seal().await;
    line.holders_try_every_peer().await;
    for holder in HOLDERS {
        assert_eq!(line.at(holder).copies_set_aside().await.unwrap().len(), 1);
    }

    let everyone = [WINNER, LOSER, MEMBER, KEEPS_ENTRIES];
    let domain = line.lineage.domain;
    for device in [WINNER, LOSER, MEMBER] {
        crate::tests::exchange_graphs(line.at(device), line.at(KEEPS_ENTRIES), domain).await;
        crate::tests::exchange_graphs(line.at(KEEPS_ENTRIES), line.at(device), domain).await;
    }
    line.pull(WINNER, KEEPS_ENTRIES).await;
    for holder in HOLDERS {
        line.restarts(holder, KEEPS_ENTRIES).await;
        line.restarts(holder, WINNER).await;
    }
    line.meet(&everyone).await;
    for holder in HOLDERS {
        for scope in line.scopes() {
            line.finish_replay(KEEPS_ENTRIES, holder, scope).await;
        }
    }
    line.meet(&everyone).await;
    let expected = line.rows(KEEPS_ENTRIES).await;
    let copies = expected
        .iter()
        .filter(|row| row[0] == text(ONLY_THERE))
        .count();
    assert_eq!(copies, 1, "the write is applied exactly once: {expected:?}");
    for device in everyone {
        assert_eq!(line.rows(device).await, expected, "device {device}");
        if line.at(device).line_node_needed().await {
            line.takes_a_line_key(device).await;
        }
        assert_eq!(
            line.at(device).blockers().await.unwrap(),
            [],
            "device {device}"
        );
    }
}

#[tokio::test]
async fn a_device_without_the_write_names_it_until_a_peer_with_the_entries_turns_up() {
    let line = LostLine::with_the_write_at(&[KEEPS_ENTRIES], WinnersHistory::Deleted).await;
    line.everyone_hears_every_seal().await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    assert_eq!(line.at(WINNER).blockers().await.unwrap(), []);

    assert!(line.asks_for_writes(WINNER, LOSER).await);
    let lacks = crate::BlockerKind::OnlyInPeersBase {
        peer: line.keys[LOSER].public_key().to_hex(),
        entries: 1,
        writers: vec![line.keys[LOSER].public_key().to_hex()],
    };
    let blockers = line.at(WINNER).blockers().await.unwrap();
    let kinds: Vec<_> = blockers.iter().map(|blocker| &blocker.kind).collect();
    assert_eq!(kinds, [&lacks]);
    line.append(WINNER, &["items"], "<later>", "still writes")
        .await;
    let rows = titles(line.at(WINNER)).await;
    assert!(rows.iter().any(|row| row[0] == text("still writes")));

    let domain = line.lineage.domain;
    crate::tests::exchange_graphs(line.at(WINNER), line.at(KEEPS_ENTRIES), domain).await;
    line.pull(KEEPS_ENTRIES, WINNER).await;
    assert_eq!(rows_of_the_write(&line, WINNER).await, 1);
    assert_eq!(line.at(WINNER).blockers().await.unwrap(), []);
}

#[tokio::test]
async fn a_winning_base_that_covers_everything_is_imported_as_before() {
    for _ in 0..PAIRS {
        let devices = Devices::following_main(2).await;
        let both = [WINNER, LOSER];
        devices
            .append(WINNER, &["items", "tags"], "<common>", "common")
            .await;
        devices.append(LOSER, &["items"], "<both>", "in both").await;
        devices.meet(&both).await;
        let lost = devices.seal(LOSER).await.id().unwrap();
        devices
            .append(WINNER, &["items"], "<winner>", "on the path")
            .await;
        if devices.seal(WINNER).await.id().unwrap() > lost {
            continue;
        }
        for device in both {
            assert!(devices.compact(device).await.pruned > 0);
        }
        let line = LostLine {
            devices,
            author: LOSER,
        };
        let domain = line.lineage.domain;
        crate::tests::exchange_graphs(line.at(WINNER), line.at(LOSER), domain).await;
        crate::tests::exchange_graphs(line.at(LOSER), line.at(WINNER), domain).await;
        line.restarts(LOSER, WINNER).await;
        assert_eq!(line.at(LOSER).blockers().await.unwrap(), []);
        assert!(line.at(LOSER).copies_set_aside().await.unwrap().is_empty());
        assert_eq!(line.rows(LOSER).await, line.rows(WINNER).await);
        return;
    }
    unreachable!("half of all pairs rank either way");
}
