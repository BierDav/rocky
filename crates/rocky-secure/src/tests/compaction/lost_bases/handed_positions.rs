use super::*;

const LOSES: usize = 0;
const HOLDS: usize = 1;
const THIRD: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signer {
    Device,
    Second,
}

#[derive(Clone, Copy, Debug)]
struct Case {
    signer: Signer,
    restarts: bool,
    through_a_third: bool,
}

impl Case {
    fn all() -> impl Iterator<Item = Self> {
        [Signer::Device, Signer::Second]
            .into_iter()
            .flat_map(|signer| {
                [false, true].into_iter().flat_map(move |restarts| {
                    [false, true].map(|through_a_third| Self {
                        signer,
                        restarts,
                        through_a_third,
                    })
                })
            })
    }
}

struct Deleted {
    devices: Devices,
    second: Option<crate::LineNode>,
}

impl Deleted {
    async fn new(signer: Signer) -> Self {
        let devices = Devices::following_main(3).await;
        let mut deleted = Self {
            devices,
            second: None,
        };
        if signer == Signer::Second {
            deleted.takes_a_new_key().await;
        }
        deleted
    }
    fn items(&self) -> ResourceScope {
        self.devices.lineage.scope("items")
    }
    fn author(&self) -> PublicKey {
        match &self.second {
            Some(node) => node.key.public_key(),
            None => self.devices.keys[LOSES].public_key(),
        }
    }
    async fn writes(&self, key: &str) -> Result<crate::SecureRows, Error> {
        let statement = "INSERT INTO items(key,title) VALUES(?,'title')";
        let session = session(self.devices.at(LOSES)).await;
        identity_insert(&session, statement, vec![text(key)]).await
    }
    async fn page(&self, source: usize, target: usize) -> crate::RangePage {
        let key = &self.devices.keys[target];
        let credentials = self.devices.lineage.credentials(3, key);
        let tip = self.devices.at(target).followed_tip().await;
        let source = self.devices.at(source);
        let admitted = source.admit_peer(key.public_key(), &credentials, tip);
        admitted.await.unwrap();
        let frontier = self
            .devices
            .at(target)
            .frontier(self.items())
            .await
            .unwrap();
        let page = source.range_page(
            key.public_key(),
            &credentials,
            &frontier,
            None,
            MAX_SECURE_FRAME,
        );
        page.await.unwrap()
    }
    async fn hands_without_a_report(&self, source: usize, target: usize) {
        let page = self.page(source, target).await;
        assert!(page.next.is_none());
        for status in self.devices.at(target).receive_all(page.frames).await {
            status.unwrap();
        }
    }
    async fn pulls_everything_from(&self, source: usize) {
        self.devices.report_frontiers(source, LOSES).await;
        self.hands_without_a_report(source, LOSES).await;
        let pulled = self.devices.at(LOSES).pulled(self.items());
        pulled.await.unwrap();
    }
    async fn reads(&self) -> Result<Vec<Vec<SqlValue>>, Error> {
        let session = session(self.devices.at(LOSES)).await;
        let statement = "SELECT key FROM items ORDER BY key";
        Ok(session.run(statement, vec![]).await?.rows)
    }
    async fn reported_entries_of(&self, author: PublicKey) -> i64 {
        let (author, scope) = (author.to_hex(), self.items_in_hex());
        let reported = format!(
            "SELECT COALESCE(MAX(reported),0) FROM secure_own_logs WHERE author=x'{author}' AND scope=x'{scope}'"
        );
        let inner = &self.devices.at(LOSES).inner;
        let inner = inner.lock(crate::replica::Class::Background).await;
        let reported = crate::storage::rows(&inner.conn, &reported).await.unwrap();
        match reported.as_slice() {
            [row] => match row.as_slice() {
                [SqlValue::Integer(reported)] => *reported,
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }
    async fn loses_its_history(&self) {
        let forgotten = self.devices.at(LOSES).forget_scope_for_test(self.items());
        forgotten.await;
        assert_eq!(self.log(LOSES).await, []);
    }
    async fn restarts(&mut self) {
        self.devices.restart(LOSES).await;
        if let Some(second) = &self.second {
            let restored = self.devices.at(LOSES).restore_line_node(second.clone());
            restored.await.unwrap();
        }
    }
    async fn takes_a_new_key(&mut self) {
        let device = self.devices.keys[LOSES].public_key();
        let user = rocky_core::commitment("lineage.user", device.as_bytes());
        let user = PrivateKey::from_bytes(&user);
        let replica = self.devices.at(LOSES);
        let node = replica.enroll_line_node(&user).await.unwrap();
        let registered = replica.register_line_node(node.clone());
        registered.await.unwrap();
        self.second = Some(node);
        assert!(!self.devices.at(LOSES).line_node_needed().await);
    }
    async fn refuses_its_old_key(&self) {
        let blocked = self.writes("early").await.unwrap_err();
        assert!(
            matches!(blocked, Error::Blocked(_) | Error::Rejected(_)),
            "{blocked}"
        );
        assert!(self.devices.at(LOSES).line_node_needed().await);
        if let Some(old) = &self.second {
            let again = self.devices.at(LOSES).register_line_node(old.clone());
            again.await.unwrap_err();
        }
    }
    fn items_in_hex(&self) -> String {
        encode(&self.items())
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
    async fn log(&self, device: usize) -> Vec<(i64, Vec<u8>)> {
        let (author, scope) = (self.author().to_hex(), self.items_in_hex());
        let entries = format!(
            "SELECT sequence,hash FROM secure_operations WHERE author=x'{author}' AND scope=x'{scope}' ORDER BY sequence"
        );
        let inner = &self.devices.at(device).inner;
        let inner = inner.lock(crate::replica::Class::Background).await;
        let entries = crate::storage::rows(&inner.conn, &entries).await.unwrap();
        let entry = |row: &Vec<SqlValue>| match row.as_slice() {
            [SqlValue::Integer(sequence), SqlValue::Blob(hash)] => (*sequence, hash.clone()),
            other => panic!("{other:?}"),
        };
        entries.iter().map(entry).collect()
    }
}

#[tokio::test]
async fn a_position_a_peer_received_without_reporting_it_is_never_signed_again() {
    let mut reused = Vec::new();
    for case in Case::all() {
        let mut deleted = Deleted::new(case.signer).await;
        for key in ["one", "two"] {
            deleted.writes(key).await.unwrap();
        }
        deleted.hands_without_a_report(LOSES, HOLDS).await;
        let mut holder = HOLDS;
        if case.through_a_third {
            deleted.hands_without_a_report(HOLDS, THIRD).await;
            holder = THIRD;
        }
        let handed = deleted.log(holder).await;
        assert_eq!(handed.len(), 2, "{case:?}");

        deleted.loses_its_history().await;
        if case.restarts {
            deleted.restarts().await;
        }
        let early = deleted.writes("early").await.is_ok();
        let signed = deleted.log(LOSES).await;
        if early || signed.iter().any(|entry| !handed.contains(entry)) {
            reused.push(case);
            continue;
        }

        deleted.devices.report_frontiers(holder, LOSES).await;
        deleted.hands_without_a_report(holder, LOSES).await;
        assert_eq!(deleted.log(LOSES).await, handed, "{case:?}");
        deleted.writes("after").await.unwrap();
        deleted.devices.meet(&[LOSES, HOLDS, THIRD]).await;
        let log = deleted.log(LOSES).await;
        assert_eq!(log.len(), 3, "{case:?}");
        let rows = deleted.devices.rows(LOSES).await;
        for peer in [HOLDS, THIRD] {
            assert_eq!(deleted.log(peer).await, log, "{case:?}");
            assert_eq!(deleted.devices.rows(peer).await, rows, "{case:?}");
        }
        let alerts = deleted.devices.at(LOSES).lane_alerts().await.unwrap();
        assert_eq!(alerts.superseded, [], "{case:?}");
    }
    assert!(
        reused.is_empty(),
        "signed a used position again: {reused:#?}"
    );
}

#[tokio::test]
async fn a_device_whose_deleted_writes_nobody_received_writes_on_with_a_new_key() {
    for case in Case::all().filter(|case| !case.through_a_third) {
        for written in [1, 2] {
            let mut deleted = Deleted::new(case.signer).await;
            for key in ["one", "two"].into_iter().take(written) {
                deleted.writes(key).await.unwrap();
            }
            deleted.loses_its_history().await;
            if case.restarts {
                deleted.restarts().await;
            }
            assert!(
                !deleted.devices.at(LOSES).line_node_needed().await,
                "{case:?}: replaced its key before it asked a peer"
            );
            for peer in [HOLDS, THIRD] {
                deleted.pulls_everything_from(peer).await;
            }
            deleted.refuses_its_old_key().await;
            deleted.takes_a_new_key().await;
            deleted.writes("after").await.unwrap();
            deleted.devices.meet(&[LOSES, HOLDS, THIRD]).await;
            for device in [LOSES, HOLDS, THIRD] {
                assert_eq!(deleted.log(device).await.len(), 1, "{case:?}");
                let rows = deleted.devices.rows(device).await;
                assert_eq!(rows, [[text("after"), text("title")]], "{case:?}");
            }
        }
    }
}

#[tokio::test]
async fn an_entry_that_arrives_after_the_key_was_replaced_reaches_every_device() {
    for signer in [Signer::Device, Signer::Second] {
        let mut deleted = Deleted::new(signer).await;
        deleted.writes("one").await.unwrap();
        let late = deleted.page(LOSES, HOLDS).await;
        assert_eq!(late.frames.len(), 1);
        deleted.loses_its_history().await;
        for peer in [HOLDS, THIRD] {
            deleted.pulls_everything_from(peer).await;
        }
        deleted.refuses_its_old_key().await;
        deleted.takes_a_new_key().await;
        deleted.writes("after").await.unwrap();
        let received = deleted.devices.at(HOLDS).receive_all(late.frames).await;
        for status in received {
            status.unwrap();
        }
        deleted.devices.report_frontiers(HOLDS, LOSES).await;
        deleted.devices.meet(&[LOSES, HOLDS, THIRD]).await;
        let expected = [
            vec![text("after"), text("title")],
            vec![text("one"), text("title")],
        ];
        for device in [LOSES, HOLDS, THIRD] {
            assert_eq!(deleted.devices.rows(device).await, expected, "{signer:?}");
        }
        let alerts = deleted.devices.at(LOSES).lane_alerts().await.unwrap();
        assert_eq!(alerts.superseded, []);
    }
}

#[tokio::test]
async fn a_device_that_loses_its_history_again_and_again_keeps_its_key_when_its_writes_return() {
    for signer in [Signer::Device, Signer::Second] {
        let mut deleted = Deleted::new(signer).await;
        for round in 1..=5 {
            deleted.writes(&format!("round {round}")).await.unwrap();
            deleted.hands_without_a_report(LOSES, HOLDS).await;
            deleted.loses_its_history().await;
            if round % 2 == 0 {
                deleted.restarts().await;
            }
            assert!(!deleted.devices.at(LOSES).line_node_needed().await);
            deleted.devices.report_frontiers(HOLDS, LOSES).await;
            assert!(!deleted.devices.at(LOSES).line_node_needed().await);
            deleted.hands_without_a_report(HOLDS, LOSES).await;
            assert_eq!(deleted.log(LOSES).await.len(), round, "{signer:?}");
        }
        deleted.writes("after").await.unwrap();
        deleted.devices.meet(&[LOSES, HOLDS, THIRD]).await;
        for device in [LOSES, HOLDS, THIRD] {
            assert_eq!(deleted.log(device).await.len(), 6, "{signer:?}");
        }
    }
}

#[tokio::test]
async fn a_replaced_key_whose_writes_returned_is_taken_again_before_a_third_one_is_needed() {
    let mut deleted = Deleted::new(Signer::Second).await;
    let first = deleted.second.clone().unwrap();
    deleted.writes("one").await.unwrap();
    deleted.hands_without_a_report(LOSES, HOLDS).await;
    deleted.loses_its_history().await;
    deleted.devices.report_frontiers(THIRD, LOSES).await;
    deleted.refuses_its_old_key().await;
    deleted.takes_a_new_key().await;
    deleted.writes("two").await.unwrap();
    deleted.devices.report_frontiers(HOLDS, LOSES).await;
    deleted.hands_without_a_report(HOLDS, LOSES).await;
    deleted.devices.meet(&[HOLDS, THIRD]).await;

    let registered = deleted.devices.at(LOSES).register_line_node(first.clone());
    registered.await.unwrap();
    deleted.second = Some(first);
    deleted.writes("three").await.unwrap();
    deleted.devices.meet(&[LOSES, HOLDS, THIRD]).await;
    let keys = ["one", "three", "two"].map(|key| vec![text(key), text("title")]);
    for device in [LOSES, HOLDS, THIRD] {
        assert_eq!(deleted.log(device).await.len(), 2);
        assert_eq!(deleted.devices.rows(device).await, keys);
    }
}

#[tokio::test]
async fn a_table_stays_incomplete_until_a_peer_sent_all_of_it() {
    for replaces_its_key_first in [false, true] {
        let mut deleted = Deleted::new(Signer::Device).await;
        deleted
            .devices
            .append(HOLDS, &["items"], "title", "theirs")
            .await;
        deleted.writes("lost").await.unwrap();
        deleted.loses_its_history().await;
        deleted.devices.report_frontiers(HOLDS, LOSES).await;
        if replaces_its_key_first {
            deleted.takes_a_new_key().await;
        }
        assert!(
            deleted.reads().await.is_err(),
            "the table reads as complete without the rows of the peer"
        );
        deleted.writes("early").await.unwrap_err();

        deleted.pulls_everything_from(HOLDS).await;
        if !replaces_its_key_first {
            assert!(deleted.reads().await.is_err());
            deleted.takes_a_new_key().await;
        }
        assert_eq!(deleted.reads().await.unwrap(), [[text("theirs")]]);
        deleted.writes("after").await.unwrap();
        deleted.devices.meet(&[LOSES, HOLDS, THIRD]).await;
        for device in [LOSES, HOLDS, THIRD] {
            let rows = deleted.devices.rows(device).await;
            let keys = ["after", "theirs"].map(|key| vec![text(key), text("title")]);
            assert_eq!(rows, keys);
        }
    }
}

#[tokio::test]
async fn a_report_about_a_replaced_key_is_kept() {
    let mut deleted = Deleted::new(Signer::Second).await;
    let first = deleted.author();
    deleted.writes("one").await.unwrap();
    deleted.hands_without_a_report(LOSES, HOLDS).await;
    deleted.loses_its_history().await;
    deleted.pulls_everything_from(THIRD).await;
    deleted.takes_a_new_key().await;
    assert_eq!(deleted.reported_entries_of(first).await, 0);
    deleted.devices.report_frontiers(HOLDS, LOSES).await;
    assert_eq!(deleted.reported_entries_of(first).await, 1);
}

#[tokio::test]
async fn a_key_left_on_a_lost_line_keeps_its_place_while_a_peer_may_hold_its_writes() {
    let mut lost_to_the_peer = 0;
    for _ in 0..PAIRS {
        let deleted = Deleted::new(Signer::Second).await;
        let key = deleted.author();
        deleted.writes("one").await.unwrap();
        deleted.hands_without_a_report(LOSES, HOLDS).await;
        let peers_seal = deleted.devices.seal(HOLDS).await.id().unwrap();
        deleted.writes("only here").await.unwrap();
        for key in ["two", "three"] {
            deleted.devices.seal(LOSES).await;
            deleted.writes(key).await.unwrap();
        }
        let domain = deleted.devices.lineage.domain;
        let (loses, holds) = (deleted.devices.at(LOSES), deleted.devices.at(HOLDS));
        crate::tests::exchange_graphs(loses, holds, domain).await;
        if loses.followed_tip().await != rocky_core::TipId(peers_seal) {
            continue;
        }
        lost_to_the_peer += 1;
        deleted.loses_its_history().await;
        assert_eq!(
            loses.retirable_line_nodes([key]).await.unwrap(),
            [],
            "the write the peer holds would be refused everywhere"
        );
        break;
    }
    assert_eq!(lost_to_the_peer, 1, "half of all pairs rank either way");
}
