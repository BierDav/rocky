use super::late_keys::{
    APPLIED, WITHOUT_SEATS, add, dropped, follow_the_same_path, install_key_of, noted,
    only_linked_by_a_rule, outcome, replays, seal_through, stored, write,
};
use super::late_scopes::also_linked_to_bans;
use super::*;

const NO_BASE_YET: &[&str] = &["bans", "members", "notes"];

async fn read(device: &Device, c: &Constrained, tables: &[&str], sql: &str) -> Option<Vec<String>> {
    let scopes = tables.iter().map(|name| c.scope(name)).collect();
    let read = async {
        let session = device.replica.session(scopes).await?;
        let sql_session = session.sql(SqlOptions::default()).await?;
        Ok::<_, Error>(sql_session.run(sql, vec![]).await?.rows)
    };
    let rows = match read.await {
        Ok(rows) => rows,
        Err(Error::Blocked(_) | Error::Sql(SqlError::Unavailable { .. })) => return None,
        Err(error) => panic!("{error:?}"),
    };
    let text = |row: Vec<SqlValue>| match row.as_slice() {
        [SqlValue::Text(name)] => name.clone(),
        other => panic!("a name: {other:?}"),
    };
    Some(rows.into_iter().map(text).collect())
}

struct Late {
    c: Constrained,
    source: Device,
    apart: Device,
    device: Device,
    enrolled: Enrolled,
    path: std::path::PathBuf,
    second: Vec<EncryptedFrame>,
    case: String,
    _root: rocky_platform::fs::Scratch,
}

type Shown = (Option<Vec<String>>, Option<TransactionOutcome>);

fn both() -> Shown {
    (Some(vec!["one".into(), "two".into()]), APPLIED)
}

fn only_the_first(sealed: bool) -> Shown {
    (Some(vec!["one".into()]), dropped(sealed))
}

impl Late {
    async fn shown(&self) -> Shown {
        let members = "SELECT name FROM members ORDER BY name";
        (
            read(&self.device, &self.c, WITHOUT_SEATS, members).await,
            outcome(&self.c, &self.device, &self.second).await,
        )
    }

    async fn assert_shows(&self, expected: Shown, step: &str) {
        let shown = self.shown().await;
        assert_eq!(shown, expected, "{} after: {step}", self.case);
    }

    fn name_of(&self, scope: ResourceScope) -> String {
        let named = self.c.names().into_iter();
        named
            .filter(|name| self.c.scope(name) == scope)
            .collect::<Vec<_>>()
            .join(" or ")
    }

    async fn asked_for(&self) -> Vec<String> {
        let needs = self.device.replica.seal_rebootstraps(self.c.domain).await;
        let needs = needs.unwrap().into_iter();
        needs.map(|need| self.name_of(need.scope)).collect()
    }

    async fn add_two_members(&mut self) {
        write(&self.c, &mut self.source, &[add(&self.c, "members", "one")]).await;
        self.second = write(&self.c, &mut self.apart, &[add(&self.c, "members", "two")]).await;
    }

    async fn import(&self, table: &str) {
        self.import_from(&self.source, table).await;
    }

    async fn import_from(&self, peer: &Device, table: &str) {
        self.stage_from(peer, table).await;
        self.device
            .replica
            .finish_rebootstrap(self.c.scope(table))
            .await
            .unwrap();
    }

    async fn stage_from(&self, peer: &Device, table: &str) {
        let node = self.device.node.public_key();
        let credentials = self.c.credentials(&self.device.node);
        let (source, target) = (&peer.replica, &self.device.replica);
        let scope = self.c.scope(table);
        source
            .admit_peer(node, &credentials, target.followed_tip().await)
            .await
            .unwrap();
        let offered = source
            .checkpoint_offer(node, &credentials, scope)
            .await
            .unwrap()
            .expect("a checkpoint at a seal");
        let checkpoint = offered.id().unwrap();
        target.begin_rebootstrap(offered).await.unwrap();
        let mut after = None;
        loop {
            let page = source
                .checkpoint_page(
                    node,
                    &credentials,
                    scope,
                    checkpoint,
                    after,
                    crate::MAX_SECURE_FRAME,
                )
                .await
                .unwrap();
            after = page.next;
            target.stage_checkpoint_page(page).await.unwrap();
            if after.is_none() {
                break;
            }
        }
    }

    async fn settle(&self) {
        self.device.replica.settle().await.unwrap();
        self.device
            .replica
            .finalize_path(self.c.domain)
            .await
            .unwrap();
    }

    async fn work(&self) -> (u64, u64) {
        (
            replays(&self.device).await,
            self.device.replica.rechecks_of_skipped_rules().await,
        )
    }

    async fn seal_at_the_source(&self) {
        crate::tests::seal_main(&self.source.replica, &self.c.publisher, self.c.domain).await;
        self.source.replica.compact(self.c.domain, 0).await.unwrap();
        crate::tests::exchange_graphs(&self.source.replica, &self.device.replica, self.c.domain)
            .await;
    }

    async fn reopen(self, keyed: &[&str]) -> Self {
        self.device.replica.close().await;
        let device = self.c.open_holding(&self.path, &self.enrolled, keyed).await;
        Self { device, ..self }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum When {
    KeyAfterTheFrames,
    KeyAfterTheFramesForAll,
    SubscribedWhileTheFramesWaitForTheKey,
    TurnedAround,
}

async fn opened(c: Constrained, case: String, held: &[&str]) -> Late {
    let root = rocky_platform::fs::Scratch::new().await;
    let (path, enrolled) = (root.path().join("device.db"), c.enroll());
    let source = c.open(&root.path().join("source.db")).await;
    let apart = c.open(&root.path().join("apart.db")).await;
    let device = c.open_holding(&path, &enrolled, held).await;
    follow_the_same_path(&c, &source, &[&apart, &device]).await;
    Late {
        c,
        source,
        apart,
        device,
        enrolled,
        path,
        second: Vec::new(),
        case,
        _root: root,
    }
}

async fn old_frames_that_a_seal_covers(tenant: Option<i64>, when: When) {
    let c = only_linked_by_a_rule(tenant);
    let mut late = opened(c, format!("{tenant:?} {when:?}"), WITHOUT_SEATS).await;
    let turned = when == When::TurnedAround;
    let mut seats = Vec::new();
    for _ in 0..=usize::from(turned) {
        let seat = match tenant {
            Some(tenant) => format!("INSERT INTO seats(tenant,amount,id) VALUES({tenant},1,#id)"),
            None => "INSERT INTO seats(amount,id) VALUES(1,#id)".to_owned(),
        };
        seats.extend(write(&late.c, &mut late.source, &[seat]).await);
    }
    seats.reverse();
    late.add_two_members().await;
    late.seal_at_the_source().await;
    let (replica, c) = (&late.device.replica, &late.c);
    if when != When::KeyAfterTheFramesForAll {
        let role = crate::ReplicaRole::Partial;
        replica.set_role(crate::RoleConfig { role }).await.unwrap();
        for name in WITHOUT_SEATS {
            replica.subscribe(c.scope(name)).await.unwrap();
        }
    }
    for name in WITHOUT_SEATS {
        late.import(name).await;
    }
    replica.finalize_path(c.domain).await.unwrap();
    if turned {
        install_key_of(c, &late.device, "seats").await;
    }
    if when == When::KeyAfterTheFrames {
        replica.subscribe(c.scope("seats")).await.unwrap();
    }
    late.device.receive(&late.second).await;
    late.assert_shows(both(), "the second member").await;
    if turned || when == When::SubscribedWhileTheFramesWaitForTheKey {
        replica.subscribe(c.scope("seats")).await.unwrap();
    }
    for received in replica.receive_all(seats).await {
        received.unwrap();
    }
    if !turned {
        late.assert_shows(both(), "the old seats without their key")
            .await;
        install_key_of(c, &late.device, "seats").await;
    }
    late.assert_shows(only_the_first(false), "the old seats are readable")
        .await;
    for _ in 0..2 {
        late.settle().await;
        late.assert_shows(only_the_first(false), "a pass without the base")
            .await;
    }
    assert_eq!(late.asked_for().await, ["seats"], "{}", late.case);
    late.import("seats").await;
    late.assert_shows(only_the_first(false), "the base of the seats")
        .await;
    late.settle().await;
    late.assert_shows(only_the_first(false), "a pass with the base")
        .await;
    assert_eq!(late.asked_for().await, [""; 0], "{}", late.case);
}

macro_rules! old_frames {
    ($($name:ident: $when:ident;)*) => {$(
        #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
        async fn $name() {
            for tenant in [None, Some(1)] {
                old_frames_that_a_seal_covers(tenant, When::$when).await;
            }
        }
    )*};
}
old_frames! {
    old_frames_wait_for_the_key_on_a_partial_device: KeyAfterTheFrames;
    old_frames_wait_for_the_key_on_a_full_device: KeyAfterTheFramesForAll;
    a_table_is_subscribed_while_its_old_frames_wait_for_the_key: SubscribedWhileTheFramesWaitForTheKey;
    old_frames_arrive_in_reverse_order: TurnedAround;
}

async fn a_note_beside_bans_without_a_base(tenant: Option<i64>) -> Late {
    let c = also_linked_to_bans(tenant);
    let mut late = opened(c, format!("{tenant:?} bans"), NO_BASE_YET).await;
    let bans = write(&late.c, &mut late.source, &[add(&late.c, "bans", "x")]).await;
    late.add_two_members().await;
    late.seal_at_the_source().await;
    for name in WITHOUT_SEATS {
        late.import(name).await;
    }
    late.device
        .replica
        .finalize_path(late.c.domain)
        .await
        .unwrap();
    late.device.receive(&bans).await;
    late.device.receive(&late.second).await;
    late.assert_shows(both(), "the second member").await;
    late
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_note_waits_while_another_linked_table_lacks_its_base() {
    for tenant in [None, Some(1)] {
        let late = a_note_beside_bans_without_a_base(tenant).await;
        install_key_of(&late.c, &late.device, "seats").await;
        late.assert_shows(both(), "the key of the seats").await;
        late.settle().await;
        let before = late.work().await;
        for _ in 0..3 {
            late.settle().await;
            late.assert_shows(both(), "a pass without the base").await;
            assert!(late.asked_for().await.contains(&"bans".to_owned()));
        }
        assert_eq!(late.work().await, before, "waiting: {}", late.case);
        late.import("bans").await;
        late.settle().await;
        late.assert_shows(only_the_first(false), "the base of the bans")
            .await;
        assert_eq!(noted(&late.device).await, 0);
        let members = late.c.scope("members");
        let replica = &late.device.replica;
        replica.mark_rederive_for_test(members).await.unwrap();
        late.settle().await;
        late.assert_shows(only_the_first(false), "a full rebuild")
            .await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_restart_while_a_note_waits_for_a_base_loses_nothing() {
    for tenant in [None, Some(1)] {
        let late = a_note_beside_bans_without_a_base(tenant).await;
        let late = late.reopen(NO_BASE_YET).await;
        late.assert_shows(both(), "a restart before the key").await;
        install_key_of(&late.c, &late.device, "seats").await;
        let names: Vec<_> = late
            .c
            .names()
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let late = late.reopen(&names).await;
        late.settle().await;
        late.assert_shows(both(), "a restart after the key").await;
        late.import("bans").await;
        let late = late.reopen(&names).await;
        late.settle().await;
        late.assert_shows(only_the_first(false), "the base and a restart")
            .await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_new_seal_over_a_waiting_write_gives_it_no_wrong_final_answer() {
    for tenant in [None, Some(1)] {
        let late = a_note_beside_bans_without_a_base(tenant).await;
        install_key_of(&late.c, &late.device, "seats").await;
        late.source.receive(&late.second).await;
        late.seal_at_the_source().await;
        late.settle().await;
        late.assert_shows(both(), "a seal over the waiting write")
            .await;
        late.import("bans").await;
        late.settle().await;
        let shown = late.shown().await;
        assert_eq!(shown, only_the_first(false), "{}", late.case);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn finalization_between_a_key_and_its_frames_blocks_nothing() {
    for tenant in [None, Some(1)] {
        let c = only_linked_by_a_rule(tenant);
        let mut late = opened(c, format!("{tenant:?} finalized between"), WITHOUT_SEATS).await;
        let seat = match tenant {
            Some(tenant) => format!("INSERT INTO seats(tenant,amount,id) VALUES({tenant},2,#id)"),
            None => "INSERT INTO seats(amount,id) VALUES(2,#id)".to_owned(),
        };
        let seats = write(&late.c, &mut late.source, &[seat]).await;
        late.add_two_members().await;
        late.seal_at_the_source().await;
        for name in WITHOUT_SEATS {
            late.import(name).await;
        }
        let (replica, scope) = (&late.device.replica, late.c.scope("seats"));
        replica.finalize_path(late.c.domain).await.unwrap();
        late.device.receive(&late.second).await;
        late.device.receive(&seats).await;
        let key = KeyMaterial::new(scope, 1, late.c.key(scope));
        assert!(replica.add_key_epoch(key).await.unwrap());
        replica.finalize_path(late.c.domain).await.unwrap();
        late.assert_shows(both(), "a finalization before the seats are applied")
            .await;
        late.settle().await;
        late.assert_shows(both(), "two seats for two members").await;
        assert_eq!(noted(&late.device).await, 0);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_note_of_another_partition_waits_along_and_blocks_nothing() {
    let all = also_linked_to_bans(Some(1)).with_extra_tenant(2);
    let mut late = opened(all, "two partitions".into(), NO_BASE_YET).await;
    let bans = write(&late.c, &mut late.source, &[add(&late.c, "bans", "x")]).await;
    late.add_two_members().await;
    late.seal_at_the_source().await;
    for name in WITHOUT_SEATS {
        late.import(name).await;
    }
    let other = late.c.for_tenant(2);
    let first = write(&other, &mut late.source, &[add(&other, "members", "one")]).await;
    let second = write(&other, &mut late.apart, &[add(&other, "members", "two")]).await;
    let replica = &late.device.replica;
    replica.finalize_path(late.c.domain).await.unwrap();
    for frames in [&bans, &late.second, &first, &second] {
        late.device.receive(frames).await;
    }
    let mut keys = Vec::new();
    for c in [&late.c, &other] {
        let scope = c.scope("seats");
        keys.push(KeyMaterial::new(scope, 1, c.key(scope)));
    }
    for key in keys {
        replica.install_key_epoch(key).await.unwrap();
    }
    late.settle().await;
    let elsewhere = async || {
        let members = "SELECT name FROM members WHERE tenant=2 ORDER BY name";
        (
            read(&late.device, &other, WITHOUT_SEATS, members).await,
            outcome(&other, &late.device, &second).await,
        )
    };
    assert_eq!(elsewhere().await, both());
    late.import("bans").await;
    late.settle().await;
    assert_eq!(elsewhere().await, only_the_first(false));
    assert_eq!(
        outcome(&late.c, &late.device, &late.second).await,
        dropped(false)
    );
    assert_eq!(noted(&late.device).await, 0);
    let members = other.scope("members");
    replica.mark_rederive_for_test(members).await.unwrap();
    late.settle().await;
    assert_eq!(elsewhere().await, only_the_first(false));
}

async fn a_note_waits_for_a_lost_key_of_another_partition(sealed: bool) {
    let all = only_linked_by_a_rule(Some(1)).with_extra_tenant(2);
    let case = format!("a lost key elsewhere, sealed: {sealed}");
    let mut late = opened(all, case.clone(), WITHOUT_SEATS).await;
    let other = late.c.for_tenant(2);
    let replica = &late.device.replica;
    install_key_of(&other, &late.device, "seats").await;
    let elsewhere = write(&other, &mut late.source, &[add(&other, "members", "one")]).await;
    late.device.receive(&elsewhere).await;
    let only_elsewhere = replica.seal_frontier(late.c.domain, false).await.unwrap();
    let first = write(&late.c, &mut late.source, &[add(&late.c, "members", "one")]).await;
    late.second = write(&late.c, &mut late.apart, &[add(&late.c, "members", "two")]).await;
    for frames in [&first, &late.second] {
        late.device.receive(frames).await;
    }
    if sealed {
        seal_through(&late.c, &late.device, only_elsewhere).await;
    }
    assert_eq!(
        outcome(&other, &late.device, &elsewhere).await,
        Some(TransactionOutcome::Applied { sealed })
    );
    replica.forget_key(other.scope("members")).await;
    install_key_of(&late.c, &late.device, "seats").await;
    let here = "SELECT name FROM members WHERE tenant=1 ORDER BY name";
    let here = async || read(&late.device, &late.c, WITHOUT_SEATS, here).await;
    assert_eq!(here().await, both().0, "{case}");
    install_key_of(&other, &late.device, "members").await;
    assert_eq!(here().await, only_the_first(false).0, "{case}");
    assert_eq!(
        outcome(&late.c, &late.device, &late.second).await,
        dropped(false),
        "{case}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_note_waits_while_the_rebuild_lacks_a_key_of_another_partition() {
    a_note_waits_for_a_lost_key_of_another_partition(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_note_waits_while_the_rebuild_lacks_a_key_of_sealed_writes() {
    a_note_waits_for_a_lost_key_of_another_partition(true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_note_asked_before_every_frame_was_examined_is_asked_again() {
    let c = only_linked_by_a_rule(None);
    let mut late = opened(c, "unexamined".into(), WITHOUT_SEATS).await;
    let first = write(&late.c, &mut late.source, &[add(&late.c, "members", "one")]).await;
    let renamed = |from: &str, to: &str| {
        [format!(
            "UPDATE members SET name='{to}' WHERE name='{from}'"
        )]
    };
    let _withheld = write(&late.c, &mut late.source, &renamed("one", "once")).await;
    let waits = write(&late.c, &mut late.source, &renamed("once", "one")).await;
    late.second = write(&late.c, &mut late.apart, &[add(&late.c, "members", "two")]).await;
    for frames in [&first, &late.second, &waits] {
        late.device.receive(frames).await;
    }
    let (replica, scope) = (&late.device.replica, late.c.scope("seats"));
    let key = KeyMaterial::new(scope, 1, late.c.key(scope));
    assert!(replica.add_key_epoch(key).await.unwrap());
    replica.forget_why_frames_wait().await;
    replica.only_mark_unchecked_rules_for_test().await;
    late.assert_shows(both(), "asked with an unexamined frame")
        .await;
    replica.settle().await.unwrap();
    late.assert_shows(only_the_first(false), "every frame is examined")
        .await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_outcome_held_back_by_a_waiting_note_is_not_taken_at_every_pass() {
    let all = only_linked_by_a_rule(Some(1)).with_extra_tenant(2);
    let every_key = ["members", "notes", "seats"];
    let mut late = opened(all, "an outcome waits".into(), &every_key).await;
    let other = late.c.for_tenant(2);
    let replica = &late.device.replica;
    let role = crate::ReplicaRole::Partial;
    replica.set_role(crate::RoleConfig { role }).await.unwrap();
    for c in [&late.c, &other] {
        for name in WITHOUT_SEATS {
            replica.subscribe(c.scope(name)).await.unwrap();
        }
    }
    let first = write(&late.c, &mut late.source, &[add(&late.c, "members", "one")]).await;
    let elsewhere = write(&other, &mut late.source, &[add(&other, "members", "one")]).await;
    let member_and_note = [
        add(&late.c, "members", "two"),
        add(&late.c, "notes", "both"),
    ];
    late.second = write(&late.c, &mut late.apart, &member_and_note).await;
    replica.lose_node_author().await;
    for frames in [&first, &elsewhere, &late.second] {
        late.device.receive(frames).await;
    }
    assert_eq!(outcome(&late.c, &late.device, &late.second).await, APPLIED);
    replica.forget_key(other.scope("members")).await;
    replica.subscribe(late.c.scope("seats")).await.unwrap();
    replica.settle().await.unwrap();
    let signs_again = crate::LineNode {
        key: late.device.node.clone(),
        credentials: late.c.credentials(&late.device.node),
    };
    replica
        .select_line_node_unchecked(signs_again)
        .await
        .unwrap();
    for _ in 0..3 {
        assert_eq!(replica.takes_owed_outcomes().await, 0);
        assert!(replica.owed_outcomes().await.any());
    }
    let node = late.device.node.public_key().to_hex();
    let stated = format!("SELECT COUNT(*) FROM secure_outcomes WHERE publisher=x'{node}'");
    assert_eq!(stored(&late.device, &stated).await, 0);
    install_key_of(&other, &late.device, "members").await;
    replica.finalize_path(late.c.domain).await.unwrap();
    assert_eq!(stored(&late.device, &stated).await, 1);
    assert_eq!(
        outcome(&late.c, &late.device, &late.second).await,
        dropped(false)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_waiting_note_is_asked_again_once_a_postponed_answer_is_paid_for() {
    let late = a_note_beside_bans_without_a_base(None).await;
    let (replica, domain) = (&late.device.replica, late.c.domain);
    install_key_of(&late.c, &late.device, "seats").await;
    late.settle().await;
    assert_eq!(replica.clock_wait().await.unwrap(), None);
    replica
        .make_the_alignment_costly_and_write_for_test(domain)
        .await;
    assert!(
        replica.clock_wait().await.unwrap().is_some(),
        "a postponed answer wakes the device for the waiting note"
    );
    replica.settle().await.unwrap();
    let (replayed, asked) = late.work().await;
    replica.settle().await.unwrap();
    assert_eq!(
        late.work().await,
        (replayed, asked + 1),
        "nothing else changes, and the note is asked again"
    );
    for _ in 0..2 {
        replica.rederive().await.unwrap();
        replica.settle().await.unwrap();
    }
    assert_eq!(replica.clock_wait().await.unwrap(), None);
    let before = late.work().await;
    replica.settle().await.unwrap();
    assert_eq!(late.work().await, before);
    late.import("bans").await;
    late.settle().await;
    late.assert_shows(only_the_first(false), "the base of the bans")
        .await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_note_in_a_table_the_rebuild_leaves_out_waits_beside_one_it_judges() {
    let all = only_linked_by_a_rule(Some(1)).with_extra_tenant(2);
    let mut late = opened(all, "left out".into(), WITHOUT_SEATS).await;
    let other = late.c.for_tenant(2);
    let replica = &late.device.replica;
    install_key_of(&other, &late.device, "seats").await;
    let lost = write(&other, &mut late.source, &[add(&other, "members", "one")]).await;
    late.device.receive(&lost).await;
    let covers_the_lost = replica.seal_frontier(late.c.domain, false).await.unwrap();
    seal_through(&late.c, &late.device, covers_the_lost).await;
    replica
        .lose_writes_a_seal_covers_for_test(other.scope("members"))
        .await;
    replica.forget_key(other.scope("seats")).await;
    let first = write(&late.c, &mut late.source, &[add(&late.c, "members", "one")]).await;
    late.second = write(&late.c, &mut late.apart, &[add(&late.c, "members", "two")]).await;
    let elsewhere = write(&other, &mut late.apart, &[add(&other, "members", "two")]).await;
    for frames in [&first, &late.second, &elsewhere] {
        late.device.receive(frames).await;
    }
    assert_eq!(noted(&late.device).await, 3);
    let marks = "SELECT COUNT(*) FROM secure_replayed_rederive";
    let marked = stored(&late.device, marks).await;
    let mut keys = Vec::new();
    for c in [&late.c, &other] {
        let scope = c.scope("seats");
        keys.push(KeyMaterial::new(scope, 1, c.key(scope)));
    }
    replica.install_key_epochs(keys).await.unwrap();
    assert_eq!(
        outcome(&late.c, &late.device, &late.second).await,
        dropped(false)
    );
    assert_eq!(
        (
            noted(&late.device).await,
            stored(&late.device, marks).await,
            outcome(&other, &late.device, &elsewhere).await
        ),
        (1, marked, APPLIED),
        "the table that lacks a sealed write keeps its note and gets no mark"
    );
    late.device.receive(&lost).await;
    late.settle().await;
    assert_eq!(noted(&late.device).await, 0);
    assert_eq!(
        outcome(&other, &late.device, &elsewhere).await,
        dropped(false)
    );
}

async fn set_aside_across_a_rule(order: [&str; 2], reset_members: bool, cap: bool) {
    for _ in 0..64 {
        let c = only_linked_by_a_rule(None);
        let mut late = opened(c, "rival seals".into(), &["members", "notes", "seats"]).await;
        let c = &late.c;
        let mut extra = c.open(&late._root.path().join("extra.db")).await;
        let winner = &late.source.replica;
        crate::tests::exchange_graphs(winner, &extra.replica, c.domain).await;
        let first = write(
            c,
            &mut late.source,
            &["INSERT INTO seats(amount,id) VALUES(1,#id)".into()],
        )
        .await;
        late.device.receive(&first).await;
        extra.receive(&first).await;
        let increased = write(c, &mut extra, &["UPDATE seats SET amount=2".into()]).await;
        late.device.receive(&increased).await;
        let one = write(c, &mut late.source, &[add(c, "members", "one")]).await;
        let two = write(c, &mut late.apart, &[add(c, "members", "two")]).await;
        late.device.receive(&one).await;
        late.device.receive(&two).await;
        late.source.receive(&two).await;
        assert_eq!(late.device.rows(c).await["members"].len(), 2);
        assert_eq!(late.source.rows(c).await["members"].len(), 1);
        let loser = &late.device.replica;
        let winner = &late.source.replica;
        let seal_id = |statements: Vec<crate::TipStatement>| {
            statements
                .into_iter()
                .find_map(|s| match s {
                    crate::TipStatement::Seal(seal) => Some(seal.id().unwrap()),
                    _ => None,
                })
                .unwrap()
        };
        let losing = seal_id(crate::tests::seal_and_compact(loser, &c.publisher, c.domain).await);
        let winning = seal_id(crate::tests::seal_and_compact(winner, &c.publisher, c.domain).await);
        if losing < winning {
            continue;
        }
        let relay = c.open(&late._root.path().join("relay.db")).await;
        crate::tests::exchange_graphs(loser, &relay.replica, c.domain).await;
        let old = std::mem::replace(&mut late.device, relay);
        for table in ["seats", "members", "notes"] {
            late.import_from(&old, table).await;
        }
        late.settle().await;
        let loser = &late.device.replica;
        assert_eq!(late.device.rows(c).await["members"].len(), 2);
        assert_eq!(
            stored(
                &late.device,
                &format!(
                    "SELECT count(*) FROM secure_operations WHERE author=x'{}'",
                    extra.node.public_key().to_hex()
                )
            )
            .await,
            0
        );
        crate::tests::exchange_graphs(winner, loser, c.domain).await;
        late.import("notes").await;
        let saved = "SELECT count(*) FROM secure_aside_rows WHERE image IS NOT NULL";
        for table in order {
            if reset_members && table == "members" {
                loser.replay_from_peers_for_test(c.scope(table)).await;
            } else if cap && table == "seats" {
                late.stage_from(&late.source, table).await;
                loser.set_aside_limit(1).await;
                let scope = c.scope(table);
                let refused = loser.finish_rebootstrap(scope).await;
                assert!(
                    matches!(&refused, Err(Error::Application(error)) if error.is::<crate::network::LastCopyKept>()),
                    "{refused:?}"
                );
                let half = loser.copies_set_aside().await.unwrap();
                let result = loser.give_up_last_copy(&half[0]).await;
                assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
                assert_eq!(stored(&late.device, saved).await, 1);
                loser.set_aside_limit(i64::MAX).await;
                loser.finish_rebootstrap(scope).await.unwrap();
            } else {
                late.import(table).await;
            }
        }
        if reset_members {
            assert_eq!(
                stored(&late.device, saved).await,
                3,
                "both members and the increase"
            );
            late.import("members").await;
        }
        late.settle().await;
        assert_eq!(late.device.rows(c).await["members"].len(), 1);
        assert_eq!(
            stored(&late.device, saved).await,
            2,
            "capacity and second member"
        );
        late.device.receive(&increased).await;
        late.settle().await;
        assert_eq!(late.device.rows(c).await["members"].len(), 1);
        assert_eq!(
            stored(&late.device, saved).await,
            2,
            "a final drop needs review"
        );
        return;
    }
    unreachable!("half of sibling seals win")
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn set_aside_members_before_the_missing_capacity_increase() {
    set_aside_across_a_rule(["members", "seats"], false, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn set_aside_members_after_the_missing_capacity_increase() {
    set_aside_across_a_rule(["seats", "members"], false, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn set_aside_members_by_reset_and_capacity_by_import() {
    set_aside_across_a_rule(["members", "seats"], true, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn set_aside_refuses_to_dismiss_half_a_linked_group_at_the_limit() {
    set_aside_across_a_rule(["members", "seats"], false, true).await;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Race {
    LosesTheIncrease,
    LosesNothing,
    LosesOnlyToARename,
    LosesNothingUntilTheWinnerLoses,
    SealsTheSecondMemberLater,
    FollowsAnOldDrop,
    LosesALongNote,
    HasTwoLosers,
    HasNoMembers,
}

const EVERY_TABLE: &[&str] = &["members", "notes", "seats"];
const RANKINGS: usize = 128;
const SAVED_VALUES: &str = "SELECT count(*) FROM secure_aside_rows WHERE image IS NOT NULL";
const ASIDES: &str = "SELECT count(*) FROM secure_asides";
const SPACE_USED: &str = "SELECT (SELECT SUM(length(state)+64) FROM secure_asides)+(SELECT SUM(length(scope)+length(row)+COALESCE(length(image),0)+COALESCE(length(lookup),0)+64) FROM secure_aside_rows)";

struct Rivals {
    late: Late,
    increase: Vec<EncryptedFrame>,
    loser: Device,
    lacks_the_second_member: Device,
}

async fn seal_of(device: &Device, c: &Constrained) -> Commitment {
    let statements = crate::tests::seal_and_compact(&device.replica, &c.publisher, c.domain).await;
    statements
        .iter()
        .find_map(|statement| match statement {
            crate::TipStatement::Seal(seal) => Some(seal.id().unwrap()),
            _ => None,
        })
        .unwrap()
}

async fn rivals(race: Race) -> Rivals {
    for _ in 0..RANKINGS {
        let c = only_linked_by_a_rule(None);
        let mut late = opened(c, format!("{race:?}"), &["members", "notes", "seats"]).await;
        let mut extra = late.c.open(&late._root.path().join("extra.db")).await;
        let mut other = late.c.open(&late._root.path().join("other.db")).await;
        for device in [&extra, &other] {
            crate::tests::exchange_graphs(&late.source.replica, &device.replica, late.c.domain)
                .await;
        }
        let one_seat = "INSERT INTO seats(amount,id) VALUES(1,#id)".to_owned();
        let mut frames = vec![write(&late.c, &mut late.source, &[one_seat]).await];
        if race != Race::HasNoMembers {
            let one = add(&late.c, "members", "one");
            frames.push(write(&late.c, &mut late.source, &[one]).await);
        }
        if race == Race::FollowsAnOldDrop {
            frames.push(write(&late.c, &mut late.apart, &[add(&late.c, "members", "old")]).await);
            late.source.receive(&frames[2]).await;
            let old = dropped(true);
            for device in [&late.device, &extra, &other] {
                for known in &frames {
                    device.receive(known).await;
                }
            }
            crate::tests::seal_main(&late.source.replica, &late.c.publisher, late.c.domain).await;
            for device in [&late.source, &late.device, &extra, &other] {
                let replica = &device.replica;
                crate::tests::exchange_graphs(&late.source.replica, replica, late.c.domain).await;
                replica.finalize_path(late.c.domain).await.unwrap();
                assert_eq!(outcome(&late.c, device, &frames[2]).await, old);
            }
            let devices = [&mut late.source, &mut late.device, &mut extra, &mut other];
            for author in 0..devices.len() {
                let stated = devices[author].fresh().await;
                assert!(!stated.is_empty(), "every device states the drop");
                for (_, device) in devices.iter().enumerate().filter(|(at, _)| *at != author) {
                    device.receive(&stated).await;
                }
            }
        }
        for known in &frames {
            extra.receive(known).await;
        }
        let more = "UPDATE seats SET amount=2".to_owned();
        let increase = write(&late.c, &mut extra, &[more]).await;
        frames.push(increase.clone());
        if !matches!(race, Race::FollowsAnOldDrop | Race::HasNoMembers) {
            let second = add(&late.c, "members", "two");
            late.second = write(&late.c, &mut late.apart, &[second]).await;
            frames.push(late.second.clone());
        }
        for known in &frames {
            late.device.receive(known).await;
            other.receive(known).await;
        }
        if race == Race::LosesALongNote {
            let note = add(&late.c, "notes", &"long ".repeat(2000));
            let note = write(&late.c, &mut extra, &[note]).await;
            late.device.receive(&note).await;
        }
        if !matches!(
            race,
            Race::SealsTheSecondMemberLater | Race::FollowsAnOldDrop
        ) {
            late.source.receive(&late.second).await;
        }
        if matches!(
            race,
            Race::LosesNothing | Race::LosesOnlyToARename | Race::LosesNothingUntilTheWinnerLoses
        ) {
            late.source.receive(&increase).await;
        }
        if race == Race::LosesOnlyToARename {
            let rename = "UPDATE members SET name='renamed' WHERE name='one'".to_owned();
            write(&late.c, &mut late.source, &[rename]).await;
        }
        let own = add(&late.c, "notes", "from the winner");
        write(&late.c, &mut late.source, &[own]).await;
        write(&late.c, &mut other, &[add(&late.c, "notes", "elsewhere")]).await;

        let losing = seal_of(&late.device, &late.c).await;
        let winning = seal_of(&late.source, &late.c).await;
        let between = seal_of(&other, &late.c).await;
        let two_losers = race == Race::HasTwoLosers;
        if winning > losing || two_losers && !(winning < between && between < losing) {
            continue;
        }
        if race == Race::LosesNothingUntilTheWinnerLoses && seal_of(&extra, &late.c).await > winning
        {
            continue;
        }
        late.path = late._root.path().join("relay.db");
        late.enrolled = late.c.enroll();
        let relay = late
            .c
            .open_holding(&late.path, &late.enrolled, EVERY_TABLE)
            .await;
        crate::tests::exchange_graphs(&late.device.replica, &relay.replica, late.c.domain).await;
        let old = std::mem::replace(&mut late.device, relay);
        late.import_from(&old, "members").await;
        late.import_from(&old, "notes").await;
        if two_losers {
            let relay = &late.device.replica;
            crate::tests::exchange_graphs(&other.replica, relay, late.c.domain).await;
            late.import_from(&other, "seats").await;
        } else {
            late.import_from(&old, "seats").await;
            late.settle().await;
        }
        let relay = &late.device.replica;
        crate::tests::exchange_graphs(&late.source.replica, relay, late.c.domain).await;
        return Rivals {
            late,
            increase,
            loser: old,
            lacks_the_second_member: extra,
        };
    }
    unreachable!("the seals rank in every order")
}

impl Late {
    async fn passes(&self) -> Result<(), Error> {
        let (replica, source) = (&self.device.replica, &self.source.replica);
        let credentials = [&self.device, &self.source].map(|end| self.c.credentials(&end.node));
        let [own, peers] = credentials;
        let (mut client, server) = crate::network::link::testing::sessions(
            (replica, self.device.node.clone(), own),
            (source, self.source.node.clone(), peers),
        )
        .await?;
        let scopes = self.c.names().into_iter().map(|name| self.c.scope(name));
        let (passed, ()) = tokio::join!(
            async {
                client.sync_tip_graph(replica).await?;
                client.rebootstrap_at_seals(replica).await?;
                for scope in scopes {
                    client
                        .catch_up(replica, scope, crate::MAX_SECURE_FRAME / 2)
                        .await?;
                }
                client.close().await
            },
            crate::tests::compaction::pruned_peers::serve(server, source)
        );
        passed
    }
    async fn stops(&self) -> Vec<crate::Blocker> {
        let blockers = self.device.replica.blockers().await.unwrap().into_iter();
        blockers
            .filter(|blocker| {
                matches!(
                    blocker.kind,
                    crate::BlockerKind::LastCopy { saved: false, .. }
                )
            })
            .collect()
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_linked_group_without_space_stops_alone_and_is_given_up_as_one() {
    let mut late = rivals(Race::LosesTheIncrease).await.late;
    late.device.replica.set_aside_limit(1).await;
    let mut expected = vec!["from the winner".to_owned()];
    for pass in ["first", "second", "third"] {
        let note = add(&late.c, "notes", pass);
        write(&late.c, &mut late.source, &[note]).await;
        expected.push(pass.to_owned());
        late.passes().await.unwrap();
        let notes = "SELECT body FROM notes ORDER BY id";
        let mut read = read(&late.device, &late.c, &["notes"], notes)
            .await
            .unwrap();
        read.sort();
        let mut written = expected.clone();
        written.sort();
        assert_eq!(read, written, "the {pass} pass");
        assert!(!late.stops().await.is_empty(), "the {pass} pass");
        assert_eq!(stored(&late.device, ASIDES).await, 0);
    }
    let stops = late.stops().await;
    let given_up = late.device.replica.give_up_last_copy(&stops[0]).await;
    assert!(given_up.unwrap());
    late.passes().await.unwrap();
    late.settle().await;
    assert!(late.stops().await.is_empty());
    assert_eq!(stored(&late.device, ASIDES).await, 0);
    let (here, there) = (
        late.device.rows(&late.c).await,
        late.source.rows(&late.c).await,
    );
    assert_eq!(here, there);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_linked_group_without_space_switches_once_the_missing_write_returns() {
    let Rivals {
        mut late, increase, ..
    } = rivals(Race::LosesTheIncrease).await;
    late.import("seats").await;
    let used = stored(&late.device, SPACE_USED).await;
    late.device.replica.set_aside_limit(used).await;
    late.passes().await.unwrap();
    assert!(!late.stops().await.is_empty());
    late.device.receive(&increase).await;
    late.settle().await;
    for _ in ["the first pass", "the second pass"] {
        late.passes().await.unwrap();
    }
    late.settle().await;
    assert_eq!(late.asked_for().await, Vec::<String>::new());
    assert!(late.stops().await.is_empty());
    let copies = late.device.replica.copies_set_aside().await.unwrap();
    assert!(copies.is_empty(), "{copies:?}");
    assert_eq!(stored(&late.device, ASIDES).await, 0);
    assert_eq!(stored(&late.device, SAVED_VALUES).await, 0);
    let rows = late.device.rows(&late.c).await;
    assert_eq!((rows["members"].len(), rows["seats"].len()), (1, 1));
    let second = late.c.transaction(&late.second);
    assert_eq!(
        outcome(&late.c, &late.device, &late.second).await,
        dropped(true)
    );
    std::mem::swap(&mut late.device, &mut late.apart);
    late.passes().await.unwrap();
    late.settle().await;
    for device in [&late.source, &late.device] {
        let drops = device.replica.schema_drops().await.unwrap();
        let named: Vec<_> = drops.iter().map(|drop| drop.transaction).collect();
        assert_eq!(named, [second], "the winner and the author are told");
    }
}

impl Late {
    async fn assert_switched_without_a_copy(&self) {
        const ENOUGH_TO_REBUILD_MEASURE_AND_SWITCH_EACH_TABLE: usize = 8;
        for _ in 0..ENOUGH_TO_REBUILD_MEASURE_AND_SWITCH_EACH_TABLE {
            self.passes().await.unwrap();
        }
        self.settle().await;
        assert_eq!(self.stops().await, []);
        assert_eq!(self.asked_for().await, Vec::<String>::new());
        assert_eq!(stored(&self.device, ASIDES).await, 0);
        let (here, there) = (
            self.device.rows(&self.c).await,
            self.source.rows(&self.c).await,
        );
        assert_eq!(here, there);
    }
    async fn keeps_its_base_of(&self, table: &str) -> bool {
        let (scope, node) = (self.c.scope(table), &self.device.node);
        let credentials = self.c.credentials(node);
        let offered = self
            .source
            .replica
            .checkpoint_offer(node.public_key(), &credentials, scope)
            .await
            .unwrap();
        let kept = self
            .device
            .replica
            .keeps_its_lost_base(scope, offered.as_ref());
        kept.await.unwrap()
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_linked_group_that_lacks_nothing_switches_without_any_space() {
    let late = rivals(Race::LosesNothing).await.late;
    late.device.replica.set_aside_limit(1).await;
    late.assert_switched_without_a_copy().await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_table_without_space_is_tried_again_after_the_first_linked_switch() {
    let measured = rivals(Race::LosesOnlyToARename).await.late;
    measured.import("seats").await;
    let used = "SELECT SUM(length(state)+64) FROM secure_asides";
    let used = stored(&measured.device, used).await;

    let late = rivals(Race::LosesOnlyToARename).await.late;
    let replica = &late.device.replica;
    replica.set_aside_limit(used).await;
    late.stage_from(&late.source, "members").await;
    let members = late.c.scope("members");
    replica.finish_rebootstrap(members).await.unwrap_err();
    assert!(late.keeps_its_base_of("members").await);
    late.import("seats").await;
    assert!(!late.keeps_its_base_of("members").await);
    late.assert_switched_without_a_copy().await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_gap_measured_against_a_winner_that_lost_is_measured_again() {
    const ENOUGH: i64 = 1 << 28;
    let rivals = rivals(Race::LosesNothingUntilTheWinnerLoses).await;
    let (late, last) = (rivals.late, rivals.lacks_the_second_member);
    let replica = &late.device.replica;
    replica.set_aside_limit(1).await;
    late.stage_from(&late.source, "members").await;
    let refused = replica.finish_rebootstrap(late.c.scope("members")).await;
    refused.unwrap_err();

    crate::tests::exchange_graphs(&last.replica, replica, late.c.domain).await;
    late.stage_from(&last, "seats").await;
    let refused = replica.finish_rebootstrap(late.c.scope("seats")).await;
    refused.unwrap_err();
    assert_eq!(stored(&late.device, ASIDES).await, 0);

    replica.set_aside_limit(ENOUGH).await;
    for table in ["seats", "members", "notes"] {
        late.import_from(&last, table).await;
    }
    late.settle().await;
    assert_eq!(late.device.rows(&late.c).await["members"].len(), 1);
    assert_eq!(
        stored(&late.device, SAVED_VALUES).await,
        1,
        "the second member"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_stop_outlasts_a_retry_of_its_switch() {
    let late = rivals(Race::LosesALongNote).await.late;
    late.import("notes").await;
    let replica = &late.device.replica;
    let used = stored(&late.device, SPACE_USED).await;
    replica.set_aside_limit(used + 1).await;
    late.stage_from(&late.source, "members").await;
    let members = late.c.scope("members");
    replica.finish_rebootstrap(members).await.unwrap_err();
    let stopped = late.stops().await;
    assert!(!stopped.is_empty());
    let [note] = <[_; 1]>::try_from(replica.copies_set_aside().await.unwrap()).unwrap();
    assert!(replica.give_up_last_copy(&note).await.unwrap());
    assert_eq!(late.stops().await, stopped);
    replica.finish_rebootstrap(members).await.unwrap();
    assert!(late.stops().await.is_empty());
}

impl Late {
    async fn members(&self) -> Option<Vec<String>> {
        let names = "SELECT name FROM members ORDER BY name";
        read(&self.device, &self.c, &["members"], names).await
    }
    async fn written(&self) -> (i64, i64) {
        let count = async |table: &str| {
            let count = format!("SELECT count(*) FROM {table}");
            stored(&self.device, &count).await
        };
        (
            count("secure_operations").await,
            count("secure_outbox").await,
        )
    }
    async fn blocks_its_cleared_members(&self) {
        let members = self.c.scope("members");
        let label = crate::scope_label(&members);
        let stops = self.stops().await;
        assert!(stops.iter().any(|stop| stop.scope == label), "{stops:?}");
        assert_eq!(self.members().await, None);
        let written = self.written().await;
        let SqlValue::Blob(known) = &self.source.rows(&self.c).await["members"][0][1] else {
            panic!("a member has a key");
        };
        let known: String = known.iter().map(|byte| format!("{byte:02x}")).collect();
        let over_a_known_key = format!("INSERT INTO members(name,id) VALUES('again',X'{known}')");
        let names_the_stop = |refused: &Error| {
            matches!(refused, Error::Blocked(named) if named.iter().any(|blocker| {
                matches!(blocker.kind, crate::BlockerKind::LastCopy { saved: false, .. })
            }))
        };
        let tables = ["members", "notes"];
        let written_over = [over_a_known_key.as_str()];
        let refused = self.device.commit_over(&self.c, &tables, &written_over);
        assert!(refused.await.is_err());
        let with_an_own_key = ["INSERT INTO members(name,id) VALUES('new',#id)"];
        let refused = self.device.commit_over(&self.c, &tables, &with_an_own_key);
        let refused = refused.await.map(|ids| ids.len()).unwrap_err();
        assert!(names_the_stop(&refused), "{refused:?}");
        for sql in [
            "UPDATE members SET name='changed'",
            "DELETE FROM members",
            "UPDATE notes SET body=(SELECT max(name) FROM members)",
        ] {
            let refused = self.device.commit_over(&self.c, &tables, &[sql]).await;
            let refused = refused.map(|ids| ids.len()).unwrap_err();
            assert!(names_the_stop(&refused), "{sql}: {refused:?}");
            let session = self.device.session_over(&self.c, &tables).await;
            let refused = session.run(sql, vec![]).await;
            let refused = refused.map(|ran| ran.rows).unwrap_err();
            assert!(names_the_stop(&refused), "{sql} by itself: {refused:?}");
        }
        let of_another_table = ["UPDATE notes SET body='changed' WHERE body='unknown'"];
        let accepted = self.device.commit_over(&self.c, &tables, &of_another_table);
        accepted.await.map(|ids| ids.len()).unwrap();
        assert_eq!(self.written().await, written);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_stopped_table_whose_rows_were_cleared_stays_blocked_until_its_switch() {
    for given_up in [false, true] {
        let late = rivals(Race::LosesTheIncrease).await.late;
        late.device.replica.set_aside_limit(1).await;
        late.passes().await.unwrap();
        late.blocks_its_cleared_members().await;
        let late = late.reopen(EVERY_TABLE).await;
        let replica = &late.device.replica;
        replica.set_aside_limit(1).await;
        assert_eq!(late.members().await, None);
        late.passes().await.unwrap();
        late.blocks_its_cleared_members().await;
        if given_up {
            let stops = late.stops().await;
            assert!(replica.give_up_last_copy(&stops[0]).await.unwrap());
            assert_eq!(late.members().await, None);
        } else {
            replica.set_aside_limit(i64::MAX).await;
        }
        late.passes().await.unwrap();
        late.settle().await;
        assert!(late.stops().await.is_empty());
        assert_eq!(late.members().await, Some(vec!["one".into()]));
        let (here, there) = (
            late.device.rows(&late.c).await,
            late.source.rows(&late.c).await,
        );
        assert_eq!(here, there);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_local_replay_without_space_for_its_copy_lets_the_recovery_go_on() {
    let late = rivals(Race::HasNoMembers).await.late;
    let replica = &late.device.replica;
    replica.set_aside_limit(1).await;
    for _ in ["the first time", "again"] {
        replica.recover_locally().await.unwrap();
        let members = crate::scope_label(&late.c.scope("members"));
        let stops = late.stops().await;
        assert!(stops.iter().any(|stop| stop.scope == members), "{stops:?}");
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_race_without_a_gap_that_a_reset_settles_leaves_nothing_aside() {
    let late = rivals(Race::LosesNothing).await.late;
    late.import("notes").await;
    let replica = &late.device.replica;
    for table in ["members", "seats"] {
        replica
            .replay_from_peers_for_test(late.c.scope(table))
            .await;
    }
    assert!(stored(&late.device, SAVED_VALUES).await > 0);
    late.passes().await.unwrap();
    late.seal_at_the_source().await;
    late.passes().await.unwrap();
    late.settle().await;
    assert!(replica.copies_set_aside().await.unwrap().is_empty());
    let compacted = replica.compact(late.c.domain, 0).await.unwrap();
    assert!(compacted.compacted.is_some(), "{compacted:?}");
    late.settle().await;
    assert!(replica.copies_set_aside().await.unwrap().is_empty());
    assert_eq!(stored(&late.device, ASIDES).await, 0);
    assert_eq!(late.device.rows(&late.c).await["members"].len(), 2);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn linked_tables_that_lost_to_two_different_seals_are_saved_together() {
    let late = rivals(Race::HasTwoLosers).await.late;
    for table in ["members", "seats", "notes"] {
        late.import(table).await;
    }
    late.settle().await;
    assert_eq!(late.device.rows(&late.c).await["members"].len(), 1);
    assert_eq!(
        stored(&late.device, SAVED_VALUES).await,
        2,
        "the capacity and the second member"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_drop_sealed_while_a_linked_write_is_missing_keeps_the_rows_for_review() {
    let Rivals { late, increase, .. } = rivals(Race::SealsTheSecondMemberLater).await;
    for table in ["seats", "members", "notes"] {
        late.import(table).await;
    }
    late.settle().await;
    late.device.receive(&late.second).await;
    late.source.receive(&late.second).await;
    late.seal_at_the_source().await;
    late.passes().await.unwrap();
    late.settle().await;
    assert_eq!(
        outcome(&late.c, &late.device, &late.second).await,
        dropped(true),
        "{:?}",
        late.device.replica.compaction_status(late.c.domain).await
    );
    let needs_review = async || {
        let copies = late.device.replica.copies_set_aside().await.unwrap();
        !copies.is_empty()
            && copies
                .iter()
                .all(|copy| matches!(copy.kind, crate::BlockerKind::LastCopy { review: true, .. }))
    };
    assert!(needs_review().await);
    late.device.receive(&increase).await;
    late.settle().await;
    assert!(needs_review().await);
    assert_eq!(late.device.rows(&late.c).await["members"].len(), 1);
    assert_eq!(stored(&late.device, SAVED_VALUES).await, 2);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_old_sealed_drop_does_not_hold_back_a_later_copy() {
    let Rivals { late, loser, .. } = rivals(Race::FollowsAnOldDrop).await;
    for table in ["seats", "members", "notes"] {
        late.import(table).await;
    }
    late.settle().await;
    assert!(stored(&late.device, SAVED_VALUES).await > 0);
    let held = "SELECT header,body FROM secure_operations ORDER BY author,sequence";
    let held = stored_frames(&loser.replica, held).await;
    late.device.receive(&held).await;
    late.settle().await;
    let copies = late.device.replica.copies_set_aside().await.unwrap();
    assert!(copies.is_empty(), "{copies:?}");
    assert_eq!(stored(&late.device, ASIDES).await, 0);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn losing_the_read_right_to_a_saved_table_lets_a_stopped_one_go_on() {
    let late = rivals(Race::LosesALongNote).await.late;
    late.import("notes").await;
    let replica = &late.device.replica;
    let used = stored(&late.device, SPACE_USED).await;
    replica.set_aside_limit(used + 1).await;
    late.stage_from(&late.source, "members").await;
    let members = late.c.scope("members");
    for _ in 0..2 {
        let refused = replica.finish_rebootstrap(members).await;
        assert!(
            matches!(&refused, Err(Error::Application(error)) if error.is::<crate::network::LastCopyKept>()),
            "{refused:?}"
        );
    }
    replica.forget_scope_for_test(late.c.scope("notes")).await;
    replica.finish_rebootstrap(members).await.unwrap();
    assert_eq!(stored(&late.device, ASIDES).await, 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_copy_ends_when_the_linked_base_it_waited_for_no_longer_loses() {
    let late = rivals(Race::LosesTheIncrease).await.late;
    late.import("members").await;
    assert_eq!(stored(&late.device, ASIDES).await, 1);
    let replica = &late.device.replica;
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let seats = encode(&late.c.scope("seats")).unwrap();
    inner
        .conn
        .execute(
            "DELETE FROM secure_checkpoints WHERE scope=(SELECT id FROM secure_scope_state WHERE scope=?)",
            [seats],
        )
        .await
        .unwrap();
    drop(inner);
    replica.settle().await.unwrap();
    assert!(replica.copies_set_aside().await.unwrap().is_empty());
    assert_eq!(stored(&late.device, ASIDES).await, 0);
}
