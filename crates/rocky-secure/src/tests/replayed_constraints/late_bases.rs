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
        let node = self.device.node.public_key();
        let credentials = self.c.credentials(&self.device.node);
        let (source, target) = (&self.source.replica, &self.device.replica);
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
        target.finish_rebootstrap(scope).await.unwrap();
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
