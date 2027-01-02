use super::late_keys::{
    APPLIED, WITHOUT_SEATS, add, credentials_without, dropped, follow_the_same_path,
    install_key_of, names, names_in, only_linked_by_a_rule, outcome, replays, seal_through,
    seal_through_the_first_of, stored, write,
};
use super::*;

#[derive(Clone, Copy, Debug)]
enum Comes {
    Registered,
    Subscribed,
    Promoted,
    Granted,
}

async fn open_without(c: &Constrained, path: &Path, late: &str, comes: Comes) -> Device {
    let others: Vec<_> = c.names().into_iter().filter(|name| *name != late).collect();
    match comes {
        Comes::Registered => {
            c.open_registering(path, &c.enroll(), &others, &others)
                .await
        }
        Comes::Granted => {
            let device = c.open(path).await;
            let narrowed = credentials_without(c, &device, late);
            device.replica.renew_credentials(narrowed).await.unwrap();
            device
        }
        Comes::Subscribed | Comes::Promoted => {
            let device = c.open(path).await;
            device
                .replica
                .set_role(crate::RoleConfig {
                    role: crate::ReplicaRole::Partial,
                })
                .await
                .unwrap();
            for name in others {
                device.replica.subscribe(c.scope(name)).await.unwrap();
            }
            device
        }
    }
}

async fn hold(c: &Constrained, device: &Device, late: &str, comes: Comes) {
    match comes {
        Comes::Registered => {
            let tenant = c.tenant.unwrap();
            device
                .replica
                .register_partition(
                    c.scope(late),
                    c.tuple(late, tenant),
                    Constrained::partition_name(tenant),
                )
                .await
                .unwrap();
            install_key_of(c, device, late).await;
        }
        Comes::Subscribed => device.replica.subscribe(c.scope(late)).await.unwrap(),
        Comes::Promoted => device
            .replica
            .set_role(crate::RoleConfig {
                role: crate::ReplicaRole::Full,
            })
            .await
            .unwrap(),
        Comes::Granted => {
            let granted = c.credentials(&device.node);
            device.replica.renew_credentials(granted).await.unwrap();
            let readers = c.names().into_iter();
            let readers = readers.map(|name| (name.to_string(), c.scope(name).encryption));
            device
                .replica
                .install_tables(c.schema.clone(), c.domain, readers.collect())
                .await
                .unwrap();
            install_key_of(c, device, late).await;
        }
    }
}

async fn a_rule_judged_before_its_table_is_held(tenant: Option<i64>, comes: Comes, sealed: bool) {
    let c = only_linked_by_a_rule(tenant);
    let root = rocky_platform::fs::Scratch::new().await;
    let mut keyed = c.open(&root.path().join("keyed.db")).await;
    let mut apart = c.open(&root.path().join("apart.db")).await;
    let device = open_without(&c, &root.path().join("device.db"), "seats", comes).await;
    follow_the_same_path(&c, &keyed, &[&apart, &device]).await;
    let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
    let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
    device.receive(&first).await;
    let before_the_second = device.replica.seal_frontier(c.domain, false).await.unwrap();
    device.receive(&second).await;
    assert_eq!(outcome(&c, &device, &second).await, APPLIED);
    hold(&c, &device, "seats", comes).await;
    let advances = match sealed {
        true => device.replica.seal_frontier(c.domain, false).await.unwrap(),
        false => before_the_second,
    };
    seal_through(&c, &device, advances).await;
    assert_eq!(
        outcome(&c, &device, &second).await,
        dropped(sealed),
        "{tenant:?} {comes:?}"
    );
    assert_eq!(names(&device, &c).await, ["one"]);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_partition_is_registered_is_judged_again_behind_a_seal() {
    a_rule_judged_before_its_table_is_held(Some(1), Comes::Registered, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_partition_is_registered_is_judged_again_before_its_seal() {
    a_rule_judged_before_its_table_is_held(Some(1), Comes::Registered, true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_table_is_subscribed_is_judged_again_behind_a_seal() {
    a_rule_judged_before_its_table_is_held(None, Comes::Subscribed, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_table_is_subscribed_is_judged_again_before_its_seal() {
    a_rule_judged_before_its_table_is_held(None, Comes::Subscribed, true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_partition_is_subscribed_is_judged_again_behind_a_seal() {
    a_rule_judged_before_its_table_is_held(Some(1), Comes::Subscribed, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_partition_is_subscribed_is_judged_again_before_its_seal() {
    a_rule_judged_before_its_table_is_held(Some(1), Comes::Subscribed, true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_the_role_holds_every_table_is_judged_again_behind_a_seal() {
    for tenant in [None, Some(1)] {
        a_rule_judged_before_its_table_is_held(tenant, Comes::Promoted, false).await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_the_role_holds_every_table_is_judged_again_before_its_seal() {
    for tenant in [None, Some(1)] {
        a_rule_judged_before_its_table_is_held(tenant, Comes::Promoted, true).await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_table_is_granted_is_judged_again_behind_a_seal() {
    a_rule_judged_before_its_table_is_held(None, Comes::Granted, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_table_is_granted_is_judged_again_before_its_seal() {
    a_rule_judged_before_its_table_is_held(None, Comes::Granted, true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rule_skipped_before_its_partition_is_registered_survives_every_restart() {
    let c = only_linked_by_a_rule(Some(1));
    let root = rocky_platform::fs::Scratch::new().await;
    let (path, enrolled) = (root.path().join("device.db"), c.enroll());
    let mut keyed = c.open(&root.path().join("keyed.db")).await;
    let mut apart = c.open(&root.path().join("apart.db")).await;
    let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
    let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
    let reopen = async |device: Option<Device>, registered: &[&str]| {
        if let Some(device) = device {
            device.replica.close().await;
        }
        c.open_registering(&path, &enrolled, WITHOUT_SEATS, registered)
            .await
    };
    let device = reopen(None, WITHOUT_SEATS).await;
    device.receive(&first).await;
    let device = reopen(Some(device), WITHOUT_SEATS).await;
    device.receive(&second).await;
    let device = reopen(Some(device), WITHOUT_SEATS).await;
    device.replica.settle().await.unwrap();
    assert_eq!(outcome(&c, &device, &second).await, APPLIED);
    let device = reopen(Some(device), &c.names()).await;
    let device = reopen(Some(device), &c.names()).await;
    install_key_of(&c, &device, "seats").await;
    assert_eq!(outcome(&c, &device, &second).await, dropped(false));
    assert_eq!(names(&device, &c).await, ["one"]);
}

async fn a_device_that_may_never_hold_the_seats(tenant: Option<i64>, comes: Comes) {
    let case = format!("{tenant:?} {comes:?}");
    let c = only_linked_by_a_rule(tenant);
    let root = rocky_platform::fs::Scratch::new().await;
    let mut keyed = c.open(&root.path().join("keyed.db")).await;
    let mut apart = c.open(&root.path().join("apart.db")).await;
    let mut device = open_without(&c, &root.path().join("device.db"), "seats", comes).await;
    follow_the_same_path(&c, &keyed, &[&apart, &device]).await;
    device
        .receive(&write(&c, &mut keyed, &[add(&c, "notes", "first")]).await)
        .await;
    let before_the_members = device.replica.seal_frontier(c.domain, false).await.unwrap();
    let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
    device.receive(&first).await;
    let before_the_second = device.replica.seal_frontier(c.domain, false).await.unwrap();
    let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
    device.receive(&second).await;
    let both = [add(&c, "members", "own"), add(&c, "notes", "own")];
    device
        .commit_over(&c, WITHOUT_SEATS, &[&both[0], &both[1]])
        .await
        .unwrap();
    let own = device.fresh().await;

    let time = crate::now().unwrap();
    device.replica.state_owed_outcomes_for_test(time).await;
    let stated = "SELECT COUNT(*) FROM secure_outcomes";
    assert_eq!(stored(&device, stated).await, 1, "{case}");
    device.replica.settle().await.unwrap();
    let work = async || {
        (
            replays(&device).await,
            device.replica.rechecks_of_skipped_rules().await,
        )
    };
    let before = work().await;
    for _ in 0..3 {
        device.replica.settle().await.unwrap();
    }
    assert_eq!(work().await, before, "settling: {case}");
    seal_through(&c, &device, before_the_members).await;
    assert_eq!(
        work().await,
        before,
        "a seal over an unlinked table: {case}"
    );
    for frames in [&first, &second, &own] {
        assert_eq!(outcome(&c, &device, frames).await, APPLIED, "{case}");
    }
    let session = device.session_over(&c, WITHOUT_SEATS).await;
    assert_eq!(names_in(&session).await, ["one", "own", "two"]);

    hold(&c, &device, "seats", comes).await;
    seal_through(&c, &device, before_the_second).await;
    for frames in [&second, &own] {
        assert_eq!(
            outcome(&c, &device, frames).await,
            dropped(false),
            "held at last: {case}"
        );
    }
    assert_eq!(names(&device, &c).await, ["one"]);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_partial_device_without_a_linked_table_works_as_before_until_it_holds_it() {
    for tenant in [None, Some(1)] {
        a_device_that_may_never_hold_the_seats(tenant, Comes::Subscribed).await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_device_without_a_linked_partition_works_as_before_until_it_is_registered() {
    a_device_that_may_never_hold_the_seats(Some(1), Comes::Registered).await;
}

fn parents_and_children(tenant: Option<i64>, deferred: bool) -> Constrained {
    let mut columns = [
        vec![serde_json::json!({"name": "name", "type": "text", "not_null": true})],
        vec![serde_json::json!({"name": "parent", "type": "blob"})],
    ];
    let mut rest = serde_json::json!({});
    let mut from = vec!["parent"];
    if tenant.is_some() {
        for columns in &mut columns {
            columns.insert(
                0,
                serde_json::json!({"name": "tenant", "type": "integer", "not_null": true}),
            );
        }
        rest = serde_json::json!({
            "primary_key": ["tenant", "id"], "partition_by": ["tenant"], "partition_group": "tenants",
        });
        from.insert(0, "tenant");
    }
    let [parents, children] = columns;
    let mut linked = rest.clone();
    linked["foreign_keys"] = serde_json::json!([
        {"columns": from, "table": "parents", "on_delete": "cascade", "deferred": deferred}
    ]);
    let definition = serde_json::json!({
        "format": 10,
        "application": "late-parents",
        "tables": [
            replayed("parents", parents.into(), rest),
            replayed("children", children.into(), linked),
        ],
    });
    Constrained::build(definition, tenant, |_| {})
}

async fn a_child_judged_before_its_parents_are_held(
    tenant: Option<i64>,
    comes: Comes,
    deferred: bool,
    deleted: bool,
) {
    let case = format!("{tenant:?} {comes:?} deferred={deferred} deleted={deleted}");
    let c = parents_and_children(tenant, deferred);
    let insert = |table: &str, column: &str, value: &str| match tenant {
        Some(tenant) => {
            format!("INSERT INTO {table}(tenant,{column},id) VALUES({tenant},{value},#id)")
        }
        None => format!("INSERT INTO {table}({column},id) VALUES({value},#id)"),
    };
    let root = rocky_platform::fs::Scratch::new().await;
    let mut keyed = c.open(&root.path().join("keyed.db")).await;
    let mut apart = c.open(&root.path().join("apart.db")).await;
    let device = open_without(&c, &root.path().join("device.db"), "parents", comes).await;
    follow_the_same_path(&c, &keyed, &[&apart, &device]).await;
    let alone = write(&c, &mut keyed, &[insert("children", "parent", "NULL")]).await;
    let parent = keyed
        .commit(&c, &[&insert("parents", "name", "'p'")])
        .await
        .unwrap()[0];
    let mut parents = keyed.fresh().await;
    apart.receive(&parents).await;
    if deleted {
        let delete = format!("DELETE FROM parents WHERE id={parent}");
        parents.extend(write(&c, &mut keyed, &[delete]).await);
    }
    let child = insert("children", "parent", &parent.to_string());
    let child = write(&c, &mut apart, &[child]).await;

    device.receive(&alone).await;
    let before_the_child = device.replica.seal_frontier(c.domain, false).await.unwrap();
    device.receive(&child).await;
    let marks = "SELECT COUNT(*) FROM secure_replayed_rederive";
    let judged = (
        outcome(&c, &device, &child).await,
        stored(&device, marks).await,
    );
    hold(&c, &device, "parents", comes).await;
    let held = stored(&device, marks).await;
    seal_through(&c, &device, before_the_child).await;
    let behind_the_seal = (
        outcome(&c, &device, &child).await,
        stored(&device, marks).await,
    );
    println!(
        "late parent {case}: judged {judged:?}, marks once held {held}, behind the seal {behind_the_seal:?}"
    );
    device.receive(&parents).await;
    let children = "SELECT COUNT(*) FROM children";
    for sealed in [false, true] {
        if sealed {
            let everything = device.replica.seal_frontier(c.domain, false).await.unwrap();
            seal_through(&c, &device, everything).await;
        }
        let (expected, rows) = match deleted {
            true => (dropped(sealed), 1),
            false => (Some(TransactionOutcome::Applied { sealed }), 2),
        };
        assert_eq!(outcome(&c, &device, &child).await, expected, "{case}");
        assert_eq!(stored(&device, children).await, rows, "{case}");
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_child_judged_before_its_parent_partition_is_registered_follows_its_parent() {
    for deferred in [false, true] {
        for deleted in [false, true] {
            a_child_judged_before_its_parents_are_held(
                Some(1),
                Comes::Registered,
                deferred,
                deleted,
            )
            .await;
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_child_judged_before_its_parent_table_is_subscribed_follows_its_parent() {
    for tenant in [None, Some(1)] {
        for deferred in [false, true] {
            for deleted in [false, true] {
                a_child_judged_before_its_parents_are_held(
                    tenant,
                    Comes::Subscribed,
                    deferred,
                    deleted,
                )
                .await;
            }
        }
    }
}

fn one_member_at_most() -> Constrained {
    let name = serde_json::json!([{"name": "name", "type": "text", "not_null": true}]);
    let definition = serde_json::json!({
        "format": 10,
        "application": "one-member",
        "tables": [replayed("members", name, serde_json::json!({}))],
        "assertions": [{"name": "one_member", "select_sql": "SELECT m.id FROM members m WHERE (SELECT COUNT(*) FROM members o) > 1"}],
    });
    Constrained::build(definition, None, |_| {})
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_noted_write_is_judged_again_when_its_rule_changes_in_place() {
    let c = only_linked_by_a_rule(None);
    let root = rocky_platform::fs::Scratch::new().await;
    let mut keyed = c.open(&root.path().join("keyed.db")).await;
    let mut apart = c.open(&root.path().join("apart.db")).await;
    let path = root.path().join("device.db");
    let device = open_without(&c, &path, "seats", Comes::Subscribed).await;
    let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
    let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
    device.receive(&first).await;
    device.receive(&second).await;
    device.replica.settle().await.unwrap();
    assert_eq!(outcome(&c, &device, &second).await, APPLIED);
    let mut changed = c.schema.clone();
    changed.assertions = one_member_at_most().schema.assertions;
    let readers = c.names().into_iter();
    let readers = readers.map(|name| (name.to_string(), c.scope(name).encryption));
    device
        .replica
        .change_rules_in_place_for_test(changed, c.domain, readers.collect())
        .await;
    device.replica.settle().await.unwrap();
    assert_eq!(outcome(&c, &device, &second).await, dropped(false));
    let session = device.session_over(&c, WITHOUT_SEATS).await;
    assert_eq!(names_in(&session).await, ["one"]);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_judges_again_what_was_judged_with_a_table_that_is_no_longer_held() {
    for tenant in [None, Some(1)] {
        let c = only_linked_by_a_rule(tenant);
        let root = rocky_platform::fs::Scratch::new().await;
        let mut keyed = c.open(&root.path().join("keyed.db")).await;
        let mut apart = c.open(&root.path().join("apart.db")).await;
        let mut third = c.open(&root.path().join("third.db")).await;
        let device = c.open(&root.path().join("device.db")).await;
        follow_the_same_path(&c, &keyed, &[&apart, &third, &device]).await;
        let note = write(&c, &mut keyed, &[add(&c, "notes", "first")]).await;
        device.receive(&note).await;
        let before_the_members = device.replica.seal_frontier(c.domain, false).await.unwrap();
        let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
        let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
        let last = write(&c, &mut third, &[add(&c, "members", "three")]).await;
        device.receive(&first).await;
        device.receive(&second).await;
        assert_eq!(outcome(&c, &device, &second).await, dropped(false));
        for name in WITHOUT_SEATS {
            device.replica.subscribe(c.scope(name)).await.unwrap();
        }
        device
            .replica
            .set_role(crate::RoleConfig {
                role: crate::ReplicaRole::Partial,
            })
            .await
            .unwrap();
        device.receive(&last).await;
        assert_eq!(outcome(&c, &device, &last).await, APPLIED, "{tenant:?}");
        let before = replays(&device).await;
        seal_through(&c, &device, before_the_members).await;
        assert!(
            replays(&device).await > before,
            "the seal replays what was judged with the seats: {tenant:?}"
        );
        let session = device.session_over(&c, WITHOUT_SEATS).await;
        assert_eq!(names_in(&session).await, ["one", "three", "two"]);
    }
}

pub(super) fn also_linked_to_bans(tenant: Option<i64>) -> Constrained {
    let table = |name: &str, column: &str, kind: &str| {
        let mut columns = vec![serde_json::json!({"name": column, "type": kind, "not_null": true})];
        let mut rest = serde_json::json!({});
        if tenant.is_some() {
            columns
                .push(serde_json::json!({"name": "tenant", "type": "integer", "not_null": true}));
            rest = serde_json::json!({
                "primary_key": ["tenant", "id"], "partition_by": ["tenant"], "partition_group": "tenants",
            });
        }
        replayed(name, columns.into(), rest)
    };
    let [others, seats, bans] = match tenant {
        Some(_) => [
            " WHERE o.tenant = m.tenant",
            " WHERE s.tenant = m.tenant",
            " AND b.tenant = m.tenant",
        ],
        None => ["", "", ""],
    };
    let definition = serde_json::json!({
        "format": 10,
        "application": "seats-and-bans",
        "tables": [
            table("bans", "name", "text"),
            table("members", "name", "text"),
            table("notes", "body", "text"),
            table("seats", "amount", "integer"),
        ],
        "assertions": [
            {"name": "enough_seats", "select_sql": format!("SELECT m.id FROM members m WHERE (SELECT COUNT(*) FROM members o{others}) > (SELECT COALESCE(MIN(s.amount), 1) FROM seats s{seats})")},
            {"name": "not_banned", "select_sql": format!("SELECT m.id FROM members m JOIN bans b ON b.name = m.name{bans}")},
        ],
    });
    Constrained::build(definition, tenant, |_| {})
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_replays_a_noted_write_while_another_linked_table_lacks_a_write() {
    for lacks_a_ban in [false, true] {
        let c = also_linked_to_bans(None);
        let root = rocky_platform::fs::Scratch::new().await;
        let mut keyed = c.open(&root.path().join("keyed.db")).await;
        let mut apart = c.open(&root.path().join("apart.db")).await;
        let path = root.path().join("device.db");
        let device = open_without(&c, &path, "seats", Comes::Subscribed).await;
        follow_the_same_path(&c, &keyed, &[&apart, &device]).await;
        let note = write(&c, &mut keyed, &[add(&c, "notes", "first")]).await;
        device.receive(&note).await;
        let before_the_members = device.replica.seal_frontier(c.domain, false).await.unwrap();
        let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
        device.receive(&first).await;
        let mut seals = vec![before_the_members];
        if lacks_a_ban {
            let _never_received = write(&c, &mut keyed, &[add(&c, "bans", "x")]).await;
            seals.push(keyed.replica.seal_frontier(c.domain, false).await.unwrap());
        }
        let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
        device.receive(&second).await;
        assert_eq!(outcome(&c, &device, &second).await, APPLIED);
        let before = replays(&device).await;
        seal_through_the_first_of(&c, &device, seals).await;
        assert_eq!(
            replays(&device).await > before,
            lacks_a_ban,
            "lacks a ban: {lacks_a_ban}"
        );
        assert_eq!(outcome(&c, &device, &second).await, APPLIED);
    }
}

struct SeveralTenants {
    all: Constrained,
    each: Vec<Constrained>,
    second: Vec<Vec<EncryptedFrame>>,
}

impl SeveralTenants {
    async fn received_by(device: &Device, all: Constrained, root: &Path) -> Self {
        let mut keyed = all.open(&root.join("keyed.db")).await;
        let mut apart = all.open(&root.join("apart.db")).await;
        let each: Vec<_> = [1, 2, 3].map(|tenant| all.for_tenant(tenant)).into();
        let mut received = Vec::new();
        for c in &each {
            let first = write(c, &mut keyed, &[add(c, "members", "one")]).await;
            let second = write(c, &mut apart, &[add(c, "members", "two")]).await;
            device.receive(&first).await;
            device.receive(&second).await;
            assert_eq!(outcome(c, device, &second).await, APPLIED);
            received.push(second);
        }
        Self {
            all,
            each,
            second: received,
        }
    }
    async fn register_the_seats(&self, device: &Device) -> Vec<KeyMaterial> {
        let mut keys = Vec::new();
        for (c, tenant) in self.each.iter().zip([1, 2, 3]) {
            let scope = c.scope("seats");
            device
                .replica
                .register_partition(
                    scope,
                    c.tuple("seats", tenant),
                    Constrained::partition_name(tenant),
                )
                .await
                .unwrap();
            keys.push(KeyMaterial::new(scope, 1, self.all.key(scope)));
        }
        keys
    }
    async fn assert_one_member_each(&self, device: &Device) {
        for (c, second) in self.each.iter().zip(&self.second) {
            assert_eq!(outcome(c, device, second).await, dropped(false));
            let session = device.session_over(c, &["members", "seats"]).await;
            let sql = format!(
                "SELECT name FROM members WHERE tenant={}",
                c.tenant.unwrap()
            );
            let rows = session.run(&sql, vec![]).await.unwrap().rows;
            assert_eq!(rows, [vec![SqlValue::Text("one".into())]]);
        }
    }
}

fn three_tenants() -> Constrained {
    only_linked_by_a_rule(Some(1))
        .with_extra_tenant(2)
        .with_extra_tenant(3)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn the_keys_of_several_partitions_installed_together_cost_one_rebuild() {
    let all = three_tenants();
    let root = rocky_platform::fs::Scratch::new().await;
    let (path, enrolled) = (root.path().join("device.db"), all.enroll());
    let device = all
        .open_registering(&path, &enrolled, WITHOUT_SEATS, WITHOUT_SEATS)
        .await;
    let tenants = SeveralTenants::received_by(&device, all, root.path()).await;
    let work = async || {
        (
            replays(&device).await,
            device.replica.rechecks_of_skipped_rules().await,
        )
    };
    let before = work().await;
    let keys = tenants.register_the_seats(&device).await;
    device.replica.install_key_epochs(keys).await.unwrap();
    let every_write_once = 6;
    assert_eq!(
        work().await,
        (before.0 + every_write_once, before.1 + 1),
        "one rebuild and one check for three partitions"
    );
    tenants.assert_one_member_each(&device).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_stop_between_the_keys_of_several_linked_tables_loses_no_check() {
    for added_before_the_stop in 0..=2 {
        let c = also_linked_to_bans(Some(1));
        let root = rocky_platform::fs::Scratch::new().await;
        let (path, enrolled) = (root.path().join("device.db"), c.enroll());
        let mut keyed = c.open(&root.path().join("keyed.db")).await;
        let mut apart = c.open(&root.path().join("apart.db")).await;
        let device = c
            .open_registering(&path, &enrolled, WITHOUT_SEATS, WITHOUT_SEATS)
            .await;
        let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
        let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
        device.receive(&first).await;
        device.receive(&second).await;
        assert_eq!(outcome(&c, &device, &second).await, APPLIED);
        let mut keys = Vec::new();
        for name in ["seats", "bans"] {
            let scope = c.scope(name);
            let named = (c.tuple(name, 1), Constrained::partition_name(1));
            device
                .replica
                .register_partition(scope, named.0, named.1)
                .await
                .unwrap();
            keys.push(KeyMaterial::new(scope, 1, c.key(scope)));
        }
        for key in keys.iter().take(added_before_the_stop) {
            assert!(device.replica.add_key_epoch(key.clone()).await.unwrap());
        }
        device.replica.close().await;
        let device = c
            .open_registering(&path, &enrolled, WITHOUT_SEATS, &c.names())
            .await;
        device.replica.install_key_epochs(keys).await.unwrap();
        assert_eq!(
            outcome(&c, &device, &second).await,
            dropped(false),
            "keys added before the stop: {added_before_the_stop}"
        );
        assert_eq!(names(&device, &c).await, ["one"]);
    }
}
