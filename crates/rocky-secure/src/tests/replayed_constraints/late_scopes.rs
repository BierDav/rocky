use super::late_keys::{
    APPLIED, add, dropped, follow_the_same_path, install_key_of, names, only_linked_by_a_rule,
    outcome, seal_through, stored, write,
};
use super::*;

#[derive(Clone, Copy, Debug)]
enum Comes {
    ByRegistration,
    BySubscription,
}

async fn open_without(c: &Constrained, path: &Path, late: &str, comes: Comes) -> Device {
    let others: Vec<_> = c.names().into_iter().filter(|name| *name != late).collect();
    match comes {
        Comes::ByRegistration => {
            c.open_registering(path, &c.enroll(), &others, &others)
                .await
        }
        Comes::BySubscription => {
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
        Comes::ByRegistration => {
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
        Comes::BySubscription => device.replica.subscribe(c.scope(late)).await.unwrap(),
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
    a_rule_judged_before_its_table_is_held(Some(1), Comes::ByRegistration, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_partition_is_registered_is_judged_again_before_its_seal() {
    a_rule_judged_before_its_table_is_held(Some(1), Comes::ByRegistration, true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_table_is_subscribed_is_judged_again_behind_a_seal() {
    a_rule_judged_before_its_table_is_held(None, Comes::BySubscription, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_table_is_subscribed_is_judged_again_before_its_seal() {
    a_rule_judged_before_its_table_is_held(None, Comes::BySubscription, true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_partition_is_subscribed_is_judged_again_behind_a_seal() {
    a_rule_judged_before_its_table_is_held(Some(1), Comes::BySubscription, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_partition_is_subscribed_is_judged_again_before_its_seal() {
    a_rule_judged_before_its_table_is_held(Some(1), Comes::BySubscription, true).await;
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
                Comes::ByRegistration,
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
                    Comes::BySubscription,
                    deferred,
                    deleted,
                )
                .await;
            }
        }
    }
}
