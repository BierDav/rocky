use super::orphans::{bookmark, follow_main};
use super::*;
use crate::TipStatement;
use rocky_core::RowApplication;
use rocky_credentials::{AuthorMark, SEAL_FORMAT, SealAction, SealStatement, SignedSeal};

pub(super) async fn install_key_of(c: &Constrained, device: &Device, table: &str) {
    let scope = c.scope(table);
    device
        .replica
        .install_key_epoch(KeyMaterial::new(scope, 1, c.key(scope)))
        .await
        .unwrap();
}

pub(super) async fn seal_through(c: &Constrained, device: &Device, advances: Vec<AuthorMark>) {
    seal_through_the_first_of(c, device, vec![advances]).await;
}

pub(super) async fn seal_through_the_first_of(
    c: &Constrained,
    device: &Device,
    seals: Vec<Vec<AuthorMark>>,
) {
    let mut tip = device.replica.followed_tip().await;
    let (mut statements, mut ids) = (Vec::new(), Vec::new());
    for advances in seals {
        let seal = SignedSeal::sign(
            SealStatement {
                format: SEAL_FORMAT,
                scope: c.domain,
                tip,
                advances,
                abandoned: Vec::new(),
                action: SealAction::Continue {
                    schema: c.app().manifest().hash(),
                },
            },
            &c.publisher,
        )
        .unwrap();
        ids.push(seal.id().unwrap());
        let next = seal.successor().unwrap().unwrap();
        statements.push(TipStatement::Seal(seal));
        statements.push(bookmark(c, Some(tip), next));
        tip = next;
    }
    let id = ids[0];
    device
        .replica
        .publish_tip_statements(&statements)
        .await
        .unwrap();
    device.replica.finalize_path(c.domain).await.unwrap();
    assert!(
        device
            .replica
            .finalized_through(c.domain, id)
            .await
            .unwrap()
    );
}

struct FullTeam {
    reader: Device,
    second: Vec<EncryptedFrame>,
    before_the_second: Vec<AuthorMark>,
}

async fn full_team(c: &Constrained, root: &Path) -> FullTeam {
    let (mut devices, ids, _) = devices(
        c,
        root,
        3,
        &["INSERT INTO teams(name,cap,id) VALUES('red',1,#id)"],
    )
    .await;
    let team = ids[0];
    let reader = devices.pop().unwrap();
    let mut added = Vec::new();
    for (device, email) in devices.iter_mut().zip(["one", "two"]) {
        device
            .commit(
                c,
                &[&format!(
                    "INSERT INTO members(team,email,id) VALUES({team},'{email}',#id)"
                )],
            )
            .await
            .unwrap();
        added.push(device.fresh().await);
    }
    let second = added.pop().unwrap();
    let first = added.pop().unwrap();
    let stamp = |frames: &[EncryptedFrame]| frames[0].operation_ref().unwrap().header.timestamp;
    assert!(stamp(&first) < stamp(&second));
    follow_main(c, &reader.replica).await;
    reader.receive(&first).await;
    let before_the_second = reader.replica.seal_frontier(c.domain, false).await.unwrap();
    FullTeam {
        reader,
        second,
        before_the_second,
    }
}

async fn assert_only_the_first_member_stays(
    c: &Constrained,
    reader: &Device,
    second: &[EncryptedFrame],
    sealed: bool,
) {
    assert_eq!(
        reader
            .replica
            .transaction_outcome(c.transaction(second))
            .await
            .unwrap(),
        Some(TransactionOutcome::Dropped {
            reason: DropReason::Constraint,
            sealed,
        })
    );
    assert_eq!(reader.rows(c).await["members"].len(), 1);
}

async fn reopen_with_the_cap_last(c: &Constrained, full: &FullTeam) {
    full.reader.replica.logout().await;
    full.reader.receive(&full.second).await;
    for table in ["members", "orders", "lines", "ranges", "teams"] {
        install_key_of(c, &full.reader, table).await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_key_returns_is_judged_again_behind_a_seal() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let full = full_team(&c, root.path()).await;
    reopen_with_the_cap_last(&c, &full).await;
    seal_through(&c, &full.reader, full.before_the_second.clone()).await;
    assert_only_the_first_member_stays(&c, &full.reader, &full.second, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_key_returns_is_judged_again_before_its_seal() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let full = full_team(&c, root.path()).await;
    reopen_with_the_cap_last(&c, &full).await;
    let through_the_second = full
        .reader
        .replica
        .seal_frontier(c.domain, false)
        .await
        .unwrap();
    seal_through(&c, &full.reader, through_the_second).await;
    assert_only_the_first_member_stays(&c, &full.reader, &full.second, true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_own_write_is_refused_while_the_key_of_a_table_with_a_foreign_key_to_it_is_missing() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let device = c.open(&root.path().join("device.db")).await;
    device.replica.logout().await;
    install_key_of(&c, &device, "orders").await;
    let session = device
        .replica
        .session([c.scope("orders")].into())
        .await
        .unwrap()
        .sql(SqlOptions::default())
        .await
        .unwrap();
    session.run("BEGIN", vec![]).await.unwrap();
    let id = Id(session.next_id("orders").await.unwrap());
    let refused = session
        .run(
            &format!("INSERT INTO orders(total,id) VALUES(5,{id})"),
            vec![],
        )
        .await;
    assert!(matches!(refused, Err(Error::Sql(SqlError::Denied))));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_judges_a_noted_write_again_even_when_nothing_repaired_it_before() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let full = full_team(&c, root.path()).await;
    full.reader.replica.never_recheck_rules_for_test().await;
    reopen_with_the_cap_last(&c, &full).await;
    assert_eq!(
        full.reader
            .replica
            .transaction_outcome(c.transaction(&full.second))
            .await
            .unwrap(),
        Some(TransactionOutcome::Applied { sealed: false })
    );
    seal_through(&c, &full.reader, full.before_the_second.clone()).await;
    assert_only_the_first_member_stays(&c, &full.reader, &full.second, false).await;
}

const UNPARTITIONED_AND_PARTITIONED: [Option<i64>; 2] = [None, Some(1)];

pub(super) fn only_linked_by_a_rule(tenant: Option<i64>) -> Constrained {
    let table = |name: &str, column: serde_json::Value| {
        let mut columns = vec![column];
        let mut rest = serde_json::json!({});
        if tenant.is_some() {
            columns.insert(
                0,
                serde_json::json!({"name": "tenant", "type": "integer", "not_null": true}),
            );
            rest = serde_json::json!({
                "primary_key": ["tenant", "id"], "partition_by": ["tenant"], "partition_group": "tenants",
            });
        }
        replayed(name, columns.into(), rest)
    };
    let [others, seats] = match tenant {
        Some(_) => [" WHERE o.tenant = m.tenant", " WHERE s.tenant = m.tenant"],
        None => ["", ""],
    };
    let definition = serde_json::json!({
        "format": 10,
        "application": "rule-without-a-foreign-key",
        "tables": [
            table("members", serde_json::json!({"name": "name", "type": "text", "not_null": true})),
            table("notes", serde_json::json!({"name": "body", "type": "text", "not_null": true})),
            table("seats", serde_json::json!({"name": "amount", "type": "integer", "not_null": true})),
        ],
        "assertions": [{"name": "enough_seats", "select_sql": format!(
            "SELECT m.id FROM members m WHERE (SELECT COUNT(*) FROM members o{others}) > (SELECT COALESCE(MIN(s.amount), 1) FROM seats s{seats})"
        )}],
    });
    Constrained::build(definition, tenant, |_| {})
}

pub(super) const WITHOUT_SEATS: &[&str] = &["members", "notes"];

pub(super) fn add(c: &Constrained, table: &str, value: &str) -> String {
    let column = if table == "notes" { "body" } else { "name" };
    match c.tenant {
        Some(tenant) => {
            format!("INSERT INTO {table}(tenant,{column},id) VALUES({tenant},'{value}',#id)")
        }
        None => format!("INSERT INTO {table}({column},id) VALUES('{value}',#id)"),
    }
}

pub(super) async fn write(
    c: &Constrained,
    device: &mut Device,
    statements: &[String],
) -> Vec<EncryptedFrame> {
    device.fresh().await;
    let statements: Vec<&str> = statements.iter().map(String::as_str).collect();
    device.commit(c, &statements).await.unwrap();
    device.fresh().await
}

pub(super) async fn names(device: &Device, c: &Constrained) -> Vec<String> {
    names_in(&device.session(c).await).await
}

pub(super) async fn names_in(session: &crate::SecureSql<TypedRows>) -> Vec<String> {
    session
        .run("SELECT name FROM members ORDER BY name", vec![])
        .await
        .unwrap()
        .rows
        .into_iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Text(name)] => name.clone(),
            other => panic!("a member name: {other:?}"),
        })
        .collect()
}

pub(super) async fn stored(device: &Device, sql: &str) -> i64 {
    let inner = device
        .replica
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    match crate::storage::rows(&inner.conn, sql).await.unwrap()[0][0] {
        SqlValue::Integer(count) => count,
        ref other => panic!("a count: {other:?}"),
    }
}

pub(super) async fn noted(device: &Device) -> i64 {
    stored(
        device,
        "SELECT COUNT(*) FROM secure_replayed WHERE sealed=0 AND dropped IS NULL AND violated IS NOT NULL",
    )
    .await
}

pub(super) async fn replays(device: &Device) -> u64 {
    let inner = device
        .replica
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    inner
        .replayed_transactions
        .load(std::sync::atomic::Ordering::Relaxed)
}

pub(super) async fn assert_nothing_blocks(device: &Device) {
    assert_eq!(device.replica.blockers().await.unwrap(), []);
}

pub(super) async fn follow_the_same_path(c: &Constrained, first: &Device, others: &[&Device]) {
    follow_main(c, &first.replica).await;
    for other in others {
        crate::tests::exchange_graphs(&first.replica, &other.replica, c.domain).await;
    }
}

pub(super) async fn outcome(
    c: &Constrained,
    device: &Device,
    frames: &[EncryptedFrame],
) -> Option<TransactionOutcome> {
    device
        .replica
        .transaction_outcome(c.transaction(frames))
        .await
        .unwrap()
}

pub(super) const APPLIED: Option<TransactionOutcome> =
    Some(TransactionOutcome::Applied { sealed: false });

pub(super) fn dropped(sealed: bool) -> Option<TransactionOutcome> {
    Some(TransactionOutcome::Dropped {
        reason: DropReason::Constraint,
        sealed,
    })
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_key_missing_for_long_stops_no_read_no_write_and_no_other_seal() {
    for tenant in UNPARTITIONED_AND_PARTITIONED {
        let c = only_linked_by_a_rule(tenant);
        let root = rocky_platform::fs::Scratch::new().await;
        let node = c.enroll();
        let mut keyed = c.open(&root.path().join("keyed.db")).await;
        let mut apart = c.open(&root.path().join("apart.db")).await;
        let mut keyless = c
            .open_holding(&root.path().join("keyless.db"), &node, WITHOUT_SEATS)
            .await;
        follow_the_same_path(&c, &keyed, &[&apart, &keyless]).await;
        let note = write(&c, &mut keyed, &[add(&c, "notes", "first")]).await;
        keyless.receive(&note).await;
        let before_the_members = keyless
            .replica
            .seal_frontier(c.domain, false)
            .await
            .unwrap();
        let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
        let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
        keyless.receive(&first).await;
        keyless.receive(&second).await;
        assert_eq!(noted(&keyless).await, 2, "{tenant:?}");
        assert_nothing_blocks(&keyless).await;
        assert_eq!(names(&keyless, &c).await, ["one", "two"]);

        let own = write(&c, &mut keyless, &[add(&c, "members", "three")]).await;
        write(&c, &mut keyless, &[add(&c, "notes", "own")]).await;
        assert_eq!(names(&keyless, &c).await, ["one", "three", "two"]);
        seal_through(&c, &keyless, before_the_members).await;
        assert_eq!(noted(&keyless).await, 3);
        assert_nothing_blocks(&keyless).await;

        install_key_of(&c, &keyless, "seats").await;
        assert_nothing_blocks(&keyless).await;
        assert_eq!(noted(&keyless).await, 0);
        assert_eq!(names(&keyless, &c).await, ["one"]);
        for (frames, expected) in [
            (&first, APPLIED),
            (&second, dropped(false)),
            (&own, dropped(false)),
        ] {
            assert_eq!(outcome(&c, &keyless, frames).await, expected, "{tenant:?}");
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_over_a_noted_write_waits_for_a_verdict_of_a_peer_and_not_for_the_key() {
    for tenant in UNPARTITIONED_AND_PARTITIONED {
        let c = only_linked_by_a_rule(tenant);
        let root = rocky_platform::fs::Scratch::new().await;
        let node = c.enroll();
        let mut keyed = c.open(&root.path().join("keyed.db")).await;
        let mut apart = c.open(&root.path().join("apart.db")).await;
        let keyless = c
            .open_holding(&root.path().join("keyless.db"), &node, WITHOUT_SEATS)
            .await;
        follow_the_same_path(&c, &keyed, &[&apart, &keyless]).await;
        let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
        let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
        keyed.receive(&second).await;
        keyless.receive(&first).await;
        keyless.receive(&second).await;
        crate::tests::seal_main(&keyed.replica, &c.publisher, c.domain).await;
        crate::tests::exchange_graphs(&keyed.replica, &keyless.replica, c.domain).await;
        keyless.replica.finalize_path(c.domain).await.unwrap();
        let status = keyless.replica.compaction_status(c.domain).await.unwrap();
        assert_eq!(status.finalized, None, "{tenant:?}");
        assert!(
            status
                .waiting
                .as_ref()
                .is_some_and(|reason| reason.starts_with(crate::replica::VERDICT_WAITS)),
            "{status:?}"
        );
        assert_eq!(names(&keyless, &c).await, ["one", "two"]);

        keyed.replica.finalize_path(c.domain).await.unwrap();
        keyless.receive(&keyed.fresh().await).await;
        keyless.replica.finalize_path(c.domain).await.unwrap();
        let status = keyless.replica.compaction_status(c.domain).await.unwrap();
        assert!(status.finalized.is_some(), "{status:?}");
        assert_eq!(outcome(&c, &keyless, &second).await, dropped(true));
        assert_eq!(noted(&keyless).await, 0);
        assert_eq!(names(&keyless, &c).await, ["one"]);
        install_key_of(&c, &keyless, "seats").await;
        assert_eq!(names(&keyless, &c).await, names(&keyed, &c).await);
        assert_nothing_blocks(&keyless).await;
    }
}

async fn an_own_write_beside_a_sealed_member(
    c: &Constrained,
    root: &Path,
) -> (Device, Vec<AuthorMark>, Vec<EncryptedFrame>) {
    let mut keyed = c.open(&root.join("keyed.db")).await;
    let mut device = c.open(&root.join("device.db")).await;
    follow_the_same_path(c, &keyed, &[&device]).await;
    let first = write(c, &mut keyed, &[add(c, "members", "one")]).await;
    device.receive(&first).await;
    let before_the_own = device.replica.seal_frontier(c.domain, false).await.unwrap();
    device.replica.forget_key(c.scope("seats")).await;
    let own = write(
        c,
        &mut device,
        &[add(c, "members", "own"), add(c, "notes", "own")],
    )
    .await;
    assert_eq!(names(&device, c).await, ["one", "own"]);
    (device, before_the_own, own)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_own_write_accepted_without_a_key_is_checked_once_the_key_is_there() {
    for tenant in UNPARTITIONED_AND_PARTITIONED {
        for sealed in [false, true] {
            let c = only_linked_by_a_rule(tenant);
            let root = rocky_platform::fs::Scratch::new().await;
            let (device, before_the_own, own) =
                an_own_write_beside_a_sealed_member(&c, root.path()).await;
            install_key_of(&c, &device, "seats").await;
            let advances = match sealed {
                true => device.replica.seal_frontier(c.domain, false).await.unwrap(),
                false => before_the_own,
            };
            seal_through(&c, &device, advances).await;
            assert_eq!(
                outcome(&c, &device, &own).await,
                dropped(sealed),
                "{tenant:?}"
            );
            assert_eq!(names(&device, &c).await, ["one"]);
            assert_eq!(
                device
                    .replica
                    .transaction_violation(c.transaction(&own))
                    .await
                    .unwrap()
                    .as_deref(),
                Some("assertion enough_seats failed")
            );
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn no_outcome_of_an_own_write_is_stated_while_a_rule_is_unchecked() {
    let c = only_linked_by_a_rule(None);
    let root = rocky_platform::fs::Scratch::new().await;
    let (device, _, own) = an_own_write_beside_a_sealed_member(&c, root.path()).await;
    let stated = "SELECT COUNT(*) FROM secure_outcomes";
    let time = crate::now().unwrap();
    device.replica.state_owed_outcomes_for_test(time).await;
    assert_eq!(stored(&device, stated).await, 0);
    install_key_of(&c, &device, "seats").await;
    device.replica.state_owed_outcomes_for_test(time).await;
    assert_eq!(stored(&device, stated).await, 1);
    assert_eq!(outcome(&c, &device, &own).await, dropped(false));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn both_orders_of_the_keys_end_the_same() {
    for tenant in UNPARTITIONED_AND_PARTITIONED {
        for order in [["members", "seats", "notes"], ["seats", "members", "notes"]] {
            let c = only_linked_by_a_rule(tenant);
            let root = rocky_platform::fs::Scratch::new().await;
            let mut keyed = c.open(&root.path().join("keyed.db")).await;
            let mut apart = c.open(&root.path().join("apart.db")).await;
            let device = c.open(&root.path().join("device.db")).await;
            let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
            let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
            device.receive(&first).await;
            device.replica.logout().await;
            device.receive(&second).await;
            for table in order {
                install_key_of(&c, &device, table).await;
            }
            assert_eq!(
                outcome(&c, &device, &second).await,
                dropped(false),
                "{tenant:?} {order:?}"
            );
            assert_eq!(names(&device, &c).await, ["one"]);
            assert_nothing_blocks(&device).await;
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn the_note_survives_a_restart_between_every_two_steps() {
    for tenant in UNPARTITIONED_AND_PARTITIONED {
        let c = only_linked_by_a_rule(tenant);
        let root = rocky_platform::fs::Scratch::new().await;
        let (path, node) = (root.path().join("device.db"), c.enroll());
        let reopen = async |device: Device, keyed: &[&str]| {
            device.replica.close().await;
            c.open_holding(&path, &node, keyed).await
        };
        let mut keyed = c.open(&root.path().join("keyed.db")).await;
        let mut apart = c.open(&root.path().join("apart.db")).await;
        let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
        let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;

        let device = c.open_holding(&path, &node, WITHOUT_SEATS).await;
        device.receive(&first).await;
        let device = reopen(device, WITHOUT_SEATS).await;
        assert_eq!(noted(&device).await, 1, "after a received write");
        device.receive(&second).await;
        let mut device = reopen(device, WITHOUT_SEATS).await;
        let own = write(&c, &mut device, &[add(&c, "members", "own")]).await;
        let device = reopen(device, WITHOUT_SEATS).await;
        assert_eq!(noted(&device).await, 3, "after an own write");
        assert_nothing_blocks(&device).await;

        device.replica.never_recheck_rules_for_test().await;
        install_key_of(&c, &device, "seats").await;
        assert_eq!(
            noted(&device).await,
            3,
            "the key is there and nothing else ran"
        );
        let device = reopen(device, &["seats"]).await;
        device.replica.settle().await.unwrap();
        let device = reopen(device, WITHOUT_SEATS).await;
        let device = reopen(device, &c.names()).await;
        device.replica.settle().await.unwrap();
        assert_eq!(noted(&device).await, 0);
        assert_eq!(names(&device, &c).await, ["one"], "{tenant:?}");
        for frames in [&second, &own] {
            assert_eq!(outcome(&c, &device, frames).await, dropped(false));
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_restart_between_the_mark_and_the_rebuild_loses_nothing() {
    for tenant in UNPARTITIONED_AND_PARTITIONED {
        let c = only_linked_by_a_rule(tenant);
        let root = rocky_platform::fs::Scratch::new().await;
        let (path, node) = (root.path().join("device.db"), c.enroll());
        let mut keyed = c.open(&root.path().join("keyed.db")).await;
        let mut apart = c.open(&root.path().join("apart.db")).await;
        let first = write(&c, &mut keyed, &[add(&c, "members", "one")]).await;
        let second = write(&c, &mut apart, &[add(&c, "members", "two")]).await;
        let device = c.open_holding(&path, &node, WITHOUT_SEATS).await;
        device.receive(&first).await;
        device.receive(&second).await;
        device.replica.never_recheck_rules_for_test().await;
        install_key_of(&c, &device, "seats").await;
        device.replica.only_mark_unchecked_rules_for_test().await;
        assert_eq!(noted(&device).await, 0);
        assert_eq!(
            stored(&device, "SELECT COUNT(*) FROM secure_replayed_rederive").await,
            1
        );
        device.replica.close().await;
        let device = c.open_holding(&path, &node, &c.names()).await;
        device.replica.settle().await.unwrap();
        assert_eq!(names(&device, &c).await, ["one"], "{tenant:?}");
        assert_eq!(outcome(&c, &device, &second).await, dropped(false));
        assert_nothing_blocks(&device).await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_standing_note_costs_no_rebuild() {
    for tenant in UNPARTITIONED_AND_PARTITIONED {
        let c = only_linked_by_a_rule(tenant);
        let root = rocky_platform::fs::Scratch::new().await;
        let (device, _, own) = an_own_write_beside_a_sealed_member(&c, root.path()).await;
        let before = replays(&device).await;
        for _ in 0..3 {
            device.replica.settle().await.unwrap();
        }
        assert_eq!(replays(&device).await, before, "{tenant:?}");
        assert_eq!(noted(&device).await, 1, "no rule reads the notes");
        assert_eq!(outcome(&c, &device, &own).await, APPLIED);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rebuild_that_skips_the_rule_again_keeps_the_note() {
    for tenant in UNPARTITIONED_AND_PARTITIONED {
        let c = only_linked_by_a_rule(tenant);
        let root = rocky_platform::fs::Scratch::new().await;
        let (device, _, own) = an_own_write_beside_a_sealed_member(&c, root.path()).await;
        device
            .replica
            .mark_rederive_for_test(c.scope("members"))
            .await
            .unwrap();
        device.replica.settle().await.unwrap();
        assert_nothing_blocks(&device).await;
        assert_eq!(noted(&device).await, 2, "the rebuild judged both members");
        assert_eq!(outcome(&c, &device, &own).await, APPLIED);
        install_key_of(&c, &device, "seats").await;
        assert_eq!(outcome(&c, &device, &own).await, dropped(false));
        assert_eq!(names(&device, &c).await, ["one"], "{tenant:?}");
    }
}

pub(super) fn credentials_without(
    c: &Constrained,
    device: &Device,
    table: &str,
) -> CredentialChain {
    let mut credentials = c.credentials(&device.node);
    let certificate = credentials.certificate().unwrap().clone();
    let mut narrowed = credentials.0.remove(0).capability;
    narrowed
        .grants
        .retain(|grant| grant.scope != c.scope(table));
    CredentialChain(vec![
        SignedCapability::sign(narrowed, &c.publisher).unwrap(),
    ])
    .with_certificate(certificate)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_table_unreadable_for_good_costs_nothing_lasting() {
    let c = only_linked_by_a_rule(None);
    let root = rocky_platform::fs::Scratch::new().await;
    let (device, _, own) = an_own_write_beside_a_sealed_member(&c, root.path()).await;
    device
        .replica
        .state_owed_outcomes_for_test(crate::now().unwrap())
        .await;
    let stated = "SELECT COUNT(*) FROM secure_outcomes";
    assert_eq!(stored(&device, stated).await, 0);
    device
        .replica
        .renew_credentials(credentials_without(&c, &device, "seats"))
        .await
        .unwrap();
    device.replica.settle().await.unwrap();
    assert_nothing_blocks(&device).await;
    assert_eq!(outcome(&c, &device, &own).await, APPLIED);
    device
        .replica
        .state_owed_outcomes_for_test(crate::now().unwrap())
        .await;
    assert_eq!(stored(&device, stated).await, 1);
    device
        .commit_over(&c, WITHOUT_SEATS, &[&add(&c, "members", "later")])
        .await
        .unwrap();
    let work = (
        replays(&device).await,
        device.replica.rechecks_of_skipped_rules().await,
    );
    for _ in 0..3 {
        device.replica.settle().await.unwrap();
    }
    assert_eq!(
        (
            replays(&device).await,
            device.replica.rechecks_of_skipped_rules().await
        ),
        work
    );
    let session = device.session_over(&c, WITHOUT_SEATS).await;
    assert_eq!(names_in(&session).await, ["later", "one", "own"]);
}
