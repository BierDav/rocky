use super::orphans::follow_main;
use super::*;

const READ: &str = "SELECT name FROM members ORDER BY name";
const AN_UNRELATED_NOTE: &str = "INSERT INTO notes(body,id) VALUES('unrelated',#id)";
const AN_UNRELATED_CHANGE: &str = "UPDATE notes SET body='changed' WHERE body='unknown'";
const AN_OWN_MEMBER: &str = "INSERT INTO members(name,id) VALUES('own',#id)";
const EVERY_MEMBER: &str = "UPDATE members SET name='changed'";
const THAT_READ_MEMBERS: &[&str] = &[
    "UPDATE members SET name='changed' WHERE name='absent'",
    "DELETE FROM members WHERE name='absent'",
    "INSERT INTO notes(body,id) VALUES('of ' || (SELECT count(*) FROM members),#id)",
    "UPDATE notes SET body='of ' || (SELECT count(*) FROM members)",
    "DELETE FROM notes WHERE body IN (SELECT name FROM members)",
    EVERY_MEMBER,
    "DELETE FROM members",
];

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    BeforeItsFirstBase,
    OlderThanASeal,
    WithoutItsBaseBesideAnother,
    WithoutTheKeyOfALaterEntry,
    WithoutAnEarlierEntry,
    WithoutItsKey,
    NotHeld,
}
use State::*;

impl State {
    fn has_the_first_member(self) -> bool {
        !matches!(self, BeforeItsFirstBase | WithoutAnEarlierEntry)
    }
    fn follows_a_seal(self) -> bool {
        matches!(
            self,
            BeforeItsFirstBase | OlderThanASeal | WithoutItsBaseBesideAnother
        )
    }
}

fn unrelated_tables() -> Constrained {
    let table = |name: &str, column: &str| {
        let column = serde_json::json!({"name": column, "type": "text", "not_null": true});
        replayed(name, vec![column].into(), serde_json::json!({}))
    };
    let definition = serde_json::json!({
        "format": 10,
        "application": "unrelated-tables",
        "tables": [table("members", "name"), table("notes", "body")],
    });
    Constrained::build(definition, None, |_| {})
}

async fn import(c: &Constrained, source: &Device, device: &Device, table: &str) {
    let node = device.node.public_key();
    let credentials = c.credentials(&device.node);
    let (source, target) = (&source.replica, &device.replica);
    let scope = c.scope(table);
    let tip = target.followed_tip().await;
    source.admit_peer(node, &credentials, tip).await.unwrap();
    let offered = source.checkpoint_offer(node, &credentials, scope).await;
    let offered = offered.unwrap().expect("a checkpoint at a seal");
    let checkpoint = offered.id().unwrap();
    target.begin_rebootstrap(offered).await.unwrap();
    let mut after = None;
    loop {
        let limit = crate::MAX_SECURE_FRAME;
        let page = source
            .checkpoint_page(node, &credentials, scope, checkpoint, after, limit)
            .await
            .unwrap();
        after = page.next;
        target.stage_checkpoint_page(page).await.unwrap();
        if after.is_none() {
            break;
        }
    }
    target.finish_rebootstrap(scope).await.unwrap();
    target.finalize_path(c.domain).await.unwrap();
}

struct Reached {
    source: Device,
    device: Device,
    note: Vec<EncryptedFrame>,
    first: Vec<EncryptedFrame>,
    second: Vec<EncryptedFrame>,
    one: String,
    two: String,
}

fn later_key(c: &Constrained) -> KeyMaterial {
    KeyMaterial::new(c.scope("members"), 2, [77; 32])
}

async fn reach(c: &Constrained, root: &Path, state: State) -> Reached {
    let mut source = c.open(&root.join("source.db")).await;
    let device = c.open(&root.join("device.db")).await;
    follow_main(c, &source.replica).await;
    crate::tests::exchange_graphs(&source.replica, &device.replica, c.domain).await;
    let member = |name: &str| format!("INSERT INTO members(name,id) VALUES('{name}',#id)");
    source.commit(c, &[AN_UNRELATED_NOTE]).await.unwrap();
    let note = source.fresh().await;
    if state != BeforeItsFirstBase {
        device.receive(&note).await;
    }
    let one = source.commit(c, &[&member("one")]).await.unwrap()[0].to_string();
    let first = source.fresh().await;
    if state.has_the_first_member() {
        device.receive(&first).await;
    }
    if state == WithoutTheKeyOfALaterEntry {
        let key = later_key(c);
        source.replica.install_key_epoch(key).await.unwrap();
    }
    let two = source.commit(c, &[&member("two")]).await.unwrap()[0].to_string();
    let second = source.fresh().await;
    if state.follows_a_seal() {
        crate::tests::seal_main(&source.replica, &c.publisher, c.domain).await;
        source.replica.compact(c.domain, 0).await.unwrap();
        crate::tests::exchange_graphs(&source.replica, &device.replica, c.domain).await;
    }
    match state {
        BeforeItsFirstBase | OlderThanASeal => {}
        WithoutItsBaseBesideAnother => import(c, &source, &device, "notes").await,
        WithoutTheKeyOfALaterEntry | WithoutAnEarlierEntry => device.receive(&second).await,
        WithoutItsKey => device.replica.logout().await,
        NotHeld => {
            let role = crate::ReplicaRole::Partial;
            let role = crate::RoleConfig { role };
            device.replica.set_role(role).await.unwrap();
            device.replica.subscribe(c.scope("notes")).await.unwrap();
        }
    }
    Reached {
        source,
        device,
        note,
        first,
        second,
        one,
        two,
    }
}

async fn answer(device: &Device, c: &Constrained, sql: &str) -> Result<(u64, usize), String> {
    if sql.contains("#id") {
        let written = device.commit(c, &[sql]).await;
        return written
            .map(|ids| (ids.len() as u64, 0))
            .map_err(|error| error.to_string());
    }
    let ran = device.session(c).await.run(sql, vec![]).await;
    ran.map(|ran| (ran.changes, ran.rows.len()))
        .map_err(|error| error.to_string())
}

async fn kinds(device: &Device) -> Vec<crate::BlockerKind> {
    let blockers = device.replica.blockers().await.unwrap();
    blockers.into_iter().map(|blocker| blocker.kind).collect()
}

async fn names(device: &Device, c: &Constrained) -> Vec<String> {
    let rows = device.session(c).await.run(READ, vec![]).await.unwrap();
    let name = |row: Vec<SqlValue>| match row.as_slice() {
        [SqlValue::Text(name)] => name.clone(),
        other => panic!("a name: {other:?}"),
    };
    rows.rows.into_iter().map(name).collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_table_with_older_rows_answers_every_read_and_write() {
    for state in [BeforeItsFirstBase, OlderThanASeal] {
        let c = unrelated_tables();
        let root = rocky_platform::fs::Scratch::new().await;
        let reached = reach(&c, root.path(), state).await;
        println!("== {state:?}: {:?}", kinds(&reached.device).await);
        let missing = format!("DELETE FROM members WHERE id={}", reached.two);
        let statements = [READ, &missing, AN_UNRELATED_NOTE, AN_UNRELATED_CHANGE]
            .into_iter()
            .chain(THAT_READ_MEMBERS.iter().copied())
            .chain([AN_OWN_MEMBER]);
        for sql in statements {
            let answer = answer(&reached.device, &c, sql).await;
            println!("{sql} -> {answer:?}");
            assert!(answer.is_ok(), "{state:?}: {sql} -> {answer:?}");
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_that_reads_a_refused_table_is_refused_for_the_same_reason() {
    let mut wrong = Vec::new();
    for state in [
        WithoutItsBaseBesideAnother,
        WithoutTheKeyOfALaterEntry,
        WithoutAnEarlierEntry,
        NotHeld,
    ] {
        let c = unrelated_tables();
        let root = rocky_platform::fs::Scratch::new().await;
        let reached = reach(&c, root.path(), state).await;
        let device = &reached.device;
        println!("== {state:?}: {:?}", kinds(device).await);
        let read = answer(device, &c, READ).await;
        println!("{READ} -> {read:?}");
        assert!(read.is_err(), "{state:?}: {read:?}");
        let change = |id: &str| format!("UPDATE members SET name=name WHERE id={id}");
        let (found, missing) = (change(&reached.one), change(&reached.two));
        for sql in [AN_UNRELATED_NOTE, AN_UNRELATED_CHANGE] {
            let answer = answer(device, &c, sql).await;
            println!("{sql} -> {answer:?}");
            if answer.is_err() {
                wrong.push(format!("{state:?}: {sql} -> {answer:?}"));
            }
        }
        let changed = answer(device, &c, &found).await;
        println!("{found} -> {changed:?}");
        if state == WithoutTheKeyOfALaterEntry && changed != Ok((1, 0)) {
            wrong.push(format!("{state:?}: {found} -> {changed:?}"));
        }
        let refused = THAT_READ_MEMBERS.iter().copied().chain([missing.as_str()]);
        for sql in refused {
            let answer = answer(device, &c, sql).await;
            println!("{sql} -> {answer:?}");
            if answer.is_ok() || answer != read {
                wrong.push(format!("{state:?}: {sql} -> {answer:?}, read {read:?}"));
            }
        }
        let waits_for_an_entry =
            matches!(state, WithoutTheKeyOfALaterEntry | WithoutAnEarlierEntry);
        let own = answer(device, &c, AN_OWN_MEMBER).await;
        println!("{AN_OWN_MEMBER} -> {own:?}");
        if own.is_ok() != waits_for_an_entry {
            wrong.push(format!("{state:?}: {AN_OWN_MEMBER} -> {own:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn no_write_of_a_device_without_its_keys_is_accepted() {
    let c = unrelated_tables();
    let root = rocky_platform::fs::Scratch::new().await;
    let reached = reach(&c, root.path(), WithoutItsKey).await;
    for sql in THAT_READ_MEMBERS
        .iter()
        .copied()
        .chain([READ, AN_OWN_MEMBER])
    {
        let answer = answer(&reached.device, &c, sql).await;
        println!("{sql} -> {answer:?}");
        assert!(answer.is_err(), "{sql}: {answer:?}");
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_refused_write_leaves_its_transaction_open_and_is_never_replayed() {
    let c = unrelated_tables();
    let root = rocky_platform::fs::Scratch::new().await;
    let reached = reach(&c, root.path(), WithoutAnEarlierEntry).await;
    let session = reached.device.session(&c).await;
    session.run("BEGIN", vec![]).await.unwrap();
    let missing = format!("UPDATE members SET name='changed' WHERE id={}", reached.two);
    for sql in [EVERY_MEMBER, &missing] {
        let refused = session.run(sql, vec![]).await.map(|ran| ran.changes);
        assert!(
            matches!(refused, Err(Error::Sql(SqlError::Unavailable { .. }))),
            "{sql}: {refused:?}"
        );
    }
    let note = Id(session.next_id("notes").await.unwrap());
    let note = format!("INSERT INTO notes(body,id) VALUES('own',{note})");
    assert_eq!(session.run(&note, vec![]).await.unwrap().changes, 1);
    session.run("COMMIT", vec![]).await.unwrap();
    reached.device.receive(&reached.first).await;
    assert_eq!(names(&reached.device, &c).await, ["one", "two"]);
    assert_eq!(reached.device.rows(&c).await["notes"].len(), 2);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_accepted_write_beside_a_later_key_ends_equal_on_every_device() {
    for by_its_key in [true, false] {
        let c = unrelated_tables();
        let root = rocky_platform::fs::Scratch::new().await;
        let mut reached = reach(&c, root.path(), WithoutTheKeyOfALaterEntry).await;
        let sql = match by_its_key {
            true => format!("{EVERY_MEMBER} WHERE id={}", reached.one),
            false => EVERY_MEMBER.to_owned(),
        };
        let accepted = answer(&reached.device, &c, &sql).await;
        let written = reached.device.fresh().await;
        reached.source.receive(&written).await;
        let replica = &reached.device.replica;
        replica.install_key_epoch(later_key(&c)).await.unwrap();
        replica.settle().await.unwrap();
        let third = c.open(&root.path().join("third.db")).await;
        let graphs = (&reached.source.replica, &third.replica);
        crate::tests::exchange_graphs(graphs.0, graphs.1, c.domain).await;
        third
            .replica
            .install_key_epoch(later_key(&c))
            .await
            .unwrap();
        for frames in [&reached.note, &reached.first, &written, &reached.second] {
            third.receive(frames).await;
        }
        let here = names(&reached.device, &c).await;
        println!("{sql} -> {accepted:?}, with the later entry {here:?}");
        let expected = match (by_its_key, &accepted) {
            (true, Ok(_)) => ["changed", "two"],
            (false, Ok(_)) => ["changed", "changed"],
            (false, Err(_)) => ["one", "two"],
            (true, Err(refused)) => panic!("{sql}: {refused}"),
        };
        assert_eq!(here, expected);
        let rows = reached.device.rows(&c).await;
        assert_eq!(rows, reached.source.rows(&c).await);
        assert_eq!(rows, third.rows(&c).await);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_asks_nothing_about_waiting_entries_when_nothing_waits() {
    let c = unrelated_tables();
    let root = rocky_platform::fs::Scratch::new().await;
    let reached = reach(&c, root.path(), OlderThanASeal).await;
    let session = reached.source.session(&c).await;
    session.run(EVERY_MEMBER, vec![]).await.unwrap();
    session.run("BEGIN", vec![]).await.unwrap();
    let missing = "DELETE FROM members WHERE id=X'00'";
    let without_an_id = THAT_READ_MEMBERS.iter().filter(|sql| !sql.contains("#id"));
    for sql in without_an_id.copied().chain([missing]) {
        crate::sqlite::trace_statements(true);
        let ran = session.run(sql, vec![]).await;
        let asked = crate::sqlite::trace_statements(false);
        ran.unwrap();
        let about_the_state: Vec<_> = asked
            .iter()
            .filter(|asked| asked.contains("secure_"))
            .collect();
        assert!(about_the_state.is_empty(), "{sql}: {about_the_state:?}");
    }
}
