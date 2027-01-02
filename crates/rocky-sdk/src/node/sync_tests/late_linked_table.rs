use crate::{
    Access, Configuration, Database, Invite, Network, Partition, RoleName, Schema, SqlValue,
    SyncMode, TransactionOutcome, TransactionToken,
    database::{
        Install,
        fault::{STOPS, Stage},
        replica_role,
    },
    enrollment::Settings,
    transport::memory::Hub,
};
use serde_json::json;
use std::sync::Arc;

type Failure = crate::Failure;

const STEWARD: RoleName = RoleName::from_static("steward");
const NAMES: &str = "SELECT name FROM members ORDER BY name";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holds {
    EveryPartition,
    GrantedPartitions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LastSeal {
    LeavesTheDroppedWriteOut,
    CoversTheDroppedWrite,
}

fn seating(version: u32) -> Result<Schema, Failure> {
    let of_a_tenant = |name: &str, column: &str, kind: &str| {
        json!({
            "name": name, "class": "replayed",
            "columns": [
                {"name": "tenant", "type": "text", "not_null": true},
                {"name": column, "type": kind, "not_null": true},
            ],
            "primary_key": ["tenant", "id"],
            "partition_by": ["tenant"], "partition_group": "tenants",
        })
    };
    let mut tables = vec![of_a_tenant("members", "name", "text")];
    let mut writes = vec![json!({"table": "members", "access": "write"})];
    let mut assertions = Vec::new();
    if version > 1 {
        tables.push(of_a_tenant("seats", "amount", "integer"));
        writes.push(json!({"table": "seats", "access": "write"}));
        assertions.push(json!({
            "name": "enough_seats",
            "select_sql": "SELECT m.id FROM members m WHERE (SELECT COUNT(*) FROM members o WHERE o.tenant = m.tenant) > (SELECT COALESCE(MIN(s.amount), 1) FROM seats s WHERE s.tenant = m.tenant)",
        }));
    }
    let schema = json!({
        "format": 10, "application": "seating", "version": version,
        "tables": tables, "assertions": assertions,
        "roles": [{"name": "steward", "tables": writes, "per_partition": ["tenants"]}],
    });
    Ok(Schema::parse(&schema.to_string())?)
}

struct Seating {
    root: tempfile::TempDir,
    hub: Arc<Hub>,
}
impl Seating {
    fn configuration(&self, name: &str, version: u32) -> Result<Configuration, Failure> {
        Ok(
            Configuration::new(self.root.path().join(name), &seating(version)?)?
                .network(Network::Owned(self.hub.connector(name)))
                .sync(SyncMode::Manual),
        )
    }
    async fn joined(
        &self,
        name: &str,
        owner: &Database,
        access: Access,
    ) -> Result<Database, Failure> {
        let invitation = owner.invite(Invite::new(access)).await?;
        let joined = self
            .configuration(name, 1)?
            .fixture_person()
            .join(&invitation.code)
            .await?;
        joined.sync_now().await?;
        Ok(joined)
    }
    fn reaches(&self, name: &str, others: &[&str], reachable: bool) {
        for other in others {
            self.hub.set_down(name, other, !reachable);
        }
    }
    fn stops_at(&self, name: &str, stage: Stage) -> Result<(), Failure> {
        let stop = (self.root.path().join(name), stage);
        STOPS.lock().map_err(|_| "poisoned fault")?.push(stop);
        Ok(())
    }
    fn is_partial(&self, name: &str) -> Result<bool, Failure> {
        let settings = Settings::load(&self.root.path().join(name).join("rocky.sqlite"))?;
        let domain = settings.domain()?;
        let role = replica_role(&settings, &domain);
        Ok(role == rocky_secure::ReplicaRole::Partial)
    }
}

fn home() -> Partition {
    Partition::new("tenants", vec![SqlValue::Text("home".into())])
}

async fn add_member(database: &Database, name: &str) -> Result<TransactionToken, Failure> {
    let token = database
        .write(async |tx| {
            tx.execute(
                "INSERT INTO members(tenant,name) VALUES('home',?)",
                vec![SqlValue::Text(name.into())],
            )
            .await?;
            Ok::<_, crate::Error>(tx.token())
        })
        .await?;
    Ok(token)
}

async fn names(database: &Database) -> Result<Vec<String>, Failure> {
    let rows = database.query(NAMES, Vec::new()).await?.collect().await?;
    rows.iter()
        .map(|row| Ok(row.get_at::<String>(0)?))
        .collect()
}

async fn version(database: &Database) -> Result<u32, Failure> {
    Ok(database.status().await?.data.generation.current.schema)
}

type Answers = (Vec<String>, Vec<Option<TransactionOutcome>>);

async fn answers(database: &Database, writes: &[TransactionToken]) -> Result<Answers, Failure> {
    let mut outcomes = Vec::new();
    for write in writes {
        outcomes.push(database.transaction_outcome(*write).await?);
    }
    Ok((names(database).await?, outcomes))
}

async fn a_device_holds_a_new_linked_table_after_its_writers(
    holds: Holds,
    last_seal: LastSeal,
) -> Result<(), Failure> {
    let seating = Seating {
        root: tempfile::tempdir()?,
        hub: Arc::new(Hub::default()),
    };
    let created = seating.configuration("owner", 1)?.create().await?;
    let (owner, identity) = (created.database, Arc::new(created.owner));
    owner.create_partition(&home()).await?;
    let member = seating.joined("member", &owner, Access::Full).await?;
    let late = match holds {
        Holds::EveryPartition => seating.joined("late", &owner, Access::Full).await?,
        Holds::GrantedPartitions => {
            let late = seating
                .joined("late", &owner, Access::Role(STEWARD))
                .await?;
            let person = late.me().await?.person;
            owner.grant_partition(person, &home()).await?;
            late.sync_now().await?;
            late.sync_now().await?;
            late
        }
    };
    assert_eq!(
        seating.is_partial("late")?,
        holds == Holds::GrantedPartitions
    );
    assert!(
        names(&late).await?.is_empty(),
        "the late device reads the partition before the schema changes"
    );
    seating.reaches("late", &["owner", "member"], false);

    owner.close().await?;
    let owner = seating
        .configuration("owner", 2)?
        .identity(identity)
        .open()
        .await?;
    member.sync_now().await?;
    assert_eq!((version(&owner).await?, version(&member).await?), (2, 2));

    seating.reaches("owner", &["member"], false);
    let writes = [
        add_member(&owner, "one").await?,
        add_member(&member, "two").await?,
    ];
    if last_seal == LastSeal::LeavesTheDroppedWriteOut {
        assert!(owner.seal().await?);
    }
    seating.reaches("owner", &["member"], true);
    member.sync_now().await?;
    if last_seal == LastSeal::CoversTheDroppedWrite {
        assert!(owner.seal().await?);
    }
    for _ in 0..2 {
        member.sync_now().await?;
        let _ = owner.sync_now().await;
    }
    let expected = answers(&owner, &writes).await?;
    assert_eq!(expected.0.len(), 1, "one of both writes breaks the rule");
    let dropped_finally: Vec<_> = expected
        .1
        .iter()
        .filter_map(|outcome| match outcome {
            Some(TransactionOutcome::Dropped { sealed, .. }) => Some(*sealed),
            _ => None,
        })
        .collect();
    assert_eq!(
        dropped_finally,
        [last_seal == LastSeal::CoversTheDroppedWrite],
        "{expected:?}"
    );
    assert_eq!(answers(&member, &writes).await?, expected);

    seating.stops_at("late", Stage::SchemaFollow)?;
    seating.reaches("late", &["owner", "member"], true);
    assert!(late.sync_now().await.is_err());
    assert_eq!(version(&late).await?, 1);
    assert_eq!(
        answers(&late, &writes).await?,
        (vec![], vec![None, None]),
        "peers withhold the rows of a schema until the device follows it"
    );
    for _ in 0..3 {
        late.sync_now().await?;
    }
    assert_eq!(version(&late).await?, 2);
    if holds == Holds::GrantedPartitions {
        assert!(
            late.query("SELECT amount FROM seats", Vec::new())
                .await
                .is_err()
        );
        if last_seal == LastSeal::LeavesTheDroppedWriteOut {
            assert_eq!(
                answers(&late, &writes).await?,
                (
                    vec!["one".into(), "two".into()],
                    vec![
                        Some(TransactionOutcome::Applied { sealed: true }),
                        Some(TransactionOutcome::Applied { sealed: false }),
                    ]
                ),
                "the device keeps the write while it lacks the table its rule reads"
            );
        }
        owner
            .grant_partition(late.me().await?.person, &home())
            .await?;
        for _ in 0..3 {
            late.sync_now().await?;
        }
    }
    assert_eq!(
        late.query("SELECT amount FROM seats", Vec::new())
            .await?
            .collect()
            .await?
            .len(),
        0
    );
    assert_eq!(
        answers(&late, &writes).await?,
        expected,
        "{holds:?} {last_seal:?}"
    );
    for (name, device) in [("owner", &owner), ("member", &member)] {
        assert_eq!(answers(device, &writes).await?, expected, "{name}");
    }
    for database in [late, member, owner] {
        database.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_write_beside_a_new_linked_table_is_dropped_everywhere_behind_a_seal()
-> Result<(), Failure> {
    a_device_holds_a_new_linked_table_after_its_writers(
        Holds::EveryPartition,
        LastSeal::LeavesTheDroppedWriteOut,
    )
    .await
}

#[tokio::test]
async fn a_write_beside_a_new_linked_table_is_dropped_everywhere_before_its_seal()
-> Result<(), Failure> {
    a_device_holds_a_new_linked_table_after_its_writers(
        Holds::EveryPartition,
        LastSeal::CoversTheDroppedWrite,
    )
    .await
}

#[tokio::test]
async fn a_partial_device_granted_the_linked_table_late_drops_the_write_behind_a_seal()
-> Result<(), Failure> {
    a_device_holds_a_new_linked_table_after_its_writers(
        Holds::GrantedPartitions,
        LastSeal::LeavesTheDroppedWriteOut,
    )
    .await
}

#[tokio::test]
async fn a_partial_device_granted_the_linked_table_late_drops_the_write_before_its_seal()
-> Result<(), Failure> {
    a_device_holds_a_new_linked_table_after_its_writers(
        Holds::GrantedPartitions,
        LastSeal::CoversTheDroppedWrite,
    )
    .await
}

async fn checks_while_opening_with_a_note_in(partitions: &[&str]) -> Result<u64, Failure> {
    let seating = Seating {
        root: tempfile::tempdir()?,
        hub: Arc::new(Hub::default()),
    };
    let created = seating.configuration("owner", 1)?.create().await?;
    let (owner, identity) = (created.database, Arc::new(created.owner));
    let late = seating
        .joined("late", &owner, Access::Role(STEWARD))
        .await?;
    let person = late.me().await?.person;
    for name in partitions {
        let values = vec![SqlValue::Text((*name).into())];
        let partition = Partition::new("tenants", values);
        owner.create_partition(&partition).await?;
        owner.grant_partition(person, &partition).await?;
    }
    for _ in 0..2 {
        late.sync_now().await?;
    }
    seating.reaches("late", &["owner"], false);
    owner.close().await?;
    let owner = seating
        .configuration("owner", 2)?
        .identity(identity)
        .open()
        .await?;
    for name in partitions {
        owner
            .write(async |tx| {
                let member = vec![SqlValue::Text((*name).into())];
                tx.execute("INSERT INTO members(tenant,name) VALUES(?,'one')", member)
                    .await?;
                Ok::<_, crate::Error>(())
            })
            .await?;
    }
    seating.reaches("late", &["owner"], true);
    for _ in 0..4 {
        late.sync_now().await?;
    }
    assert_eq!(version(&late).await?, 2);
    assert_eq!(names(&late).await?.len(), partitions.len());
    seating.reaches("late", &["owner"], false);
    late.close().await?;
    let configuration = seating.configuration("late", 2)?.fixture_person();
    let late = Database::host(&configuration, Install::Installed, Arc::default()).await?;
    assert_eq!(names(&late.database).await?.len(), partitions.len());
    let node = late.node.upgrade().ok_or("the hosted node stopped")?;
    let checks = node.replica.rechecks_of_skipped_rules().await;
    drop(node);
    late.database.close().await?;
    owner.close().await?;
    Ok(checks)
}

#[tokio::test]
async fn opening_with_notes_in_several_partitions_checks_them_together() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let one = checks_while_opening_with_a_note_in(&["home"]).await?;
            let two = checks_while_opening_with_a_note_in(&["home", "away"]).await?;
            assert!(one > 0, "the device opens with a note");
            assert_eq!(
                two, one,
                "every partition key is installed before the check"
            );
            Ok(())
        })
        .await
}
