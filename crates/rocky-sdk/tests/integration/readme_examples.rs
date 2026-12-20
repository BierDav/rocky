use crate::common::Failure;
use rocky_sdk::{
    Access, Affinity, Column, Configuration, Database, DenyReason, Enrollment, ErrorKind,
    IdentityKey, IdentityProvider, Index, Installation, Network, Partition, PersonId, Role,
    RoleName, Schema, Table, params,
};
use std::{path::Path, sync::Arc};

const DOCTOR: RoleName = RoleName::from_static("doctor");

fn clinic() -> Result<Schema, rocky_sdk::Error> {
    let charts = Table::replayed("charts")
        .column(Column::new("ward", Affinity::Text).required())
        .column(Column::new("note", Affinity::Text).required())
        .primary_key(["ward", "id"])
        .partition_by(["ward"])
        .partition_group("ward");
    let doctor = Role::new(DOCTOR)
        .read("wards")
        .append("charts")
        .update_columns("charts", ["note"])
        .per_partition("ward");
    Schema::builder("clinic", 1)
        .table(Table::replayed("wards").column(Column::new("name", Affinity::Text).required()))
        .table(charts)
        .role(doctor)
        .build()
}

async fn open_ward(admin: &Database, doctor: PersonId, ward: &str) -> Result<(), rocky_sdk::Error> {
    let partition = Partition::new("ward", params![ward]);
    admin.create_partition(&partition).await?;
    admin.grant_partition(doctor, &partition).await?;
    let admit = "INSERT INTO charts(ward, note) VALUES(?, 'admitted')";
    admin
        .write(async |tx| {
            tx.execute(admit, params![ward]).await?;
            Ok(())
        })
        .await
}

async fn readers(
    admin: &Database,
    partition: &Partition,
) -> Result<Vec<PersonId>, rocky_sdk::Error> {
    let people = admin.people().await?;
    Ok(people
        .into_iter()
        .filter(|person| {
            person.partitions.contains(partition)
                || matches!(person.access, Access::Full | Access::Read)
        })
        .map(|person| person.id)
        .collect())
}

fn ledger() -> Result<Schema, rocky_sdk::Error> {
    let accounts = Table::replayed("accounts")
        .column(Column::new("name", Affinity::Text).required())
        .column(
            Column::new("currency", Affinity::Text)
                .required()
                .default("EUR"),
        )
        .index(Index::new("accounts_by_name", ["name"]).unique());
    let entries = Table::replayed("entries")
        .column(
            Column::new("account", Affinity::Blob)
                .required()
                .references("accounts"),
        )
        .column(Column::new("cents", Affinity::Integer).required())
        .column(Column::new("booked", Affinity::Integer).required())
        .index(Index::new("entries_by_account", ["account"]).descending("booked"));
    Schema::builder("ledger", 1)
        .table(accounts)
        .table(entries)
        .build()
}

fn notes(version: u32) -> Result<Schema, rocky_sdk::Error> {
    let mut notes =
        Table::replayed("notes").column(Column::new("title", Affinity::Text).required());
    let mut schema = Schema::builder("notes", version);
    if version >= 2 {
        notes = notes.column(Column::new("slug", Affinity::Text));
        schema = schema.migration(2, [FILL_SLUGS]);
    }
    schema.table(notes).build()
}

const FILL_SLUGS: &str = "UPDATE notes SET slug = lower(title) WHERE slug IS NULL";

async fn fill_slugs(database: &Database) -> Result<(), rocky_sdk::Error> {
    database
        .write(async |tx| {
            tx.execute(FILL_SLUGS, params![]).await?;
            Ok(())
        })
        .await
}

fn shop(version: u32) -> Result<Schema, rocky_sdk::Error> {
    let mut customers = Table::replayed("customers")
        .column(Column::new("code", Affinity::Text).required())
        .primary_key(["code"]);
    let orders = Table::replayed("orders")
        .column(Column::new("customer", Affinity::Text).required())
        .column(Column::new("cents", Affinity::Integer).required());
    let mut schema = Schema::builder("shop", version);
    if version >= 2 {
        customers = customers.column(Column::new("vip", Affinity::Integer).default(0));
        schema = schema.migration(2, [MARK_VIPS]);
    }
    schema.table(customers).table(orders).build()
}

const MARK_VIPS: &str = "UPDATE customers SET vip = 1 \
    WHERE code IN (SELECT customer FROM orders WHERE cents >= 100000)";

async fn link_device(
    existing: &Database,
    new_device: Configuration,
    identity: Arc<IdentityKey>,
) -> Result<Database, Box<dyn std::error::Error>> {
    let contact = existing.contact().await?;
    let pending = new_device.identity(identity).link(&contact.uri).await?;
    let requests = existing.link_requests().await?;
    let request = requests
        .iter()
        .find(|request| request.device == pending.device() && &request.code == pending.code())
        .ok_or("no matching link request")?;
    existing.approve_link(request.device, &request.code).await?;
    Ok(pending.confirm().await?)
}

mod one_device {
    include!("../../examples/one_device.rs");
    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        main()
    }
}

mod refused_write {
    include!("../../examples/refused_write.rs");
    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        main()
    }
}

mod renamed_column {
    include!("../../examples/renamed_column.rs");
    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        main()
    }
}

mod two_devices {
    include!("../../examples/two_devices.rs");
    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        main()
    }
}

fn repository() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

#[test]
fn every_rust_block_in_the_readme_appears_verbatim_in_its_example_file() -> Result<(), Failure> {
    let readme = std::fs::read_to_string(repository().join("README.md"))?;
    let mut lines = readme.lines();
    let mut checked = Vec::new();
    while let Some(line) = lines.next() {
        let Some(info) = line.strip_prefix("```rust") else {
            continue;
        };
        let file = info.trim();
        assert!(
            !file.is_empty(),
            "a Rust block in the README must name its example file after ```rust"
        );
        let block: String = lines
            .by_ref()
            .take_while(|line| *line != "```")
            .map(|line| format!("{line}\n"))
            .collect();
        let source = std::fs::read_to_string(repository().join(file))?;
        assert!(
            source.contains(&block),
            "the README's block for {file} differs from the file; copy one into the other"
        );
        checked.push(file.to_owned());
    }
    assert!(
        checked.len() >= 2,
        "the README shows the one- and two-device examples: {checked:?}"
    );
    Ok(())
}

async fn charts(database: &Database) -> Result<Vec<String>, rocky_sdk::Error> {
    database
        .query("SELECT note FROM charts", params![])
        .await?
        .collect()
        .await?
        .iter()
        .map(|row| Ok(row.get("note")?))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_readme_partition_flow_denies_a_read_before_the_grant_and_lists_its_readers()
-> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = std::sync::Arc::new(rocky_sdk::transport::memory::Hub::default());
    let schema = clinic()?;
    let configure = |name: &str| {
        rocky_sdk::Configuration::new(root.path().join(name), &schema).map(|configuration| {
            configuration.network(rocky_sdk::Network::Owned(hub.connector(name)))
        })
    };
    let admin = configure("admin")?.create().await?;
    let admin = crate::common::Device::new(admin)?;
    let invitation = admin
        .database
        .invite(rocky_sdk::Invite::new(Access::Role(DOCTOR)))
        .await?;
    let doctor = crate::common::Device::new(
        configure("doctor")?
            .fixture_person()
            .join(&invitation.code)
            .await?,
    )?;
    let refused = charts(&doctor.database)
        .await
        .err()
        .ok_or("a per-partition role read charts before any grant")?;
    assert!(
        matches!(
            refused.kind(),
            ErrorKind::Denied { reason: DenyReason::PartitionNotGranted { group }, .. } if group == "ward"
        ),
        "{refused:?}"
    );
    let person = doctor.database.me().await?.person;
    open_ward(&admin.database, person, "A").await?;
    for _ in 0..2 {
        crate::support::peerless_ok(doctor.database.sync_now().await)?;
    }
    let seen = "INSERT INTO charts(ward, note) VALUES('A', 'seen')";
    doctor
        .database
        .write(async |tx| tx.execute(seen, params![]).await)
        .await?;
    assert_eq!(charts(&doctor.database).await?.len(), 2);
    let ward = Partition::new("ward", params!["A"]);
    let mut listed = readers(&admin.database, &ward).await?;
    listed.sort_by_key(ToString::to_string);
    let mut expected = vec![admin.database.me().await?.person, person];
    expected.sort_by_key(ToString::to_string);
    assert_eq!(
        listed, expected,
        "the owner reads every partition and the doctor holds A"
    );
    doctor.close().await;
    admin.close().await;
    Ok(())
}

#[tokio::test]
async fn the_readme_ledger_refuses_deleting_an_account_its_entries_reference() -> Result<(), Failure>
{
    let directory = tempfile::tempdir()?;
    let database = rocky_sdk::Configuration::new(directory.path(), &ledger()?)?
        .create()
        .await?
        .database;
    let account = database
        .write(async |tx| {
            let account = tx.next_id("accounts").await?;
            tx.execute(
                "INSERT INTO accounts(id, name) VALUES(?, 'Cash')",
                params![account],
            )
            .await?;
            tx.execute(
                "INSERT INTO entries(account, cents, booked) VALUES(?, 250, 1)",
                params![account],
            )
            .await?;
            Ok::<_, rocky_sdk::Error>(account)
        })
        .await?;
    let currency: String = database
        .query("SELECT currency FROM accounts", params![])
        .await?
        .collect()
        .await?
        .first()
        .ok_or("no account")?
        .get("currency")?;
    assert_eq!(currency, "EUR");
    let refused = database
        .write(async |tx| {
            tx.execute("DELETE FROM accounts WHERE id = ?", params![account])
                .await
        })
        .await
        .err()
        .ok_or("an account its entries reference was deleted")?;
    assert!(
        matches!(refused.kind(), ErrorKind::Sql { .. }),
        "{refused:?}"
    );
    database.close().await?;
    Ok(())
}

async fn note(database: &Database, title: &str) -> Result<(), rocky_sdk::Error> {
    database
        .write(async |tx| {
            tx.execute("INSERT INTO notes(title) VALUES(?)", params![title])
                .await?;
            Ok(())
        })
        .await
}
async fn slugs(database: &Database) -> Result<Vec<Option<String>>, Failure> {
    Ok(database
        .query("SELECT slug FROM notes ORDER BY title", params![])
        .await?
        .collect()
        .await?
        .iter()
        .map(|row| row.get("slug"))
        .collect::<Result<_, _>>()?)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_readme_slug_rule_fills_a_late_write_from_an_older_version_after_sync()
-> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = std::sync::Arc::new(rocky_sdk::transport::memory::Hub::default());
    let (owner_path, member_path) = (root.path().join("owner"), root.path().join("member"));
    let configure = |path: &Path, name: &str, schema: &Schema| {
        crate::common::configuration(
            path,
            schema,
            None,
            Some(crate::common::external_identity(path)),
            Some(rocky_sdk::Network::Owned(hub.connector(name))),
        )
    };
    let owner = crate::common::Device::new(
        crate::common::create_as(
            configure(&owner_path, "owner", &notes(1)?),
            crate::common::external_key(&owner_path),
        )
        .await?,
    )?;
    let invitation = owner.invite_as(rocky_sdk::Access::Full).await;
    let member = crate::common::Device::new(
        configure(&member_path, "member", &notes(1)?)
            .fixture_person()
            .join(&invitation)
            .await?,
    )?;
    crate::common::introduce(&owner, &member).await;
    note(&owner.database, "Early").await?;
    owner.close().await;
    let owner =
        crate::common::Device::new(configure(&owner_path, "owner", &notes(2)?).open().await?)?;
    assert_eq!(slugs(&owner.database).await?, [Some("early".into())]);
    note(&member.database, "Late").await?;
    for device in [&member, &owner, &member] {
        device.sync().await.map_err(|error| error.to_string())?;
    }
    assert_eq!(
        slugs(&owner.database).await?,
        [Some("early".into()), None],
        "the migration ran once at publish, so the late write holds only the column default"
    );
    fill_slugs(&owner.database).await?;
    assert_eq!(
        slugs(&owner.database).await?,
        [Some("early".into()), Some("late".into())]
    );
    owner.close().await;
    member.close().await;
    Ok(())
}

#[test]
fn the_one_device_example_reads_back_its_note() -> Result<(), Box<dyn std::error::Error>> {
    one_device::run()
}

#[test]
fn the_two_device_example_syncs_a_note_over_loopback_tcp() -> Result<(), Box<dyn std::error::Error>>
{
    two_devices::run()
}

#[test]
fn the_refused_write_example_matches_a_clock_value_in_a_replayed_write()
-> Result<(), Box<dyn std::error::Error>> {
    refused_write::run()
}

#[test]
fn the_renamed_column_example_lands_an_offline_write_under_the_new_name()
-> Result<(), Box<dyn std::error::Error>> {
    renamed_column::run()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_readme_device_link_flow_links_a_second_device_and_syncs()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(rocky_sdk::transport::memory::Hub::default());
    let schema = notes(1)?;
    let configure = |name: &str| {
        Configuration::new(root.path().join(name), &schema)
            .map(|config| config.network(rocky_sdk::Network::Owned(hub.connector(name))))
    };
    let created = configure("phone")?.create().await?;
    let identity = Arc::new(created.owner);
    note(&created.database, "Synced").await?;
    let laptop = link_device(&created.database, configure("laptop")?, identity).await?;
    laptop.sync_now().await?;
    let titles: Vec<String> = laptop
        .query("SELECT title FROM notes", params![])
        .await?
        .collect()
        .await?
        .iter()
        .map(|row| row.get("title"))
        .collect::<Result<_, _>>()?;
    assert_eq!(titles, vec!["Synced".to_owned()]);
    laptop.close().await?;
    created.database.close().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_readme_backfill_reads_another_table_uncorrelated_where_a_correlated_read_is_refused()
-> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let created = Configuration::new(root.path(), &shop(1)?)?.create().await?;
    created
        .database
        .write(async |tx| {
            for code in ["ada", "bob"] {
                tx.execute("INSERT INTO customers(code) VALUES(?)", params![code])
                    .await?;
            }
            tx.execute(
                "INSERT INTO orders(customer, cents) VALUES('ada', 150000), ('bob', 500)",
                params![],
            )
            .await
        })
        .await?;
    created.database.close().await?;
    let owner: Arc<IdentityKey> = Arc::new(created.owner);
    let database = Configuration::new(root.path(), &shop(2)?)?
        .identity(owner)
        .open()
        .await?;
    let vips: Vec<(String, i64)> = database
        .query("SELECT code, vip FROM customers ORDER BY code", params![])
        .await?
        .collect()
        .await?
        .iter()
        .map(|row| Ok((row.get("code")?, row.get("vip")?)))
        .collect::<Result<_, rocky_sdk::Error>>()?;
    assert_eq!(vips, [("ada".into(), 1), ("bob".into(), 0)]);
    let refused = database
        .write(async |tx| {
            tx.execute(
                "UPDATE customers SET vip = 1 WHERE EXISTS \
                 (SELECT 1 FROM orders WHERE orders.customer = customers.code)",
                params![],
            )
            .await
        })
        .await
        .err()
        .ok_or("a correlated read of orders was accepted")?;
    assert!(
        matches!(
            refused.kind(),
            ErrorKind::Sql {
                unsupported: Some(rocky_sdk::Unsupported::CorrelatedRead { table }),
                ..
            } if table == "orders"
        ),
        "{refused:?}"
    );
    database.close().await?;
    Ok(())
}

async fn provision(admin: &Database, person: PersonId) -> Result<String, rocky_sdk::Error> {
    let enrollment = admin
        .enroll(Installation::new(person, Access::Full).label("worker"))
        .await?;
    Ok(enrollment.to_string())
}

async fn start_host(
    directory: &Path,
    schema: &Schema,
    person_signer: Arc<dyn IdentityProvider>,
    network: Network,
    provisioning_secret: &str,
) -> Result<Database, rocky_sdk::Error> {
    let enrollment = provisioning_secret.parse::<Enrollment>()?;
    Configuration::new(directory, schema)?
        .identity(person_signer)
        .network(network)
        .open_managed(&enrollment)
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_readme_host_provisions_once_and_opens_twice() -> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let hub = Arc::new(rocky_sdk::transport::memory::Hub::default());
    let schema = clinic()?;
    let admin = Configuration::new(dir.path().join("admin"), &schema)?
        .network(Network::Owned(hub.connector("admin")))
        .create()
        .await?
        .database;
    let signer = Arc::new(IdentityKey::generate());
    let person = PersonId::of(&*signer)?;
    let secret = provision(&admin, person).await?;
    for _ in 0..2 {
        let host = start_host(
            &dir.path().join("host"),
            &schema,
            signer.clone(),
            Network::Owned(hub.connector("host")),
            &secret,
        )
        .await?;
        assert_eq!(host.me().await?.person, person);
        host.close().await?;
    }
    admin.close().await?;
    Ok(())
}
