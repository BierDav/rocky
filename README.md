# Rocky

Rocky is an embedded SQLite database for Rust apps that keeps a local copy on
each device and syncs it, end-to-end encrypted, between the people its owner
authorizes and their devices. You declare a schema and write SQL in
transactions; Rocky merges concurrent changes, lets the owner and admins invite
and remove people, links each person's devices, and enforces what each person
may read and write, down to tables, columns and partitions. It runs natively
and in the browser. Everything else is yours: UI, servers, the transport you
plug in (iroh, TCP or WebSocket), business rules and backups. Guarantees that
need a global authority, such as gap-free numbers or admitting a ticket once,
come from the optional `rocky-coordinator` crate.

## Install

Depend on Rocky by git tag. `rocky-sdk` has no networking of its own; add
`rocky-tcp` for plain TCP or WebSocket, including a browser's WebSocket, or
`rocky-iroh` for peer-to-peer QUIC with relays and discovery.

```toml
[dependencies]
rocky-sdk = { git = "https://github.com/BierDav/rocky", tag = "v0.1.0-beta.47" }
rocky-tcp = { git = "https://github.com/BierDav/rocky", tag = "v0.1.0-beta.47" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Copy Rocky's dev profile into your own `Cargo.toml`. Cargo applies only the
root package's profile, and unoptimized crypto and SQLite make a debug build's
loopback sync take seconds instead of about 100 ms. Line tables keep file and
line numbers in a dependency's backtrace for less than full debug info costs.

```toml
[profile.dev.package."*"]
opt-level = 2
debug = "line-tables-only"

[profile.dev.package.rocky-core]
opt-level = 3

[profile.dev.package.rocky-credentials]
opt-level = 3
```

Rocky needs Rust 1.99 or later and edition 2024; every published crate sets
`rust-version`, so an older toolchain fails with a clear message. Pin the
toolchain with a `rust-toolchain.toml` next to your `Cargo.toml`:

```toml
[toolchain]
channel = "1.99.0"
```

The first build compiles 121 crates, among them C code (SQLite and ring), so
the host needs a C compiler. With this profile, a cold debug build of an app
that depends on `rocky-sdk` and `rocky-tcp` took 96 s on an 18-core Apple M5
Pro and left 1.7 GB in `target/`; with Cargo's full debug info for
dependencies it took 141 s and 2.4 GB. Adding `rocky-iroh`,
`rocky-coordinator` or `rocky-voter` brings further dependencies and build
time. On a host with less than 8 GB of memory, build with `cargo build -j2`.

## One device

Create a database, declare a table, write in a transaction and read it back.
The table declares no primary key, so Rocky keys it by a generated `id` and
fills it when an insert leaves it out.
The application name in `Schema::builder(application, version)`, like every
table, column and role name, is 1 to 64 ASCII letters, digits or underscores,
not starting with a digit; `build()` checks it and fails with
`SchemaError::InvalidName`.

```rust crates/rocky-sdk/examples/one_device.rs
use rocky_sdk::{Affinity, Column, Configuration, Schema, Table, params};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema = Schema::builder("notes", 1)
        .table(Table::replayed("notes").column(Column::new("body", Affinity::Text).required()))
        .build()?;
    let directory = std::env::temp_dir().join(format!("rocky-one-device-{}", std::process::id()));
    let database = Configuration::new(&directory, &schema)?
        .create()
        .await?
        .database;

    let insert = "INSERT INTO notes(body) VALUES(?)";
    database
        .write(async |tx| tx.execute(insert, params!["Hello, Rocky"]).await)
        .await?;

    let rows = database.query("SELECT body FROM notes", params![]).await?;
    let note: String = rows
        .collect()
        .await?
        .first()
        .ok_or("no note")?
        .get("body")?;
    println!("{note}");
    database.close().await?;
    Ok(std::fs::remove_dir_all(directory)?)
}
```

`Configuration::open` opens the same directory again. `Database` is one handle:
clones share it, every call is a future the caller may drop, and `close` ends
it for every clone.

`Database::write(async |tx| ..)` runs its body as one transaction. It commits
when the body returns `Ok` and rolls back when the body returns `Err`, as a
refused statement does when `?` passes it on, or when the future is dropped.
The body's error is any type that converts from `rocky_sdk::Error`; a body that
ends in its last statement's result needs no annotation, and one that ends in
`Ok(value)` names it, as in `Ok::<_, rocky_sdk::Error>(id)`. One write runs at a
time: a write waits up to `TRANSACTION_TIMEOUT` (5 s) for another and then
fails with `ErrorKind::Busy`, and a write that holds the database longer than
that from its first statement is rolled back and fails with
`ErrorKind::TimedOut`, so keep slow work such as network calls outside the
body. Reads never wait for a write: `query` and `observe` beside an open write
see the last commit, and `status` returns the status last observed before it.
An observer can see a local commit before the `write` future returns. Use
`flush().await?` when the app needs commits from completed writes to be
durable on disk.

`Transaction::execute` and `query` refuse a statement the device's access can
never allow before it runs, with `Denied` naming the `Right`: an `INSERT` needs
`Append`, a `DELETE`, `REPLACE` or `INSERT OR REPLACE` needs `Write`, and an
`UPDATE` needs `Update(column)` for each column it sets, as does each `DO
UPDATE SET` column of an upsert. The check is the same whether the statement
would match rows or none, so a refused statement records nothing; partition
rights are checked as soon as the statement knows its rows. A statement refused
before it runs leaves the transaction open for the body to go on.

`Transaction::execute` returns how many rows its `INSERT`, `UPDATE` or `DELETE`
changed in the local SQLite database: 0 for a read or a guarded `UPDATE` that
matched nothing, and never the rows a cascade or trigger changed. It counts a
row rewritten with identical values, although such a write syncs nothing and
`transaction_outcome` reports no outcome for it, so `transaction_outcome`, not
the count, says what synced.

## Two devices

Alice creates the database and invites Bob over TCP on loopback. Bob joins,
Alice writes, and Bob syncs and reads Alice's note.

```rust crates/rocky-sdk/examples/two_devices.rs
use rocky_sdk::{
    Access, Affinity, Column, Configuration, IdentityKey, Invite, Network, Schema, Table, params,
};
use std::{net::SocketAddr, sync::Arc};

fn loopback() -> Network {
    let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
    rocky_tcp::Options::new(any_port).into()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema = Schema::builder("notes", 1)
        .table(Table::replayed("notes").column(Column::new("body", Affinity::Text).required()))
        .build()?;
    let directory = std::env::temp_dir().join(format!("rocky-two-devices-{}", std::process::id()));

    let alice = Configuration::new(directory.join("alice"), &schema)?
        .network(loopback())
        .create()
        .await?;
    println!(
        "Alice's person key, for the app's secure storage: {}",
        alice.owner.phrase()
    );
    let invitation = alice.database.invite(Invite::new(Access::Full)).await?;

    let bob_key = IdentityKey::generate();
    println!(
        "Bob's person key, for the app's secure storage: {}",
        bob_key.phrase()
    );
    let bob = Configuration::new(directory.join("bob"), &schema)?
        .network(loopback())
        .identity(Arc::new(bob_key))
        .join(&invitation.code)
        .await?;

    let insert = "INSERT INTO notes(body) VALUES(?)";
    alice
        .database
        .write(async |tx| tx.execute(insert, params!["Hello from Alice"]).await)
        .await?;

    let report = bob.sync_now().await?;
    println!("Bob's sync: {report}");
    let rows = bob.query("SELECT body FROM notes", params![]).await?;
    let note: String = rows
        .collect()
        .await?
        .first()
        .ok_or("Bob has no note")?
        .get("body")?;
    println!("Bob reads: {note}");

    bob.close().await?;
    alice.database.close().await?;
    Ok(std::fs::remove_dir_all(directory)?)
}
```

`join` waits for the issuing device's data and pending frames. It tries up to
three sync passes by default. Set `Configuration::join_attempts` to change the
limit. Once enrollment succeeds, an unfinished download returns
`ErrorKind::JoinIncomplete` with its blockers and last pull error, if any.
Use `open` and `sync_now` to resume on that device. To watch the download
from the start, use `start_join` and follow `status_changes` before reading.

`SyncMode::Live`, the default, sends Alice's
commits automatically; `sync_now` makes the example deterministic. Run it with
`cargo run -p rocky-sdk --example two_devices`.

`open` on a directory that holds no database fails with `ErrorKind::NoDatabase`,
and `create` or `join` on one that does with `DatabaseExists`, so a host that
boots unattended opens first and joins on `NoDatabase`. A join that cannot reach
the issuing device fails with `ErrorKind::Service(ServiceError::Unreachable)` or
`TimedOut`, which are retryable and whose `source()` is the transport's error,
such as a refused connection or an untrusted TLS certificate; a code whose
routes no attached transport dials, as a `wss://` route without rocky-tcp's
`websocket` feature, fails with `NoRoute`, which is not. A failure during enrollment keeps
its device key so the issuer can recognize a retry: `open` then fails with
`JoinUnfinished`, and `join` with the same or a newer invitation resumes it.
`Configuration::link` and `PendingLink::confirm` fail the same way when the
other device cannot be reached.

## API map

`Configuration` opens a database and `Database` is everything after. Run
`cargo doc -p rocky-sdk --open` for every type and method; this table names the
ones an application calls, and the sections below explain each.

| Group | Method | For |
| --- | --- | --- |
| Lifecycle | `Configuration::create` | A new database; returns the root and owner keys once |
| | `Configuration::open` | The database already in the directory |
| | `Configuration::join` | Redeems an invitation code on a new device |
| | `Configuration::open_managed` | Opens or replaces a provisioned replica |
| | `Configuration::link` | Adds a device to a person who holds another |
| | `close` | Ends the database for every clone |
| | `flush` | Makes every returned write durable |
| | `logout` | Ends this device's session, optionally deleting its data |
| | `attach`, `detach` | Changes the network after open |
| SQL | `write` | One transaction: `Transaction::execute`, `query`, `next_id` and `token` |
| | `query` | A read outside a transaction |
| | `observe` | A `Stream` of changes to named tables |
| | `transaction_outcome` | Whether a commit applied or was dropped on replay |
| | `acknowledge_drop` | Clears a `WriteDropped` alert |
| Sync | `sync_now` | One sync pass, returning a `SyncReport` |
| | `set_sync` | Switches `SyncMode` |
| | `contact` | How other devices reach this one |
| | `add_peer`, `remove_peer` | Adds or forgets a peer by contact or `DeviceId` |
| People | `me` | Who this device belongs to, what it may do per table and the partitions it holds |
| | `people` | Every member, their access, partitions and devices; admins only |
| | `enroll`, `revoke_enrollment` | Issues or ends an authorization for a managed installation |
| | `invite`, `invitations`, `cancel_invitation` | Issues, lists and cancels invitations |
| | `set_access`, `remove` | Changes or ends a member's access |
| | `make_admin`, `revoke_admin` | Promotes or ends an admin, with the root key |
| | `create_partition`, `grant_partition`, `revoke_partition` | Opens a partition and gives or takes it |
| | `link_requests`, `approve_link`, `unlink` | Adds or ends one of a person's devices |
| Status | `status`, `status_changes` | Blockers, alerts, network and schema, now or as they change |
| | `status().await?.schema_version()` | The schema version installed on this device |

## Keys

| Key | What it is | Who holds it | Needed for |
| --- | --- | --- | --- |
| Root key and its 24-word phrase (`Created::root`, `RootKey`) | The database's offline authority | The owner, offline; Rocky never stores it | `make_admin`, `revoke_admin`, `Installation::admin` and `Counters::register` |
| Person key (`Created::owner`, `IdentityKey`) | One person's identity | The app, in its secure storage; `IdentityKey::phrase` and `IdentityKey::from_phrase` move it as 24 words | `join` and `link`, and any session that signs, through `Configuration::identity`: invitations, links, unlinks and schema publications; a database opened without it reads and writes but refuses those |
| Device key | One device's identity | Rocky, under the database directory or in `Configuration::secrets` | Opening and renewing the device's credentials; it never leaves the device |

`create` is the only call that returns keys: the root and the owner's person
key, once. Every other entry point, `create_with_root`, `open`,
`open_confirmed`, `join` and `PendingLink::confirm`, returns a `Database` and
signs with the key in `Configuration::identity`; a new person joins with
`IdentityKey::generate()` after storing its phrase. The owner's person key is derived from the root, so `RootKey::identity`
recovers it from the root phrase. `PersonId::of(&key)?` names the person any
`IdentityProvider` signs for, as `Invite::for_identity` and `remove` take it.
An `IdentityKey` is not `Clone`: share it as an `Arc<IdentityKey>`, which
`Configuration::identity` accepts as an `Arc<dyn IdentityProvider>`. Later
opens get the person key from `Configuration::identity`, and a call that needs
it without one, `join` and `link` included, is `Denied` with
`IdentityRequired`. `create_with_root(root,
owner)` takes signers the application keeps elsewhere, such as passkey-backed
ones. Rocky never stores a person key: its one persisted form is the 24-word
phrase, which the app keeps in its own storage and reopens with
`IdentityKey::from_phrase`.

## People, access and partitions

`Database::invite(Invite::new(access))` issues an `Invitation` whose `code` a
joiner redeems with `Configuration::join`; admin devices invite, and the joiner
needs the issuing device online when it redeems the code. An invite can add
`partition`s, a `label` for the device and, on the first invitation, the
person, and a validity from one minute to 30 days (`Invite::valid_for`, ten
minutes by default). Every code admits one device once. A default code admits
whoever holds it, as the person whose key is in `Configuration::identity`. A
code prints as one URL-safe line of about 260 characters
with a TCP route and 400 with an iroh route (`Display`, and `FromStr` to read it back) holding a secret, the database, the
issuing device and its routes at issue time: an admin device that issues codes
for later binds a fixed port or sets `rocky_tcp::Options::advertise` to a
stable URL, while iroh routes are keys and stay valid. The code holds no access
or application; the joiner learns them from the issuing device's answer and
fails with `JoinError::OtherApplication` when its schema is another
application's. The issuing device has then admitted the device, so the join
stays unfinished: repeating it in the same directory with the right schema
resumes it. A member's credentials last 180 days by default and renew with an
admin device at a sync, or while opening when they have expired. A member whose
credentials expired, whose access changed or whose granting admin was removed
opens locked while it reaches no admin: reads, writes, signing and `status()`
return `ErrorKind::CredentialsExpired` or `ErrorKind::CredentialsWithdrawn`
until a sync renews them. A write that no peer received before expiry can still
be refused by peers after renewal.
`Database::invitations` lists open and redeemed invitations, and
`cancel_invitation` ends an unused one.

`Access` is `Full`, `Read`, `Store` or `Access::Role(name)`, naming a `Role`
the schema declares with `SchemaBuilder::role`. Declare each role name once as
a constant, as in `const SCANNER: RoleName = RoleName::from_static("scanner");`,
and use the same constant in `Role::new(SCANNER)` and `Access::Role(SCANNER)`,
as `DOCTOR` here. A role reads, writes, appends to or
updates named columns of the tables it lists, and grants on one table compose:
this doctor reads wards, adds charts and edits only their notes, in the wards
they are granted.

```rust crates/rocky-sdk/tests/integration/readme_examples.rs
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
```

### Partitions

`Table::partition_by(columns)` splits a table into partitions by those
columns' values, each encrypted under its own key. Each partition belongs to a
partition group, which is the table's own name unless
`Table::partition_group` names one that several tables share, so that one
grant covers all of them. `Role::per_partition(group)` takes the name of a
partition group, not of a table: above, `charts` is in the group `ward`. A
role declared `per_partition` holds no partition of that group until an admin
grants one.

An admin device opens a partition in this order: `create_partition` creates
its key, `grant_partition(person, &partition)` gives it to a person whose role
is `per_partition`, and then the first write lands in it. A write before
`create_partition` is `Denied` with `PartitionNotCreated`, and
`Invite::partition` grants a partition with the invitation instead of
`grant_partition`.

```rust crates/rocky-sdk/tests/integration/readme_examples.rs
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
```

A person whose role is `per_partition` and who holds no partition of the
group is refused every read of the group's tables, a plain `SELECT note FROM
charts` included, with `Denied` and `PartitionNotGranted { group }`, and
`status().blockers()` lists a matching blocker. Rocky refuses on purpose
rather than return no rows, which would look like a ward with no charts: show
the person that they wait for an admin's grant, and read again when
`status_changes()` drops the blocker. Once the person holds a partition, a
read returns the rows of the partitions they hold, also when its filter names
others, and a write into a partition they do not hold, or no longer hold
after `revoke_partition`, is `Denied` with `PartitionNotGranted`.

On any device, `me().await?.partitions` lists the partitions this device holds,
such as a clinician's own patients. To check a particular grant, look for that
partition on the recipient device, then query for the data the screen needs.
The group's `PartitionNotGranted` blocker can clear after the first grant.
`people()` lists each `Person` with the
partitions granted to them in `Person::partitions`. `Full` and `Read` reach
every partition without a grant, so an admin asking who reads a partition
counts them too:

```rust crates/rocky-sdk/tests/integration/readme_examples.rs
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
```

Grants reach every device of the person, including devices that join or link
later. `revoke_partition` takes one back like any narrowing of access: it
rotates the partition's key and revokes the credentials of each of the
person's devices, which get new ones without the partition at their next sync
with an admin device.

A device that learns its access narrowed, at its next sync with an admin
device, deletes what it can no longer read: the rows of a revoked partition or
of a table its access no longer reads, Rocky's copies of them and their
encrypted history, including its own writes there that never synced, since the
credentials they were written under are revoked. A device that loses its last
partition of a table reopens and reads none until it is granted one again, and
then syncs that partition's rows anew.

### Devices, admins and removal

A person links another device with `Configuration::link(contact)` on the new
device, configured with their person key, where `contact` is
`Database::contact().uri` of a device they hold. The person compares
`PendingLink::code` with `Database::link_requests` there, approves with
`approve_link` and finishes with `PendingLink::confirm`:

```rust crates/rocky-sdk/tests/integration/readme_examples.rs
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
```

A person who lost their only device cannot link: an admin `unlink`s the lost
device and invites the person again with `Invite::for_identity(person)` and the
same access, and the replacement joins with the person's key and every
partition they were granted.

`Database::me` says who the device belongs to and what it may do per table.
Admins list members with `people`, change access with `set_access`, and end a
member with `remove(person)`. Narrowing access revokes the person's credentials
and rotates the keys of what they could read. The owner makes and ends admins
with `make_admin(person, root)` and `revoke_admin(person, removal, root)`, where
`Removal::Compromised` also removes the people the admin admitted and ends the
credentials they issued; an admin who should stay a member is invited again.
A promotion or access change reaches each of the person's devices at its next
sync with an admin device, including a device still joining when it was made.
`make_admin` returns once the owner's device recorded the promotion; in
`SyncMode::Live` each promoted device syncs automatically and observes the
promotion on its own `status_changes()`, as in
`while !changes.next().await?.admin() {}`, after which it reads
and administers as an admin.
Admin devices raise `AdminDeviceLinked` and `AdminDeviceUnlinked` alerts when
an admin links or unlinks a device, and `AdminStale` when no device of an admin
was heard from for 30 days (`Configuration::admin_stale_after`).

A removed or unlinked device learns of it at its next sync. It then deletes
every row it holds, in local-only tables too, along with its commits that never
synced, and from then on refuses every read, commit and sync with
`ErrorKind::Removed`, also after reopening. It keeps only what reports
`Removed`: its credentials, the schema and its keys.
`logout(Logout::PurgeOnClose)` deletes those at close, and the directory with
them unless it holds files of the application's own. A device that is offline
cannot know yet: it keeps reading and committing locally until it syncs, and
those commits never reach anyone else.

### Data at rest

Rocky encrypts what devices send and what relays hold, not a device's own
store. `rocky.sqlite` in the database directory holds every row the device can
read, and Rocky's copies of them, in plaintext: any SQLite client that can open
the file reads them. The device's keys are under `secrets` in the directory
unless `Configuration::secrets` keeps them elsewhere. Protect the directory as
the operating system allows: full-disk encryption such as FileVault, BitLocker
or LUKS, the platform's data protection on phones, and file permissions. In a
browser the store lives in the origin's private file system, open to that
origin's code.

SQLite zeroes a deleted row's content in its page with every delete. When a
device deletes rows it can no longer read, SQLite also overwrites the pages it
frees, Rocky releases them and truncates the write-ahead log; a read still
running at that moment delays the truncation to the next checkpoint. Rocky
cannot reach copies outside the database file, such as backups, file system
snapshots, swap or the application's own copies, and a device that has not
synced since a change still holds what it held.

## Unattended hosts

For a host that may lose its directory, keep the person key and an
`Enrollment` in the application's secure configuration. Generate a separate
person key for each service account. A person can have several installations,
each with its own enrollment and one active replica. The label is for display.

On an admin device, issue the enrollment once for the host's public person key.
The printed enrollment is a secret. Debug output omits the secret.

```rust crates/rocky-sdk/tests/integration/readme_examples.rs
async fn provision(admin: &Database, person: PersonId) -> Result<String, rocky_sdk::Error> {
    let enrollment = admin
        .enroll(Installation::new(person, Access::Full).label("worker"))
        .await?;
    Ok(enrollment.to_string())
}
```

For an administrative service account, issue
`Installation::admin(person, root_signer)` instead. The root signs the person's
grant once. The service account needs only its own signer and enrollment.

At every start the host uses the same call, including after a restore.

```rust crates/rocky-sdk/tests/integration/readme_examples.rs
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
```

A managed start requires a network, live or manual sync, and a reachable
issuer. A clean close leaves a single-use revision for the next start. A
crash, stale copy or empty directory can require a new device key. The
issuer serializes claims and reserves the current generation for two
minutes, refreshed while online. A conflicting start must retry after the
other copy closes or its reservation expires. A disconnected writer can
still commit locally. A replacement ends its old device's authority when
the signed revocation arrives.

Rocky stages a fresh copy under the configured directory and checks its
initial pull before selecting it. `database.previous_replica()` names the
previous active copy set aside by this open. If a staged copy itself needs
replacement, Rocky logs its path and retains it and its keys for recovery.
Keep old copies if they may contain local-only
rows or unsent changes. Neither is transferred to a fresh replica. Use
`database.await_durable(token).await?` for a replayed transaction that
must survive the loss of this writer. It runs a sync pass and asks the
issuer to seal and flush the outcome. Check for
`TransactionOutcome::Applied { sealed: true }`, since replay can also drop
a transaction. A lost reply can be retried with the same token while its
outcome is retained.

The local directory is disposable only for data that another surviving
replica can supply. A replacement needs the required history or an
eligible checkpoint. Rocky leaves missing history blocked when it cannot
verify a recovery source. It never uses elapsed time to authorize discarding
writes. Replacing a device releases its membership slot. Each seal signs
only the authors that advanced since its parent. Rocky reconstructs full
coverage along that exact branch, including authors who have since left.
A checkpoint still carries every covered log and row identity bound so a
fresh replica can verify its starting point.

The encoded sizes limit how many authors fit. A tip statement can use
251 KiB, a signed checkpoint 250 KiB and a peer's log summary for one
scope 120 KiB. Rocky rejects an oversized record without dropping author
history. The revocation set holds up to 1,024 live statements.

By default the issuing admin keeps the enrollment authority locally.
Keep that directory and its advertised route stable. Managed admins can
issue enrollments only with a shared authority. To share the
authority, register the database with the [coordinator](#coordinator)
and call `counters.coordinate_enrollments().await?` on each serving admin
before issuing enrollments and after reopening. Keep the clients alive.
The voters serialize updates to encrypted records. They hold no application
rows. An enrollment includes the issuer's contact and as many other
known admin contacts as fit in the 8 KiB grant. Keep at least one of
these issuers reachable with both the authority and the required history.
Retain independent copies of application data and keys.

`admin.revoke_enrollment(enrollment.id()).await?` at the issuing authority
prevents future starts and renewals of the reservation. To retire an
installation, revoke the enrollment first, then `unlink` its current
device to end its credentials. Once an issuer learns of that unlink it
refuses both resume and replacement under the old enrollment. Issue a new
enrollment to start again. A managed replica can only be opened with
its enrollment. For interactive one-time admission use `invite` and `join`.

This change requires matching versions of the peer RPC protocol, the
coordinator request format and the voter ledger. Back up application data
and authority before cutover. An older voter ledger cannot be read in this
format. Reopening hosts from configuration alone cannot recreate a lost
database or its enrollment authority.

Use `status.readiness()` or `status.readiness_for("items")` for local
availability, `status.blockers()` for causes and `status.convergence()`
for evidence from the last sync. An offline reader can be ready. A complete
pass covers the peers known at the time and says nothing about unseen writes.

For a `MissingFrames` blocker, `since` records when this running replica first
observed that gap. `ClearsBy::Peer` identifies a device that offered its first
header. `ClearsBy::NoPeer` means every known eligible peer answered without it.
A new peer or a later sync can change the answer. A header can account for a
position on another table but cannot replace a required row payload.

## How merging works

A transaction is recorded as SQL intents: its statements and their
parameters. Every device replays every transaction in one global order, so a
device's local commit may be reordered when older transactions arrive, which
`observe` reports as a `Rebuild`. A replayed transaction that violates a
constraint, such as a unique index, a foreign key or a `CHECK`, is dropped
whole, on every device; `observe` reports it in `TableChange::dropped`,
`transaction_outcome(token)` says what happened to it, and once the drop is
sealed the writer's device and every admin device raise a `WriteDropped` alert
until `acknowledge_drop(token)`. `TransactionOutcome::Unknown` means the
transaction was decided but this device can't learn how: it took over the
decision from another device, whose checkpoint lists only the 512 newest drops
of each table or partition. Read the rows to see what stands.
`DropReason::Admission` means the writer's
access narrowed between its commit and the replay; a write its access never
allowed is refused at the statement instead.

A row's primary key is its identity on every device. A table that declares one
with `Table::primary_key` holds exactly its declared columns, and a foreign key
references that key: `check_ins.ticket REFERENCES tickets(code)`. When two
devices create the same key offline, the later insert in the global order fails
the key and its transaction is dropped; `INSERT … ON CONFLICT DO UPDATE` replays
onto the same row, and a deleted key may be created again. A table that declares
no key gets a generated `id` holding a `RowIdentity`, which Rocky fills when an
`INSERT … VALUES` omits it and `RETURNING id` reads back;
`Transaction::next_id(table)` allocates one ahead, for example to reference the
row from child rows, and `next_id_in(table, partition_values)` does so in a
partition. A table partitioned by its own id names
the id `next_id` allocated in every insert. Ids need no coordination; gap-free
numbers come from `rocky-coordinator`. A `RowIdentity` prints as 80 hex
characters, its writer's 32 bytes and an 8-byte sequence, and parses back with
`str::parse`; compare it in full and never truncate it for display or lookup, and a `Timestamp` column value prints as RFC 3339 in
UTC. `Transaction::token()` names the transaction for `transaction_outcome`
and drop reports, already inside the body, so an outbox row can store it. A
transaction that changes no replayed row—whether it ran no write statement,
matched zero rows, or left every touched row identical—records and syncs
nothing, so its token never gets an outcome. `flush` makes every write that
returned durable.

`Database::status_changes()` streams snapshots as status changes; in
`SyncMode::Live`, await admin promotion on `status.admin()` and use
`status.blockers()` to see what prevents data from being read.
A removed device learns it at its next sync, after which reads, commits and
`sync_now` fail with `ErrorKind::Removed`.

`Table::local(name)` declares a table whose rows stay on the device: they
never sync, are kept across reopening, are not governed by roles, and are
deleted with the rest when the device is removed. A local table has no
generated `id` and must declare its own `primary_key`. It holds per-device
state, such as a till's parked sales or its offline switch.

### Cost model for `Table::replayed`

Every write transaction that changes at least one row in a `Table::replayed`
table seals and stores a signed, encrypted intent frame for each changed scope
(table or partition), appends it to that scope's replicated log, and ships it
to every peer that holds the scope. Until a scope compacts, each frame stays
in the replica's history, adds to sync traffic and replay work on peers, and
contributes to cross-scope ordering when one transaction mutates multiple
scopes.

Retained history is capped at 64 MiB by default. Every device, member or admin,
relieves its own history once it reaches half the limit, or once it refuses a
change that would fit within the limit by itself. It compacts at a seal it has
already finalized and prunes the oldest operations that seal covers and another
device holds, until a quarter of the limit remains. It first spares the newest
seal, which a rival may still replace, and the last 256 operations of each
table or partition; it gives those up only when sparing them leaves the history
at or above half. A member seals nothing itself, so relief needs an admin that
seals and a sync that brings the seal and reports what the peers hold. An admin
that seals routinely also seals for relief, even while a long sync runs. A
member offline for longer than its limit lasts fails its writes until it syncs
again.

A device prunes the operations of others before its own. An admin that was
offline can bring a rival seal that wins over one the others pruned behind, and
the writes only the losing seal covered must then come back from their authors.
Each device therefore keeps its own operations until every other device, except
removed ones, has confirmed the seal that covers them. A device confirms by
syncing with the author while it follows that seal, or through anything it signs
on top of it that reaches the author, such as the outcome of a transaction over
several tables. From half the limit on,
`AlertKind::WritesAwaitConfirmation { nodes }` names the devices that haven't
confirmed to this one. Each time shown is when this device last accepted a
changed tip or membership digest. Sync with the listed devices, or remove
those that are gone for good. Confirmations are stored, so the devices may be
met one after the other, with restarts in between. One that comes back with an
older state no longer counts as confirmed until it has caught up. A
device gives up its own unconfirmed operations, oldest first, only when its
writes would otherwise stop, and a rival seal can then lose them. Its own writes
fill at most seven eighths of the limit, which leaves room to receive.

When a seal loses, the device takes over the winning state and keeps the rows
that differ in a local copy for as long as writes behind them are missing.
`AlertKind::RowsSetAside { table, copies }` names them. Once the missing writes
are back from their authors, the copy usually disappears by itself; it stays for
review if a final decision may keep rows out. Read it with
`Database::rows_set_aside(&copy, None)` and discard it, together with its linked
tables, with `Database::give_up_last_copy(&copy)`. The copies may take 256 MiB.
Past that, a group of linked tables stays on the losing state until space frees
or `give_up_last_copy` lets it switch without a copy.

A device that lacks pruned history needs a checkpoint, and a checkpoint carries
each row whole. Keep a row below 240 KiB across all its columns; a larger one
cannot reach such a device.

A relieved member serves its own checkpoint for the history it pruned. Members
that lag behind import it when its signer may read and write the whole table. An
admin device does not trust a checkpoint no admin listed: if it lacks history the
member pruned, its reads are blocked by an `UnlistedCheckpoint` until it syncs
with another admin device, which needs no approval, or the application calls
`approve_checkpoint`.

A device that still reaches three quarters of the limit raises
`AlertKind::HistoryNearLimit` in `status().alerts()`, unless it is the database's
only device. The alert also reaches admin devices in its health report, and it
clears once the history falls below half. The device tracks this only while the database stays open; a reopen
starts over and raises the alert again at three quarters.

Past three quarters, a write that starts while a sync runs first waits for the
history to shrink, longer the closer it is to the limit and at most
`TRANSACTION_TIMEOUT`, 5 seconds. This lets sync catch up with an application
that writes faster than its devices replicate. A device that is not syncing
never waits. A write past the cap fails with `ErrorKind::HistoryFull`, which is
not retryable.

A database's only device, an admin with no issuer, saved contact, invitation
being redeemed, unexpired invitation redeemed by an unrevoked device, other
admitted person or other certified device, seals and compacts on its own once its history reaches half
the limit, or once it refuses a write that would fit within the limit by
itself. With no other device to hold a copy, it prunes everything its
checkpoint covers, ignoring the retention policy's `window` and `copies` but
still waiting for its `required` peers, so a local-only database keeps
accepting writes, and a refused write succeeds when retried after that
compaction. Once another device is admitted, even one that has not synced yet,
pruning keeps the window and waits for copies again, including in a compaction
already under way, and a refused write's request for relief stays pending until
a relief pass that started after it prunes as the only device.

When pruning payloads Rocky can keep signed headers to account for gaps across
tables. Peers can relay these headers with their credentials. Compaction
refreshes idle checkpoints once they trail by eight seals and retires positions
covered across the held tables. Every eight seals a member retires headers
using verified position coverage. This leaves its imported checkpoints and
operations intact, so it frees no space for writes.

`database.history_usage().await?` measures stored operation bytes, placement
headers, position records, credentials, signed tip statements and seal images
separately. It scans metadata on demand. The history limit applies to budgeted
operations. Signed ancestry needed to verify seals grows with the graph, and
SQLite files also contain indexes and reusable pages.

An admin device seals on its own once 128 replayed transactions wait unsealed
or its history reaches a quarter of the limit. Each live-linked admin with a
lower node key adds 32 transactions to that count, so linked admins take turns.
A device that knows others seals on its own only while it is in contact with one
that follows its tip, because the others may have sealed that tip meanwhile. The
database's only device needs no contact. Admins split into groups that each
keep contact among themselves still fork the history.
`Configuration::routine_sealing` sets the count with `RoutineSealing::After`,
or turns routine seals off with `RoutineSealing::Manual` so the application
seals with `Database::seal`, for example only on the device holding its leader
lease. An application that turns them off must seal regularly, or members
cannot compact and their writes fail at the hard limit. A manual device still
seals to relieve its history as the database's only device, to cover writes
from an earlier key epoch and to close a schema migration. Manual admins still
count toward the turns of the others, so give every admin the same setting.
`Database::seal` seals only when something was written since the last seal and
returns whether it did; offline, the seal is published on the next sync.
Call it while connected. Without contact it may compete with a seal the others
made of the same tip, as may the seal of a member removed while offline. One of
the two then loses and its writes are replayed on the other.

Design schemas and write loops accordingly:

- **Avoid high-frequency ephemeral telemetry in `Table::replayed`:** periodic
  heartbeats (`seen_at`), live metrics blobs, or polling snapshots that fire
  every few seconds amplify into continuous frame creation, storage growth,
  and sync churn across every peer. Keep ephemeral telemetry outside Rocky
  (for example in an in-memory cache, metrics backend, or transient RPC), or
  in `Table::local` when it is only needed on the local device.
- **Mutate only what changed:** prefer targeted `UPDATE`s or `UPSERT`s over
  blanket `DELETE` + re-`INSERT` loops, and batch related changes into one
  transaction rather than many tiny commits. Scopes whose rows are untouched
  or unchanged by a transaction emit no frame, so periodic pruning queries
  that match zero rows are free on the sync log.

A write must replay identically everywhere, so Rocky refuses some SQL in a
transaction with `ErrorKind::Sql { unsupported, .. }`:

- a clock or random value, such as `datetime('now')` or `random()`, is
  `Unsupported::NonDeterministic(function)`, whose message says to bind the
  value as a parameter instead;
- a `WITH` clause is `Unsupported::With`;
- a subquery that reads another table or partition and refers to the outer row
  is `Unsupported::CorrelatedRead { table }`: Rocky reads the other table once
  when the write runs, so its value cannot vary per outer row; select the
  matching keys without naming the outer table instead, as the backfill under
  [schema evolution](#schema-evolution) does;
- a write to a primary-key column, including `id` and the partition columns, is
  `Unsupported::KeyUpdate`, since a row's key never changes; delete the row and
  insert it again;
- an `INSERT … SELECT` into a table with a generated id that does not name `id`
  is `Unsupported::SelectWithoutId`; insert the rows with `VALUES`, or in a
  migration with `MigrationStep::insert`, and Rocky fills each id;
- `IS ?` and `IS NOT` comparisons are accepted;
- a statement whose intent is over 128 KiB fails at `execute` with
  `ErrorKind::TooLarge` and `Limit::Intent`, and a transaction whose
  statements fit alone but not together fails the same way when `write`
  commits it. A parameter takes its own size plus a few bytes, so a blob of
  about 120 KiB is the largest one statement carries, and an `INSERT … SELECT`
  records the
  rows it read.

### Indexes, defaults and references

`Table::index(Index::new(name, columns))` adds an index; `unique()` refuses two
rows with the same values, `descending(column)` appends a column in descending
order, and `expression` and `filter` index a deterministic expression or only
the rows a predicate holds for. `Column::default(value)` sets what an insert
that omits the column gets.

`Column::references(parent)` references the parent's single-column primary key.
A reference to a generated `id` is a `Blob` column holding the `RowIdentity`,
not its hex text: `build()` compares each reference column's affinity with the
parent key column's and refuses a mismatch with `SchemaError::ReferenceType`,
naming the column and both affinities. `Table::foreign_key(ForeignKey::new(columns,
parent))` references a multi-column key, such as a partitioned parent's
`(partition, id)`.

```rust crates/rocky-sdk/tests/integration/readme_examples.rs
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
```

A foreign key deletes with `DeleteAction::Restrict` unless
`ForeignKey::on_delete` says `Cascade` or `SetNull`: deleting an account its
entries still reference fails at `execute` with `ErrorKind::Sql`, so a ledger
keeps its history. Replay enforces the same rule, partitioned tables included:
when one device deletes an account offline while another books an entry
against it, whichever transaction comes later in the global order is dropped
whole on every device, as for any other constraint. `ForeignKey::deferred`
lets a transaction write a row before the parent it references and checks the
key at commit; a `Restrict` delete is still refused at once.

## Sync

`Configuration::sync` picks the mode a database opens in and `set_sync`
changes it:

| `SyncMode` | Serves peers | Reaches out |
| --- | --- | --- |
| `Live` (default) | Yes | Automatically sends commits and catches up with peers |
| `Manual` | Yes | On `sync_now`, and while opening to renew expired credentials, finish a first sync or publish a schema |
| `Off` | No | Never |

When a peer drops or closes its live link, for example because it restarts, a
`Live` device that dialed the peer redials it on its own, with a backoff that
starts near a second and doubles up to a minute, until the peer answers or the
database closes. After a link closes because authority changed, the next
attempt can run without the usual backoff. Repeated closes still back off.

A successful `write` is a local commit. Live sync may send several commits
together, and delivery can pause while peers catch up, including after
compaction. To react to a change on another device, observe and read the
table on that device.

`sync_now` runs one pass and fails with `ServiceError::SyncOff` when sync is
off and with `NoPeerReached(report)` when no peer reconciled, which is also
what an owner with no other device yet gets. Its `SyncReport` prints as one
line; `complete()` is true when every known peer reconciled or another peer
covered it, and `pulled()` and `pushed()` count encrypted frames transferred
in that pass. For example, `pushed()` can be zero if Live already delivered
the write before the pass began.
`add_peer`, `remove_peer` and `contact` manage peers, each named by its
`DeviceId`. `remove_peer` forgets a peer however the device learned it and
keeps a handover or discovery from bringing it back, also after a restart,
until `add_peer` adds it again; removing an unknown peer succeeds. Each sync
also hands over peers' current routes, so devices form a mesh by default: an
issuer reaches the device that joined with its invitation, peers learn of and
dial each other through a shared peer, and peers follow a device that reopens
on another port, all without `add_peer`. For a hub-and-spoke topology where
clients should connect only to a server and never be dialed by other peers,
open clients with `rocky_tcp::Options::dialer()`: a dial-only device advertises
no route, so peers neither learn one nor try to dial it.

`observe(&["notes"])` returns `TableEvents`, a `Stream` of `TableChange`s for
the named tables, or all tables for an empty list; `TableEvents::next` reads one
without importing `StreamExt`, and the stream ends when the database closes. A
change is a coalesced invalidation, not a row diff: it names the tables to read
again, with their `causes` (`Local`, `Sync`, `Rebuild` or `Authority`, when the
device's access changed what it may read), and every change names a table or a
dropped transaction. `status`
returns a `DatabaseStatus`, and `status_changes` yields one each time it
changes. `status().blockers()` lists data that cannot be read yet, each with
what clears it (`ClearsBy`); a read of such data fails with `ErrorKind::Blocked
{ table, blockers }` naming the same blockers.

Copying a closed database directory is a valid backup. A restored copy that
peers have moved past reads and syncs but refuses to write with
`StoreSuperseded`; invite it again as a new device. A copy that contradicts its
own history refuses to open with `ReplicaDiverged`. Keep that directory: a later
Rocky release may open it, while joining again as a new device loses the writes
it had not synced yet.

## Errors

Every call returns one `rocky_sdk::Error`. Match on `error.kind()`, an
`ErrorKind`; `retryable()` follows from the kind.

```rust crates/rocky-sdk/examples/refused_write.rs
use rocky_sdk::{Affinity, Column, Configuration, ErrorKind, Schema, Table, Unsupported, params};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema = Schema::builder("notes", 1)
        .table(Table::replayed("notes").column(Column::new("body", Affinity::Text).required()))
        .build()?;
    let directory = std::env::temp_dir().join(format!("rocky-refused-{}", std::process::id()));
    let database = Configuration::new(&directory, &schema)?
        .create()
        .await?
        .database;

    let stamped = "INSERT INTO notes(body) VALUES(datetime('now'))";
    let written = database.write(async |tx| tx.execute(stamped, params![]).await);
    let Err(error) = written.await else {
        return Err("a clock value in a replayed write was accepted".into());
    };
    match error.kind() {
        ErrorKind::Sql {
            unsupported: Some(Unsupported::NonDeterministic(function)),
            ..
        } => {
            println!("{function}() differs on every device; bind its value instead: {error}");
        }
        ErrorKind::Denied { need, reason, .. } => println!("cannot {need}: {reason}"),
        _ if error.retryable() => println!("retry later: {error}"),
        _ => return Err(error.into()),
    }
    database.close().await?;
    Ok(std::fs::remove_dir_all(directory)?)
}
```

`Denied { table, need, reason }` names the `Right` the call needed (`Read`,
`Write`, `Append`, `Update(column)`, `Allocate`, `Administer` or `Sign`) and
why the device lacks it:

| `DenyReason` | Cause | What clears it |
| --- | --- | --- |
| `NotGranted` | The person's access does not include the right, whatever partitions they hold | An admin's `set_access` |
| `PartitionNotGranted { group }` | The role grants the right, but the person holds no partition with these values | An admin's `grant_partition` |
| `PartitionNotCreated { group }` | No partition with these values exists | `create_partition` on an admin device |
| `StoreOnly` | A store-only device holds no readable data | Nothing; it is a relay |
| `AdminRequired` | Only an admin may do this | An admin device |
| `OwnerRequired` | Only the root key may do this | `make_admin` or `revoke_admin` with the root |
| `IdentityRequired` | The call signs as the person | `Configuration::identity` |

Other kinds an application meets:

- `Removed`: the person was removed or the device unlinked; nothing clears it.
- `Closed`: the call came after `close`, from any clone; open the database
  again.
- `NoDatabase`, `DatabaseExists` and `JoinUnfinished`: the directory holds no
  database, already holds one, or holds a join to repeat.
- `Blocked { table, blockers }`: the data has not arrived; retry after the
  named blockers clear. It always names at least one.
- `AuthorityChanged`: the device's credentials changed or expired during the
  call, for example right after a grant, a revocation or `make_admin`; retry.
- `Conflict`: a concurrent change conflicted; retry.
- `Busy`: another write held the database for all of `TRANSACTION_TIMEOUT`,
  or too many calls are pending; retry.
- `TimedOut`: the write body held the database past `TRANSACTION_TIMEOUT` and
  was rolled back; move slow work out of the body.
- `TooLarge { limit, size, max }`: a write exceeds a size limit.
- `SchemaMismatch { installed, declared }`: the database runs a schema version
  this application cannot use. When `installed` is newer, it renamed or removed
  something the application declares: upgrade the application. When `declared` is newer,
  an admin device must publish it first, or this device sync with one that has;
  until then every read and write is refused before it runs, while `status` and
  sync keep working.
- `ReplicaDiverged`: the device's copy contradicts its own history and this
  version does not open it; a retry does not clear it. Keep the directory, since
  a later release may open it, and join again as a new device only when its
  unsynced writes can be lost.
- `MigrationFailed { version, step }`: a migration step failed and its version
  was withdrawn; a retry does not clear it.
- `Sql { code, message, unsupported }`: SQLite refused the statement, or
  Rocky did for a replayed write when `unsupported` is set.
- `Schema(SchemaError)`: `build()` refused the schema, or the installed version
  cannot become it. `SchemaError::ForeignKey { key, rule }` names a foreign key
  SQLite could not enforce, such as `SetNull` over required columns,
  `SchemaError::ReferenceType` a reference column whose affinity differs from
  its parent key's, and `SchemaError::Change(RefusedChange)` the table, field or
  foreign key a new version may not change that way.

`Invite`, `Join`, `Link`, `Access` and `Service` carry the typed cause of an
invitation, link, access or network failure, and `Internal` is never
retryable.

## Schema evolution

Raise the version in `Schema::builder(application, version)` with every change
and declare the SQL that brings the data there with
`SchemaBuilder::migration(version, steps)`. A step may read the previous
version's rows, under that version's names, as `parent.<table>`; as in any
replayed write, no subquery reading another table (including `parent.<table>`)
may refer to the outer statement. A backfill that needs another table's rows
selects the matching keys in an uncorrelated `IN (SELECT …)`:

```rust crates/rocky-sdk/tests/integration/readme_examples.rs
const MARK_VIPS: &str = "UPDATE customers SET vip = 1 \
    WHERE code IN (SELECT customer FROM orders WHERE cents >= 100000)";
```

`WHERE EXISTS (SELECT 1 FROM orders WHERE orders.customer = customers.code)`
would refer to the outer row and fails with `Unsupported::CorrelatedRead`. When a step fails, `MigrationFailed {
version, step }` counts steps from 1. Adding a nullable column needs no step:
existing rows hold `NULL`, or the column's default.

Migration steps run once, when an admin device publishes the version. A write
that a device still on the older version makes afterwards, offline or before it
upgrades, reaches the new version holding only the new column's default. An
application that derives the column from other fields runs its rule again after
sync, for example when `observe` reports a `Sync` cause:

```rust crates/rocky-sdk/tests/integration/readme_examples.rs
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
```

Rename a column or table in one version with `Column::renamed_from` or
`Table::renamed_from`, with no copy step and no drop:

```rust crates/rocky-sdk/examples/renamed_column.rs
fn budget(version: u32) -> Result<Schema, rocky_sdk::Error> {
    let memo = match version {
        1 => Column::new("note", Affinity::Text),
        _ => Column::new("memo", Affinity::Text).renamed_from("note"),
    };
    let expenses = Table::replayed("expenses")
        .column(Column::new("cents", Affinity::Integer).required())
        .column(memo);
    Schema::builder("budget", version).table(expenses).build()
}
```

The renamed field keeps its identity, so its rows, indexes, foreign keys,
partition keys and role grants carry over. A write that a device made under an
older version's names, such as `INSERT INTO expenses(note) ...` from a device
that was offline during the rollout, is resolved in the schema it was written
for and lands in `memo` on every device. Renaming again keeps every earlier name,
oldest first: `Column::new("text", ..).renamed_from("note").renamed_from("memo")`.
A version that drops an earlier name fails to open with `ErrorKind::Schema`
and `SchemaError::Change(RefusedChange::LostEarlierName { .. })`, and an
earlier name cannot be used again.
`cargo run -p rocky-sdk --example renamed_column` walks through it with two
devices. A primary-key column may be renamed this way, but a table's key never
changes: a version that adds, drops or swaps a key column fails to open with
`RefusedChange::ChangedKey`, so declare a new table and copy the rows into it
with `MigrationStep::insert`. Every other change the installed version cannot
take fails to open with a `RefusedChange` too, such as a retyped field, a new
required field without a default, or a foreign key over a field existing rows
already hold. A new required field with a reference fails with
`SchemaError::Change(RefusedChange::AddedReference(key))`, since existing rows
would hold no parent: declare the field optional with `references` and fill it
with an `UPDATE` migration step. A referencing field never gains a default
either, which fails with `RefusedChange::FilledReference`, since rows written
under the earlier version would arrive holding a parent nobody checked: keep a
required field with a default unreferenced and check its parent in the write.

An admin device publishes a new version when it opens with it. With sync enabled,
a network and a known route, it tries to sync for up to 15 seconds first.
That lets it publish on top of a seal it missed while offline. If nobody
answers, the admin can still publish. An offline version can lose to a rival
seal. Rocky then sets aside writes made under the losing version, so they
won't appear in the table. A device in `Manual` mode that hears of a new version
from another device's sync refuses writes until its own next sync follows it.

A version that drops tables or fields or narrows a role fails to open with
`ErrorKind::RolloutConfirmation`, whose `RolloutImpact` lists what goes; open
it with `Configuration::open_confirmed(&impact.digest)`. Rows that arrive while
it then opens go too. A version that drops a
role someone holds fails with `RoleInUse`.

An application that declares an older version than the database runs
(`DeclaredSchema::Behind` in `status`, and `DatabaseStatus::schema_version`
reads the installed version) keeps working. Only when a newer version removed
or renamed a table or field it declares does open, or a statement using it,
fail with `SchemaMismatch { installed, declared }`: an application still on the
old name has to upgrade, though the writes it made before the device learned of
the rename still land under the new name. Rocky queues no writes for it: a
refused statement leaves the transaction open, so the application can keep the
write itself, for example in a `Table::local` table, and replay it once it runs
the new version.

An application that declares a newer version than the database runs
(`DeclaredSchema::Ahead`) gets
`SchemaMismatch` from every read and write until an admin device publishes that
version and this device syncs with it. If the app still ships the installed
schema, it can close and reopen with that version to work offline, including
with local tables. After the device syncs the upgrade, reopen with the new
schema.

A write made under an earlier version that a later one can no longer apply,
such as a late write into a removed field, including one that a later version
replaced with a new field declared without `renamed_from`, is dropped on every
device, loudly: `observe` delivers a `DroppedTransaction` with
`DropReason::Schema`, and the writer's device and every admin device raise a
`WriteDropped` alert that survives restarts until `acknowledge_drop(token)`.

A device whose data predates a version that removed a table or field starts
from the checkpoint taken there. Until it has it, `status` and the `Blocked`
error of a refused read name a `SealRebootstrap` blocker with `ClearsBy::Admin`,
cleared by the next sync with an admin device. Each `Device` in `people`
carries the version it last reported (`Device::schema`), so an admin sees when
every device runs the version that makes a removal safe.

## Relays

A relay holds and forwards encrypted frames and partition-key mailboxes for
devices that are never online together, but never receives a data key. It is
an ordinary person invited with `Access::Store`, usually with
`Invite::for_identity`. `Configuration::store_only(directory)` opens such a
database without the application's schema, so one process can relay for many
applications; see `cargo run -p rocky-sdk --example relay`.

## Transports

A database attaches its network at open (`Configuration::network`) or later
with `attach`; `detach` closes only a transport the database started. Any
transport's options convert into a `Network` that Rocky starts and closes, as
in `.network(rocky_tcp::Options::new(bind).into())`.

A route is a URL: `tcp://10.0.0.2:4000`, `wss://sync.example/rocky` or an
`iroh:` route. Each transport claims URL schemes, and a device dials only the
routes whose scheme its transport claims. A device names at most one route of
its own, its transport's address, and hands it out in invitations, contacts and
syncs.

- **iroh**: `rocky_iroh::Options::default()` uses n0's public relays and
  lookup service, finds the database's other devices by topic and on the local
  network, and runs in the browser through relays; its `relay` takes a
  `rocky_iroh::Relay` and its `lookup` a `rocky_iroh::Lookup`, each `Default`,
  `Disabled` or `Custom(url)`. It claims `iroh:` routes, which name the
  endpoint, its first relay and its two direct addresses most likely reachable
  from another network, public before private before CGNAT, link-local and
  loopback; the relay, lookup and local discovery find its other paths. An
  application with its own iroh endpoint registers
  `rocky_iroh::Attachment::new(endpoint)` on its router and passes
  `attachment.transport()` as `Network::Borrowed`. On iOS, also copy the
  `[patch.crates-io]` entry for `netdev` from Rocky's root `Cargo.toml`.
- **TCP**: `rocky_tcp::Options::new(bind)`, for networks that already route
  and encrypt between peers, such as a WireGuard mesh. It claims `tcp://`
  routes; `advertise("tcp://host:port")` names a route other than the bound
  address. It has no discovery or relays.
- **WebSocket**: with the `rocky-tcp` feature `websocket`, a native device also
  dials `ws://` and `wss://` routes, and `Options::websocket` accepts
  WebSocket handshakes on the listener. A `wss://` dial trusts the public web
  roots, plus the DER certificates of a private CA passed to
  `root_certificates`. Behind an HTTPS reverse proxy, or beside an
  application's own HTTP routes, `rocky_tcp::Attachment::external(url)` with
  `admit_websocket` serves connections the application's HTTP server upgraded;
  `cargo run -p rocky-sdk --example websocket_server` shows it with hyper.
- **Browser**: the same `rocky_tcp::Options::dialer()` dials `ws://` and
  `wss://` routes through the browser's own WebSocket and trust store.
- **Dial-only**: `rocky_tcp::Options::dialer()` on every target, and every
  browser transport, listen nowhere and name no route. Such a device syncs over the
  connections it opens itself; its peers never dial it and keep no route to it,
  so their syncs stay complete without it. Its `status().dial_only()` is
  true.
- **Custom**: implement `rocky_sdk::transport::Transport`, claiming its
  schemes, and pass it as `Network::Borrowed`; `Network::Attached` also
  supplies discovery and network-change events. The application keeps and
  closes a borrowed or attached transport.

Rocky's encryption and authorization apply on top of every transport.

### Who can reach whom

- A joiner must reach its issuer. `join` dials only the routes the invitation
  carries, which is the issuer's own route when it invited. An issuer with no
  route, such as a dial-only device, issues invitations nobody can redeem.
- Peers sync with the devices they can dial. With `rocky-tcp`, a device that
  cannot be dialed, because it is dial-only or behind a NAT or firewall, is
  reached by nobody: it syncs only when it dials out, and two such devices meet
  only through a device both can dial.
- So a browser either joins an always-on admin device that listens for
  WebSockets, such as a server behind an HTTPS proxy, or uses `rocky-iroh`:
  both ends dial out to a relay, so a browser reaches an admin on a desktop
  with no open port, and the relay forwards only end-to-end-encrypted
  traffic.

## Coordinator

```toml
[dependencies]
rocky-coordinator = { git = "https://github.com/BierDav/rocky", tag = "v0.1.0-beta.47" }

[dev-dependencies]
rocky-voter = { git = "https://github.com/BierDav/rocky", tag = "v0.1.0-beta.47", default-features = false }
```

`rocky-coordinator` adds gap-free counters and admit-once claims to a
`Database`. `rocky-voter` runs the coordinator's voters; as a dev-dependency
it gives tests an authority in-process (`LocalCluster`, below), and
`default-features = false` leaves out the relay server its `server` feature
builds into the `rocky-voter` executable.

This till records a sale, then claims the sale's invoice number. Run it
against `scripts/coordinator-local DIR`, which builds `rocky-voter`, starts
three voters on loopback and prints the trust bundle: `cargo run -p
rocky-coordinator --example counters -- DIR/service/bundle.json EMPTY_DIR`.

```rust crates/rocky-coordinator/examples/counters.rs
use rocky_coordinator::{
    Claim, Claimed, ControlReceipt, CounterError, Counters, Name, Tenant, TrustBundle,
};
use rocky_sdk::{Affinity, Column, Configuration, Database, Schema, Table, Timestamp, params};
use std::{path::Path, time::SystemTime};

type Failure = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "usage: counters BUNDLE.json EMPTY_DIRECTORY";
const CONTROL_LIFETIME_SECONDS: u64 = 86_400;

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [bundle, directory] = arguments.as_slice() else {
        return Err(USAGE.into());
    };
    let bundle = TrustBundle::from_json(&std::fs::read_to_string(bundle)?)?;
    let schema = Schema::builder("till", 1)
        .table(
            Table::replayed("sales")
                .column(Column::new("sale", Affinity::Text).required())
                .column(Column::new("created", Affinity::Integer).required())
                .column(Column::new("invoice", Affinity::Integer))
                .primary_key(["sale"]),
        )
        .build()?;
    let created = Configuration::new(Path::new(directory), &schema)?
        .create()
        .await?;
    let database = created.database;

    let counters = Counters::connect(database.clone(), &bundle).await?;
    let tenant = Tenant::generate();
    let receipt = counters
        .register(&created.root, &tenant, CONTROL_LIFETIME_SECONDS)
        .await?;
    let kept = (tenant.secret(), receipt.to_bytes());
    let receipt = ControlReceipt::from_bytes(&kept.1)?;
    counters
        .renew(
            &Tenant::from_secret(kept.0),
            &receipt,
            CONTROL_LIFETIME_SECONDS,
        )
        .await?;

    let invoices = Name::new("invoices")?;
    record_sale(&database, "sale-1").await?;
    let first = invoice(&database, &counters, &invoices, "sale-1").await?;
    let retried = invoice(&database, &counters, &invoices, "sale-1").await?;
    println!("sale-1 is invoice {first}; its retry is invoice {retried}");
    if retried != first {
        return Err("a retry took a second number".into());
    }

    counters.close().await;
    record_sale(&database, "sale-2").await?;
    match invoice(&database, &counters, &invoices, "sale-2").await {
        Err(closed) if matches!(closed.downcast_ref(), Some(CounterError::Closed)) => {}
        other => return Err(format!("closed counters answered {other:?}").into()),
    }
    database.close().await?;
    Ok(())
}

async fn record_sale(database: &Database, sale: &str) -> Result<(), Failure> {
    let created = Timestamp::try_from(SystemTime::now())?;
    database
        .write(async |tx| {
            tx.execute(
                "INSERT INTO sales(sale, created) VALUES(?, ?)",
                params![sale, created],
            )
            .await
        })
        .await?;
    database.flush().await?;
    Ok(())
}

async fn invoice(
    database: &Database,
    counters: &Counters,
    invoices: &Name,
    sale: &str,
) -> Result<i64, Failure> {
    let rows = database
        .query("SELECT created FROM sales WHERE sale = ?", params![sale])
        .await?;
    let created: Timestamp = rows
        .collect()
        .await?
        .first()
        .ok_or("no sale")?
        .get("created")?;
    let claim = Claim::new(sale, sale, created.system_time().ok_or("sale time")?);
    let Claimed::First(number) = counters.claim(invoices, &claim).await? else {
        return Err("another attempt holds this sale's number".into());
    };
    database
        .write(async |tx| {
            tx.execute(
                "UPDATE sales SET invoice = ? WHERE sale = ?",
                params![number, sale],
            )
            .await
        })
        .await?;
    Ok(number)
}
```

`Counters::connect(database, &bundle).await` reaches the coordinator a
`TrustBundle` names through an iroh client endpoint of its own. That endpoint
is a pure client: it serves no protocol and refuses every inbound connection,
and it never takes part in discovery or sync. iroh still binds wildcard UDP
sockets for it, as for any QUIC client. It uses the relay the voters' routes
name; with none named, it dials their direct addresses with no relay or lookup
when every route has one, and otherwise uses n0's relays and lookup. Clones of
`Counters` share the endpoint, and dropping the last clone stops it.

`SyncMode::Off` stops sync, not claims. `counters.close().await` is the
offline switch: it stops the endpoint for every clone, and every later call
fails at once with `CounterError::Closed`, which is not retryable, so generic
retry code stops instead of waiting for an authority that is not down. To
come back online, connect again. A till keeps its switch in a `Table::local`
row, which stays on the device and holds across restarts.

The owner registers the database once with
`counters.register(&root, &tenant, lifetime)`. `root` is the owner's root key
(`Created::root`), because the coordinator admits a database only on a grant
its root key signed: the first registration holds the database's counters, so
no admin or device may register it under a tenant of its own. `tenant` is the
coordinator account (`Tenant::generate()`). `renew(&tenant, &receipt,
lifetime)` extends the registration before it expires and needs both, so keep
`tenant.secret()` (restored with `Tenant::from_secret`) and the returned
`ControlReceipt` as `receipt.to_bytes()` (read back with
`ControlReceipt::from_bytes`).

The coordinator retires a database 30 days (`DOMAIN_RETIREMENT`) after it is
closed or, for an open database registered through a public service, after
its registration expires; an expired registration can be renewed until then,
and a closed database's counters stay readable while its registration is
valid. Retirement is for good: its counters are gone, calls on it are refused
with `Refusal::ClosedDomain`, and registering it again is refused with
`Refusal::AlreadyRegistered`, so its numbers never repeat. A tenant that holds
no database and no remembered request outcome leaves the coordinator after
the day of its last registration and comes back with its next one. Tenants of
a public service share its storage first come: `register` and `claim` answer
`Backpressure` when the service's or the tenant's own budget is spent.

A counter is the unit of uniqueness: a key is admitted once per counter, so
every door, till or device that must agree claims against the same name, such
as one `admissions` counter for all doors. A counter per door would admit a
ticket once at each door.

`counters.claim(&name, &claim)` takes a counter's next number for any person
whose access holds insert, update or delete rights; a reader is refused with
`Refusal::ReadOnly` and a removed person with `Refusal::Revoked`. The
application writes the number, an `i64` from 1 up, in its own transaction:
recording it on the business row requires update permission on that column
(`Role::update_columns`), while an append-only role writes the claimed number
into a second append-only table instead. Commit the business row and `flush`
before claiming: the claim takes its number on the coordinator at once, so a
device that crashes before its row is durable consumes a number for a sale it
lost.

`Claim::new(key, attempt, created)` names the business key, such as a ticket
or an order id, the application's own id for this try, such as the scan row's
id, and `created`, the time stored with that row. The answer is
`Claimed::First(n)` for the attempt that holds the key, on every retry, and
`Claimed::Taken(n)` for any other attempt while the key is in force. A retry
rebuilds the same `Claim` from the application's rows, so nothing about a
claim needs storing before it is sent. `Claim::new(id, id, created)` takes a
number no other key shares, such as an invoice number.

A key stays in force for seven days from `created` (`CLAIM_WINDOW`), or until
`Claim::expires(at)`, at most 366 days ahead; `at` too comes from the row,
never from the clock at claim time. A claim after its window is refused with
`CoordinationError::Expired`, which is not retryable, and takes no number, so
a device that retries a week late never takes a second number for one sale:
it learns loudly that the sale's number, if its first attempt took one, is
lost. A counter holds 16,384 keys in force (`MAX_CLAIMS`); a new key beyond
them is refused with `CoordinationError::Full` and takes no number, and only
expired keys are ever forgotten. A counter's last number is `i64::MAX`; after
it, a claim is refused with `Exhausted`. A database holds 64 counters, and the
tenant's storage limit may refuse a claim earlier with `Backpressure`.

Each call waits up to 12 seconds (`CALL_DEADLINE`);
`counters.deadline(std::time::Duration)` sets another bound.
`CounterError::retryable` says whether sending the same call again may succeed.
`Unavailable` means no voter accepted the request. `OutcomeUnknown` means the
request may have reached the coordinator without an answer: send the same
`Claim` again, which answers the same `Claimed` the first one took, never a
new one.

`rocky_voter::LocalCluster` is the authority for tests and local development.
The voters log through `tracing`.

- `LocalCluster::start(dir, voters).await` runs 3 to 7 voters in-process on
  loopback, keeping their keys, genesis and state under `dir`, and refuses a
  `dir` that already holds a cluster.
- `cluster.bundle()` is the trust bundle to connect with.
- `cluster.shutdown().await` stops every voter and waits until they stopped.
  Dropping a cluster without it stops them in the background, so call
  `shutdown` before opening the same `dir` again.
- `LocalCluster::open(dir).await` starts the voters `dir` holds again, with
  the same genesis, trust bundle, addresses and counters, so a test stops and
  reopens the authority to exercise an outage and the retries after it.
- `cluster.lose_next_claim_reply()` lets the next claim any voter receives
  commit and loses every reply to it, so that call fails with
  `OutcomeUnknown`; the same `Claim` sent again answers the number it took.

## Browser (wasm)

The same crates build for `wasm32-unknown-unknown`. Rocky must run in a
dedicated Worker, where it keeps each database in the origin's private file
system (OPFS); the directory you pass to `Configuration` names it there. In the
browser, a database dials a WebSocket server with
`rocky_tcp::Options::dialer()`, or reaches any peer through `rocky-iroh`'s
relays; see [who can reach whom](#who-can-reach-whom) and
[a browser app](#a-browser-app).

Building compiles C (SQLite, ring), so it needs a clang that targets wasm32 and
an `llvm-ar` that indexes wasm objects, which Apple's `ar` does not (`rustup
component add llvm-tools`). Unoptimized builds also poll futures deeper than
wasm's default 1 MiB stack. In your `.cargo/config.toml`, with the path naming
your toolchain and host:

```toml
[target.wasm32-unknown-unknown]
rustflags = ["-C", "link-arg=-zstack-size=16777216"]

[env]
AR_wasm32_unknown_unknown = "<rustc --print sysroot>/lib/rustlib/<host>/bin/llvm-ar"
```

Rocky links its own SQLite build in the browser (`rocky-sqlite`, see
[vendor/README.md](vendor/README.md)). An application that uses rusqlite itself
depends on it with `default-features = false`, since rusqlite's default
`ffi-sqlite-wasm-rs` links another SQLite and the link fails.

### A browser app

[examples/browser-notes](examples/browser-notes) is a notes app to copy. Its
[`src/lib.rs`](examples/browser-notes/src/lib.rs) owns the `Database`, keeps it
in OPFS, dials with `rocky_tcp::Options::dialer()` and exports `newPersonPhrase`,
`Notes.open`, `add`, `list` and `watch` to JavaScript through wasm-bindgen;
[`www/worker.js`](examples/browser-notes/www/worker.js) runs it in a dedicated
Worker, and [`www/index.html`](examples/browser-notes/www/index.html) talks to
the Worker with messages. Its peer is the `websocket_server` example, which
serves the page and its files beside the sync route `/rocky`:

```sh
cargo build -p browser-notes --target wasm32-unknown-unknown
scripts/tools wasm-bindgen
local/bin/wasm-bindgen --target web --out-dir examples/browser-notes/www/pkg \
    target/wasm32-unknown-unknown/debug/browser_notes.wasm
cargo run -p rocky-sdk --example websocket_server
```

Open the `http://127.0.0.1:8080/#…` link it prints. The first visit joins with
the invitation code after `#`; later visits open the database from OPFS and
need no code. The server keeps its database in `local/notes-server` and the
owner's phrase in `local/notes-server.owner-phrase`, so it invites again on
every start. A deployed page sits behind an HTTPS proxy and syncs over
`wss://`, which the same dialer opens. On its first visit the page generates
the browser's person key with `IdentityKey::generate()` and keeps its phrase in
`localStorage`, which every later visit passes to `Configuration::identity`; an
app that must not lose the person stores the phrase somewhere sturdier. Outside this
repository, install the `wasm-bindgen` CLI of the version in your `Cargo.lock`
with `cargo install wasm-bindgen-cli --version <it>`.

### Testing in a browser

Browser tests are `wasm-bindgen-test` tests in a dedicated Worker:

1. Install the `wasm-bindgen-test-runner` of the `wasm-bindgen` version in
   your `Cargo.lock` (`cargo install wasm-bindgen-cli --version <it>`) and set
   it as the runner under `[target.wasm32-unknown-unknown]`.
2. Install headless Firefox with `geckodriver`, or a Chrome with the
   `chromedriver` of its major version, and name the driver in `GECKODRIVER`
   or `CHROMEDRIVER`.
3. Run `WASM_BINDGEN_USE_DEDICATED_WORKER=1 cargo test --target
   wasm32-unknown-unknown`.

Rocky's own `scripts/wasm-runner` does this with pinned drivers:
`ROCKY_BROWSER=firefox` or `ROCKY_BROWSER=chrome ROCKY_CHROME=<a
chrome-headless-shell of chromedriver's major version>`, and
`scripts/browser-sync` starts a native peer (`examples/browser_peer.rs`) with
a relay and a WebSocket listener that rocky-sdk's `browser_sync` tests join.

### Size

A browser app that joins and syncs with `rocky-sdk` and
`rocky_tcp::Options::dialer()` measured, before `wasm-bindgen`, with Rust 1.99
on wasm32 (each row adds to the one above):

| Release profile | `.wasm` | gzip -9 |
| --- | --- | --- |
| Cargo's defaults | 55.5 MB | 14.6 MB |
| `strip = true` | 47.8 MB | 13.8 MB |
| `lto = true`, `codegen-units = 1` | 27.0 MB | 8.0 MB |
| `opt-level = "z"`, `panic = "abort"` | 13.6 MB | 4.7 MB |
| then `wasm-opt -Oz` | 12.2 MB | 4.6 MB |

Link-time optimization removes the most, and `opt-level = "z"` halves the
rest; its cost in speed is not measured. Panics already abort in a browser, so
`panic = "abort"` changes no behavior. Serve the file compressed.

```toml
[profile.release]
lto = true
codegen-units = 1
opt-level = "z"
panic = "abort"
strip = true
```

## Developing Rocky

See [AGENTS.md](AGENTS.md) for contribution rules. Crates live in `crates/`,
applications in `examples/` and performance probes in `benchmarks/`.

```sh
./scripts/setup
./scripts/lint
./scripts/check
```

`./scripts/check --package rocky-sdk` checks one package and its workspace
consumers, `--unit` runs just the unit tier, `--wasm` runs clippy for wasm32
and the tests in a headless browser, and `--all` adds e2e. `--changed` scopes to
jj's current change. `./scripts/lint --fix` formats.

More examples: `cargo run -p rocky-sdk --example notes -- ./local/notes
--create` keeps a notes database, `cargo run -p todo-desktop` runs several
devices of a shared todo app in one window, and
[examples/browser-notes](#a-browser-app) runs one in a browser.

## License

Source-available under the [PolyForm Noncommercial License
1.0.0](LICENSE): read, run, modify and share Rocky for any noncommercial
purpose. Commercial use needs a separate paid license from the copyright
holder; ask [the maintainer](https://github.com/BierDav).
Contributions are accepted under the inbound grant in [AGENTS.md](AGENTS.md).
