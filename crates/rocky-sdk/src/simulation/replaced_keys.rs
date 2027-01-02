use super::cluster::{Member, SCHEMA};
use crate::{
    Access, DeviceId, Failure, Invite, SyncMode,
    transport::{Protocol, memory::Hub},
};
use rocky_platform::entropy::simulation;
use std::{collections::BTreeSet, sync::Arc, time::Duration};

mod cut_off;
mod timers;

const EITHER_ADMIN_SORTS_FIRST: [u64; 6] = [242, 243, 244, 245, 246, 247];
const TWO_TABLES: &str = r#"{"application":"simulation","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true}],"primary_key":["key"]},{"name":"notes","class":"replayed","columns":[{"name":"key","type":"text","not_null":true}],"primary_key":["key"]}],"roles":[{"name":"items_only","tables":[{"table":"items","access":"read"}]}]}"#;

struct Household {
    hub: Arc<Hub>,
    first: Member,
    second: Member,
    relay: Member,
    reader: Member,
    leaving: [DeviceId; 2],
}

pub(super) async fn join(
    member: &mut Member,
    hub: &Arc<Hub>,
    admin: &Member,
) -> Result<(), Failure> {
    let invite = Invite::new(Access::Full);
    let code = admin.database()?.invite(invite).await?.code;
    member.join(hub, &code).await?;
    member.sync().await?;
    Ok(())
}

pub(super) async fn rounds(devices: &[&Member]) {
    for _ in 0..4 {
        for device in devices {
            let _ = device.sync().await;
        }
    }
}

impl Household {
    async fn whose_admins_are_apart(
        root: &std::path::Path,
        schema: &'static str,
    ) -> Result<Self, Failure> {
        Self::with_reader_access(root, schema, Access::Full).await
    }
    async fn with_reader_access(
        root: &std::path::Path,
        schema: &'static str,
        access: Access,
    ) -> Result<Self, Failure> {
        let hub = Arc::new(Hub::default());
        let [mut first, mut second, mut relay, mut reader] =
            ["first", "second", "relay", "reader"].map(|name| Member::new(root, name, schema));
        first.create(&hub).await?;
        join(&mut second, &hub, &first).await?;
        let signer = first.root.clone().ok_or("root")?;
        let promoted = second.database()?.me().await?.person;
        first.database()?.make_admin(promoted, signer).await?;
        second.database()?.renew().await?;
        let contact = second.contact().await?;
        first.database()?.add_peer(&contact).await?;
        rounds(&[&second, &first]).await;
        join(&mut relay, &hub, &second).await?;
        let code = second.database()?.invite(Invite::new(access)).await?.code;
        reader.join(&hub, &code).await?;
        reader.sync().await?;
        let contact = relay.contact().await?;
        reader.database()?.add_peer(&contact).await?;
        let mut leaving = Vec::new();
        for name in ["phone", "tablet"] {
            let mut device = Member::new(root, name, schema);
            join(&mut device, &hub, &first).await?;
            leaving.push(device.database()?.me().await?.device);
            device.close().await?;
        }
        rounds(&[&first, &second, &relay, &reader]).await;
        hub.set_down("first", "second", true);
        Ok(Self {
            hub,
            first,
            second,
            relay,
            reader,
            leaving: leaving.try_into().map_err(|_| "two devices leave")?,
        })
    }
    async fn second_replaces_the_key_and_writes(&self) -> Result<(), Failure> {
        self.second.database()?.unlink(self.leaving[0]).await?;
        self.second.write("new", 1).await
    }
    async fn second_writes_a_note(&self) -> Result<(), Failure> {
        let admin = self.second.database()?;
        admin
            .write(async |tx| {
                let insert = "INSERT INTO notes(key) VALUES('noted')";
                tx.execute(insert, Vec::new()).await?;
                Ok(())
            })
            .await
    }
    async fn notes_of_the_reader(&self) -> Result<usize, Failure> {
        let reader = self.reader.database()?;
        let notes = reader.query("SELECT key FROM notes", Vec::new()).await?;
        Ok(notes.collect().await?.len())
    }
    fn reader_node(&self) -> Result<Arc<crate::node::Node>, Failure> {
        let running = self.reader.running.as_ref().ok_or("not running")?;
        Ok(running.node.upgrade().ok_or("closed")?)
    }
    fn reader_reaches(&self, admins: &[&str]) {
        for admin in ["first", "second"] {
            let down = !admins.contains(&admin);
            self.hub.set_down("reader", admin, down);
        }
    }
    async fn reader_gets_the_writes_from_the_relay(&self) {
        self.reader_reaches(&[]);
        rounds(&[&self.relay, &self.reader]).await;
        assert!(self.reader.keys().await.is_err());
    }
    async fn reader_has_the_writes_but_reaches_only_an_admin_without_the_key(
        &self,
    ) -> Result<(), Failure> {
        self.second_replaces_the_key_and_writes().await?;
        self.reader_gets_the_writes_from_the_relay().await;
        self.reader_reaches(&["first"]);
        rounds(&[&self.reader]).await;
        assert!(self.reader.keys().await.is_err());
        Ok(())
    }
    async fn passes_of_the_reader_in(&self, a_while: Duration) -> Result<u64, Failure> {
        for device in [&self.first, &self.second, &self.relay] {
            device.database()?.set_sync(SyncMode::Live).await?;
        }
        self.passes_of_the_reader_alone_in(a_while).await
    }
    async fn passes_of_the_reader_alone_in(&self, a_while: Duration) -> Result<u64, Failure> {
        const RUNS_AWAY: u64 = 1000;
        let node = self.reader_node()?;
        let (before, begun) = (node.passes_started(), tokio::time::Instant::now());
        self.reader.database()?.set_sync(SyncMode::Live).await?;
        tokio::select! {
            () = node.starts_more_passes_than(before + RUNS_AWAY) => {
                Err(format!("{RUNS_AWAY} passes within {:?}", begun.elapsed()).into())
            }
            () = tokio::time::sleep(a_while) => Ok(node.passes_started() - before),
        }
    }
    async fn reads_without_being_asked(&self) -> Result<(), Failure> {
        let reads = async {
            while !self.reader.keys().await.is_ok_and(|keys| keys == NEW) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        let read = tokio::time::timeout(Duration::from_secs(600), reads).await;
        Ok(read.map_err(|_| format!("{:?}", self.hub.events()))?)
    }
    fn first_sorts_before_second(&self) -> bool {
        self.first.node_key < self.second.node_key
    }
    async fn close(mut self) -> Result<(), Failure> {
        for device in [
            &mut self.reader,
            &mut self.relay,
            &mut self.second,
            &mut self.first,
        ] {
            device.close().await?;
        }
        Ok(())
    }
}

const NEW: [&str; 2] = ["new-a", "new-b"];

pub(super) async fn for_every_seed(
    seeds: &[u64],
    case: impl AsyncFn() -> Result<(), Failure>,
) -> Result<(), Failure> {
    for seed in seeds {
        let _clock = simulation::seed(*seed);
        tokio::task::LocalSet::new()
            .run_until(case())
            .await
            .map_err(|error| format!("seed {seed}: {error}"))?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_device_gets_a_replaced_key_from_whichever_admin_has_it() -> Result<(), Failure> {
    let orders = std::cell::RefCell::new(BTreeSet::new());
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST, async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), SCHEMA).await?;
        orders
            .borrow_mut()
            .insert(household.first_sorts_before_second());
        household.second_replaces_the_key_and_writes().await?;
        household.reader_gets_the_writes_from_the_relay().await;
        household.reader_reaches(&["first", "second"]);
        rounds(&[&household.reader]).await;
        assert_eq!(household.reader.keys().await?, NEW);
        household.close().await
    })
    .await?;
    assert_eq!(orders.into_inner().len(), 2);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_device_that_reaches_only_the_admin_with_the_key_reads() -> Result<(), Failure> {
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST, async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), SCHEMA).await?;
        household.second_replaces_the_key_and_writes().await?;
        household.reader_gets_the_writes_from_the_relay().await;
        household.reader_reaches(&["second"]);
        rounds(&[&household.reader]).await;
        assert_eq!(household.reader.keys().await?, NEW);
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_device_reads_once_the_admin_with_the_key_is_back() -> Result<(), Failure> {
    for mode in [SyncMode::Manual, SyncMode::Live] {
        for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
            let root = tempfile::tempdir()?;
            let household = Household::whose_admins_are_apart(root.path(), SCHEMA).await?;
            household
                .reader_has_the_writes_but_reaches_only_an_admin_without_the_key()
                .await?;
            household.reader.database()?.set_sync(mode).await?;
            household.reader_reaches(&["first", "second"]);
            if mode == SyncMode::Manual {
                rounds(&[&household.reader]).await;
            }
            household.reads_without_being_asked().await?;
            household.close().await
        })
        .await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_device_asks_an_admin_without_the_key_seldom_and_again_once_it_has_it()
-> Result<(), Failure> {
    const A_WHILE: Duration = Duration::from_secs(1200);
    const PAUSES_THAT_GROW_TO_A_MINUTE: u64 = 6;
    const SHORTEST_FULL_PAUSE: u64 = 45;
    const TIMES_PER_TIMER: u64 =
        PAUSES_THAT_GROW_TO_A_MINUTE + A_WHILE.as_secs() / SHORTEST_FULL_PAUSE;
    const ADMINS_ASKED: u64 = 2;
    const PEERS_WITH_UNREADABLE_WRITES: u64 = 2;
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), SCHEMA).await?;
        household.reader_reaches(&["first"]);
        let passes_with_every_key = household.passes_of_the_reader_in(A_WHILE).await?;
        household.close().await?;

        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), SCHEMA).await?;
        household
            .reader_has_the_writes_but_reaches_only_an_admin_without_the_key()
            .await?;
        let asked = || {
            household
                .hub
                .protocol_dials("reader", "first", Protocol::Rpc)
        };
        let before = asked();
        let passes = household.passes_of_the_reader_in(A_WHILE).await?;
        assert!(household.reader.keys().await.is_err());
        let times = u64::try_from(asked() - before)?;
        assert!(times <= TIMES_PER_TIMER, "{times}");
        assert!(
            passes
                <= passes_with_every_key
                    + (ADMINS_ASKED + PEERS_WITH_UNREADABLE_WRITES) * TIMES_PER_TIMER,
            "{passes} passes, with every key {passes_with_every_key}"
        );
        household.hub.set_down("first", "second", false);
        rounds(&[&household.first]).await;
        assert_eq!(household.first.keys().await?, NEW);
        household.reads_without_being_asked().await?;
        household.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_device_gets_the_keys_of_two_tables_from_different_admins() -> Result<(), Failure> {
    for_every_seed(&EITHER_ADMIN_SORTS_FIRST[1..3], async || {
        let root = tempfile::tempdir()?;
        let household = Household::whose_admins_are_apart(root.path(), TWO_TABLES).await?;
        let [phone, tablet] = household.leaving;
        household.first.database()?.unlink(phone).await?;
        household.second.database()?.unlink(tablet).await?;
        household.first.write("new", 1).await?;
        household.second_writes_a_note().await?;
        household.reader_gets_the_writes_from_the_relay().await;
        household.reader_reaches(&["first", "second"]);
        rounds(&[&household.reader]).await;
        assert_eq!(household.reader.keys().await?, NEW);
        assert_eq!(household.notes_of_the_reader().await?, 1);
        household.close().await
    })
    .await
}
