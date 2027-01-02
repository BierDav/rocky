mod meets_first;

use super::*;
use crate::{
    Configuration, Database, IdentityKey, Network, RootKey, SyncMode,
    database::{Hosted, Install},
};

const FIRST: usize = 0;
const SECOND: usize = 1;
const NAMES: [&str; 2] = ["first", "second"];
const PAIRS: usize = 64;

const VERSION_1: &str = r#"{"application":"sync","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true},{"name":"note","type":"text"}],"primary_key":["key"]}]}"#;
const A_FIELD_MORE: &str = r#"{"name":"note","type":"text"},{"name":"extra","type":"text"}"#;
const A_TABLE_MORE: &str = r#"[{"name":"labels","class":"replayed","columns":[{"name":"key","type":"text","not_null":true}],"primary_key":["key"]},{"name":"items""#;
const STEPS: &str =
    r#","migrations":[{"version":2,"statements":["UPDATE items SET extra='migrated'"]}]}"#;

const TO_THE_FIELD: &str = "INSERT INTO items(key,title,extra) VALUES('first','f','f')";
const TO_THE_TABLE: &str = "INSERT INTO labels(key) VALUES('first')";
const BESIDE_THE_TABLE: &str = "INSERT INTO items(key,title) VALUES('first','f')";

#[derive(Clone, Copy)]
enum Adds {
    Field,
    Table,
    FieldInSteps,
}
impl Adds {
    fn version_2(self) -> Result<Schema, Failure> {
        let mut json = VERSION_1.replace(r#""version":1"#, r#""version":2"#);
        json = match self {
            Self::Table => json.replace(r#"[{"name":"items""#, A_TABLE_MORE),
            _ => json.replace(r#"{"name":"note","type":"text"}"#, A_FIELD_MORE),
        };
        if matches!(self, Self::FieldInSteps) {
            json.pop();
            json += STEPS;
        }
        Ok(Schema::parse(&json)?)
    }
    fn writes(self) -> &'static [&'static str] {
        match self {
            Self::Table => &[BESIDE_THE_TABLE, TO_THE_TABLE],
            _ => &[TO_THE_FIELD],
        }
    }
}

struct TwoAdmins {
    _root: tempfile::TempDir,
    first: Hosted,
    second: Hosted,
}

async fn write(database: &Database, sql: &str) -> Result<(), Failure> {
    let written = database.write(async |tx| tx.execute(sql, Vec::new()).await);
    written.await?;
    Ok(())
}

impl TwoAdmins {
    async fn whose_first_lost_a_new_version(
        adds: Adds,
        second_opens_it_too: bool,
        writes: &[&str],
        session_limit: Option<usize>,
    ) -> Result<Self, Failure> {
        for _ in 0..PAIRS {
            let admins = Self::racing(adds, second_opens_it_too, writes).await?;
            if let Some(limit) = session_limit {
                for admin in [&admins.first, &admins.second] {
                    *node_of(admin)?
                        .current()
                        .ok_or("no service")?
                        .live
                        .session_bytes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(limit);
                }
            }
            admins.sync_from(SECOND).await?;
            admins.sync_from(FIRST).await?;
            if !admins.first.database.held_changes().await?.is_empty() {
                return Ok(admins);
            }
            admins.close().await?;
        }
        unreachable!("half of all pairs rank either way");
    }
    async fn racing(
        adds: Adds,
        second_opens_it_too: bool,
        writes: &[&str],
    ) -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let key = Arc::new(RootKey::generate());
        let people: [Arc<dyn crate::IdentityProvider>; 2] =
            [Arc::new(key.identity()), Arc::new(IdentityKey::generate())];
        let configuration = |admin: usize, schema: &Schema| -> Result<Configuration, Failure> {
            let configuration = Configuration::new(root.path().join(NAMES[admin]), schema)?;
            Ok(configuration
                .identity(people[admin].clone())
                .network(Network::Owned(hub.connector(NAMES[admin])))
                .sync(SyncMode::Manual))
        };
        let version_1 = Schema::parse(VERSION_1)?;
        let creates = Install::create(key.clone(), people[FIRST].clone());
        let first = configuration(FIRST, &version_1)?;
        let first = Database::host(&first, creates, Arc::default()).await?;
        let invite = crate::Invite::new(crate::Access::Full);
        let joins = Install::Invited {
            code: first.database.invite(invite).await?.code,
        };
        let second = configuration(SECOND, &version_1)?;
        let mut second = Database::host(&second, joins, Arc::default()).await?;
        let person = second.database.me().await?.person;
        first.database.make_admin(person, key).await?;
        node_of(&second)?.renew_now().await?;
        write(
            &first.database,
            "INSERT INTO items(key,title) VALUES('common','c')",
        )
        .await?;
        for _ in ["the write", "its seal", "and the acknowledgement"] {
            second.database.sync_now().await?;
            first.database.sync_now().await?;
        }

        hub.set_down(NAMES[FIRST], NAMES[SECOND], true);
        first.database.close().await?;
        let version_2 = adds.version_2()?;
        let configuration_v2 = configuration(FIRST, &version_2)?;
        let first = Database::host(&configuration_v2, Install::Installed, Arc::default()).await?;
        for sql in writes {
            write(&first.database, sql).await?;
        }
        if second_opens_it_too {
            second.database.close().await?;
            let second_again = configuration(SECOND, &version_2)?;
            second = Database::host(&second_again, Install::Installed, Arc::default()).await?;
        }
        write(
            &second.database,
            "INSERT INTO items(key,title) VALUES('second','s')",
        )
        .await?;
        if !second_opens_it_too {
            assert!(node_of(&second)?.seal_written().await?);
        }
        hub.set_down(NAMES[FIRST], NAMES[SECOND], false);
        Ok(Self {
            _root: root,
            first,
            second,
        })
    }
    fn database(&self, admin: usize) -> &Database {
        [&self.first.database, &self.second.database][admin]
    }
    async fn sync_from(&self, admin: usize) -> Result<(), Failure> {
        self.database(admin).sync_now().await?;
        Ok(())
    }
    async fn keys(&self, admin: usize) -> Result<Vec<Vec<SqlValue>>, Failure> {
        let sql = "SELECT key FROM items ORDER BY key";
        let rows = self.database(admin).query(sql, Vec::new()).await?;
        let rows = rows.collect().await?;
        Ok(rows.into_iter().map(|row| row.values().to_vec()).collect())
    }
    async fn close(self) -> Result<(), Failure> {
        self.first.database.close().await?;
        self.second.database.close().await?;
        Ok(())
    }
}

fn node_of(hosted: &Hosted) -> Result<Arc<Node>, Failure> {
    hosted.node.upgrade().ok_or_else(|| "stopped".into())
}

async fn step_race(first_earlier: bool, first_wins: bool) -> Result<TwoAdmins, Failure> {
    let adds = Adds::FieldInSteps;
    let admins = TwoAdmins::racing(adds, false, adds.writes()).await?;
    let first = node_of(&admins.first)?;
    let second = node_of(&admins.second)?;
    assert_eq!(
        first.replica.node_key() < second.replica.node_key(),
        first_earlier
    );
    let mut graph = first.replica.tip_graph(first.domain().scope).await?;
    for statement in second.replica.tip_statements(None, 32).await? {
        statement.append(&mut graph);
    }
    assert_eq!(
        graph.bookmark("main")? == Some(second.replica.followed_tip().await),
        !first_wins
    );
    admins.sync_from(SECOND).await?;
    admins.sync_from(FIRST).await?;
    Ok(admins)
}

async fn two_admins_go_on(adds: Adds, second_opens_it_too: bool) -> Result<(), Failure> {
    for syncs in [FIRST, SECOND] {
        let _keys;
        let admins = if matches!(adds, Adds::FieldInSteps) && !second_opens_it_too {
            let (wins, loses) = [(4, 1), (13, 3)][syncs];
            {
                let _winner_keys = rocky_platform::entropy::simulation::seed(wins);
                rocky_platform::entropy::simulation::freeze();
                let winner = step_race(syncs == SECOND, true).await?;
                for admin in [FIRST, SECOND] {
                    assert!(
                        winner
                            .keys(admin)
                            .await?
                            .contains(&vec![SqlValue::Text("common".into())])
                    );
                }
                winner.close().await?;
            }
            _keys = rocky_platform::entropy::simulation::seed(loses);
            rocky_platform::entropy::simulation::freeze();
            step_race(syncs == SECOND, false).await?
        } else {
            TwoAdmins::whose_first_lost_a_new_version(
                adds,
                second_opens_it_too,
                adds.writes(),
                None,
            )
            .await?
        };
        let set_aside = admins.first.database.held_changes().await?.len();
        assert_eq!(set_aside, adds.writes().len());
        for admin in [FIRST, SECOND] {
            let sql = format!(
                "INSERT INTO items(key,title) VALUES('later {}','l')",
                NAMES[admin]
            );
            write(admins.database(admin), &sql).await?;
        }
        for _ in ["what the other wrote", "and what follows from it"] {
            admins.sync_from(syncs).await?;
        }
        let rows = ["common", "later first", "later second", "second"];
        let rows = rows.map(|key| vec![SqlValue::Text(key.into())]);
        for admin in [FIRST, SECOND] {
            assert_eq!(admins.keys(admin).await?, rows, "{}", NAMES[admin]);
        }
        assert_eq!(admins.first.database.held_changes().await?.len(), set_aside);
        let common_items = match adds {
            Adds::Field | Adds::Table => 1,
            Adds::FieldInSteps => 0,
        };
        assert_eq!(
            admins.second.database.held_changes().await?.len(),
            common_items
        );
        admins.close().await?;
    }
    Ok(())
}

macro_rules! after_losing {
    ($name:ident, $adds:expr, $second_opens_it_too:expr) => {
        #[tokio::test]
        async fn $name() -> Result<(), Failure> {
            tokio::task::LocalSet::new()
                .run_until(two_admins_go_on($adds, $second_opens_it_too))
                .await
        }
    };
}
after_losing!(
    two_admins_sync_on_after_one_lost_a_version_with_a_field_more,
    Adds::Field,
    false
);
after_losing!(
    two_admins_sync_on_after_one_lost_a_version_with_a_table_more,
    Adds::Table,
    false
);
after_losing!(
    two_admins_sync_on_after_one_lost_a_version_with_steps,
    Adds::FieldInSteps,
    false
);
after_losing!(
    two_admins_that_opened_the_same_version_with_steps_sync_on,
    Adds::FieldInSteps,
    true
);

#[tokio::test]
async fn rows_arrive_behind_more_writes_of_an_unknown_version_than_a_session_carries()
-> Result<(), Failure> {
    const WRITES: usize = 32;
    const LEAVES_ROOM_FOR_FEW_PAGES: usize = 1024 * 1024;
    let long = "x".repeat(64 * 1024);
    let writes: Vec<_> = (0..WRITES)
        .map(|number| {
            format!("INSERT INTO items(key,title,extra) VALUES('{number}','{long}','lost')")
        })
        .collect();
    let writes: Vec<_> = writes.iter().map(String::as_str).collect();
    assert!(WRITES * long.len() > LEAVES_ROOM_FOR_FEW_PAGES - 2 * rocky_secure::MAX_SECURE_FRAME);
    tokio::task::LocalSet::new()
        .run_until(async {
            let admins = TwoAdmins::whose_first_lost_a_new_version(
                Adds::Field,
                false,
                &writes,
                Some(LEAVES_ROOM_FOR_FEW_PAGES),
            )
            .await?;
            assert!(admins.second.database.held_changes().await?.len() < WRITES);
            write(
                &admins.first.database,
                "INSERT INTO items(key,title) VALUES('later','l')",
            )
            .await?;
            let later = vec![SqlValue::Text("later".into())];
            let mut syncs = 0;
            while !admins.keys(SECOND).await?.contains(&later)
                || admins.second.database.held_changes().await?.len() < WRITES
            {
                syncs += 1;
                assert!(
                    syncs <= 2 * WRITES,
                    "the set-aside writes keep the rows from their turn"
                );
                admins.sync_from(SECOND).await?;
            }
            assert!(syncs > 1, "the set-aside writes need more than one session");
            assert_eq!(admins.first.database.held_changes().await?.len(), WRITES);
            admins.close().await
        })
        .await
}
