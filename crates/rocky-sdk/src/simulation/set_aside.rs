use super::{
    cluster::Member,
    replaced_keys::{for_every_seed, join, rounds},
};
use crate::{
    Access, AlertKind, Blocker, BlockerKind, Failure, Invite, RetentionPolicy, RoleName, SqlValue,
    transport::memory::Hub,
};
use std::{path::Path, sync::Arc};

const SEEDS: [u64; 2] = [243, 244];
const ITEMS_AND_NOTES: RoleName = RoleName::from_static("items_and_notes");
const NOTES_ONLY: RoleName = RoleName::from_static("notes_only");
const SCHEMA: &str = r#"{"application":"simulation","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true}],"primary_key":["key"]},{"name":"notes","class":"replayed","columns":[{"name":"key","type":"text","not_null":true}],"primary_key":["key"]}],"roles":[{"name":"items_and_notes","tables":[{"table":"items","access":"read"},{"table":"notes","access":"read"}]},{"name":"notes_only","tables":[{"table":"notes","access":"read"}]}]}"#;

type Saved = (String, Option<String>, bool);

struct Race {
    hub: Arc<Hub>,
    admins: [Member; 2],
    authors: [Member; 2],
    loser: usize,
}

fn text(value: &str) -> SqlValue {
    SqlValue::Text(value.into())
}

async fn run(member: &Member, sql: &str, parameters: &[&str]) -> Result<(), Failure> {
    let parameters: Vec<_> = parameters.iter().map(|value| text(value)).collect();
    member
        .database()?
        .write(async |tx| {
            tx.execute(sql, parameters.clone()).await?;
            Ok(())
        })
        .await
}

async fn insert(member: &Member, key: &str, title: &str) -> Result<(), Failure> {
    run(
        member,
        "INSERT INTO items(key,title) VALUES(?,?)",
        &[key, title],
    )
    .await
}

async fn items(member: &Member) -> Result<Vec<(String, String)>, Failure> {
    let rows = member
        .database()?
        .query("SELECT key,title FROM items ORDER BY key", Vec::new())
        .await?
        .collect()
        .await?;
    rows.iter()
        .map(|row| Ok((row.get_at(0)?, row.get_at(1)?)))
        .collect()
}

async fn notes(member: &Member) -> Result<usize, Failure> {
    let database = member.database()?;
    let notes = database.query("SELECT key FROM notes", Vec::new()).await?;
    Ok(notes.collect().await?.len())
}

async fn copies(member: &Member) -> Result<Vec<Blocker>, Failure> {
    let status = member.database()?.status().await?;
    let mut found = Vec::new();
    for alert in status.alerts() {
        if let AlertKind::RowsSetAside { table, copies } = &alert.kind {
            assert_eq!(table, "items");
            assert!(alert.since.is_some());
            found.extend(copies.iter().cloned());
        }
    }
    Ok(found)
}

async fn assert_no_copy(member: &Member) -> Result<(), Failure> {
    let found = copies(member).await?;
    assert!(found.is_empty(), "{} names {found:?}", member.name);
    Ok(())
}

async fn only_copy(member: &Member) -> Result<Blocker, Failure> {
    let [copy] = <[Blocker; 1]>::try_from(copies(member).await?)
        .map_err(|found| format!("{} names {found:?}", member.name))?;
    Ok(copy)
}

fn word(value: Option<&SqlValue>) -> Result<String, Failure> {
    match value {
        Some(SqlValue::Text(value)) => Ok(value.clone()),
        other => Err(format!("no text: {other:?}").into()),
    }
}

async fn saved_rows(member: &Member, copy: &Blocker) -> Result<Vec<Saved>, Failure> {
    let database = member.database()?;
    let (mut saved, mut after) = (Vec::new(), None);
    loop {
        let page = database.rows_set_aside(copy, after).await?;
        let Some(last) = page.last() else {
            saved.sort();
            return Ok(saved);
        };
        after = Some(last.row);
        for row in &page {
            let key = word(row.key.get("key"))?;
            let title = match &row.values {
                Some(values) => {
                    assert_eq!(word(values.get("key"))?, key);
                    Some(word(values.get("title"))?)
                }
                None => None,
            };
            saved.push((key, title, row.present));
        }
    }
}

impl Race {
    async fn of_two_admins(root: &Path) -> Result<Self, Failure> {
        let hub = Arc::new(Hub::default());
        let [mut first, mut second, mut phone, mut tablet] =
            ["first", "second", "phone", "tablet"].map(|name| Member::new(root, name, SCHEMA));
        first.create(&hub).await?;
        join(&mut second, &hub, &first).await?;
        let signer = first.root.clone().ok_or("root")?;
        let promoted = second.database()?.me().await?.person;
        first.database()?.make_admin(promoted, signer).await?;
        second.database()?.renew().await?;
        let contact = second.contact().await?;
        first.database()?.add_peer(&contact).await?;
        rounds(&[&second, &first]).await;
        join(&mut phone, &hub, &first).await?;
        join(&mut tablet, &hub, &second).await?;
        run(&first, "INSERT INTO notes(key) VALUES(?)", &["noted"]).await?;
        for side in [&first.name, &second.name] {
            insert(&first, &format!("{side} deleted"), "before").await?;
            insert(&first, &format!("{side} edited"), "before").await?;
        }
        let everyone = [&first, &second, &phone, &tablet];
        rounds(&everyone).await;
        assert!(first.database()?.seal().await?);
        rounds(&everyone).await;
        let mut race = Self {
            hub,
            admins: [first, second],
            authors: [phone, tablet],
            loser: 0,
        };
        race.sides_reach_each_other(false);
        let seals = [
            race.seals_and_prunes(0).await?,
            race.seals_and_prunes(1).await?,
        ];
        assert_ne!(seals[0], seals[1]);
        race.loser = usize::from(seals[1] > seals[0]);
        let (author, loser) = (race.author(), race.loser());
        insert(author, &format!("{} later", loser.name), "after").await?;
        rounds(&[author, loser]).await;
        race.author_reaches_its_admin(false);
        Ok(race)
    }
    async fn seals_and_prunes(&self, side: usize) -> Result<String, Failure> {
        let (admin, author) = (&self.admins[side], &self.authors[side]);
        let keep_nothing = RetentionPolicy {
            copies: 0,
            window: 0,
            ..RetentionPolicy::default()
        };
        for table in ["items", "notes"] {
            let policy = keep_nothing.clone();
            admin.database()?.set_retention(table, policy).await?;
        }
        let name = &admin.name;
        let edit = "UPDATE items SET title='after' WHERE key=?";
        run(author, edit, &[&format!("{name} edited")]).await?;
        let delete = "DELETE FROM items WHERE key=?";
        run(author, delete, &[&format!("{name} deleted")]).await?;
        insert(author, &format!("{name} added"), "after").await?;
        rounds(&[author, admin]).await;
        assert!(admin.database()?.seal().await?);
        let compaction = admin.database()?.compact(0).await?;
        assert!(compaction.pruned > 0, "{compaction:?}");
        Ok(compaction.compacted.ok_or("no compacted seal")?)
    }
    fn loser(&self) -> &Member {
        &self.admins[self.loser]
    }
    fn winner(&self) -> &Member {
        &self.admins[1 - self.loser]
    }
    fn author(&self) -> &Member {
        &self.authors[self.loser]
    }
    fn sides_reach_each_other(&self, reachable: bool) {
        for (one, other) in [
            ("first", "second"),
            ("first", "tablet"),
            ("second", "phone"),
            ("phone", "tablet"),
        ] {
            self.hub.set_down(one, other, !reachable);
        }
    }
    fn author_reaches_its_admin(&self, reachable: bool) {
        let (author, loser) = (self.author(), self.loser());
        self.hub.set_down(&author.name, &loser.name, !reachable);
    }
    async fn the_admins_meet(&self) {
        self.hub.set_down("first", "second", false);
        rounds(&[self.loser(), self.winner()]).await;
    }
    fn rows_the_loser_saves(&self) -> Vec<Saved> {
        let (loser, winner) = (&self.loser().name, &self.winner().name);
        let after = || Some("after".to_owned());
        let before = || Some("before".to_owned());
        let mut saved = vec![
            (format!("{loser} added"), after(), false),
            (format!("{loser} deleted"), None, true),
            (format!("{loser} edited"), after(), true),
            (format!("{winner} added"), None, true),
            (format!("{winner} deleted"), before(), false),
            (format!("{winner} edited"), before(), true),
        ];
        saved.sort();
        saved
    }
    async fn everyone_gets_every_write(&self) -> Result<(), Failure> {
        self.author_reaches_its_admin(true);
        rounds(&[self.author(), self.loser()]).await;
        self.sides_reach_each_other(true);
        let everyone = self.admins.iter().chain(&self.authors).collect::<Vec<_>>();
        rounds(&everyone).await;
        let after = |key: String| (key, "after".to_owned());
        let mut expected = vec![after(format!("{} later", self.loser().name))];
        for admin in &self.admins {
            expected.push(after(format!("{} added", admin.name)));
            expected.push(after(format!("{} edited", admin.name)));
        }
        expected.sort();
        for member in everyone {
            assert_eq!(items(member).await?, expected, "{}", member.name);
        }
        Ok(())
    }
    async fn close(mut self) -> Result<(), Failure> {
        for member in self.authors.iter_mut().chain(&mut self.admins) {
            member.close().await?;
        }
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn an_alert_counts_the_missing_writes_and_shows_each_row_as_it_was() -> Result<(), Failure> {
    for_every_seed(&SEEDS, async || {
        let root = tempfile::tempdir()?;
        let race = Race::of_two_admins(root.path()).await?;
        assert_no_copy(race.loser()).await?;
        race.the_admins_meet().await;
        let copy = only_copy(race.loser()).await?;
        let BlockerKind::LastCopy {
            entries,
            waiting,
            review,
            saved,
            writers,
            ..
        } = &copy.kind
        else {
            return Err(format!("{copy:?}").into());
        };
        assert_eq!((*entries, *waiting), (3, 1));
        assert_eq!((*review, *saved), (false, true));
        let author = race.author().node_key.clone().ok_or("no device key")?;
        assert_eq!(*writers, [author]);
        assert_eq!(
            saved_rows(race.loser(), &copy).await?,
            race.rows_the_loser_saves()
        );
        assert_no_copy(race.winner()).await?;
        race.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn the_alert_ends_once_the_author_is_back() -> Result<(), Failure> {
    for_every_seed(&SEEDS, async || {
        let root = tempfile::tempdir()?;
        let race = Race::of_two_admins(root.path()).await?;
        race.the_admins_meet().await;
        let copy = only_copy(race.loser()).await?;
        race.everyone_gets_every_write().await?;
        for member in race.admins.iter().chain(&race.authors) {
            assert_no_copy(member).await?;
        }
        let loser = race.loser().database()?;
        assert!(loser.rows_set_aside(&copy, None).await.is_err());
        race.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_dismissed_copy_stays_gone_and_its_writes_still_return() -> Result<(), Failure> {
    for_every_seed(&SEEDS, async || {
        let root = tempfile::tempdir()?;
        let mut race = Race::of_two_admins(root.path()).await?;
        race.the_admins_meet().await;
        let copy = only_copy(race.loser()).await?;
        let rows = items(race.loser()).await?;
        let loser = race.loser().database()?;
        loser.give_up_last_copy(&copy).await?;
        assert_no_copy(race.loser()).await?;
        assert!(loser.rows_set_aside(&copy, None).await.is_err());
        assert!(loser.give_up_last_copy(&copy).await.is_err());
        assert_eq!(items(race.loser()).await?, rows);
        let (hub, side) = (race.hub.clone(), race.loser);
        race.admins[side].close().await?;
        race.admins[side].open(&hub).await?;
        race.the_admins_meet().await;
        assert_no_copy(race.loser()).await?;
        race.everyone_gets_every_write().await?;
        race.close().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_member_that_may_no_longer_read_a_table_sees_nothing_of_its_copy() -> Result<(), Failure>
{
    for_every_seed(&SEEDS, async || {
        let root = tempfile::tempdir()?;
        let race = Race::of_two_admins(root.path()).await?;
        for other in [race.winner(), &race.authors[0], &race.authors[1]] {
            race.hub.set_down("reader", &other.name, true);
        }
        let admin = race.loser().database()?;
        let invite = Invite::new(Access::Role(ITEMS_AND_NOTES));
        let code = admin.invite(invite).await?.code;
        let mut reader = Member::new(root.path(), "reader", SCHEMA);
        reader.join(&race.hub, &code).await?;
        rounds(&[&reader]).await;
        assert_eq!(items(&reader).await?, items(race.loser()).await?);
        race.the_admins_meet().await;
        rounds(&[&reader]).await;
        let copy = only_copy(&reader).await?;
        assert_eq!(
            saved_rows(&reader, &copy).await?,
            race.rows_the_loser_saves()
        );

        let person = reader.database()?.me().await?.person;
        admin.set_access(person, Access::Role(NOTES_ONLY)).await?;
        rounds(&[race.loser(), &reader]).await;
        let database = reader.database()?;
        assert_eq!(database.me().await?.access, Access::Role(NOTES_ONLY));
        assert_eq!(notes(&reader).await?, 1);
        let refused = database.rows_set_aside(&copy, None).await.is_err();
        let found = copies(&reader).await?;
        assert!(found.is_empty() && refused, "{found:?}, refused: {refused}");
        only_copy(race.loser()).await?;
        reader.close().await?;
        race.close().await
    })
    .await
}
