use super::*;
use std::collections::BTreeSet;

mod partly_revoked;
mod peer_heads;
mod removed_authors;

const TABLES: [&str; 2] = ["items", "tags"];
const SEALER: usize = 0;
const REMOVED: usize = 1;
const ACTIVE: usize = 2;
const PLAIN: usize = 3;
const IMPORTER: usize = 4;
const DEVICES: usize = 5;
const READERS: [usize; 4] = [SEALER, ACTIVE, PLAIN, IMPORTER];

#[derive(Clone, Copy, PartialEq, Eq)]
enum LateDevice {
    FinalizesLate,
    LearnsAYearLater,
    ImportsTheBase,
}

struct Known {
    author: usize,
    frame: EncryptedFrame,
}

struct World {
    devices: Devices<DEVICES>,
    frames: Vec<Known>,
    given: BTreeSet<(usize, usize)>,
    captured: BTreeSet<Hash>,
}

fn sequence_of(frame: &EncryptedFrame) -> u64 {
    let header = &frame.operation_ref().unwrap().header;
    header.extensions.author_sequence
}

impl World {
    async fn with_two_rows_in_each_table() -> Self {
        let mut world = Self {
            devices: Devices::following_main().await,
            frames: Vec::new(),
            given: BTreeSet::new(),
            captured: BTreeSet::new(),
        };
        for (table, key) in [("items", "a"), ("items", "b"), ("tags", "a"), ("tags", "b")] {
            world.add(SEALER, table, key, "+").await;
        }
        world.give_all_but(&[]).await;
        world
    }
    fn replica(&self, device: usize) -> &Replica {
        &self.devices.replicas[device]
    }
    async fn capture(&mut self, author: usize) {
        let mut written = Vec::new();
        {
            let inner = self.devices.replicas[author]
                .inner
                .lock(crate::replica::Class::Background)
                .await;
            let rows = crate::storage::collect_rows(
                inner
                    .conn
                    .query(
                        "SELECT hash,header,body FROM secure_operations ORDER BY scope,author,sequence",
                        (),
                    )
                    .await
                    .unwrap(),
            )
            .await
            .unwrap();
            for row in rows {
                let [
                    SqlValue::Blob(hash),
                    SqlValue::Blob(header),
                    SqlValue::Blob(body),
                ] = row.as_slice()
                else {
                    unreachable!()
                };
                let hash = Hash::try_from(hash.as_slice()).unwrap();
                if self.captured.insert(hash) {
                    written.push(
                        inner
                            .stored_frame(header.clone(), body.clone())
                            .await
                            .unwrap(),
                    );
                }
            }
        }
        for frame in written {
            self.frames.push(Known { author, frame });
        }
    }
    async fn run(&mut self, author: usize, statement: &str) {
        let sql = session(self.replica(author)).await;
        sql.run(statement, vec![]).await.unwrap();
        self.capture(author).await;
    }
    async fn add(&mut self, author: usize, table: &str, key: &str, value: &str) -> usize {
        let column = if table == "items" { "title" } else { "label" };
        let sql = session(self.replica(author)).await;
        let insert = format!("INSERT INTO {table}(key,{column}) VALUES(?,?)");
        identity_insert(&sql, &insert, vec![text(key), text(value)])
            .await
            .unwrap();
        self.newest(author, table).await
    }
    async fn newest(&mut self, author: usize, table: &str) -> usize {
        self.capture(author).await;
        let log = self.devices.lineage.scope(table);
        let written = self.frames.iter().enumerate();
        written
            .filter(|(_, known)| known.author == author && known.frame.scope().unwrap() == log)
            .max_by_key(|(_, known)| sequence_of(&known.frame))
            .unwrap()
            .0
    }
    async fn edits_an_item_and_adds_a_tag(&mut self, author: usize) {
        let edit = "UPDATE items SET title=title||'<both>' WHERE key='a'";
        let insert = "INSERT INTO tags(key,label) VALUES('r','inserted')";
        self.edits_and_inserts(author, edit, insert).await;
    }
    async fn edits_and_inserts(&mut self, author: usize, edit: &str, insert: &str) {
        let sql = session(self.replica(author)).await;
        sql.run("BEGIN", vec![]).await.unwrap();
        sql.run(edit, vec![]).await.unwrap();
        identity_insert(&sql, insert, vec![]).await.unwrap();
        sql.run("COMMIT", vec![]).await.unwrap();
        self.capture(author).await;
    }
    async fn give_all_but(&mut self, withheld: &[usize]) {
        for target in 0..DEVICES {
            self.give(target, withheld).await;
        }
    }
    async fn give(&mut self, target: usize, withheld: &[usize]) {
        for author in 0..DEVICES {
            self.capture(author).await;
        }
        let mut frames = Vec::new();
        for (index, known) in self.frames.iter().enumerate() {
            if known.author != target
                && !withheld.contains(&index)
                && self.given.insert((target, index))
            {
                frames.push(known.frame.clone());
            }
        }
        for received in self.replica(target).receive_all(frames).await {
            if let Err(error @ (Error::Corrupt(_) | Error::Storage(_))) = received {
                panic!("device {target} receives: {error}");
            }
        }
    }
    async fn settle(&mut self, withheld: &[usize]) {
        for _ in [
            "frames",
            "what they waited for",
            "heads",
            "what those allow",
        ] {
            for target in READERS {
                self.give(target, withheld).await;
                self.share_heads(target).await;
            }
            for target in READERS {
                self.finalize(target).await;
            }
        }
    }
    async fn share_heads(&mut self, target: usize) {
        for table in TABLES {
            let scope = self.devices.lineage.scope(table);
            let missing = self.replica(target).missing_heads(scope).await.unwrap();
            if missing.is_empty() {
                continue;
            }
            for source in 0..DEVICES {
                if source == target {
                    continue;
                }
                let key = &self.devices.keys[target];
                let credentials = self.devices.lineage.credentials(3, key);
                let tip = self.replica(target).followed_tip().await;
                self.replica(source)
                    .admit_peer(key.public_key(), &credentials, tip)
                    .await
                    .unwrap();
                let Ok(heads) = self
                    .replica(source)
                    .revoked_heads(key.public_key(), &credentials, scope, &missing)
                    .await
                else {
                    continue;
                };
                self.replica(target)
                    .receive_revoked_heads(scope, heads)
                    .await
                    .unwrap();
            }
        }
    }
    async fn publish(&self, contents: crate::SealContents) {
        let tip = self.replica(SEALER).followed_tip().await;
        self.devices.publish_contents(tip, contents).await;
    }
    async fn seal_waiting_for(&mut self, withheld: &[usize]) {
        let contents = self.devices.contents(SEALER).await;
        self.publish(contents).await;
        self.settle(withheld).await;
    }
    async fn seal(&mut self, withheld: &[usize]) {
        self.seal_waiting_for(withheld).await;
        for device in READERS {
            assert_eq!(self.waiting(device).await, None, "device {device}");
        }
    }
    async fn finalize(&self, device: usize) {
        let domain = self.devices.lineage.domain;
        self.replica(device).finalize_path(domain).await.unwrap();
    }
    async fn waiting(&self, device: usize) -> Option<String> {
        self.replica(device)
            .compaction_status(self.devices.lineage.domain)
            .await
            .unwrap()
            .waiting
    }
    async fn import(&self, source: usize, target: usize) {
        let domain = self.devices.lineage.domain;
        self.replica(source).compact(domain, 0).await.unwrap();
        compaction::list_checkpoints(&self.devices.lineage, self.replica(source)).await;
        let listed = crate::tests::all_tip_statements(self.replica(source)).await;
        for device in 0..DEVICES {
            self.replica(device)
                .receive_tip_statements(&listed)
                .await
                .unwrap();
        }
        for table in TABLES {
            let scope = self.devices.lineage.scope(table);
            let key = &self.devices.keys[target];
            let credentials = self.devices.lineage.credentials(3, key);
            let (source, target) = (self.replica(source), self.replica(target));
            source
                .admit_peer(key.public_key(), &credentials, target.followed_tip().await)
                .await
                .unwrap();
            let offered = source
                .checkpoint_offer(key.public_key(), &credentials, scope)
                .await
                .unwrap()
                .unwrap();
            let checkpoint = offered.id().unwrap();
            target.begin_rebootstrap(offered).await.unwrap();
            let mut after = None;
            loop {
                let page = source
                    .checkpoint_page(
                        key.public_key(),
                        &credentials,
                        scope,
                        checkpoint,
                        after,
                        MAX_SECURE_FRAME,
                    )
                    .await
                    .unwrap();
                after = page.next;
                target.stage_checkpoint_page(page).await.unwrap();
                if after.is_none() {
                    break;
                }
            }
            target.finish_rebootstrap(scope).await.unwrap();
        }
    }
    async fn rows(&self, device: usize) -> Vec<Vec<SqlValue>> {
        let inner = self
            .replica(device)
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        let mut shown =
            crate::storage::rows(&inner.conn, "SELECT key,title FROM items ORDER BY key")
                .await
                .unwrap();
        shown.extend(
            crate::storage::rows(&inner.conn, "SELECT key,label FROM tags ORDER BY key")
                .await
                .unwrap(),
        );
        shown
    }
    async fn everyone_reads_the_same(&self) -> Vec<Vec<SqlValue>> {
        let expected = self.rows(PLAIN).await;
        for device in READERS {
            assert_eq!(self.waiting(device).await, None, "device {device}");
            assert_eq!(self.rows(device).await, expected, "device {device}");
        }
        expected
    }
    async fn finalized_writes(&self, device: usize) -> Vec<Vec<SqlValue>> {
        let inner = self
            .replica(device)
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        let sealed = "SELECT hash FROM secure_replayed WHERE sealed=1 ORDER BY hash";
        let found = inner.conn.query(sealed, ()).await.unwrap();
        crate::storage::collect_rows(found).await.unwrap()
    }
    async fn nothing_is_held_back(&self) {
        let writer = self.devices.keys[REMOVED].public_key().to_hex();
        for device in READERS {
            let held = format!(
                "SELECT COUNT(*) FROM secure_replayed WHERE sealed=0 AND author<>x'{writer}'"
            );
            assert_eq!(scalar(self.replica(device), &held).await, 0, "{device}");
        }
    }
    async fn remove_the_removed(&self) {
        revoke(&self.devices, REMOVED, &READERS).await;
    }
    fn by_the_removed(&self) -> Vec<usize> {
        let known = self.frames.iter().enumerate();
        known
            .filter(|(_, known)| known.author == REMOVED)
            .map(|(index, _)| index)
            .collect()
    }
}

async fn a_covered_transaction_moves_on_behind_a_members_gap(edits_the_new_row: usize) -> World {
    let mut world = World::with_two_rows_in_each_table().await;
    let gap = world.add(ACTIVE, "tags", "lost", "behind the gap").await;
    let active = "UPDATE items SET title=title||'<active>' WHERE key='a'";
    world.run(ACTIVE, active).await;
    world.give_all_but(&[gap]).await;
    world.edits_an_item_and_adds_a_tag(REMOVED).await;
    world.give_all_but(&[gap]).await;
    let edit = "UPDATE tags SET label=label||'<edited>' WHERE key='r'";
    world.run(edits_the_new_row, edit).await;
    world.give_all_but(&[gap]).await;
    let unseen = world.add(REMOVED, "tags", "nobody", "has this").await;
    let behind_it = "UPDATE items SET title=title||'<behind>' WHERE key='b'";
    world.run(REMOVED, behind_it).await;
    world.give_all_but(&[gap, unseen]).await;
    world.remove_the_removed().await;
    world.seal(&[gap, unseen]).await;
    world
}

#[tokio::test]
async fn a_members_edit_of_a_covered_row_that_moved_on_is_kept() {
    let mut world = a_covered_transaction_moves_on_behind_a_members_gap(PLAIN).await;
    let removed = world.by_the_removed();
    world.settle(&removed).await;
    world.seal(&removed).await;
    let rows = world.everyone_reads_the_same().await;
    let edited = vec![text("r"), text("inserted<edited>")];
    assert!(rows.contains(&edited), "{rows:?}");
}

#[tokio::test]
async fn a_base_has_no_hole_where_a_covered_write_moved_on() {
    let mut world = a_covered_transaction_moves_on_behind_a_members_gap(REMOVED).await;
    world.import(SEALER, IMPORTER).await;
    let removed = world.by_the_removed();
    world.settle(&removed).await;
    world.seal(&removed).await;
    let rows = world.everyone_reads_the_same().await;
    let edited = vec![text("r"), text("inserted<edited>")];
    assert!(rows.contains(&edited), "{rows:?}");
}
