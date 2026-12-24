use super::*;
use crate::tests::compaction::revoked_signers::node_revocation;

const SEALS: usize = 0;
const REMOVED: usize = 1;
const HOLDS_BOTH: usize = 2;
const PLAIN: usize = 3;
const ONLY_TAGS: [usize; 2] = [SEALS, PLAIN];
const MEMBERS: [usize; 3] = [SEALS, HOLDS_BOTH, PLAIN];

impl Devices {
    async fn keeps_only_tags(&mut self, device: usize) {
        self.replicas[device].take().unwrap().close().await;
        let path = self.dir.path().join(format!("only tags {device}.db"));
        let key = &self.keys[device];
        let partial = self.lineage.open_scoped(&path, key, false, &["tags"]);
        let partial = partial.await.unwrap();
        follow_main(&self.lineage, &partial).await;
        self.replicas[device] = Some(partial);
    }
    async fn sync_tags(&self) {
        let [_, tags] = self.scopes();
        for _ in ["writes", "outcomes", "and what those reach"] {
            for (source, target) in [(PLAIN, HOLDS_BOTH), (SEALS, HOLDS_BOTH)] {
                self.pull_tags((source, target), tags).await;
                self.pull_tags((target, source), tags).await;
            }
        }
    }
    async fn pull_tags(&self, (source, target): (usize, usize), tags: ResourceScope) {
        let key = &self.keys[target];
        let credentials = self.lineage.credentials(3, key);
        let (source, target) = (self.at(source), self.at(target));
        let tip = target.followed_tip().await;
        let admitted = source.admit_peer(key.public_key(), &credentials, tip).await;
        admitted.unwrap();
        let held = target.frontier(tags).await.unwrap();
        let page = source.range_page(
            key.public_key(),
            &credentials,
            &held,
            None,
            MAX_SECURE_FRAME,
        );
        for status in target.receive_all(page.await.unwrap().frames).await {
            status.unwrap();
        }
    }
    async fn edits_the_tag(&self, device: usize) {
        let session = session(self.at(device)).await;
        let edit = "UPDATE tags SET label=label||'<edit>' WHERE key='common'";
        session.run(edit, vec![]).await.unwrap();
    }
    async fn last_written_by(&self, author: usize) -> AuthorMark {
        let inner = self
            .at(author)
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        let node = self.keys[author].public_key();
        let stored = "SELECT sequence FROM secure_author_sequences WHERE node=?";
        let stored = inner.conn.query(stored, [node.as_bytes().to_vec()]).await;
        let rows = crate::storage::collect_rows(stored.unwrap()).await.unwrap();
        let [SqlValue::Integer(sequence)] = rows[0].as_slice() else {
            panic!("{rows:?}");
        };
        AuthorMark {
            author: crate::writer::writer(&node),
            sequence: *sequence as u64,
        }
    }
    async fn finalizes_everywhere(&self, seal: SignedSeal) {
        for device in MEMBERS {
            publish_seal(&self.lineage, self.at(device), seal.clone()).await;
        }
        self.finalize_path_of(HOLDS_BOTH).await;
        for device in ONLY_TAGS {
            self.finalize_path_of(device).await;
            self.fetch_placements(HOLDS_BOTH, device).await;
        }
        for device in MEMBERS {
            let status = self.status(device).await;
            assert_eq!(status.waiting, None, "device {device}");
            assert_eq!(status.finalized, Some(seal.id().unwrap()), "{device}");
            assert_eq!(self.open_writes_of_members(device).await, 0, "{device}");
        }
    }
    async fn finalize_path_of(&self, device: usize) {
        let finalized = self.at(device).finalize_path(self.lineage.domain).await;
        finalized.unwrap();
    }
    async fn open_writes_of_members(&self, device: usize) -> i64 {
        let removed = self.keys[REMOVED].public_key().to_hex();
        let open = format!(
            "SELECT count(*) FROM secure_replayed r JOIN secure_operations o ON o.hash=r.hash WHERE r.sealed=0 AND o.author<>x'{removed}'"
        );
        scalar(self.at(device), &open).await
    }
    async fn tag(&self, device: usize) -> Vec<Vec<SqlValue>> {
        let read = "SELECT label FROM tags WHERE key='common'";
        select(self.at(device), read).await
    }
}

#[tokio::test]
async fn a_removed_devices_split_transaction_holds_nothing_back() {
    a_removed_devices_split_transaction_is_dropped(&MEMBERS).await;
}

#[tokio::test]
async fn half_a_named_transaction_is_dropped_where_the_removal_is_unknown() {
    a_removed_devices_split_transaction_is_dropped(&[SEALS, HOLDS_BOTH]).await;
}

#[tokio::test]
async fn a_whole_named_transaction_is_dropped_where_the_removal_is_unknown() {
    a_removed_devices_split_transaction_is_dropped(&ONLY_TAGS).await;
}

async fn a_removed_devices_split_transaction_is_dropped(know_of_the_removal: &[usize]) {
    let mut devices = Devices::following_main(4).await;
    let [items, tags] = devices.scopes();
    for device in ONLY_TAGS {
        devices.keeps_only_tags(device).await;
    }
    let first = session(devices.at(HOLDS_BOTH)).await;
    let insert = "INSERT INTO tags(key,label) VALUES('common','+')";
    identity_insert(&first, insert, vec![]).await.unwrap();
    for device in [SEALS, REMOVED, PLAIN] {
        devices
            .receive_by(&[HOLDS_BOTH], (HOLDS_BOTH, device), tags)
            .await;
    }
    let both = session(devices.at(REMOVED)).await;
    both.run("BEGIN", vec![]).await.unwrap();
    let edit = "UPDATE tags SET label=label||'<removed>' WHERE key='common'";
    both.run(edit, vec![]).await.unwrap();
    let insert = "INSERT INTO items(key,title) VALUES('r','never at the others')";
    identity_insert(&both, insert, vec![]).await.unwrap();
    both.run("COMMIT", vec![]).await.unwrap();
    let to_both = (REMOVED, HOLDS_BOTH);
    devices.receive_by(&[REMOVED], to_both, items).await;
    let without_its_outcome = 1;
    devices
        .receive_first_by(without_its_outcome, &[REMOVED], to_both, tags)
        .await;
    devices.edits_the_tag(HOLDS_BOTH).await;
    devices.receive_by(&[REMOVED], to_both, tags).await;
    for device in ONLY_TAGS {
        devices
            .receive_by(&[REMOVED], (REMOVED, device), tags)
            .await;
    }
    devices.edits_the_tag(PLAIN).await;
    devices.sync_tags().await;
    let removal = node_revocation(
        &devices.lineage,
        &devices.keys[REMOVED],
        rocky_credentials::RevocationMode::Lost,
        Vec::new(),
    );
    for device in know_of_the_removal {
        devices
            .at(*device)
            .learn_revocations(&removal)
            .await
            .unwrap();
    }

    let first_half = AuthorMark {
        author: crate::writer::writer(&devices.keys[REMOVED].public_key()),
        sequence: 0,
    };
    let mut advances = vec![first_half];
    for author in MEMBERS {
        advances.push(devices.last_written_by(author).await);
    }
    advances.sort_by_key(|mark| mark.author);
    let abandoned = vec![devices.last_written_by(REMOVED).await];
    let split = crate::SealContents {
        advances,
        abandoned,
    };
    let tip = devices.at(SEALS).followed_tip().await;
    let split = sign_contents(&devices.lineage, tip, split);
    devices.finalizes_everywhere(split).await;

    devices.edits_the_tag(PLAIN).await;
    devices.sync_tags().await;
    let tip = devices.at(SEALS).followed_tip().await;
    let next = devices
        .at(SEALS)
        .seal_contents(devices.lineage.domain, tip, false);
    let next = sign_contents(&devices.lineage, tip, next.await.unwrap());
    devices.finalizes_everywhere(next).await;
    for device in MEMBERS {
        assert_eq!(
            devices.tag(device).await,
            [[text("+<edit><edit><edit>")]],
            "{device}"
        );
    }
}
