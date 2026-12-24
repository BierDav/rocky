use super::*;

const SHARED_TAG: &str = "SELECT label FROM tags WHERE key='shared'";

struct Follows {
    devices: Devices,
    stated: i64,
}

const FIRST: usize = 0;
const BOTH: usize = 1;
const DECIDES: usize = 2;
const ONLY_TAGS: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum HearsFirst {
    TheDrop,
    TheRow,
}

impl Devices {
    async fn loses_items(&mut self, device: usize, store: &str) {
        let key = self.keys[device].clone();
        let narrowed = self.lineage.credentials_over(&key, &["tags"]);
        self.at(device).renew_credentials(narrowed).await.unwrap();
        self.replicas[device].take().unwrap().close().await;
        let path = self.dir.path().join(format!("{store}.db"));
        let partial = self.lineage.open_scoped(&path, &key, false, &["tags"]);
        let partial = partial.await.unwrap();
        follow_main(&self.lineage, &partial).await;
        self.replicas[device] = Some(partial);
    }
    async fn writes_what_arrives_late(&self, device: usize) {
        let earlier = session(self.at(device)).await;
        let tag = "INSERT INTO tags(key,label) VALUES(?,'earlier in the order')";
        identity_insert(&earlier, tag, vec![text("earlier")])
            .await
            .unwrap();
        let frees_the_key = "DELETE FROM items WHERE key='shared'";
        earlier.run(frees_the_key, vec![]).await.unwrap();
    }
    async fn passes(&self, device: usize) {
        for _ in ["what is owed", "and nothing after it"] {
            let passed = self.at(device).finalize_path(self.lineage.domain).await;
            passed.unwrap();
        }
    }
    async fn reads_shared_tag(&self, device: usize) -> bool {
        !select(self.at(device), SHARED_TAG).await.is_empty()
    }
}

impl Follows {
    async fn a_drop_stated_with_both_tables(hears_first: HearsFirst) -> Self {
        let mut devices = Devices::following_main(4).await;
        let [items, tags] = devices.scopes();
        insert(devices.at(FIRST), "shared", "first").await;
        devices.receive_by(&[FIRST], (FIRST, DECIDES), items).await;
        devices.writes_what_arrives_late(FIRST).await;
        insert_over_two_tables(devices.at(BOTH), "shared").await;
        devices.reopen_with_only_tags(ONLY_TAGS).await;
        for scope in [items, tags] {
            devices.receive_by(&[BOTH], (BOTH, DECIDES), scope).await;
        }
        devices.passes(DECIDES).await;
        let order = match hears_first {
            HearsFirst::TheDrop => [DECIDES, BOTH],
            HearsFirst::TheRow => [BOTH, DECIDES],
        };
        for author in order {
            devices
                .receive_by(&[author], (DECIDES, ONLY_TAGS), tags)
                .await;
        }
        for device in [DECIDES, ONLY_TAGS] {
            assert!(!devices.reads_shared_tag(device).await);
        }
        let stated = devices.records_in_log(DECIDES, tags).await;
        Self { devices, stated }
    }
    async fn still_the_same_drop(&self) {
        let [_, tags] = self.devices.scopes();
        assert_eq!(
            self.devices.records_in_log(DECIDES, tags).await,
            self.stated,
            "a device never replaces what it knew with both tables"
        );
        self.devices.pull_scope(DECIDES, ONLY_TAGS, tags).await;
        for device in [DECIDES, ONLY_TAGS] {
            assert!(!self.devices.reads_shared_tag(device).await, "{device}");
        }
        let diverged = self.devices.at(ONLY_TAGS).outcome_divergences().await;
        assert_eq!(diverged.unwrap(), []);
    }
}

async fn a_fuller_outcome_outlives_the_table(hears_first: HearsFirst) {
    let mut follows = Follows::a_drop_stated_with_both_tables(hears_first).await;
    follows.devices.loses_items(DECIDES, "d2").await;
    follows.devices.passes(DECIDES).await;
    follows.still_the_same_drop().await;
}

#[tokio::test]
async fn a_device_that_lost_a_table_does_not_shorten_a_drop_heard_first() {
    a_fuller_outcome_outlives_the_table(HearsFirst::TheDrop).await;
}

#[tokio::test]
async fn a_device_that_lost_a_table_does_not_shorten_a_drop_heard_last() {
    a_fuller_outcome_outlives_the_table(HearsFirst::TheRow).await;
}

#[tokio::test]
async fn a_replay_after_losing_a_table_follows_the_own_fuller_outcome() {
    let mut follows = Follows::a_drop_stated_with_both_tables(HearsFirst::TheDrop).await;
    let [_, tags] = follows.devices.scopes();
    follows.devices.loses_items(DECIDES, "d2").await;
    let devices = &follows.devices;
    for holder in [DECIDES, ONLY_TAGS] {
        devices.receive_by(&[FIRST], (FIRST, holder), tags).await;
        let read = "SELECT label FROM tags WHERE key='earlier'";
        assert_eq!(select(devices.at(holder), read).await.len(), 1);
    }
    devices.passes(DECIDES).await;
    follows.still_the_same_drop().await;
}

#[tokio::test]
async fn a_device_that_gets_its_table_back_corrects_its_outcome() {
    let mut follows = Follows::a_drop_stated_with_both_tables(HearsFirst::TheRow).await;
    let [items, tags] = follows.devices.scopes();
    follows.devices.loses_items(DECIDES, "d2").await;
    follows.devices.passes(DECIDES).await;
    follows.devices.restart(DECIDES).await;
    follow_main(&follows.devices.lineage, follows.devices.at(DECIDES)).await;
    let devices = &follows.devices;
    let widened = devices.lineage.credentials(3, &devices.keys[DECIDES]);
    devices
        .at(DECIDES)
        .renew_credentials(widened)
        .await
        .unwrap();
    for author in [FIRST, BOTH] {
        devices
            .receive_by(&[author], (author, DECIDES), items)
            .await;
    }
    devices.pull_scope(ONLY_TAGS, DECIDES, tags).await;
    devices.passes(DECIDES).await;
    assert!(devices.reads_shared_tag(DECIDES).await);
    assert_eq!(
        devices.records_in_log(DECIDES, tags).await,
        follows.stated + 1
    );
    devices.pull_scope(DECIDES, ONLY_TAGS, tags).await;
    assert!(devices.reads_shared_tag(ONLY_TAGS).await);
}

#[tokio::test]
async fn a_late_log_gets_the_fuller_outcome_after_the_table_is_lost() {
    let unseen = 4;
    let mut devices = Devices::following_main(5).await;
    let [items, tags] = devices.scopes();
    insert(devices.at(FIRST), "shared", "first").await;
    let tag = "INSERT INTO tags(key,label) VALUES(?,'arrives last')";
    let writes_unseen = session(devices.at(unseen)).await;
    identity_insert(&writes_unseen, tag, vec![text("unseen")])
        .await
        .unwrap();
    devices.receive_by(&[unseen], (unseen, DECIDES), tags).await;
    let builds_on_unseen = session(devices.at(DECIDES)).await;
    let update = "UPDATE tags SET label='own' WHERE key='unseen'";
    builds_on_unseen.run(update, vec![]).await.unwrap();
    insert_over_two_tables(devices.at(BOTH), "shared").await;
    devices.receive_by(&[DECIDES], (DECIDES, BOTH), tags).await;
    devices.reopen_with_only_tags(ONLY_TAGS).await;
    devices.receive_by(&[BOTH], (BOTH, ONLY_TAGS), tags).await;
    assert!(devices.reads_shared_tag(ONLY_TAGS).await);
    devices.lose_store(DECIDES).await;
    devices.report_frontiers(BOTH, DECIDES).await;
    devices.receive_by(&[DECIDES], (BOTH, DECIDES), tags).await;
    devices.receive_by(&[FIRST], (FIRST, DECIDES), items).await;
    for scope in [items, tags] {
        devices.receive_by(&[BOTH], (BOTH, DECIDES), scope).await;
    }
    devices.passes(DECIDES).await;
    assert_eq!(devices.records_in_log(DECIDES, items).await, 1);
    assert_eq!(devices.records_in_log(DECIDES, tags).await, 0);

    devices.loses_items(DECIDES, "emptied").await;
    devices.receive_by(&[unseen], (unseen, DECIDES), tags).await;
    devices.passes(DECIDES).await;
    assert_eq!(devices.records_in_log(DECIDES, tags).await, 1);
    devices.pull_scope(DECIDES, ONLY_TAGS, tags).await;
    assert!(!devices.reads_shared_tag(ONLY_TAGS).await);
}

async fn a_seal_replaces_a_drop_gone_stale(hears_first: HearsFirst) {
    let mut follows = Follows::a_drop_stated_with_both_tables(hears_first).await;
    let [items, tags] = follows.devices.scopes();
    for (device, store) in [(DECIDES, "d2"), (ONLY_TAGS, "only tags")] {
        follows.devices.loses_items(device, store).await;
    }
    let devices = &follows.devices;
    for scope in [items, tags] {
        devices.receive_by(&[FIRST], (FIRST, BOTH), scope).await;
    }
    devices.pull_scope(DECIDES, BOTH, tags).await;
    devices.passes(BOTH).await;
    assert!(devices.reads_shared_tag(BOTH).await);
    let sealed = devices.seal(BOTH).await.id().unwrap();
    devices.passes(BOTH).await;
    for holder in [DECIDES, ONLY_TAGS] {
        devices.pull_scope(BOTH, holder, tags).await;
        devices.fetch_placements(BOTH, holder).await;
        devices.passes(holder).await;
        assert_eq!(devices.status(holder).await.finalized, Some(sealed));
        assert!(devices.reads_shared_tag(holder).await, "{holder}");
    }
}

#[tokio::test]
async fn a_seal_replaces_a_stale_drop_heard_first() {
    a_seal_replaces_a_drop_gone_stale(HearsFirst::TheDrop).await;
}

#[tokio::test]
async fn a_seal_replaces_a_stale_drop_heard_last() {
    a_seal_replaces_a_drop_gone_stale(HearsFirst::TheRow).await;
}
