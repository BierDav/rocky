use super::super::compaction::{follow_main, revoked_signers::node_revocation, titles};
use super::*;
use rocky_credentials::RevocationMode;

const LOST_A_VERSION: usize = 0;
const NEVER_KNEW_IT: usize = 1;
const ALSO_LOST_IT: usize = 2;
const BOTH: [usize; 2] = [LOST_A_VERSION, NEVER_KNEW_IT];
const SHARED: u32 = 2;
const LOST: u32 = 3;
const ALSO_LOST: u32 = 4;
const PAIRS: usize = 64;
const TABLES: [&str; 2] = ["items", "tags"];
const SMALL_PAGE: usize = 4096;
const FEW_PAGES_ABOVE_THE_BUDGET_FLOOR: usize =
    2 * crate::MAX_SECURE_FRAME + 64 * 1024 + 3 * SMALL_PAGE;

const fn the_other(device: usize) -> usize {
    BOTH[1 - device]
}

struct UnknownVersion {
    lineage: Lineage,
    dir: Scratch,
    keys: Vec<PrivateKey>,
    devices: Vec<EncryptedReplica<TypedRows>>,
    late_item: Vec<EncryptedFrame>,
}

impl UnknownVersion {
    async fn set_aside_in_each_table(writes: usize) -> Self {
        for _ in 0..PAIRS {
            let mut apart = Self::opened().await;
            let fork = apart.devices[NEVER_KNEW_IT].followed_tip().await;
            let kept = apart.publish(NEVER_KNEW_IT, SHARED, fork).await;
            let lost = apart.publish(LOST_A_VERSION, LOST, fork).await;
            if lost < kept {
                continue;
            }
            for number in 0..writes {
                apart.write_to_both_tables(LOST_A_VERSION, number).await;
            }
            apart.late_item = apart.item_of_the_other_device_on_the_lost_line().await;
            apart.meet_and_follow(SHARED).await;
            let held = apart.held(LOST_A_VERSION).await;
            assert_eq!(held, TABLES.len() * writes);
            let lost = apart.lineage.definition(LOST).hash();
            let known = apart.devices[NEVER_KNEW_IT].tip_schema(lost).await;
            assert!(known.unwrap().is_none());
            return apart;
        }
        unreachable!("half of all pairs rank either way");
    }
    async fn opened() -> Self {
        let mut apart = Self {
            lineage: Lineage::new(),
            dir: Scratch::new().await,
            keys: Vec::new(),
            devices: Vec::new(),
            late_item: Vec::new(),
        };
        for device in [LOST_A_VERSION, NEVER_KNEW_IT, ALSO_LOST_IT] {
            assert_eq!(apart.open_another().await, device);
        }
        apart
    }
    async fn open_another(&mut self) -> usize {
        let device = self.devices.len();
        let path = self.dir.path().join(format!("{device}.db"));
        let key = PrivateKey::new();
        let opened = self.lineage.open(&path, &key, SHARED, None).await.unwrap();
        follow_main(&self.lineage, &opened).await;
        self.keys.push(key);
        self.devices.push(opened);
        device
    }
    async fn publish(&self, device: usize, version: u32, fork: rocky_core::TipId) -> Commitment {
        let replica = &self.devices[device];
        self.lineage.publish(replica, version).await.unwrap();
        self.follow(device, version).await;
        let graph = replica.tip_graph(self.lineage.domain).await.unwrap();
        graph.seal(fork).unwrap().unwrap().id().unwrap()
    }
    async fn follow(&self, device: usize, version: u32) {
        let replica = &self.devices[device];
        if replica.pending_schema().await.unwrap().is_some() {
            let config = self.lineage.config(version, &self.keys[device]);
            let followed = self.lineage.follow(replica, config, version, &[]).await;
            assert!(followed.unwrap());
        }
        replica.finalize_path(self.lineage.domain).await.unwrap();
    }
    async fn meet_and_follow(&self, version: u32) {
        let [one, other] = BOTH.map(|device| &self.devices[device]);
        crate::tests::exchange_graphs(one, other, self.lineage.domain).await;
        crate::tests::exchange_graphs(other, one, self.lineage.domain).await;
        for device in BOTH {
            self.follow(device, version).await;
        }
    }
    async fn write_to_both_tables(&self, device: usize, number: usize) {
        for insert in [
            "INSERT INTO items(key,title) VALUES(?,'title')",
            "INSERT INTO tags(key,label) VALUES(?,'label')",
        ] {
            let key = text(&format!("{number}"));
            let session = session(&self.devices[device]).await;
            identity_insert(&session, insert, vec![key]).await.unwrap();
        }
    }
    async fn item_of_the_other_device_on_the_lost_line(&self) -> Vec<EncryptedFrame> {
        let (lost, also) = (&self.devices[LOST_A_VERSION], &self.devices[ALSO_LOST_IT]);
        crate::tests::exchange_graphs(lost, also, self.lineage.domain).await;
        self.follow(ALSO_LOST_IT, LOST).await;
        self.frames_of_an_item(ALSO_LOST_IT).await
    }
    async fn item_on_a_lost_line_of(&mut self, version: u32) -> Vec<EncryptedFrame> {
        for _ in 0..PAIRS {
            let device = self.open_another().await;
            let fork = self.devices[device].followed_tip().await;
            let peer = &self.devices[NEVER_KNEW_IT];
            let graph = peer.tip_graph(self.lineage.domain).await.unwrap();
            let kept = graph.seal(fork).unwrap().unwrap().id().unwrap();
            let gives_every_try_another_seal = 0;
            self.write_to_both_tables(device, gives_every_try_another_seal)
                .await;
            if self.publish(device, version, fork).await < kept {
                continue;
            }
            let frames = self.frames_of_an_item(device).await;
            crate::tests::exchange_graphs(&self.devices[device], peer, self.lineage.domain).await;
            return frames;
        }
        unreachable!("half of all lines lose");
    }
    async fn frames_of_an_item(&self, device: usize) -> Vec<EncryptedFrame> {
        let insert = "INSERT INTO items(key,title) VALUES('late','title')";
        let session = session(&self.devices[device]).await;
        let written = identity_insert(&session, insert, vec![]).await.unwrap();
        written.committed.unwrap().frames
    }
    async fn held_in(&self, device: usize, table: &str) -> usize {
        let scope = self.lineage.scope(table);
        let held = self.devices[device].held_changes().await.unwrap();
        let of_the_table = |change: &&crate::HeldChange| change.intents[0].scope == scope;
        held.iter().filter(of_the_table).count()
    }
    async fn held(&self, device: usize) -> usize {
        self.devices[device].held_changes().await.unwrap().len()
    }
    async fn set_aside_items_offered_to(
        &self,
        device: usize,
    ) -> (Vec<EncryptedFrame>, Option<Hash>) {
        let key = &self.keys[device];
        let credentials = self.lineage.credentials(SHARED, key);
        let holder = &self.devices[the_other(device)];
        let scope = self.lineage.scope("items");
        let page = holder.held_frame_page(
            key.public_key(),
            &credentials,
            scope,
            None,
            crate::MAX_SECURE_FRAME,
        );
        page.await.unwrap()
    }
    async fn sessions(
        &self,
        client: usize,
        server: usize,
    ) -> (crate::network::NativeSession, crate::network::NativeSession) {
        let [client, server] = [client, server].map(|device| {
            let key = &self.keys[device];
            let credentials = self.lineage.credentials(SHARED, key);
            (&self.devices[device], key.clone(), credentials)
        });
        let sessions = crate::network::link::testing::sessions(client, server).await;
        sessions.unwrap()
    }
    async fn small_session_leaves_changes_for_the_next(&self, client: usize) -> bool {
        let server = the_other(client);
        let (session, mut serving) = self.sessions(client, server).await;
        let mut session = session.with_budget(FEW_PAGES_ABOVE_THE_BUDGET_FLOOR);
        let scopes = TABLES.map(|table| self.lineage.scope(table));
        let (served, unfinished) =
            tokio::join!(serving.serve_to_end(&self.devices[server]), async {
                let replica = &self.devices[client];
                let unfinished = session.sync_held_changes(replica, &scopes, SMALL_PAGE);
                let unfinished = unfinished.await.unwrap();
                session.close().await.unwrap();
                unfinished
            });
        served.unwrap();
        unfinished
    }
    async fn exchange_rows(&self, client: usize) {
        let server = the_other(client);
        let (mut session, mut serving) = self.sessions(client, server).await;
        let (served, ()) = tokio::join!(serving.serve_to_end(&self.devices[server]), async {
            for table in TABLES {
                let (replica, scope) = (&self.devices[client], self.lineage.scope(table));
                let quota = crate::MAX_SECURE_FRAME / 2;
                session.trade(replica, scope, quota).await.unwrap();
                session.push(replica, scope, quota).await.unwrap();
            }
            session.close().await.unwrap();
        });
        served.unwrap();
    }
}

#[tokio::test]
async fn rows_get_their_turn_after_more_writes_of_an_unknown_version_than_a_session_carries() {
    const WRITES: usize = 24;
    for client in BOTH {
        let apart = UnknownVersion::set_aside_in_each_table(WRITES).await;
        let every_write = TABLES.len() * WRITES;
        let mut sessions = 1;
        while apart
            .small_session_leaves_changes_for_the_next(client)
            .await
        {
            sessions += 1;
            assert!(
                sessions <= every_write,
                "the writes passed over by a peer are walked again and again"
            );
        }
        assert!(
            sessions > TABLES.len(),
            "each table's writes need more than one session"
        );
        assert_eq!(apart.held(LOST_A_VERSION).await, every_write);
        assert_eq!(apart.held(NEVER_KNEW_IT).await, 0);

        apart.write_to_both_tables(NEVER_KNEW_IT, WRITES).await;
        apart.exchange_rows(client).await;
        let rows = titles(&apart.devices[NEVER_KNEW_IT]).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(titles(&apart.devices[LOST_A_VERSION]).await, rows);
    }
}

#[tokio::test]
async fn a_write_set_aside_in_a_walked_table_while_the_next_is_walked_still_arrives() {
    const WRITES: usize = 8;
    const WALKS_PER_TABLE: usize = 3;
    for client in BOTH {
        let apart = UnknownVersion::set_aside_in_each_table(WRITES).await;
        while apart
            .small_session_leaves_changes_for_the_next(client)
            .await
        {}
        assert_eq!(apart.held(NEVER_KNEW_IT).await, 0);

        let learns = &apart.devices[NEVER_KNEW_IT];
        apart.lineage.publish(learns, LOST).await.unwrap();
        apart.meet_and_follow(LOST).await;
        let mut late = Some(apart.late_item.clone());
        let mut sessions = 0;
        while apart
            .small_session_leaves_changes_for_the_next(client)
            .await
        {
            sessions += 1;
            assert!(sessions <= WALKS_PER_TABLE * TABLES.len() * WRITES);
            let walked = apart.held_in(NEVER_KNEW_IT, "items").await;
            let next = apart.held_in(NEVER_KNEW_IT, "tags").await;
            if walked == WRITES
                && (1..WRITES).contains(&next)
                && let Some(late) = late.take()
            {
                let holder = &apart.devices[LOST_A_VERSION];
                holder.receive_held_frames(late).await.unwrap();
            }
        }
        assert!(
            late.is_none(),
            "the second table is walked in several sessions"
        );
        assert_eq!(apart.held_in(NEVER_KNEW_IT, "items").await, WRITES + 1);
        assert_eq!(apart.held_in(NEVER_KNEW_IT, "tags").await, WRITES);
    }
}

#[tokio::test]
async fn a_page_with_writes_of_a_known_and_an_unknown_version_leaves_the_known_ones() {
    let mut apart = UnknownVersion::set_aside_in_each_table(1).await;
    let peer = &apart.devices[NEVER_KNEW_IT];
    apart.lineage.publish(peer, LOST).await.unwrap();
    apart.meet_and_follow(LOST).await;
    let known = apart.late_item.clone();
    let unknown = apart.item_on_a_lost_line_of(ALSO_LOST).await;
    let peer = &apart.devices[NEVER_KNEW_IT];
    let also_lost = apart.lineage.definition(ALSO_LOST).hash();
    assert!(peer.tip_schema(also_lost).await.unwrap().is_none());

    let page = [unknown.clone(), known, unknown].concat();
    peer.receive_held_frames(page).await.unwrap();
    let held = peer.held_changes().await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].intents[0].scope, apart.lineage.scope("items"));
}

#[tokio::test]
async fn a_write_of_an_unknown_version_by_a_removed_author_is_refused() {
    let apart = UnknownVersion::set_aside_in_each_table(1).await;
    let peer = &apart.devices[NEVER_KNEW_IT];
    let (frames, _) = apart.set_aside_items_offered_to(NEVER_KNEW_IT).await;
    peer.receive_held_frames(frames.clone()).await.unwrap();
    let author = &apart.keys[LOST_A_VERSION];
    let removed = node_revocation(&apart.lineage, author, RevocationMode::Lost, Vec::new());
    peer.learn_revocations(&removed).await.unwrap();
    let refused = peer.receive_held_frames(frames).await;
    assert!(matches!(refused, Err(Error::Rejected(_))), "{refused:?}");
}
