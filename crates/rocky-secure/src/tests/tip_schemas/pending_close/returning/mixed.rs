use super::*;
use crate::EarlierEpochWrites;
use crate::tests::{all_tip_statements, generations::select, stored_frames};
use rand::{RngExt, SeedableRng, rngs::StdRng, seq::SliceRandom};
use rocky_core::TipId;
use rocky_credentials::{CredentialChain, RevocationSet, Signer};
use rocky_platform::entropy::simulation;
use std::collections::{BTreeMap, BTreeSet};

const DEVICES: usize = 5;
const ADMINS: usize = 2;
const WRITERS: usize = 3;
const QUOTA: usize = MAX_SECURE_FRAME / 2;

#[derive(Clone, Copy, Debug)]
enum Step {
    Write(usize, bool),
    Exchange(usize, usize, Parts),
    Seal(usize),
    Race(bool, usize),
    Close(usize),
    Migrate(usize),
    Follow(usize, &'static str),
    Rotate(usize),
    SignOut(usize),
    Restore(usize),
    Remove(usize),
    Expire(usize),
    Renew(usize),
    Import(usize),
    Restart(usize),
}

#[derive(Clone, Copy, Debug)]
struct Parts {
    graph: bool,
    rows: bool,
    held: bool,
    policy: bool,
    credentials: bool,
    limit: usize,
}

impl Step {
    fn draw(rng: &mut StdRng) -> Self {
        let device = rng.random_range(0..DEVICES);
        let admin = device % ADMINS;
        let reader = rng.random_range(WRITERS..DEVICES);
        match rng.random_range(0..40) {
            0..=8 => Self::Write(rng.random_range(0..WRITERS), rng.random()),
            9..=20 => Self::Exchange(
                (device + rng.random_range(1..DEVICES)) % DEVICES,
                device,
                Parts {
                    graph: rng.random(),
                    rows: rng.random(),
                    held: rng.random(),
                    policy: rng.random(),
                    credentials: rng.random(),
                    limit: if rng.random() {
                        rng.random_range(1..=4)
                    } else {
                        usize::MAX
                    },
                },
            ),
            21..=22 => Self::Seal(admin),
            23..=24 => Self::Race(rng.random(), rng.random_range(0..ADMINS)),
            25 => Self::Close(admin),
            26..=27 => Self::Migrate(admin),
            28..=30 => Self::Follow(
                rng.random_range(2..DEVICES),
                ["main", "dev", "without"][rng.random_range(0..3)],
            ),
            31 => Self::Rotate(device),
            32 => Self::SignOut(reader),
            33 => Self::Restore(reader),
            34 => Self::Remove(admin),
            35 => Self::Expire(reader),
            36 => Self::Renew(reader),
            37 => Self::Import(reader),
            _ => Self::Restart(device),
        }
    }
}

struct Device {
    key: PrivateKey,
    version: u32,
    rotated: bool,
    missing: bool,
    expired: bool,
}

struct Commit {
    id: Commitment,
    writer: Option<usize>,
    frames: Vec<EncryptedFrame>,
}

struct History {
    dir: Scratch,
    lineage: Lineage,
    devices: [Device; DEVICES],
    replicas: Vec<Replica>,
    archive: Replica,
    revoked: RevocationSet,
    imported: bool,
    commits: Vec<Commit>,
    decisions: BTreeMap<Commitment, TransactionOutcome>,
    final_here: BTreeSet<(usize, TipId, Option<Commitment>, Commitment)>,
    rng: StdRng,
}

impl History {
    async fn new(seed: u64) -> Self {
        let mut lineage = Lineage::pinned(82);
        lineage.linked = true;
        let dir = Scratch::new().await;
        let devices = std::array::from_fn(|i| Device {
            key: key(100 + i as u8),
            version: 2,
            rotated: false,
            missing: false,
            expired: false,
        });
        let departed = key(90);
        let author = open(&lineage, &dir, "departed", &departed).await;
        let first = write(&author, 0, false).await;
        let (id, tag) = insert_tag(&author).await;
        let initial_tag = Commit {
            id,
            writer: None,
            frames: vec![tag],
        };
        author.maintain().await;
        let frames = stored_frames(&author, LOG).await;
        let archive = open(&lineage, &dir, "base", &key(91)).await;
        let mut replicas = Vec::new();
        for (i, d) in devices.iter().enumerate() {
            let replica = open(&lineage, &dir, &i.to_string(), &d.key).await;
            if i < ADMINS {
                replica
                    .renew_credentials(lineage.admin_credentials(&d.key, None))
                    .await
                    .unwrap();
            }
            replicas.push(replica);
        }
        let revoked = compaction::revoked_signers::node_revocation(
            &lineage,
            &departed,
            rocky_credentials::RevocationMode::Lost,
            vec![],
        );
        for replica in replicas.iter().chain([&archive]) {
            for result in replica.receive_all(frames.clone()).await {
                result.unwrap();
            }
        }
        let source = &replicas[0];
        let anchor = seal_at_two(
            &lineage,
            source.followed_tip().await,
            source.seal_frontier(lineage.domain, false).await.unwrap(),
            continuation(&lineage),
        );
        publish_seal(&lineage, source, anchor.clone()).await;
        let mut history = all_tip_statements(source).await;
        for (name, version) in [("dev", 3), ("without", 4)] {
            let (opening, target) = opening(&lineage, &anchor, version);
            history.extend([opening, pinned_bookmark(&lineage, name, target)]);
        }
        for replica in replicas.iter().chain([&archive]) {
            replica.receive_tip_statements(&history).await.unwrap();
            replica.finalize_path(lineage.domain).await.unwrap();
        }
        Self {
            dir,
            lineage,
            devices,
            replicas,
            archive,
            revoked,
            imported: false,
            commits: vec![first, initial_tag],
            decisions: BTreeMap::new(),
            final_here: BTreeSet::new(),
            rng: StdRng::seed_from_u64(seed),
        }
    }
    fn credentials(&self, i: usize) -> CredentialChain {
        let node = &self.devices[i].key;
        if i < ADMINS {
            self.lineage.admin_credentials(node, None)
        } else {
            self.lineage.credentials(3, node)
        }
    }
    fn config(&self, i: usize) -> SecureConfig {
        let device = &self.devices[i];
        let mut config = if device.rotated {
            rotated(&self.lineage, &device.key, 2, !device.missing)
        } else {
            self.lineage.config(2, &device.key)
        };
        config.credentials = self.credentials(i);
        config
    }
    async fn install(&mut self, i: usize) {
        let replica = &self.replicas[i];
        if self.devices[i].missing || self.devices[i].expired {
            return;
        }
        let Some(pending) = replica.pending_schema().await.unwrap() else {
            return;
        };
        let version = (2..=4)
            .find(|v| self.lineage.definition(*v).hash() == pending.manifest)
            .unwrap();
        self.lineage.install_required(replica).await;
        replica
            .switch_schema(
                pending.tip,
                self.lineage.app(version),
                SchemaConfig {
                    security: self.config(i),
                    tables: Some(self.lineage.projection(version)),
                },
            )
            .await
            .unwrap();
        self.devices[i].version = version;
    }
    async fn follow(&mut self, i: usize, name: &str) {
        self.replicas[i]
            .follow_bookmark(self.lineage.domain, name)
            .await
            .unwrap();
        self.install(i).await;
    }
    async fn renew(&mut self, i: usize) {
        self.replicas[i]
            .renew_credentials(self.credentials(i))
            .await
            .unwrap();
        self.devices[i].expired = false;
    }
    async fn rotate(&mut self, i: usize) {
        if !self.devices[i].rotated {
            self.replicas[i]
                .install_key_epoch(KeyMaterial::new(self.lineage.scope("tags"), 2, [7; 32]))
                .await
                .unwrap();
            self.devices[i].rotated = true;
        }
    }
    async fn restore(&mut self, i: usize) {
        if self.devices[i].missing {
            self.replicas[i]
                .install_key_epoch(KeyMaterial::new(self.lineage.scope("tags"), 1, [41; 32]))
                .await
                .unwrap();
            self.devices[i].missing = false;
        }
        self.install(i).await;
    }
    async fn restart(&mut self, i: usize) {
        let mut config = self.config(i);
        config.revocations = self.replicas[i].revocations().await;
        drop(self.replicas.remove(i));
        let path = self.dir.path().join(format!("{i}.db"));
        let replica =
            EncryptedReplica::open(&path, self.lineage.app(self.devices[i].version), config)
                .await
                .unwrap();
        self.replicas.insert(i, replica);
    }
    async fn awaits_a_base(&self, i: usize) -> bool {
        let replica = &self.replicas[i];
        let _ = replica.recover_locally().await;
        replica.blockers().await.unwrap().iter().any(|blocker| {
            matches!(
                blocker.kind,
                rocky_core::BlockerKind::LostCompaction
                    | rocky_core::BlockerKind::SealRebootstrap { .. }
            )
        })
    }
    async fn sync(&self, to: usize, from: usize) -> Result<(), Error> {
        let end = |i: usize| {
            (
                &self.replicas[i],
                self.devices[i].key.clone(),
                self.credentials(i),
            )
        };
        let target = &self.replicas[to];
        let (mut client, server) =
            Box::pin(crate::network::link::testing::sessions(end(to), end(from))).await?;
        let pull = async {
            let outcome = async {
                client.sync_tip_graph(target).await?;
                client.rebootstrap_at_seals(target).await?;
                client.pull_wanted_seals(target).await?;
                for table in ["items", "tags"] {
                    client
                        .sync_scope(target, self.lineage.scope(table), QUOTA)
                        .await?;
                }
                target.recover_locally().await
            }
            .await;
            client.close().await?;
            outcome
        };
        let serve = compaction::pruned_peers::serve(server, &self.replicas[from]);
        let (outcome, ()) = Box::pin(async { tokio::join!(pull, serve) }).await;
        outcome
    }
    async fn publish_for_members(&mut self, i: usize) -> Result<(), Error> {
        let domain = self.lineage.domain;
        if i >= ADMINS || self.replicas[i].pending_schema().await?.is_some() {
            return Ok(());
        }
        let due = match self.replicas[i].earlier_epoch_writes(domain).await? {
            EarlierEpochWrites::Unsealed => {
                self.seal(i, false, false).await;
                true
            }
            EarlierEpochWrites::Unbased => true,
            EarlierEpochWrites::Covered | EarlierEpochWrites::Waiting => {
                self.replicas[i].unserved_bases(domain).await?
                    || !self.replicas[i]
                        .compaction_status(domain)
                        .await?
                        .uncompacted
                        .is_empty()
            }
        };
        if due {
            self.replicas[i].compact(domain, 0).await?;
        }
        compaction::list_checkpoints(&self.lineage, &self.replicas[i]).await;
        Ok(())
    }
    async fn offers(&self, to: usize) -> Vec<String> {
        let mut offers = Vec::new();
        for need in self.replicas[to]
            .seal_rebootstraps(self.lineage.domain)
            .await
            .unwrap()
        {
            for from in (0..DEVICES).filter(|from| *from != to) {
                let offer = self.replicas[from]
                    .checkpoint_offer(
                        self.devices[to].key.public_key(),
                        &self.credentials(to),
                        need.scope,
                    )
                    .await
                    .map(|offer| {
                        offer.map(|signed| {
                            (
                                need.listed.contains(&signed.id().unwrap()),
                                signed.statement.seal.map(|seal| [seal[0], seal[1]]),
                                signed.statement.schema,
                            )
                        })
                    });
                offers.push(format!(
                    "{} from {from}: {offer:?}",
                    rocky_core::scope_label(&need.scope)
                ));
            }
        }
        for admin in 0..ADMINS {
            let replica = &self.replicas[admin];
            offers.push(format!(
                "admin {admin}: {:?}, unserved={:?}, {:?}",
                replica.compaction_status(self.lineage.domain).await,
                replica.unserved_bases(self.lineage.domain).await,
                replica.compact(self.lineage.domain, 0).await
            ));
        }
        offers
    }
    async fn write(&mut self, i: usize, pair: bool) {
        if self.awaits_a_base(i).await {
            return;
        }
        let replica = &self.replicas[i];
        if self.devices[i].version == 4 || replica.pending_schema().await.unwrap().is_some() {
            return;
        }
        let graph = replica.tip_graph(self.lineage.domain).await.unwrap();
        if graph.seal(replica.followed_tip().await).unwrap().is_some() {
            return;
        }
        if replica.line_node_needed().await {
            let identity = PrivateKey::from_bytes(&rocky_core::commitment(
                "lineage.user",
                self.devices[i].key.public_key().as_bytes(),
            ));
            let mut known = replica.revocations().await;
            let chain = self.credentials(i);
            known.link(chain.certificate().unwrap().clone()).unwrap();
            let members = known.membership().unwrap();
            let person = identity.public_key();
            let key = PrivateKey::from_bytes(&rocky_platform::entropy::random());
            let credentials = chain
                .capabilities()
                .certify_line_signer(
                    &identity,
                    &key,
                    members.next_sequence(person).unwrap(),
                    members.head(person).map(|h| h.certificate),
                )
                .unwrap();
            known
                .link(credentials.certificate().unwrap().clone())
                .unwrap();
            replica.learn_revocations(&known).await.unwrap();
            replica
                .register_line_node(crate::LineNode { key, credentials })
                .await
                .unwrap();
        }
        let mut txn = write(replica, self.commits.len(), pair).await;
        txn.writer = Some(i);
        self.commits.push(txn);
    }

    async fn seal(&mut self, i: usize, close: bool, migrate: bool) {
        if self.awaits_a_base(i).await {
            return;
        }
        let lineage = &self.lineage;
        let replica = &self.replicas[i];
        let source = replica.followed_tip().await;
        let version = self.devices[i].version;
        let next = if migrate { 5 - version } else { version };
        let contents = replica
            .seal_contents(lineage.domain, source, close)
            .await
            .unwrap();
        let mut statement = compaction::sign_contents(lineage, source, contents).into_statement();
        statement.action = if close {
            SealAction::Close
        } else {
            SealAction::Continue {
                schema: lineage.definition(next).hash(),
            }
        };
        let admin = &self.devices[i].key;
        let credentials = self.credentials(i);
        let (link, _) = replica
            .own_chain(
                lineage.domain,
                credentials.principal().unwrap(),
                admin.public_key(),
            )
            .await
            .unwrap();
        let seal = SignedSeal::endorse_linked(
            statement,
            Signer::node(admin, &credentials).unwrap(),
            &credentials.capabilities(),
            Some(link),
        )
        .unwrap();
        let mut statements = vec![TipStatement::Seal(seal.clone())];
        let target = if close {
            let (opening, to) = opening(lineage, &seal, next);
            statements.push(opening);
            to
        } else {
            seal.successor().unwrap().unwrap()
        };
        statements.push(bookmark(lineage, Some(source), target));
        replica.publish_tip_statements(&statements).await.unwrap();
        self.install(i).await;
    }
    async fn race(&mut self, close: bool, author: usize) {
        crate::tests::exchange_graphs(&self.replicas[0], &self.replicas[1], self.lineage.domain)
            .await;
        for i in 0..ADMINS {
            self.install(i).await
        }
        for i in 0..ADMINS {
            if self.awaits_a_base(i).await {
                let _ = self.sync(i, 1 - i).await;
                self.install(i).await;
                if self.awaits_a_base(i).await {
                    return;
                }
            }
        }
        assert_eq!(
            self.replicas[0].followed_tip().await,
            self.replicas[1].followed_tip().await
        );
        for i in 0..ADMINS {
            self.seal(i, close, false).await;
            let report = self.replicas[i]
                .compact(self.lineage.domain, 0)
                .await
                .unwrap();
            if i == author && report.compacted.is_some() {
                compaction::list_checkpoints(&self.lineage, &self.replicas[i]).await;
            }
        }
        self.write(author, true).await;
    }
    async fn import(&mut self, i: usize) {
        if self.imported
            || self.devices[i].version != 2
            || self.devices[i].missing
            || self.replicas[i].followed_tip().await != self.archive.followed_tip().await
        {
            return;
        }
        let domain = self.lineage.domain;
        if self.devices[i].rotated {
            self.archive
                .install_key_epoch(KeyMaterial::new(self.lineage.scope("tags"), 2, [7; 32]))
                .await
                .unwrap();
        }
        let report = self.archive.compact(domain, 0).await.unwrap();
        assert!(report.compacted.is_some(), "{report:?}");
        let listings = compaction::list_checkpoints(&self.lineage, &self.archive).await;
        let reader = &self.replicas[i];
        reader.receive_tip_statements(&listings).await.unwrap();
        for table in ["items", "tags"] {
            compaction::import_checkpoint_with(
                self.credentials(i),
                &self.archive,
                reader,
                &self.devices[i].key,
                self.lineage.scope(table),
            )
            .await;
        }
        self.imported = true;
    }
    async fn exchange(&mut self, from: usize, to: usize, parts: Parts) {
        if self.devices[from].expired {
            return;
        }
        if parts.credentials && from < ADMINS {
            self.renew(to).await;
            if self.devices[from].rotated {
                self.rotate(to).await
            }
        }
        if self.devices[to].expired {
            return;
        }
        if parts.policy {
            let revocations = self.replicas[from].revocations().await;
            self.replicas[to]
                .learn_revocations(&revocations)
                .await
                .unwrap();
        }
        if parts.graph {
            let mut statements = all_tip_statements(&self.replicas[from]).await;
            if parts.limit != usize::MAX {
                statements.retain(|stmt| !matches!(stmt, TipStatement::Bookmark(_)));
            }
            self.replicas[to]
                .receive_tip_statements(&statements)
                .await
                .unwrap();
            self.install(to).await;
        }
        let source = &self.replicas[from];
        let target = &self.replicas[to];
        if parts.rows {
            let graph = target.tip_graph(self.lineage.domain).await.unwrap();
            let policy = target.revocations().await;
            let mut frames = stored_frames(source, LOG).await;
            frames.retain(|frame| {
                graph
                    .schema_any(frame.operation_ref().unwrap().header.extensions.tip)
                    .is_ok()
                    && policy
                        .revoking(frame.chain().unwrap().credentials())
                        .unwrap()
                        .is_none()
            });
            frames.shuffle(&mut self.rng);
            frames.truncate(parts.limit);
            for status in target.receive_all(frames).await {
                if let Err(e) = status {
                    assert!(
                        matches!(&e, Error::Rejected(reason) if reason=="frame belongs to a tip this replica does not follow"),
                        "{e:?}"
                    );
                }
            }
        }
        if parts.held {
            let mut frames = self.held_frames(from, to).await;
            frames.shuffle(&mut self.rng);
            frames.truncate(parts.limit);
            target.receive_held_frames(frames).await.unwrap();
        }
    }

    async fn held_frames(&self, from: usize, to: usize) -> Vec<EncryptedFrame> {
        let mut frames = Vec::new();
        let credentials = self.credentials(to);
        for table in ["items", "tags"] {
            let mut after = None;
            loop {
                let (page, next) = self.replicas[from]
                    .held_frame_page(
                        self.devices[to].key.public_key(),
                        &credentials,
                        self.lineage.scope(table),
                        after,
                        MAX_SECURE_FRAME,
                    )
                    .await
                    .unwrap();
                frames.extend(page);
                after = next;
                if after.is_none() {
                    break;
                }
            }
        }
        frames
    }

    async fn step(&mut self, step: Step) {
        match step {
            Step::Write(i, pair) => self.write(i, pair).await,
            Step::Exchange(from, to, parts) => self.exchange(from, to, parts).await,
            Step::Seal(i) => self.seal(i, false, false).await,
            Step::Race(close, author) => self.race(close, author).await,
            Step::Close(i) => self.seal(i, true, false).await,
            Step::Migrate(i) => self.seal(i, false, true).await,
            Step::Remove(i) => {
                self.replicas[i]
                    .learn_revocations(&self.revoked)
                    .await
                    .unwrap();
            }
            Step::Renew(i) => self.renew(i).await,
            Step::Follow(i, _)
            | Step::Restore(i)
            | Step::SignOut(i)
            | Step::Import(i)
            | Step::Restart(i)
            | Step::Rotate(i)
            | Step::Expire(i)
                if self.devices[i].expired =>
            {
                self.renew(i).await
            }
            Step::Follow(i, name) => self.follow(i, name).await,
            Step::Rotate(i) => self.rotate(i).await,
            Step::SignOut(i) => {
                self.rotate(i).await;
                let replica = &self.replicas[i];
                replica.logout().await;
                replica
                    .install_key(KeyMaterial::new(self.lineage.scope("items"), 1, [40; 32]))
                    .await
                    .unwrap();
                replica
                    .install_key(KeyMaterial::new(self.lineage.scope("tags"), 2, [7; 32]))
                    .await
                    .unwrap();
                self.devices[i].missing = true;
            }
            Step::Restore(i) => self.restore(i).await,
            Step::Expire(i) => {
                expires_soon(&self.lineage, &self.replicas[i], &self.devices[i].key).await;
                crate::CLOCK_SKEW.with(|skew| skew.set(skew.get() + 7200));
                self.devices[i].expired = true;
            }
            Step::Import(i) => self.import(i).await,
            Step::Restart(i) => self.restart(i).await,
        }
    }

    async fn held(&self, i: usize) -> BTreeSet<Commitment> {
        self.replicas[i]
            .held_changes()
            .await
            .unwrap()
            .into_iter()
            .map(|change| change.id)
            .collect()
    }

    async fn answers(&mut self, i: usize) {
        let held = self.held(i).await;
        let replica = &self.replicas[i];
        let (domain, name) = replica.followed_bookmark().await.unwrap();
        let graph = replica.tip_graph(domain).await.unwrap();
        let tip = graph.bookmark(&name).unwrap().unwrap();
        let close = graph.seal(tip).unwrap().map(|seal| seal.id().unwrap());
        for (index, commit) in self.commits.iter().enumerate() {
            let place = (i, tip, close, commit.id);
            let answer = replica.transaction_outcome(commit.id).await.unwrap();
            assert!(
                answer.is_some()
                    || commit.writer != Some(i)
                    || held.contains(&commit.id)
                    || self.awaits_a_base(i).await,
                "device {i} forgot the answer for its own write {index}"
            );
            match answer {
                Some(
                    answer @ (TransactionOutcome::Applied { sealed: true }
                    | TransactionOutcome::Dropped { sealed: true, .. }),
                ) => {
                    self.final_here.insert(place);
                    assert_eq!(
                        *self.decisions.entry(commit.id).or_insert(answer),
                        answer,
                        "device {i}, write {index}"
                    );
                }
                Some(open) => assert!(
                    !self.final_here.contains(&place),
                    "device {i} reopened the final answer of write {index} as {open:?}"
                ),
                None => {}
            }
        }
    }

    async fn applied_and_shown(&self, i: usize) -> Vec<Option<Vec<Vec<SqlValue>>>> {
        let inner = self.replicas[i]
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        let mut contents = Vec::new();
        for sql in [
            "SELECT hash FROM secure_applied ORDER BY hash",
            "SELECT key FROM items ORDER BY key",
            "SELECT key FROM tags ORDER BY key",
        ] {
            contents.push(crate::storage::rows(&inner.conn, sql).await.ok());
        }
        contents
    }

    async fn asking_for_the_list_changes_nothing(&self, i: usize) {
        let before = self.applied_and_shown(i).await;
        self.replicas[i].held_changes().await.unwrap();
        self.held_frames(i, (i + 1) % DEVICES).await;
        assert_eq!(
            self.applied_and_shown(i).await,
            before,
            "device {i} changed its rows for a list"
        );
    }

    async fn check(&self) {
        let mut reference = None;
        let mut accounted = BTreeSet::new();
        let mut listed = BTreeSet::<Commitment>::new();
        let mut decided = BTreeSet::new();
        for (i, replica) in self.replicas.iter().enumerate() {
            let ids = self.held(i).await;
            listed.extend(&ids);
            assert_eq!(
                scalar(replica, "SELECT count(*) FROM secure_held").await,
                ids.len() as i64
            );
            let stale = "SELECT count(*) FROM secure_held_frames f LEFT JOIN secure_operations o ON o.hash=f.hash WHERE o.status IS NOT 'held'";
            assert_eq!(
                scalar(replica, stale).await,
                0,
                "device {i} still offers settled frames"
            );
            let snapshot = (
                replica.followed_tip().await,
                select(replica, "SELECT key,id,title,note FROM items ORDER BY id").await,
                select(
                    replica,
                    "SELECT key,id,item,label,also FROM tags ORDER BY id",
                )
                .await,
            );
            for (index, commit) in self.commits.iter().enumerate() {
                let txn = commit.id;
                let answer = replica.transaction_outcome(txn).await.unwrap();
                let held = ids.contains(&txn);
                let name = if index == 1 {
                    text("tag")
                } else {
                    text(&format!("row{index}"))
                };
                let item = snapshot.1.iter().any(|row| row[0] == name);
                let tag = snapshot.2.iter().any(|row| row[0] == name);
                let applied = if index == 1 { tag } else { item };
                assert!(
                    answer.is_some() || commit.writer != Some(i) || held,
                    "device {i} forgot the answer for its own write {index}, applied={applied}"
                );
                if commit.frames.len() == 2 {
                    assert_eq!(item, tag, "device {i} split write {index}");
                }
                let dropped = matches!(answer, Some(TransactionOutcome::Dropped { .. }));
                assert!(
                    !(applied && (held || dropped)),
                    "device {i} applies write {index}, held={held}, answer={answer:?}"
                );
                if matches!(
                    answer,
                    Some(
                        TransactionOutcome::Applied { sealed: true }
                            | TransactionOutcome::Dropped { sealed: true, .. }
                    )
                ) {
                    decided.insert(txn);
                }
                if applied || dropped || held {
                    accounted.insert(txn);
                } else {
                    let blockers = replica.blockers().await.unwrap();
                    let inner = replica.inner.lock(crate::replica::Class::Background).await;
                    let reach = inner.frame_reach(&commit.frames[0]).unwrap();
                    let mut status = Vec::new();
                    for frame in &commit.frames {
                        let sql = format!(
                            "SELECT status FROM secure_operations WHERE hash=x'{}'",
                            hash(frame).to_hex()
                        );
                        status.push(crate::storage::rows(&inner.conn, &sql).await.unwrap());
                    }
                    assert!(
                        reach == crate::replica::tips::FrameReach::Unfollowed
                            && status.iter().all(Vec::is_empty),
                        "device {i} lost write {index}, reach={reach:?}, status={status:?}, answer={answer:?}, blockers={blockers:?}"
                    );
                }
            }
            assert_eq!(
                reference.get_or_insert_with(|| snapshot.clone()),
                &snapshot,
                "device {i}"
            );
        }
        for (index, commit) in self.commits.iter().enumerate() {
            assert!(
                !(listed.contains(&commit.id) && decided.contains(&commit.id)),
                "still lists final write {index}, decision={:?}",
                self.decisions.get(&commit.id)
            );
            assert!(
                accounted.contains(&commit.id),
                "no device accounts for write {index}"
            );
        }
    }

    async fn converge(&mut self) {
        let mut graph = BTreeMap::new();
        let mut policy = RevocationSet::new();
        for i in 0..DEVICES {
            self.renew(i).await;
            self.rotate(i).await;
            self.restore(i).await;
            self.follow(i, "main").await;
            policy
                .merge_in(
                    &self.replicas[i].revocations().await,
                    rocky_credentials::DatabaseContext {
                        publisher: self.lineage.publisher().public_key(),
                        scope: self.lineage.domain,
                    },
                    crate::now().unwrap(),
                )
                .unwrap();
            for statement in all_tip_statements(&self.replicas[i]).await {
                graph.insert(statement.id().unwrap(), statement);
            }
        }
        let statements = graph.into_values().collect::<Vec<_>>();
        for i in 0..DEVICES {
            let replica = &self.replicas[i];
            replica.learn_revocations(&policy).await.unwrap();
            replica.receive_tip_statements(&statements).await.unwrap();
            self.install(i).await;
        }
        let mut last = None;
        for _ in 0..16 {
            let mut state = Vec::new();
            for i in 0..DEVICES {
                let mut refused = Vec::new();
                for from in (0..DEVICES).filter(|from| *from != i) {
                    if let Err(error) = self.sync(i, from).await {
                        refused.push(format!("from {from}: {error:?}"));
                    }
                    self.install(i).await;
                }
                let replica = &self.replicas[i];
                if let Err(error) = replica.finalize_path(self.lineage.domain).await {
                    refused.push(format!("finalizing: {error:?}"));
                }
                if let Err(error) = self.publish_for_members(i).await {
                    refused.push(format!("publishing: {error:?}"));
                }
                let replica = &self.replicas[i];
                for blocker in replica.blockers().await.unwrap() {
                    if !matches!(blocker.kind, rocky_core::BlockerKind::LineNode { .. }) {
                        refused.push(format!("{blocker:?}"));
                    }
                }
                let inner = replica.inner.lock(crate::replica::Class::Background).await;
                let operations = crate::storage::rows(
                    &inner.conn,
                    "SELECT hash,status FROM secure_operations ORDER BY hash",
                )
                .await
                .unwrap();
                drop(inner);
                state.push((operations, refused));
                self.answers(i).await;
            }
            if last.as_ref() == Some(&state) {
                for (i, (_, refused)) in state.iter().enumerate() {
                    if !refused.is_empty() {
                        let offers = self.offers(i).await;
                        panic!("device {i} stays behind: {refused:#?}, offers={offers:#?}");
                    }
                }
                self.check().await;
                return;
            }
            last = Some(state);
        }
        panic!("delivery never reached a fixed point")
    }
}

const LOG: &str = "SELECT header,body FROM secure_operations WHERE status IN ('applied','pending') ORDER BY scope,author,sequence";

async fn write(replica: &Replica, index: usize, pair: bool) -> Commit {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    let name = text(&format!("row{index}"));
    identity_insert(
        &sql,
        "INSERT INTO items(key,title) VALUES(?,'item')",
        vec![name.clone()],
    )
    .await
    .unwrap();
    if pair {
        let mut id = sql
            .run("SELECT id FROM items WHERE key=?", vec![name.clone()])
            .await
            .unwrap()
            .rows
            .remove(0);
        id.insert(0, name);
        identity_insert(
            &sql,
            "INSERT INTO tags(key,label,item) VALUES(?,'tag',?)",
            id,
        )
        .await
        .unwrap();
    }
    let txn = sql.run("COMMIT", vec![]).await.unwrap().committed.unwrap();
    Commit {
        id: replica.transaction_of(txn.handle),
        writer: None,
        frames: txn.frames,
    }
}

fn parameter(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |s| s.parse().unwrap())
}

fn repeatable(seed: u64) -> impl Drop {
    let entropy = simulation::seed(seed);
    simulation::freeze();
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    entropy
}

async fn schedule(seed: u64, events: &mut Vec<Step>, replay: bool) {
    let steps = if replay {
        events.len()
    } else {
        parameter("ROCKY_HELD_STEPS", 48) as usize
    };
    let _entropy = repeatable(seed);
    let mut history = Box::pin(History::new(seed)).await;
    for n in 0..steps {
        if !replay {
            let step = Step::draw(&mut history.rng);
            events.push(step);
        }
        Box::pin(history.step(events[n])).await;
        let check = history.rng.random_range(0..DEVICES);
        if !history.devices[check].expired {
            history.answers(check).await;
            history.asking_for_the_list_changes_nothing(check).await;
        }
    }
    Box::pin(history.converge()).await;
}

fn attempt(seed: u64, events: &mut Vec<Step>, replay: bool) -> Option<String> {
    crate::replica::COMPARES_LEDGERS.set(true);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, Box::pin(schedule(seed, events, replay)));
    }))
    .err()
    .map(|message| {
        message
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_else(|| {
                message
                    .downcast_ref::<&str>()
                    .copied()
                    .unwrap_or("unknown failure")
                    .to_owned()
            })
    })
}

fn run(seed: u64) {
    let mut events = Vec::new();
    let Some(failure) = attempt(seed, &mut events, false) else {
        return;
    };
    let original = events.len();
    if std::env::var_os("ROCKY_HELD_SHRINK").is_some() {
        let same = |message: &str| {
            message
                .split(", blockers=")
                .next()
                .unwrap()
                .replace(|c: char| c.is_ascii_digit(), "")
        };
        let mut size = events.len().div_ceil(2);
        while size > 0 {
            let mut start = 0;
            while start < events.len() {
                let mut trial = events.clone();
                trial.drain(start..(start + size).min(events.len()));
                if attempt(seed, &mut trial, true)
                    .is_some_and(|error| same(&error) == same(&failure))
                {
                    events = trial;
                    start = 0;
                } else {
                    start += size;
                }
            }
            size /= 2;
        }
    }
    panic!("ROCKY_HELD_SEED={seed} ROCKY_HELD_STEPS={original} {events:?} failed: {failure}");
}

fn run_seeds(start: u64, count: u64) {
    let seeds = (start..start + count).collect::<Vec<_>>();
    let mut failures = Vec::new();
    for batch in seeds.chunks(4) {
        let workers = batch
            .iter()
            .map(|&seed| {
                let handle = std::thread::Builder::new()
                    .name(format!("held seed {seed}"))
                    .stack_size(rocky_platform::task::THREAD_STACK)
                    .spawn(move || run(seed))
                    .unwrap();
                (seed, handle)
            })
            .collect::<Vec<_>>();
        for (seed, handle) in workers {
            if handle.join().is_err() {
                failures.push(seed);
            }
        }
    }
    assert!(failures.is_empty(), "failed seeds {failures:?}");
}

#[test]
fn mixed_held_histories_converge() {
    if std::env::var_os("ROCKY_HELD_SEED").is_some() {
        run_seeds(parameter("ROCKY_HELD_SEED", 0), 1);
    } else {
        run_seeds(0, 24);
    }
}

#[test]
#[ignore]
fn mixed_held_history_sweep() {
    run_seeds(
        parameter("ROCKY_HELD_SEED", 0),
        parameter("ROCKY_HELD_SEEDS", 500),
    );
}

const LEDGER: &str =
    "SELECT scope,author,signer,sequence FROM secure_identity_ledger ORDER BY scope,author";
const BIRTHS_SET_ASIDE: &str = "SELECT count(*) FROM secure_replayed r WHERE r.births IS NOT NULL AND NOT EXISTS(SELECT 1 FROM secure_applied a WHERE a.hash=r.hash)";

impl History {
    async fn with_one_base_taken_from_the_winner(seed: u64, table: &str) -> (Self, usize) {
        let (history, loser) = Box::pin(Self::with_a_base_to_take(seed)).await;
        Box::pin(history.take_base(loser, table)).await;
        (history, loser)
    }
    async fn with_a_base_to_take(seed: u64) -> (Self, usize) {
        let mut history = Box::pin(Self::new(seed)).await;
        for i in 0..ADMINS {
            Box::pin(history.write(i, true)).await;
        }
        Box::pin(history.race(true, 0)).await;
        history.admins_learn_the_tips().await;
        let loser = match history.awaits_a_base(0).await {
            true => 0,
            false => 1,
        };
        assert!(history.awaits_a_base(loser).await);
        compaction::list_checkpoints(&history.lineage, &history.replicas[1 - loser]).await;
        history.admins_learn_the_tips().await;
        (history, loser)
    }
    async fn take_base(&self, loser: usize, table: &str) {
        Box::pin(compaction::import_checkpoint_with(
            self.credentials(loser),
            &self.replicas[1 - loser],
            &self.replicas[loser],
            &self.devices[loser].key,
            self.lineage.scope(table),
        ))
        .await;
        assert!(scalar(&self.replicas[loser], BIRTHS_SET_ASIDE).await > 0);
    }
    async fn admins_learn_the_tips(&self) {
        let [one, two] = [0, 1].map(|i| &self.replicas[i]);
        crate::tests::exchange_graphs(one, two, self.lineage.domain).await;
    }
    async fn ledger(&self, i: usize) -> Vec<Vec<SqlValue>> {
        let inner = self.replicas[i]
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        crate::storage::rows(&inner.conn, LEDGER).await.unwrap()
    }
    async fn change(&self, i: usize, sql: &str) {
        let inner = self.replicas[i]
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        assert!(inner.conn.execute(sql, ()).await.unwrap() > 0, "{sql}");
    }
    async fn close_and_open_twice(&mut self, i: usize) -> Vec<Result<(), Error>> {
        let revocations = self.replicas[i].revocations().await;
        drop(self.replicas.remove(i));
        let path = self.dir.path().join(format!("{i}.db"));
        let mut answers = Vec::new();
        for attempt in 0..2 {
            let app = self.lineage.app(self.devices[i].version);
            let mut config = self.config(i);
            config.revocations = revocations.clone();
            let opened = EncryptedReplica::open(&path, app, config).await;
            answers.push(opened.map(|replica| {
                if attempt == 1 {
                    self.replicas.insert(i, replica);
                }
            }));
        }
        answers
    }
}

#[tokio::test]
async fn a_device_opens_again_between_the_bases_of_two_linked_tables() {
    for table in ["items", "tags"] {
        let _entropy = repeatable(134);
        let history = History::with_one_base_taken_from_the_winner(134, table);
        let (mut history, loser) = Box::pin(history).await;
        let answers = Box::pin(history.close_and_open_twice(loser)).await;
        assert!(answers.iter().all(Result::is_ok), "{table}: {answers:?}");
        Box::pin(history.converge()).await;
    }
}

#[tokio::test]
async fn a_linked_table_replays_no_births_of_a_write_that_waits_to_be_applied_again() {
    for table in ["items", "tags"] {
        let _entropy = repeatable(136);
        let (history, loser) = Box::pin(History::with_a_base_to_take(136)).await;
        let waits = "UPDATE secure_operations SET status='pending' WHERE status='held' AND hash IN(SELECT hash FROM secure_replayed WHERE births IS NOT NULL)";
        history.change(loser, waits).await;
        crate::replica::COMPARES_LEDGERS.set(true);
        Box::pin(history.take_base(loser, table)).await;
        crate::replica::COMPARES_LEDGERS.set(false);
    }
}

#[tokio::test]
async fn an_opening_lowers_a_ledger_only_by_births_it_still_holds_set_aside() {
    let _entropy = repeatable(135);
    let history = History::with_one_base_taken_from_the_winner(135, "items");
    let (mut history, loser) = Box::pin(history).await;
    let standing = history.ledger(loser).await;
    let counted = "INSERT INTO secure_identity_ledger SELECT m.scope,m.author,m.signer,o.sequence FROM secure_identity_marks m JOIN secure_identity_own o ON o.scope=m.scope AND o.author=m.author WHERE EXISTS(SELECT 1 FROM secure_replayed r JOIN secure_scope_state s ON s.id=r.scope WHERE s.scope=m.scope AND instr(r.births,m.author)>0 AND NOT EXISTS(SELECT 1 FROM secure_applied a WHERE a.hash=r.hash)) ON CONFLICT(scope,author) DO UPDATE SET sequence=excluded.sequence";
    history.change(loser, counted).await;
    assert_ne!(history.ledger(loser).await, standing);
    let answers = Box::pin(history.close_and_open_twice(loser)).await;
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert_eq!(history.ledger(loser).await, standing);
    history.change(loser, counted).await;
    let forgotten = "UPDATE secure_replayed SET births=NULL WHERE NOT EXISTS(SELECT 1 FROM secure_applied a WHERE a.hash=secure_replayed.hash)";
    history.change(loser, forgotten).await;
    for answer in Box::pin(history.close_and_open_twice(loser)).await {
        assert!(
            matches!(&answer, Err(Error::Application(cause)) if cause.is::<crate::ReplicaDiverged>()),
            "{answer:?}"
        );
    }
}

#[tokio::test]
async fn a_pending_switch_keeps_shared_decisions_and_restores_main_on_return() {
    let _entropy = repeatable(133);
    let mut history = Box::pin(History::new(133)).await;
    let domain = history.lineage.domain;
    let shared = history.commits[1].id;
    history.write(0, true).await;
    let on_main = history.commits[2].id;
    history.seal(0, false, false).await;
    history.replicas[0].finalize_path(domain).await.unwrap();
    let main = history.replicas[0].followed_tip().await;
    let applied = |sealed| Some(TransactionOutcome::Applied { sealed });
    for (name, on_main_stands) in [("main", true), ("without", false), ("main", true)] {
        let replica = &history.replicas[0];
        let target = replica.follow_bookmark(domain, name).await.unwrap();
        assert_eq!(replica.followed_tip().await, main);
        assert_eq!(target == main, on_main_stands);
        assert_eq!(
            replica
                .pending_schema()
                .await
                .unwrap()
                .map(|pending| pending.tip),
            (!on_main_stands).then_some(target)
        );
        assert_eq!(
            replica.transaction_outcome(shared).await.unwrap(),
            applied(true)
        );
        assert_eq!(
            replica.transaction_outcome(on_main).await.unwrap(),
            applied(on_main_stands)
        );
        history.answers(0).await;
    }
}

#[tokio::test]
async fn a_lost_line_keeps_its_rows_until_the_device_installs_the_winning_schema() {
    for closed in [true, false] {
        let mut lost = 0;
        for seed in 0..8 {
            lost += usize::from(Box::pin(rows_of_a_lost_line_stay(seed, closed)).await);
        }
        assert!(lost > 0, "admin 0 loses at least once, closed={closed}");
    }
}

async fn rows_of_a_lost_line_stay(seed: u64, closed: bool) -> bool {
    let _entropy = repeatable(seed);
    let mut history = Box::pin(History::new(seed)).await;
    for step in [
        Step::Write(0, true),
        Step::Race(false, 1),
        Step::Migrate(1),
        Step::Exchange(0, 3, parts("gr", usize::MAX)),
    ] {
        Box::pin(history.step(step)).await;
    }
    if closed {
        Box::pin(history.step(Step::Close(0))).await;
    }
    let waiting = &history.replicas[3];
    let lost_line = waiting.followed_tip().await;
    let rows = async || {
        (
            select(waiting, "SELECT key,id,title FROM items ORDER BY id").await,
            select(waiting, "SELECT key,id,item,label FROM tags ORDER BY id").await,
        )
    };
    let before = rows().await;
    assert_eq!(before.0.len(), 2, "seed={seed} closed={closed}");
    for from in (0..ADMINS).rev() {
        let statements = all_tip_statements(&history.replicas[from]).await;
        waiting.receive_tip_statements(&statements).await.unwrap();
        if waiting.pending_schema().await.unwrap().is_none() {
            return false;
        }
    }
    waiting.learn_revocations(&history.revoked).await.unwrap();
    assert!(waiting.pending_schema().await.unwrap().is_some());
    assert_eq!(waiting.followed_tip().await, lost_line);
    assert_eq!(rows().await, before, "seed={seed} closed={closed}");
    for commit in &history.commits[..2] {
        assert_eq!(
            waiting.transaction_outcome(commit.id).await.unwrap(),
            Some(TransactionOutcome::Applied { sealed: true }),
            "seed={seed} closed={closed}"
        );
    }
    Box::pin(history.converge()).await;
    true
}

#[tokio::test]
async fn reopening_without_a_table_needs_no_previous_epoch_of_its_key() {
    let mut history = History::new(6).await;
    history.follow(4, "without").await;
    history.step(Step::SignOut(4)).await;
    history.restart(4).await;
    history.restore(4).await;
    history.follow(4, "main").await;
    assert_eq!(
        scalar(&history.replicas[4], "SELECT count(*) FROM tags").await,
        1
    );
}

fn parts(sent: &str, limit: usize) -> Parts {
    Parts {
        graph: sent.contains('g'),
        rows: sent.contains('r'),
        held: sent.contains('h'),
        policy: sent.contains('p'),
        credentials: sent.contains('c'),
        limit,
    }
}

#[test]
fn histories_that_once_failed_converge() {
    let everything = usize::MAX;
    let histories = [
        (
            4,
            vec![
                Step::Write(1, false),
                Step::Close(1),
                Step::Expire(3),
                Step::Exchange(2, 1, parts("rc", everything)),
                Step::Write(1, true),
                Step::Exchange(2, 0, parts("ghpc", everything)),
                Step::Exchange(1, 0, parts("grhp", 1)),
                Step::Migrate(0),
                Step::Write(0, true),
                Step::Race(true, 0),
            ],
        ),
        (
            44,
            vec![
                Step::Exchange(2, 4, parts("rhc", 2)),
                Step::Exchange(4, 1, parts("grh", 3)),
                Step::Write(1, false),
                Step::Race(true, 1),
            ],
        ),
        (
            54,
            vec![
                Step::Write(0, true),
                Step::Race(false, 1),
                Step::Migrate(1),
                Step::Exchange(0, 3, parts("gr", everything)),
                Step::Close(0),
            ],
        ),
    ];
    let failures = histories
        .into_iter()
        .filter_map(|(seed, mut events)| {
            attempt(seed, &mut events, true).map(|failure| format!("seed {seed}: {failure}"))
        })
        .collect::<Vec<_>>();
    assert!(failures.is_empty(), "{failures:#?}");
}
