use super::*;
use rocky_credentials::{DAY, PeerId, RevocationMode, SignedCapability, Signer};

struct YearsLater;

impl YearsLater {
    fn begin() -> Self {
        crate::CLOCK_SKEW.with(|skew| skew.set(400 * DAY));
        Self
    }
}

impl Drop for YearsLater {
    fn drop(&mut self) {
        crate::CLOCK_SKEW.with(|skew| skew.set(0));
    }
}

impl World {
    async fn with_a_write_only_its_author_continues() -> (Self, usize) {
        let mut world = Self::with_two_rows_in_each_table().await;
        let gone = world.add(WRITER, "tags", "gone", "nobody has this").await;
        world.run(WRITER, EDITS_B).await;
        world.settle(&[gone]).await;
        (world, gone)
    }

    fn removal_by_an_admins_device(&self) -> RevocationSet {
        let lineage = &self.devices.lineage;
        let database = DatabaseContext {
            publisher: lineage.publisher().public_key(),
            scope: lineage.domain,
        };
        let (admin, device) = (person(b"an admin"), person(b"the admin's device"));
        let time = crate::now().unwrap();
        let trusted = rocky_credentials::Authority::owner_in(lineage.publisher(), database)
            .unwrap()
            .issue_trusted(admin.public_key(), lineage.domain, time)
            .unwrap();
        let chain = CredentialChain(vec![trusted]);
        let chain = chain.certify(&admin, &device).unwrap();
        let statement = Revocation {
            app: lineage.domain.app,
            issuer: admin.public_key(),
            time,
            mode: RevocationMode::Lost,
            nodes: [PeerId::of(self.devices.keys[WRITER].public_key())].into(),
            identities: Default::default(),
            capabilities: Default::default(),
            cut: Vec::new(),
        };
        let signer = Signer::node(&device, &chain).unwrap();
        let signed = SignedRevocation::sign(statement, signer, &chain.capabilities()).unwrap();
        RevocationSet::try_from(vec![signed]).unwrap()
    }

    async fn a_year_passes(&self) -> YearsLater {
        let later = YearsLater::begin();
        for device in READERS {
            let renewed = self.replica(device).renew_credentials(self.renewed(device));
            renewed.await.unwrap();
        }
        later
    }

    fn renewed(&self, device: usize) -> CredentialChain {
        let lineage = &self.devices.lineage;
        let mut chain = lineage.credentials(3, &self.devices.keys[device]);
        let mut rights = chain.0[0].capability.clone();
        rights.not_before = crate::now().unwrap() - DAY;
        rights.expires = rights.not_before + 300 * DAY;
        chain.0[0] = SignedCapability::sign(rights, lineage.publisher()).unwrap();
        chain
    }

    async fn restarts(&mut self, device: usize) {
        self.devices.replicas.remove(device).close().await;
        let lineage = &self.devices.lineage;
        let config = crate::SecureConfig {
            credentials: self.renewed(device),
            ..lineage.config(3, &self.devices.keys[device])
        };
        let path = self.devices.dir.path().join(format!("d{device}.db"));
        let opened = lineage.open_with(&path, config, 3, Some(lineage.projection(3)));
        let opened = opened.await.unwrap();
        self.devices.replicas.insert(device, opened);
    }

    async fn merges_nothing_new(&self, devices: &[usize]) {
        for device in devices {
            let nothing_new = RevocationSet::default();
            let learned = self.replica(*device).learn_revocations(&nothing_new).await;
            assert_eq!(learned.unwrap(), []);
        }
    }

    async fn everyone_receives_the_newest_write(&self, except: usize) {
        let newest = &self.frames.last().unwrap().frame;
        for device in READERS.into_iter().filter(|device| *device != except) {
            let received = self.replica(device).receive(newest.clone()).await;
            received.unwrap();
        }
    }

    async fn readers_receive_a_seal_with(&self, contents: crate::SealContents) {
        let lineage = &self.devices.lineage;
        let tip = self.replica(SEALER).followed_tip().await;
        let seal = compaction::sign_contents(lineage, tip, contents);
        let next = seal.successor().unwrap().unwrap();
        let statements = [TipStatement::Seal(seal), bookmark(lineage, Some(tip), next)];
        for device in READERS {
            let received = self.replica(device).receive_tip_statements(&statements);
            received.await.unwrap();
        }
        for _ in ["the seal", "what it allows"] {
            for device in READERS {
                self.finalize(device).await;
            }
        }
    }

    async fn the_removed_write_is_gone_everywhere(&self) {
        let rows = self.everyone_reads_the_same().await;
        assert!(!format!("{rows:?}").contains("<writer>"), "{rows:?}");
    }
}

async fn a_named_write_stays_dropped(forget: &[usize]) {
    let (mut world, gone) = World::with_a_write_only_its_author_continues().await;
    let removal = world.removal_by_an_admins_device();
    world.everyone_merges(&removal).await;
    world.seal(&[gone]).await;
    world.the_removed_write_is_gone_everywhere().await;

    let _later = world.a_year_passes().await;
    world.merges_nothing_new(forget).await;
    let edit = "UPDATE items SET title=title||'<a year later>' WHERE key='a'";
    world.run(PLAIN, edit).await;
    world.everyone_receives_the_newest_write(PLAIN).await;
    let contents = world.devices.contents(SEALER).await;
    world.readers_receive_a_seal_with(contents).await;
    world.the_removed_write_is_gone_everywhere().await;
}

#[tokio::test]
async fn a_named_write_stays_dropped_when_one_device_merges_after_a_year() {
    a_named_write_stays_dropped(&[IMPORTER]).await;
}

#[tokio::test]
async fn a_named_write_stays_dropped_when_every_device_merges_after_a_year() {
    a_named_write_stays_dropped(&READERS).await;
}

#[tokio::test]
async fn a_write_nobody_named_within_a_year_holds_nothing_back_after_a_restart() {
    let (mut world, gone) = World::with_a_write_only_its_author_continues().await;
    let edit = "UPDATE items SET title=title||'<on it>' WHERE key='b'";
    world.run(PLAIN, edit).await;
    world.settle(&[gone]).await;
    let removal = world.removal_by_an_admins_device();
    world.everyone_merges(&removal).await;

    let _later = world.a_year_passes().await;
    world.merges_nothing_new(&READERS).await;
    for device in READERS {
        world.restarts(device).await;
        let kept = world.replica(device).revocations().await;
        assert_eq!(kept.len(), 1, "it still ends the chain of a stored write");
    }
    world.merges_nothing_new(&READERS).await;
    for _ in ["names the write", "covers what built on it"] {
        let contents = world.devices.contents(SEALER).await;
        world.readers_receive_a_seal_with(contents).await;
    }
    world.nothing_is_held_back().await;
    world.the_removed_write_is_gone_everywhere().await;
}

async fn a_device_that_missed_the_removal_agrees(late: LateDevice) {
    let (mut world, gone) = World::with_a_write_only_its_author_continues().await;
    let removal = world.removal_by_an_admins_device();
    let informed = [SEALER, ACTIVE, PLAIN];
    for device in informed {
        let learned = world.replica(device).learn_revocations(&removal).await;
        learned.unwrap();
    }
    let edit = "UPDATE items SET title=title||'<while it was away>' WHERE key='a'";
    world.run(PLAIN, edit).await;
    let written = world.newest(PLAIN, "items").await;
    for device in [SEALER, ACTIVE] {
        world.give(device, &[gone]).await;
    }
    let contents = world.devices.contents(SEALER).await;
    let writer = crate::writer::writer(&world.devices.keys[WRITER].public_key());
    assert!(contents.abandoned.iter().any(|mark| mark.author == writer));

    let missed = world.frames[written].frame.clone();
    world.replica(IMPORTER).receive(missed).await.unwrap();
    if late == LateDevice::ImportsTheBase {
        world.publish(contents).await;
        for device in informed {
            world.finalize(device).await;
        }
        world.import(SEALER, IMPORTER).await;
        world.finalize(IMPORTER).await;
        world.the_removed_write_is_gone_everywhere().await;
        return;
    }
    let _later = world.a_year_passes().await;
    if late == LateDevice::LearnsAYearLater {
        let learned = world.replica(IMPORTER).learn_revocations(&removal).await;
        let removals: Vec<_> = removal.statements().cloned().collect();
        assert_eq!(learned.unwrap(), removals);
    }
    world.readers_receive_a_seal_with(contents).await;
    world.the_removed_write_is_gone_everywhere().await;
}

#[tokio::test]
async fn a_seal_drops_a_named_write_on_a_device_that_never_learns_of_the_removal() {
    a_device_that_missed_the_removal_agrees(LateDevice::FinalizesLate).await;
}

#[tokio::test]
async fn a_seal_drops_a_named_write_on_a_device_that_learns_of_the_removal_a_year_later() {
    a_device_that_missed_the_removal_agrees(LateDevice::LearnsAYearLater).await;
}

#[tokio::test]
async fn a_base_drops_a_named_write_on_a_device_that_never_learns_of_the_removal() {
    a_device_that_missed_the_removal_agrees(LateDevice::ImportsTheBase).await;
}
