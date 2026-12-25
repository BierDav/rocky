use super::super::compaction::{revoked_signers::node_revocation, scalar, titles};
use super::unknown_versions::{
    LOST, LOST_A_VERSION as AUTHOR, NEVER_KNEW_IT as HOLDER, TABLES, UnknownVersion,
};
use super::*;
use rocky_credentials::testing::{UntrustedIssuer, lane_for};
use rocky_credentials::{
    Authority, CredentialChain, DAY, DatabaseContext, LIFETIME_SKEW, MAX_CHAIN_LIFETIME,
    Revocation, RevocationMode, RevocationSet, SignedRevocation, Validity,
};
use std::sync::Mutex;

const HELD_FRAMES: &str = "SELECT COUNT(*) FROM secure_held_frames";
const UNAPPLIED: &str = "SELECT COUNT(*) FROM secure_operations WHERE status<>'applied'";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Writes {
    Apart,
    InOneTransaction,
}

#[derive(Clone, Copy)]
enum Signer {
    Device,
    DeviceUntil(u64),
    OfTheLine,
}

#[derive(Clone, Copy)]
enum End {
    Removed(RevocationMode),
    UnlinkedByItsPerson,
    ClaimedByAnotherPerson,
}

struct SetAside {
    apart: UnknownVersion,
    signer: PrivateKey,
    credentials: CredentialChain,
}

fn person_of(device: &PrivateKey) -> PrivateKey {
    let person = rocky_core::commitment("lineage.user", device.public_key().as_bytes());
    PrivateKey::from_bytes(&person)
}

async fn sign_as(apart: &UnknownVersion, signer: Signer) -> (PrivateKey, CredentialChain) {
    let (lineage, device) = (&apart.lineage, &apart.keys[AUTHOR]);
    let (person, replica) = (person_of(device), &apart.devices[AUTHOR]);
    match signer {
        Signer::Device => (device.clone(), lineage.credentials(LOST, device)),
        Signer::DeviceUntil(end) => {
            let ends = lineage.certified_until(LOST, &person, device, None, None, Some(end));
            replica.renew_credentials(ends.clone()).await.unwrap();
            (device.clone(), ends)
        }
        Signer::OfTheLine => {
            let mut chain = lineage.credentials(LOST, device);
            let first = chain.certificate().unwrap().id().unwrap();
            chain.0.pop();
            let key = PrivateKey::new();
            let credentials = chain.certify_line_signer(&person, &key, 1, Some(first));
            let node = crate::LineNode {
                key: key.clone(),
                credentials: credentials.unwrap(),
            };
            replica.register_line_node(node.clone()).await.unwrap();
            (key, node.credentials)
        }
    }
}

impl SetAside {
    fn signer_ended_by(&self, end: End) -> RevocationSet {
        let lineage = &self.apart.lineage;
        let signer = self.signer.public_key();
        match end {
            End::Removed(mode) => node_revocation(lineage, &self.signer, mode, Vec::new()),
            End::UnlinkedByItsPerson => {
                let person = person_of(&self.apart.keys[AUTHOR]);
                let (app, time) = (lineage.domain.app, crate::now().unwrap());
                let unlinked = self.credentials.unlink(&person, app, time, signer);
                RevocationSet::try_from(vec![unlinked.unwrap()]).unwrap()
            }
            End::ClaimedByAnotherPerson => {
                let another = lineage.certified(LOST, &PrivateKey::new(), &self.signer);
                let mut claims = RevocationSet::new();
                for chain in [&self.credentials, &another] {
                    claims.link(chain.certificate().unwrap().clone()).unwrap();
                }
                claims
            }
        }
    }
}

async fn write_in_one_transaction(apart: &UnknownVersion) {
    let session = session(&apart.devices[AUTHOR]).await;
    session.run("BEGIN", vec![]).await.unwrap();
    for insert in [
        "INSERT INTO items(key,title) VALUES('0','title')",
        "INSERT INTO tags(key,label) VALUES('0','label')",
    ] {
        identity_insert(&session, insert, vec![]).await.unwrap();
    }
    session.run("COMMIT", vec![]).await.unwrap();
}

async fn held_by_the_holder_too(writes: Writes, signer: Signer) -> SetAside {
    let signed_by = Mutex::new(None);
    let write = async |apart: &UnknownVersion, number| {
        let signs = sign_as(apart, signer).await;
        *signed_by.lock().unwrap() = Some(signs);
        match writes {
            Writes::Apart => apart.write_to_both_tables(AUTHOR, number).await,
            Writes::InOneTransaction => write_in_one_transaction(apart).await,
        }
    };
    let apart = UnknownVersion::set_aside(1, write).await;
    let (signer, credentials) = signed_by.into_inner().unwrap().unwrap();
    let holder = &apart.devices[HOLDER];
    apart.lineage.publish(holder, LOST).await.unwrap();
    apart.meet_and_follow(LOST).await;
    let mut frames = Vec::new();
    for table in TABLES {
        frames.extend(apart.offered_to_the_peer(table).await);
    }
    let (changes, a_write_and_its_outcome) = match writes {
        Writes::Apart => (TABLES.len(), 1),
        Writes::InOneTransaction => (1, 2),
    };
    assert_eq!(frames.len(), TABLES.len() * a_write_and_its_outcome);
    for frame in &frames {
        let header = &frame.operation_ref().unwrap().header;
        assert_eq!(header.public_key, signer.public_key());
    }
    holder.receive_held_frames(frames).await.unwrap();
    assert_eq!(apart.held(HOLDER).await, changes);
    SetAside {
        apart,
        signer,
        credentials,
    }
}

async fn another_device_joins(apart: &mut UnknownVersion) -> usize {
    let fresh = apart.open_another().await;
    let (holder, joining) = (&apart.devices[HOLDER], &apart.devices[fresh]);
    crate::tests::exchange_graphs(holder, joining, apart.lineage.domain).await;
    apart.follow(fresh, LOST).await;
    fresh
}

async fn assert_rows_arrive_both_ways(apart: &UnknownVersion, client: usize, server: usize) {
    for device in [client, server] {
        apart.write_to_both_tables(device, 10 + device).await;
    }
    for _ in ["what each lacks", "and what each has"] {
        apart.exchange_rows(client, server).await;
    }
    let rows = titles(&apart.devices[client]).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(titles(&apart.devices[server]).await, rows);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Joins {
    BeforeTheEnd,
    AfterTheEnd,
}

async fn two_remaining_devices_sync_on(end: End, signer: Signer, writes: Writes, joins: Joins) {
    for the_holder_starts in [true, false] {
        let mut set_aside = held_by_the_holder_too(writes, signer).await;
        let ended = set_aside.signer_ended_by(end);
        let apart = &mut set_aside.apart;
        let held = apart.held(HOLDER).await;
        let joined = match joins {
            Joins::BeforeTheEnd => Some(another_device_joins(apart).await),
            Joins::AfterTheEnd => None,
        };
        let holder = &apart.devices[HOLDER];
        holder.learn_revocations(&ended).await.unwrap();
        let fresh = match joined {
            Some(joined) => joined,
            None => another_device_joins(apart).await,
        };
        let other = &apart.devices[fresh];
        other.learn_revocations(&ended).await.unwrap();

        let (client, server) = match the_holder_starts {
            true => (HOLDER, fresh),
            false => (fresh, HOLDER),
        };
        assert_rows_arrive_both_ways(apart, client, server).await;
        assert_eq!(apart.held(HOLDER).await, held);
        assert_eq!(scalar(&apart.devices[fresh], HELD_FRAMES).await, 0);
        assert_eq!(scalar(&apart.devices[fresh], UNAPPLIED).await, 0);
    }
}

#[tokio::test]
async fn two_remaining_devices_sync_on_past_a_removed_authors_set_aside_writes() {
    use Joins::{AfterTheEnd, BeforeTheEnd};
    use RevocationMode::{Compromised, Lost};
    use Writes::{Apart, InOneTransaction};
    for (mode, writes, joins) in [
        (Lost, Apart, BeforeTheEnd),
        (Compromised, Apart, BeforeTheEnd),
        (Lost, InOneTransaction, BeforeTheEnd),
        (Lost, Apart, AfterTheEnd),
        (Compromised, InOneTransaction, AfterTheEnd),
    ] {
        two_remaining_devices_sync_on(End::Removed(mode), Signer::Device, writes, joins).await;
    }
}

#[tokio::test]
async fn two_remaining_devices_sync_on_past_an_unlinked_devices_set_aside_writes() {
    let unlinked = End::UnlinkedByItsPerson;
    for (writes, joins) in [
        (Writes::Apart, Joins::BeforeTheEnd),
        (Writes::InOneTransaction, Joins::AfterTheEnd),
    ] {
        two_remaining_devices_sync_on(unlinked, Signer::Device, writes, joins).await;
    }
}

#[tokio::test]
async fn two_remaining_devices_sync_on_past_set_aside_writes_of_a_device_two_persons_claim() {
    let claimed = End::ClaimedByAnotherPerson;
    for (writes, joins) in [
        (Writes::Apart, Joins::BeforeTheEnd),
        (Writes::InOneTransaction, Joins::AfterTheEnd),
    ] {
        two_remaining_devices_sync_on(claimed, Signer::Device, writes, joins).await;
    }
}

#[tokio::test]
async fn two_remaining_devices_sync_on_past_an_unlinked_line_signers_set_aside_writes() {
    let unlinked = End::UnlinkedByItsPerson;
    for (writes, joins) in [
        (Writes::Apart, Joins::BeforeTheEnd),
        (Writes::InOneTransaction, Joins::AfterTheEnd),
    ] {
        two_remaining_devices_sync_on(unlinked, Signer::OfTheLine, writes, joins).await;
    }
}

struct Later;
impl Later {
    fn by(seconds: u64) -> Self {
        crate::CLOCK_SKEW.with(|skew| skew.set(seconds));
        Self
    }
}
impl Drop for Later {
    fn drop(&mut self) {
        crate::CLOCK_SKEW.with(|skew| skew.set(0));
    }
}

const HOUR: u64 = 3600;

#[tokio::test]
async fn two_remaining_devices_sync_on_past_set_aside_writes_whose_credentials_ran_out() {
    for writes in [Writes::Apart, Writes::InOneTransaction] {
        for the_holder_starts in [true, false] {
            let ends = crate::now().unwrap() + HOUR;
            let signer = Signer::DeviceUntil(ends);
            let mut apart = held_by_the_holder_too(writes, signer).await.apart;
            let held = apart.held(HOLDER).await;
            let fresh = another_device_joins(&mut apart).await;
            let _later = Later::by(2 * HOUR);
            let (client, server) = match the_holder_starts {
                true => (HOLDER, fresh),
                false => (fresh, HOLDER),
            };
            assert_rows_arrive_both_ways(&apart, client, server).await;
            assert_eq!(apart.held(HOLDER).await, held);
            assert_eq!(scalar(&apart.devices[fresh], HELD_FRAMES).await, 0);
            assert_eq!(scalar(&apart.devices[fresh], UNAPPLIED).await, 0);
        }
    }
}

fn removed_by_an_admin_almost_a_year_ago(
    lineage: &Lineage,
    device: &PrivateKey,
) -> SignedRevocation {
    let time = crate::now().unwrap() + DAY - MAX_CHAIN_LIFETIME - LIFETIME_SKEW;
    let database = DatabaseContext {
        publisher: lineage.publisher().public_key(),
        scope: lineage.domain,
    };
    let owner = Authority::owner_in(lineage.publisher(), database).unwrap();
    let admin = PrivateKey::new();
    let validity = Validity {
        issued_at: time,
        lifetime: std::time::Duration::from_secs(MAX_CHAIN_LIFETIME),
        clock_skew: std::time::Duration::from_secs(LIFETIME_SKEW),
    };
    let issued = owner.issue_untrusted_issuer(admin.public_key(), validity);
    let chain = CredentialChain(vec![issued.unwrap()]);
    let removal = Revocation {
        app: lineage.domain.app,
        issuer: admin.public_key(),
        time,
        mode: RevocationMode::Lost,
        nodes: [rocky_credentials::PeerId::of(device.public_key())].into(),
        identities: Default::default(),
        capabilities: Default::default(),
        cut: Vec::new(),
    };
    SignedRevocation::sign(removal, lane_for(&admin, &chain), &chain).unwrap()
}

#[tokio::test]
async fn a_removed_authors_set_aside_write_stays_out_once_the_removal_is_forgotten() {
    for writes in [Writes::Apart, Writes::InOneTransaction] {
        let ends = Signer::DeviceUntil(crate::now().unwrap() + HOUR);
        let mut set_aside = held_by_the_holder_too(writes, ends).await;
        let removal =
            removed_by_an_admin_almost_a_year_ago(&set_aside.apart.lineage, &set_aside.signer);
        let forgotten_from = removal.expiry_day() * DAY;
        let removed = RevocationSet::try_from(vec![removal]).unwrap();
        assert!(removed.ends_chain(&set_aside.credentials).unwrap());
        let fresh = another_device_joins(&mut set_aside.apart).await;
        let apart = &set_aside.apart;
        let mut frames = Vec::new();
        for table in TABLES {
            frames.extend(apart.offered_to_the_peer(table).await);
        }
        assert!(!frames.is_empty());

        let peer = &apart.devices[fresh];
        peer.learn_revocations(&removed).await.unwrap();
        peer.receive_held_frames(frames.clone()).await.unwrap();
        assert_eq!(scalar(peer, HELD_FRAMES).await, 0);
        let _later = Later::by(forgotten_from - crate::now().unwrap() + HOUR);
        peer.learn_revocations(&RevocationSet::default())
            .await
            .unwrap();
        let known = {
            let inner = peer.inner.lock(crate::replica::Class::Background).await;
            inner.config.revocations.statements().count()
        };
        assert_eq!(known, 0, "the removal is forgotten");

        peer.receive_held_frames(frames.clone()).await.unwrap();
        for received in peer.receive_all(frames).await {
            assert!(received.is_err(), "{received:?}");
        }
        assert_eq!(scalar(peer, HELD_FRAMES).await, 0);
        assert_eq!(scalar(peer, UNAPPLIED).await, 0);
    }
}

#[tokio::test]
async fn a_waiting_write_is_set_aside_although_its_credentials_ran_out_meanwhile() {
    let ends = crate::now().unwrap() + 2 * HOUR;
    let write_an_hour_ahead = async |apart: &UnknownVersion, number| {
        sign_as(apart, Signer::DeviceUntil(ends)).await;
        let _ahead = Later::by(HOUR);
        apart.write_to_both_tables(AUTHOR, number).await;
    };
    let apart = UnknownVersion::set_aside(1, write_an_hour_ahead).await;
    let holder = &apart.devices[HOLDER];
    apart.lineage.publish(holder, LOST).await.unwrap();
    apart.meet_and_follow(LOST).await;
    for table in TABLES {
        let frames = apart.offered_to_the_peer(table).await;
        holder.receive_held_frames(frames).await.unwrap();
    }
    assert_eq!(scalar(holder, HELD_FRAMES).await, 0);
    assert_eq!(scalar(holder, UNAPPLIED).await, TABLES.len() as i64);

    let _later = Later::by(3 * HOUR);
    holder.recover_locally().await.unwrap();
    assert_eq!(scalar(holder, HELD_FRAMES).await, TABLES.len() as i64);
    assert_eq!(apart.held(HOLDER).await, TABLES.len());
}

#[tokio::test]
async fn a_forged_set_aside_write_is_refused_whether_or_not_its_author_was_removed() {
    let set_aside = held_by_the_holder_too(Writes::Apart, Signer::Device).await;
    let removed = set_aside.signer_ended_by(End::Removed(RevocationMode::Lost));
    let mut apart = set_aside.apart;
    let fresh = another_device_joins(&mut apart).await;
    let peer = &apart.devices[fresh];
    let genuine = apart.offered_to_the_peer("items").await.remove(0);
    let operation = genuine.operation_ref().unwrap();
    let mut header = operation.header.clone();
    header.signature = Some(PrivateKey::new().sign(b"another header"));
    let body = operation.body.as_ref().unwrap().to_bytes();
    let forged =
        EncryptedFrame::bare(header.to_bytes(), body).with_chain(genuine.chain().unwrap().clone());

    for removed in [None, Some(removed)] {
        if let Some(removed) = removed {
            peer.learn_revocations(&removed).await.unwrap();
        }
        assert!(
            peer.receive_held_frames(vec![forged.clone()])
                .await
                .is_err()
        );
        assert_eq!(scalar(peer, HELD_FRAMES).await, 0);
    }
}
