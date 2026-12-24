use super::*;
mod after_a_year;
mod kept_headers;
use rocky_credentials::{
    CredentialChain, DatabaseContext, Revocation, RevocationSet, SignedRevocation,
};

const WRITER: usize = REMOVED;
const EDITS_B: &str = "UPDATE items SET title=title||'<writer>' WHERE key='b'";

fn person(named: &[u8]) -> PrivateKey {
    PrivateKey::from_bytes(&rocky_core::commitment("lineage.user", named))
}

impl World {
    fn owner(&self) -> PrivateKey {
        person(self.devices.keys[WRITER].public_key().as_bytes())
    }
    fn linked_by(&self, person: &PrivateKey, node: &PrivateKey) -> CredentialChain {
        self.devices.lineage.certified(3, person, node)
    }
    async fn arrives_again(&mut self, written: usize) {
        self.given.retain(|(_, index)| *index != written);
        self.settle(&[]).await;
    }
    async fn writes_as(&self, person: &PrivateKey, until: Option<u64>) -> CredentialChain {
        let key = &self.devices.keys[WRITER];
        let lineage = &self.devices.lineage;
        let chain = lineage.certified_until(3, person, key, None, None, until);
        let renewed = self.replica(WRITER).renew_credentials(chain.clone());
        renewed.await.unwrap();
        chain
    }
    async fn writes_with_rights_an_admin_widened(&self) -> rocky_core::Commitment {
        let until = crate::tests::lifetime().1 - 1;
        let wider = self.writes_as(&self.owner(), Some(until)).await;
        wider.0[0].id().unwrap()
    }
    async fn everyone_learns(
        &self,
        person: Option<PublicKey>,
        rights: Option<rocky_core::Commitment>,
    ) {
        let lineage = &self.devices.lineage;
        let issuer = lineage.publisher();
        let database = DatabaseContext {
            publisher: issuer.public_key(),
            scope: lineage.domain,
        };
        let statement = Revocation {
            app: lineage.domain.app,
            issuer: issuer.public_key(),
            time: crate::now().unwrap(),
            mode: rocky_credentials::RevocationMode::Compromised,
            nodes: Default::default(),
            identities: person.into_iter().collect(),
            capabilities: rights.into_iter().collect(),
            cut: Vec::new(),
        };
        let root = CredentialChain::default();
        let signed = SignedRevocation::sign_in(statement, issuer, &root, database).unwrap();
        let revocations = RevocationSet::try_from(vec![signed]).unwrap();
        self.everyone_merges(&revocations).await;
    }
    async fn everyone_merges(&self, revocations: &RevocationSet) {
        for device in READERS {
            let learned = self.replica(device).learn_revocations(revocations).await;
            learned.unwrap();
        }
    }
    async fn everyone_learns_the_link(&self, chain: &CredentialChain) {
        let mut linked = RevocationSet::default();
        linked.link(chain.certificate().unwrap().clone()).unwrap();
        self.everyone_merges(&linked).await;
    }
    async fn is_unlinked_by(&self, person: &PrivateKey, chain: &CredentialChain) {
        let app = self.devices.lineage.domain.app;
        let node = self.devices.keys[WRITER].public_key();
        let unlinked = chain.unlink(person, app, crate::now().unwrap(), node);
        let unlinked = RevocationSet::try_from(vec![unlinked.unwrap()]).unwrap();
        self.everyone_merges(&unlinked).await;
    }
    async fn everyone_only_knows_the_place_of(&self, written: usize) {
        let header = &self.frames[written].frame.operation_ref().unwrap().header;
        for device in READERS {
            let class = crate::replica::Class::Background;
            let inner = self.replica(device).inner.lock(class).await;
            inner.place_superseded_for_test(header).await.unwrap();
        }
    }
    async fn sealer_forgets_the_rights_of(&self, written: usize) {
        let sealer = self.replica(SEALER);
        {
            let class = crate::replica::Class::Background;
            let inner = sealer.inner.lock(class).await;
            let unnamed = "UPDATE secure_operations SET chain=zeroblob(32) WHERE hash=?";
            let hash = self.frames[written].frame.id().unwrap();
            let changed = inner.conn.execute(unnamed, [hash.as_bytes().to_vec()]);
            assert_eq!(changed.await.unwrap(), 1);
        }
        sealer.sweep_chains_for_test().await;
    }
    async fn abandoned_by_the_next_seal(&self) -> Vec<u64> {
        let abandoned = self.devices.contents(SEALER).await.abandoned;
        let writer = crate::writer::writer(&self.devices.keys[WRITER].public_key());
        assert!(abandoned.iter().all(|mark| mark.author == writer));
        abandoned.iter().map(|mark| mark.sequence).collect()
    }
    fn sequence(&self, written: usize) -> u64 {
        sequence_of(&self.frames[written].frame)
    }
    async fn everyone_reads(&self, key: &str, value: &str) {
        let rows = self.everyone_reads_the_same().await;
        assert!(rows.contains(&vec![text(key), text(value)]), "{rows:?}");
    }
}

#[tokio::test]
async fn a_members_valid_write_behind_a_gap_outlives_its_authors_revoked_rights() {
    let mut world = World::with_two_rows_in_each_table().await;
    let gap = world.add(WRITER, "tags", "late", "arrives later").await;
    world.add(WRITER, "items", "mine", "inserted").await;
    world.give_all_but(&[gap]).await;
    let edit = "UPDATE items SET title=title||'<plain>' WHERE key='mine'";
    world.run(PLAIN, edit).await;
    let widened = world.writes_with_rights_an_admin_widened().await;
    world.run(WRITER, EDITS_B).await;
    let revoked = world.newest(WRITER, "items").await;
    world.give(PLAIN, &[gap]).await;
    let built_on_it = "UPDATE items SET title=title||'<built on it>' WHERE key='b'";
    world.run(PLAIN, built_on_it).await;
    world.settle(&[gap, revoked]).await;
    world.everyone_learns(None, Some(widened)).await;
    world.settle(&[gap, revoked]).await;

    assert!(world.abandoned_by_the_next_seal().await.is_empty());
    world.seal(&[gap, revoked]).await;
    world.everyone_reads("mine", "inserted<plain>").await;

    world.settle(&[revoked]).await;
    let named = world.abandoned_by_the_next_seal().await;
    assert_eq!(named, [world.sequence(revoked)]);
    world.seal(&[revoked]).await;
    world.everyone_reads("mine", "inserted<plain>").await;
    world.everyone_reads("late", "arrives later").await;
    world.everyone_reads("b", "+<built on it>").await;
    world.nothing_is_held_back().await;
}

#[tokio::test]
async fn a_members_waiting_valid_write_outlives_its_authors_revoked_rights() {
    let mut world = World::with_two_rows_in_each_table().await;
    let unseen = world.add(PLAIN, "items", "new", "row").await;
    world.give(WRITER, &[]).await;
    let edit = "UPDATE items SET title=title||'<valid>' WHERE key='new'";
    world.run(WRITER, edit).await;
    world.give(PLAIN, &[]).await;
    let edit = "UPDATE items SET title=title||'<plain>' WHERE key='new'";
    world.run(PLAIN, edit).await;
    let widened = world.writes_with_rights_an_admin_widened().await;
    world.run(WRITER, EDITS_B).await;
    let revoked = world.newest(WRITER, "items").await;
    world.settle(&[unseen]).await;
    world.everyone_learns(None, Some(widened)).await;

    assert!(world.abandoned_by_the_next_seal().await.is_empty());
    world.seal_waiting_for(&[unseen]).await;
    world.settle(&[]).await;
    let named = world.abandoned_by_the_next_seal().await;
    assert_eq!(named, [world.sequence(revoked)]);
    world.seal(&[]).await;
    world.everyone_reads("new", "row<valid><plain>").await;
    world.nothing_is_held_back().await;
}

#[tokio::test]
async fn a_removed_persons_write_that_never_arrives_holds_nothing_back() {
    let mut world = World::with_two_rows_in_each_table().await;
    let gone = world.add(WRITER, "tags", "gone", "nobody has this").await;
    world.run(WRITER, EDITS_B).await;
    let last = world.newest(WRITER, "items").await;
    world.give_all_but(&[gone]).await;
    let edit = "UPDATE items SET title=title||'<plain>' WHERE key='b'";
    world.run(PLAIN, edit).await;
    world.settle(&[gone]).await;
    world
        .everyone_learns(Some(world.owner().public_key()), None)
        .await;

    let named = world.abandoned_by_the_next_seal().await;
    assert_eq!(named, [world.sequence(last)]);
    world.seal(&[gone]).await;
    world.everyone_reads_the_same().await;
    world.nothing_is_held_back().await;
}

#[tokio::test]
async fn a_shared_devices_gap_is_not_passed_when_one_of_its_people_is_removed() {
    let mut world = World::with_two_rows_in_each_table().await;
    let stays = person(b"the other person");
    let of_the_other = world.writes_as(&stays, None).await;
    let gap = world.add(WRITER, "tags", "late", "arrives later").await;
    let of_the_owner = world.writes_as(&world.owner(), None).await;
    world.run(WRITER, EDITS_B).await;
    world.settle(&[gap]).await;
    world.everyone_learns_the_link(&of_the_other).await;
    let owner = Some(world.owner().public_key());
    world.everyone_learns(owner, None).await;

    assert!(world.abandoned_by_the_next_seal().await.is_empty());
    world.seal(&[gap]).await;
    world.is_unlinked_by(&world.owner(), &of_the_owner).await;
    world.settle(&[]).await;
    assert!(world.abandoned_by_the_next_seal().await.is_empty());
    world.seal(&[]).await;
    world.everyone_reads("late", "arrives later").await;
    world.nothing_is_held_back().await;
}

#[tokio::test]
async fn a_write_refused_on_arrival_closes_the_gap_it_left() {
    let mut world = World::with_two_rows_in_each_table().await;
    world.add(WRITER, "tags", "valid", "covered").await;
    world.give_all_but(&[]).await;
    let widened = world.writes_with_rights_an_admin_widened().await;
    let gap = world.add(WRITER, "tags", "late", "refused later").await;
    world.run(WRITER, EDITS_B).await;
    let revoked = world.newest(WRITER, "items").await;
    world.settle(&[gap]).await;
    world.everyone_learns(None, Some(widened)).await;

    assert!(world.abandoned_by_the_next_seal().await.is_empty());
    world.settle(&[]).await;
    let named = world.abandoned_by_the_next_seal().await;
    assert_eq!(named, [world.sequence(revoked)]);
    world.seal(&[]).await;
    world.everyone_reads_the_same().await;
    world.nothing_is_held_back().await;
}

#[tokio::test]
async fn a_kept_header_changes_neither_the_finalized_writes_nor_the_rows() {
    let mut world = World::with_two_rows_in_each_table().await;
    world.add(WRITER, "tags", "valid", "covered").await;
    world.give_all_but(&[]).await;
    let widened = world.writes_with_rights_an_admin_widened().await;
    let refused = world.add(WRITER, "tags", "late", "refused later").await;
    world.run(WRITER, EDITS_B).await;
    world.settle(&[refused]).await;
    let built_on_it = "UPDATE items SET title=title||'<built on it>' WHERE key='b'";
    world.run(PLAIN, built_on_it).await;
    world.settle(&[refused]).await;
    world.everyone_learns(None, Some(widened)).await;
    world.give(SEALER, &[]).await;

    let kept = "SELECT COUNT(*) FROM secure_revoked_heads";
    assert_eq!(scalar(world.replica(SEALER), kept).await, 1);
    assert_eq!(scalar(world.replica(IMPORTER), kept).await, 0);
    world.seal(&[refused]).await;
    let finalized = world.finalized_writes(SEALER).await;
    assert!(!finalized.is_empty());
    assert_eq!(finalized, world.finalized_writes(IMPORTER).await);
    world.everyone_reads_the_same().await;
    world.nothing_is_held_back().await;
}

#[tokio::test]
async fn a_contested_devices_waiting_write_outlives_the_contest() {
    let mut world = World::with_two_rows_in_each_table().await;
    let unseen = world.add(PLAIN, "items", "new", "row").await;
    world.give(WRITER, &[]).await;
    let edit = "UPDATE items SET title=title||'<contested>' WHERE key='new'";
    world.run(WRITER, edit).await;
    let contested = world.newest(WRITER, "items").await;
    world.give(PLAIN, &[]).await;
    let edit = "UPDATE items SET title=title||'<plain>' WHERE key='new'";
    world.run(PLAIN, edit).await;
    world.settle(&[unseen]).await;
    let other = person(b"the other person");
    let node = &world.devices.keys[WRITER];
    let of_the_owner = world.linked_by(&world.owner(), node);
    let of_the_other = world.linked_by(&other, node);
    world.everyone_learns_the_link(&of_the_owner).await;
    world.everyone_learns_the_link(&of_the_other).await;
    world
        .everyone_learns(Some(person(b"a stranger").public_key()), None)
        .await;

    assert!(world.abandoned_by_the_next_seal().await.is_empty());
    world.seal_waiting_for(&[unseen]).await;
    world.is_unlinked_by(&other, &of_the_other).await;
    world.arrives_again(contested).await;
    assert!(world.abandoned_by_the_next_seal().await.is_empty());
    world.seal(&[]).await;
    world.everyone_reads("new", "row<contested><plain>").await;
    world.nothing_is_held_back().await;
}

#[tokio::test]
async fn writes_of_a_device_whose_link_is_void_hold_nothing_back() {
    let mut world = World::with_two_rows_in_each_table().await;
    let gone = world.add(WRITER, "tags", "gone", "nobody has this").await;
    world.run(WRITER, EDITS_B).await;
    let last = world.newest(WRITER, "items").await;
    world.give_all_but(&[gone]).await;
    let edit = "UPDATE items SET title=title||'<plain>' WHERE key='b'";
    world.run(PLAIN, edit).await;
    world.settle(&[gone]).await;
    let linked = world.linked_by(&world.owner(), &world.devices.keys[WRITER]);
    let linked_at_once = world.linked_by(&world.owner(), &person(b"another device"));
    world.everyone_learns_the_link(&linked).await;
    world.everyone_learns_the_link(&linked_at_once).await;

    let named = world.abandoned_by_the_next_seal().await;
    assert_eq!(named, [world.sequence(last)]);
    world.seal(&[gone]).await;
    world.everyone_reads_the_same().await;
    world.nothing_is_held_back().await;
}

#[tokio::test]
async fn a_known_place_closes_the_gap_of_revoked_rights() {
    let mut world = World::with_two_rows_in_each_table().await;
    let widened = world.writes_with_rights_an_admin_widened().await;
    let placed = world.add(WRITER, "tags", "placed", "not readable").await;
    world.run(WRITER, EDITS_B).await;
    let last = world.newest(WRITER, "items").await;
    world.settle(&[placed]).await;
    world.everyone_only_knows_the_place_of(placed).await;
    world.everyone_learns(None, Some(widened)).await;

    let named = world.abandoned_by_the_next_seal().await;
    assert_eq!(named, [world.sequence(last)]);
    world.seal(&[placed]).await;
    world.everyone_reads_the_same().await;
    world.nothing_is_held_back().await;
}

#[tokio::test]
async fn a_write_whose_rights_are_forgotten_may_be_another_persons_on_the_same_device() {
    let mut world = World::with_two_rows_in_each_table().await;
    let before = person(b"the person before");
    let of_the_one_before = world.writes_as(&before, None).await;
    let covered = world.add(WRITER, "tags", "before", "covered").await;
    world.settle(&[]).await;
    world.is_unlinked_by(&before, &of_the_one_before).await;
    world.writes_as(&world.owner(), None).await;
    let gap = world.add(WRITER, "tags", "late", "nobody has this").await;
    world.run(WRITER, EDITS_B).await;
    let last = world.newest(WRITER, "items").await;
    world.settle(&[gap]).await;
    let owner = Some(world.owner().public_key());
    world.everyone_learns(owner, None).await;

    let named = world.abandoned_by_the_next_seal().await;
    assert_eq!(named, [world.sequence(last)]);
    world.sealer_forgets_the_rights_of(covered).await;
    assert!(world.abandoned_by_the_next_seal().await.is_empty());
}

#[tokio::test]
async fn a_contest_known_to_one_device_drops_nothing_there() {
    let mut world = World::with_two_rows_in_each_table().await;
    world.run(WRITER, EDITS_B).await;
    let late = world.newest(WRITER, "items").await;
    world.settle(&[late]).await;
    let edit = "UPDATE items SET title=title||'<sealer>' WHERE key='a'";
    world.run(SEALER, edit).await;
    world.settle(&[late]).await;
    world.seal(&[late]).await;
    world.settle(&[]).await;
    world.everyone_reads("b", "+<writer>").await;

    let other = person(b"the other person");
    let node = &world.devices.keys[WRITER];
    let of_the_owner = world.linked_by(&world.owner(), node);
    let of_the_other = world.linked_by(&other, node);
    let mut contest = RevocationSet::default();
    for chain in [&of_the_owner, &of_the_other] {
        contest.link(chain.certificate().unwrap().clone()).unwrap();
    }
    let learned = world.replica(PLAIN).learn_revocations(&contest).await;
    learned.unwrap();
    world.everyone_merges(&contest).await;
    world.is_unlinked_by(&other, &of_the_other).await;
    world.settle(&[]).await;
    world.everyone_reads("b", "+<writer>").await;
    world.seal(&[]).await;
    world.everyone_reads("b", "+<writer>").await;
}
