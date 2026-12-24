use super::*;
use crate::wire::RevokedHead;

const HEADS: &str = "SELECT COUNT(*) FROM secure_revoked_heads";

impl World {
    async fn a_waiting_write_names(&mut self, authored: bool) -> (Hash, RevokedHead) {
        let written = self.add(ACTIVE, "items", "waits", "for a header").await;
        let frame = self.frames[written].frame.clone();
        let key = &self.devices.keys[ACTIVE];
        let mut waiting = frame.operation_ref().unwrap().header.clone();
        let mut named = waiting.clone();
        named.extensions.authored = authored;
        named.timestamp -= 1;
        named.sign(key);
        waiting.previous = vec![named.hash()];
        waiting.sign(key);
        let waiting = frame.with_header(waiting.to_bytes());
        let received = self.replica(PLAIN).receive(waiting).await.unwrap();
        assert_eq!(received, ReceiveStatus::PendingDependencies);
        let head = RevokedHead::new(named.to_bytes(), frame.chain().unwrap().clone());
        (named.hash(), head)
    }
    async fn is_sent(&self, id: Hash, head: &RevokedHead) {
        let scope = self.devices.lineage.scope("items");
        let plain = self.replica(PLAIN);
        assert_eq!(plain.missing_heads(scope).await.unwrap(), [id]);
        let sent = vec![head.clone()];
        plain.receive_revoked_heads(scope, sent).await.unwrap();
    }
}

#[tokio::test]
async fn a_header_without_an_author_stops_neither_sealing_nor_finalizing() {
    let mut world = World::with_two_rows_in_each_table().await;
    world.remove_the_removed().await;
    let edit = "UPDATE items SET title=title||'<sealer>' WHERE key='a'";
    world.run(SEALER, edit).await;
    world.give(PLAIN, &[]).await;
    let (id, head) = world.a_waiting_write_names(false).await;
    world.is_sent(id, &head).await;
    assert_eq!(scalar(world.replica(PLAIN), HEADS).await, 0);

    for stored_by_an_older_build in [false, true] {
        if stored_by_an_older_build {
            let scope = world.devices.lineage.scope("items");
            let class = crate::replica::Class::Background;
            let inner = world.replica(PLAIN).inner.lock(class).await;
            inner.keep_revoked_head(id, scope, &head).await.unwrap();
        }
        let contents = world.devices.contents(PLAIN).await;
        world.publish(contents).await;
        world.finalize(PLAIN).await;
        assert_eq!(world.waiting(PLAIN).await, None);
        let edit = "UPDATE items SET title=title||'<plain>' WHERE key='b'";
        world.run(PLAIN, edit).await;
    }
    assert_eq!(scalar(world.replica(PLAIN), HEADS).await, 1);
}

#[tokio::test]
async fn a_header_under_valid_rights_is_not_kept() {
    let mut world = World::with_two_rows_in_each_table().await;
    world.remove_the_removed().await;
    let (id, head) = world.a_waiting_write_names(true).await;
    world.is_sent(id, &head).await;
    assert_eq!(scalar(world.replica(PLAIN), HEADS).await, 0);
}

#[tokio::test]
async fn a_sent_header_of_an_invented_author_is_not_kept() {
    let stranger = PrivateKey::from_bytes(&[7; 32]);
    a_header_under_borrowed_rights_is_not_kept(Some(stranger)).await;
}

#[tokio::test]
async fn a_sent_header_under_another_persons_rights_is_not_kept() {
    a_header_under_borrowed_rights_is_not_kept(None).await;
}

async fn a_header_under_borrowed_rights_is_not_kept(signer: Option<PrivateKey>) {
    let mut world = World::with_two_rows_in_each_table().await;
    let borrowed = world.add(REMOVED, "items", "late", "refused").await;
    let borrowed = world.frames[borrowed].frame.chain().unwrap().clone();
    world.remove_the_removed().await;
    let written = world.add(ACTIVE, "items", "waits", "for a header").await;
    let frame = world.frames[written].frame.clone();
    let sender = &world.devices.keys[ACTIVE];
    let signer = signer.as_ref().unwrap_or(sender);
    let mut waiting = frame.operation_ref().unwrap().header.clone();
    let mut named = waiting.clone();
    named.public_key = signer.public_key();
    named.extensions.chain = borrowed.digest();
    named.extensions.author_sequence = 1_000_000;
    named.timestamp -= 1;
    named.sign(signer);
    waiting.previous = vec![named.hash()];
    waiting.sign(sender);
    let waiting = frame.with_header(waiting.to_bytes());
    let received = world.replica(PLAIN).receive(waiting).await.unwrap();
    assert_eq!(received, ReceiveStatus::PendingDependencies);

    let head = RevokedHead::new(named.to_bytes(), borrowed);
    world.is_sent(named.hash(), &head).await;
    assert_eq!(scalar(world.replica(PLAIN), HEADS).await, 0);
    let named = world.devices.contents(PLAIN).await.abandoned;
    assert!(named.is_empty(), "{named:?}");
}
