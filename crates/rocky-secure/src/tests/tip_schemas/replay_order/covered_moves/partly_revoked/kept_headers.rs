use super::*;

const KEPT: &str = "SELECT COUNT(*) FROM secure_revoked_heads";

impl World {
    fn rewritten(&self, written: usize, signer: usize, sequence: u64) -> EncryptedFrame {
        let frame = &self.frames[written].frame;
        let key = &self.devices.keys[signer];
        let mut header = frame.operation_ref().unwrap().header.clone();
        header.public_key = key.public_key();
        header.timestamp -= 1;
        header.extensions.author_sequence = sequence;
        header.sign(key);
        frame.with_header(header.to_bytes())
    }
    async fn plain_refuses(&self, frame: EncryptedFrame) {
        assert!(self.replica(PLAIN).receive(frame).await.is_err());
    }
    async fn kept_by_plain(&self) -> i64 {
        scalar(self.replica(PLAIN), KEPT).await
    }
}

#[tokio::test]
async fn a_refused_header_is_kept_only_below_a_write_that_waits_for_it() {
    let mut world = World::with_two_rows_in_each_table().await;
    let widened = world.writes_with_rights_an_admin_widened().await;
    let refused = world.add(WRITER, "tags", "late", "refused").await;
    world.everyone_learns(None, Some(widened)).await;
    let refused = world.frames[refused].frame.clone();
    world.plain_refuses(refused).await;
    assert_eq!(world.kept_by_plain().await, 0);
}

#[tokio::test]
async fn one_refused_header_is_kept_for_each_missing_place() {
    let mut world = World::with_two_rows_in_each_table().await;
    let widened = world.writes_with_rights_an_admin_widened().await;
    let held = world.add(WRITER, "tags", "held", "arrived").await;
    let missing = world.add(WRITER, "tags", "late", "refused").await;
    world.run(WRITER, EDITS_B).await;
    world.give(PLAIN, &[missing]).await;
    world.everyone_learns(None, Some(widened)).await;

    let at_a_held_place = world.rewritten(missing, WRITER, world.sequence(held));
    world.plain_refuses(at_a_held_place).await;
    assert_eq!(world.kept_by_plain().await, 0);
    let first = world.frames[missing].frame.clone();
    world.plain_refuses(first).await;
    let second = world.rewritten(missing, WRITER, world.sequence(missing));
    world.plain_refuses(second).await;
    assert_eq!(world.kept_by_plain().await, 1);
}

#[tokio::test]
async fn a_header_under_another_persons_revoked_rights_is_not_kept() {
    let mut world = World::with_two_rows_in_each_table().await;
    let widened = world.writes_with_rights_an_admin_widened().await;
    let foreign = world.add(WRITER, "tags", "late", "refused").await;
    let missing = world.add(ACTIVE, "tags", "gap", "arrives later").await;
    world.add(ACTIVE, "items", "waits", "for the gap").await;
    world.give(PLAIN, &[foreign, missing]).await;
    world.everyone_learns(None, Some(widened)).await;

    let borrowed = world.rewritten(foreign, ACTIVE, world.sequence(missing));
    world.plain_refuses(borrowed).await;
    assert_eq!(world.kept_by_plain().await, 0);
}
