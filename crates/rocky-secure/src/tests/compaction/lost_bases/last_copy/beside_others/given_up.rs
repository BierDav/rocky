use super::*;

impl LostLine {
    async fn last_copy(&self, device: usize) -> crate::Blocker {
        let mut blockers = self.at(device).blockers().await.unwrap();
        blockers.extend(self.at(device).copies_set_aside().await.unwrap());
        let mut kept = blockers
            .into_iter()
            .filter(|blocker| matches!(blocker.kind, crate::BlockerKind::LastCopy { .. }));
        let first = kept.next().expect("the device keeps a last copy");
        assert!(kept.next().is_none());
        first
    }
    async fn gives_up(&self, device: usize) {
        let kept = self.last_copy(device).await;
        let before = titles(self.at(device)).await;
        assert!(self.at(device).give_up_last_copy(&kept).await.unwrap());
        let after = titles(self.at(device)).await;
        assert_eq!(after, before, "the call deletes nothing");
        assert!(self.at(device).copies_set_aside().await.unwrap().is_empty());
    }
    async fn refuses_to_give_up(&self, device: usize, outdated: &crate::Blocker) {
        let current = self.last_copy(device).await;
        let refused = self.at(device).give_up_last_copy(outdated).await;
        let Err(Error::Blocked(named)) = refused else {
            panic!("{refused:?}");
        };
        let [named] = <[_; 1]>::try_from(named).unwrap();
        assert_eq!((named.scope, named.kind), (current.scope, current.kind));
    }
    async fn writes_after_giving_up(&self, device: usize, key: &str) {
        let replica = self.at(device);
        assert!(replica.line_node_needed().await);
        let new_key = self.takes_a_line_key(device).await;
        let used = self.keys.iter().map(PrivateKey::public_key);
        assert!(!used.into_iter().any(|key| key == new_key.public_key()));
        let session = session(replica).await;
        let insert = "INSERT INTO items(key,title) VALUES(?,'later')";
        let written = identity_insert(&session, insert, vec![text(key)]).await;
        written.unwrap();
    }
}

async fn gives_up_its_own_writes(writes_with_a_line_key: bool) {
    let line = set_up(Setup {
        writes_with_a_line_key,
        ..Setup::default()
    })
    .await;
    line.holders_try_every_peer().await;
    line.gives_up(LOSER).await;
    line.passes(LOSER, WINNER).await;
    assert!(!line.lost_its_base(LOSER).await);
    assert!(line.last_copies(LOSER).await.is_empty());
    assert_eq!(line.copies(LOSER, ONLY_THERE).await, 0);

    line.passes(LOSER, MEMBER).await;
    assert_eq!(line.copies(LOSER, ONLY_THERE).await, 0);
    line.writes_after_giving_up(LOSER, "after giving up").await;
    line.passes(LOSER, WINNER).await;
    assert_eq!(line.copies(WINNER, "after giving up").await, 1);
    assert_eq!(line.at(MEMBER).copies_set_aside().await.unwrap().len(), 1);

    let everyone = [WINNER, LOSER, MEMBER, HELPER];
    line.everyone_passes(&everyone).await;
    line.agree(&everyone, &[ONLY_THERE, "after giving up"])
        .await;
}

#[tokio::test]
async fn a_device_that_gives_up_its_own_writes_goes_on_and_uses_no_position_twice() {
    gives_up_its_own_writes(false).await;
}

#[tokio::test]
async fn a_device_that_gives_up_writes_of_its_line_key_goes_on_with_another() {
    gives_up_its_own_writes(true).await;
}

#[tokio::test]
async fn a_device_writes_at_once_after_giving_up_a_write_its_own_entry_follows() {
    let line = set_up(Setup {
        helper_writes: true,
        member_writes_behind_it: true,
        ..Setup::default()
    })
    .await;
    line.at(MEMBER).set_aside_limit(0).await;
    line.passes(MEMBER, WINNER).await;
    line.gives_up(MEMBER).await;
    line.passes(MEMBER, WINNER).await;
    assert!(!line.lost_its_base(MEMBER).await);
    assert!(line.last_copies(MEMBER).await.is_empty());
    line.writes_after_giving_up(MEMBER, "at once").await;
    assert_eq!(line.copies(MEMBER, "at once").await, 1);
    let everyone = [WINNER, LOSER, MEMBER, HELPER];
    line.everyone_passes(&everyone).await;
    line.agree(&everyone, &[ONLY_THERE, BEHIND_IT, "at once"])
        .await;
}

#[tokio::test]
async fn a_given_up_copy_also_goes_when_the_table_is_replayed_from_a_peer() {
    let line = LostLine::kept_only_in_bases(WinnersHistory::Kept).await;
    line.everyone_hears_every_seal().await;
    line.holders_try_every_peer().await;
    line.passes(LOSER, WINNER).await;
    line.at(LOSER).recover_locally().await.unwrap();
    line.gives_up(LOSER).await;
    for peer in [WINNER, MEMBER, WINNER] {
        line.passes(LOSER, peer).await;
    }
    line.at(LOSER).recover_locally().await.unwrap();
    assert!(!line.lost_its_base(LOSER).await);
    assert_eq!(line.copies(LOSER, ONLY_THERE).await, 0);
    assert_eq!(line.rows(LOSER).await, line.rows(WINNER).await);
    line.writes_after_giving_up(LOSER, "after giving up").await;
    line.passes(LOSER, WINNER).await;
    assert_eq!(line.copies(WINNER, "after giving up").await, 1);
}

#[tokio::test]
async fn two_devices_with_the_same_copy_decide_each_for_itself() {
    let line = set_up(Setup {
        helper_writes: true,
        ..Setup::default()
    })
    .await;
    line.holders_try_every_peer().await;
    line.gives_up(LOSER).await;
    for peer in [MEMBER, WINNER, MEMBER] {
        line.passes(LOSER, peer).await;
    }
    assert!(!line.lost_its_base(LOSER).await);
    assert_eq!(line.copies(LOSER, ONLY_THERE).await, 0);
    line.passes(MEMBER, LOSER).await;
    line.passes(MEMBER, WINNER).await;
    assert_eq!(line.at(MEMBER).copies_set_aside().await.unwrap().len(), 1);

    line.passes(MEMBER, HELPER).await;
    line.passes(MEMBER, WINNER).await;
    assert!(!line.lost_its_base(MEMBER).await);
    let everyone = [WINNER, LOSER, MEMBER, HELPER];
    line.everyone_passes(&everyone).await;
    line.agree(&everyone, &[ONLY_THERE]).await;
}

#[tokio::test]
async fn closing_before_the_import_gives_nothing_up() {
    let mut line = set_up(Setup::default()).await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    line.gives_up(MEMBER).await;
    line.devices.restart(MEMBER).await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    line.holders_keep_their_copy(&[MEMBER]).await;
    line.gives_up(MEMBER).await;
    line.passes(MEMBER, WINNER).await;
    assert!(!line.lost_its_base(MEMBER).await);
}

#[tokio::test]
async fn other_positions_with_the_same_numbers_are_not_given_up() {
    let line = set_up(Setup {
        further_writes: 3,
        ..Setup::default()
    })
    .await;
    line.fill_aside_budget().await;
    let looks_again = async || {
        let keeps = line.at(LOSER).keeps_its_lost_base(line.items(), None);
        assert!(keeps.await.unwrap());
        line.last_copy(LOSER).await
    };
    line.puts_back(1, PutBack::TheEntry).await;
    let without_the_second = looks_again().await;
    let inner = line
        .at(LOSER)
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    let delete = format!("DELETE FROM secure_operations {}", line.position(1));
    inner.conn.execute(&delete, ()).await.unwrap();
    drop(inner);
    line.puts_back(2, PutBack::TheEntry).await;
    let without_the_third = looks_again().await;
    assert_ne!(without_the_second, without_the_third);
    let numbers = |blocker: &crate::Blocker| match &blocker.kind {
        crate::BlockerKind::LastCopy {
            entries, writers, ..
        } => (*entries, writers.clone()),
        other => panic!("{other:?}"),
    };
    assert_eq!(numbers(&without_the_second), numbers(&without_the_third));
    line.refuses_to_give_up(LOSER, &without_the_second).await;
    assert!(looks_again().await == without_the_third);
}

#[tokio::test]
async fn a_table_without_a_last_copy_has_nothing_to_give_up() {
    let line = set_up(Setup::default()).await;
    line.fill_aside_budget().await;
    line.holders_try_every_peer().await;
    let kept = line.last_copy(MEMBER).await;
    let given = line.at(WINNER).give_up_last_copy(&kept).await;
    assert!(!given.unwrap());
}
