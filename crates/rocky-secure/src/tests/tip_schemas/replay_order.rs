use super::super::compaction::{self, Replica, bookmark, follow_main, insert, sign_seal, titles};
use super::super::generations::{identity_insert, text, write};
use super::pending_close::*;
use super::*;
use rocky_core::SqlValue;
use rocky_credentials::AuthorMark;

struct Devices<const N: usize> {
    lineage: Lineage,
    _dir: Scratch,
    keys: [PrivateKey; N],
    replicas: Vec<Replica>,
}

impl<const N: usize> Devices<N> {
    async fn following_main() -> Self {
        let lineage = Lineage::new();
        let dir = Scratch::new().await;
        let keys: [PrivateKey; N] = std::array::from_fn(|_| PrivateKey::new());
        let mut replicas = Vec::new();
        for (index, key) in keys.iter().enumerate() {
            let replica = compaction::open(&lineage, &dir, &format!("d{index}"), key).await;
            follow_main(&lineage, &replica).await;
            replicas.push(replica);
        }
        Self {
            lineage,
            _dir: dir,
            keys,
            replicas,
        }
    }
    async fn send(&self, author: usize, target: usize) {
        receive(
            &self.lineage,
            (&self.replicas[author], &self.keys[author]),
            (&self.replicas[target], &self.keys[target]),
        )
        .await;
    }
    async fn frontier(&self, replica: usize) -> Vec<AuthorMark> {
        self.replicas[replica]
            .seal_frontier(self.lineage.domain, false)
            .await
            .unwrap()
    }
    fn without(&self, frontier: &[AuthorMark], author: usize) -> Vec<AuthorMark> {
        frontier
            .iter()
            .filter(|mark| mark.author != writer_of(&self.keys[author]))
            .cloned()
            .collect()
    }
    async fn finalize(&self, replica: usize, statements: &[TipStatement]) {
        let replica = &self.replicas[replica];
        replica.receive_tip_statements(statements).await.unwrap();
        replica.finalize_path(self.lineage.domain).await.unwrap();
    }
    async fn titles(&self, replica: usize) -> Vec<Vec<SqlValue>> {
        titles(&self.replicas[replica]).await
    }
}

async fn a_losing_seal_was_finalized_first(followed: bool) {
    const SIGNED_PAIRS: usize = 64;
    let (a, b, c) = (0, 1, 2);
    for _ in 0..SIGNED_PAIRS {
        let devices = Devices::<3>::following_main().await;
        let lineage = &devices.lineage;
        insert(&devices.replicas[b], "shared", "from b").await;
        insert(&devices.replicas[a], "shared", "from a").await;
        devices.send(b, a).await;
        devices.send(a, c).await;
        devices.send(b, c).await;
        let full = devices.frontier(a).await;
        let tip = devices.replicas[a].followed_tip().await;
        let loser = sign_seal(lineage, tip, devices.without(&full, b));
        let winner = sign_seal(lineage, tip, full);
        if winner.id().unwrap() > loser.id().unwrap() {
            continue;
        }
        let moved =
            |seal: &SignedSeal| bookmark(lineage, Some(tip), seal.successor().unwrap().unwrap());
        let mut statements = vec![TipStatement::Seal(loser.clone())];
        if followed {
            statements.push(moved(&loser));
        }
        devices.finalize(a, &statements).await;
        let status = devices.replicas[a]
            .compaction_status(lineage.domain)
            .await
            .unwrap();
        assert_eq!(status.finalized, Some(loser.id().unwrap()));
        let rival = [TipStatement::Seal(winner.clone()), moved(&winner)];
        for replica in [a, c] {
            devices.finalize(replica, &rival).await;
            let status = devices.replicas[replica]
                .compaction_status(lineage.domain)
                .await
                .unwrap();
            assert_eq!(status.finalized, Some(winner.id().unwrap()));
        }
        assert_eq!(devices.titles(a).await, devices.titles(c).await);
        return;
    }
    unreachable!("half of all signed pairs rank the full seal first");
}

#[tokio::test]
async fn a_device_that_finalized_the_losing_seal_agrees_once_the_winner_arrives() {
    a_losing_seal_was_finalized_first(false).await;
}

#[tokio::test]
async fn a_device_that_followed_the_losing_seal_agrees_once_the_winner_arrives() {
    a_losing_seal_was_finalized_first(true).await;
}

#[tokio::test]
async fn a_write_left_out_by_a_seal_survives_when_the_bookmark_arrives_after_finalization() {
    let (a, b, c) = (0, 1, 2);
    let devices = Devices::<3>::following_main().await;
    let lineage = &devices.lineage;
    insert(&devices.replicas[b], "left out", "from b").await;
    insert(&devices.replicas[a], "covered", "from a").await;
    devices.send(b, a).await;
    devices.send(a, c).await;
    devices.send(b, c).await;
    let without_b = devices.without(&devices.frontier(a).await, b);
    for _ in ["the write's own tip", "a descendant tip"] {
        let tip = devices.replicas[a].followed_tip().await;
        let seal = sign_seal(lineage, tip, without_b.clone());
        let moved = bookmark(lineage, Some(tip), seal.successor().unwrap().unwrap());
        let seal = TipStatement::Seal(seal);
        devices.finalize(a, std::slice::from_ref(&seal)).await;
        devices.finalize(a, std::slice::from_ref(&moved)).await;
        devices.finalize(c, &[seal, moved]).await;
        assert_eq!(devices.titles(a).await, devices.titles(c).await);
        assert_eq!(devices.titles(a).await.len(), 2);
    }
    for replica in [a, c] {
        compaction::seal(lineage, &devices.replicas[replica]).await;
        devices.finalize(replica, &[]).await;
    }
    assert_eq!(devices.titles(a).await, devices.titles(c).await);
    assert_eq!(devices.titles(a).await.len(), 2);
}

#[tokio::test]
async fn a_checkpoint_older_than_a_finalized_seal_keeps_the_edits_that_seal_left_out() {
    let (a, b, c, imports) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    let lineage = &devices.lineage;
    let publish = async |tip, frontier| {
        let seal = sign_seal(lineage, tip, frontier);
        let next = seal.successor().unwrap().unwrap();
        let statements = [TipStatement::Seal(seal), bookmark(lineage, Some(tip), next)];
        for replica in &devices.replicas {
            replica.receive_tip_statements(&statements).await.unwrap();
        }
        next
    };
    insert(&devices.replicas[a], "base", "sealed").await;
    let tip = devices.replicas[a].followed_tip().await;
    let tip = publish(tip, devices.frontier(a).await).await;
    devices.send(a, c).await;
    devices.send(a, imports).await;
    devices.replicas[a]
        .compact(lineage.domain, 0)
        .await
        .unwrap();
    compaction::list_checkpoints(lineage, &devices.replicas[a]).await;

    insert(&devices.replicas[b], "shared", "from b").await;
    devices.send(b, c).await;
    write(
        &devices.replicas[c],
        "UPDATE items SET title='edited' WHERE key='shared'",
    )
    .await;
    devices.send(b, imports).await;
    devices.send(c, imports).await;
    let full = devices.frontier(imports).await;
    let tip = publish(tip, devices.without(&full, b)).await;
    for replica in [c, imports] {
        devices.finalize(replica, &[]).await;
    }
    let listed = devices.replicas[a].tip_statements(None, 32).await.unwrap();
    devices.finalize(imports, &listed).await;
    compaction::import_checkpoint(
        lineage,
        &devices.replicas[a],
        &devices.replicas[imports],
        &devices.keys[imports],
        lineage.scope("items"),
    )
    .await;

    publish(tip, full).await;
    for replica in [c, imports] {
        devices.finalize(replica, &[]).await;
    }
    let edited = vec![text("shared"), text("edited")];
    assert!(devices.titles(c).await.contains(&edited));
    assert_eq!(devices.titles(c).await, devices.titles(imports).await);
}

#[tokio::test]
async fn a_write_concurrent_with_a_transaction_orders_the_same_in_every_arrival_order() {
    const AHEAD_OF_EVERY_WALL_CLOCK_SECONDS: u64 = 20;
    let (a, b, sees_a_first, sees_b_first) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    crate::CLOCK_SKEW.with(|skew| skew.set(AHEAD_OF_EVERY_WALL_CLOCK_SECONDS));
    insert(&devices.replicas[a], "shared", "base").await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    for target in [b, sees_a_first, sees_b_first] {
        devices.send(a, target).await;
    }
    if writer_of(&devices.keys[b]) < writer_of(&devices.keys[a]) {
        insert(&devices.replicas[b], "unrelated", "takes the first clock").await;
    }
    write(
        &devices.replicas[b],
        "UPDATE items SET title='from b' WHERE key='shared'",
    )
    .await;
    let sql = session(&devices.replicas[a]).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    sql.run("UPDATE items SET title='from a' WHERE key='shared'", vec![])
        .await
        .unwrap();
    identity_insert(
        &sql,
        "INSERT INTO tags(key,label) VALUES(?,?)",
        vec![text("tag"), text("beside")],
    )
    .await
    .unwrap();
    sql.run("COMMIT", vec![]).await.unwrap();
    devices.send(a, sees_a_first).await;
    devices.send(b, sees_a_first).await;
    devices.send(b, sees_b_first).await;
    devices.send(a, sees_b_first).await;
    assert_eq!(
        devices.titles(sees_a_first).await,
        devices.titles(sees_b_first).await
    );
}

#[tokio::test]
async fn a_base_whose_seal_left_an_edit_out_waits_for_it_before_the_next_seal() {
    let (a, b, c, joins) = (0, 1, 2, 3);
    let devices = Devices::<4>::following_main().await;
    let lineage = &devices.lineage;
    let publish = async |tip, frontier| {
        let seal = sign_seal(lineage, tip, frontier);
        let next = seal.successor().unwrap().unwrap();
        let statements = [TipStatement::Seal(seal), bookmark(lineage, Some(tip), next)];
        for replica in &devices.replicas {
            replica.receive_tip_statements(&statements).await.unwrap();
        }
        next
    };
    insert(&devices.replicas[a], "base", "sealed").await;
    insert(&devices.replicas[b], "shared", "from b").await;
    devices.send(b, c).await;
    devices.send(b, a).await;
    write(
        &devices.replicas[c],
        "UPDATE items SET title='edited by c' WHERE key='shared'",
    )
    .await;
    devices.send(c, a).await;
    let first = devices.frontier(a).await;
    let tip = devices.replicas[a].followed_tip().await;
    let tip = publish(tip, devices.without(&first, b)).await;
    devices.finalize(a, &[]).await;
    devices.replicas[a]
        .compact(lineage.domain, 0)
        .await
        .unwrap();
    compaction::list_checkpoints(lineage, &devices.replicas[a]).await;
    let listed = devices.replicas[a].tip_statements(None, 32).await.unwrap();
    devices.finalize(joins, &listed).await;
    for table in ["items", "tags"] {
        compaction::import_checkpoint(
            lineage,
            &devices.replicas[a],
            &devices.replicas[joins],
            &devices.keys[joins],
            lineage.scope(table),
        )
        .await;
    }
    devices.send(b, joins).await;
    let full = devices.frontier(a).await;
    publish(tip, full).await;
    devices.finalize(a, &[]).await;
    devices.finalize(joins, &[]).await;
    let status = devices.replicas[joins]
        .compaction_status(lineage.domain)
        .await
        .unwrap();
    assert!(
        status
            .waiting
            .as_ref()
            .is_some_and(|reason| reason.contains("left out")),
        "the second seal covers the edit that has not arrived: {status:?}"
    );

    devices.send(c, joins).await;
    devices.finalize(joins, &[]).await;
    assert_eq!(devices.titles(a).await, devices.titles(joins).await);
    let placed = async |replica: usize| {
        devices.replicas[replica]
            .replayed_positions()
            .await
            .unwrap()
    };
    let (full, joined) = (placed(a).await, placed(joins).await);
    assert!(!joined.is_empty());
    for (transaction, position) in joined {
        assert_eq!(full[&transaction], position);
    }
}
