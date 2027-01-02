use super::listing::{contact_of, exchange, joined, owned, promote};
use super::retention::limit_to_three_quarters_full;
use super::*;

const BATCH: i64 = crate::RoutineSealing::DEFAULT_TRANSACTIONS.get() as i64;
const BETWEEN_TWO_RANKS: i64 = 32;

struct TwoAdmins {
    _root: tempfile::TempDir,
    hub: Arc<Hub>,
    owner: Arc<Node>,
    second: Arc<Node>,
    written: std::cell::Cell<i64>,
}

impl TwoAdmins {
    async fn apart() -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let schema = Schema::parse(SCHEMA)?;
        let (owner, key) = owned(&root.path().join("owner"), &hub, &schema).await?;
        owner.follow_main().await?;
        let invited = Some((&owner, crate::Access::Full));
        let second = enrolled(&root.path().join("second"), &hub, "second", invited).await?;
        promote(&owner, &key, &second).await?;
        joined(&second, &owner).await?;
        let (peer, contact) = contact_of(&second, &owner).await?;
        exchange(&second, (peer, &contact)).await?;
        let admins = Self {
            _root: root,
            hub,
            owner,
            second,
            written: std::cell::Cell::new(0),
        };
        admins.both_sync().await?;
        let tip = admins.second.replica.followed_tip().await;
        assert_eq!(admins.owner.replica.followed_tip().await, tip);
        admins.separate(true);
        Ok(admins)
    }
    fn separate(&self, apart: bool) {
        self.hub.set_down("owner", "second", apart);
    }
    async fn both_sync(&self) -> Result<(), Failure> {
        for node in [&self.second, &self.owner, &self.second] {
            node.sync_once().await?;
        }
        Ok(())
    }
    async fn writes_a_batch(&self, node: &Node) -> Result<(), Failure> {
        self.writes(node, BATCH).await
    }
    async fn writes(&self, node: &Node, transactions: i64) -> Result<(), Failure> {
        for _ in 0..transactions {
            let key = self.written.replace(self.written.get() + 1);
            add_numbered(node, key).await?;
        }
        Ok(())
    }
    async fn seals_of(&self, node: &Node, tip: rocky_core::TipId) -> Result<usize, Failure> {
        let graph = node.replica.shared_tip_graph(node.domain().scope).await?;
        let seals = graph.seals().iter();
        Ok(seals.filter(|seal| seal.statement.tip == tip).count())
    }
    async fn detach(self) {
        self.owner.detach().await;
        self.second.detach().await;
    }
}

async fn tries_to_sync_alone(node: &Node) {
    let completed = |attempt: &crate::status::AttemptObservation| {
        attempt.outcome == Some(crate::status::AttemptOutcome::Completed)
    };
    if let Ok(report) = node.sync_once().await {
        let mut attempts = report.peers.iter().flat_map(|peer| &peer.attempts);
        assert!(!attempts.any(completed), "{:?}", report.peers);
    }
}

#[tokio::test]
async fn an_admin_without_contact_seals_only_once_it_has_met_another_device() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let admins = TwoAdmins::apart().await?;
            let second = &admins.second;
            let tip = second.replica.followed_tip().await;
            admins.writes(second, BATCH + BETWEEN_TWO_RANKS).await?;
            tries_to_sync_alone(second).await;
            assert_eq!(
                second.replica.followed_tip().await,
                tip,
                "the others may have sealed the same tip"
            );

            admins.separate(false);
            second.sync_once().await?;
            assert_eq!(admins.seals_of(second, tip).await?, 1);
            assert_ne!(second.replica.followed_tip().await, tip);
            admins.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn admins_that_wrote_apart_make_one_seal_when_they_meet() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let admins = TwoAdmins::apart().await?;
            let both = [&admins.owner, &admins.second];
            let tip = admins.owner.replica.followed_tip().await;
            for node in both {
                admins.writes_a_batch(node).await?;
                tries_to_sync_alone(node).await;
            }
            admins.separate(false);
            admins.both_sync().await?;
            for node in both {
                assert_eq!(admins.seals_of(node, tip).await?, 1, "no seal has a rival");
                let rows = read_rows(node, "SELECT count(*) FROM items").await?;
                assert_eq!(rows, [[SqlValue::Integer(2 * BATCH)]]);
            }
            admins.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_full_admin_without_contact_makes_no_seal_for_relief() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let admins = TwoAdmins::apart().await?;
            let second = &admins.second;
            let tip = second.replica.followed_tip().await;
            admins.writes_a_batch(second).await?;
            limit_to_three_quarters_full(second).await?;
            second.recover_locally().await?;
            assert!(second.replica.retention_usage().await?.relief_due());
            assert_eq!(second.replica.followed_tip().await, tip);

            second.stays_in_contact.store(true, Ordering::SeqCst);
            second.recover_locally().await?;
            assert_ne!(second.replica.followed_tip().await, tip);
            admins.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_admin_leaves_a_routine_seal_to_a_lower_admin_it_met_briefly() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let admins = TwoAdmins::apart().await?;
            let mut ranked = [&admins.owner, &admins.second];
            ranked.sort_by_key(|node| node.replica.node_key());
            let [lower, higher] = ranked;
            admins.separate(false);
            let tip = higher.replica.followed_tip().await;
            admins.writes_a_batch(lower).await?;
            higher.sync_once().await?;
            assert_eq!(admins.seals_of(higher, tip).await?, 0);
            admins.writes(lower, BETWEEN_TWO_RANKS).await?;
            higher.sync_once().await?;
            assert_eq!(admins.seals_of(higher, tip).await?, 1);
            admins.detach().await;
            Ok(())
        })
        .await
}
