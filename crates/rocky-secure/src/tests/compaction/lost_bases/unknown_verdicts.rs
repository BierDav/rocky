use super::safe_seal::{AUTHOR, AWAY, EVERYONE, PEER};
use super::*;
use rocky_core::replay::{DropReason, TransactionOutcome};

const DROPPED_LATER: usize = 1_025;
const CONTESTED: &str = "contested";

struct Contested {
    devices: Devices,
    lost: rocky_core::Commitment,
    won: rocky_core::Commitment,
}

impl Devices {
    async fn written_by(&self, device: usize, at: usize) -> Vec<rocky_core::Commitment> {
        let node = self.keys[device].public_key().to_hex();
        let written = format!(
            "SELECT txn FROM secure_replayed WHERE hash IN (SELECT hash FROM secure_operations WHERE author=x'{node}') ORDER BY clock DESC"
        );
        let inner = self
            .at(at)
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        let found = crate::storage::rows(&inner.conn, &written).await.unwrap();
        found
            .iter()
            .map(|row| match row.as_slice() {
                [SqlValue::Blob(txn)] => txn.as_slice().try_into().unwrap(),
                other => panic!("{other:?}"),
            })
            .collect()
    }
    async fn outcome(
        &self,
        transaction: rocky_core::Commitment,
        at: usize,
    ) -> Option<TransactionOutcome> {
        let outcome = self.at(at).transaction_outcome(transaction).await;
        outcome.unwrap()
    }
}

impl Contested {
    async fn sealed_by_its_author() -> Self {
        for _ in 0..PAIRS {
            let devices = Devices::that_know_each_other(EVERYONE.len()).await;
            for table in ["items", "tags"] {
                devices.append(AUTHOR, &[table], "<first>", "common").await;
            }
            devices.meet(&EVERYONE).await;
            devices.append(AWAY, &["items"], "<won>", CONTESTED).await;
            devices
                .append(AUTHOR, &["items"], "<lost>", CONTESTED)
                .await;
            let won = devices.written_by(AWAY, AWAY).await[0];
            let lost = devices.written_by(AUTHOR, AUTHOR).await[0];
            devices.pull(AUTHOR, PEER).await;
            let losing = devices.seal(AUTHOR).await;
            if losing.id().unwrap()[0] >= 128 {
                devices.compact(AUTHOR).await;
                return Self { devices, lost, won };
            }
        }
        unreachable!("half of all seals rank in the lower half")
    }
    async fn imported_by_its_author(dropped_later: usize) -> Self {
        let Self { devices, lost, won } = Self::sealed_by_its_author().await;
        for write in 0..dropped_later {
            for device in [PEER, AWAY] {
                let key = format!("both {write}");
                devices.append(device, &["items"], "<both>", &key).await;
            }
        }
        devices.meet(&[PEER, AWAY]).await;
        seal_matching(&devices.lineage, devices.at(PEER), |id| id[0] < 128).await;
        devices
            .at(PEER)
            .finalize_path(devices.lineage.domain)
            .await
            .unwrap();
        let dropped = "SELECT COUNT(DISTINCT txn) FROM secure_replayed WHERE sealed=1 AND dropped IS NOT NULL";
        assert_eq!(
            scalar(devices.at(PEER), dropped).await,
            (dropped_later + 1) as i64
        );
        let listed = DropReason::Constraint;
        assert_eq!(
            devices.outcome(lost, PEER).await,
            Some(TransactionOutcome::Dropped {
                reason: listed,
                sealed: true
            })
        );
        devices.compact(PEER).await;
        assert_eq!(
            devices.outcome(lost, AUTHOR).await,
            Some(TransactionOutcome::Applied { sealed: true }),
            "the author hasn't met the write that came first"
        );
        devices.exchange_statements(PEER, AUTHOR).await;
        devices.import_bases(PEER, AUTHOR).await;
        assert!(devices.entries_of(AUTHOR, AUTHOR).await > 0);
        assert_eq!(devices.rows(AUTHOR).await, devices.rows(PEER).await);
        Self { devices, lost, won }
    }
}

impl Devices {
    pub(super) async fn exchange_statements(&self, source: usize, target: usize) {
        let domain = self.lineage.domain;
        crate::tests::exchange_graphs(self.at(source), self.at(target), domain).await;
    }
}

#[tokio::test]
async fn a_verdict_the_base_no_longer_lists_is_unknown_and_not_guessed() {
    let contested = Contested::imported_by_its_author(DROPPED_LATER).await;
    let Contested {
        mut devices,
        lost,
        won,
    } = contested;
    let unknown = Some(TransactionOutcome::Unknown);
    assert_eq!(devices.outcome(lost, AUTHOR).await, unknown);
    let marked = format!(
        "SELECT COUNT(*) FROM secure_replayed WHERE txn=x'{}' AND verdict_unknown=1",
        hex(&lost)
    );
    assert_eq!(scalar(devices.at(AUTHOR), &marked).await, 1);
    assert_eq!(devices.outcome(won, AUTHOR).await, None);
    devices.restart(AUTHOR).await;
    assert_eq!(devices.outcome(lost, AUTHOR).await, unknown);

    devices.meet(&EVERYONE).await;
    devices.report_what_they_follow(&[PEER, AWAY], AUTHOR).await;
    devices.compact(AUTHOR).await;
    assert_eq!(devices.entries_of(AUTHOR, AUTHOR).await, 0);
    assert_eq!(devices.outcome(lost, AUTHOR).await, unknown);
    for device in [PEER, AWAY] {
        assert_eq!(devices.rows(AUTHOR).await, devices.rows(device).await);
    }
}

#[tokio::test]
async fn a_verdict_the_base_lists_reaches_the_author_that_kept_its_entry() {
    let Contested { devices, lost, .. } = Contested::imported_by_its_author(1).await;
    assert_eq!(
        devices.outcome(lost, AUTHOR).await,
        devices.outcome(lost, PEER).await
    );
}
