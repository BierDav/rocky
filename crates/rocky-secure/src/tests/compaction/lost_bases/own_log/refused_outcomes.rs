use super::*;
use crate::replica::replay::outcomes::OUTCOMES_TO_REFUSE;
use rocky_core::replay::{DropReason, TransactionOutcome};

const WRITES: usize = 0;
const REFUSES: usize = 1;
const EVERYONE: [usize; 3] = [0, 1, 2];
const NOT_APPLIED: &str = "SELECT count(*) FROM secure_operations WHERE status<>'applied'";

#[derive(Clone, Copy, PartialEq, Eq)]
enum BeforeItSignsAgain {
    KeepsRunning,
    Restarts,
}

impl Devices {
    async fn receives_both_halves(&self, target: usize) {
        for scope in self.scopes() {
            self.receive_by(&[WRITES], (WRITES, target), scope).await;
        }
    }
    async fn applied_all_but_owes_one_outcome(&self, device: usize) {
        assert_eq!(scalar(self.at(device), NOT_APPLIED).await, 0);
        assert_eq!(self.outcomes_missing_from(device, device).await, 1);
        self.has_records_in_each_log(device, 0).await;
    }
    async fn has_records_in_each_log(&self, device: usize, count: i64) {
        for log in self.scopes() {
            assert_eq!(self.records_in_log(device, log).await, count);
        }
    }
    async fn is_told_of_a_divergence_by(
        &self,
        device: usize,
        publisher: usize,
        transaction: rocky_core::Commitment,
    ) {
        let reported = self.at(device).outcome_divergences().await.unwrap();
        let publisher = self.keys[publisher].public_key();
        let told = |known: &crate::OutcomeDivergence| {
            known.transaction == transaction && known.publisher == publisher
        };
        assert!(reported.iter().any(told), "device {device}: {reported:?}");
    }
    async fn may_only_read_and_write_tags(&mut self, device: usize) {
        self.replicas[device].take().unwrap().close().await;
        let path = self.dir.path().join("granted only tags.db");
        let key = &self.keys[device];
        let partial = self.lineage.open_scoped(&path, key, false, &["tags"]);
        let partial = partial.await.unwrap();
        follow_main(&self.lineage, &partial).await;
        self.replicas[device] = Some(partial);
    }
    async fn finalizes(&self, device: usize) {
        let finalized = self.at(device).finalize_path(self.lineage.domain).await;
        finalized.unwrap();
    }
    async fn share_rows_and_final_answers(&self, expected: &[TransactionOutcome]) {
        self.meet(&EVERYONE).await;
        self.seal(WRITES).await;
        self.meet(&EVERYONE).await;
        let rows = self.rows(WRITES).await;
        let transactions = self.transactions(WRITES).await;
        for device in EVERYONE {
            assert_eq!(self.rows(device).await, rows, "device {device}");
            assert_eq!(scalar(self.at(device), NOT_APPLIED).await, 0, "{device}");
            let mut answers = Vec::new();
            for transaction in &transactions {
                let answer = self.at(device).transaction_outcome(*transaction).await;
                answers.push(answer.unwrap().unwrap());
            }
            for answer in expected {
                assert!(answers.contains(answer), "device {device}: {answers:?}");
            }
            let open = |answer: &TransactionOutcome| {
                matches!(
                    answer,
                    TransactionOutcome::Applied { sealed: false }
                        | TransactionOutcome::Dropped { sealed: false, .. }
                )
            };
            assert!(!answers.iter().any(open), "device {device}: {answers:?}");
        }
    }
}

async fn a_write_outlives_the_refusal_of_its_outcome(before: BeforeItSignsAgain) {
    let mut devices = Devices::following_main(EVERYONE.len()).await;
    insert_over_two_tables(devices.at(WRITES), "both").await;
    OUTCOMES_TO_REFUSE.set(1);
    devices.receives_both_halves(REFUSES).await;
    assert_eq!(OUTCOMES_TO_REFUSE.get(), 0, "the outcome was refused once");
    assert_eq!(devices.rows(REFUSES).await, devices.rows(WRITES).await);
    devices.applied_all_but_owes_one_outcome(REFUSES).await;
    if before == BeforeItSignsAgain::Restarts {
        devices.restart(REFUSES).await;
        devices.applied_all_but_owes_one_outcome(REFUSES).await;
    }
    insert(devices.at(REFUSES), "own", "written after the refusal").await;
    devices.finalizes(REFUSES).await;
    devices.has_records_in_each_log(REFUSES, 1).await;
    assert_eq!(devices.outcomes_missing_from(REFUSES, REFUSES).await, 0);
    let applied = TransactionOutcome::Applied { sealed: true };
    devices.share_rows_and_final_answers(&[applied]).await;
}

#[tokio::test]
async fn a_refused_outcome_is_stated_later_and_rejects_no_received_transaction() {
    a_write_outlives_the_refusal_of_its_outcome(BeforeItSignsAgain::KeepsRunning).await;
}

#[tokio::test]
async fn a_refused_outcome_is_stated_after_a_restart() {
    a_write_outlives_the_refusal_of_its_outcome(BeforeItSignsAgain::Restarts).await;
}

#[tokio::test]
async fn a_refused_outcome_of_a_replayed_transaction_does_not_reject_the_write_that_arrived() {
    let writes_first = 2;
    let devices = Devices::following_main(EVERYONE.len()).await;
    let [items, _] = devices.scopes();
    insert(devices.at(writes_first), "both", "first").await;
    insert_over_two_tables(devices.at(WRITES), "both").await;
    devices.receives_both_halves(REFUSES).await;
    devices.has_records_in_each_log(REFUSES, 1).await;
    OUTCOMES_TO_REFUSE.set(usize::MAX);
    devices
        .receive_by(&[writes_first], (writes_first, REFUSES), items)
        .await;
    let refused = usize::MAX - OUTCOMES_TO_REFUSE.replace(0);
    assert!(refused > 0, "the replay changes an outcome");
    assert_eq!(scalar(devices.at(REFUSES), NOT_APPLIED).await, 0);
    assert_eq!(
        devices.rows(REFUSES).await,
        vec![vec![text("both"), text("first")]]
    );
    devices.has_records_in_each_log(REFUSES, 1).await;
    devices.finalizes(REFUSES).await;
    devices.has_records_in_each_log(REFUSES, 2).await;
    devices.share_rows_and_final_answers(&[]).await;
    assert_eq!(
        devices.rows(REFUSES).await,
        vec![vec![text("both"), text("first")]]
    );
}

#[tokio::test]
async fn a_revoked_line_signer_rejects_no_received_transaction() {
    let devices = Devices::following_main(EVERYONE.len()).await;
    let replica = devices.at(REFUSES);
    let signer = devices.lineage.next_line_node(3, &devices.keys[REFUSES]);
    let revoked = crate::tests::compaction::revoked_signers::node_revocation(
        &devices.lineage,
        &signer.key,
        rocky_credentials::RevocationMode::Lost,
        vec![],
    );
    replica.register_line_node(signer).await.unwrap();
    replica.learn_revocations(&revoked).await.unwrap();
    assert!(
        replica.line_node_needed().await,
        "the device is valid but its line signer is not"
    );
    insert_over_two_tables(devices.at(WRITES), "both").await;
    devices.receives_both_halves(REFUSES).await;
    assert_eq!(devices.rows(REFUSES).await, devices.rows(WRITES).await);
    devices.applied_all_but_owes_one_outcome(REFUSES).await;
    devices.signs_again(REFUSES).await;
    devices.finalizes(REFUSES).await;
    devices.has_records_in_each_log(REFUSES, 1).await;
}

#[tokio::test]
async fn a_storage_failure_of_the_outcome_retries_the_received_transaction() {
    let devices = Devices::following_main(EVERYONE.len()).await;
    insert_over_two_tables(devices.at(WRITES), "both").await;
    devices
        .execute(REFUSES, "CREATE TRIGGER outcomes_fail BEFORE INSERT ON secure_outcomes BEGIN SELECT RAISE(ABORT,'the disk fails'); END")
        .await;
    let failed = devices.try_pull(WRITES, REFUSES).await.unwrap_err();
    assert!(failed.to_string().contains("the disk fails"), "{failed}");
    let rejected = "SELECT count(*) FROM secure_operations WHERE status='rejected'";
    assert_eq!(scalar(devices.at(REFUSES), rejected).await, 0);
    for table in ["items", "tags"] {
        let stored = format!("SELECT count(*) FROM {table}");
        assert_eq!(scalar(devices.at(REFUSES), &stored).await, 0, "{table}");
    }
    devices.execute(REFUSES, "DROP TRIGGER outcomes_fail").await;
    devices.at(REFUSES).settle().await.unwrap();
    assert_eq!(scalar(devices.at(REFUSES), NOT_APPLIED).await, 0);
    assert_eq!(devices.rows(REFUSES).await, devices.rows(WRITES).await);
    devices.has_records_in_each_log(REFUSES, 1).await;
}

#[tokio::test]
async fn a_divergent_outcome_holds_back_no_later_write_of_its_log() {
    let diverges = REFUSES;
    let devices = Devices::following_main(EVERYONE.len()).await;
    insert_over_two_tables(devices.at(WRITES), "both").await;
    let [transaction] = devices.transactions(WRITES).await.try_into().unwrap();
    devices.meet(&EVERYONE).await;
    devices
        .at(diverges)
        .forge_outcome_for_test(transaction, &devices.scopes(), |record| {
            record.dropped = Some(DropReason::Engine);
            record.engine = "another engine".into();
        })
        .await
        .unwrap();
    insert_over_two_tables(devices.at(diverges), "written after it").await;
    devices.meet(&EVERYONE).await;
    for device in [WRITES, 2] {
        let reported = devices.at(device).outcome_divergences().await.unwrap();
        let reported: Vec<_> = reported
            .iter()
            .map(|known| (known.transaction, known.publisher, known.refused.as_str()))
            .collect();
        let publisher = devices.keys[diverges].public_key();
        assert_eq!(reported, [(transaction, publisher, "another engine")]);
        assert_eq!(devices.rows(device).await, devices.rows(diverges).await);
        assert_eq!(devices.rows(device).await.len(), 4, "device {device}");
    }
    let applied = TransactionOutcome::Applied { sealed: true };
    devices.share_rows_and_final_answers(&[applied]).await;
}

#[tokio::test]
async fn devices_whose_rows_really_differ_report_it_before_and_after_a_seal() {
    let (applies, drops, only_tags) = (WRITES, REFUSES, 2);
    let mut devices = Devices::following_main(EVERYONE.len()).await;
    let [_, tags] = devices.scopes();
    devices
        .execute(drops, "CREATE TRIGGER another_engine BEFORE INSERT ON items WHEN NEW.key='both' BEGIN SELECT RAISE(ABORT,'another engine'); END")
        .await;
    devices.may_only_read_and_write_tags(only_tags).await;
    insert_over_two_tables(devices.at(applies), "both").await;
    let [transaction] = devices.transactions(applies).await.try_into().unwrap();
    devices
        .receive_by(&[applies], (applies, only_tags), tags)
        .await;
    devices.meet(&[applies, drops]).await;
    insert_over_two_tables(devices.at(drops), "after").await;
    devices.meet(&[applies, drops]).await;
    devices.pull_scope(drops, only_tags, tags).await;

    let labels = "SELECT key FROM tags ORDER BY key";
    let both_and_after = vec![vec![text("after")], vec![text("both")]];
    let keeps_its_own_rows = async || {
        assert_eq!(select(devices.at(applies), labels).await, both_and_after);
        assert_eq!(select(devices.at(drops), labels).await, [[text("after")]]);
        assert_eq!(select(devices.at(only_tags), labels).await, both_and_after);
    };
    let both_sides_report_it = async || {
        for (device, publisher) in [(applies, drops), (drops, applies), (only_tags, drops)] {
            devices
                .is_told_of_a_divergence_by(device, publisher, transaction)
                .await;
        }
    };
    keeps_its_own_rows().await;
    both_sides_report_it().await;

    devices.seal(applies).await;
    devices.meet(&[applies, drops]).await;
    for source in [applies, drops] {
        devices.pull_scope(source, only_tags, tags).await;
    }
    devices.fetch_placements(applies, only_tags).await;
    keeps_its_own_rows().await;
    both_sides_report_it().await;
    let outcome = async |device: usize| {
        let known = devices.at(device).transaction_outcome(transaction).await;
        known.unwrap().unwrap()
    };
    assert_eq!(
        outcome(applies).await,
        TransactionOutcome::Applied { sealed: true }
    );
    assert!(matches!(
        outcome(drops).await,
        TransactionOutcome::Dropped { sealed: true, .. }
    ));
    let waiting = devices.status(only_tags).await.waiting.unwrap();
    assert!(
        waiting.starts_with(crate::replica::VERDICT_CONTRADICTED),
        "{waiting}"
    );
}
