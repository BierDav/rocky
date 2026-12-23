use super::successor::follow_main;
use super::*;

struct Holder {
    replica: EncryptedReplica<TypedRows>,
    partitions: &'static [&'static str],
}

impl Holder {
    async fn open(f: &Fixture, root: &Path, partitions: &'static [&'static str]) -> Self {
        let replica = f
            .open(
                &root.join(partitions.concat()),
                PrivateKey::new(),
                f.grant(Some(partitions), &all()),
            )
            .await;
        for name in partitions {
            f.key(&replica, name, [name.as_bytes()[0]; 32]).await;
        }
        Self {
            replica,
            partitions,
        }
    }
    async fn pull(&self, f: &Fixture, source: &Self) {
        exchange_graphs(&source.replica, &self.replica, f.domain).await;
        let frames = crate::tests::stored_frames(
            &source.replica,
            "SELECT header,body FROM secure_operations ORDER BY rowid",
        )
        .await
        .into_iter()
        .filter(|frame| {
            self.partitions
                .iter()
                .any(|name| frame.scope().unwrap() == f.scope(name))
        })
        .collect();
        for status in self.replica.receive_all(frames).await {
            assert_ne!(status.unwrap(), ReceiveStatus::Rejected);
        }
        let (node, credentials) = {
            let inner = self
                .replica
                .inner
                .lock(crate::replica::Class::Background)
                .await;
            (
                inner.config.node.public_key(),
                inner.config.credentials.clone(),
            )
        };
        let tip = self.replica.followed_tip().await;
        source
            .replica
            .admit_peer(node, &credentials, tip)
            .await
            .unwrap();
        for request in self.replica.wanted_placements().await.unwrap() {
            let page = source
                .replica
                .placement_page(node, &credentials, request)
                .await
                .unwrap();
            self.replica
                .receive_placements(request, page)
                .await
                .unwrap();
        }
        self.replica.finalize_path(f.domain).await.unwrap();
    }
    async fn waits_for_a_verdict(&self, f: &Fixture) -> bool {
        self.replica
            .compaction_status(f.domain)
            .await
            .unwrap()
            .waiting
            .is_some_and(|waiting| waiting.starts_with(crate::replica::VERDICT_WAITS))
    }
    async fn write(&self, f: &Fixture, rows: &[(&str, &str, i64)], identity: u8) -> Commitment {
        let names: Vec<_> = rows.iter().map(|(name, ..)| *name).collect();
        let frames = insert(f, &self.replica, &names, rows, identity).await;
        let frame = frames
            .iter()
            .find(|frame| frame.scope().unwrap() == f.scope(names[0]))
            .unwrap();
        transaction(frame, [names[0].as_bytes()[0]; 32], f)
    }
}

#[tokio::test]
async fn devices_that_each_decide_a_part_finish_a_seal_without_a_full_holder() {
    let f = Fixture::build_class(false, PrivateKey::new(), "replayed");
    let root = rocky_platform::fs::Scratch::new().await;
    let full = Holder::open(&f, root.path(), &["A", "B", "C"]).await;
    follow_main(&f, &full.replica).await;
    let first = full.write(&f, &[("A", "a", 1), ("B", "b", 1)], 1).await;
    let second = full.write(&f, &[("B", "later", 1), ("C", "c", 1)], 2).await;
    crate::tests::seal_main(&full.replica, &f.publisher, f.domain).await;
    let decides_first = Holder::open(&f, root.path(), &["A", "B"]).await;
    let decides_second = Holder::open(&f, root.path(), &["B", "C"]).await;
    for holder in [&decides_first, &decides_second] {
        holder.pull(&f, &full).await;
        assert!(holder.waits_for_a_verdict(&f).await);
    }
    drop(full);
    decides_second.pull(&f, &decides_first).await;
    assert!(
        !decides_second.waits_for_a_verdict(&f).await,
        "the verdict on the first transaction lets it decide the second"
    );
    decides_first.pull(&f, &decides_second).await;
    assert!(!decides_first.waits_for_a_verdict(&f).await);
    for holder in [&decides_first, &decides_second] {
        for transaction in [first, second] {
            assert_eq!(
                holder
                    .replica
                    .transaction_outcome(transaction)
                    .await
                    .unwrap(),
                Some(TransactionOutcome::Applied { sealed: true })
            );
        }
    }
}
