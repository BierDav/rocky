use super::*;

struct Pair {
    lineage: Lineage,
    _dir: Scratch,
    keys: [PrivateKey; 2],
    publisher: Replica,
    follower: Replica,
}

impl Pair {
    async fn new() -> Self {
        let lineage = Lineage::new();
        let dir = Scratch::new().await;
        let keys = [PrivateKey::new(), PrivateKey::new()];
        let publisher = open(&lineage, &dir, "publisher", &keys[0]).await;
        let follower = open(&lineage, &dir, "follower", &keys[1]).await;
        follow_main(&lineage, &publisher).await;
        sync(&lineage, &publisher, &follower, &keys[1]).await;
        follower
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
        follower
            .set_retention_policy(
                lineage.scope("items"),
                crate::RetentionPolicy {
                    copies: 1,
                    window: 0,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        Self {
            lineage,
            _dir: dir,
            keys,
            publisher,
            follower,
        }
    }
    fn items(&self) -> ResourceScope {
        self.lineage.scope("items")
    }
    async fn pull(&self) {
        sync(
            &self.lineage,
            &self.publisher,
            &self.follower,
            &self.keys[1],
        )
        .await;
    }
    async fn try_pull(&self) -> Result<(), Error> {
        let scope = self.items();
        let credentials = self.lineage.credentials(3, &self.keys[1]);
        self.publisher
            .admit_peer(
                self.keys[1].public_key(),
                &credentials,
                self.follower.followed_tip().await,
            )
            .await?;
        let mut after = None;
        loop {
            let frontier = self.follower.frontier(scope).await?;
            let page = self
                .publisher
                .range_page(
                    self.keys[1].public_key(),
                    &credentials,
                    &frontier,
                    after,
                    MAX_SECURE_FRAME,
                )
                .await?;
            for status in self.follower.receive_all(page.frames).await {
                status?;
            }
            after = page.next;
            if after.is_none() {
                return Ok(());
            }
        }
    }
    async fn publisher_holds_what_it_sent(&self) {
        let credentials = self.lineage.credentials(3, &self.keys[0]);
        self.follower
            .admit_peer(
                self.keys[0].public_key(),
                &credentials,
                self.publisher.followed_tip().await,
            )
            .await
            .unwrap();
        self.follower
            .acknowledge_frontier(
                self.keys[0].public_key(),
                &credentials,
                &self.publisher.frontier(self.items()).await.unwrap(),
            )
            .await
            .unwrap();
    }
    async fn half_full(&self) {
        let retained = self.retained_bytes().await;
        self.follower
            .set_retention_limits(crate::RetentionLimits {
                hard_bytes: (retained * 2) as usize,
                ..crate::RetentionLimits::default()
            })
            .await
            .unwrap();
    }
    async fn retained_bytes(&self) -> u64 {
        self.follower
            .checkpoint_status(self.items())
            .await
            .unwrap()
            .retained_bytes
    }
}

fn sole_copies(report: &crate::CompactReport) -> usize {
    report
        .blocked
        .iter()
        .filter(|(_, block)| matches!(block, PruneBlock::SoleCopy { .. }))
        .count()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_follower_near_its_cap_compacts_at_a_finalized_seal_and_prunes_once_a_peer_holds_the_history()
 {
    let pair = Pair::new().await;
    insert(&pair.publisher, "x", "kept").await;
    churn(&pair.publisher, RIVAL_CHURN, "c").await;
    let sealed = seal(&pair.lineage, &pair.publisher).await;
    pair.pull().await;
    let domain = pair.lineage.domain;

    pair.follower.finalize_path(domain).await.unwrap();
    let report = pair.follower.relieve_retention(domain).await.unwrap();
    assert_eq!(
        report.compacted, None,
        "far below its cap a follower keeps its history and serves no checkpoint of its own"
    );
    assert_eq!(report.pruned, 0);

    pair.half_full().await;
    let report = pair.follower.relieve_retention(domain).await.unwrap();
    assert_eq!(report.compacted, Some(sealed.id().unwrap()));
    assert_eq!(
        report.pruned, 0,
        "no peer is known to hold the history yet: {report:?}"
    );
    assert_eq!(sole_copies(&report), 1, "{report:?}");

    let before = pair.retained_bytes().await;
    pair.publisher_holds_what_it_sent().await;
    let report = pair.follower.relieve_retention(domain).await.unwrap();
    assert!(
        report.pruned > 0,
        "a blocked prune retries without a new seal: {report:?}"
    );
    assert!(report.blocked.is_empty(), "{report:?}");
    assert!(pair.retained_bytes().await < before);

    let report = pair.follower.relieve_retention(domain).await.unwrap();
    assert_eq!(report.pruned, 0);
    assert_eq!(report.compacted, Some(sealed.id().unwrap()));
    assert_eq!(titles(&pair.follower).await, titles(&pair.publisher).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_follower_at_its_retention_cap_syncs_again_after_pruning_behind_a_finalized_seal() {
    let pair = Pair::new().await;
    insert(&pair.publisher, "x", "kept").await;
    churn(&pair.publisher, RIVAL_CHURN, "c").await;
    seal(&pair.lineage, &pair.publisher).await;
    pair.pull().await;
    pair.follower
        .finalize_path(pair.lineage.domain)
        .await
        .unwrap();
    let full = pair.retained_bytes().await;
    pair.follower
        .set_retention_limits(crate::RetentionLimits {
            hard_bytes: full as usize,
            ..crate::RetentionLimits::default()
        })
        .await
        .unwrap();
    insert(&pair.publisher, "y", "after the seal").await;
    assert!(
        matches!(pair.try_pull().await, Err(Error::Backpressure)),
        "the follower is at its cap"
    );

    pair.publisher_holds_what_it_sent().await;
    let report = pair
        .follower
        .relieve_retention(pair.lineage.domain)
        .await
        .unwrap();
    assert!(report.pruned > 0, "{report:?}");
    pair.try_pull().await.unwrap();
    assert_eq!(titles(&pair.follower).await, titles(&pair.publisher).await);
    assert_eq!(
        titles(&pair.follower).await,
        vec![
            vec![text("x"), text("kept")],
            vec![text("y"), text("after the seal")]
        ]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_follower_whose_compacted_seal_loses_waits_for_its_rebootstrap_and_then_compacts_again() {
    let pair = Pair::new().await;
    let domain = pair.lineage.domain;
    let scope = pair.items();
    insert(&pair.publisher, "x", "kept").await;
    churn(&pair.publisher, RIVAL_CHURN, "c").await;
    insert(&pair.publisher, "y", "late").await;
    let sealed = rivalled_seal(&pair.lineage, &pair.publisher).await;
    pair.pull().await;
    pair.follower.finalize_path(domain).await.unwrap();
    pair.publisher_holds_what_it_sent().await;
    pair.half_full().await;
    let report = pair.follower.relieve_retention(domain).await.unwrap();
    assert_eq!(report.compacted, Some(sealed.id().unwrap()));
    assert!(report.pruned > 0, "{report:?}");

    let (winner, statements) = rival(&pair.lineage, &sealed);
    pair.publisher
        .receive_tip_statements(&statements)
        .await
        .unwrap();
    pair.follower
        .receive_tip_statements(&statements)
        .await
        .unwrap();
    let status = pair.follower.compaction_status(domain).await.unwrap();
    assert_eq!(status.rebootstrap, Some(sealed.id().unwrap()));

    let retained = pair.retained_bytes().await;
    let report = pair.follower.relieve_retention(domain).await.unwrap();
    assert!(
        report.waiting.is_some(),
        "a lost compaction is left to the rebootstrap: {report:?}"
    );
    assert_eq!(report.pruned, 0);
    assert_eq!(pair.retained_bytes().await, retained);

    let tags = pair.lineage.scope("tags");
    pair.follower.replay_at_seals(tags, false).await.unwrap();
    let keep_what_it_holds = true;
    pair.follower
        .replay_at_seals(scope, keep_what_it_holds)
        .await
        .unwrap();
    pair.pull().await;
    pair.follower.restored(scope).await.unwrap();
    assert!(pair.follower.finish_seal_rebootstrap(domain).await.unwrap());
    assert_eq!(
        pair.follower
            .compaction_status(domain)
            .await
            .unwrap()
            .rebootstrap,
        None
    );
    assert_eq!(titles(&pair.follower).await, titles(&pair.publisher).await);

    pair.follower.finalize_path(domain).await.unwrap();
    pair.half_full().await;
    let report = pair.follower.relieve_retention(domain).await.unwrap();
    assert_eq!(report.waiting, None, "{report:?}");
    assert_eq!(report.compacted, Some(winner.id().unwrap()));
    assert_eq!(titles(&pair.follower).await, titles(&pair.publisher).await);
}
