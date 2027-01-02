use super::*;

struct Pair {
    lineage: Lineage,
    _dir: Scratch,
    keys: [PrivateKey; 2],
    publisher: Replica,
    member: Replica,
}

impl Pair {
    async fn new() -> Self {
        let lineage = Lineage::new();
        let dir = Scratch::new().await;
        let keys = [PrivateKey::new(), PrivateKey::new()];
        let publisher = open(&lineage, &dir, "publisher", &keys[0]).await;
        let member = open(&lineage, &dir, "member", &keys[1]).await;
        follow_main(&lineage, &publisher).await;
        sync(&lineage, &publisher, &member, &keys[1]).await;
        member
            .follow_bookmark(lineage.domain, "main")
            .await
            .unwrap();
        let pair = Self {
            lineage,
            _dir: dir,
            keys,
            publisher,
            member,
        };
        pair.keep_a_window_of(0).await;
        pair
    }
    fn items(&self) -> ResourceScope {
        self.lineage.scope("items")
    }
    async fn pull(&self) {
        sync(&self.lineage, &self.publisher, &self.member, &self.keys[1]).await;
    }
    async fn try_pull(&self) -> Result<(), Error> {
        let scope = self.items();
        let credentials = self.lineage.credentials(3, &self.keys[1]);
        self.publisher
            .admit_peer(
                self.keys[1].public_key(),
                &credentials,
                self.member.followed_tip().await,
            )
            .await?;
        let mut after = None;
        loop {
            let frontier = self.member.frontier(scope).await?;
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
            for status in self.member.receive_all(page.frames).await {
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
        self.member
            .admit_peer(
                self.keys[0].public_key(),
                &credentials,
                self.publisher.followed_tip().await,
            )
            .await
            .unwrap();
        self.member
            .acknowledge_frontier(
                self.keys[0].public_key(),
                &credentials,
                &self.publisher.frontier(self.items()).await.unwrap(),
            )
            .await
            .unwrap();
    }
    async fn limit_member_to(&self, hard_bytes: u64) {
        self.member
            .set_retention_limits(crate::RetentionLimits {
                hard_bytes: usize::try_from(hard_bytes).unwrap(),
                ..crate::RetentionLimits::default()
            })
            .await
            .unwrap();
    }
    async fn half_full(&self) {
        self.limit_member_to(self.budgeted_bytes().await * 2).await;
    }
    async fn budgeted_bytes(&self) -> u64 {
        self.member.retention_usage().await.unwrap().budgeted_bytes
    }
    async fn relieve(&self) -> crate::CompactReport {
        self.member
            .relieve_history(self.lineage.domain, self.member.relief_requests().await)
            .await
            .unwrap()
    }
    async fn keep_a_window_of(&self, window: usize) {
        self.member
            .set_retention_policy(
                self.items(),
                crate::RetentionPolicy {
                    copies: 1,
                    window,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
    async fn write_and_seal(&self, prefix: &str) -> Commitment {
        churn(&self.publisher, RIVAL_CHURN, prefix).await;
        let sealed = seal(&self.lineage, &self.publisher).await.id().unwrap();
        self.pull().await;
        self.member
            .finalize_path(self.lineage.domain)
            .await
            .unwrap();
        sealed
    }
}

impl Pair {
    async fn tries_again(&self) -> (bool, crate::CompactReport) {
        let attempts = || self.member.lock_measurements().relief_attempts();
        let before = attempts();
        let domain = self.lineage.domain;
        let expected = self.member.relief_may_free_space(domain).await;
        let report = self.relieve().await;
        let tried = attempts() > before;
        assert!(expected.unwrap() || !tried, "the loop would not have woken");
        (tried, report)
    }
    async fn waits(&self) {
        let mut last = None;
        for _ in 0..3 {
            let (tried, report) = self.tries_again().await;
            if !tried {
                return;
            }
            last = Some(report);
        }
        panic!("relief never waits: {last:?}");
    }
    async fn holding_the_only_copy() -> Self {
        let pair = Self::new().await;
        pair.write_and_seal("c").await;
        pair.half_full().await;
        pair.waits().await;
        pair
    }
    async fn before_its_seal_is_final() -> Self {
        let pair = Self::new().await;
        churn(&pair.publisher, RIVAL_CHURN, "c").await;
        pair.pull().await;
        pair.publisher_holds_what_it_sent().await;
        insert(&pair.publisher, "x", "the member lacks it").await;
        seal(&pair.lineage, &pair.publisher).await;
        let statements = pair.publisher.tip_statements(None, 32).await.unwrap();
        pair.member
            .receive_tip_statements(&statements)
            .await
            .unwrap();
        pair.half_full().await;
        pair.waits().await;
        pair
    }
    async fn restart_member(self) -> Self {
        let limits = self.member.retention_limits().await;
        self.member.close().await;
        let member = open(&self.lineage, &self._dir, "member", &self.keys[1]).await;
        member.set_retention_limits(limits).await.unwrap();
        Self {
            lineage: self.lineage,
            _dir: self._dir,
            keys: self.keys,
            publisher: self.publisher,
            member,
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn relief_that_freed_nothing_waits_while_only_writes_arrive() {
    let pair = Pair::holding_the_only_copy().await;
    for number in 0..4 {
        insert(&pair.member, &format!("own {number}"), "write").await;
        assert!(!pair.tries_again().await.0, "after own write {number}");
        insert(&pair.publisher, &format!("other {number}"), "write").await;
        pair.pull().await;
        let (tried, report) = pair.tries_again().await;
        assert!(!tried, "after received write {number}");
        assert_eq!(sole_copies(&report), 1, "{report:?}");
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_acknowledgement_ends_the_wait_of_relief() {
    let pair = Pair::holding_the_only_copy().await;
    pair.publisher_holds_what_it_sent().await;
    let (tried, report) = pair.tries_again().await;
    assert!(tried && report.pruned > 0, "{report:?}");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_acknowledgement_that_names_nothing_new_leaves_relief_waiting() {
    let pair = Pair::holding_the_only_copy().await;
    let two_other_copies = crate::RetentionPolicy {
        copies: 2,
        ..Default::default()
    };
    pair.member
        .set_retention_policy(pair.items(), two_other_copies)
        .await
        .unwrap();
    pair.publisher_holds_what_it_sent().await;
    pair.waits().await;
    pair.publisher_holds_what_it_sent().await;
    assert!(!pair.tries_again().await.0);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_new_retention_policy_ends_the_wait_of_relief() {
    let pair = Pair::holding_the_only_copy().await;
    let no_other_copy = crate::RetentionPolicy {
        copies: 0,
        ..Default::default()
    };
    pair.member
        .set_retention_policy(pair.items(), no_other_copy)
        .await
        .unwrap();
    let (tried, report) = pair.tries_again().await;
    assert!(tried && report.pruned > 0, "{report:?}");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_new_limit_ends_the_wait_of_relief() {
    let pair = Pair::holding_the_only_copy().await;
    pair.limit_member_to(pair.budgeted_bytes().await).await;
    assert!(pair.tries_again().await.0);
    pair.waits().await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn refused_writes_leave_relief_waiting_until_it_can_free_space() {
    let pair = Pair::holding_the_only_copy().await;
    pair.limit_member_to(pair.budgeted_bytes().await).await;
    pair.waits().await;
    insert(&pair.publisher, "y", "past the limit").await;
    for _ in 0..3 {
        assert!(matches!(pair.try_pull().await, Err(Error::HistoryFull)));
        assert!(!pair.tries_again().await.0);
    }
    pair.publisher_holds_what_it_sent().await;
    let (tried, report) = pair.tries_again().await;
    assert!(tried && report.pruned > 0, "{report:?}");
    pair.try_pull().await.unwrap();
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_final_seal_ends_the_wait_of_relief() {
    let pair = Pair::before_its_seal_is_final().await;
    pair.pull().await;
    pair.member
        .finalize_path(pair.lineage.domain)
        .await
        .unwrap();
    let (tried, report) = pair.tries_again().await;
    assert!(tried && report.pruned > 0, "{report:?}");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_imported_base_ends_the_wait_of_relief() {
    let pair = Pair::before_its_seal_is_final().await;
    pair.publisher
        .compact(pair.lineage.domain, 0)
        .await
        .unwrap();
    import_checkpoint(
        &pair.lineage,
        &pair.publisher,
        &pair.member,
        &pair.keys[1],
        pair.items(),
    )
    .await;
    assert!(pair.tries_again().await.0);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn relief_tries_once_after_a_restart_and_then_waits_again() {
    let pair = Pair::holding_the_only_copy().await.restart_member().await;
    let (tried, report) = pair.tries_again().await;
    assert!(tried, "{report:?}");
    pair.waits().await;
    pair.publisher_holds_what_it_sent().await;
    let (tried, report) = pair.tries_again().await;
    assert!(tried && report.pruned > 0, "{report:?}");
}

fn sole_copies(report: &crate::CompactReport) -> usize {
    report
        .blocked
        .iter()
        .filter(|(_, block)| matches!(block, PruneBlock::SoleCopy { .. }))
        .count()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_member_half_full_compacts_at_a_finalized_seal_and_prunes_once_a_peer_holds_the_history()
{
    let pair = Pair::new().await;
    insert(&pair.publisher, "x", "kept").await;
    let sealed = pair.write_and_seal("c").await;

    let report = pair.relieve().await;
    assert_eq!(
        report.compacted, None,
        "far below its limit a member keeps its history and serves no checkpoint of its own"
    );
    assert_eq!(report.pruned, 0);

    pair.half_full().await;
    let report = pair.relieve().await;
    assert_eq!(report.compacted, Some(sealed));
    assert_eq!(
        report.pruned, 0,
        "no peer is known to hold the history yet: {report:?}"
    );
    assert_eq!(sole_copies(&report), 1, "{report:?}");

    let before = pair.budgeted_bytes().await;
    pair.publisher_holds_what_it_sent().await;
    let report = pair.relieve().await;
    assert!(
        report.pruned > 0,
        "a blocked prune retries without a new seal: {report:?}"
    );
    assert!(report.blocked.is_empty(), "{report:?}");
    let relieved = pair.budgeted_bytes().await;
    assert!(
        relieved * 2 <= before && relieved > 0,
        "relief keeps the newest history up to a quarter of the limit: {relieved} of {before}"
    );

    let report = pair.relieve().await;
    assert_eq!(report.pruned, 0);
    assert_eq!(report.compacted, Some(sealed));
    pair.member.audit(pair.items()).await.unwrap();
    assert_eq!(titles(&pair.member).await, titles(&pair.publisher).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_full_member_syncs_again_after_relief_prunes_behind_a_finalized_seal() {
    let pair = Pair::new().await;
    insert(&pair.publisher, "x", "kept").await;
    pair.write_and_seal("c").await;
    pair.limit_member_to(pair.budgeted_bytes().await).await;
    insert(&pair.publisher, "y", "after the seal").await;
    assert!(
        matches!(pair.try_pull().await, Err(Error::HistoryFull)),
        "the member is at its limit"
    );
    assert!(
        pair.member
            .retention_usage()
            .await
            .unwrap()
            .relief_requested
    );

    pair.publisher_holds_what_it_sent().await;
    let report = pair.relieve().await;
    assert!(report.pruned > 0, "{report:?}");
    assert!(
        !pair
            .member
            .retention_usage()
            .await
            .unwrap()
            .relief_requested
    );
    pair.try_pull().await.unwrap();
    assert_eq!(titles(&pair.member).await, titles(&pair.publisher).await);
    assert_eq!(
        titles(&pair.member).await,
        vec![
            vec![text("x"), text("kept")],
            vec![text("y"), text("after the seal")]
        ]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn relief_compacts_at_the_newest_seal_only_when_an_older_one_frees_too_little() {
    let pair = Pair::new().await;
    let older = pair.write_and_seal("a").await;
    insert(&pair.publisher, "x", "kept").await;
    let newest = seal(&pair.lineage, &pair.publisher).await.id().unwrap();
    pair.pull().await;
    pair.member
        .finalize_path(pair.lineage.domain)
        .await
        .unwrap();
    pair.publisher_holds_what_it_sent().await;
    pair.half_full().await;
    let report = pair.relieve().await;
    assert!(report.pruned > 0, "{report:?}");
    assert_eq!(
        (report.finalized, report.compacted),
        (Some(newest), Some(older)),
        "a rival of the newest seal costs the member no rebootstrap"
    );

    let grown = pair.write_and_seal("c").await;
    pair.publisher_holds_what_it_sent().await;
    pair.limit_member_to(pair.budgeted_bytes().await).await;
    let report = pair.relieve().await;
    assert_eq!(report.compacted, Some(grown), "{report:?}");
    pair.member.audit(pair.items()).await.unwrap();
    assert_eq!(titles(&pair.member).await, titles(&pair.publisher).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn relief_releases_the_retention_window_only_when_keeping_it_frees_too_little() {
    let pair = Pair::new().await;
    pair.write_and_seal("a").await;
    pair.publisher_holds_what_it_sent().await;
    pair.half_full().await;
    let operations = scalar(&pair.member, "SELECT count(*) FROM secure_applied").await;
    let window = usize::try_from(operations * 3 / 4).unwrap();
    pair.keep_a_window_of(window).await;
    pair.relieve().await;
    let kept = scalar(&pair.member, "SELECT count(*) FROM secure_applied").await;
    assert_eq!(
        kept,
        i64::try_from(window).unwrap(),
        "the window stays once pruning behind it leaves less than half the limit"
    );

    pair.half_full().await;
    let report = pair.relieve().await;
    assert!(
        report.pruned > 0,
        "a window that alone fills half the limit is released: {report:?}"
    );
    pair.member.audit(pair.items()).await.unwrap();
    assert_eq!(titles(&pair.member).await, titles(&pair.publisher).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_member_whose_compacted_seal_loses_waits_for_its_rebootstrap_and_then_compacts_again() {
    let pair = Pair::new().await;
    let domain = pair.lineage.domain;
    let scope = pair.items();
    insert(&pair.publisher, "x", "kept").await;
    churn(&pair.publisher, RIVAL_CHURN, "c").await;
    insert(&pair.publisher, "y", "late").await;
    let sealed = rivalled_seal(&pair.lineage, &pair.publisher).await;
    pair.pull().await;
    pair.member.finalize_path(domain).await.unwrap();
    pair.publisher_holds_what_it_sent().await;
    pair.half_full().await;
    let report = pair.relieve().await;
    assert_eq!(report.compacted, Some(sealed.id().unwrap()));
    assert!(report.pruned > 0, "{report:?}");

    let (winner, statements) = rival(&pair.lineage, &sealed);
    pair.publisher
        .receive_tip_statements(&statements)
        .await
        .unwrap();
    pair.member
        .receive_tip_statements(&statements)
        .await
        .unwrap();
    let status = pair.member.compaction_status(domain).await.unwrap();
    assert_eq!(status.rebootstrap, Some(sealed.id().unwrap()));

    let retained = pair.budgeted_bytes().await;
    let report = pair.relieve().await;
    assert!(
        report.waiting.is_some(),
        "a lost compaction is left to the rebootstrap: {report:?}"
    );
    assert_eq!(report.pruned, 0);
    assert_eq!(pair.budgeted_bytes().await, retained);

    let tags = pair.lineage.scope("tags");
    pair.member.replay_at_seals(tags, false).await.unwrap();
    let keep_what_it_holds = true;
    pair.member
        .replay_at_seals(scope, keep_what_it_holds)
        .await
        .unwrap();
    pair.pull().await;
    pair.member.restored(scope).await.unwrap();
    assert!(pair.member.finish_seal_rebootstrap(domain).await.unwrap());
    assert_eq!(
        pair.member
            .compaction_status(domain)
            .await
            .unwrap()
            .rebootstrap,
        None
    );
    assert_eq!(titles(&pair.member).await, titles(&pair.publisher).await);

    pair.member.finalize_path(domain).await.unwrap();
    pair.half_full().await;
    let report = pair.relieve().await;
    assert_eq!(report.waiting, None, "{report:?}");
    assert_eq!(report.compacted, Some(winner.id().unwrap()));
    assert_eq!(titles(&pair.member).await, titles(&pair.publisher).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn relief_at_an_older_seal_finishes_before_another_compaction_starts() {
    const LOCK_TURNS_A_COMPACTION_COULD_TAKE: usize = 64;
    let pair = Pair::new().await;
    let domain = pair.lineage.domain;
    for key in 0..Replica::BASE_TRANSITION_ROWS * 2 {
        insert(&pair.publisher, &format!("k{key:04}"), "sealed").await;
    }
    let older = pair.write_and_seal("a").await;
    let newest = pair.write_and_seal("b").await;
    pair.publisher_holds_what_it_sent().await;
    pair.half_full().await;

    let (reached, resume) = pair.member.pause_base_prepare().await;
    let relief = pair.relieve();
    let during_relief = async {
        reached.await.unwrap();
        let compaction = pair.member.compact(domain, 0);
        tokio::pin!(compaction);
        for _ in 0..LOCK_TURNS_A_COMPACTION_COULD_TAKE {
            let polled = std::future::poll_fn(|context| {
                std::task::Poll::Ready(compaction.as_mut().poll(context).is_pending())
            });
            assert!(polled.await, "the second compaction waits for the first");
            let preparing = select_blob(
                &pair.member,
                "SELECT DISTINCT seal FROM secure_base_transition",
            )
            .await;
            assert_eq!(
                preparing,
                vec![older],
                "a second compaction discards the progress of the first"
            );
            rocky_platform::task::yield_now().await;
        }
        resume.send(()).unwrap();
        compaction.await
    };
    let (_, report) = tokio::join!(relief, during_relief);
    assert_eq!(report.unwrap().compacted, Some(newest));
    pair.member.audit(pair.items()).await.unwrap();
    assert_eq!(titles(&pair.member).await, titles(&pair.publisher).await);
}

async fn select_blob(replica: &Replica, sql: &str) -> Vec<Commitment> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::rows(&inner.conn, sql)
        .await
        .unwrap()
        .iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Blob(seal)] => seal.as_slice().try_into().unwrap(),
            other => panic!("{other:?}"),
        })
        .collect()
}
