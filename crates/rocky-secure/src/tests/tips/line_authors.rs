use super::*;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_stale_mint_failure_does_not_hide_that_only_the_application_can_renew_an_expired_device()
{
    an_expired_device_names_the_application(false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unfinalized_seal_does_not_hide_that_only_the_application_can_renew_an_expired_device() {
    an_expired_device_names_the_application(true).await;
}

async fn an_expired_device_names_the_application(pending_seal: bool) {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (replica, _) = identity_replica(
        &f,
        &dir.path().join("expiring.db"),
        &PrivateKey::new(),
        &PrivateKey::new(),
    )
    .await;
    main(&f, &replica).await;
    if pending_seal {
        insert(&f, &replica, 1, "Sealed").await;
        advance(&f, &replica).await;
    }
    replica.lose_node_author().await;
    let failed = rocky_core::LineNodeFailure::Failed {
        error: "the vault refused the line signer".into(),
    };
    assert!(replica.record_line_node_failure(Some(failed)).await);
    let renewal = crate::BlockerKind::LineNode { failure: None };
    let domain = crate::domain_label(&f.public.domain);

    crate::CLOCK_SKEW.with(|skew| skew.set(PAST_DEVICE_EXPIRY_SECONDS));
    let listed = replica.blockers().await;
    let refused = replica
        .author(
            [2; 32],
            vec![change(f.public, 2, None, Some(f.app().name("Expired")))],
            vec![],
        )
        .await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));

    super::super::blockers::assert_named(
        &listed.unwrap(),
        &domain,
        |kind| *kind == renewal,
        crate::ClearsBy::Application,
    );
    let Err(Error::Blocked(blockers)) = refused else {
        panic!("an expired device's write names its blocker: {refused:?}")
    };
    super::super::blockers::assert_named(
        &blockers,
        &domain,
        |kind| *kind == renewal,
        crate::ClearsBy::Application,
    );
}

const PAST_DEVICE_EXPIRY_SECONDS: u64 = 302 * rocky_credentials::DAY;

pub(super) fn issuer_endorsed(f: &Fixture, statement: SealStatement) -> SignedSeal {
    let issuer = PrivateKey::new();
    let chain = CredentialChain(vec![
        Authority::owner_in(
            &f.publisher,
            rocky_credentials::DatabaseContext {
                publisher: f.publisher.public_key(),
                scope: f.public.domain,
            },
        )
        .unwrap()
        .issue_untrusted_issuer(issuer.public_key(), validity())
        .unwrap(),
    ]);
    SignedSeal::endorse(
        statement,
        rocky_credentials::testing::lane_for(&issuer, &chain),
        &chain,
    )
    .unwrap()
}

pub(super) fn moved_to(f: &Fixture, signed: &SignedSeal) -> Vec<TipStatement> {
    vec![
        TipStatement::Seal(signed.clone()),
        bookmark(
            f,
            "main",
            Some(signed.statement.tip),
            signed.successor().unwrap(),
        ),
    ]
}

struct LostRace {
    f: Fixture,
    dir: Scratch,
    loser_key: PrivateKey,
    winner: Replica,
    loser: Replica,
    common: EncryptedFrame,
    winner_write: EncryptedFrame,
    loser_write: EncryptedFrame,
    won: TipId,
}

async fn lose_a_plain_continue_race() -> LostRace {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new()];
    let a = open(&f, &dir.path().join("a.db"), &keys[0]).await;
    let b = open(&f, &dir.path().join("b.db"), &keys[1]).await;
    main(&f, &a).await;
    b.receive_tip_statements(&a.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    b.follow_bookmark(f.public.domain, "main").await.unwrap();
    let common = insert(&f, &a, 1, "Common").await;
    b.receive(common.clone()).await.unwrap();
    let statement = seal(&f, &a).await.into_statement();
    let seals = [
        issuer_endorsed(&f, statement.clone()),
        issuer_endorsed(&f, statement),
    ];
    a.receive_tip_statements(&moved_to(&f, &seals[0]))
        .await
        .unwrap();
    b.receive_tip_statements(&moved_to(&f, &seals[1]))
        .await
        .unwrap();
    let a_write = insert(&f, &a, 2, "A continuation").await;
    let b_write = insert(&f, &b, 3, "B continuation").await;
    a.receive_tip_statements(&moved_to(&f, &seals[1]))
        .await
        .unwrap();
    b.receive_tip_statements(&moved_to(&f, &seals[0]))
        .await
        .unwrap();
    a.receive(b_write.clone()).await.unwrap();
    b.receive(a_write.clone()).await.unwrap();
    let a_won = seals[0].id().unwrap() < seals[1].id().unwrap();
    let [a_key, b_key] = keys;
    let (winner, loser, loser_key, winner_write, loser_write) = if a_won {
        (a, b, b_key, a_write, b_write)
    } else {
        (b, a, a_key, b_write, a_write)
    };
    let won = winner.followed_tip().await;
    let lost = loser_write.operation().unwrap().header.extensions.tip;
    assert_ne!(won, lost);
    assert_eq!(loser.followed_tip().await, won);
    LostRace {
        f,
        dir,
        loser_key,
        winner,
        loser,
        common,
        winner_write,
        loser_write,
        won,
    }
}

impl LostRace {
    async fn rows(&self, replica: &Replica) -> BTreeMap<Commitment, RowFields> {
        replica.snapshot(self.f.public).await.unwrap().rows
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_node_that_lost_a_plain_continue_race_keeps_writing_on_the_winning_line() {
    let r = lose_a_plain_continue_race().await;
    let next = insert(&r.f, &r.loser, 4, "After the lost race").await;
    let (lost_write, continued) = (
        r.loser_write.operation().unwrap(),
        next.operation().unwrap(),
    );
    assert_eq!(continued.header.public_key, r.loser_key.public_key());
    assert_eq!(continued.header.extensions.tip, r.won);
    assert_eq!(
        continued.header.extensions.author_sequence,
        lost_write.header.extensions.author_sequence + 1
    );

    assert_eq!(
        r.winner.receive(next.clone()).await.unwrap(),
        ReceiveStatus::Applied
    );
    assert_eq!(r.rows(&r.winner).await, r.rows(&r.loser).await);
    assert_eq!(r.rows(&r.winner).await.len(), 4);
    let third = open(&r.f, &r.dir.path().join("third.db"), &PrivateKey::new()).await;
    third
        .receive_tip_statements(&r.winner.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    third
        .follow_bookmark(r.f.public.domain, "main")
        .await
        .unwrap();
    for frame in [
        next,
        r.winner_write.clone(),
        r.loser_write.clone(),
        r.common.clone(),
    ] {
        third.receive(frame).await.unwrap();
    }
    assert_eq!(
        r.rows(&third).await,
        r.rows(&r.winner).await,
        "the continuation waits for the losing write it follows and both land on the winner"
    );
    assert!(third.held_changes().await.unwrap().is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn seal_positions_per_author_stay_monotone_across_a_lost_continue_race() {
    let r = lose_a_plain_continue_race().await;
    let author = |frame: &EncryptedFrame| {
        let operation = frame.operation().unwrap();
        (
            operation
                .header
                .extensions
                .author(&operation.header.public_key)
                .unwrap(),
            operation.header.extensions.author_sequence,
        )
    };
    let next = insert(&r.f, &r.loser, 4, "After the lost race").await;
    r.winner.receive(next.clone()).await.unwrap();
    let (writer, continued) = author(&next);
    let mark = |frontier: &[AuthorMark]| {
        frontier
            .iter()
            .find(|mark| mark.author == writer)
            .map(|mark| mark.sequence)
    };
    let graph = r.winner.tip_graph(r.f.public.domain).await.unwrap();
    let won_with = mark(&graph.continuing(r.won).unwrap().unwrap().statement.advances);
    for replica in [&r.winner, &r.loser] {
        let frontier = replica
            .seal_frontier(r.f.public.domain, false)
            .await
            .unwrap();
        assert_eq!(mark(&frontier), Some(continued));
        assert!(won_with.is_none_or(|sealed| sealed < continued));
    }
    let sealed = advance(&r.f, &r.winner).await;
    r.loser.receive_tip_statements(&sealed).await.unwrap();
    let after = insert(&r.f, &r.loser, 5, "After the next seal").await;
    assert_eq!(author(&after), (writer, continued + 1));
    assert_eq!(
        r.winner.receive(after).await.unwrap(),
        ReceiveStatus::Applied
    );
    assert_eq!(r.rows(&r.winner).await, r.rows(&r.loser).await);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_conflicting_frame_at_a_continued_position_is_not_applied() {
    let r = lose_a_plain_continue_race().await;
    let next = insert(&r.f, &r.loser, 4, "After the lost race").await;
    let continued = next.operation().unwrap();
    r.winner.receive(next.clone()).await.unwrap();
    let before = r.rows(&r.winner).await;
    let forger = open(&r.f, &r.dir.path().join("forger.db"), &r.loser_key).await;
    forger
        .receive_tip_statements(&r.winner.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    forger
        .follow_bookmark(r.f.public.domain, "main")
        .await
        .unwrap();
    let mut forged = Vec::new();
    for row in 10..32 {
        let frame = insert(&r.f, &forger, row, "Forged with the same key").await;
        let reached = frame.operation().unwrap().header.extensions.author_sequence;
        forged.push(frame);
        if reached >= continued.header.extensions.author_sequence {
            break;
        }
    }
    let conflicting = forged.last().unwrap().operation().unwrap();
    assert_eq!(continued.header.public_key, conflicting.header.public_key);
    assert_eq!(
        continued.header.extensions.author_sequence,
        conflicting.header.extensions.author_sequence
    );
    assert_ne!(continued.hash, conflicting.hash);

    for frame in forged {
        assert!(!matches!(
            r.winner.receive(frame).await,
            Ok(ReceiveStatus::Applied)
        ));
    }
    assert_eq!(r.rows(&r.winner).await, before);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_node_whose_losing_tip_was_sealed_again_needs_a_new_line_node() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let winner = open(&f, &dir.path().join("winner.db"), &PrivateKey::new()).await;
    let loser = open(&f, &dir.path().join("loser.db"), &PrivateKey::new()).await;
    main(&f, &winner).await;
    loser
        .receive_tip_statements(&winner.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    loser
        .follow_bookmark(f.public.domain, "main")
        .await
        .unwrap();
    let common = insert(&f, &winner, 1, "Common").await;
    loser.receive(common).await.unwrap();
    let statement = seal(&f, &winner).await.into_statement();
    let mut seals = [
        issuer_endorsed(&f, statement.clone()),
        issuer_endorsed(&f, statement),
    ];
    seals.sort_by_key(|signed| signed.id().unwrap());
    let [winning, losing] = seals;
    winner
        .receive_tip_statements(&moved_to(&f, &winning))
        .await
        .unwrap();
    loser
        .receive_tip_statements(&moved_to(&f, &losing))
        .await
        .unwrap();
    let lost_write = insert(&f, &loser, 2, "On the losing tip").await;
    let lost = loser.followed_tip().await;
    let nested = issuer_endorsed(&f, seal(&f, &loser).await.into_statement());
    loser
        .receive_tip_statements(&moved_to(&f, &nested))
        .await
        .unwrap();
    let won_write = insert(&f, &winner, 3, "On the winning tip").await;
    winner
        .receive_tip_statements(&[moved_to(&f, &losing), moved_to(&f, &nested)].concat())
        .await
        .unwrap();
    loser
        .receive_tip_statements(&moved_to(&f, &winning))
        .await
        .unwrap();
    winner.receive(lost_write).await.unwrap();
    loser.receive(won_write).await.unwrap();
    let won = winning.successor().unwrap().unwrap();
    assert_eq!(loser.followed_tip().await, won);

    let graph = loser.tip_graph(f.public.domain).await.unwrap();
    assert!(!graph.rejoins_after_a_lost_continue_race(lost, won).unwrap());
    assert!(
        loser
            .author(
                [4; 32],
                vec![change(f.public, 4, None, Some(f.app().name("Must enroll")))],
                vec![]
            )
            .await
            .is_err(),
        "a nested race still needs a new line node"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_close_racing_a_continue_does_not_let_either_line_rejoin() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("close-race.db"), &PrivateKey::new()).await;
    main(&f, &replica).await;
    insert(&f, &replica, 1, "Common").await;
    let tip = replica.followed_tip().await;
    let continuing = seal(&f, &replica).await.into_statement();
    let closing = SealStatement {
        action: SealAction::Close,
        ..continuing.clone()
    };
    for (owner_continues, continued, closed) in [
        (
            true,
            seal(&f, &replica).await,
            issuer_endorsed(&f, closing.clone()),
        ),
        (
            false,
            issuer_endorsed(&f, continuing.clone()),
            SignedSeal::sign(closing.clone(), &f.publisher).unwrap(),
        ),
    ] {
        let (opened, mut statements) = branch(&f, &closed);
        statements.extend([
            TipStatement::Seal(continued.clone()),
            TipStatement::Seal(closed.clone()),
        ]);
        let scratch = open(
            &f,
            &dir.path().join(format!("close-race-{owner_continues}.db")),
            &PrivateKey::new(),
        )
        .await;
        scratch
            .receive_tip_statements(&replica.tip_statements(None, 32).await.unwrap())
            .await
            .unwrap();
        scratch.receive_tip_statements(&statements).await.unwrap();
        let graph = scratch.tip_graph(f.public.domain).await.unwrap();
        let continued_tip = continued.successor().unwrap().unwrap();
        assert_eq!(
            graph.seal(tip).unwrap().unwrap().id().unwrap(),
            if owner_continues {
                continued.id().unwrap()
            } else {
                closed.id().unwrap()
            }
        );
        for (lost, target) in [
            (continued_tip, opened),
            (continued_tip, tip),
            (opened, continued_tip),
        ] {
            assert!(
                !graph
                    .rejoins_after_a_lost_continue_race(lost, target)
                    .unwrap(),
                "a Close on either side of the race keeps the author from rejoining"
            );
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_expired_device_neither_finalizes_nor_compacts_until_renewed() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (replica, _) = identity_replica(
        &f,
        &dir.path().join("expiring.db"),
        &PrivateKey::new(),
        &PrivateKey::new(),
    )
    .await;
    main(&f, &replica).await;
    insert(&f, &replica, 1, "Sealed").await;
    let excluding = seal(&f, &replica).await;
    insert(&f, &replica, 2, "Excluded").await;
    let sealed = excluding.id().unwrap();
    replica
        .receive_tip_statements(&moved_to(&f, &excluding))
        .await
        .unwrap();
    let domain = f.public.domain;
    let operations = "SELECT header,body FROM secure_operations";
    let status = replica.compaction_status(domain).await.unwrap();
    let frames = stored_frames(&replica, operations).await.len();
    assert_eq!(status.finalized, None);

    crate::CLOCK_SKEW.with(|skew| skew.set(PAST_DEVICE_EXPIRY_SECONDS));
    let finalized = replica.finalize_path(domain).await;
    let compacted = replica.compact(domain, 0).await;
    let listed = replica.blockers().await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));

    assert!(finalized.is_err(), "{finalized:?}");
    assert!(compacted.is_err(), "{compacted:?}");
    assert_eq!(
        replica.compaction_status(domain).await.unwrap(),
        status,
        "an expired device commits no finalization or compaction"
    );
    assert_eq!(stored_frames(&replica, operations).await.len(), frames);
    super::super::blockers::assert_named(
        &listed.unwrap(),
        &crate::domain_label(&domain),
        |kind| *kind == crate::BlockerKind::LineNode { failure: None },
        crate::ClearsBy::Application,
    );

    replica.finalize_path(domain).await.unwrap();
    replica.compact(domain, 0).await.unwrap();
    let renewed = replica.compaction_status(domain).await.unwrap();
    assert_eq!(renewed.finalized, Some(sealed));
    assert_eq!(renewed.compacted, Some(sealed));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_device_expiring_after_the_compaction_marker_commits_still_reports_success() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (replica, _) = identity_replica(
        &f,
        &dir.path().join("expiring.db"),
        &PrivateKey::new(),
        &PrivateKey::new(),
    )
    .await;
    main(&f, &replica).await;
    insert(&f, &replica, 1, "Sealed").await;
    let excluding = seal(&f, &replica).await;
    insert(&f, &replica, 2, "Excluded").await;
    let sealed = excluding.id().unwrap();
    replica
        .receive_tip_statements(&moved_to(&f, &excluding))
        .await
        .unwrap();
    let domain = f.public.domain;
    replica.finalize_path(domain).await.unwrap();
    let before = replica.compaction_status(domain).await.unwrap();
    assert_eq!(before.finalized, Some(sealed));
    assert_eq!(before.compacted, None);

    replica
        .after_compaction_published(|| {
            crate::CLOCK_SKEW.with(|skew| skew.set(PAST_DEVICE_EXPIRY_SECONDS));
        })
        .await;
    let compacted = replica.compact(domain, 0).await;
    let expired_mid_run = crate::CLOCK_SKEW.with(|skew| skew.replace(0));

    assert_eq!(
        expired_mid_run, PAST_DEVICE_EXPIRY_SECONDS,
        "the device expired after the compaction marker committed"
    );
    let after = replica.compaction_status(domain).await.unwrap();
    let report = compacted.unwrap_or_else(|error| {
        panic!("the compaction marker committed ({after:?}), but the call returned {error:?}")
    });
    assert_eq!(after.compacted, Some(sealed));
    assert_eq!(report.compacted, Some(sealed));
    assert_eq!(
        report.waiting.as_deref(),
        Some(crate::replica::DEVICE_CREDENTIAL_EXPIRED)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_device_expiring_after_compaction_finalizes_a_seal_reports_it_and_waits_for_renewal() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (replica, _) = identity_replica(
        &f,
        &dir.path().join("expiring.db"),
        &PrivateKey::new(),
        &PrivateKey::new(),
    )
    .await;
    main(&f, &replica).await;
    insert(&f, &replica, 1, "Sealed").await;
    let excluding = seal(&f, &replica).await;
    insert(&f, &replica, 2, "Excluded").await;
    let sealed = excluding.id().unwrap();
    replica
        .receive_tip_statements(&moved_to(&f, &excluding))
        .await
        .unwrap();
    let domain = f.public.domain;
    let before = replica.compaction_status(domain).await.unwrap();
    assert_eq!(before.finalized, None);

    replica
        .after_seal_finalized(|| {
            crate::CLOCK_SKEW.with(|skew| skew.set(PAST_DEVICE_EXPIRY_SECONDS));
        })
        .await;
    let compacted = replica.compact(domain, 0).await;
    let expired_mid_run = crate::CLOCK_SKEW.with(|skew| skew.replace(0));

    assert_eq!(
        expired_mid_run, PAST_DEVICE_EXPIRY_SECONDS,
        "the device expired after compaction finalized the seal"
    );
    let after = replica.compaction_status(domain).await.unwrap();
    let report = compacted.unwrap_or_else(|error| {
        panic!("compaction committed finalization ({after:?}) and must report it, not {error:?}")
    });
    assert_eq!(after.finalized, Some(sealed));
    assert_eq!(report.finalized, Some(sealed));
    assert_eq!(after.compacted, None, "compaction waits for the renewal");
    assert_eq!(
        report.waiting.as_deref(),
        Some(crate::replica::DEVICE_CREDENTIAL_EXPIRED)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_device_expiring_after_the_first_finalized_seal_still_finalizes_the_path() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (replica, _) = identity_replica(
        &f,
        &dir.path().join("expiring.db"),
        &PrivateKey::new(),
        &PrivateKey::new(),
    )
    .await;
    main(&f, &replica).await;
    insert(&f, &replica, 1, "First").await;
    let first = seal(&f, &replica).await;
    insert(&f, &replica, 2, "Excluded first").await;
    let tip_1 = first.successor().unwrap().unwrap();
    let excluding = SignedSeal::sign(
        SealStatement {
            format: SEAL_FORMAT,
            scope: f.public.domain,
            tip: tip_1,
            advances: Vec::new(),
            abandoned: Vec::new(),
            action: SealAction::Continue {
                schema: f.app().definition().hash(),
            },
        },
        &f.publisher,
    )
    .unwrap();
    let newest = excluding.id().unwrap();
    let mut statements = moved_to(&f, &first);
    statements.extend(moved_to(&f, &excluding));
    replica.receive_tip_statements(&statements).await.unwrap();
    let domain = f.public.domain;
    assert_eq!(
        replica.compaction_status(domain).await.unwrap().finalized,
        None
    );

    replica
        .after_seal_finalized(|| {
            crate::CLOCK_SKEW.with(|skew| skew.set(PAST_DEVICE_EXPIRY_SECONDS));
        })
        .await;
    let finalized = replica.finalize_path(domain).await;
    let expired_mid_run = crate::CLOCK_SKEW.with(|skew| skew.replace(0));

    assert_eq!(
        expired_mid_run, PAST_DEVICE_EXPIRY_SECONDS,
        "the device expired after the first seal finalized"
    );
    let after = replica.compaction_status(domain).await.unwrap();
    assert!(
        finalized.is_ok(),
        "finalization committed a seal ({after:?}) and must report it, not {finalized:?}"
    );
    assert_eq!(after.finalized, Some(newest));
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_device_expiring_before_the_last_scope_compacts_does_not_advance_the_marker_past_it() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (replica, _) = identity_replica(
        &f,
        &dir.path().join("expiring.db"),
        &PrivateKey::new(),
        &PrivateKey::new(),
    )
    .await;
    main(&f, &replica).await;
    insert(&f, &replica, 1, "Sealed").await;
    let excluding = seal(&f, &replica).await;
    insert(&f, &replica, 2, "Excluded").await;
    let sealed = excluding.id().unwrap();
    replica
        .receive_tip_statements(&moved_to(&f, &excluding))
        .await
        .unwrap();
    let domain = f.public.domain;
    replica.finalize_path(domain).await.unwrap();
    let before = replica.compaction_status(domain).await.unwrap();
    assert_eq!(before.finalized, Some(sealed));
    assert_eq!(before.compacted, None);

    replica
        .before_scope_compacts(1, || {
            crate::CLOCK_SKEW.with(|skew| skew.set(PAST_DEVICE_EXPIRY_SECONDS));
        })
        .await;
    let compacted = replica.compact(domain, 0).await;
    let expired_mid_run = crate::CLOCK_SKEW.with(|skew| skew.replace(0));

    assert_eq!(
        expired_mid_run, PAST_DEVICE_EXPIRY_SECONDS,
        "the device expired before the held scope compacted"
    );
    let after = replica.compaction_status(domain).await.unwrap();
    let report = compacted.unwrap_or_else(|error| {
        panic!("compaction committed the first scope ({after:?}) and must report it, not {error:?}")
    });
    assert_eq!(
        after.compacted, None,
        "the marker must not pass the held scope that still needs its checkpoint"
    );
    assert_eq!(after.finalized, Some(sealed));
    assert_eq!(report.compacted, None);
    assert_eq!(
        report.waiting.as_deref(),
        Some(crate::replica::DEVICE_CREDENTIAL_EXPIRED)
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_each_losing_continuation_is_resolved_once_across_header_pages() {
    use rocky_credentials::testing::{measure_history, take_history_work};
    let mut measurements = Vec::new();
    for depth in [8, 16] {
        let f = Fixture::with_publisher(PrivateKey::from_bytes(&[71; 32]));
        let dir = Scratch::new().await;
        let winner = open(&f, &dir.path().join("won.db"), &PrivateKey::new()).await;
        let loser = open(&f, &dir.path().join("lost.db"), &PrivateKey::new()).await;
        let scope = f.public.domain;
        main(&f, &winner).await;
        main(&f, &loser).await;
        let winning = seal(&f, &winner).await;
        let losing = issuer_endorsed(&f, winning.statement.clone());
        let target = winning.successor().unwrap().unwrap();
        winner
            .receive_tip_statements(&moved_to(&f, &winning))
            .await
            .unwrap();
        let mut history = moved_to(&f, &losing);
        loser.receive_tip_statements(&history).await.unwrap();
        let mut frames = Vec::new();
        for row in 1..=depth {
            frames.push(insert(&f, &loser, row, "Lost").await);
            if row < depth {
                history.extend(advance(&f, &loser).await);
            }
        }
        winner.receive_tip_statements(&history).await.unwrap();
        assert_eq!(winner.followed_tip().await, target);
        let last = frames.last().unwrap().operation().unwrap();
        let writer = last
            .header
            .extensions
            .author(&last.header.public_key)
            .unwrap();
        let sequence = last.header.extensions.author_sequence;
        for frame in frames {
            winner.receive(frame).await.unwrap();
        }
        winner
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .reload_frontier_graphs()
            .await
            .unwrap();
        measure_history();
        HistoryCost::take();
        let cut = winner.seal_contents(scope, target, false).await.unwrap();
        let cost = HistoryCost::take();
        let work = take_history_work();
        println!(
            "history-r8 depth={depth} headers={} source={} target={}",
            cost.cut_headers, work.source_hops, cost.frame_hops
        );
        assert_eq!(cost.cut_headers, usize::from(depth));
        assert_eq!(
            cut.advances,
            vec![AuthorMark {
                author: writer,
                sequence
            }]
        );
        measurements.push((depth, work.source_hops, cost.frame_hops));
    }
    for (depth, source, target) in measurements {
        assert_eq!(source, usize::from(depth));
        assert_eq!(target, 1);
    }
}
