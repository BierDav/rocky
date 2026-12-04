use super::*;

async fn latest_own_frame(replica: &Replica) -> (p2panda_core::Hash, AuthorMark) {
    crate::tests::stored_frames(replica, "SELECT header,body FROM secure_operations")
        .await
        .into_iter()
        .map(|frame| {
            let header = frame.operation().unwrap().header;
            let mark = AuthorMark {
                author: header.extensions.author(&header.public_key).unwrap(),
                sequence: header.extensions.author_sequence,
            };
            (header.hash(), mark)
        })
        .max_by_key(|(_, mark)| mark.sequence)
        .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_device_seals_none_of_its_own_frames_that_still_wait_to_apply() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    follow_main(&lineage, &a).await;
    let scope = lineage.scope("items");
    insert(&a, "x", "kept").await;
    churn(&a, RIVAL_CHURN, "c").await;
    insert(&a, "y", "late").await;
    let lost = rivalled_seal(&lineage, &a).await;
    let (late, waiting) = latest_own_frame(&a).await;
    a.compact(lineage.domain, 0).await.unwrap();
    let (winner, statements) = rival(&lineage, &lost);
    assert!(
        winner.statement.frontier[0].sequence < waiting.sequence,
        "the winning seal leaves the late frame unsealed"
    );
    a.receive_tip_statements(&statements).await.unwrap();
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .poisoned
        .insert(late);
    a.replay_at_seals(lineage.scope("tags"), false)
        .await
        .unwrap();
    a.replay_at_seals(scope, true).await.unwrap();
    assert_eq!(
        scalar(
            &a,
            "SELECT count(*) FROM secure_operations WHERE status='pending'"
        )
        .await,
        1,
        "replaying the scope leaves the device's own late frame waiting to apply"
    );

    let own = seal(&lineage, &a).await;
    assert_eq!(
        own.statement.frontier,
        vec![AuthorMark {
            sequence: waiting.sequence - 1,
            ..waiting
        }],
        "a seal ends before a frame its sealer holds but has not applied"
    );
    a.finalize_path(lineage.domain).await.unwrap();
    let status = a.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(
        (status.finalized, status.waiting),
        (Some(own.id().unwrap()), None),
        "the sealer finalizes its own seal"
    );

    let through_waiting = publish_seal(
        &lineage,
        &a,
        sign_seal(&lineage, a.followed_tip().await, vec![waiting]),
    )
    .await;
    a.finalize_path(lineage.domain).await.unwrap();
    let status = a.compaction_status(lineage.domain).await.unwrap();
    assert_eq!(status.finalized, Some(own.id().unwrap()));
    assert_eq!(
        status.waiting,
        Some(format!(
            "missing frames of author {} from sequence {} through the frontier of seal {}",
            waiting.author,
            waiting.sequence,
            through_waiting
                .id()
                .unwrap()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )),
        "a seal over an unapplied frame still waits, naming the seal and the first missing sequence"
    );
}
