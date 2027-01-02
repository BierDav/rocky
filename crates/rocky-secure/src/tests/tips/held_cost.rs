use super::*;
use crate::replica::lock::WorkUnit;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Line {
    Open,
    WonARace,
    LostASealToARevocation,
}

struct Read {
    records: u64,
    frames: u64,
    listed: u64,
    steps: u64,
}

async fn status_read(replica: &Replica, expected: usize) -> Read {
    let measurements = replica.lock_measurements();
    let steps_without_the_check =
        || crate::sqlite::steps() - crate::replica::STEPS_OF_THE_CHECK.get();
    let (before, steps) = (measurements.work_snapshot(), steps_without_the_check());
    assert_eq!(replica.held_changes().await.unwrap().len(), expected);
    let steps = steps_without_the_check() - steps;
    let after = measurements.work_snapshot();
    let spent = |unit: WorkUnit| {
        let unit = unit as usize;
        after[unit] - before[unit]
    };
    Read {
        records: spent(WorkUnit::HeldRefreshRecord),
        frames: spent(WorkUnit::HeldRefreshFrame),
        listed: spent(WorkUnit::HeldListingRow),
        steps,
    }
}

async fn with_kept_writes(line: Line, kept: u8, held: u8) -> (Fixture, Scratch, Replica) {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    main(&f, &replica).await;
    insert(&f, &replica, 0, "common").await;
    advance(&f, &replica).await;
    let tip = replica.followed_tip().await;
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
    let issued = SignedSeal::endorse(
        seal(&f, &replica).await.into_statement(),
        rocky_credentials::testing::lane_for(&issuer, &chain),
        &chain,
    )
    .unwrap();
    match line {
        Line::Open => {}
        Line::WonARace => {
            advance(&f, &replica).await;
            replica
                .receive_tip_statements(&[TipStatement::Seal(issued)])
                .await
                .unwrap();
        }
        Line::LostASealToARevocation => {
            let TipStatement::Bookmark(unsigned) =
                bookmark(&f, "main", Some(tip), issued.successor().unwrap())
            else {
                unreachable!()
            };
            let moved = SignedBookmarkMove::endorse(
                unsigned.into_statement(),
                rocky_credentials::testing::lane_for(&issuer, &chain),
                &chain,
            )
            .unwrap();
            replica
                .receive_tip_statements(&[
                    TipStatement::Seal(issued),
                    TipStatement::Bookmark(moved),
                ])
                .await
                .unwrap();
            assert_ne!(replica.followed_tip().await, tip);
            let writer = open(&f, &dir.path().join("writer.db"), &PrivateKey::new()).await;
            writer
                .receive_tip_statements(&replica.tip_statements(None, 32).await.unwrap())
                .await
                .unwrap();
            writer
                .follow_bookmark(f.public.domain, "main")
                .await
                .unwrap();
            for row in 0..held {
                let frame = insert(&f, &writer, 255 - row, "held").await;
                assert_eq!(
                    replica.receive(frame).await.unwrap(),
                    ReceiveStatus::Applied
                );
            }
            let revoked = crate::tests::revoking(
                &f.publisher,
                f.public.domain.app,
                &[issuer.public_key()],
                &[],
            );
            replica.learn_revocations(&revoked).await.unwrap();
            assert_eq!(replica.followed_tip().await, tip);
        }
    }
    for row in 1..=kept {
        insert(&f, &replica, row, "kept").await;
    }
    (f, dir, replica)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_new_seal_on_the_line_makes_no_status_read_walk_kept_writes_again() {
    let mut walked = Vec::new();
    for line in [Line::Open, Line::WonARace, Line::LostASealToARevocation] {
        for (kept, held) in [(30, 10), (60, 10), (120, 10), (30, 20), (30, 40)] {
            let held = if line == Line::LostASealToARevocation {
                held
            } else {
                0
            };
            let (f, _dir, replica) = with_kept_writes(line, kept, held).await;
            let first = status_read(&replica, usize::from(held)).await;
            let again = status_read(&replica, usize::from(held)).await;
            println!(
                "held-cost line={line:?} kept={kept} held={held} seals=0 first=[{} {} {} {}] again=[{} {} {} {}]",
                first.records,
                first.frames,
                first.listed,
                first.steps,
                again.records,
                again.frames,
                again.listed,
                again.steps,
            );
            let mut total = [0; 4];
            for seals in 1..=16 {
                advance(&f, &replica).await;
                let read = status_read(&replica, usize::from(held)).await;
                let spent = [read.records, read.frames, read.listed, read.steps];
                if spent != [0, 0, again.listed, again.steps] {
                    walked.push((line, kept, held, seals, spent));
                }
                for (sum, part) in
                    total
                        .iter_mut()
                        .zip([read.records, read.frames, read.listed, read.steps])
                {
                    *sum += part;
                }
                if [4, 8, 16].contains(&seals) {
                    println!(
                        "held-cost line={line:?} kept={kept} held={held} seals={seals} records={} frames={} listed={} steps={} last=[{} {} {} {}]",
                        total[0],
                        total[1],
                        total[2],
                        total[3],
                        read.records,
                        read.frames,
                        read.listed,
                        read.steps,
                    );
                }
            }
        }
    }
    assert!(walked.is_empty(), "{walked:?}");
}
