use super::orphans::{bookmark, follow_main};
use super::records::{position, split_records};
use super::*;
use crate::TipStatement;
use rocky_core::RowApplication;
use rocky_credentials::{SEAL_FORMAT, SealAction, SealStatement, SignedSeal};

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_snapshot_keeps_the_row_from_before_the_first_transaction_replayed_on_it() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let (mut devices, ids, _) = devices(
        &c,
        root.path(),
        3,
        &["INSERT INTO teams(name,cap,id) VALUES('red',1,#id)"],
    )
    .await;
    let red = ids[0];
    follow_main(&c, &devices[2].replica).await;
    let tip = devices[2].replica.followed_tip().await;
    let seal = SignedSeal::sign(
        SealStatement {
            format: SEAL_FORMAT,
            scope: c.domain,
            tip,
            frontier: devices[2]
                .replica
                .seal_frontier(c.domain, false)
                .await
                .unwrap(),
            action: SealAction::Continue {
                schema: c.app().manifest().hash(),
            },
        },
        &c.publisher,
    )
    .unwrap();
    let next = seal.successor().unwrap().unwrap();
    let sealed_before_both_renames = [TipStatement::Seal(seal), bookmark(&c, Some(tip), next)];

    devices[0]
        .commit(
            &c,
            &[&format!(
                "UPDATE teams SET name=name||'-raised' WHERE id={red}"
            )],
        )
        .await
        .unwrap();
    let (mut raised, _) = split_records(&c, devices[0].fresh().await);
    let raised = raised.pop().unwrap();
    devices[1]
        .commit(
            &c,
            &[
                &format!("UPDATE teams SET name=name||'-joined' WHERE id={red}"),
                &format!("INSERT INTO members(team,email,id) VALUES({red},'p@example',#id)"),
            ],
        )
        .await
        .unwrap();
    let (joined, _) = split_records(&c, devices[1].fresh().await);
    let first = joined.iter().min_by_key(|frame| position(frame)).unwrap();
    let last = joined.iter().max_by_key(|frame| position(frame)).unwrap();
    assert_eq!(first.scope().unwrap(), c.scope("members"));
    assert_eq!(last.scope().unwrap(), c.scope("teams"));
    let clock = match position(&raised).1 < position(first).1 {
        true => position(last).0,
        false => position(first).0,
    };
    let between = restamped(&raised, &devices[0].node, clock);
    assert!(position(first) < position(&between) && position(&between) < position(last));

    let receiver = &devices[2];
    receiver.receive(std::slice::from_ref(&between)).await;
    receiver.receive(&joined).await;
    let teams = |rows: BTreeMap<String, Vec<Vec<SqlValue>>>| rows["teams"].clone();
    let both_renames = teams(receiver.rows(&c).await);
    assert_eq!(
        both_renames[0][0],
        SqlValue::Text("red-joined-raised".into()),
        "the joined transaction replays first, at its first member"
    );

    receiver
        .replica
        .publish_tip_statements(&sealed_before_both_renames)
        .await
        .unwrap();
    receiver.replica.compact(c.domain, 0).await.unwrap();
    assert_eq!(teams(receiver.rows(&c).await), both_renames);
    receiver.replica.audit(c.scope("teams")).await.expect(
        "the snapshot undoes the joined transaction's rename, which replay ordered first, last",
    );
    receiver
        .replica
        .rebuild_projection(c.scope("teams"))
        .await
        .unwrap();
    assert_eq!(teams(receiver.rows(&c).await), both_renames);
}
