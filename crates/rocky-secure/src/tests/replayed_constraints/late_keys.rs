use super::orphans::{bookmark, follow_main};
use super::*;
use crate::TipStatement;
use rocky_core::RowApplication;
use rocky_credentials::{AuthorMark, SEAL_FORMAT, SealAction, SealStatement, SignedSeal};

async fn install_key_of(c: &Constrained, device: &Device, table: &str) {
    let scope = c.scope(table);
    device
        .replica
        .install_key_epoch(KeyMaterial::new(scope, 1, c.key(scope)))
        .await
        .unwrap();
}

async fn seal_through(c: &Constrained, device: &Device, advances: Vec<AuthorMark>) {
    let tip = device.replica.followed_tip().await;
    let seal = SignedSeal::sign(
        SealStatement {
            format: SEAL_FORMAT,
            scope: c.domain,
            tip,
            advances,
            abandoned: Vec::new(),
            action: SealAction::Continue {
                schema: c.app().manifest().hash(),
            },
        },
        &c.publisher,
    )
    .unwrap();
    let id = seal.id().unwrap();
    let next = seal.successor().unwrap().unwrap();
    device
        .replica
        .publish_tip_statements(&[TipStatement::Seal(seal), bookmark(c, Some(tip), next)])
        .await
        .unwrap();
    device.replica.finalize_path(c.domain).await.unwrap();
    assert!(
        device
            .replica
            .finalized_through(c.domain, id)
            .await
            .unwrap()
    );
}

struct FullTeam {
    reader: Device,
    second: Vec<EncryptedFrame>,
    before_the_second: Vec<AuthorMark>,
}

async fn full_team(c: &Constrained, root: &Path) -> FullTeam {
    let (mut devices, ids, _) = devices(
        c,
        root,
        3,
        &["INSERT INTO teams(name,cap,id) VALUES('red',1,#id)"],
    )
    .await;
    let team = ids[0];
    let reader = devices.pop().unwrap();
    let mut added = Vec::new();
    for (device, email) in devices.iter_mut().zip(["one", "two"]) {
        device
            .commit(
                c,
                &[&format!(
                    "INSERT INTO members(team,email,id) VALUES({team},'{email}',#id)"
                )],
            )
            .await
            .unwrap();
        added.push(device.fresh().await);
    }
    let second = added.pop().unwrap();
    let first = added.pop().unwrap();
    let stamp = |frames: &[EncryptedFrame]| frames[0].operation_ref().unwrap().header.timestamp;
    assert!(stamp(&first) < stamp(&second));
    follow_main(c, &reader.replica).await;
    reader.receive(&first).await;
    let before_the_second = reader.replica.seal_frontier(c.domain, false).await.unwrap();
    FullTeam {
        reader,
        second,
        before_the_second,
    }
}

async fn assert_only_the_first_member_stays(
    c: &Constrained,
    reader: &Device,
    second: &[EncryptedFrame],
    sealed: bool,
) {
    assert_eq!(
        reader
            .replica
            .transaction_outcome(c.transaction(second))
            .await
            .unwrap(),
        Some(TransactionOutcome::Dropped {
            reason: DropReason::Constraint,
            sealed,
        })
    );
    assert_eq!(reader.rows(c).await["members"].len(), 1);
}

async fn reopen_with_the_cap_last(c: &Constrained, full: &FullTeam) {
    full.reader.replica.logout().await;
    full.reader.receive(&full.second).await;
    for table in ["members", "orders", "lines", "ranges", "teams"] {
        install_key_of(c, &full.reader, table).await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_key_returns_is_judged_again_behind_a_seal() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let full = full_team(&c, root.path()).await;
    reopen_with_the_cap_last(&c, &full).await;
    seal_through(&c, &full.reader, full.before_the_second.clone()).await;
    assert_only_the_first_member_stays(&c, &full.reader, &full.second, false).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_judged_before_a_linked_key_returns_is_judged_again_before_its_seal() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let full = full_team(&c, root.path()).await;
    reopen_with_the_cap_last(&c, &full).await;
    let through_the_second = full
        .reader
        .replica
        .seal_frontier(c.domain, false)
        .await
        .unwrap();
    seal_through(&c, &full.reader, through_the_second).await;
    assert_only_the_first_member_stays(&c, &full.reader, &full.second, true).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_own_write_is_refused_while_the_key_of_a_table_in_its_rule_is_missing() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let device = c.open(&root.path().join("device.db")).await;
    device.replica.logout().await;
    install_key_of(&c, &device, "orders").await;
    let session = device
        .replica
        .session([c.scope("orders")].into())
        .await
        .unwrap()
        .sql(SqlOptions::default())
        .await
        .unwrap();
    session.run("BEGIN", vec![]).await.unwrap();
    let id = Id(session.next_id("orders").await.unwrap());
    let refused = session
        .run(
            &format!("INSERT INTO orders(total,id) VALUES(5,{id})"),
            vec![],
        )
        .await;
    assert!(matches!(refused, Err(Error::Sql(SqlError::Denied))));
}
