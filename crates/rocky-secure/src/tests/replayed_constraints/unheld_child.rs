use super::orphans::follow_main;
use super::*;

async fn frames_in(c: &Constrained, source: &Device, table: &str) -> Vec<EncryptedFrame> {
    let mut frames = stored_frames(
        &source.replica,
        "SELECT header,body FROM secure_operations ORDER BY rowid",
    )
    .await;
    frames.retain(|frame| frame.scope().unwrap() == c.scope(table));
    frames
}

async fn holding_only(c: &Constrained, root: &Path, source: &Device, table: &str) -> Device {
    let device = c.open(&root.join(format!("{table}.db"))).await;
    device
        .replica
        .set_role(crate::RoleConfig {
            role: crate::ReplicaRole::Partial,
        })
        .await
        .unwrap();
    device.replica.subscribe(c.scope(table)).await.unwrap();
    device
        .replica
        .receive_tip_statements(&source.replica.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    device
        .replica
        .follow_bookmark(c.domain, "main")
        .await
        .unwrap();
    device
}

async fn pull(c: &Constrained, source: &Device, target: &Device, frames: &[EncryptedFrame]) {
    target
        .replica
        .receive_tip_statements(&source.replica.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    target.receive(frames).await;
    let (node, credentials) = (target.node.public_key(), c.credentials(&target.node));
    source
        .replica
        .admit_peer(node, &credentials, target.replica.followed_tip().await)
        .await
        .unwrap();
    for request in target.replica.wanted_placements().await.unwrap() {
        let page = source
            .replica
            .placement_page(node, &credentials, request)
            .await
            .unwrap();
        target
            .replica
            .receive_placements(request, page)
            .await
            .unwrap();
    }
    target.replica.finalize_path(c.domain).await.unwrap();
}

#[tokio::test]
async fn a_device_that_holds_the_key_but_not_the_rows_of_a_linked_table_waits_for_a_verdict() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let (mut full, ids, _) = devices(
        &c,
        root.path(),
        2,
        &["INSERT INTO teams(name,cap,id) VALUES('red',2,#id)"],
    )
    .await;
    let team = ids[0];
    let member =
        |email: &str| format!("INSERT INTO members(team,email,id) VALUES({team},'{email}',#id)");
    full[0]
        .commit(&c, &[&member("one"), &member("two")])
        .await
        .unwrap();
    full[1]
        .commit(&c, &[&format!("UPDATE teams SET cap=1 WHERE id={team}")])
        .await
        .unwrap();
    let lowers_the_cap = full[1].fresh().await;
    let transaction = c.transaction(&lowers_the_cap);
    let holder = &full[0];
    holder.receive(&lowers_the_cap).await;
    follow_main(&c, &holder.replica).await;
    let partial = holding_only(&c, root.path(), holder, "teams").await;
    let before_the_verdict = frames_in(&c, holder, "teams").await;
    seal_main(&holder.replica, &c.publisher, c.domain).await;
    pull(&c, holder, &partial, &before_the_verdict).await;
    let waiting = partial
        .replica
        .compaction_status(c.domain)
        .await
        .unwrap()
        .waiting;
    assert!(
        waiting.is_some_and(|reason| reason.starts_with(crate::replica::VERDICT_WAITS)),
        "only a holder of the members knows that the team is already over the new cap"
    );
    holder.replica.finalize_path(c.domain).await.unwrap();
    pull(&c, holder, &partial, &frames_in(&c, holder, "teams").await).await;
    let decided = holder
        .replica
        .transaction_outcome(transaction)
        .await
        .unwrap();
    assert!(matches!(
        decided,
        Some(TransactionOutcome::Dropped { sealed: true, .. })
    ));
    assert_eq!(
        partial
            .replica
            .transaction_outcome(transaction)
            .await
            .unwrap(),
        decided
    );
}

#[tokio::test]
async fn a_device_without_a_linked_table_neither_checks_nor_drops_what_depends_on_it() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let (full, _, frames) = devices(
        &c,
        root.path(),
        1,
        &[
            INSERT_LINE_BEFORE_ITS_ORDER_UNDER_A_DEFERRED_KEY,
            "INSERT INTO orders(total,id) VALUES(5,#id)",
        ],
    )
    .await;
    let transaction = c.transaction(&frames);
    let holder = &full[0];
    follow_main(&c, &holder.replica).await;
    let partial = holding_only(&c, root.path(), holder, "orders").await;
    let orders = frames_in(&c, holder, "orders").await;
    pull(&c, holder, &partial, &orders).await;
    let outcome = async || {
        partial
            .replica
            .transaction_outcome(transaction)
            .await
            .unwrap()
    };
    assert_eq!(
        outcome().await,
        Some(TransactionOutcome::Applied { sealed: false }),
        "the total can't be checked without the lines"
    );
    seal_main(&holder.replica, &c.publisher, c.domain).await;
    holder.replica.finalize_path(c.domain).await.unwrap();
    pull(&c, holder, &partial, &frames_in(&c, holder, "orders").await).await;
    assert_eq!(
        outcome().await,
        Some(TransactionOutcome::Applied { sealed: true })
    );
    let inner = partial
        .replica
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    assert_eq!(
        crate::storage::rows(&inner.conn, "SELECT total FROM orders")
            .await
            .unwrap(),
        [[SqlValue::Integer(5)]]
    );
}
