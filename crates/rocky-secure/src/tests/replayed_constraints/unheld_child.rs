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

async fn subscribed_after_the_seals(
    c: &Constrained,
    root: &Path,
    source: &Device,
    tables: &[&str],
) -> Device {
    let device = c.open(&root.join("late.db")).await;
    device
        .replica
        .set_role(crate::RoleConfig {
            role: crate::ReplicaRole::Partial,
        })
        .await
        .unwrap();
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
    device.replica.finalize_path(c.domain).await.unwrap();
    for table in tables {
        device.replica.subscribe(c.scope(table)).await.unwrap();
    }
    device
}

#[tokio::test]
async fn a_device_states_nothing_for_a_table_it_has_not_finalized_at_that_seal() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let mut full = c.open(&root.path().join("full.db")).await;
    follow_main(&c, &full.replica).await;
    let team_and_order = [
        "INSERT INTO teams(name,cap,id) VALUES('red',2,#id)",
        "INSERT INTO orders(total,id) VALUES(0,#id)",
    ];
    full.commit(&c, &team_and_order).await.unwrap();
    let first = c.transaction(&full.fresh().await);
    seal_main(&full.replica, &c.publisher, c.domain).await;
    full.commit(&c, &team_and_order).await.unwrap();
    let second = c.transaction(&full.fresh().await);
    full.commit(
        &c,
        &["INSERT INTO ranges(lo,hi,width,id) VALUES(1,2,1,#id)"],
    )
    .await
    .unwrap();
    let witness = holding_only(&c, root.path(), &full, "teams").await;
    seal_main(&full.replica, &c.publisher, c.domain).await;
    let teams = frames_in(&c, &full, "teams").await;
    let mut unstated = teams.clone();
    unstated.extend(frames_in(&c, &full, "ranges").await);
    let late = subscribed_after_the_seals(&c, root.path(), &full, &["teams", "ranges"]).await;
    pull(&c, &full, &late, &unstated).await;
    pull(&c, &full, &witness, &teams).await;
    full.replica.finalize_path(c.domain).await.unwrap();
    let stated = frames_in(&c, &full, "teams").await;
    let at_the_first_seal: Vec<_> = stated
        .iter()
        .filter(|frame| {
            c.payload(frame)
                .verdicts()
                .is_some_and(|record| record.verdicts.contains_key(&first))
        })
        .cloned()
        .collect();
    let by_late: Vec<_> = frames_in(&c, &late, "teams")
        .await
        .into_iter()
        .filter(|frame| frame.operation_ref().unwrap().header.public_key == late.node.public_key())
        .collect();
    if !by_late.is_empty() {
        pull(&c, &late, &witness, &by_late).await;
    }
    pull(&c, &full, &witness, &at_the_first_seal).await;
    pull(&c, &full, &witness, &stated).await;
    assert_eq!(
        witness.replica.transaction_outcome(second).await.unwrap(),
        full.replica.transaction_outcome(second).await.unwrap(),
    );
}

#[tokio::test]
async fn a_late_table_is_not_decided_before_the_rows_of_its_linked_table_arrive() {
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
    let teams = frames_in(&c, holder, "teams").await;
    seal_main(&holder.replica, &c.publisher, c.domain).await;
    let late = subscribed_after_the_seals(&c, root.path(), holder, &["teams"]).await;
    pull(&c, holder, &late, &teams).await;
    late.replica.subscribe(c.scope("members")).await.unwrap();
    late.replica.finalize_path(c.domain).await.unwrap();
    holder.replica.finalize_path(c.domain).await.unwrap();
    for table in ["members", "teams"] {
        pull(&c, holder, &late, &frames_in(&c, holder, table).await).await;
    }
    assert_eq!(
        late.replica.transaction_outcome(transaction).await.unwrap(),
        holder
            .replica
            .transaction_outcome(transaction)
            .await
            .unwrap(),
    );
}
