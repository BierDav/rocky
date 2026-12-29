use super::*;

fn opened(
    t: &Typed,
    frame: &EncryptedFrame,
) -> (Vec<RowWrite>, Option<rocky_core::replay::Intent>) {
    let operation = frame.operation_ref().unwrap();
    let plaintext = crate::wire::Opened::open(
        &t.key(frame.scope().unwrap()).key,
        &operation.header.extensions,
        frame.body_bytes(),
    )
    .unwrap()
    .payload;
    let payload = crate::wire::RowPayload::decode_test(&plaintext, frame, &t.app()).unwrap();
    (payload.writes().to_vec(), payload.intent().cloned())
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn replayed_writes_commit_as_intents() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let node = PrivateKey::new();
    let alice = t
        .open(&dir.path().join("a.db"), &node, t.full(), &both)
        .await;
    let session = sql(&alice, &both).await;
    session.run("BEGIN IMMEDIATE", vec![]).await.unwrap();
    insert(&session, "INSERT INTO salaries VALUES('ann',10)", vec![])
        .await
        .unwrap();
    session
        .run(
            "UPDATE salaries SET amount=amount+? WHERE key=?",
            vec![SqlValue::Integer(5), text("ann")],
        )
        .await
        .unwrap();
    session.run("SAVEPOINT undo", vec![]).await.unwrap();
    session
        .run("UPDATE salaries SET amount=0", vec![])
        .await
        .unwrap();
    session.run("ROLLBACK TO undo", vec![]).await.unwrap();
    session.run("RELEASE undo", vec![]).await.unwrap();
    let frames = session
        .commit([1; 32])
        .await
        .unwrap()
        .committed
        .unwrap()
        .frames;
    assert_eq!(frames.len(), 1);

    assert_eq!(
        select(&session, "SELECT key,amount FROM salaries").await,
        vec![vec![text("ann"), SqlValue::Integer(15)]],
        "the author's execution is its local result"
    );
    let mut intents = Vec::new();
    for frame in &frames {
        let (writes, carried) = opened(&t, frame);
        assert_eq!(frame.scope().unwrap(), t.salaries);
        assert!(writes.is_empty());
        intents.push(carried.unwrap());
    }
    let [intent] = intents.as_slice() else {
        panic!("one intent frame");
    };
    assert!(intent.base.is_empty());
    let statements: Vec<_> = intent
        .statements
        .iter()
        .map(|statement| (statement.sql.as_str(), statement.params.clone()))
        .collect();
    assert_eq!(
        statements.len(),
        2,
        "a savepoint rolled back takes its statements out of the intent"
    );
    assert!(statements[0].0.starts_with("INSERT INTO salaries"));
    assert!(
        statements[1]
            .0
            .starts_with("UPDATE salaries SET amount = checked_add(amount, ?")
    );
    assert_eq!(statements[1].1, vec![SqlValue::Integer(5), text("ann")]);

    session.run("BEGIN", vec![]).await.unwrap();
    session
        .run(
            "UPDATE salaries SET amount=amount+1 WHERE key='ann'",
            vec![],
        )
        .await
        .unwrap();
    let latest = session
        .commit([2; 32])
        .await
        .unwrap()
        .committed
        .unwrap()
        .frames;
    let [latest] = latest.as_slice() else {
        panic!("one intent frame");
    };
    let header = |frame: &EncryptedFrame| frame.operation_ref().unwrap().header.clone();
    let first = header(
        frames
            .iter()
            .find(|frame| frame.scope().unwrap() == t.salaries)
            .unwrap(),
    );
    let (_, next) = opened(&t, latest);
    assert_eq!(
        next.unwrap().base,
        vec![rocky_core::replay::BaseMark {
            author: first.extensions.author(&first.public_key).unwrap(),
            sequence: first.extensions.author_sequence,
        }],
        "the next intent reads the first, so its base names the author's frame"
    );
    assert!(header(latest).timestamp > first.timestamp);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn nondeterministic_replayed_writes_are_refused_before_they_run() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let alice = t
        .open(
            &dir.path().join("a.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let session = sql(&alice, &both).await;
    insert(&session, "INSERT INTO salaries VALUES('ann',10)", vec![])
        .await
        .unwrap();
    for (refused, refusal) in [
        (
            "UPDATE salaries SET amount=random()",
            rocky_storage::partition_sql::IntentRefusal::Random("random".into()),
        ),
        (
            "UPDATE salaries SET amount=amount WHERE rowid=1",
            rocky_storage::partition_sql::IntentRefusal::RowId,
        ),
        (
            "WITH raise AS (SELECT 1 AS x) UPDATE salaries SET amount=amount+(SELECT x FROM raise)",
            rocky_storage::partition_sql::IntentRefusal::With,
        ),
    ] {
        assert_eq!(
            sql_error(session.run(refused, vec![]).await),
            SqlError::Refused(refusal),
            "{refused}"
        );
    }
    assert_eq!(
        select(&session, "SELECT amount FROM salaries").await,
        vec![vec![SqlValue::Integer(10)]]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_single_row_intent_authors_within_its_statement_budget() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let alice = t
        .open(
            &dir.path().join("a.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let session = sql(&alice, &both).await;
    insert(&session, "INSERT INTO salaries VALUES('ann',10)", vec![])
        .await
        .unwrap();
    let count = |sql: &'static str| {
        let session = &session;
        async move {
            let before = crate::sqlite::statements();
            crate::sqlite::trace_statements(true);
            session.run(sql, vec![]).await.unwrap();
            let trace = crate::sqlite::trace_statements(false);
            if std::env::var_os("ROCKY_TRACE_AUTHOR").is_some() {
                for statement in &trace {
                    println!("SQL {statement}");
                }
            }
            let total = crate::sqlite::statements() - before;
            let begin = trace
                .iter()
                .position(|sql| sql.starts_with("BEGIN"))
                .unwrap();
            let commit = trace.iter().position(|sql| sql == "COMMIT").unwrap();
            let transaction_without_surrounding_session_admission = commit - begin + 1;
            (total, transaction_without_surrounding_session_admission)
        }
    };
    let replayed = count("UPDATE salaries SET amount=amount+1 WHERE key='ann'").await;
    println!("P4 author_statements total/transaction replayed={replayed:?}");
    assert!(
        replayed.1 <= REPLAYED_AUTHOR_TRANSACTION_STATEMENTS,
        "{replayed:?} statements"
    );
}

const REPLAYED_AUTHOR_TRANSACTION_STATEMENTS: usize = 44;

async fn raise(session: &SecureSql<TypedRows>, by: i64) -> EncryptedFrame {
    let [frame] = session
        .run(
            "UPDATE salaries SET amount=amount+? WHERE key='ann'",
            vec![SqlValue::Integer(by)],
        )
        .await
        .unwrap()
        .committed
        .unwrap()
        .frames
        .try_into()
        .unwrap();
    frame
}

async fn amounts(
    replica: &EncryptedReplica<TypedRows>,
    both: &[ResourceScope],
) -> Vec<Vec<SqlValue>> {
    select(
        &sql(replica, both).await,
        "SELECT key,amount FROM salaries ORDER BY key",
    )
    .await
}

async fn outcomes(replica: &EncryptedReplica<TypedRows>) -> Vec<Option<String>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    collect_rows(
        inner
            .conn
            .query(
                "SELECT dropped FROM secure_replayed ORDER BY clock,author,sequence",
                (),
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap()
    .into_iter()
    .map(|row| match &row[0] {
        SqlValue::Text(reason) => Some(reason.clone()),
        _ => None,
    })
    .collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn concurrent_increments_replay_in_order_and_both_apply() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let open = |name: &'static str| {
        let (t, dir) = (&t, &dir);
        async move {
            t.open(&dir.path().join(name), &PrivateKey::new(), t.full(), &both)
                .await
        }
    };
    let (alice, bob, carol) = (open("a.db").await, open("b.db").await, open("c.db").await);
    let [created] = insert(
        &sql(&alice, &both).await,
        "INSERT INTO salaries VALUES('ann',10)",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap()
    .frames
    .try_into()
    .unwrap();
    assert_eq!(
        bob.receive(created.clone()).await.unwrap(),
        ReceiveStatus::Applied
    );
    let first = raise(&sql(&alice, &both).await, 1).await;
    let second = raise(&sql(&bob, &both).await, 1).await;
    assert!(replay_stamp(&first) < replay_stamp(&second));
    let ann = |amount| vec![vec![text("ann"), SqlValue::Integer(amount)]];
    for frame in [created, first.clone(), second.clone()] {
        assert_eq!(carol.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    }
    assert_eq!(
        amounts(&carol, &both).await,
        ann(12),
        "both raises apply although neither author saw the other"
    );
    assert_eq!(alice.receive(second).await.unwrap(), ReceiveStatus::Applied);
    assert_eq!(amounts(&alice, &both).await, ann(12));
    assert_eq!(bob.receive(first).await.unwrap(), ReceiveStatus::Applied);
    assert_eq!(
        amounts(&bob, &both).await,
        ann(12),
        "Bob's already applied later raise rewinds, the earlier one applies and his redoes on top"
    );
    for replica in [&alice, &bob, &carol] {
        assert_eq!(outcomes(replica).await, vec![None, None, None]);
        assert_eq!(undo_records(replica).await, 3);
    }
}

async fn undo_records(replica: &EncryptedReplica<TypedRows>) -> i64 {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let rows = collect_rows(
        inner
            .conn
            .query(
                "SELECT COUNT(*) FROM secure_replayed WHERE undo IS NOT NULL",
                (),
            )
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    match rows[0][0] {
        SqlValue::Integer(count) => count,
        _ => unreachable!(),
    }
}

async fn row_records(replica: &EncryptedReplica<TypedRows>) -> i64 {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    let rows = collect_rows(
        inner
            .conn
            .query("SELECT COUNT(*) FROM secure_row_records", ())
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    match rows[0][0] {
        SqlValue::Integer(count) => count,
        _ => unreachable!(),
    }
}

async fn create(
    replica: &EncryptedReplica<TypedRows>,
    both: &[ResourceScope],
    amount: i64,
) -> EncryptedFrame {
    let frames = insert(
        &sql(replica, both).await,
        &format!("INSERT INTO salaries VALUES('ann',{amount})"),
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap()
    .frames;
    frames.into_iter().next().unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_earlier_arrival_rewinds_and_redo_reevaluates_later_outcomes() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let open = |name: &'static str| {
        let (t, dir) = (&t, &dir);
        async move {
            t.open(&dir.path().join(name), &PrivateKey::new(), t.full(), &both)
                .await
        }
    };
    let (alice, bob, carol) = (open("a.db").await, open("b.db").await, open("c.db").await);
    let earlier = create(&alice, &both, 10).await;
    let later = create(&bob, &both, 20).await;
    let raised = raise(&sql(&bob, &both).await, 5).await;
    assert!(replay_stamp(&earlier) < replay_stamp(&later));
    assert_eq!(
        amounts(&bob, &both).await,
        vec![vec![text("ann"), SqlValue::Integer(25)]],
        "Bob raises the row he created"
    );
    assert_eq!(
        bob.receive(earlier.clone()).await.unwrap(),
        ReceiveStatus::Applied
    );
    let ann = |amount| vec![vec![text("ann"), SqlValue::Integer(amount)]];
    assert_eq!(
        amounts(&bob, &both).await,
        ann(15),
        "once Alice's earlier create arrives, Bob's raise replays on her row"
    );
    assert_eq!(
        outcomes(&bob).await,
        vec![None, Some("constraint".into()), None],
        "Bob's own create now fails its key and drops"
    );
    assert_eq!(
        undo_records(&bob).await,
        2,
        "a dropped member keeps no undo"
    );
    for frame in [later, raised, earlier] {
        assert_eq!(carol.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    }
    assert_eq!(amounts(&carol, &both).await, ann(15));
    assert_eq!(
        outcomes(&carol).await,
        outcomes(&bob).await,
        "Carol, receiving in the opposite order, agrees"
    );
}

const PAST_AUTHOR_EXPIRY_SECONDS: u64 = 7200;

async fn rewinds_past_an_expired_author(
    t: &Typed,
    dir: &Scratch,
    alice: EncryptedReplica<TypedRows>,
) {
    let both = [t.items, t.salaries];
    let open = |name: &'static str| async move {
        t.open(&dir.path().join(name), &PrivateKey::new(), t.full(), &both)
            .await
    };
    let (bob, carol, erin, frank) = (
        open("b.db").await,
        open("c.db").await,
        open("e.db").await,
        open("f.db").await,
    );
    let [earlier] = insert(
        &sql(&bob, &both).await,
        "INSERT INTO salaries VALUES('bob',20)",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap()
    .frames
    .try_into()
    .unwrap();
    let alices = create(&alice, &both, 10).await;
    assert!(replay_stamp(&earlier) < replay_stamp(&alices));
    for frame in [earlier.clone(), alices.clone()] {
        assert_eq!(erin.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    }
    assert_eq!(
        carol.receive(alices.clone()).await.unwrap(),
        ReceiveStatus::Applied,
        "Carol applies Alice's frame while Alice's chain is current"
    );

    CLOCK_SKEW.with(|skew| skew.set(PAST_AUTHOR_EXPIRY_SECONDS));
    let received = carol.receive(earlier.clone()).await;
    let after_expiry = frank.receive(alices.clone()).await;
    let (carol_rows, erin_rows) = (amounts(&carol, &both).await, amounts(&erin, &both).await);
    let (carol_outcomes, erin_outcomes) = (outcomes(&carol).await, outcomes(&erin).await);
    let frank_rows = amounts(&frank, &both).await;
    CLOCK_SKEW.with(|skew| skew.set(0));

    assert_eq!(received.unwrap(), ReceiveStatus::Applied);
    assert_eq!(
        carol_outcomes,
        vec![None, None],
        "Bob's earlier frame rewinds Carol, and Alice's frame stays admitted in the redo"
    );
    assert_eq!(
        carol_rows,
        vec![
            vec![text("ann"), SqlValue::Integer(10)],
            vec![text("bob"), SqlValue::Integer(20)],
        ]
    );
    assert_eq!(
        (carol_rows, carol_outcomes),
        (erin_rows, erin_outcomes),
        "Carol converges with Erin, who applied both frames before Alice's chain ended"
    );
    assert!(
        !matches!(after_expiry, Ok(ReceiveStatus::Applied)),
        "a replica that first sees Alice's frame after her chain ended refuses it: \
         {after_expiry:?}"
    );
    assert!(frank_rows.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rewind_after_its_authors_credential_expired_keeps_an_applied_frame() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let node = PrivateKey::new();
    let alice = t
        .open(&dir.path().join("a.db"), &node, t.full(), &both)
        .await;
    alice
        .renew_credentials(t.credentials_until(&node, t.full(), now().unwrap() + 3600))
        .await
        .unwrap();
    rewinds_past_an_expired_author(&t, &dir, alice).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_ends_rewinds_and_makes_drops_final() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let open = |name: &'static str| {
        let (t, dir) = (&t, &dir);
        async move {
            t.open(&dir.path().join(name), &PrivateKey::new(), t.full(), &both)
                .await
        }
    };
    let (alice, bob, carol) = (open("a.db").await, open("b.db").await, open("c.db").await);
    let earlier = create(&alice, &both, 10).await;
    let later = create(&bob, &both, 20).await;
    let raised = raise(&sql(&alice, &both).await, 1).await;
    for frame in [earlier.clone(), later.clone()] {
        assert_eq!(carol.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    }
    crate::tests::seal_main(&carol, &t.publisher, t.domain).await;
    carol.finalize_path(t.domain).await.unwrap();
    assert_eq!(
        undo_records(&carol).await,
        0,
        "a seal finalizes everything Carol applied so far"
    );
    use rocky_core::replay::{DropReason, TransactionOutcome};
    assert_eq!(
        carol
            .transaction_outcome(transaction(&t, &later))
            .await
            .unwrap(),
        Some(TransactionOutcome::Dropped {
            reason: DropReason::Constraint,
            sealed: true,
        })
    );
    assert_eq!(carol.receive(raised).await.unwrap(), ReceiveStatus::Applied);
    assert_eq!(
        amounts(&carol, &both).await,
        vec![vec![text("ann"), SqlValue::Integer(11)]],
        "Alice's raise orders before nothing unsealed and applies on top"
    );
    assert_eq!(undo_records(&carol).await, 1);
}

fn transaction(t: &Typed, frame: &EncryptedFrame) -> rocky_core::Commitment {
    crate::wire::RowPayload::decode_test(
        &crate::wire::Opened::open(
            &t.key(frame.scope().unwrap()).key,
            &frame.operation_ref().unwrap().header.extensions,
            frame.body_bytes(),
        )
        .unwrap()
        .payload,
        frame,
        &t.app(),
    )
    .unwrap()
    .membership()
    .unwrap()
    .transaction
}

fn replay_stamp(frame: &EncryptedFrame) -> (u64, rocky_core::WriterId, u64) {
    let header = &frame.operation_ref().unwrap().header;
    (
        header.timestamp,
        header.extensions.author(&header.public_key).unwrap(),
        header.extensions.author_sequence,
    )
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_failing_replay_drops_its_transaction_and_the_log_continues() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let alice = t
        .open(
            &dir.path().join("a.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let bob = t
        .open(
            &dir.path().join("b.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let carol = t
        .open(
            &dir.path().join("c.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let earlier = create(&alice, &both, 10).await;
    let later = create(&bob, &both, 20).await;
    let after = raise(&sql(&bob, &both).await, 5).await;
    for frame in [earlier.clone(), later.clone(), after] {
        assert_eq!(carol.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    }
    assert_eq!(
        amounts(&carol, &both).await,
        vec![vec![text("ann"), SqlValue::Integer(15)]],
        "Bob's raise replays on Alice's row: a drop is not a tombstone"
    );
    assert_eq!(
        outcomes(&carol).await,
        vec![None, Some("constraint".into()), None],
        "the later create of the same key fails its primary key"
    );
    let transaction = |frame| transaction(&t, frame);
    use rocky_core::replay::{DropReason, TransactionOutcome};
    assert_eq!(
        carol
            .transaction_outcome(transaction(&earlier))
            .await
            .unwrap(),
        Some(TransactionOutcome::Applied { sealed: false })
    );
    assert_eq!(
        carol
            .transaction_outcome(transaction(&later))
            .await
            .unwrap(),
        Some(TransactionOutcome::Dropped {
            reason: DropReason::Constraint,
            sealed: false,
        })
    );
    assert_eq!(
        bob.transaction_outcome(transaction(&later)).await.unwrap(),
        Some(TransactionOutcome::Applied { sealed: false }),
        "Bob's own replay applied the transaction Carol's ordering dropped"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn replayed_effects_outside_the_authors_grants_drop_as_admission() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let alice = t
        .open(
            &dir.path().join("a.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let may_insert_but_not_change_salaries = grant(
        t.salaries,
        &[Right::Read, Right::Insert, Right::Custody],
        &t.every_field("salaries"),
    );
    let bob = t
        .open(
            &dir.path().join("b.db"),
            &PrivateKey::new(),
            vec![
                t.writer(t.items, "items"),
                may_insert_but_not_change_salaries,
            ],
            &both,
        )
        .await;
    let [created] = insert(
        &sql(&alice, &both).await,
        "INSERT INTO salaries VALUES('ann',10)",
        vec![],
    )
    .await
    .unwrap()
    .committed
    .unwrap()
    .frames
    .try_into()
    .unwrap();
    assert_eq!(bob.receive(created).await.unwrap(), ReceiveStatus::Applied);
    let raise = "UPDATE salaries SET amount=amount+1 WHERE key='ann'";
    assert!(
        matches!(
            sql(&bob, &both).await.run(raise, vec![]).await,
            Err(Error::Sql(SqlError::Denied))
        ),
        "the author's statement is refused for a right its grants never hold"
    );
    skip_the_authors_replayed_admission_check(&bob).await;
    let rows = sql(&bob, &both).await.run(raise, vec![]).await.unwrap();
    let [frame] = rows.committed.unwrap().frames.try_into().unwrap();
    assert_eq!(alice.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    assert_eq!(
        amounts(&alice, &both).await,
        vec![vec![text("ann"), SqlValue::Integer(10)]]
    );
    assert_eq!(
        outcomes(&alice).await,
        vec![None, Some("admission".into())],
        "an author that skips the admission check still cannot change other replicas"
    );
}

async fn skip_the_authors_replayed_admission_check(replica: &EncryptedReplica<TypedRows>) {
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .unchecked_replayed_admission = true;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn commits_after_a_replay_still_reach_the_flusher() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let open = |name: &'static str| {
        let (t, dir) = (&t, &dir);
        async move {
            t.open(&dir.path().join(name), &PrivateKey::new(), t.full(), &both)
                .await
        }
    };
    let (alice, bob) = (open("a.db").await, open("b.db").await);
    let created = create(&bob, &both, 10).await;
    let raised = raise(&sql(&bob, &both).await, 1).await;
    for frame in [created, raised] {
        let (before, _, flushes) = alice.watermark().await;
        assert_eq!(alice.receive(frame).await.unwrap(), ReceiveStatus::Applied);
        let (commit, _, _) = alice.watermark().await;
        assert!(commit > before, "a replayed commit was not counted");
        assert!(alice.flush().await.unwrap() >= commit);
        assert!(alice.watermark().await.2 > flushes);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_single_row_intent_receives_within_its_statement_budget() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let alice = t
        .open(
            &dir.path().join("a.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let bob = t
        .open(
            &dir.path().join("b.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let session = sql(&alice, &both).await;
    let [created] = insert(&session, "INSERT INTO salaries VALUES('ann',10)", vec![])
        .await
        .unwrap()
        .committed
        .unwrap()
        .frames
        .try_into()
        .unwrap();
    bob.receive(created).await.unwrap();
    let count = |frame: EncryptedFrame| {
        let bob = &bob;
        async move {
            let before = crate::sqlite::statements();
            crate::sqlite::trace_statements(true);
            assert_eq!(bob.receive(frame).await.unwrap(), ReceiveStatus::Applied);
            let trace = crate::sqlite::trace_statements(false);
            if std::env::var_os("ROCKY_TRACE_RECEIVE").is_some() {
                for statement in &trace {
                    println!("SQL {statement}");
                }
            }
            let at = |sql: &str| trace.iter().position(|traced| traced == sql).unwrap();
            let whole_call = crate::sqlite::statements() - before;
            let received_frames_own_application =
                at("RELEASE received_application") - at("SAVEPOINT received_application") + 1;
            (whole_call, received_frames_own_application)
        }
    };
    let replayed = count(raise(&session, 1).await).await;
    println!("P4 receive_statements total/application replayed={replayed:?}");
    assert!(replayed.1 <= 45, "{replayed:?} statements");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_thirty_two_row_intent_receives_within_its_statements_per_row() {
    const ROWS: usize = 32;
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let alice = t
        .open(
            &dir.path().join("a.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let bob = t
        .open(
            &dir.path().join("b.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let session = sql(&alice, &both).await;
    session.run("BEGIN", vec![]).await.unwrap();
    for row in 0..ROWS {
        insert(
            &session,
            "INSERT INTO salaries VALUES(?,0)",
            vec![text(&format!("k{row:02}"))],
        )
        .await
        .unwrap();
    }
    let [created] = session
        .commit([1; 32])
        .await
        .unwrap()
        .committed
        .unwrap()
        .frames
        .try_into()
        .unwrap();
    assert_eq!(bob.receive(created).await.unwrap(), ReceiveStatus::Applied);
    let commit = |statements: Vec<(String, Vec<SqlValue>)>, handle: u8| {
        let session = &session;
        async move {
            session.run("BEGIN", vec![]).await.unwrap();
            for (statement, params) in statements {
                session.run(&statement, params).await.unwrap();
            }
            let [frame] = session
                .commit([handle; 32])
                .await
                .unwrap()
                .committed
                .unwrap()
                .frames
                .try_into()
                .unwrap();
            frame
        }
    };
    let each = commit(
        (0..ROWS)
            .map(|row| {
                (
                    "UPDATE salaries SET amount=amount+1 WHERE key=?".to_owned(),
                    vec![text(&format!("k{row:02}"))],
                )
            })
            .collect(),
        2,
    )
    .await;
    let all = commit(
        vec![("UPDATE salaries SET amount=amount*2".to_owned(), vec![])],
        3,
    )
    .await;
    let mut per_row = Vec::new();
    for frame in [each, all] {
        let replayed_statements_beside_the_counter =
            opened(&t, &frame).1.unwrap().statements.len() as u64;
        let before = crate::sqlite::statements();
        assert_eq!(bob.receive(frame).await.unwrap(), ReceiveStatus::Applied);
        let rocky_statements = crate::sqlite::statements() - before;
        per_row
            .push((rocky_statements + replayed_statements_beside_the_counter) as f64 / ROWS as f64);
    }
    assert_eq!(
        select(&sql(&bob, &both).await, "SELECT sum(amount) FROM salaries").await,
        vec![vec![SqlValue::Integer(2 * ROWS as i64)]]
    );
    println!(
        "P4 receive_statements_per_row each={} all={}",
        per_row[0], per_row[1]
    );
    assert!(per_row.iter().all(|count| *count <= 6.5), "{per_row:?}");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rewind_across_the_open_tip_redoes_every_transaction() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let open = |name: &'static str| {
        let (t, dir) = (&t, &dir);
        async move {
            t.open(&dir.path().join(name), &PrivateKey::new(), t.full(), &both)
                .await
        }
    };
    let (alice, bob, carol) = (open("a.db").await, open("b.db").await, open("c.db").await);
    let created = create(&alice, &both, 0).await;
    assert_eq!(
        bob.receive(created.clone()).await.unwrap(),
        ReceiveStatus::Applied
    );
    let earliest = raise(&sql(&alice, &both).await, 1000).await;
    const LATER: i64 = 32;
    let session = sql(&bob, &both).await;
    let mut later = Vec::new();
    for _ in 0..LATER {
        later.push(raise(&session, 1).await);
    }
    for frame in std::iter::once(created).chain(later) {
        assert_eq!(carol.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    }
    let started = web_time::Instant::now();
    assert_eq!(
        carol.receive(earliest).await.unwrap(),
        ReceiveStatus::Applied
    );
    let took = started.elapsed();
    println!(
        "P4 rewind transactions={LATER} total={took:?} per_transaction={:?}",
        took / LATER as u32
    );
    assert_eq!(
        amounts(&carol, &both).await,
        vec![vec![text("ann"), SqlValue::Integer(1000 + LATER)]]
    );
    assert_eq!(
        carol.unsealed_replayed_transactions().await.unwrap(),
        LATER as u64 + 2
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn replayed_inserts_take_their_authors_own_identities() {
    let t = super::identity_fixture();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let (a, b) = (PrivateKey::new(), PrivateKey::new());
    let alice = t.open(&dir.path().join("a.db"), &a, t.full(), &both).await;
    let bob = t.open(&dir.path().join("b.db"), &b, t.full(), &both).await;
    let session = sql(&bob, &both).await;
    let mut frames = Vec::new();
    for _ in 0..2 {
        frames.extend(
            insert(&session, "INSERT INTO salaries(amount) VALUES(1)", vec![])
                .await
                .unwrap()
                .committed
                .unwrap()
                .frames,
        );
    }
    let bobs_ids = select(&session, "SELECT id FROM salaries ORDER BY id").await;
    assert_ne!(
        bobs_ids[0], bobs_ids[1],
        "the allocator advances for a replayed table"
    );
    assert_eq!(
        row_records(&bob).await,
        0,
        "replayed tables keep no row records"
    );
    for frame in frames {
        assert_eq!(alice.receive(frame).await.unwrap(), ReceiveStatus::Applied);
    }
    let alices =
        rocky_core::RowIdentity::next(crate::writer::writer(&a.public_key()), 100).unwrap();
    let forged = format!("INSERT INTO salaries(amount,id) VALUES(1,X'{alices}')");
    assert!(
        matches!(session.run(&forged, vec![]).await, Err(Error::Rejected(_))),
        "an id of another author's number is refused at commit"
    );
    skip_the_authors_replayed_admission_check(&bob).await;
    let [frame] = session
        .run(&forged, vec![])
        .await
        .unwrap()
        .committed
        .unwrap()
        .frames
        .try_into()
        .unwrap();
    assert_eq!(
        alice.receive(frame.clone()).await.unwrap(),
        ReceiveStatus::Applied
    );
    use rocky_core::replay::{DropReason, TransactionOutcome};
    assert_eq!(
        alice
            .transaction_outcome(transaction(&t, &frame))
            .await
            .unwrap(),
        Some(TransactionOutcome::Dropped {
            reason: DropReason::Admission,
            sealed: false,
        }),
        "a replica drops another author's id when the author skips the commit check"
    );
    assert_eq!(
        select(&sql(&alice, &both).await, "SELECT amount FROM salaries")
            .await
            .len(),
        2
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_update_to_equal_values_needs_no_right() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let alice = t
        .open(
            &dir.path().join("a.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let _created = create(&alice, &both, 10).await;
    let committed = sql(&alice, &both)
        .await
        .run(
            "UPDATE salaries SET amount=amount+? WHERE key='ann'",
            vec![SqlValue::Integer(0)],
        )
        .await
        .unwrap()
        .committed
        .unwrap();
    assert!(committed.frames.is_empty());
    assert_eq!(undo_records(&alice).await, 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn zero_row_and_unchanged_dml_emit_no_frames_for_untouched_scopes() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let both = [t.items, t.salaries];
    let alice = t
        .open(
            &dir.path().join("a.db"),
            &PrivateKey::new(),
            t.full(),
            &both,
        )
        .await;
    let _created = create(&alice, &both, 10).await;
    let session = sql(&alice, &both).await;

    let zero_delete = session
        .run("DELETE FROM salaries WHERE key='nobody'", Vec::new())
        .await
        .unwrap()
        .committed
        .unwrap();
    assert!(zero_delete.frames.is_empty());

    session.run("BEGIN", Vec::new()).await.unwrap();
    session
        .run("DELETE FROM salaries WHERE key='ann'", Vec::new())
        .await
        .unwrap();
    session
        .run(
            "INSERT INTO salaries(key,amount) VALUES('ann',10)",
            Vec::new(),
        )
        .await
        .unwrap();
    let unchanged = session
        .run("COMMIT", Vec::new())
        .await
        .unwrap()
        .committed
        .unwrap();
    assert!(unchanged.frames.is_empty());

    session.run("BEGIN", Vec::new()).await.unwrap();
    session
        .run("DELETE FROM items WHERE key='missing'", Vec::new())
        .await
        .unwrap();
    session
        .run(
            "UPDATE salaries SET amount=amount+5 WHERE key='ann'",
            Vec::new(),
        )
        .await
        .unwrap();
    let mixed = session
        .run("COMMIT", Vec::new())
        .await
        .unwrap()
        .committed
        .unwrap();
    assert_eq!(mixed.frames.len(), 1);
    assert_eq!(mixed.frames[0].scope().unwrap(), t.salaries);
}

const LINE_SIGNERS_PAST_THE_PREVIOUS_LIMIT: usize = crate::wire::MAX_PREVIOUS + 2;

async fn append_as(
    t: &Typed,
    replica: &EncryptedReplica<TypedRows>,
    signer: &crate::LineNode,
    entry: &str,
) -> EncryptedFrame {
    replica
        .select_line_node_unchecked(crate::LineNode {
            key: signer.key.clone(),
            credentials: signer.credentials.clone(),
        })
        .await
        .unwrap();
    let session = sql(replica, &[t.items]).await;
    let written = session
        .run(
            "INSERT INTO items(key,title,done) VALUES('log',?1,0) ON CONFLICT(key) DO UPDATE SET title=title||?1",
            vec![text(entry)],
        )
        .await
        .unwrap_or_else(|error| panic!("{entry} must commit: {error}"));
    let [frame] = written.committed.unwrap().frames.try_into().unwrap();
    frame
}

async fn many_line_signers_wrote_items(
    t: &Typed,
    replica: &EncryptedReplica<TypedRows>,
) -> (Vec<crate::LineNode>, Vec<EncryptedFrame>) {
    let mut signers = Vec::new();
    let mut frames = Vec::new();
    for index in 0..LINE_SIGNERS_PAST_THE_PREVIOUS_LIMIT {
        let key = PrivateKey::new();
        let signer = crate::LineNode {
            credentials: t.credentials(&key, t.full()),
            key,
        };
        frames.push(append_as(t, replica, &signer, &format!("{index},")).await);
        signers.push(signer);
    }
    (signers, frames)
}

fn header(frame: &EncryptedFrame) -> &p2panda_core::Header<crate::wire::Extensions> {
    &frame.operation_ref().unwrap().header
}

fn hash(frame: &EncryptedFrame) -> p2panda_core::Hash {
    frame.operation_ref().unwrap().hash
}

async fn log_title(replica: &EncryptedReplica<TypedRows>, t: &Typed) -> Vec<Vec<SqlValue>> {
    select(
        &sql(replica, &[t.items]).await,
        "SELECT title FROM items WHERE key='log'",
    )
    .await
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_intent_names_the_newest_heads_once_more_line_signers_wrote_its_scope_than_previous_holds()
 {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let alice = t
        .open(
            &dir.path().join("a.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let (signers, mut frames) = many_line_signers_wrote_items(&t, &alice).await;
    let newest_signer = frames.last().unwrap();
    assert_eq!(
        header(newest_signer).previous.len(),
        crate::wire::MAX_PREVIOUS
    );
    assert!(
        !header(newest_signer).previous.contains(&hash(&frames[0])),
        "a new signer drops the oldest head"
    );
    let returning = append_as(&t, &alice, &signers[0], "again").await;
    assert_eq!(header(&returning).backlink, Some(hash(&frames[0])));
    assert_eq!(header(&returning).previous.len(), crate::wire::MAX_PREVIOUS);
    assert!(
        !header(&returning).previous.contains(&hash(&frames[1])),
        "an existing signer keeps its own log and drops the oldest other head"
    );
    assert!(
        frames
            .iter()
            .all(|frame| header(frame).timestamp < header(&returning).timestamp),
        "the clock still follows every head, named or not"
    );
    frames.push(returning);
    let mut expected: String = (0..LINE_SIGNERS_PAST_THE_PREVIOUS_LIMIT)
        .map(|index| format!("{index},"))
        .collect();
    expected.push_str("again");
    assert_eq!(log_title(&alice, &t).await, vec![vec![text(&expected)]]);

    let bob = t
        .open(
            &dir.path().join("b.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    for frame in &frames {
        assert_eq!(
            bob.receive(frame.clone()).await.unwrap(),
            ReceiveStatus::Applied
        );
    }
    assert_eq!(log_title(&bob, &t).await, vec![vec![text(&expected)]]);

    let carol = t
        .open(
            &dir.path().join("c.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    for frame in frames.iter().rev() {
        carol.receive(frame.clone()).await.unwrap();
    }
    for frame in &frames {
        assert_eq!(
            carol.receipt_status(hash(frame)).await.unwrap(),
            ReceiveStatus::Applied
        );
    }
    assert_eq!(
        log_title(&carol, &t).await,
        vec![vec![text(&expected)]],
        "capped intents arriving first still replay in stamp order"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_intent_after_a_seal_names_no_head_the_seal_covers() {
    let t = Typed::new();
    let dir = Scratch::new().await;
    let alice = t
        .open(
            &dir.path().join("a.db"),
            &PrivateKey::new(),
            t.full(),
            &[t.items],
        )
        .await;
    let (signers, _) = many_line_signers_wrote_items(&t, &alice).await;
    seal_and_compact(&alice, &t.publisher, t.domain).await;
    let returning = append_as(&t, &alice, &signers[1], "sealed").await;
    assert!(
        header(&returning).previous.is_empty(),
        "every head is final under the seal the tip continues"
    );
}
