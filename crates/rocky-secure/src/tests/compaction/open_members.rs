use super::super::generations::{identity_insert, session};
use super::*;
use crate::tests::exchange_graphs;

async fn frames_of(
    lineage: &Lineage,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) -> Vec<crate::EncryptedFrame> {
    let credentials = lineage.credentials(3, key);
    source
        .admit_peer(key.public_key(), &credentials, target.followed_tip().await)
        .await
        .unwrap();
    let page = source
        .range_page(
            key.public_key(),
            &credentials,
            &target.frontier(scope).await.unwrap(),
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    assert!(page.next.is_none());
    let mut frames: Vec<_> = page
        .frames
        .into_iter()
        .filter(|frame| frame.scope().unwrap() == scope)
        .collect();
    frames.sort_by_key(|frame| frame.operation_ref().unwrap().header.seq_num);
    frames
}

async fn stored(replica: &Replica, sql: &str) -> Vec<Vec<SqlValue>> {
    let inner = replica.inner.lock(crate::replica::Class::Background).await;
    crate::storage::rows(&inner.conn, sql).await.unwrap()
}

async fn partial(replica: &Replica, full: &Replica, scope: ResourceScope) {
    let (node, credentials) = {
        let inner = full.inner.lock(crate::replica::Class::Background).await;
        (
            inner.config.node.public_key(),
            inner.config.credentials.clone(),
        )
    };
    replica
        .set_role(crate::RoleConfig {
            role: crate::ReplicaRole::Partial,
        })
        .await
        .unwrap();
    replica.subscribe(scope).await.unwrap();
    replica
        .acknowledge_frontier(node, &credentials, &full.frontier(scope).await.unwrap())
        .await
        .unwrap();
}

async fn item_and_tag(replica: &Replica) -> Commitment {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    identity_insert(
        &sql,
        "INSERT INTO items(key,title) VALUES(?,?)",
        vec![text("x"), text("bundled")],
    )
    .await
    .unwrap();
    identity_insert(
        &sql,
        "INSERT INTO tags(key,label) VALUES(?,?)",
        vec![text("t"), text("bundled")],
    )
    .await
    .unwrap();
    let handle = sql
        .run("COMMIT", vec![])
        .await
        .unwrap()
        .committed
        .expect("a replicated commit")
        .handle;
    replica.transaction_of(handle)
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_frontier_ends_before_a_transaction_whose_later_member_has_not_arrived() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys: [PrivateKey; 2] = std::array::from_fn(|_| PrivateKey::new());
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "base", "first").await;
    item_and_tag(&a).await;
    let p = open(&lineage, &dir, "p", &keys[1]).await;
    exchange_graphs(&a, &p, lineage.domain).await;
    p.follow_bookmark(lineage.domain, "main").await.unwrap();
    let item_frames = frames_of(&lineage, &a, &p, &keys[1], items).await;
    let tag_frames = frames_of(&lineage, &a, &p, &keys[1], tags).await;
    let sequence = |frame: &crate::EncryptedFrame| {
        frame
            .operation_ref()
            .unwrap()
            .header
            .extensions
            .author_sequence
    };
    let base = &item_frames[0];
    let (first, later) = match sequence(&item_frames[1]) < sequence(&tag_frames[0]) {
        true => (&item_frames[1], &tag_frames[0]),
        false => (&tag_frames[0], &item_frames[1]),
    };
    assert_eq!(sequence(first), sequence(base) + 1);
    assert_eq!(sequence(later), sequence(first) + 1);
    let author = crate::writer::writer(&base.operation_ref().unwrap().header.public_key);
    let reach = |frontier: &[rocky_credentials::AuthorMark]| {
        frontier
            .iter()
            .find(|mark| mark.author == author)
            .map(|mark| mark.sequence)
    };
    for status in p.receive_all(vec![base.clone(), first.clone()]).await {
        status.unwrap();
    }
    let frontier = p.seal_frontier(lineage.domain, false).await.unwrap();
    assert_eq!(
        reach(&frontier),
        Some(sequence(base)),
        "a seal through the first member alone would split the transaction"
    );

    for status in p.receive_all(vec![later.clone()]).await {
        status.unwrap();
    }
    let frontier = p.seal_frontier(lineage.domain, false).await.unwrap();
    assert!(
        reach(&frontier) >= Some(sequence(later)),
        "with every member held the seal covers the transaction: {frontier:?}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_that_ends_inside_a_transaction_leaves_it_out_for_every_holder() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys: [PrivateKey; 2] = std::array::from_fn(|_| PrivateKey::new());
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    let full = open(&lineage, &dir, "full", &keys[0]).await;
    follow_main(&lineage, &full).await;
    insert(&full, "base", "first").await;
    let transaction = item_and_tag(&full).await;
    let reader = open(&lineage, &dir, "reader", &keys[1]).await;
    exchange_graphs(&full, &reader, lineage.domain).await;
    reader
        .follow_bookmark(lineage.domain, "main")
        .await
        .unwrap();
    let mut members = Vec::new();
    for scope in [items, tags] {
        members.extend(frames_of(&lineage, &full, &reader, &keys[1], scope).await);
    }
    let sequence = |frame: &crate::EncryptedFrame| {
        frame
            .operation_ref()
            .unwrap()
            .header
            .extensions
            .author_sequence
    };
    members.sort_by_key(sequence);
    let first_member = &members[1];
    let read = first_member.scope().unwrap();
    partial(&reader, &full, read).await;
    for status in reader
        .receive_all(
            members
                .iter()
                .filter(|frame| frame.scope().unwrap() == read)
                .cloned()
                .collect(),
        )
        .await
    {
        status.unwrap();
    }
    let mut frontier = full.seal_frontier(lineage.domain, false).await.unwrap();
    frontier[0].sequence = sequence(first_member);
    let ends_inside = sign_seal(&lineage, full.followed_tip().await, frontier);
    publish_seal(&lineage, &full, ends_inside).await;
    exchange_graphs(&full, &reader, lineage.domain).await;
    let mut placed = Vec::new();
    for replica in [&full, &reader] {
        replica.finalize_path(lineage.domain).await.unwrap();
        let status = replica.compaction_status(lineage.domain).await.unwrap();
        assert!(status.finalized.is_some(), "{status:?}");
        let ((era, _), sealed) = replica.replayed_positions().await.unwrap()[&transaction];
        placed.push((era, sealed));
    }
    assert_eq!(placed, [(1, false), (1, false)]);
}

async fn hold_tag_partitions(lineage: &Lineage, replica: &Replica, labels: &[&str]) {
    for (index, label) in labels.iter().enumerate() {
        let (scope, tuple) = lineage.tag_partition(label);
        replica
            .register_partition(scope, tuple, crate::tests::PARTITION_NAME)
            .await
            .unwrap();
        replica
            .install_key(KeyMaterial::new(scope, 1, [60 + index as u8; 32]))
            .await
            .unwrap();
    }
}

async fn an_item_and_two_tag_partitions(replica: &Replica, labels: &[&str]) {
    let sql = session(replica).await;
    sql.run("BEGIN", vec![]).await.unwrap();
    identity_insert(
        &sql,
        "INSERT INTO items(key,title) VALUES(?,?)",
        vec![text("x"), text("bundled")],
    )
    .await
    .unwrap();
    for label in labels {
        let id = sql.next_id_partition("tags", &[text(label)]).await.unwrap();
        sql.run(
            "INSERT INTO tags(label,key,id) VALUES(?,'t',?)",
            vec![text(label), id.sql()],
        )
        .await
        .unwrap();
    }
    sql.run("COMMIT", vec![]).await.unwrap();
}

const MIDDLE_IN_A_TAG_PARTITION: u8 = 1;
const MIDDLE_BESIDE_THE_BASE_ROW: u8 = 2;

struct UnopenableMiddle {
    shares_the_base_scope: bool,
    base: u64,
    routine: Option<u64>,
    close: Option<u64>,
}

async fn frontier_past_an_unopenable_middle_member(
    layout: u8,
    middle_key: Option<[u8; 32]>,
) -> UnopenableMiddle {
    let mut lineage = Lineage::pinned(layout);
    lineage.partitioned = true;
    let dir = Scratch::new().await;
    let keys: [PrivateKey; 2] = std::array::from_fn(|_| PrivateKey::new());
    let labels = ["a", "b"];
    let mut scopes = vec![lineage.scope("items")];
    scopes.extend(labels.map(|label| lineage.tag_partition(label).0));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    hold_tag_partitions(&lineage, &a, &labels).await;
    follow_main(&lineage, &a).await;
    insert(&a, "base", "first").await;
    an_item_and_two_tag_partitions(&a, &labels).await;
    let p = open(&lineage, &dir, "p", &keys[1]).await;
    hold_tag_partitions(&lineage, &p, &labels).await;
    exchange_graphs(&a, &p, lineage.domain).await;
    p.follow_bookmark(lineage.domain, "main").await.unwrap();
    let sequence = |frame: &crate::EncryptedFrame| {
        frame
            .operation_ref()
            .unwrap()
            .header
            .extensions
            .author_sequence
    };
    let mut frames = Vec::new();
    for scope in &scopes {
        frames.extend(frames_of(&lineage, &a, &p, &keys[1], *scope).await);
    }
    frames.sort_by_key(sequence);
    let [base, first, middle, _last] = &frames[..4] else {
        unreachable!("a base row and a three-member transaction")
    };
    assert_eq!(sequence(base) + 1, sequence(first));
    assert_eq!(sequence(first) + 1, sequence(middle));
    let unopenable = middle.scope().unwrap();
    let generation = middle.operation_ref().unwrap().header.extensions.generation;
    {
        let mut inner = p.inner.lock(crate::replica::Class::Background).await;
        inner.config.keys.retain(|key| key.scope != unopenable);
        if let Some(bytes) = middle_key {
            inner
                .config
                .keys
                .push(KeyMaterial::at(unopenable, generation, bytes));
        }
    }
    let author = crate::writer::writer(&base.operation_ref().unwrap().header.public_key);
    for status in p
        .receive_all(vec![base.clone(), first.clone(), middle.clone()])
        .await
    {
        status.unwrap();
    }
    let reach = async |close| {
        p.seal_frontier(lineage.domain, close)
            .await
            .unwrap()
            .iter()
            .find(|mark| mark.author == author)
            .map(|mark| mark.sequence)
    };
    UnopenableMiddle {
        shares_the_base_scope: base.scope().unwrap() == unopenable,
        base: sequence(base),
        routine: reach(false).await,
        close: reach(true).await,
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_frontier_looks_past_a_keyless_middle_member_to_the_transactions_first() {
    let middle = frontier_past_an_unopenable_middle_member(MIDDLE_IN_A_TAG_PARTITION, None).await;
    assert!(!middle.shares_the_base_scope);
    assert_eq!(
        (middle.routine, middle.close),
        (Some(middle.base), Some(middle.base))
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_frontier_treats_a_pending_member_that_fails_to_open_as_unreadable() {
    let middle =
        frontier_past_an_unopenable_middle_member(MIDDLE_IN_A_TAG_PARTITION, Some([99; 32])).await;
    assert!(!middle.shares_the_base_scope);
    assert_eq!(
        (middle.routine, middle.close),
        (Some(middle.base), Some(middle.base)),
        "a seal through the unreadable middle member would split the transaction"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_routine_seal_ends_before_a_base_row_that_fails_to_open_but_a_close_keeps_it() {
    let middle =
        frontier_past_an_unopenable_middle_member(MIDDLE_BESIDE_THE_BASE_ROW, Some([99; 32])).await;
    assert!(middle.shares_the_base_scope);
    assert_eq!(
        middle.routine, None,
        "a routine seal through a base row that waits to open would never finalize"
    );
    assert_eq!(
        middle.close,
        Some(middle.base),
        "a close still covers it and stops before the transaction"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_open_transaction_behind_a_compacted_seal_still_publishes_its_outcome() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let a = open(&lineage, &dir, "a", &PrivateKey::new()).await;
    follow_main(&lineage, &a).await;
    insert(&a, "base", "first").await;
    let first = seal(&lineage, &a).await.id().unwrap();
    a.finalize_arrived(lineage.domain).await.unwrap();
    let bundle = item_and_tag(&a).await;
    {
        let inner = a.inner.lock(crate::replica::Class::Background).await;
        for table in ["secure_outcomes", "secure_outcome_members"] {
            inner
                .conn
                .execute(&format!("DELETE FROM {table}"), ())
                .await
                .unwrap();
        }
    }
    seal(&lineage, &a).await;
    a.finalize_arrived(lineage.domain).await.unwrap();
    assert_eq!(
        a.awaiting_outcomes().await.unwrap(),
        vec![bundle],
        "without its record the transaction stays open at the second seal"
    );
    a.compact(lineage.domain, 0).await.unwrap();
    assert_eq!(
        stored(&a, "SELECT depth,compacted FROM secure_finalized").await,
        vec![vec![SqlValue::Integer(2), SqlValue::Integer(1)]],
        "compaction at the second seal prunes the first seal's finalized row"
    );

    a.publish_missing_outcomes().await.unwrap();
    let records: Vec<rocky_core::replay::OutcomeRecord> =
        stored(&a, "SELECT record FROM secure_outcomes")
            .await
            .iter()
            .map(|row| match row.as_slice() {
                [SqlValue::Blob(record)] => crate::decode(record).unwrap(),
                other => panic!("outcome record {other:?}"),
            })
            .filter(|record: &rocky_core::replay::OutcomeRecord| record.transaction == bundle)
            .collect();
    assert!(!records.is_empty());
    assert!(
        records
            .iter()
            .all(|record| record.after_seal == Some(first)),
        "the record names the seal its era follows: {records:?}"
    );
    seal(&lineage, &a).await;
    a.finalize_arrived(lineage.domain).await.unwrap();
    assert!(a.awaiting_outcomes().await.unwrap().is_empty());
    assert_eq!(
        a.transaction_outcome(bundle).await.unwrap(),
        Some(rocky_core::replay::TransactionOutcome::Applied { sealed: true })
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_base_at_a_seal_that_left_a_member_open_converges_at_the_next_seal() {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys: [PrivateKey; 4] = std::array::from_fn(|_| PrivateKey::new());
    let (items, tags) = (lineage.scope("items"), lineage.scope("tags"));
    let a = open(&lineage, &dir, "a", &keys[0]).await;
    follow_main(&lineage, &a).await;
    insert(&a, "base", "first").await;
    let bundle = item_and_tag(&a).await;
    let p = open(&lineage, &dir, "p", &keys[1]).await;
    exchange_graphs(&a, &p, lineage.domain).await;

    let item_frames = frames_of(&lineage, &a, &p, &keys[1], items).await;
    let tag_frames = frames_of(&lineage, &a, &p, &keys[1], tags).await;
    assert!(
        item_frames.len() > 2,
        "A's items log holds `base`, the bundle's member, then A's record of it"
    );
    let member_sequence = [&item_frames[1], &tag_frames[0]]
        .iter()
        .map(|frame| {
            frame
                .operation_ref()
                .unwrap()
                .header
                .extensions
                .author_sequence
        })
        .max()
        .unwrap();
    let mut frontier = a.seal_frontier(lineage.domain, false).await.unwrap();
    assert_eq!(frontier.len(), 1);
    assert!(frontier[0].sequence > member_sequence);
    frontier[0].sequence = member_sequence;
    let tip = a.followed_tip().await;
    publish_seal(&lineage, &a, sign_seal(&lineage, tip, frontier)).await;
    a.compact(lineage.domain, 0).await.unwrap();

    exchange_graphs(&a, &p, lineage.domain).await;
    p.follow_bookmark(lineage.domain, "main").await.unwrap();
    partial(&p, &a, items).await;
    let through_the_member_without_as_record = item_frames[..2].to_vec();
    for status in p.receive_all(through_the_member_without_as_record).await {
        status.unwrap();
    }
    p.finalize_arrived(lineage.domain).await.unwrap();
    assert_eq!(p.awaiting_outcomes().await.unwrap(), vec![bundle]);
    p.compact(lineage.domain, 0).await.unwrap();
    let q = open(&lineage, &dir, "q", &keys[2]).await;
    exchange_graphs(&a, &q, lineage.domain).await;
    q.follow_bookmark(lineage.domain, "main").await.unwrap();
    partial(&q, &a, items).await;
    assert!(offer(&lineage, &p, &q, &keys[2], items).await.is_none());

    import_checkpoint(&lineage, &a, &q, &keys[2], items).await;
    let f_replaying_every_frame = open(&lineage, &dir, "f", &keys[3]).await;
    let f = &f_replaying_every_frame;
    exchange_graphs(&a, f, lineage.domain).await;
    f.follow_bookmark(lineage.domain, "main").await.unwrap();
    for scope in [items, tags] {
        sync(&lineage, &a, f, &keys[3], scope).await;
    }
    f.finalize_arrived(lineage.domain).await.unwrap();

    insert(&a, "z", "later").await;
    seal(&lineage, &a).await;
    a.finalize_arrived(lineage.domain).await.unwrap();
    for (replica, key, scopes) in [
        (&p, &keys[1], &[items][..]),
        (&q, &keys[2], &[items][..]),
        (f, &keys[3], &[items, tags][..]),
    ] {
        exchange_graphs(&a, replica, lineage.domain).await;
        for scope in scopes {
            sync(&lineage, &a, replica, key, *scope).await;
        }
        replica.finalize_arrived(lineage.domain).await.unwrap();
    }
    assert!(
        p.awaiting_outcomes().await.unwrap().is_empty(),
        "the next seal covers A's record and everyone reaches it"
    );
    p.compact(lineage.domain, 0).await.unwrap();
    let r_key = PrivateKey::new();
    let r = open(&lineage, &dir, "r", &r_key).await;
    exchange_graphs(&a, &r, lineage.domain).await;
    r.follow_bookmark(lineage.domain, "main").await.unwrap();
    partial(&r, &a, items).await;
    import_checkpoint(&lineage, &p, &r, &r_key, items).await;
    sync(&lineage, &a, &r, &r_key, items).await;
    let expected = titles(&a).await;
    assert!(
        expected.iter().any(|row| row[0] == text("x")),
        "{expected:?}"
    );
    let drops =
        "SELECT txn,dropped,sealed FROM secure_replayed WHERE dropped IS NOT NULL ORDER BY txn";
    let dropped = stored(&a, drops).await;
    for (name, replica) in [("f", f), ("p", &p), ("q", &q), ("r", &r)] {
        assert_eq!(titles(replica).await, expected, "{name}'s items");
        assert_eq!(stored(replica, drops).await, dropped, "{name}'s drops");
        replica.audit(items).await.unwrap();
    }
}

async fn offer(
    lineage: &Lineage,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) -> Option<crate::SignedCheckpoint> {
    let credentials = lineage.credentials(3, key);
    source
        .admit_peer(key.public_key(), &credentials, target.followed_tip().await)
        .await
        .unwrap();
    source
        .checkpoint_offer(key.public_key(), &credentials, scope)
        .await
        .unwrap()
}

async fn sync(
    lineage: &Lineage,
    source: &Replica,
    target: &Replica,
    key: &PrivateKey,
    scope: ResourceScope,
) {
    target
        .receive_tip_statements(&source.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    let credentials = lineage.credentials(3, key);
    source
        .admit_peer(key.public_key(), &credentials, target.followed_tip().await)
        .await
        .unwrap();
    let mut after = None;
    loop {
        let page = source
            .range_page(
                key.public_key(),
                &credentials,
                &target.frontier(scope).await.unwrap(),
                after,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        for status in target.receive_all(page.frames).await {
            status.unwrap();
        }
        after = page.next;
        if after.is_none() {
            break;
        }
    }
}
