use super::*;
mod frontiers;
mod held_cost;
#[cfg(not(target_family = "wasm"))]
mod left_line;
mod line_authors;
mod missing_cut;
mod proven;
mod refresh;
use crate::storage::rows;
use rocky_core::TipId;
use rocky_credentials::testing::UntrustedIssuer as _;
use rocky_credentials::{
    AuthorMark, Authority, BOOKMARK_MOVE_FORMAT, BookmarkMoveStatement, SEAL_FORMAT, SealAction,
    SealStatement, SignedBookmarkMove, SignedSeal, SignedTipOpening, TIP_OPENING_FORMAT,
    TipOpeningStatement,
};
use std::{collections::BTreeMap, path::Path};

type Replica = EncryptedReplica<Employees>;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn following_a_branch_replays_initially_held_history_in_causal_order() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let source = open(&f, &dir.path().join("held-source.db"), &PrivateKey::new()).await;
    let target = open(&f, &dir.path().join("held-target.db"), &PrivateKey::new()).await;
    main(&f, &source).await;
    let genesis = source.followed_tip().await;
    let common = insert(&f, &source, 1, "Common").await;
    target.receive(common).await.unwrap();
    advance(&f, &source).await;
    let first = insert(&f, &source, 2, "Inherited first").await;
    let second = insert(&f, &source, 3, "Inherited dependent").await;
    let from = source.followed_tip().await;
    let signed = seal(&f, &source).await;
    let (_, mut records) = branch(&f, &signed);
    records.push(TipStatement::Seal(signed));
    records.push(bookmark(&f, "main", Some(from), Some(genesis)));
    source.receive_tip_statements(&records).await.unwrap();
    target
        .receive_tip_statements(&source.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    target
        .follow_bookmark(f.public.domain, "main")
        .await
        .unwrap();
    target
        .receive_held_frames(vec![second, first])
        .await
        .unwrap();
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 1);
    assert_eq!(
        scalar(&target, "SELECT count(*) FROM secure_applied").await,
        1
    );
    target
        .follow_bookmark(f.public.domain, "dev")
        .await
        .unwrap();
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 3);
    assert_eq!(
        scalar(&target, "SELECT count(*) FROM secure_applied").await,
        3
    );
    assert_eq!(
        scalar(&target, "SELECT max(sequence) FROM secure_logs").await,
        2,
        "ordinary intake advances the log through both inherited operations"
    );
    assert_eq!(target.frontier(f.public).await.unwrap().logs[0].applied, 3);
    target
        .follow_bookmark(f.public.domain, "main")
        .await
        .unwrap();
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn returning_to_a_branch_preserves_its_inherited_held_snapshot() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("held-snapshot.db"), &PrivateKey::new()).await;
    main(&f, &replica).await;
    let genesis = replica.followed_tip().await;
    insert(&f, &replica, 1, "Common").await;
    advance(&f, &replica).await;
    insert(&f, &replica, 2, "Inherited first").await;
    insert(&f, &replica, 3, "Inherited dependent").await;
    let from = replica.followed_tip().await;
    let signed = seal(&f, &replica).await;
    let (dev, mut records) = branch(&f, &signed);
    records.push(TipStatement::Seal(signed));
    replica.receive_tip_statements(&records).await.unwrap();
    replica
        .follow_bookmark(f.public.domain, "dev")
        .await
        .unwrap();
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 3);
    replica
        .follow_bookmark(f.public.domain, "main")
        .await
        .unwrap();
    replica
        .receive_tip_statements(&[bookmark(&f, "main", Some(from), Some(genesis))])
        .await
        .unwrap();
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 1);
    assert_eq!(replica.held_changes().await.unwrap().len(), 2);
    replica
        .follow_bookmark(f.public.domain, "dev")
        .await
        .unwrap();
    assert_eq!(replica.followed_tip().await, dev);
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 3);
    let frontier = replica.frontier(f.public).await.unwrap();
    assert_eq!(frontier.logs.len(), 1);
    assert_eq!(frontier.logs[0].held, 3);
    assert_eq!(frontier.logs[0].applied, 3);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn late_frames_on_a_previously_continued_abandoned_line_are_held() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = open(&f, &dir.path().join("abandoned-a.db"), &PrivateKey::new()).await;
    let b = open(&f, &dir.path().join("abandoned-b.db"), &PrivateKey::new()).await;
    main(&f, &a).await;
    let genesis = a.followed_tip().await;
    advance(&f, &a).await;
    b.receive_tip_statements(&a.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    b.follow_bookmark(f.public.domain, "main").await.unwrap();
    let offline = insert(&f, &b, 9, "Abandoned offline").await;
    let from = a.followed_tip().await;
    let continued = seal(&f, &a).await;
    a.receive_tip_statements(&[
        TipStatement::Seal(continued),
        bookmark(&f, "main", Some(from), Some(genesis)),
    ])
    .await
    .unwrap();
    assert_eq!(a.receive(offline).await.unwrap(), ReceiveStatus::Held);
    assert!(a.snapshot(f.public).await.unwrap().rows.is_empty());
    assert_eq!(a.held_changes().await.unwrap().len(), 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_moved_bookmark_holds_its_abandoned_writes_a_page_at_a_time() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("held-pages.db"), &PrivateKey::new()).await;
    main(&f, &replica).await;
    let genesis = replica.followed_tip().await;
    advance(&f, &replica).await;
    let written = 3 * crate::replica::checkpoint::STEP_OPERATIONS;
    for row in 1..=written {
        insert(&f, &replica, row as u8, "Abandoned").await;
    }
    let from = replica.followed_tip().await;
    let signed = seal(&f, &replica).await;
    crate::replica::take_held_at_once();
    replica
        .receive_tip_statements(&[
            TipStatement::Seal(signed),
            bookmark(&f, "main", Some(from), Some(genesis)),
        ])
        .await
        .unwrap();
    let largest = crate::replica::take_held_at_once();
    assert!(largest > 0 && largest <= crate::replica::checkpoint::STEP_OPERATIONS);
    assert_eq!(replica.held_changes().await.unwrap().len(), written);
    assert!(replica.snapshot(f.public).await.unwrap().rows.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn holding_a_batch_reseeds_each_ledger_once() {
    const APPLIED_FRAMES: u8 = 10;
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let source = open(&f, &dir.path().join("reseed-source.db"), &PrivateKey::new()).await;
    let target = open(&f, &dir.path().join("reseed-target.db"), &PrivateKey::new()).await;
    main(&f, &source).await;
    main(&f, &target).await;
    let genesis = source.followed_tip().await;
    for row in 1..=4 {
        let frame = insert(&f, &source, row, "Common").await;
        target.receive(frame).await.unwrap();
    }
    advance(&f, &source).await;
    let mut held = Vec::new();
    for row in 5..=APPLIED_FRAMES {
        held.push(insert(&f, &source, row, "Abandoned").await);
    }
    let from = source.followed_tip().await;
    let signed = seal(&f, &source).await;
    let ledger = |replica: &Replica| {
        replica.lock_measurements().work_snapshot()
            [crate::replica::lock::WorkUnit::TransitionLedgerRecord as usize]
    };
    let before = ledger(&source);
    source
        .receive_tip_statements(&[
            TipStatement::Seal(signed),
            bookmark(&f, "main", Some(from), Some(genesis)),
        ])
        .await
        .unwrap();
    let moved = ledger(&source) - before;
    assert_eq!(source.held_changes().await.unwrap().len(), held.len());
    assert!(
        moved <= 2 * u64::from(APPLIED_FRAMES),
        "the applied frames are reread once for the held batch and once for the move, however many are held: {moved}"
    );

    target
        .receive_tip_statements(&source.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    let before = ledger(&target);
    target.receive_held_frames(held).await.unwrap();
    assert_eq!(ledger(&target) - before, 0);
    assert_eq!(target.held_changes().await.unwrap().len(), 6);
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 4);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn needed_schemas_are_found_without_reading_the_kept_writes() {
    use crate::replica::lock::WorkUnit;
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("needed.db"), &PrivateKey::new()).await;
    main(&f, &replica).await;
    let genesis = replica.followed_tip().await;
    for row in 1..=8 {
        insert(&f, &replica, row, "Row").await;
    }
    advance(&f, &replica).await;
    for row in 9..=12 {
        insert(&f, &replica, row, "Row").await;
    }
    let tip = replica.followed_tip().await;
    assert_ne!(tip, genesis);
    let measurements = replica.lock_measurements();
    let headers = || measurements.work_snapshot()[WorkUnit::DomainHeader as usize];
    let before = headers();
    HistoryCost::take();
    let required = replica.required_schemas().await.unwrap();
    let cost = HistoryCost::take();
    assert_eq!(headers(), before);
    assert_eq!(
        cost.path_probes, 2,
        "twelve kept writes lie on two tips of the path"
    );
    assert_eq!(
        required
            .iter()
            .map(|(tip, _)| *tip)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([genesis, tip])
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn tip_statement_batches_rescan_only_what_they_change() {
    use crate::replica::lock::WorkUnit;
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("batches.db"), &PrivateKey::new()).await;
    main(&f, &replica).await;
    let genesis = replica.followed_tip().await;
    for row in 1..=8 {
        insert(&f, &replica, row, "Row").await;
    }
    let measurements = replica.lock_measurements();
    let work = || {
        let units = measurements.work_snapshot();
        (
            units[WorkUnit::DomainHeader as usize],
            units[WorkUnit::TransitionLedgerRecord as usize],
        )
    };
    let before = work();
    replica
        .receive_tip_statements(&[bookmark(&f, "other", None, Some(genesis))])
        .await
        .unwrap();
    let after = work();
    assert_eq!(
        (after.0 - before.0, after.1 - before.1),
        (0, 0),
        "another bookmark leaves what the workspace sees as it was"
    );
    let before = work();
    advance(&f, &replica).await;
    let after = work();
    assert_eq!(
        (after.0 - before.0, after.1 - before.1),
        (0, 0),
        "a seal and the move past it change nothing the workspace sees"
    );
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 8);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn walking_the_followed_path_lists_its_seals_in_order() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("path.db"), &PrivateKey::new()).await;
    main(&f, &replica).await;
    let mut seals = Vec::new();
    for at in 0..16 {
        let TipStatement::Seal(seal) = advance(&f, &replica).await.remove(0) else {
            panic!("a seal first");
        };
        assert_eq!(
            replica
                .path_position(f.public.domain, seal.id().unwrap())
                .await,
            Some(at),
            "each seal that moves the tip is found on the path at once"
        );
        seals.push(seal);
    }
    assert_eq!(replica.walk_path_seals(f.public.domain).await, seals);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_failed_admission_restores_the_shared_graph_uncopied() {
    use std::borrow::Borrow;
    fn address(graph: &impl Borrow<rocky_credentials::TipGraph>) -> usize {
        std::ptr::from_ref(graph.borrow()) as usize
    }
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("shared.db"), &PrivateKey::new()).await;
    main(&f, &replica).await;
    let held = async || {
        address(
            &replica
                .inner
                .lock(crate::replica::Class::Background)
                .await
                .graphs[&f.public.domain],
        )
    };
    let before = held().await;
    replica.tip_observation(f.public.domain).await.unwrap();
    replica.seal_frontier(f.public.domain, false).await.unwrap();
    let signed = seal(&f, &replica).await;
    let records = [
        TipStatement::Seal(signed.clone()),
        bookmark(
            &f,
            "main",
            Some(signed.statement.tip),
            signed.successor().unwrap(),
        ),
    ];
    replica.fail_publication_after(3).await;
    assert!(matches!(
        replica.receive_tip_statements(&records).await,
        Err(Error::InjectedFailure)
    ));
    assert_eq!(held().await, before);
    replica.receive_tip_statements(&records).await.unwrap();
    assert_eq!(
        replica.followed_tip().await,
        signed.successor().unwrap().unwrap()
    );
}

#[tokio::test]
async fn a_plain_table_finalizes_again_after_a_reset_behind_its_cut() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let source = open(&f, &dir.path().join("reset-source.db"), &PrivateKey::new()).await;
    let target = open(&f, &dir.path().join("reset-target.db"), &PrivateKey::new()).await;
    for replica in [&source, &target] {
        main(&f, replica).await;
    }
    let first = insert(&f, &source, 1, "First").await;
    target.receive(first.clone()).await.unwrap();
    let records = advance(&f, &source).await;
    target.receive_tip_statements(&records).await.unwrap();
    target.finalize_path(f.public.domain).await.unwrap();
    target
        .set_role(crate::RoleConfig {
            role: crate::ReplicaRole::Partial,
        })
        .await
        .unwrap();
    let second = insert(&f, &source, 2, "Second").await;
    let records = advance(&f, &source).await;
    target.receive_tip_statements(&records).await.unwrap();
    target.finalize_path(f.public.domain).await.unwrap();
    target.subscribe(f.public).await.unwrap();
    let needs = target.seal_rebootstraps(f.public.domain).await.unwrap();
    assert!(needs.iter().any(|need| need.scope == f.public), "{needs:?}");
    target.replay_at_seals(f.public, true).await.unwrap();
    for frame in [first, second] {
        target.receive(frame).await.unwrap();
    }
    assert!(
        target
            .finish_seal_rebootstrap(f.public.domain)
            .await
            .unwrap()
    );
    let third = insert(&f, &source, 3, "Third").await;
    let records = advance(&f, &source).await;
    target.receive_tip_statements(&records).await.unwrap();
    target.receive(third).await.unwrap();
    target.finalize_path(f.public.domain).await.unwrap();
    source.finalize_path(f.public.domain).await.unwrap();
    let status = target.compaction_status(f.public.domain).await.unwrap();
    let expected = source.compaction_status(f.public.domain).await.unwrap();
    assert!(expected.finalized.is_some());
    assert_eq!(status.finalized, expected.finalized, "{status:?}");
    assert_eq!(status.waiting, None);
}

async fn open(f: &Fixture, path: &Path, node: &PrivateKey) -> Replica {
    EncryptedReplica::open(path, f.app(), f.config(node, f.full(), &[f.public]))
        .await
        .unwrap()
}
fn bookmark(f: &Fixture, name: &str, from: Option<TipId>, to: Option<TipId>) -> TipStatement {
    TipStatement::Bookmark(
        SignedBookmarkMove::sign(
            BookmarkMoveStatement {
                format: BOOKMARK_MOVE_FORMAT,
                scope: f.public.domain,
                name: name.into(),
                from,
                to,
            },
            &f.publisher,
        )
        .unwrap(),
    )
}
pub(super) async fn main(f: &Fixture, replica: &Replica) {
    let genesis = replica.followed_tip().await;
    replica
        .receive_tip_statements(&[bookmark(f, "main", None, Some(genesis))])
        .await
        .unwrap();
    assert_eq!(
        replica
            .follow_bookmark(f.public.domain, "main")
            .await
            .unwrap(),
        genesis
    );
}
async fn insert(f: &Fixture, replica: &Replica, row: u8, value: &str) -> EncryptedFrame {
    replica
        .author(
            [row; 32],
            vec![change(f.public, row, None, Some(f.app().name(value)))],
            vec![],
        )
        .await
        .unwrap()
}
async fn frontier(replica: &Replica, tip: TipId, scope: rocky_core::Scope) -> Vec<AuthorMark> {
    let frames = stored_frames(replica, "SELECT header,body FROM secure_operations").await;
    let graph = replica.tip_graph(scope).await.unwrap();
    let mut authors = BTreeMap::<rocky_core::WriterId, u64>::new();
    for frame in frames {
        let operation = frame.operation().unwrap();
        let e = &operation.header.extensions;
        if e.tip == tip || graph.continues_any(e.tip, tip).unwrap_or(false) {
            authors
                .entry(e.author(&operation.header.public_key).unwrap())
                .and_modify(|sequence| *sequence = (*sequence).max(e.author_sequence))
                .or_insert(e.author_sequence);
        }
    }
    authors
        .into_iter()
        .map(|(author, sequence)| AuthorMark { author, sequence })
        .collect()
}
async fn seal(f: &Fixture, replica: &Replica) -> SignedSeal {
    let tip = replica.followed_tip().await;
    SignedSeal::sign(
        SealStatement {
            format: SEAL_FORMAT,
            scope: f.public.domain,
            tip,
            advances: frontier(replica, tip, f.public.domain).await,
            abandoned: Vec::new(),
            action: SealAction::Continue {
                schema: f.app().definition().hash(),
            },
        },
        &f.publisher,
    )
    .unwrap()
}
pub(super) async fn advance(f: &Fixture, replica: &Replica) -> Vec<TipStatement> {
    let signed = seal(f, replica).await;
    let records = vec![
        TipStatement::Seal(signed.clone()),
        bookmark(
            f,
            "main",
            Some(signed.statement.tip),
            signed.successor().unwrap(),
        ),
    ];
    replica.receive_tip_statements(&records).await.unwrap();
    records
}
fn branch(f: &Fixture, seal: &SignedSeal) -> (TipId, Vec<TipStatement>) {
    let opening = SignedTipOpening::sign(
        TipOpeningStatement {
            format: TIP_OPENING_FORMAT,
            schema: f
                .manifest
                .verify_historic(f.publisher.public_key())
                .unwrap()
                .hash(),
            scope: f.public.domain,
            seal: seal.id().unwrap(),
        },
        &f.publisher,
    )
    .unwrap();
    let tip = opening.tip().unwrap();
    (
        tip,
        vec![
            TipStatement::Opening(opening),
            bookmark(f, "dev", None, Some(tip)),
        ],
    )
}
async fn clone_stored_row_records(replica: &Replica, count: i64) {
    replica.inner.lock(crate::replica::Class::Background).await.conn.execute(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<?) INSERT INTO secure_row_records SELECT scope,CAST(printf('%032d',i) AS BLOB),fields FROM secure_row_records,n",
        [count - 1],
    ).await.unwrap();
}

async fn scalar(replica: &Replica, sql: &str) -> i64 {
    match rows(
        &replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .conn,
        sql,
    )
    .await
    .unwrap()[0][0]
    {
        rocky_core::SqlValue::Integer(value) => value,
        _ => panic!("integer query"),
    }
}
async fn raw_rows(replica: &Replica) -> Vec<Vec<rocky_core::SqlValue>> {
    rows(
        &replica
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .conn,
        "SELECT scope,row,fields FROM secure_row_records ORDER BY scope,row",
    )
    .await
    .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn adopting_a_seal_changes_no_row_and_writes_the_same_metadata_with_ten_or_ten_thousand_rows()
{
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let mut costs = Vec::new();
    for count in [10, 10_000] {
        let key = PrivateKey::new();
        let replica = open(&f, &dir.path().join(format!("{count}.db")), &key).await;
        insert(&f, &replica, 1, "Retained").await;
        clone_stored_row_records(&replica, count).await;
        assert_eq!(
            scalar(&replica, "SELECT count(*) FROM secure_row_records").await,
            count
        );
        let before = raw_rows(&replica).await;
        let signed = seal(&f, &replica).await;
        let before_changes = scalar(&replica, "SELECT total_changes()").await;
        assert_eq!(
            replica
                .receive_tip_statements(&[TipStatement::Seal(signed.clone())])
                .await
                .unwrap(),
            1
        );
        costs.push(scalar(&replica, "SELECT total_changes()").await - before_changes);
        assert_eq!(raw_rows(&replica).await, before);
        assert_eq!(
            replica
                .receive_tip_statements(&[TipStatement::Seal(signed)])
                .await
                .unwrap(),
            0
        );
        assert!(
            replica
                .author(
                    [2; 32],
                    vec![change(f.public, 2, None, Some(f.app().name("Sealed")))],
                    vec![]
                )
                .await
                .is_err()
        );
    }
    assert_eq!(
        costs[0], costs[1],
        "seal storage work must not grow with rows"
    );
    assert!(costs[0] > 0);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn graph_admission_rolls_back_its_database_and_memory_and_survives_reopen() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("graph.db");
    let key = PrivateKey::new();
    let replica = open(&f, &path, &key).await;
    let signed = seal(&f, &replica).await;
    let record = TipStatement::Seal(signed.clone());
    replica.inner.lock(crate::replica::Class::Background).await.conn.execute(
        "CREATE TEMP TRIGGER fail_tip_statement BEFORE INSERT ON secure_tip_statements BEGIN SELECT RAISE(ABORT,'injected graph storage failure'); END",(),
    ).await.unwrap();
    assert!(
        replica
            .receive_tip_statements(std::slice::from_ref(&record))
            .await
            .is_err()
    );
    assert!(
        replica
            .tip_graph(f.public.domain)
            .await
            .unwrap()
            .seals()
            .is_empty()
    );
    assert_eq!(
        scalar(&replica, "SELECT count(*) FROM secure_tip_statements").await,
        0
    );
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute("DROP TRIGGER fail_tip_statement", ())
        .await
        .unwrap();
    replica
        .receive_tip_statements(std::slice::from_ref(&record))
        .await
        .unwrap();
    let authority = replica.observe_authority().await;
    let before = *authority.borrow();
    assert_eq!(replica.receive_tip_statements(&[record]).await.unwrap(), 0);
    assert_eq!(replica.receive_tip_statements(&[]).await.unwrap(), 0);
    assert_eq!(*authority.borrow(), before);
    drop(replica);
    let reopened = open(&f, &path, &key).await;
    assert_eq!(
        reopened.tip_graph(f.public.domain).await.unwrap().seals(),
        vec![signed]
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn offline_writes_cross_two_continue_seals_without_changing_their_author() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&f, &dir.path().join("a.db"), &a_key).await;
    let b = open(&f, &dir.path().join("b.db"), &b_key).await;
    main(&f, &a).await;
    b.receive_tip_statements(&a.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    b.follow_bookmark(f.public.domain, "main").await.unwrap();
    let offline = insert(&f, &b, 2, "Offline").await;
    let original = offline.to_bytes().unwrap();
    advance(&f, &a).await;
    let intervening = insert(&f, &a, 1, "Online").await;
    advance(&f, &a).await;
    let all = a.tip_statements(None, 32).await.unwrap();
    b.receive_tip_statements(&all).await.unwrap();
    assert_eq!(a.followed_tip().await, b.followed_tip().await);
    a.receive(offline.clone()).await.unwrap();
    b.receive(intervening).await.unwrap();
    assert_eq!(offline.to_bytes().unwrap(), original);
    assert_eq!(
        a.snapshot(f.public).await.unwrap().rows,
        b.snapshot(f.public).await.unwrap().rows
    );
    assert_eq!(a.snapshot(f.public).await.unwrap().rows.len(), 2);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn concurrent_issuer_seals_choose_the_lower_continuation_and_carry_the_losing_write() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let b = open(&f, &dir.path().join("b.db"), &PrivateKey::new()).await;
    main(&f, &a).await;
    let created = a.tip_statements(None, 32).await.unwrap();
    b.receive_tip_statements(&created).await.unwrap();
    b.follow_bookmark(f.public.domain, "main").await.unwrap();
    let common = insert(&f, &a, 1, "Common").await;
    b.receive(common.clone()).await.unwrap();
    let statement = seal(&f, &a).await.into_statement();
    let mut variants = Vec::new();
    for replica in [&a, &b] {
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
        let signed = SignedSeal::endorse(
            statement.clone(),
            rocky_credentials::testing::lane_for(&issuer, &chain),
            &chain,
        )
        .unwrap();
        let records = vec![
            TipStatement::Seal(signed.clone()),
            bookmark(&f, "main", Some(statement.tip), signed.successor().unwrap()),
        ];
        replica.receive_tip_statements(&records).await.unwrap();
        variants.push((signed, records));
    }
    let a_write = insert(&f, &a, 2, "A continuation").await;
    let b_write = insert(&f, &b, 3, "B continuation").await;
    let expected = variants
        .iter()
        .min_by_key(|(signed, _)| signed.id().unwrap())
        .unwrap()
        .0
        .successor()
        .unwrap()
        .unwrap();
    a.receive_tip_statements(&variants[1].1).await.unwrap();
    b.receive_tip_statements(&variants[0].1).await.unwrap();
    a.receive(b_write.clone()).await.unwrap();
    b.receive(a_write.clone()).await.unwrap();
    assert_eq!(a.followed_tip().await, expected);
    assert_eq!(b.followed_tip().await, expected);
    assert_eq!(
        a.snapshot(f.public).await.unwrap().rows,
        b.snapshot(f.public).await.unwrap().rows
    );
    assert_eq!(
        a.snapshot(f.public).await.unwrap().rows.len(),
        3,
        "the write on the losing continuation applies on the winning line"
    );
    assert!(a.held_changes().await.unwrap().is_empty());
    assert!(b.held_changes().await.unwrap().is_empty());
    let loser = if a_write.operation().unwrap().header.extensions.tip == expected {
        b_write.clone()
    } else {
        a_write.clone()
    };
    HistoryCost::take();
    let required = a.required_schemas().await.unwrap();
    let cost = HistoryCost::take();
    let losing_tip = loser.operation().unwrap().header.extensions.tip;
    assert!(!required.iter().any(|(tip, _)| *tip == losing_tip));
    assert!(required.iter().any(|(tip, _)| *tip == expected));
    println!(
        "history-r1 losing probes={} off_path={}",
        cost.path_probes, cost.off_path
    );
    assert_eq!(cost.off_path, 1);
    HistoryCost::take();
    let cut = a
        .seal_contents(f.public.domain, expected, false)
        .await
        .unwrap();
    let cost = HistoryCost::take();
    println!(
        "history-r2 losing headers={} hops={}",
        cost.cut_headers, cost.cut_hops
    );
    assert_eq!(cut.advances.len(), 2);
    assert_eq!(cost.cut_headers, 2, "the sealed write is not read again");
    assert_eq!(cost.cut_hops, 1);
    let third = open(&f, &dir.path().join("third.db"), &PrivateKey::new()).await;
    third.receive(common).await.unwrap();
    third
        .receive_tip_statements(&a.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    third
        .follow_bookmark(f.public.domain, "main")
        .await
        .unwrap();
    let losing_tip = loser.operation().unwrap().header.extensions.tip;
    third.receive_held_frames(vec![loser]).await.unwrap();
    assert_eq!(third.snapshot(f.public).await.unwrap().rows.len(), 1);
    for write in [a_write, b_write] {
        third.receive(write).await.unwrap();
    }
    assert_eq!(
        third.snapshot(f.public).await.unwrap().rows,
        a.snapshot(f.public).await.unwrap().rows
    );
    assert!(third.held_changes().await.unwrap().is_empty());
    let (losing_replica, winning_replica) =
        if variants[0].0.successor().unwrap().unwrap() == losing_tip {
            (&a, &b)
        } else {
            (&b, &a)
        };
    let continued = insert(&f, losing_replica, 5, "Loser continues").await;
    winning_replica.receive(continued).await.unwrap();
    let next = insert(&f, winning_replica, 4, "Canonical next").await;
    losing_replica.receive(next).await.unwrap();
    assert_eq!(
        losing_replica.snapshot(f.public).await.unwrap().rows,
        winning_replica.snapshot(f.public).await.unwrap().rows
    );
}

async fn identity_replica(
    f: &Fixture,
    path: &Path,
    identity: &PrivateKey,
    node: &PrivateKey,
) -> (Replica, CredentialChain) {
    identity_replica_at(f, path, identity, node, f.full()).await
}
async fn identity_replica_at(
    f: &Fixture,
    path: &Path,
    identity: &PrivateKey,
    node: &PrivateKey,
    grants: Vec<ResourceGrant>,
) -> (Replica, CredentialChain) {
    let root = Authority::owner_in(
        &f.publisher,
        rocky_credentials::DatabaseContext {
            publisher: f.publisher.public_key(),
            scope: f.public.domain,
        },
    )
    .unwrap()
    .issue(identity.public_key(), grants.clone(), validity())
    .unwrap();
    let identity_chain = CredentialChain(vec![root]);
    let mut config = f.config(node, grants, &[f.public]);
    config.credentials = identity_chain.clone().complete(identity, node).unwrap();
    (
        EncryptedReplica::open(path, f.app(), config).await.unwrap(),
        identity_chain,
    )
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn returning_to_main_can_serve_a_checkpoint_signed_by_its_saved_branch_node() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let identity = PrivateKey::new();
    let original = PrivateKey::new();
    let (replica, identity_chain) = identity_replica(
        &f,
        &dir.path().join("checkpoint-lines.db"),
        &identity,
        &original,
    )
    .await;
    main(&f, &replica).await;
    insert(&f, &replica, 1, "Base").await;
    let continued = advance(&f, &replica).await;
    let TipStatement::Seal(seal) = &continued[0] else {
        panic!("seal")
    };
    let (_, records) = branch(&f, seal);
    replica.receive_tip_statements(&records).await.unwrap();
    replica
        .follow_bookmark(f.public.domain, "dev")
        .await
        .unwrap();
    let branch_node = PrivateKey::new();
    let line = LineNode {
        credentials: identity_chain
            .clone()
            .certify_member(
                &identity,
                &branch_node,
                1,
                replica
                    .revocations()
                    .await
                    .membership()
                    .unwrap()
                    .head(identity.public_key())
                    .map(|head| head.certificate),
            )
            .unwrap(),
        key: branch_node.clone(),
    };
    replica.register_line_node(line.clone()).await.unwrap();
    replica.compact(f.public.domain, 0).await.unwrap();
    let signed = replica.checkpoint(f.public).await.unwrap();
    assert_eq!(signed.signer(), branch_node.public_key());
    replica
        .follow_bookmark(f.public.domain, "main")
        .await
        .unwrap();
    let mut config = f.config(&original, f.full(), &[f.public]);
    config.credentials = identity_chain.complete(&identity, &original).unwrap();
    drop(replica);
    let replica = EncryptedReplica::open(&dir.path().join("checkpoint-lines.db"), f.app(), config)
        .await
        .unwrap();
    replica.restore_line_node(line).await.unwrap();
    assert_eq!(
        insert(&f, &replica, 2, "Main after restore")
            .await
            .operation()
            .unwrap()
            .header
            .public_key,
        original.public_key()
    );
    let peer = PrivateKey::new();
    let target = open(&f, &dir.path().join("checkpoint-joiner.db"), &peer).await;
    exchange_graphs(&replica, &target, f.public.domain).await;
    let credentials = target
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .config
        .credentials
        .clone();
    replica
        .admit_peer(peer.public_key(), &credentials, target.followed_tip().await)
        .await
        .unwrap();
    let offered = replica
        .checkpoint_offer(peer.public_key(), &credentials, f.public)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(offered.id().unwrap(), signed.id().unwrap());
    target.begin_rebootstrap(offered).await.unwrap();
    let page = replica
        .checkpoint_page(
            peer.public_key(),
            &credentials,
            f.public,
            signed.id().unwrap(),
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    target.stage_checkpoint_page(page).await.unwrap();
    target.finish_rebootstrap(f.public).await.unwrap();
    assert_eq!(target.snapshot(f.public).await.unwrap().rows.len(), 1);
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 2);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn following_a_branch_requires_its_own_node_and_returns_to_the_main_node() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let identity = PrivateKey::new();
    let original = PrivateKey::new();
    let (replica, identity_chain) =
        identity_replica(&f, &dir.path().join("lines.db"), &identity, &original).await;
    main(&f, &replica).await;
    insert(&f, &replica, 1, "Base").await;
    let continued = advance(&f, &replica).await;
    let TipStatement::Seal(signed) = &continued[0] else {
        panic!("seal")
    };
    let main_tip = replica.followed_tip().await;
    let (dev, records) = branch(&f, signed);
    replica.receive_tip_statements(&records).await.unwrap();
    replica
        .follow_bookmark(f.public.domain, "dev")
        .await
        .unwrap();
    assert_eq!(replica.followed_tip().await, dev);
    assert!(
        replica
            .author(
                [2; 32],
                vec![change(f.public, 2, None, Some(f.app().name("Wrong node")))],
                vec![]
            )
            .await
            .is_err()
    );
    let branch_node = PrivateKey::new();
    replica
        .register_line_node(LineNode {
            credentials: identity_chain
                .certify_member(
                    &identity,
                    &branch_node,
                    1,
                    replica
                        .revocations()
                        .await
                        .membership()
                        .unwrap()
                        .head(identity.public_key())
                        .map(|head| head.certificate),
                )
                .unwrap(),
            key: branch_node.clone(),
        })
        .await
        .unwrap();
    let dev_frame = insert(&f, &replica, 3, "Dev only").await;
    assert_eq!(
        dev_frame.operation().unwrap().header.public_key,
        branch_node.public_key()
    );
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 2);
    replica
        .follow_bookmark(f.public.domain, "main")
        .await
        .unwrap();
    assert_eq!(replica.followed_tip().await, main_tip);
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 1);
    let returned = insert(&f, &replica, 4, "Main again").await;
    assert_eq!(
        returned.operation().unwrap().header.public_key,
        original.public_key()
    );
    assert_eq!(
        returned.operation().unwrap().header.extensions.tip,
        main_tip
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn branch_snapshot_inherits_late_writes_already_inside_its_opening_seal() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a = open(&f, &dir.path().join("a.db"), &PrivateKey::new()).await;
    let b = open(&f, &dir.path().join("b.db"), &PrivateKey::new()).await;
    main(&f, &a).await;
    let late = insert(&f, &b, 2, "Late before branch").await;
    advance(&f, &a).await;
    a.receive(late).await.unwrap();
    let continued = advance(&f, &a).await;
    let TipStatement::Seal(signed) = &continued[0] else {
        panic!("seal")
    };
    let (_, records) = branch(&f, signed);
    a.receive_tip_statements(&records).await.unwrap();
    a.follow_bookmark(f.public.domain, "dev").await.unwrap();
    let snapshot = a.snapshot(f.public).await.unwrap();
    assert_eq!(snapshot.rows.len(), 1);
    assert_eq!(
        snapshot.rows.values().next().unwrap(),
        &f.app().name("Late before branch")
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn reopening_a_branch_waits_for_its_saved_line_node_and_returns_to_main() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("restart.db");
    let identity = PrivateKey::new();
    let original = PrivateKey::new();
    let (replica, identity_chain) = identity_replica(&f, &path, &identity, &original).await;
    let config = {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        SecureConfig {
            publisher: inner.config.publisher,
            manifest: inner.config.manifest.clone(),
            revocations: inner.config.revocations.clone(),
            node: inner.config.node.clone(),
            credentials: inner.config.credentials.clone(),
            keys: inner
                .config
                .keys
                .iter()
                .map(|key| KeyMaterial::at(key.scope, key.generation, key.key))
                .collect(),
        }
    };
    main(&f, &replica).await;
    insert(&f, &replica, 1, "Base").await;
    let continued = advance(&f, &replica).await;
    let TipStatement::Seal(signed) = &continued[0] else {
        panic!("seal")
    };
    let main_tip = replica.followed_tip().await;
    let (dev, records) = branch(&f, signed);
    replica.receive_tip_statements(&records).await.unwrap();
    replica
        .follow_bookmark(f.public.domain, "dev")
        .await
        .unwrap();
    let branch_node = PrivateKey::new();
    let line = LineNode {
        credentials: identity_chain
            .certify_member(
                &identity,
                &branch_node,
                1,
                replica
                    .revocations()
                    .await
                    .membership()
                    .unwrap()
                    .head(identity.public_key())
                    .map(|head| head.certificate),
            )
            .unwrap(),
        key: branch_node.clone(),
    };
    replica.register_line_node(line.clone()).await.unwrap();
    insert(&f, &replica, 2, "Dev before restart").await;
    drop(replica);
    let reopened = EncryptedReplica::open(&path, f.app(), config)
        .await
        .unwrap();
    assert_eq!(reopened.followed_tip().await, dev);
    let refusal = super::blockers::refused(
        reopened
            .author(
                [3; 32],
                vec![change(f.public, 3, None, Some(f.app().name("Unsaved key")))],
                vec![],
            )
            .await,
    );
    let line_node =
        |kind: &crate::BlockerKind| *kind == crate::BlockerKind::LineNode { failure: None };
    let domain = crate::domain_label(&f.public.domain);
    super::blockers::assert_named(&refusal, &domain, line_node, crate::ClearsBy::LocalWork);
    super::blockers::assert_named(
        &reopened.blockers().await.unwrap(),
        &domain,
        line_node,
        crate::ClearsBy::LocalWork,
    );
    reopened.register_line_node(line).await.unwrap();
    assert!(
        super::blockers::named(&reopened.blockers().await.unwrap(), &domain, line_node).is_none()
    );
    let frame = insert(&f, &reopened, 4, "Dev after restart").await;
    assert_eq!(
        frame.operation().unwrap().header.public_key,
        branch_node.public_key()
    );
    reopened
        .follow_bookmark(f.public.domain, "main")
        .await
        .unwrap();
    assert_eq!(reopened.followed_tip().await, main_tip);
    assert_eq!(reopened.snapshot(f.public).await.unwrap().rows.len(), 1);
    assert_eq!(
        insert(&f, &reopened, 5, "Main after restart")
            .await
            .operation()
            .unwrap()
            .header
            .public_key,
        original.public_key()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_reader_on_a_line_without_its_node_reports_the_line_node_and_why_minting_failed() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let reads = vec![grant(
        f.public,
        &[Right::Read, Right::Custody],
        &[f.app().field("display_name")],
    )];
    let (replica, _) = identity_replica_at(
        &f,
        &dir.path().join("reader.db"),
        &PrivateKey::new(),
        &PrivateKey::new(),
        reads,
    )
    .await;
    main(&f, &replica).await;
    let continued = advance(&f, &replica).await;
    let TipStatement::Seal(seal) = &continued[0] else {
        panic!("seal")
    };
    let (dev, records) = branch(&f, seal);
    replica.receive_tip_statements(&records).await.unwrap();
    replica
        .follow_bookmark(f.public.domain, "dev")
        .await
        .unwrap();
    assert_eq!(replica.followed_tip().await, dev);
    let domain = crate::domain_label(&f.public.domain);
    super::blockers::assert_named(
        &replica.blockers().await.unwrap(),
        &domain,
        |kind| *kind == crate::BlockerKind::LineNode { failure: None },
        crate::ClearsBy::LocalWork,
    );
    let failed = rocky_core::LineNodeFailure::Failed {
        error: "the vault refused the line signer".into(),
    };
    assert!(replica.record_line_node_failure(Some(failed.clone())).await);
    assert!(!replica.record_line_node_failure(Some(failed.clone())).await);
    super::blockers::assert_named(
        &replica.blockers().await.unwrap(),
        &domain,
        |kind| {
            *kind
                == crate::BlockerKind::LineNode {
                    failure: Some(failed.clone()),
                }
        },
        crate::ClearsBy::LocalWork,
    );
    replica
        .record_line_node_failure(Some(rocky_core::LineNodeFailure::MembershipLimit))
        .await;
    super::blockers::assert_named(
        &replica.blockers().await.unwrap(),
        &domain,
        |kind| {
            *kind
                == crate::BlockerKind::LineNode {
                    failure: Some(rocky_core::LineNodeFailure::MembershipLimit),
                }
        },
        crate::ClearsBy::Application,
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn backward_bookmark_close_and_move_roll_back_together_then_hold_abandoned_writes() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let replica = open(&f, &dir.path().join("rollback.db"), &key).await;
    main(&f, &replica).await;
    let genesis = replica.followed_tip().await;
    let kept = insert(&f, &replica, 1, "Kept").await;
    advance(&f, &replica).await;
    let abandoned = insert(&f, &replica, 2, "Abandoned").await;
    let peer = open(&f, &dir.path().join("rollback-peer.db"), &PrivateKey::new()).await;
    peer.receive(kept).await.unwrap();
    peer.receive_tip_statements(&replica.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    peer.follow_bookmark(f.public.domain, "main").await.unwrap();
    peer.receive(abandoned.clone()).await.unwrap();
    let old = replica.followed_tip().await;
    let mut close = seal(&f, &replica).await.into_statement();
    close.action = SealAction::Close;
    let records = vec![
        TipStatement::Seal(SignedSeal::sign(close, &f.publisher).unwrap()),
        bookmark(&f, "main", Some(old), Some(genesis)),
    ];
    replica.inner.lock(crate::replica::Class::Background).await.conn.execute(
        "CREATE TEMP TRIGGER fail_follow BEFORE UPDATE ON secure_followed_tip BEGIN SELECT RAISE(ABORT,'injected follow failure'); END",(),
    ).await.unwrap();
    assert!(replica.receive_tip_statements(&records).await.is_err());
    assert_eq!(replica.followed_tip().await, old);
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 2);
    assert!(
        replica
            .tip_graph(f.public.domain)
            .await
            .unwrap()
            .seal(old)
            .unwrap()
            .is_none()
    );
    assert!(replica.held_changes().await.unwrap().is_empty());
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute("DROP TRIGGER fail_follow", ())
        .await
        .unwrap();
    replica.receive_tip_statements(&records).await.unwrap();
    assert_eq!(replica.followed_tip().await, genesis);
    assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 1);
    let held = replica.held_changes().await.unwrap();
    assert_eq!(held.len(), 1);
    let credentials = replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .config
        .credentials
        .clone();
    let (frames, _) = replica
        .held_frame_page(
            key.public_key(),
            &credentials,
            f.public,
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].to_bytes().unwrap(), abandoned.to_bytes().unwrap());
    peer.receive_tip_statements(&replica.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    assert_eq!(peer.followed_tip().await, genesis);
    assert_eq!(
        peer.snapshot(f.public).await.unwrap().rows,
        replica.snapshot(f.public).await.unwrap().rows
    );
    assert_eq!(peer.held_changes().await.unwrap().len(), 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn offline_across_close_is_held_and_relayed_unchanged_by_every_holder() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let identity = PrivateKey::new();
    let (a_key, b_key, c_key) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let (a, _) = identity_replica(&f, &dir.path().join("a.db"), &identity, &a_key).await;
    let b = open(&f, &dir.path().join("b.db"), &b_key).await;
    let c = open(&f, &dir.path().join("c.db"), &c_key).await;
    main(&f, &a).await;
    let created = a.tip_statements(None, 32).await.unwrap();
    for replica in [&b, &c] {
        replica.receive_tip_statements(&created).await.unwrap();
        replica
            .follow_bookmark(f.public.domain, "main")
            .await
            .unwrap();
    }
    let offline = insert(&f, &b, 2, "Offline held").await;
    let mut close = seal(&f, &a).await.into_statement();
    close.action = SealAction::Close;
    let close = SignedSeal::sign(close, &f.publisher).unwrap();
    let (next, mut records) = branch(&f, &close);
    records.push(TipStatement::Seal(close.clone()));
    records.push(bookmark(&f, "main", Some(close.statement.tip), Some(next)));
    for replica in [&a, &b, &c] {
        replica.receive_tip_statements(&records).await.unwrap();
    }
    a.receive(offline.clone()).await.unwrap();
    let c_credentials = c
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .config
        .credentials
        .clone();
    let (relayed, next) = a
        .held_frame_page(
            c_key.public_key(),
            &c_credentials,
            f.public,
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap();
    assert!(next.is_none());
    assert_eq!(relayed.len(), 1);
    assert_eq!(relayed[0].to_bytes().unwrap(), offline.to_bytes().unwrap());
    c.receive_held_frames(relayed).await.unwrap();
    for replica in [&a, &b, &c] {
        assert_eq!(replica.held_changes().await.unwrap().len(), 1);
        let (offered, _) = replica
            .held_frame_page(
                c_key.public_key(),
                &c_credentials,
                f.public,
                None,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        assert_eq!(offered.len(), 1);
        assert_eq!(offered[0].to_bytes().unwrap(), offline.to_bytes().unwrap());
        assert!(replica.snapshot(f.public).await.unwrap().rows.is_empty());
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_held_difference_beyond_one_session_budget_advances_every_session_until_it_converges() {
    const HELD: u8 = 12;
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&f, &dir.path().join("held-server.db"), &a_key).await;
    let b = open(&f, &dir.path().join("held-client.db"), &b_key).await;
    main(&f, &a).await;
    let genesis = a.followed_tip().await;
    a.receive_tip_statements(&[bookmark(&f, "closed", None, Some(genesis))])
        .await
        .unwrap();
    for row in 1..=HELD {
        insert(&f, &b, row, &format!("Offline {row}")).await;
    }
    let mut statement = seal(&f, &a).await.into_statement();
    statement.action = SealAction::Close;
    let closed = SignedSeal::sign(statement, &f.publisher).unwrap();
    let (_, mut records) = branch(&f, &closed);
    let TipStatement::Opening(opening) = &records[0] else {
        panic!("opening");
    };
    let live = opening.tip().unwrap();
    records.push(TipStatement::Seal(closed));
    records.push(bookmark(&f, "main", Some(genesis), Some(live)));
    a.receive_tip_statements(&records).await.unwrap();
    let ends = || {
        (
            (&b, b_key.clone(), f.credentials(&b_key, f.full())),
            (&a, a_key.clone(), f.credentials(&a_key, f.full())),
        )
    };
    let (learning, mut teaching) = {
        let (client, server) = ends();
        crate::network::link::testing::sessions(client, server)
            .await
            .unwrap()
    };
    let (taught, closed) = tokio::join!(teaching.serve_to_end(&a), learning.close());
    taught.unwrap();
    closed.unwrap();
    b.follow_bookmark(f.public.domain, "closed").await.unwrap();
    let one_frame_page = 2048;
    let few_pages_beyond_the_budget_floor = 2 * MAX_SECURE_FRAME + 64 * 1024 + 3 * one_frame_page;
    let mut held_by_a = 0;
    for session in 1..=usize::from(HELD) {
        let (client, mut server) = {
            let (client, server) = ends();
            crate::network::link::testing::sessions(client, server)
                .await
                .unwrap()
        };
        let mut client = client.with_budget(few_pages_beyond_the_budget_floor);
        let (served, unfinished) = tokio::join!(server.serve_to_end(&a), async {
            let unfinished = client
                .sync_held_changes(&b, &[f.public], one_frame_page)
                .await
                .unwrap();
            client.close().await.unwrap();
            unfinished
        });
        served.unwrap();
        let now_held = a.held_changes().await.unwrap().len();
        if !unfinished {
            assert_eq!(now_held, usize::from(HELD));
            assert!(session > 1, "the held difference fit one session budget");
            return;
        }
        assert!(
            now_held > held_by_a,
            "session {session} re-walked the held prefix without progress"
        );
        held_by_a = now_held;
    }
    panic!("the held difference did not converge within {HELD} sessions");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn native_sessions_exchange_original_held_frames_across_followed_tips() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (a_key, b_key) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&f, &dir.path().join("held-server.db"), &a_key).await;
    let b = open(&f, &dir.path().join("held-client.db"), &b_key).await;
    main(&f, &a).await;
    let genesis = a.followed_tip().await;
    a.receive_tip_statements(&[bookmark(&f, "closed", None, Some(genesis))])
        .await
        .unwrap();
    let original = insert(&f, &b, 1, "Offline").await;
    let mut statement = seal(&f, &a).await.into_statement();
    statement.action = SealAction::Close;
    let closed = SignedSeal::sign(statement, &f.publisher).unwrap();
    let (_, mut records) = branch(&f, &closed);
    let TipStatement::Opening(opening) = &records[0] else {
        panic!("opening");
    };
    let live = opening.tip().unwrap();
    records.push(TipStatement::Seal(closed));
    records.push(bookmark(&f, "main", Some(genesis), Some(live)));
    a.receive_tip_statements(&records).await.unwrap();
    let (mut client, mut server) = crate::network::link::testing::sessions(
        (&b, b_key.clone(), f.credentials(&b_key, f.full())),
        (&a, a_key.clone(), f.credentials(&a_key, f.full())),
    )
    .await
    .unwrap();
    b.follow_bookmark(f.public.domain, "closed").await.unwrap();
    assert_ne!(a.followed_tip().await, b.followed_tip().await);
    let (served, exchanged) = tokio::join!(server.serve_to_end(&a), async {
        assert!(
            !client
                .sync_held_changes(&b, &[f.public], MAX_SECURE_FRAME / 2)
                .await
                .unwrap()
        );
        let before = client.sent_counts.held_frames;
        let (requests, scopes) = (
            client.sent_counts.held_token_requests,
            client.sent_counts.held_token_scopes,
        );
        assert!(
            !client
                .sync_held_changes(&b, &[f.public, f.private], MAX_SECURE_FRAME / 2)
                .await
                .unwrap()
        );
        assert_eq!(
            client.sent_counts.held_frames, before,
            "unchanged held frames were resent"
        );
        assert_eq!(
            client.sent_counts.held_token_requests - requests,
            1,
            "the held-change tokens of all scopes share one request"
        );
        assert_eq!(client.sent_counts.held_token_scopes - scopes, 2);
        client.close().await.unwrap();
    });
    served.unwrap();
    let () = exchanged;
    assert_eq!(a.held_changes().await.unwrap().len(), 1);
    assert_eq!(b.held_changes().await.unwrap().len(), 1);
    let held = a
        .held_frame_page(
            b_key.public_key(),
            &f.credentials(&b_key, f.full()),
            f.public,
            None,
            MAX_SECURE_FRAME,
        )
        .await
        .unwrap()
        .0;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].to_bytes().unwrap(), original.to_bytes().unwrap());
    let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
    let (dialed, _) = crate::network::link::testing::links(
        near,
        far,
        (&b, b_key.clone(), f.credentials(&b_key, f.full())),
        (&a, a_key.clone(), f.credentials(&a_key, f.full())),
    )
    .await;
    assert!(
        dialed.unwrap().holds_back_changes(&b).await.unwrap(),
        "peers on different tips prove no scopes, so they must always compare held changes"
    );
    a.inner
        .lock(crate::replica::Class::Background)
        .await
        .known_peers
        .clear();
    assert!(
        a.transfer_page(
            b_key.public_key(),
            &f.credentials(&b_key, f.full()),
            &[f.public],
            None,
            MAX_SECURE_FRAME
        )
        .await
        .is_err(),
        "evicting the peer's tip declaration does not reinterpret it as following main"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn the_owners_backward_move_beats_an_issuers_forward_move_and_revocation_resolves_again() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a_key = PrivateKey::new();
    let a = open(&f, &dir.path().join("a.db"), &a_key).await;
    let b = open(&f, &dir.path().join("b.db"), &PrivateKey::new()).await;
    main(&f, &a).await;
    b.receive_tip_statements(&a.tip_statements(None, 32).await.unwrap())
        .await
        .unwrap();
    b.follow_bookmark(f.public.domain, "main").await.unwrap();
    let common = insert(&f, &a, 1, "Common").await;
    b.receive(common).await.unwrap();
    let advanced = advance(&f, &a).await;
    b.receive_tip_statements(&advanced).await.unwrap();
    let TipStatement::Seal(earlier) = &advanced[0] else {
        panic!("seal first")
    };
    let tip = a.followed_tip().await;
    assert_eq!(b.followed_tip().await, tip);
    let issuers: Vec<_> = (0..2)
        .map(|_| {
            let key = PrivateKey::new();
            let chain = CredentialChain(vec![
                Authority::owner_in(
                    &f.publisher,
                    rocky_credentials::DatabaseContext {
                        publisher: f.publisher.public_key(),
                        scope: f.public.domain,
                    },
                )
                .unwrap()
                .issue_untrusted_issuer(key.public_key(), validity())
                .unwrap(),
            ]);
            (key, chain)
        })
        .collect();
    let endorse_move = |chain: &CredentialChain, key: &PrivateKey, from, to| {
        let TipStatement::Bookmark(unsigned) = bookmark(&f, "main", from, to) else {
            unreachable!()
        };
        TipStatement::Bookmark(
            SignedBookmarkMove::endorse(
                unsigned.into_statement(),
                rocky_credentials::testing::lane_for(key, chain),
                chain,
            )
            .unwrap(),
        )
    };

    let statement = seal(&f, &a).await.into_statement();
    let mut variants = Vec::new();
    for (replica, (key, chain)) in [&a, &b].into_iter().zip(&issuers) {
        let signed = SignedSeal::endorse(
            statement.clone(),
            rocky_credentials::testing::lane_for(key, chain),
            chain,
        )
        .unwrap();
        let records = vec![
            TipStatement::Seal(signed.clone()),
            endorse_move(chain, key, Some(tip), signed.successor().unwrap()),
        ];
        replica.receive_tip_statements(&records).await.unwrap();
        variants.push((signed, records));
    }
    a.receive_tip_statements(&variants[1].1).await.unwrap();
    b.receive_tip_statements(&variants[0].1).await.unwrap();
    let winner = usize::from(variants[1].0.id().unwrap() < variants[0].0.id().unwrap());
    let winning = variants[winner].0.successor().unwrap().unwrap();
    let next = variants[1 - winner].0.successor().unwrap().unwrap();
    assert_eq!(
        a.followed_tip().await,
        winning,
        "among two equal seals of main's tip the lower digest wins"
    );
    assert_eq!(b.followed_tip().await, winning);
    let on_winner = insert(&f, &a, 2, "On the winner").await;
    b.receive(on_winner).await.unwrap();
    assert_eq!(b.snapshot(f.public).await.unwrap().rows.len(), 2);

    let revoked = crate::tests::revoking(
        &f.publisher,
        f.public.domain.app,
        &[issuers[winner].0.public_key()],
        &[],
    );
    for replica in [&a, &b] {
        replica.learn_revocations(&revoked).await.unwrap();
        assert_eq!(
            replica.followed_tip().await,
            next,
            "revoking the winning issuer leaves its seal and move out of resolution"
        );
        let graph = replica.tip_graph(f.public.domain).await.unwrap();
        assert!(graph.revoked().contains(&variants[winner].0.id().unwrap()));
        assert_eq!(graph.seal(tip).unwrap(), Some(&variants[1 - winner].0));
        assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 1);
        assert_eq!(
            replica.held_changes().await.unwrap().len(),
            1,
            "the write on the revoked line returns as a held change"
        );
    }

    let (key, chain) = &issuers[1 - winner];
    let forward = SignedSeal::endorse(
        seal(&f, &b).await.into_statement(),
        rocky_credentials::testing::lane_for(key, chain),
        chain,
    )
    .unwrap();
    let forward_tip = forward.successor().unwrap().unwrap();
    let remaining_issuer_moves_main_forward_on_b = vec![
        TipStatement::Seal(forward.clone()),
        endorse_move(chain, key, Some(next), Some(forward_tip)),
    ];
    b.receive_tip_statements(&remaining_issuer_moves_main_forward_on_b)
        .await
        .unwrap();
    let forward_write = insert(&f, &b, 3, "Forward").await;
    let mut close = seal(&f, &a).await.into_statement();
    close.action = SealAction::Close;
    let close = SignedSeal::sign(close, &f.publisher).unwrap();
    let (back, mut owner_closes_and_moves_main_back_on_a) = branch(&f, earlier);
    owner_closes_and_moves_main_back_on_a.pop();
    owner_closes_and_moves_main_back_on_a.insert(0, TipStatement::Seal(close.clone()));
    owner_closes_and_moves_main_back_on_a.push(bookmark(&f, "main", Some(next), Some(back)));
    a.receive_tip_statements(&owner_closes_and_moves_main_back_on_a)
        .await
        .unwrap();
    assert_eq!(a.followed_tip().await, back);

    a.receive_tip_statements(&remaining_issuer_moves_main_forward_on_b)
        .await
        .unwrap();
    b.receive_tip_statements(&owner_closes_and_moves_main_back_on_a)
        .await
        .unwrap();
    a.receive(forward_write).await.unwrap();
    for replica in [&a, &b] {
        assert_eq!(
            replica.followed_tip().await,
            back,
            "whatever the digests and order, both end on the owner's move"
        );
        let graph = replica.tip_graph(f.public.domain).await.unwrap();
        assert_eq!(graph.seal(next).unwrap(), Some(&close));
        let losers = graph.losing_moves("main").unwrap();
        assert_eq!(losers.len(), 1);
        assert_eq!(
            losers[0].statement.to,
            Some(forward_tip),
            "the issuer's move is listed as a loser"
        );
        assert_eq!(replica.snapshot(f.public).await.unwrap().rows.len(), 1);
        assert_eq!(
            replica.held_changes().await.unwrap().len(),
            2,
            "the losing issuer's write is held"
        );
    }
    drop(a);
    let a = open(&f, &dir.path().join("a.db"), &a_key).await;
    assert_eq!(
        a.followed_tip().await,
        back,
        "the resolution survives reopening"
    );
    assert!(
        a.tip_graph(f.public.domain)
            .await
            .unwrap()
            .revoked()
            .contains(&variants[winner].0.id().unwrap())
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_held_cut_reports_inactive_statements_across_exchange_and_restart() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a_key = PrivateKey::new();
    let a = open(&f, &dir.path().join("a.db"), &a_key).await;
    let b_key = PrivateKey::new();
    let b = open(&f, &dir.path().join("b.db"), &b_key).await;
    for replica in [&a, &b] {
        main(&f, replica).await;
    }
    let genesis = a.followed_tip().await;
    let Cut {
        trusted,
        kept,
        late,
        revoked,
        ..
    } = cut_after_one_move(&f, genesis);
    a.receive_tip_statements(&[TipStatement::Bookmark(kept.clone())])
        .await
        .unwrap();
    b.receive_tip_statements(&[
        TipStatement::Bookmark(kept.clone()),
        TipStatement::Bookmark(late.clone()),
    ])
    .await
    .unwrap();
    for replica in [&a, &b] {
        replica.learn_revocations(&revoked).await.unwrap();
    }
    a.receive_tip_statements(&[TipStatement::Bookmark(late.clone())])
        .await
        .unwrap();
    for replica in [&a, &b] {
        let graph = replica.tip_graph(f.public.domain).await.unwrap();
        assert!(graph.moves().contains(&late));
        assert_eq!(graph.bookmark("late").unwrap(), None);
        assert_eq!(graph.past_cut.len(), 1);
    }
    let (near, far) = super::revocations::hello((&a_key, &a), (&b_key, &b), &f).await;
    near.unwrap();
    far.unwrap();
    for replica in [&a, &b] {
        let graph = replica.tip_graph(f.public.domain).await.unwrap();
        assert_eq!(graph.bookmark("kept").unwrap(), Some(genesis));
        assert!(graph.moves().contains(&late));
        assert_eq!(graph.past_cut.len(), 1);
        let past = graph.past_cut.first().unwrap();
        assert_eq!(past.identity, trusted.public_key());
        assert_eq!(past.link.lane, trusted.public_key());
        assert_eq!(past.id, late.id().unwrap());
        let held = replica.tip_statements(None, 32).await.unwrap();
        assert!(held.contains(&TipStatement::Bookmark(late.clone())));
    }
    drop(b);
    let b = open(&f, &dir.path().join("b.db"), &b_key).await;
    let graph = b.tip_graph(f.public.domain).await.unwrap();
    assert!(graph.moves().contains(&late));
    assert_eq!(graph.bookmark("late").unwrap(), None);
    assert_eq!(graph.past_cut.len(), 1);
}

struct Cut {
    trusted: PrivateKey,
    chain: CredentialChain,
    kept: SignedBookmarkMove,
    late: SignedBookmarkMove,
    revoked: RevocationSet,
}

fn trusted_lane(f: &Fixture) -> (PrivateKey, CredentialChain) {
    let trusted = PrivateKey::new();
    let chain = CredentialChain(vec![
        Authority::owner_in(
            &f.publisher,
            rocky_credentials::DatabaseContext {
                publisher: f.publisher.public_key(),
                scope: f.public.domain,
            },
        )
        .unwrap()
        .issue_trusted(trusted.public_key(), f.public.domain, now().unwrap())
        .unwrap(),
    ]);
    (trusted, chain)
}

fn cut_after_one_move(f: &Fixture, genesis: TipId) -> Cut {
    let (trusted, chain) = trusted_lane(f);
    let node_chain = chain.clone().certify(&trusted, &trusted).unwrap();
    let linked = |name: &str, link| {
        let TipStatement::Bookmark(unsigned) = bookmark(f, name, None, Some(genesis)) else {
            unreachable!()
        };
        SignedBookmarkMove::endorse_linked(
            unsigned.into_statement(),
            rocky_credentials::Signer::node(&trusted, &node_chain).unwrap(),
            &chain,
            Some(link),
        )
        .unwrap()
    };
    let first = rocky_credentials::ChainLink::first(trusted.public_key());
    let kept = linked("kept", first);
    let late = linked("late", first.next(kept.id().unwrap()));
    let revoked = cut_at(f, &trusted, 0, kept.id().unwrap());
    Cut {
        trusted,
        chain,
        kept,
        late,
        revoked,
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_seal_kept_for_a_bookmark_travels_as_inactive_evidence() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = open(&f, &dir.path().join("a.db"), &alice).await;
    let b = open(&f, &dir.path().join("b.db"), &bob).await;
    let genesis = a.followed_tip().await;
    let Cut {
        trusted,
        chain,
        kept,
        revoked,
        ..
    } = cut_after_one_move(&f, genesis);
    let node_chain = chain.clone().certify(&trusted, &trusted).unwrap();
    let late = SignedSeal::endorse_linked(
        seal(&f, &a).await.into_statement(),
        rocky_credentials::Signer::node(&trusted, &node_chain).unwrap(),
        &chain,
        Some(kept.link.unwrap().next(kept.id().unwrap())),
    )
    .unwrap();
    let dependent = bookmark(&f, "pinned", None, late.successor().unwrap());
    let past = TipStatement::Seal(late);
    for replica in [&a, &b] {
        main(&f, replica).await;
        replica
            .receive_tip_statements(&[TipStatement::Bookmark(kept.clone())])
            .await
            .unwrap();
    }
    a.receive_tip_statements(&[past.clone(), dependent.clone()])
        .await
        .unwrap();
    for replica in [&a, &b] {
        replica.learn_revocations(&revoked).await.unwrap();
    }
    let retained = a.tip_statements(None, 32).await.unwrap();
    assert!(retained.contains(&past) && retained.contains(&dependent));
    let current = bookmark(&f, "current", None, Some(genesis));
    a.receive_tip_statements(std::slice::from_ref(&current))
        .await
        .unwrap();
    for expected in [3, 0] {
        let (left, right) = super::revocations::hello((&alice, &a), (&bob, &b), &f).await;
        assert_eq!(left.unwrap().statements_sent, expected);
        assert_eq!(right.unwrap().statements_sent, 0);
        let received = b.tip_statements(None, 32).await.unwrap();
        assert!(received.contains(&current));
        assert!(received.contains(&past) && received.contains(&dependent));
        assert!(
            b.tip_graph(f.public.domain)
                .await
                .unwrap()
                .revoked()
                .contains(&past.id().unwrap())
        );
    }
}

fn cut_at(
    f: &Fixture,
    trusted: &PrivateKey,
    sequence: u64,
    id: rocky_core::Commitment,
) -> RevocationSet {
    let statement = rocky_credentials::Revocation {
        app: f.public.domain.app,
        issuer: f.publisher.public_key(),
        time: now().unwrap(),
        nodes: Default::default(),
        identities: [trusted.public_key()].into(),
        capabilities: Default::default(),
        cut: vec![rocky_credentials::Cut {
            identity: trusted.public_key(),
            lane: trusted.public_key(),
            statements: vec![rocky_credentials::Head { sequence, id }],
        }],
        mode: rocky_credentials::RevocationMode::Lost,
    };
    RevocationSet::try_from(vec![
        SignedRevocation::sign_in(
            statement,
            &f.publisher,
            &CredentialChain::default(),
            rocky_credentials::DatabaseContext {
                publisher: f.publisher.public_key(),
                scope: f.public.domain,
            },
        )
        .unwrap(),
    ])
    .unwrap()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn open_history_matches_a_full_load_after_random_branch_openings() {
    use crate::replica::tips::{STORED_DECODES, VERIFICATIONS};
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("open.db");
    let key = PrivateKey::new();
    let scope = f.public.domain;
    let mut replica = open(&f, &path, &key).await;
    main(&f, &replica).await;
    let mut seed = 41_u32;
    for _ in 0..8 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let records = advance(&f, &replica).await;
        let TipStatement::Seal(seal) = &records[0] else {
            panic!()
        };
        if seed & 0x8000 != 0 {
            replica
                .receive_tip_statements(&branch(&f, seal).1)
                .await
                .unwrap();
        }
        let stored = replica.tip_statements(None, 32).await.unwrap();
        let mut twin = rocky_credentials::TipGraph::new(scope, f.app().definition().hash());
        for statement in &stored {
            statement.append(&mut twin);
        }
        for statement in &stored {
            match statement {
                TipStatement::Seal(s) => s.verify_historic(f.publisher.public_key(), &twin),
                TipStatement::Opening(s) => s.verify_historic(f.publisher.public_key(), &twin),
                TipStatement::Bookmark(s) => s.verify_historic(f.publisher.public_key(), &twin),
                TipStatement::Checkpoint(s) => s.verify_historic(f.publisher.public_key(), &twin),
            }
            .unwrap();
        }
        twin.exclude_revoked(&f.policy).unwrap();
        replica.close().await;
        STORED_DECODES.set(0);
        VERIFICATIONS.set(0);
        replica = open(&f, &path, &key).await;
        let counts = (STORED_DECODES.get(), VERIFICATIONS.get());
        assert_eq!(replica.tip_graph(scope).await.unwrap(), twin);
        assert_eq!(
            Some(replica.followed_tip().await),
            twin.bookmark("main").unwrap()
        );
        assert_eq!(counts, (stored.len(), stored.len()));
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn open_history_restores_or_refuses_damage_before_and_between_reads() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let scope = f.public.domain;
    const FORGET_COPIES: &str =
        "DELETE FROM secure_authority_state WHERE key LIKE 'proven-history/%'";
    const DAMAGE: &str = "UPDATE secure_tip_statements SET statement=zeroblob(length(statement))";
    let raw = |path: &Path, statements: &[&str]| {
        let conn = crate::sqlite::Connection::open(path).unwrap();
        for sql in statements {
            conn.run_now(sql).unwrap();
        }
    };
    for (at, copies) in (0..4).flat_map(|at| [(at, false), (at, true)]) {
        let path = dir.path().join(format!("damaged-{at}-{copies}.db"));
        let replica = open(&f, &path, &key).await;
        main(&f, &replica).await;
        let genesis = replica.followed_tip().await;
        advance(&f, &replica).await;
        replica.close().await;
        let replica = open(&f, &path, &key).await;
        let intact = replica.tip_graph(scope).await.unwrap();
        replica.close().await;
        let file = ReplicaFile::check(&path).await.unwrap();
        let damage: &[&str] = match copies {
            true => &[DAMAGE],
            false => &[FORGET_COPIES, DAMAGE],
        };
        let result = async {
            for (index, from) in [None, Some(genesis)].into_iter().enumerate() {
                if index == at {
                    raw(&path, damage);
                }
                file.installed_tip_schema(
                    scope,
                    f.publisher.public_key(),
                    key.public_key(),
                    from,
                )
                .await?;
            }
            match at {
                2 => raw(&path, damage),
                3 => raw(
                    &path,
                    &[&format!("CREATE TRIGGER damage AFTER UPDATE OF identity ON secure_metadata BEGIN {}; END", damage.join("; "))],
                ),
                _ => {}
            }
            EncryptedReplica::open_checked(file, f.app(), f.config(&key, f.full(), &[f.public]), None).await
        }
        .await;
        if !copies {
            assert!(
                matches!(result, Err(Error::Rejected(_) | Error::Corrupt(_))),
                "read {at}"
            );
            continue;
        }
        let opened = result.unwrap();
        assert_eq!(opened.tip_graph(scope).await.unwrap(), intact, "read {at}");
        opened.close().await;
        raw(&path, &["DROP TRIGGER IF EXISTS damage"]);
        let opened = open(&f, &path, &key).await;
        assert_eq!(opened.tip_graph(scope).await.unwrap(), intact);
        opened.close().await;
        raw(&path, &[FORGET_COPIES]);
        let opened = open(&f, &path, &key).await;
        assert_eq!(
            opened.tip_graph(scope).await.unwrap(),
            intact,
            "the stored rows alone hold the whole history again"
        );
        opened.close().await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_publication_matches_rebuilding_after_an_intervening_commit() {
    use rocky_credentials::testing::{measure_history, take_history_work};
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let replica = open(&f, &dir.path().join("candidate.db"), &PrivateKey::new()).await;
    main(&f, &replica).await;
    let scope = f.public.domain;
    let mut random = 111_u32;
    let mut copies = Vec::new();
    for step in 0..16 {
        random = random.wrapping_mul(1664525).wrapping_add(1013904223);
        let signed = seal(&f, &replica).await;
        let from = signed.statement.tip;
        let next = signed.successor().unwrap();
        let mut batch = vec![
            TipStatement::Seal(signed.clone()),
            bookmark(&f, "main", Some(from), next),
        ];
        if random & 0x800 != 0 {
            batch.extend(branch(&f, &signed).1);
        }
        let fresh = batch.len();
        if random & 0x200 != 0 {
            batch.push(batch[0].clone());
            batch.push(bookmark(
                &f,
                "main",
                None,
                Some(replica.tip_graph(scope).await.unwrap().genesis()),
            ));
        }
        let mut old_preview = replica.tip_graph(scope).await.unwrap();
        for statement in &batch {
            statement.append(&mut old_preview);
        }
        measure_history();
        let preview = replica.preview_tip_statements(&batch).await.unwrap();
        assert_eq!(preview.graph(scope).unwrap(), &old_preview);
        let changed = random & 0x400 != 0;
        let before = take_history_work().graph_copies;
        if changed {
            let competing = bookmark(&f, &format!("other-{step}"), None, Some(from));
            replica.receive_tip_statements(&[competing]).await.unwrap();
        }
        let mut twin = replica.tip_graph(scope).await.unwrap();
        for statement in &batch[..fresh] {
            statement.append(&mut twin);
        }
        twin.exclude_revoked(&f.policy).unwrap();
        measure_history();
        assert_eq!(replica.publish_tip_candidate(preview).await.unwrap(), fresh);
        copies.push((
            before + take_history_work().graph_copies,
            1 + usize::from(changed),
        ));
        assert_eq!(replica.tip_graph(scope).await.unwrap(), twin);
        assert_eq!(
            Some(replica.followed_tip().await),
            twin.bookmark("main").unwrap()
        );
        assert_eq!(replica.publish_tip_statements(&batch).await.unwrap(), 0);
    }
    assert!(
        copies.iter().all(|(copies, expected)| copies == expected),
        "{copies:?}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn open_history_rechecks_changes_and_never_uses_a_partial_scan() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let key = PrivateKey::new();
    let scope = f.public.domain;
    for change in ["insert", "remove", "replace", "replace without a copy"] {
        let path = dir.path().join(format!("changed-{change}.db"));
        let replica = open(&f, &path, &key).await;
        let genesis = replica.followed_tip().await;
        let mut moves =
            ["first", "other", "start"].map(|name| (name, bookmark(&f, name, None, Some(genesis))));
        moves.sort_by_key(|(_, movement)| movement.id().unwrap());
        let [
            (main_name, main_move),
            (first_name, first),
            (other_name, other),
        ] = moves;
        replica
            .publish_tip_statements(&[main_move, first.clone()])
            .await
            .unwrap();
        replica.follow_bookmark(scope, main_name).await.unwrap();
        replica.close().await;
        let file = ReplicaFile::check(&path).await.unwrap();
        let inspect = async || {
            file.installed_tip_schema(scope, f.publisher.public_key(), key.public_key(), None)
                .await
        };
        inspect().await.unwrap().unwrap();
        let writer = crate::sqlite::Connection::open(&path).unwrap();
        let digest = first.id().unwrap().to_vec();
        writer
            .execute(
                "UPDATE secure_tip_statements SET statement=zeroblob(300000) WHERE digest=?",
                [digest.clone()],
            )
            .await
            .unwrap();
        HistoryCost::take();
        inspect().await.unwrap().unwrap();
        assert!(HistoryCost::take().peak_raw < 300000);
        writer
            .execute(
                "UPDATE secure_tip_statements SET statement=? WHERE digest=?",
                [encode(&first).unwrap(), digest.clone()],
            )
            .await
            .unwrap();
        inspect().await.unwrap().unwrap();
        match change {
            "insert" => writer
                .execute(
                    "INSERT INTO secure_tip_statements(digest,statement) VALUES(?,?)",
                    [other.id().unwrap().to_vec(), encode(&other).unwrap()],
                )
                .await
                .unwrap(),
            "remove" => writer
                .execute("DELETE FROM secure_tip_statements WHERE digest=?", [digest])
                .await
                .unwrap(),
            _ => writer
                .execute(
                    "UPDATE secure_tip_statements SET statement=? WHERE digest=?",
                    [encode(&other).unwrap(), digest],
                )
                .await
                .unwrap(),
        };
        if change == "replace without a copy" {
            writer
                .execute(
                    "DELETE FROM secure_authority_state WHERE key LIKE 'proven-history/%'",
                    (),
                )
                .await
                .unwrap();
        }
        drop(writer);
        let opened = EncryptedReplica::open_checked(
            file,
            f.app(),
            f.config(&key, f.full(), &[f.public]),
            None,
        )
        .await;
        if change == "replace without a copy" {
            assert!(matches!(opened, Err(Error::Corrupt(_))));
        } else {
            let opened = opened.unwrap();
            let graph = opened.tip_graph(scope).await.unwrap();
            for (name, held) in [
                (first_name, change != "remove"),
                (other_name, change == "insert"),
            ] {
                assert_eq!(graph.bookmark(name).unwrap(), held.then_some(genesis));
            }
            opened.close().await;
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn history_cost_observation_and_cut_walk_no_path_for_returning_and_covered_writes() {
    for rotated in [false, true] {
        for depth in [8, 16] {
            let f = Fixture::new();
            let dir = Scratch::new().await;
            let admin = open(&f, &dir.path().join("admin.db"), &PrivateKey::new()).await;
            let offline = open(&f, &dir.path().join("offline.db"), &PrivateKey::new()).await;
            let scope = f.public.domain;
            main(&f, &admin).await;
            main(&f, &offline).await;
            let mut late = Vec::new();
            for row in 1..=depth {
                if rotated {
                    insert(&f, &admin, row, "Covered").await;
                } else {
                    late.push(insert(&f, &offline, row, "Returning").await);
                }
                advance(&f, &admin).await;
            }
            if rotated {
                admin
                    .install_key_epoch(KeyMaterial::new(f.public, 2, [51; 32]))
                    .await
                    .unwrap();
                assert!(admin.earlier_epoch_due().await);
            }
            for frame in late {
                admin.receive(frame).await.unwrap();
            }
            let target = admin.followed_tip().await;
            HistoryCost::take();
            if rotated {
                assert_eq!(
                    admin.earlier_epoch_writes(scope).await.unwrap(),
                    crate::EarlierEpochWrites::Covered
                );
            }
            let seen = admin.tip_observation(scope).await.unwrap();
            let before = HistoryCost::take();
            let cut = admin.seal_contents(scope, target, false).await.unwrap();
            let after = HistoryCost::take();
            let hops = before.frame_hops + after.frame_hops;
            println!(
                "history-r9 rotated={rotated} depth={depth} observation={} cut={} total={hops}",
                before.frame_hops, after.frame_hops
            );
            assert_eq!(
                seen.operations_since_seal,
                if rotated { 0 } else { u64::from(depth) }
            );
            assert_eq!(cut.advances.is_empty(), rotated);
            assert_eq!(
                after.cut_headers,
                if rotated { 0 } else { usize::from(depth) }
            );
            assert_eq!(hops, 0);
        }
    }
}
