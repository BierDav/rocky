use super::*;
use crate::{
    Authority, CHECKPOINT_RECORD_FORMAT, CheckpointRecordStatement, PrivateKey, Revocation,
};
use rocky_core::{AppId, DomainId, MeshId};
use std::cell::Cell;

thread_local! {
    static IDS: Cell<usize> = const { Cell::new(0) };
    static INDEX_STEPS: Cell<usize> = const { Cell::new(0) };
    static SCHEMA_STEPS: Cell<usize> = const { Cell::new(0) };
    static COVERAGE_STEPS: Cell<usize> = const { Cell::new(0) };
    static VISITED_CHECKPOINTS: Cell<usize> = const { Cell::new(0) };
}
pub(crate) fn count_id() {
    IDS.with(|ids| ids.set(ids.get() + 1));
}
fn ids_computed() -> usize {
    IDS.with(Cell::get)
}
pub(super) fn count_index_step() {
    INDEX_STEPS.with(|steps| steps.set(steps.get() + 1));
}
pub(super) fn count_coverage_step() {
    COVERAGE_STEPS.with(|steps| steps.set(steps.get() + 1));
}
pub(super) fn count_schema_step() {
    SCHEMA_STEPS.with(|steps| steps.set(steps.get() + 1));
}

pub(super) fn count_visited_checkpoint() {
    VISITED_CHECKPOINTS.with(|visited| visited.set(visited.get() + 1));
}

fn chain(
    graph: &mut TipGraph,
    owner: &PrivateKey,
    signer: &PrivateKey,
    count: usize,
) -> Vec<SignedBookmarkMove> {
    let credentials = CredentialChain(vec![
        Authority::owner(owner)
            .issue_trusted(signer.public_key(), graph.scope, 100)
            .unwrap(),
    ]);
    let node = crate::testing::signer(signer, &credentials);
    let mut link = ChainLink::first(node.signing_node().unwrap());
    let mut moves = Vec::new();
    for n in 0..count {
        let signed = SignedBookmarkMove::endorse_linked(
            BookmarkMoveStatement {
                format: BOOKMARK_MOVE_FORMAT,
                scope: graph.scope,
                name: format!("b{n}"),
                from: None,
                to: Some(graph.genesis()),
            },
            node.clone(),
            &credentials,
            Some(link),
        )
        .unwrap();
        link = link.next(signed.id().unwrap());
        graph.push_move(signed.clone());
        moves.push(signed);
    }
    moves
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_cut_excludes_only_its_lane_even_after_other_statements_arrive() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let mut graph = TipGraph::new(scope, [4; 32]);
    let (owner, revoked, other) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let cut = chain(&mut graph, &owner, &revoked, 3);
    chain(&mut graph, &owner, &other, 50);
    let statement = Revocation {
        app: scope.app,
        issuer: owner.public_key(),
        time: 200,
        nodes: Default::default(),
        identities: [revoked.public_key()].into(),
        capabilities: Default::default(),
        cut: vec![Cut {
            identity: revoked.public_key(),
            lane: cut[0].endorsement().claimed_node().unwrap(),
            statements: vec![Head {
                sequence: 0,
                id: cut[0].id().unwrap(),
            }],
        }],
        mode: crate::RevocationMode::Lost,
    };
    let revocations =
        RevocationSet::try_from(vec![Authority::owner(&owner).revoke(statement).unwrap()]).unwrap();
    let past: BTreeSet<Commitment> = cut[1..].iter().map(|m| m.id().unwrap()).collect();
    graph.exclude_revoked(&revocations).unwrap();
    assert_eq!(graph.revoked(), &past);
    chain(&mut graph, &owner, &PrivateKey::new(), 1);
    graph.exclude_revoked(&revocations).unwrap();
    assert_eq!(graph.revoked(), &past);
    assert_eq!(graph.moves().len(), 54);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_line_of_seals_reads_each_listed_checkpoint_once_however_the_lists_change() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let owner = PrivateKey::new();
    let listing = |seal: u8, checkpoint: u8| {
        SignedCheckpointRecord::sign(
            CheckpointRecordStatement {
                format: CHECKPOINT_RECORD_FORMAT,
                scope,
                seal: [seal; 32],
                table: rocky_core::ResourceScope {
                    domain: scope,
                    encryption: [6; 32],
                    table: [checkpoint; 32],
                },
                checkpoint: [checkpoint; 32],
                signer: owner.public_key(),
                rows: 1,
            },
            &owner,
        )
        .unwrap()
    };
    let line = 0..40;
    let read_line = |graph: &TipGraph| {
        let before = VISITED_CHECKPOINTS.with(Cell::get);
        for seal in line.clone().map(|seal| [seal; 32]) {
            let scanned: Vec<_> = graph
                .checkpoints()
                .iter()
                .filter(|record| record.statement.seal == seal)
                .filter(|record| !graph.revoked().contains(&record.id().unwrap()))
                .collect();
            assert_eq!(graph.checkpoints_at(seal).unwrap(), scanned);
        }
        VISITED_CHECKPOINTS.with(Cell::get) - before
    };
    let mut graph = TipGraph::new(scope, [4; 32]);
    for seal in line.clone() {
        for checkpoint in 0..3 {
            graph.push_checkpoint(listing(seal, checkpoint));
        }
    }
    assert_eq!(read_line(&graph), 120, "40 seals with 3 checkpoints each");

    graph.push_checkpoint(listing(7, 9));
    assert_eq!(read_line(&graph), 121, "one arrived since");

    let revoked = graph.checkpoints()[21].id().unwrap();
    graph.revoked_mut().insert(revoked);
    assert_eq!(read_line(&graph), 121, "a revoked one is read, not listed");
    graph.revoked_mut().clear();
    assert_eq!(read_line(&graph), 121, "its return needs no new index");

    graph.checkpoints_mut().remove(0);
    assert_eq!(read_line(&graph), 120, "one was removed");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_trusted_identity_keeps_both_lanes_through_unlink_and_root_cuts() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let root = PrivateKey::new();
    let identity = PrivateKey::new();
    let nodes = [PrivateKey::new(), PrivateKey::new()];
    let grant = CredentialChain(vec![
        Authority::owner(&root)
            .issue_trusted(identity.public_key(), scope, 100)
            .unwrap(),
    ]);
    let first = grant.clone().certify(&identity, &nodes[0]).unwrap();
    let second = grant
        .certify_member(
            &identity,
            &nodes[1],
            1,
            Some(first.certificate().unwrap().id().unwrap()),
        )
        .unwrap();
    let chains = [first, second];
    let mut graph = TipGraph::new(scope, [4; 32]);
    let append = |graph: &mut TipGraph, lane: usize, n: usize| {
        let signed = SignedBookmarkMove::endorse_linked(
            BookmarkMoveStatement {
                format: BOOKMARK_MOVE_FORMAT,
                scope,
                name: format!("lane{lane}-{n}"),
                from: None,
                to: Some(graph.genesis()),
            },
            crate::Signer::node(&nodes[lane], &chains[lane]).unwrap(),
            &chains[lane].capabilities(),
            Some(
                graph
                    .next_link(&identity.public_key(), &nodes[lane].public_key())
                    .unwrap(),
            ),
        )
        .unwrap();
        graph.push_move(signed.clone());
        signed.id().unwrap()
    };
    let kept: BTreeSet<_> = (0..6).map(|n| append(&mut graph, n % 2, n)).collect();
    let unlink_statement = Revocation {
        app: scope.app,
        issuer: identity.public_key(),
        time: 200,
        nodes: [crate::PeerId::of(nodes[0].public_key())].into(),
        identities: Default::default(),
        capabilities: Default::default(),
        cut: vec![
            graph
                .heads(&identity.public_key(), &nodes[0].public_key())
                .unwrap(),
        ],
        mode: crate::RevocationMode::Lost,
    };
    let unlink =
        crate::SignedRevocation::sign(unlink_statement.clone(), &identity, &chains[0]).unwrap();
    unlink
        .verify_historic(root.public_key(), scope.app)
        .unwrap();
    for foreign_identity in [false, true] {
        let mut forged = unlink_statement.clone();
        if foreign_identity {
            forged.cut[0].identity = root.public_key();
        } else {
            forged.cut[0].lane = nodes[1].public_key();
        }
        assert!(
            crate::SignedRevocation::sign(forged, &identity, &chains[0]).is_err(),
            "an identity never cuts a sibling it did not unlink, or another identity's lane"
        );
    }
    let mut revocations = RevocationSet::try_from(vec![unlink]).unwrap();
    let after_unlink = append(&mut graph, 0, 7);
    let repeated_unlink = crate::SignedRevocation::sign(
        Revocation {
            time: 201,
            cut: vec![
                graph
                    .heads(&identity.public_key(), &nodes[0].public_key())
                    .unwrap(),
            ],
            ..unlink_statement
        },
        &identity,
        &chains[0],
    )
    .unwrap();
    let repeated = RevocationSet::try_from(vec![repeated_unlink]).unwrap();
    let before_retry = revocations.clone();
    revocations
        .merge(&repeated, root.public_key(), scope.app, 201)
        .unwrap();
    let mut reverse_retry = repeated;
    reverse_retry
        .merge(&before_retry, root.public_key(), scope.app, 201)
        .unwrap();
    assert_eq!(
        reverse_retry.cut(&identity.public_key(), &nodes[0].public_key()),
        revocations.cut(&identity.public_key(), &nodes[0].public_key())
    );
    let survivor = append(&mut graph, 1, 8);
    let root_cut = graph
        .proposed_cut(&identity.public_key(), &[nodes[1].public_key()].into())
        .unwrap()
        .0;
    let root_revoke = Authority::owner(&root)
        .revoke(Revocation {
            app: scope.app,
            issuer: root.public_key(),
            time: 300,
            nodes: Default::default(),
            identities: [identity.public_key()].into(),
            capabilities: Default::default(),
            cut: root_cut,
            mode: crate::RevocationMode::Lost,
        })
        .unwrap();
    revocations
        .merge(
            &RevocationSet::try_from(vec![root_revoke]).unwrap(),
            root.public_key(),
            scope.app,
            300,
        )
        .unwrap();
    let after_root = append(&mut graph, 1, 9);
    let later_unlink = crate::SignedRevocation::sign(
        Revocation {
            app: scope.app,
            issuer: identity.public_key(),
            time: 400,
            nodes: [crate::PeerId::of(nodes[1].public_key())].into(),
            identities: Default::default(),
            capabilities: Default::default(),
            cut: vec![
                graph
                    .heads(&identity.public_key(), &nodes[1].public_key())
                    .unwrap(),
            ],
            mode: crate::RevocationMode::Lost,
        },
        &identity,
        &chains[1],
    )
    .unwrap();
    let later_unlink = RevocationSet::try_from(vec![later_unlink]).unwrap();
    let before = revocations.clone();
    revocations
        .merge(&later_unlink, root.public_key(), scope.app, 400)
        .unwrap();
    let mut reverse = later_unlink;
    reverse
        .merge(&before, root.public_key(), scope.app, 400)
        .unwrap();
    assert_eq!(
        reverse.cut(&identity.public_key(), &nodes[1].public_key()),
        revocations.cut(&identity.public_key(), &nodes[1].public_key())
    );
    graph.exclude_revoked(&revocations).unwrap();
    assert_eq!(graph.revoked(), &[after_unlink, after_root].into());
    assert!(kept.iter().all(|id| !graph.revoked().contains(id)));
    assert!(!graph.revoked().contains(&survivor));
    assert_eq!(revocations.pruned(u64::MAX).cut_lanes().count(), 2);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn implicit_empty_unlink_cut_matches_an_explicit_empty_lane() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let root = PrivateKey::new();
    let identity = PrivateKey::new();
    let node = PrivateKey::new();
    let sibling = PrivateKey::new();
    let chain = CredentialChain(vec![
        Authority::owner(&root)
            .issue_trusted(identity.public_key(), scope, 100)
            .unwrap(),
    ])
    .certify(&identity, &node)
    .unwrap();
    let graph = TipGraph::new(scope, [4; 32]);
    let statement = Revocation {
        app: scope.app,
        issuer: identity.public_key(),
        time: 200,
        nodes: [crate::PeerId::of(node.public_key())].into(),
        identities: Default::default(),
        capabilities: Default::default(),
        cut: vec![],
        mode: crate::RevocationMode::Lost,
    };
    let implicit = crate::SignedRevocation::sign(statement.clone(), &identity, &chain).unwrap();
    let explicit = crate::SignedRevocation::sign(
        Revocation {
            cut: vec![
                graph
                    .heads(&identity.public_key(), &node.public_key())
                    .unwrap(),
            ],
            ..statement
        },
        &identity,
        &chain,
    )
    .unwrap();
    implicit
        .verify_historic(root.public_key(), scope.app)
        .unwrap();
    explicit
        .verify_historic(root.public_key(), scope.app)
        .unwrap();
    assert!(implicit.to_bytes().unwrap().len() < explicit.to_bytes().unwrap().len());
    let implicit = RevocationSet::try_from(vec![implicit]).unwrap();
    let explicit = RevocationSet::try_from(vec![explicit]).unwrap();
    let cut = implicit.cut(&identity.public_key(), &node.public_key());
    assert!(cut.is_some());
    assert_eq!(
        cut,
        explicit.cut(&identity.public_key(), &node.public_key())
    );
    for set in [&implicit, &explicit] {
        assert!(set.identity_unlinks(identity.public_key(), crate::PeerId::of(node.public_key())));
        assert!(!set.identity_unlinks(
            identity.public_key(),
            crate::PeerId::of(sibling.public_key())
        ));
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn seal_lookups_use_the_index() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let mut graph = TipGraph::new(scope, [4; 32]);
    let owner = PrivateKey::new();
    for sequence in 0..40 {
        let statement = SealStatement {
            format: SEAL_FORMAT,
            scope,
            tip: graph.genesis(),
            advances: vec![crate::AuthorMark {
                author: rocky_core::WriterId::from_bytes([1; 32]),
                sequence,
            }],
            abandoned: Vec::new(),
            action: SealAction::Continue {
                schema: graph.genesis_schema,
            },
        };
        graph.push_seal(SignedSeal::sign(statement, &owner).unwrap());
    }
    let (first, last) = (
        graph.seals()[0].id().unwrap(),
        graph.seals()[39].id().unwrap(),
    );
    assert_eq!(graph.seal_by_id(last).unwrap().id().unwrap(), last);
    let before = ids_computed();
    assert_eq!(graph.seal_by_id(last).unwrap().id().unwrap(), last);
    assert_eq!(graph.seal_by_id(first).unwrap().id().unwrap(), first);
    assert!(graph.seal_by_id([9; 32]).is_err());
    let warm = ids_computed() - before;
    assert!(
        warm <= 3 + 2,
        "three lookups at the seal list's last item each, plus the two IDs compared; {warm} IDs computed"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn walking_a_long_seal_line_hashes_each_statement_once() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let mut graph = TipGraph::new(scope, [4; 32]);
    let owner = PrivateKey::new();
    let mut tips = vec![graph.genesis()];
    for sequence in 0..64 {
        let seal = SignedSeal::sign(
            SealStatement {
                format: SEAL_FORMAT,
                scope,
                tip: *tips.last().unwrap(),
                advances: vec![crate::AuthorMark {
                    author: rocky_core::WriterId::from_bytes([1; 32]),
                    sequence,
                }],
                abandoned: Vec::new(),
                action: SealAction::Continue {
                    schema: graph.genesis_schema,
                },
            },
            &owner,
        )
        .unwrap();
        tips.push(seal.successor().unwrap().unwrap());
        graph.push_seal(seal);
    }
    let head = *tips.last().unwrap();
    let before = ids_computed();
    for tip in &tips {
        assert_eq!(graph.schema(*tip).unwrap(), graph.genesis_schema);
        assert_eq!(graph.schema_any(*tip).unwrap(), graph.genesis_schema);
        assert!(graph.succeeds_any(tips[0], *tip).unwrap() || *tip == tips[0]);
        assert_eq!(graph.line_root(*tip).unwrap(), tips[0]);
        assert_eq!(graph.late_anchor(*tip).unwrap(), *tip);
    }
    assert_eq!(graph.canonical_tip(head).unwrap(), head);
    let walked = ids_computed() - before;
    assert!(
        walked <= 2 * tips.len(),
        "walking every tip of a {}-seal line to genesis hashes its statements once each; {walked} IDs computed",
        tips.len() - 1
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_losing_continuation_anchors_its_line_at_the_tip_both_seals_continue() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let mut graph = TipGraph::new(scope, [4; 32]);
    let owner = PrivateKey::new();
    let continue_at = |tip: TipId, sequence: u64, schema: Commitment| {
        SignedSeal::sign(
            SealStatement {
                format: SEAL_FORMAT,
                scope,
                tip,
                advances: vec![crate::AuthorMark {
                    author: rocky_core::WriterId::from_bytes([1; 32]),
                    sequence,
                }],
                abandoned: Vec::new(),
                action: SealAction::Continue { schema },
            },
            &owner,
        )
        .unwrap()
    };
    let genesis = graph.genesis();
    let schema = graph.genesis_schema;
    graph.push_seal(continue_at(genesis, 0, schema));
    graph.push_seal(continue_at(genesis, 1, schema));
    let winning = graph.seal(genesis).unwrap().unwrap().clone();
    let won = winning.successor().unwrap().unwrap();
    let losing = graph
        .seals()
        .iter()
        .find(|seal| seal.id().unwrap() != winning.id().unwrap())
        .unwrap()
        .clone();
    let lost = losing.successor().unwrap().unwrap();
    assert_eq!(graph.late_anchor(won).unwrap(), won);
    assert_eq!(graph.late_anchor(genesis).unwrap(), genesis);
    assert_eq!(graph.late_anchor(lost).unwrap(), genesis);
    let beyond = continue_at(lost, 2, schema);
    let further = beyond.successor().unwrap().unwrap();
    graph.push_seal(beyond);
    assert_eq!(
        graph.late_anchor(further).unwrap(),
        genesis,
        "a later seal on the losing line anchors at the same tip"
    );
    let changed = continue_at(lost, 3, [5; 32]);
    let other_schema = changed.successor().unwrap().unwrap();
    graph.push_seal(changed);
    assert_eq!(
        graph.late_anchor(other_schema).unwrap(),
        other_schema,
        "a losing line under another schema keeps its own tip"
    );
    let mut revoked = graph.clone();
    revoked.revoked_mut().insert(losing.id().unwrap());
    assert_eq!(
        revoked.late_anchor(lost).unwrap(),
        lost,
        "a revoked losing seal does not carry its line"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn an_author_rejoins_only_where_receivers_anchor_its_losing_continuation() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let mut graph = TipGraph::new(scope, [4; 32]);
    let owner = PrivateKey::new();
    let continue_at = |tip: TipId, sequence: u64, schema: Commitment| {
        SignedSeal::sign(
            SealStatement {
                format: SEAL_FORMAT,
                scope,
                tip,
                advances: vec![crate::AuthorMark {
                    author: rocky_core::WriterId::from_bytes([1; 32]),
                    sequence,
                }],
                abandoned: Vec::new(),
                action: SealAction::Continue { schema },
            },
            &owner,
        )
        .unwrap()
    };
    let genesis = graph.genesis();
    let schema = graph.genesis_schema;
    graph.push_seal(continue_at(genesis, 0, schema));
    graph.push_seal(continue_at(genesis, 1, schema));
    let winning = graph.seal(genesis).unwrap().unwrap().clone();
    let won = winning.successor().unwrap().unwrap();
    let losing = graph
        .seals()
        .iter()
        .find(|seal| seal.id().unwrap() != winning.id().unwrap())
        .unwrap()
        .clone();
    let lost = losing.successor().unwrap().unwrap();
    assert!(graph.rejoins_after_a_lost_continue_race(lost, won).unwrap());
    assert!(!graph.rejoins_after_a_lost_continue_race(won, lost).unwrap());
    assert!(
        !graph
            .rejoins_after_a_lost_continue_race(lost, genesis)
            .unwrap(),
        "the sealed tip both seals continue is no target"
    );
    let mut revoked = graph.clone();
    revoked.revoked_mut().insert(losing.id().unwrap());
    assert_eq!(revoked.late_anchor(lost).unwrap(), lost);
    assert!(
        !revoked
            .rejoins_after_a_lost_continue_race(lost, won)
            .unwrap(),
        "receivers keep a revoked losing seal's frames on its own tip, so its author does not rejoin"
    );
    let mut sealed = graph.clone();
    sealed.push_seal(continue_at(lost, 2, schema));
    assert!(
        !sealed
            .rejoins_after_a_lost_continue_race(lost, won)
            .unwrap(),
        "a losing tip that was sealed again is a nested race"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn replacing_the_seal_list_with_one_as_long_reindexes_it() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let mut graph = TipGraph::new(scope, [4; 32]);
    let owner = PrivateKey::new();
    let line = |graph: &TipGraph, author: u8| {
        let mut tip = graph.genesis();
        let mut seals = Vec::new();
        for sequence in 0..3 {
            let seal = SignedSeal::sign(
                SealStatement {
                    format: SEAL_FORMAT,
                    scope,
                    tip,
                    advances: vec![crate::AuthorMark {
                        author: rocky_core::WriterId::from_bytes([author; 32]),
                        sequence,
                    }],
                    abandoned: Vec::new(),
                    action: SealAction::Continue {
                        schema: graph.genesis_schema,
                    },
                },
                &owner,
            )
            .unwrap();
            tip = seal.successor().unwrap().unwrap();
            seals.push(seal);
        }
        (seals, tip)
    };
    let (first, first_head) = line(&graph, 1);
    let (second, second_head) = line(&graph, 2);
    *graph.seals_mut() = first.clone();
    assert_eq!(graph.line_root(first_head).unwrap(), graph.genesis());
    assert_eq!(graph.seal(graph.genesis()).unwrap(), Some(&first[0]));
    assert_eq!(graph.continuing(first_head).unwrap(), Some(&first[2]));

    *graph.seals_mut() = second.clone();
    assert_eq!(
        graph.seal(graph.genesis()).unwrap(),
        Some(&second[0]),
        "the replaced list's seals are found at their tips"
    );
    assert_eq!(graph.continuing(second_head).unwrap(), Some(&second[2]));
    assert_eq!(graph.continuing(first_head).unwrap(), None);
    assert!(graph.schema_any(first_head).is_err());
    assert_eq!(graph.schema_any(second_head).unwrap(), graph.genesis_schema);

    graph.seals_mut().pop();
    graph.push_seal(first[2].clone());
    assert_eq!(
        graph.continuing(second_head).unwrap(),
        None,
        "a list whose last seal was swapped for another is indexed again"
    );
    assert_eq!(graph.continuing(first_head).unwrap(), Some(&first[2]));
    assert!(graph.seal_by_id(second[2].id().unwrap()).is_err());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn replacing_an_earlier_seal_under_an_unchanged_tail_reindexes_it() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let mut graph = TipGraph::new(scope, [4; 32]);
    let owner = PrivateKey::new();
    let continue_at = |tip: TipId, author: u8, schema: Commitment| {
        SignedSeal::sign(
            SealStatement {
                format: SEAL_FORMAT,
                scope,
                tip,
                advances: vec![crate::AuthorMark {
                    author: rocky_core::WriterId::from_bytes([author; 32]),
                    sequence: 0,
                }],
                abandoned: Vec::new(),
                action: SealAction::Continue { schema },
            },
            &owner,
        )
        .unwrap()
    };
    let genesis = graph.genesis();
    let removed = continue_at(genesis, 1, [5; 32]);
    let removed_tip = removed.successor().unwrap().unwrap();
    let tail = continue_at(removed_tip, 2, [5; 32]);
    graph.push_seal(removed);
    graph.push_seal(tail);
    assert_eq!(graph.schema(removed_tip).unwrap(), [5; 32]);

    let replacement = continue_at(genesis, 3, [6; 32]);
    let replacement_tip = replacement.successor().unwrap().unwrap();
    graph.seals_mut()[0] = replacement;
    assert!(
        graph.schema(removed_tip).is_err(),
        "a tip whose seal was replaced is no longer known"
    );
    assert_eq!(
        graph.schema(replacement_tip).unwrap(),
        [6; 32],
        "the replacement seal's tip is found under its own schema"
    );
}

fn replica_seals(scope: Scope, schema: Commitment, owner: &PrivateKey) -> Vec<SignedSeal> {
    let identity = PrivateKey::from_bytes(&[2; 32]);
    let grant = CredentialChain(vec![
        Authority::owner(owner)
            .issue_trusted(identity.public_key(), scope, 100)
            .unwrap(),
    ]);
    let mut lanes: Vec<_> = (0..64)
        .map(|lane| {
            let node = PrivateKey::from_bytes(&[lane + 3; 32]);
            let credentials = grant.clone().certify(&identity, &node).unwrap();
            let link = ChainLink::first(node.public_key());
            (node, credentials, link)
        })
        .collect();
    let mut tip = genesis_tip(schema);
    let mut seals = Vec::new();
    let (races, _) = lanes.as_chunks_mut::<4>();
    for depth in 0..1024 {
        let race = depth % races.len();
        let race = races[race]
            .iter_mut()
            .map(|(node, credentials, link)| {
                let seal = SignedSeal::endorse_linked(
                    SealStatement {
                        format: SEAL_FORMAT,
                        scope,
                        tip,
                        advances: Vec::new(),
                        abandoned: Vec::new(),
                        action: SealAction::Continue { schema },
                    },
                    crate::Signer::node(node, credentials).unwrap(),
                    &grant,
                    Some(*link),
                )
                .unwrap();
                let id = seal.id().unwrap();
                *link = link.next(id);
                (id, seal)
            })
            .collect::<Vec<_>>();
        tip = TipId(race.iter().map(|(id, _)| *id).min().unwrap());
        seals.extend(race);
    }
    seals.sort_unstable_by_key(|(id, _)| *id);
    seals.into_iter().map(|(_, seal)| seal).collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn loading_seal_races_indexes_each_statement_and_resolves_each_tip_once_per_mode() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let schema = [4; 32];
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let seals = replica_seals(scope, schema, &owner);
    let mut graph = TipGraph::new(scope, schema);
    let index_before = INDEX_STEPS.with(Cell::get);
    let schema_before = SCHEMA_STEPS.with(Cell::get);
    for seal in seals {
        graph.push_seal(seal);
    }
    for seal in graph.seals() {
        seal.verify_historic(owner.public_key(), &graph).unwrap();
    }
    assert_eq!(SCHEMA_STEPS.with(Cell::get) - schema_before, 1023);

    let mut parents = BTreeSet::new();
    for seal in graph.seals() {
        let tip = seal.successor().unwrap().unwrap();
        assert_eq!(graph.schema_any(tip).unwrap(), schema);
        if parents.insert(seal.statement.tip) {
            assert_eq!(graph.schema(tip).unwrap(), schema);
        } else {
            assert!(matches!(graph.schema(tip), Err(Error::LosingSeal)));
        }
    }
    assert_eq!(parents.len(), 1024);
    assert_eq!(
        INDEX_STEPS.with(Cell::get) - index_before,
        graph.seals().len()
    );
    assert_eq!(
        SCHEMA_STEPS.with(Cell::get) - schema_before,
        2 * graph.seals().len()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn cached_schemas_follow_seal_precedence_revocations_and_genesis_changes() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let schema = [4; 32];
    let mut graph = TipGraph::new(scope, schema);
    let child = |tip, author| {
        SignedSeal::sign(
            SealStatement {
                format: SEAL_FORMAT,
                scope,
                tip,
                advances: vec![AuthorMark {
                    author: rocky_core::WriterId::from_bytes([author; 32]),
                    sequence: 0,
                }],
                abandoned: Vec::new(),
                action: SealAction::Continue { schema },
            },
            &PrivateKey::from_bytes(&[1; 32]),
        )
        .unwrap()
    };
    let mut race = [child(graph.genesis(), 1), child(graph.genesis(), 2)];
    race.sort_by_key(|seal| seal.id().unwrap());
    let [winning, losing] = race;
    let lost = losing.successor().unwrap().unwrap();
    let descendant = child(lost, 3);
    let head = descendant.successor().unwrap().unwrap();
    graph.push_seal(descendant);
    assert!(graph.schema_any(head).is_err());
    graph.push_seal(losing);
    assert_eq!(graph.schema(head).unwrap(), schema);
    assert_eq!(graph.schema_any(head).unwrap(), schema);

    let winner = winning.id().unwrap();
    graph.push_seal(winning);
    assert!(matches!(graph.schema(head), Err(Error::LosingSeal)));
    assert_eq!(graph.schema_any(head).unwrap(), schema);
    graph.revoked_mut().insert(winner);
    assert_eq!(graph.schema(head).unwrap(), schema);
    graph.revoked_mut().clear();
    assert!(matches!(graph.schema(head), Err(Error::LosingSeal)));

    graph.genesis_schema = [5; 32];
    assert!(graph.schema_any(head).is_err());
    graph.genesis_schema = schema;
    assert_eq!(graph.schema_any(head).unwrap(), schema);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn later_seals_inherit_abandoned_writes() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let mut graph = TipGraph::new(scope, [4; 32]);
    let owner = PrivateKey::new();
    let mark = |author: u8, sequence| crate::AuthorMark {
        author: rocky_core::WriterId::from_bytes([author; 32]),
        sequence,
    };
    let sign = |tip, abandoned| {
        let statement = SealStatement {
            format: SEAL_FORMAT,
            scope,
            tip,
            advances: Vec::new(),
            abandoned,
            action: SealAction::Continue { schema: [4; 32] },
        };
        SignedSeal::sign(statement, &owner)
    };
    let mut tip = graph.genesis();
    for (abandoned, inherited) in [
        (vec![mark(2, 5)], vec![mark(2, 5)]),
        (vec![mark(1, 3)], vec![mark(1, 3), mark(2, 5)]),
        (Vec::new(), vec![mark(1, 3), mark(2, 5)]),
        (vec![mark(1, 4)], vec![mark(1, 4), mark(2, 5)]),
        (vec![mark(1, 2)], vec![mark(1, 4), mark(2, 5)]),
    ] {
        let seal = sign(tip, abandoned).unwrap();
        tip = seal.successor().unwrap().unwrap();
        graph.push_seal(seal.clone());
        assert_eq!(graph.abandoned_writes(&seal).unwrap().as_ref(), inherited);
    }
    for unordered in [vec![mark(2, 0), mark(1, 0)], vec![mark(1, 0), mark(1, 1)]] {
        assert!(sign(tip, unordered).is_err());
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn complete_cuts_keep_exactly_the_ancestors_of_their_heads_across_forks_and_stages() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let signer = PrivateKey::from_bytes(&[2; 32]);
    let credentials = CredentialChain(vec![
        Authority::owner(&owner)
            .issue_trusted(signer.public_key(), scope, 100)
            .unwrap(),
    ]);
    let node = crate::testing::signer(&signer, &credentials);
    let lane = node.signing_node().unwrap();
    for seed in [17_u64, 71, 79, 181, 379, 569] {
        let mut state = seed;
        let mut choose = |count: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            ((state >> 32) as usize) % count
        };
        let mut graph = TipGraph::new(scope, [4; 32]);
        let mut links = BTreeMap::new();
        let mut tips = Vec::new();
        for n in 0..64 {
            let mut link = if tips.is_empty() {
                ChainLink::first(lane)
            } else {
                let parent = if n % 5 == 0 {
                    choose(tips.len())
                } else {
                    tips.len() - 1
                };
                let (id, previous): (Commitment, ChainLink) = tips[parent];
                previous.next(id)
            };
            let statement = SealStatement {
                format: SEAL_FORMAT,
                scope,
                tip: graph.genesis(),
                advances: vec![crate::AuthorMark {
                    author: rocky_core::WriterId::from_bytes([1; 32]),
                    sequence: n,
                }],
                abandoned: Vec::new(),
                action: SealAction::Continue {
                    schema: graph.genesis_schema,
                },
            };
            if n % 7 == 1 {
                link = link.branch(&statement).unwrap();
            }
            graph
                .check_predecessor(
                    signer.public_key(),
                    &link,
                    Some(ChainLink::stage_of(&statement).unwrap()),
                )
                .unwrap();
            let seal =
                SignedSeal::endorse_linked(statement, node.clone(), &credentials, Some(link))
                    .unwrap();
            let id = seal.id().unwrap();
            graph.push_seal(seal);
            tips.push((id, link));
            links.insert(id, link);
        }
        let mut heads = BTreeSet::new();
        for _ in 0..4 {
            let (id, link) = tips[choose(tips.len())];
            heads.insert(Head {
                id,
                sequence: link.sequence,
            });
        }
        let mut kept = BTreeSet::new();
        for head in &heads {
            let mut cursor = Some(head.id);
            while let Some(id) = cursor {
                kept.insert(id);
                cursor = links[&id].previous;
            }
        }
        let statement = Revocation {
            app: scope.app,
            issuer: owner.public_key(),
            time: 200,
            nodes: Default::default(),
            identities: [signer.public_key()].into(),
            capabilities: Default::default(),
            cut: vec![Cut {
                identity: signer.public_key(),
                lane,
                statements: heads.into_iter().collect(),
            }],
            mode: crate::RevocationMode::Lost,
        };
        let revocations =
            RevocationSet::try_from(vec![Authority::owner(&owner).revoke(statement).unwrap()])
                .unwrap();
        graph.exclude_revoked(&revocations).unwrap();
        for (id, _) in tips {
            assert_eq!(
                graph.revoked().contains(&id),
                !kept.contains(&id),
                "seed {seed}"
            );
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn one_removal_waits_for_a_complete_walk_on_every_lane_it_names() {
    let scope = Scope {
        mesh: MeshId([1; 16]),
        app: AppId([2; 16]),
        domain: DomainId([3; 16]),
    };
    let mut graph = TipGraph::new(scope, [4; 32]);
    let (owner, first, second) = (PrivateKey::new(), PrivateKey::new(), PrivateKey::new());
    let a = chain(&mut graph, &owner, &first, 2);
    let b = chain(&mut graph, &owner, &second, 3);
    let head = |signer: &PrivateKey, item: &SignedBookmarkMove| Cut {
        identity: signer.public_key(),
        lane: item.link.unwrap().lane,
        statements: vec![Head {
            id: item.id().unwrap(),
            sequence: item.link.unwrap().sequence,
        }],
    };
    let mut cut = vec![head(&first, &a[0]), head(&second, &b[2])];
    cut.sort_by_key(|cut| cut.identity);
    let signed = Authority::owner(&owner)
        .revoke(Revocation {
            app: scope.app,
            issuer: owner.public_key(),
            time: 200,
            nodes: Default::default(),
            identities: [first.public_key(), second.public_key()].into(),
            capabilities: Default::default(),
            cut,
            mode: crate::RevocationMode::Lost,
        })
        .unwrap();
    let revocations = RevocationSet::try_from(vec![signed]).unwrap();
    graph.moves_mut().remove(a.len() + 1);
    graph.exclude_revoked(&revocations).unwrap();
    assert!(graph.revoked().is_empty());
    assert!(graph.past_cut.is_empty());
    graph.push_move(b[1].clone());
    graph.exclude_revoked(&revocations).unwrap();
    assert_eq!(graph.revoked(), &[a[1].id().unwrap()].into());
}

pub(super) mod history_cost;

type Marks = Vec<crate::AuthorMark>;

fn first_seal_by_walking(
    graph: &TipGraph,
    target: TipId,
    anchor: TipId,
    (author, sequence): (rocky_core::WriterId, u64),
) -> Option<bool> {
    let mut path = Vec::new();
    let mut tip = target;
    while tip != anchor {
        let seal = graph.parent_seal(tip).unwrap().unwrap();
        path.push(seal);
        tip = seal.statement.tip;
    }
    let first = path.into_iter().rev().find(|seal| {
        seal.statement
            .advances
            .iter()
            .any(|mark| mark.author == author && sequence <= mark.sequence)
    })?;
    let left_out = graph.abandoned_writes(first).unwrap();
    Some(
        !left_out
            .iter()
            .any(|mark| mark.author == author && sequence <= mark.sequence),
    )
}

struct CoveredLine {
    graph: TipGraph,
    owner: PrivateKey,
    tips: Vec<TipId>,
}
impl CoveredLine {
    fn new() -> Self {
        let scope = Scope {
            mesh: MeshId([1; 16]),
            app: AppId([2; 16]),
            domain: DomainId([3; 16]),
        };
        let graph = TipGraph::new(scope, [4; 32]);
        Self {
            tips: vec![graph.genesis()],
            graph,
            owner: PrivateKey::from_bytes(&[7; 32]),
        }
    }
    fn seal(&mut self, tip: TipId, advances: Marks, abandoned: Marks) -> TipId {
        let seal = SignedSeal::sign(
            SealStatement {
                format: SEAL_FORMAT,
                scope: self.graph.scope,
                tip,
                advances,
                abandoned,
                action: SealAction::Continue { schema: [4; 32] },
            },
            &self.owner,
        )
        .unwrap();
        let next = seal.successor().unwrap().unwrap();
        self.graph.push_seal(seal);
        next
    }
    fn extend(&mut self, seals: u64) {
        for _ in 0..seals {
            let at = self.tips.len() as u64;
            let mark = |author: u8, sequence| crate::AuthorMark {
                author: rocky_core::WriterId::from_bytes([author; 32]),
                sequence,
            };
            let mut advances = vec![mark(1, 2 * at)];
            if at.is_multiple_of(3) {
                advances.push(mark(2, 5 * at));
            }
            let abandoned = match at % 7 {
                5 => vec![mark(1, 2 * at - 1), mark(2, 5 * at - 12)],
                _ => Vec::new(),
            };
            let tip = self.tips[self.tips.len() - 1];
            let next = self.seal(tip, advances, abandoned);
            self.tips.push(next);
        }
    }
    fn check(&self, target: usize) {
        for anchor in 0..=target {
            let seals = (self.tips[anchor], self.tips[target]);
            for author in [1, 2, 3] {
                let author = rocky_core::WriterId::from_bytes([author; 32]);
                let walked = |sequence| {
                    first_seal_by_walking(&self.graph, seals.1, seals.0, (author, sequence))
                };
                for sequence in 0..=5 * self.tips.len() as u64 {
                    let decision = self
                        .graph
                        .first_seal_decision(seals, author, sequence)
                        .unwrap();
                    assert_eq!(
                        decision.map(|decision| decision.kept),
                        walked(sequence),
                        "seals {anchor}..{target}, sequence {sequence}"
                    );
                    if let Some(decision) = decision {
                        assert!(decision.through >= sequence);
                        assert_eq!(walked(decision.through), Some(decision.kept));
                    }
                }
            }
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn the_first_covering_seal_is_the_one_a_walk_finds_also_after_a_lost_race() {
    let mut line = CoveredLine::new();
    line.extend(16);
    for target in [16, 9, 0, 16] {
        line.check(target);
    }
    let rival = line.seal(
        line.tips[10],
        vec![crate::AuthorMark {
            author: rocky_core::WriterId::from_bytes([2; 32]),
            sequence: 47,
        }],
        Vec::new(),
    );
    let losing = line.tips.split_off(11);
    line.tips.push(rival);
    line.check(11);
    assert!(
        line.graph
            .first_seal_decision(
                (losing[0], rival),
                rocky_core::WriterId::from_bytes([1; 32]),
                1
            )
            .is_err(),
        "a tip of the losing side has no place on the winning path"
    );
    assert!(
        line.graph
            .first_seal_decision(
                (rival, line.tips[3]),
                rocky_core::WriterId::from_bytes([1; 32]),
                1
            )
            .is_err(),
        "a path does not lead backwards"
    );
    line.extend(6);
    line.check(17);
    line.tips.truncate(11);
    line.tips.extend(losing);
    line.check(16);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn a_new_seal_adds_one_step_to_the_coverage_of_a_long_path() {
    let steps = || COVERAGE_STEPS.with(Cell::get);
    let ask = |line: &CoveredLine, target: TipId| {
        let author = rocky_core::WriterId::from_bytes([1; 32]);
        line.graph
            .first_seal_decision((line.tips[0], target), author, 1)
            .unwrap()
    };
    let mut line = CoveredLine::new();
    for length in [32, 320] {
        line.extend(length - (line.tips.len() as u64 - 1));
        let newest = line.tips.len() - 1;
        ask(&line, line.tips[newest]);
        let before = steps();
        for tip in line.tips.clone() {
            ask(&line, tip);
        }
        assert_eq!(steps(), before, "asking again walks nothing");
        line.extend(1);
        ask(&line, line.tips[newest + 1]);
        assert_eq!(steps(), before + 1, "after {length} seals");
    }
}
