use super::*;

thread_local! {
    pub(in crate::tips) static STEPS: Cell<usize> = const { Cell::new(0) };
}

impl TipGraph {
    fn independent_anchor(&self, tip: TipId) -> Result<TipId, Error> {
        if self.schema(tip).is_ok() {
            return Ok(tip);
        }
        let Ok(schema) = self.schema_any(tip) else {
            return Ok(tip);
        };
        let mut cursor = tip;
        let mut visited = BTreeSet::new();
        while visited.insert(cursor) {
            let Some(seal) = self.continued(cursor)? else {
                return Ok(tip);
            };
            if self.revoked.contains(&cursor.0) {
                return Ok(tip);
            }
            cursor = seal.statement.tip;
            if let Ok(active) = self.schema(cursor) {
                return Ok(if active == schema { cursor } else { tip });
            }
        }
        Err(denied("cyclic tip graph"))
    }
    fn scan_bookmark(&self, name: &str) -> Result<BookmarkWalk<'_>, Error> {
        let mut cursor = None;
        let mut losers = Vec::new();
        let mut path = Vec::new();
        let mut visited = std::collections::BTreeSet::new();
        while visited.insert(cursor) {
            let mut candidates = Vec::new();
            for movement in self.moves.iter().filter(|movement| {
                movement.statement.scope == self.scope
                    && movement.statement.name == name
                    && movement.statement.from == cursor
            }) {
                let id = movement.id()?;
                if self.revoked.contains(&id) {
                    continue;
                }
                candidates.push((self.precedence(movement.endorsement(), id), movement));
            }
            candidates.sort_by_key(|candidate| candidate.0);
            let mut winner = None;
            for (_, movement) in candidates {
                let target = movement
                    .statement
                    .to
                    .map(|tip| self.canonical_tip(tip))
                    .transpose();
                if let Ok(target) = target
                    && (target.is_none() || target != cursor)
                    && winner.is_none()
                {
                    winner = Some(target);
                } else {
                    losers.push(movement);
                }
            }
            match winner {
                Some(target) => {
                    if let (Some(from), Some(to)) = (cursor, target) {
                        path.push((from, to));
                    }
                    cursor = target;
                }
                None => return Ok((cursor, losers, path)),
            }
        }
        Ok((cursor, losers, path))
    }
}

fn empty() -> TipGraph {
    TipGraph::new(
        Scope {
            mesh: MeshId([1; 16]),
            app: AppId([2; 16]),
            domain: DomainId([3; 16]),
        },
        [4; 32],
    )
}

fn movement(graph: &mut TipGraph, owner: &PrivateKey, name: &str, from: Option<TipId>, to: TipId) {
    graph.push_move(
        SignedBookmarkMove::sign(
            BookmarkMoveStatement {
                format: BOOKMARK_MOVE_FORMAT,
                scope: graph.scope,
                name: name.into(),
                from,
                to: Some(to),
            },
            owner,
        )
        .unwrap(),
    );
}

fn extend(
    graph: &mut TipGraph,
    owner: &PrivateKey,
    tip: TipId,
    sequence: u64,
    opens: bool,
) -> TipId {
    let mark = AuthorMark {
        author: rocky_core::WriterId::from_bytes([(sequence % 3) as u8; 32]),
        sequence,
    };
    let seal = SignedSeal::sign(
        SealStatement {
            format: SEAL_FORMAT,
            scope: graph.scope,
            tip,
            advances: vec![mark],
            abandoned: if sequence.is_multiple_of(5) {
                vec![mark]
            } else {
                Vec::new()
            },
            action: SealAction::Continue {
                schema: graph.genesis_schema,
            },
        },
        owner,
    )
    .unwrap();
    let next = if opens {
        let opening = SignedTipOpening::sign(
            TipOpeningStatement {
                format: TIP_OPENING_FORMAT,
                scope: graph.scope,
                seal: seal.id().unwrap(),
                schema: graph.genesis_schema,
            },
            owner,
        )
        .unwrap();
        let opened = opening.tip().unwrap();
        graph.push_opening(opening);
        opened
    } else {
        seal.successor().unwrap().unwrap()
    };
    graph.push_seal(seal);
    next
}

fn by_id(graph: &mut TipGraph) {
    graph.seals_mut().sort_unstable_by_key(|s| s.id().unwrap());
    graph.moves_mut().sort_unstable_by_key(|m| m.id().unwrap());
}

fn verify(graph: &TipGraph, owner: &PrivateKey, order: impl IntoIterator<Item = usize>) {
    let mut verified = BTreeSet::new();
    for position in order {
        assert!(verified.insert(position));
        graph.seals()[position]
            .verify_historic(owner.public_key(), graph)
            .unwrap();
    }
    assert_eq!(verified.len(), graph.seals().len());
    for movement in graph.moves() {
        movement.verify_historic(owner.public_key(), graph).unwrap();
    }
    for opening in graph.openings() {
        opening.verify_historic(owner.public_key(), graph).unwrap();
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_in_id_order_visits_each_move_once_and_folds_at_most_two_seals_per_step() {
    let mut graph = empty();
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let mut tip = graph.genesis();
    movement(&mut graph, &owner, "main", None, tip);
    for sequence in 1..=1000 {
        let next = extend(&mut graph, &owner, tip, sequence, false);
        movement(&mut graph, &owner, "main", Some(tip), next);
        tip = next;
    }
    by_id(&mut graph);
    STEPS.set(0);
    verify(&graph, &owner, graph.seal_verification_order().unwrap());
    crate::testing::measure_history();
    assert_eq!(graph.bookmark("main").unwrap(), Some(tip));
    let visits = crate::testing::take_history_work().moves;
    println!(
        "history-cost seals={} steps={} moves={} visits={}",
        graph.seals().len(),
        STEPS.get(),
        graph.moves().len(),
        visits
    );
    assert!(STEPS.get() <= 2 * graph.seals().len());
    assert_eq!(visits, graph.moves().len());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_path_order_matches_id_order_with_forks_openings_removals_and_moves_back() {
    for mut seed in [17_u64, 71, 79, 181, 379, 569] {
        let mut choose = |count: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            ((seed >> 32) as usize) % count
        };
        let mut graph = empty();
        let owner = PrivateKey::from_bytes(&[1; 32]);
        let mut tips = vec![graph.genesis()];
        movement(&mut graph, &owner, "main", None, tips[0]);
        for sequence in 1..=64 {
            let from = if sequence % 6 == 0 {
                tips[choose(tips.len())]
            } else {
                *tips.last().unwrap()
            };
            let next = extend(&mut graph, &owner, from, sequence, sequence % 7 == 0);
            movement(&mut graph, &owner, "main", Some(from), next);
            if sequence % 5 == 0 {
                movement(
                    &mut graph,
                    &owner,
                    "main",
                    Some(next),
                    tips[choose(tips.len())],
                );
            }
            if sequence % 9 == 0 {
                movement(&mut graph, &owner, "other", None, next);
            }
            tips.push(next);
        }
        by_id(&mut graph);
        let mut twin = graph.clone();
        verify(&twin, &owner, 0..twin.seals().len());
        verify(&graph, &owner, graph.seal_verification_order().unwrap());
        for _ in 0..6 {
            for &tip in tips.iter().rev().chain(&tips) {
                assert_eq!(
                    graph.late_anchor(tip).unwrap(),
                    twin.independent_anchor(tip).unwrap()
                );
            }
            for name in ["main", "other", "absent"] {
                assert_eq!(
                    graph.bookmark_walk(name).unwrap(),
                    twin.scan_bookmark(name).unwrap()
                );
            }
            for (seal, old) in graph.seals().iter().zip(twin.seals()) {
                assert_eq!(
                    graph.seal_frontier(seal).unwrap(),
                    twin.seal_frontier(old).unwrap()
                );
                assert_eq!(
                    graph.abandoned_writes(seal).unwrap(),
                    twin.abandoned_writes(old).unwrap()
                );
                assert_eq!(
                    graph.seal(seal.statement.tip).unwrap(),
                    twin.seal(old.statement.tip).unwrap()
                );
            }
            let removed = [
                graph.seals()[choose(graph.seals().len())].id().unwrap(),
                graph.moves()[choose(graph.moves().len())].id().unwrap(),
            ];
            graph.revoked_mut().extend(removed);
            twin.revoked_mut().extend(removed);
        }
    }
}

thread_local! {
    pub(in crate::tips) static UPDATES: Cell<usize> = const { Cell::new(0) };
    pub(in crate::tips) static RESTORES: Cell<usize> = const { Cell::new(0) };
    pub(in crate::tips) static VECTOR_BYTES: Cell<usize> = const { Cell::new(0) };
    static DEPTH: Cell<usize> = const { Cell::new(0) };
    static INHERITED: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

pub(in crate::tips) fn depth(level: usize) {
    DEPTH.update(|peak| peak.max(level));
}

pub(in crate::tips) fn inherited(marks: usize) {
    INHERITED.update(|total| total + marks);
}

pub(in crate::tips) fn peak(active: usize, saved: usize) {
    PEAK.update(|(writers, slots)| (writers.max(active), slots.max(saved)));
}

fn racing_admins(owner: &PrivateKey, levels: u64) -> (TipGraph, TipId) {
    let mut graph = empty();
    let mut admins = [2, 3].map(|seed| {
        let identity = PrivateKey::from_bytes(&[seed; 32]);
        let node = PrivateKey::from_bytes(&[seed + 2; 32]);
        let grant = CredentialChain(vec![
            Authority::owner(owner)
                .issue_trusted(identity.public_key(), graph.scope, 100)
                .unwrap(),
        ]);
        let chain = grant.clone().certify(&identity, &node).unwrap();
        let link = ChainLink::first(node.public_key());
        (node, grant, chain, link)
    });
    let mut tip = graph.genesis();
    movement(&mut graph, owner, "main", None, tip);
    for sequence in 1..=levels {
        let mut successors = Vec::new();
        for (node, grant, chain, link) in &mut admins {
            let signer = crate::Signer::node(node, chain).unwrap();
            let seal = SignedSeal::endorse_linked(
                SealStatement {
                    format: SEAL_FORMAT,
                    scope: graph.scope,
                    tip,
                    advances: vec![AuthorMark {
                        author: rocky_core::WriterId::from_bytes([7; 32]),
                        sequence,
                    }],
                    abandoned: Vec::new(),
                    action: SealAction::Continue {
                        schema: graph.genesis_schema,
                    },
                },
                signer.clone(),
                grant,
                Some(*link),
            )
            .unwrap();
            let next = seal.successor().unwrap().unwrap();
            *link = link.next(seal.id().unwrap());
            let moved = SignedBookmarkMove::endorse_linked(
                BookmarkMoveStatement {
                    format: BOOKMARK_MOVE_FORMAT,
                    scope: graph.scope,
                    name: "main".into(),
                    from: Some(tip),
                    to: Some(next),
                },
                signer,
                grant,
                Some(*link),
            )
            .unwrap();
            *link = link.next(moved.id().unwrap());
            graph.push_seal(seal);
            graph.push_move(moved);
            successors.push(next);
        }
        tip = successors.into_iter().min().unwrap();
    }
    by_id(&mut graph);
    (graph, tip)
}

fn forked(owner: &PrivateKey, levels: u64, openings: bool) -> TipGraph {
    let mut graph = empty();
    let mut tip = graph.genesis();
    for depth in 1..=levels {
        let next = extend(&mut graph, owner, tip, depth, openings);
        let mut side = if openings {
            let seal = graph.seals().last().unwrap().id().unwrap();
            let opening = SignedTipOpening::sign(
                TipOpeningStatement {
                    format: TIP_OPENING_FORMAT,
                    scope: graph.scope,
                    seal,
                    schema: [9; 32],
                },
                owner,
            )
            .unwrap();
            let opened = opening.tip().unwrap();
            graph.push_opening(opening);
            opened
        } else {
            tip
        };
        for step in 1..=12 {
            side = extend(&mut graph, owner, side, levels + step, openings);
        }
        tip = next;
    }
    by_id(&mut graph);
    graph
}

fn verify_cost(graph: &TipGraph, owner: &PrivateKey, shape: &str) {
    STEPS.set(0);
    DEPTH.set(0);
    UPDATES.set(0);
    RESTORES.set(0);
    VECTOR_BYTES.set(0);
    INHERITED.set(0);
    PEAK.set((0, 0));
    verify(graph, owner, graph.seal_verification_order().unwrap());
    let steps = STEPS.get();
    let inherited = INHERITED.get();
    let (active, saved) = PEAK.get();
    let depth = DEPTH.get();
    let seals = graph.seals().len();
    let height_limit = (seals + 1).ilog2() as usize;
    let updates = UPDATES.get();
    let restores = RESTORES.get();
    let vector_bytes = VECTOR_BYTES.get();
    assert_eq!(
        updates,
        graph
            .seals()
            .iter()
            .map(|s| s.statement.advances.len())
            .sum::<usize>()
    );
    assert!(restores <= updates);
    assert_eq!(steps, seals);
    assert_eq!(inherited, 0);
    assert!(depth <= height_limit, "{depth} levels for {seals} seals");
    assert!(
        saved <= active * depth,
        "{saved} saved entries for {active} writers at depth {depth}"
    );
    println!(
        "history-race {shape} seals={} openings={} folds={steps} inherited={inherited} active={active} saved={saved} depth={depth} updates={updates} restores={restores} vector_bytes={vector_bytes}",
        graph.seals().len(),
        graph.openings().len()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_racing_admins_advance_the_winner_in_linear_steps() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    for levels in [512, 1024] {
        let (graph, winner) = racing_admins(&owner, levels);
        verify_cost(&graph, &owner, "admins");
        assert_eq!(graph.bookmark("main").unwrap(), Some(winner));
        let seal = graph.parent_seal(winner).unwrap().unwrap();
        assert_eq!(graph.seal_frontier(seal).unwrap()[0].sequence, levels);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_deep_siblings_and_repeated_openings_restore_their_own_marks() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    for openings in [false, true] {
        for levels in [64, 128] {
            let graph = forked(&owner, levels, openings);
            let twin = graph.clone();
            let shape = if openings { "openings" } else { "forks" };
            verify_cost(&graph, &owner, shape);
            verify(&twin, &owner, 0..twin.seals().len());
            for seal in graph.seals().iter().step_by(17) {
                assert_eq!(
                    graph.seal_frontier(seal).unwrap(),
                    twin.seal_frontier(seal).unwrap()
                );
                assert_eq!(
                    graph.abandoned_writes(seal).unwrap(),
                    twin.abandoned_writes(seal).unwrap()
                );
            }
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_new_writer_on_every_seal_does_not_copy_the_prefix() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let mut graph = empty();
    let mut tip = graph.genesis();
    for sequence in 1_u64..=1000 {
        let author = rocky_core::WriterId::from_bytes(rocky_core::commitment(
            "test.writer",
            &sequence.to_le_bytes(),
        ));
        let signed = SignedSeal::sign(
            SealStatement {
                format: SEAL_FORMAT,
                scope: graph.scope,
                tip,
                advances: vec![AuthorMark { author, sequence }],
                abandoned: Vec::new(),
                action: SealAction::Continue {
                    schema: graph.genesis_schema,
                },
            },
            &owner,
        )
        .unwrap();
        tip = signed.successor().unwrap().unwrap();
        graph.push_seal(signed);
    }
    by_id(&mut graph);
    verify_cost(&graph, &owner, "writers");
    assert_eq!(PEAK.get(), (1000, 0));
    let kept = graph.indexed().unwrap().frontiers.kept_marks();
    let work = 2 * 1000;
    assert!((1..=work).contains(&kept), "{kept} kept marks");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_balanced_tree_saves_one_value_per_writer_per_light_edge() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let mut graph = empty();
    let mut leaves = vec![graph.genesis()];
    for level in 1..=10 {
        let mut next = Vec::new();
        for tip in leaves {
            for sequence in [level * 6, level * 6 + 3] {
                next.push(extend(&mut graph, &owner, tip, sequence, level % 2 == 0));
            }
        }
        leaves = next;
    }
    by_id(&mut graph);
    verify_cost(&graph, &owner, "balanced");
    assert_eq!(DEPTH.get(), 10);
    assert_eq!(PEAK.get().0, 2, "one writer sealed, the same one abandoned");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_checked_advances_never_cover_a_replacement_or_an_unstored_seal() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let mut graph = empty();
    let genesis = graph.genesis();
    let opened = extend(&mut graph, &owner, genesis, 12, true);
    extend(&mut graph, &owner, opened, 15, false);
    verify_cost(&graph, &owner, "before-replacement");
    let child = graph.seals()[1].clone();
    let mut body = child.statement.clone();
    body.advances[0].sequence = 9;
    let regression = SignedSeal::sign(body, &owner).unwrap();
    let rejected = |seal: &SignedSeal, graph: &TipGraph| {
        assert!(
            matches!(seal.verify_historic(owner.public_key(), graph), Err(Error::Denied(reason)) if reason == "seal author sequence regressed")
        );
    };
    rejected(&regression, &graph);
    let mut appended = graph.clone();
    appended.push_seal(regression.clone());
    rejected(&regression, &appended);
    graph.seals_mut()[1] = regression.clone();
    rejected(&regression, &graph);
    graph.seal_verification_order().unwrap();
    rejected(&regression, &graph);
    graph.seals_mut()[1] = child;
    graph.seal_verification_order().unwrap();
    graph.openings_mut().clear();
    assert!(
        graph.seals()[1]
            .verify_historic(owner.public_key(), &graph)
            .is_err()
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn historical_opening_checks_require_the_verified_publisher_and_graph() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let other = PrivateKey::from_bytes(&[2; 32]);
    let mut graph = empty();
    let genesis = graph.genesis();
    let opened = extend(&mut graph, &owner, genesis, 4, true);
    let known = graph.opening(opened).unwrap().unwrap().clone();
    let publisher = owner.public_key();
    known.verify_historic(publisher, &graph).unwrap();
    assert!(known.verify_historic(other.public_key(), &graph).is_err());
    let mut changed = known.clone();
    changed.statement.schema = [11; 32];
    assert!(changed.verify_historic(publisher, &graph).is_err());
    let mut replaced = graph.clone();
    replaced.openings_mut()[0] = changed.clone();
    assert!(changed.verify_historic(publisher, &replaced).is_err());
    let mut other_scope = graph.clone();
    other_scope.scope.domain = DomainId([9; 16]);
    assert!(known.verify_historic(publisher, &other_scope).is_err());
    graph.seals_mut().clear();
    assert!(known.verify_historic(publisher, &graph).is_err());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_appended_seals_inherit_opened_paths_until_the_index_is_reset() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let mut graph = empty();
    let mut tip = graph.genesis();
    for sequence in 1..=5 {
        tip = extend(&mut graph, &owner, tip, sequence, sequence == 5);
    }
    STEPS.set(0);
    assert!(graph.prepare_seal_advances().unwrap());
    assert_eq!(STEPS.get(), 5);
    let mut twin = graph.clone();
    let next = extend(&mut twin, &owner, tip, 8, false);
    extend(&mut twin, &owner, next, 9, false);
    for seal in twin.seals()[5..].iter().rev() {
        graph.push_seal(seal.clone());
    }
    let leaf = &graph.seals()[5];
    let expected = &twin.seals()[6];
    let marks = twin.seal_frontier(expected).unwrap();
    let abandoned = twin.abandoned_writes(expected).unwrap();
    assert!(!abandoned.is_empty());
    let indexed = INDEX_STEPS.get();
    STEPS.set(0);
    assert!(graph.prepare_seal_advances().unwrap());
    verify(&graph, &owner, graph.seal_verification_order().unwrap());
    assert_eq!(graph.seal_frontier(leaf).unwrap(), marks);
    assert_eq!(graph.abandoned_writes(leaf).unwrap(), abandoned);
    assert_eq!(STEPS.get(), 2);
    assert_eq!(INDEX_STEPS.get() - indexed, 2);
    let other = PrivateKey::from_bytes(&[2; 32]);
    assert!(leaf.verify_historic(other.public_key(), &graph).is_err());
    let mut changed = graph.clone();
    changed.genesis_schema = [8; 32];
    assert!(changed.seal_frontier(leaf).is_err());
    assert!(leaf.verify_historic(owner.public_key(), &changed).is_err());
    let mut missing = graph.clone();
    missing.openings_mut().clear();
    assert!(!missing.prepare_seal_advances().unwrap());
    assert!(leaf.verify_historic(owner.public_key(), &missing).is_err());
    graph.seals_mut().reverse();
    STEPS.set(0);
    assert!(graph.prepare_seal_advances().unwrap());
    assert_eq!(STEPS.get(), graph.seals().len());
    verify(&graph, &owner, graph.seal_verification_order().unwrap());
}

type Totals = BTreeMap<rocky_core::WriterId, u64>;

fn walked_from_genesis(graph: &TipGraph, seal: &SignedSeal) -> (Totals, Totals) {
    let mut path = vec![seal];
    while let Some(parent) = graph
        .parent_seal(path.last().unwrap().statement.tip)
        .unwrap()
    {
        path.push(parent);
    }
    let (mut sealed, mut abandoned) = (Totals::new(), Totals::new());
    for signed in path.into_iter().rev() {
        for mark in &signed.statement.advances {
            sealed.insert(mark.author, mark.sequence);
        }
        for mark in &signed.statement.abandoned {
            let last = abandoned.entry(mark.author).or_default();
            *last = mark.sequence.max(*last);
        }
    }
    (sealed, abandoned)
}

fn totals(marks: &[AuthorMark]) -> Totals {
    marks
        .iter()
        .map(|mark| (mark.author, mark.sequence))
        .collect()
}

fn signed_work(graph: &TipGraph) -> usize {
    graph
        .seals()
        .iter()
        .map(|seal| 1 + seal.statement.advances.len() + seal.statement.abandoned.len())
        .sum()
}

fn lookups_stay_short(graph: &TipGraph, shape: &str) {
    let mut longest = 0;
    let mut largest = 0;
    for (position, seal) in graph.seals().iter().enumerate() {
        let probe = graph.clone();
        STEPS.set(0);
        let sealed = probe.seal_frontier(seal).unwrap();
        longest = longest.max(STEPS.get());
        let abandoned = probe.abandoned_writes(seal).unwrap();
        largest = largest.max(sealed.len() + abandoned.len());
        if position % 5 == 0 {
            assert_eq!(
                (totals(&sealed), totals(&abandoned)),
                walked_from_genesis(graph, seal)
            );
        }
    }
    let work = signed_work(graph);
    let kept = graph.indexed().unwrap().frontiers.kept_marks();
    println!(
        "history-lookup {shape} seals={} longest={longest} kept={kept} work={work}",
        graph.seals().len()
    );
    assert!(
        kept <= work,
        "{shape}: {kept} kept marks for {work} signed ones"
    );
    assert!(
        longest <= 64.max(4 * largest),
        "{longest} folds for one of {} seals",
        graph.seals().len()
    );
}

fn straight(owner: &PrivateKey, seals: u64) -> TipGraph {
    let mut graph = empty();
    let mut tip = graph.genesis();
    for sequence in 1..=seals {
        tip = extend(&mut graph, owner, tip, sequence, sequence % 7 == 0);
    }
    graph
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_any_older_seal_is_a_short_walk_from_kept_totals() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    for seals in [300, 900] {
        let graph = straight(&owner, seals);
        assert!(graph.prepare_seal_advances().unwrap());
        lookups_stay_short(&graph, "one batch");
        let mut chunks = straight(&owner, 0);
        let mut single = straight(&owner, 0);
        for opening in graph.openings() {
            chunks.push_opening(opening.clone());
            single.push_opening(opening.clone());
        }
        for batch in graph.seals().chunks(50) {
            for seal in batch {
                chunks.push_seal(seal.clone());
                single.push_seal(seal.clone());
                single.check_seal_advances(seal).unwrap();
            }
            assert!(chunks.prepare_seal_advances().unwrap());
        }
        lookups_stay_short(&chunks, "chunks");
        lookups_stay_short(&single, "one by one");
        let unprepared = graph.seals().last().unwrap();
        let mut reopened = graph.clone();
        reopened.seals_mut();
        reopened.seal_frontier(unprepared).unwrap();
        lookups_stay_short(&reopened, "one walk");
    }
    for openings in [false, true] {
        let graph = forked(&owner, 64, openings);
        assert!(graph.prepare_seal_advances().unwrap());
        lookups_stay_short(&graph, "forks");
    }
    let (graph, _) = racing_admins(&owner, 512);
    assert!(graph.prepare_seal_advances().unwrap());
    lookups_stay_short(&graph, "admins");
}

fn marks_of(writers: std::ops::Range<u16>, sequence: u64) -> Vec<AuthorMark> {
    writers
        .map(|writer| {
            let mut author = [0; 32];
            author[..2].copy_from_slice(&writer.to_be_bytes());
            AuthorMark {
                author: rocky_core::WriterId::from_bytes(author),
                sequence,
            }
        })
        .collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_branches_after_many_new_writers_do_not_each_keep_their_totals() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let mut graph = empty();
    let mut tip = graph.genesis();
    for sequence in 1..=16 {
        tip = seal_on(
            &mut graph,
            &owner,
            tip,
            marks_of(0..1, sequence),
            Vec::new(),
        );
    }
    for batch in 0..10 {
        let joining = 1 + batch * 100..101 + batch * 100;
        tip = seal_on(&mut graph, &owner, tip, marks_of(joining, 1), Vec::new());
    }
    let totals = 1_001;
    while signed_work(&graph) + 101 < 2 * totals {
        let sequence = graph.seals().len() as u64;
        tip = seal_on(
            &mut graph,
            &owner,
            tip,
            marks_of(1..101, sequence),
            Vec::new(),
        );
    }
    while signed_work(&graph) + 1 < 2 * totals {
        tip = seal_on(&mut graph, &owner, tip, Vec::new(), Vec::new());
    }
    for branch in 0..40 {
        let mut side = seal_on(
            &mut graph,
            &owner,
            tip,
            marks_of(0..1, 100 + branch),
            Vec::new(),
        );
        for _ in 0..33 {
            side = seal_on(&mut graph, &owner, side, Vec::new(), Vec::new());
        }
    }
    assert!(graph.prepare_seal_advances().unwrap());
    let kept = graph.indexed().unwrap().frontiers.kept_marks();
    let work = signed_work(&graph);
    println!("history-lookup late star kept={kept} work={work}");
    assert!(kept <= work, "{kept} kept marks for {work} signed ones");
}

fn seal_on(
    graph: &mut TipGraph,
    owner: &PrivateKey,
    tip: TipId,
    advances: Vec<AuthorMark>,
    abandoned: Vec<AuthorMark>,
) -> TipId {
    let seal = SignedSeal::sign(
        SealStatement {
            format: SEAL_FORMAT,
            scope: graph.scope,
            tip,
            advances,
            abandoned,
            action: SealAction::Continue {
                schema: graph.genesis_schema,
            },
        },
        owner,
    )
    .unwrap();
    let next = seal.successor().unwrap().unwrap();
    graph.push_seal(seal);
    next
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_many_branches_from_one_seal_do_not_each_keep_its_totals() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    for (writers, step) in [(8, 1), (200, 25)] {
        for shared in (1..=9).map(|part| part * step * 4 - 1) {
            let mut graph = empty();
            let mut tip = graph.genesis();
            tip = seal_on(
                &mut graph,
                &owner,
                tip,
                marks_of(0..writers, 1),
                marks_of(0..writers, 1),
            );
            for sequence in 2..2 + shared {
                tip = seal_on(
                    &mut graph,
                    &owner,
                    tip,
                    marks_of(0..1, sequence),
                    Vec::new(),
                );
            }
            for branch in 0..40 {
                let sequence = 10_000 + branch;
                let side = seal_on(
                    &mut graph,
                    &owner,
                    tip,
                    marks_of(0..1, sequence),
                    Vec::new(),
                );
                seal_on(
                    &mut graph,
                    &owner,
                    side,
                    marks_of(0..1, sequence + 1),
                    Vec::new(),
                );
            }
            let mut single = empty();
            for seal in graph.seals() {
                single.push_seal(seal.clone());
                single.check_seal_advances(seal).unwrap();
            }
            assert!(graph.prepare_seal_advances().unwrap());
            lookups_stay_short(&graph, &format!("star {writers} after {shared}"));
            lookups_stay_short(&single, &format!("single star {writers} after {shared}"));
        }
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_checking_every_seal_again_replaces_the_totals_kept_before() {
    const WRITERS: u16 = 40;
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let mut graph = empty();
    let genesis = graph.genesis();
    let check_last = |graph: &TipGraph| {
        graph
            .check_seal_advances(graph.seals().last().unwrap())
            .unwrap();
    };
    let mut tip = seal_on(
        &mut graph,
        &owner,
        genesis,
        marks_of(0..WRITERS, 1),
        Vec::new(),
    );
    check_last(&graph);
    for _ in 1..WRITERS {
        tip = seal_on(&mut graph, &owner, tip, Vec::new(), Vec::new());
        check_last(&graph);
    }
    let first_side_seal = graph.seals().len();
    for side in 0..8 {
        seal_on(
            &mut graph,
            &owner,
            genesis,
            marks_of(100 + side..101 + side, 1),
            Vec::new(),
        );
        check_last(&graph);
    }
    for _ in 0..12 {
        for side in &graph.seals()[first_side_seal..first_side_seal + 8] {
            graph.seal_frontier(side).unwrap();
        }
        for _ in 0..WRITERS {
            tip = seal_on(&mut graph, &owner, tip, Vec::new(), Vec::new());
            check_last(&graph);
        }
    }
    lookups_stay_short(&graph, "forgotten recent totals");
    seal_on(&mut graph, &owner, tip, Vec::new(), Vec::new());
    graph.seal_verification_order().unwrap();
    lookups_stay_short(&graph, "checked again");
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_a_branch_reaching_into_an_earlier_batch_does_not_walk_the_history() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let mut graph = straight(&owner, 600);
    let older = TipId(graph.seals()[298].id().unwrap());
    let mut newest = graph.seals().last().unwrap().successor().unwrap().unwrap();
    assert!(graph.prepare_seal_advances().unwrap());
    let mut side = older;
    for batch in 0..4 {
        for step in 1..=20 {
            newest = extend(&mut graph, &owner, newest, 600 + batch * 20 + step, false);
        }
        side = extend(&mut graph, &owner, side, 1000 + batch, false);
        STEPS.set(0);
        assert!(graph.prepare_seal_advances().unwrap());
        let folds = STEPS.get();
        assert!(folds <= 21 + 64, "{folds} folds for 21 new seals");
    }
    lookups_stay_short(&graph, "long side branch");
}
