use super::*;

thread_local! {
    pub(in crate::tips) static STEPS: Cell<usize> = const { Cell::new(0) };
}

impl TipGraph {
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
