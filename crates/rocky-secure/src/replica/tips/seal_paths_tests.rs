use super::*;
use crate::tests::employees_app::Employees;
use rocky_credentials::{
    AuthorMark, SEAL_FORMAT, SealAction, SealStatement, TIP_OPENING_FORMAT, TipOpeningStatement,
};

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn shared_seal_paths_match_single_walks_across_openings_closures_and_losing_sources() {
    let owner = PrivateKey::from_bytes(&[1; 32]);
    let scope = Scope {
        mesh: rocky_core::MeshId([2; 16]),
        app: rocky_core::AppId([3; 16]),
        domain: rocky_core::DomainId([4; 16]),
    };
    let schema = [5; 32];
    let mut graph = TipGraph::new(scope, schema);
    let author = WriterId::from_bytes([6; 32]);
    let seal = |tip, sequence, action| {
        SignedSeal::sign(
            SealStatement {
                format: SEAL_FORMAT,
                scope,
                tip,
                advances: vec![AuthorMark { author, sequence }],
                abandoned: Vec::new(),
                action,
            },
            &owner,
        )
        .unwrap()
    };
    let genesis = graph.genesis();
    let mut race = [3, 5].map(|n| seal(genesis, n, SealAction::Continue { schema }));
    race.sort_by_key(|s| s.id().unwrap());
    let [winner, loser] = race;
    let won = winner.successor().unwrap().unwrap();
    let lost = loser.successor().unwrap().unwrap();
    graph.push_seal(winner);
    graph.push_seal(loser);
    let close = seal(won, 7, SealAction::Close);
    graph.push_seal(close.clone());
    let mut tips = vec![genesis, won, lost, TipId([8; 32])];
    for schema in [schema, [9; 32]] {
        let opening = SignedTipOpening::sign(
            TipOpeningStatement {
                format: TIP_OPENING_FORMAT,
                scope,
                schema,
                seal: close.id().unwrap(),
            },
            &owner,
        )
        .unwrap();
        let tip = opening.tip().unwrap();
        graph.push_opening(opening);
        graph.push_seal(seal(tip, 10, SealAction::Close));
        tips.push(tip);
    }
    let mut previous = lost;
    for sequence in 11..=23 {
        let continued = seal(previous, sequence, SealAction::Continue { schema });
        previous = continued.successor().unwrap().unwrap();
        graph.push_seal(continued);
        tips.push(previous);
    }
    for removed in [None, Some(lost), Some(won), Some(tips[4]), None] {
        graph.revoked_mut().clear();
        graph.revoked_mut().extend(removed.map(|tip| tip.0));
        check_walks(&graph, &tips);
        check_places(&graph, &tips);
    }
}

fn check_walks(graph: &TipGraph, tips: &[TipId]) {
    for &target in tips {
        let mut paths = SealPaths::new(target);
        let mut indexed = SealPaths::indexed::<Employees>(graph, target).unwrap();
        for &source in tips.iter().rev().chain(tips) {
            let single = Inner::<Employees>::frame_path(graph, source, target).unwrap();
            for resolver in [&mut paths, &mut indexed] {
                let shared = resolver.path::<Employees>(graph, source).unwrap();
                assert_eq!(single.walk.bounds.as_slice(), shared.bounds);
                assert!(single.walk.end == shared.end);
                assert_eq!(single.settled.as_deref(), shared.settled);
            }
        }
    }
    for seal in graph.seals() {
        let mut paths = SealPaths::sealed(seal);
        for &source in tips.iter().chain(tips.iter().rev()) {
            let single = Inner::<Employees>::sealed_frame_path(graph, source, seal).unwrap();
            let shared = paths.path::<Employees>(graph, source).unwrap();
            assert_eq!(single.walk.bounds.as_slice(), shared.bounds);
            assert!(single.walk.end == shared.end);
            assert_eq!(single.settled.as_deref(), shared.settled);
        }
    }
}

fn check_places(graph: &TipGraph, tips: &[TipId]) {
    let mut placed = [0; 2];
    for &tip in tips {
        let followed = FollowedPath::of(graph, tip).unwrap();
        for &source in tips {
            let walked = Inner::<Employees>::frame_path(graph, source, tip).unwrap();
            let remembered = followed
                .frame_path::<Employees>(graph, source, tip)
                .unwrap()
                .unwrap();
            assert!(walked == remembered);
        }
        let mut open = SealPaths::followed(followed.clone(), tip);
        for &source in tips.iter().rev().chain(tips).chain(tips.iter().rev()) {
            let single = Inner::<Employees>::frame_path(graph, source, tip).unwrap();
            let shared = open.path::<Employees>(graph, source).unwrap();
            assert!(single.walk.end == shared.end);
            assert_eq!(single.settled.as_deref(), shared.settled);
            assert_eq!(single.walk.bounds.as_slice(), shared.bounds);
        }
        for seal in followed.seals.iter() {
            for &source in tips {
                let single = Inner::<Employees>::sealed_frame_path(graph, source, seal).unwrap();
                let mut paths = SealPaths::sealed_on(followed.clone(), seal).unwrap();
                match paths.placed_end(graph, source) {
                    Some(PathEnd::Visible) => placed[0] += 1,
                    Some(_) => placed[1] += 1,
                    None => {}
                }
                let shared = paths.path::<Employees>(graph, source).unwrap();
                assert!(single.walk.end == shared.end);
                assert_eq!(single.settled.as_deref(), shared.settled);
                if shared.end == PathEnd::Visible {
                    assert_eq!(single.walk.bounds.as_slice(), shared.bounds);
                }
            }
        }
    }
    assert!(placed.iter().all(|count| *count > 0), "{placed:?}");
}
