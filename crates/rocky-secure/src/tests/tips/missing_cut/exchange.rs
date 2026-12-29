mod retained;
use super::*;
use crate::network::link::{HistoryAdvanced, testing::links_with_budget};
use std::collections::BTreeSet;

const BUDGET: usize = 24 * 1024;
const MORE_THAN_ONE_SESSION: usize = 40;

async fn listed(device: &Replica) -> Vec<Commitment> {
    let mut ids = Vec::new();
    loop {
        let page = device
            .tip_statements(ids.last().copied(), 32)
            .await
            .unwrap();
        ids.extend(page.iter().map(|record| record.id().unwrap()));
        if page.len() < 32 {
            return ids;
        }
    }
}

async fn connect(
    f: &Fixture,
    left: (&Replica, &PrivateKey),
    right: (&Replica, &PrivateKey),
    budget: usize,
) -> bool {
    let (a, b) = links_with_budget(
        (left.0, left.1.clone(), f.credentials(left.1, f.full())),
        (right.0, right.1.clone(), f.credentials(right.1, f.full())),
        budget,
    )
    .await;
    if a.is_ok() && b.is_ok() {
        return true;
    }
    for result in [a, b] {
        let error = result
            .err()
            .expect("both sides report an unfinished exchange");
        assert!(
            matches!(&error, Error::Application(cause) if cause.is::<HistoryAdvanced>()),
            "{error:?}"
        );
    }
    false
}

#[derive(Debug, PartialEq)]
struct View {
    listed: Vec<Commitment>,
    ineffective: BTreeSet<Commitment>,
    followed: TipId,
    finalized: Option<Commitment>,
}

struct Pair {
    f: Fixture,
    dir: Scratch,
    keys: [PrivateKey; 2],
    a: Replica,
    b: Replica,
}

impl Pair {
    async fn new() -> Self {
        let f = Fixture::new();
        let dir = Scratch::new().await;
        let keys = [PrivateKey::new(), PrivateKey::new()];
        let a = open(&f, &dir.path().join("a.db"), &keys[0]).await;
        let b = open(&f, &dir.path().join("b.db"), &keys[1]).await;
        for replica in [&a, &b] {
            main(&f, replica).await;
        }
        Self { f, dir, keys, a, b }
    }
    async fn learn(&self, revoked: &RevocationSet) {
        for replica in [&self.a, &self.b] {
            replica.learn_revocations(revoked).await.unwrap();
        }
    }
    async fn view(&self, replica: &Replica) -> View {
        let domain = self.f.public.domain;
        View {
            listed: listed(replica).await,
            ineffective: replica.tip_graph(domain).await.unwrap().revoked().clone(),
            followed: replica.followed_tip().await,
            finalized: replica.compaction_status(domain).await.unwrap().finalized,
        }
    }
    async fn reopen(mut self) -> Self {
        let before = self.view(&self.b).await;
        self.b.close().await;
        self.b = open(&self.f, &self.dir.path().join("b.db"), &self.keys[1]).await;
        assert_eq!(
            self.view(&self.b).await,
            before,
            "a restart changes nothing"
        );
        self
    }
    async fn session(&self, from_source: bool) -> bool {
        let source = (&self.a, &self.keys[0]);
        let target = (&self.b, &self.keys[1]);
        match from_source {
            true => connect(&self.f, source, target, BUDGET).await,
            false => connect(&self.f, target, source, BUDGET).await,
        }
    }
    async fn catch_up(mut self, from_source: bool) -> Self {
        let mut unfinished = 0;
        while !self.session(from_source).await {
            unfinished += 1;
            assert!(
                unfinished < 128,
                "after {unfinished} connections the source lists {} statements and the target lists {}",
                listed(&self.a).await.len(),
                listed(&self.b).await.len()
            );
            self = self.reopen().await;
        }
        assert!(unfinished > 0, "the history fits one session");
        for replica in [&self.a, &self.b] {
            replica.finalize_path(self.f.public.domain).await.unwrap();
        }
        let (a, b) = (self.view(&self.a).await, self.view(&self.b).await);
        assert_eq!(
            (a.listed, a.followed, a.finalized),
            (b.listed, b.followed, b.finalized)
        );
        self.reopen().await
    }
    async fn target_graph(&self) -> rocky_credentials::TipGraph {
        self.b.tip_graph(self.f.public.domain).await.unwrap()
    }
}

fn id(item: &TipStatement) -> Commitment {
    item.id().unwrap()
}

async fn overlap(from_source: bool, stored_by_the_source: bool) {
    let pair = Pair::new().await;
    let f = &pair.f;
    let other = PrivateKey::new();
    let c = open(f, &pair.dir.path().join("c.db"), &other).await;
    main(f, &c).await;
    let lane = Lane::new(f);
    let genesis = pair.a.followed_tip().await;
    let history = lane.moves(f, genesis, 501);
    let rival = lane.movement(f, "rival", None, genesis, after(&history[1]));
    pair.a.receive_tip_statements(&history).await.unwrap();
    if stored_by_the_source {
        pair.a
            .receive_tip_statements(std::slice::from_ref(&rival))
            .await
            .unwrap();
    }
    pair.b.receive_tip_statements(&history[..2]).await.unwrap();
    pair.b
        .receive_tip_statements(std::slice::from_ref(&rival))
        .await
        .unwrap();
    for head in [&history[1], &history[500]] {
        pair.learn(&lane.cut(f, head)).await;
    }
    assert_eq!(
        listed(&pair.a).await.contains(&id(&rival)),
        stored_by_the_source
    );
    assert!(listed(&pair.b).await.contains(&id(&rival)));
    for _ in 0..2 {
        assert!(!pair.session(from_source).await);
    }
    let before = listed(&pair.b).await;
    assert!(before.len() > 3 && before.len() < history.len());
    let third = (&c, &other);
    assert!(connect(f, (&pair.b, &pair.keys[1]), third, MAX_SECURE_BYTES).await);
    assert_eq!(listed(&pair.b).await, before);
    assert_eq!(
        pair.target_graph().await.bookmark("kept-2").unwrap(),
        None,
        "the older cut decides until the newer head arrives"
    );
    let pair = pair.catch_up(from_source).await;
    let graph = pair.target_graph().await;
    assert_eq!(graph.bookmark("kept-500").unwrap(), Some(genesis));
    assert_eq!(graph.bookmark("rival").unwrap(), None);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn overlapping_cuts_keep_a_long_prefix_during_an_exchange_with_a_third_device() {
    for from_source in [true, false] {
        overlap(from_source, false).await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_shared_inactive_rival_does_not_repeat_the_same_window() {
    for from_source in [true, false] {
        overlap(from_source, true).await;
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_superseded_cut_head_that_never_arrives_delays_nothing() {
    for from_source in [true, false] {
        let pair = Pair::new().await;
        let f = &pair.f;
        let (removed, admin) = (Lane::new(f), Lane::new(f));
        let genesis = pair.a.followed_tip().await;
        let history = removed.moves(f, genesis, 10);
        let current =
            admin.moves_after(f, "current", genesis, MORE_THAN_ONE_SESSION, admin.first());
        pair.a.receive_tip_statements(&history[..2]).await.unwrap();
        pair.a.receive_tip_statements(&current).await.unwrap();
        pair.b.receive_tip_statements(&history[..6]).await.unwrap();
        pair.learn(&removed.unlinked_at(f, &history[9])).await;
        assert_eq!(
            pair.target_graph().await.bookmark("kept-5").unwrap(),
            Some(genesis)
        );
        pair.learn(&removed.cut(f, &history[1])).await;
        let past: BTreeSet<_> = history[2..6].iter().map(id).collect();
        assert_eq!(pair.target_graph().await.revoked(), &past);
        assert!(past.is_subset(&listed(&pair.b).await.into_iter().collect()));
        let pair = pair.catch_up(from_source).await;
        assert_eq!(pair.target_graph().await.revoked(), &past);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_admins_later_seal_arrives_although_its_chain_built_on_a_left_out_seal() {
    for from_source in [true, false] {
        let pair = Pair::new().await;
        let f = &pair.f;
        let (removed, admin) = (Lane::new(f), Lane::new(f));
        let genesis = pair.a.followed_tip().await;
        let kept = removed.moves(f, genesis, 1);
        pair.a.receive_tip_statements(&kept).await.unwrap();
        let left_out = removed.seal_and_follow(f, &pair.a, after(&kept[0])).await;
        pair.a.receive_tip_statements(&left_out).await.unwrap();
        let left_out_tip = TipId(id(&left_out[0]));
        assert_eq!(pair.a.followed_tip().await, left_out_tip);
        let mut chain = vec![admin.movement(f, "aside", None, left_out_tip, admin.first())];
        chain.extend(admin.moves_after(
            f,
            "current",
            genesis,
            MORE_THAN_ONE_SESSION,
            after(&chain[0]),
        ));
        pair.a.receive_tip_statements(&chain).await.unwrap();
        pair.learn(&removed.cut(f, &kept[0])).await;
        assert_eq!(pair.a.followed_tip().await, genesis);
        let survivor = admin
            .seal_and_follow(f, &pair.a, after(chain.last().unwrap()))
            .await;
        pair.a.receive_tip_statements(&survivor).await.unwrap();
        let pair = pair.catch_up(from_source).await;
        assert_eq!(pair.b.followed_tip().await, TipId(id(&survivor[0])));
        let ids = listed(&pair.b).await;
        assert!(ids.contains(&id(&left_out[0])));
        assert!(ids.contains(&id(&left_out[1])));
        assert!(
            pair.target_graph()
                .await
                .revoked()
                .contains(&id(&left_out[0]))
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_node_the_removal_does_not_name_never_holds_up_other_statements() {
    for from_source in [true, false] {
        let pair = Pair::new().await;
        let f = &pair.f;
        let (removed, admin) = (Lane::new(f), Lane::new(f));
        let unknown = removed.second_node();
        let genesis = pair.a.followed_tip().await;
        let kept = removed.moves(f, genesis, 1);
        pair.a.receive_tip_statements(&kept).await.unwrap();
        let unnamed = unknown.seal_and_follow(f, &pair.a, unknown.first()).await;
        pair.a.receive_tip_statements(&unnamed).await.unwrap();
        let mut chain =
            vec![admin.movement(f, "aside", None, TipId(id(&unnamed[0])), admin.first())];
        chain.extend(admin.moves_after(
            f,
            "current",
            genesis,
            MORE_THAN_ONE_SESSION,
            after(&chain[0]),
        ));
        pair.a.receive_tip_statements(&chain).await.unwrap();
        pair.learn(&removed.cut(f, &kept[0])).await;
        assert_eq!(pair.a.followed_tip().await, genesis);
        let survivor = admin
            .seal_and_follow(f, &pair.a, after(chain.last().unwrap()))
            .await;
        pair.a.receive_tip_statements(&survivor).await.unwrap();
        let pair = pair.catch_up(from_source).await;
        assert_eq!(pair.b.followed_tip().await, TipId(id(&survivor[0])));
        let ids = listed(&pair.b).await;
        assert!(ids.contains(&id(&unnamed[0])));
        assert!(ids.contains(&id(&unnamed[1])));
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_expired_statement_of_a_removed_issuer_does_not_fail_the_batch() {
    const HOUR: u64 = 3600;
    for from_source in [true, false] {
        let pair = Pair::new().await;
        let f = &pair.f;
        let genesis = pair.a.followed_tip().await;
        let issuer = PrivateKey::new();
        let database = rocky_credentials::DatabaseContext {
            publisher: f.publisher.public_key(),
            scope: f.public.domain,
        };
        let chain = CredentialChain(vec![
            Authority::owner_in(&f.publisher, database)
                .unwrap()
                .issue_untrusted_issuer(
                    issuer.public_key(),
                    rocky_credentials::Validity {
                        lifetime: std::time::Duration::from_secs(HOUR),
                        ..validity()
                    },
                )
                .unwrap(),
        ]);
        let expiring = TipStatement::Seal(
            SignedSeal::endorse(
                seal(f, &pair.a).await.into_statement(),
                rocky_credentials::testing::lane_for(&issuer, &chain),
                &chain,
            )
            .unwrap(),
        );
        pair.a
            .receive_tip_statements(std::slice::from_ref(&expiring))
            .await
            .unwrap();
        let admin = Lane::new(f);
        let mut history =
            vec![admin.movement(f, "aside", None, TipId(id(&expiring)), admin.first())];
        history.extend(admin.moves_after(
            f,
            "current",
            genesis,
            MORE_THAN_ONE_SESSION,
            after(&history[0]),
        ));
        pair.a.receive_tip_statements(&history).await.unwrap();
        pair.learn(&crate::tests::revoking(
            &f.publisher,
            f.public.domain.app,
            &[issuer.public_key()],
            &[],
        ))
        .await;
        let previous = crate::CLOCK_SKEW.with(|skew| skew.replace(2 * HOUR));
        let pair = pair.catch_up(from_source).await;
        crate::CLOCK_SKEW.with(|skew| skew.set(previous));
        assert!(listed(&pair.b).await.contains(&id(&expiring)));
        assert_eq!(
            pair.target_graph().await.bookmark("current-0").unwrap(),
            Some(genesis)
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_close_and_the_backward_move_after_it_apply_before_the_cut_head_arrives() {
    for (from_source, split) in [(true, 3), (false, 3), (true, 4), (false, 4)] {
        let pair = Pair::new().await;
        let f = &pair.f;
        let lane = Lane::new(f);
        let genesis = pair.a.followed_tip().await;
        let mut history = lane
            .seal_and_follow(f, &pair.a, lane.first())
            .await
            .to_vec();
        pair.a.receive_tip_statements(&history).await.unwrap();
        let advanced = pair.a.followed_tip().await;
        history.push(
            lane.seal(f, &pair.a, SealAction::Close, after(&history[1]))
                .await,
        );
        history.push(lane.movement(f, "main", Some(advanced), genesis, after(&history[2])));
        history.extend(lane.moves_after(
            f,
            "later",
            genesis,
            MORE_THAN_ONE_SESSION,
            after(&history[3]),
        ));
        pair.a.receive_tip_statements(&history[2..]).await.unwrap();
        assert_eq!(pair.a.followed_tip().await, genesis);
        pair.learn(&lane.cut(f, history.last().unwrap())).await;
        pair.b
            .receive_tip_statements(&history[..split])
            .await
            .unwrap();
        let pair = pair.reopen().await;
        assert_eq!(
            pair.b.followed_tip().await,
            if split == 3 { advanced } else { genesis }
        );
        let pair = pair.catch_up(from_source).await;
        assert_eq!(pair.b.followed_tip().await, genesis);
        assert!(pair.target_graph().await.revoked().is_empty());
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_admins_backward_move_arrives_although_it_relies_on_a_left_out_close() {
    for from_source in [true, false] {
        let pair = Pair::new().await;
        let f = &pair.f;
        let (removed, admin) = (Lane::new(f), Lane::new(f));
        let genesis = pair.a.followed_tip().await;
        let kept = removed.moves(f, genesis, 1);
        let forward = admin.seal_and_follow(f, &pair.a, admin.first()).await;
        for replica in [&pair.a, &pair.b] {
            replica.receive_tip_statements(&kept).await.unwrap();
            replica.receive_tip_statements(&forward).await.unwrap();
        }
        let advanced = pair.a.followed_tip().await;
        let close = removed
            .seal(f, &pair.a, SealAction::Close, after(&kept[0]))
            .await;
        let mut back = vec![admin.movement(f, "main", Some(advanced), genesis, after(&forward[1]))];
        back.extend(admin.moves_after(f, "later", genesis, MORE_THAN_ONE_SESSION, after(&back[0])));
        for statements in [std::slice::from_ref(&close), &back] {
            pair.a.receive_tip_statements(statements).await.unwrap();
        }
        assert_eq!(pair.a.followed_tip().await, genesis);
        pair.learn(&removed.cut(f, &kept[0])).await;
        assert_eq!(pair.b.followed_tip().await, advanced);
        let pair = pair.catch_up(from_source).await;
        assert_eq!(pair.b.followed_tip().await, genesis);
        assert!(listed(&pair.b).await.contains(&id(&close)));
        assert_eq!(pair.target_graph().await.revoked(), &[id(&close)].into());
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn repeated_removals_judge_dependents_the_same_before_and_after_a_restart() {
    for from_source in [true, false] {
        let pair = Pair::new().await;
        let f = &pair.f;
        let [first, second, admin] = [Lane::new(f), Lane::new(f), Lane::new(f)];
        let genesis = pair.a.followed_tip().await;
        let kept = first.moves(f, genesis, 1);
        pair.a.receive_tip_statements(&kept).await.unwrap();
        let contested = first.seal_and_follow(f, &pair.a, after(&kept[0])).await;
        pair.a.receive_tip_statements(&contested).await.unwrap();
        let contested_tip = TipId(id(&contested[0]));
        let confirming = first.moves_after(f, "confirming", genesis, 3, after(&contested[1]));
        let note = second.movement(f, "note", None, contested_tip, second.first());
        let action = SealAction::Continue {
            schema: f.app().definition().hash(),
        };
        let above = second.seal(f, &pair.a, action, after(&note)).await;
        let closing =
            second.moves_after(f, "closing", genesis, MORE_THAN_ONE_SESSION, after(&above));
        let onto_above = admin.movement(f, "onto", None, TipId(id(&above)), admin.first());
        let unrelated = admin.movement(f, "unrelated", None, genesis, after(&onto_above));
        for statements in [
            &confirming[..],
            &[note.clone(), above.clone()],
            &closing,
            &[onto_above.clone(), unrelated.clone()],
        ] {
            pair.a.receive_tip_statements(statements).await.unwrap();
        }
        let known = [
            kept.clone(),
            contested.to_vec(),
            vec![note, above, onto_above, unrelated],
        ];
        pair.b
            .receive_tip_statements(&known.concat())
            .await
            .unwrap();
        pair.learn(&first.cut(&pair.f, &kept[0])).await;
        let pair = pair.reopen().await;
        assert_eq!(pair.b.followed_tip().await, genesis);
        pair.learn(&second.cut(&pair.f, closing.last().unwrap()))
            .await;
        let pair = pair.reopen().await;
        pair.learn(&first.cut(&pair.f, confirming.last().unwrap()))
            .await;
        let pair = pair.reopen().await;
        assert_eq!(pair.b.followed_tip().await, genesis);
        pair.b.receive_tip_statements(&confirming).await.unwrap();
        let pair = pair.reopen().await;
        assert_eq!(pair.b.followed_tip().await, contested_tip);
        let graph = pair.target_graph().await;
        assert_eq!(graph.bookmark("note").unwrap(), Some(contested_tip));
        assert_eq!(graph.bookmark("unrelated").unwrap(), Some(genesis));
        let pair = pair.catch_up(from_source).await;
        assert!(pair.target_graph().await.revoked().is_empty());
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn removing_one_node_without_a_cut_does_not_block_a_batch_or_end_its_sibling() {
    for from_source in [true, false] {
        let pair = Pair::new().await;
        let f = &pair.f;
        let sibling = Lane::new(f);
        let removed = sibling.second_node();
        let genesis = pair.a.followed_tip().await;
        let past = removed.seal_and_follow(f, &pair.a, removed.first()).await;
        pair.a.receive_tip_statements(&past).await.unwrap();
        let note = sibling.movement(f, "aside", None, TipId(id(&past[0])), sibling.first());
        let next = sibling.movement(f, "survives", None, genesis, after(&note));
        pair.a.receive_tip_statements(&[note, next]).await.unwrap();
        let signed = SignedRevocation::sign_in(
            rocky_credentials::Revocation {
                app: f.public.domain.app,
                issuer: f.publisher.public_key(),
                time: now().unwrap(),
                nodes: [rocky_credentials::PeerId::of(removed.key.public_key())].into(),
                identities: Default::default(),
                capabilities: Default::default(),
                cut: Vec::new(),
                mode: rocky_credentials::RevocationMode::Lost,
            },
            &f.publisher,
            &CredentialChain::default(),
            rocky_credentials::DatabaseContext {
                publisher: f.publisher.public_key(),
                scope: f.public.domain,
            },
        )
        .unwrap();
        pair.learn(&RevocationSet::try_from(vec![signed]).unwrap())
            .await;
        assert_eq!(pair.a.followed_tip().await, genesis);
        assert!(pair.session(from_source).await);
        let pair = pair.reopen().await;
        let graph = pair.target_graph().await;
        assert_eq!(graph.revoked(), &[id(&past[0]), id(&past[1])].into());
        assert_eq!(graph.bookmark("survives").unwrap(), Some(genesis));
        assert_eq!(pair.b.followed_tip().await, genesis);
        assert_eq!(listed(&pair.a).await, listed(&pair.b).await);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_close_needed_by_a_referenced_chain_stays_in_the_exchange() {
    for from_source in [true, false] {
        let pair = Pair::new().await;
        let f = &pair.f;
        let [admin, closer, mover] = [Lane::new(f), Lane::new(f), Lane::new(f)];
        let genesis = pair.a.followed_tip().await;
        let forward = admin.seal_and_follow(f, &pair.a, admin.first()).await;
        let first = closer.moves(f, genesis, 1);
        let second = mover.moves(f, genesis, 1);
        for records in [&forward[..], &first, &second] {
            pair.a.receive_tip_statements(records).await.unwrap();
        }
        let advanced = pair.a.followed_tip().await;
        let close = closer
            .seal(f, &pair.a, SealAction::Close, after(&first[0]))
            .await;
        let back = mover.movement(f, "main", Some(advanced), genesis, after(&second[0]));
        pair.a
            .receive_tip_statements(&[close.clone(), back.clone()])
            .await
            .unwrap();
        assert_eq!(pair.a.followed_tip().await, genesis);
        let action = SealAction::Continue {
            schema: f.app().definition().hash(),
        };
        let later = mover.seal(f, &pair.a, action, after(&back)).await;
        let note = admin.movement(f, "aside", None, TipId(id(&later)), after(&forward[1]));
        let current = admin.moves_after(f, "current", genesis, MORE_THAN_ONE_SESSION, after(&note));
        pair.a
            .receive_tip_statements(&[later.clone(), note])
            .await
            .unwrap();
        pair.a.receive_tip_statements(&current).await.unwrap();
        pair.learn(&closer.cut(f, &first[0])).await;
        pair.learn(&mover.cut(f, &second[0])).await;
        let pair = pair.catch_up(from_source).await;
        let graph = pair.target_graph().await;
        assert_eq!(graph.bookmark("current-0").unwrap(), Some(genesis));
        assert!(listed(&pair.b).await.contains(&id(current.last().unwrap())));
        assert_eq!(graph.revoked(), &[id(&close), id(&back), id(&later)].into());
        assert_eq!(listed(&pair.a).await, listed(&pair.b).await);
    }
}
