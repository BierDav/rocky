mod exchange;
use super::*;
use rocky_credentials::ChainLink;

enum Resolution {
    AlreadyFinalized,
    NotYetFinalized,
    Rival,
}

async fn missing_head(resolution: Resolution) {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("waiting.db");
    let key = PrivateKey::new();
    let device = open(&f, &path, &key).await;
    main(&f, &device).await;
    insert(&f, &device, 1, "before the seal").await;
    let genesis = device.followed_tip().await;
    let lane = Lane::new(&f);
    let known = lane.seal_and_follow(&f, &device, lane.first()).await;
    let seal_id = known[0].id().unwrap();
    let successor = TipId(seal_id);
    let withheld = if matches!(resolution, Resolution::Rival) {
        lane.moves(&f, genesis, 3)
    } else {
        vec![lane.movement(&f, "last", None, successor, after(&known[1]))]
    };
    device.receive_tip_statements(&known).await.unwrap();
    let domain = f.public.domain;
    assert_eq!(device.followed_tip().await, successor);
    let finalized = matches!(resolution, Resolution::AlreadyFinalized);
    if finalized {
        device.finalize_path(domain).await.unwrap();
        assert_eq!(
            device.compaction_status(domain).await.unwrap().finalized,
            Some(seal_id)
        );
    }
    let revoked = lane.cut(&f, withheld.last().unwrap());
    device.learn_revocations(&revoked).await.unwrap();
    assert_eq!(device.followed_tip().await, successor);
    assert!(device.tip_graph(domain).await.unwrap().past_cut.is_empty());
    if finalized {
        assert_eq!(
            device.compaction_status(domain).await.unwrap().finalized,
            Some(seal_id)
        );
    } else if matches!(resolution, Resolution::NotYetFinalized) {
        device.finalize_path(domain).await.unwrap();
        assert_eq!(
            device.compaction_status(domain).await.unwrap().finalized,
            Some(seal_id)
        );
    }
    let written = insert(&f, &device, 2, "while disconnected").await;
    assert_eq!(
        written.operation().unwrap().header.extensions.tip,
        successor
    );
    device.close().await;
    let device = open(&f, &path, &key).await;
    assert_eq!(device.followed_tip().await, successor);
    assert_eq!(
        device.compaction_status(domain).await.unwrap().finalized,
        Some(seal_id),
        "the seal remains eligible for finalization until the rival head arrives"
    );
    device.receive_tip_statements(&withheld).await.unwrap();
    device.finalize_path(domain).await.unwrap();
    if matches!(resolution, Resolution::Rival) {
        assert_eq!(device.followed_tip().await, genesis);
        assert_eq!(
            device.compaction_status(domain).await.unwrap().finalized,
            None
        );
        let credentials = f.credentials(&key, f.full());
        let (held, _) = device
            .held_frame_page(
                key.public_key(),
                &credentials,
                f.public,
                None,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].to_bytes().unwrap(), written.to_bytes().unwrap());
    } else {
        assert_eq!(device.followed_tip().await, successor);
        assert_eq!(
            device.compaction_status(domain).await.unwrap().finalized,
            Some(seal_id)
        );
        assert_eq!(device.snapshot(f.public).await.unwrap().rows.len(), 2);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_write_while_the_cut_head_is_missing_keeps_the_finalized_tip() {
    missing_head(Resolution::AlreadyFinalized).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unfinished_removal_does_not_block_finalization() {
    missing_head(Resolution::NotYetFinalized).await;
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rival_cut_head_keeps_the_write_made_while_waiting() {
    missing_head(Resolution::Rival).await;
}

pub(super) fn after(item: &TipStatement) -> ChainLink {
    item.chain_place().unwrap().1.next(item.id().unwrap())
}

pub(super) struct Lane {
    identity: PrivateKey,
    key: PrivateKey,
    chain: CredentialChain,
    node: CredentialChain,
}
impl Lane {
    pub(super) fn new(f: &Fixture) -> Self {
        let (key, chain) = trusted_lane(f);
        let node = chain.clone().certify(&key, &key).unwrap();
        Self {
            identity: key.clone(),
            key,
            chain,
            node,
        }
    }
    fn second_node(&self) -> Self {
        let key = PrivateKey::new();
        let first = self.node.certificate().unwrap().id().unwrap();
        let node = self
            .chain
            .clone()
            .certify_member(&self.identity, &key, 1, Some(first))
            .unwrap();
        Self {
            identity: self.identity.clone(),
            key,
            chain: self.chain.clone(),
            node,
        }
    }
    fn signer(&self) -> rocky_credentials::Signer<'_> {
        rocky_credentials::Signer::node(&self.key, &self.node).unwrap()
    }
    pub(super) fn first(&self) -> ChainLink {
        ChainLink::first(self.key.public_key())
    }
    pub(super) fn movement(
        &self,
        f: &Fixture,
        name: &str,
        from: Option<TipId>,
        to: TipId,
        link: ChainLink,
    ) -> TipStatement {
        let TipStatement::Bookmark(record) = bookmark(f, name, from, Some(to)) else {
            unreachable!()
        };
        TipStatement::Bookmark(
            SignedBookmarkMove::endorse_linked(
                record.into_statement(),
                self.signer(),
                &self.chain,
                Some(link),
            )
            .unwrap(),
        )
    }
    fn moves(&self, f: &Fixture, genesis: TipId, count: usize) -> Vec<TipStatement> {
        self.moves_after(f, "kept", genesis, count, self.first())
    }
    pub(super) fn moves_after(
        &self,
        f: &Fixture,
        name: &str,
        to: TipId,
        count: usize,
        mut link: ChainLink,
    ) -> Vec<TipStatement> {
        (0..count)
            .map(|n| {
                let item = self.movement(f, &format!("{name}-{n}"), None, to, link);
                link = link.next(item.id().unwrap());
                item
            })
            .collect()
    }
    fn head(&self, item: &TipStatement) -> rocky_credentials::Cut {
        rocky_credentials::Cut {
            identity: self.identity.public_key(),
            lane: self.key.public_key(),
            statements: vec![rocky_credentials::Head {
                sequence: item.chain_place().unwrap().1.sequence,
                id: item.id().unwrap(),
            }],
        }
    }
    pub(super) fn cut(&self, f: &Fixture, head: &TipStatement) -> RevocationSet {
        let (_, link) = head.chain_place().unwrap();
        cut_at(f, &self.key, link.sequence, head.id().unwrap())
    }
    fn unlinked_at(&self, f: &Fixture, head: &TipStatement) -> RevocationSet {
        let unlink = rocky_credentials::Revocation {
            app: f.public.domain.app,
            issuer: self.identity.public_key(),
            time: now().unwrap(),
            nodes: [rocky_credentials::PeerId::of(self.key.public_key())].into(),
            identities: Default::default(),
            capabilities: Default::default(),
            cut: vec![self.head(head)],
            mode: rocky_credentials::RevocationMode::Lost,
        };
        let signed = SignedRevocation::sign(unlink, &self.identity, &self.node).unwrap();
        RevocationSet::try_from(vec![signed]).unwrap()
    }
    async fn seal(
        &self,
        f: &Fixture,
        device: &Replica,
        action: SealAction,
        link: ChainLink,
    ) -> TipStatement {
        let mut statement = seal(f, device).await.into_statement();
        statement.action = action;
        TipStatement::Seal(
            SignedSeal::endorse_linked(statement, self.signer(), &self.chain, Some(link)).unwrap(),
        )
    }
    pub(super) async fn seal_and_follow(
        &self,
        f: &Fixture,
        device: &Replica,
        link: ChainLink,
    ) -> [TipStatement; 2] {
        let from = device.followed_tip().await;
        let action = SealAction::Continue {
            schema: f.app().definition().hash(),
        };
        let seal = self.seal(f, device, action, link).await;
        let to = TipId(seal.id().unwrap());
        let follow = self.movement(f, "main", Some(from), to, after(&seal));
        [seal, follow]
    }
    async fn advance(&self, f: &Fixture, device: &Replica) -> Vec<TipStatement> {
        use rocky_credentials::{
            CHECKPOINT_RECORD_FORMAT, CheckpointRecordStatement, SignedCheckpointRecord,
        };
        let [seal, follow] = self.seal_and_follow(f, device, self.first()).await;
        let id = seal.id().unwrap();
        let list = SignedCheckpointRecord::endorse_linked(
            CheckpointRecordStatement {
                format: CHECKPOINT_RECORD_FORMAT,
                scope: f.public.domain,
                seal: id,
                table: f.public,
                checkpoint: [17; 32],
                signer: self.key.public_key(),
                rows: 1,
            },
            self.signer(),
            &self.chain,
            Some(after(&follow)),
        )
        .unwrap();
        vec![seal, follow, TipStatement::Checkpoint(Box::new(list))]
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_missing_head_preserves_the_followed_line_and_its_listings_across_restart() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("late.db");
    let key = PrivateKey::new();
    let device = open(&f, &path, &key).await;
    main(&f, &device).await;
    let genesis = device.followed_tip().await;
    let domain = f.public.domain;
    let lane = Lane::new(&f);
    let branch = lane.advance(&f, &device).await;
    let id = branch[0].id().unwrap();
    let head = lane.movement(&f, "last", None, TipId(id), after(&branch[2]));
    device
        .learn_revocations(&lane.cut(&f, &head))
        .await
        .unwrap();
    for record in &branch {
        device
            .receive_tip_statements(std::slice::from_ref(record))
            .await
            .unwrap();
    }
    device
        .receive_tip_statements(&[bookmark(&f, "dependent", None, Some(TipId(id)))])
        .await
        .unwrap();
    device.close().await;
    let device = open(&f, &path, &key).await;
    for statements in [Vec::new(), vec![head]] {
        device.receive_tip_statements(&statements).await.unwrap();
        let graph = device.tip_graph(domain).await.unwrap();
        assert_eq!(device.followed_tip().await, TipId(id));
        assert_eq!(graph.bookmark("dependent").unwrap(), Some(TipId(id)));
        assert_eq!(graph.checkpoints_at(id).unwrap().len(), 1);
        assert!(graph.seal(genesis).unwrap().is_some());
        assert!(graph.past_cut.is_empty());
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn consecutive_removals_keep_the_last_complete_cut_across_restarts() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let path = dir.path().join("twice.db");
    let key = PrivateKey::new();
    let device = open(&f, &path, &key).await;
    main(&f, &device).await;
    let genesis = device.followed_tip().await;
    let lane = Lane::new(&f);
    let moves = lane.moves(&f, genesis, 6);
    let domain = f.public.domain;
    device
        .learn_revocations(&lane.cut(&f, &moves[1]))
        .await
        .unwrap();
    device.receive_tip_statements(&moves[..1]).await.unwrap();
    assert_eq!(
        device
            .tip_graph(domain)
            .await
            .unwrap()
            .bookmark("kept-0")
            .unwrap(),
        Some(genesis)
    );
    device.receive_tip_statements(&moves[1..2]).await.unwrap();
    assert_eq!(
        device
            .tip_graph(domain)
            .await
            .unwrap()
            .bookmark("kept-0")
            .unwrap(),
        Some(genesis)
    );
    device
        .learn_revocations(&lane.cut(&f, &moves[3]))
        .await
        .unwrap();
    device.receive_tip_statements(&moves[2..3]).await.unwrap();
    device
        .learn_revocations(&lane.cut(&f, &moves[5]))
        .await
        .unwrap();
    device.close().await;
    let device = open(&f, &path, &key).await;
    let graph = device.tip_graph(domain).await.unwrap();
    assert_eq!(graph.bookmark("kept-0").unwrap(), Some(genesis));
    assert_eq!(graph.bookmark("kept-2").unwrap(), None);
    device.receive_tip_statements(&moves[3..5]).await.unwrap();
    device.close().await;
    let device = open(&f, &path, &key).await;
    let graph = device.tip_graph(domain).await.unwrap();
    assert_eq!(graph.bookmark("kept-2").unwrap(), Some(genesis));
    assert_eq!(graph.bookmark("kept-4").unwrap(), None);
    device.receive_tip_statements(&moves[5..]).await.unwrap();
    let graph = device.tip_graph(domain).await.unwrap();
    for n in 0..6 {
        assert_eq!(graph.bookmark(&format!("kept-{n}")).unwrap(), Some(genesis));
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_removed_lane_reaches_its_cut_head_over_several_sessions_in_either_direction() {
    use crate::network::link::{HistoryAdvanced, testing::links_with_budget};
    const BUDGET: usize = 24 * 1024;
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let alice = PrivateKey::new();
    let a = open(&f, &dir.path().join("source.db"), &alice).await;
    let genesis = a.followed_tip().await;
    let lane = Lane::new(&f);
    let history = lane.moves(&f, genesis, 192);
    a.receive_tip_statements(&history).await.unwrap();
    let revoked = lane.cut(&f, history.last().unwrap());
    a.learn_revocations(&revoked).await.unwrap();
    for dial_from_source in [false, true] {
        let bob = PrivateKey::new();
        let b = open(
            &f,
            &dir.path().join(format!("target-{dial_from_source}.db")),
            &bob,
        )
        .await;
        let mut learned = 0;
        let mut sent = std::collections::BTreeSet::new();
        let mut finished = false;
        for _ in 0..64 {
            let from = (&a, alice.clone(), f.credentials(&alice, f.full()));
            let to = (&b, bob.clone(), f.credentials(&bob, f.full()));
            let (left, right) = if dial_from_source {
                links_with_budget(from, to, BUDGET).await
            } else {
                let (right, left) = links_with_budget(to, from, BUDGET).await;
                (left, right)
            };
            if left.is_ok() && right.is_ok() {
                finished = true;
                break;
            }
            let Some(Error::Application(source)) = left.as_ref().err() else {
                panic!(
                    "source did not report progress after {learned}: {:?} / {:?}",
                    left.err(),
                    right.err()
                )
            };
            let advanced = source.downcast_ref::<HistoryAdvanced>().unwrap();
            assert!(
                sent.insert(advanced.first_sent.unwrap()),
                "the same prefix was offered twice"
            );
            let Some(Error::Application(target)) = right.as_ref().err() else {
                panic!(
                    "target did not report progress after {learned}: {:?}",
                    right.err()
                )
            };
            let count = target.downcast_ref::<HistoryAdvanced>().unwrap().received;
            assert!(count > 0);
            learned += count;
        }
        assert!(finished && sent.len() > 2);
        let graph = b.tip_graph(f.public.domain).await.unwrap();
        assert_eq!(
            graph.moves().len(),
            history.len(),
            "learned {learned} before the last session"
        );
        assert!(graph.past_cut.is_empty());
        assert_eq!(graph.bookmark("kept-0").unwrap(), Some(genesis));
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_missing_head_allows_historical_receipt_but_no_new_publication() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let device = open(&f, &dir.path().join("publish.db"), &PrivateKey::new()).await;
    let lane = Lane::new(&f);
    let records = lane.moves(&f, device.followed_tip().await, 2);
    device
        .learn_revocations(&lane.cut(&f, &records[1]))
        .await
        .unwrap();
    assert!(device.publish_tip_statements(&records[..1]).await.is_err());
    assert_eq!(device.receive_tip_statements(&records).await.unwrap(), 2);
}
