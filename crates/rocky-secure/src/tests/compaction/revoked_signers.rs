use super::*;
use rocky_credentials::{
    ChainLink, CredentialChain, Cut, DatabaseContext, Head, PeerId, Revocation, RevocationMode,
    RevocationSet, SignedCheckpointRecord, SignedRevocation,
};

fn node_revocation(
    lineage: &Lineage,
    node: &PrivateKey,
    mode: RevocationMode,
    cut: Option<&SignedCheckpointRecord>,
) -> RevocationSet {
    let user = PrivateKey::from_bytes(&rocky_core::commitment(
        "lineage.user",
        node.public_key().as_bytes(),
    ));
    let statement = Revocation {
        app: lineage.domain.app,
        issuer: lineage.publisher().public_key(),
        time: now().unwrap(),
        mode,
        nodes: [PeerId::of(node.public_key())].into(),
        identities: Default::default(),
        capabilities: Default::default(),
        cut: cut
            .map(|record| {
                let link = record.link.unwrap();
                vec![Cut {
                    identity: user.public_key(),
                    lane: link.lane,
                    statements: vec![Head {
                        sequence: link.sequence,
                        id: record.id().unwrap(),
                    }],
                }]
            })
            .unwrap_or_default(),
    };
    let signed = SignedRevocation::sign_in(
        statement,
        lineage.publisher(),
        &CredentialChain::default(),
        DatabaseContext {
            publisher: lineage.publisher().public_key(),
            scope: lineage.domain,
        },
    )
    .unwrap();
    RevocationSet::try_from(vec![signed]).unwrap()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Listing {
    Unlisted,
    ByItsAdminNode,
    ByTheOwner,
}

async fn list(
    lineage: &Lineage,
    signer: &Replica,
    key: &PrivateKey,
    listing: Listing,
) -> Option<SignedCheckpointRecord> {
    let [statement] = <[_; 1]>::try_from(
        signer
            .unlisted_checkpoints(lineage.domain)
            .await
            .unwrap()
            .into_iter()
            .filter(|statement| statement.table == lineage.scope("items"))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let record = match listing {
        Listing::Unlisted => return None,
        Listing::ByTheOwner => {
            SignedCheckpointRecord::sign(statement, lineage.publisher()).unwrap()
        }
        Listing::ByItsAdminNode => {
            let credentials = lineage.admin_credentials(key, None);
            let links = CredentialChain(vec![credentials.0[0].clone()]);
            SignedCheckpointRecord::endorse_linked(
                statement,
                rocky_credentials::Signer::node(key, &credentials).unwrap(),
                &links,
                Some(ChainLink::first(key.public_key())),
            )
            .unwrap()
        }
    };
    signer
        .publish_tip_statements(&[TipStatement::Checkpoint(Box::new(record.clone()))])
        .await
        .unwrap();
    Some(record)
}

struct Departed {
    lineage: Lineage,
    dir: Scratch,
    keys: [PrivateKey; 3],
    holder: Replica,
    record: Option<SignedCheckpointRecord>,
    signed: Commitment,
}

async fn held_from_a_departing_signer(listing: Listing, expires: Option<u64>) -> Departed {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let signer = lineage
        .open_admin(&dir.path().join("signer.db"), &keys[0], expires)
        .await
        .unwrap();
    follow_main(&lineage, &signer).await;
    insert(&signer, "one", "one").await;
    seal(&lineage, &signer).await;
    signer.compact(lineage.domain, 0).await.unwrap();
    let record = list(&lineage, &signer, &keys[0], listing).await;
    let holder = open(&lineage, &dir, "holder", &keys[1]).await;
    crate::tests::exchange_graphs(&signer, &holder, lineage.domain).await;
    let signed =
        import_checkpoint(&lineage, &signer, &holder, &keys[1], lineage.scope("items")).await;
    Departed {
        lineage,
        dir,
        keys,
        holder,
        record,
        signed,
    }
}

impl Departed {
    async fn revoke(&self, mode: RevocationMode, cut: bool) {
        let revoked = node_revocation(
            &self.lineage,
            &self.keys[0],
            mode,
            self.record.as_ref().filter(|_| cut),
        );
        self.holder.learn_revocations(&revoked).await.unwrap();
    }
    async fn fresh(&self) -> Replica {
        let joiner = open(&self.lineage, &self.dir, "joiner", &self.keys[2]).await;
        let revocations = self.holder.revocations().await;
        if revocations.has_revocations() {
            joiner.learn_revocations(&revocations).await.unwrap();
        }
        crate::tests::exchange_graphs(&self.holder, &joiner, self.lineage.domain).await;
        joiner
    }
    async fn offered(&self, joiner: &Replica) -> Option<Commitment> {
        let credentials = self.lineage.credentials(3, &self.keys[2]);
        self.holder
            .admit_peer(
                self.keys[2].public_key(),
                &credentials,
                joiner.followed_tip().await,
            )
            .await
            .unwrap();
        self.holder
            .checkpoint_offer(
                self.keys[2].public_key(),
                &credentials,
                self.lineage.scope("items"),
            )
            .await
            .unwrap()
            .map(|offered| offered.id().unwrap())
    }
    async fn restores_a_fresh_replica(&self) -> bool {
        let joiner = self.fresh().await;
        if self.offered(&joiner).await != Some(self.signed) {
            return false;
        }
        let imported = import_checkpoint(
            &self.lineage,
            &self.holder,
            &joiner,
            &self.keys[2],
            self.lineage.scope("items"),
        )
        .await;
        assert_eq!(imported, self.signed);
        true
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_checkpoint_its_lost_admin_node_listed_inside_the_revocation_cut_restores_a_fresh_replica()
 {
    let departed = held_from_a_departing_signer(Listing::ByItsAdminNode, None).await;
    departed.revoke(RevocationMode::Lost, true).await;
    assert!(
        departed.restores_a_fresh_replica().await,
        "the cut keeps the node's own listing, made before it was lost"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_lost_node_revoked_without_a_cut_leaves_its_listed_checkpoint_unservable() {
    for listing in [Listing::ByItsAdminNode, Listing::ByTheOwner] {
        let departed = held_from_a_departing_signer(listing, None).await;
        let joiner = departed.fresh().await;
        departed.revoke(RevocationMode::Lost, false).await;
        assert_eq!(
            departed.offered(&joiner).await,
            None,
            "a listing alone does not show the checkpoint predates the loss"
        );
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unlisted_checkpoint_of_a_lost_node_is_no_longer_served() {
    let departed = held_from_a_departing_signer(Listing::Unlisted, None).await;
    let joiner = departed.fresh().await;
    assert_eq!(departed.offered(&joiner).await, Some(departed.signed));
    departed.revoke(RevocationMode::Lost, false).await;
    assert_eq!(departed.offered(&joiner).await, None);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_compromised_node_s_checkpoint_is_refused_even_listed_inside_a_cut() {
    let departed = held_from_a_departing_signer(Listing::ByItsAdminNode, None).await;
    departed.revoke(RevocationMode::Compromised, true).await;
    let joiner = departed.fresh().await;
    assert_eq!(departed.offered(&joiner).await, None);
}

const PAST_EXPIRY: u64 = 7200;

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_listed_checkpoint_of_an_unrevoked_signer_outlives_the_signer_s_expired_chain() {
    let expires = Some(now().unwrap() + 3600);
    let listed = held_from_a_departing_signer(Listing::ByTheOwner, expires).await;
    let unlisted = held_from_a_departing_signer(Listing::Unlisted, expires).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(PAST_EXPIRY));
    let restored = listed.restores_a_fresh_replica().await;
    let joiner = unlisted.fresh().await;
    let offered = unlisted.offered(&joiner).await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    assert!(
        restored,
        "the owner's listing pins the checkpoint signed while the chain was valid"
    );
    assert_eq!(
        offered, None,
        "an unlisted checkpoint is checked at the current time"
    );
}
