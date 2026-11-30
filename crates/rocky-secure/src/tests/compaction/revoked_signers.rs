use super::*;
use rocky_credentials::{
    CredentialChain, DatabaseContext, PeerId, Revocation, RevocationMode, RevocationSet,
    SignedRevocation,
};

fn node_revocation(lineage: &Lineage, node: &PrivateKey, mode: RevocationMode) -> RevocationSet {
    let statement = Revocation {
        app: lineage.domain.app,
        issuer: lineage.publisher().public_key(),
        time: now().unwrap(),
        mode,
        nodes: [PeerId::of(node.public_key())].into(),
        identities: Default::default(),
        capabilities: Default::default(),
        cut: Vec::new(),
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

struct Departed {
    lineage: Lineage,
    _dir: Scratch,
    keys: [PrivateKey; 3],
    holder: Replica,
    joiner: Replica,
    signed: Commitment,
}

async fn held_from_a_departing_signer(listed: bool) -> Departed {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let signer = open(&lineage, &dir, "signer", &keys[0]).await;
    follow_main(&lineage, &signer).await;
    insert(&signer, "one", "one").await;
    seal(&lineage, &signer).await;
    signer.compact(lineage.domain, 0).await.unwrap();
    if listed {
        list_checkpoints(&lineage, &signer).await;
    }
    let holder = open(&lineage, &dir, "holder", &keys[1]).await;
    crate::tests::exchange_graphs(&signer, &holder, lineage.domain).await;
    let signed =
        import_checkpoint(&lineage, &signer, &holder, &keys[1], lineage.scope("items")).await;
    let joiner = open(&lineage, &dir, "joiner", &keys[2]).await;
    crate::tests::exchange_graphs(&holder, &joiner, lineage.domain).await;
    Departed {
        lineage,
        _dir: dir,
        keys,
        holder,
        joiner,
        signed,
    }
}

impl Departed {
    async fn revoke(&self, mode: RevocationMode) {
        let revoked = node_revocation(&self.lineage, &self.keys[0], mode);
        for replica in [&self.holder, &self.joiner] {
            replica.learn_revocations(&revoked).await.unwrap();
        }
    }
    async fn offered(&self) -> Option<Commitment> {
        let credentials = self.lineage.credentials(3, &self.keys[2]);
        self.holder
            .admit_peer(
                self.keys[2].public_key(),
                &credentials,
                self.joiner.followed_tip().await,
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
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_listed_checkpoint_stays_servable_after_its_signer_node_is_lost() {
    let departed = held_from_a_departing_signer(true).await;
    assert_eq!(departed.offered().await, Some(departed.signed));
    departed.revoke(RevocationMode::Lost).await;
    assert_eq!(
        departed.offered().await,
        Some(departed.signed),
        "a tip record listed this checkpoint at its seal before the node was lost"
    );
    let imported = import_checkpoint(
        &departed.lineage,
        &departed.holder,
        &departed.joiner,
        &departed.keys[2],
        departed.lineage.scope("items"),
    )
    .await;
    assert_eq!(imported, departed.signed);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_unlisted_checkpoint_of_a_lost_node_is_no_longer_served() {
    let departed = held_from_a_departing_signer(false).await;
    assert_eq!(departed.offered().await, Some(departed.signed));
    departed.revoke(RevocationMode::Lost).await;
    assert_eq!(departed.offered().await, None);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_listed_checkpoint_of_a_compromised_node_is_no_longer_served() {
    let departed = held_from_a_departing_signer(true).await;
    departed.revoke(RevocationMode::Compromised).await;
    assert_eq!(departed.offered().await, None);
}
