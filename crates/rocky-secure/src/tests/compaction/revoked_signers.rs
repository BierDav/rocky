use super::*;
use rocky_credentials::{
    Authority, ChainLink, CredentialChain, Cut, DAY, DatabaseContext, Head, LIFETIME_SKEW,
    MAX_CHAIN_LIFETIME, PeerId, Revocation, RevocationMode, RevocationSet, SignedCheckpointRecord,
    SignedRevocation, Signer, Validity,
};

fn identity(node: &PrivateKey) -> PrivateKey {
    PrivateKey::from_bytes(&rocky_core::commitment(
        "lineage.user",
        node.public_key().as_bytes(),
    ))
}

fn listing_cut(identity: &PrivateKey, record: &SignedCheckpointRecord) -> Cut {
    let link = record.link.unwrap();
    Cut {
        identity: identity.public_key(),
        lane: link.lane,
        statements: vec![Head {
            sequence: link.sequence,
            id: record.id().unwrap(),
        }],
    }
}

pub(in crate::tests) fn node_revocation(
    lineage: &Lineage,
    node: &PrivateKey,
    mode: RevocationMode,
    cut: Vec<Cut>,
) -> RevocationSet {
    let statement = Revocation {
        app: lineage.domain.app,
        issuer: lineage.publisher().public_key(),
        time: now().unwrap(),
        mode,
        nodes: [PeerId::of(node.public_key())].into(),
        identities: Default::default(),
        capabilities: Default::default(),
        cut,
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
            let links = credentials.capabilities();
            SignedCheckpointRecord::endorse_linked(
                statement,
                Signer::node(key, &credentials).unwrap(),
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
    hold_checkpoint(listing, |lineage, node| {
        lineage.admin_credentials(node, expires)
    })
    .await
}

async fn hold_checkpoint(
    listing: Listing,
    credentials: impl FnOnce(&Lineage, &PrivateKey) -> CredentialChain,
) -> Departed {
    let lineage = Lineage::new();
    let dir = Scratch::new().await;
    let keys = [PrivateKey::new(), PrivateKey::new(), PrivateKey::new()];
    let credentials = credentials(&lineage, &keys[0]);
    let mut config = lineage.config(3, &keys[0]);
    config.credentials = credentials.clone();
    let signer = lineage
        .open_with(
            &dir.path().join("signer.db"),
            config,
            3,
            Some(lineage.projection(3)),
        )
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
            self.record
                .iter()
                .filter(|_| cut)
                .map(|record| listing_cut(&identity(&self.keys[0]), record))
                .collect(),
        );
        self.holder.learn_revocations(&revoked).await.unwrap();
    }
    async fn unlink_inside_the_listing_cut(&self) {
        let node = &self.keys[0];
        let issuer = identity(node);
        let unlink = Revocation {
            app: self.lineage.domain.app,
            issuer: issuer.public_key(),
            time: now().unwrap(),
            mode: RevocationMode::Lost,
            nodes: [PeerId::of(node.public_key())].into(),
            identities: Default::default(),
            capabilities: Default::default(),
            cut: vec![listing_cut(&issuer, self.record.as_ref().unwrap())],
        };
        let credentials = self.lineage.admin_credentials(node, None);
        let signed = SignedRevocation::sign(unlink, &issuer, &credentials).unwrap();
        self.holder
            .learn_revocations(&RevocationSet::try_from(vec![signed]).unwrap())
            .await
            .unwrap();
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

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_cut_from_an_identity_that_has_itself_been_revoked_cannot_pin_its_checkpoint() {
    let departed = held_from_a_departing_signer(Listing::ByItsAdminNode, None).await;
    let issuer = identity(&departed.keys[0]);
    let database = departed
        .lineage
        .admin_credentials(&departed.keys[0], None)
        .database_context(departed.lineage.publisher().public_key())
        .unwrap();
    let joiner = departed.fresh().await;
    departed.unlink_inside_the_listing_cut().await;
    assert_eq!(departed.offered(&joiner).await, Some(departed.signed));

    let revoke_issuer = SignedRevocation::sign_in(
        Revocation {
            app: database.scope.app,
            issuer: database.publisher,
            time: now().unwrap(),
            mode: RevocationMode::Lost,
            nodes: Default::default(),
            identities: [issuer.public_key()].into(),
            capabilities: Default::default(),
            cut: Vec::new(),
        },
        departed.lineage.publisher(),
        &CredentialChain::default(),
        database,
    )
    .unwrap();
    departed
        .holder
        .learn_revocations(&RevocationSet::try_from(vec![revoke_issuer]).unwrap())
        .await
        .unwrap();
    assert_eq!(departed.offered(&joiner).await, None);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn pruning_an_admin_revocation_does_not_restore_an_expired_signers_checkpoint() {
    let admin = PrivateKey::new();
    let admin_node = PrivateKey::new();
    let time = now().unwrap();
    let validity = Validity {
        issued_at: time,
        lifetime: std::time::Duration::from_secs(3600),
        clock_skew: std::time::Duration::ZERO,
    };
    let admin_chain = |lineage: &Lineage| {
        let database = DatabaseContext {
            publisher: lineage.publisher().public_key(),
            scope: lineage.domain,
        };
        let grant = Authority::owner_in(lineage.publisher(), database)
            .unwrap()
            .issue_trusted(admin.public_key(), lineage.domain, time)
            .unwrap();
        CredentialChain(vec![grant])
            .certify(&admin, &admin_node)
            .unwrap()
    };
    let departed = hold_checkpoint(Listing::ByItsAdminNode, |lineage, node| {
        let identity = identity(node);
        let issuer_chain = admin_chain(lineage);
        let authority = Authority::issuer(&admin_node, &issuer_chain).unwrap();
        let grant = authority
            .issue(
                identity.public_key(),
                lineage.credentials(3, node).0[0].capability.grants.clone(),
                validity,
            )
            .unwrap();
        authority.chain_of(grant).certify(&identity, node).unwrap()
    })
    .await;
    let checkpoint = departed
        .holder
        .checkpoint(departed.lineage.scope("items"))
        .await
        .unwrap();
    let expired = time + PAST_EXPIRY;
    departed
        .holder
        .verify_checkpoint_at_for_test(&checkpoint, expired)
        .await
        .unwrap();

    let chain = admin_chain(&departed.lineage);
    let signed = SignedRevocation::sign(
        Revocation {
            app: departed.lineage.domain.app,
            issuer: admin.public_key(),
            time,
            mode: RevocationMode::Lost,
            nodes: Default::default(),
            identities: [identity(&departed.keys[0]).public_key()].into(),
            capabilities: Default::default(),
            cut: Vec::new(),
        },
        Signer::node(&admin_node, &chain).unwrap(),
        &chain.capabilities(),
    )
    .unwrap();
    let id = signed.id().unwrap();
    let revoked = RevocationSet::try_from(vec![signed]).unwrap();
    departed.holder.learn_revocations(&revoked).await.unwrap();
    assert!(departed.holder.revocations().await.get(&id).is_some());
    assert!(
        departed
            .holder
            .verify_checkpoint_at_for_test(&checkpoint, expired)
            .await
            .is_err()
    );

    let previous =
        crate::CLOCK_SKEW.with(|skew| skew.replace(MAX_CHAIN_LIFETIME + LIFETIME_SKEW + DAY));
    let pruned = departed
        .holder
        .learn_revocations(&RevocationSet::new())
        .await;
    let checked = departed
        .holder
        .verify_checkpoint_at_for_test(&checkpoint, now().unwrap())
        .await;
    departed.unlink_inside_the_listing_cut().await;
    let unlinked = departed
        .holder
        .verify_checkpoint_at_for_test(&checkpoint, now().unwrap())
        .await;
    crate::CLOCK_SKEW.with(|skew| skew.set(previous));
    pruned.unwrap();
    assert!(departed.holder.revocations().await.get(&id).is_none());
    assert!(checked.is_err(), "pruning must not restore the checkpoint");
    assert!(
        unlinked.is_err(),
        "a self-unlink after pruning must not restore the checkpoint"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_root_cut_that_overrides_an_unlink_cut_unpins_a_listing_beyond_it() {
    let departed = held_from_a_departing_signer(Listing::ByItsAdminNode, None).await;
    let joiner = departed.fresh().await;
    departed.unlink_inside_the_listing_cut().await;
    assert_eq!(departed.offered(&joiner).await, Some(departed.signed));

    let node = &departed.keys[0];
    let nothing_kept = Cut {
        identity: identity(node).public_key(),
        lane: node.public_key(),
        statements: Vec::new(),
    };
    let revoked = node_revocation(
        &departed.lineage,
        node,
        RevocationMode::Lost,
        vec![nothing_kept],
    );
    departed.holder.learn_revocations(&revoked).await.unwrap();
    assert_eq!(
        departed.offered(&joiner).await,
        None,
        "the root cut fixes the lane before the listing"
    );
}
