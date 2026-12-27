use super::*;
use rocky_credentials::Authority;
use rocky_credentials::testing::UntrustedIssuer as _;

fn configured_revocations(lineage: &Lineage, issuer: &PrivateKey) -> RevocationSet {
    crate::tests::revoking(
        lineage.publisher(),
        lineage.domain.app,
        &[issuer.public_key()],
        &[],
    )
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_open_revocation_loader_retry_keeps_supplied_statements_past_expired_stored_ones() {
    let lineage = Lineage::pinned(253);
    let dir = Scratch::new().await;
    let key = PrivateKey::from_bytes(&[254; 32]);
    let issuer = PrivateKey::from_bytes(&[255; 32]);
    let replica = open(&lineage, &dir, "node", &key).await;
    follow_main(&lineage, &replica).await;
    let signer = PrivateKey::from_bytes(&[251; 32]);
    let signer_chain = CredentialChain(vec![
        Authority::owner_in(
            lineage.publisher(),
            rocky_credentials::DatabaseContext {
                publisher: (lineage.publisher()).public_key(),
                scope: lineage.domain,
            },
        )
        .unwrap()
        .issue_untrusted_issuer(
            signer.public_key(),
            rocky_credentials::Validity {
                issued_at: 0,
                lifetime: std::time::Duration::from_secs(86400),
                clock_skew: std::time::Duration::from_secs(0),
            },
        )
        .unwrap(),
    ]);
    let expired = rocky_credentials::Revocation {
        app: lineage.domain.app,
        issuer: signer.public_key(),
        time: 0,
        nodes: BTreeSet::new(),
        identities: [PrivateKey::from_bytes(&[252; 32]).public_key()].into(),
        capabilities: BTreeSet::new(),
        cut: Default::default(),
        mode: rocky_credentials::RevocationMode::Lost,
    };
    assert!(
        !expired.live(now().unwrap()),
        "an issuer's statement expires, though its chain was valid at the statement's time"
    );
    let expired = RevocationSet::try_from(vec![
        rocky_credentials::SignedRevocation::sign(
            expired,
            rocky_credentials::testing::lane_for(&signer, &signer_chain),
            &signer_chain,
        )
        .unwrap(),
    ])
    .unwrap();
    replica
        .inner
        .lock(crate::replica::Class::Background)
        .await
        .conn
        .execute(
            "UPDATE secure_metadata SET revocations=?",
            [expired.to_bytes().unwrap()],
        )
        .await
        .unwrap();
    let before_revision =
        crate::tests::compaction::scalar(&replica, "SELECT revision FROM secure_metadata").await;
    let supplied = configured_revocations(&lineage, &issuer);
    replica.inject_failure(1, 0).await;
    let pending_after_a_busy_retry_of_the_loader = replica
        .retry_open_revocations_for_test(supplied.clone())
        .await
        .unwrap();
    let pending = pending_after_a_busy_retry_of_the_loader;
    assert_eq!(pending, supplied);
    assert_eq!(
        crate::tests::compaction::scalar(&replica, "SELECT revision FROM secure_metadata").await,
        before_revision
    );
    replica.learn_revocations(&pending).await.unwrap();
    assert_eq!(replica.revocations().await, supplied);
    let tip = replica.followed_tip().await;
    let chain = CredentialChain(vec![
        Authority::owner_in(
            lineage.publisher(),
            rocky_credentials::DatabaseContext {
                publisher: (lineage.publisher()).public_key(),
                scope: lineage.domain,
            },
        )
        .unwrap()
        .issue_untrusted_issuer(issuer.public_key(), crate::tests::validity())
        .unwrap(),
    ]);
    let sealed = SignedSeal::endorse(
        sign_seal(&lineage, tip, vec![]).into_statement(),
        rocky_credentials::testing::lane_for(&issuer, &chain),
        &chain,
    )
    .unwrap();
    let id = sealed.id().unwrap();
    let statements = [TipStatement::Seal(sealed)];
    let error = replica
        .publish_tip_statements(&statements)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("invalid or revoked credential"),
        "{error}"
    );
    assert_eq!(
        replica.receive_tip_statements(&statements).await.unwrap(),
        1
    );
    let graph = replica.tip_graph(lineage.domain).await.unwrap();
    assert!(graph.revoked().contains(&id));
    assert!(graph.seal(tip).unwrap().is_none());
    assert_eq!(replica.followed_tip().await, tip);
    replica.audit(lineage.scope("items")).await.unwrap();
}
