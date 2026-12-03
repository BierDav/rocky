use super::*;

struct SealedLineSignerFrame {
    f: Fixture,
    _dir: Scratch,
    identity: PrivateKey,
    signer: LineNode,
    writer: Replica,
    sealer: Replica,
    lagging: Replica,
    frame: EncryptedFrame,
}

async fn line_signer_frame_sealed_by_another_replica() -> SealedLineSignerFrame {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let identity = PrivateKey::new();
    let (writer, identity_chain) = identity_replica(
        &f,
        &dir.path().join("writer.db"),
        &identity,
        &PrivateKey::new(),
    )
    .await;
    let sealer = open(&f, &dir.path().join("sealer.db"), &PrivateKey::new()).await;
    let lagging = open(&f, &dir.path().join("lagging.db"), &PrivateKey::new()).await;
    for replica in [&writer, &sealer, &lagging] {
        main(&f, replica).await;
    }
    let key = PrivateKey::new();
    let signer = LineNode {
        credentials: identity_chain
            .certify_line_signer(
                &identity,
                &key,
                1,
                writer
                    .revocations()
                    .await
                    .membership()
                    .unwrap()
                    .head(identity.public_key())
                    .map(|head| head.certificate),
            )
            .unwrap(),
        key: key.clone(),
    };
    writer.register_line_node(signer.clone()).await.unwrap();
    let frame = insert(&f, &writer, 1, "Written by a line signer").await;
    assert_eq!(
        frame.operation().unwrap().header.public_key,
        key.public_key()
    );
    sealer.receive(frame.clone()).await.unwrap();
    let sealed = advance(&f, &sealer).await;
    lagging.receive_tip_statements(&sealed).await.unwrap();
    SealedLineSignerFrame {
        f,
        _dir: dir,
        identity,
        signer,
        writer,
        sealer,
        lagging,
        frame,
    }
}

impl SealedLineSignerFrame {
    fn written_at(&self) -> u64 {
        self.frame.operation().unwrap().header.timestamp / 1_000_000
    }
    fn retirement(&self, time: u64) -> RevocationSet {
        RevocationSet::try_from(vec![
            self.signer
                .credentials
                .unlink(
                    &self.identity,
                    self.f.public.domain.app,
                    time,
                    self.signer.key.public_key(),
                )
                .unwrap(),
        ])
        .unwrap()
    }
    async fn rows(&self, replica: &Replica) -> usize {
        replica.snapshot(self.f.public).await.unwrap().rows.len()
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn an_ordinary_revoked_devices_sealed_frame_is_rejected() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let a_key = PrivateKey::new();
    let a = open(&f, &dir.path().join("a.db"), &a_key).await;
    let b = open(&f, &dir.path().join("b.db"), &PrivateKey::new()).await;
    let c = open(&f, &dir.path().join("c.db"), &PrivateKey::new()).await;
    for replica in [&a, &b, &c] {
        main(&f, replica).await;
    }

    let frame = insert(&f, &a, 1, "Sealed before the revocation").await;
    b.receive(frame.clone()).await.unwrap();
    let sealed = advance(&f, &b).await;

    c.receive_tip_statements(&sealed).await.unwrap();
    let revocation = RevocationSet::try_from(vec![
        SignedRevocation::sign_in(
            Revocation {
                app: f.public.domain.app,
                issuer: f.publisher.public_key(),
                time: now().unwrap(),
                nodes: [PeerId::of(a_key.public_key())].into(),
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
        .unwrap(),
    ])
    .unwrap();
    c.learn_revocations(&revocation).await.unwrap();

    assert!(matches!(c.receive(frame).await, Err(Error::Rejected(_))));
    assert!(c.snapshot(f.public).await.unwrap().rows.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_retired_line_signers_sealed_frame_from_before_its_retirement_is_accepted() {
    let s = line_signer_frame_sealed_by_another_replica().await;
    s.lagging
        .learn_revocations(&s.retirement(s.written_at()))
        .await
        .unwrap();

    assert_eq!(
        s.lagging.receive(s.frame.clone()).await.unwrap(),
        ReceiveStatus::Applied
    );
    assert_eq!(s.rows(&s.lagging).await, 1);
    assert!(
        !s.lagging
            .blockers()
            .await
            .unwrap()
            .iter()
            .any(|blocker| matches!(blocker.kind, crate::BlockerKind::PendingFrames { .. })),
        "the accepted frame leaves nothing pending"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_retired_line_signers_frame_written_after_its_retirement_is_rejected() {
    let s = line_signer_frame_sealed_by_another_replica().await;
    s.lagging
        .learn_revocations(&s.retirement(s.written_at() - 1))
        .await
        .unwrap();

    assert!(matches!(
        s.lagging.receive(s.frame.clone()).await,
        Err(Error::Rejected(_))
    ));
    assert_eq!(s.rows(&s.lagging).await, 0);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_lagging_replica_syncs_a_retired_line_signers_sealed_frames_from_a_peer() {
    let s = line_signer_frame_sealed_by_another_replica().await;
    let retirement = s.retirement(s.written_at());
    for replica in [&s.writer, &s.sealer, &s.lagging] {
        replica.learn_revocations(&retirement).await.unwrap();
    }
    link_up(&s.sealer, &s.lagging, s.f.public.domain).await;
    let (peer, credentials) = {
        let inner = s
            .lagging
            .inner
            .lock(crate::replica::Class::Background)
            .await;
        (
            inner.config.node.public_key(),
            inner.config.credentials.clone(),
        )
    };

    let mut after = None;
    loop {
        let page = s
            .sealer
            .range_page(
                peer,
                &credentials,
                &s.lagging.frontier(s.f.public).await.unwrap(),
                after,
                MAX_SECURE_FRAME,
            )
            .await
            .unwrap();
        for status in s.lagging.receive_all(page.frames).await {
            status.unwrap();
        }
        after = page.next;
        if after.is_none() {
            break;
        }
    }

    assert_eq!(s.rows(&s.lagging).await, 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_line_signer_whose_tip_another_live_bookmark_still_follows_is_not_retirable() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let identity = PrivateKey::new();
    let (replica, identity_chain) = identity_replica(
        &f,
        &dir.path().join("shared-root.db"),
        &identity,
        &PrivateKey::new(),
    )
    .await;
    main(&f, &replica).await;
    insert(&f, &replica, 1, "Base").await;
    let continued = advance(&f, &replica).await;
    let TipStatement::Seal(seal) = &continued[0] else {
        panic!("seal")
    };
    let (_, records) = branch(&f, seal);
    replica.receive_tip_statements(&records).await.unwrap();
    replica
        .follow_bookmark(f.public.domain, "dev")
        .await
        .unwrap();
    let head = |revocations: RevocationSet| {
        revocations
            .membership()
            .unwrap()
            .head(identity.public_key())
            .map(|head| head.certificate)
    };
    let dev_key = PrivateKey::new();
    replica
        .register_line_node(LineNode {
            credentials: identity_chain
                .clone()
                .certify_line_signer(&identity, &dev_key, 1, head(replica.revocations().await))
                .unwrap(),
            key: dev_key.clone(),
        })
        .await
        .unwrap();
    insert(&f, &replica, 2, "Dev").await;
    replica
        .follow_bookmark(f.public.domain, "main")
        .await
        .unwrap();
    let unused = PrivateKey::new().public_key();

    for on_followed_line in [true, false] {
        assert_eq!(
            replica
                .retirable_line_nodes([(dev_key.public_key(), on_followed_line)])
                .await
                .unwrap(),
            Vec::<PublicKey>::new(),
            "the signer's tip is still the live dev bookmark"
        );
    }
    assert_eq!(
        replica
            .retirable_line_nodes([(unused, true)])
            .await
            .unwrap(),
        Vec::<PublicKey>::new(),
        "an unused signer saved for the followed line stays"
    );
    assert_eq!(
        replica
            .retirable_line_nodes([(unused, false)])
            .await
            .unwrap(),
        vec![unused],
        "an unused signer saved for a dead line is retirable"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_stale_mint_failure_does_not_hide_that_only_the_application_can_renew_an_expired_device()
{
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (replica, _) = identity_replica(
        &f,
        &dir.path().join("expiring.db"),
        &PrivateKey::new(),
        &PrivateKey::new(),
    )
    .await;
    main(&f, &replica).await;
    replica.lose_node_author().await;
    let failed = rocky_core::LineNodeFailure::Failed {
        error: "the vault refused the line signer".into(),
    };
    assert!(replica.record_line_node_failure(Some(failed)).await);
    let renewal = crate::BlockerKind::LineNode { failure: None };
    let domain = crate::domain_label(&f.public.domain);

    crate::CLOCK_SKEW.with(|skew| skew.set(PAST_DEVICE_EXPIRY_SECONDS));
    let listed = replica.blockers().await;
    let refused = replica
        .author(
            [2; 32],
            vec![change(f.public, 2, None, Some(f.app().name("Expired")))],
            vec![],
        )
        .await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));

    super::super::blockers::assert_named(
        &listed.unwrap(),
        &domain,
        |kind| *kind == renewal,
        crate::ClearsBy::Application,
    );
    let Err(Error::Blocked(blockers)) = refused else {
        panic!("an expired device's write names its blocker: {refused:?}")
    };
    super::super::blockers::assert_named(
        &blockers,
        &domain,
        |kind| *kind == renewal,
        crate::ClearsBy::Application,
    );
}

const PAST_DEVICE_EXPIRY_SECONDS: u64 = 302 * rocky_credentials::DAY;
