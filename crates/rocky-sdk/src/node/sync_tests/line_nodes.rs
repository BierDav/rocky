use super::*;
use rocky_core::{BlockerKind, ClearsBy, LineNodeFailure};

async fn owner(
    root: &std::path::Path,
) -> Result<(Arc<Node>, Arc<dyn rocky_credentials::IdentityProvider>), Failure> {
    std::fs::create_dir_all(root)?;
    let store: Arc<dyn crate::SecretStore> = Arc::new(MemoryKeys::default());
    let key = rocky_credentials::RootKey::generate();
    let identity: Arc<dyn rocky_credentials::IdentityProvider> = Arc::new(key.identity());
    let settings = Settings::create(
        &Schema::parse(SCHEMA)?,
        &store,
        crate::enrollment::DEFAULT_TTL,
        identity.clone(),
        &key,
    )?;
    settings.save(&root.join("rocky.sqlite")).await?;
    let vault = settings.vault(&store);
    let transport = Arc::new(Hub::default())
        .connector("owner")
        .start(true, Settings::route_secret(&vault)?)
        .await?;
    let node = node(root, settings, vault, transport).await?;
    if node.replica.followed_bookmark().await.is_none() {
        crate::identities::supplying(Some(identity.clone()), node.follow_main()).await?;
    }
    Ok((node, identity))
}

async fn fill_membership(
    node: &Node,
    identity: &Arc<dyn rocky_credentials::IdentityProvider>,
) -> Result<(), Failure> {
    let mut settings = node.settings.lock().await;
    let mut known = node.replica.revocations().await;
    known.merge_in(&settings.revocations, settings.database_context()?, now()?)?;
    if let Some(certificate) = settings.credentials.certificate() {
        known.link(certificate.clone())?;
    }
    let owner = settings.identity;
    loop {
        let membership = known.membership()?;
        if !membership.can_link(owner, |node| known.identity_unlinks(owner, node)) {
            break;
        }
        let certificate = settings
            .identity_links()
            .certify_line_signer(
                &**identity,
                &PrivateKey::new(),
                membership.next_sequence(owner)?,
                membership.head(owner).map(|head| head.certificate),
            )?
            .0
            .pop()
            .ok_or("missing line signer certificate")?;
        known.link(certificate)?;
    }
    settings.learn_revocations(&known)?;
    settings.save(&node.replica).await?;
    node.replica.learn_revocations(&known).await?;
    Ok(())
}

fn line_node(blockers: &[rocky_core::Blocker]) -> Option<&rocky_core::Blocker> {
    blockers
        .iter()
        .find(|blocker| matches!(blocker.kind, BlockerKind::LineNode { .. }))
}

#[tokio::test]
async fn a_line_signer_that_cannot_be_minted_is_a_status_blocker_that_writes_name()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(unminted_line_signer())
        .await
}
async fn unminted_line_signer() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let (node, identity) = owner(root.path()).await?;
    add(&node, 1).await?;
    node.replica.lose_node_author().await;
    assert_eq!(
        line_node(&node.blockers().await?).map(|blocker| &blocker.kind),
        Some(&BlockerKind::LineNode { failure: None }),
        "the loss is a blocker before any mint is tried"
    );

    node.ensure_tip_node()
        .await
        .expect_err("minting needs the identity provider");
    let unsupplied = node.blockers().await?;
    let blocker = line_node(&unsupplied).ok_or("no line node blocker")?;
    assert!(
        matches!(
            blocker.kind,
            BlockerKind::LineNode {
                failure: Some(LineNodeFailure::Failed { .. })
            }
        ),
        "{blocker:?}"
    );
    assert_eq!(blocker.clears_by, ClearsBy::LocalWork);

    fill_membership(&node, &identity).await?;
    let limit = crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node())
        .await
        .expect_err("every membership place is taken");
    assert_eq!(
        limit.downcast_ref::<LineNodeFailure>(),
        Some(&LineNodeFailure::MembershipLimit)
    );
    match typed_error(&limit).kind() {
        crate::ErrorKind::Blocked { blockers, .. } => assert!(
            blockers.iter().any(|blocker| matches!(
                blocker.kind,
                crate::status::BlockerKind::LineNode {
                    failure: Some(LineNodeFailure::MembershipLimit)
                }
            )),
            "typed_error should wrap LineNodeFailure::MembershipLimit as Blocked"
        ),
        other => panic!("expected Blocked for MembershipLimit, got {other:?}"),
    }
    let full = node.blockers().await?;
    let blocker = line_node(&full).ok_or("no line node blocker")?.clone();
    assert_eq!(
        (blocker.kind.clone(), blocker.clears_by.clone()),
        (
            BlockerKind::LineNode {
                failure: Some(LineNodeFailure::MembershipLimit)
            },
            ClearsBy::Application
        ),
        "status names the full membership"
    );

    let refused = typed_error(&add(&node, 2).await.expect_err("no line signer writes"));
    match refused.kind() {
        crate::ErrorKind::Blocked { blockers, .. } => assert!(
            blockers.contains(&crate::status::Blocker::from(&blocker)),
            "{refused}"
        ),
        other => panic!("refused without naming the blocker: {other:?} {refused}"),
    }
    Ok(())
}

async fn fork_membership_head(
    node: &Node,
    identity: &Arc<dyn rocky_credentials::IdentityProvider>,
) -> Result<(), Failure> {
    let mut settings = node.settings.lock().await;
    let mut known = node.replica.revocations().await;
    known.merge_in(&settings.revocations, settings.database_context()?, now()?)?;
    let owner = settings.identity;
    let head = known
        .membership()?
        .head(owner)
        .ok_or("no membership head")?;
    let twin = settings
        .identity_links()
        .certify_line_signer(
            &**identity,
            &PrivateKey::new(),
            head.sequence,
            head.previous,
        )?
        .0
        .pop()
        .ok_or("missing line signer certificate")?;
    known.link(twin)?;
    assert!(known.membership()?.is_forked(owner));
    settings.learn_revocations(&known)?;
    settings.save(&node.replica).await?;
    node.replica.learn_revocations(&known).await?;
    Ok(())
}

#[tokio::test]
async fn a_line_signer_voided_by_a_membership_fork_is_replaced_and_writes_resume()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(forked_line_signer())
        .await
}
async fn forked_line_signer() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let (node, identity) = owner(root.path()).await?;
    node.replica.lose_node_author().await;
    crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node()).await?;
    add(&node, 1).await?;

    fork_membership_head(&node, &identity).await?;
    assert!(node.replica.line_node_needed().await);
    let voided = node.blockers().await?;
    assert_eq!(
        line_node(&voided).map(|blocker| blocker.clears_by.clone()),
        Some(ClearsBy::LocalWork),
        "a fork voids the line signer, and this device mints its replacement: {voided:?}"
    );

    crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node()).await?;
    assert!(!node.replica.line_node_needed().await);
    assert!(line_node(&node.blockers().await?).is_none());
    add(&node, 2).await?;
    Ok(())
}

#[tokio::test]
async fn a_valid_device_replaces_its_line_signer_once_that_signer_is_unlinked()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(unlinked_line_signer_is_replaced())
        .await
}
pub(super) async fn unlink_line_signer(
    node: &Node,
    identity: &Arc<dyn rocky_credentials::IdentityProvider>,
) -> Result<(), Failure> {
    let mut settings = node.settings.lock().await;
    let mut known = node.replica.revocations().await;
    known.merge_in(&settings.revocations, settings.database_context()?, now()?)?;
    let line_signer = known
        .certificates()
        .find(|certificate| certificate.is_line_signer().unwrap_or(false))
        .ok_or("missing line signer certificate")?
        .clone();
    let unlink = settings
        .identity_links()
        .with_certificate(line_signer.clone())
        .unlink(
            &**identity,
            node.domain().manifest().app,
            now()?,
            line_signer.capability.subject,
        )?;
    known.merge_in(
        &RevocationSet::try_from(vec![unlink])?,
        settings.database_context()?,
        now()?,
    )?;
    settings.learn_revocations(&known)?;
    settings.save(&node.replica).await?;
    node.replica.learn_revocations(&known).await?;
    Ok(())
}

async fn unlinked_line_signer_is_replaced() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let (node, identity) = owner(root.path()).await?;
    node.replica.lose_node_author().await;
    crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node()).await?;
    add(&node, 1).await?;
    let tip = node.replica.followed_tip().await;
    unlink_line_signer(&node, &identity).await?;
    assert_eq!(
        node.replica.followed_tip().await,
        tip,
        "the unlink leaves the followed tip unchanged"
    );
    assert!(
        node.replica.line_node_needed().await,
        "an unlinked line signer needs a replacement"
    );

    crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node()).await?;
    assert!(!node.replica.line_node_needed().await);
    assert!(line_node(&node.blockers().await?).is_none());
    add(&node, 2).await?;
    Ok(())
}

#[tokio::test]
async fn following_again_keeps_a_membership_limit_while_the_line_signer_stays_unlinked()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(refollowed_unlinked_signer_keeps_its_failure())
        .await
}
async fn refollowed_unlinked_signer_keeps_its_failure() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let (node, identity) = owner(root.path()).await?;
    node.replica.lose_node_author().await;
    crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node()).await?;
    add(&node, 1).await?;
    unlink_line_signer(&node, &identity).await?;
    fill_membership(&node, &identity).await?;
    let limit = crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node())
        .await
        .expect_err("every membership place is taken");
    assert_eq!(
        limit.downcast_ref::<LineNodeFailure>(),
        Some(&LineNodeFailure::MembershipLimit)
    );
    node.replica
        .follow_bookmark(node.domain().scope, "main")
        .await?;
    let blockers = node.blockers().await?;
    let blocker = line_node(&blockers).ok_or("no line node blocker")?;
    assert_eq!(
        (blocker.kind.clone(), blocker.clears_by.clone()),
        (
            BlockerKind::LineNode {
                failure: Some(LineNodeFailure::MembershipLimit)
            },
            ClearsBy::Application
        ),
        "selecting the same unlinked signer again must not erase the limit"
    );
    Ok(())
}

struct CountingIdentity {
    inner: Arc<dyn rocky_credentials::IdentityProvider>,
    signs: Arc<std::sync::atomic::AtomicUsize>,
}

impl rocky_credentials::IdentityProvider for CountingIdentity {
    fn public_key(&self) -> Result<PublicKey, rocky_credentials::Error> {
        self.inner.public_key()
    }
    fn sign(
        &self,
        purpose: rocky_credentials::Purpose,
        message: &[u8],
    ) -> Result<rocky_credentials::Signature, rocky_credentials::Error> {
        self.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.sign(purpose, message)
    }
}

#[tokio::test]
async fn a_revoked_device_keeps_an_application_blocker_without_minting_a_line_signer()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(revoked_device_does_not_mint())
        .await
}
async fn revoked_device_does_not_mint() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let (node, identity) = owner(root.path()).await?;
    node.replica.lose_node_author().await;
    crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node()).await?;
    add(&node, 1).await?;

    let before_certs = node.replica.revocations().await.certificates().count();
    {
        let mut settings = node.settings.lock().await;
        let mut known = node.replica.revocations().await;
        known.merge_in(&settings.revocations, settings.database_context()?, now()?)?;
        let device_certificate = settings
            .credentials
            .certificate()
            .ok_or("missing device certificate")?
            .clone();
        assert!(
            !device_certificate.is_line_signer()?,
            "device certificate must not be a line signer"
        );
        let peer = rocky_credentials::PeerId::of(device_certificate.capability.subject);
        let graph = node.replica.tip_graph(node.domain().scope).await?;
        let heads = graph.heads(&settings.identity, &device_certificate.capability.subject)?;
        let cut = if heads.statements.is_empty() {
            Vec::new()
        } else {
            vec![heads]
        };
        let signed = rocky_credentials::SignedRevocation::sign(
            rocky_credentials::Revocation {
                app: node.domain().manifest().app,
                issuer: settings.identity,
                time: now()?,
                nodes: [peer].into(),
                identities: Default::default(),
                capabilities: Default::default(),
                cut,
                mode: rocky_credentials::RevocationMode::Lost,
            },
            &*identity,
            &settings
                .identity_links()
                .with_certificate(device_certificate),
        )?;
        known.merge_in(
            &RevocationSet::try_from(vec![signed])?,
            settings.database_context()?,
            now()?,
        )?;
        settings.learn_revocations(&known)?;
        settings.save(&node.replica).await?;
        node.replica.learn_revocations(&known).await?;
    }

    let signs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted: Arc<dyn rocky_credentials::IdentityProvider> = Arc::new(CountingIdentity {
        inner: identity.clone(),
        signs: signs.clone(),
    });

    assert!(!node.replica.line_node_needed().await);
    crate::identities::supplying(Some(counted.clone()), node.try_ensure_tip_node()).await;
    assert_eq!(
        signs.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "revoked device must not call identity provider"
    );
    assert_eq!(
        node.replica.revocations().await.certificates().count(),
        before_certs,
        "revoked device must not mint a new line signer certificate"
    );

    node.replica.lose_node_author().await;
    assert!(!node.replica.line_node_needed().await);
    crate::identities::supplying(Some(counted), node.try_ensure_tip_node()).await;
    assert_eq!(
        signs.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "revoked device without node author must not call identity provider"
    );
    assert_eq!(
        node.replica.revocations().await.certificates().count(),
        before_certs,
        "revoked device without node author must not mint a new line signer certificate"
    );
    let blockers = node.blockers().await?;
    let blocker = line_node(&blockers).ok_or("no line node blocker")?;
    assert_eq!(blocker.kind, BlockerKind::LineNode { failure: None });
    assert_eq!(blocker.clears_by, ClearsBy::Application);
    Ok(())
}

#[tokio::test]
async fn retiring_a_line_signer_does_not_start_an_exposure_rotation() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(line_signer_retirement_skips_rotation())
        .await
}
async fn line_signer_retirement_skips_rotation() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let (node, identity) = owner(root.path()).await?;
    node.replica.lose_node_author().await;
    crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node()).await?;
    add(&node, 1).await?;

    let mut settings = node.settings.lock().await;
    let mut known = node.replica.revocations().await;
    known.merge_in(&settings.revocations, settings.database_context()?, now()?)?;
    let line_certificate = known
        .certificates()
        .find(|certificate| certificate.is_line_signer().unwrap_or(false))
        .ok_or("missing line signer certificate")?
        .clone();
    let signed = rocky_credentials::SignedRevocation::sign(
        rocky_credentials::Revocation {
            app: node.domain().manifest().app,
            issuer: settings.identity,
            time: now()?,
            nodes: [rocky_credentials::PeerId::of(
                line_certificate.capability.subject,
            )]
            .into(),
            identities: Default::default(),
            capabilities: Default::default(),
            cut: Vec::new(),
            mode: rocky_credentials::RevocationMode::Lost,
        },
        &*identity,
        &settings.identity_links().with_certificate(line_certificate),
    )?;
    known.merge_in(
        &RevocationSet::try_from(vec![signed])?,
        settings.database_context()?,
        now()?,
    )?;
    settings.learn_revocations(&known)?;
    let before_keys = settings.keys.clone();
    let registry = node.registry(&settings).await?;
    let mut draft = (**settings).clone();
    assert!(
        !draft.begin_exposure_rotation(&registry)?,
        "Lost revocation of a line signer must not start an exposure rotation"
    );
    assert!(
        draft
            .authority
            .as_ref()
            .and_then(|authority| authority.rotation.as_ref())
            .is_none()
    );
    assert_eq!(draft.keys, before_keys);

    let device_certificate = settings
        .credentials
        .certificate()
        .ok_or("missing device certificate")?
        .clone();
    let device_revocation = rocky_credentials::SignedRevocation::sign(
        rocky_credentials::Revocation {
            app: node.domain().manifest().app,
            issuer: settings.identity,
            time: now()?,
            nodes: [rocky_credentials::PeerId::of(
                device_certificate.capability.subject,
            )]
            .into(),
            identities: Default::default(),
            capabilities: Default::default(),
            cut: Vec::new(),
            mode: rocky_credentials::RevocationMode::Lost,
        },
        &*identity,
        &settings
            .identity_links()
            .with_certificate(device_certificate),
    )?;
    known.merge_in(
        &RevocationSet::try_from(vec![device_revocation])?,
        settings.database_context()?,
        now()?,
    )?;
    draft.learn_revocations(&known)?;
    assert!(
        draft.begin_exposure_rotation(&registry)?,
        "Lost revocation of a regular device node must still trigger exposure rotation"
    );
    Ok(())
}

#[tokio::test]
async fn revoking_a_node_certified_as_device_and_line_signer_still_rotates_exposure()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(doubly_certified_node_revocation_rotates())
        .await
}
const KEY_ATTEMPTS_FOR_A_LOWER_LINE_SIGNER_ID: usize = 64;

async fn doubly_certified_node_revocation_rotates() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let (node, identity) = owner(root.path()).await?;
    let mut settings = node.settings.lock().await;
    let mut known = node.replica.revocations().await;
    known.merge_in(&settings.revocations, settings.database_context()?, now()?)?;
    let owner_id = settings.identity;
    let membership = known.membership()?;
    let sequence = membership.next_sequence(owner_id)?;
    let head = membership.head(owner_id).map(|head| head.certificate);
    let mut ordered = None;
    for _ in 0..KEY_ATTEMPTS_FOR_A_LOWER_LINE_SIGNER_ID {
        let key = PrivateKey::new();
        let device = settings
            .identity_links()
            .certify_member(&*identity, &key, sequence, head)?
            .0
            .pop()
            .ok_or("missing device certificate")?;
        let line_signer = settings
            .identity_links()
            .certify_line_signer(&*identity, &key, sequence + 1, Some(device.id()?))?
            .0
            .pop()
            .ok_or("missing line signer certificate")?;
        if line_signer.id()? < device.id()? {
            ordered = Some((key, device, line_signer));
            break;
        }
    }
    let (key, device, line_signer) =
        ordered.ok_or("no key gave the line signer the lower certificate id")?;
    known.link(device.clone())?;
    known.link(line_signer)?;
    assert!(
        known
            .certificates()
            .find(|certificate| certificate.capability.subject == key.public_key())
            .is_some_and(|certificate| certificate.is_line_signer().unwrap_or(false)),
        "the line-signer certificate is the first one listed for the node"
    );
    let revocation = rocky_credentials::SignedRevocation::sign(
        rocky_credentials::Revocation {
            app: node.domain().manifest().app,
            issuer: owner_id,
            time: now()?,
            nodes: [rocky_credentials::PeerId::of(key.public_key())].into(),
            identities: Default::default(),
            capabilities: Default::default(),
            cut: Vec::new(),
            mode: rocky_credentials::RevocationMode::Lost,
        },
        &*identity,
        &settings.identity_links().with_certificate(device),
    )?;
    known.merge_in(
        &RevocationSet::try_from(vec![revocation])?,
        settings.database_context()?,
        now()?,
    )?;
    settings.learn_revocations(&known)?;
    let registry = node.registry(&settings).await?;
    let mut draft = (**settings).clone();
    assert!(
        draft.begin_exposure_rotation(&registry)?,
        "losing a device rotates exposure even when the same node also signs lines"
    );
    Ok(())
}

async fn sync_with(node: &Node, peer: (PublicKey, &Contact)) -> Result<(), Failure> {
    let transport = node.current().ok_or("service")?.transport.clone();
    node.reconcile(&*transport, peer.0, peer.1, false).await?;
    Ok(())
}

pub(super) struct LostSealRace {
    _root: tempfile::TempDir,
    pub(super) hub: Arc<Hub>,
    schema: Schema,
    identity: Arc<dyn rocky_credentials::IdentityProvider>,
    pub(super) root_key: Arc<crate::RootKey>,
    pub(super) loser: Arc<Node>,
    pub(super) winner: Arc<Node>,
    loser_dir: std::path::PathBuf,
    loser_secrets: Arc<dyn crate::SecretStore>,
    loser_name: &'static str,
    winner_dir: std::path::PathBuf,
    winner_secrets: Arc<dyn crate::SecretStore>,
    pub(super) winner_name: &'static str,
    pub(super) winner_peer: PublicKey,
    pub(super) winner_target: Contact,
    line_root: String,
}

async fn lose_a_seal_race() -> Result<LostSealRace, Failure> {
    lose_a_seal_race_in(Schema::parse(SCHEMA)?).await
}

pub(super) async fn lose_a_seal_race_in(schema: Schema) -> Result<LostSealRace, Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let root_key = Arc::new(rocky_credentials::RootKey::generate());
    let identity: Arc<dyn rocky_credentials::IdentityProvider> = Arc::new(root_key.identity());

    let dir_a = root.path().join("owner-a");
    let secrets_a: Arc<dyn crate::SecretStore> =
        Arc::new(FileSecretStore::new(root.path().join("secrets-a")));
    std::fs::create_dir_all(&dir_a)?;
    let settings_a = Settings::create(
        &schema,
        &secrets_a,
        crate::enrollment::DEFAULT_TTL,
        identity.clone(),
        &*root_key,
    )?;
    settings_a.save(&dir_a.join("rocky.sqlite")).await?;
    let vault_a = settings_a.vault(&secrets_a);
    let transport_a = hub
        .connector("owner-a")
        .start(true, Settings::route_secret(&vault_a)?)
        .await?;
    let node_a = node(&dir_a, settings_a, vault_a, transport_a).await?;
    crate::identities::supplying(Some(identity.clone()), node_a.follow_main()).await?;
    add(&node_a, 1).await?;

    let dir_b = root.path().join("owner-b");
    let secrets_b: Arc<dyn crate::SecretStore> =
        Arc::new(FileSecretStore::new(root.path().join("secrets-b")));
    std::fs::create_dir_all(&dir_b)?;
    let contact_a = {
        let link = node_a.network.read().await;
        node_a
            .settings
            .lock()
            .await
            .contact(&node_a.vault, &*link.as_ref().ok_or("link")?.transport)
            .await?
            .0
    };
    let path_b = dir_b.join("rocky.sqlite");
    let prepared = Settings::prepare_identity(&path_b, &secrets_b, &identity, &contact_a)?;
    let link_vault = prepared.vault.clone();
    let transport_b = hub
        .connector("owner-b")
        .start(true, Settings::route_secret(&link_vault)?)
        .await?;
    let awaiting = Settings::enroll_identity(
        &path_b,
        (prepared.intent, prepared.vault),
        identity.clone(),
        &contact_a,
        &*transport_b,
        None,
    )
    .await
    .err()
    .ok_or("expected link confirmation challenge")?
    .downcast::<crate::self_enrollment::AwaitingLink>()
    .map_err(|error| format!("expected awaiting link challenge, got: {error}"))?;
    node_a.approve_link(awaiting.node, &awaiting.code)?;
    let prepared = Settings::prepare_identity(&path_b, &secrets_b, &identity, &contact_a)?;
    let settings_b = Settings::enroll_identity(
        &path_b,
        (prepared.intent, prepared.vault),
        identity.clone(),
        &contact_a,
        &*transport_b,
        Some(Arc::new(*awaiting)),
    )
    .await?;
    let node_b = node(&dir_b, settings_b, link_vault, transport_b).await?;
    let contact_b = {
        let link = node_b.network.read().await;
        node_b
            .settings
            .lock()
            .await
            .contact(&node_b.vault, &*link.as_ref().ok_or("link")?.transport)
            .await?
            .0
    };
    node_a
        .configure(|settings| settings.add_peer(&node_a.vault, &contact_b))
        .await?;
    let peer_a = PrivateKey::from_bytes(&node_a.vault.get("node")?).public_key();
    let peer_b = PrivateKey::from_bytes(&node_b.vault.get("node")?).public_key();
    let target_a = node_b
        .settings
        .lock()
        .await
        .targets()
        .into_iter()
        .find(|(peer, _)| *peer == peer_a)
        .ok_or("missing peer a")?
        .1;
    let target_b = node_a
        .settings
        .lock()
        .await
        .targets()
        .into_iter()
        .find(|(peer, _)| *peer == peer_b)
        .ok_or("missing peer b")?
        .1;
    sync_with(&node_b, (peer_a, &target_a)).await?;
    crate::identities::supplying(Some(identity.clone()), node_b.follow_main_when_held()).await?;
    sync_with(&node_a, (peer_b, &target_b)).await?;

    hub.set_down("owner-a", "owner-b", true);
    let scope = node_a.domain().scope;
    node_a.seal_followed(scope).await?;
    node_b.seal_followed(scope).await?;
    let tip_a = node_a.replica.followed_tip().await;
    let tip_b = node_b.replica.followed_tip().await;
    assert_ne!(tip_a, tip_b);

    let mut combined = node_a.replica.tip_graph(scope).await?;
    for statement in node_b.replica.tip_statements(None, 32).await? {
        statement.append(&mut combined);
    }
    let winning = combined
        .bookmark("main")?
        .ok_or("missing main bookmark after seal race")?;
    let (loser, winner, loser_dir, loser_secrets, loser_name, winner_peer, winner_target) =
        if winning == tip_b {
            (
                node_a,
                node_b,
                dir_a.clone(),
                secrets_a.clone(),
                "owner-a",
                peer_b,
                target_b,
            )
        } else {
            (
                node_b,
                node_a,
                dir_b.clone(),
                secrets_b.clone(),
                "owner-b",
                peer_a,
                target_a,
            )
        };
    let (winner_dir, winner_secrets, winner_name) = if winning == tip_b {
        (dir_b, secrets_b, "owner-b")
    } else {
        (dir_a, secrets_a, "owner-a")
    };
    let line_root = HEXLOWER.encode(
        &loser
            .replica
            .tip_graph(scope)
            .await?
            .author_line_roots(loser.replica.followed_tip().await)?[0]
            .0,
    );
    Ok(LostSealRace {
        _root: root,
        hub,
        schema,
        identity,
        root_key,
        loser,
        winner,
        loser_dir,
        loser_secrets,
        loser_name,
        winner_dir,
        winner_secrets,
        winner_name,
        winner_peer,
        winner_target,
        line_root,
    })
}

impl LostSealRace {
    async fn fill_membership_with_used_line_signers(&self) -> Result<(), Failure> {
        let loser = &self.loser;
        let mut saved_entries: Vec<serde_json::Value> = Vec::new();
        let mut handle = 10_u8;
        loop {
            let mut settings = loser.settings.lock().await;
            let mut known = loser.replica.revocations().await;
            known.merge_in(&settings.revocations, settings.database_context()?, now()?)?;
            let owner_id = settings.identity;
            let membership = known.membership()?;
            if !membership.can_link(owner_id, |node| known.identity_unlinks(owner_id, node)) {
                break;
            }
            let key = PrivateKey::from_bytes(&rocky_platform::entropy::random());
            let links = settings.identity_links();
            let certificate = links
                .clone()
                .certify_line_signer(
                    &*self.identity,
                    &key,
                    membership.next_sequence(owner_id)?,
                    membership.head(owner_id).map(|head| head.certificate),
                )?
                .0
                .pop()
                .ok_or("missing line signer certificate")?;
            known.link(certificate.clone())?;
            let credentials = settings.chain_for(&key, links, certificate, &loser.domain())?;
            settings.learn_revocations(&known)?;
            settings.save(&loser.replica).await?;
            loser.replica.learn_revocations(&known).await?;
            drop(settings);

            loser
                .replica
                .register_line_node(rocky_secure::LineNode {
                    key: key.clone(),
                    credentials: credentials.clone(),
                })
                .await?;
            add(loser, handle).await?;
            saved_entries.push(json!({
                "line": self.line_root,
                "key": key.as_bytes().to_vec(),
                "credentials": credentials,
            }));
            handle += 1;
        }
        assert!(
            saved_entries.len() >= rocky_credentials::MAX_MEMBERSHIP_NODES - 2,
            "expected exhausted membership, got {} line signers",
            saved_entries.len()
        );
        loser.vault.store_bytes(
            crate::node::tip_nodes::ROLE,
            &serde_json::to_vec(&json!({
                "format": 2,
                "nodes": saved_entries,
            }))?,
        )?;
        Ok(())
    }

    async fn follow_the_winner_at_full_membership(&self) -> Result<(), Failure> {
        let target = (self.winner_peer, &self.winner_target);
        self.hub.set_down("owner-a", "owner-b", false);
        sync_with(&self.loser, target).await?;
        self.winner
            .seal_followed(self.winner.domain().scope)
            .await?;
        sync_with(&self.loser, target).await?;

        let known = self.loser.replica.revocations().await;
        let owner_id = self.loser.settings.lock().await.identity;
        assert!(
            !known
                .membership()?
                .can_link(owner_id, |node| known.identity_unlinks(owner_id, node)),
            "loser must be at 32/32 membership places before reopen"
        );
        Ok(())
    }

    async fn reopen_the_loser_and_write(self) -> Result<(), Failure> {
        self.loser.detach().await;
        self.winner.detach().await;
        let Self {
            _root,
            hub,
            schema,
            identity,
            loser,
            winner,
            loser_dir,
            loser_secrets,
            loser_name,
            ..
        } = self;
        drop(loser);
        drop(winner);

        let reopened = crate::Configuration::new(&loser_dir, &schema)?
            .secrets(loser_secrets)
            .identity(identity)
            .sync(crate::SyncMode::Manual)
            .network(Network::Owned(hub.connector(loser_name)))
            .open()
            .await?;
        let blockers = reopened.status().await?.blockers();
        assert!(
            blockers.is_empty(),
            "a replica at full membership writes again after reopening: {blockers:?}"
        );
        reopened
            .write(async |tx| {
                tx.execute(
                    "INSERT INTO items(key, title) VALUES ('recovered', 'After reopen')",
                    crate::params![],
                )
                .await?;
                Ok::<(), crate::Error>(())
            })
            .await?;
        let rows = reopened
            .query(
                "SELECT title FROM items WHERE key = 'recovered'",
                crate::params![],
            )
            .await?
            .collect()
            .await?;
        assert_eq!(rows.len(), 1);
        reopened.close().await?;
        Ok(())
    }
}

#[tokio::test]
async fn an_owner_already_at_full_membership_writes_again_after_reopening() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(exhausted_owner_reopens_and_recovers())
        .await
}
async fn exhausted_owner_reopens_and_recovers() -> Result<(), Failure> {
    let race = lose_a_seal_race().await?;
    race.fill_membership_with_used_line_signers().await?;
    race.follow_the_winner_at_full_membership().await?;
    race.reopen_the_loser_and_write().await
}

#[tokio::test]
async fn routine_seal_staggers_when_a_lower_admin_is_live_linked_and_seals_after_disconnect()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(routine_seal_staggers_by_live_admin_rank())
        .await
}
async fn owner_with_root(
    root: &std::path::Path,
    hub: &Arc<Hub>,
) -> Result<(Arc<Node>, Arc<rocky_credentials::RootKey>), Failure> {
    owner_sealing(root, hub, crate::RoutineSealing::default()).await
}

async fn owner_sealing(
    root: &std::path::Path,
    hub: &Arc<Hub>,
    sealing: crate::RoutineSealing,
) -> Result<(Arc<Node>, Arc<rocky_credentials::RootKey>), Failure> {
    let owner_dir = root.join("owner");
    std::fs::create_dir_all(&owner_dir)?;
    let owner_store: Arc<dyn crate::SecretStore> = Arc::new(MemoryKeys::default());
    let root_key = Arc::new(rocky_credentials::RootKey::generate());
    let owner_settings = Settings::create(
        &Schema::parse(SCHEMA)?,
        &owner_store,
        crate::enrollment::DEFAULT_TTL,
        Arc::new(root_key.identity()),
        &*root_key,
    )?;
    owner_settings.save(&owner_dir.join("rocky.sqlite")).await?;
    let owner_vault = owner_settings.vault(&owner_store);
    let owner_transport = hub
        .connector("owner")
        .start(true, Settings::route_secret(&owner_vault)?)
        .await?;
    let owner = super::node_on(
        &owner_dir,
        owner_settings,
        owner_vault,
        owner_transport,
        &rocky_secure::ManualLeaseClock::default(),
        sealing,
    )
    .await?;
    owner.follow_main().await?;
    Ok((owner, root_key))
}

async fn promote(
    owner: &Node,
    root_key: &Arc<rocky_credentials::RootKey>,
    admin: &Node,
) -> Result<(), Failure> {
    let signer: Arc<dyn crate::IdentityProvider> = root_key.clone();
    owner
        .make_admin(
            admin.me().await?.person,
            &crate::node::Root::lent(Some(crate::identities::Loan::untracked(signer))),
        )
        .await?;
    admin.renew_now().await?;
    Ok(())
}

async fn contact_of(node: &Node) -> Result<String, Failure> {
    let link = node.network.read().await;
    Ok(node
        .settings
        .lock()
        .await
        .contact(&node.vault, &*link.as_ref().ok_or("link")?.transport)
        .await?
        .0)
}

fn node_key(node: &Node) -> Result<PublicKey, Failure> {
    Ok(PrivateKey::from_bytes(&node.vault.get("node")?).public_key())
}

const SETTLE_YIELDS: usize = 100_000;

async fn live_with_each_other(a: &Node, b: &Node) -> Result<(), Failure> {
    let (key_a, key_b) = (node_key(a)?, node_key(b)?);
    let linked = || {
        a.current().is_some_and(|link| link.live.contains(key_b))
            && b.current().is_some_and(|link| link.live.contains(key_a))
    };
    for _ in 0..SETTLE_YIELDS {
        if linked() {
            return Ok(());
        }
        tokio::task::yield_now().await;
    }
    Err("the two nodes never formed a live link".into())
}

async fn higher_admin_waits_for_the_live_lower_one(a: &Node, b: &Node) -> Result<(), Failure> {
    let (key_a, key_b) = (node_key(a)?, node_key(b)?);
    let (higher, lower, lower_key) = if key_a > key_b {
        (a, b, key_b)
    } else {
        (b, a, key_a)
    };
    a.automatic.store(false, Ordering::SeqCst);
    b.automatic.store(false, Ordering::SeqCst);
    let start_tip = higher.replica.followed_tip().await;
    let batch = crate::RoutineSealing::DEFAULT_TRANSACTIONS.get() as u8;
    for handle in 0..batch {
        add(higher, handle).await?;
    }
    assert!(
        higher
            .current()
            .is_some_and(|link| link.live.contains(lower_key)),
        "lower admin must still be live-linked"
    );
    assert!(higher.seal_routinely().await.is_none());
    assert_eq!(
        higher.replica.followed_tip().await,
        start_tip,
        "higher-ranked admin must wait past the base threshold while a lower admin is live-linked"
    );

    lower.detach().await;
    for _ in 0..SETTLE_YIELDS {
        if !higher
            .current()
            .is_some_and(|link| link.live.contains(lower_key))
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        !higher
            .current()
            .is_some_and(|link| link.live.contains(lower_key)),
        "the detached lower admin leaves the live set"
    );
    higher.stays_in_contact.store(true, Ordering::SeqCst);
    assert!(higher.seal_routinely().await.is_none());
    assert_ne!(
        higher.replica.followed_tip().await,
        start_tip,
        "once the lower admin disconnects, an admin linked to others must seal at the base threshold"
    );
    higher.detach().await;
    Ok(())
}

async fn routine_seal_staggers_by_live_admin_rank() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let (a, root_key) = owner_with_root(root.path(), &hub).await?;
    let b = enrolled(
        &root.path().join("admin"),
        &hub,
        "admin",
        Some((&a, crate::Access::Full)),
    )
    .await?;
    promote(&a, &root_key, &b).await?;
    let contact_b = contact_of(&b).await?;
    a.configure(|settings| settings.add_peer(&a.vault, &contact_b))
        .await?;
    let (key_a, key_b) = (node_key(&a)?, node_key(&b)?);
    a.configure(|settings| {
        settings.regard_as_issuers(&[key_b].into());
        Ok(())
    })
    .await?;
    b.configure(|settings| {
        settings.regard_as_issuers(&[key_a].into());
        Ok(())
    })
    .await?;

    enable(&a).await?;
    enable(&b).await?;
    live_with_each_other(&a, &b).await?;
    higher_admin_waits_for_the_live_lower_one(&a, &b).await
}

#[tokio::test]
async fn promoted_admins_that_were_already_contacts_stagger_routine_seals_by_rank()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(promoted_contacts_stagger())
        .await
}
async fn promoted_contacts_stagger() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let (owner, root_key) = owner_with_root(root.path(), &hub).await?;
    let first = enrolled(
        &root.path().join("first"),
        &hub,
        "first",
        Some((&owner, crate::Access::Full)),
    )
    .await?;
    let second = enrolled(
        &root.path().join("second"),
        &hub,
        "second",
        Some((&owner, crate::Access::Full)),
    )
    .await?;
    let contact_second = contact_of(&second).await?;
    first
        .configure(|settings| settings.add_peer(&first.vault, &contact_second))
        .await?;
    promote(&owner, &root_key, &first).await?;
    promote(&owner, &root_key, &second).await?;
    let owner_key = node_key(&owner)?;
    for admin in [&first, &second] {
        assert_eq!(
            admin.settings.lock().await.issuers,
            vec![owner_key],
            "each promoted admin regards only the owner as an issuer"
        );
    }
    for admin in [&first, &second] {
        let contact = contact_of(admin).await?;
        owner
            .configure(|settings| settings.add_peer(&owner.vault, &contact))
            .await?;
    }

    for node in [&owner, &first, &second] {
        enable(node).await?;
    }
    live_with_each_other(&first, &owner).await?;
    live_with_each_other(&second, &owner).await?;
    live_with_each_other(&first, &second).await?;
    for (admin, other) in [(&first, &second), (&second, &first)] {
        let other_identity = other.settings.lock().await.identity;
        let mut known = false;
        for _ in 0..SETTLE_YIELDS {
            known = admin
                .registry(&*admin.settings_snapshot().await)
                .await?
                .admin_identities(
                    admin.settings.lock().await.database_context()?,
                    &admin.replica.revocations().await,
                    now()?,
                )?
                .contains(&other_identity);
            if known {
                break;
            }
            admin.wake_sync();
            tokio::task::yield_now().await;
        }
        assert!(known, "each admin learns the other's verified admin grant");
    }
    for (admin, other) in [(&first, &second), (&second, &first)] {
        admin.regard_admins_as_issuers().await?;
        assert!(
            admin
                .settings
                .lock()
                .await
                .issuers
                .contains(&node_key(other)?),
            "a verified admin grant makes a contact an issuer"
        );
    }
    owner.detach().await;
    higher_admin_waits_for_the_live_lower_one(&first, &second).await
}

type Identity = Arc<dyn crate::IdentityProvider>;

struct Admins {
    _root: tempfile::TempDir,
    hub: Arc<Hub>,
    nodes: Vec<(&'static str, Arc<Node>, Identity)>,
}

async fn enrolled_person(
    root: &std::path::Path,
    hub: &Arc<Hub>,
    name: &str,
    issuer: &Node,
) -> Result<(Arc<Node>, Identity), Failure> {
    std::fs::create_dir_all(root)?;
    let store: Arc<dyn crate::SecretStore> = Arc::new(MemoryKeys::default());
    let path = root.join("rocky.sqlite");
    let invitation = issuer
        .invite(&crate::Invite::new(crate::Access::Full))
        .await?;
    let person: Identity = Arc::new(crate::IdentityKey::generate());
    let prepared = Settings::prepare_invited(&path, &store, &person, &invitation.code)?;
    let vault = prepared.vault.clone();
    let transport = hub
        .connector(name)
        .start(false, Settings::route_secret(&vault)?)
        .await?;
    let settings = Settings::enroll_invited(
        (&path, Some(&Schema::parse(SCHEMA)?)),
        (prepared.intent, prepared.vault),
        person.clone(),
        &invitation.code,
        &*transport,
    )
    .await?;
    Ok((node(root, settings, vault, transport).await?, person))
}

async fn five_meshed_admins() -> Result<Admins, Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let (owner, root_key) = owner_with_root(root.path(), &hub).await?;
    let owner_identity: Identity = Arc::new(root_key.identity());
    let mut nodes = vec![("owner", owner.clone(), owner_identity)];
    for name in ["admin-1", "admin-2", "admin-3", "admin-4"] {
        let (admin, person) = enrolled_person(&root.path().join(name), &hub, name, &owner).await?;
        promote(&owner, &root_key, &admin).await?;
        nodes.push((name, admin, person));
    }
    for (_, node, _) in &nodes {
        for (_, other, _) in &nodes {
            if !Arc::ptr_eq(node, other) {
                let contact = contact_of(other).await?;
                node.configure(|settings| settings.add_peer(&node.vault, &contact))
                    .await?;
            }
        }
    }
    let admins = Admins {
        _root: root,
        hub,
        nodes,
    };
    admins.sync_all().await?;
    Ok(admins)
}

impl Admins {
    fn partition(&self, down: bool) {
        for (name, _, _) in &self.nodes {
            for (other, _, _) in &self.nodes {
                if name < other {
                    self.hub.set_down(name, other, down);
                }
            }
        }
    }
    async fn sync_all(&self) -> Result<(), Failure> {
        for _ in 0..2 {
            for (_, node, _) in &self.nodes {
                let targets = node.settings.lock().await.targets();
                for (peer, target) in targets {
                    let mut synced = sync_with(node, (peer, &target)).await;
                    for _ in 0..4 {
                        match synced {
                            Err(error) if error.is::<crate::sync::Learned>() => {
                                synced = sync_with(node, (peer, &target)).await;
                            }
                            _ => break,
                        }
                    }
                    synced?;
                }
            }
        }
        Ok(())
    }
    async fn ensure_line_nodes(&self) -> Result<(), Failure> {
        for (_, node, identity) in &self.nodes {
            crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node()).await?;
        }
        Ok(())
    }
    async fn places(&self) -> Result<Vec<usize>, Failure> {
        let mut places = Vec::new();
        for (_, node, _) in &self.nodes {
            let identity = node.settings.lock().await.identity;
            places.push(
                node.replica
                    .revocations()
                    .await
                    .membership()?
                    .links(identity)
                    .count(),
            );
        }
        Ok(places)
    }
}

#[tokio::test]
async fn five_admins_racing_routine_seals_stop_using_up_membership_places() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(racing_admins_keep_their_places())
        .await
}
async fn racing_admins_keep_their_places() -> Result<(), Failure> {
    let admins = five_meshed_admins().await?;
    let scope = admins.nodes[0].1.domain().scope;
    admins.ensure_line_nodes().await?;
    let before = admins.places().await?;
    for round in 0..4_u8 {
        admins.partition(true);
        for (index, (_, node, _)) in admins.nodes.iter().enumerate() {
            node.seal_followed(scope).await?;
            add(node, 10 * round + index as u8).await?;
        }
        admins.partition(false);
        admins.sync_all().await?;
        admins.ensure_line_nodes().await?;
        admins.sync_all().await?;
    }
    let tips: std::collections::BTreeSet<_> = {
        let mut tips = std::collections::BTreeSet::new();
        for (_, node, _) in &admins.nodes {
            tips.insert(node.replica.followed_tip().await);
        }
        tips
    };
    assert_eq!(tips.len(), 1, "the admins converge on one tip");
    assert_eq!(
        admins.places().await?,
        before,
        "losing a plain continue race costs no membership place"
    );
    for (_, node, _) in &admins.nodes {
        assert_eq!(read_rows(node, "SELECT key FROM items").await?.len(), 20);
    }
    for (_, node, _) in &admins.nodes {
        node.detach().await;
    }
    Ok(())
}

#[tokio::test]
async fn an_unreadable_registry_does_not_stop_routine_seals() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(seal_while_the_registry_waits_on_a_key())
        .await
}
async fn seal_while_the_registry_waits_on_a_key() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let (owner, _root_key) = owner_with_root(root.path(), &hub).await?;
    let member = enrolled(
        &root.path().join("member"),
        &hub,
        "member",
        Some((&owner, crate::Access::Full)),
    )
    .await?;
    let contact = contact_of(&member).await?;
    owner
        .configure(|settings| settings.add_peer(&owner.vault, &contact))
        .await?;
    enable(&owner).await?;
    enable(&member).await?;
    live_with_each_other(&owner, &member).await?;
    owner.automatic.store(false, Ordering::SeqCst);
    member.automatic.store(false, Ordering::SeqCst);
    assert!(
        owner.current().is_some(),
        "the rank is read only while the node has a link"
    );
    let start_tip = owner.replica.followed_tip().await;
    for handle in 0..crate::RoutineSealing::DEFAULT_TRANSACTIONS.get() as u8 {
        add(&owner, handle).await?;
    }
    owner.registry_awaits_key.store(true, Ordering::SeqCst);
    let snapshot = owner.settings_snapshot().await;
    let unreadable = owner.registry(&snapshot).await;
    let skipped = owner.seal_routinely().await;
    owner.registry_awaits_key.store(false, Ordering::SeqCst);
    assert!(unreadable.is_err(), "the registry must wait on its key");
    assert_eq!(skipped, None);
    assert_ne!(
        owner.replica.followed_tip().await,
        start_tip,
        "a registry waiting on a key must not stop the routine seal"
    );
    member.detach().await;
    owner.detach().await;
    Ok(())
}

async fn write_through_a_connection(node: &Arc<Node>, key: &str) -> Result<(), Failure> {
    let mut connection = Writer::open(node).await?;
    connection.begin().await?;
    connection.insert(key).await?;
    connection.execute("COMMIT", Vec::new()).await
}

struct Writer {
    connection: Arc<tokio::sync::Mutex<crate::connection::State>>,
    statement: u64,
}
impl Writer {
    async fn open(node: &Arc<Node>) -> Result<Self, Failure> {
        let registry = crate::connection::Registry::default();
        let id = registry
            .connect(
                node.clone(),
                crate::connection::ConnectionOptions {
                    read_only: false,
                    transaction_timeout: None,
                },
            )
            .await?;
        Ok(Self {
            connection: registry.get(id)?,
            statement: 0,
        })
    }
    async fn begin(&mut self) -> Result<(), Failure> {
        crate::connection::serve(self.connection.clone(), crate::connection::Call::Begin).await?;
        Ok(())
    }
    async fn insert(&mut self, key: &str) -> Result<(), Failure> {
        self.execute(
            "INSERT INTO items(key,title) VALUES(?,'After the switch')",
            vec![SqlValue::Text(key.into())],
        )
        .await
    }
    async fn execute(&mut self, sql: &str, params: Vec<SqlValue>) -> Result<(), Failure> {
        self.statement += 1;
        crate::connection::serve(
            self.connection.clone(),
            crate::connection::Call::Execute {
                statement: self.statement,
                sql: sql.into(),
                params,
            },
        )
        .await?;
        Ok(())
    }
}

async fn unbound_line() -> Result<LostSealRace, Failure> {
    let race = lose_a_seal_race().await?;
    race.hub.set_down("owner-a", "owner-b", false);
    sync_with(&race.loser, (race.winner_peer, &race.winner_target)).await?;
    race.loser.replica.lose_node_author().await;
    assert!(
        race.loser.replica.line_node_needed().await,
        "a session that switched lines left no node of this identity on the followed line"
    );
    Ok(race)
}

#[tokio::test]
async fn a_write_on_a_followed_line_without_a_node_of_this_identity_rebinds_and_commits()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(write_on_an_unbound_line())
        .await
}
async fn write_on_an_unbound_line() -> Result<(), Failure> {
    let race = unbound_line().await?;
    crate::identities::supplying(
        Some(race.identity.clone()),
        write_through_a_connection(&race.loser, "after-switch"),
    )
    .await?;
    assert!(!race.loser.replica.line_node_needed().await);
    Ok(())
}

#[tokio::test]
async fn an_autocommit_write_on_a_line_without_a_node_rebinds_and_commits() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(autocommit_on_an_unbound_line())
        .await
}
async fn autocommit_on_an_unbound_line() -> Result<(), Failure> {
    let race = unbound_line().await?;
    crate::identities::supplying(Some(race.identity.clone()), async {
        Writer::open(&race.loser).await?.insert("autocommit").await
    })
    .await?;
    assert!(!race.loser.replica.line_node_needed().await);
    Ok(())
}

#[tokio::test]
async fn a_savepoint_opening_a_write_on_a_line_without_a_node_rebinds_and_commits()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(savepoint_on_an_unbound_line())
        .await
}
async fn savepoint_on_an_unbound_line() -> Result<(), Failure> {
    let race = unbound_line().await?;
    crate::identities::supplying(Some(race.identity.clone()), async {
        let mut writer = Writer::open(&race.loser).await?;
        writer.execute("SAVEPOINT opening", Vec::new()).await?;
        writer.insert("savepoint").await?;
        writer.execute("RELEASE opening", Vec::new()).await
    })
    .await?;
    assert!(!race.loser.replica.line_node_needed().await);
    Ok(())
}

#[tokio::test]
async fn a_failed_begin_after_a_rebind_keeps_the_transaction_deferred() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(failed_begin_after_a_rebind())
        .await
}
async fn failed_begin_after_a_rebind() -> Result<(), Failure> {
    let race = unbound_line().await?;
    let directory = race
        .loser
        .path
        .parent()
        .ok_or("node path has no parent")?
        .to_path_buf();
    crate::database::fault::STOPS
        .lock()
        .map_err(|_| "poisoned fault")?
        .push((directory, crate::database::fault::Stage::LineNodeRebound));
    crate::identities::supplying(Some(race.identity.clone()), async {
        let mut writer = Writer::open(&race.loser).await?;
        writer.begin().await?;
        writer
            .insert("refused")
            .await
            .expect_err("the injected stop fails the BEGIN after the rebind");
        writer.insert("deferred").await?;
        writer
            .execute("COMMIT", Vec::new())
            .await
            .map_err(|error| {
                format!("the client's BEGIN still holds after a failed re-BEGIN: {error}")
            })?;
        Ok::<_, Failure>(())
    })
    .await?;
    Ok(())
}

struct ParkedSwitch {
    race: LostSealRace,
    manifest: [u8; 32],
}
async fn park_a_switch_on_a_losing_seal() -> Result<ParkedSwitch, Failure> {
    let race = lose_a_seal_race().await?;
    race.hub.set_down("owner-a", "owner-b", false);
    let manifest = race.loser.replica.generations().await?.manifest;
    race.loser.replica.hide_tip_schema(manifest).await;
    sync_with(&race.loser, (race.winner_peer, &race.winner_target)).await?;
    assert!(
        race.loser.replica.pending_schema().await?.is_some(),
        "a winning seal whose schema is not here parks the switch"
    );
    Ok(ParkedSwitch { race, manifest })
}
pub(super) const SCHEMA_V2: &str = r#"{"application":"sync","version":2,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true},{"name":"note","type":"text"}],"primary_key":["key"]}]}"#;

struct PublishedSwitch {
    race: LostSealRace,
    _publisher: crate::Database,
}
async fn park_a_published_switch() -> Result<PublishedSwitch, Failure> {
    let mut race = lose_a_seal_race().await?;
    race.winner.detach().await;
    let winner = std::mem::replace(&mut race.winner, race.loser.clone());
    drop(winner);
    let publisher = crate::Configuration::new(&race.winner_dir, &Schema::parse(SCHEMA_V2)?)?
        .secrets(race.winner_secrets.clone())
        .identity(race.identity.clone())
        .sync(crate::SyncMode::Manual)
        .network(Network::Owned(race.hub.connector(race.winner_name)))
        .open()
        .await?;
    race.hub.set_down("owner-a", "owner-b", false);
    sync_with(&race.loser, (race.winner_peer, &race.winner_target)).await?;
    assert!(
        race.loser.replica.pending_schema().await?.is_some(),
        "the published schema parks the switch"
    );
    let transport = race.loser.current().ok_or("service")?.transport.clone();
    race.loser.acquire_schemas(&*transport).await?;
    assert_eq!(
        race.loser
            .observed_status()
            .await?
            .data
            .generation
            .pending
            .ok_or("the switch stays parked until a pass follows it")?
            .waiting_on,
        None,
        "nothing checked the wait since the schema arrived"
    );
    Ok(PublishedSwitch {
        race,
        _publisher: publisher,
    })
}
fn stop_at(node: &Node, stage: crate::database::fault::Stage) -> Result<(), Failure> {
    crate::database::fault::STOPS
        .lock()
        .map_err(|_| "poisoned fault")?
        .push((
            node.path
                .parent()
                .ok_or("node path has no parent")?
                .to_path_buf(),
            stage,
        ));
    Ok(())
}
fn stopped_at(node: &Node, stage: crate::database::fault::Stage) -> Result<bool, Failure> {
    let directory = node.path.parent().ok_or("node path has no parent")?;
    Ok(!crate::database::fault::STOPS
        .lock()
        .map_err(|_| "poisoned fault")?
        .iter()
        .any(|(at, stop)| at == directory && *stop == stage))
}
async fn pass(node: &Node) -> Result<(), Failure> {
    let transport = node.current().ok_or("service")?.transport.clone();
    node.reconciliation_pass(Some(&*transport), PassKind::Requested)
        .await?;
    Ok(())
}

#[tokio::test]
async fn a_line_node_on_a_losing_seal_waits_for_the_parked_schema_switch() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(line_node_on_a_losing_seal())
        .await
}
async fn line_node_on_a_losing_seal() -> Result<(), Failure> {
    let ParkedSwitch { race, manifest } = park_a_switch_on_a_losing_seal().await?;
    let missing = rocky_core::SchemaFollowWait::MissingSchemas {
        manifests: vec![HEXLOWER.encode(&manifest)],
    };
    race.loser.replica.lose_node_author().await;
    crate::identities::supplying(Some(race.identity.clone()), race.loser.ensure_tip_node())
        .await
        .expect_err("the followed tip sits on a losing seal until the switch");
    assert_eq!(
        race.loser
            .observed_status()
            .await?
            .data
            .generation
            .pending
            .ok_or("a parked switch is a pending generation")?
            .waiting_on,
        Some(missing.clone()),
        "status shows the wait the bind checked"
    );
    let blockers = race.loser.blockers().await?;
    let blocker = line_node(&blockers).ok_or("no line node blocker")?;
    assert_eq!(
        blocker.kind,
        BlockerKind::LineNode {
            failure: Some(LineNodeFailure::AwaitsSchemaFollow { wait: missing })
        }
    );
    assert_eq!(blocker.clears_by, ClearsBy::AnyPeer);
    Ok(())
}

#[tokio::test]
async fn a_pass_with_no_peer_to_reach_still_follows_a_ready_schema_switch() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(follow_without_a_peer())
        .await
}
async fn follow_without_a_peer() -> Result<(), Failure> {
    let PublishedSwitch { race, _publisher } = park_a_published_switch().await?;
    race.loser.remove_peer(race.winner_peer).await?;
    pass(&race.loser).await?;
    assert!(
        race.loser.replica.pending_schema().await?.is_none(),
        "a pass without targets still follows a ready switch"
    );
    assert_eq!(
        race.loser.settings.lock().await.schema.version,
        2,
        "the follow installs the published schema"
    );
    Ok(())
}

#[tokio::test]
async fn a_failed_reconcile_outranks_a_failed_follow_that_still_ran() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(reconcile_error_first())
        .await
}
async fn reconcile_error_first() -> Result<(), Failure> {
    let ParkedSwitch { race, .. } = park_a_switch_on_a_losing_seal().await?;
    stop_at(&race.loser, crate::database::fault::Stage::SyncReconciled)?;
    stop_at(&race.loser, crate::database::fault::Stage::SchemaFollow)?;
    let error = pass(&race.loser)
        .await
        .expect_err("both injected stops fail the pass");
    assert!(
        error.to_string().contains("SyncReconciled"),
        "the pass reports the reconcile error first: {error}"
    );
    assert!(
        stopped_at(&race.loser, crate::database::fault::Stage::SchemaFollow)?,
        "the follow still runs after a failed reconcile"
    );
    Ok(())
}

#[tokio::test]
async fn a_switch_after_a_failed_reconcile_still_settles_tips() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(switch_settles_after_failed_reconcile())
        .await
}
async fn switch_settles_after_failed_reconcile() -> Result<(), Failure> {
    let PublishedSwitch { race, _publisher } = park_a_published_switch().await?;
    race.hub.set_down("owner-a", "owner-b", true);
    stop_at(&race.loser, crate::database::fault::Stage::SyncReconciled)?;
    stop_at(&race.loser, crate::database::fault::Stage::TipsSettled)?;
    let error = pass(&race.loser)
        .await
        .expect_err("the injected reconcile stop fails the pass");
    assert!(error.to_string().contains("SyncReconciled"), "{error}");
    assert!(
        race.loser.replica.pending_schema().await?.is_none(),
        "the follow switches while the publisher is unreachable"
    );
    assert!(
        stopped_at(&race.loser, crate::database::fault::Stage::TipsSettled)?,
        "seals, migrations and bases settle after the switch"
    );
    Ok(())
}

#[tokio::test]
async fn status_reads_a_parked_switch_wait_without_scanning_again() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(status_reads_the_remembered_wait())
        .await
}
async fn status_reads_the_remembered_wait() -> Result<(), Failure> {
    let ParkedSwitch { race, .. } = park_a_switch_on_a_losing_seal().await?;
    let computed = || {
        race.loser
            .follow_waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .computed
    };
    let waiting_on = async || -> Result<Option<rocky_core::SchemaFollowWait>, Failure> {
        Ok(race
            .loser
            .observed_status()
            .await?
            .data
            .generation
            .pending
            .ok_or("a parked switch is a pending generation")?
            .waiting_on)
    };
    race.loser.forget_follow_wait();
    let scans = computed();
    for _ in 0..3 {
        assert_eq!(waiting_on().await?, None);
    }
    assert_eq!(
        computed(),
        scans,
        "status never scans the domain for the wait"
    );
    let pending = race
        .loser
        .replica
        .pending_schema()
        .await?
        .ok_or("a parked switch")?;
    race.loser.schema_follow_wait(&pending).await?;
    assert_eq!(computed(), scans + 1, "a sync or bind checks the wait");
    let checked = waiting_on().await?;
    assert!(
        matches!(
            checked,
            Some(rocky_core::SchemaFollowWait::MissingSchemas { .. })
        ),
        "{checked:?}"
    );
    for _ in 0..3 {
        assert_eq!(waiting_on().await?, checked);
    }
    assert_eq!(computed(), scans + 1, "status reads the stored wait");
    Ok(())
}

#[tokio::test]
async fn a_failed_wait_keeps_the_losing_seal_error_of_a_line_node_bind() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(failed_wait_keeps_losing_seal())
        .await
}
async fn failed_wait_keeps_losing_seal() -> Result<(), Failure> {
    let ParkedSwitch { race, .. } = park_a_switch_on_a_losing_seal().await?;
    race.loser.replica.lose_node_author().await;
    race.loser.forget_follow_wait();
    stop_at(&race.loser, crate::database::fault::Stage::FollowWait)?;
    let error =
        crate::identities::supplying(Some(race.identity.clone()), race.loser.ensure_tip_node())
            .await
            .expect_err("the followed tip sits on a losing seal until the switch");
    assert!(
        stopped_at(&race.loser, crate::database::fault::Stage::FollowWait)?,
        "the bind tried to name the wait"
    );
    assert!(
        error.to_string().contains("losing seal"),
        "a failed wait keeps the losing-seal error: {error}"
    );
    Ok(())
}

#[tokio::test]
async fn a_restored_begin_survives_a_second_failed_begin() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(restored_begin_survives_failures())
        .await
}
async fn restored_begin_survives_failures() -> Result<(), Failure> {
    let race = unbound_line().await?;
    stop_at(&race.loser, crate::database::fault::Stage::LineNodeRebound)?;
    crate::identities::supplying(Some(race.identity.clone()), async {
        let mut writer = Writer::open(&race.loser).await?;
        writer.begin().await?;
        writer
            .insert("kept")
            .await
            .expect_err("the injected stop fails the BEGIN after the rebind");
        stop_at(&race.loser, crate::database::fault::Stage::DeferredBegin)?;
        writer
            .insert("kept")
            .await
            .expect_err("the injected stop fails the next BEGIN too");
        writer.insert("kept").await?;
        writer
            .execute("ROLLBACK", Vec::new())
            .await
            .map_err(|error| format!("the client's BEGIN survives every failed BEGIN: {error}"))?;
        writer
            .insert("kept")
            .await
            .map_err(|error| format!("the rolled back row is gone, so its key is free: {error}"))?;
        Ok::<_, Failure>(())
    })
    .await
}

#[tokio::test]
async fn an_automatic_retry_pass_with_nothing_due_still_follows_a_ready_schema_switch()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(retry_only_follow())
        .await
}
async fn retry_only_follow() -> Result<(), Failure> {
    let PublishedSwitch { race, _publisher } = park_a_published_switch().await?;
    race.loser.remove_peer(race.winner_peer).await?;
    race.loser
        .schema_acquisition
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retry
        .failed();
    assert!(race.loser.no_retry_is_due().await);
    let transport = race.loser.current().ok_or("service")?.transport.clone();
    race.loser
        .reconciliation_pass(Some(&*transport), PassKind::Retry)
        .await?;
    assert!(
        race.loser.replica.pending_schema().await?.is_none(),
        "an automatic retry pass with nothing due still follows a ready switch"
    );
    Ok(())
}

#[tokio::test]
async fn a_failed_schema_fetch_outranks_a_failed_follow() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(acquire_error_before_follow())
        .await
}
async fn acquire_error_before_follow() -> Result<(), Failure> {
    let ParkedSwitch { race, .. } = park_a_switch_on_a_losing_seal().await?;
    stop_at(&race.loser, crate::database::fault::Stage::SchemasAcquired)?;
    stop_at(&race.loser, crate::database::fault::Stage::SchemaFollow)?;
    let error = pass(&race.loser)
        .await
        .expect_err("both injected stops fail the pass");
    assert!(
        error.to_string().contains("SchemasAcquired"),
        "the pass reports the schema fetch error before the follow error: {error}"
    );
    assert!(stopped_at(
        &race.loser,
        crate::database::fault::Stage::SchemaFollow
    )?);

    stop_at(&race.loser, crate::database::fault::Stage::SyncReconciled)?;
    stop_at(&race.loser, crate::database::fault::Stage::SchemasAcquired)?;
    let error = pass(&race.loser)
        .await
        .expect_err("both injected stops fail the pass");
    assert!(
        error.to_string().contains("SyncReconciled"),
        "the pass reports the reconcile error before the schema fetch error: {error}"
    );
    assert!(stopped_at(
        &race.loser,
        crate::database::fault::Stage::SchemasAcquired
    )?);
    Ok(())
}

#[tokio::test]
async fn routine_sealing_waits_for_its_configured_count_and_never_runs_when_manual()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(routine_sealing_follows_its_configuration())
        .await
}
async fn routine_sealing_follows_its_configuration() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let count = std::num::NonZeroU64::new(4).ok_or("count")?;
    let (counted, _) = owner_sealing(
        &root.path().join("counted"),
        &Arc::new(Hub::default()),
        crate::RoutineSealing::After(count),
    )
    .await?;
    let (manual, _) = owner_sealing(
        &root.path().join("manual"),
        &Arc::new(Hub::default()),
        crate::RoutineSealing::Manual,
    )
    .await?;
    counted.automatic.store(false, Ordering::SeqCst);
    manual.automatic.store(false, Ordering::SeqCst);

    let start = counted.replica.followed_tip().await;
    for handle in 0..3 {
        add(&counted, handle).await?;
    }
    assert!(counted.seal_routinely().await.is_none());
    assert_eq!(
        counted.replica.followed_tip().await,
        start,
        "an admin waits for its configured count of transactions"
    );
    add(&counted, 3).await?;
    assert!(counted.seal_routinely().await.is_none());
    assert_ne!(
        counted.replica.followed_tip().await,
        start,
        "an admin seals once its configured count of transactions waits"
    );

    let start = manual.replica.followed_tip().await;
    for handle in 0..crate::RoutineSealing::DEFAULT_TRANSACTIONS.get() as u8 {
        add(&manual, handle).await?;
    }
    assert!(manual.seal_routinely().await.is_none());
    assert_eq!(
        manual.replica.followed_tip().await,
        start,
        "a manual admin never seals routinely"
    );
    assert!(manual.seal_written().await?);
    let sealed = manual.replica.followed_tip().await;
    assert_ne!(
        sealed, start,
        "a manual admin still seals when the application asks"
    );
    assert!(!manual.seal_written().await?);
    assert_eq!(
        manual.replica.followed_tip().await,
        sealed,
        "asking again with nothing written signs no empty seal"
    );
    counted.detach().await;
    manual.detach().await;
    Ok(())
}
