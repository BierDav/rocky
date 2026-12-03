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
        Some(ClearsBy::Application),
        "a fork voids the line signer: {voided:?}"
    );

    crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node()).await?;
    assert!(!node.replica.line_node_needed().await);
    assert!(line_node(&node.blockers().await?).is_none());
    add(&node, 2).await?;
    Ok(())
}
