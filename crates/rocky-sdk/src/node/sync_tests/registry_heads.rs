use super::*;

const REGISTRY_AUTHORS_PAST_THE_PREVIOUS_LIMIT: usize = 65;

async fn owned(
    root: &std::path::Path,
    hub: &Arc<Hub>,
) -> Result<(Arc<Node>, crate::RootKey), Failure> {
    std::fs::create_dir_all(root)?;
    let store: Arc<dyn crate::SecretStore> = Arc::new(MemoryKeys::default());
    let key = crate::RootKey::generate();
    let settings = Settings::create(
        &Schema::parse(SCHEMA)?,
        &store,
        crate::enrollment::DEFAULT_TTL,
        Arc::new(key.identity()),
        &key,
    )?;
    settings.save(&root.join("rocky.sqlite")).await?;
    let vault = settings.vault(&store);
    let transport = hub
        .connector("owner")
        .start(true, Settings::route_secret(&vault)?)
        .await?;
    Ok((node(root, settings, vault, transport).await?, key))
}

async fn write_registry_as_another_line_signer(
    owner: &Node,
    key: &crate::RootKey,
    entry: usize,
) -> Result<(), Failure> {
    let settings = owner.settings.lock().await.clone();
    let mut known = owner.replica.revocations().await;
    known.merge_in(&settings.revocations, settings.database_context()?, now()?)?;
    let membership = known.membership()?;
    let signer = PrivateKey::from_bytes(&rocky_platform::entropy::random());
    let sequence = membership.next_sequence(settings.identity)? + entry as u64;
    let certificate = settings
        .identity_links()
        .certify_line_signer(
            &key.identity(),
            &signer,
            sequence,
            membership
                .head(settings.identity)
                .map(|head| head.certificate),
        )?
        .0
        .pop()
        .ok_or("missing line signer certificate")?;
    let credentials = settings.chain_for(
        &signer,
        settings.identity_links(),
        certificate,
        &owner.domain(),
    )?;
    owner
        .replica
        .select_line_node_unchecked(rocky_secure::LineNode {
            key: signer,
            credentials,
        })
        .await?;
    let mut relabeled = crate::registry::Changes::default();
    relabeled.label(&settings.identity, format!("owner {entry}").as_bytes())?;
    owner.commit(relabeled).await
}

#[tokio::test]
async fn an_owner_whose_registry_more_signers_wrote_than_a_frame_names_still_admits_and_renews()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (owner, key) = owned(&root.path().join("owner"), &hub).await?;
            owner.follow_main().await?;
            let full = || Some((&owner, crate::Access::Full));
            let member = enrolled(&root.path().join("member"), &hub, "member", full()).await?;
            for entry in 0..REGISTRY_AUTHORS_PAST_THE_PREVIOUS_LIMIT {
                write_registry_as_another_line_signer(&owner, &key, entry).await?;
            }
            owner.refresh_tip_node().await?;

            let joiner = enrolled(&root.path().join("joiner"), &hub, "joiner", full()).await?;
            let joined = joiner.settings_snapshot().await.identity;
            assert!(
                owner
                    .registry(&*owner.settings_snapshot().await)
                    .await?
                    .get(&joined)
                    .is_some(),
                "the owner records the joiner it admitted"
            );
            member.renew_now().await?;
            let mut relabeled = crate::registry::Changes::default();
            relabeled.label(&owner.settings_snapshot().await.identity, b"owner again")?;
            owner.commit(relabeled).await?;
            Ok(())
        })
        .await
}
