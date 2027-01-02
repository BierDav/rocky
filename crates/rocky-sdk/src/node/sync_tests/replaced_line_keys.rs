use super::line_nodes::unlink_line_signer;
use super::listing::{contact_of, count, exchange, joined};
use super::started_import::NOTHING_REQUIRES_FRAMES;
use super::*;

struct Host {
    root: tempfile::TempDir,
    hub: Arc<Hub>,
    node: Arc<Node>,
    identity: Arc<dyn rocky_credentials::IdentityProvider>,
    scope: ResourceScope,
}

impl Host {
    async fn with_a_base_signed_by_its_line_key() -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let key = crate::RootKey::generate();
        let identity: Arc<dyn rocky_credentials::IdentityProvider> = Arc::new(key.identity());
        let node = owned(
            &root.path().join("host"),
            &hub,
            "host",
            &Schema::parse(SCHEMA)?,
            &key,
        )
        .await?;
        node.follow_main().await?;
        node.replica.lose_node_author().await;
        crate::identities::supplying(Some(identity.clone()), node.ensure_tip_node()).await?;
        add(&node, 1).await?;
        let scope = node.app_scopes()[0];
        node.replica
            .set_retention_policy(scope, NOTHING_REQUIRES_FRAMES)
            .await?;
        node.seal_followed(node.domain().scope).await?;
        node.compact_tips(0).await?;
        assert!(
            !node
                .replica
                .checkpoint_status(scope)
                .await?
                .pruned_prefix
                .is_empty(),
            "a new device needs the base, because the changes behind it are pruned"
        );
        Ok(Self {
            root,
            hub,
            node,
            identity,
            scope,
        })
    }
    async fn replaces_its_line_key(&self) -> Result<(), Failure> {
        let mut settings = self.node.settings.lock().await;
        let mut known = self.node.replica.revocations().await;
        known.merge_in(&settings.revocations, settings.database_context()?, now()?)?;
        let membership = known.membership()?;
        let key = PrivateKey::new();
        let links = settings.identity_links();
        let certificate = links
            .clone()
            .certify_line_signer(
                &*self.identity,
                &key,
                membership.next_sequence(settings.identity)?,
                membership
                    .head(settings.identity)
                    .map(|head| head.certificate),
            )?
            .0
            .pop()
            .ok_or("missing line signer certificate")?;
        known.link(certificate.clone())?;
        let credentials = settings.chain_for(&key, links, certificate, &self.node.domain())?;
        settings.learn_revocations(&known)?;
        settings.save(&self.node.replica).await?;
        self.node.replica.learn_revocations(&known).await?;
        self.node
            .replica
            .register_line_node(rocky_secure::LineNode { key, credentials })
            .await?;
        Ok(())
    }
    async fn retires_its_line_key(&self) -> Result<(), Failure> {
        unlink_line_signer(&self.node, &self.identity).await?;
        crate::identities::supplying(Some(self.identity.clone()), self.node.ensure_tip_node())
            .await?;
        assert!(!self.node.replica.line_node_needed().await);
        Ok(())
    }
    async fn new_device(&self) -> Result<Arc<Node>, Failure> {
        let device = enrolled(
            &self.root.path().join("device"),
            &self.hub,
            "device",
            Some((&self.node, crate::Access::Full)),
        )
        .await?;
        joined(&device, &self.node).await?;
        Ok(device)
    }
    async fn assert_a_new_device_gets(&self, rows: i64) -> Result<(), Failure> {
        let device = self.new_device().await?;
        let (peer, contact) = contact_of(&device, &self.node).await?;
        let synced = exchange(&device, (peer, &contact)).await;
        assert_eq!(
            count(&device, "items").await?,
            vec![vec![SqlValue::Integer(rows)]],
            "{synced:?}"
        );
        synced?;
        assert_eq!(
            device.replica.rebootstrap_progress(self.scope).await?,
            None,
            "no import is left behind"
        );
        for node in [&device, &self.node] {
            node.detach().await;
        }
        Ok(())
    }
}

#[tokio::test]
async fn a_new_device_gets_the_base_its_host_signed_with_its_present_line_key()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let host = Host::with_a_base_signed_by_its_line_key().await?;
            host.assert_a_new_device_gets(1).await
        })
        .await
}

#[tokio::test]
async fn a_new_device_gets_a_table_whose_host_replaced_its_line_key() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let host = Host::with_a_base_signed_by_its_line_key().await?;
            host.replaces_its_line_key().await?;
            assert!(host.node.publish_for_members().await.is_none());
            host.assert_a_new_device_gets(1).await
        })
        .await
}

#[tokio::test]
async fn a_new_device_gets_a_table_whose_host_retired_its_line_key() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let host = Host::with_a_base_signed_by_its_line_key().await?;
            host.retires_its_line_key().await?;
            assert!(host.node.publish_for_members().await.is_none());
            host.assert_a_new_device_gets(1).await
        })
        .await
}

#[tokio::test]
async fn a_host_that_retired_its_line_key_still_bases_its_next_seal() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let host = Host::with_a_base_signed_by_its_line_key().await?;
            host.retires_its_line_key().await?;
            let domain = host.node.domain().scope;
            add(&host.node, 2).await?;
            host.node.seal_followed(domain).await?;
            host.node.finalize_seals().await;
            assert!(host.node.publish_for_members().await.is_none());
            let status = host.node.replica.compaction_status(domain).await?;
            assert!(status.uncompacted.is_empty(), "{:?}", status.uncompacted);
            host.assert_a_new_device_gets(2).await
        })
        .await
}

#[tokio::test]
async fn a_host_that_cannot_sign_its_base_again_keeps_it_until_it_can() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            for rows in [1, 2] {
                let host = Host::with_a_base_signed_by_its_line_key().await?;
                let replica = &host.node.replica;
                let base = async || -> Result<_, Failure> {
                    let status = replica.checkpoint_status(host.scope).await?;
                    Ok(status.checkpoint.map(|base| base.id()).transpose()?)
                };
                let before = base().await?;
                assert!(before.is_some());
                if rows == 2 {
                    add(&host.node, rows).await?;
                    host.node.seal_followed(host.node.domain().scope).await?;
                    host.node.finalize_seals().await;
                }
                unlink_line_signer(&host.node, &host.identity).await?;
                assert!(replica.line_node_needed().await);
                for _ in 0..2 {
                    host.node.compact_tips(0).await?;
                    assert_eq!(
                        base().await?,
                        before,
                        "a host without a line key keeps the base it has"
                    );
                }
                crate::identities::supplying(
                    Some(host.identity.clone()),
                    host.node.ensure_tip_node(),
                )
                .await?;
                assert!(host.node.publish_for_members().await.is_none());
                host.assert_a_new_device_gets(rows.into()).await?;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_device_that_already_took_a_page_gets_the_base_its_host_signed_again()
-> Result<(), Failure> {
    const ROWS: u8 = 64;
    tokio::task::LocalSet::new()
        .run_until(async {
            let host = Host::with_a_base_signed_by_its_line_key().await?;
            let source = &host.node.replica;
            for handle in 2..=ROWS {
                add(&host.node, handle).await?;
            }
            host.node.seal_followed(host.node.domain().scope).await?;
            host.node.compact_tips(0).await?;
            let device = host.new_device().await?;
            drop(link_sessions(&device, &host.node).await?);
            let peer = PrivateKey::from_bytes(&device.vault.get("node")?).public_key();
            let credentials = device.settings.lock().await.credentials.clone();
            let old = source
                .checkpoint_offer(peer, &credentials, host.scope)
                .await?
                .ok_or("the host offers its first base")?;
            let old_id = old.id()?;
            device.replica.begin_rebootstrap(old).await?;
            let page = source
                .checkpoint_page(peer, &credentials, host.scope, old_id, None, 4096)
                .await?;
            assert!(page.next.is_some());
            device.replica.stage_checkpoint_page(page).await?;

            host.replaces_its_line_key().await?;
            assert!(host.node.publish_for_members().await.is_none());
            let (key, contact) = contact_of(&device, &host.node).await?;
            exchange(&device, (key, &contact)).await?;
            assert_eq!(
                count(&device, "items").await?,
                vec![vec![SqlValue::Integer(ROWS.into())]]
            );
            assert_eq!(device.replica.rebootstrap_progress(host.scope).await?, None);
            for node in [&device, &host.node] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_line_signed_import_keeps_the_peer_that_served_its_pages() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let host = Host::with_a_base_signed_by_its_line_key().await?;
            for handle in 2..=64 {
                add(&host.node, handle).await?;
            }
            host.node.seal_followed(host.node.domain().scope).await?;
            host.node.compact_tips(0).await?;
            let device = host.new_device().await?;
            let (peer, contact) = contact_of(&device, &host.node).await?;
            let transport = change_driven::transport(&device).await?;
            let link = device
                .request_link(&*transport, peer, &contact, false)
                .await?;
            link.limit_session_bytes(Some(64 * 1024));
            let mut short = link.open().await?;
            assert!(
                short
                    .rebootstrap(&device.replica, host.scope, 4096)
                    .await
                    .is_err()
            );
            let (id, after, _) = device
                .replica
                .rebootstrap_progress(host.scope)
                .await?
                .ok_or("offered checkpoint")?;
            assert!(after.is_none());
            assert_eq!(
                device.replica.rebootstrap_source(host.scope, id).await,
                None,
                "an offer without a page does not claim the download"
            );
            short.close().await?;
            link.limit_session_bytes(Some(88 * 1024));
            let mut client = link.open().await?;
            let result = client.rebootstrap(&device.replica, host.scope, 4096).await;
            let (checkpoint, cursor, complete) = device
                .replica
                .rebootstrap_progress(host.scope)
                .await?
                .ok_or_else(|| format!("no partial checkpoint: {result:?}"))?;
            assert!(cursor.is_some() && !complete);
            let source = device
                .replica
                .rebootstrap_source(host.scope, checkpoint)
                .await
                .ok_or("source")?;
            assert_eq!(
                source, peer,
                "keep the serving peer even when the line key signed"
            );
            assert!(device.keeps_import_source(host.scope, source, cursor));
            client.close().await?;
            device.detach().await;
            host.node.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_device_whose_deleted_writes_no_peer_has_writes_on_after_one_pass() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let key = crate::RootKey::generate();
            let identity: Arc<dyn rocky_credentials::IdentityProvider> = Arc::new(key.identity());
            let schema = Schema::parse(SCHEMA)?;
            let host = owned(&root.path().join("host"), &hub, "host", &schema, &key).await?;
            host.follow_main().await?;
            let peer = enrolled(
                &root.path().join("peer"),
                &hub,
                "peer",
                Some((&host, crate::Access::Full)),
            )
            .await?;
            joined(&peer, &host).await?;
            super::mesh::contact(&host, &peer).await?;
            add(&host, 1).await?;
            host.replica
                .forget_scope_for_test(host.app_scopes()[0])
                .await;
            assert!(!host.replica.line_node_needed().await);
            assert!(add(&host, 2).await.is_err());

            let passed =
                crate::identities::supplying(Some(identity.clone()), super::mesh::pass(&host))
                    .await;
            passed?;
            assert!(!host.replica.line_node_needed().await);
            add(&host, 3).await?;
            crate::identities::supplying(Some(identity), super::mesh::pass(&host)).await?;
            for node in [&host, &peer] {
                assert_eq!(count(node, "items").await?, [[SqlValue::Integer(1)]]);
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_device_that_needs_a_new_key_says_that_it_needs_the_identity() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let key = crate::RootKey::generate();
            let identity: Arc<dyn rocky_credentials::IdentityProvider> = Arc::new(key.identity());
            let schema = Schema::parse(SCHEMA)?;
            let host = owned(&root.path().join("host"), &hub, "host", &schema, &key).await?;
            host.follow_main().await?;
            let issuer = Some((&host, crate::Access::Full));
            let peer = enrolled(&root.path().join("peer"), &hub, "peer", issuer).await?;
            joined(&peer, &host).await?;
            super::mesh::contact(&host, &peer).await?;
            add(&host, 1).await?;
            let scope = host.app_scopes()[0];
            host.replica.forget_scope_for_test(scope).await;
            super::mesh::pass(&host).await?;

            let asks_for_the_identity = |blockers: &[rocky_core::Blocker]| {
                blockers
                    .iter()
                    .any(|blocker| blocker.to_string().contains("Configuration::identity"))
            };
            let status = host.blockers().await?;
            assert!(asks_for_the_identity(&status), "{status:?}");
            let refused = add(&host, 2).await.expect_err("no key may sign");
            match refused.downcast_ref::<rocky_secure::Error>() {
                Some(rocky_secure::Error::Blocked(blockers)) => {
                    assert!(asks_for_the_identity(blockers), "{refused}");
                }
                _ => panic!("refused without naming the blocker: {refused}"),
            }

            crate::identities::supplying(Some(identity), super::mesh::pass(&host)).await?;
            assert!(!asks_for_the_identity(&host.blockers().await?));
            add(&host, 3).await?;
            for node in [&host, &peer] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
