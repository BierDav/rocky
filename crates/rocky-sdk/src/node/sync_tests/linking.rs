use super::*;
use crate::{
    Configuration, Database, Network, SyncMode,
    database::{Hosted, Install},
    peer::{PeerError, PeerReply, PeerRequest},
};

fn configuration(
    directory: &std::path::Path,
    hub: &Arc<Hub>,
    name: &str,
) -> Result<Configuration, Failure> {
    Ok(Configuration::new(directory, &Schema::parse(SCHEMA)?)?
        .secrets(Arc::new(MemoryKeys::default()))
        .network(Network::Owned(hub.connector(name)))
        .sync(SyncMode::Manual))
}

fn running(hosted: &Hosted) -> Result<Arc<Node>, Failure> {
    hosted
        .node
        .upgrade()
        .ok_or_else(|| "the hosted node stopped".into())
}

struct Owner {
    hosted: Hosted,
    root: Arc<crate::RootKey>,
    identity: Arc<dyn crate::IdentityProvider>,
}
impl Owner {
    async fn create(root: &std::path::Path, hub: &Arc<Hub>) -> Result<Self, Failure> {
        let key = Arc::new(crate::RootKey::generate());
        let identity: Arc<dyn crate::IdentityProvider> = Arc::new(key.identity());
        let hosted = Database::host(
            &configuration(&root.join("owner"), hub, "owner")?.identity(identity.clone()),
            Install::create(key.clone(), identity.clone()),
            Arc::default(),
        )
        .await?;
        Ok(Self {
            hosted,
            root: key,
            identity,
        })
    }
    async fn approved_link(
        &self,
        root: &std::path::Path,
        hub: &Arc<Hub>,
    ) -> Result<crate::PendingLink, Failure> {
        let contact = self.hosted.database.contact().await?.uri;
        let pending = configuration(&root.join("linked"), hub, "linked")?
            .identity(self.identity.clone())
            .link(&contact)
            .await?;
        self.hosted
            .database
            .approve_link(pending.device(), pending.code())
            .await?;
        Ok(pending)
    }
}

async fn write_items(
    database: &Database,
    keys: std::ops::RangeInclusive<u32>,
) -> Result<(), Failure> {
    for key in keys {
        database
            .write(async |tx| {
                tx.execute(
                    "INSERT INTO items(key,title) VALUES(?,'Milk')",
                    vec![SqlValue::Text(key.to_string())],
                )
                .await?;
                Ok::<(), crate::Error>(())
            })
            .await?;
    }
    Ok(())
}

async fn copy_tip_statements(from: &Node, to: &Node) -> Result<(), Failure> {
    let mut after = None;
    loop {
        let page = from.replica.tip_statements(after, 32).await?;
        let Some(last) = page.last() else {
            return Ok(());
        };
        after = Some(last.id()?);
        to.replica.receive_tip_statements(&page).await?;
    }
}

#[tokio::test]
async fn a_link_confirms_after_revoking_an_admin_whose_cut_ends_on_a_checkpoint_record()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = Owner::create(root.path(), &hub).await?;
            let owner_node = running(&owner.hosted)?;
            let scope = owner_node.domain().scope;
            let invitation = owner
                .hosted
                .database
                .invite(crate::Invite::new(crate::Access::Full))
                .await?;
            let person_key: Arc<dyn crate::IdentityProvider> =
                Arc::new(crate::IdentityKey::generate());
            let admin = Database::host(
                &configuration(&root.path().join("admin"), &hub, "admin")?.identity(person_key),
                Install::Invited {
                    code: invitation.code.clone(),
                },
                Arc::default(),
            )
            .await?;
            let admin_node = running(&admin)?;
            let person = admin.database.me().await?.person;
            let signer: Arc<dyn crate::IdentityProvider> = owner.root.clone();
            owner
                .hosted
                .database
                .make_admin(person, signer.clone())
                .await?;
            admin_node.renew_now().await?;
            admin.database.sync_now().await?;
            copy_tip_statements(&owner_node, &admin_node).await?;
            admin_node.replica.follow_bookmark(scope, "main").await?;
            write_items(&admin.database, 1..=3).await?;
            admin_node.seal_followed(scope).await?;
            admin_node.finalize_seals().await;
            admin_node.compact_tips(0).await?;
            copy_tip_statements(&admin_node, &owner_node).await?;

            let graph = owner_node.replica.tip_graph(scope).await?;
            let mut recorded = std::collections::BTreeSet::new();
            for record in graph.checkpoints() {
                recorded.insert(record.id()?);
            }
            let lane = PrivateKey::from_bytes(&admin_node.vault.get("node")?).public_key();
            let heads = graph.heads(&person.key(), &lane)?;
            assert!(
                heads
                    .statements
                    .iter()
                    .any(|head| recorded.contains(&head.id)),
                "the admin's lane ends on a checkpoint record, so the revocation cut names it"
            );
            owner
                .hosted
                .database
                .revoke_admin(person, crate::Removal::Departed, signer)
                .await?;

            let linked = owner
                .approved_link(root.path(), &hub)
                .await?
                .confirm()
                .await?;
            assert!(linked.me().await?.admin);
            let owner_main = owner_node
                .replica
                .tip_graph(scope)
                .await?
                .bookmark("main")?
                .ok_or("main resolves at the owner")?;
            assert_eq!(
                linked.tip_status().await?.tip,
                data_encoding::HEXLOWER.encode(&owner_main.0),
                "the linked device resolves main as the owner does despite the cut"
            );
            linked.close().await?;
            drop((admin_node, owner_node));
            admin.database.close().await?;
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_link_answer_over_the_peer_rpc_quota_fails_confirm_with_a_typed_remote_error()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = Owner::create(root.path(), &hub).await?;
            let pending = owner.approved_link(root.path(), &hub).await?;
            let bundle_past_the_quota = vec![[7; 32]; 250_000];
            running(&owner.hosted)?
                .settings
                .lock()
                .await
                .epoch_statements
                .insert("oversized".into(), bundle_past_the_quota);
            let error = pending
                .confirm()
                .await
                .err()
                .ok_or("an answer past the peer RPC quota cannot link")?;
            assert!(
                matches!(error.kind(), crate::ErrorKind::Remote { retryable: false }),
                "{error:?}"
            );
            assert!(error.to_string().contains("peer RPC quota"), "{error}");
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_peer_rpc_over_the_admission_budget_is_refused_as_retryable_and_a_retry_is_served()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = Owner::create(root.path(), &hub).await?;
            let node = running(&owner.hosted)?;
            let link = node
                .network
                .read()
                .await
                .clone()
                .ok_or("the owner is offline")?;
            let every_inbound_slot = link
                .active
                .clone()
                .acquire_many_owned(u32::try_from(INBOUND)?)
                .await?;
            let caller = hub.connector("caller").start(false, [9; 32]).await?;
            let routes = ["memory:owner".to_owned()];
            let scope = node.domain().scope;
            let request = PeerRequest::TipSchema { manifest: [0; 32] };
            let refused = crate::enrollment::exchange(&*caller, &routes, scope, &request)
                .await
                .err()
                .ok_or("a request past the admission budget is refused")?;
            let peer = refused
                .downcast_ref::<PeerError>()
                .ok_or_else(|| format!("expected a typed peer error, found {refused}"))?;
            assert!(peer.retryable, "{peer:?}");
            assert!(peer.message.contains("peer RPC admission budget"), "{peer}");
            drop(every_inbound_slot);
            assert!(matches!(
                crate::enrollment::exchange(&*caller, &routes, scope, &request).await?,
                PeerReply::TipSchema(_)
            ));
            caller.close().await;
            drop((link, node));
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}
