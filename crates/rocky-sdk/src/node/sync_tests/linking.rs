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
        self.approved_link_over(configuration(&root.join("linked"), hub, "linked")?)
            .await
    }
    async fn approved_link_over(
        &self,
        linked: Configuration,
    ) -> Result<crate::PendingLink, Failure> {
        let contact = self.hosted.database.contact().await?.uri;
        let pending = linked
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

async fn grow_tip_history_past_the_peer_rpc_quota(node: &Node) -> Result<(), Failure> {
    let scope = node.domain().scope;
    let genesis = node.replica.tip_graph(scope).await?.genesis();
    for batch in 0.. {
        let bootstrap = serde_json::to_vec(&node.enrollment_bootstrap().await?)?;
        if bootstrap.len() > rocky_credentials::MAX_PEER_RPC_MESSAGE {
            return Ok(());
        }
        let signer = node
            .hold_chain(node.tip_signer(scope).await?, scope)
            .await?;
        let scratch = format!("scratch-{batch}");
        let mut moves = Vec::new();
        for _ in 0..250 {
            moves.push(Node::bookmark_move(
                &signer,
                scope,
                &scratch,
                None,
                Some(genesis),
            )?);
            moves.push(Node::bookmark_move(
                &signer,
                scope,
                &scratch,
                Some(genesis),
                None,
            )?);
        }
        node.replica.publish_tip_statements(&moves).await?;
    }
    Err("the tip history never outgrew the peer RPC quota".into())
}

#[tokio::test]
async fn a_link_confirms_when_the_owner_s_tip_history_exceeds_the_peer_rpc_quota()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = Owner::create(root.path(), &hub).await?;
            let owner_node = running(&owner.hosted)?;
            let scope = owner_node.domain().scope;
            grow_tip_history_past_the_peer_rpc_quota(&owner_node).await?;
            let linked = owner
                .approved_link(root.path(), &hub)
                .await?
                .confirm()
                .await?;
            let owner_main = owner_node
                .replica
                .tip_graph(scope)
                .await?
                .bookmark("main")?
                .ok_or("main resolves at the owner")?;
            assert!(linked.me().await?.admin);
            assert_eq!(
                linked.tip_status().await?.tip,
                data_encoding::HEXLOWER.encode(&owner_main.0),
                "the linked device follows main through the paged tip graph"
            );
            linked.close().await?;
            drop(owner_node);
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_link_whose_tip_pages_are_refused_installs_nothing_and_confirms_on_retry()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = Owner::create(root.path(), &hub).await?;
            let owner_node = running(&owner.hosted)?;
            let scope = owner_node.domain().scope;
            grow_tip_history_past_the_peer_rpc_quota(&owner_node).await?;
            let pending = owner.approved_link(root.path(), &hub).await?;
            let link = owner_node
                .network
                .read()
                .await
                .clone()
                .ok_or("the owner is offline")?;
            let every_enrollment_slot = link.peer_admission
                [rocky_credentials::PeerAdmission::Enrollment as usize]
                .acquire_many(u32::try_from(INBOUND)?)
                .await?;
            let error = pending
                .confirm()
                .await
                .err()
                .ok_or("a link whose tip pages are refused cannot install")?;
            assert!(
                matches!(error.kind(), crate::ErrorKind::Remote { retryable: true }),
                "{error:?}"
            );
            let file = rocky_secure::ReplicaFile::check(
                &root
                    .path()
                    .join("linked")
                    .join(crate::enrollment::REPLICA_FILE),
            )
            .await?;
            assert!(
                !Settings::exists_in(&file)?,
                "nothing is installed from a tip graph that was not fully fetched"
            );
            drop(file);
            drop(every_enrollment_slot);
            let linked = pending.confirm().await?;
            let owner_main = owner_node
                .replica
                .tip_graph(scope)
                .await?
                .bookmark("main")?
                .ok_or("main resolves at the owner")?;
            assert_eq!(
                linked.tip_status().await?.tip,
                data_encoding::HEXLOWER.encode(&owner_main.0)
            );
            linked.close().await?;
            drop((link, owner_node));
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}

type PageTamper = fn(Vec<serde_bytes::ByteBuf>) -> Vec<serde_bytes::ByteBuf>;

struct TamperedPages {
    inner: Arc<dyn rocky_core::net::Transport>,
    tamper: PageTamper,
}
impl rocky_core::net::Transport for TamperedPages {
    fn schemes(&self) -> &[&str] {
        self.inner.schemes()
    }
    fn claims(&self, route: &str) -> bool {
        self.inner.claims(route)
    }
    fn address(&self) -> rocky_core::net::BoxFuture<'_, Result<Option<String>, Failure>> {
        self.inner.address()
    }
    fn connect<'a>(
        &'a self,
        address: &'a str,
        protocol: rocky_core::net::Protocol,
        scope: Option<rocky_core::Scope>,
    ) -> rocky_core::net::BoxFuture<'a, Result<rocky_core::net::Stream, Failure>> {
        self.inner.connect(address, protocol, scope)
    }
    fn accept(&self) -> rocky_core::net::BoxFuture<'_, Option<rocky_core::net::Incoming>> {
        self.inner.accept()
    }
    fn listen(&self, scope: Option<rocky_core::Scope>, listening: bool) -> Result<(), Failure> {
        self.inner.listen(scope, listening)
    }
    fn request<'a>(
        &'a self,
        addresses: &'a [String],
        scope: rocky_core::Scope,
        request: &'a [u8],
    ) -> rocky_core::net::BoxFuture<'a, Result<Vec<u8>, Failure>> {
        Box::pin(async move {
            let reply = self.inner.request(addresses, scope, request).await?;
            let asks_for_pages = matches!(
                crate::peer::RequestFrame::from_bytes(request).map(|frame| frame.request),
                Ok(PeerRequest::TipStatements(_))
            );
            if !asks_for_pages {
                return Ok(reply);
            }
            let Ok(PeerReply::TipStatements(page)) =
                crate::peer::ReplyFrame::from_bytes(&reply)?.result
            else {
                return Ok(reply);
            };
            Ok(crate::peer::ReplyFrame {
                version: crate::peer::VERSION,
                result: Ok(PeerReply::TipStatements(
                    rocky_credentials::StatementPage::new((self.tamper)(page.items().to_vec()))?,
                )),
            }
            .to_bytes()?)
        })
    }
    fn session<'a>(
        &'a self,
        addresses: &'a [String],
        scope: rocky_core::Scope,
    ) -> rocky_core::net::BoxFuture<'a, Result<rocky_core::net::Stream, Failure>> {
        self.inner.session(addresses, scope)
    }
    fn close(&self) -> rocky_core::net::BoxFuture<'_, ()> {
        self.inner.close()
    }
}

async fn owner_with_listed_history(
    root: &std::path::Path,
    hub: &Arc<Hub>,
) -> Result<(Owner, Arc<Node>), Failure> {
    let owner = Owner::create(root, hub).await?;
    let owner_node = running(&owner.hosted)?;
    let scope = owner_node.domain().scope;
    grow_tip_history_past_the_peer_rpc_quota(&owner_node).await?;
    write_items(&owner.hosted.database, 1..=3).await?;
    owner_node.seal_followed(scope).await?;
    owner_node.finalize_seals().await;
    owner_node.compact_tips(0).await?;
    assert!(
        !owner_node
            .replica
            .tip_graph(scope)
            .await?
            .checkpoints()
            .is_empty(),
        "the owner's history ends on a checkpoint record no statement chains from"
    );
    Ok((owner, owner_node))
}

async fn a_tampering_responder_installs_nothing(tamper: PageTamper) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (owner, owner_node) = owner_with_listed_history(root.path(), &hub).await?;
            let started = hub.connector("linked").start(false, [0; 32]).await?;
            let tampered: Arc<dyn rocky_core::net::Transport> = Arc::new(TamperedPages {
                inner: started.transport.clone(),
                tamper,
            });
            let directory = root.path().join("linked");
            let linked = Configuration::new(&directory, &Schema::parse(SCHEMA)?)?
                .secrets(Arc::new(MemoryKeys::default()))
                .network(Network::Borrowed(tampered))
                .sync(SyncMode::Manual);
            let outcome = owner.approved_link_over(linked).await?.confirm().await;
            let file =
                rocky_secure::ReplicaFile::check(&directory.join(crate::enrollment::REPLICA_FILE))
                    .await?;
            let installed = Settings::exists_in(&file)?;
            drop(file);
            if let Ok(linked) = outcome {
                linked.close().await?;
                return Err("a link installed a tip graph its responder tampered with".into());
            }
            assert!(!installed, "nothing is installed from a tampered tip graph");
            started.close().await;
            drop(owner_node);
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_responder_that_truncates_its_pages_leaves_nothing_installed() -> Result<(), Failure> {
    a_tampering_responder_installs_nothing(|mut page| {
        page.pop();
        page
    })
    .await
}

#[tokio::test]
async fn a_responder_that_withholds_a_checkpoint_record_leaves_nothing_installed()
-> Result<(), Failure> {
    a_tampering_responder_installs_nothing(|page| {
        page.into_iter()
            .filter(|bytes| {
                !matches!(
                    rocky_credentials::decode_bounded::<rocky_secure::TipStatement>(
                        bytes,
                        rocky_credentials::MAX_PEER_RPC_MESSAGE,
                    ),
                    Ok(rocky_secure::TipStatement::Checkpoint(_))
                )
            })
            .collect()
    })
    .await
}

#[tokio::test]
async fn a_removed_member_cannot_fetch_tip_statements() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (owner, owner_node) = owner_with_listed_history(root.path(), &hub).await?;
            let scope = owner_node.domain().scope;
            let listed =
                crate::tip_schemas::statement_ids(&owner_node.replica.tip_graph(scope).await?)?;
            let invitation = owner
                .hosted
                .database
                .invite(crate::Invite::new(crate::Access::Full))
                .await?;
            let person: Arc<dyn crate::IdentityProvider> = Arc::new(crate::IdentityKey::generate());
            let member = Database::host(
                &configuration(&root.path().join("member"), &hub, "member")?.identity(person),
                Install::Invited {
                    code: invitation.code.clone(),
                },
                Arc::default(),
            )
            .await?;
            let member_node = running(&member)?;
            let member_key = PrivateKey::from_bytes(&member_node.vault.get("node")?);
            let database = owner_node.settings.lock().await.database_context()?.scope;
            let caller = hub.connector("revoked").start(false, [8; 32]).await?;
            let first_page = &listed[..rocky_credentials::TIP_STATEMENT_PAGE];
            let fetch = || async {
                crate::enrollment::exchange(
                    &*caller,
                    &["memory:owner".to_owned()],
                    database,
                    &PeerRequest::TipStatements(Box::new(
                        rocky_credentials::TipStatementsRequest::sign(
                            database,
                            first_page,
                            &member_key,
                        )?,
                    )),
                )
                .await
            };
            let PeerReply::TipStatements(served) = fetch().await? else {
                return Err("tip statement reply kind".into());
            };
            assert_eq!(
                served.items().len(),
                first_page.len(),
                "an enrolled member fetches the statements its enrollment listed"
            );
            let person = member.database.me().await?.person;
            owner.hosted.database.remove(person).await?;
            let refused = fetch()
                .await
                .err()
                .ok_or("a removed member fetched tip statements")?;
            assert!(
                refused.downcast_ref::<PeerError>().is_some(),
                "the owner refuses with a typed error: {refused}"
            );
            caller.close().await;
            drop((member_node, owner_node));
            member.database.close().await?;
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_link_that_fails_after_install_rolls_back_so_a_retry_links() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = Owner::create(root.path(), &hub).await?;
            let pending = owner.approved_link(root.path(), &hub).await?;
            crate::database::fault::STOPS
                .lock()
                .map_err(|_| "poisoned fault")?
                .push((
                    root.path().join("linked"),
                    crate::database::fault::Stage::Started,
                ));
            let failed = pending.confirm().await;
            assert!(failed.is_err(), "the injected stop fails the first open");
            let linked = pending.confirm().await?;
            assert!(linked.me().await?.admin);
            linked.close().await?;
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}
