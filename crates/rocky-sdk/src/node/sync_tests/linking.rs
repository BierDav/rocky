mod admission_latency;
mod admission_off;
mod grant_progress;
mod identical_handover;
mod removal_from_the_first;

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

async fn joined_fully(
    owner: &Owner,
    root: &std::path::Path,
    hub: &Arc<Hub>,
    name: &str,
) -> Result<(Configuration, Hosted), Failure> {
    let config = configuration(&root.join(name), hub, name)?
        .identity(Arc::new(crate::IdentityKey::generate()));
    let invitation = owner
        .hosted
        .database
        .invite(crate::Invite::new(crate::Access::Full))
        .await?;
    let code = invitation.code.clone();
    let device = Database::host(&config, Install::Invited { code }, Arc::default()).await?;
    device.database.first_pull_result().await?;
    Ok((config, device))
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

type PageTamper = Box<dyn Fn(Vec<serde_bytes::ByteBuf>) -> Vec<serde_bytes::ByteBuf> + Send + Sync>;

#[derive(Default)]
struct Gate {
    reached: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    resume: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}
impl Gate {
    fn new() -> (
        Arc<Self>,
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached, reached_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume) = tokio::sync::oneshot::channel();
        let gate = Self {
            reached: std::sync::Mutex::new(Some(reached)),
            resume: tokio::sync::Mutex::new(Some(resume)),
        };
        (Arc::new(gate), reached_rx, resume_tx)
    }
    async fn pass(&self) {
        let reached = self
            .reached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(reached) = reached {
            let _ = reached.send(());
        }
        if let Some(resume) = self.resume.lock().await.take() {
            let _ = resume.await;
        }
    }
}

struct Intercepted {
    observed: Option<Arc<grant_progress::Meter>>,
    inner: Arc<dyn rocky_core::net::Transport>,
    pages: Option<PageTamper>,
    before_link_enroll: Option<Arc<Gate>>,
}
impl rocky_core::net::Transport for Intercepted {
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
            let asked = crate::peer::RequestFrame::from_bytes(request).map(|frame| frame.request);
            if let (Ok(PeerRequest::LinkEnroll(_)), Some(gate)) = (&asked, &self.before_link_enroll)
            {
                gate.pass().await;
            }
            let observed = match (&asked, &self.observed) {
                (Ok(PeerRequest::TipStatements(request)), Some(observed)) => {
                    observed.page(scope, request)?;
                    Some(observed)
                }
                (Ok(PeerRequest::TipInventory(request)), Some(observed)) => {
                    observed.inventory(request.offset)?;
                    None
                }
                _ => None,
            };
            let reply = self.inner.request(addresses, scope, request).await;
            if let Some(observed) = observed {
                observed.returned();
            }
            let reply = reply?;
            let limit = crate::tip_schemas::enrollment_limit(scope);
            if reply.len() > limit {
                return Err(format!("peer reply has {} bytes, limit {limit}", reply.len()).into());
            }
            let (Ok(PeerRequest::TipStatements(_)), Some(tamper)) = (&asked, &self.pages) else {
                return Ok(reply);
            };
            let Ok(PeerReply::TipStatements(page)) =
                crate::peer::ReplyFrame::from_bytes(&reply)?.result
            else {
                return Ok(reply);
            };
            Ok(crate::peer::ReplyFrame {
                version: crate::peer::VERSION,
                result: Ok(PeerReply::TipStatements(
                    rocky_credentials::StatementPage::new(tamper(page.items().to_vec()))?,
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

struct Joiner {
    started: rocky_core::net::Connected,
    configuration: Configuration,
    directory: std::path::PathBuf,
}
impl Joiner {
    async fn start(
        root: &std::path::Path,
        hub: &Arc<Hub>,
        pages: Option<PageTamper>,
        before_link_enroll: Option<Arc<Gate>>,
    ) -> Result<Self, Failure> {
        let started = hub.connector("linked").start(false, [0; 32]).await?;
        let intercepted: Arc<dyn rocky_core::net::Transport> = Arc::new(Intercepted {
            observed: None,
            inner: started.transport.clone(),
            pages,
            before_link_enroll,
        });
        let directory = root.join("linked");
        let configuration = Configuration::new(&directory, &Schema::parse(SCHEMA)?)?
            .secrets(Arc::new(MemoryKeys::default()))
            .network(Network::Borrowed(intercepted))
            .sync(SyncMode::Manual);
        Ok(Self {
            started,
            configuration,
            directory,
        })
    }
    async fn installed(&self) -> Result<bool, Failure> {
        let file =
            rocky_secure::ReplicaFile::check(&self.directory.join(crate::enrollment::REPLICA_FILE))
                .await?;
        Settings::exists_in(&file)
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

async fn a_tampering_responder_installs_nothing(
    tamper: impl AsyncFnOnce(&Node) -> Result<PageTamper, Failure>,
) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (owner, owner_node) = owner_with_listed_history(root.path(), &hub).await?;
            let joiner =
                Joiner::start(root.path(), &hub, Some(tamper(&owner_node).await?), None).await?;
            let outcome = owner
                .approved_link_over(joiner.configuration.clone())
                .await?
                .confirm()
                .await;
            let installed = joiner.installed().await?;
            if let Ok(linked) = outcome {
                linked.close().await?;
                return Err("a link installed a tip graph its responder tampered with".into());
            }
            assert!(!installed, "nothing is installed from a tampered tip graph");
            joiner.started.close().await;
            drop(owner_node);
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_responder_that_withholds_a_checkpoint_record_leaves_nothing_installed()
-> Result<(), Failure> {
    a_tampering_responder_installs_nothing(async |_: &Node| {
        Ok::<PageTamper, Failure>(Box::new(|page: Vec<serde_bytes::ByteBuf>| {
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
        }))
    })
    .await
}

#[tokio::test]
async fn a_responder_that_adds_a_genuine_unlisted_statement_leaves_nothing_installed()
-> Result<(), Failure> {
    a_tampering_responder_installs_nothing(async |owner_node: &Node| {
        let scope = owner_node.domain().scope;
        let genesis = owner_node.replica.tip_graph(scope).await?.genesis();
        let signer = owner_node
            .hold_chain(owner_node.tip_signer(scope).await?, scope)
            .await?;
        let unlisted = serde_bytes::ByteBuf::from(rocky_credentials::encode(
            &Node::bookmark_move(&signer, scope, "unlisted", None, Some(genesis))?,
        )?);
        Ok::<PageTamper, Failure>(Box::new(move |mut page: Vec<serde_bytes::ByteBuf>| {
            page.truncate(rocky_credentials::TIP_STATEMENT_PAGE - 1);
            page.push(unlisted.clone());
            page
        }))
    })
    .await
}

struct Member {
    owner: Owner,
    owner_node: Arc<Node>,
    member: Hosted,
    member_node: Arc<Node>,
    listed: Vec<rocky_core::Commitment>,
}
impl Member {
    async fn join(root: &std::path::Path, hub: &Arc<Hub>) -> Result<Self, Failure> {
        let (owner, owner_node) = owner_with_listed_history(root, hub).await?;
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
            &configuration(&root.join("member"), hub, "member")?.identity(person),
            Install::Invited {
                code: invitation.code.clone(),
            },
            Arc::default(),
        )
        .await?;
        let member_node = running(&member)?;
        Ok(Self {
            owner,
            owner_node,
            member,
            member_node,
            listed,
        })
    }
    async fn fetch(
        &self,
        caller: &dyn rocky_core::net::Transport,
        ids: &[rocky_core::Commitment],
    ) -> Result<PeerReply, Failure> {
        let database = self
            .owner_node
            .settings
            .lock()
            .await
            .database_context()?
            .scope;
        let key = PrivateKey::from_bytes(&self.member_node.vault.get("node")?);
        crate::enrollment::exchange(
            caller,
            &["memory:owner".to_owned()],
            database,
            &PeerRequest::TipStatements(Box::new(rocky_credentials::TipStatementsRequest::sign(
                database, ids, &key,
            )?)),
        )
        .await
    }
    async fn close(self) -> Result<(), Failure> {
        drop((self.member_node, self.owner_node));
        self.member.database.close().await?;
        self.owner.hosted.database.close().await?;
        Ok(())
    }
}

#[tokio::test]
async fn tip_statement_pages_serve_only_listed_statements_to_an_unrevoked_member()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let member = Member::join(root.path(), &hub).await?;
            let caller = hub.connector("caller").start(false, [8; 32]).await?;
            let first_page = &member.listed[..rocky_credentials::TIP_STATEMENT_PAGE];
            let PeerReply::TipStatements(served) = member.fetch(&*caller, first_page).await? else {
                return Err("tip statement reply kind".into());
            };
            assert_eq!(
                served.items().len(),
                first_page.len(),
                "an enrolled member fetches the statements its enrollment listed"
            );
            let mut with_unlisted = first_page[1..].to_vec();
            with_unlisted.push([7; 32]);
            let unlisted = member
                .fetch(&*caller, &with_unlisted)
                .await
                .err()
                .ok_or("a member fetched a hash its enrollment does not list")?;
            assert!(
                unlisted.downcast_ref::<PeerError>().is_some(),
                "the owner refuses an unlisted hash with a typed error: {unlisted}"
            );
            let person = member.member.database.me().await?.person;
            member.owner.hosted.database.remove(person).await?;
            let removed = member
                .fetch(&*caller, first_page)
                .await
                .err()
                .ok_or("a removed member fetched tip statements")?;
            assert!(
                removed.downcast_ref::<PeerError>().is_some(),
                "the owner refuses a removed member with a typed error: {removed}"
            );
            caller.close().await;
            member.close().await
        })
        .await
}

async fn owner_following_an_admin_s_bookmark(
    root: &std::path::Path,
    hub: &Arc<Hub>,
) -> Result<(Owner, Arc<Node>, Hosted, rocky_credentials::Cut), Failure> {
    let owner = Owner::create(root, hub).await?;
    let owner_node = running(&owner.hosted)?;
    let scope = owner_node.domain().scope;
    let invitation = owner
        .hosted
        .database
        .invite(crate::Invite::new(crate::Access::Full))
        .await?;
    let person_key: Arc<dyn crate::IdentityProvider> = Arc::new(crate::IdentityKey::generate());
    let admin = Database::host(
        &configuration(&root.join("admin"), hub, "admin")?.identity(person_key),
        Install::Invited {
            code: invitation.code.clone(),
        },
        Arc::default(),
    )
    .await?;
    let admin_node = running(&admin)?;
    let person = admin.database.me().await?.person;
    let signer: Arc<dyn crate::IdentityProvider> = owner.root.clone();
    owner.hosted.database.make_admin(person, signer).await?;
    admin_node.renew_now().await?;
    admin.database.sync_now().await?;
    copy_tip_statements(&owner_node, &admin_node).await?;
    let main = admin_node.replica.follow_bookmark(scope, "main").await?;
    let held = admin_node
        .hold_chain(admin_node.tip_signer(scope).await?, scope)
        .await?;
    admin_node
        .replica
        .publish_tip_statements(&[Node::bookmark_move(&held, scope, "side", None, Some(main))?])
        .await?;
    drop(held);
    copy_tip_statements(&admin_node, &owner_node).await?;
    owner_node.replica.follow_bookmark(scope, "side").await?;
    let before_side = rocky_credentials::Cut {
        identity: person.key(),
        lane: PrivateKey::from_bytes(&admin_node.vault.get("node")?).public_key(),
        statements: Vec::new(),
    };
    drop(admin_node);
    Ok((owner, owner_node, admin, before_side))
}

async fn revoke_before_the_side_move(
    owner: &Owner,
    owner_node: &Node,
    before_side: rocky_credentials::Cut,
) -> Result<(), Failure> {
    let settings = owner_node.settings.lock().await.clone();
    let revocation = rocky_credentials::Authority::owner(&*owner.root).revoke_in(
        rocky_credentials::Revocation {
            app: settings.domain()?.manifest().app,
            issuer: settings.publisher,
            time: now()?,
            nodes: Default::default(),
            identities: [before_side.identity].into(),
            capabilities: Default::default(),
            cut: vec![before_side],
            mode: rocky_credentials::RevocationMode::Lost,
        },
        settings.database_context()?,
    )?;
    owner_node
        .replica
        .learn_revocations(&RevocationSet::try_from(vec![revocation])?)
        .await?;
    Ok(())
}

#[tokio::test]
async fn a_link_revoked_while_enrolling_saves_nothing_and_a_retry_links() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (owner, owner_node, admin, before_side) =
                owner_following_an_admin_s_bookmark(root.path(), &hub).await?;
            let (gate, reached, resume) = Gate::new();
            let joiner = Joiner::start(root.path(), &hub, None, Some(gate)).await?;
            let pending = owner
                .approved_link_over(joiner.configuration.clone())
                .await?;
            let saved = (
                joiner.directory.clone(),
                crate::database::fault::Stage::LinkSaved,
            );
            crate::database::fault::STOPS
                .lock()
                .map_err(|_| "poisoned fault")?
                .push(saved.clone());
            let revoking = async {
                reached.await?;
                revoke_before_the_side_move(&owner, &owner_node, before_side).await?;
                let _ = resume.send(());
                Ok::<(), Failure>(())
            };
            let (refused, revoked) = tokio::join!(pending.confirm(), revoking);
            revoked?;
            let still_armed = {
                let mut stops = crate::database::fault::STOPS
                    .lock()
                    .map_err(|_| "poisoned fault")?;
                let armed = stops.iter().position(|stop| *stop == saved);
                armed.map(|index| stops.remove(index)).is_some()
            };
            assert!(
                refused.is_err(),
                "the revocation voids the answer's bookmark"
            );
            assert!(
                still_armed,
                "the link refuses before it saves anything: {:?}",
                refused.err()
            );
            assert!(!joiner.installed().await?);
            let scope = owner_node.domain().scope;
            owner_node.replica.follow_bookmark(scope, "main").await?;
            let linked = pending.confirm().await?;
            assert!(linked.me().await?.admin);
            linked.close().await?;
            joiner.started.close().await;
            drop(owner_node);
            admin.database.close().await?;
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_link_that_crashed_after_saving_opens_installed_and_drops_its_intent()
-> Result<(), Failure> {
    saved_link(0).await
}

#[tokio::test]
async fn history_cost_reopening_a_saved_link_with_racing_admins() -> Result<(), Failure> {
    saved_link(32).await
}

async fn saved_link(rounds: u32) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = Owner::create(root.path(), &hub).await?;
            if rounds > 0 {
                race_before_link(&owner, rounds).await?;
            }
            let directory = root.path().join("linked");
            let keys = Arc::new(MemoryKeys::default());
            let linked = |hub: &Arc<Hub>| -> Result<Configuration, Failure> {
                Ok(Configuration::new(&directory, &Schema::parse(SCHEMA)?)?
                    .secrets(keys.clone())
                    .network(Network::Owned(hub.connector("linked")))
                    .sync(SyncMode::Manual))
            };
            let pending = owner.approved_link_over(linked(&hub)?).await?;
            crate::database::fault::STOPS
                .lock()
                .map_err(|_| "poisoned fault")?
                .push((directory.clone(), crate::database::fault::Stage::LinkSaved));
            assert!(
                pending.confirm().await.is_err(),
                "the injected crash ends the link"
            );
            let intent =
                crate::enrollment::Intent::path(&directory.join(crate::enrollment::REPLICA_FILE));
            assert!(
                intent.exists(),
                "the crash leaves the link intent beside the saved database"
            );
            let path = directory.join(crate::enrollment::REPLICA_FILE);
            let seals = if rounds > 0 {
                let mut settings = Settings::load(&path)?;
                let saved = settings.bootstrap.as_mut().ok_or("saved bootstrap")?;
                saved.graph.seals_mut().sort_by_key(|s| s.id().unwrap());
                saved.graph.moves_mut().sort_by_key(|m| m.id().unwrap());
                let count = saved.graph.seals().len();
                assert!(count >= 2 * rounds as usize);
                settings.save(&path).await?;
                count
            } else {
                0
            };
            rocky_credentials::testing::measure_history();
            let reopened = Database::host(
                &linked(&hub)?.identity(owner.identity.clone()),
                Install::Installed,
                Arc::default(),
            )
            .await?;
            let work = rocky_credentials::testing::take_history_work();
            if rounds > 0 {
                println!(
                    "history-r5 saved_link seals={seals} checks={} folds={}",
                    work.seal_checks, work.frontier_folds
                );
                assert_eq!(
                    running(&reopened)?.replica.followed_tip().await,
                    running(&owner.hosted)?.replica.followed_tip().await
                );
                assert!(work.seal_checks >= seals);
                assert!(work.frontier_folds <= 5 * seals, "{work:?}");
            }
            assert!(
                !intent.exists(),
                "opening the installed database drops the stale intent"
            );
            assert!(reopened.database.me().await?.admin);
            reopened.database.close().await?;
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

#[tokio::test]
async fn a_committed_schema_reopens_after_a_successor_and_removal_of_its_ancestor()
-> Result<(), Failure> {
    recover_interrupted_follow(true).await
}

#[tokio::test]
async fn a_prepared_schema_stays_uninstalled_after_a_successor_and_removal_of_its_ancestor()
-> Result<(), Failure> {
    recover_interrupted_follow(false).await
}

async fn recover_interrupted_follow(committed: bool) -> Result<(), Failure> {
    use crate::database::fault::{STOPS, Stage};
    use rocky_credentials::{SEAL_FORMAT, SealAction, SealStatement, SignedSeal};
    tokio::task::LocalSet::new().run_until(async {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let (owner, c, admin, cut) = owner_following_an_admin_s_bookmark(root.path(), &hub).await?;
        let a = running(&admin)?;
        let scope = c.domain().scope;
        let genesis = c.replica.follow_bookmark(scope, "main").await?;
        let directory = root.path().join("follower");
        let config = configuration(&directory, &hub, "follower")?.identity(Arc::new(crate::IdentityKey::generate()));
        let invitation = owner.hosted.database.invite(crate::Invite::new(crate::Access::Full)).await?;
        let follower = Database::host(&config, Install::Invited { code: invitation.code.clone() }, Arc::default()).await?;
        follower.database.sync_now().await?;
        let b = running(&follower)?;
        assert_eq!(b.replica.followed_tip().await, genesis);
        let (mut advance, mut at_b) = link_sessions(&a, &b).await?;
        let (mut remove, mut at_c) = link_sessions(&b, &c).await?;
        let schema = Schema::parse(super::line_nodes::SCHEMA_V2)?;
        let settings = a.settings.lock().await.clone();
        let engine = rocky_core::EngineIdentity::current();
        let domain = crate::domain::Domain::at(&schema, *settings.publisher.as_bytes(), settings.mesh, settings.domain, 2, engine)?;
        let signer = a.hold_chain(a.tip_signer(scope).await?, scope).await?;
        let seal = signer.endorse::<SignedSeal>(SealStatement {
            format: SEAL_FORMAT,
            scope,
            tip: genesis,
            advances: a.replica.seal_frontier(scope, false).await?,
            abandoned: vec![],
            action: SealAction::Continue { schema: domain.manifest().hash() },
        })?;
        let target = seal.successor()?.ok_or("schema target")?;
        let movement = Node::bookmark_move(&signer, scope, "main", Some(genesis), Some(target))?;
        drop(signer);
        a.replica.publish_tip_statements(&[rocky_secure::TipStatement::Seal(seal), movement]).await?;
        let body = crate::tip_schemas::Record::new(&schema, 2, engine).bytes()?;
        a.replica.install_tip_schema(target, domain.manifest(), body.clone()).await?;
        assert!(a.follow_schema().await?);
        tokio::select! {
            result = advance.sync_tip_graph(&a.replica) => result?,
            result = at_b.serve(&b.replica) => return Err(format!("push ended early {result:?}").into()),
        }
        b.replica.install_tip_schema(target, domain.manifest(), body).await?;
        let stage = if committed { Stage::SchemaInstalled } else { Stage::SchemaPrepared };
        STOPS.lock().unwrap().push((directory.clone(), stage));
        let stopped = b.follow_schema().await.expect_err("the final settings commit is interrupted");
        assert!(stopped.to_string().contains(&format!("{stage:?}")), "{stopped}");
        assert_eq!(b.replica.followed_tip().await, if committed {target} else {genesis});
        assert_eq!(b.settings.lock().await.pending.as_ref().map(|p| p.tip), Some(target));
        a.seal_followed(scope).await?;
        let successor = a.replica.followed_tip().await;
        assert_ne!(target, successor);
        tokio::select! {
            result = advance.sync_tip_graph(&a.replica) => result?,
            result = at_b.serve(&b.replica) => return Err(format!("successor push ended early {result:?}").into()),
        }
        assert_eq!(b.replica.followed_tip().await, if committed {successor} else {genesis});
        revoke_before_the_side_move(&owner, &c, cut).await?;
        tokio::select! {
            result = remove.refresh_revocations(&b.replica) => result?,
            result = at_c.serve(&c.replica) => return Err(format!("removal ended early {result:?}").into()),
        }
        assert_eq!(b.replica.tip_graph(scope).await?.bookmark("main")?, Some(genesis));
        if committed {
            assert_eq!(b.replica.pending_schema().await?.ok_or("return to v1")?.tip, genesis);
        }
        drop((advance, at_b, remove, at_c, b, a, c));
        follower.database.crash().await;
        admin.database.close().await?;
        owner.hosted.database.close().await?;
        let reopened = Database::host(&config, Install::Installed, Arc::default()).await?;
        let node = running(&reopened)?;
        assert_eq!(node.domain().manifest().hash() == domain.manifest().hash(), committed);
        if committed {
            assert!(node.follow_schema().await?);
        }
        assert_eq!(node.replica.followed_tip().await, genesis);
        assert!(node.replica.pending_schema().await?.is_none());
        drop(node);
        reopened.database.close().await?;
        Ok(())
    }).await
}

#[tokio::test]
async fn a_link_pages_the_inventory_including_past_cut_checkpoint_listings() -> Result<(), Failure>
{
    use crate::tip_schemas::{ENROLLMENT_LIMITS, statement_ids};
    use rocky_credentials::{
        CHECKPOINT_RECORD_FORMAT, CheckpointRecordStatement, SignedCheckpointRecord,
    };
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (owner, giver, admin, cut) =
                owner_following_an_admin_s_bookmark(root.path(), &hub).await?;
            let scope = giver.domain().scope;
            giver.replica.follow_bookmark(scope, "main").await?;
            write_items(&owner.hosted.database, 1..=3).await?;
            giver.seal_followed(scope).await?;
            giver.finalize_seals().await;
            giver.compact_tips(0).await?;
            let active = giver.replica.tip_graph(scope).await?;
            let seal = active.seals().last().ok_or("shared seal")?.id()?;
            assert!(!active.checkpoints().is_empty());
            let lister = running(&admin)?;
            copy_tip_statements(&giver, &lister).await?;
            let signer = lister
                .hold_chain(lister.tip_signer(scope).await?, scope)
                .await?;
            let mut listings = Vec::new();
            for index in 0..1280u64 {
                let record =
                    signer.endorse::<SignedCheckpointRecord>(CheckpointRecordStatement {
                        format: CHECKPOINT_RECORD_FORMAT,
                        scope,
                        seal,
                        table: lister.app_scopes()[0],
                        checkpoint: rocky_core::commitment(
                            "rocky.test.checkpoint",
                            &index.to_le_bytes(),
                        ),
                        signer: signer.node.public_key(),
                        rows: 3,
                    })?;
                listings.push(rocky_secure::TipStatement::Checkpoint(Box::new(record)));
            }
            drop(signer);
            lister.replica.publish_tip_statements(&listings).await?;
            drop(link_sessions(&lister, &giver).await?);
            drop(lister);
            admin.database.close().await?;
            revoke_before_the_side_move(&owner, &giver, cut).await?;
            giver.absorb_revocations(None).await?;
            let graph = giver.replica.tip_graph(scope).await?;
            assert_eq!(
                graph.checkpoints_at(seal)?.len(),
                active.checkpoints_at(seal)?.len()
            );
            let mut expected = statement_ids(&graph)?;
            expected.sort_unstable();
            let limit = 128 * 1024;
            assert!(serde_json::to_vec(&statement_ids(&active)?)?.len() < limit / 8);
            assert!(serde_json::to_vec(&expected)?.len() > limit);
            let joiner = Joiner::start(root.path(), &hub, None, None).await?;
            let pending = owner
                .approved_link_over(joiner.configuration.clone())
                .await?;
            ENROLLMENT_LIMITS.lock().unwrap().insert(scope, limit);
            let result = pending.confirm().await;
            ENROLLMENT_LIMITS.lock().unwrap().remove(&scope);
            result?.close().await?;
            let reopened = Database::host(
                &joiner.configuration.identity(owner.identity.clone()),
                Install::Installed,
                Arc::default(),
            )
            .await?;
            let mut actual = statement_ids(&running(&reopened)?.replica.tip_graph(scope).await?)?;
            actual.sort_unstable();
            assert_eq!(actual, expected);
            reopened.database.close().await?;
            joiner.started.close().await;
            drop(giver);
            owner.hosted.database.close().await?;
            Ok(())
        })
        .await
}

async fn race_before_link(owner: &Owner, rounds: u32) -> Result<(), Failure> {
    use rocky_credentials::{
        Authority, BOOKMARK_MOVE_FORMAT, BookmarkMoveStatement, ChainLink, SEAL_FORMAT, SealAction,
        SealStatement, SignedBookmarkMove, SignedSeal, Signer,
    };
    use rocky_secure::TipStatement;
    let host = running(&owner.hosted)?;
    let scope = host.domain().scope;
    let schema = host.domain().manifest().hash();
    let mut admins = Vec::new();
    for seed in [11, 12] {
        let identity = PrivateKey::from_bytes(&[seed; 32]);
        let node = PrivateKey::from_bytes(&[seed + 2; 32]);
        let grant = CredentialChain(vec![Authority::owner(&*owner.root).issue_trusted(
            identity.public_key(),
            scope,
            now()?,
        )?]);
        let credentials = grant.clone().certify(&identity, &node)?;
        let link = ChainLink::first(node.public_key());
        admins.push((node, grant, credentials, link));
    }
    for key in 1..=rounds {
        write_items(&owner.hosted.database, key..=key).await?;
        let tip = host.replica.followed_tip().await;
        let contents = host.replica.seal_contents(scope, tip, false).await?;
        let mut batch = Vec::new();
        for (node, grant, chain, link) in &mut admins {
            let signer = Signer::node(node, chain)?;
            let seal = SignedSeal::endorse_linked(
                SealStatement {
                    format: SEAL_FORMAT,
                    scope,
                    tip,
                    advances: contents.advances.clone(),
                    abandoned: contents.abandoned.clone(),
                    action: SealAction::Continue { schema },
                },
                signer.clone(),
                grant,
                Some(*link),
            )?;
            *link = link.next(seal.id()?);
            let movement = SignedBookmarkMove::endorse_linked(
                BookmarkMoveStatement {
                    format: BOOKMARK_MOVE_FORMAT,
                    scope,
                    name: "main".into(),
                    from: Some(tip),
                    to: seal.successor()?,
                },
                signer,
                grant,
                Some(*link),
            )?;
            *link = link.next(movement.id()?);
            batch.push(TipStatement::Seal(seal));
            batch.push(TipStatement::Bookmark(movement));
        }
        host.replica.receive_tip_statements(&batch).await?;
    }
    Ok(())
}
