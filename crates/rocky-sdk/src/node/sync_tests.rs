use rocky_credentials::testing::MemoryKeys;
mod bootstrap_intent;
mod full_admin;
mod full_history;
mod history_cost;
mod late_linked_table;
mod line_nodes;
mod linking;
mod listing;
mod missed_seals;
mod registry_heads;
mod replaced_key_cost;
mod replaced_line_keys;
mod retention;
mod sealing_contact;
mod started_import;
mod state_advice;
mod status;
mod unknown_versions;
use super::*;
use crate::{
    FileSecretStore,
    schema::Schema,
    transport::{Connector, memory::Hub},
};
use serde_json::{Value, json};

const SCHEMA: &str = r#"{"application":"sync","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true}],"primary_key":["key"]}]}"#;

async fn link_sessions(
    dialer: &Node,
    acceptor: &Node,
) -> Result<
    (
        rocky_secure::network::NativeSession,
        rocky_secure::network::NativeSession,
    ),
    Failure,
> {
    link_sessions_with_limit(dialer, acceptor, None).await
}

async fn link_sessions_with_limit(
    dialer: &Node,
    acceptor: &Node,
    limit: Option<usize>,
) -> Result<
    (
        rocky_secure::network::NativeSession,
        rocky_secure::network::NativeSession,
    ),
    Failure,
> {
    let (dialed, accepted) = opened_links(dialer, acceptor).await?;
    let handle = dialed.channels.handle.clone();
    handle.limit_session_bytes(limit);
    let (served, mut incoming) = tokio::sync::mpsc::channel(1);
    tokio::task::spawn_local(dialed.drive(tokio::sync::mpsc::channel(1).0));
    tokio::task::spawn_local(accepted.drive(served));
    let session = handle.open_announced().await?;
    let answering = incoming.recv().await.ok_or("link ended")?;
    Ok((session, answering))
}

async fn opened_links(
    dialer: &Node,
    acceptor: &Node,
) -> Result<
    (
        rocky_secure::network::link::Link,
        rocky_secure::network::link::Link,
    ),
    Failure,
> {
    use rocky_secure::network::link::Link;
    let (near, far) = tokio::io::duplex(64 * 1024);
    let accepting = PrivateKey::from_bytes(&acceptor.vault.get("node")?);
    let expected = accepting.public_key();
    let (near_credentials, far_credentials) = (
        dialer.settings.lock().await.credentials.clone(),
        acceptor.settings.lock().await.credentials.clone(),
    );
    let (dialed, accepted) = tokio::join!(
        Link::open(
            near,
            &dialer.replica,
            PrivateKey::from_bytes(&dialer.vault.get("node")?),
            near_credentials,
            Some(rocky_secure::PeerId::of(expected)),
        ),
        Link::open(far, &acceptor.replica, accepting, far_credentials, None),
    );
    let greeting = rocky_secure::network::link::Greeting::default();
    let (near, far) = tokio::join!(
        async {
            let (mut link, _) = dialed?.ready(&dialer.replica, &greeting).await?;
            link.writer.flush().await?;
            Ok::<_, rocky_secure::Error>(link)
        },
        async { accepted?.ready(&acceptor.replica, &greeting).await }
    );
    Ok((near?, far?.0))
}

async fn node(
    root: &std::path::Path,
    settings: Settings,
    vault: Vault,
    transport: impl Into<crate::transport::Connected>,
) -> Result<Arc<Node>, Failure> {
    let leases_held_until_a_test_advances_them = rocky_secure::ManualLeaseClock::default();
    node_on(
        root,
        settings,
        vault,
        transport,
        &leases_held_until_a_test_advances_them,
        crate::RoutineSealing::default(),
    )
    .await
}
async fn node_on(
    root: &std::path::Path,
    settings: Settings,
    vault: Vault,
    transport: impl Into<crate::transport::Connected>,
    lease_clock: &rocky_secure::ManualLeaseClock,
    sealing: crate::RoutineSealing,
) -> Result<Arc<Node>, Failure> {
    let domain = settings.domain()?;
    let replica = EncryptedReplica::open(
        root.join("rocky.sqlite"),
        domain.app.clone(),
        settings
            .open_config(&vault, &domain)?
            .with_manual_lease_clock(lease_clock),
    )
    .await?;
    replica
        .register_credential_signer(PrivateKey::from_bytes(&vault.get("node")?))
        .await?;
    replica
        .install_readable_tables(domain.logical().clone(), domain.scope, domain.readers())
        .await?;
    let node = Arc::new(
        Node::new(
            replica,
            domain,
            vault,
            settings,
            root.join("rocky.sqlite"),
            BootstrapIntentFile::in_directory(root),
        )
        .with_routine_sealing(sealing),
    );
    node.link(transport, true).await?;
    Ok(node)
}
async fn enrolled(
    root: &std::path::Path,
    hub: &Arc<Hub>,
    name: &str,
    issuer: Option<(&Arc<Node>, crate::Access)>,
) -> Result<Arc<Node>, Failure> {
    enrolled_schema(root, hub, name, issuer, &Schema::parse(SCHEMA)?).await
}
async fn enrolled_schema(
    root: &std::path::Path,
    hub: &Arc<Hub>,
    name: &str,
    issuer: Option<(&Arc<Node>, crate::Access)>,
    schema: &Schema,
) -> Result<Arc<Node>, Failure> {
    let Some((issuer, profile)) = issuer else {
        return owned(root, hub, name, schema, &crate::RootKey::generate()).await;
    };
    std::fs::create_dir_all(root)?;
    let store: Arc<dyn crate::SecretStore> = Arc::new(MemoryKeys::default());
    let path = root.join("rocky.sqlite");
    let invitation = issuer.invite(&crate::Invite::new(profile)).await?;
    let person: Arc<dyn crate::IdentityProvider> = Arc::new(crate::IdentityKey::generate());
    let prepared = Settings::prepare_invited(&path, &store, &person, &invitation.code)?;
    let vault = prepared.vault.clone();
    let transport = hub
        .connector(name)
        .start(false, Settings::route_secret(&vault)?)
        .await?;
    let settings = Settings::enroll_invited(
        (&path, Some(schema)),
        (prepared.intent, prepared.vault),
        person,
        &invitation.code,
        &*transport,
    )
    .await?;
    node(root, settings, vault, transport).await
}
async fn owned(
    root: &std::path::Path,
    hub: &Arc<Hub>,
    name: &str,
    schema: &Schema,
    key: &crate::RootKey,
) -> Result<Arc<Node>, Failure> {
    std::fs::create_dir_all(root)?;
    let store: Arc<dyn crate::SecretStore> = Arc::new(MemoryKeys::default());
    let settings = Settings::create(
        schema,
        &store,
        crate::enrollment::DEFAULT_TTL,
        Arc::new(key.identity()),
        key,
    )?;
    settings.save(&root.join("rocky.sqlite")).await?;
    let vault = settings.vault(&store);
    let transport = hub
        .connector(name)
        .start(true, Settings::route_secret(&vault)?)
        .await?;
    node(root, settings, vault, transport).await
}
async fn enable(node: &Node) -> Result<(), Failure> {
    let mut statuses = node.sync_status.subscribe();
    let before = statuses.borrow_and_update().token;
    node.automatic.store(true, Ordering::SeqCst);
    node.wake_sync();
    statuses
        .wait_for(|status| status.token != before && status.state == SyncState::Connected)
        .await?;
    assert_eq!(statuses.borrow().state, SyncState::Connected);
    Ok(())
}

async fn read_rows(node: &Node, sql: &str) -> Result<Vec<Vec<SqlValue>>, Failure> {
    let session = node.sql_session(SqlOptions::default()).await?;
    Ok(session.run(sql, Vec::new()).await?.rows)
}

async fn add(node: &Node, handle: u8) -> Result<(), Failure> {
    let sql = node.sql_session(SqlOptions::default()).await?;
    sql.run("BEGIN", Vec::new()).await?;
    sql.run(
        "INSERT INTO items(key,title) VALUES(?,'Milk')",
        vec![SqlValue::Text(handle.to_string())],
    )
    .await?;
    sql.commit(commitment("rocky.sdk.mutation.v1", &[handle; 32]))
        .await?;
    Ok(())
}

async fn add_numbered(node: &Node, handle: i64) -> Result<(), Failure> {
    let sql = node.sql_session(SqlOptions::default()).await?;
    sql.run("BEGIN", Vec::new()).await?;
    sql.run(
        "INSERT INTO items(key,title) VALUES(?,'Milk')",
        vec![SqlValue::Text(handle.to_string())],
    )
    .await?;
    sql.commit(commitment("rocky.sdk.mutation.v1", &handle.to_le_bytes()))
        .await?;
    Ok(())
}

#[tokio::test]
async fn idle_has_no_poll_and_a_commit_reaches_the_peer_without_time_advancing()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            let contact = {
                let link = b.network.read().await;
                b.settings
                    .lock()
                    .await
                    .contact(&b.vault, &*link.as_ref().ok_or("link")?.transport)
                    .await?
                    .0
            };
            a.configure(|settings| settings.add_peer(&a.vault, &contact))
                .await?;
            enable(&a).await?;
            enable(&b).await?;
            assert!(!a.sync_status.borrow().retry);
            assert!(!b.sync_status.borrow().retry);
            while !a.current().is_some_and(|service| service.live.len() == 1)
                || !b.current().is_some_and(|service| service.live.len() == 1)
                || *a.worker_running.borrow()
                || *b.worker_running.borrow()
            {
                tokio::task::yield_now().await;
            }
            let dials = hub.counts()[1];
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(86400)).await;
            tokio::task::yield_now().await;
            assert_eq!(
                hub.counts()[1],
                dials,
                "successful idle service must not dial on a timer"
            );
            tokio::time::resume();
            let mut revisions = b.replica.observe_revision();
            add(&a, 1).await?;
            tokio::time::timeout(Duration::from_secs(5), revisions.changed()).await??;
            let rows = read_rows(&b, "SELECT title FROM items").await?;
            assert_eq!(rows[0][0], SqlValue::Text("Milk".into()));
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_issuer_whose_route_is_longer_than_255_bytes_invites_a_joiner_that_redeems()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let name = format!("issuer-{}", "interface".repeat(32));
            let a = enrolled(&root.path().join("a"), &hub, &name, None).await?;
            let routes = a.own_routes().await;
            assert!(
                routes.iter().any(|route| route.as_str().len() > 255),
                "{routes:?}"
            );
            let invitation = a.invite(&crate::Invite::new(crate::Access::Full)).await?;
            assert_eq!(
                invitation
                    .code
                    .to_string()
                    .parse::<crate::InvitationCode>()?,
                invitation.code
            );
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            let issuer = b.settings.lock().await.targets().into_iter().next();
            assert_eq!(
                issuer.ok_or("the issuer's contact")?.1.routes,
                routes,
                "the joiner dials the issuer at the route its invitation named"
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_short_link_stays_open_until_its_last_request_ends() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let profile = crate::Access::Full;
            let b = enrolled(&root.path().join("b"), &hub, "b", Some((&a, profile))).await?;
            let contact = {
                let link = b.network.read().await;
                let transport = &*link.as_ref().ok_or("link")?.transport;
                b.settings
                    .lock()
                    .await
                    .contact(&b.vault, transport)
                    .await?
                    .0
            };
            a.configure(|settings| settings.add_peer(&a.vault, &contact))
                .await?;
            let (peer, contact) = a
                .settings
                .lock()
                .await
                .targets()
                .into_iter()
                .next()
                .ok_or("peer")?;
            let service = a.current().ok_or("service")?;
            a.request_link(&*service.transport, peer, &contact, false)
                .await?;
            let (first, second) = (service.live.short(peer), service.live.short(peer));
            drop(first);
            assert!(service.live.handle(peer).is_some());
            drop(second);
            assert!(service.live.handle(peer).is_none());
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn incoming_keyless_custody_wakes_forwarding_and_connectivity_wakes_catch_up()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let relay = enrolled(
                &root.path().join("relay"),
                &hub,
                "relay",
                Some((&a, crate::Access::Store)),
            )
            .await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            let contact = {
                let link = b.network.read().await;
                b.settings
                    .lock()
                    .await
                    .contact(&b.vault, &*link.as_ref().ok_or("link")?.transport)
                    .await?
                    .0
            };
            relay
                .configure(|settings| settings.add_peer(&relay.vault, &contact))
                .await?;
            let contact = {
                let link = relay.network.read().await;
                relay
                    .settings
                    .lock()
                    .await
                    .contact(&relay.vault, &*link.as_ref().ok_or("link")?.transport)
                    .await?
                    .0
            };
            b.configure(|settings| settings.add_peer(&b.vault, &contact))
                .await?;
            enable(&relay).await?;
            let mut revisions = b.replica.observe_revision();
            add(&a, 1).await?;
            let contact = {
                let settings = relay.settings.lock().await;
                let link = relay.network.read().await;
                settings
                    .contact(&relay.vault, &*link.as_ref().ok_or("link")?.transport)
                    .await?
                    .0
            };
            a.configure(|settings| settings.add_peer(&a.vault, &contact))
                .await?;
            let transport = a
                .network
                .read()
                .await
                .as_ref()
                .ok_or("link")?
                .transport
                .clone();
            a.sync(&*transport).await?;
            tokio::time::timeout(Duration::from_secs(5), revisions.changed()).await??;
            assert_eq!(
                *relay.replica.observe_revision().borrow(),
                0,
                "custody cannot apply rows"
            );
            let mut statuses = relay.sync_status.subscribe();
            let before = statuses.borrow_and_update().token;
            hub.network_changed();
            tokio::time::timeout(
                Duration::from_secs(5),
                statuses.wait_for(|status| {
                    status.token != before && status.state == SyncState::Connected
                }),
            )
            .await??;
            assert!(
                !statuses.borrow().retry,
                "keyless custody owes no key retry"
            );
            for node in [&a, &relay, &b] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn failed_work_retries_on_clock_and_connectivity_interrupts_backoff() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            let contact = {
                let link = b.network.read().await;
                b.settings
                    .lock()
                    .await
                    .contact(&b.vault, &*link.as_ref().ok_or("link")?.transport)
                    .await?
                    .0
            };
            a.configure(|settings| settings.add_peer(&a.vault, &contact))
                .await?;
            add(&a, 2).await?;
            b.detach().await;
            let mut status = a.sync_status.subscribe();
            a.automatic.store(true, Ordering::SeqCst);
            a.wake_sync();
            status.wait_for(|status| status.retry).await?;
            assert!(status.borrow().retry);
            let dials = hub.counts()[1];
            tokio::time::pause();
            tokio::time::advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
            assert_eq!(hub.counts()[1], dials);
            tokio::time::advance(Duration::from_millis(500)).await;
            status.changed().await?;
            assert!(hub.counts()[1] > dials);
            tokio::time::resume();
            b.attach(Network::Owned(hub.connector("b"))).await?;
            let before = status.borrow_and_update().token;
            hub.network_changed();
            tokio::time::timeout(
                Duration::from_secs(5),
                status.wait_for(|status| {
                    status.token != before && status.state == SyncState::Connected
                }),
            )
            .await??;
            assert_eq!(status.borrow().state, SyncState::Connected);
            assert!(!status.borrow().retry);
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn consumer_sql_allocates_text_named_ids_of_its_writer() -> Result<(), Failure> {
    tokio::task::LocalSet::new().run_until(async {
    let root = tempfile::tempdir()?;
    let schema = Schema::parse(
        r#"{"format":10,"application":"numeric_consumer","version":1,"tables":[{"name":"items","class":"replayed","columns":[{"name":"title","type":"text","not_null":true}],"primary_key":["id"]}]}"#,
    )?;
    let store: Arc<dyn crate::SecretStore> =
        Arc::new(FileSecretStore::new(root.path().join("secrets")));
    let settings = Settings::create_owned(&schema, &store, crate::enrollment::DEFAULT_TTL)?;
    let vault = settings.vault(&store);
    let hub = Arc::new(Hub::default());
    let transport = hub
        .connector("numeric")
        .start(true, Settings::route_secret(&vault)?)
        .await?;
    let node = node(root.path(), settings, vault, transport).await?;
    let sql = node.sql_session(SqlOptions::default()).await?;
    sql.run("BEGIN", Vec::new()).await?;
    let id = sql.next_id("items").await?;
    let rows = sql
        .run(
            "INSERT INTO items(title,id) VALUES('first',?) RETURNING id",
            vec![id.sql()],
        )
        .await?;
    assert_eq!(rows.rows[0][0], id.sql());
    sql.run("COMMIT", Vec::new()).await?;
    let rows = read_rows(&node, "SELECT id FROM items").await?;
    assert_eq!(rows[0][0], id.sql());
    node.detach().await;
    Ok(())
    }).await
}

mod admission;
mod change_driven;
mod discovery;
mod mesh;

#[tokio::test]
async fn a_connection_write_commits_while_a_renewal_waits_for_the_replica() -> Result<(), Failure> {
    use crate::connection::{Call, ConnectionOptions, Registry, Reply, serve};
    tokio::task::LocalSet::new().run_until(async {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let node = enrolled(&root.path().join("a"), &hub, "a", None).await?;

        let connections = Registry::default();
        let options = ConnectionOptions {
            read_only: false,
            transaction_timeout: Some(Duration::from_secs(1)),
        };
        let writer = connections.get(connections.connect(node.clone(), options).await?)?;
        let execute = |sql: &str, params: Vec<SqlValue>| {
            let call = Call::Execute { statement: 1, sql: sql.into(), params };
            serve(writer.clone(), call)
        };
        execute("BEGIN IMMEDIATE TRANSACTION", Vec::new()).await?;
        let Reply::Page(_) = execute("SELECT count(*) FROM items", Vec::new()).await? else {
            return Err("no count".into());
        };
        let renewal = node.renew(None, false, None, false);
        tokio::pin!(renewal);
        tokio::select! {
            biased;
            renewed = &mut renewal => return Err(format!("renewal did not wait: {renewed:?}").into()),
            () = std::future::ready(()) => {}
        }
        assert!(node.settings.try_lock().is_err(), "the renewal holds the settings");
        let write = async {
            execute("INSERT INTO items(key,title) VALUES('k','Milk')", Vec::new()).await?;
            execute("COMMIT", Vec::new()).await
        };
        let (renewed, written) = tokio::join!(renewal, write);
        written?;
        renewed?;
        node.detach().await;
        Ok(())
    }).await
}

#[tokio::test]
async fn the_write_lease_times_out_and_aborts_until_acknowledged() -> Result<(), Failure> {
    use crate::connection::{Call, ConnectionOptions, Registry, Reply, serve};
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let store: Arc<dyn crate::SecretStore> = Arc::new(MemoryKeys::default());
            let settings = Settings::create_owned(
                &Schema::parse(SCHEMA)?,
                &store,
                crate::enrollment::DEFAULT_TTL,
            )?;
            let vault = settings.vault(&store);
            let transport = Arc::new(Hub::default())
                .connector("a")
                .start(true, Settings::route_secret(&vault)?)
                .await?;
            let clock = rocky_secure::ManualLeaseClock::default();
            let node = node_on(
                root.path(),
                settings,
                vault,
                transport,
                &clock,
                crate::RoutineSealing::default(),
            )
            .await?;
            let timeout = Duration::from_millis(200);
            let connections = Registry::default();
            let writer = connections.get(
                connections
                    .connect(
                        node.clone(),
                        ConnectionOptions {
                            read_only: false,
                            transaction_timeout: Some(timeout),
                        },
                    )
                    .await?,
            )?;
            let execute_with = |sql: &str, params: Vec<SqlValue>| {
                let call = Call::Execute {
                    statement: 1,
                    sql: sql.into(),
                    params,
                };
                serve(writer.clone(), call)
            };
            let execute = |sql: &str| execute_with(sql, Vec::new());
            let in_transaction = || async {
                match serve(writer.clone(), Call::InTransaction).await? {
                    Reply::Flag(flag) => Ok::<_, Failure>(flag),
                    _ => Err("in-transaction answers with a flag".into()),
                }
            };
            let count = || async {
                match execute("SELECT count(*) FROM items").await? {
                    Reply::Page(page) => Ok::<_, Failure>(page.rows[0][0].clone()),
                    _ => Err("a count answers with a page".into()),
                }
            };
            execute("BEGIN IMMEDIATE TRANSACTION").await?;
            let Reply::Page(_) = execute("SELECT count(*) FROM items").await? else {
                return Err("no count".into());
            };
            execute_with(
                "INSERT INTO items(key,title) VALUES('k','held')",
                Vec::new(),
            )
            .await?;
            clock.advance(timeout - Duration::from_millis(1));
            assert_eq!(
                count().await?,
                SqlValue::Integer(1),
                "the lease holds until its clock reaches the timeout"
            );
            clock.advance(Duration::from_millis(1));
            let Err(error) = execute("SELECT count(*) FROM items").await else {
                return Err("a statement after the lease clock passed the timeout ran".into());
            };
            assert_eq!(error.kind(), &crate::ErrorKind::TimedOut, "{error}");
            assert!(
                error.to_string().contains("TRANSACTION_TIMEOUT"),
                "the lease ends on its own and the error names the timeout: {error}"
            );
            assert!(
                in_transaction().await?,
                "a timed-out lease stays a transaction for the driver until it rolls back"
            );
            execute("ROLLBACK TRANSACTION").await?;
            assert!(!in_transaction().await?);
            assert_eq!(count().await?, SqlValue::Integer(0));
            node.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_second_write_gets_busy_once_the_transaction_timeout_passes() -> Result<(), Failure> {
    use crate::connection::{Call, ConnectionOptions, Registry, Reply, serve};
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let store: Arc<dyn crate::SecretStore> = Arc::new(MemoryKeys::default());
            let settings = Settings::create_owned(
                &Schema::parse(SCHEMA)?,
                &store,
                crate::enrollment::DEFAULT_TTL,
            )?;
            let vault = settings.vault(&store);
            let transport = Arc::new(Hub::default())
                .connector("a")
                .start(true, Settings::route_secret(&vault)?)
                .await?;
            let clock = rocky_secure::ManualLeaseClock::default();
            let node = node_on(
                root.path(),
                settings,
                vault,
                transport,
                &clock,
                crate::RoutineSealing::default(),
            )
            .await?;
            let held_for = crate::TRANSACTION_TIMEOUT * 12;
            let connections = Registry::default();
            let mut writers = Vec::new();
            for transaction_timeout in [Some(held_for), None] {
                let options = ConnectionOptions {
                    read_only: false,
                    transaction_timeout,
                };
                let id = connections.connect(node.clone(), options).await?;
                writers.push(connections.get(id)?);
            }
            let [holder, waiter] = <[_; 2]>::try_from(writers).map_err(|_| "two writers")?;
            let execute = |writer: &Arc<_>, sql: &str| {
                serve(
                    Arc::clone(writer),
                    Call::Execute {
                        statement: 1,
                        sql: sql.into(),
                        params: Vec::new(),
                    },
                )
            };
            execute(&holder, "BEGIN IMMEDIATE TRANSACTION").await?;
            execute(&holder, "INSERT INTO items(key,title) VALUES('k','held')").await?;
            let waiting = tokio::task::spawn_local({
                let waiter = waiter.clone();
                async move {
                    execute(&waiter, "BEGIN IMMEDIATE TRANSACTION").await?;
                    execute(&waiter, "INSERT INTO items(key,title) VALUES('w','waited')").await
                }
            });
            let mut advanced = Duration::ZERO;
            while !waiting.is_finished() && advanced < held_for - crate::TRANSACTION_TIMEOUT {
                clock.advance(crate::TRANSACTION_TIMEOUT);
                advanced += crate::TRANSACTION_TIMEOUT;
                for _ in 0..64 {
                    tokio::task::yield_now().await;
                }
            }
            let Err(error) = waiting.await? else {
                return Err("a second write ran beside the open one".into());
            };
            assert_eq!(error.kind(), &crate::ErrorKind::Busy, "{error}");
            assert!(
                error.to_string().contains("TRANSACTION_TIMEOUT"),
                "the busy error names the timeout it waited for: {error}"
            );
            assert!(
                matches!(
                    serve(waiter.clone(), Call::InTransaction).await?,
                    Reply::Flag(false)
                ),
                "a write that never got the database holds no transaction"
            );
            execute(&holder, "COMMIT TRANSACTION").await?;
            execute(&waiter, "BEGIN IMMEDIATE TRANSACTION").await?;
            execute(
                &waiter,
                "INSERT INTO items(key,title) VALUES('w','retried')",
            )
            .await?;
            execute(&waiter, "COMMIT TRANSACTION").await?;
            let Reply::Page(page) = execute(&holder, "SELECT count(*) FROM items").await? else {
                return Err("a count answers with a page".into());
            };
            assert_eq!(page.rows[0][0], SqlValue::Integer(2));
            node.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_read_preempted_before_its_first_page_reopens_but_a_read_transaction_does_not()
-> Result<(), Failure> {
    use crate::connection::{
        Call, ConnectionOptions, REOPENS_OF_A_PREEMPTED_READ, Registry, Reply, serve,
    };
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let node = enrolled(root.path(), &Arc::new(Hub::default()), "a", None).await?;
            add(&node, 1).await?;
            let connections = Registry::default();
            let query =
                || connections.query_once(node.clone(), "SELECT key FROM items".into(), Vec::new());
            let busy = |error: Failure| {
                let error = crate::Error::from_failure(&error);
                assert_eq!(error.kind(), &crate::ErrorKind::Busy, "{error}");
                assert!(error.retryable(), "{error}");
                assert!(error.to_string().contains("Preempted"), "{error}");
            };

            node.replica
                .preempt_reader_opens(REOPENS_OF_A_PREEMPTED_READ)
                .await;
            let (page, _) = query().await?;
            assert_eq!(
                page.rows,
                vec![vec![SqlValue::Text("1".into())]],
                "a read that delivered no row yet reopens on a fresh snapshot"
            );

            node.replica
                .preempt_reader_opens(REOPENS_OF_A_PREEMPTED_READ + 1)
                .await;
            busy(
                query()
                    .await
                    .err()
                    .ok_or("a read preempted on every reopen succeeded")?,
            );
            query().await?;

            let reader = connections.get(
                connections
                    .connect(
                        node.clone(),
                        ConnectionOptions {
                            read_only: true,
                            transaction_timeout: None,
                        },
                    )
                    .await?,
            )?;
            let execute = |sql: &str| {
                serve(
                    reader.clone(),
                    Call::Execute {
                        statement: 1,
                        sql: sql.into(),
                        params: Vec::new(),
                    },
                )
            };
            execute("BEGIN").await?;
            node.replica.preempt_reader_opens(1).await;
            let Err(error) = execute("SELECT key FROM items").await else {
                return Err("a read transaction replaced its preempted snapshot".into());
            };
            assert_eq!(error.kind(), &crate::ErrorKind::Busy, "{error}");
            assert!(error.retryable(), "{error}");
            let Reply::Page(_) = execute("ROLLBACK").await? else {
                return Err("a rollback answers with a page".into());
            };
            node.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_peer_importing_a_scope_is_not_fed_its_history() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            add(&a, 1).await?;
            let scopes = a.app_scopes();
            b.replica
                .set_importing(scopes.iter().copied().collect())
                .await;
            let (mut session, mut answering) = link_sessions(&a, &b).await?;
            let server = b.clone();
            let serving = async move {
                let deliveries = delivery::Port {
                    node: &server,
                    serving: true,
                };
                answering
                    .serve_all(&server.replica, &deliveries, None)
                    .await
            };
            let exchanging = async {
                let exchange = session.changed_scopes(&a.replica, &scopes).await?;
                session.close().await?;
                Ok::<_, Failure>(exchange)
            };
            let (served, exchange) = tokio::join!(serving, exchanging);
            served?;
            let exchange = exchange?;
            assert_eq!(exchange.importing, scopes);
            assert!(exchange.changed.is_empty());
            b.replica
                .set_importing(std::collections::BTreeSet::new())
                .await;
            let (mut session, mut answering) = link_sessions(&a, &b).await?;
            let server = b.clone();
            let serving = async move {
                let deliveries = delivery::Port {
                    node: &server,
                    serving: true,
                };
                answering
                    .serve_all(&server.replica, &deliveries, None)
                    .await
            };
            let exchanging = async {
                let exchange = session.changed_scopes(&a.replica, &scopes).await?;
                session.close().await?;
                Ok::<_, Failure>(exchange)
            };
            let (served, exchange) = tokio::join!(serving, exchanging);
            served?;
            assert_eq!(exchange?.changed, scopes);
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_issuer_whose_registry_waits_on_a_key_still_admits_the_link_that_brings_it()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let issuer = enrolled(&root.path().join("issuer"), &hub, "issuer", None).await?;
            let member = enrolled(
                &root.path().join("member"),
                &hub,
                "member",
                Some((&issuer, crate::Access::Full)),
            )
            .await?;
            assert!(
                !issuer.settings.lock().await.renews_from_issuer(),
                "the only issuer rotates on its own, so it reads its registry at every link"
            );
            issuer.registry_awaits_key.store(true, Ordering::SeqCst);
            let report = member.sync_once().await?;
            assert_eq!(
                report.reconciled(),
                1,
                "the issuer admits the member while its registry waits on a key: {report}"
            );
            issuer.registry_awaits_key.store(false, Ordering::SeqCst);
            issuer.detach().await;
            member.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_joiner_resumes_a_replaced_replayed_checkpoint_on_a_new_session() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            a.follow_main().await?;
            for handle in 1..=64 {
                add(&a, handle).await?;
            }
            let domain = a.domain().scope;
            let scope = a.app_scopes()[0];
            a.seal_followed(domain).await?;
            a.compact_tips(0).await?;
            add(&a, 65).await?;
            a.seal_followed(domain).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            b.replica
                .receive_tip_statements(&a.replica.tip_statements(None, 32).await?)
                .await?;
            b.replica.follow_bookmark(domain, "main").await?;
            drop(link_sessions(&b, &a).await?);
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let credentials = b.settings.lock().await.credentials.clone();
            let signed = a
                .replica
                .checkpoint_offer(peer, &credentials, scope)
                .await?
                .ok_or("the server offers the first checkpoint")?;
            let checkpoint = signed.id()?;
            b.replica.begin_rebootstrap(signed).await?;
            let page = a
                .replica
                .checkpoint_page(peer, &credentials, scope, checkpoint, None, 4096)
                .await?;
            let cursor = page
                .next
                .ok_or("the replayed checkpoint has another page")?;
            b.replica.stage_checkpoint_page(page).await?;

            a.replica
                .set_retention_policy(
                    scope,
                    rocky_secure::RetentionPolicy {
                        copies: 0,
                        ..Default::default()
                    },
                )
                .await?;
            a.replica.let_own_entries_go_with_their_base().await;
            a.compact_tips(0).await?;
            let latest = a.replica.checkpoint(scope).await?.id()?;
            assert_ne!(latest, checkpoint);
            assert!(
                !a.replica
                    .checkpoint_status(scope)
                    .await?
                    .pruned_prefix
                    .is_empty()
            );
            assert_eq!(
                b.replica.rebootstrap_progress(scope).await?,
                Some((checkpoint, Some(cursor), false))
            );

            let issuer = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let contact = b
                .settings
                .lock()
                .await
                .targets()
                .into_iter()
                .find(|(peer, _)| *peer == issuer)
                .ok_or("owner contact")?
                .1;
            let transport = change_driven::transport(&b).await?;
            let link = b.request_link(&*transport, issuer, &contact, false).await?;
            let mut client = link.open().await?;
            let report = client
                .bootstrap_scope(&b.replica, scope, rocky_secure::MAX_SECURE_FRAME / 2)
                .await?
                .ok_or("the resumed checkpoint completed")?;
            client.close().await?;
            assert_eq!(
                report
                    .rebootstrap
                    .ok_or("the checkpoint was installed")?
                    .checkpoint,
                checkpoint
            );
            assert!(report.catch_up.behind && report.catch_up.exhausted);
            assert!(b.replica.rebootstrap_progress(scope).await?.is_none());
            b.reconcile(&*transport, issuer, &contact, true).await?;
            assert_eq!(b.replica.checkpoint(scope).await?.id()?, latest);
            assert_eq!(
                read_rows(&b, "SELECT count(*) FROM items").await?,
                vec![vec![SqlValue::Integer(65)]]
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_checkpoint_page_whose_source_changes_while_served_leaves_the_import_owed()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            a.follow_main().await?;
            for handle in 1..=64 {
                add(&a, handle).await?;
            }
            a.seal_followed(a.domain().scope).await?;
            a.compact_tips(0).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            let issuer = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let contact = b
                .settings
                .lock()
                .await
                .targets()
                .into_iter()
                .find(|(peer, _)| *peer == issuer)
                .ok_or("contact")?
                .1;
            let transport = change_driven::transport(&b).await?;
            let scope = a.app_scopes()[0];
            let mut changed = a
                .replica
                .change_checkpoint_source_during_next_export()
                .await;
            let interrupted = b.reconcile(&*transport, issuer, &contact, true).await?;
            assert!(
                changed.try_recv().is_ok(),
                "the issuer never served a page whose source changed"
            );
            assert!(
                !interrupted.transfer.denied.contains(&scope),
                "a changed page source refused the scope: {:?}",
                interrupted.transfer
            );
            assert_eq!(
                interrupted.work,
                PeerWork::Owed,
                "nothing retries an import whose page source changed: {:?}",
                interrupted.transfer
            );
            b.reconcile(&*transport, issuer, &contact, true).await?;
            let rows = read_rows(&b, "SELECT count(*) FROM items").await?;
            assert_eq!(rows, vec![vec![SqlValue::Integer(64)]]);
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn a_scope_that_exhausts_its_session_budget_continues_without_failure_or_backoff()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            let issuer = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let transport = change_driven::transport(&b).await?;
            b.sync(&*transport).await?;
            for handle in 1..=4 {
                add(&a, handle).await?;
            }
            let below_one_row_page = 64 * 1024;
            let service = b.current().ok_or("service")?;
            *service
                .live
                .session_bytes
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(below_one_row_page);
            for _ in 0..2 {
                let (report, retry) = b.sync(&*transport).await?;
                assert!(
                    retry,
                    "an unfinished scope schedules no follow-up: {report}"
                );
                assert_eq!(completed_peers(&report), 1, "{report}");
                assert_eq!(report["peers"][0]["retry_pending"], true, "{report}");
                assert!(
                    b.sync_failures
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .is_empty(),
                    "an exhausted session budget counts as a failed scope"
                );
                let due = b
                    .retries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&issuer)
                    .and_then(|state| state.retry.deadline());
                assert!(
                    due.is_none_or(|due| {
                        due <= rocky_platform::time::Instant::now() + Duration::from_secs(1)
                    }),
                    "an exhausted session budget grows the failure backoff"
                );
            }
            *service
                .live
                .session_bytes
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
            b.sync(&*transport).await?;
            assert_eq!(
                read_rows(&b, "SELECT count(*) FROM items").await?,
                vec![vec![SqlValue::Integer(4)]]
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

fn completed_peers(report: &Value) -> usize {
    serde_json::from_value::<crate::SyncReport>(report.clone())
        .expect("a native sync report")
        .reconciled()
}

pub(super) fn small_directory() -> std::io::Result<crate::test_directory::Directory> {
    crate::test_directory::small()
}
