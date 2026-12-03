use super::*;

async fn owned(
    root: &std::path::Path,
    hub: &Arc<Hub>,
    schema: &Schema,
) -> Result<(Arc<Node>, Arc<crate::RootKey>), Failure> {
    std::fs::create_dir_all(root)?;
    let store: Arc<dyn crate::SecretStore> = Arc::new(MemoryKeys::default());
    let key = Arc::new(crate::RootKey::generate());
    let settings = Settings::create(
        schema,
        &store,
        crate::enrollment::DEFAULT_TTL,
        Arc::new(key.identity()),
        &*key,
    )?;
    settings.save(&root.join("rocky.sqlite")).await?;
    let vault = settings.vault(&store);
    let transport = hub
        .connector("owner")
        .start(true, Settings::route_secret(&vault)?)
        .await?;
    Ok((node(root, settings, vault, transport).await?, key))
}

async fn promote(owner: &Node, key: &Arc<crate::RootKey>, member: &Node) -> Result<(), Failure> {
    let person = member.me().await?.person;
    let signer: Arc<dyn crate::IdentityProvider> = key.clone();
    owner
        .make_admin(
            person,
            &Root::lent(Some(crate::identities::Loan::untracked(signer))),
        )
        .await?;
    member.renew_now().await?;
    assert!(member.lists_checkpoints().await);
    assert!(member.replica.lists_checkpoints().await);
    Ok(())
}

async fn contact_of(node: &Node, peer: &Node) -> Result<(PublicKey, Contact), Failure> {
    let key = PrivateKey::from_bytes(&peer.vault.get("node")?).public_key();
    let contact = node
        .settings
        .lock()
        .await
        .targets()
        .into_iter()
        .find(|(known, _)| *known == key)
        .ok_or("contact")?
        .1;
    Ok((key, contact))
}

async fn exchange(node: &Node, peer: (PublicKey, &Contact)) -> Result<(), Failure> {
    let transport = node.current().ok_or("service")?.transport.clone();
    node.reconcile(&*transport, peer.0, peer.1, false).await?;
    Ok(())
}

async fn joined(node: &Node, owner: &Node) -> Result<(), Failure> {
    node.replica
        .receive_tip_statements(&owner.replica.tip_statements(None, 32).await?)
        .await?;
    node.replica
        .follow_bookmark(owner.domain().scope, "main")
        .await?;
    Ok(())
}

async fn count(node: &Node, table: &str) -> Result<Vec<Vec<SqlValue>>, Failure> {
    read_rows(node, &format!("SELECT count(*) FROM {table}")).await
}

fn unlisted(blockers: &[rocky_core::Blocker]) -> Vec<(crate::CheckpointId, rocky_core::ClearsBy)> {
    blockers
        .iter()
        .filter_map(|blocker| match &blocker.kind {
            rocky_core::BlockerKind::UnlistedCheckpoint { checkpoint, .. } => {
                Some((*checkpoint, blocker.clears_by.clone()))
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn an_admin_offline_while_a_worker_compacted_catches_up_by_frames_and_stays_readable()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let schema = Schema::parse(SCHEMA)?;
            let (a, key) = owned(&root.path().join("a"), &hub, &schema).await?;
            a.follow_main().await?;
            add(&a, 1).await?;
            let full = || Some((&a, crate::Access::Full));
            let admin = enrolled(&root.path().join("admin"), &hub, "admin", full()).await?;
            let worker = enrolled(&root.path().join("worker"), &hub, "worker", full()).await?;
            promote(&a, &key, &admin).await?;
            for node in [&admin, &worker] {
                joined(node, &a).await?;
                let (peer, contact) = contact_of(node, &a).await?;
                exchange(node, (peer, &contact)).await?;
            }
            assert_eq!(
                count(&admin, "items").await?,
                vec![vec![SqlValue::Integer(1)]]
            );
            for handle in 2..=80 {
                add(&a, handle).await?;
            }
            a.seal_followed(a.domain().scope).await?;
            let (peer, contact) = contact_of(&worker, &a).await?;
            exchange(&worker, (peer, &contact)).await?;
            worker.compact_tips(0).await?;
            let scope = a.app_scopes()[0];
            let checkpoint = worker
                .replica
                .checkpoint_status(scope)
                .await?
                .checkpoint
                .ok_or("the worker compacted")?;
            assert!(
                a.replica
                    .tip_graph(a.domain().scope)
                    .await?
                    .checkpoints_at(checkpoint.statement.seal.ok_or("seal")?)?
                    .is_empty(),
                "no one lists the worker's checkpoint"
            );
            joined(&admin, &a).await?;
            let (peer, contact) = contact_of(&a, &worker).await?;
            exchange(&admin, (peer, &contact)).await?;
            assert_eq!(
                count(&admin, "items").await?,
                vec![vec![SqlValue::Integer(80)]]
            );
            assert_eq!(unlisted(&admin.blockers().await?), vec![]);
            assert!(
                admin
                    .replica
                    .checkpoint_status(scope)
                    .await?
                    .checkpoint
                    .is_none(),
                "the admin restores nothing unlisted"
            );
            for node in [&a, &admin, &worker] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

struct Behind {
    _root: tempfile::TempDir,
    a: Arc<Node>,
    admin: Arc<Node>,
    worker: Arc<Node>,
    scope: ResourceScope,
    to_worker: (PublicKey, Contact),
}

impl Behind {
    async fn new() -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let schema = Schema::parse(SCHEMA)?;
        let (a, key) = owned(&root.path().join("a"), &hub, &schema).await?;
        let scope = a.app_scopes()[0];
        a.follow_main().await?;
        add(&a, 1).await?;
        let full = || Some((&a, crate::Access::Full));
        let admin = enrolled(&root.path().join("admin"), &hub, "admin", full()).await?;
        let worker = enrolled(&root.path().join("worker"), &hub, "worker", full()).await?;
        promote(&a, &key, &admin).await?;
        for node in [&admin, &worker] {
            joined(node, &a).await?;
            let (owner, contact) = contact_of(node, &a).await?;
            exchange(node, (owner, &contact)).await?;
        }
        for handle in 2..=5 {
            add(&a, handle).await?;
        }
        a.seal_followed(a.domain().scope).await?;
        let (owner, contact) = contact_of(&worker, &a).await?;
        exchange(&worker, (owner, &contact)).await?;
        worker.compact_tips(0).await?;
        let to_worker = contact_of(&a, &worker).await?;
        exchange(&a, (to_worker.0, &to_worker.1)).await?;
        worker
            .replica
            .set_retention_policy(
                scope,
                rocky_secure::RetentionPolicy {
                    required: [rocky_credentials::PeerId::of(owner)].into(),
                    behind: Default::default(),
                    copies: 1,
                    window: 0,
                },
            )
            .await?;
        let pruned = worker.replica.prune(scope).await?;
        assert!(pruned.pruned > 0, "{:?}", pruned.blocked);
        joined(&admin, &a).await?;
        Ok(Self {
            _root: root,
            a,
            admin,
            worker,
            scope,
            to_worker,
        })
    }
    async fn sync_admin(&self) -> Result<(), Failure> {
        exchange(&self.admin, (self.to_worker.0, &self.to_worker.1)).await
    }
    async fn waiting(&self) -> Result<crate::CheckpointId, Failure> {
        let waiting = unlisted(&self.admin.blockers().await?);
        let [(checkpoint, clears_by)] = waiting.as_slice() else {
            return Err(format!("{waiting:?}").into());
        };
        assert_eq!(*clears_by, rocky_core::ClearsBy::Application);
        assert!(count(&self.admin, "items").await.is_err());
        Ok(*checkpoint)
    }
    async fn detach(&self) {
        for node in [&self.a, &self.admin, &self.worker] {
            node.detach().await;
        }
    }
}

#[tokio::test]
async fn an_admin_behind_a_pruned_worker_approves_the_checkpoint_its_blocker_names_and_recovers()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let behind = Behind::new().await?;
            behind.sync_admin().await?;
            let checkpoint = behind.waiting().await?;
            let admin = &behind.admin;
            assert!(
                admin
                    .approve_checkpoint("00".repeat(32).parse()?)
                    .await
                    .is_err()
            );
            admin
                .approve_checkpoint(checkpoint.to_string().to_uppercase().parse()?)
                .await?;
            behind.sync_admin().await?;
            assert_eq!(unlisted(&admin.blockers().await?), vec![]);
            assert_eq!(
                count(admin, "items").await?,
                vec![vec![SqlValue::Integer(5)]]
            );
            behind.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_held_back_import_lets_an_admin_s_bootstrap_finish_without_counting_a_failure()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let behind = Behind::new().await?;
            behind
                .admin
                .bootstrap_intent
                .add_scopes(&behind.admin.app_scopes())
                .await?;
            behind.sync_admin().await?;
            let checkpoint = behind.waiting().await?;
            assert!(!behind.admin.bootstrap_intent.exists().await);
            assert_eq!(
                behind
                    .admin
                    .replica
                    .import_failures(behind.scope, checkpoint.into())
                    .await?,
                0
            );
            behind.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_admin_s_replica_lists_checkpoints_from_the_moment_it_opens() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let schema = Schema::parse(SCHEMA)?;
            let (a, key) = owned(&root.path().join("a"), &hub, &schema).await?;
            let full = || Some((&a, crate::Access::Full));
            let admin = enrolled(&root.path().join("admin"), &hub, "admin", full()).await?;
            let worker = enrolled(&root.path().join("worker"), &hub, "worker", full()).await?;
            promote(&a, &key, &admin).await?;
            for (index, (node, lists)) in [(&a, true), (&admin, true), (&worker, false)]
                .into_iter()
                .enumerate()
            {
                let config = node
                    .settings
                    .lock()
                    .await
                    .open_config(&node.vault, &node.domain())?;
                let reopened = EncryptedReplica::open(
                    root.path().join(format!("reopened-{index}.sqlite")),
                    node.domain().app.clone(),
                    config,
                )
                .await?;
                assert_eq!(reopened.lists_checkpoints().await, lists);
                drop(reopened);
            }
            for node in [&a, &admin, &worker] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_admin_link_alone_lists_checkpoints_and_a_member_link_does_not() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let schema = Schema::parse(SCHEMA)?;
            let (a, key) = owned(&root.path().join("a"), &hub, &schema).await?;
            let full = || Some((&a, crate::Access::Full));
            let admin = enrolled(&root.path().join("admin"), &hub, "admin", full()).await?;
            let worker = enrolled(&root.path().join("worker"), &hub, "worker", full()).await?;
            promote(&a, &key, &admin).await?;
            let scope = a.domain().scope;
            let mut linked_only = admin.settings.lock().await.clone();
            linked_only.authority = None;
            let worker_settings = worker.settings.lock().await.clone();
            assert!(linked_only.lists_checkpoints(scope));
            assert!(!worker_settings.lists_checkpoints(scope));
            for node in [&a, &admin, &worker] {
                node.detach().await;
            }
            Ok(())
        })
        .await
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
async fn routine_sealing_and_compaction_keep_admin_and_member_retained_bytes_bounded()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let schema = Schema::parse(SCHEMA)?;
            let (a, key) = owned(&root.path().join("a"), &hub, &schema).await?;
            a.follow_main().await?;
            let full = || Some((&a, crate::Access::Full));
            let admin = enrolled(&root.path().join("admin"), &hub, "admin", full()).await?;
            let worker = enrolled(&root.path().join("worker"), &hub, "worker", full()).await?;
            promote(&a, &key, &admin).await?;
            for node in [&admin, &worker] {
                joined(node, &a).await?;
                let (peer, contact) = contact_of(node, &a).await?;
                exchange(node, (peer, &contact)).await?;
            }
            let domain = a.domain().scope;
            let scope = a.app_scopes()[0];
            let policy = rocky_secure::RetentionPolicy {
                required: Default::default(),
                behind: Default::default(),
                copies: 1,
                window: 0,
            };
            admin
                .replica
                .set_retention_policy(scope, policy.clone())
                .await?;
            worker.replica.set_retention_policy(scope, policy).await?;
            let batch = rocky_secure::ROUTINE_SEAL_TRANSACTIONS as i64;
            let rounds = 3_i64;
            let mut peak_before_compaction = 0_u64;
            for round in 0..rounds {
                for offset in 1..=batch {
                    let handle = round * batch + offset;
                    let result = add_numbered(&admin, handle).await;
                    assert!(
                        result.is_ok(),
                        "write {handle} must not fail with Busy or another error: {result:?}"
                    );
                }
                peak_before_compaction =
                    peak_before_compaction.max(admin.replica.retained_bytes().await?);
                let (peer, contact) = contact_of(&admin, &a).await?;
                exchange(&admin, (peer, &contact)).await?;
                assert!(admin.seal_routinely().await.is_none());
                admin.finalize_seals().await;
                assert!(admin.publish_for_members().await.is_none());
                let (peer, contact) = contact_of(&admin, &a).await?;
                exchange(&admin, (peer, &contact)).await?;
                let (peer, contact) = contact_of(&worker, &a).await?;
                exchange(&worker, (peer, &contact)).await?;
                worker.finalize_seals().await;
                worker.compact_tips(0).await?;
            }
            let admin_status = admin.replica.compaction_status(domain).await?;
            assert!(admin_status.compacted.is_some());
            assert!(admin_status.uncompacted.is_empty());
            let admin_retained = admin.replica.retained_bytes().await?;
            assert!(
                admin_retained < peak_before_compaction,
                "admin retained bytes ({admin_retained}) should shrink below pre-compaction peak ({peak_before_compaction})"
            );
            assert_eq!(
                count(&worker, "items").await?,
                vec![vec![SqlValue::Integer(rounds * batch)]]
            );
            let worker_retained = worker.replica.retained_bytes().await?;
            assert!(
                worker_retained < peak_before_compaction,
                "member retained bytes ({worker_retained}) should stay bounded below pre-compaction peak ({peak_before_compaction})"
            );
            for node in [&a, &admin, &worker] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_link_confirms_while_the_owner_s_lane_chains_seals_after_many_checkpoint_records()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let schema = Schema::parse(SCHEMA)?;
            let (a, key) = owned(&root.path().join("a"), &hub, &schema).await?;
            a.follow_main().await?;
            let scope = a.domain().scope;
            let rounds = 4_i64;
            let batch = 3_i64;
            for round in 0..rounds {
                for offset in 1..=batch {
                    add_numbered(&a, round * batch + offset).await?;
                }
                a.seal_followed(scope).await?;
                a.finalize_seals().await;
                a.compact_tips(0).await?;
            }
            let graph = a.replica.tip_graph(scope).await?;
            let mut recorded = std::collections::BTreeSet::new();
            for record in graph.checkpoints() {
                recorded.insert(record.id()?);
            }
            assert!(
                recorded.len() >= 2,
                "each compaction lists a checkpoint record: {}",
                recorded.len()
            );
            assert!(
                graph.seals().iter().any(|seal| seal
                    .link
                    .and_then(|link| link.previous)
                    .is_some_and(|previous| recorded.contains(&previous))),
                "a later seal chains after a checkpoint record in the owner's lane"
            );

            let bootstrap = a.enrollment_bootstrap().await?;
            let shipped = bootstrap.graph.checkpoints().len();
            assert!(
                shipped < recorded.len(),
                "the trailing checkpoint records stay out of the bootstrap: {shipped} of {}",
                recorded.len()
            );
            let owner = a.settings.lock().await.clone();
            bootstrap.verify(&owner)?;
            let mut cleared = bootstrap.clone();
            cleared.graph.checkpoints_mut().clear();
            assert!(
                cleared.verify(&owner).is_err(),
                "a seal chained after a checkpoint record needs that record to verify"
            );

            let contact = a.contact_info().await?.uri;
            let directory = root.path().join("linked");
            std::fs::create_dir_all(&directory)?;
            let path = directory.join("rocky.sqlite");
            let store: Arc<dyn crate::SecretStore> = Arc::new(MemoryKeys::default());
            let person: Arc<dyn crate::IdentityProvider> = Arc::new(key.identity());
            let prepared = Settings::prepare_identity(&path, &store, &person, &contact)?;
            let vault = prepared.vault.clone();
            let transport = hub
                .connector("linked")
                .start(false, Settings::route_secret(&vault)?)
                .await?;
            let asked = Settings::enroll_identity(
                &path,
                (prepared.intent, prepared.vault),
                person.clone(),
                &contact,
                &*transport,
                None,
            )
            .await;
            let awaiting = match asked {
                Ok(_) => return Err("the owner enrolled without a link code".into()),
                Err(error) => error
                    .downcast::<crate::self_enrollment::AwaitingLink>()
                    .map_err(|error| format!("expected a link challenge, found {error}"))?,
            };
            a.approve_link(awaiting.node, &awaiting.code)?;
            let prepared = Settings::prepare_identity(&path, &store, &person, &contact)?;
            let settings = Settings::enroll_identity(
                &path,
                (prepared.intent, prepared.vault),
                person,
                &contact,
                &*transport,
                Some(Arc::new(*awaiting)),
            )
            .await?;
            assert_eq!(
                settings
                    .bootstrap
                    .as_ref()
                    .map(|bootstrap| bootstrap.graph.checkpoints().len()),
                Some(shipped)
            );
            let linked = node(&directory, settings, vault, transport).await?;
            let (peer, contact) = contact_of(&linked, &a).await?;
            exchange(&linked, (peer, &contact)).await?;
            assert_eq!(
                count(&linked, "items").await?,
                vec![vec![SqlValue::Integer(rounds * batch)]]
            );
            for node in [&a, &linked] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
