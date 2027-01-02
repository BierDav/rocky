use super::*;

pub(super) async fn owned(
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

pub(super) async fn promote(
    owner: &Node,
    key: &Arc<crate::RootKey>,
    member: &Node,
) -> Result<(), Failure> {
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

pub(super) async fn contact_of(node: &Node, peer: &Node) -> Result<(PublicKey, Contact), Failure> {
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

pub(super) async fn exchange(node: &Node, peer: (PublicKey, &Contact)) -> Result<(), Failure> {
    let transport = node.current().ok_or("service")?.transport.clone();
    node.settings
        .lock()
        .await
        .peers
        .entry(peer.0)
        .or_insert_with(|| peer.1.clone());
    node.reconcile(&*transport, peer.0, peer.1, false).await?;
    Ok(())
}

pub(super) async fn joined(node: &Node, owner: &Node) -> Result<(), Failure> {
    node.replica
        .receive_tip_statements(&owner.replica.tip_statements(None, 32).await?)
        .await?;
    node.replica
        .follow_bookmark(owner.domain().scope, "main")
        .await?;
    Ok(())
}

pub(super) async fn count(node: &Node, table: &str) -> Result<Vec<Vec<SqlValue>>, Failure> {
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

enum AdminHistory {
    Finalized,
    Open,
    Missing,
}

async fn bootstrap_after_admin_removal(
    history: AdminHistory,
    continuations: u8,
) -> Result<(), Failure> {
    let open_write = matches!(history, AdminHistory::Open);
    let missing = matches!(history, AdminHistory::Missing);
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let schema = if continuations == 0 {
                Schema::parse(SCHEMA)?
            } else {
                let mut definition: Value = serde_json::from_str(SCHEMA)?;
                let mut tags = definition["tables"][0].clone();
                tags["name"] = json!("tags");
                definition["tables"]
                    .as_array_mut()
                    .ok_or("table list")?
                    .push(tags);
                Schema::parse(&definition.to_string())?
            };
            let (owner, key) = owned(&root.path().join("owner"), &hub, &schema).await?;
            owner.follow_main().await?;
            let domain = owner.domain().scope;
            let scope = owner
                .domain()
                .scopes()
                .find(|(name, _)| *name == "items")
                .ok_or("items scope")?
                .1;
            let full = || Some((&owner, crate::Access::Full));
            let admin =
                enrolled_schema(&root.path().join("admin"), &hub, "admin", full(), &schema).await?;
            let peer =
                enrolled_schema(&root.path().join("peer"), &hub, "peer", full(), &schema).await?;
            let device =
                enrolled_schema(&root.path().join("device"), &hub, "device", full(), &schema)
                    .await?;
            promote(&owner, &key, &admin).await?;
            joined(&admin, &owner).await?;
            let person = admin.me().await?.person;
            let (host, contact) = contact_of(&admin, &owner).await?;
            add(&admin, 1).await?;
            exchange(&admin, (host, &contact)).await?;
            owner.seal_followed(domain).await?;
            for n in 0..continuations {
                let sql = owner.sql_session(SqlOptions::default()).await?;
                sql.run("BEGIN", Vec::new()).await?;
                sql.run(
                    "INSERT INTO tags(key,title) VALUES(?,'other')",
                    vec![SqlValue::Text(n.to_string())],
                )
                .await?;
                sql.commit(commitment("rocky.sdk.mutation.v1", &[n + 10; 32]))
                    .await?;
                owner.seal_followed(domain).await?;
            }
            let seal = owner
                .replica
                .compaction_status(domain)
                .await?
                .finalized
                .ok_or("owner seal")?;
            if open_write {
                exchange(&admin, (host, &contact)).await?;
                add(&admin, 2).await?;
                exchange(&admin, (host, &contact)).await?;
            }
            for node in [&device, &peer] {
                joined(node, &owner).await?;
                let (host, contact) = contact_of(node, &owner).await?;
                exchange(node, (host, &contact)).await?;
                node.replica.finalize_path(domain).await?;
                assert_eq!(
                    node.replica.compaction_status(domain).await?.finalized,
                    Some(seal)
                );
                assert_eq!(
                    count(node, "items").await?,
                    vec![vec![SqlValue::Integer(if open_write { 2 } else { 1 })]]
                );
            }
            let mut peer_seal = seal;
            if missing {
                exchange(&admin, (host, &contact)).await?;
                add(&admin, 2).await?;
                exchange(&admin, (host, &contact)).await?;
                owner.seal_followed(domain).await?;
                let (host, contact) = contact_of(&peer, &owner).await?;
                exchange(&peer, (host, &contact)).await?;
                peer.replica.finalize_path(domain).await?;
                peer_seal = peer
                    .replica
                    .compaction_status(domain)
                    .await?
                    .finalized
                    .ok_or("second seal")?;
                assert_ne!(peer_seal, seal);
                joined(&device, &owner).await?;
                assert_eq!(
                    device.replica.followed_tip().await,
                    peer.replica.followed_tip().await
                );
                assert!(device.replica.wanted_seals(domain).await?.is_empty());
                assert_eq!(
                    count(&peer, "items").await?,
                    vec![vec![SqlValue::Integer(2)]]
                );
            }
            change_driven::targets(&device, std::slice::from_ref(&peer)).await?;
            let (remote, route) = contact_of(&device, &peer).await?;
            admin.detach().await;
            for member in ["peer", "device"] {
                hub.set_down("owner", member, true);
            }
            let signer: Arc<dyn crate::IdentityProvider> = key;
            owner
                .revoke_admin(
                    person,
                    crate::Removal::Departed,
                    &Root::lent(Some(crate::identities::Loan::untracked(signer))),
                )
                .await?;
            let revocations = owner.replica.revocations().await;
            owner.detach().await;
            for (node, expected_seal) in [(&device, seal), (&peer, peer_seal)] {
                node.replica.learn_revocations(&revocations).await?;
                assert!(node.replica.holds_revoked_frames(scope).await?);
                assert_eq!(
                    node.replica.holds_unfinalized_revoked_frames(scope).await?,
                    open_write
                );
                assert_eq!(
                    node.replica.compaction_status(domain).await?.finalized,
                    Some(expected_seal)
                );
                let status = node.replica.checkpoint_status(scope).await?;
                assert!(status.checkpoint.is_none() && status.pruned_prefix.is_empty());
                assert_eq!(
                    node.replica
                        .frontier(scope)
                        .await?
                        .logs
                        .iter()
                        .map(|log| log.applied)
                        .sum::<u64>(),
                    if open_write || expected_seal != seal {
                        2
                    } else {
                        1
                    }
                );
            }
            device.absorb_revocations(None).await?;
            assert!(device.bootstrap_intent.exists().await);
            if missing {
                let transport = change_driven::transport(&device).await?;
                let result = device.reconcile(&*transport, remote, &route, false).await;
                let report = device.peer_reconciliation(remote, &result, 0);
                result?;
                let outcome = report
                    .scopes
                    .iter()
                    .find(|entry| entry.scope == device.observed_scope(scope))
                    .ok_or("items outcome")?
                    .outcome
                    .clone();
                let pending = device.bootstrap_intent.exists().await;
                assert_eq!(
                    count(&device, "items").await?,
                    vec![vec![SqlValue::Integer(1)]]
                );
                if continuations > 0 {
                    exchange(&device, (remote, &route)).await?;
                    assert!(device.bootstrap_intent.exists().await);
                    assert_eq!(
                        count(&device, "items").await?,
                        vec![vec![SqlValue::Integer(1)]]
                    );
                }
                let vault = device.vault.clone();
                device.detach().await;
                device.replica.flush().await?;
                drop(device);
                peer.replica.compact(domain, 0).await?;
                let status = peer.replica.checkpoint_status(scope).await?;
                assert!(status.pruned_prefix.is_empty());
                assert_eq!(
                    status.checkpoint.and_then(|signed| signed.statement.seal),
                    Some(peer_seal)
                );
                let path = root.path().join("device");
                let settings = Settings::load(&path.join("rocky.sqlite"))?;
                let transport = hub
                    .connector("reopened")
                    .start(false, Settings::route_secret(&vault)?)
                    .await?;
                let reopened = node(&path, settings, vault, transport).await?;
                for _ in 0..2 {
                    exchange(&reopened, (remote, &route)).await?;
                }
                reopened.replica.finalize_path(domain).await?;
                let rows = count(&reopened, "items").await?;
                assert_eq!(
                    (pending, outcome, rows),
                    (
                        true,
                        crate::status::ScopeSyncOutcome::Interrupted,
                        vec![vec![SqlValue::Integer(2)]]
                    )
                );
                assert_eq!(
                    reopened.replica.compaction_status(domain).await?.finalized,
                    Some(peer_seal)
                );
                assert!(!reopened.bootstrap_intent.exists().await);
                reopened.detach().await;
                peer.detach().await;
                return Ok(());
            }
            exchange(&device, (remote, &route)).await?;
            assert_eq!(device.bootstrap_intent.exists().await, open_write);
            device.detach().await;
            peer.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_missing_finalized_write_keeps_the_removal_marker_until_a_worker_offers_its_base()
-> Result<(), Failure> {
    bootstrap_after_admin_removal(AdminHistory::Missing, 0).await
}

#[tokio::test]
async fn a_removed_admins_finalized_writes_do_not_keep_an_offerless_bootstrap_open()
-> Result<(), Failure> {
    bootstrap_after_admin_removal(AdminHistory::Finalized, 0).await
}

#[tokio::test]
async fn a_removed_admins_open_write_keeps_an_offerless_bootstrap_waiting() -> Result<(), Failure> {
    bootstrap_after_admin_removal(AdminHistory::Open, 0).await
}

#[tokio::test]
async fn removal_after_unrelated_continuations_preserves_the_marker_and_rows() -> Result<(), Failure>
{
    for history in [
        AdminHistory::Finalized,
        AdminHistory::Open,
        AdminHistory::Missing,
    ] {
        bootstrap_after_admin_removal(history, 6).await?;
    }
    Ok(())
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
    hub: Arc<Hub>,
    _root: tempfile::TempDir,
    a: Arc<Node>,
    admin: Arc<Node>,
    worker: Arc<Node>,
    scope: ResourceScope,
    to_worker: (PublicKey, Contact),
}

impl Behind {
    async fn new() -> Result<Self, Failure> {
        Self::with_rows(5).await
    }
    async fn with_rows(rows: u8) -> Result<Self, Failure> {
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
        for handle in 2..=rows {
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
            hub,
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

struct Relieved {
    _root: tempfile::TempDir,
    a: Arc<Node>,
    admin: Arc<Node>,
    worker: Arc<Node>,
}

const WRITES_BEFORE_THE_RELIEVED_SEAL: i64 = 80;
const PULLED_AS_FRAMES: usize = 32;

impl Relieved {
    async fn while_the_admin_misses(missed: i64) -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let schema = Schema::parse(SCHEMA)?;
        let (a, key) = owned(&root.path().join("a"), &hub, &schema).await?;
        a.follow_main().await?;
        let full = || Some((&a, crate::Access::Full));
        let admin = enrolled(&root.path().join("admin"), &hub, "admin", full()).await?;
        let worker = enrolled(&root.path().join("worker"), &hub, "worker", full()).await?;
        promote(&a, &key, &admin).await?;
        for handle in 1..=WRITES_BEFORE_THE_RELIEVED_SEAL - missed {
            add_numbered(&a, handle).await?;
        }
        for node in [&admin, &worker] {
            joined(node, &a).await?;
            let (peer, contact) = contact_of(node, &a).await?;
            exchange(node, (peer, &contact)).await?;
        }
        let (peer, contact) = contact_of(&worker, &a).await?;
        let while_admin_is_away: Vec<_> = (WRITES_BEFORE_THE_RELIEVED_SEAL - missed + 1
            ..=WRITES_BEFORE_THE_RELIEVED_SEAL)
            .collect();
        for batch in while_admin_is_away.chunks(PULLED_AS_FRAMES) {
            for handle in batch {
                add_numbered(&a, *handle).await?;
            }
            exchange(&worker, (peer, &contact)).await?;
        }
        a.seal_for_members(tips::SealMode::AllowEmpty).await?;
        exchange(&worker, (peer, &contact)).await?;
        worker.finalize_seals().await;
        let settings = worker.settings_snapshot().await;
        crate::database::retain(&worker.replica, &settings, &worker.domain()).await?;
        drop(settings);
        let usage = worker.replica.retention_usage().await?;
        let limits = worker.replica.retention_limits().await;
        worker
            .replica
            .set_retention_limits(rocky_secure::RetentionLimits {
                hard_bytes: usize::try_from(usage.budgeted_bytes)?,
                ..limits
            })
            .await?;
        worker.recover_locally().await?;
        assert!(worker.replica.retention_usage().await?.budgeted_bytes * 2 < usage.budgeted_bytes);
        let (peer, contact) = contact_of(&a, &worker).await?;
        exchange(&admin, (peer, &contact)).await?;
        Ok(Self {
            _root: root,
            a,
            admin,
            worker,
        })
    }
    async fn admin_holds_every_row(&self) -> Result<(), Failure> {
        assert_eq!(unlisted(&self.admin.blockers().await?), vec![]);
        assert_eq!(
            count(&self.admin, "items").await?,
            vec![vec![SqlValue::Integer(WRITES_BEFORE_THE_RELIEVED_SEAL)]]
        );
        Ok(())
    }
    async fn detach(&self) {
        for node in [&self.a, &self.admin, &self.worker] {
            node.detach().await;
        }
    }
}

#[tokio::test]
async fn an_admin_catches_up_from_a_relieved_worker_by_the_frames_relief_kept()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let relieved = Relieved::while_the_admin_misses(8).await?;
            relieved.admin_holds_every_row().await?;
            relieved.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_admin_missing_more_than_a_relieved_worker_kept_recovers_at_another_admin_unapproved()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let relieved = Relieved::while_the_admin_misses(70).await?;
            let waiting = unlisted(&relieved.admin.blockers().await?);
            assert_eq!(
                waiting.len(),
                1,
                "the worker's checkpoint waits for an approval: {waiting:?}"
            );
            let (peer, contact) = contact_of(&relieved.admin, &relieved.a).await?;
            exchange(&relieved.admin, (peer, &contact)).await?;
            relieved.admin_holds_every_row().await?;
            relieved.detach().await;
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
            admin.stays_in_contact.store(true, Ordering::SeqCst);
            let batch = crate::RoutineSealing::DEFAULT_TRANSACTIONS.get() as i64;
            change_driven::targets(&worker, std::slice::from_ref(&admin)).await?;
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
                let (peer, contact) = contact_of(&worker, &admin).await?;
                exchange(&worker, (peer, &contact)).await?;
                admin.compact_tips(0).await?;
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
async fn member_compaction_defers_listing_when_the_device_expires_after_commit()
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
            promote(&a, &key, &admin).await?;
            joined(&admin, &a).await?;
            let domain = a.domain().scope;
            for handle in 1..=crate::RoutineSealing::DEFAULT_TRANSACTIONS.get() as i64 {
                add_numbered(&admin, handle).await?;
            }
            let (peer, contact) = contact_of(&admin, &a).await?;
            exchange(&admin, (peer, &contact)).await?;
            admin.stays_in_contact.store(true, Ordering::SeqCst);
            assert!(admin.seal_routinely().await.is_none());
            admin.finalize_seals().await;
            let before = admin.replica.compaction_status(domain).await?;
            assert!(
                !before.uncompacted.is_empty(),
                "a finalized seal waits for member compaction: {before:?}"
            );
            let activity = admin.activity.after(0).token;
            let expiry_skew = admin.settings.lock().await.expires().saturating_sub(now()?);

            admin
                .replica
                .after_compaction_published(move || {
                    rocky_secure::skew_clock(expiry_skew);
                })
                .await;
            let skipped = admin.publish_for_members().await;
            let repeated = admin.publish_for_members().await;
            let expired_mid_run = rocky_secure::skew_clock(0);

            assert_eq!(
                expired_mid_run, expiry_skew,
                "the device expired after the member compaction committed"
            );
            assert!(skipped.is_none(), "{skipped:?}");
            assert!(repeated.is_none(), "{repeated:?}");
            let after = admin.replica.compaction_status(domain).await?;
            assert_eq!(after.compacted, before.finalized);
            let failures: Vec<_> = admin
                .activity
                .after(activity)
                .events
                .into_iter()
                .filter(|event| {
                    matches!(
                        event.detail,
                        crate::activity::ActivityKind::MemberSealFailed { .. }
                    )
                })
                .collect();
            assert!(
                failures.is_empty(),
                "member maintenance reported a failure after compaction committed: {failures:?}"
            );
            assert!(!admin.replica.unlisted_checkpoints(domain).await?.is_empty());
            admin.list_checkpoints(domain).await?;
            assert!(admin.replica.unlisted_checkpoints(domain).await?.is_empty());
            for node in [&a, &admin] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_reopened_admin_can_approve_the_resumed_worker_checkpoint() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut behind = Behind::with_rows(64).await?;
            behind.sync_admin().await?;
            let checkpoint = behind.waiting().await?;
            let scope = behind.scope;
            let admin = &behind.admin;
            let key = PrivateKey::from_bytes(&admin.vault.get("node")?).public_key();
            let credentials = admin.settings.lock().await.credentials.clone();
            let worker = &behind.worker.replica;
            let signed = worker
                .checkpoint_offer(key, &credentials, scope)
                .await?
                .ok_or("worker checkpoint")?;
            let id = signed.id()?;
            assert_eq!(checkpoint, crate::CheckpointId::from(id));
            admin.approve_checkpoint(checkpoint).await?;
            admin.replica.begin_rebootstrap(signed).await?;
            let page = worker
                .checkpoint_page(key, &credentials, scope, id, None, 4096)
                .await?;
            assert!(page.next.is_some());
            admin.replica.stage_checkpoint_page(page).await?;
            let rows = admin.replica.imported_rows(scope, id).await?;
            assert!(rows > 0);
            let vault = admin.vault.clone();
            admin.detach().await;
            admin.replica.flush().await?;
            drop(behind.admin);
            let path = behind._root.path().join("admin");
            let settings = Settings::load(&path.join("rocky.sqlite"))?;
            let hub = behind.hub.clone();
            let transport = hub
                .connector("reopened")
                .start(false, Settings::route_secret(&vault)?)
                .await?;
            behind.admin = node(&path, settings, vault, transport).await?;
            assert_eq!(behind.admin.replica.imported_rows(scope, id).await?, rows);
            behind.sync_admin().await?;
            assert_eq!(behind.waiting().await?, checkpoint);
            assert!(behind.admin.replica.imported_rows(scope, id).await? >= rows);
            behind.admin.approve_checkpoint(checkpoint).await?;
            behind.sync_admin().await?;
            assert_eq!(
                count(&behind.admin, "items").await?,
                vec![vec![SqlValue::Integer(64)]]
            );
            assert!(
                behind
                    .admin
                    .replica
                    .rebootstrap_progress(scope)
                    .await?
                    .is_none()
            );
            behind.detach().await;
            Ok(())
        })
        .await
}
