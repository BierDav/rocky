use super::listing::{contact_of, count, exchange, joined};
use super::*;

pub(super) const NOTHING_REQUIRES_FRAMES: rocky_secure::RetentionPolicy =
    rocky_secure::RetentionPolicy {
        required: std::collections::BTreeSet::new(),
        behind: std::collections::BTreeSet::new(),
        copies: 0,
        window: 0,
    };

pub(super) async fn compact_and_prune(node: &Node, scope: ResourceScope) -> Result<(), Failure> {
    node.replica
        .set_retention_policy(scope, NOTHING_REQUIRES_FRAMES)
        .await?;
    node.replica.let_own_entries_go_with_their_base().await;
    node.compact_tips(0).await?;
    assert!(
        !node
            .replica
            .checkpoint_status(scope)
            .await?
            .pruned_prefix
            .is_empty()
    );
    Ok(())
}

struct Ahead {
    _root: tempfile::TempDir,
    peer_with_an_older_base: Arc<Node>,
    device: Arc<Node>,
    scope: ResourceScope,
}

impl Ahead {
    async fn with_a_started_import() -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
        let (domain, scope) = (a.domain().scope, a.app_scopes()[0]);
        a.follow_main().await?;
        add(&a, 1).await?;
        a.seal_followed(domain).await?;
        compact_and_prune(&a, scope).await?;
        let b = enrolled(
            &root.path().join("b"),
            &hub,
            "b",
            Some((&a, crate::Access::Full)),
        )
        .await?;
        joined(&b, &a).await?;
        let (peer, contact) = contact_of(&b, &a).await?;
        exchange(&b, (peer, &contact)).await?;
        let key = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
        let credentials = b.settings.lock().await.credentials.clone();
        let started = a
            .replica
            .checkpoint_offer(key, &credentials, scope)
            .await?
            .ok_or("the peer offers its first base")?;

        add(&a, 2).await?;
        a.seal_followed(domain).await?;
        compact_and_prune(&a, scope).await?;
        exchange(&b, (peer, &contact)).await?;
        add(&b, 3).await?;
        exchange(&b, (peer, &contact)).await?;
        a.seal_followed(domain).await?;
        exchange(&b, (peer, &contact)).await?;
        compact_and_prune(&b, scope).await?;
        assert_eq!(count(&b, "items").await?, vec![vec![SqlValue::Integer(3)]]);

        b.replica.begin_seal_pull(started).await?;
        assert!(b.replica.rebootstrap_progress(scope).await?.is_some());
        Ok(Self {
            _root: root,
            peer_with_an_older_base: a,
            device: b,
            scope,
        })
    }
    async fn sync(&self) -> Result<(), Failure> {
        let (peer, contact) = contact_of(&self.device, &self.peer_with_an_older_base).await?;
        exchange(&self.device, (peer, &contact)).await
    }
    async fn rows_of_the_peer(&self) -> Result<Vec<Vec<SqlValue>>, Failure> {
        count(&self.peer_with_an_older_base, "items").await
    }
    async fn detach(&self) {
        for node in [&self.peer_with_an_older_base, &self.device] {
            node.detach().await;
        }
    }
}

#[tokio::test]
async fn a_table_with_a_started_import_nobody_can_finish_still_trades_changes()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ahead = Ahead::with_a_started_import().await?;
            add(&ahead.device, 4).await?;
            add(&ahead.peer_with_an_older_base, 5).await?;
            ahead.sync().await?;
            let every_row = vec![vec![SqlValue::Integer(5)]];
            assert_eq!(ahead.rows_of_the_peer().await?, every_row);
            assert_eq!(count(&ahead.device, "items").await?, every_row);
            assert_eq!(
                ahead
                    .device
                    .replica
                    .rebootstrap_progress(ahead.scope)
                    .await?,
                None
            );
            ahead.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_table_sends_its_own_changes_although_its_started_import_is_cut_off_again()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let peer = enrolled(&root.path().join("peer"), &hub, "peer", None).await?;
            let scope = peer.app_scopes()[0];
            peer.follow_main().await?;
            let device = enrolled(
                &root.path().join("device"),
                &hub,
                "device",
                Some((&peer, crate::Access::Full)),
            )
            .await?;
            for handle in 1..=64 {
                add(&peer, handle).await?;
            }
            joined(&device, &peer).await?;
            let (peer_key, contact) = contact_of(&device, &peer).await?;
            exchange(&device, (peer_key, &contact)).await?;
            add(&peer, 65).await?;
            peer.seal_followed(peer.domain().scope).await?;
            compact_and_prune(&peer, scope).await?;
            drop(link_sessions(&device, &peer).await?);

            let key = PrivateKey::from_bytes(&device.vault.get("node")?).public_key();
            let credentials = device.settings.lock().await.credentials.clone();
            let base = peer
                .replica
                .checkpoint_offer(key, &credentials, scope)
                .await?
                .ok_or("the peer offers its base")?;
            let checkpoint = base.id()?;
            device.replica.begin_rebootstrap(base).await?;
            let first_page = peer
                .replica
                .checkpoint_page(key, &credentials, scope, checkpoint, None, 4096)
                .await?;
            device.replica.stage_checkpoint_page(first_page).await?;
            let started = device.replica.rebootstrap_progress(scope).await?;
            assert!(matches!(started, Some((_, Some(_), false))), "{started:?}");

            assert!(!device.observed_status().await?.bootstrapping());
            add(&device, 66).await?;
            let mut cut_off = peer
                .replica
                .change_checkpoint_source_during_next_export()
                .await;
            exchange(&device, (peer_key, &contact)).await?;
            assert!(cut_off.try_recv().is_ok(), "the import was cut off");
            assert_eq!(device.replica.rebootstrap_progress(scope).await?, started);
            assert_eq!(
                count(&peer, "items").await?,
                vec![vec![SqlValue::Integer(66)]]
            );
            for node in [&peer, &device] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

async fn add_a_note(node: &Node) -> Result<(), Failure> {
    let sql = node.sql_session(SqlOptions::default()).await?;
    sql.run("BEGIN", Vec::new()).await?;
    sql.run(
        "INSERT INTO notes(key,title) VALUES('1','Note')",
        Vec::new(),
    )
    .await?;
    sql.commit(commitment("rocky.sdk.mutation.v1", &[100; 32]))
        .await?;
    Ok(())
}

fn items_and_notes() -> Result<Schema, Failure> {
    let mut schema: Value = serde_json::from_str(SCHEMA)?;
    let mut notes = schema["tables"][0].clone();
    notes["name"] = json!("notes");
    let tables = schema["tables"].as_array_mut().ok_or("tables")?;
    tables.push(notes);
    Ok(Schema::parse(&schema.to_string())?)
}

#[tokio::test]
async fn an_import_that_fails_at_a_seal_does_not_stop_the_other_tables() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let race = line_nodes::lose_a_seal_race_in(items_and_notes()?).await?;
            let (loser, winner) = (&race.loser, &race.winner);
            for scope in loser.app_scopes() {
                loser
                    .replica
                    .set_retention_policy(scope, NOTHING_REQUIRES_FRAMES)
                    .await?;
            }
            loser.compact_tips(0).await?;
            winner.compact_tips(0).await?;
            add_a_note(winner).await?;
            race.hub.set_down("owner-a", "owner-b", false);
            let mut cut_off = winner
                .replica
                .change_checkpoint_source_during_next_export()
                .await;
            let transport = loser.current().ok_or("service")?.transport.clone();
            let synced = loser
                .reconcile(&*transport, race.winner_peer, &race.winner_target, false)
                .await?;
            assert!(cut_off.try_recv().is_ok(), "an import was cut off");
            assert_eq!(synced.transfer.failed.len(), 1, "one table failed");
            assert_eq!(synced.work, PeerWork::Owed);
            assert_eq!(
                count(loser, "notes").await?,
                vec![vec![SqlValue::Integer(1)]]
            );
            for node in [loser, winner] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_started_import_a_device_no_longer_needs_does_not_stop_its_seals() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let gone = enrolled(&root.path().join("gone"), &hub, "gone", None).await?;
            let (domain, scope) = (gone.domain().scope, gone.app_scopes()[0]);
            gone.follow_main().await?;
            for handle in 1..=64 {
                add(&gone, handle).await?;
            }
            gone.seal_followed(domain).await?;
            compact_and_prune(&gone, scope).await?;
            let full = || Some((&gone, crate::Access::Full));
            let other = enrolled(&root.path().join("other"), &hub, "other", full()).await?;
            let device = enrolled(&root.path().join("device"), &hub, "device", full()).await?;
            let sync = async |node: &Node, with: &Node| -> Result<(), Failure> {
                let (peer, contact) = contact_of(node, with).await?;
                exchange(node, (peer, &contact)).await?;
                node.finalize_seals().await;
                Ok(())
            };
            for node in [&other, &device] {
                joined(node, &gone).await?;
                sync(node, &gone).await?;
            }

            add(&gone, 65).await?;
            gone.seal_followed(domain).await?;
            sync(&other, &gone).await?;
            compact_and_prune(&gone, scope).await?;
            drop(link_sessions(&device, &gone).await?);
            let key = PrivateKey::from_bytes(&device.vault.get("node")?).public_key();
            let credentials = device.settings.lock().await.credentials.clone();
            let base = gone
                .replica
                .checkpoint_offer(key, &credentials, scope)
                .await?
                .ok_or("the host offers its second base")?;
            let checkpoint = base.id()?;
            device.replica.begin_rebootstrap(base).await?;
            let page = gone
                .replica
                .checkpoint_page(key, &credentials, scope, checkpoint, None, 4096)
                .await?;
            assert!(page.next.is_some());
            device.replica.stage_checkpoint_page(page).await?;

            change_driven::targets(&device, std::slice::from_ref(&other)).await?;
            for _ in 0..2 {
                sync(&device, &other).await?;
            }
            assert_eq!(device.replica.rebootstrap_progress(scope).await?, None);
            assert_eq!(
                count(&device, "items").await?,
                vec![vec![SqlValue::Integer(65)]]
            );
            let status = device.replica.compaction_status(domain).await?;
            assert!(status.waiting.is_none(), "{status:?}");
            assert_eq!(
                status.finalized,
                gone.replica.compaction_status(domain).await?.finalized
            );
            for node in [&gone, &other, &device] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

enum Retry {
    SamePass,
    Reopen,
    WithIntent,
    WithIntentOverShortSessions,
    LocalFirst,
    CheckOutcome,
}

async fn direct_import_from_another_peer(
    rows: u8,
    checkpoint: bool,
    retry: Retry,
) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let host = enrolled(&root.path().join("host"), &hub, "host", None).await?;
            let (domain, scope) = (host.domain().scope, host.app_scopes()[0]);
            host.follow_main().await?;
            let full = || Some((&host, crate::Access::Full));
            let other = enrolled(&root.path().join("other"), &hub, "other", full()).await?;
            for handle in 1..=rows {
                add(&host, handle).await?;
            }
            host.seal_followed(domain).await?;
            joined(&other, &host).await?;
            let (peer, contact) = contact_of(&other, &host).await?;
            exchange(&other, (peer, &contact)).await?;
            other
                .replica
                .set_retention_policy(
                    scope,
                    rocky_secure::RetentionPolicy {
                        copies: 3,
                        ..Default::default()
                    },
                )
                .await?;
            if checkpoint {
                other.replica.compact(domain, 0).await?;
            }
            let status = other.replica.checkpoint_status(scope).await?;
            assert_eq!(status.checkpoint.is_some(), checkpoint);
            assert!(status.pruned_prefix.is_empty());
            if rows < 64 {
                for handle in rows + 1..=64 {
                    add(&host, handle).await?;
                }
                host.seal_followed(domain).await?;
            }
            compact_and_prune(&host, scope).await?;
            let device = enrolled(&root.path().join("device"), &hub, "device", full()).await?;
            joined(&device, &host).await?;
            drop(link_sessions(&device, &host).await?);
            let key = PrivateKey::from_bytes(&device.vault.get("node")?).public_key();
            let credentials = device.settings.lock().await.credentials.clone();
            let base = host
                .replica
                .checkpoint_offer(key, &credentials, scope)
                .await?
                .ok_or("new base")?;
            if let Some(old) = status.checkpoint {
                assert_ne!(base.statement.seal, old.statement.seal);
            }
            let id = base.id()?;
            device.replica.begin_rebootstrap(base).await?;
            let page = host
                .replica
                .checkpoint_page(key, &credentials, scope, id, None, 4096)
                .await?;
            assert!(page.next.is_some());
            device.replica.stage_checkpoint_page(page).await?;
            assert!(device.replica.imports_directly(scope).await);
            let intent = matches!(
                retry,
                Retry::WithIntent | Retry::WithIntentOverShortSessions
            );
            if intent {
                device.bootstrap_intent.add_scopes(&[scope]).await?;
            }
            let device = if intent || matches!(retry, Retry::Reopen) {
                let vault = device.vault.clone();
                device.detach().await;
                device.replica.flush().await?;
                drop(device);
                let path = root.path().join("device");
                let settings = Settings::load(&path.join("rocky.sqlite"))?;
                let transport = hub
                    .connector("reopened")
                    .start(false, Settings::route_secret(&vault)?)
                    .await?;
                let reopened = node(&path, settings, vault, transport).await?;
                assert!(reopened.replica.imports_directly(scope).await);
                reopened
            } else {
                device
            };
            change_driven::targets(&device, std::slice::from_ref(&other)).await?;
            let (peer, contact) = contact_of(&device, &other).await?;
            if matches!(retry, Retry::LocalFirst) {
                device
                    .configure(|settings| {
                        settings
                            .contact_meta
                            .get_mut(&peer)
                            .ok_or("local peer")?
                            .local = true;
                        Ok(())
                    })
                    .await?;
                let before = hub.dials_to("host");
                let report = crate::test_snapshot::value(device.sync_once()).await?;
                assert!(hub.dials_to("host") > before, "{report}");
                assert!(device.replica.rebootstrap_progress(scope).await?.is_none());
                assert_eq!(
                    count(&device, "items").await?,
                    vec![vec![SqlValue::Integer(64)]]
                );
                for node in [&device, &other, &host] {
                    node.detach().await;
                }
                return Ok(());
            }
            if matches!(retry, Retry::WithIntentOverShortSessions) {
                let room_for_one_page_of_writes = 340 * 1024;
                *device
                    .current()
                    .ok_or("service")?
                    .live
                    .session_bytes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(room_for_one_page_of_writes);
            }
            let transport = change_driven::transport(&device).await?;
            let result = device.reconcile(&*transport, peer, &contact, false).await;
            if matches!(retry, Retry::CheckOutcome) {
                let report = device.peer_reconciliation(peer, &result, 0);
                let items = report
                    .scopes
                    .iter()
                    .find(|entry| entry.scope == device.observed_scope(scope))
                    .ok_or("items outcome")?;
                assert_eq!(items.outcome, crate::status::ScopeSyncOutcome::Interrupted);
                assert_eq!(
                    result.as_ref().map(|exchange| exchange.work).ok(),
                    Some(PeerWork::Owed)
                );
            }
            result?;
            if intent {
                assert!(!device.bootstrap_intent.exists().await);
                *device
                    .current()
                    .ok_or("service")?
                    .live
                    .session_bytes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
            }
            if rows == 64 || checkpoint && rows == 63 {
                assert_eq!(device.replica.rebootstrap_progress(scope).await?, None);
                assert_eq!(
                    read_rows(&device, "SELECT key,title FROM items ORDER BY key").await?,
                    read_rows(&other, "SELECT key,title FROM items ORDER BY key").await?
                );
            } else if !checkpoint {
                assert!(device.replica.imports_directly(scope).await);
            }
            let (peer, contact) = contact_of(&device, &host).await?;
            exchange(&device, (peer, &contact)).await?;
            assert_eq!(
                count(&device, "items").await?,
                vec![vec![SqlValue::Integer(64)]]
            );
            for node in [&device, &other, &host] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_direct_import_finishes_from_unpruned_writes_without_a_checkpoint() -> Result<(), Failure>
{
    direct_import_from_another_peer(64, false, Retry::SamePass).await
}

#[tokio::test]
async fn a_reopened_direct_import_finishes_from_unpruned_writes_without_a_checkpoint()
-> Result<(), Failure> {
    direct_import_from_another_peer(64, false, Retry::Reopen).await
}

#[tokio::test]
async fn a_direct_import_can_finish_from_an_older_unlisted_checkpoint() -> Result<(), Failure> {
    direct_import_from_another_peer(63, true, Retry::SamePass).await
}

#[tokio::test]
async fn a_direct_import_catches_up_when_the_original_source_returns() -> Result<(), Failure> {
    direct_import_from_another_peer(1, true, Retry::SamePass).await
}

#[tokio::test]
async fn a_direct_import_waits_without_failing_the_pass_when_a_peer_lacks_the_last_row()
-> Result<(), Failure> {
    direct_import_from_another_peer(63, false, Retry::SamePass).await
}

#[tokio::test]
async fn a_stored_intent_allows_a_peer_without_a_checkpoint_to_finish_a_direct_import()
-> Result<(), Failure> {
    direct_import_from_another_peer(64, false, Retry::WithIntent).await
}

#[tokio::test]
async fn a_stored_intent_finishes_a_direct_import_that_needs_several_sessions()
-> Result<(), Failure> {
    direct_import_from_another_peer(64, false, Retry::WithIntentOverShortSessions).await
}

#[tokio::test]
async fn a_partial_table_at_a_local_peer_does_not_skip_the_complete_source_in_manual_mode()
-> Result<(), Failure> {
    direct_import_from_another_peer(63, false, Retry::LocalFirst).await
}

#[tokio::test]
async fn a_stored_intent_replaces_a_pruned_losing_base_from_peer_history() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let schema = items_and_notes()?;
            let race = line_nodes::lose_a_seal_race_in(schema.clone()).await?;
            let (device, source) = (&race.loser, &race.winner);
            let domain = source.domain().scope;
            let items = source.domain().scope_of("items").ok_or("items")?;
            let notes = source.domain().scope_of("notes").ok_or("notes")?;
            compact_and_prune(device, items).await?;
            let root = tempfile::tempdir()?;
            let other = enrolled_schema(
                root.path(),
                &race.hub,
                "other",
                Some((source, crate::Access::Full)),
                &schema,
            )
            .await?;
            for handle in 2..=64 {
                add(source, handle).await?;
            }
            add_a_note(source).await?;
            source.seal_followed(domain).await?;
            joined(&other, source).await?;
            let (peer, contact) = contact_of(&other, source).await?;
            exchange(&other, (peer, &contact)).await?;
            let status = other.replica.checkpoint_status(items).await?;
            assert!(status.pruned_prefix.is_empty() && status.checkpoint.is_none());
            assert_eq!(
                count(&other, "items").await?,
                vec![vec![SqlValue::Integer(64)]]
            );
            source.compact_tips(0).await?;
            let winning = source
                .replica
                .compaction_status(domain)
                .await?
                .finalized
                .ok_or("winning seal")?;
            let (mut client, mut serving) = link_sessions(device, source).await?;
            let host = source.clone();
            tokio::task::spawn_local(async move {
                while serving.serve_once(&host.replica).await.is_ok() {}
            });
            client.sync_tip_graph(&device.replica).await?;
            let admins_only = source.domain().registry();
            for scope in [notes, admins_only] {
                client
                    .rebootstrap(&device.replica, scope, 64 * 1024)
                    .await?;
            }
            client.close().await?;
            device.bootstrap_intent.add_scopes(&[items]).await?;
            let key = PrivateKey::from_bytes(&device.vault.get("node")?).public_key();
            let credentials = device.settings.lock().await.credentials.clone();
            let offered = source
                .replica
                .checkpoint_offer(key, &credentials, items)
                .await?
                .ok_or("winning base")?;
            assert_eq!(offered.statement.seal, Some(winning));
            let id = offered.id()?;
            device.replica.begin_rebootstrap(offered).await?;
            let page = source
                .replica
                .checkpoint_page(key, &credentials, items, id, None, 4096)
                .await?;
            assert!(page.next.is_some());
            device.replica.stage_checkpoint_page(page).await?;
            assert!(
                device
                    .replica
                    .seal_rebootstraps(domain)
                    .await?
                    .iter()
                    .any(|need| {
                        need.scope == items && need.replay == rocky_secure::FrameReplay::Peers
                    })
            );
            assert_eq!(
                device
                    .replica
                    .checkpoint_status(notes)
                    .await?
                    .checkpoint
                    .and_then(|base| base.statement.seal),
                Some(winning)
            );
            source.detach().await;
            change_driven::targets(device, std::slice::from_ref(&other)).await?;
            let (peer, contact) = contact_of(device, &other).await?;
            for _ in 0..3 {
                exchange(device, (peer, &contact)).await?;
                if !device.bootstrap_intent.exists().await
                    && device.replica.seal_rebootstraps(domain).await?.is_empty()
                {
                    break;
                }
            }
            assert!(!device.bootstrap_intent.exists().await);
            assert_eq!(device.replica.seal_rebootstraps(domain).await?, Vec::new());
            device.finalize_seals().await;
            assert_eq!(
                device.replica.compaction_status(domain).await?.finalized,
                Some(winning),
                "{:?}",
                device.replica.blockers().await?
            );
            assert!(
                !device
                    .replica
                    .wanted_seals(domain)
                    .await?
                    .contains(&winning)
            );
            device.replica.drop_abandoned_imports().await?;
            assert_eq!(device.replica.rebootstrap_progress(items).await?, None);
            for table in ["items", "notes"] {
                assert_eq!(count(device, table).await?, count(&other, table).await?);
            }
            device.detach().await;
            other.detach().await;
            Ok(())
        })
        .await
}

async fn trade(a: &Arc<Node>, b: &Arc<Node>) -> Result<(), Failure> {
    change_driven::targets(a, std::slice::from_ref(b)).await?;
    let (peer, contact) = contact_of(a, b).await?;
    for _ in 0..2 {
        exchange(a, (peer, &contact)).await?;
    }
    Ok(())
}

async fn loses_against(a: &Node, b: &Node) -> Result<bool, Failure> {
    let mut combined = a.replica.tip_graph(a.domain().scope).await?;
    for statement in b.replica.tip_statements(None, 32).await? {
        statement.append(&mut combined);
    }
    let winning = combined.bookmark("main")?.ok_or("main")?;
    Ok(winning == b.replica.followed_tip().await)
}

#[tokio::test]
async fn a_device_is_repaired_with_the_older_base_it_signed_when_the_winner_is_gone()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let race = line_nodes::lose_a_seal_race_in(Schema::parse(SCHEMA)?).await?;
            let (a, b) = (&race.loser, &race.winner);
            let domain = a.domain().scope;
            let items = a.app_scopes()[0];
            race.hub.set_down("owner-a", "owner-b", false);
            trade(a, b).await?;
            add(b, 2).await?;
            b.seal_followed(domain).await?;
            trade(a, b).await?;
            compact_and_prune(a, items).await?;
            compact_and_prune(b, items).await?;
            trade(a, b).await?;
            let shared = a.replica.followed_tip().await;
            assert_eq!(b.replica.followed_tip().await, shared);

            race.hub.set_down("owner-a", "owner-b", true);
            add(a, 3).await?;
            add(b, 4).await?;
            a.seal_followed(domain).await?;
            b.seal_followed(domain).await?;
            let (device, winner) = match loses_against(a, b).await? {
                true => (a, b),
                false => (b, a),
            };
            assert_ne!(
                device.replica.followed_tip().await,
                winner.replica.followed_tip().await
            );

            let root = tempfile::tempdir()?;
            let other = enrolled(
                root.path(),
                &race.hub,
                "other",
                Some((device, crate::Access::Full)),
            )
            .await?;
            joined(&other, device).await?;
            trade(&other, device).await?;
            trade(&other, winner).await?;
            assert_eq!(
                other.replica.followed_tip().await,
                winner.replica.followed_tip().await
            );
            let held = other
                .replica
                .checkpoint_status(items)
                .await?
                .checkpoint
                .ok_or("the base before the race")?;
            let device_key = PrivateKey::from_bytes(&device.vault.get("node")?).public_key();
            assert_eq!(held.signer(), device_key);
            compact_and_prune(device, items).await?;
            winner.detach().await;

            change_driven::targets(device, std::slice::from_ref(&other)).await?;
            let (peer, contact) = contact_of(device, &other).await?;
            for _ in 0..3 {
                exchange(device, (peer, &contact)).await?;
            }
            assert_eq!(
                device.replica.seal_rebootstraps(domain).await?,
                Vec::new(),
                "{:?}",
                device.replica.blockers().await?
            );
            add(device, 5).await?;
            exchange(device, (peer, &contact)).await?;
            let keys = "SELECT key FROM items ORDER BY key";
            assert_eq!(
                read_rows(device, keys).await?,
                read_rows(&other, keys).await?
            );
            assert_eq!(
                count(device, "items").await?,
                vec![vec![SqlValue::Integer(5)]]
            );
            device.detach().await;
            other.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_peer_missing_the_last_row_reports_the_open_import_as_interrupted() -> Result<(), Failure>
{
    direct_import_from_another_peer(63, false, Retry::CheckOutcome).await
}

#[tokio::test(start_paused = true)]
async fn a_live_peer_retries_a_deferred_import_after_the_source_disconnects() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(change_driven::frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let host = enrolled(&root.path().join("host"), &hub, "host", None).await?;
            host.follow_main().await?;
            let (domain, scope) = (host.domain().scope, host.app_scopes()[0]);
            let full = || Some((&host, crate::Access::Full));
            let other = enrolled(&root.path().join("other"), &hub, "other", full()).await?;
            let device = enrolled(&root.path().join("device"), &hub, "device", full()).await?;
            for handle in 1..=64 {
                add(&host, handle).await?;
            }
            host.seal_followed(domain).await?;
            joined(&other, &host).await?;
            let (source, contact) = contact_of(&other, &host).await?;
            exchange(&other, (source, &contact)).await?;
            compact_and_prune(&other, scope).await?;
            compact_and_prune(&host, scope).await?;
            joined(&device, &host).await?;
            change_driven::targets(&device, std::slice::from_ref(&other)).await?;
            let (peer, _) = contact_of(&device, &other).await?;
            let service = device.current().ok_or("service")?;
            let (_, contact) = contact_of(&device, &host).await?;
            let link = device
                .request_link(&*service.transport, source, &contact, false)
                .await?;
            let _held = service.live.short(source);
            link.limit_session_bytes(Some(88 * 1024));
            let mut session = link.open().await?;
            assert!(
                session
                    .rebootstrap(&device.replica, scope, 4096)
                    .await
                    .is_err()
            );
            session.close().await?;
            let staged = device.replica.rebootstrap_progress(scope).await?;
            assert!(matches!(staged, Some((_, Some(_), false))));
            device
                .retries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_mut(&source)
                .ok_or("source")?
                .retry
                .failed();
            let paused = other.syncing.lock().await;
            other.automatic.store(true, Ordering::SeqCst);
            enable(&device).await?;
            let connection = service
                .live
                .id(peer)
                .ok_or("the other peer stayed connected")?;
            assert_eq!(device.replica.rebootstrap_progress(scope).await?, staged);
            assert!(
                device
                    .import_sources
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains_key(&scope)
            );
            let due = device
                .retries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)[&peer]
                .retry
                .deadline()
                .expect("the deferred repair must still be owed");
            hub.set_down("device", "host", true);
            while service.live.contains(source) {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(
                due.saturating_duration_since(rocky_platform::time::Instant::now()),
            )
            .await;
            while device.replica.rebootstrap_progress(scope).await?.is_some() {
                tokio::task::yield_now().await;
            }
            assert_eq!(service.live.id(peer), Some(connection));
            assert_eq!(
                count(&device, "items").await?,
                vec![vec![SqlValue::Integer(64)]]
            );
            drop(paused);
            for node in [&device, &other, &host] {
                node.detach().await;
            }
            Ok(())
        }))
        .await
}

async fn side_download_and_another_offer(pruned: bool) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(change_driven::frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let host = enrolled(&root.path().join("host"), &hub, "host", None).await?;
            host.follow_main().await?;
            let (domain, scope) = (host.domain().scope, host.app_scopes()[0]);
            let full = || Some((&host, crate::Access::Full));
            let other = enrolled(&root.path().join("other"), &hub, "other", full()).await?;
            let device = enrolled(&root.path().join("device"), &hub, "device", full()).await?;
            add(&host, 1).await?;
            joined(&device, &host).await?;
            let (source, contact) = contact_of(&device, &host).await?;
            exchange(&device, (source, &contact)).await?;
            assert_eq!(
                count(&device, "items").await?,
                vec![vec![SqlValue::Integer(1)]]
            );
            for handle in 2..=65 {
                add(&host, handle).await?;
            }
            host.seal_followed(domain).await?;
            joined(&other, &host).await?;
            let (_, owner) = contact_of(&other, &host).await?;
            exchange(&other, (source, &owner)).await?;
            if pruned {
                compact_and_prune(&other, scope).await?;
            } else {
                other.replica.compact(domain, 0).await?;
            }
            let status = other.replica.checkpoint_status(scope).await?;
            assert_eq!(!status.pruned_prefix.is_empty(), pruned);
            let alternative = status.checkpoint.ok_or("other checkpoint")?.id()?;
            compact_and_prune(&host, scope).await?;
            joined(&device, &host).await?;
            change_driven::targets(&device, std::slice::from_ref(&other)).await?;
            let (peer, to_other) = contact_of(&device, &other).await?;
            let service = device.current().ok_or("service")?;
            let link = device
                .request_link(&*service.transport, source, &contact, false)
                .await?;
            let _held = service.live.short(source);
            link.limit_session_bytes(Some(88 * 1024));
            let mut session = link.open().await?;
            assert!(
                session
                    .rebootstrap(&device.replica, scope, 4096)
                    .await
                    .is_err()
            );
            session.close().await?;
            let (id, Some(cursor), false) = device
                .replica
                .rebootstrap_progress(scope)
                .await?
                .ok_or("started")?
            else {
                return Err("expected a partial download".into());
            };
            assert_ne!(id, alternative);
            assert!(!device.replica.imports_directly(scope).await);
            assert!(device.keeps_import_source(scope, source, Some(cursor)));
            let result = device
                .reconcile(&*service.transport, peer, &to_other, false)
                .await;
            let report = device.peer_reconciliation(peer, &result, 0);
            let items = report
                .scopes
                .iter()
                .find(|entry| entry.scope == device.observed_scope(scope))
                .ok_or("items outcome")?;
            result?;
            if pruned {
                assert_eq!(items.outcome, crate::status::ScopeSyncOutcome::Interrupted);
                assert_eq!(
                    device.replica.rebootstrap_progress(scope).await?,
                    Some((id, Some(cursor), false))
                );
            } else {
                assert_eq!(
                    count(&device, "items").await?,
                    vec![vec![SqlValue::Integer(65)]]
                );
                assert_eq!(items.outcome, crate::status::ScopeSyncOutcome::Synced);
                assert!(
                    device
                        .replica
                        .checkpoint_status(scope)
                        .await?
                        .checkpoint
                        .is_none()
                );
            }
            for node in [&device, &other, &host] {
                node.detach().await;
            }
            Ok(())
        }))
        .await
}

#[tokio::test]
async fn a_deferred_checkpoint_still_trades_the_complete_range() -> Result<(), Failure> {
    side_download_and_another_offer(false).await
}

#[tokio::test]
async fn a_deferred_checkpoint_with_a_pruned_range_is_interrupted() -> Result<(), Failure> {
    side_download_and_another_offer(true).await
}
