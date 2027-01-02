use super::listing::{contact_of, exchange, joined, owned, promote};
use super::started_import::NOTHING_REQUIRES_FRAMES;
use super::*;

const SEALS_UNTIL_A_QUIET_TABLE_GETS_A_NEW_BASE: u8 = 8;
const ENOUGH_TO_PRUNE_POSITIONS: u8 = SEALS_UNTIL_A_QUIET_TABLE_GETS_A_NEW_BASE + 1;
const QUIET_NOTES: usize = 8;
const SMALL_PAGE: usize = 4096;

struct Away {
    root: tempfile::TempDir,
    owner_key: Arc<crate::RootKey>,
    hub: Arc<Hub>,
    schema: Schema,
    host: Arc<Node>,
    device: Arc<Node>,
    registry: ResourceScope,
    notes: ResourceScope,
    written: u8,
}

impl Away {
    async fn after_a_first_seal(as_admin: bool) -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let mut schema: serde_json::Value = serde_json::from_str(SCHEMA)?;
        let mut notes = schema["tables"][0].clone();
        notes["name"] = "notes".into();
        let tables = schema["tables"].as_array_mut().ok_or("no tables")?;
        tables.push(notes);
        let schema = Schema::parse(&schema.to_string())?;
        let (host, key) = owned(&root.path().join("host"), &hub, &schema).await?;
        host.follow_main().await?;
        let full_access = Some((&host, crate::Access::Full));
        let path = root.path().join("device");
        let device = enrolled_schema(&path, &hub, "device", full_access, &schema).await?;
        if as_admin {
            promote(&host, &key, &device).await?;
        }
        for node in [&host, &device] {
            for scope in node.scopes() {
                node.replica
                    .set_retention_policy(scope, NOTHING_REQUIRES_FRAMES)
                    .await?;
            }
        }
        joined(&device, &host).await?;
        let away = Self {
            root,
            owner_key: key,
            hub,
            schema,
            registry: host.domain().registry(),
            notes: host.domain().scope_of("notes").ok_or("notes")?,
            host,
            device,
            written: 0,
        };
        for number in 0..QUIET_NOTES {
            let more_than_a_page_together = format!("{number:0>1000}");
            write(&away.host, &["notes"], &more_than_a_page_together).await?;
        }
        away.host_seals_and_lists().await?;
        for _ in 0..2 {
            away.device_syncs().await?;
        }
        assert!(away.final_seal(&away.device).await?.is_some());
        away.assert_both_are_at_the_same_final_seal().await?;
        Ok(away)
    }
    async fn host_seals_and_lists(&self) -> Result<(), Failure> {
        self.host.seal_followed(self.host.domain().scope).await?;
        self.host.compact_tips(0).await?;
        Ok(())
    }
    async fn host_seals_without_listing(&self) -> Result<(), Failure> {
        let domain = self.host.domain().scope;
        self.host.seal_followed(domain).await?;
        self.host.replica.compact(domain, 0).await?;
        Ok(())
    }
    async fn host_makes_seals(&mut self, seals: u8) -> Result<(), Failure> {
        for _ in 0..seals {
            self.written += 1;
            write(&self.host, &["items"], &format!("item {}", self.written)).await?;
            self.host_seals_and_lists().await?;
        }
        Ok(())
    }
    async fn device_syncs(&self) -> Result<(), Failure> {
        self.syncs(&self.device, &self.host).await
    }
    async fn syncs(&self, node: &Node, with: &Node) -> Result<(), Failure> {
        let (peer, contact) = contact_of(node, with).await?;
        exchange(node, (peer, &contact)).await?;
        loop {
            let before = self.final_seal(node).await?;
            node.finalize_seals().await;
            if self.final_seal(node).await? == before {
                break;
            }
        }
        assert!(node.publish_for_members().await.is_none());
        Ok(())
    }
    async fn device_takes_a_page_of_the_quiet_tables_new_base(
        &self,
    ) -> Result<rocky_core::Commitment, Failure> {
        let key = PrivateKey::from_bytes(&self.device.vault.get("node")?).public_key();
        let credentials = self.device.settings.lock().await.credentials.clone();
        let (mut session, mut serving) = link_sessions(&self.device, &self.host).await?;
        let host = self.host.clone();
        let answers = tokio::task::spawn_local(async move {
            while serving.serve_once(&host.replica).await.is_ok() {}
        });
        session.sync_tip_graph(&self.device.replica).await?;
        session.close().await?;
        answers.await?;
        let source = &self.host.replica;
        let offered = source
            .checkpoint_offer(key, &credentials, self.notes)
            .await?
            .ok_or("the host offers its new base")?;
        let listed = offered.id()?;
        self.device.replica.begin_rebootstrap(offered).await?;
        let page = source
            .checkpoint_page(key, &credentials, self.notes, listed, None, SMALL_PAGE)
            .await?;
        assert!(page.next.is_some(), "one page must not hold the whole base");
        self.device.replica.stage_checkpoint_page(page).await?;
        Ok(listed)
    }
    async fn final_seal(&self, node: &Node) -> Result<Option<rocky_core::Commitment>, Failure> {
        let status = node.replica.compaction_status(node.domain().scope).await?;
        Ok(status.finalized)
    }
    async fn assert_both_are_at_the_same_final_seal(&self) -> Result<(), Failure> {
        assert_eq!(
            self.final_seal(&self.device).await?,
            self.final_seal(&self.host).await?,
            "the device still waits: {:?}",
            self.device.replica.blockers().await?
        );
        Ok(())
    }
    async fn device_base(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<rocky_core::Commitment>, Failure> {
        base_of(&self.device, scope).await
    }
    async fn rows(&self, node: &Node) -> Result<Vec<Vec<SqlValue>>, Failure> {
        read_rows(
            node,
            "SELECT 'items',key FROM items UNION ALL SELECT 'notes',key FROM notes ORDER BY 1,2",
        )
        .await
    }
    async fn detach(self) {
        for node in [&self.device, &self.host] {
            node.detach().await;
        }
    }
}

async fn base_of(
    node: &Node,
    scope: ResourceScope,
) -> Result<Option<rocky_core::Commitment>, Failure> {
    let status = node.replica.checkpoint_status(scope).await?;
    Ok(status.checkpoint.map(|base| base.id()).transpose()?)
}
async fn write(node: &Node, tables: &[&str], key: &str) -> Result<(), Failure> {
    let sql = node.sql_session(SqlOptions::default()).await?;
    sql.run("BEGIN", Vec::new()).await?;
    for table in tables {
        sql.run(
            &format!("INSERT INTO {table}(key,title) VALUES(?,'Milk')"),
            vec![SqlValue::Text(key.into())],
        )
        .await?;
    }
    sql.commit(commitment("rocky.sdk.mutation.v1", key.as_bytes()))
        .await?;
    Ok(())
}
async fn finalizes_again(as_admin: bool) -> Result<(), Failure> {
    let mut away = Away::after_a_first_seal(as_admin).await?;
    away.host_makes_seals(ENOUGH_TO_PRUNE_POSITIONS).await?;
    away.device_syncs().await?;
    away.assert_both_are_at_the_same_final_seal().await?;
    assert_eq!(away.rows(&away.device).await?, away.rows(&away.host).await?);
    away.detach().await;
    Ok(())
}

#[tokio::test]
async fn a_device_that_missed_many_seals_finalizes_again() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(finalizes_again(false))
        .await
}

#[tokio::test]
async fn an_admin_device_that_missed_many_seals_finalizes_again() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(finalizes_again(true))
        .await
}

#[tokio::test]
async fn a_pass_for_one_table_also_starts_the_registry_and_quiet_tables_again()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut away = Away::after_a_first_seal(true).await?;
            away.host_makes_seals(ENOUGH_TO_PRUNE_POSITIONS).await?;
            let registry = away.device_base(away.registry).await?;
            let notes = away.device_base(away.notes).await?;
            let items = away.device.domain().scope_of("items").ok_or("items")?;
            let host = PrivateKey::from_bytes(&away.host.vault.get("node")?).public_key();
            away.device
                .retries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(host)
                .or_default()
                .repair_scopes(&[items]);
            away.device_syncs().await?;
            away.assert_both_are_at_the_same_final_seal().await?;
            assert_ne!(away.device_base(away.registry).await?, registry);
            assert_ne!(away.device_base(away.notes).await?, notes);
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn writes_made_while_away_reach_the_host_and_stay() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut away = Away::after_a_first_seal(false).await?;
            write(&away.device, &["notes"], "written while away").await?;
            write(&away.device, &["items", "notes"], "written together").await?;
            away.host_makes_seals(ENOUGH_TO_PRUNE_POSITIONS).await?;
            away.device_syncs().await?;
            away.assert_both_are_at_the_same_final_seal().await?;
            let rows = away.rows(&away.host).await?;
            assert_eq!(
                rows.len(),
                usize::from(ENOUGH_TO_PRUNE_POSITIONS) + QUIET_NOTES + 3
            );
            assert_eq!(away.rows(&away.device).await?, rows);

            away.host_seals_and_lists().await?;
            away.device_syncs().await?;
            away.assert_both_are_at_the_same_final_seal().await?;
            assert_eq!(away.rows(&away.device).await?, rows);
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_quiet_table_keeps_its_base_while_the_host_still_has_the_positions() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut away = Away::after_a_first_seal(false).await?;
            let before = away.device_base(away.notes).await?;
            away.host_makes_seals(SEALS_UNTIL_A_QUIET_TABLE_GETS_A_NEW_BASE / 2)
                .await?;
            away.device_syncs().await?;
            away.assert_both_are_at_the_same_final_seal().await?;
            assert_eq!(away.device_base(away.notes).await?, before);
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_quiet_table_waits_for_a_base_an_admin_listed() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut away = Away::after_a_first_seal(false).await?;
            away.host.replica.let_own_entries_go_with_their_base().await;
            let before = away.final_seal(&away.device).await?;
            let base = away.device_base(away.notes).await?;
            for number in 0..ENOUGH_TO_PRUNE_POSITIONS {
                write(&away.host, &["items"], &format!("item {number}")).await?;
                away.host_seals_without_listing().await?;
            }
            for _ in 0..2 {
                away.device_syncs().await?;
            }
            assert_eq!(away.final_seal(&away.device).await?, before);
            assert_eq!(away.device_base(away.notes).await?, base);
            let blockers = away.device.replica.blockers().await?;
            assert!(
                blockers.iter().any(|blocker| matches!(
                    blocker.kind,
                    rocky_core::BlockerKind::MissingFrames { .. }
                )),
                "{blockers:?}"
            );

            away.written = ENOUGH_TO_PRUNE_POSITIONS;
            away.host_makes_seals(1).await?;
            for _ in 0..2 {
                away.device_syncs().await?;
            }
            away.assert_both_are_at_the_same_final_seal().await?;
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_quiet_table_whose_new_base_was_cut_off_gets_it_on_the_next_pass() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut away = Away::after_a_first_seal(false).await?;
            away.host.replica.let_own_entries_go_with_their_base().await;
            away.host_makes_seals(ENOUGH_TO_PRUNE_POSITIONS).await?;
            let before = away.final_seal(&away.device).await?;
            let listed = away
                .device_takes_a_page_of_the_quiet_tables_new_base()
                .await?;
            assert_eq!(away.final_seal(&away.device).await?, before);

            away.device_syncs().await?;
            assert_eq!(away.device_base(away.notes).await?, Some(listed));
            assert_eq!(
                away.device.replica.rebootstrap_progress(away.notes).await?,
                None
            );
            away.assert_both_are_at_the_same_final_seal().await?;
            assert_eq!(away.rows(&away.device).await?, away.rows(&away.host).await?);
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_device_keeps_up_with_a_host_that_moves_on_between_its_passes() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut away = Away::after_a_first_seal(false).await?;
            for _ in 0..3 {
                away.host_makes_seals(ENOUGH_TO_PRUNE_POSITIONS).await?;
                away.device_syncs().await?;
                away.assert_both_are_at_the_same_final_seal().await?;
            }
            let caught_up = away.device_base(away.notes).await?;
            for _ in 0..3 {
                away.host_makes_seals(1).await?;
                away.device_syncs().await?;
                away.assert_both_are_at_the_same_final_seal().await?;
            }
            assert_eq!(
                away.device_base(away.notes).await?,
                caught_up,
                "a device that keeps up starts no table again"
            );
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_device_that_missed_many_seals_prunes_its_history_again() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut away = Away::after_a_first_seal(false).await?;
            for number in 0..20 {
                write(&away.device, &["items"], &format!("while away {number}")).await?;
            }
            away.host_makes_seals(ENOUGH_TO_PRUNE_POSITIONS).await?;
            away.device_syncs().await?;
            away.host_seals_and_lists().await?;
            let kept = away.device.replica.retention_usage().await?.budgeted_bytes;
            for _ in 0..2 {
                away.device_syncs().await?;
                away.device.recover_locally().await?;
            }
            let domain = away.device.domain().scope;
            away.device.replica.compact(domain, 0).await?;
            let left = away.device.replica.retention_usage().await?.budgeted_bytes;
            assert!(left * 4 < kept, "{left} of {kept} bytes are left");
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_started_listed_base_is_not_replaced_by_one_nobody_listed() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut away = Away::after_a_first_seal(false).await?;
            away.host.replica.let_own_entries_go_with_their_base().await;
            let relay = enrolled_schema(
                &away.root.path().join("relay"),
                &away.hub,
                "relay",
                Some((&away.host, crate::Access::Full)),
                &away.schema,
            )
            .await?;
            for scope in relay.scopes() {
                relay
                    .replica
                    .set_retention_policy(scope, NOTHING_REQUIRES_FRAMES)
                    .await?;
            }
            joined(&relay, &away.host).await?;
            for _ in 0..ENOUGH_TO_PRUNE_POSITIONS {
                away.syncs(&relay, &away.host).await?;
                away.host_makes_seals(1).await?;
            }
            away.syncs(&relay, &away.host).await?;
            relay.replica.compact(relay.domain().scope, 0).await?;
            let outdated = away.device_base(away.notes).await?;
            let listed = away
                .device_takes_a_page_of_the_quiet_tables_new_base()
                .await?;
            let unlisted = base_of(&relay, away.notes).await?;
            assert!(unlisted.is_some() && unlisted != Some(listed) && unlisted != outdated);

            change_driven::targets(&away.device, std::slice::from_ref(&relay)).await?;
            away.syncs(&away.device, &relay).await?;
            assert_eq!(away.device_base(away.notes).await?, outdated);
            let started = away.device.replica.rebootstrap_progress(away.notes).await?;
            assert_eq!(started.map(|(started, ..)| started), Some(listed));

            away.device_syncs().await?;
            assert_eq!(away.device_base(away.notes).await?, Some(listed));
            away.assert_both_are_at_the_same_final_seal().await?;
            relay.detach().await;
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_peer_at_a_covered_seal_preserves_a_page_with_a_later_missing_row() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut away = Away::after_a_first_seal(false).await?;
            let other = enrolled_schema(
                &away.root.path().join("other"),
                &away.hub,
                "other",
                Some((&away.host, crate::Access::Full)),
                &away.schema,
            )
            .await?;
            joined(&other, &away.host).await?;
            away.syncs(&other, &away.host).await?;
            away.host_makes_seals(1).await?;
            away.syncs(&other, &away.host).await?;
            write(&away.host, &["notes"], "later").await?;
            away.host_seals_and_lists().await?;
            let listed = away
                .device_takes_a_page_of_the_quiet_tables_new_base()
                .await?;
            let before = away.device.replica.rebootstrap_progress(away.notes).await?;
            assert!(matches!(before, Some((id, Some(_), false)) if id == listed));
            change_driven::targets(&away.device, std::slice::from_ref(&other)).await?;
            away.syncs(&away.device, &other).await?;
            assert_eq!(
                away.device.replica.rebootstrap_progress(away.notes).await?,
                before,
                "the other peer lacks the later row"
            );
            away.device_syncs().await?;
            away.assert_both_are_at_the_same_final_seal().await?;
            assert_eq!(away.rows(&away.device).await?, away.rows(&away.host).await?);
            other.detach().await;
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_returning_admin_reconnects_without_sealing_before_tip_history_arrives()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut away = Away::after_a_first_seal(true).await?;
            away.host_makes_seals(14).await?;
            let scope = away.host.domain().scope;
            let seals = away.host.replica.tip_graph(scope).await?.seals().len();
            let device = &away.device;
            let before = away.rows(device).await?;
            for node in [device, &away.host] {
                let service = node.current().ok_or("service")?;
                *service
                    .live
                    .handshake_bytes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(24 * 1024);
            }
            let dials = away.hub.dials_to("owner");
            let passes = device.passes_started.load(Ordering::SeqCst);
            let transport = change_driven::transport(device).await?;
            {
                let sync = device.sync(&*transport);
                tokio::pin!(sync);
                tokio::select! {
                    biased;
                    () = away.hub.wait_dials("owner", dials + 2) => {}
                    result = &mut sync => panic!("sync ended before reconnecting: {result:?}"),
                }
                assert_eq!(away.rows(device).await?, before);
                assert_eq!(device.passes_started.load(Ordering::SeqCst), passes + 1);
                write(device, &["items"], "between connections").await?;
                let mut next = dials + 3;
                let (report, _) = loop {
                    tokio::select! {
                        biased;
                        () = away.hub.wait_dials("owner", next) => {
                            next += 1;
                            if device.replica.followed_tip().await != away.host.replica.followed_tip().await {
                                assert_eq!(device.passes_started.load(Ordering::SeqCst), passes + 1);
                            }
                        }
                        result = &mut sync => break result?,
                    }
                };
                assert_eq!(completed_peers(&report), 1, "{report}");
            }
            assert!(away.hub.dials_to("owner") >= dials + 3);
            assert_eq!(
                device.passes_started.load(Ordering::SeqCst),
                passes + 2,
                "only switching the followed tip starts a second pass"
            );
            assert!(
                device
                    .sync_failures
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_empty()
            );
            for node in [device, &away.host] {
                assert_eq!(node.replica.tip_graph(scope).await?.seals().len(), seals);
            }
            let rows = away.rows(device).await?;
            assert_eq!(rows.len(), before.len() + 15);
            assert_eq!(rows, away.rows(&away.host).await?);
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_removed_contact_or_a_change_of_authority_stops_the_next_history_dial()
-> Result<(), Failure> {
    tokio::task::LocalSet::new().run_until(async {
        for remove in [true, false] {
            let mut away = Away::after_a_first_seal(true).await?;
            away.host_makes_seals(14).await?;
            for node in [&away.device, &away.host] {
                let service = node.current().ok_or("service")?;
                *service.live.handshake_bytes.lock().unwrap_or_else(PoisonError::into_inner) = Some(24 * 1024);
            }
            let device = &away.device;
            let (peer, contact) = contact_of(device, &away.host).await?;
            let transport = change_driven::transport(device).await?;
            let service = device.current().ok_or("service")?;
            let (entered, waiting) = tokio::sync::oneshot::channel();
            let (resume, permit) = tokio::sync::oneshot::channel();
            *service.live.redial_gate.lock().unwrap_or_else(PoisonError::into_inner) = Some((entered, permit));
            {
                let attempt = device.request_link(&*transport, peer, &contact, false);
                tokio::pin!(attempt);
                tokio::select! {
                    result = &mut attempt => panic!("expected an unfinished handshake, got {:?}", result.err()),
                    ready = waiting => ready?,
                }
                let dials = away.hub.dials_to("owner");
                if remove {
                    device.remove_peer(peer).await?;
                } else {
                    let chain = device.settings.lock().await.credentials.clone();
                    device.replica.renew_credentials(chain).await?;
                }
                resume.send(()).map_err(|_| "redial ended")?;
                assert!(attempt.await.is_err());
                assert_eq!(away.hub.dials_to("owner"), dials);
                assert!(!service.live.registered(peer));
                if remove {
                    assert!(!device.retries.lock().unwrap_or_else(PoisonError::into_inner).contains_key(&peer));
                }
            }
            away.detach().await;
        }
        Ok(())
    }).await
}

#[tokio::test]
async fn a_manual_pass_never_renews_or_retries_a_changed_history_target() -> Result<(), Failure> {
    history_target_change(Advance::None).await
}

#[tokio::test]
async fn a_changed_target_stays_stopped_after_a_tip_switch() -> Result<(), Failure> {
    history_target_change(Advance::Same).await
}

#[tokio::test]
async fn an_interrupted_schema_advance_cannot_fetch_from_a_stopped_target() -> Result<(), Failure> {
    history_target_change(Advance::Unknown).await
}

enum Advance {
    None,
    Same,
    Unknown,
}

async fn history_target_change(advance: Advance) -> Result<(), Failure> {
    tokio::task::LocalSet::new().run_until(async {
        enum Change { Off, Forgotten, Route, Authority }
        for change in [Change::Off, Change::Forgotten, Change::Route, Change::Authority] {
            let away = Away::after_a_first_seal(false).await?;
            let host = &away.host;
            let scope = host.domain().scope;
            let source = host.replica.followed_tip().await;
            match advance {
                Advance::None => {}
                Advance::Same => host.seal_followed(scope).await?,
                Advance::Unknown => {
                    let signer = host.hold_chain(host.tip_signer(scope).await?, scope).await?;
                    let seal = signer.endorse::<rocky_credentials::SignedSeal>(rocky_credentials::SealStatement {
                        format: rocky_credentials::SEAL_FORMAT,
                        scope,
                        tip: source,
                        advances: Vec::new(),
                        abandoned: Vec::new(),
                        action: rocky_credentials::SealAction::Continue { schema: [43; 32] },
                    })?;
                    let successor = seal.successor()?;
                    let movement = Node::bookmark_move(&signer, scope, "main", Some(source), successor)?;
                    host.replica.publish_tip_statements(&[rocky_secure::TipStatement::Seal(seal), movement]).await?;
                }
            }
            publish_bookmarks(host).await?;
            let device = &away.device;
            for node in [device, host] {
                let service = node.current().ok_or("service")?;
                *service.live.handshake_bytes.lock().unwrap_or_else(PoisonError::into_inner) = Some(24 * 1024);
            }
            assert!(device.settings.lock().await.renews_from_issuer());
            let (peer, _) = contact_of(device, host).await?;
            let transport = change_driven::transport(device).await?;
            let service = device.current().ok_or("service")?;
            let (entered, waiting) = tokio::sync::oneshot::channel();
            let (resume, permit) = tokio::sync::oneshot::channel();
            *service.live.redial_gate.lock().unwrap_or_else(PoisonError::into_inner) = Some((entered, permit));
            {
                let pass = device.sync(&*transport);
                tokio::pin!(pass);
                tokio::select! {
                    result = &mut pass => panic!("pass ended before the history retry: {result:?}"),
                    ready = waiting => ready?,
                }
                match advance {
                    Advance::None => {}
                    Advance::Same => assert_ne!(device.replica.followed_tip().await, source),
                    Advance::Unknown => assert!(device.replica.pending_schema().await?.is_some()),
                }
                let before = away.hub.dials_to("owner");
                match change {
                    Change::Off => device.set_sync(crate::SyncMode::Off).await?,
                    Change::Forgotten => device.remove_peer(peer).await?,
                    Change::Route => {
                        let routes = vec![crate::Route::try_from("memory:replacement".to_owned())?];
                        device.settings.lock().await.peers.insert(peer, Contact { routes });
                    }
                    Change::Authority => {
                        let chain = device.settings.lock().await.credentials.clone();
                        device.replica.renew_credentials(chain).await?;
                    }
                }
                resume.send(()).map_err(|_| "redial ended")?;
                let outcome = pass.await;
                assert_eq!(away.hub.dials_to("owner"), before, "the pass renewed or dialed the prior contact: {outcome:?}");
                assert_eq!(away.hub.dials_to("replacement"), 0);
                assert!(!service.live.registered(peer));
            }
            away.detach().await;
        }
        Ok(())
    }).await
}

pub(super) async fn publish_bookmarks(host: &Node) -> Result<(), Failure> {
    let scope = host.domain().scope;
    let tip = host.replica.followed_tip().await;
    let signer = host
        .hold_chain(host.tip_signer(scope).await?, scope)
        .await?;
    let history = (0..64)
        .map(|i| Node::bookmark_move(&signer, scope, &format!("other-{i}"), None, Some(tip)))
        .collect::<Result<Vec<_>, _>>()?;
    drop(signer);
    host.replica.publish_tip_statements(&history).await?;
    Ok(())
}

#[tokio::test]
async fn an_open_link_reenters_admission_to_finish_a_long_tip_history() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let away = Away::after_a_first_seal(false).await?;
            let device = &away.device;
            let host = &away.host;
            let (peer, contact) = contact_of(device, host).await?;
            let automatic_passes = (device.syncing.lock().await, host.syncing.lock().await);
            for node in [device, host] {
                node.automatic.store(true, Ordering::SeqCst);
                let service = node.current().ok_or("service")?;
                *service
                    .live
                    .handshake_bytes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(24 * 1024);
            }
            away.device_syncs().await?;
            let service = device.current().ok_or("service")?;
            let link = service
                .live
                .handle(peer)
                .ok_or("expected a persistent link")?;
            *service
                .live
                .session_bytes
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(24 * 1024);
            let dials = away.hub.dials_to("owner");
            publish_bookmarks(host).await?;
            exchange(device, (peer, &contact)).await?;
            assert!(link.is_closed());
            assert!(away.hub.dials_to("owner") >= dials + 2);
            let graph = device.replica.tip_graph(host.domain().scope).await?;
            for i in 0..64 {
                assert_eq!(
                    graph.bookmark(&format!("other-{i}"))?,
                    Some(host.replica.followed_tip().await)
                );
            }
            drop(automatic_passes);
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_saved_contact_cannot_fall_back_to_resolution_after_off() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let away = Away::after_a_first_seal(false).await?;
            let device = &away.device;
            let host = &away.host;
            publish_bookmarks(host).await?;
            for node in [device, host] {
                let service = node.current().ok_or("service")?;
                *service
                    .live
                    .handshake_bytes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(24 * 1024);
            }
            let (peer, _) = contact_of(device, host).await?;
            let id = rocky_secure::PeerId::of(peer);
            {
                let mut settings = device.settings.lock().await;
                **settings = Settings::from_bytes(&settings.to_bytes()?)?;
                assert!(settings.unresolved_contact(id).is_some());
            }
            let service = device.current().ok_or("service")?;
            let (entered, waiting) = tokio::sync::oneshot::channel();
            let (resume, permit) = tokio::sync::oneshot::channel();
            *service
                .live
                .redial_gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some((entered, permit));
            {
                let resolving = device.resolve_saved_contacts(&*service.transport, ResolveBy::Link);
                tokio::pin!(resolving);
                tokio::select! {
                    _ = &mut resolving => panic!("saved contact resolution ended before redial"),
                    ready = waiting => ready?,
                }
                let before = away.hub.dials_to("owner");
                device.set_sync(crate::SyncMode::Off).await?;
                resume.send(()).map_err(|_| "redial ended")?;
                assert!(resolving.await.is_empty());
                assert_eq!(away.hub.dials_to("owner"), before);
                assert!(
                    !device.resolution_retries.lock().unwrap().contains_key(&id),
                    "an interrupted admission is not a failed route"
                );
                assert!(
                    device
                        .settings
                        .lock()
                        .await
                        .unresolved_contact(id)
                        .is_some()
                );
            }
            away.hub.set_down("device", "owner", true);
            device.set_sync(crate::SyncMode::Manual).await?;
            let before = away.hub.dials_to("owner");
            assert!(
                device
                    .resolve_saved_contacts(&*service.transport, ResolveBy::Link)
                    .await
                    .is_empty()
            );
            assert!(away.hub.dials_to("owner") > before);
            assert!(
                device
                    .resolution_retries
                    .lock()
                    .unwrap()
                    .get(&id)
                    .is_some_and(crate::scheduling::Retry::failing),
                "an unreachable route still enters backoff"
            );
            away.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_saved_issuer_rebound_after_a_prefix_stays_stopped_for_the_entire_pass()
-> Result<(), Failure> {
    saved_issuer_pass(false).await
}

#[tokio::test]
async fn a_saved_issuer_interrupted_by_off_cannot_renew_through_another_issuer()
-> Result<(), Failure> {
    saved_issuer_pass(true).await
}

async fn saved_issuer_pass(off: bool) -> Result<(), Failure> {
    use rocky_core::net::Protocol;
    tokio::task::LocalSet::new()
        .run_until(async {
            let away = Away::after_a_first_seal(false).await?;
            let device = &away.device;
            let host = &away.host;
            let second = if off {
                let other = enrolled_schema(
                    &away.root.path().join("second"),
                    &away.hub,
                    "second",
                    Some((host, crate::Access::Full)),
                    &away.schema,
                )
                .await?;
                promote(host, &away.owner_key, &other).await?;
                Some(other)
            } else {
                None
            };
            let original = device.replica.followed_tip().await;
            host.seal_followed(host.domain().scope).await?;
            publish_bookmarks(host).await?;
            for node in [device, host] {
                let service = node.current().ok_or("service")?;
                *service.live.handshake_bytes.lock().unwrap() = Some(24 * 1024);
            }
            let (peer, _) = contact_of(device, host).await?;
            let id = rocky_secure::PeerId::of(peer);
            {
                let mut settings = device.settings.lock().await;
                **settings = Settings::from_bytes(&settings.to_bytes()?)?;
                assert!(settings.unresolved_contact(id).is_some());
            }
            if let Some(other) = &second {
                let contact = other
                    .settings
                    .lock()
                    .await
                    .contact(
                        &other.vault,
                        &*other.current().ok_or("second service")?.transport,
                    )
                    .await?
                    .0;
                let known = device.add_peer(&contact).await?;
                let mut settings = device.settings.lock().await;
                assert!(settings.issuers.contains(&known));
                let time = now()?;
                assert!(settings.expires() > time);
                settings.ttl = 2 * (settings.expires() - time + 60);
            }
            let replacement = away
                .hub
                .connector("replacement")
                .start(true, Settings::route_secret(&host.vault)?)
                .await?;
            let route = host
                .settings
                .lock()
                .await
                .contact(&host.vault, &*replacement)
                .await?
                .0;
            let service = device.current().ok_or("service")?;
            let (entered, waiting) = tokio::sync::oneshot::channel();
            let (resume, permit) = tokio::sync::oneshot::channel();
            *service.live.redial_gate.lock().unwrap() = Some((entered, permit));
            {
                let pass = device.sync(&*service.transport);
                tokio::pin!(pass);
                tokio::select! {
                    result = &mut pass => panic!("pass ended before retry {result:?}"),
                    ready = waiting => ready?,
                }
                assert_ne!(device.replica.followed_tip().await, original);
                let dials = || {
                    ["owner", "replacement", "second"].map(|to| {
                        [Protocol::Link, Protocol::Rpc]
                            .map(|protocol| away.hub.protocol_dials("device", to, protocol))
                    })
                };
                let before = dials();
                if off {
                    replacement.close().await;
                    device.set_sync(crate::SyncMode::Off).await?;
                } else {
                    host.detach().await;
                    host.link(replacement, true).await?;
                    assert_eq!(device.add_peer(&route).await?, peer);
                    assert!(
                        device
                            .settings
                            .lock()
                            .await
                            .unresolved_contact(id)
                            .is_none()
                    );
                }
                resume.send(()).map_err(|_| "redial ended")?;
                let outcome = pass.await;
                assert_eq!(
                    dials(),
                    before,
                    "the pass dialed or requested after cancellation: {outcome:?}"
                );
            }
            if let Some(other) = second {
                other.detach().await;
            }
            away.detach().await;
            Ok(())
        })
        .await
}
