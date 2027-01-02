use super::*;

#[tokio::test]
async fn ordinary_sync_waits_for_the_shared_import_slot_without_a_bootstrap_marker()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            a.follow_main().await?;
            for row in 1..=4 {
                add(&a, row).await?;
            }
            let c = enrolled(
                &root.path().join("c"),
                &hub,
                "c",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            c.replica
                .receive_tip_statements(&a.replica.tip_statements(None, 32).await?)
                .await?;
            c.replica.follow_bookmark(a.domain().scope, "main").await?;
            assert!(!c.bootstrap_intent.exists().await);
            let key = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let contact = c
                .settings
                .lock()
                .await
                .targets()
                .into_iter()
                .find(|(peer, _)| *peer == key)
                .ok_or("contact")?
                .1;
            let transport = change_driven::transport(&c).await?;
            let importing = c.bootstrap.lock().await;
            let mut exchange = Box::pin(c.reconcile(&*transport, key, &contact, false));
            assert!(
                tokio::time::timeout(Duration::from_secs(1), exchange.as_mut())
                    .await
                    .is_err(),
                "ordinary sync bypassed an active import"
            );
            drop(importing);
            exchange.await?;
            let scope = a.app_scopes()[0];
            let rows = c
                .replica
                .session([scope].into())
                .await?
                .sql(Default::default())
                .await?
                .run("SELECT count(*) FROM items", vec![])
                .await?;
            assert_eq!(rows.rows, vec![vec![SqlValue::Integer(4)]]);
            for node in [&a, &c] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn three_failed_advised_imports_fall_back_only_for_that_scope_and_checkpoint()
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
            let profile = crate::Access::Full;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, profile.clone())),
            )
            .await?;
            let c = enrolled(&root.path().join("c"), &hub, "c", Some((&a, profile))).await?;
            let scope = a.app_scopes()[0];
            for peer in [&b, &c] {
                peer.replica
                    .receive_tip_statements(&a.replica.tip_statements(None, 32).await?)
                    .await?;
                peer.replica
                    .follow_bookmark(a.domain().scope, "main")
                    .await?;
            }
            drop(link_sessions(&b, &a).await?);
            let signer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let signed = a
                .replica
                .checkpoint_offer(signer, &b.settings.lock().await.credentials, scope)
                .await?
                .ok_or("base")?;
            let checkpoint = signed.id()?;
            b.replica.begin_rebootstrap(signed.clone()).await?;
            let page = a
                .replica
                .checkpoint_page(
                    signer,
                    &b.settings.lock().await.credentials,
                    scope,
                    checkpoint,
                    None,
                    64 * 1024,
                )
                .await?;
            b.replica.stage_checkpoint_page(page).await?;
            for _ in 0..rocky_secure::IMPORT_ATTEMPTS {
                b.replica.import_failed(scope, checkpoint).await?;
                c.replica.import_failed(scope, [0; 32]).await?;
                c.replica
                    .import_failed(a.domain().registry(), checkpoint)
                    .await?;
            }
            for (peer, imported) in [(&b, false), (&c, true)] {
                let transport = peer.current().ok_or("service")?.transport.clone();
                let (report, _) = peer.sync(&*transport).await?;
                let transfers: Vec<_> = report["peers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|peer| peer["transfers"].as_array().into_iter().flatten())
                    .collect();
                assert_eq!(
                    transfers
                        .iter()
                        .any(|moved| moved["checkpoint"] == HEXLOWER.encode(&checkpoint)),
                    imported,
                    "{report}"
                );
                let rows = peer
                    .replica
                    .session([scope].into())
                    .await?
                    .sql(Default::default())
                    .await?
                    .run("SELECT count(*) FROM items", vec![])
                    .await?;
                assert_eq!(rows.rows, vec![vec![SqlValue::Integer(64)]]);
                if !imported {
                    assert!(!b.replica.imports_directly(scope).await);
                    assert!(
                        b.replica
                            .checkpoint_status(scope)
                            .await?
                            .checkpoint
                            .is_none(),
                        "failed advice must fall back to writes"
                    );
                    b.replica.compact(a.domain().scope, 0).await?;
                    let (mut client, mut serving) =
                        link_sessions_with_limit(&c, &b, Some(88 * 1024)).await?;
                    let source = b.clone();
                    tokio::task::spawn_local(async move {
                        while serving.serve_once(&source.replica).await.is_ok() {}
                    });
                    let partial = client.rebootstrap(&c.replica, scope, 4096).await;
                    let before = c.replica.rebootstrap_progress(scope).await?;
                    let Some((staged_id, Some(_), false)) = before else {
                        return Err(format!("expected a partial import: {partial:?}").into());
                    };
                    client.close().await?;
                    let service = c.current().ok_or("service")?;
                    let owner = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
                    let contact = c
                        .settings
                        .lock()
                        .await
                        .targets()
                        .into_iter()
                        .find(|(key, _)| *key == owner)
                        .ok_or("owner contact")?
                        .1;
                    let keep = |_, _, _| true;
                    let upstream = Upstream {
                        link: c
                            .request_link(&*service.transport, owner, &contact, false)
                            .await?,
                        observations: &c.observations,
                        peer: owner,
                        contacts: None,
                        refresh_control: true,
                        just_admitted: None,
                        control_started: Default::default(),
                        renew_from: None,
                        keep: Some(&keep),
                    };
                    assert!(c.replica.imports_directly(scope).await);
                    let (_, transfer) =
                        sync::reconcile(&c.replica, &upstream, &[scope], |_| {}, None).await?;
                    assert!(transfer.unfinished.contains(&scope));
                    assert_eq!(c.replica.rebootstrap_progress(scope).await?, before);
                    c.replica.cancel_rebootstrap(scope, staged_id).await?;
                }
            }
            for node in [&a, &b, &c] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_failed_scope_does_not_skip_the_next_scope_on_the_same_link() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Read)),
            )
            .await?;
            add(&a, 1).await?;
            let peer = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let contact = b
                .settings
                .lock()
                .await
                .targets()
                .into_iter()
                .find(|(node, _)| *node == peer)
                .ok_or("owner contact")?
                .1;
            let service = b.current().ok_or("service")?;
            let upstream = Upstream {
                link: b
                    .request_link(&*service.transport, peer, &contact, false)
                    .await?,
                observations: &b.observations,
                peer,
                contacts: None,
                refresh_control: true,
                just_admitted: None,
                control_started: Default::default(),
                renew_from: None,
                keep: None,
            };
            let good = a.app_scopes()[0];
            let mut bad = good;
            bad.table = [255; 32];
            let (_, transfer) =
                sync::reconcile(&b.replica, &upstream, &[bad, good], |_| {}, None).await?;
            assert!(transfer.failed.contains(&bad) || transfer.refused.contains(&bad));
            assert!(!transfer.failed.contains(&good));
            assert!(
                transfer
                    .scopes
                    .iter()
                    .any(|(scope, moved)| *scope == good && moved.pulled == 1)
            );
            assert!(!upstream.link.is_closed());
            for node in [&a, &b] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

fn tables(count: usize) -> Result<(Vec<String>, Schema), Failure> {
    let names: Vec<String> = (0..count).map(|n| format!("table_{n}")).collect();
    let mut schema: Value = serde_json::from_str(SCHEMA)?;
    let table = schema["tables"][0].clone();
    schema["tables"] = Value::Array(
        names
            .iter()
            .map(|name| {
                let mut table = table.clone();
                table["name"] = json!(name);
                table
            })
            .collect(),
    );
    Ok((names, Schema::parse(&schema.to_string())?))
}

#[tokio::test]
async fn bootstrap_asks_for_the_offers_and_frontiers_of_all_scopes_in_one_request_each()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (names, schema) = tables(12)?;
            let a = enrolled_schema(&root.path().join("a"), &hub, "a", None, &schema).await?;
            let b = enrolled_schema(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Read)),
                &schema,
            )
            .await?;
            let peer = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            b.bootstrap_intent.join(peer).await?;
            let expected = b
                .bootstrap_intent
                .load()
                .await?
                .ok_or("the join records an intent")?;
            let contact = b
                .settings
                .lock()
                .await
                .targets()
                .into_iter()
                .find(|(node, _)| *node == peer)
                .ok_or("owner contact")?
                .1;
            let service = b.current().ok_or("service")?;
            let upstream = Upstream {
                link: b
                    .request_link(&*service.transport, peer, &contact, false)
                    .await?,
                observations: &b.observations,
                peer,
                contacts: None,
                refresh_control: true,
                just_admitted: None,
                control_started: Default::default(),
                renew_from: None,
                keep: None,
            };
            let scopes = b.app_scopes();
            assert_eq!(scopes.len(), names.len());
            let sent = |family| {
                upstream
                    .link
                    .traffic()
                    .families
                    .get(family)
                    .copied()
                    .unwrap_or_default()
            };
            let (offers, frontiers) = (sent("checkpoints"), sent("frontiers"));
            let mut transfer = sync::Transfer::default();
            let completed = sync::bootstrap(
                &b.replica,
                &upstream,
                &scopes,
                &b.bootstrap_intent,
                expected,
                &mut transfer,
                None,
            )
            .await?;
            assert!(transfer.failed.is_empty(), "{:?}", transfer.failed);
            assert!(
                completed.is_some(),
                "empty tables the issuer holds need no import"
            );
            assert_eq!(
                sent("checkpoints") - offers,
                1,
                "the checkpoint offers of all scopes share one request"
            );
            assert_eq!(
                sent("frontiers") - frontiers,
                1,
                "the scopes without an offer share one frontier request"
            );
            for node in [&a, &b] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn many_changed_scopes_reconcile_with_a_channel_left_for_publication() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (names, schema) = tables(6)?;
            let a = enrolled_schema(&root.path().join("a"), &hub, "a", None, &schema).await?;
            let b = enrolled_schema(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Read)),
                &schema,
            )
            .await?;
            let sql = a.sql_session(SqlOptions::default()).await?;
            for (index, name) in names.iter().enumerate() {
                sql.run("BEGIN", Vec::new()).await?;
                sql.run(
                    &format!("INSERT INTO {name}(key,title) VALUES('1','Milk')"),
                    Vec::new(),
                )
                .await?;
                sql.commit(commitment("rocky.sdk.mutation.v1", &[index as u8 + 1; 32]))
                    .await?;
            }
            let peer = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let contact = b
                .settings
                .lock()
                .await
                .targets()
                .into_iter()
                .find(|(node, _)| *node == peer)
                .ok_or("owner contact")?
                .1;
            let service = b.current().ok_or("service")?;
            let upstream = Upstream {
                link: b
                    .request_link(&*service.transport, peer, &contact, false)
                    .await?,
                observations: &b.observations,
                peer,
                contacts: None,
                refresh_control: true,
                just_admitted: None,
                control_started: Default::default(),
                renew_from: None,
                keep: None,
            };
            let scopes = b.app_scopes();
            assert_eq!(scopes.len(), names.len());
            let (_, transfer) =
                sync::reconcile(&b.replica, &upstream, &scopes, |_| {}, None).await?;
            assert!(transfer.failed.is_empty(), "{:?}", transfer.failed);
            for scope in &scopes {
                assert!(
                    transfer
                        .scopes
                        .iter()
                        .any(|(known, moved)| known == scope && moved.pulled == 1)
                );
            }
            assert!(
                upstream.link.traffic().peak_channels
                    <= usize::from(rocky_secure::network::link::CHANNELS) - 3,
                "planning closes before row transfers fan out, leaving a request slot free"
            );
            for node in [&a, &b] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn approving_a_checkpoint_that_no_blocker_names_is_refused() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let refused = a.approve_checkpoint("00".repeat(32).parse()?).await;
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|error| error.to_string().contains("no blocker names")),
                "{refused:?}"
            );
            a.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_table_that_keeps_no_last_copy_gives_nothing_up() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let named = crate::Blocker {
                scope: "items".into(),
                kind: crate::BlockerKind::LastCopy {
                    id: "00".repeat(32),
                    waiting: 0,
                    saved: true,
                    review: false,
                    entries: 1,
                    writers: Vec::new(),
                },
                clears_by: crate::ClearsBy::AnyPeer,
                since: None,
            };
            let refused = a.give_up_last_copy(&named).await;
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|error| error.to_string().contains("keeps no last copy")),
                "{refused:?}"
            );
            a.detach().await;
            Ok(())
        })
        .await
}

async fn slow_tables(
    root: &std::path::Path,
    hub: &Arc<Hub>,
    count: usize,
    gaps: &[u8],
) -> Result<(Arc<Node>, Arc<Node>, Vec<String>), Failure> {
    let (names, schema) = tables(count)?;
    let source = enrolled_schema(&root.join("source"), hub, "source", None, &schema).await?;
    let reader = enrolled_schema(
        &root.join("reader"),
        hub,
        "reader",
        Some((&source, crate::Access::Read)),
        &schema,
    )
    .await?;
    let sql = source.sql_session(SqlOptions::default()).await?;
    for (table, (name, rows)) in names.iter().zip(gaps).enumerate() {
        for key in 0..*rows {
            sql.run("BEGIN", vec![]).await?;
            sql.run(
                &format!("INSERT INTO {name}(key,title) VALUES(?,?)"),
                vec![
                    SqlValue::Text(key.to_string()),
                    SqlValue::Text("x".repeat(96 * 1024)),
                ],
            )
            .await?;
            sql.commit(commitment("rocky.sdk.mutation.v1", &[table as u8, key]))
                .await?;
        }
    }
    hub.set_distance(
        "reader",
        "source",
        Duration::from_millis(50),
        Some(1_000_000),
    );

    Ok((source, reader, names))
}

#[tokio::test(start_paused = true)]
async fn two_row_streams_share_one_megabit_without_losing_the_link() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (source, reader, names) = slow_tables(root.path(), &hub, 2, &[12, 12]).await?;
            let (peer, contact) = listing::contact_of(&reader, &source).await?;
            let service = reader.current().ok_or("receiver")?;
            let link = reader
                .request_link(&*service.transport, peer, &contact, false)
                .await?;
            let scopes = reader.app_scopes();
            assert_eq!(scopes.len(), 2);
            let mut first = link.open().await?;
            let mut second = link.open().await?;
            let quota = rocky_secure::MAX_SECURE_FRAME / 2;
            let (a, b) = tokio::join!(
                first.catch_up(&reader.replica, scopes[0], quota),
                second.catch_up(&reader.replica, scopes[1], quota),
            );
            for report in [a?, b?] {
                assert_eq!(
                    (report.frames, report.lag, report.exhausted),
                    (12, 0, false)
                );
            }
            assert!(!link.is_closed());
            first.close().await?;
            second.close().await?;
            for name in names {
                let query = format!("SELECT count(*) FROM {name}");
                assert_eq!(
                    read_rows(&reader, &query).await?,
                    vec![vec![SqlValue::Integer(12)]]
                );
            }
            reader.detach().await;
            source.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn six_tables_and_a_live_write_share_one_megabit_in_one_pass() -> Result<(), Failure> {
    const GAPS_WHOSE_WINDOWS_END_APART: [u8; 6] = [12, 45, 45, 30, 30, 30];
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (source, reader, names) =
                slow_tables(root.path(), &hub, 7, &GAPS_WHOSE_WINDOWS_END_APART).await?;
            let (peer, contact) = listing::contact_of(&reader, &source).await?;
            let service = reader.current().ok_or("receiver")?;
            let upstream = Upstream {
                link: reader
                    .request_link(&*service.transport, peer, &contact, false)
                    .await?,
                observations: &reader.observations,
                peer,
                contacts: None,
                refresh_control: true,
                just_admitted: None,
                control_started: Default::default(),
                renew_from: None,
                keep: None,
            };
            let live = &names[6];
            let mut received = reader.replica.observe_tables(Some(&[live]))?;
            let scopes = reader.app_scopes();
            let mut written = hub.written();
            let during = *written.borrow() + 2 * 1024 * 1024;
            let publish = async {
                written.wait_for(|bytes| *bytes >= during).await?;
                source.automatic.store(true, Ordering::SeqCst);
                let sql = source.sql_session(SqlOptions::default()).await?;
                sql.run("BEGIN", vec![]).await?;
                sql.run(
                    &format!("INSERT INTO {live}(key,title) VALUES('live','arrived')"),
                    vec![],
                )
                .await?;
                sql.commit(commitment("rocky.sdk.mutation.v1", b"live"))
                    .await?;
                received.next().await?;
                Ok::<_, Failure>(())
            };
            let pass = sync::reconcile(&reader.replica, &upstream, &scopes, |_| {}, None);
            tokio::pin!(pass);
            tokio::select! {
                result = publish => result?,
                result = &mut pass => panic!("pass ended before live delivery: {result:?}"),
            }
            let (remaining, transfer) = pass.await?;
            let events = source.activity.after(0).events;
            assert!(
                !events.iter().any(|event| matches!(
                    event.detail,
                    crate::activity::ActivityKind::LinkSignalFailed { .. }
                )),
                "{events:?}"
            );
            assert!(transfer.failed.is_empty(), "{transfer:?}");
            assert!(transfer.unfinished.is_empty(), "{transfer:?}");
            assert_eq!(remaining, sync::Remaining::Nothing);
            assert_eq!(transfer.scopes.len(), 6);
            assert_eq!(upstream.link.traffic().receipts, 1);
            assert!(!upstream.link.is_closed());
            for (name, rows) in names.iter().zip(GAPS_WHOSE_WINDOWS_END_APART) {
                assert_eq!(
                    read_rows(&reader, &format!("SELECT count(*) FROM {name}")).await?,
                    vec![vec![SqlValue::Integer(rows.into())]]
                );
            }
            assert_eq!(
                read_rows(&reader, &format!("SELECT title FROM {live}")).await?,
                vec![vec![SqlValue::Text("arrived".into())]]
            );
            reader.detach().await;
            source.detach().await;
            Ok(())
        })
        .await
}
