use super::*;
use rocky_secure::network::{ContactHandler, ContactHint, ContactRequest, ContactResponse};

async fn contact(from: &Node, to: &Node) -> Result<PublicKey, Failure> {
    let link = to.network.read().await;
    let uri = to
        .settings
        .lock()
        .await
        .contact(&to.vault, &*link.as_ref().ok_or("link")?.transport)
        .await?
        .0;
    from.configure(|settings| settings.add_peer(&from.vault, &uri))
        .await
}
async fn pass(node: &Node) -> Result<Value, Failure> {
    let link = node.network.read().await;
    Ok(node.sync(&*link.as_ref().ok_or("link")?.transport).await?.0)
}
async fn background(node: &Node) -> Result<Value, Failure> {
    let link = node.network.read().await;
    let transport = &*link.as_ref().ok_or("link")?.transport;
    let (report, _) = node
        .reconciliation_pass(Some(transport), true, false)
        .await?;
    Ok(serde_json::to_value(report)?)
}
fn writer() -> crate::Access {
    crate::Access::Full
}

#[tokio::test]
async fn one_contact_hands_over_a_second_and_answers_a_request_for_a_third() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(&root.path().join("b"), &hub, "b", Some((&a, writer()))).await?;
            let c = enrolled(&root.path().join("c"), &hub, "c", Some((&a, writer()))).await?;
            let d = enrolled(&root.path().join("d"), &hub, "d", Some((&a, writer()))).await?;
            let c_key = contact(&a, &c).await?;
            let d_key = contact(&a, &d).await?;
            let a_link = a.network.read().await;
            let c_contact = a.settings.lock().await.peers[&c_key].clone();
            a.reconcile(
                &*a_link.as_ref().ok_or("link")?.transport,
                c_key,
                &c_contact,
                false,
            )
            .await?;
            drop(a_link);
            assert_eq!(b.settings.lock().await.peers.len(), 1);
            pass(&b).await?;
            assert_eq!(
                b.settings.lock().await.contact_meta[&c_key].source,
                "handover"
            );
            assert!(!b.settings.lock().await.peers.contains_key(&d_key));
            let b_link = b.network.read().await;
            assert_eq!(
                b.request_contact(
                    &*b_link.as_ref().ok_or("link")?.transport,
                    secure_node_id(d_key)
                )
                .await?
                .map(|key| key.to_hex()),
                Some(d_key.to_hex())
            );
            drop(b_link);
            assert_eq!(
                b.settings.lock().await.contact_meta[&d_key].source,
                "request"
            );
            let a_key = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            b.configure(|settings| {
                settings.forget_peer(a_key);
                Ok(())
            })
            .await?;
            pass(&b).await?;
            assert!(hub.dials_to("c") > 1);
            assert!(
                b.reached()?
                    .get(&d_key)
                    .is_some_and(|last| last.error.is_none())
            );
            for node in [&a, &b, &c, &d] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
#[tokio::test]
async fn a_removed_peer_is_not_learned_again_until_the_application_adds_it() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(&root.path().join("b"), &hub, "b", Some((&a, writer()))).await?;
            let c = enrolled(&root.path().join("c"), &hub, "c", Some((&a, writer()))).await?;
            let a_key = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let c_key = PrivateKey::from_bytes(&c.vault.get("node")?).public_key();
            let handover = || ContactRequest::Handover {
                contacts: vec![ContactHint {
                    node: c_key,
                    routes: vec!["memory:c".into()],
                    trusted: false,
                }],
            };
            b.answer(a_key, handover()).await?;
            assert!(b.settings.lock().await.peers.contains_key(&c_key));
            b.remove_peer(c_key).await?;
            b.remove_peer(c_key).await?;
            b.answer(a_key, handover()).await?;
            assert!(
                !b.settings.lock().await.peers.contains_key(&c_key),
                "a handover does not bring a removed peer back"
            );
            let saved = b.settings.lock().await.to_bytes()?;
            assert!(
                crate::enrollment::Settings::from_bytes(&saved)?.peer_removed(&c_key),
                "the removal survives a restart"
            );
            contact(&b, &c).await?;
            assert!(!b.settings.lock().await.peer_removed(&c_key));
            for node in [&a, &b, &c] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
#[tokio::test]
async fn a_sufficient_local_peer_is_the_only_dial_and_reports_the_skipped_issuer()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(&root.path().join("b"), &hub, "b", Some((&a, writer()))).await?;
            let c = enrolled(&root.path().join("c"), &hub, "c", Some((&a, writer()))).await?;
            let key = contact(&b, &c).await?;
            b.configure(|settings| {
                settings.contact_meta.get_mut(&key).ok_or("meta")?.local = true;
                Ok(())
            })
            .await?;
            let dials = hub.dials_to("a");
            assert_eq!(completed_peers(&pass(&b).await?), 1);
            assert_eq!(hub.dials_to("a"), dials);
            let peers = b.observed_peers().await;
            assert_eq!(
                peers
                    .iter()
                    .find(|peer| peer.node == crate::DeviceId::new(key))
                    .ok_or("local")?
                    .choice,
                crate::PeerChoice::SelectedLocal
            );
            assert_eq!(
                peers
                    .iter()
                    .find(|peer| peer.is_issuer)
                    .ok_or("issuer")?
                    .choice,
                crate::PeerChoice::Covered
            );
            assert!(!b.reached()?.get(&key).ok_or("reached")?.held.is_empty());
            assert!(
                b.vault
                    .load_bytes("discovery")?
                    .is_none_or(|bytes| !bytes.is_empty())
            );
            for node in [&a, &b, &c] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
async fn unreachable(root: &std::path::Path, hub: &Arc<Hub>) -> Result<Arc<Node>, Failure> {
    let a = enrolled(&root.join("a"), hub, "a", None).await?;
    let key = PrivateKey::new().public_key();
    a.configure(|settings| {
        settings.learn_contact(
            &a.vault,
            ContactHint {
                node: key,
                routes: vec!["memory:gone".into()],
                trusted: false,
            },
            "handover",
            now()?,
        )
    })
    .await?;
    Ok(a)
}
#[derive(Clone, Default)]
struct ExchangeSpans {
    open: Arc<std::sync::Mutex<BTreeMap<u64, BTreeMap<String, String>>>>,
    closed: Arc<std::sync::Mutex<Vec<BTreeMap<String, String>>>>,
}
struct SpanFields<'a>(&'a mut BTreeMap<String, String>);
impl tracing::field::Visit for SpanFields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().into(), format!("{value:?}"));
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }
}
impl<S> tracing_subscriber::Layer<S> for ExchangeSpans
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attributes: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        _: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if attributes.metadata().name() == "exchange" {
            let mut fields = BTreeMap::new();
            attributes.record(&mut SpanFields(&mut fields));
            self.open
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id.into_u64(), fields);
        }
    }
    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        _: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if let Some(fields) = self
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&id.into_u64())
        {
            values.record(&mut SpanFields(fields));
        }
    }
    fn on_close(&self, id: tracing::span::Id, _: tracing_subscriber::layer::Context<'_, S>) {
        let ended = self
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id.into_u64());
        if let Some(fields) = ended {
            self.closed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(fields);
        }
    }
}
#[tokio::test]
async fn a_failed_exchange_span_names_the_error_kind_and_its_bounded_text() -> Result<(), Failure> {
    use tracing_subscriber::layer::SubscriberExt;
    let spans = ExchangeSpans::default();
    let _recording =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(spans.clone()));
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = unreachable(root.path(), &hub).await?;
            pass(&a).await?;
            a.detach().await;
            Ok::<_, Failure>(())
        })
        .await?;
    let closed = spans.closed.lock().unwrap_or_else(PoisonError::into_inner);
    let failed = closed
        .iter()
        .find(|fields| fields.get("outcome").map(String::as_str) == Some("error"))
        .ok_or("no exchange span closed with an error")?;
    assert_eq!(
        failed.get("error_kind").map(String::as_str),
        Some("transport"),
        "{failed:?}"
    );
    let error = failed.get("error").ok_or("the span names no error text")?;
    assert!(!error.is_empty() && error.len() <= 256, "{failed:?}");
    Ok(())
}
#[tokio::test]
async fn an_unreachable_contact_costs_no_dial_during_its_backoff() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = unreachable(root.path(), &hub).await?;
            assert_eq!(completed_peers(&background(&a).await?), 0);
            let dials = hub.dials_to("gone");
            let report = background(&a).await?;
            assert_eq!(completed_peers(&report), 0);
            assert_eq!(report["peers"][0]["skip"], "backoff");
            assert_eq!(hub.dials_to("gone"), dials);
            assert_eq!(
                a.observed_peers().await[0].choice,
                crate::PeerChoice::Backoff
            );
            a.detach().await;
            Ok(())
        })
        .await
}
#[tokio::test]
async fn a_sync_the_app_asks_for_dials_a_peer_in_backoff_and_reports_its_failure()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = unreachable(root.path(), &hub).await?;
            background(&a).await?;
            assert_eq!(
                background(&a).await?["peers"][0]["skip"],
                "backoff",
                "background passes wait out the failed peer's backoff"
            );
            let dials = hub.dials_to("gone");
            let report = pass(&a).await?;
            assert!(hub.dials_to("gone") > dials, "the asked-for sync dials now");
            let attempts = report["peers"][0]["attempts"]
                .as_array()
                .ok_or("attempts")?;
            assert!(
                attempts
                    .iter()
                    .any(|attempt| attempt["outcome"] == "failed"),
                "{report}"
            );
            assert_eq!(
                background(&a).await?["peers"][0]["skip"],
                "backoff",
                "the failure grows the backoff the background passes wait out"
            );
            a.detach().await;
            Ok(())
        })
        .await
}
#[tokio::test]
async fn revoked_peers_receive_no_contact_or_discovery_material_and_are_unknown_to_requests()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(&root.path().join("b"), &hub, "b", Some((&a, writer()))).await?;
            let c = enrolled(&root.path().join("c"), &hub, "c", Some((&a, writer()))).await?;
            let c_key = PrivateKey::from_bytes(&c.vault.get("node")?).public_key();
            let c_identity = c.settings.lock().await.identity;
            a.revoke(crate::enrollment::Revoke::Identity(c_identity))
                .await?;
            assert!(c.vault.load_bytes("discovery")?.is_none());
            let link = c.network.read().await;
            let stream = link
                .as_ref()
                .ok_or("link")?
                .transport
                .connect("memory:a", Protocol::Link, None)
                .await?;
            let a_key = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            assert!(
                rocky_secure::network::link::Link::open(
                    stream,
                    &c.replica,
                    PrivateKey::from_bytes(&c.vault.get("node")?),
                    c.settings.lock().await.credentials.clone(),
                    Some(a_key),
                )
                .await
                .is_err()
            );
            drop(link);
            assert!(c.vault.load_bytes("discovery")?.is_none());
            let route = "memory:route-learned-in-admitted-session-never-replicated";
            let hinted = PrivateKey::new().public_key();
            a.configure(|settings| {
                settings.learn_contact(
                    &a.vault,
                    ContactHint {
                        node: hinted,
                        routes: vec![route.into()],
                        trusted: false,
                    },
                    "handover",
                    now()?,
                )
            })
            .await?;
            a.handover
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(hinted);
            pass(&b).await?;
            assert_eq!(
                b.settings.lock().await.peers[&hinted].routes[0].as_str(),
                route
            );
            let b_key = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            for id in [secure_node_id(c_key), rocky_core::NodeId([3; 16])] {
                let ContactResponse::Contact { contact } = a
                    .answer(b_key, ContactRequest::Request { node: id })
                    .await?
                else {
                    return Err("response".into());
                };
                assert!(contact.is_none());
            }
            let ContactResponse::Handover { contacts } = a
                .answer(
                    b_key,
                    ContactRequest::Handover {
                        contacts: Vec::new(),
                    },
                )
                .await?
            else {
                return Err("response".into());
            };
            assert!(contacts.iter().all(|contact| contact.node != c_key));
            let a_topic = a
                .settings
                .lock()
                .await
                .advance_discovery_topics(&a.vault, now()?)?
                .0;
            let b_topic = b
                .settings
                .lock()
                .await
                .advance_discovery_topics(&b.vault, now()?)?
                .0;
            assert_eq!(a_topic, b_topic);
            let db = rusqlite::Connection::open(root.path().join("b/rocky.sqlite"))?;
            let dump: String =
                db.query_row("SELECT group_concat(sql) FROM sqlite_master", [], |row| {
                    row.get(0)
                })?;
            assert!(!dump.contains("discovery"));
            assert!(!dump.contains("contact_meta"));
            assert!(
                !rocky_secure::read_authority_entry(
                    &b.path,
                    crate::enrollment::AUTHORITY_IDENTITY_KEY,
                )?
                .is_some_and(|(bytes, _)| String::from_utf8_lossy(&bytes).contains("discovery"))
            );
            let state: Value = serde_json::from_slice(
                &b.vault.load_bytes("discovery")?.ok_or("discovery state")?,
            )?;
            let mut needles = vec![serde_json::from_value::<Vec<u8>>(
                state["root"]["value"].clone(),
            )?];
            for value in state["values"].as_object().ok_or("values")?.values() {
                needles.push(serde_json::from_value::<Vec<u8>>(value["value"].clone())?);
            }
            let encoded: Vec<_> = needles
                .iter()
                .map(serde_json::to_vec)
                .collect::<Result<_, _>>()?;
            needles.extend(encoded);
            needles.push(route.as_bytes().to_vec());
            for table in db
                .prepare("SELECT name FROM sqlite_master WHERE type='table'")?
                .query_map([], |row| row.get::<_, String>(0))?
            {
                let table = table?;
                if table == "secure_authority_state" {
                    continue;
                }
                let mut statement =
                    db.prepare(&format!("SELECT * FROM \"{}\"", table.replace('"', "\"\"")))?;
                let columns = statement.column_count();
                let mut rows = statement.query([])?;
                while let Some(row) = rows.next()? {
                    for index in 0..columns {
                        let bytes = match row.get_ref(index)? {
                            rusqlite::types::ValueRef::Text(bytes)
                            | rusqlite::types::ValueRef::Blob(bytes) => bytes,
                            _ => continue,
                        };
                        for needle in &needles {
                            assert!(!bytes.windows(needle.len()).any(|part| part == needle));
                            let hex = HEXLOWER.encode(needle);
                            assert!(!bytes.windows(hex.len()).any(|part| part == hex.as_bytes()));
                        }
                    }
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
async fn contact_requests_are_bounded_and_a_wrong_node_hash_is_refused() -> Result<(), Failure> {
    struct Misleading(PublicKey);
    impl ContactHandler for Misleading {
        fn answer(
            &self,
            _peer: PublicKey,
            _request: ContactRequest,
        ) -> rocky_secure::network::ContactFuture<'_> {
            Box::pin(async {
                Ok(ContactResponse::Contact {
                    contact: Some(ContactHint {
                        node: self.0,
                        routes: vec!["memory:false-hint".into()],
                        trusted: false,
                    }),
                })
            })
        }
    }
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(&root.path().join("b"), &hub, "b", Some((&a, writer()))).await?;
            let a_key = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            for misleading in [false, true] {
                let (mut session, mut serving) = link_sessions(&b, &a).await?;
                let node = a.clone();
                let task = tokio::task::spawn_local(async move {
                    if misleading {
                        serving
                            .serve_with_contacts(&node.replica, &Misleading(a_key))
                            .await?;
                    } else {
                        serving.serve_with_contacts(&node.replica, &*node).await?;
                    }
                    Ok::<_, Failure>(())
                });
                if misleading {
                    assert!(
                        session
                            .exchange_contacts(ContactRequest::Request {
                                node: rocky_core::NodeId([4; 16])
                            })
                            .await
                            .is_err()
                    );
                } else {
                    for _ in 0..8 {
                        let ContactResponse::Contact { contact } = session
                            .exchange_contacts(ContactRequest::Request {
                                node: rocky_core::NodeId([4; 16]),
                            })
                            .await?
                        else {
                            return Err("contact response".into());
                        };
                        assert!(contact.is_none());
                    }
                    assert!(
                        session
                            .exchange_contacts(ContactRequest::Request {
                                node: rocky_core::NodeId([4; 16])
                            })
                            .await
                            .is_err()
                    );
                }
                session.close().await?;
                task.await??;
            }
            for node in [&a, &b] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_needed_partition_reaches_its_keyless_custody_peer_within_two_passes()
-> Result<(), Failure> {
    tokio::task::LocalSet::new().run_until(async {
        let schema = Schema::parse(r#"{"application":"mesh_partition","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"list","type":"text","not_null":true},{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true}],"primary_key":["list","key"],"partition_by":["list"]}],"roles":[{"name":"outsider","tables":[{"table":"items","access":"read"}],"per_partition":["items"]}]}"#)?;
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let a = enrolled_schema(&root.path().join("a"), &hub, "a", None, &schema).await?;
        let b = enrolled_schema(&root.path().join("b"), &hub, "b", Some((&a, crate::Access::Read)), &schema).await?;
        let outsider = crate::Access::Role(crate::RoleName::from_static("outsider"));
        let c = enrolled_schema(&root.path().join("c"), &hub, "c", Some((&a, outsider)), &schema).await?;
        let d = enrolled_schema(&root.path().join("d"), &hub, "d", Some((&a, crate::Access::Store)), &schema).await?;
        let target = crate::PartitionTarget::Table { table: "items".into(), values: vec![SqlValue::Text("only-custody".into())] };
        a.create_partition(&target).await?;
        pass(&b).await?;
        let sql = a.sql_session(SqlOptions::default()).await?;
        sql.run("BEGIN", Vec::new()).await?;
        sql.run("INSERT INTO items(list,key,title) VALUES('only-custody','k','custody row')", Vec::new()).await?;
        sql.run("COMMIT", Vec::new()).await?;
        let custody = contact(&a, &d).await?;
        a.configure(|settings| {
            for peer in settings.peers.keys().copied().collect::<Vec<_>>() {
                if peer != custody {
                    settings.forget_peer(peer);
                }
            }
            Ok(())
        }).await?;
        pass(&a).await?;
        a.detach().await;
        let d_key = contact(&b, &d).await?;
        let c_key = contact(&b, &c).await?;
        let a_key = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
        b.configure(|settings| { settings.forget_peer(a_key); settings.contact_meta.get_mut(&c_key).ok_or("local")?.local = true; Ok(()) }).await?;
        pass(&b).await?;
        pass(&b).await?;
        {
        let reached = b.reached()?;
        assert!(reached.get(&c_key).is_some_and(|last| !last.refused.is_empty() || last.error.is_some()));
        let held = &reached.get(&d_key).ok_or("custody was not reached")?.held;
        assert!(b.scopes().iter().filter(|scope| !b.domain().partitioned_table(scope)).all(|scope| held.contains(scope)));
        assert!(hub.dials_to("d") > 0);
        }
        let rows = read_rows(&b, "SELECT title FROM items").await?;
        assert_eq!(rows[0][0], SqlValue::Text("custody row".into()));
        for node in [&a, &b, &c, &d] { node.detach().await; }
        Ok(())
    }).await
}

#[tokio::test(start_paused = true)]
async fn handover_survives_an_earlier_successful_pass() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(change_driven::frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let c = enrolled(&root.path().join("c"), &hub, "c", Some((&a, writer()))).await?;
            let c_key = contact(&a, &c).await?;
            pass(&a).await?;
            pass(&a).await?;
            let b = enrolled(&root.path().join("b"), &hub, "b", Some((&a, writer()))).await?;
            assert_eq!(b.settings.lock().await.peers.len(), 1);
            pass(&b).await?;
            assert_eq!(
                b.settings.lock().await.contact_meta[&c_key].source,
                "handover"
            );
            for node in [&a, &b, &c] {
                node.detach().await;
            }
            Ok(())
        }))
        .await
}
