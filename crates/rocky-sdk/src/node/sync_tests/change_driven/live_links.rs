use super::*;
use crate::test_snapshot as snap;
use rocky_secure::network::link;

#[derive(Debug, Default)]
struct PublicationTraffic {
    sessions: usize,
    families: BTreeMap<&'static str, usize>,
    messages: BTreeMap<&'static str, usize>,
    signed_bytes: usize,
    data_frames: Vec<usize>,
    queue_us: Vec<u64>,
    receipts: usize,
    repair_scopes: usize,
    repair_all: usize,
    repair_reasons: BTreeMap<rocky_secure::network::PublicationRepairReason, usize>,
}

fn traffic_snapshot(a: &Link, b: &Link) -> Vec<link::channels::Traffic> {
    a.live
        .traffic()
        .into_iter()
        .chain(b.live.traffic())
        .collect()
}

impl PublicationTraffic {
    fn between(before: &[link::channels::Traffic], after: Vec<link::channels::Traffic>) -> Self {
        assert_eq!(
            before.len(),
            after.len(),
            "link replacement during publication"
        );
        let mut delta = Self::default();
        for (before, after) in before.iter().zip(after) {
            delta.sessions += after.sessions - before.sessions;
            delta.signed_bytes += after.signed_bytes - before.signed_bytes;
            delta
                .data_frames
                .push(after.data_frames - before.data_frames);
            delta.receipts += after.receipts - before.receipts;
            delta.repair_scopes += after.repair_scopes - before.repair_scopes;
            delta.repair_all += after.repair_all - before.repair_all;
            for (key, count) in after.families {
                let count = count - before.families.get(key).copied().unwrap_or_default();
                if count > 0 {
                    *delta.families.entry(key).or_default() += count;
                }
            }
            for (key, count) in after.publication_parts {
                let count = count
                    - before
                        .publication_parts
                        .get(key)
                        .copied()
                        .unwrap_or_default();
                if count > 0 {
                    *delta.messages.entry(key).or_default() += count;
                }
            }
            for (key, count) in after.repair_reasons {
                let count = count - before.repair_reasons.get(&key).copied().unwrap_or_default();
                if count > 0 {
                    *delta.repair_reasons.entry(key).or_default() += count;
                }
            }
            if after.intakes > before.intakes {
                delta
                    .queue_us
                    .push(after.last_queue_us.expect("intake queue measurement"));
            }
        }
        delta
    }
    fn assert_complete(&self) {
        assert_eq!(self.sessions, 2, "one channel's two endpoints: {self:?}");
        assert_eq!(
            self.families,
            [("chains", 1), ("publication", 4)].into(),
            "unexpected control/discovery/row traffic: {self:?}"
        );
        assert_eq!(
            self.messages,
            ["start", "chains", "page", "finish", "receipt"]
                .into_iter()
                .map(|part| (part, 1))
                .collect(),
            "{self:?}"
        );
        assert_eq!(self.receipts, 1, "{self:?}");
        assert_eq!(self.repair_scopes, 0, "{self:?}");
        assert_eq!(self.repair_all, 0, "{self:?}");
        assert!(self.repair_reasons.is_empty(), "{self:?}");
        assert_eq!(self.queue_us.len(), 1, "{self:?}");
    }
    fn assert_framed(&self, link_messages: [usize; 2]) {
        assert_eq!(
            self.data_frames.len(),
            2,
            "one live link per node: {self:?}"
        );
        assert_eq!(
            link_messages,
            [self.data_frames[0] + 2, self.data_frames[1] + 1],
            "the publisher frames its declaration, its message fragments and the channel close; the receiver its receipt fragments and the channel close: {self:?}"
        );
    }
}

async fn pair(root: &std::path::Path, hub: &Arc<Hub>) -> Result<(Arc<Node>, Arc<Node>), Failure> {
    pair_with_access(root, hub, crate::Access::Read).await
}

async fn pair_with_access(
    root: &std::path::Path,
    hub: &Arc<Hub>,
    access: crate::Access,
) -> Result<(Arc<Node>, Arc<Node>), Failure> {
    let a = enrolled(&root.join("a"), hub, "a", None).await?;
    let b = enrolled(&root.join("b"), hub, "b", Some((&a, access))).await?;
    targets(&a, std::slice::from_ref(&b)).await?;
    targets(&b, std::slice::from_ref(&a)).await?;
    start(&a, true).await?;
    start(&b, true).await?;
    until(|| {
        a.current().is_some_and(|s| s.live.len() == 1)
            && b.current().is_some_and(|s| s.live.len() == 1)
    })
    .await;
    settled(&a).await;
    settled(&b).await;
    Ok((a, b))
}

fn assert_refused_as_busy<T>(greeted: Result<T, rocky_secure::Error>) {
    let refusal = greeted.err();
    assert!(
        matches!(&refusal, Some(rocky_secure::Error::Application(cause))
            if cause.is::<rocky_secure::network::link::Busy>()),
        "an over-budget link is refused as busy, not {refusal:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_contact_request_reuses_the_open_link() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let requested = PrivateKey::new().public_key();
            a.configure(|settings| {
                settings.peers.insert(
                    requested,
                    Contact {
                        routes: vec![
                            crate::Route::try_from(String::from("memory:contact-only"))
                                .expect("a route"),
                        ],
                    },
                );
                Ok(())
            })
            .await?;
            let before = [hub.dials_to("a"), hub.dials_to("b")];
            let reply = b
                .request_contact(&*transport(&b).await?, secure_node_id(requested))
                .await?;
            assert_eq!(reply, Some(requested));
            assert!(b.settings.lock().await.peers.contains_key(&requested));
            assert_eq!([hub.dials_to("a"), hub.dials_to("b")], before);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn committed_edit_publishes_on_the_link_without_receiver_reconcile() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service_a = a.current().ok_or("service")?;
            let service_b = b.current().ok_or("service")?;
            until(|| {
                !service_a.live.publishing_or_receiving()
                    && !service_b.live.publishing_or_receiving()
            })
            .await;
            let before = [hub.dials_to("a"), hub.dials_to("b")];
            let messages = [hub.link_messages("a"), hub.link_messages("b")];
            let activity = snap::Snapshot::snapshot(b.activity.after(0))["token"]
                .as_str()
                .ok_or("activity token")?
                .parse()?;
            let traffic_before = traffic_snapshot(&service_a, &service_b);
            let bytes_before = *hub.written().borrow();
            let mut changes = b.replica.observe_tables(Some(&["items"]))?;
            let (committed, observed) = tokio::join!(
                async {
                    add(&a, 1).await?;
                    Ok::<_, Failure>(std::time::Instant::now())
                },
                async {
                    let change = changes.next().await?;
                    assert!(change.causes.contains(&rocky_storage::observe::Cause::Sync));
                    let notified = std::time::Instant::now();
                    assert_eq!(rows(&b).await?, ["1"]);
                    Ok::<_, Failure>((notified, std::time::Instant::now()))
                }
            );
            let committed = committed?;
            let (notified, snapshot) = observed?;
            settled(&a).await;
            settled(&b).await;
            until(|| {
                !service_a.live.publishing_or_receiving()
                    && !service_b.live.publishing_or_receiving()
            })
            .await;
            assert_eq!(rows(&b).await?, ["1"]);
            let traffic = PublicationTraffic::between(&traffic_before, traffic_snapshot(&service_a, &service_b));
            traffic.assert_complete();
            let notification_us = if notified >= committed { notified.duration_since(committed).as_micros() as i128 }
                else { -(committed.duration_since(notified).as_micros() as i128) };
            eprintln!("tiny publication diagnostic: commit_return_to_notification_us={notification_us} notification_to_snapshot_us={} framed_signed_link_bytes={} traffic={traffic:?}",
                snapshot.duration_since(notified).as_micros(), *hub.written().borrow() - bytes_before);
            eprintln!(
                "tiny publication complete link messages: {:?}",
                [
                    hub.link_messages("a") - messages[0],
                    hub.link_messages("b") - messages[1]
                ]
            );
            assert_eq!(hub.dials_to("b"), before[1], "publisher must not dial");
            assert_eq!(hub.dials_to("a"), before[0], "receiver must not dial");
            traffic.assert_framed([
                hub.link_messages("a") - messages[0],
                hub.link_messages("b") - messages[1],
            ]);
            assert!(
                snap::Snapshot::snapshot(b.activity.after(activity))["events"]
                    .as_array()
                    .ok_or("events")?
                    .iter()
                    .all(|event| event["kind"] != "peer_reconciliation_completed"
                        && event["kind"] != "rows_synced")
            );
            let idle = hub.counts();
            for _ in 0..4 {
                tokio::time::advance(Duration::from_secs(15)).await;
                for _ in 0..100 {
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(
                hub.counts(),
                idle,
                "an idle link opens no new streams as time passes"
            );
            assert_eq!(a.current().ok_or("service")?.live.len(), 1);
            assert_eq!(b.current().ok_or("service")?.live.len(), 1);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn reverse_opened_link_delivers_when_receiver_cannot_be_dialed() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            targets(&b, std::slice::from_ref(&a)).await?;
            a.automatic.store(true, Ordering::SeqCst);
            hub.stall_peer("b", true);
            start(&b, true).await?;
            until(|| {
                a.current().is_some_and(|s| s.live.len() == 1)
                    && b.current().is_some_and(|s| s.live.len() == 1)
            })
            .await;
            settled(&b).await;
            let before = hub.dials_to("b");
            add(&a, 1).await?;
            until(|| *b.replica.observe_revision().borrow() > 0).await;
            settled(&b).await;
            assert_eq!(rows(&b).await?, ["1"]);
            assert_eq!(hub.dials_to("b"), before);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn explicit_sync_without_the_worker_closes_its_short_link() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            targets(&b, std::slice::from_ref(&a)).await?;
            add(&a, 1).await?;
            let links = hub.protocol_dials("b", "a", Protocol::Link);
            let synced = snap::value(b.sync_once()).await?;
            assert_eq!(completed_peers(&synced), 1);
            assert_eq!(rows(&b).await?, ["1"]);
            assert_eq!(hub.protocol_dials("b", "a", Protocol::Link), links + 1);
            until(|| {
                a.current().is_some_and(|s| s.live.len() == 0)
                    && b.current().is_some_and(|s| s.live.len() == 0)
            })
            .await;
            let counts = hub.counts();
            tokio::time::advance(Duration::from_secs(3600)).await;
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            assert_eq!(hub.counts(), counts);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn authority_offline_disable_and_detach_end_owned_links() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service = a.current().ok_or("service")?;
            let c = enrolled(
                &root.path().join("c"),
                &hub,
                "c",
                Some((&a, crate::Access::Read)),
            )
            .await?;
            targets(&a, std::slice::from_ref(&c)).await?;
            start(&c, true).await?;
            let peers = [
                PrivateKey::from_bytes(&b.vault.get("node")?).public_key(),
                PrivateKey::from_bytes(&c.vault.get("node")?).public_key(),
            ];
            until(|| peers.iter().all(|peer| service.live.contains(*peer))).await;
            let links: Vec<_> = peers
                .iter()
                .map(|peer| (*peer, service.live.id(*peer)))
                .collect();
            let chain = a.settings.lock().await.credentials.clone();
            let before = hub.counts()[1];
            a.replica.renew_credentials(chain).await?;
            until(|| hub.counts()[1] > before).await;
            until(|| {
                links
                    .iter()
                    .all(|(peer, id)| service.live.id(*peer).is_some_and(|new| Some(new) != *id))
            })
            .await;
            let pausing = peers.map(|peer| (peer, service.live.id(peer)));
            let before_pause = tokio::time::Instant::now();
            start(&a, false).await?;
            assert!(tokio::time::Instant::now() - before_pause < Duration::from_secs(1));
            for (peer, previous) in pausing {
                if let Some(current) = service.live.id(peer) {
                    assert_ne!(
                        Some(current),
                        previous,
                        "pause must close the original link"
                    );
                    assert!(service.live.inbound_short(peer));
                }
            }
            until(|| service.live.len() == 0).await;
            assert!(
                a.observed_peers()
                    .await
                    .iter()
                    .all(|peer| peer.link.state == crate::LinkState::Closed)
            );
            start(&a, true).await?;
            until(|| peers.iter().all(|peer| service.live.contains(*peer))).await;
            assert!(
                a.observed_peers()
                    .await
                    .iter()
                    .all(|peer| peer.link.state == crate::LinkState::Open)
            );
            snap::value(a.set_networking_enabled(false)).await?;
            until(|| service.live.len() == 0).await;
            a.detach().await;
            b.detach().await;
            c.detach().await;
            assert_eq!(service.live.len(), 0);
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_linked_peer_learns_that_networking_was_switched_off() -> Result<(), Failure> {
    for dialer_switches_off in [true, false] {
        tokio::task::LocalSet::new()
            .run_until(frozen(async {
                let root = tempfile::tempdir()?;
                let hub = Arc::new(Hub::default());
                let (a, b) = pair(root.path(), &hub).await?;
                let service = a.current().ok_or("service")?;
                let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
                let a_dialed = service.live.dialed(peer).ok_or("link")?;
                let (off, linked) = match a_dialed == dialer_switches_off {
                    true => (&a, &b),
                    false => (&b, &a),
                };
                let before = linked.activity.after(0).token;
                snap::value(off.set_sync(crate::SyncMode::Off)).await?;
                until(|| linked.current().is_some_and(|s| s.live.len() == 0)).await;
                let closed: Vec<_> = linked
                    .activity
                    .after(before)
                    .events
                    .into_iter()
                    .filter_map(|event| match event.detail {
                        crate::activity::ActivityKind::LinkClosed { reason, error, .. } => {
                            Some((reason, error))
                        }
                        _ => None,
                    })
                    .collect();
                assert_eq!(closed, [("networking_disabled".to_owned(), None)]);
                a.detach().await;
                b.detach().await;
                Ok::<_, Failure>(())
            }))
            .await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_idle_linked_pair_dials_nothing_for_an_hour() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let (sa, sb) = (a.current().ok_or("service")?, b.current().ok_or("service")?);
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let link = sa.live.id(peer);
            let before = [hub.dials_to("a"), hub.dials_to("b")];
            let written = *hub.written().borrow();
            for _ in 0..240 {
                tokio::time::advance(Duration::from_secs(15)).await;
                for _ in 0..100 {
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(
                [hub.dials_to("a"), hub.dials_to("b")],
                before,
                "nothing dials an idle link"
            );
            assert_eq!(
                *hub.written().borrow(),
                written,
                "an idle link writes nothing"
            );
            assert_eq!((sa.live.len(), sb.live.len()), (1, 1));
            assert_eq!(sa.live.id(peer), link, "nothing replaces an idle link");
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_transport_ended_link_closes_and_reconnects_with_backoff() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service = a.current().ok_or("service")?;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let status = a.observed_status().await?;
            assert_eq!(status.network.peers[0].link.state, crate::LinkState::Open);
            assert!(
                status.network.peers[0]
                    .link
                    .opened_at_epoch_seconds
                    .is_some()
            );
            let contact = a.settings.lock().await.peers.remove(&peer);
            let met = a
                .met
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&peer);
            let observed = a.observed_network().await?;
            assert_eq!(observed.connected_peer_count, 1);
            assert!(
                observed
                    .peers
                    .iter()
                    .any(|node| node.node == crate::DeviceId::new(peer)
                        && node.link.state == crate::LinkState::Open)
            );
            if let Some(contact) = contact {
                a.settings.lock().await.peers.insert(peer, contact);
            }
            if let Some(met) = met {
                a.met
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(peer, met);
            }

            let sync_token = a.sync_status.borrow().token;
            let token = status.token.as_str();
            let mut waiting = Box::pin(a.readiness_after(token));
            assert!(futures_util::poll!(waiting.as_mut()).is_pending());
            let dials = hub.protocol_dials("a", "b", Protocol::Link);
            let reverse_dials = hub.protocol_dials("b", "a", Protocol::Link);
            let settle = a.delayed_success(peer).await?;
            hub.sever_links("b");
            until(|| service.live.len() == 0).await;
            assert!(
                a.retries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&peer)
                    .is_some_and(|state| state.link_retry.deadline().is_some())
            );
            let closed = waiting.await?;
            assert_eq!(closed.network.peers[0].link.state, crate::LinkState::Closed);
            assert_ne!(closed.token, status.token);
            assert_ne!(a.sync_status.borrow().token, sync_token);
            assert!(
                snap::Snapshot::snapshot(a.activity.after(0))["events"]
                    .as_array()
                    .ok_or("events")?
                    .iter()
                    .any(|event| event["kind"] == "link_closed" && event["reason"] == "error")
            );
            assert_eq!(hub.protocol_dials("a", "b", Protocol::Link), dials);
            let deadline = a.retries.lock().unwrap()[&peer]
                .link_retry
                .deadline()
                .ok_or("link retry deadline")?;
            settle();
            assert_eq!(
                a.retries.lock().unwrap()[&peer].link_retry.deadline(),
                Some(deadline),
                "a late success must not erase a newer disconnect deadline"
            );
            a.open_links(&service).await;
            assert_eq!(hub.protocol_dials("a", "b", Protocol::Link), dials);
            tokio::time::advance(deadline.saturating_duration_since(tokio::time::Instant::now()))
                .await;
            until(|| service.live.len() == 1).await;
            assert!(
                hub.protocol_dials("a", "b", Protocol::Link)
                    + hub.protocol_dials("b", "a", Protocol::Link)
                    > dials + reverse_dials
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

struct DialOnly(Arc<dyn Transport>);
impl Transport for DialOnly {
    fn schemes(&self) -> &[&str] {
        self.0.schemes()
    }
    fn dial_only(&self) -> bool {
        true
    }
    fn address(&self) -> crate::transport::BoxFuture<'_, Result<Option<String>, Failure>> {
        Box::pin(async { Ok(None) })
    }
    fn connect<'a>(
        &'a self,
        address: &'a str,
        protocol: Protocol,
        scope: Option<rocky_core::Scope>,
    ) -> crate::transport::BoxFuture<'a, Result<Stream, Failure>> {
        self.0.connect(address, protocol, scope)
    }
    fn request<'a>(
        &'a self,
        addresses: &'a [String],
        scope: rocky_core::Scope,
        request: &'a [u8],
    ) -> rocky_core::net::BoxFuture<'a, Result<Vec<u8>, Failure>> {
        self.0.request(addresses, scope, request)
    }
    fn session<'a>(
        &'a self,
        addresses: &'a [String],
        scope: rocky_core::Scope,
    ) -> rocky_core::net::BoxFuture<'a, Result<Stream, Failure>> {
        self.0.session(addresses, scope)
    }
    fn accept(&self) -> crate::transport::BoxFuture<'_, Option<rocky_core::net::Incoming>> {
        Box::pin(async { None })
    }
    fn close(&self) -> crate::transport::BoxFuture<'_, ()> {
        self.0.close()
    }
}

pub(super) async fn relink(
    node: &Arc<Node>,
    hub: &Arc<Hub>,
    name: &str,
    dial_only: bool,
) -> Result<(), Failure> {
    node.detach().await;
    let connected = hub
        .connector(name)
        .start(!dial_only, Settings::route_secret(&node.vault)?)
        .await?;
    let connected = match dial_only {
        true => crate::transport::Connected::new(Arc::new(DialOnly(connected.transport))),
        false => connected,
    };
    node.link(connected, true).await
}

fn unreachable_link_dials(hub: &Hub, from: &str, to: &str) -> usize {
    let dial = format!("unreachable {from}>{to} Link ");
    hub.events()
        .iter()
        .filter(|event| event.starts_with(&dial))
        .count()
}

async fn advance_seconds(seconds: u64) {
    for _ in 0..seconds {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_dial_only_device_redials_a_peer_that_closed_its_link_until_it_detaches()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let server = enrolled(&root.path().join("server"), &hub, "server", None).await?;
            let device = enrolled(
                &root.path().join("device"),
                &hub,
                "device",
                Some((&server, crate::Access::Read)),
            )
            .await?;
            relink(&device, &hub, "device", true).await?;
            assert!(transport(&device).await?.dial_only());
            targets(&device, std::slice::from_ref(&server)).await?;
            server.automatic.store(true, Ordering::SeqCst);
            start(&device, true).await?;
            let server_key = PrivateKey::from_bytes(&server.vault.get("node")?).public_key();
            let links = device.current().ok_or("service")?;
            until(|| links.live.contains(server_key)).await;
            settled(&device).await;

            server.detach().await;
            until(|| links.live.len() == 0).await;
            assert!(
                snap::Snapshot::snapshot(device.activity.after(0))["events"]
                    .as_array()
                    .ok_or("events")?
                    .iter()
                    .any(|event| event["kind"] == "link_closed" && event["reason"] == "detached"),
                "the stopping server closes the link cleanly"
            );
            hub.set_down("device", "server", true);
            advance_seconds(600).await;
            let redials = unreachable_link_dials(&hub, "device", "server");
            assert!(
                (2..=30).contains(&redials),
                "a closed peer is redialed with bounded backoff, not once or in a busy loop: {redials}"
            );

            hub.set_down("device", "server", false);
            relink(&server, &hub, "server", false).await?;
            add(&server, 1).await?;
            let mut waited = 0;
            while rows(&device).await? != ["1"] {
                assert!(waited < 120, "the device never redialed the restarted server");
                advance_seconds(1).await;
                waited += 1;
            }
            assert!(links.live.contains(server_key));

            server.detach().await;
            until(|| links.live.len() == 0).await;
            hub.set_down("device", "server", true);
            device.detach().await;
            let dials = unreachable_link_dials(&hub, "device", "server");
            advance_seconds(600).await;
            assert_eq!(
                unreachable_link_dials(&hub, "device", "server"),
                dials,
                "a detached device stops redialing"
            );
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_row_only_one_peer_holds_arrives_although_another_peer_covers_the_pass()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = small_directory()?;
            let hub = Arc::new(Hub::default());
            let nearby = enrolled(&root.path().join("nearby"), &hub, "nearby", None).await?;
            let mut members = Vec::new();
            for name in ["remote", "device"] {
                members.push(
                    enrolled(
                        &root.path().join(name),
                        &hub,
                        name,
                        Some((&nearby, crate::Access::Full)),
                    )
                    .await?,
                );
            }
            let (remote, device) = (&members[0], &members[1]);
            add(&nearby, 1).await?;
            relink(remote, &hub, "remote", false).await?;
            relink(device, &hub, "device", true).await?;
            targets(device, &[nearby.clone(), remote.clone()]).await?;
            hub.set_down("remote", "nearby", true);
            let key = |node: &Arc<Node>| -> Result<PublicKey, Failure> {
                Ok(PrivateKey::from_bytes(&node.vault.get("node")?).public_key())
            };
            let (nearby_key, remote_key) = (key(&nearby)?, key(remote)?);
            device
                .configure(|settings| {
                    settings
                        .contact_meta
                        .get_mut(&nearby_key)
                        .ok_or("nearby contact")?
                        .local = true;
                    Ok(())
                })
                .await?;
            for node in [&nearby, remote, device] {
                start(node, true).await?;
            }
            let links = device.current().ok_or("service")?;
            until(|| links.live.contains(nearby_key) && links.live.contains(remote_key)).await;
            while rows(remote).await? != ["1"] {
                tokio::task::yield_now().await;
            }
            for node in [&nearby, remote, device] {
                settled(node).await;
            }

            hub.set_distance("device", "nearby", Duration::from_millis(200), None);
            hub.sever_links("device");
            until(|| links.live.len() == 0).await;
            add(remote, 2).await?;
            settled(remote).await;
            tokio::time::advance(Duration::from_secs(2)).await;
            until(|| links.live.contains(remote_key)).await;
            let_every_task_run().await;
            assert!(!links.live.contains(nearby_key));
            assert_eq!(
                rows(device).await?,
                ["1"],
                "the pass that would fetch the row waits for the slower dial"
            );

            advance_seconds(10).await;
            assert!(links.live.contains(nearby_key));
            while *device.worker_running.borrow() || !links.live.is_idle() {
                tokio::time::advance(Duration::from_millis(100)).await;
                let_every_task_run().await;
            }
            assert_eq!(
                rows(device).await?,
                ["1", "2"],
                "a peer whose link reported a difference is asked even if another peer covers the pass"
            );
            for node in [device, remote, &nearby] {
                node.detach().await;
            }
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_dial_only_device_redials_after_the_peers_authority_changes() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let server = enrolled(&root.path().join("server"), &hub, "server", None).await?;
            let device = enrolled(
                &root.path().join("device"),
                &hub,
                "device",
                Some((&server, crate::Access::Read)),
            )
            .await?;
            relink(&device, &hub, "device", true).await?;
            targets(&device, std::slice::from_ref(&server)).await?;
            server.automatic.store(true, Ordering::SeqCst);
            start(&device, true).await?;
            let server_key = PrivateKey::from_bytes(&server.vault.get("node")?).public_key();
            let links = device.current().ok_or("service")?;
            until(|| links.live.contains(server_key)).await;
            settled(&device).await;

            let first = links.live.id(server_key);
            let chain = server.settings.lock().await.credentials.clone();
            server.replica.renew_credentials(chain).await?;
            until(|| links.live.id(server_key) != first).await;
            assert!(
                device.retry_deadline().is_none(),
                "the signed authority close requests fresh admission without backoff"
            );
            until(|| links.live.contains(server_key)).await;
            settled(&device).await;

            let second = links.live.id(server_key);
            let device_chain = device.settings.lock().await.credentials.clone();
            let contact = device.settings.lock().await.peers[&server_key].clone();
            let gate = Arc::new(Semaphore::new(0));
            *links.live.authority_close_gate.lock().unwrap() = Some(gate.clone());
            let closing = links.live.closing.load(Ordering::SeqCst);
            device
                .retries
                .lock()
                .unwrap()
                .get_mut(&server_key)
                .ok_or("peer retry state")?
                .repair_all();
            device.replica.renew_credentials(device_chain).await?;
            until(|| links.live.closing.load(Ordering::SeqCst) > closing).await;
            assert_eq!(links.live.id(server_key), second);
            assert!(!links.live.contains(server_key));
            let dials = hub.dials_to("server");
            let mut opening =
                Box::pin(device.request_link(&*links.transport, server_key, &contact, true));
            assert!(futures_util::poll!(&mut opening).is_pending());
            drop(opening);
            device.open_links(&links).await;
            assert_eq!(
                hub.dials_to("server"),
                dials,
                "the old link still occupies the dial slot until its retry state is ready"
            );
            gate.add_permits(1);
            until(|| links.live.id(server_key) != second).await;
            let retry = device.retry_deadline().ok_or("repeated closes back off")?;
            assert!(
                device
                    .request_link(&*links.transport, server_key, &contact, true)
                    .await
                    .is_err(),
                "a repair selected before the close must also respect backoff"
            );
            assert_eq!(
                hub.dials_to("server"),
                dials,
                "pending repair must wait for the same fresh connection as live sync"
            );
            assert!(!links.live.contains(server_key));
            tokio::time::advance(retry.duration_since(rocky_platform::time::Instant::now())).await;
            until(|| links.live.contains(server_key)).await;
            device.detach().await;
            server.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn saturated_link_budget_leaves_pair_admission_free() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service = a.current().ok_or("service")?;
            let remaining = service.live_budget.available_permits();
            let _full = service
                .live_budget
                .clone()
                .try_acquire_many_owned(u32::try_from(remaining)?)?;
            let transport = transport(&b).await?;
            let stream = transport.connect("memory:a", Protocol::Link, None).await?;
            let settings = b.settings.lock().await.clone();
            let refused = rocky_secure::network::link::Link::open(
                stream,
                &b.replica,
                PrivateKey::from_bytes(&b.vault.get("node")?),
                settings.credentials.clone(),
                Some(rocky_secure::PeerId::of(
                    PrivateKey::from_bytes(&a.vault.get("node")?).public_key(),
                )),
            )
            .await?;
            assert_refused_as_busy(refused.ready(&b.replica, &Default::default()).await);
            let before = service.served.load(Ordering::Relaxed);
            let reply = exchange(
                &*transport,
                &["memory:a".into()],
                a.domain().scope,
                &PeerRequest::Policy,
            )
            .await?;
            assert!(matches!(reply, PeerReply::Policy(_)));
            assert!(service.served.load(Ordering::Relaxed) > before);
            assert_eq!(service.live_budget.available_permits(), 0);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn simultaneous_dials_keep_the_lower_nodes_stream() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            a.automatic.store(true, Ordering::SeqCst);
            b.automatic.store(true, Ordering::SeqCst);
            let sa = a.current().ok_or("service")?;
            let sb = b.current().ok_or("service")?;
            let ka = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let kb = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let (ab, ba) = tokio::join!(
                sa.transport.connect("memory:b", Protocol::Link, None),
                sb.transport.connect("memory:a", Protocol::Link, None)
            );
            let ca = a.settings.lock().await.clone();
            let cb = b.settings.lock().await.clone();
            let (ra, rb) = tokio::join!(
                a.admit_link(
                    sa.clone(),
                    ab?,
                    Some(rocky_secure::PeerId::of(kb)),
                    ca,
                    None
                ),
                b.admit_link(
                    sb.clone(),
                    ba?,
                    Some(rocky_secure::PeerId::of(ka)),
                    cb,
                    None
                ),
            );
            ra?;
            rb?;
            until(|| sa.live.dialed(kb) == Some(ka < kb) && sb.live.dialed(ka) == Some(kb < ka))
                .await;
            assert_eq!((sa.live.len(), sb.live.len()), (1, 1));
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn simultaneous_short_syncs_reconcile_after_a_duplicate_stream_ends() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            targets(&a, std::slice::from_ref(&b)).await?;
            targets(&b, std::slice::from_ref(&a)).await?;
            add(&a, 1).await?;
            let ta = transport(&a).await?;
            let tb = transport(&b).await?;
            let (first, second) = tokio::join!(a.sync(&*ta), b.sync(&*tb));
            assert_eq!(completed_peers(&first?.0), 1);
            assert_eq!(completed_peers(&second?.0), 1);
            assert_eq!(rows(&b).await?, ["1"]);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test]
async fn simultaneous_short_requests_use_the_admitted_link_before_remote_reconcile_ends()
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
                Some((&a, crate::Access::Read)),
            )
            .await?;
            targets(&a, std::slice::from_ref(&b)).await?;
            targets(&b, std::slice::from_ref(&a)).await?;
            let ka = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let kb = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let (lower, higher, lower_key, higher_key) = if ka < kb {
                (&a, &b, ka, kb)
            } else {
                (&b, &a, kb, ka)
            };
            let low_service = lower.current().ok_or("service")?;
            let high_service = higher.current().ok_or("service")?;
            let low_contact = lower.settings.lock().await.peers[&higher_key].clone();
            let high_contact = higher.settings.lock().await.peers[&lower_key].clone();
            let (ready, waiting) = tokio::sync::oneshot::channel();
            let outlasts_a_loaded_ci_host = Duration::from_secs(30);
            let (first, second) = tokio::time::timeout(outlasts_a_loaded_ci_host, async {
                tokio::join!(
                    async {
                        let handle = lower
                            .request_link(&*low_service.transport, higher_key, &low_contact, false)
                            .await?;
                        let reconcile = handle.begin_reconcile().await?;
                        waiting.await?;
                        reconcile.close().await?;
                        Ok::<_, Failure>(())
                    },
                    async {
                        let handle = higher
                            .request_link(&*high_service.transport, lower_key, &high_contact, false)
                            .await?;
                        ready.send(()).map_err(|_| "request ended")?;
                        Ok::<_, Failure>(handle)
                    },
                )
            })
            .await?;
            first?;
            second?;
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn an_exchange_ends_while_the_peer_still_reconciles_and_its_short_link_waits_for_the_peer()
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
                Some((&a, crate::Access::Read)),
            )
            .await?;
            targets(&a, std::slice::from_ref(&b)).await?;
            targets(&b, std::slice::from_ref(&a)).await?;
            let ka = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let kb = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let a_service = a.current().ok_or("service")?;
            let b_service = b.current().ok_or("service")?;
            let a_contact = a.settings.lock().await.peers[&kb].clone();
            let b_contact = b.settings.lock().await.peers[&ka].clone();
            let link = b
                .request_link(&*b_service.transport, ka, &b_contact, false)
                .await?;
            let peer_reconcile = link.begin_reconcile().await?;
            until(|| a_service.live.contains(kb)).await;
            let exchanged = a
                .reconcile(&*a_service.transport, kb, &a_contact, false)
                .await;
            assert!(
                exchanged.is_ok(),
                "the peer's open reconcile failed finished local work: {}",
                exchanged
                    .err()
                    .map(|error| error.to_string())
                    .unwrap_or_default()
            );
            assert!(
                a_service.live.handle(kb).is_none(),
                "a released short link takes new work"
            );
            let below_the_drain_timeout = Duration::from_secs(5);
            tokio::time::advance(below_the_drain_timeout).await;
            assert!(
                !link.is_closed(),
                "the released short link closed while the peer still reconciled"
            );
            drop(peer_reconcile);
            tokio::time::timeout(below_the_drain_timeout, a_service.live.wait_empty())
                .await
                .map_err(|_| "the released short link stayed open after the peer drained it")?;
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn a_sync_whose_link_loses_a_crossed_dial_continues_on_the_winning_link()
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
                Some((&a, crate::Access::Read)),
            )
            .await?;
            targets(&a, std::slice::from_ref(&b)).await?;
            targets(&b, std::slice::from_ref(&a)).await?;
            let ka = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let kb = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let (lower, higher, lower_key, higher_key, higher_address) = if ka < kb {
                (&a, &b, ka, kb, "memory:b")
            } else {
                (&b, &a, kb, ka, "memory:a")
            };
            let low_service = lower.current().ok_or("service")?;
            let high_service = higher.current().ok_or("service")?;
            let high_contact = higher.settings.lock().await.peers[&lower_key].clone();
            let losing = higher
                .request_link(&*high_service.transport, lower_key, &high_contact, false)
                .await?;
            let crossing = low_service
                .transport
                .connect(higher_address, Protocol::Link, None)
                .await?;
            let low_settings = lower.settings.lock().await.clone();
            lower
                .admit_link(low_service.clone(), crossing, Some(rocky_secure::PeerId::of(higher_key)), low_settings, None)
                .await?;
            until(|| losing.is_closed() && high_service.live.dialed(lower_key) == Some(false))
                .await;
            let retried = higher
                .request_link(&*high_service.transport, lower_key, &high_contact, false)
                .await
                .map_err(|error| {
                    format!("the retry waited for the winning link to close instead of using it: {error}")
                })?;
            assert!(!retried.is_closed());
            assert_eq!(high_service.live.dialed(lower_key), Some(false));
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn rows_cut_off_by_a_crossed_dial_move_at_once_on_the_winning_link() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            targets(&a, std::slice::from_ref(&b)).await?;
            targets(&b, std::slice::from_ref(&a)).await?;
            let ka = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let kb = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let (lower, higher, lower_key, higher_key, higher_address) = if ka < kb {
                (&a, &b, ka, kb, "memory:b")
            } else {
                (&b, &a, kb, ka, "memory:a")
            };
            let low_service = lower.current().ok_or("service")?;
            let high_service = higher.current().ok_or("service")?;
            let high_contact = higher.settings.lock().await.peers[&lower_key].clone();
            add(higher, 1).await?;
            let (rows_arrive, resume) = lower.replica.gate_next_receive().await;
            let crossing = async {
                rows_arrive.await?;
                assert_eq!(high_service.live.dialed(lower_key), Some(true));
                let stream = low_service
                    .transport
                    .connect(higher_address, Protocol::Link, None)
                    .await?;
                let low_settings = lower.settings.lock().await.clone();
                lower
                    .admit_link(
                        low_service.clone(),
                        stream,
                        Some(rocky_secure::PeerId::of(higher_key)),
                        low_settings,
                        None,
                    )
                    .await?;
                until(|| high_service.live.dialed(lower_key) == Some(false)).await;
                let _ = resume.send(());
                Ok::<_, Failure>(())
            };
            let started = tokio::time::Instant::now();
            let (exchanged, crossed) = tokio::join!(
                higher.reconcile(&*high_service.transport, lower_key, &high_contact, false),
                crossing
            );
            crossed?;
            let exchanged = exchanged?;
            assert_eq!(
                exchanged.work,
                PeerWork::Done,
                "the cut off rows wait for a retry: {:?}",
                exchanged.transfer
            );
            assert_eq!(rows(lower).await?, ["1"]);
            assert!(started.elapsed() < Duration::from_secs(1));
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

async fn let_every_task_run() {
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
}

async fn completing_link(from: &Node, to: &Node) -> Result<link::Admitted, Failure> {
    let expected = PrivateKey::from_bytes(&to.vault.get("node")?).public_key();
    let address = transport(to).await?.address().await?.ok_or("address")?;
    let stream = transport(from)
        .await?
        .connect(&address, Protocol::Link, Some(from.domain().scope))
        .await?;
    let local = PrivateKey::from_bytes(&from.vault.get("node")?);
    let peer = local.public_key();
    let completing = link::Link::open(
        stream,
        &from.replica,
        local,
        from.settings.lock().await.credentials.clone(),
        Some(rocky_secure::PeerId::of(expected)),
    )
    .await?;
    let service = to.current().ok_or("service")?;
    until(|| service.live.accepts(peer)).await;
    Ok(completing)
}

#[tokio::test(start_paused = true)]
async fn a_replaced_link_closes_only_after_its_replacement_is_settled() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let (a_service, b_service) =
                (a.current().ok_or("service")?, b.current().ok_or("service")?);
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let replaced = a_service.live.id(peer);
            let replacement = completing_link(&b, &a).await?;
            b_service.live.close(link::CloseReason::Duplicate);
            until(|| !a_service.live.contains(peer)).await;
            let_every_task_run().await;
            assert_eq!(a_service.live.id(peer), replaced);
            assert_eq!(
                a_service.live.status(peer).state,
                crate::LinkState::Closing,
                "the peer looks unlinked while its replacement link is completing"
            );
            drop(replacement);
            until(|| a_service.live.id(peer) != replaced).await;
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_pause_does_not_wait_for_a_peer_that_never_completes_its_replacement_link()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let (a_service, b_service) =
                (a.current().ok_or("service")?, b.current().ok_or("service")?);
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let never_completed = completing_link(&b, &a).await?;
            b_service.live.close(link::CloseReason::Duplicate);
            until(|| !a_service.live.contains(peer)).await;
            let_every_task_run().await;
            let before = tokio::time::Instant::now();
            start(&a, false).await?;
            assert!(before.elapsed() < Duration::from_secs(1));
            assert_eq!(a_service.live.len(), 0);
            drop(never_completed);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_link_whose_rights_change_while_it_completes_never_opens() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            targets(&b, std::slice::from_ref(&a)).await?;
            let service = a.current().ok_or("service")?;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let completing = completing_link(&b, &a).await?;
            let chain = a.settings.lock().await.credentials.clone();
            a.replica.renew_credentials(chain).await?;
            let greeting = b.greeting(&completing).await?;
            let (link, _) = completing.ready(&b.replica, &greeting).await?;
            until(|| !service.live.accepts(peer)).await;
            assert_eq!(
                crate::node::live_links::close_by_the_peer(link).await?,
                link::CloseReason::Authority
            );
            let opened = |event: &crate::activity::ActivityEvent| {
                matches!(
                    event.detail,
                    crate::activity::ActivityKind::LinkOpened { .. }
                )
            };
            assert!(
                !a.activity.after(0).events.iter().any(opened),
                "a link that opens only to close again uses up the immediate redial"
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

struct EofLinks(Arc<dyn Transport>);
impl Transport for EofLinks {
    fn request<'a>(
        &'a self,
        addresses: &'a [String],
        scope: rocky_core::Scope,
        request: &'a [u8],
    ) -> rocky_core::net::BoxFuture<'a, Result<Vec<u8>, Failure>> {
        self.0.request(addresses, scope, request)
    }
    fn session<'a>(
        &'a self,
        addresses: &'a [String],
        scope: rocky_core::Scope,
    ) -> rocky_core::net::BoxFuture<'a, Result<rocky_core::net::Stream, Failure>> {
        Box::pin(async move {
            let address = addresses.first().ok_or("no route")?;
            self.connect(address, Protocol::Link, Some(scope)).await
        })
    }
    fn schemes(&self) -> &[&str] {
        self.0.schemes()
    }
    fn dial_only(&self) -> bool {
        self.0.dial_only()
    }
    fn address(&self) -> crate::transport::BoxFuture<'_, Result<Option<String>, Failure>> {
        self.0.address()
    }
    fn connect<'a>(
        &'a self,
        address: &'a str,
        protocol: Protocol,
        scope: Option<rocky_core::Scope>,
    ) -> crate::transport::BoxFuture<'a, Result<Stream, Failure>> {
        if protocol != Protocol::Link {
            return self.0.connect(address, protocol, scope);
        }
        Box::pin(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (near, mut far) = tokio::io::duplex(64 * 1024);
            tokio::task::spawn_local(async move {
                let length = far.read_u32().await.unwrap() as usize;
                far.read_exact(&mut vec![0; length]).await.unwrap();
                far.shutdown().await.unwrap();
            });
            Ok(Stream::new(near))
        })
    }
    fn accept(&self) -> crate::transport::BoxFuture<'_, Option<rocky_core::net::Incoming>> {
        self.0.accept()
    }
    fn close(&self) -> crate::transport::BoxFuture<'_, ()> {
        self.0.close()
    }
}

#[tokio::test(start_paused = true)]
async fn stream_eof_does_not_renew_credentials() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            let authority = b.replica.observe_authority().await;
            let renewals = hub.protocol_dials("b", "a", Protocol::Rpc);
            let (report, _) = b.sync(&EofLinks(transport(&b).await?)).await?;
            assert!(
                report["peers"]
                    .as_array()
                    .ok_or("peers")?
                    .iter()
                    .any(|peer| {
                        peer["attempts"].as_array().is_some_and(|attempts| {
                            attempts
                                .iter()
                                .any(|attempt| attempt["failure"]["kind"] == "transport")
                        })
                    })
            );
            assert!(
                !authority.has_changed()?,
                "a failed stream must leave authority intact"
            );
            assert_eq!(hub.protocol_dials("b", "a", Protocol::Rpc), renewals);
            assert!(
                report["peers"]
                    .as_array()
                    .ok_or("peers")?
                    .iter()
                    .any(|peer| {
                        peer["attempts"].as_array().is_some_and(|attempts| {
                            attempts.iter().any(|attempt| {
                                attempt["operation"] == "reconcile"
                                    && attempt["stage"] == "admission"
                                    && attempt["outcome"] == "failed"
                            })
                        })
                    })
            );
            let peer = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let no_route = Contact { routes: Vec::new() };
            assert!(
                b.reconcile(&*transport(&b).await?, peer, &no_route, false)
                    .await
                    .is_err()
            );
            let last = b
                .observations
                .snapshot()
                .into_iter()
                .filter(|attempt| attempt.operation == crate::AttemptOperation::Reconcile)
                .max_by_key(|attempt| attempt.id)
                .ok_or("reconcile observation")?;
            assert_eq!(last.stage, crate::AttemptStage::ResolveRoute);
            assert_eq!(
                last.failure.ok_or("failure")?.code.as_deref(),
                Some("rejected")
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn losing_short_sync_cleanup_leaves_the_replacement_link_open() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            let ka = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let kb = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let (lower, higher, lower_key, higher_key, lower_address, higher_address) = if ka < kb {
                (&a, &b, ka, kb, "memory:a", "memory:b")
            } else {
                (&b, &a, kb, ka, "memory:b", "memory:a")
            };
            let low_service = lower.current().ok_or("service")?;
            let high_service = higher.current().ok_or("service")?;
            let stream = high_service
                .transport
                .connect(lower_address, Protocol::Link, None)
                .await?;
            let high_settings = higher.settings.lock().await.clone();
            higher
                .admit_link(
                    high_service.clone(),
                    stream,
                    Some(rocky_secure::PeerId::of(lower_key)),
                    high_settings,
                    None,
                )
                .await?;
            until(|| low_service.live.contains(higher_key)).await;
            let old_id = high_service.live.id(lower_key);
            let cleanup = high_service.live.short(lower_key);
            let stream = low_service
                .transport
                .connect(higher_address, Protocol::Link, None)
                .await?;
            let low_settings = lower.settings.lock().await.clone();
            lower
                .admit_link(
                    low_service.clone(),
                    stream,
                    Some(rocky_secure::PeerId::of(higher_key)),
                    low_settings,
                    None,
                )
                .await?;
            until(|| high_service.live.id(lower_key) != old_id).await;
            drop(cleanup);
            assert!(high_service.live.contains(lower_key));
            assert!(low_service.live.contains(higher_key));
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn learned_revocation_closes_the_revoked_peers_link() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service = a.current().ok_or("service")?;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            learn_revocation(&a, peer).await?;
            until(|| !service.live.contains(peer)).await;
            assert!(a.replica.revocations().await.revokes(&peer));
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

async fn real_pair(
    root: &std::path::Path,
    hub: &Arc<Hub>,
) -> Result<(Arc<Node>, Arc<Node>, String, String), Failure> {
    let a = enrolled(&root.join("a"), hub, "a", None).await?;
    let b = enrolled(&root.join("b"), hub, "b", Some((&a, crate::Access::Read))).await?;
    a.detach().await;
    b.detach().await;
    let connector: Arc<dyn Connector> = Arc::new(rocky_iroh::Options::isolated("127.0.0.1:0"));
    let ta = connector
        .start(true, Settings::route_secret(&a.vault)?)
        .await?;
    let tb = connector
        .start(true, Settings::route_secret(&b.vault)?)
        .await?;
    let aa = ta.address().await?.ok_or("no route")?;
    let ab = tb.address().await?.ok_or("no route")?;
    a.link(hub.wrap("a", ta), true).await?;
    b.link(hub.wrap("b", tb), true).await?;
    targets(&a, std::slice::from_ref(&b)).await?;
    targets(&b, std::slice::from_ref(&a)).await?;
    Ok((a, b, aa, ab))
}

async fn real_signal_gate() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b, aa, ab) = real_pair(root.path(), &hub).await?;
            start(&a, true).await?;
            start(&b, true).await?;
            until(|| {
                a.current().is_some_and(|s| s.live.len() == 1)
                    && b.current().is_some_and(|s| s.live.len() == 1)
            })
            .await;
            settled(&a).await;
            settled(&b).await;
            let before = [hub.dials_to(&aa), hub.dials_to(&ab)];
            add(&a, 1).await?;
            until(|| *b.replica.observe_revision().borrow() > 0).await;
            settled(&b).await;
            assert_eq!(rows(&b).await?, ["1"]);
            assert_eq!(hub.dials_to(&ab), before[1]);
            assert_eq!(hub.dials_to(&aa), before[0]);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}
#[tokio::test]
async fn iroh_signal_gate() -> Result<(), Failure> {
    real_signal_gate().await
}

async fn real_reverse_gate() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b, _, ab) = real_pair(root.path(), &hub).await?;
            a.automatic.store(true, Ordering::SeqCst);
            hub.stall_peer(&ab, true);
            start(&b, true).await?;
            until(|| {
                a.current().is_some_and(|s| s.live.len() == 1)
                    && b.current().is_some_and(|s| s.live.len() == 1)
            })
            .await;
            settled(&b).await;
            let before = hub.dials_to(&ab);
            add(&a, 1).await?;
            until(|| *b.replica.observe_revision().borrow() > 0).await;
            settled(&b).await;
            assert_eq!(rows(&b).await?, ["1"]);
            assert_eq!(hub.dials_to(&ab), before);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}
#[tokio::test]
async fn iroh_reverse_gate() -> Result<(), Failure> {
    real_reverse_gate().await
}

struct ReportsWorkersOnPanic<'a>([(&'static str, &'a Node); 2]);
impl Drop for ReportsWorkersOnPanic<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        for (name, node) in self.0 {
            eprintln!(
                "{name}: worker running {} status {:?} activities {}",
                *node.worker_running.borrow(),
                *node.sync_status.borrow(),
                snap::Snapshot::snapshot(node.activity.after(0))
            );
        }
    }
}
async fn detach_real_pair(a: &Node, b: &Node) -> Result<(), Failure> {
    let (stopped_a, stopped_b) = tokio::join!(start(a, false), start(b, false));
    stopped_a?;
    stopped_b?;
    tokio::join!(a.detach(), b.detach());
    Ok(())
}

async fn real_liveness_gate() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b, _, ab) = real_pair(root.path(), &hub).await?;
            start(&a, true).await?;
            start(&b, true).await?;
            let sa = a.current().ok_or("service")?;
            let sb = b.current().ok_or("service")?;
            until(|| sa.live.len() == 1 && sb.live.len() == 1).await;
            let unsettled = ReportsWorkersOnPanic([("a", &a), ("b", &b)]);
            until(|| !*a.worker_running.borrow() && !*b.worker_running.borrow()).await;
            drop(unsettled);
            tokio::time::pause();
            let before = hub.counts();
            assert!(
                a.retry_deadline().is_none(),
                "retry while idle: {:?} {}",
                *a.sync_status.borrow(),
                snap::Snapshot::snapshot(a.activity.after(0))
            );
            assert!(
                b.retry_deadline().is_none(),
                "retry while idle: {:?} {}",
                *b.sync_status.borrow(),
                snap::Snapshot::snapshot(b.activity.after(0))
            );
            let written = *hub.written().borrow();
            for _ in 0..4 {
                tokio::time::advance(Duration::from_secs(15)).await;
                for _ in 0..100 {
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(hub.counts(), before);
            assert_eq!(
                *hub.written().borrow(),
                written,
                "iroh keeps the idle connection alive below the stream; the link writes nothing"
            );
            assert_eq!((sa.live.len(), sb.live.len()), (1, 1));
            assert_eq!(
                hub.protocol_dials("a", &ab, Protocol::Link),
                1,
                "nothing redials an idle link"
            );
            tokio::time::resume();
            detach_real_pair(&a, &b).await?;
            Ok(())
        }))
        .await
}
#[tokio::test]
async fn iroh_liveness_gate() -> Result<(), Failure> {
    real_liveness_gate().await
}

async fn real_authority_gate() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b, _, _) = real_pair(root.path(), &hub).await?;
            start(&a, true).await?;
            start(&b, true).await?;
            let sa = a.current().ok_or("service")?;
            let sb = b.current().ok_or("service")?;
            until(|| sa.live.len() == 1 && sb.live.len() == 1).await;
            settled(&a).await;
            settled(&b).await;
            let dials = hub.counts()[1];
            let credentials = a.settings.lock().await.credentials.clone();
            a.replica.renew_credentials(credentials).await?;
            until(|| hub.counts()[1] > dials).await;
            until(|| sa.live.len() == 1 && sb.live.len() == 1).await;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            learn_revocation(&a, peer).await?;
            until(|| !sa.live.contains(peer)).await;
            assert!(a.replica.revocations().await.revokes(&peer));
            detach_real_pair(&a, &b).await?;
            Ok(())
        }))
        .await
}
#[tokio::test]
async fn iroh_authority_gate() -> Result<(), Failure> {
    real_authority_gate().await
}

async fn real_tie_gate() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b, aa, ab) = real_pair(root.path(), &hub).await?;
            a.automatic.store(true, Ordering::SeqCst);
            b.automatic.store(true, Ordering::SeqCst);
            let sa = a.current().ok_or("service")?;
            let sb = b.current().ok_or("service")?;
            let ka = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let kb = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let ca = a.settings.lock().await.clone();
            let cb = b.settings.lock().await.clone();
            let (near, far) = tokio::join!(
                sa.transport
                    .connect(&ab, Protocol::Link, Some(a.domain().scope)),
                sb.transport
                    .connect(&aa, Protocol::Link, Some(b.domain().scope))
            );
            let (one, two) = tokio::join!(
                a.admit_link(
                    sa.clone(),
                    near?,
                    Some(rocky_secure::PeerId::of(kb)),
                    ca,
                    None
                ),
                b.admit_link(
                    sb.clone(),
                    far?,
                    Some(rocky_secure::PeerId::of(ka)),
                    cb,
                    None
                )
            );
            one?;
            two?;
            until(|| sa.live.dialed(kb) == Some(ka < kb) && sb.live.dialed(ka) == Some(kb < ka))
                .await;
            assert_eq!((sa.live.len(), sb.live.len()), (1, 1));
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}
#[tokio::test]
async fn iroh_tie_gate() -> Result<(), Failure> {
    real_tie_gate().await
}

async fn real_budget_gate() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b, aa, _) = real_pair(root.path(), &hub).await?;
            start(&a, true).await?;
            start(&b, true).await?;
            let sa = a.current().ok_or("service")?;
            until(|| sa.live.len() == 1 && b.current().is_some_and(|s| s.live.len() == 1)).await;
            settled(&a).await;
            settled(&b).await;
            let kb = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            until(|| {
                let held_by_accepted_link = usize::from(sa.live.dialed(kb) == Some(false));
                sa.live_budget.available_permits()
                    == crate::node::live_links::BUDGET - held_by_accepted_link
            })
            .await;
            let full = sa
                .live_budget
                .clone()
                .try_acquire_many_owned(u32::try_from(sa.live_budget.available_permits())?)?;
            let transport = transport(&b).await?;
            let stream = transport
                .connect(&aa, Protocol::Link, Some(b.domain().scope))
                .await?;
            let refused = rocky_secure::network::link::Link::open(
                stream,
                &b.replica,
                PrivateKey::from_bytes(&b.vault.get("node")?),
                b.settings.lock().await.credentials.clone(),
                Some(rocky_secure::PeerId::of(
                    PrivateKey::from_bytes(&a.vault.get("node")?).public_key(),
                )),
            )
            .await?;
            assert_refused_as_busy(refused.ready(&b.replica, &Default::default()).await);
            let before = sa.served.load(Ordering::Relaxed);
            let reply =
                exchange(&*transport, &[aa], a.domain().scope, &PeerRequest::Policy).await?;
            assert!(matches!(reply, PeerReply::Policy(_)));
            assert!(sa.served.load(Ordering::Relaxed) > before);
            assert_eq!(sa.live_budget.available_permits(), 0);
            drop(full);
            assert!(sa.live_budget.available_permits() > 0);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}
#[tokio::test]
async fn iroh_budget_gate() -> Result<(), Failure> {
    real_budget_gate().await
}

#[tokio::test(start_paused = true)]
async fn a_busy_link_backs_off_without_another_sync_path_and_reopens_when_a_slot_frees()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service = a.current().ok_or("service")?;
            let full = service
                .live_budget
                .clone()
                .try_acquire_many_owned(u32::try_from(service.live_budget.available_permits())?)?;
            hub.stall_peer("c", true);
            let c = enrolled(
                &root.path().join("c"),
                &hub,
                "c",
                Some((&a, crate::Access::Read)),
            )
            .await?;
            start(&c, true).await?;
            let peer = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let backoff = || {
                c.retries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&peer)
                    .and_then(|retry| retry.retry.deadline().max(retry.link_retry.deadline()))
            };
            until(|| c.current().is_some_and(|s| !s.live.contains(peer)) && backoff().is_some())
                .await;
            add(&a, 1).await?;
            let transport = transport(&c).await?;
            assert!(
                failed_report(&c.sync(&*transport).await?.0),
                "explicit sync tries the peer in its backoff and fails too"
            );
            assert!(rows(&c).await?.is_empty(), "nothing else carries the row");
            until(|| backoff().is_some()).await;
            drop(full);
            let deadline = backoff().ok_or("back-off")?;
            tokio::time::advance(deadline.saturating_duration_since(tokio::time::Instant::now()))
                .await;
            until(|| c.current().is_some_and(|s| s.live.contains(peer))).await;
            c.sync(&*transport).await?;
            assert_eq!(rows(&c).await?, ["1"]);
            a.detach().await;
            b.detach().await;
            c.detach().await;
            Ok(())
        }))
        .await
}

async fn learn_revocation(node: &Node, peer: PublicKey) -> Result<(), Failure> {
    let identity = node
        .membership()
        .await?
        .identity_of(&peer)
        .ok_or("peer membership")?;
    let signer = PrivateKey::from_bytes(&node.vault.get("node")?);
    let settings = node.settings.lock().await;
    let links = settings.issuer_links();
    let credentials = settings.credentials.clone();
    let statement = rocky_credentials::SignedRevocation::sign(
        rocky_credentials::Revocation {
            app: node.domain().manifest().app,
            issuer: settings.identity,
            time: now()?,
            nodes: Default::default(),
            identities: [identity].into(),
            capabilities: Default::default(),
            cut: Default::default(),
            mode: rocky_credentials::RevocationMode::Lost,
        },
        rocky_credentials::Signer::node(&signer, &credentials)?,
        &links,
    )?;
    node.replica
        .learn_revocations(&RevocationSet::try_from(vec![statement])?)
        .await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_in_budget_burst_spans_publication_pages_without_reconciliation() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let before = hub.counts();
            let activity = snap::Snapshot::snapshot(b.activity.after(0))["token"]
                .as_str()
                .ok_or("activity")?
                .parse()?;
            let service = a.current().ok_or("service")?;
            let publish = service.live.publishing.lock().await;
            for key in 1..=40 {
                add(&a, key).await?;
            }
            drop(publish);
            until(|| *b.replica.observe_revision().borrow() > 0).await;
            while rows(&b).await?.len() != 40 {
                tokio::task::yield_now().await;
            }
            settled(&a).await;
            settled(&b).await;
            assert_eq!(rows(&a).await?, rows(&b).await?);
            assert_eq!(hub.counts(), before, "publication reuses the stream");
            assert!(
                snap::Snapshot::snapshot(b.activity.after(activity))["events"]
                    .as_array()
                    .ok_or("events")?
                    .iter()
                    .all(|event| event["kind"] != "peer_reconciliation_completed"
                        && event["kind"] != "rows_synced")
            );
            let author = a.replica.frontier(a.app_scopes()[0]).await?.logs[0].author;
            let frontier = b.replica.frontier(b.app_scopes()[0]).await?;
            assert_eq!(frontier.log(author).ok_or("author log")?.applied, 40);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[derive(Debug, PartialEq, Eq)]
enum RacingCommit {
    StaysDirty,
    LeftToRepair,
}

async fn racing_commit(
    node: &Node,
    live: &crate::node::live_links::Registry,
    peer: &Node,
    scope: ResourceScope,
    stored_after_generation: Option<u64>,
) -> Result<RacingCommit, Failure> {
    let peer = Settings::node_key(&peer.vault)?.public_key();
    let (token, cursor) = loop {
        match live.linked_scope(peer, scope) {
            Some((generation, token, cursor)) if Some(generation) != stored_after_generation => {
                break (token, cursor);
            }
            Some(_) | None => tokio::task::yield_now().await,
        }
    };
    if token != crate::node::live_links::ScopeToken::read(node, scope).await? {
        Ok(RacingCommit::StaysDirty)
    } else if cursor != node.replica.frontier(scope).await? {
        Ok(RacingCommit::LeftToRepair)
    } else {
        Err("the racing commit is neither dirty nor above the link's cursor".into())
    }
}

#[tokio::test(start_paused = true)]
async fn a_local_commit_between_receipt_snapshots_remains_eligible_for_publication()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            targets(&a, std::slice::from_ref(&b)).await?;
            targets(&b, std::slice::from_ref(&a)).await?;
            start(&a, true).await?;
            start(&b, true).await?;
            until(|| {
                a.current().is_some_and(|s| s.live.len() == 1)
                    && b.current().is_some_and(|s| s.live.len() == 1)
            })
            .await;
            settled(&a).await;
            settled(&b).await;
            let service_a = a.current().ok_or("service")?;
            let service_b = b.current().ok_or("service")?;
            until(|| {
                !service_a.live.publishing_or_receiving()
                    && !service_b.live.publishing_or_receiving()
            })
            .await;
            let scope = b.app_scopes()[0];
            let gate = crate::node::live_links::ScopeReadGate::arm(
                &service_b.live,
                crate::node::live_links::ScopeReadSite::Receipt,
                scope,
            );
            let dials = [hub.dials_to("a"), hub.dials_to("b")];
            let activity = snap::Snapshot::snapshot(a.activity.after(0))["token"]
                .as_str()
                .ok_or("activity")?
                .parse()?;
            add(&a, 1).await?;
            gate.entered.acquire().await?.forget();
            assert_eq!(rows(&b).await?, ["1"]);
            let a_key = Settings::node_key(&a.vault)?.public_key();
            let (generation, _, _) = service_b.live.linked_scope(a_key, scope).ok_or("link")?;
            let publish = service_b.live.publishing.lock().await;
            add(&b, 2).await?;
            gate.resume.add_permits(1);
            assert_eq!(
                racing_commit(&b, &service_b.live, &a, scope, Some(generation)).await?,
                RacingCommit::StaysDirty,
                "a token read before a commit racing the receipt leaves the scope dirty for the next publication"
            );
            drop(publish);
            while rows(&a).await? != ["1", "2"] {
                tokio::task::yield_now().await;
            }
            until(|| {
                !service_a.live.publishing_or_receiving()
                    && !service_b.live.publishing_or_receiving()
            })
            .await;
            assert_eq!(rows(&b).await?, ["1", "2"]);
            assert_eq!([hub.dials_to("a"), hub.dials_to("b")], dials);
            assert!(
                snap::Snapshot::snapshot(a.activity.after(activity))["events"]
                    .as_array()
                    .ok_or("events")?
                    .iter()
                    .all(|event| event["kind"] != "peer_reconciliation_completed"
                        && event["kind"] != "rows_synced")
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_local_commit_between_link_open_snapshots_remains_eligible_for_publication()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((
                    &a,
                    crate::Access::Read,
                )),
            )
            .await?;
            targets(&b, std::slice::from_ref(&a)).await?;
            a.automatic.store(true, Ordering::SeqCst);
            hub.stall_peer("b", true);
            let service_a = a.current().ok_or("service")?;
            let scope = a.app_scopes()[0];
            let gate = crate::node::live_links::ScopeReadGate::arm(
                &service_a.live,
                crate::node::live_links::ScopeReadSite::LinkOpen,
                scope,
            );
            let (started, publish) = tokio::join!(start(&b, true), async {
                gate.entered.acquire().await?.forget();
                let publish = service_a.live.publishing.lock().await;
                add(&a, 1).await?;
                gate.resume.add_permits(1);
                Ok::<_, Failure>(publish)
            });
            started?;
            let publish = publish?;
            assert_eq!(
                racing_commit(&a, &service_a.live, &b, scope, None).await?,
                RacingCommit::StaysDirty,
                "a token read before a commit racing the link open leaves the scope dirty for the first publication"
            );
            drop(publish);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_local_commit_between_failed_push_snapshots_is_left_to_the_peers_repair()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service_a = a.current().ok_or("service")?;
            let service_b = b.current().ok_or("service")?;
            until(|| {
                !service_a.live.publishing_or_receiving()
                    && !service_b.live.publishing_or_receiving()
            })
            .await;
            let b_never_publishes_back = service_b.live.publishing.lock().await;
            let scope = a.app_scopes()[0];
            let b_key = Settings::node_key(&b.vault)?.public_key();
            let publish = service_a.live.publishing.lock().await;
            add_over_budget_burst(&a).await?;
            let (generation, _, _) = service_a.live.linked_scope(b_key, scope).ok_or("link")?;
            let gate = crate::node::live_links::ScopeReadGate::arm(
                &service_a.live,
                crate::node::live_links::ScopeReadSite::FailedPushRepair,
                scope,
            );
            drop(publish);
            gate.entered.acquire().await?.forget();
            let publish = service_a.live.publishing.lock().await;
            add(&a, 1).await?;
            gate.resume.add_permits(1);
            assert_eq!(
                racing_commit(&a, &service_a.live, &b, scope, Some(generation)).await?,
                RacingCommit::LeftToRepair,
                "a frontier read before a commit racing the failed push leaves the commit to the peer's repair"
            );
            drop(publish);
            drop(b_never_publishes_back);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn two_writers_push_concurrently_and_converge_on_the_same_scope() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            targets(&a, std::slice::from_ref(&b)).await?;
            targets(&b, std::slice::from_ref(&a)).await?;
            start(&a, true).await?;
            start(&b, true).await?;
            until(|| {
                a.current().is_some_and(|s| s.live.len() == 1)
                    && b.current().is_some_and(|s| s.live.len() == 1)
            })
            .await;
            settled(&a).await;
            settled(&b).await;
            let before = hub.counts();
            let (left, right) = tokio::join!(add(&a, 1), add(&b, 2));
            left?;
            right?;
            while rows(&a).await? != ["1", "2"] || rows(&b).await? != ["1", "2"] {
                tokio::task::yield_now().await;
            }
            settled(&a).await;
            settled(&b).await;
            assert_eq!(hub.counts(), before);
            assert_eq!(
                a.replica.frontier(a.app_scopes()[0]).await?,
                b.replica.frontier(b.app_scopes()[0]).await?
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn revocation_learned_mid_push_cancels_the_partial_frame_and_its_authority()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service = a.current().ok_or("service")?;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let closing = service.live.closing.load(Ordering::SeqCst);
            let mut written = hub.written();
            let before = *written.borrow_and_update();
            hub.hold_cut.store(true, Ordering::SeqCst);
            hub.cut_after(Some(36));
            add(&a, 1).await?;
            written.wait_for(|bytes| *bytes == before + 36).await?;
            assert!(
                rows(&b).await?.is_empty(),
                "an unfinished signed frame cannot apply"
            );
            learn_revocation(&a, peer).await?;
            until(|| service.live.closing.load(Ordering::SeqCst) > closing).await;
            tokio::time::advance(Duration::from_millis(100)).await;
            until(|| service.live.len() == 0).await;
            assert!(a.replica.revocations().await.revokes(&peer));
            hub.cut_after(None);
            hub.hold_cut.store(false, Ordering::SeqCst);
            let error = b.sync(&*transport(&b).await?).await.unwrap_err();
            assert!(error.is::<crate::enrollment::Revoked>());
            assert!(
                rows(&b).await.is_err(),
                "the revoked device purged its data and reads nothing"
            );
            assert_eq!(
                rows(&a).await?,
                ["1"],
                "the local commit survives cancelled publication"
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_verified_renewal_releases_only_its_issuers_data_backoff() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            let other = PrivateKey::new().public_key();
            let a_port = transport(&a).await?;
            let b_port = transport(&b).await?;
            a_port
                .listen(Some(a.domain().scope), false)
                .expect("listen");
            assert!(failed_report(&b.sync(&*b_port).await?.0));
            assert!(
                b.retries.lock().unwrap_or_else(PoisonError::into_inner)[&peer]
                    .retry
                    .deadline()
                    .is_some()
            );
            a_port.listen(Some(a.domain().scope), true).expect("listen");
            b.retries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(other)
                .or_default()
                .retry
                .failed();
            let other_deadline = b.retries.lock().unwrap_or_else(PoisonError::into_inner)[&other]
                .retry
                .deadline();
            let before = tokio::time::Instant::now();
            b.renew(Some(&*b_port), false, Some(peer), false).await?;
            {
                let retries = b.retries.lock().unwrap_or_else(PoisonError::into_inner);
                assert!(retries[&peer].retry.ready());
                assert_eq!(retries[&other].retry.deadline(), other_deadline);
            }
            b.sync(&*b_port).await?;
            assert_eq!(rows(&b).await?, ["1"]);
            assert_eq!(tokio::time::Instant::now(), before);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn unchanged_epoch_probe_ignores_contacts_changed_while_the_reply_was_in_flight()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let b = enrolled(&root.path().join("b"), &hub, "b", None).await?;
            let a = enrolled(
                &root.path().join("a"),
                &hub,
                "a",
                Some((&b, crate::Access::Full)),
            )
            .await?;
            targets(&a, std::slice::from_ref(&b)).await?;
            a.sync(&*transport(&a).await?).await?;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let authority = a.replica.observe_authority().await;
            let before = hub.protocol_dials("a", "b", Protocol::Rpc);
            hub.hold_cut.store(true, Ordering::SeqCst);
            hub.cut_after(Some(0));
            let transport = transport(&a).await?;
            let renew = a.renew(Some(&*transport), true, Some(peer), true);
            let metadata = async {
                until(|| hub.protocol_dials("a", "b", Protocol::Rpc) > before).await;
                a.configure(|settings| {
                    let meta = settings
                        .contact_meta
                        .get_mut(&peer)
                        .ok_or("contact metadata")?;
                    meta.learned = meta.learned.saturating_add(1);
                    Ok(())
                })
                .await?;
                hub.cut_after(None);
                Ok::<_, Failure>(())
            };
            let (renewed, changed) = tokio::join!(renew, metadata);
            changed?;
            renewed?;
            assert!(
                !authority.has_changed()?,
                "an unchanged epoch response must not invalidate admission"
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn link_status_reports_opening_and_clears_cancelled_dials() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            targets(&a, std::slice::from_ref(&b)).await?;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            hub.stall_peer("b", true);
            let transport = transport(&a).await?;
            let contact = a.settings.lock().await.peers[&peer].clone();
            let mut opening = Box::pin(a.request_link(&*transport, peer, &contact, false));
            assert!(futures_util::poll!(opening.as_mut()).is_pending());
            assert_eq!(
                a.observed_peers().await[0].link.state,
                crate::LinkState::Opening
            );
            let token = a.observed_status().await?.token;
            drop(opening);
            assert_eq!(
                a.observed_peers().await[0].link.state,
                crate::LinkState::Closed
            );
            assert_ne!(a.observed_status().await?.token, token);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn one_offline_peer_preserves_the_other_link_and_local_commits() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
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
            let c = enrolled(
                &root.path().join("c"),
                &hub,
                "c",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            for (node, peers) in [
                (&a, vec![b.clone(), c.clone()]),
                (&b, vec![a.clone(), c.clone()]),
                (&c, vec![a.clone(), b.clone()]),
            ] {
                targets(node, &peers).await?;
                start(node, true).await?;
            }
            until(|| {
                [&a, &b, &c].iter().all(|node| {
                    node.current()
                        .is_some_and(|service| service.live.len() == 2)
                })
            })
            .await;
            for node in [&a, &b, &c] {
                settled(node).await;
            }
            let a_authority = a.replica.observe_authority().await;
            let b_authority = b.replica.observe_authority().await;
            let a_service = a.current().ok_or("service")?;
            let b_service = b.current().ok_or("service")?;
            let b_key = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let a_key = PrivateKey::from_bytes(&a.vault.get("node")?).public_key();
            let before = [
                hub.protocol_dials("a", "b", Protocol::Link),
                hub.protocol_dials("b", "a", Protocol::Link),
            ];
            snap::value(c.set_networking_enabled(false)).await?;
            until(|| a_service.live.len() == 1 && b_service.live.len() == 1).await;
            let b_revision = *b.replica.observe_revision().borrow();
            let started = tokio::time::Instant::now();
            add(&a, 1).await?;
            assert_eq!(rows(&a).await?, ["1"]);
            assert_eq!(
                tokio::time::Instant::now(),
                started,
                "a local commit must not wait for an offline peer"
            );
            until(|| *b.replica.observe_revision().borrow() > b_revision).await;
            assert_eq!(rows(&b).await?, ["1"]);
            assert!(a_service.live.contains(b_key));
            assert!(b_service.live.contains(a_key));
            assert!(
                !a_authority.has_changed()?,
                "peer loss must not renew credentials"
            );
            assert!(
                !b_authority.has_changed()?,
                "peer loss must not renew credentials"
            );
            assert_eq!(
                [
                    hub.protocol_dials("a", "b", Protocol::Link),
                    hub.protocol_dials("b", "a", Protocol::Link)
                ],
                before,
                "the healthy link must not be redialed"
            );
            for node in [&a, &b, &c] {
                node.detach().await;
            }
            Ok(())
        }))
        .await
}

fn failed_report(report: &Value) -> bool {
    report["peers"].as_array().is_some_and(|peers| {
        peers.iter().any(|peer| {
            peer["skip"] == "backoff"
                || peer["attempts"].as_array().is_some_and(|attempts| {
                    attempts
                        .iter()
                        .any(|attempt| attempt["outcome"] == "failed")
                })
        })
    })
}

#[tokio::test(start_paused = true)]
async fn incoming_pushes_do_not_wait_for_page_publication() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service = b.current().ok_or("service")?;
            let _publishing = service.live.publishing.lock().await;
            let revision = *b.replica.observe_revision().borrow();
            add(&a, 1).await?;
            until(|| *b.replica.observe_revision().borrow() > revision).await;
            assert_eq!(rows(&b).await?, ["1"]);
            drop(_publishing);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_stalled_peer_does_not_hold_publication_to_another() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let reader = || crate::Access::Read;
            let b = enrolled(&root.path().join("b"), &hub, "b", Some((&a, reader()))).await?;
            let c = enrolled(&root.path().join("c"), &hub, "c", Some((&a, reader()))).await?;
            targets(&a, &[b.clone(), c.clone()]).await?;
            for node in [&b, &c] {
                targets(node, std::slice::from_ref(&a)).await?;
            }
            let only_the_publisher_reaches_either = true;
            hub.set_down("b", "c", only_the_publisher_reaches_either);
            for node in [&a, &b, &c] {
                start(node, true).await?;
            }
            until(|| a.current().is_some_and(|service| service.live.len() == 2)).await;
            for node in [&a, &b, &c] {
                settled(node).await;
            }
            let (a_service, b_service, c_service) = (
                a.current().ok_or("service")?,
                b.current().ok_or("service")?,
                c.current().ok_or("service")?,
            );
            let intakes = |service: &Link| -> usize {
                service.live.traffic().iter().map(|t| t.intakes).sum()
            };
            let (b_before, c_before) = (intakes(&b_service), intakes(&c_service));
            let gate = Arc::new(Semaphore::new(0));
            *b_service.live.push_gate.lock().unwrap() = Some(gate.clone());
            for key in 1..=2u8 {
                add(&a, key).await?;
                while rows(&c).await?.len() != usize::from(key) {
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(intakes(&c_service) - c_before, 2);
            assert_eq!(intakes(&b_service) - b_before, 0);
            assert!(rows(&b).await?.is_empty());
            *b_service.live.push_gate.lock().unwrap() = None;
            gate.add_permits(1);
            while rows(&b).await?.len() != 2 {
                tokio::task::yield_now().await;
            }
            until(|| !a_service.live.publishing_or_receiving()).await;
            assert_eq!(
                intakes(&b_service) - b_before,
                2,
                "the stalled pass finishes, then the signal it missed publishes the rest"
            );
            assert_eq!(intakes(&c_service) - c_before, 2);
            for node in [&a, &b, &c] {
                node.detach().await;
            }
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn publication_backpressure_preserves_committed_work_without_reopening_the_link()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service = b.current().ok_or("service")?;
            let gate = Arc::new(Semaphore::new(0));
            *service.live.push_gate.lock().unwrap() = Some(gate.clone());
            let before = [hub.dials_to("a"), hub.dials_to("b")];
            for index in 1..=24 {
                add(&a, index).await?;
                tokio::task::yield_now().await;
            }
            *service.live.push_gate.lock().unwrap() = None;
            gate.add_permits(1);
            b.sync(&*service.transport).await?;
            assert_eq!(rows(&b).await?.len(), 24);
            assert_eq!([hub.dials_to("a"), hub.dials_to("b")], before);
            assert_eq!(service.live.len(), 1);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_control_round_trip_runs_while_the_database_executor_is_blocked() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let (near, far) = opened_links(&a, &b).await?;
            let (answer, task) = crate::node::live_links::control_probe(near, far);
            let outlasts_a_loaded_ci_host = Duration::from_secs(30);
            let result = answer.recv_timeout(outlasts_a_loaded_ci_host);
            task.abort();
            match result {
                Ok(answered) => answered?,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    return Err(
                        "the link control round trip did not answer while the database executor was blocked"
                            .into(),
                    );
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("the control probe ended without answering".into());
                }
            }
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn a_link_either_side_closes_on_purpose_ends_with_its_reason_and_not_as_a_failure()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let (ours, _theirs) = opened_links(&a, &b).await?;
            assert_eq!(
                crate::node::live_links::close_of_our_own(ours).await?,
                link::CloseReason::Detached
            );
            let (ours, mut theirs) = opened_links(&a, &b).await?;
            theirs
                .writer
                .send(link::Frame::new(
                    theirs.direction,
                    link::Message::Close {
                        reason: link::CloseReason::Detached,
                    },
                ))
                .await?;
            drop(theirs);
            assert_eq!(
                crate::node::live_links::close_after_a_failed_write(ours).await?,
                link::CloseReason::Detached,
                "a write to a peer that hung up fails before its close is read"
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn a_sync_waits_for_the_link_its_peer_is_completing_instead_of_dialing_too()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            for node in [&a, &b] {
                start(node, false).await?;
            }
            let service = a.current().ok_or("service")?;
            until(|| service.live.len() == 0).await;
            let completing = completing_link(&b, &a).await?;
            let before = hub.dials_to("b");
            let own = transport(&a).await?;
            let mut syncing = std::pin::pin!(a.sync(&*own));
            for _ in 0..1000 {
                tokio::select! {
                    biased;
                    _ = &mut syncing => return Err("the sync did not wait".into()),
                    () = tokio::task::yield_now() => {}
                }
            }
            assert_eq!(hub.dials_to("b"), before);
            drop(completing);
            syncing.await?;
            assert_eq!(
                hub.dials_to("b"),
                before + 1,
                "it dials once the peer gave up"
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn publication_with_32_held_scopes_notifies_a_complete_contact_transaction()
-> Result<(), Failure> {
    tokio::task::LocalSet::new().run_until(frozen(async {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let names: Vec<String> = ["contacts", "receipts", "versions"].into_iter().map(str::to_owned)
            .chain((3..32).map(|n| format!("held_{n}"))).collect();
        let mut schema: Value = serde_json::from_str(SCHEMA)?;
        let mut table = schema["tables"][0].clone();
        for n in 0..6 {
            table["columns"].as_array_mut().ok_or("columns")?.push(json!({"name":format!("extra_{n}"),"type":"text"}));
        }
        schema["tables"] = Value::Array(names.iter().map(|name| {
            let mut table = table.clone();
            table["name"] = json!(name);
            table
        }).collect());
        let schema = Schema::parse(&schema.to_string())?;
        let a = enrolled_schema(&root.path().join("a"), &hub, "a", None, &schema).await?;
        let b = enrolled_schema(&root.path().join("b"), &hub, "b", Some((&a, crate::Access::Read)), &schema).await?;
        targets(&a, std::slice::from_ref(&b)).await?;
        targets(&b, std::slice::from_ref(&a)).await?;
        start(&a, true).await?;
        start(&b, true).await?;
        until(|| a.current().is_some_and(|s| s.live.len() == 1)
            && b.current().is_some_and(|s| s.live.len() == 1)).await;
        settled(&a).await;
        settled(&b).await;
        assert_eq!(b.scopes().len(), 32);
        let service_a = a.current().ok_or("service")?;
        let service_b = b.current().ok_or("service")?;
        until(|| !service_a.live.publishing_or_receiving() && !service_b.live.publishing_or_receiving()).await;
        let dials = [hub.dials_to("a"), hub.dials_to("b")];
        let activity = snap::Snapshot::snapshot(b.activity.after(0))["token"].as_str().ok_or("activity")?.parse()?;
        for version in 1..=3 {
            let traffic_before = traffic_snapshot(&service_a, &service_b);
            let mut changes = b.replica.observe_tables(Some(&["contacts", "receipts", "versions"]))?;
            let bytes_before = *hub.written().borrow();
            let messages_before = [hub.link_messages("a"), hub.link_messages("b")];
            let sql = a.sql_session(SqlOptions::default()).await?;
            sql.run("BEGIN", Vec::new()).await.map_err(|error| format!("source begin: {error}"))?;
            for table in ["contacts", "receipts", "versions"] {
                sql.run(&format!("INSERT INTO {table}(key,title) VALUES(?,'associated')"), vec![rocky_sdk::SqlValue::Text(version.to_string())]).await?;
            }
            let commit = async {
                sql.commit(commitment("rocky.sdk.mutation.v1", &[version; 32])).await?;
                Ok::<_, Failure>(std::time::Instant::now())
            };
            let observe = async {
                let change = changes.next().await?;
                assert_eq!(change.tables, ["contacts", "receipts", "versions"].into_iter().map(str::to_owned).collect());
                assert!(change.causes.contains(&rocky_storage::observe::Cause::Sync), "{change:?}");
                let notified = std::time::Instant::now();
                let snapshot = read_rows(&b, "SELECT (SELECT count(*) FROM contacts),(SELECT count(*) FROM receipts),(SELECT count(*) FROM versions)").await.map_err(|error| format!("notification snapshot: {error}"))?;
                Ok::<_, Failure>((notified, snapshot, std::time::Instant::now()))
            };
            let (committed, observed) = tokio::join!(commit, observe);
            let committed = committed?;
            let (notified, snapshot, read) = observed?;
            assert_eq!(snapshot[0], vec![
                SqlValue::Integer(i64::from(version)),
                SqlValue::Integer(i64::from(version)),
                SqlValue::Integer(i64::from(version)),
            ]);
            until(|| !service_a.live.publishing_or_receiving() && !service_b.live.publishing_or_receiving()).await;
            settled(&a).await;
            settled(&b).await;
            let traffic = PublicationTraffic::between(&traffic_before, traffic_snapshot(&service_a, &service_b));
            traffic.assert_complete();
            eprintln!("publication native traffic: {traffic:?}");
            traffic.assert_framed([hub.link_messages("a") - messages_before[0], hub.link_messages("b") - messages_before[1]]);
            let notification_us = if notified >= committed {
                notified.duration_since(committed).as_micros() as i128
            } else {
                -(committed.duration_since(notified).as_micros() as i128)
            };
            eprintln!("publication diagnostic: scopes=32 edit={version} commit_return_to_notification_us={notification_us} notification_to_snapshot_us={} framed_signed_link_bytes={} link_messages={:?}",
                read.duration_since(notified).as_micros(),
                *hub.written().borrow() - bytes_before,
                [hub.link_messages("a") - messages_before[0], hub.link_messages("b") - messages_before[1]]);
        }
        assert_eq!([hub.dials_to("a"), hub.dials_to("b")], dials);
        assert!(snap::Snapshot::snapshot(b.activity.after(activity))["events"].as_array().ok_or("events")?.iter().all(|event|
            event["kind"] != "peer_reconciliation_completed" && event["kind"] != "rows_synced"));
        a.detach().await;
        b.detach().await;
        Ok(())
    })).await
}

#[tokio::test(start_paused = true)]
async fn a_peer_holding_more_than_one_frontier_batch_publishes_only_the_changed_scope()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let names: Vec<_> = std::iter::once("items".to_owned())
                .chain((1..63).map(|n| format!("held_{n}")))
                .collect();
            let mut schema: Value = serde_json::from_str(SCHEMA)?;
            let table = schema["tables"][0].clone();
            schema["tables"] = Value::Array(
                names
                    .iter()
                    .map(|name| {
                        let mut table = table.clone();
                        table["name"] = json!(name);
                        if name == "held_1" {
                            table["partition_by"] = json!(["key"]);
                            table["partition_group"] = json!("held");
                        }
                        table
                    })
                    .collect(),
            );
            let schema = Schema::parse(&schema.to_string())?;
            let a = enrolled_schema(&root.path().join("a"), &hub, "a", None, &schema)
                .await
                .map_err(|error| format!("multi-batch source enrollment: {error}"))?;
            let b = enrolled_schema(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
                &schema,
            )
            .await
            .map_err(|error| format!("multi-batch receiver enrollment: {error}"))?;
            for n in 0..3 {
                let values = vec![crate::SqlValue::Text(format!("partition_{n}"))];
                a.create_partition(&crate::Partition::new("held", values).target())
                    .await
                    .map_err(|error| format!("create partition {n}: {error}"))?;
            }
            targets(&a, std::slice::from_ref(&b)).await?;
            targets(&b, std::slice::from_ref(&a)).await?;
            start(&a, true).await?;
            start(&b, true).await?;
            until(|| {
                a.current().is_some_and(|s| s.live.len() == 1)
                    && b.current().is_some_and(|s| s.live.len() == 1)
            })
            .await;
            until(|| b.scopes().len() == 66).await;
            settled(&a).await;
            settled(&b).await;
            assert_eq!(
                b.scopes()
                    .iter()
                    .filter(|scope| !b.domain().partitioned_table(scope))
                    .count(),
                65
            );
            let service_a = a.current().ok_or("service")?;
            let service_b = b.current().ok_or("service")?;
            until(|| {
                !service_a.live.publishing_or_receiving()
                    && !service_b.live.publishing_or_receiving()
            })
            .await;
            let before = traffic_snapshot(&service_a, &service_b);
            let dials = [hub.dials_to("a"), hub.dials_to("b")];
            add(&a, 1).await?;
            while rows(&b).await? != ["1"] {
                tokio::task::yield_now().await;
            }
            until(|| {
                !service_a.live.publishing_or_receiving()
                    && !service_b.live.publishing_or_receiving()
            })
            .await;
            PublicationTraffic::between(&before, traffic_snapshot(&service_a, &service_b))
                .assert_complete();
            assert_eq!([hub.dials_to("a"), hub.dials_to("b")], dials);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

async fn count(node: &Node) -> Result<Value, Failure> {
    let rows = read_rows(node, "SELECT count(*) FROM items").await?;
    let SqlValue::Integer(count) = rows[0][0] else {
        return Err("expected integer count".into());
    };
    Ok(json!(count.to_string()))
}

async fn add_over_budget_burst(node: &Node) -> Result<(), Failure> {
    let title = "x".repeat(16 * 1024);
    let sql = node.sql_session(SqlOptions::default()).await?;
    for key in 0..24u8 {
        sql.run("BEGIN", Vec::new()).await?;
        sql.run(
            "INSERT INTO items(key,title) VALUES(?,?)",
            vec![
                rocky_sdk::SqlValue::Text(format!("burst_{key}")),
                rocky_sdk::SqlValue::Text(title.clone()),
            ],
        )
        .await?;
        sql.commit(commitment("rocky.sdk.mutation.v1", &[100 + key; 32]))
            .await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_over_budget_burst_is_repaired_once_and_later_edits_publish() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service_a = a.current().ok_or("service")?;
            let service_b = b.current().ok_or("service")?;
            until(|| {
                !service_a.live.publishing_or_receiving()
                    && !service_b.live.publishing_or_receiving()
            })
            .await;
            let b_never_publishes_back = service_b.live.publishing.lock().await;
            let idle = || !service_a.live.publishing_or_receiving();
            let publish = service_a.live.publishing.lock().await;
            add_over_budget_burst(&a).await?;
            drop(publish);
            while count(&b).await? != "24" {
                tokio::task::yield_now().await;
            }
            settled(&a).await;
            settled(&b).await;
            until(idle).await;
            let activity = snap::Snapshot::snapshot(b.activity.after(0))["token"]
                .as_str()
                .ok_or("activity")?
                .parse()?;
            add(&a, 1).await?;
            while count(&b).await? != "25" {
                tokio::task::yield_now().await;
            }
            settled(&a).await;
            settled(&b).await;
            until(idle).await;
            let events = snap::Snapshot::snapshot(b.activity.after(activity))["events"].clone();
            assert!(
                events.as_array().ok_or("events")?.iter().all(|event| ![
                    "peer_reconciliation_completed",
                    "rows_synced",
                    "synced"
                ]
                .contains(&event["kind"].as_str().unwrap_or_default())),
                "{events}"
            );
            drop(b_never_publishes_back);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_control_hint_matching_local_state_schedules_no_repair() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let work = |peer: PublicKey| {
                a.retries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&peer)
                    .filter(|retry| retry.pending.pending())
                    .map(|retry| retry.pending.selected().cloned())
            };
            let scopes = a.app_scopes();
            let token = a.signal_token(&scopes).await?;
            let peer = PrivateKey::new().public_key();
            a.changed_signal(peer, &scopes, token, true).await?;
            assert_eq!(work(peer), None);
            a.changed_signal(peer, &scopes, [0; 32], false).await?;
            assert_eq!(work(peer), Some(Some(scopes.iter().copied().collect())));
            a.changed_signal(peer, &scopes, [0; 32], true).await?;
            assert_eq!(work(peer), Some(None));
            let full: Vec<_> = (0..link::SIGNAL_SCOPES)
                .map(|index| {
                    let mut scope = scopes[0];
                    scope.table[0] = index as u8;
                    scope
                })
                .collect();
            let token = a.signal_token(&full).await?;
            let peer = PrivateKey::new().public_key();
            a.changed_signal(peer, &full, token, true).await?;
            assert_eq!(work(peer), Some(None));
            a.detach().await;
            Ok(())
        }))
        .await
}

async fn admission_pair(
    root: &std::path::Path,
    hub: &Arc<Hub>,
) -> Result<(Arc<Node>, Arc<Node>), Failure> {
    let a = enrolled(&root.join("a"), hub, "a", None).await?;
    let b = enrolled(&root.join("b"), hub, "b", Some((&a, crate::Access::Read))).await?;
    targets(&b, std::slice::from_ref(&a)).await?;
    hub.stall_peer("b", true);
    a.automatic.store(true, Ordering::SeqCst);
    Ok((a, b))
}

async fn switch_after_greeting(
    mode: crate::SyncMode,
    reason: link::CloseReason,
) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = admission_pair(root.path(), &hub).await?;
            let service = a.current().ok_or("service")?;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let gate = crate::node::live_links::ScopeReadGate::arm(
                &service.live,
                crate::node::live_links::ScopeReadSite::LinkOpen,
                a.app_scopes()[0],
            );
            let completing = completing_link(&b, &a).await?;
            let greeting = link::Greeting {
                persistent: true,
                ..Default::default()
            };
            let (opened, theirs) = completing.ready(&b.replica, &greeting).await?;
            assert!(theirs.persistent);
            gate.entered.acquire().await?.forget();
            let mut switching = Box::pin(a.set_sync(mode));
            let switched = futures_util::poll!(&mut switching);
            assert_eq!(a.sync_mode(), mode);
            gate.resume.add_permits(1);
            match switched {
                std::task::Poll::Ready(result) => result?,
                std::task::Poll::Pending => switching.await?,
            }
            until(|| !service.live.accepts(peer)).await;
            assert_eq!(
                service.live.len(),
                0,
                "registered a persistent link in {mode:?}"
            );
            assert_eq!(
                crate::node::live_links::close_by_the_peer(opened).await?,
                reason
            );
            assert!(!a.activity.after(0).events.iter().any(|event| matches!(
                event.detail,
                crate::activity::ActivityKind::LinkOpened { .. }
                    | crate::activity::ActivityKind::LinkAdmissionFailed { .. }
            )));
            if mode == crate::SyncMode::Manual {
                add(&a, 1).await?;
                let dials = hub.protocol_dials("b", "a", Protocol::Link);
                let report = snap::value(b.sync_once()).await?;
                assert_eq!(completed_peers(&report), 1);
                assert_eq!(rows(&b).await?, ["1"]);
                assert_eq!(hub.protocol_dials("b", "a", Protocol::Link), dials + 1);
            }
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn switching_after_a_live_greeting_refuses_the_link_in_manual_mode() -> Result<(), Failure> {
    switch_after_greeting(crate::SyncMode::Manual, link::CloseReason::WorkerDisabled).await
}

#[tokio::test]
async fn switching_after_a_live_greeting_refuses_the_link_when_offline() -> Result<(), Failure> {
    switch_after_greeting(crate::SyncMode::Off, link::CloseReason::NetworkingDisabled).await
}

#[tokio::test]
async fn switching_to_manual_does_not_wait_for_a_later_short_request() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = admission_pair(root.path(), &hub).await?;
            let service = a.current().ok_or("service")?;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            a.worker_running.send_replace(true);
            let pause = a.set_automatic_sync(false);
            tokio::pin!(pause);
            assert!(futures_util::poll!(&mut pause).is_pending());
            let completing = completing_link(&b, &a).await?;
            let (request, theirs) = completing
                .ready(&b.replica, &link::Greeting::default())
                .await?;
            assert!(!theirs.persistent);
            until(|| !service.live.accepts(peer)).await;
            assert!(service.live.inbound_short(peer));
            a.worker_running.send_replace(false);
            assert!(
                matches!(
                    futures_util::poll!(&mut pause),
                    std::task::Poll::Ready(Ok(()))
                ),
                "a later short request holds the switch to Manual"
            );
            assert!(service.live.contains(peer));
            drop(request);
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn live_requested_while_off_drains_the_registry_takes_effect_last() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = admission_pair(root.path(), &hub).await?;
            let service = a.current().ok_or("service")?;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let completing = completing_link(&b, &a).await?;
            let (request, _) = completing
                .ready(&b.replica, &link::Greeting::default())
                .await?;
            until(|| !service.live.accepts(peer)).await;
            assert!(service.live.inbound_short(peer));
            let off = a.set_sync(crate::SyncMode::Off);
            tokio::pin!(off);
            assert!(futures_util::poll!(&mut off).is_pending());
            assert_eq!(a.sync_mode(), crate::SyncMode::Off);
            let live = a.set_sync(crate::SyncMode::Live);
            tokio::pin!(live);
            assert!(
                futures_util::poll!(&mut live).is_pending(),
                "Live overtook Off while it was draining"
            );
            assert_eq!(a.sync_mode(), crate::SyncMode::Off);
            drop(request);
            off.await?;
            live.await?;
            assert_eq!(a.sync_mode(), crate::SyncMode::Live);
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn a_quiet_link_forwards_a_received_bookmark_without_a_write() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let scope = a.domain().scope;
            let tip = a.replica.followed_tip().await;
            let signer = a.hold_chain(a.tip_signer(scope).await?, scope).await?;
            let item = Node::bookmark_move(&signer, scope, "forwarded", None, Some(tip))?;
            drop(signer);
            let dials = [hub.dials_to("a"), hub.dials_to("b")];
            let local = a.replica.observe_public_tip_inserts().await;
            let mut remote = b.replica.observe_public_tip_inserts().await;
            assert_eq!(a.replica.receive_tip_statements(&[item]).await?, 1);
            assert!(local.has_changed()?);
            while b.replica.tip_graph(scope).await?.bookmark("forwarded")? != Some(tip) {
                remote.changed().await?;
            }
            assert_eq!(dials, [hub.dials_to("a"), hub.dials_to("b")]);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[derive(Clone, Copy)]
enum Forward {
    Seal,
    ListingWithLocalRow,
    ListingWithIncomingRow,
}

#[tokio::test(start_paused = true)]
async fn an_interrupted_seal_prefix_reaches_a_quiet_third_device() -> Result<(), Failure> {
    forward_after_intake(Forward::Seal).await
}

#[tokio::test(start_paused = true)]
async fn a_row_push_cannot_acknowledge_a_new_checkpoint_listing() -> Result<(), Failure> {
    forward_after_intake(Forward::ListingWithLocalRow).await
}

#[tokio::test(start_paused = true)]
async fn a_row_receipt_cannot_acknowledge_a_new_checkpoint_listing() -> Result<(), Failure> {
    forward_after_intake(Forward::ListingWithIncomingRow).await
}

async fn forward_after_intake(case: Forward) -> Result<(), Failure> {
    use super::super::{listing, missed_seals, started_import::NOTHING_REQUIRES_FRAMES};
    tokio::task::LocalSet::new().run_until(frozen(async {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
        a.follow_main().await?;
        let domain = a.domain().scope;
        let scope = a.app_scopes()[0];
        let full = || Some((&a, crate::Access::Full));
        let b = enrolled(&root.path().join("b"), &hub, "b", full()).await?;
        let c = enrolled(&root.path().join("c"), &hub, "c", full()).await?;
        for resource in a.scopes() {
            a.replica.set_retention_policy(resource, NOTHING_REQUIRES_FRAMES).await?;
        }
        add(&a, 1).await?;
        if !matches!(case, Forward::Seal) {
            a.seal_followed(domain).await?;
        }
        let source = Settings::node_key(&a.vault)?.public_key();
        for node in [&b, &c] {
            listing::joined(node, &a).await?;
            let (peer, contact) = listing::contact_of(node, &a).await?;
            listing::exchange(node, (peer, &contact)).await?;
            node.remove_peer(source).await?;
        }
        a.detach().await;
        targets(&b, std::slice::from_ref(&c)).await?;
        targets(&c, std::slice::from_ref(&b)).await?;
        let sb = b.current().ok_or("relay")?;
        let sc = c.current().ok_or("recipient")?;
        let recipient = Settings::node_key(&c.vault)?.public_key();
        let relay = Settings::node_key(&b.vault)?.public_key();
        start(&b, true).await?;
        start(&c, true).await?;
        until(|| sb.live.contains(recipient) && sc.live.contains(relay)).await;
        b.sync(&*sb.transport).await?;
        c.sync(&*sc.transport).await?;
        let idle = || [(&b, &sb, recipient), (&c, &sc, relay)].iter().all(|(node, service, peer)| {
            !*node.worker_running.borrow() && service.live.is_idle()
                && !service.live.publishing_or_receiving()
                && node.retries.lock().unwrap().get(peer).is_none_or(|state| !state.pending.pending())
        });
        until(idle).await;
        assert_eq!(b.replica.frontier(scope).await?, c.replica.frontier(scope).await?);
        assert_eq!(rows(&c).await?, ["1"]);
        let link = sb.live.handle(recipient).ok_or("open link")?;
        let before = sb.live.control_hints.load(Ordering::SeqCst);
        let mut inserted = c.replica.observe_public_tip_inserts().await;
        let publishing = sb.live.publishing.lock().await;
        let gate = Arc::new(Semaphore::new(0));
        if matches!(case, Forward::ListingWithIncomingRow) {
            *sb.live.push_gate.lock().unwrap() = Some(gate.clone());
            add(&c, 2).await?;
            until(|| sb.live.receiving_push()).await;
        }
        let original = c.replica.followed_tip().await;
        let mut listed = None;
        match case {
            Forward::Seal => {
                a.seal_followed(domain).await?;
                missed_seals::publish_bookmarks(&a).await?;
                let (near, far) = tokio::io::duplex(64 * 1024);
                let credentials = a.settings.lock().await.credentials.clone();
                let receiving = b.settings.lock().await.credentials.clone();
                let (left, right) = tokio::join!(
                    link::Link::open_with_budget(near, &a.replica, Settings::node_key(&a.vault)?, credentials, Some(rocky_secure::PeerId::of(relay)), 24*1024),
                    link::Link::open_with_budget(far, &b.replica, Settings::node_key(&b.vault)?, receiving, None, 24*1024),
                );
                for result in [left, right] {
                    let error = result.err().ok_or("history fit one admission")?;
                    assert!(matches!(&error, rocky_secure::Error::Application(cause) if cause.is::<link::HistoryAdvanced>()), "{error}");
                }
                assert_ne!(b.replica.followed_tip().await, original);
                assert_eq!(b.replica.followed_tip().await, a.replica.followed_tip().await);
            }
            _ => {
                a.replica.compact(domain, 0).await?;
                let record = a.replica.unlisted_checkpoints(domain).await?.into_iter()
                    .find(|record| record.table == scope).ok_or("missing listing")?;
                a.list_checkpoints(domain).await?;
                let graph = a.replica.tip_graph(domain).await?;
                let item = graph.checkpoints_at(record.seal)?.into_iter().find(|signed| signed.statement == record).ok_or("unsigned listing")?;
                let statement = rocky_secure::TipStatement::Checkpoint(Box::new(item.clone()));
                let history = a.replica.tip_statements(None, 32).await?;
                b.replica.receive_tip_statements(&history).await?;
                listed = Some(statement.id()?);
                if matches!(case, Forward::ListingWithLocalRow) {
                    add(&b, 2).await?;
                } else {
                    *sb.live.push_gate.lock().unwrap() = None;
                    gate.add_permits(1);
                    until(|| !sb.live.receiving_push()).await;
                    assert_eq!(rows(&b).await?, ["1", "2"]);
                }
            }
        }
        assert_eq!(original, c.replica.followed_tip().await);
        let generation = sb.live.linked_scope(recipient, scope).ok_or("cursor")?.0;
        drop(publishing);
        until(|| sb.live.linked_scope(recipient, scope).is_some_and(|(next, ..)| next != generation)).await;
        assert!(sb.live.control_hints.load(Ordering::SeqCst) > before, "the relay never advertised its new statements");
        loop {
            let received = match listed {
                None => c.replica.followed_tip().await == a.replica.followed_tip().await,
                Some(id) => !c.replica.tip_statements_by_id(&[id]).await?.is_empty(),
            };
            if received {
                break;
            }
            inserted.changed().await?;
        }
        until(idle).await;
        if listed.is_some() {
            assert_eq!(rows(&c).await?, ["1", "2"]);
        }
        assert!(!link.is_closed());
        for node in [&b, &c] {
            node.detach().await;
        }
        Ok(())
    })).await
}

#[tokio::test(start_paused = true)]
async fn stopping_a_row_stream_discards_queued_pages_until_the_peer_is_enabled_again()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            for remove in [false, true] {
                let root = tempfile::tempdir()?;
                let hub = Arc::new(Hub::default());
                let source = enrolled(&root.path().join("source"), &hub, "source", None).await?;
                let reader = enrolled(
                    &root.path().join("reader"),
                    &hub,
                    "reader",
                    Some((&source, crate::Access::Full)),
                )
                .await?;
                let peer = Settings::node_key(&source.vault)?.public_key();
                let service = reader.current().ok_or("receiver")?;
                reader.sync(&*service.transport).await?;
                for index in 1..=99 {
                    add(&source, index).await?;
                }
                let (first, resume_first) = reader.replica.gate_next_receive().await;
                let stop = async {
                    first.await?;
                    let (second, resume_second) = reader.replica.gate_next_receive().await;
                    resume_first.send(()).map_err(|_| "first page abandoned")?;
                    second.await?;
                    assert_eq!(rows(&reader).await?.len(), 32);
                    let dials = hub.dials_to("source");
                    if remove {
                        reader.remove_peer(peer).await?;
                        service.live.wait_empty().await;
                    } else {
                        reader.set_sync(crate::SyncMode::Off).await?;
                    }
                    assert!(!service.live.registered(peer));
                    let _ = resume_second.send(());
                    Ok::<_, Failure>(dials)
                };
                let (interrupted, stopped) = tokio::join!(reader.sync(&*service.transport), stop);
                assert_eq!(hub.dials_to("source"), stopped?, "{interrupted:?}");
                assert!(
                    (32..=64).contains(&rows(&reader).await?.len()),
                    "queued pages applied after cancellation"
                );
                if remove {
                    targets(&reader, std::slice::from_ref(&source)).await?;
                } else {
                    reader.set_sync(crate::SyncMode::Manual).await?;
                }
                reader.sync(&*service.transport).await?;
                assert_eq!(rows(&reader).await?, rows(&source).await?);
                assert!(reader.replica.blockers().await?.is_empty());
                reader.detach().await;
                source.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn unchanged_publication_signal_visits_no_linked_scopes() -> Result<(), Failure> {
    use crate::node::live_links::SIGNAL_READS;
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair(root.path(), &hub).await?;
            let service = a.current().ok_or("service")?;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            let id = service.live.id(peer).ok_or("link")?;
            until(|| !service.live.publishing_or_receiving()).await;
            a.signal_link(&service, peer, id).await?;
            let before = *hub.written().borrow();
            SIGNAL_READS.set(0);
            a.signal_link(&service, peer, id).await?;
            assert_eq!(SIGNAL_READS.get(), 0);
            assert_eq!(*hub.written().borrow(), before);
            let mut changes = b.replica.observe_tables(Some(&["items"]))?;
            add(&a, 1).await?;
            changes.next().await?;
            assert_eq!(rows(&b).await?, ["1"]);
            assert!(SIGNAL_READS.get() > 0);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

async fn prime_publication(node: &Node, peer: PublicKey) -> Result<u64, Failure> {
    use crate::node::live_links::SIGNAL_READS;
    let service = node.current().ok_or("service")?;
    for _ in 0..32 {
        settled(node).await;
        until(|| service.live.contains(peer) && !service.live.publishing_or_receiving()).await;
        let id = service.live.id(peer).ok_or("link")?;
        node.signal_link(&service, peer, id).await?;
        SIGNAL_READS.set(0);
        node.signal_link(&service, peer, id).await?;
        if SIGNAL_READS.get() == 0 && service.live.examined_publication(peer, id).is_some() {
            return Ok(id);
        }
        tokio::task::yield_now().await;
    }
    Err("repeated signals never reused the examined publication".into())
}

async fn check_receipt_invalidation(
    a: &Node,
    b: &Node,
    peer: PublicKey,
    id: u64,
    handle: u8,
) -> Result<(), Failure> {
    use crate::node::live_links::{ScopeReadGate, ScopeReadSite};
    let service = a.current().ok_or("service")?;
    let live = &service.live;
    let scope = b.app_scopes()[0];
    let publish = live.publishing.lock().await;
    let gate = ScopeReadGate::arm(live, ScopeReadSite::Receipt, scope);
    add(b, handle).await?;
    gate.entered.acquire().await?.forget();
    let (generation, _, before) = live.linked_scope(peer, scope).ok_or("link")?;
    assert!(live.examined_publication(peer, id).is_some());
    let received = a.replica.frontier(scope).await?;
    assert_ne!(before, received);
    gate.resume.add_permits(1);
    until(|| !live.receiving_push()).await;
    assert_eq!(live.id(peer), Some(id));
    let (after, _, cursor) = live.linked_scope(peer, scope).ok_or("link")?;
    assert_ne!(after, generation);
    assert_eq!(cursor, received);
    assert!(
        live.examined_publication(peer, id).is_none(),
        "the receipt must invalidate the examined publication before another write"
    );
    drop(publish);
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum BetweenSignals {
    Receipt,
    Seal,
    RemovalWithNewKeys,
}

#[tokio::test(start_paused = true)]
async fn an_event_between_two_signals_never_hides_the_next_write() -> Result<(), Failure> {
    use crate::node::live_links::SIGNAL_READS;
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (a, b) = pair_with_access(root.path(), &hub, crate::Access::Full).await?;
            let service = a.current().ok_or("service")?;
            let removed = enrolled(
                &root.path().join("c"),
                &hub,
                "c",
                Some((&a, crate::Access::Read)),
            )
            .await?;
            let person = removed.settings.lock().await.identity;
            removed.detach().await;
            let peer = PrivateKey::from_bytes(&b.vault.get("node")?).public_key();
            a.follow_main().await?;
            super::super::listing::joined(&b, &a).await?;
            let mut handle = 0;
            for event in [
                BetweenSignals::Receipt,
                BetweenSignals::Seal,
                BetweenSignals::RemovalWithNewKeys,
            ] {
                let id = prime_publication(&a, peer).await?;
                let (view, examined) = service
                    .live
                    .examined_publication(peer, id)
                    .ok_or("unprimed link")?;
                match event {
                    BetweenSignals::Receipt => {
                        handle += 1;
                        check_receipt_invalidation(&a, &b, peer, id, handle).await?;
                    }
                    BetweenSignals::Seal => a.seal_followed(a.domain().scope).await?,
                    BetweenSignals::RemovalWithNewKeys => {
                        a.revoke(crate::enrollment::Revoke::Identity(person))
                            .await?;
                    }
                }
                if !matches!(event, BetweenSignals::Receipt) && service.live.id(peer) == Some(id) {
                    assert!(
                        view.read(&a.replica)
                            .await
                            .is_none_or(|now| !examined.same_inputs(now)),
                        "{event:?} must change the publication inputs or replace the link"
                    );
                }
                SIGNAL_READS.set(0);
                handle += 1;
                add(&a, handle).await?;
                until_rows(&b, handle).await?;
                assert!(SIGNAL_READS.get() > 0, "{event:?}");
            }
            prime_publication(&a, peer).await?;
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

async fn until_rows(node: &Node, count: u8) -> Result<(), Failure> {
    let mut changes = node.replica.observe_tables(Some(&["items"]))?;
    while rows(node).await?.len() < usize::from(count) {
        changes.next().await?;
    }
    Ok(())
}

mod moved_tip;
