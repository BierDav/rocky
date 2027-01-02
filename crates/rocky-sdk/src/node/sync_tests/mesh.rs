use super::*;
use rocky_secure::network::{ContactHandler, ContactHint, ContactRequest, ContactResponse};

pub(super) async fn contact(from: &Node, to: &Node) -> Result<PublicKey, Failure> {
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
pub(super) async fn pass(node: &Node) -> Result<Value, Failure> {
    let link = node.network.read().await;
    Ok(node.sync(&*link.as_ref().ok_or("link")?.transport).await?.0)
}
async fn background(node: &Node) -> Result<Value, Failure> {
    let link = node.network.read().await;
    let transport = &*link.as_ref().ok_or("link")?.transport;
    let (report, _) = node
        .reconciliation_pass(Some(transport), PassKind::Background)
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
            assert!(b.replica.placement_peer_known(c_key).await);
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
            assert!(b.replica.placement_peer_known(d_key).await);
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
async fn a_sufficient_local_peer_leaves_one_further_dial_and_reports_the_skipped_peer()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(&root.path().join("b"), &hub, "b", Some((&a, writer()))).await?;
            let c = enrolled(&root.path().join("c"), &hub, "c", Some((&a, writer()))).await?;
            let d = enrolled(&root.path().join("d"), &hub, "d", Some((&a, writer()))).await?;
            contact(&b, &d).await?;
            let key = contact(&b, &c).await?;
            b.configure(|settings| {
                settings.contact_meta.get_mut(&key).ok_or("meta")?.local = true;
                Ok(())
            })
            .await?;
            let dials = ["a", "d"].map(|name| hub.dials_to(name));
            assert_eq!(completed_peers(&pass(&b).await?), 2);
            let dialed = ["a", "d"].map(|name| hub.dials_to(name));
            assert_eq!(
                usize::from(dialed[0] > dials[0]) + usize::from(dialed[1] > dials[1]),
                1,
                "one of the two peers the local one covers is asked"
            );
            let peers = b.observed_peers().await;
            assert_eq!(
                peers
                    .iter()
                    .find(|peer| peer.node == crate::DeviceId::new(key))
                    .ok_or("local")?
                    .choice,
                crate::PeerChoice::SelectedLocal
            );
            let choices = |choice| peers.iter().filter(|peer| peer.choice == choice).count();
            assert_eq!(choices(crate::PeerChoice::SelectedProbe), 1);
            assert_eq!(choices(crate::PeerChoice::Covered), 1);
            assert!(!b.reached()?.get(&key).ok_or("reached")?.held.is_empty());
            assert!(
                b.vault
                    .load_bytes("discovery")?
                    .is_none_or(|bytes| !bytes.is_empty())
            );
            for node in [&a, &b, &c, &d] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
const KEYS: &str = "SELECT key FROM items ORDER BY key";
#[tokio::test]
async fn repeated_manual_syncs_reach_every_holder_of_a_row_behind_a_local_peer()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let owner = enrolled(&root.path().join("owner"), &hub, "owner", None).await?;
            let mut members = Vec::new();
            for name in ["reader", "nearby", "holder"] {
                let member = enrolled(
                    &root.path().join(name),
                    &hub,
                    name,
                    Some((&owner, writer())),
                )
                .await?;
                members.push(member);
            }
            let (reader, nearby, holder) = (&members[0], &members[1], &members[2]);
            contact(reader, holder).await?;
            let key = contact(reader, nearby).await?;
            reader
                .configure(|settings| {
                    settings.contact_meta.get_mut(&key).ok_or("meta")?.local = true;
                    Ok(())
                })
                .await?;
            add(holder, 1).await?;
            add(&owner, 2).await?;
            for _ in 0..2 {
                pass(reader).await?;
            }
            assert_eq!(
                read_rows(reader, KEYS).await?,
                [[SqlValue::Text("1".into())], [SqlValue::Text("2".into())]],
                "two passes ask both peers the local one covers"
            );
            for node in [&owner, reader, nearby, holder] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
#[tokio::test(start_paused = true)]
async fn an_unreachable_covered_peer_leaves_the_pass_complete_and_waits_out_its_backoff()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(change_driven::frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let [owner, reader, nearby] = beside_a_local_peer(root.path(), &hub).await?;
            hub.set_down("reader", "owner", true);
            let covered = node_key(&owner)?;
            assert!(asked_while_complete(&pass(&reader).await?, covered)?);
            let deadline = reader
                .retries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&covered)
                .and_then(|state| state.retry.deadline())
                .ok_or("the failed dial scheduled no pause")?;
            assert!(
                !asked_while_complete(&pass(&reader).await?, covered)?,
                "a covered peer is not dialed during its backoff"
            );
            tokio::time::advance(deadline - tokio::time::Instant::now()).await;
            assert!(
                asked_while_complete(&pass(&reader).await?, covered)?,
                "a covered peer is dialed again once its backoff ends"
            );
            for node in [&owner, &reader, &nearby] {
                node.detach().await;
            }
            Ok(())
        }))
        .await
}
#[tokio::test]
async fn an_admin_asks_a_covered_admin_for_rows_only() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (owner, key) =
                listing::owned(&root.path().join("owner"), &hub, &Schema::parse(SCHEMA)?).await?;
            owner.follow_main().await?;
            let [reader, nearby] = members_beside(root.path(), &hub, &owner).await?;
            for admin in [&reader, &nearby] {
                listing::promote(&owner, &key, admin).await?;
                listing::joined(admin, &owner).await?;
            }
            let covered = node_key(&owner)?;
            {
                let settings = reader.settings.lock().await;
                assert!(settings.issuer() && settings.epoch_sources().contains(&covered));
            }
            for _ in 0..3 {
                pass(&nearby).await?;
                pass(&reader).await?;
            }
            let requests = || hub.protocol_dials("reader", "owner", Protocol::Rpc);
            let before = requests();
            pass(&reader).await?;
            let asked = reader
                .observed_peers()
                .await
                .into_iter()
                .find(|peer| peer.node.key() == covered)
                .ok_or("owner")?;
            assert_eq!(asked.choice, crate::PeerChoice::SelectedProbe);
            assert_eq!(requests(), before, "the session alone asks a covered admin");
            for node in [&owner, &reader, &nearby] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
#[tokio::test]
async fn a_sync_that_moves_to_a_new_tip_still_asks_one_covered_peer() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (owner, key) =
                listing::owned(&root.path().join("owner"), &hub, &Schema::parse(SCHEMA)?).await?;
            owner.follow_main().await?;
            let [reader, nearby] = members_beside(root.path(), &hub, &owner).await?;
            let other = enrolled(
                &root.path().join("other"),
                &hub,
                "other",
                Some((&owner, writer())),
            )
            .await?;
            contact(&reader, &other).await?;
            listing::promote(&owner, &key, &nearby).await?;
            for member in [&reader, &nearby, &other] {
                listing::joined(member, &owner).await?;
            }
            for _ in 0..3 {
                pass(&nearby).await?;
                pass(&reader).await?;
            }
            for remote in ["owner", "other"] {
                hub.set_down("reader", remote, true);
            }
            add(&nearby, 1).await?;
            nearby.seal_followed(nearby.domain().scope).await?;
            let dials = || hub.dials_to("owner") + hub.dials_to("other");
            let (tip, before) = (reader.replica.followed_tip().await, dials());
            pass(&reader).await?;
            assert_ne!(reader.replica.followed_tip().await, tip);
            assert_eq!(dials(), before + 1);
            for node in [&owner, &reader, &nearby, &other] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
#[tokio::test]
async fn only_a_requested_pass_asks_a_covered_peer() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let [owner, reader, nearby] = beside_a_local_peer(root.path(), &hub).await?;
            let covered = node_key(&owner)?;
            for (kind, asks) in [
                (PassKind::Internal, false),
                (PassKind::Background, false),
                (PassKind::Requested, true),
            ] {
                let link = reader.network.read().await;
                let transport = &*link.as_ref().ok_or("link")?.transport;
                let (report, _) = reader.reconciliation_pass(Some(transport), kind).await?;
                let owner_report = report
                    .peers()
                    .iter()
                    .find(|peer| peer.node.key() == covered)
                    .ok_or("owner")?;
                assert_eq!(
                    !owner_report.attempts.is_empty(),
                    asks,
                    "{kind:?}: {report}"
                );
            }
            for node in [&owner, &reader, &nearby] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
#[tokio::test(start_paused = true)]
async fn a_covered_peer_whose_dial_never_ends_does_not_hold_up_the_pass() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let [owner, reader, nearby] = beside_a_local_peer(root.path(), &hub).await?;
            let covered = node_key(&owner)?;
            {
                let link = reader.network.read().await;
                let stalled = StalledDial {
                    inner: &*link.as_ref().ok_or("link")?.transport,
                    route: "owner",
                };
                let (report, _) = tokio::time::timeout(
                    Duration::from_secs(600),
                    reader.reconciliation_pass(Some(&stalled), PassKind::Requested),
                )
                .await
                .map_err(|_| "the pass waited for a covered peer")??;
                assert!(asked_while_complete(
                    &serde_json::to_value(report)?,
                    covered
                )?);
            }
            for node in [&owner, &reader, &nearby] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}
fn node_key(node: &Node) -> Result<PublicKey, Failure> {
    Ok(PrivateKey::from_bytes(&node.vault.get("node")?).public_key())
}
fn asked_while_complete(report: &Value, covered: PublicKey) -> Result<bool, Failure> {
    let report: crate::SyncReport = serde_json::from_value(report.clone())?;
    assert!(report.complete(), "{report}");
    let peer = report
        .peers()
        .iter()
        .find(|peer| peer.node.key() == covered)
        .ok_or("covered peer")?;
    assert_eq!(peer.skip, Some(crate::status::SkipReason::Covered));
    Ok(!peer.attempts.is_empty())
}
async fn beside_a_local_peer(
    root: &std::path::Path,
    hub: &Arc<Hub>,
) -> Result<[Arc<Node>; 3], Failure> {
    let owner = enrolled(&root.join("owner"), hub, "owner", None).await?;
    let [reader, nearby] = members_beside(root, hub, &owner).await?;
    Ok([owner, reader, nearby])
}
async fn members_beside(
    root: &std::path::Path,
    hub: &Arc<Hub>,
    owner: &Arc<Node>,
) -> Result<[Arc<Node>; 2], Failure> {
    let reader = enrolled(&root.join("reader"), hub, "reader", Some((owner, writer()))).await?;
    let nearby = enrolled(&root.join("nearby"), hub, "nearby", Some((owner, writer()))).await?;
    let key = contact(&reader, &nearby).await?;
    reader
        .configure(|settings| {
            settings.contact_meta.get_mut(&key).ok_or("meta")?.local = true;
            Ok(())
        })
        .await?;
    Ok([reader, nearby])
}
struct StalledDial<'t> {
    inner: &'t dyn Transport,
    route: &'static str,
}
impl Transport for StalledDial<'_> {
    fn schemes(&self) -> &[&str] {
        self.inner.schemes()
    }
    fn address(&self) -> rocky_core::net::BoxFuture<'_, Result<Option<String>, Failure>> {
        self.inner.address()
    }
    fn connect<'a>(
        &'a self,
        address: &'a str,
        protocol: Protocol,
        scope: Option<rocky_core::Scope>,
    ) -> rocky_core::net::BoxFuture<'a, Result<Stream, Failure>> {
        self.inner.connect(address, protocol, scope)
    }
    fn accept(&self) -> rocky_core::net::BoxFuture<'_, Option<rocky_core::net::Incoming>> {
        self.inner.accept()
    }
    fn request<'a>(
        &'a self,
        addresses: &'a [String],
        scope: rocky_core::Scope,
        request: &'a [u8],
    ) -> rocky_core::net::BoxFuture<'a, Result<Vec<u8>, Failure>> {
        self.inner.request(addresses, scope, request)
    }
    fn session<'a>(
        &'a self,
        addresses: &'a [String],
        scope: rocky_core::Scope,
    ) -> rocky_core::net::BoxFuture<'a, Result<Stream, Failure>> {
        if addresses.iter().any(|address| address.contains(self.route)) {
            return Box::pin(std::future::pending());
        }
        self.inner.session(addresses, scope)
    }
    fn close(&self) -> rocky_core::net::BoxFuture<'_, ()> {
        self.inner.close()
    }
}
#[tokio::test]
async fn a_nearby_peer_with_every_table_does_not_hide_the_replacement_of_a_lost_base()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let race = line_nodes::lose_a_seal_race_in(Schema::parse(SCHEMA)?).await?;
            let (lost, source) = (&race.loser, &race.winner);
            let domain = source.domain().scope;
            let items = source.app_scopes()[0];
            let root = tempfile::tempdir()?;
            let mut followers = Vec::new();
            for name in ["device", "nearby"] {
                race.hub.set_down(name, race.winner_name, true);
                let follower = enrolled(
                    &root.path().join(name),
                    &race.hub,
                    name,
                    Some((lost, writer())),
                )
                .await?;
                listing::joined(&follower, lost).await?;
                pass(&follower).await?;
                followers.push(follower);
            }
            let (device, nearby) = (&followers[0], &followers[1]);
            listing::promote(lost, &race.root_key, nearby).await?;
            for follower in [device, nearby] {
                started_import::compact_and_prune(follower, items).await?;
            }
            lost.detach().await;
            source.compact_tips(0).await?;
            for follower in [device, nearby] {
                listing::joined(follower, source).await?;
                assert!(
                    !follower.replica.seal_rebootstraps(domain).await?.is_empty(),
                    "both lost their base with the losing seal"
                );
            }
            race.hub.set_down("device", race.winner_name, false);
            contact(device, source).await?;
            let key = contact(device, nearby).await?;
            device
                .configure(|settings| {
                    settings.contact_meta.get_mut(&key).ok_or("meta")?.local = true;
                    Ok(())
                })
                .await?;
            let first = pass(device).await?;
            assert_eq!(
                device.replica.seal_rebootstraps(domain).await?,
                Vec::new(),
                "{:?}: {first}",
                device.replica.blockers().await?
            );
            assert_eq!(
                read_rows(device, KEYS).await?,
                read_rows(source, KEYS).await?
            );
            add(device, 3).await?;
            let waiting = device.replica.blockers().await?;
            let report = pass(device).await?;
            let winner = crate::DeviceId::new(
                PrivateKey::from_bytes(&source.vault.get("node")?).public_key(),
            );
            let choice = device
                .observed_peers()
                .await
                .into_iter()
                .find(|peer| peer.node == winner)
                .ok_or("winner")?
                .choice;
            assert!(
                matches!(
                    choice,
                    crate::PeerChoice::SelectedProbe | crate::PeerChoice::Covered
                ),
                "a device that waits for nothing has its nearby peer cover the winner, found {choice:?}: {waiting:?}, then {:?}: {report}",
                device.replica.blockers().await?
            );
            for node in [device, source, nearby] {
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
            let a_key = rocky_secure::PeerId::of(
                PrivateKey::from_bytes(&a.vault.get("node")?).public_key(),
            );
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
