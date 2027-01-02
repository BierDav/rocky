use super::listing::{contact_of, count, joined};
use super::*;

const LOSSES: usize = rocky_credentials::MAX_MEMBERSHIP_NODES + 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cost {
    places: usize,
    certificates_and_revocations: usize,
    last_seal: usize,
    logs: usize,
    frontier: usize,
    idle_sync: usize,
    tip_messages_for_the_table: usize,
}

struct Losing {
    _root: tempfile::TempDir,
    hub: Arc<Hub>,
    identity: Arc<dyn rocky_credentials::IdentityProvider>,
    host: Arc<Node>,
    peers: Vec<Arc<Node>>,
    written: u8,
    delivered: i64,
}

impl Losing {
    async fn with_peers(names: &[&str]) -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let key = crate::RootKey::generate();
        let identity: Arc<dyn rocky_credentials::IdentityProvider> = Arc::new(key.identity());
        let schema = Schema::parse(SCHEMA)?;
        let host = super::owned(&root.path().join("host"), &hub, "host", &schema, &key).await?;
        host.follow_main().await?;
        let mut peers = Vec::new();
        for name in names {
            let issuer = Some((&host, crate::Access::Full));
            let peer = enrolled(&root.path().join(name), &hub, name, issuer).await?;
            joined(&peer, &host).await?;
            super::mesh::contact(&host, &peer).await?;
            peers.push(peer);
        }
        Ok(Self {
            _root: root,
            hub,
            identity,
            host,
            peers,
            written: 0,
            delivered: 0,
        })
    }
    async fn passes(&self) -> Result<(), Failure> {
        let identity = Some(self.identity.clone());
        crate::identities::supplying(identity, super::mesh::pass(&self.host)).await?;
        Ok(())
    }
    async fn writes(&mut self) -> Result<(), Failure> {
        self.written += 1;
        add(&self.host, self.written).await
    }
    async fn delivers_and_seals(&mut self) -> Result<(), Failure> {
        self.writes().await?;
        self.delivered += 1;
        self.passes().await?;
        self.host.seal_followed(self.host.domain().scope).await?;
        self.passes().await
    }
    async fn peers_pass(&self) -> Result<(), Failure> {
        for peer in &self.peers {
            super::mesh::pass(peer).await?;
        }
        Ok(())
    }
    async fn loses_an_unsent_write(&mut self) -> Result<(), Failure> {
        self.writes().await?;
        self.forgets_the_table().await
    }
    async fn forgets_the_table(&mut self) -> Result<(), Failure> {
        let scope = self.host.app_scopes()[0];
        self.host.replica.forget_scope_for_test(scope).await;
        for _ in ["ask the peer", "write on"] {
            self.passes().await?;
        }
        assert!(!self.host.replica.line_node_needed().await);
        Ok(())
    }
    async fn replaces_its_device_key(&mut self) -> Result<(), Failure> {
        let device = self.host.replica.node_key();
        self.loses_an_unsent_write().await?;
        self.writes().await?;
        self.delivered += 1;
        self.passes().await?;
        let scope = self.host.app_scopes()[0];
        let logs = self.host.replica.frontier(scope).await?.logs;
        assert!(logs.iter().any(|log| log.author != device));
        Ok(())
    }
    async fn hands_everything_over_without_a_report(&self, peer: usize) -> Result<(), Failure> {
        let scope = self.host.app_scopes()[0];
        let peer = &self.peers[peer];
        let key = PrivateKey::from_bytes(&peer.vault.get("node")?).public_key();
        let credentials = peer.settings.lock().await.credentials.clone();
        let page = self
            .host
            .replica
            .transfer_page(key, &credentials, &[scope], None, sync::QUOTA)
            .await?;
        for received in peer.replica.receive_migration_all(page.frames).await {
            received?;
        }
        assert_eq!(
            count(peer, "items").await?,
            [[SqlValue::Integer(self.delivered + 1)]]
        );
        Ok(())
    }
    async fn cost(&self) -> Result<Cost, Failure> {
        let known = self.host.replica.revocations().await;
        let owner = self.host.settings.lock().await.identity;
        let membership = known.membership()?;
        let places = membership
            .links(owner)
            .filter(|link| !known.identity_unlinks(owner, link.node))
            .count();
        let graph = self
            .host
            .replica
            .shared_tip_graph(self.host.domain().scope)
            .await?;
        let seal = graph.seals().last().ok_or("no seal")?.clone();
        let scope = self.host.app_scopes()[0];
        let frontier = self.host.replica.frontier(scope).await?;
        let peer = &self.peers[0];
        let (key, contact) = contact_of(&self.host, peer).await?;
        let transport = change_driven::transport(&self.host).await?;
        let link = self
            .host
            .request_link(&*transport, key, &contact, false)
            .await?;
        let before = link.traffic();
        let mut session = link.open().await?;
        session.sync_tip_graph(&self.host.replica).await?;
        let met = link.traffic();
        let exchange = session
            .changed_scopes(&self.host.replica, &self.host.app_scopes())
            .await?;
        assert!(exchange.changed.is_empty() && exchange.refused.is_empty());
        let idle = link.traffic();
        session
            .trade(&self.host.replica, scope, sync::QUOTA)
            .await?;
        let traded = link.traffic();
        session.close().await?;
        let tips = |traffic: &rocky_secure::network::link::channels::Traffic| {
            traffic.families.get("tips").copied().unwrap_or_default()
        };
        assert!(tips(&met) > tips(&before));
        Ok(Cost {
            places,
            certificates_and_revocations: known.to_bytes()?.len(),
            last_seal: rocky_credentials::encode(&seal)?.len(),
            logs: frontier.logs.len(),
            frontier: rocky_credentials::encode(&frontier)?.len(),
            idle_sync: idle.signed_bytes - before.signed_bytes,
            tip_messages_for_the_table: tips(&traded) - tips(&met),
        })
    }
    async fn everyone_has_exactly(&self, written: &[u8]) {
        let mut keys: Vec<_> = written.iter().map(u8::to_string).collect();
        keys.sort();
        let expected: Vec<_> = keys
            .into_iter()
            .map(|key| vec![SqlValue::Text(key)])
            .collect();
        let mut devices = Vec::new();
        for node in std::iter::once(&self.host).chain(&self.peers) {
            let rows = read_rows(node, "SELECT key FROM items ORDER BY key").await;
            devices.push(rows.map_err(|error| error.to_string()));
        }
        assert_eq!(devices, vec![Ok(expected); devices.len()]);
    }
    async fn everyone_holds_what_was_delivered(&self) -> Result<(), Failure> {
        for node in std::iter::once(&self.host).chain(&self.peers) {
            assert_eq!(
                count(node, "items").await?,
                [[SqlValue::Integer(self.delivered)]]
            );
        }
        Ok(())
    }
    async fn detach(&self) {
        for node in std::iter::once(&self.host).chain(&self.peers) {
            node.detach().await;
        }
    }
}

fn names_the_full_membership(blockers: &[rocky_core::Blocker]) -> bool {
    blockers.iter().any(|blocker| {
        blocker.kind
            == rocky_core::BlockerKind::LineNode {
                failure: Some(rocky_core::LineNodeFailure::MembershipLimit),
            }
            && blocker.clears_by == rocky_core::ClearsBy::Application
    })
}

#[tokio::test]
async fn a_device_that_lost_a_write_for_every_place_of_its_person_stops_and_says_so()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut losing = Losing::with_peers(&["peer"]).await?;
            losing.delivers_and_seals().await?;
            let mut costs = vec![losing.cost().await?];
            while costs.len() < LOSSES {
                losing.writes().await?;
                let scope = losing.host.app_scopes()[0];
                losing.host.replica.forget_scope_for_test(scope).await;
                for _ in ["ask the peer", "write on"] {
                    losing.passes().await?;
                }
                if losing.host.replica.line_node_needed().await {
                    break;
                }
                losing.delivers_and_seals().await?;
                losing.peers_pass().await?;
                let cost = losing.cost().await?;
                println!("after {} losses: {cost:?}", costs.len());
                costs.push(cost);
            }
            let places = costs.last().ok_or("no cost")?.places;
            assert_eq!(places, rocky_credentials::MAX_MEMBERSHIP_NODES);
            for cost in &costs {
                assert_eq!(cost.tip_messages_for_the_table, 0, "{cost:?}");
            }
            assert!(names_the_full_membership(&losing.host.blockers().await?));
            let refused = losing.writes().await.expect_err("no key is left to sign");
            match refused.downcast_ref::<rocky_secure::Error>() {
                Some(rocky_secure::Error::Blocked(blockers)) => {
                    assert!(names_the_full_membership(blockers), "{refused}");
                }
                _ => panic!("refused without naming the blocker: {refused}"),
            }
            losing.peers_pass().await?;
            losing.everyone_holds_what_was_delivered().await?;
            losing.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn writes_only_an_absent_device_has_return_after_their_key_was_replaced_often()
-> Result<(), Failure> {
    for absent_reported_a_part in [false, true] {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut losing = Losing::with_peers(&["peer", "absent"]).await?;
                losing.delivers_and_seals().await?;
                losing.replaces_its_device_key().await?;
                let mut kept = vec![1, 3];
                losing.hub.set_down("host", "peer", true);
                if absent_reported_a_part {
                    losing.writes().await?;
                    losing.delivered += 1;
                    kept.push(losing.written);
                    losing.passes().await?;
                }
                losing.hub.set_down("host", "absent", true);
                losing.writes().await?;
                kept.push(losing.written);
                losing.hands_everything_over_without_a_report(1).await?;
                losing.hub.set_down("host", "peer", false);
                losing.forgets_the_table().await?;
                for _ in 0..3 {
                    losing.delivers_and_seals().await?;
                    kept.push(losing.written);
                    losing.loses_an_unsent_write().await?;
                }
                losing.delivers_and_seals().await?;
                kept.push(losing.written);
                losing.hub.set_down("host", "absent", false);
                println!("absent reported a part: {absent_reported_a_part}, kept {kept:?}");
                let mut met = Ok(());
                for _ in 0..4 {
                    met = losing.passes().await;
                    met = losing.peers_pass().await.and(met);
                }
                losing.everyone_has_exactly(&kept).await;
                met?;
                losing.detach().await;
                Ok::<_, Failure>(())
            })
            .await?;
    }
    Ok(())
}
