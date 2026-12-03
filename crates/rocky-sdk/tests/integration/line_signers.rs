use crate::common::{self, Device, Failure, introduce};
use crate::support::snapshot as snap;
use rocky_sdk::status::BlockerKind;
use rocky_sdk::{IdentityKey, IdentityProvider, Network, transport::memory::Hub};
use std::path::Path;
use std::sync::Arc;

struct Siblings {
    _root: tempfile::TempDir,
    hub: Arc<Hub>,
    owner: Device,
    first: Device,
    second: Device,
}

fn open(
    directory: &Path,
    hub: &Arc<Hub>,
    name: &str,
    identity: Option<Arc<dyn IdentityProvider>>,
) -> rocky_sdk::Configuration {
    common::configuration(
        directory,
        common::parsed_schema(),
        None,
        identity,
        Some(Network::Owned(hub.connector(name))),
    )
}

async fn siblings() -> Result<Siblings, Failure> {
    let root = tempfile::tempdir()?;
    let path = root.path();
    let hub = Arc::new(Hub::default());
    let root_key = Arc::new(rocky_sdk::RootKey::generate());
    let person: Arc<dyn IdentityProvider> = Arc::new(IdentityKey::generate());
    let owner = Device::new(
        open(&path.join("owner"), &hub, "owner", None)
            .create_with_root(root_key.clone(), Arc::new(root_key.identity()))
            .await?,
    )?;
    let first = Device::new(
        open(&path.join("first"), &hub, "first", Some(person.clone()))
            .fixture_person()
            .join(&owner.invite_as(rocky_sdk::Access::Full).await)
            .await?,
    )?;
    introduce(&owner, &first).await;
    owner
        .database
        .make_admin(rocky_sdk::PersonId::new(person.public_key()?), root_key)
        .await?;
    first.database.renew().await?;
    first.sync().await.expect("first sync");
    let second = Device::new(
        common::link(
            open(&path.join("second"), &hub, "second", None),
            person,
            &first.contact().await,
            &first.database.clone(),
        )
        .await?,
    )?;
    introduce(&owner, &second).await;
    let siblings = Siblings {
        _root: root,
        hub,
        owner,
        first,
        second,
    };
    siblings.settle().await;
    Ok(siblings)
}

impl Siblings {
    fn all(&self) -> [&Device; 3] {
        [&self.owner, &self.first, &self.second]
    }
    fn isolate_first(&self, down: bool) {
        for other in ["owner", "second"] {
            self.hub.set_down("first", other, down);
        }
    }
    async fn settle(&self) {
        for _ in 0..6 {
            for device in [&self.first, &self.second, &self.owner] {
                device.sync().await.expect("sync");
            }
            if self.settled().await {
                return;
            }
        }
        panic!("the siblings did not settle on the owner's tip without blockers");
    }
    async fn settled(&self) -> bool {
        let tip = Self::tip(&self.owner).await;
        for device in self.all() {
            if Self::tip(device).await != tip
                || !device
                    .database
                    .status()
                    .await
                    .expect("status")
                    .blockers()
                    .is_empty()
            {
                return false;
            }
        }
        true
    }
    async fn seal_apart_and_write_past_both_seals(&self, handle: u8) {
        self.isolate_first(true);
        snap::ok(self.first.database.seal()).await;
        snap::ok(self.second.database.seal()).await;
        self.first.add(handle, "past a racing seal").await;
        self.second.add(handle + 1, "past a racing seal").await;
        self.isolate_first(false);
        self.settle().await;
    }
    async fn tip(device: &Device) -> serde_json::Value {
        snap::ok(device.database.tip_status()).await["tip"].clone()
    }
}

fn line_node(blockers: &[rocky_sdk::status::Blocker]) -> Option<&rocky_sdk::status::Blocker> {
    blockers
        .iter()
        .find(|blocker| matches!(blocker.kind, BlockerKind::LineNode { .. }))
}

#[tokio::test(flavor = "multi_thread")]
async fn siblings_that_lose_more_seal_races_than_membership_places_keep_writing()
-> Result<(), Failure> {
    let siblings = siblings().await?;
    let rounds = u8::try_from(rocky_credentials::MAX_MEMBERSHIP_NODES)?;
    for round in 0..rounds {
        siblings
            .seal_apart_and_write_past_both_seals(4 * round)
            .await;
        siblings.first.add(4 * round + 2, "kept").await;
        siblings.second.add(4 * round + 3, "kept").await;
        for device in [&siblings.first, &siblings.second] {
            let blockers = device.database.status().await?.blockers();
            assert!(
                line_node(&blockers).is_none(),
                "round {round}: {blockers:?}"
            );
        }
    }
    siblings.settle().await;
    for device in siblings.all() {
        let kept = device
            .titles()
            .await
            .into_iter()
            .filter(|title| title == "kept")
            .count();
        assert_eq!(
            kept,
            2 * usize::from(rounds),
            "retiring a line signer loses none of its writes on the followed line"
        );
    }
    for device in siblings.all() {
        device.close().await;
    }
    Ok(())
}
