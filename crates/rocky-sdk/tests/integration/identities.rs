use crate::support::snapshot as snap;
use common::{Device, Failure};
use rocky_credentials::key_bytes::{identity_key, identity_secret, root_secret};
use rocky_sdk::{IdentityKey, IdentityProvider, Network, transport::memory::Hub};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};

use crate::common;

fn open(
    directory: &Path,
    hub: &Arc<Hub>,
    name: &str,
    identity: Option<Arc<dyn IdentityProvider>>,
) -> rocky_sdk::Configuration {
    crate::common::configuration(
        directory,
        common::parsed_schema(),
        None,
        identity,
        Some(Network::Owned(hub.connector(name))),
    )
}
fn person(directory: &Path) -> Result<Arc<dyn IdentityProvider>, Failure> {
    let stored = directory.join("phrase");
    let key = match std::fs::read_to_string(&stored) {
        Ok(phrase) => IdentityKey::from_phrase(&phrase)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = IdentityKey::generate();
            std::fs::create_dir_all(directory)?;
            std::fs::write(&stored, key.phrase())?;
            key
        }
        Err(error) => return Err(error.into()),
    };
    Ok(Arc::new(key))
}
fn identity(root: &Path, name: &str) -> Result<Value, Failure> {
    common::authority_json(&root.join(name), "identity")
}
fn holds(root: &Path, name: &str, role: &str) -> Result<bool, Failure> {
    let installation = identity(root, name)?["installation"]
        .as_str()
        .ok_or("installation")?
        .to_owned();
    Ok(
        std::fs::read_dir(root.join(name).join("secrets"))?.any(|entry| {
            entry.is_ok_and(|entry| {
                entry.file_name().to_string_lossy() == format!("rocky.{installation}.{role}")
            })
        }),
    )
}

struct Household {
    _root: tempfile::TempDir,
    hub: Arc<Hub>,
    owner: Device,
    nodes: [Device; 3],
    person: Arc<dyn IdentityProvider>,
}
async fn household() -> Result<Household, Failure> {
    let root = tempfile::tempdir()?;
    let path = root.path();
    let hub = Arc::new(Hub::default());
    let owner = Device::new(open(&path.join("a"), &hub, "a", None).create().await?)?;
    let first_opened = open(
        &path.join("m1"),
        &hub,
        "m1",
        Some(person(&path.join("person"))?),
    )
    .fixture_person()
    .join(&owner.invite().await)
    .await?;
    let person_key = person(&path.join("person"))?;
    let first = Device::new(first_opened)?;
    common::introduce(&owner, &first).await;
    owner.add(1, "Milk").await;
    first.sync().await.map_err(|error| error.to_string())?;
    owner.close().await;
    let second = Device::new(
        common::link(
            open(&path.join("m2"), &hub, "m2", None),
            person_key.clone(),
            &first.contact().await,
            &first.database.clone(),
        )
        .await
        .map_err(|error| format!("second enrollment: {error}"))?,
    )?;
    let third = Device::new(
        common::link(
            open(&path.join("m3"), &hub, "m3", None),
            person_key.clone(),
            &second.contact().await,
            &second.database.clone(),
        )
        .await
        .map_err(|error| format!("third enrollment: {error}"))?,
    )?;
    let owner = Device::open(&path.join("a"), Some(Network::Owned(hub.connector("a"))))
        .await
        .map_err(|error| format!("reopen owner: {error}"))?;
    Ok(Household {
        _root: root,
        hub,
        owner,
        nodes: [first, second, third],
        person: person_key,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn further_nodes_of_an_identity_join_without_an_issuer() -> Result<(), Failure> {
    let household = household().await?;
    let root = household._root.path();
    let key = household.person.public_key()?.to_hex();
    let mut nodes = Vec::new();
    for (device, name) in household.nodes.iter().zip(["m1", "m2", "m3"]) {
        let info = snap::ok(snap::device(&device.database)).await;
        assert_eq!(
            info["principal"],
            json!(key),
            "{name}: one identity holds the grants"
        );
        assert_eq!(info["access"], json!("full"));
        nodes.push(info["node"].clone());
        assert!(
            !holds(root, name, "identity")?,
            "{name}: no node holds an identity key"
        );
        assert!(!holds(root, name, "publisher")?, "{name}");
        assert_eq!(identity(root, name)?["identity"], json!(key));
    }
    nodes.sort_by_key(Value::to_string);
    nodes.dedup();
    assert_eq!(nodes.len(), 3, "each node signs with its own key");
    household.nodes[1]
        .sync()
        .await
        .map_err(|error| error.to_string())?;
    household.nodes[2]
        .sync()
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(
        household.nodes[2].titles().await,
        ["Milk"],
        "the third node reads what the first wrote, through the second"
    );
    let mut ids = Vec::new();
    for (index, device) in household.nodes.iter().enumerate() {
        ids.push(device.add(10 + index as u8, &format!("Node {index}")).await);
    }
    for index in [2, 1, 0, 1, 2] {
        household.nodes[index]
            .sync()
            .await
            .map_err(|error| error.to_string())?;
    }
    ids.sort();
    ids.dedup();
    assert_eq!(
        ids.len(),
        3,
        "each node writes its identity's table under its own number, so rows never collide"
    );
    for device in &household.nodes {
        assert_eq!(
            device.titles().await,
            ["Milk", "Node 0", "Node 1", "Node 2"],
            "every node reads every node's rows"
        );
    }
    let stranger = open(
        &root.join("x"),
        &household.hub,
        "x",
        Some(person(&root.join("stranger"))?),
    )
    .link(&household.nodes[0].contact().await)
    .await;
    assert!(
        stranger.is_err(),
        "a provider of another identity is refused by the identity's nodes"
    );
    for device in household.nodes.iter().chain([&household.owner]) {
        device.close().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_issuer_revokes_the_identity_never_one_of_its_nodes() -> Result<(), Failure> {
    let household = household().await?;
    let Household { owner, nodes, .. } = &household;
    for node in nodes {
        common::introduce(owner, node).await;
    }
    let key = household.person.public_key()?.to_hex();
    let synced = async |device: &Device| device.sync_now().await.is_ok();
    for node in nodes {
        assert!(synced(node).await);
    }
    snap::ok(
        owner
            .database
            .remove(rocky_sdk::PersonId::new(snap::public_key(&(key)))),
    )
    .await;
    for node in nodes {
        let refused = node.sync().await.err().ok_or("a revoked identity synced")?;
        assert_eq!(
            refused["code"], "removed",
            "revoking an identity revokes every node of it, unrecorded ones too: {refused}"
        );
    }
    let own = snap::ok(snap::device(&owner.database)).await["principal"].clone();
    assert!(
        snap::observe(
            owner
                .database
                .remove(rocky_sdk::PersonId::new(snap::public_key(&(own))))
        )
        .await
        .is_err(),
        "the owner's own identity is never revoked"
    );
    for device in nodes.iter().chain([owner]) {
        device.close().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_configured_identity_signs_every_call_and_is_released_at_close() -> Result<(), Failure>
{
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let path = root.path().join("a");
    let created = open(&path, &hub, "a", None).create().await?;
    created.database.close().await?;
    let key = Arc::new(IdentityKey::from_phrase(&created.owner.phrase())?);
    let weak = Arc::downgrade(&key);
    let database = open(&path, &hub, "a", Some(key)).open().await?;
    database
        .invite(rocky_sdk::Invite::new(rocky_sdk::Access::Full))
        .await?;
    crate::support::peerless_ok(database.sync_now().await)?;
    database.close().await?;
    assert!(
        weak.upgrade().is_none(),
        "the closed database retained its identity provider"
    );
    assert!(!holds(root.path(), "a", "identity")?);
    Ok(())
}

fn no_identity_secret(directory: &std::path::Path, secrets: &[[u8; 32]]) -> Result<(), Failure> {
    let settings = common::authority_bytes(directory, "identity")?.ok_or("identity")?;
    let value: Value = serde_json::from_slice(&settings)?;
    assert!(value.get("stored_identity").is_none());
    for entry in std::fs::read_dir(directory.join("secrets"))? {
        let entry = entry?;
        assert!(!entry.file_name().to_string_lossy().contains(".identity."));
        let bytes = std::fs::read(entry.path())?;
        for secret in secrets {
            assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        }
    }
    for secret in secrets {
        let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(!String::from_utf8_lossy(&settings).contains(&hex));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn one_root_phrase_restores_the_owner_and_no_identity_key_is_persisted() -> Result<(), Failure>
{
    let root = tempfile::tempdir()?;
    let path = root.path().join("owner");
    let config = rocky_sdk::Configuration::new(&path, common::parsed_schema())?;
    let opened = config.create().await?;
    let key = opened.root;
    let restored = rocky_sdk::RootKey::from_phrase(&key.phrase())?;
    assert_eq!(
        identity(root.path(), "owner")?["identity"],
        json!(restored.identity().person_key())
    );
    assert_eq!(
        opened.owner.person_key(),
        restored.identity().person_key(),
        "create returns the owner's person key derived from the root"
    );
    assert_eq!(
        IdentityKey::from_phrase(&opened.owner.phrase())?.person_key(),
        opened.owner.person_key()
    );
    no_identity_secret(
        &path,
        &[root_secret(&key), identity_secret(&key.identity())],
    )?;
    opened.database.close().await?;
    let opened = config.open().await?;
    assert!(
        opened.seal().await?,
        "a reopened device signs a seal without a stored identity secret"
    );
    opened.close().await?;
    no_identity_secret(
        &path,
        &[root_secret(&key), identity_secret(&key.identity())],
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_linked_through_one_that_just_reopened_still_reaches_the_issuer()
-> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(
        &root.path().join("owner"),
        Some(Network::Owned(hub.connector("owner"))),
    )
    .await?;
    let key = IdentityKey::generate();
    let identity = || Arc::new(identity_key(identity_secret(&key)));
    let without_a_sync_of_its_own = rocky_sdk::SyncMode::Manual;
    let config = open(&root.path().join("first"), &hub, "first", None)
        .sync(without_a_sync_of_its_own)
        .identity(identity());
    let joined = config.clone().join(&owner.invite().await).await?;
    let contact = joined.contact().await?.uri;
    joined.close().await?;
    let reopened = config.open().await?;
    let second = common::link(
        open(&root.path().join("second"), &hub, "second", None).sync(without_a_sync_of_its_own),
        identity(),
        &contact,
        &reopened,
    )
    .await?;
    reopened.close().await?;
    second.renew().await?;
    second.close().await?;
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joined_generated_identity_reopens_from_its_phrase_and_links_after_restart()
-> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(
        &root.path().join("owner"),
        Some(Network::Owned(hub.connector("owner"))),
    )
    .await?;
    let path = root.path().join("first");
    let phrase = IdentityKey::generate().phrase();
    let key = IdentityKey::from_phrase(&phrase)?;
    let config = rocky_sdk::Configuration::new(&path, common::parsed_schema())?
        .network(Network::Owned(hub.connector("first")));
    let opened = config
        .clone()
        .identity(Arc::new(IdentityKey::from_phrase(&phrase)?))
        .join(&owner.invite().await)
        .await?;
    let contact = opened.contact().await?.uri;
    opened.close().await?;
    let reopened = config
        .identity(Arc::new(IdentityKey::from_phrase(&phrase)?))
        .open()
        .await?;
    assert_eq!(reopened.me().await?.person.key(), key.person_key());
    let second_path = root.path().join("second");
    let second = common::link(
        open(&second_path, &hub, "second", None),
        Arc::new(IdentityKey::from_phrase(&phrase)?),
        &contact,
        &reopened.clone(),
    )
    .await?;
    let third_path = root.path().join("third");
    let second_contact = second.contact().await?.uri;
    let third = common::link(
        open(&third_path, &hub, "third", None),
        Arc::new(identity_key(identity_secret(&key))),
        &second_contact,
        &second.clone(),
    )
    .await?;
    for (index, name) in ["first", "second", "third"].into_iter().enumerate() {
        let saved = identity(root.path(), name)?;
        assert_eq!(saved["identity"], json!(key.person_key()));
        let chain: rocky_credentials::CredentialChain =
            serde_json::from_value(saved["credentials"].clone())?;
        assert_eq!(
            chain
                .certificate()
                .ok_or("certificate")?
                .membership()?
                .ok_or("membership")?
                .0,
            index as u64
        );
        no_identity_secret(&root.path().join(name), &[identity_secret(&key)])?;
    }
    for (database, name) in [&reopened, &second, &third]
        .into_iter()
        .zip(["first", "second", "third"])
    {
        assert_eq!(
            outcome(async {
                database.renew().await?;
                snap::device(database).await
            })
            .await?
            .0,
            "ok"
        );
        no_identity_secret(&root.path().join(name), &[identity_secret(&key)])?;
        database.close().await?;
    }
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn join_without_an_identity_is_refused_before_installing() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(
        &root.path().join("owner"),
        Some(Network::Owned(hub.connector("owner"))),
    )
    .await?;
    let path = root.path().join("member");
    let refused = rocky_sdk::Configuration::new(&path, common::parsed_schema())?
        .network(Network::Owned(hub.connector("member")))
        .join(&owner.invite().await)
        .await
        .err()
        .ok_or("a join without a person key succeeded")?;
    assert_eq!(
        refused.kind(),
        &rocky_sdk::ErrorKind::Denied {
            table: None,
            need: rocky_sdk::Right::Sign,
            reason: rocky_sdk::DenyReason::IdentityRequired,
        }
    );
    assert!(!path.join("rocky.sqlite").exists());
    assert!(!path.join("identity.join.json").exists());
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joined_identity_is_never_stored() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(
        &root.path().join("owner"),
        Some(Network::Owned(hub.connector("owner"))),
    )
    .await?;
    let invitation = owner
        .database
        .invite(rocky_sdk::Invite::new(rocky_sdk::Access::Full))
        .await?;
    let path = root.path().join("member");
    let person = IdentityKey::generate();
    let config = rocky_sdk::Configuration::new(&path, common::parsed_schema())?
        .network(Network::Owned(hub.connector("member")))
        .identity(Arc::new(identity_key(identity_secret(&person))));
    let joined = config.join(&invitation.code).await?;
    assert_eq!(joined.me().await?.person.key(), person.person_key());
    no_identity_secret(&path, &[identity_secret(&person)])?;
    joined.close().await?;
    let opened = config.open().await?;
    assert_eq!(
        outcome(async {
            opened.renew().await?;
            snap::device(&opened).await
        })
        .await?
        .0,
        "ok"
    );
    no_identity_secret(&path, &[identity_secret(&person)])?;
    opened.close().await?;
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_application_root_signer_creates_with_the_owner_key_it_is_given() -> Result<(), Failure>
{
    let root = tempfile::tempdir()?;
    let path = root.path().join("custom");
    let config = rocky_sdk::Configuration::new(&path, common::parsed_schema())?;
    let signer = Arc::new(rocky_credentials::PrivateKey::new());
    let identity = IdentityKey::generate();
    let refused = config
        .clone()
        .identity(Arc::new(IdentityKey::generate()))
        .create_with_root(
            signer.clone(),
            Arc::new(identity_key(identity_secret(&identity))),
        )
        .await
        .err()
        .ok_or("created under a configured identity that is not the owner")?;
    assert_eq!(
        *refused.kind(),
        rocky_sdk::ErrorKind::Denied {
            table: None,
            need: rocky_sdk::Right::Sign,
            reason: rocky_sdk::DenyReason::OwnerRequired,
        }
    );
    let opened = config
        .create_with_root(signer, Arc::new(identity_key(identity_secret(&identity))))
        .await?;
    assert_eq!(
        self::identity(root.path(), "custom")?["identity"],
        json!(identity.person_key())
    );
    no_identity_secret(&path, &[identity_secret(&identity)])?;
    opened.close().await?;
    let opened = config.open().await?;
    assert!(
        opened.seal().await?,
        "a reopened device signs a seal without a stored identity secret"
    );
    opened.close().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identity_unlinks_one_sibling_and_the_issuer_rotates_its_reader_scope()
-> Result<(), Failure> {
    let household = household()
        .await
        .map_err(|error| format!("household: {error}"))?;
    let Household { owner, nodes, .. } = &household;
    let root = household._root.path();
    for node in nodes {
        common::introduce(owner, node).await;
    }
    for node in nodes {
        node.sync().await.map_err(|error| error.to_string())?;
    }
    let before = identity(root, "a")?["keys"].clone();
    nodes[0]
        .database
        .unlink(rocky_sdk::DeviceId::new((nodes[1].node().await).parse()?))
        .await?;
    nodes[0].sync().await.map_err(|error| error.to_string())?;
    owner.sync().await.map_err(|error| error.to_string())?;
    let after = identity(root, "a")?["keys"].clone();
    assert_ne!(
        before["items"], after["items"],
        "unlink must rotate the identity's reader keys"
    );
    for index in [0, 2] {
        nodes[index]
            .sync()
            .await
            .map_err(|error| error.to_string())?;
        nodes[index]
            .add(90 + index as u8, &format!("survivor {index}"))
            .await;
    }
    let refused = nodes[1].sync().await.err().ok_or("unlinked node synced")?;
    assert_eq!(refused["code"], "removed", "{refused}");
    for device in nodes.iter().chain([owner]) {
        device.close().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_node_publishes_its_unlink_and_the_identity_links_again() -> Result<(), Failure> {
    let household = household().await?;
    let Household { owner, nodes, .. } = &household;
    let root = household._root.path();
    for node in nodes {
        common::introduce(owner, node).await;
        node.sync().await.map_err(|error| error.to_string())?;
    }
    nodes[0].sync().await.map_err(|error| error.to_string())?;
    let contact = nodes[0].contact().await;
    let before = identity(root, "a")?["keys"]["items"].clone();
    for index in [1, 2, 0] {
        nodes[0]
            .database
            .unlink(rocky_sdk::DeviceId::new(
                (nodes[index].node().await).parse()?,
            ))
            .await?;
    }
    assert_ne!(
        before,
        identity(root, "a")?["keys"]["items"],
        "the issuer received the last node's unlink"
    );
    let replacement = Device::new(
        common::link(
            open(&root.join("m4"), &household.hub, "m4", None),
            household.person.clone(),
            &contact,
            &nodes[0].database.clone(),
        )
        .await?,
    )?;
    common::introduce(owner, &replacement).await;
    replacement
        .sync()
        .await
        .map_err(|error| error.to_string())?;
    replacement.add(100, "linked again").await;
    assert_eq!(
        snap::ok(snap::device(&replacement.database)).await["principal"],
        household.person.public_key()?.to_hex()
    );
    replacement.close().await;
    for device in nodes.iter().chain([owner]) {
        device.close().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_links_and_unlinks_independently_in_two_databases() -> Result<(), Failure> {
    for (shared_root, revoked_b) in [(false, false), (true, false), (false, true), (true, true)] {
        let directory = tempfile::tempdir()?;
        let path = directory.path();
        let hub = Arc::new(Hub::default());
        let root_a = Arc::new(rocky_sdk::RootKey::generate());
        let root_b = if shared_root {
            root_a.clone()
        } else {
            Arc::new(rocky_sdk::RootKey::generate())
        };
        let personal: Arc<dyn IdentityProvider> = Arc::new(IdentityKey::generate());
        let mut owners = Vec::new();
        let mut members = Vec::new();
        let mut siblings = Vec::new();
        let mut personals: Vec<Arc<dyn IdentityProvider>> = Vec::new();
        for (index, root) in [root_a.clone(), root_b].into_iter().enumerate() {
            let owner_name = format!("owner{index}");
            let owner = Device::new(
                open(&path.join(&owner_name), &hub, &owner_name, None)
                    .create_with_root(root.clone(), Arc::new(root.identity()))
                    .await?,
            )?;
            let profile = if index == 0 {
                rocky_sdk::Access::Full
            } else {
                rocky_sdk::Access::Read
            };
            let name = format!("member{index}");
            let member_opened = open(&path.join(&name), &hub, &name, Some(personal.clone()))
                .fixture_person()
                .join(&owner.invite_as(profile).await)
                .await?;
            let db_personal = personal.clone();
            let member = Device::new(member_opened)?;
            common::introduce(&owner, &member).await;
            if index == 0 {
                owner
                    .database
                    .make_admin(
                        rocky_sdk::PersonId::new(db_personal.public_key()?),
                        root_a.clone(),
                    )
                    .await?;
                member.database.renew().await?;
            }
            owner.add(1, &format!("database {index}")).await;
            member.sync().await.map_err(|error| error.to_string())?;
            let sibling_name = format!("sibling{index}");
            let sibling = Device::new(
                common::link(
                    open(&path.join(&sibling_name), &hub, &sibling_name, None),
                    db_personal.clone(),
                    &member.contact().await,
                    &member.database.clone(),
                )
                .await?,
            )?;
            personals.push(db_personal);
            common::introduce(&owner, &sibling).await;
            sibling.sync().await.map_err(|error| error.to_string())?;
            let saved = identity(path, &name)?;
            let chain: rocky_credentials::CredentialChain =
                serde_json::from_value(saved["credentials"].clone())?;
            assert_eq!(
                chain
                    .certificate()
                    .ok_or("certificate")?
                    .membership()?
                    .ok_or("membership")?
                    .0,
                0
            );
            let linked: rocky_credentials::CredentialChain =
                serde_json::from_value(identity(path, &sibling_name)?["credentials"].clone())?;
            assert_eq!(
                linked
                    .certificate()
                    .ok_or("certificate")?
                    .membership()?
                    .ok_or("membership")?
                    .0,
                1
            );
            owners.push(owner);
            members.push(member);
            siblings.push(sibling);
        }
        let invitation = owners[0].invite().await;
        let decode = |uri: &str, prefix: &str| -> Result<Value, Failure> {
            Ok(serde_json::from_slice(
                &data_encoding::BASE64URL_NOPAD
                    .decode(uri.strip_prefix(prefix).ok_or("URI prefix")?.as_bytes())?,
            )?)
        };
        let mut foreign_link = decode(&members[0].contact().await, "rocky://peer/")?;
        let other_member = decode(&members[1].contact().await, "rocky://peer/")?;
        foreign_link["database"] = other_member["database"].clone();
        foreign_link["publisher"] = other_member["publisher"].clone();
        let foreign_link = format!(
            "rocky://peer/{}",
            data_encoding::BASE64URL_NOPAD.encode(&serde_json::to_vec(&foreign_link)?)
        );
        let rejected_link = path.join("foreign_link");
        let config = rocky_sdk::Configuration::new(&rejected_link, common::parsed_schema())?
            .network(Network::Owned(hub.connector("foreign_link")));
        let before = identity(path, "member0")?;
        let pending_before = members[0].database.link_requests().await?;
        assert!(
            config
                .identity(personals[0].clone())
                .link(&foreign_link)
                .await
                .is_err(),
            "a link request by the same reusable identity must match the answering database"
        );
        assert!(!rejected_link.join("identity.json").exists());
        assert_eq!(
            members[0].database.link_requests().await?,
            pending_before,
            "a foreign link request is refused before it is recorded as pending"
        );
        assert_eq!(identity(path, "member0")?, before);

        let foreign_uri = common::with_database_of(&invitation, &owners[1].invite().await)?;
        let rejected = path.join("foreign_join");
        assert!(
            open(&rejected, &hub, "foreign_join", Some(personals[0].clone()))
                .join(&foreign_uri.parse()?)
                .await
                .is_err(),
            "an invitation is never redeemed under another database's context, \
             even one pinning the same root and identity"
        );
        assert!(!rejected.join("identity.json").exists());
        let person_key_0 = personals[0].public_key()?.to_hex();
        let person_key_1 = personals[1].public_key()?.to_hex();
        let record = |view: Value, key: &str| -> Result<Value, Failure> {
            let Some(mut record) = view["identities"]
                .as_array()
                .ok_or("identity view")?
                .iter()
                .find(|record| record["identity"] == key)
                .cloned()
            else {
                return Ok(Value::Null);
            };
            record
                .as_object_mut()
                .ok_or("identity record")?
                .remove("nodes");
            Ok(record)
        };
        if revoked_b {
            snap::ok(
                owners[1]
                    .database
                    .remove(rocky_sdk::PersonId::new(snap::public_key(&(person_key_1)))),
            )
            .await;
            for device in [&members[1], &siblings[1]] {
                assert!(device.sync().await.is_err());
            }
            assert!(members[0].sync().await.is_ok());
            assert!(siblings[0].sync().await.is_ok());
        }
        let before_alerts_b = trusted_alerts(&owners[1]).await?;
        assert!(!trusted_alerts(&owners[0]).await?.iter().any(
            |alert| matches!(&alert.kind, rocky_sdk::status::AlertKind::AdminStale { identity, .. }
                if identity.to_string() == person_key_0)
        ));
        let linked_a = siblings[0].node().await;
        assert!(trusted_alerts(&owners[0]).await?.iter().any(|alert|
            matches!(&alert.kind, rocky_sdk::status::AlertKind::AdminDeviceLinked { identity, node, .. }
                if identity.to_string() == person_key_0 && node.to_string() == linked_a)));
        let before_registry_b = record(snap::ok(owners[1].database.people()).await, &person_key_1)?;
        assert_eq!(
            before_registry_b["access"],
            if revoked_b {
                Value::Null
            } else {
                json!("read")
            },
            "a removed person is no longer listed"
        );
        let before_b = identity(path, "owner1")?["keys"].clone();
        let before_authority_b = identity(path, "owner1")?["revocations"].clone();
        let before_heard_b = identity(path, "owner1")?["authority"]["heard"].clone();
        let before_a = identity(path, "owner0")?["keys"].clone();
        members[0]
            .database
            .unlink(rocky_sdk::DeviceId::new(
                (siblings[0].node().await).parse()?,
            ))
            .await?;
        members[0].sync().await.map_err(|error| error.to_string())?;
        owners[0].sync().await.map_err(|error| error.to_string())?;
        assert_ne!(identity(path, "owner0")?["keys"], before_a);
        assert_eq!(identity(path, "owner1")?["keys"], before_b);
        members[0].add(2, "surviving writer").await;
        assert!(siblings[0].sync().await.is_err());
        owners[0]
            .database
            .revoke_admin(
                rocky_sdk::PersonId::new(person_key_0.parse()?),
                rocky_sdk::Removal::Compromised,
                root_a.clone(),
            )
            .await?;
        assert_eq!(trusted_alerts(&owners[1]).await?, before_alerts_b);
        assert_eq!(identity(path, "owner1")?["revocations"], before_authority_b);
        assert_eq!(
            identity(path, "owner1")?["authority"]["heard"],
            before_heard_b
        );
        owners[1].add(3, "still independent").await;
        for device in [&members[1], &siblings[1]] {
            if revoked_b {
                assert!(device.sync().await.is_err());
            } else {
                device.sync().await.map_err(|error| error.to_string())?;
                assert_eq!(device.titles().await, ["database 1", "still independent"]);
            }
        }
        assert_eq!(identity(path, "owner1")?["keys"], before_b);
        assert_eq!(
            record(snap::ok(owners[1].database.people()).await, &person_key_1)?,
            before_registry_b
        );
        for device in owners.into_iter().chain(members).chain(siblings) {
            device.close().await;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_to_an_unreachable_device_keeps_the_transport_error_as_its_source()
-> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let created = open(&directory.path().join("owner"), &hub, "owner", None)
        .create()
        .await?;
    let key: Arc<dyn IdentityProvider> =
        Arc::new(IdentityKey::from_phrase(&created.owner.phrase())?);
    let owner = Device::new(created)?;
    let contact = owner.contact().await;
    owner.close().await;
    let schema = common::parsed_schema().clone();
    let failed = rocky_sdk::Configuration::new(directory.path().join("new"), &schema)?
        .network(Network::Owned(hub.connector("new")))
        .identity(key)
        .link(&contact)
        .await
        .err()
        .ok_or("a link reached a closed device")?;
    assert!(
        matches!(
            failed.kind(),
            rocky_sdk::ErrorKind::Service(rocky_sdk::ServiceError::Unreachable(_))
        ),
        "{failed:?}"
    );
    assert!(failed.retryable());
    assert!(
        std::error::Error::source(&failed).is_some_and(|service| service.source().is_some()),
        "the link keeps the transport's error: {failed:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn linking_requires_both_codes_before_credentials_are_released() -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let created = open(&directory.path().join("owner"), &hub, "owner", None)
        .create()
        .await?;
    let key: Arc<dyn IdentityProvider> =
        Arc::new(IdentityKey::from_phrase(&created.owner.phrase())?);
    let owner = Device::new(created)?;
    let path = directory.path().join("new");
    let schema = common::parsed_schema().clone();
    let config = rocky_sdk::Configuration::new(&path, &schema)?
        .network(Network::Owned(hub.connector("new")));
    let contact = owner.contact().await;
    let pending = config.clone().identity(key.clone()).link(&contact).await?;
    let code = pending.code().to_string();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|digit| digit.is_ascii_digit()));
    let owner_database = owner.database.clone();
    let shown = owner_database
        .link_requests()
        .await?
        .into_iter()
        .find(|held| held.device == pending.device())
        .ok_or("missing request")?;
    assert_eq!(&shown.code, pending.code());
    assert!(!shown.approved);
    let wrong: rocky_sdk::LinkCode = if code == "000000" { "000001" } else { "000000" }.parse()?;
    assert_eq!(
        owner_database
            .approve_link(pending.device(), &wrong)
            .await
            .err()
            .map(|error| error.kind().clone()),
        Some(rocky_sdk::ErrorKind::Link(
            rocky_sdk::LinkError::CodeMismatch
        ))
    );
    assert_eq!(
        pending
            .confirm()
            .await
            .err()
            .map(|error| error.kind().clone()),
        Some(rocky_sdk::ErrorKind::Link(
            rocky_sdk::LinkError::NotApproved
        )),
        "the joining side receives no credentials before the answering side approves"
    );
    assert!(!path.join("identity.json").exists());
    assert!(!owner_database.link_requests().await?[0].approved);
    owner_database
        .approve_link(pending.device(), pending.code())
        .await?;
    let linked = pending.confirm().await?;
    let saved: rocky_credentials::CredentialChain =
        serde_json::from_value(identity(directory.path(), "new")?["credentials"].clone())?;
    assert_eq!(
        saved
            .certificate()
            .ok_or("certificate")?
            .membership()?
            .ok_or("membership")?
            .0,
        1
    );
    linked.close().await?;
    owner.close().await;
    Ok(())
}

async fn owner_devices(device: &Device) -> Result<Option<Vec<rocky_sdk::DeviceId>>, Failure> {
    let me = device.database.me().await?.person;
    Ok(device
        .database
        .people()
        .await?
        .into_iter()
        .find(|person| person.id == me)
        .map(|person| person.devices.into_iter().map(|device| device.id).collect()))
}

async fn trusted_alerts(device: &Device) -> Result<Vec<rocky_sdk::status::Alert>, Failure> {
    Ok(device
        .database
        .status()
        .await?
        .alerts()
        .to_vec()
        .into_iter()
        .filter(|alert| {
            matches!(
                alert.kind,
                rocky_sdk::status::AlertKind::AdminDeviceLinked { .. }
                    | rocky_sdk::status::AlertKind::AdminDeviceUnlinked { .. }
                    | rocky_sdk::status::AlertKind::AdminStale { .. }
            )
        })
        .collect())
}

#[tokio::test(flavor = "multi_thread")]
async fn trusted_siblings_seal_and_observe_links_and_unlinks_durably() -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let path = directory.path();
    let hub = Arc::new(Hub::default());
    let root = Arc::new(rocky_sdk::RootKey::generate());
    let personal: Arc<dyn IdentityProvider> = Arc::new(IdentityKey::generate());
    let owner = Device::new(
        open(&path.join("owner"), &hub, "owner", None)
            .create_with_root(root.clone(), Arc::new(root.identity()))
            .await?,
    )?;
    let first_opened = open(&path.join("first"), &hub, "first", Some(personal.clone()))
        .fixture_person()
        .join(&owner.invite_as(rocky_sdk::Access::Full).await)
        .await?;
    let first = Device::new(first_opened)?;
    common::introduce(&owner, &first).await;
    let person = personal.public_key()?.to_hex();
    owner
        .database
        .make_admin(rocky_sdk::PersonId::new(person.parse()?), root.clone())
        .await?;
    first.database.renew().await?;
    first.sync().await.map_err(|error| error.to_string())?;
    let second = Device::new(
        common::link(
            open(&path.join("second"), &hub, "second", None),
            personal.clone(),
            &first.contact().await,
            &first.database.clone(),
        )
        .await?,
    )?;
    common::introduce(&owner, &second).await;
    let all = [&owner, &first, &second];
    for _ in 0..3 {
        for device in all {
            device.sync().await.map_err(|error| error.to_string())?;
        }
    }
    let mut seals = Vec::new();
    for (index, signer) in [&first, &second, &first, &second].into_iter().enumerate() {
        signer
            .add(100 + index as u8, &format!("sealed {index}"))
            .await;
        let sealed = snap::ok(signer.database.seal_status()).await;
        seals.push(sealed["tip"].clone());
        for _ in 0..2 {
            for device in all {
                device.sync().await.map_err(|error| error.to_string())?;
            }
        }
    }
    let third = Device::new(
        common::link(
            open(&path.join("third"), &hub, "third", None),
            personal.clone(),
            &second.contact().await,
            &second.database.clone(),
        )
        .await?,
    )?;
    common::introduce(&owner, &third).await;
    common::introduce(&first, &third).await;
    for _ in 0..3 {
        for device in [&owner, &first, &second, &third] {
            device.sync().await.map_err(|error| error.to_string())?;
        }
    }
    let third_node = third.node().await;
    for device in [&owner, &first, &second, &third] {
        let alerts = trusted_alerts(device).await?;
        assert_eq!(
            alerts
                .iter()
                .filter(|alert| matches!(&alert.kind,
            rocky_sdk::status::AlertKind::AdminDeviceLinked { identity, node, .. }
            if identity.to_string() == person && node.to_string() == third_node))
                .count(),
            1,
            "{alerts:?}"
        );
    }
    first
        .database
        .unlink(rocky_sdk::DeviceId::new((third_node).parse()?))
        .await?;
    for _ in 0..2 {
        for device in all {
            device.sync().await.map_err(|error| error.to_string())?;
        }
    }
    assert!(third.sync().await.is_err());
    for device in all {
        let alerts = trusted_alerts(device).await?;
        assert_eq!(
            alerts
                .iter()
                .filter(|alert| matches!(&alert.kind,
            rocky_sdk::status::AlertKind::AdminDeviceUnlinked { identity, node, .. }
            if identity.to_string() == person && node.to_string() == third_node))
                .count(),
            1,
            "{alerts:?}"
        );
    }
    let before = trusted_alerts(&owner).await?;
    let saved_before = identity(path, "owner")?["authority"]["trusted_nodes"].clone();
    assert_eq!(trusted_alerts(&owner).await?, before);
    assert_eq!(
        identity(path, "owner")?["authority"]["trusted_nodes"],
        saved_before
    );
    owner
        .database
        .revoke_admin(
            rocky_sdk::PersonId::new(person.parse()?),
            rocky_sdk::Removal::Compromised,
            root,
        )
        .await?;
    let saved = identity(path, "owner")?;
    let revocations: rocky_credentials::RevocationSet =
        serde_json::from_value(saved["revocations"].clone())?;
    let cut = revocations
        .statements()
        .find(|signed| {
            signed.root()
                && signed
                    .statement
                    .identities
                    .contains(&personal.public_key().unwrap())
        })
        .ok_or("root cut")?;
    let lanes: std::collections::BTreeSet<_> = cut
        .statement
        .cut
        .iter()
        .map(|cut| cut.lane.to_hex())
        .collect();
    assert!(lanes.contains(&first.node().await) && lanes.contains(&second.node().await));
    assert!(!lanes.contains(&third_node));
    let inspection = snap::ok(owner.database.inspect_tips()).await;
    for seal in seals {
        assert!(
            inspection["seals"]
                .as_array()
                .ok_or("seals")?
                .iter()
                .any(|held| held["tip"] == seal && held["revoked"] == false),
            "{inspection}"
        );
    }
    assert!(first.sync().await.is_err());
    assert!(second.sync().await.is_err());
    first.close().await;
    second.close().await;
    third.close().await;
    owner.close().await;
    let reopened = Device::open(
        &path.join("owner"),
        Some(Network::Owned(hub.connector("owner"))),
    )
    .await?;
    assert_eq!(trusted_alerts(&reopened).await?, before);
    reopened.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_first_device_does_not_raise_admin_device_linked_alert() -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(
        &directory.path().join("owner"),
        Some(Network::Owned(hub.connector("owner"))),
    )
    .await?;
    assert!(
        trusted_alerts(&owner).await?.is_empty(),
        "creating the owner's first device must not raise a membership alert"
    );
    assert_eq!(
        owner_devices(&owner).await?,
        Some(vec![owner.database.me().await?.device]),
        "people() lists the owner with their first device from creation"
    );
    let invitation = owner
        .database
        .invite(rocky_sdk::Invite::new(rocky_sdk::Access::Full))
        .await?;
    let member = Device::join(
        &directory.path().join("member"),
        &invitation.code,
        Network::Owned(hub.connector("member")),
    )
    .await?;
    member.database.sync_now().await?;
    owner.database.sync_now().await?;
    let alerts = trusted_alerts(&owner).await?;
    assert!(
        !alerts.iter().any(|alert| matches!(
            alert.kind,
            rocky_sdk::status::AlertKind::AdminDeviceLinked { .. }
        )),
        "owner's own first device should not raise AdminDeviceLinked: {alerts:?}"
    );
    member.close().await;
    owner.close().await;
    let owner = Device::open(
        &directory.path().join("owner"),
        Some(Network::Owned(hub.connector("owner"))),
    )
    .await?;
    assert!(
        trusted_alerts(&owner).await?.is_empty(),
        "reopening the owner's first device must not raise a membership alert"
    );
    owner.close().await;
    let upgraded = common::build(
        common::shopping(2)
            .table(common::items())
            .table(
                rocky_sdk::Table::replayed("labels")
                    .column(common::required("name", rocky_sdk::Affinity::Text))
                    .primary_key(["name"]),
            )
            .migration(2, ["INSERT INTO labels(name) VALUES ('groceries')"]),
    );
    let database = common::configuration(
        &directory.path().join("owner"),
        &upgraded,
        None,
        Some(common::external_identity(&directory.path().join("owner"))),
        Some(Network::Owned(hub.connector("owner"))),
    )
    .open()
    .await?;
    let owner = Device::new(database)?;
    let alerts = trusted_alerts(&owner).await?;
    assert!(
        alerts.is_empty(),
        "upgrading the owner's first device must not raise a membership alert: {alerts:?}"
    );
    assert_eq!(
        owner_devices(&owner).await?,
        Some(vec![owner.database.me().await?.device]),
        "the migration's line signer is not listed as a device"
    );
    owner.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn generated_owner_keeps_its_first_device_acknowledged_after_a_migration()
-> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let schema = common::schema();
    let created = rocky_sdk::Configuration::new(directory.path(), &schema)?
        .sync(rocky_sdk::SyncMode::Manual)
        .create()
        .await?;
    let identity: Arc<dyn IdentityProvider> = Arc::new(created.owner);
    let owner = Device::new(created.database)?;
    let alerts = trusted_alerts(&owner).await?;
    assert!(alerts.is_empty(), "creation: {alerts:?}");
    owner.close().await;
    let owner = Device::new(
        rocky_sdk::Configuration::new(directory.path(), &schema)?
            .identity(identity.clone())
            .sync(rocky_sdk::SyncMode::Manual)
            .open()
            .await?,
    )?;
    let alerts = trusted_alerts(&owner).await?;
    assert!(alerts.is_empty(), "reopen: {alerts:?}");
    owner.close().await;
    let upgraded = common::build(
        common::shopping(2)
            .table(common::items())
            .migration(2, ["UPDATE items SET completed = 1"]),
    );
    let owner = Device::new(
        rocky_sdk::Configuration::new(directory.path(), &upgraded)?
            .identity(identity)
            .sync(rocky_sdk::SyncMode::Manual)
            .open()
            .await?,
    )?;
    let alerts = trusted_alerts(&owner).await?;
    assert!(alerts.is_empty(), "migration: {alerts:?}");
    owner.close().await;
    Ok(())
}

async fn outcome<T, E: Into<Failure>>(
    operation: impl std::future::Future<Output = Result<T, E>>,
) -> Result<(String, String), Failure> {
    operation.await.map_err(Into::into)?;
    Ok(("ok".into(), String::new()))
}
