use common::{Device, Failure};
use rocky_credentials::RevocationMode;
use rocky_sdk::{Network, status::SyncReport, transport::memory::Hub};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path, sync::Arc};

use crate::common;

fn open(directory: &Path, hub: &Arc<Hub>, name: &str) -> rocky_sdk::Configuration {
    crate::common::configuration(
        directory,
        common::parsed_schema(),
        None,
        common::prepared_identity(directory),
        Some(Network::Owned(hub.connector(name))),
    )
}
async fn create(root: &Path, hub: &Arc<Hub>, name: &str) -> Result<Device, Failure> {
    Device::new(open(&root.join(name), hub, name).create().await?)
}
async fn join(
    root: &Path,
    hub: &Arc<Hub>,
    name: &str,
    invitation: &rocky_sdk::InvitationCode,
) -> Result<Device, Failure> {
    Device::new(
        open(&root.join(name), hub, name)
            .fixture_person()
            .join(invitation)
            .await?,
    )
}
fn identity(root: &Path, name: &str) -> Result<Value, Failure> {
    common::authority_json(&root.join(name), "identity")
}
fn peer_id(node: &str) -> Result<String, Failure> {
    Ok(rocky_credentials::PeerId::of(node.parse()?).to_hex())
}
fn assert_issuers(root: &Path, name: &str, nodes: &[&str]) -> Result<(), Failure> {
    let saved = identity(root, name)?;
    let actual: BTreeSet<_> = saved["contact_refs"]
        .as_object()
        .ok_or("contacts")?
        .iter()
        .filter(|(_, entry)| entry["issuer"] == true)
        .map(|(id, _)| id.clone())
        .collect();
    let expected = nodes
        .iter()
        .map(|node| peer_id(node))
        .collect::<Result<BTreeSet<_>, _>>()?;
    assert_eq!(actual, expected, "{name}");
    Ok(())
}
async fn synced(device: &Device) -> Result<SyncReport, rocky_sdk::Error> {
    device.sync_now().await
}
fn reconciled_with(report: &SyncReport, node: &str) -> bool {
    report
        .peers()
        .iter()
        .any(|peer| peer.node.to_string() == node && peer.reconciled())
}
async fn synced_titles(device: &Device) -> Result<Vec<String>, Failure> {
    for _ in 0..4 {
        synced(device).await?;
        match device
            .database
            .query("SELECT title FROM items", Vec::new())
            .await
        {
            Ok(_) => return Ok(device.titles().await),
            Err(_) => continue,
        }
    }
    Err("the rows never became readable".into())
}
async fn device_info(device: &Device) -> rocky_sdk::status::AuthorityStatus {
    device.database.status().await.expect("status").authority()
}
async fn destroy(root: &Path, name: &str, device: Device) -> Result<(), Failure> {
    device.close().await;
    drop(device);
    std::fs::remove_dir_all(root.join(name))?;
    Ok(())
}

#[tokio::test]
async fn a_second_issuer_carries_the_domain_after_the_creator_is_lost() -> Result<(), Failure> {
    creator_revocation(RevocationMode::Lost).await
}

#[tokio::test]
async fn a_compromised_creator_ends_its_early_enrollee_by_cascade() -> Result<(), Failure> {
    creator_revocation(RevocationMode::Compromised).await
}

#[tokio::test]
async fn a_member_reopened_after_its_inviter_left_renews_by_syncing_alone() -> Result<(), Failure> {
    after_departure(Recovery::Sync).await
}

#[tokio::test]
async fn a_member_reopened_after_learning_its_inviter_left_renews_by_syncing_alone()
-> Result<(), Failure> {
    after_departure(Recovery::Reopen).await
}

#[tokio::test]
async fn a_running_and_reopened_member_are_locked_alike_until_an_admin_returns()
-> Result<(), Failure> {
    for recovery in [Recovery::Running, Recovery::ReopenAfterRelay] {
        after_departure(recovery).await?;
    }
    Ok(())
}

async fn assert_locked(member: &Device) -> Result<(), Failure> {
    let read = member
        .database
        .query("SELECT title FROM items", Vec::new())
        .await
        .err()
        .ok_or("read with an ended credential")?;
    assert_eq!(read.code(), "credentials_withdrawn", "{read}");
    let write = member
        .database
        .write(async |tx| tx.execute("DELETE FROM items", Vec::new()).await)
        .await
        .expect_err("write with an ended credential");
    assert_eq!(write.kind(), read.kind(), "{write}");
    let signing = rocky_sdk::extension::sign(&member.database, "rocky.ext.test", b"test")
        .await
        .err()
        .ok_or("signed with an ended credential")?;
    assert_eq!(signing.kind(), read.kind());
    assert!(member.database.observe(&["items"]).await.is_err());
    assert!(member.database.history_usage().await.is_err());
    assert!(member.database.me().await.is_err());
    let locked = member
        .database
        .status()
        .await
        .expect_err("full status would expose data");
    assert_eq!(locked.kind(), read.kind(), "{locked}");
    Ok(())
}

#[tokio::test]
async fn a_member_renews_through_a_peer_it_met_before_promotion() -> Result<(), Failure> {
    after_departure(Recovery::PromotedPeer).await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Recovery {
    Sync,
    Reopen,
    Running,
    ReopenAfterRelay,
    PromotedPeer,
}

async fn after_departure(recovery: Recovery) -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let root = root.path();
    let hub = Arc::new(Hub::default());
    let a = create(root, &hub, "a").await?;
    a.add(1, "Milk").await;
    let b = join(root, &hub, "b", &a.invite().await).await?;
    let (a_node, b_node) = (a.node().await, b.node().await);
    if recovery == Recovery::PromotedPeer {
        let member = join(root, &hub, "member", &a.invite().await).await?;
        common::introduce(&member, &b).await;
        synced(&member).await?;
        assert_issuers(root, "member", &[&a_node])?;
        assert_eq!(member.peer(&b_node).await["is_issuer"], false);
        member.close().await;
    }
    a.database
        .make_admin(device_info(&b).await.principal, a.root_signer()?)
        .await?;
    b.database.renew().await?;
    a.database.add_peer(&b.contact().await).await?;
    synced(&b).await?;
    let via_relay = matches!(recovery, Recovery::Running | Recovery::ReopenAfterRelay);
    let relay = if via_relay {
        let relay = join(root, &hub, "relay", &b.invite().await).await?;
        synced(&relay).await?;
        Some(relay)
    } else {
        None
    };
    if recovery != Recovery::PromotedPeer {
        let member = join(root, &hub, "member", &a.invite().await).await?;
        assert_issuers(root, "member", &[&a_node, &b_node])?;
        if let Some(relay) = &relay {
            common::introduce(&member, relay).await;
        }
        synced(&member).await?;
        member.close().await;
    }

    let (a_identity, root_key) = (a.identity().await, a.root_signer()?);
    let removed = if via_relay {
        a.database.detach().await?;
        Some(a)
    } else {
        destroy(root, "a", a).await?;
        None
    };
    b.database
        .revoke_admin(
            rocky_sdk::PersonId::new(a_identity.parse()?),
            rocky_sdk::Removal::Departed,
            root_key,
        )
        .await?;
    if let Some(relay) = &relay {
        synced(relay).await?;
        let authority = device_info(relay).await;
        assert!(!authority.is_issuer);
        assert_eq!(authority.revocations.statements, 1);
        b.database.detach().await?;
    }
    let reopen = || async { Device::new(open(&root.join("member"), &hub, "member").open().await?) };
    let mut member = reopen().await?;
    if via_relay || recovery == Recovery::Reopen {
        assert_eq!(member.titles().await, ["Milk"]);
        let before = device_info(&member).await;
        assert!(!before.expired);
        assert!(before.verified_revocation.is_none());
        let first = synced(&member).await;
        if via_relay {
            let saved = identity(root, "member")?;
            let chain: rocky_credentials::CredentialChain =
                serde_json::from_value(saved["credentials"].clone())?;
            let removals: rocky_credentials::RevocationSet =
                serde_json::from_value(saved["revocations"].clone())?;
            assert!(removals.revokes(&a_identity.parse()?), "{first:?}");
            assert!(removals.ends_chain(&chain)?);
            assert!(removals.revoking_holder(&chain)?.is_none());
        }
        if recovery != Recovery::Running {
            member.close().await;
            drop(member);
            member = reopen().await?;
        }
        if via_relay {
            assert_locked(&member).await?;
            let rpc =
                |name| hub.protocol_dials("member", name, rocky_sdk::transport::Protocol::Rpc);
            let ordinary = rpc("relay");
            let sent = hub.link_messages("member");
            assert!(
                member.database.sync_now().await.is_err(),
                "only a non-admin is reachable"
            );
            assert!(
                rpc("relay") > ordinary,
                "the fallback reached the ordinary member"
            );
            assert_eq!(hub.link_messages("member"), sent);
            assert_locked(&member).await?;
            let former = removed.as_ref().ok_or("missing former admin")?;
            former
                .database
                .attach(Network::Owned(hub.connector("a")))
                .await?;
            assert!(former.database.status().await?.admin());
            let earlier = rpc("a");
            assert!(member.database.renew().await.is_err());
            assert_eq!(rpc("a"), earlier, "a removed issuer cannot renew a member");
            assert_locked(&member).await?;
            former.close().await;
            b.database
                .attach(Network::Owned(hub.connector("b")))
                .await?;
        }
    }
    let mut outcomes = Vec::new();
    for _ in 0..4 {
        let outcome = synced(&member).await;
        if outcome
            .as_ref()
            .is_ok_and(|report| reconciled_with(report, &b_node))
        {
            break;
        }
        outcomes.push(outcome.map(|report| format!("{report:?}")));
    }
    assert!(outcomes.len() < 4, "never renewed: {outcomes:?}");
    assert_issuers(root, "member", &[&b_node])?;
    assert_eq!(member.titles().await, ["Milk"]);
    member.add(2, "Eggs").await;
    synced(&member).await?;
    assert_eq!(b.titles().await, ["Eggs", "Milk"]);
    for device in [&b, &member] {
        device.close().await;
    }
    if let Some(relay) = relay {
        relay.close().await;
    }
    Ok(())
}

async fn creator_revocation(mode: RevocationMode) -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let root = root.path();
    let hub = Arc::new(Hub::default());
    let a = create(root, &hub, "a").await?;
    let early = join(root, &hub, "early", &a.invite().await).await?;
    a.add(1, "Milk").await;
    synced(&early).await?;

    let b = join(
        root,
        &hub,
        "b",
        &a.database
            .invite(rocky_sdk::Invite::new(rocky_sdk::Access::Full))
            .await?
            .code,
    )
    .await?;
    let principal = device_info(&b).await.principal;
    a.database.make_admin(principal, a.root_signer()?).await?;
    b.database.renew().await?;
    a.database.add_peer(&b.contact().await).await?;
    let root_key = a.root_signer()?;
    let (a_node, b_node) = (a.node().await, b.node().await);
    let (a_identity, b_identity) = (a.identity().await, b.identity().await);
    assert_issuers(root, "a", &[&b_node])?;
    assert_issuers(root, "b", &[&a_node])?;
    assert_eq!(
        identity(root, "a")?["contact_refs"][peer_id(&b_node)?]["contact"]["routes"][0],
        "memory:b"
    );
    assert_ne!(
        device_info(&a).await.principal,
        device_info(&b).await.principal,
        "paired issuers share no identity key"
    );
    assert_ne!(
        device_info(&a).await.node,
        device_info(&b).await.node,
        "paired issuers share no node key"
    );
    synced(&b).await?;
    assert_eq!(b.titles().await, ["Milk"]);

    let late = join(root, &hub, "late", &a.invite().await).await?;
    assert_issuers(root, "late", &[&a_node, &b_node])?;
    assert_issuers(root, "early", &[&a_node])?;
    early.database.renew().await?;
    assert_issuers(root, "early", &[&a_node, &b_node])?;
    let report = synced(&late).await?;
    assert!(
        reconciled_with(&report, &b_node),
        "the second issuer serves a device it never saw by its chain: {report:?}"
    );
    let late_node = late.node().await;
    assert!(
        b.database
            .status()
            .await?
            .network()
            .peers
            .iter()
            .any(|peer| peer.node.to_string() == late_node
                && peer.last_authenticated_exchange_at_epoch_seconds.is_some())
    );
    assert_eq!(
        identity(root, "late")?["contact_refs"]
            .as_object()
            .map(|peers| peers.len()),
        Some(2)
    );

    destroy(root, "a", a).await?;

    let error = b
        .database
        .remove(rocky_sdk::PersonId::new(b_identity.parse()?))
        .await
        .err()
        .ok_or("revoked itself")?;
    assert_eq!(
        error.code(),
        "owner_required",
        "a trusted node does not revoke itself without the root: {error}"
    );
    let error = b
        .database
        .remove(rocky_sdk::PersonId::new(a_identity.parse()?))
        .await
        .err()
        .ok_or("revoked a trusted node without the root")?;
    assert_eq!(
        error.code(),
        "owner_required",
        "an admin node revokes no admin node without the root: {error}"
    );
    b.database
        .revoke_admin(
            rocky_sdk::PersonId::new(a_identity.parse()?),
            match mode {
                RevocationMode::Lost => rocky_sdk::Removal::Departed,
                RevocationMode::Compromised => rocky_sdk::Removal::Compromised,
            },
            root_key,
        )
        .await?;
    assert_eq!(
        b.database
            .status()
            .await?
            .authority()
            .revocations
            .statements,
        1,
        "with the root, a trusted node revokes the lost one"
    );
    assert_issuers(root, "b", &[])?;
    assert!(
        identity(root, "b")?["contact_refs"]
            .get(peer_id(&a_node)?)
            .is_none()
    );

    if mode == RevocationMode::Compromised {
        let error = early
            .database
            .renew()
            .await
            .err()
            .ok_or("renewed a cascaded identity")?;
        assert_eq!(error.kind(), &rocky_sdk::ErrorKind::Removed, "{error}");
        let status = early.database.status().await?;
        assert_eq!(
            status
                .authority()
                .verified_revocation
                .as_ref()
                .map(|notice| &notice.reason),
            Some(&rocky_sdk::status::RevocationReason::Cascade {
                admin: rocky_sdk::PersonId::new(a_identity.parse()?)
            }),
            "{status:?}"
        );
        assert!(early.database.renew().await.is_err());
        for device in [&b, &early, &late] {
            device.close().await;
        }
        drop(early);
        let early = Device::new(open(&root.join("early"), &hub, "early").open().await?)?;
        let status = early.database.status().await?;
        assert_eq!(
            status
                .authority()
                .verified_revocation
                .as_ref()
                .map(|notice| &notice.reason),
            Some(&rocky_sdk::status::RevocationReason::Cascade {
                admin: rocky_sdk::PersonId::new(a_identity.parse()?)
            }),
            "{status:?}"
        );
        assert!(early.database.renew().await.is_err());
        early.close().await;
        return Ok(());
    }

    b.seal_and_compact().await;
    let c = join(root, &hub, "c", &b.invite().await).await?;
    assert_eq!(device_info(&c).await.revocations.statements, 1);
    let report = synced(&c).await?;
    assert!(reconciled_with(&report, &b_node), "{report:?}");
    assert_eq!(
        c.titles().await,
        ["Milk"],
        "the second issuer's invitee gets pre-rotation rows through a base at a seal"
    );

    let before = device_info(&early).await;
    assert_eq!(before.revocations.statements, 0);
    early.database.renew().await?;
    let after = device_info(&early).await;
    assert_eq!(
        after.revocations.statements, 1,
        "a device the creator enrolled renews through the second issuer"
    );
    assert_eq!(
        device_info(&b).await.expires_at_epoch_seconds,
        u64::MAX,
        "a trusted grant never expires"
    );
    assert!(
        before.expires_at_epoch_seconds <= after.expires_at_epoch_seconds
            && after.expires_at_epoch_seconds < u64::MAX,
        "a device chain below a trusted grant keeps its own lifetime"
    );
    assert_issuers(root, "early", &[&b_node])?;
    assert!(
        identity(root, "early")?["contact_refs"]
            .get(peer_id(&a_node)?)
            .is_none(),
        "a renewed device forgets the revoked creator"
    );
    early.add(2, "Eggs").await;
    assert_eq!(early.titles().await, ["Eggs", "Milk"]);
    let report = synced(&early).await?;
    assert!(
        reconciled_with(&report, &b_node),
        "each sync completes with the second issuer, not only returns: {report:?}"
    );
    assert_eq!(b.titles().await, ["Eggs", "Milk"]);
    let report = synced(&c).await?;
    assert!(reconciled_with(&report, &b_node), "{report:?}");
    assert_eq!(c.titles().await, ["Eggs", "Milk"]);

    synced(&late).await?;
    assert_eq!(
        device_info(&late).await.revocations.statements,
        1,
        "a refused sync renews from the second issuer and learns the revocation"
    );
    assert_issuers(root, "late", &[&b_node])?;
    late.add(3, "Bread").await;
    synced(&late).await?;
    let report = synced(&c).await?;
    assert!(reconciled_with(&report, &b_node), "{report:?}");
    assert_eq!(c.titles().await, ["Bread", "Eggs", "Milk"]);
    assert_eq!(device_info(&c).await.revocations.statements, 1);
    assert_issuers(root, "early", &[&b_node])?;
    for device in [&b, &c, &early, &late] {
        device.close().await;
    }
    drop((c, early));
    for (name, titles) in [
        ("c", &["Bread", "Eggs", "Milk"][..]),
        ("early", &["Eggs", "Milk"][..]),
    ] {
        let device = Device::new(open(&root.join(name), &hub, name).open().await?)?;
        assert_eq!(
            device.titles().await,
            titles,
            "{name}: rows survive reopening"
        );
        device.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn a_credential_renews_through_the_second_issuer_once_the_first_is_gone()
-> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let root = root.path();
    let hub = Arc::new(Hub::default());
    let a = create(root, &hub, "a").await?;
    let b = join(
        root,
        &hub,
        "b",
        &a.database
            .invite(rocky_sdk::Invite::new(rocky_sdk::Access::Full))
            .await?
            .code,
    )
    .await?;
    a.admit(&b).await;
    a.database.add_peer(&b.contact().await).await?;
    synced(&b).await.map_err(|error| {
        format!("the second issuer bootstraps its keys before their source is lost: {error}")
    })?;
    let g = join(
        root,
        &hub,
        "g",
        &a.database
            .invite(rocky_sdk::Invite::new(rocky_sdk::Access::Full))
            .await?
            .code,
    )
    .await?;
    let granted = device_info(&g).await.expires_at_epoch_seconds;
    destroy(root, "a", a).await?;

    g.database.renew().await?;
    let renewed = device_info(&g).await.expires_at_epoch_seconds;
    assert!(
        renewed >= granted,
        "the second issuer renews for the domain's lifetime: {granted} {renewed}"
    );
    g.add(1, "Milk").await;
    let report = synced(&g).await?;
    assert_eq!(b.titles().await, ["Milk"], "{report:?}");
    for device in [&b, &g] {
        device.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn revoking_a_trusted_identity_cascades_to_what_it_enrolled() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let root = root.path();
    let hub = Arc::new(Hub::default());
    let a = create(root, &hub, "a").await?;
    let t = join(
        root,
        &hub,
        "t",
        &a.database
            .invite(rocky_sdk::Invite::new(rocky_sdk::Access::Full))
            .await?
            .code,
    )
    .await?;
    let t_identity = device_info(&t).await.principal;
    a.database.make_admin(t_identity, a.root_signer()?).await?;
    t.database.renew().await?;
    let (a_node, t_node) = (a.node().await, t.node().await);
    a.add(1, "Milk").await;
    synced(&t).await?;
    let enrolled_by_t = join(root, &hub, "d", &t.invite().await).await?;
    assert_eq!(synced_titles(&enrolled_by_t).await?, ["Milk"]);
    let enrolled_by_a = join(root, &hub, "e", &a.invite().await).await?;
    assert_eq!(synced_titles(&enrolled_by_a).await?, ["Milk"]);
    assert_issuers(root, "d", &[&a_node, &t_node])?;

    t.close().await;
    drop(t);
    enrolled_by_t
        .database
        .renew()
        .await
        .map_err(|error| format!("renews through the creator, which never enrolled it: {error}"))?;

    let error = a
        .database
        .remove(t_identity)
        .await
        .err()
        .ok_or("revoked a trusted identity without the root")?;
    assert_eq!(
        error.code(),
        "owner_required",
        "only the root revokes a trusted identity: {error}"
    );
    a.database
        .revoke_admin(
            t_identity,
            rocky_sdk::Removal::Compromised,
            a.root_signer()?,
        )
        .await?;

    let _ = enrolled_by_t.sync().await;
    let _ = enrolled_by_t.database.renew().await;
    let status = enrolled_by_t.database.status().await?;
    assert_eq!(
        status
            .authority()
            .verified_revocation
            .as_ref()
            .map(|revoked| &revoked.reason),
        Some(&rocky_sdk::status::RevocationReason::Cascade { admin: t_identity }),
        "the cut-off device learns the revoked trusted node is why: {status:?}"
    );
    assert!(enrolled_by_t.database.renew().await.is_err());

    enrolled_by_a.add(2, "Eggs").await;
    let report = synced(&enrolled_by_a).await?;
    assert!(
        reconciled_with(&report, &a_node),
        "the creator's enrollee keeps working: {report:?}"
    );
    assert_eq!(a.titles().await, ["Eggs", "Milk"]);

    a.seal_and_compact().await;
    let again = join(root, &hub, "d2", &a.invite().await).await?;
    assert_eq!(
        synced_titles(&again).await?,
        ["Eggs", "Milk"],
        "the cut-off user enrolls again through the honest node and gets pre-rotation rows from a base"
    );
    for device in [&a, &enrolled_by_t, &enrolled_by_a, &again] {
        device.close().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_identity_revocation_reports_identity_rather_than_node_or_cascade()
-> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = create(directory.path(), &hub, "owner").await?;
    let member = join(directory.path(), &hub, "member", &owner.invite().await).await?;
    let identity = member.database.me().await?.person.key();
    owner
        .database
        .remove(rocky_sdk::PersonId::new(identity))
        .await?;
    let _ = member.sync().await;
    let _ = member.database.renew().await;
    assert_eq!(
        member
            .database
            .status()
            .await?
            .authority()
            .verified_revocation
            .map(|notice| notice.reason),
        Some(rocky_sdk::status::RevocationReason::Identity)
    );
    member.close().await;
    owner.close().await;
    Ok(())
}

async fn remove_a_guest_and_write(
    root: &Path,
    hub: &Arc<Hub>,
    admin: &Device,
) -> Result<(), Failure> {
    let guest = join(root, hub, "guest", &admin.invite().await).await?;
    synced(&guest).await?;
    let person = guest.database.me().await?.person;
    guest.close().await;
    admin.database.remove(person).await?;
    admin.add(9, "After the removal").await;
    Ok(())
}
fn newest_items_key(root: &Path, name: &str) -> Result<rocky_core::KeyEpoch, Failure> {
    let epochs: Vec<rocky_core::KeyEpoch> =
        serde_json::from_value(identity(root, name)?["keys"]["items"].clone())?;
    epochs
        .into_iter()
        .max()
        .ok_or_else(|| "no items key".into())
}
async fn admins_that_synced(
    root: &Path,
    hub: &Arc<Hub>,
    owner: &Device,
    names: &[&str],
) -> Result<Vec<Device>, Failure> {
    let mut admins = Vec::new();
    for name in names {
        let joined = join(root, hub, name, &owner.invite().await).await?;
        for known in &admins {
            common::introduce(known, &joined).await;
        }
        admins.push(joined);
    }
    for joined in &admins {
        owner.admit(joined).await;
    }
    for _ in 0..3 {
        for admin in &admins {
            synced(admin).await?;
        }
        synced(owner).await?;
    }
    Ok(admins)
}

#[tokio::test]
async fn admins_exchange_rotated_keys_without_the_owner() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let root = root.path();
    let hub = Arc::new(Hub::default());
    let owner = create(root, &hub, "owner").await?;
    let admins = admins_that_synced(root, &hub, &owner, &["first", "second"]).await?;
    owner.close().await;
    remove_a_guest_and_write(root, &hub, &admins[0]).await?;

    for _ in 0..4 {
        for admin in &admins {
            synced(admin).await?;
        }
    }
    assert_eq!(admins[1].titles().await, ["After the removal"]);
    Ok(())
}

#[tokio::test]
async fn admins_ask_past_an_admin_that_lacks_the_rotated_keys_too() -> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let root = root.path();
    let hub = Arc::new(Hub::default());
    let owner = create(root, &hub, "owner").await?;
    let admins = admins_that_synced(root, &hub, &owner, &["first", "second", "third"]).await?;
    owner.close().await;
    let mut by_key = Vec::new();
    for admin in &admins {
        by_key.push((admin.node().await.parse::<rocky_sdk::PublicKey>()?, admin));
    }
    by_key.sort_by_key(|(key, _)| *key);
    let (_, asked_last) = by_key.pop().ok_or("no admin")?;
    remove_a_guest_and_write(root, &hub, asked_last).await?;

    for _ in 0..4 {
        for (_, admin) in &by_key {
            synced(admin).await?;
        }
    }
    for (_, admin) in &by_key {
        assert_eq!(admin.titles().await, ["After the removal"]);
    }
    Ok(())
}

#[tokio::test]
async fn an_admin_replaces_keys_a_removed_person_holds_while_the_remover_is_offline()
-> Result<(), Failure> {
    let root = tempfile::tempdir()?;
    let root = root.path();
    let hub = Arc::new(Hub::default());
    let owner = create(root, &hub, "owner").await?;
    let admins = admins_that_synced(root, &hub, &owner, &["remover"]).await?;
    let remover = &admins[0];
    owner
        .add_peer(&remover.contact().await)
        .await
        .map_err(|error| error.to_string())?;
    let relay = join(root, &hub, "relay", &owner.invite().await).await?;
    common::introduce(&relay, remover).await;
    synced(&relay).await?;
    let exposed = newest_items_key(root, "owner")?;
    remove_a_guest_and_write(root, &hub, remover).await?;
    synced(&relay).await?;
    remover.close().await;

    let _ = owner.sync().await;
    assert_eq!(
        owner
            .database
            .status()
            .await?
            .authority()
            .revocations
            .statements,
        1,
        "the relay handed the removal over"
    );
    assert!(newest_items_key(root, "owner")?.generation > exposed.generation);
    Ok(())
}
