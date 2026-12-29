use crate::common::{Device, Failure, build, introduce, items, required, shopping};
use rocky_sdk::{
    Access, Affinity, DenyReason, DeviceId, ErrorKind, Invite, Network, Partition, PersonId, Right,
    Schema, SqlValue, Table, transport::memory::Hub,
};
use std::sync::Arc;

struct Members {
    _root: tempfile::TempDir,
    owner: Device,
    admin: Device,
    member: Device,
    other: Device,
}

fn wards() -> Schema {
    build(
        shopping(1).table(items()).table(
            Table::replayed("charts")
                .column(required("ward", Affinity::Text))
                .column(required("note", Affinity::Text))
                .primary_key(["ward"])
                .partition_by(["ward"])
                .partition_group("ward"),
        ),
    )
}

fn ward() -> Partition {
    Partition::new("ward", vec![SqlValue::Text("A".into())])
}

async fn members() -> Result<Members, Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let schema = wards();
    let owner = Device::create_with(
        &root.path().join("owner"),
        &schema,
        Some(Network::Owned(hub.connector("owner"))),
    )
    .await?;
    let mut joined = Vec::new();
    for name in ["admin", "member", "other"] {
        let device = Device::join_with(
            &root.path().join(name),
            &schema,
            &owner.invite().await,
            Network::Owned(hub.connector(name)),
        )
        .await?;
        introduce(&owner, &device).await;
        for earlier in &joined {
            introduce(earlier, &device).await;
        }
        device.sync().await.expect("join sync");
        joined.push(device);
    }
    let [admin, member, other]: [Device; 3] = joined.try_into().map_err(|_| "three members")?;
    Ok(Members {
        _root: root,
        owner,
        admin,
        member,
        other,
    })
}

fn admin_required(result: Result<(), rocky_sdk::Error>) {
    let error = result.expect_err("only an admin unlinks a member's device");
    assert_eq!(
        error.kind(),
        &ErrorKind::Denied {
            table: None,
            need: Right::Administer,
            reason: DenyReason::AdminRequired,
        },
        "{error}"
    );
}

async fn device_of(device: &Device) -> Result<DeviceId, Failure> {
    Ok(device.database.me().await?.device)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_who_is_not_an_admin_cannot_unlink_another_members_device() -> Result<(), Failure>
{
    let members = members().await?;
    let target = device_of(&members.member).await?;
    admin_required(members.other.database.unlink(target).await);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_unlinks_a_members_lost_device() -> Result<(), Failure> {
    let members = members().await?;
    members.owner.admit(&members.admin).await;
    let target = device_of(&members.member).await?;
    members.member.close().await;
    members.admin.database.unlink(target).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_admin_cannot_unlink_a_members_device() -> Result<(), Failure> {
    let members = members().await?;
    members.owner.admit(&members.admin).await;
    assert!(members.admin.database.me().await?.admin);
    let pending = members
        .admin
        .database
        .invite(Invite::new(Access::Full))
        .await?
        .id;
    let demoted = members.admin.identity().await;
    members
        .owner
        .database
        .revoke_admin(
            PersonId::new(demoted.parse()?),
            rocky_sdk::Removal::Departed,
            members.owner.root(),
        )
        .await?;
    let _ = members.admin.sync().await;
    let removed = members
        .admin
        .database
        .renew()
        .await
        .expect_err("the demoted admin learns its removal");
    assert_eq!(removed.kind(), &ErrorKind::Removed, "{removed}");
    let target = device_of(&members.member).await?;
    let refused = members
        .admin
        .database
        .unlink(target)
        .await
        .expect_err("a removed admin unlinks nothing");
    assert_eq!(refused.kind(), &ErrorKind::Removed, "{refused}");
    let member = members.member.identity().await;
    let refused = members
        .admin
        .database
        .remove(PersonId::new(member.parse()?))
        .await
        .expect_err("a removed admin removes no one");
    assert_eq!(refused.kind(), &ErrorKind::Removed, "{refused}");
    let refused = members
        .admin
        .database
        .invite(Invite::new(Access::Full))
        .await
        .expect_err("a removed admin invites no one");
    assert_eq!(refused.kind(), &ErrorKind::Removed, "{refused}");
    let refused = members
        .admin
        .database
        .invitations()
        .await
        .expect_err("a removed admin lists no invitations");
    assert_eq!(refused.kind(), &ErrorKind::Removed, "{refused}");
    let refused = members
        .admin
        .database
        .cancel_invitation(pending)
        .await
        .expect_err("a removed admin cancels no invitation");
    assert_eq!(refused.kind(), &ErrorKind::Removed, "{refused}");
    let refused = members
        .admin
        .database
        .create_partition(&ward())
        .await
        .expect_err("a removed admin creates no partition");
    assert_eq!(refused.kind(), &ErrorKind::Removed, "{refused}");
    members.owner.database.create_partition(&ward()).await?;
    assert!(
        !members.admin.database.me().await?.admin,
        "a removed admin no longer reports itself an admin"
    );
    Ok(())
}

async fn titles(device: &Device) -> Result<Vec<String>, Failure> {
    let rows = device
        .database
        .query("SELECT title FROM items ORDER BY title", Vec::new())
        .await?
        .collect()
        .await?;
    Ok(rows
        .iter()
        .map(|row| row.get("title"))
        .collect::<Result<_, _>>()?)
}

struct Moved {
    root: tempfile::TempDir,
    hub: Arc<Hub>,
    old: Device,
    new: Device,
    worker: Device,
    other: Device,
    third: Device,
}

async fn moved() -> Result<Moved, Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let schema = wards();
    let old_path = root.path().join("old");
    let old = Device::create_with(
        &old_path,
        &schema,
        Some(Network::Owned(hub.connector("old"))),
    )
    .await?;
    let mut joined = Vec::new();
    for name in ["worker", "other", "third"] {
        let device = Device::join_with(
            &root.path().join(name),
            &schema,
            &old.invite().await,
            Network::Owned(hub.connector(name)),
        )
        .await?;
        introduce(&old, &device).await;
        joined.push(device);
    }
    let [worker, other, third]: [Device; 3] = joined.try_into().map_err(|_| "three workers")?;
    old.add(1, "before the move").await;
    worker.sync().await.map_err(|error| error.to_string())?;
    assert_eq!(titles(&worker).await?, ["before the move"]);
    let new = Device::new(
        crate::common::link(
            crate::common::configuration(
                &root.path().join("new"),
                &schema,
                None,
                None,
                Some(Network::Owned(hub.connector("new"))),
            ),
            crate::common::external_identity(&old_path),
            &old.contact().await,
            &old.database,
        )
        .await?,
    )?;
    for device in [&worker, &other, &third] {
        new.add_peer(&device.contact().await)
            .await
            .map_err(|error| error.to_string())?;
    }
    new.add(2, "after the link").await;
    new.sync().await.map_err(|error| error.to_string())?;
    worker.sync().await.map_err(|error| error.to_string())?;
    assert_eq!(
        titles(&worker).await?,
        ["after the link", "before the move"]
    );
    Ok(Moved {
        root,
        hub,
        old,
        new,
        worker,
        other,
        third,
    })
}

async fn syncs_a_later_write(moved: &Moved, handle: u8, title: &str) -> Result<(), Failure> {
    moved.new.add(handle, title).await;
    moved
        .worker
        .sync()
        .await
        .map_err(|error| error.to_string())?;
    moved.new.sync().await.map_err(|error| error.to_string())?;
    moved
        .worker
        .sync()
        .await
        .map_err(|error| error.to_string())?;
    assert!(
        titles(&moved.worker)
            .await?
            .iter()
            .any(|held| held == title)
    );
    Ok(())
}

async fn unlink_dead(moved: &Moved, member: &Device) -> Result<(), Failure> {
    let node = device_of(member).await?;
    member.close().await;
    moved.new.database.unlink(node).await?;
    Ok(())
}

fn rpc_dials(moved: &Moved, to: &str) -> usize {
    moved
        .hub
        .protocol_dials("worker", to, rocky_sdk::transport::Protocol::Rpc)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_who_moved_devices_unlinks_the_old_one_and_a_member_keeps_syncing()
-> Result<(), Failure> {
    let moved = moved().await?;
    let old = device_of(&moved.old).await?;
    moved.old.close().await;
    moved.new.database.unlink(old).await?;
    syncs_a_later_write(&moved, 3, "after the old device").await?;
    moved.worker.database.renew().await?;
    unlink_dead(&moved, &moved.other).await?;
    syncs_a_later_write(&moved, 4, "after the other member").await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_who_moved_devices_unlinks_dead_members_and_another_member_keeps_syncing()
-> Result<(), Failure> {
    let moved = moved().await?;
    moved.old.close().await;
    unlink_dead(&moved, &moved.other).await?;
    syncs_a_later_write(&moved, 4, "after the other member").await?;
    let new = moved.new.node().await;
    assert_eq!(
        moved.worker.peer(&new).await["is_issuer"],
        true,
        "the owner device that renewed the member serves its key epochs"
    );
    let dials = moved.hub.dials_to("old");
    moved.worker.database.renew().await?;
    assert_eq!(
        moved.hub.dials_to("old"),
        dials,
        "renewal asks the live owner device before the dead one"
    );
    unlink_dead(&moved, &moved.third).await?;
    syncs_a_later_write(&moved, 5, "after the third member").await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_reopened_after_the_inviting_device_was_unlinked_renews_by_syncing_alone()
-> Result<(), Failure> {
    reopen_after_unlink(false).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_reopened_after_learning_of_the_inviting_devices_unlink_renews()
-> Result<(), Failure> {
    reopen_after_unlink(true).await
}

async fn reopen_after_unlink(restart_after_sync: bool) -> Result<(), Failure> {
    let mut moved = moved().await?;
    let old = device_of(&moved.old).await?;
    moved.old.close().await;
    moved.worker.close().await;
    moved.new.database.unlink(old).await?;
    let reopen = || async {
        Device::new(
            crate::common::configuration(
                &moved.root.path().join("worker"),
                &wards(),
                None,
                Some(crate::common::external_identity(
                    &moved.root.path().join("worker"),
                )),
                Some(Network::Owned(moved.hub.connector("worker"))),
            )
            .open()
            .await?,
        )
    };
    moved.worker = reopen().await?;
    if restart_after_sync {
        let first = moved.worker.database.sync_now().await;
        moved.worker.close().await;
        moved.worker = reopen()
            .await
            .map_err(|error| format!("reopening after the unlink: {error}"))?;
        let saved = crate::common::authority_json(&moved.root.path().join("worker"), "identity")?;
        let removals: rocky_credentials::RevocationSet =
            serde_json::from_value(saved["revocations"].clone())?;
        assert_eq!(removals.len(), 1, "{first:?}");
    }
    let new = moved.new.node().await;
    let mut outcomes = Vec::new();
    for _ in 0..4 {
        let outcome = moved.worker.database.sync_now().await;
        if outcome.as_ref().is_ok_and(|report| {
            report
                .peers()
                .iter()
                .any(|peer| peer.node.to_string() == new && peer.reconciled())
        }) {
            break;
        }
        outcomes.push(outcome.map(|report| format!("{report:?}")));
    }
    assert!(outcomes.len() < 4, "never renewed: {outcomes:?}");
    syncs_a_later_write(&moved, 3, "after the unlink").await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_never_renews_at_an_unlinked_owner_device_that_still_answers()
-> Result<(), Failure> {
    let moved = moved().await?;
    let old = device_of(&moved.old).await?;
    moved.new.database.unlink(old).await?;
    syncs_a_later_write(&moved, 3, "after the old device").await?;
    assert_eq!(
        moved.worker.peer(&old.to_string()).await,
        serde_json::Value::Null
    );
    let dials = rpc_dials(&moved, "old");
    moved.worker.database.renew().await?;
    syncs_a_later_write(&moved, 4, "after the renewal").await?;
    assert_eq!(
        rpc_dials(&moved, "old"),
        dials,
        "a member never asks an unlinked owner device that still answers"
    );
    assert!(moved.old.sync().await.is_err());
    Ok(())
}
