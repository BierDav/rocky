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
