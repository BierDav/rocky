use crate::common::{Device, Failure, introduce};
use rocky_sdk::{
    DenyReason, DeviceId, ErrorKind, Network, PersonId, Right, transport::memory::Hub,
};
use std::sync::Arc;

struct Members {
    _root: tempfile::TempDir,
    owner: Device,
    admin: Device,
    member: Device,
    other: Device,
}

async fn members() -> Result<Members, Failure> {
    let root = tempfile::tempdir()?;
    let hub = Arc::new(Hub::default());
    let owner = Device::create(
        &root.path().join("owner"),
        Some(Network::Owned(hub.connector("owner"))),
    )
    .await?;
    let mut joined = Vec::new();
    for name in ["admin", "member", "other"] {
        let device = Device::join(
            &root.path().join(name),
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
    Ok(())
}
