use super::cluster::{Member, SCHEMA};
use crate::{
    Access, ErrorKind, Failure, Invite, Network, Removal, SyncMode,
    transport::{Protocol, memory::Hub},
};
use rocky_platform::entropy::simulation;
use std::{sync::Arc, time::Duration};

const YEAR: Duration = Duration::from_secs(365 * 86400);

async fn join(member: &mut Member, hub: &Arc<Hub>, admin: &Member) -> Result<(), Failure> {
    let code = admin
        .database()?
        .invite(Invite::new(Access::Full))
        .await?
        .code;
    member.join(hub, &code).await?;
    member.sync().await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn offline_reopen_after_a_year_renews_and_delivers_new_writes() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _clock = simulation::seed(73);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let mut a = Member::new(root.path(), "a", SCHEMA);
            let mut b = Member::new(root.path(), "b", SCHEMA);
            let mut c = Member::new(root.path(), "c", SCHEMA);
            a.create(&hub).await?;
            join(&mut b, &hub, &a).await?;
            join(&mut c, &hub, &a).await?;
            b.write("before", 1).await?;
            b.sync().await?;
            c.sync().await?;
            for peer in [&a, &c] {
                assert_eq!(peer.keys().await?, ["before-a", "before-b"]);
            }
            b.close().await?;
            a.close().await?;
            c.close().await?;
            simulation::pass(YEAR);
            b.open_offline().await?;
            assert!(b.keys().await.is_err());
            assert!(b.write("locked", 2).await.is_err());
            assert_eq!(
                b.database()?.status().await.unwrap_err().code(),
                "credentials_expired"
            );
            assert!(
                crate::extension::sign(b.database()?, "rocky.ext.test", b"test")
                    .await
                    .is_err()
            );
            a.open(&hub).await?;
            c.open(&hub).await?;
            b.database()?
                .attach(Network::Owned(hub.connector("b")))
                .await?;
            b.sync().await?;
            c.sync().await?;
            assert_eq!(b.keys().await?, ["before-a", "before-b"]);
            b.write("after", 3).await?;
            for _ in 0..3 {
                b.sync().await?;
                c.sync().await?;
            }
            for member in [&a, &b, &c] {
                assert_eq!(
                    member.keys().await?,
                    ["after-a", "after-b", "before-a", "before-b"],
                    "{}",
                    member.name
                );
                assert!(!member.database()?.status().await?.credentials_expired());
            }
            b.close().await?;
            c.close().await?;
            a.close().await
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn a_person_or_device_removed_while_away_cannot_renew_or_reopen_by_turning_back_time()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            for person in [true, false] {
                let root = tempfile::tempdir()?;
                let hub = Arc::new(Hub::default());
                let mut a = Member::new(root.path(), "a", SCHEMA);
                let mut b = Member::new(root.path(), "b", SCHEMA);
                {
                    let _clock = simulation::seed(96);
                    a.create(&hub).await?;
                    join(&mut b, &hub, &a).await?;
                    let me = b.database()?.me().await?;
                    b.write("lost", 1).await?;
                    b.close().await?;
                    if person {
                        a.database()?.remove(me.person).await?;
                    } else {
                        a.database()?.unlink(me.device).await?;
                    }
                    a.close().await?;
                    simulation::pass(YEAR);
                    a.open(&hub).await?;
                    b.open(&hub).await?;
                    assert!(b.database()?.sync_now().await.is_err());
                    assert_eq!(
                        b.database()?.renew().await.unwrap_err().kind(),
                        &ErrorKind::Removed
                    );
                    assert!(b.keys().await.is_err());
                    assert!(a.keys().await?.is_empty());
                    b.close().await?;
                    a.close().await?;
                    assert!(b.open_offline().await.is_err());
                }
                let _earlier = simulation::seed(97);
                assert!(b.open_offline().await.is_err());
            }
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn live_retries_a_locked_reopen_when_the_remaining_admin_returns() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _clock = simulation::seed(104);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let mut a = Member::new(root.path(), "a", SCHEMA);
            let mut b = Member::new(root.path(), "b", SCHEMA);
            let mut member = Member::new(root.path(), "member", SCHEMA);
            let mut relay = Member::new(root.path(), "relay", SCHEMA);
            a.create(&hub).await?;
            let signer = a.root.clone().ok_or("root")?;
            let creator = a.database()?.me().await?.person;
            join(&mut b, &hub, &a).await?;
            a.database()?
                .make_admin(b.database()?.me().await?.person, signer.clone())
                .await?;
            b.database()?.renew().await?;
            a.database()?.add_peer(&b.contact().await?).await?;
            b.sync().await?;
            join(&mut member, &hub, &a).await?;
            join(&mut relay, &hub, &b).await?;
            member.database()?.add_peer(&relay.contact().await?).await?;
            member.close().await?;
            hub.set_down("member", "a", true);
            hub.set_down("member", "b", true);
            b.database()?
                .revoke_admin(creator, Removal::Departed, signer)
                .await?;
            relay.sync().await?;
            member.open(&hub).await?;
            let _ = member.sync().await;
            assert!(member.keys().await.is_err());
            member.close().await?;
            member.open(&hub).await?;
            let old = hub.protocol_dials("member", "a", Protocol::Rpc);
            let attempts = hub.dials_to("b");
            let events = hub.events().len();
            let successful = hub.protocol_dials("member", "b", Protocol::Rpc);
            member.database()?.set_sync(SyncMode::Live).await?;
            tokio::time::timeout(Duration::from_secs(300), hub.wait_dials("b", attempts + 1))
                .await?;
            assert!(
                hub.events()[events..]
                    .iter()
                    .any(|event| event.starts_with("unreachable member>b Rpc ")),
                "{:?}",
                hub.events()
            );
            assert!(member.keys().await.is_err());
            hub.set_down("member", "a", false);
            b.write("back", 1).await?;
            let node = member
                .running
                .as_ref()
                .and_then(|running| running.node.upgrade())
                .ok_or("member closed")?;
            let mut authority = node.replica.observe_authority().await;
            let mut revisions = node.replica.observe_revision();
            drop(node);
            hub.set_down("member", "b", false);
            let reading = async {
                loop {
                    if member
                        .keys()
                        .await
                        .is_ok_and(|keys| keys == ["back-a", "back-b"])
                    {
                        return Ok::<_, Failure>(());
                    }
                    tokio::select! {
                        changed = authority.changed() => changed?,
                        changed = revisions.changed() => changed?,
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(600), reading).await??;
            assert!(hub.protocol_dials("member", "b", Protocol::Rpc) > successful);
            assert_eq!(hub.protocol_dials("member", "a", Protocol::Rpc), old);
            member.close().await?;
            relay.close().await?;
            b.close().await?;
            a.close().await
        })
        .await
}
