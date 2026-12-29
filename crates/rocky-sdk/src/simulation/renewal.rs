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

async fn assert_removed(member: &Member) -> Result<(), Failure> {
    let database = member.database()?;
    let read = database.query("SELECT key FROM items", Vec::new()).await;
    assert_eq!(read.err().ok_or("read")?.kind(), &ErrorKind::Removed);
    let written = member.write("removed", 9).await.err().ok_or("wrote")?;
    assert_eq!(crate::Error::failed(written).kind(), &ErrorKind::Removed);
    let signed = crate::extension::sign(database, "rocky.ext.test", b"test").await;
    assert_eq!(signed.err().ok_or("signed")?.kind(), &ErrorKind::Removed);
    Ok(())
}

fn refused_opening(opened: Result<(), Failure>) -> Result<ErrorKind, Failure> {
    let error = opened.err().ok_or("opened")?;
    Ok(crate::Error::failed(error).kind().clone())
}

#[tokio::test(start_paused = true)]
async fn an_expired_member_that_reaches_an_admin_reads_as_soon_as_it_is_open() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let _clock = simulation::seed(118);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let mut a = Member::new(root.path(), "a", SCHEMA);
            let mut b = Member::new(root.path(), "b", SCHEMA);
            a.create(&hub).await?;
            join(&mut b, &hub, &a).await?;
            b.write("before", 1).await?;
            b.sync().await?;
            b.close().await?;
            simulation::pass(YEAR);
            b.open(&hub).await?;
            assert_eq!(b.keys().await?, ["before-a", "before-b"]);
            assert!(!b.database()?.status().await?.credentials_expired());
            b.write("after", 2).await?;
            b.sync().await?;
            assert_eq!(
                a.keys().await?,
                ["after-a", "after-b", "before-a", "before-b"]
            );
            b.close().await?;
            a.close().await
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn an_opening_that_renewed_but_could_not_finish_fails_and_the_next_one_reads()
-> Result<(), Failure> {
    use crate::enrollment::fault::{STOP, Stage};
    tokio::task::LocalSet::new()
        .run_until(async {
            let _clock = simulation::seed(121);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let mut a = Member::new(root.path(), "a", SCHEMA);
            let mut b = Member::new(root.path(), "b", SCHEMA);
            a.create(&hub).await?;
            join(&mut b, &hub, &a).await?;
            b.write("before", 1).await?;
            b.sync().await?;
            b.close().await?;
            simulation::pass(YEAR);
            STOP.with(|stop| stop.set(Some((Stage::Renewed, 0))));
            let opened = b.open(&hub).await;
            assert!(STOP.with(std::cell::Cell::get).is_none());
            assert!(opened.is_err(), "an unfinished renewal opened the database");
            b.open_offline().await?;
            assert_eq!(b.keys().await?, ["before-a", "before-b"]);
            b.write("after", 2).await?;
            b.close().await?;
            a.close().await
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn stalled_members_do_not_keep_an_expired_one_from_its_admin() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _clock = simulation::seed(122);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let mut a = Member::new(root.path(), "a", SCHEMA);
            let mut b = Member::new(root.path(), "b", SCHEMA);
            a.create(&hub).await?;
            join(&mut b, &hub, &a).await?;
            let mut others = Vec::new();
            for name in ["c", "d", "e", "f"] {
                let mut other = Member::new(root.path(), name, SCHEMA);
                join(&mut other, &hub, &a).await?;
                b.database()?.add_peer(&other.contact().await?).await?;
                hub.stall_peer(name, true);
                others.push(other);
            }
            b.close().await?;
            simulation::pass(YEAR);
            b.open(&hub).await?;
            assert!(b.keys().await?.is_empty());
            b.close().await?;
            for other in &mut others {
                other.close().await?;
            }
            a.close().await
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn an_admin_that_stops_answering_leaves_time_to_ask_another_one() -> Result<(), Failure> {
    use crate::delivery::fault::{PAUSES, Pause, Stage};
    tokio::task::LocalSet::new()
        .run_until(async {
            let _clock = simulation::seed(123);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let mut a = Member::new(root.path(), "a", SCHEMA);
            let mut b = Member::new(root.path(), "b", SCHEMA);
            let mut c = Member::new(root.path(), "c", SCHEMA);
            a.create(&hub).await?;
            join(&mut b, &hub, &a).await?;
            join(&mut c, &hub, &a).await?;
            let signer = a.root.clone().ok_or("root")?;
            a.database()?
                .make_admin(c.database()?.me().await?.person, signer)
                .await?;
            c.database()?.renew().await?;
            c.sync().await?;
            b.database()?.add_peer(&c.contact().await?).await?;
            b.sync().await?;
            b.close().await?;
            simulation::pass(YEAR);
            let mut admins = Vec::new();
            let mut stalled = Vec::new();
            let mut release_at_the_end = Vec::new();
            for admin in [&a, &c] {
                let node = admin.node_key.as_ref().ok_or("node key")?.parse()?;
                let (reached, paused) = tokio::sync::oneshot::channel();
                let (resume, release) = tokio::sync::oneshot::channel();
                PAUSES.lock().map_err(|_| "poisoned")?.push(Pause {
                    node,
                    stage: Stage::Renewing,
                    reached,
                    release,
                });
                admins.push(node);
                stalled.push(paused);
                release_at_the_end.push(resume);
            }
            {
                let mut opening = std::pin::pin!(b.open(&hub));
                tokio::select! {
                    biased;
                    _ = &mut opening => return Err("opened before an admin stalled".into()),
                    (first, _, _) = futures_util::future::select_all(stalled) => first?,
                }
                PAUSES
                    .lock()
                    .map_err(|_| "poisoned")?
                    .retain(|pause| !admins.contains(&pause.node));
                opening.await?;
            }
            assert!(b.keys().await?.is_empty());
            drop(release_at_the_end);
            b.close().await?;
            c.close().await?;
            a.close().await
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn an_expired_member_never_asks_a_device_it_unlinked() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _clock = simulation::seed(124);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let mut a = Member::new(root.path(), "a", SCHEMA);
            let mut b = Member::new(root.path(), "b", SCHEMA);
            let mut sibling = Member::new(root.path(), "sibling", SCHEMA);
            a.create(&hub).await?;
            join(&mut b, &hub, &a).await?;
            sibling.link(&hub, &b).await?;
            b.database()?.add_peer(&sibling.contact().await?).await?;
            let unlinked = sibling.database()?.me().await?.device;
            sibling.close().await?;
            a.close().await?;
            b.database()?.unlink(unlinked).await?;
            b.close().await?;
            simulation::pass(YEAR);
            let dials = hub.dials_to("sibling");
            let admin_dials = hub.dials_to("a");
            b.open(&hub).await?;
            assert_eq!(hub.dials_to("sibling"), dials);
            assert!(hub.dials_to("a") > admin_dials);
            b.close().await
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn an_expired_member_opens_locked_after_fifteen_seconds_of_stalled_peers()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _clock = simulation::seed(119);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let mut a = Member::new(root.path(), "a", SCHEMA);
            let mut b = Member::new(root.path(), "b", SCHEMA);
            let mut c = Member::new(root.path(), "c", SCHEMA);
            a.create(&hub).await?;
            join(&mut b, &hub, &a).await?;
            join(&mut c, &hub, &a).await?;
            b.database()?.add_peer(&c.contact().await?).await?;
            b.write("before", 1).await?;
            b.sync().await?;
            b.close().await?;
            simulation::pass(YEAR);
            for peer in ["a", "c"] {
                hub.stall_peer(peer, true);
            }
            let dials = || hub.dials_to("a") + hub.dials_to("c");
            let before = dials();
            let (resume, held) = std::sync::mpsc::channel::<()>();
            let holds_the_clock =
                tokio::task::spawn_blocking(move || held.recv_timeout(Duration::from_secs(60)));
            let started = tokio::time::Instant::now();
            {
                let mut opening = std::pin::pin!(b.open(&hub));
                let both_dialed = async {
                    while dials() < before + 2 {
                        if holds_the_clock.is_finished() {
                            return Err("one stalled peer kept the other from being asked");
                        }
                        tokio::task::yield_now().await;
                    }
                    Ok(())
                };
                tokio::select! {
                    biased;
                    _ = &mut opening => return Err("opened before any peer stalled".into()),
                    dialed = both_dialed => dialed?,
                }
                tokio::time::advance(Duration::from_secs(15)).await;
                opening.await?;
            }
            assert_eq!(started.elapsed(), Duration::from_secs(15));
            drop(resume);
            let _ = holds_the_clock.await?;
            assert_eq!(
                b.database()?.status().await.unwrap_err().code(),
                "credentials_expired"
            );
            for peer in ["a", "c"] {
                hub.stall_peer(peer, false);
            }
            b.sync().await?;
            assert_eq!(b.keys().await?, ["before-a", "before-b"]);
            b.close().await?;
            c.close().await?;
            a.close().await
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn an_application_that_uses_removed_columns_never_opens_an_expired_member()
-> Result<(), Failure> {
    const CURRENT: &str = r#"{"application":"simulation","version":2,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true}],"primary_key":["key"]}]}"#;
    const OUTDATED: &str = r#"{"application":"simulation","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true},{"name":"note","type":"text"}],"primary_key":["key"]}]}"#;
    tokio::task::LocalSet::new()
        .run_until(async {
            let _clock = simulation::seed(120);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let mut a = Member::new(root.path(), "a", CURRENT);
            let mut b = Member::new(root.path(), "b", CURRENT);
            a.create(&hub).await?;
            join(&mut b, &hub, &a).await?;
            b.close().await?;
            b.declares(OUTDATED);
            let mismatch = ErrorKind::SchemaMismatch {
                installed: 2,
                declared: 1,
            };
            assert_eq!(refused_opening(b.open_offline().await)?, mismatch);
            simulation::pass(YEAR);
            assert_eq!(refused_opening(b.open_offline().await)?, mismatch);
            assert_eq!(refused_opening(b.open(&hub).await)?, mismatch);
            b.declares(CURRENT);
            b.open(&hub).await?;
            assert!(b.keys().await?.is_empty());
            b.close().await?;
            a.close().await
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn a_person_or_device_removed_while_away_cannot_renew_or_reopen_by_turning_back_time()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            for (person, online) in [(true, true), (true, false), (false, true), (false, false)] {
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
                    if online {
                        b.open(&hub).await?;
                    } else {
                        b.open_offline().await?;
                        b.database()?
                            .attach(Network::Owned(hub.connector("b")))
                            .await?;
                        assert!(b.database()?.sync_now().await.is_err());
                    }
                    assert_eq!(
                        b.database()?.renew().await.unwrap_err().kind(),
                        &ErrorKind::Removed
                    );
                    assert_removed(&b).await?;
                    assert!(a.keys().await?.is_empty());
                    b.close().await?;
                    let dials = hub.dials_to("a");
                    b.open(&hub).await?;
                    assert_removed(&b).await?;
                    b.close().await?;
                    assert_eq!(hub.dials_to("a"), dials, "asked again after its removal");
                    a.close().await?;
                    b.open_offline().await?;
                    assert_removed(&b).await?;
                    b.close().await?;
                }
                let _earlier = simulation::seed(97);
                if b.open_offline().await.is_ok() {
                    assert_removed(&b).await?;
                    b.close().await?;
                }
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
