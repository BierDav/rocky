use crate::test_snapshot as snap;
mod cancellation;
use super::*;
use std::future::Future;

pub(super) fn frozen<F: Future>(future: F) -> impl Future<Output = F::Output> {
    let mut future = Box::pin(future);
    async move {
        let watchdog = std::time::Instant::now();
        loop {
            tokio::select! {
                biased;
                result = &mut future => return result,
                () = tokio::task::yield_now() => {
                    std::thread::park_timeout(Duration::from_micros(50));
                    assert!(watchdog.elapsed() < Duration::from_secs(120), "test made no progress");
                }
            }
        }
    }
}
async fn until(mut ready: impl FnMut() -> bool) {
    while !ready() {
        tokio::task::yield_now().await;
    }
}
async fn contact(node: &Node) -> Result<String, Failure> {
    let link = node.network.read().await;
    Ok(node
        .settings
        .lock()
        .await
        .contact(&node.vault, &*link.as_ref().ok_or("link")?.transport)
        .await?
        .0)
}
pub(super) async fn targets(a: &Node, peers: &[Arc<Node>]) -> Result<(), Failure> {
    for peer in peers {
        let contact = contact(peer).await?;
        a.configure(|settings| settings.add_peer(&a.vault, &contact))
            .await?;
    }
    Ok(())
}
pub(super) async fn start(node: &Node, enabled: bool) -> Result<Value, Failure> {
    snap::value(node.set_automatic_sync(enabled)).await
}
pub(super) async fn transport(node: &Node) -> Result<Arc<dyn Transport>, Failure> {
    Ok(node
        .network
        .read()
        .await
        .as_ref()
        .ok_or("link")?
        .transport
        .clone())
}
async fn settled(node: &Node) {
    until(|| !*node.worker_running.borrow()).await;
    if let Some(service) = node.current() {
        until(|| service.live.is_idle()).await;
    }
}
async fn rows(node: &Node) -> Result<Vec<String>, Failure> {
    let rows = read_rows(node, "SELECT key,title FROM items ORDER BY key").await?;
    rows.into_iter()
        .map(|row| {
            if row[1] != SqlValue::Text("Milk".into()) {
                return Err("partial row".into());
            }
            row[0].to_text().ok_or_else(|| "key".into())
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn peers_progress_before_stalled_dial_and_signals_respect_peer_backoff() -> Result<(), Failure>
{
    peer_signals(false).await
}

#[tokio::test(start_paused = true)]
async fn a_stalled_bootstrap_peer_does_not_hold_the_checkpoint_import_slot() -> Result<(), Failure>
{
    peer_signals(true).await
}

async fn peer_signals(bootstrap: bool) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = small_directory()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let mut peers = Vec::new();
            for name in ["b", "c", "d"] {
                peers.push(
                    enrolled(
                        &root.path().join(name),
                        &hub,
                        name,
                        Some((&a, crate::Access::Full)),
                    )
                    .await?,
                );
            }
            targets(&a, &peers).await?;
            add(&a, 1).await?;
            if bootstrap {
                a.bootstrap_intent.add_scopes(&a.app_scopes()).await?;
            }
            hub.stall_peer("d", true);
            let before = tokio::time::Instant::now();
            start(&a, true).await?;
            let keys: Vec<_> = peers
                .iter()
                .map(|peer| {
                    PrivateKey::from_bytes(&peer.vault.get("node").expect("node key")).public_key()
                })
                .collect();

            until(|| {
                a.reached().expect("reached").contains_key(&keys[0])
                    && a.reached().expect("reached").contains_key(&keys[1])
            })
            .await;
            assert_eq!(tokio::time::Instant::now(), before);
            assert!(*a.worker_running.borrow());
            assert_eq!(rows(&peers[0]).await?, ["1"]);
            assert_eq!(rows(&peers[1]).await?, ["1"]);

            hub.wait_dials("d", 1).await;
            tokio::time::advance(Duration::from_secs(15)).await;

            until(|| {
                a.retries
                    .lock()
                    .expect("retries")
                    .get(&keys[2])
                    .is_some_and(|state| {
                        state.retry.deadline().is_some() || state.link_retry.deadline().is_some()
                    })
            })
            .await;

            settled(&a).await;
            let stalled = hub.dials_to("d");
            add(&a, 2).await?;
            while rows(&peers[0]).await? != ["1", "2"] || rows(&peers[1]).await? != ["1", "2"] {
                tokio::task::yield_now().await;
            }

            settled(&a).await;
            assert_eq!(
                hub.dials_to("d"),
                stalled,
                "a local write must preserve peer backoff"
            );
            assert_eq!(rows(&peers[0]).await?, ["1", "2"]);
            let deadline = {
                let retries = a.retries.lock().unwrap();
                let state = &retries[&keys[2]];
                state
                    .retry
                    .deadline()
                    .into_iter()
                    .chain(state.link_retry.deadline())
                    .max()
                    .ok_or("retry deadline")?
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            tokio::time::advance(remaining.saturating_sub(Duration::from_millis(1))).await;
            tokio::task::yield_now().await;
            assert_eq!(hub.dials_to("d"), stalled);
            tokio::time::advance(Duration::from_millis(1)).await;

            hub.wait_dials("d", stalled + 1).await;
            tokio::time::advance(Duration::from_secs(15)).await;

            settled(&a).await;
            hub.network_changed();

            hub.wait_dials("d", stalled + 2).await;
            tokio::time::advance(Duration::from_secs(15)).await;

            settled(&a).await;
            let changed_contact = contact(&peers[2]).await?;
            snap::value(a.add_peer(&(snap::text(&(changed_contact))))).await?;

            hub.wait_dials("d", stalled + 3).await;
            tokio::time::advance(Duration::from_secs(15)).await;

            settled(&a).await;
            hub.stall_peer("d", false);
            let d = &peers[2];
            let dials = hub.dials_to("d");

            d.sync(&*transport(d).await?).await?;

            hub.wait_dials("d", dials + 1).await;

            settled(&a).await;
            assert_eq!(
                rows(d).await?,
                ["1", "2"],
                "an authenticated inbound session resets just its peer"
            );
            hub.stall_peer("d", true);
            hub.network_changed();

            hub.wait_dials("d", dials + 2).await;
            tokio::time::advance(Duration::from_secs(15)).await;

            settled(&a).await;
            start(&a, false).await?;
            hub.stall_peer("d", false);
            let counts = ["b", "c", "d"].map(|name| hub.dials_to(name));
            snap::value(a.sync_once()).await?;
            assert!(
                ["b", "c", "d"]
                    .iter()
                    .enumerate()
                    .all(|(i, name)| hub.dials_to(name) > counts[i])
            );
            for peer in peers {
                peer.detach().await;
            }
            a.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn pause_cancels_stalled_dial_and_foreground_starts_without_a_timer() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            targets(&a, std::slice::from_ref(&b)).await?;
            hub.stall_peer("b", true);
            let before = hub.dials_to("b");
            start(&a, true).await?;
            hub.wait_dials("b", before + 1).await;
            let paused = tokio::time::Instant::now();
            start(&a, false).await?;
            assert!(tokio::time::Instant::now() - paused < Duration::from_secs(1));
            let counts = hub.counts();
            tokio::time::advance(Duration::from_secs(3600)).await;
            hub.network_changed();
            add(&a, 1).await?;
            assert_eq!(hub.counts(), counts);
            start(&a, true).await?;
            hub.wait_dials("b", before + 2).await;
            start(&a, false).await?;
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn unreachable_idle_peers_have_no_retry_timer_for_an_hour() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let peer = PrivateKey::new().public_key();
            a.configure(|settings| {
                settings.peers.insert(
                    peer,
                    Contact {
                        routes: vec![
                            crate::Route::try_from(String::from("memory:b")).expect("a route"),
                        ],
                    },
                );
                Ok(())
            })
            .await?;
            for scope in a.scopes() {
                assert!(a.replica.frontier(scope).await?.logs.is_empty());
            }
            let mut statuses = a.sync_status.subscribe();
            start(&a, true).await?;
            statuses.changed().await?;
            settled(&a).await;
            assert!(
                a.retry_deadline().is_none(),
                "an unreachable contact creates no enrollment or registry work to retry"
            );
            let dials = hub.counts()[1];
            tokio::time::advance(Duration::from_secs(3600)).await;
            tokio::task::yield_now().await;
            assert_eq!(hub.counts()[1], dials);
            start(&a, false).await?;
            a.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn two_automatic_workers_converge_and_then_stop_dialing() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            targets(&a, std::slice::from_ref(&b)).await?;
            add(&a, 1).await?;
            add(&b, 2).await?;
            start(&a, true).await?;
            start(&b, true).await?;
            while rows(&a).await? != ["1", "2"] || rows(&b).await? != ["1", "2"] {
                tokio::task::yield_now().await;
            }
            for _ in 0..1000 {
                tokio::task::yield_now().await;
            }
            until(|| !*a.worker_running.borrow() && !*b.worker_running.borrow()).await;
            let dials = hub.counts()[1];
            tokio::time::advance(Duration::from_secs(3600)).await;
            for _ in 0..1000 {
                tokio::task::yield_now().await;
            }
            assert_eq!(hub.counts()[1], dials);
            assert_eq!(rows(&a).await?, ["1", "2"]);
            assert_eq!(rows(&b).await?, ["1", "2"]);
            start(&a, false).await?;
            start(&b, false).await?;
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn metadata_work_arms_an_idle_peer_retry_without_resetting_backoff() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let peer = PrivateKey::new().public_key();
            a.configure(|settings| {
                settings.peers.insert(
                    peer,
                    Contact {
                        routes: vec![
                            crate::Route::try_from(String::from("memory:b")).expect("a route"),
                        ],
                    },
                );
                Ok(())
            })
            .await?;
            for scope in a.scopes() {
                assert!(a.replica.frontier(scope).await?.logs.is_empty());
            }
            let mut statuses = a.sync_status.subscribe();
            start(&a, true).await?;
            statuses.changed().await?;
            settled(&a).await;
            assert!(
                a.retry_deadline().is_none(),
                "an unreachable contact creates no enrollment or registry work to retry"
            );
            let dials = hub.dials_to("b");
            a.wake_sync();
            until(|| a.retry_deadline().is_some()).await;
            assert_eq!(
                hub.dials_to("b"),
                dials,
                "key installation and holding changes request work without a row frame"
            );
            let deadline = a.retry_deadline().ok_or("retry deadline")?;
            tokio::time::advance(deadline.saturating_duration_since(tokio::time::Instant::now()))
                .await;
            hub.wait_dials("b", dials + 1).await;
            start(&a, false).await?;
            a.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn representative_session_cancellations_are_atomic_and_repeatable() -> Result<(), Failure> {
    cancellation::run(false).await
}

#[tokio::test(start_paused = true)]
#[ignore = "exhaustive phase-2 gate: run this test with --release -- --ignored"]
async fn cancellation_at_every_session_byte_is_atomic_and_the_next_pass_converges()
-> Result<(), Failure> {
    cancellation::run(true).await
}

#[tokio::test(start_paused = true)]
async fn at_most_four_peers_are_in_flight_and_online_resets_backoff() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let mut peers = Vec::new();
            for name in ["b", "c", "d", "e", "f"] {
                peers.push(
                    enrolled(
                        &root.path().join(name),
                        &hub,
                        name,
                        Some((&a, crate::Access::Full)),
                    )
                    .await?,
                );
            }
            targets(&a, &peers).await?;
            let before = hub.counts()[1];
            hub.stalled.store(true, Ordering::SeqCst);
            start(&a, true).await?;
            until(|| hub.counts()[1] == before + 4).await;
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert_eq!(hub.counts()[1], before + 4);
            start(&a, false).await?;
            hub.stalled.store(false, Ordering::SeqCst);
            for peer in &peers {
                peer.detach().await;
            }
            let mut status = a.sync_status.subscribe();
            start(&a, true).await?;
            status.changed().await?;
            settled(&a).await;
            assert!(
                a.retries
                    .lock()
                    .expect("retries")
                    .values()
                    .all(|state| !state.retry.ready())
            );
            let before = hub.counts()[1];
            snap::value(a.set_networking_enabled(true)).await?;
            until(|| hub.counts()[1] >= before + 5).await;
            start(&a, false).await?;
            a.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn an_unchanged_identity_is_not_rewritten() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            a.replica
                .delete_authority_state(crate::enrollment::AUTHORITY_IDENTITY_KEY)
                .await?;
            a.configure(|_| Ok(())).await?;
            assert!(
                a.replica
                    .get_authority_state(crate::enrollment::AUTHORITY_IDENTITY_KEY)
                    .await?
                    .is_none()
            );
            a.configure(|settings| {
                settings.ttl += 1;
                Ok(())
            })
            .await?;
            assert!(
                a.replica
                    .get_authority_state(crate::enrollment::AUTHORITY_IDENTITY_KEY)
                    .await?
                    .is_some()
            );
            a.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn going_online_does_not_republish_offline() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            start(&a, true).await?;
            settled(&a).await;
            snap::value(a.set_networking_enabled(false)).await?;
            until(|| a.sync_status.borrow().state == SyncState::NetworkingDisabled).await;
            snap::value(a.set_networking_enabled(true)).await?;
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            settled(&a).await;
            assert_ne!(a.sync_status.borrow().state, SyncState::NetworkingDisabled);
            start(&a, false).await?;
            a.detach().await;
            Ok(())
        }))
        .await
}

mod interrupted_import;
mod live_links;
mod reconnect;

#[tokio::test(start_paused = true)]
async fn a_retry_wakeup_still_initializes_an_unattempted_peer() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Read)),
            )
            .await?;
            targets(&a, std::slice::from_ref(&b)).await?;
            add(&a, 1).await?;
            assert!(
                a.retries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_empty()
            );
            let outcome = a.sync_pass(&*transport(&a).await?, PassKind::Retry).await?;
            assert_eq!(outcome.status.state, SyncState::Connected);
            assert!(!outcome.retry);
            assert_eq!(rows(&b).await?, ["1"]);
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn renewals_that_cannot_finish_pause_longer_each_time() -> Result<(), Failure> {
    use crate::enrollment::fault::{STOP, Stage};
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let _clock = rocky_platform::entropy::simulation::seed(1048);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let member = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&admin, crate::Access::Full)),
            )
            .await?;
            let network = transport(&member).await?;
            rocky_platform::entropy::simulation::pass(Duration::from_secs(365 * 86400));
            let mut previous = Duration::ZERO;
            for _ in 0..3 {
                STOP.with(|stop| stop.set(Some((Stage::Renewed, 0))));
                let _ = member.sync_pass(&*network, PassKind::Background).await;
                assert!(STOP.with(std::cell::Cell::get).is_none());
                let deadline = member.renewal_retry().deadline().ok_or("no pause")?;
                let pause = deadline - tokio::time::Instant::now();
                assert!(pause > previous);
                previous = pause;
                tokio::time::advance(pause).await;
            }
            member.sync_pass(&*network, PassKind::Background).await?;
            assert!(!member.renewal_retry().failing());
            member.detach().await;
            admin.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn failed_renewals_back_off_across_wakes_but_manual_sync_tries_immediately()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let _clock = rocky_platform::entropy::simulation::seed(1047);
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            let member = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&admin, crate::Access::Full)),
            )
            .await?;
            let network = transport(&member).await?;
            hub.set_down("a", "b", true);
            rocky_platform::entropy::simulation::pass(Duration::from_secs(365 * 86400));
            let mut previous = Duration::ZERO;
            for _ in 0..3 {
                let before = hub.dials_to("a");
                assert!(
                    member
                        .sync_pass(&*network, PassKind::Background)
                        .await
                        .is_err()
                );
                let attempts = hub.dials_to("a");
                assert!(attempts > before);
                let deadline = member.retry_deadline().ok_or("no retry scheduled")?;
                let pause = deadline - tokio::time::Instant::now();
                assert!(pause > previous);
                previous = pause;
                for kind in [PassKind::Retry, PassKind::Background] {
                    assert!(member.sync_pass(&*network, kind).await.is_err());
                    assert_eq!(hub.dials_to("a"), attempts);
                    assert_eq!(member.retry_deadline(), Some(deadline));
                }
                tokio::time::advance(pause).await;
            }
            assert!(
                member
                    .sync_pass(&*network, PassKind::Background)
                    .await
                    .is_err()
            );
            let attempts = hub.dials_to("a");
            hub.set_down("a", "b", false);
            assert!(!member.renewal_retry().ready());
            member.sync_once().await?;
            assert!(hub.dials_to("a") > attempts);
            assert!(member.replica.device_credential_valid().await);
            assert!(member.renewal_retry().deadline().is_none());
            member.detach().await;
            admin.detach().await;
            Ok(())
        }))
        .await
}
