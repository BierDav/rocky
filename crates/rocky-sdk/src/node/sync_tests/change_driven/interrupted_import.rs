use super::super::listing::joined;
use super::super::started_import::compact_and_prune;
use super::*;

const ROWS: u8 = 60;
const TITLE: usize = 60_000;
const BEFORE_EACH_BREAK: usize = 450_000;
const BREAKS: usize = 4;

async fn add_long(node: &Node, handle: u8) -> Result<(), Failure> {
    let sql = node.sql_session(SqlOptions::default()).await?;
    sql.run("BEGIN", Vec::new()).await?;
    sql.run(
        "INSERT INTO items(key,title) VALUES(?,?)",
        vec![
            SqlValue::Text(handle.to_string()),
            SqlValue::Text("x".repeat(TITLE)),
        ],
    )
    .await?;
    sql.commit(commitment("rocky.sdk.mutation.v1", &[handle; 32]))
        .await?;
    Ok(())
}

struct Importing {
    _root: crate::test_directory::Directory,
    hub: Arc<Hub>,
    owner: Arc<Node>,
    device: Arc<Node>,
    scope: ResourceScope,
}
impl Importing {
    async fn ready(seed: u64) -> Result<Self, Failure> {
        let root = small_directory()?;
        let hub = Arc::new(Hub::seeded(seed));
        let owner = enrolled(&root.path().join("owner"), &hub, "owner", None).await?;
        let scope = owner.app_scopes()[0];
        owner.follow_main().await?;
        let device = enrolled(
            &root.path().join("device"),
            &hub,
            "device",
            Some((&owner, crate::Access::Full)),
        )
        .await?;
        for handle in 0..ROWS {
            add_long(&owner, handle).await?;
        }
        owner.seal_followed(owner.domain().scope).await?;
        compact_and_prune(&owner, scope).await?;
        joined(&device, &owner).await?;
        assert_eq!(
            device.replica.followed_tip().await,
            owner.replica.followed_tip().await,
            "a tip learned during the import would clear every wait once"
        );
        targets(&device, std::slice::from_ref(&owner)).await?;
        Ok(Self {
            _root: root,
            hub,
            owner,
            device,
            scope,
        })
    }
}

fn retry_at(device: &Node, peer: PublicKey) -> Option<tokio::time::Instant> {
    device.retries.lock().unwrap().get(&peer)?.retry.deadline()
}

async fn a_millisecond_passes() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(1)).await;
}

async fn while_time_passes<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    loop {
        tokio::select! {
            biased;
            result = &mut future => return result,
            () = a_millisecond_passes() => {}
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_import_that_keeps_moving_is_retried_soon_after_every_break() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let _random = rocky_platform::entropy::simulation::seed(43);
            let Importing {
                _root,
                hub,
                owner,
                device,
                scope,
            } = Importing::ready(43).await?;
            live_links::relink(&device, &hub, "device", true).await?;
            let peer = owner.replica.node_key();
            let written = hub.written();
            let mut imports = device.replica.observe_imports().await;

            start(&owner, true).await?;
            let mut before = *written.borrow();
            start(&device, true).await?;
            for broken in 1..=BREAKS {
                imports.borrow_and_update();
                until(|| *written.borrow() >= before + BEFORE_EACH_BREAK).await;
                hub.set_down("device", "owner", true);
                let service = device.current().ok_or("service")?;
                until(|| !service.live.registered(peer)).await;
                settled(&device).await;
                assert!(
                    imports.has_changed()?,
                    "attempt {broken} stored pages before its link broke"
                );
                assert!(
                    device.replica.rebootstrap_progress(scope).await?.is_some(),
                    "break {broken} interrupts the same import"
                );
                let wait = {
                    let retries = device.retries.lock().unwrap();
                    let state = retries.get(&peer).ok_or("retry state")?;
                    assert!(state.pending.pending());
                    state
                        .retry
                        .deadline()
                        .ok_or("no retry after an interrupted import")?
                        .saturating_duration_since(tokio::time::Instant::now())
                };
                assert!(
                    wait <= Duration::from_secs(1),
                    "import progress keeps the retry after break {broken} short: {wait:?}"
                );
                before = *written.borrow();
                hub.set_down("device", "owner", false);
                tokio::time::advance(wait).await;
            }
            let every_row = vec![vec![SqlValue::Integer(ROWS.into())]];
            while super::super::listing::count(&device, "items").await? != every_row {
                tokio::task::yield_now().await;
            }
            for node in [&owner, &device] {
                node.detach().await;
            }
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn two_breaks_in_one_requested_pass_keep_the_retry_short() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let _random = rocky_platform::entropy::simulation::seed(44);
            let Importing {
                _root,
                hub,
                owner,
                device,
                ..
            } = Importing::ready(44).await?;
            live_links::relink(&device, &hub, "device", true).await?;
            start(&owner, true).await?;
            hub.set_down("device", "owner", true);
            start(&device, true).await?;
            settled(&device).await;
            hub.set_down("device", "owner", false);
            let written = hub.written();
            let imports = device.replica.observe_imports().await;
            let transport = transport(&device).await?;
            let breaks = async {
                for broken in 1..=2 {
                    let before = *written.borrow();
                    until(|| *written.borrow() >= before + BEFORE_EACH_BREAK).await;
                    if broken == 2 {
                        hub.set_down("device", "owner", true);
                    } else {
                        hub.sever_links("device");
                    }
                }
            };
            let (_, ()) = tokio::join!(device.sync(&*transport), breaks);
            settled(&device).await;
            assert!(imports.has_changed()?);
            let wait = retry_at(&device, owner.replica.node_key())
                .ok_or("no retry after an interrupted import")?
                .saturating_duration_since(tokio::time::Instant::now());
            assert!(
                wait <= Duration::from_secs(1),
                "two breaks in one requested pass keep the retry short: {wait:?}"
            );
            for node in [&owner, &device] {
                node.detach().await;
            }
            Ok(())
        }))
        .await
}

async fn an_import_from_another_peer_leaves_the_wait_after(breaks: usize) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let _random = rocky_platform::entropy::simulation::seed(45);
            let Importing {
                _root: root,
                hub,
                owner,
                device,
                scope,
            } = Importing::ready(45).await?;
            let other = enrolled(
                &root.path().join("other"),
                &hub,
                "other",
                Some((&owner, crate::Access::Full)),
            )
            .await?;
            joined(&other, &owner).await?;
            targets(&device, std::slice::from_ref(&other)).await?;
            targets(&other, std::slice::from_ref(&device)).await?;
            let (peer, recipient) = (other.replica.node_key(), device.replica.node_key());
            let blocking = other.syncing.lock().await;
            for node in [&owner, &device, &other] {
                node.start_in(crate::SyncMode::Live);
            }
            {
                let mut state = device.peer_retry(peer);
                state.repair_all();
                for _ in 0..3 {
                    state.link_retry.failed();
                }
                state.link_retry.wake();
                device.retries.lock().unwrap().insert(peer, state);
            }
            hub.set_down("device", "other", true);
            hub.set_distance("device", "owner", Duration::from_millis(1), None);
            let imports = device.replica.observe_imports().await;
            let transport = transport(&device).await?;
            let service = device.current().ok_or("service")?;
            let mut pass = Box::pin(device.sync(&*transport));
            while !imports.has_changed()? {
                tokio::select! {
                    biased;
                    _ = &mut pass => return Err("the pass ended before the import moved".into()),
                    () = a_millisecond_passes() => {}
                }
            }
            let newer_links = async {
                hub.set_down("device", "other", false);
                for _ in 0..breaks {
                    reconnect::dial_again(&other, recipient).await?;
                    until(|| service.live.registered(peer)).await;
                    hub.sever_links("other");
                    until(|| {
                        !service.live.registered(peer)
                            && other
                                .current()
                                .is_some_and(|other| !other.live.registered(recipient))
                    })
                    .await;
                }
                hub.set_down("device", "other", true);
                assert!(device.replica.rebootstrap_progress(scope).await?.is_some());
                Ok::<_, Failure>(retry_at(&device, peer))
            };
            let waiting = tokio::select! {
                biased;
                _ = &mut pass => return Err("the pass ended before the newer links broke".into()),
                waiting = newer_links => waiting?,
            };
            let now = tokio::time::Instant::now();
            assert!(
                waiting > Some(now + Duration::from_secs(2)),
                "earlier failures make the newer break wait: {:?}",
                waiting.map(|retry| retry.saturating_duration_since(now))
            );
            while_time_passes(pass).await?;
            assert_eq!(
                retry_at(&device, peer),
                waiting,
                "an import from the owner shortens the wait for a peer that sent nothing"
            );
            for node in [&owner, &device, &other] {
                node.start_in(crate::SyncMode::Manual);
            }
            drop(blocking);
            for node in [&owner, &device, &other] {
                while_time_passes(node.detach()).await;
            }
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn an_import_from_another_peer_leaves_the_wait_after_one_break() -> Result<(), Failure> {
    an_import_from_another_peer_leaves_the_wait_after(1).await
}

#[tokio::test(start_paused = true)]
async fn an_import_from_another_peer_leaves_the_wait_after_three_breaks() -> Result<(), Failure> {
    an_import_from_another_peer_leaves_the_wait_after(3).await
}
