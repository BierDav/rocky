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

#[tokio::test(start_paused = true)]
async fn an_import_that_keeps_moving_is_retried_soon_after_every_break() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let _random = rocky_platform::entropy::simulation::seed(43);
            let root = small_directory()?;
            let hub = Arc::new(Hub::seeded(43));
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
