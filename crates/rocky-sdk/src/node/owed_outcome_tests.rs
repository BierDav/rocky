use super::*;
use crate::database::{Hosted, Install};
use crate::{Configuration, Database, SyncMode, schema::Schema};
use rocky_credentials::testing::MemoryKeys;

const SCHEMA: &str = r#"{"application":"owed_outcomes","version":1,"format":10,"tables":[
 {"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true}],"primary_key":["key"]},
 {"name":"notes","class":"replayed","columns":[{"name":"key","type":"text","not_null":true}],"primary_key":["key"]}]}"#;
const OUTLASTS_A_LOADED_CI_HOST: std::time::Duration = std::time::Duration::from_secs(60);

async fn owner(directory: &std::path::Path) -> Result<Hosted, Failure> {
    let key = Arc::new(crate::RootKey::generate());
    let identity: Arc<dyn crate::IdentityProvider> = Arc::new(key.identity());
    let configuration = Configuration::new(directory, &Schema::parse(SCHEMA)?)?
        .secrets(Arc::new(MemoryKeys::default()))
        .sync(SyncMode::Manual)
        .identity(identity.clone());
    Database::host(
        &configuration,
        Install::create(key, identity),
        Arc::default(),
    )
    .await
}

async fn until(mut done: impl AsyncFnMut() -> Result<bool, Failure>) -> Result<(), Failure> {
    tokio::time::timeout(OUTLASTS_A_LOADED_CI_HOST, async {
        while !done().await? {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Ok::<(), Failure>(())
    })
    .await
    .map_err(|_| "the node never reached the awaited state")?
}

#[tokio::test(start_paused = true)]
async fn background_maintenance_signs_an_owed_outcome_after_its_gate_clears_without_a_settle()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hosted = owner(&root.path().join("owner")).await?;
            let node = hosted.node.upgrade().ok_or("the hosted node stopped")?;
            node.replica.withhold_outcome_signatures(true).await;
            let passes = node.replica.maintenance_passes().await;
            hosted
                .database
                .write(async |tx| {
                    tx.execute("INSERT INTO items(key) VALUES('shared')", vec![])
                        .await?;
                    tx.execute("INSERT INTO notes(key) VALUES('shared')", vec![])
                        .await?;
                    Ok::<(), crate::Error>(())
                })
                .await?;
            until(async || Ok(node.replica.maintenance_passes().await > passes)).await?;
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            assert!(
                node.replica.owes_outcomes().await?,
                "the withheld signature leaves the transaction's record owed through maintenance"
            );
            node.replica.withhold_outcome_signatures(false).await;
            until(async || Ok(!node.replica.owes_outcomes().await?))
                .await
                .map_err(|_| "background maintenance never signed the owed record")?;
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn a_failing_owed_outcome_settle_backs_off_instead_of_retrying_every_second()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hosted = owner(&root.path().join("owner")).await?;
            let node = hosted.node.upgrade().ok_or("the hosted node stopped")?;
            node.replica.withhold_outcome_signatures(true).await;
            node.replica.fail_outcome_settles(true).await;
            let passes = node.replica.maintenance_passes().await;
            hosted
                .database
                .write(async |tx| {
                    tx.execute("INSERT INTO items(key) VALUES('shared')", vec![])
                        .await?;
                    tx.execute("INSERT INTO notes(key) VALUES('shared')", vec![])
                        .await?;
                    Ok::<(), crate::Error>(())
                })
                .await?;
            until(async || Ok(node.replica.maintenance_passes().await > passes)).await?;
            let failing_since = node.replica.maintenance_passes().await;
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            let retries = node.replica.maintenance_passes().await - failing_since;
            assert!(
                retries <= 6,
                "a settle that keeps failing backs off from one second instead of retrying every second: {retries} retries in 30 s"
            );
            node.replica.fail_outcome_settles(false).await;
            node.replica.withhold_outcome_signatures(false).await;
            until(async || Ok(!node.replica.owes_outcomes().await?))
                .await
                .map_err(|_| "maintenance never recovered from the failing settle")?;
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn a_burst_of_writes_does_not_stretch_the_owed_outcome_backoff() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hosted = owner(&root.path().join("owner")).await?;
            let node = hosted.node.upgrade().ok_or("the hosted node stopped")?;
            node.replica.withhold_outcome_signatures(true).await;
            for index in 0..50 {
                hosted
                    .database
                    .write(async |tx| {
                        tx.execute(
                            "INSERT INTO items(key) VALUES(?)",
                            vec![rocky_core::SqlValue::Text(format!("burst {index}"))],
                        )
                        .await?;
                        tx.execute(
                            "INSERT INTO notes(key) VALUES(?)",
                            vec![rocky_core::SqlValue::Text(format!("burst {index}"))],
                        )
                        .await?;
                        Ok::<(), crate::Error>(())
                    })
                    .await?;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            assert!(node.replica.owes_outcomes().await?);
            node.replica.withhold_outcome_signatures(false).await;
            let released = tokio::time::Instant::now();
            until(async || Ok(!node.replica.owes_outcomes().await?)).await?;
            let waited = released.elapsed();
            assert!(
                waited <= std::time::Duration::from_secs(20),
                "passes the writes start do not count as owed-outcome retries: waited {waited:?}"
            );
            Ok(())
        })
        .await
}

#[tokio::test(start_paused = true)]
async fn passes_that_find_a_commit_not_yet_durable_do_not_stretch_the_owed_outcome_backoff()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hosted = owner(&root.path().join("owner")).await?;
            let node = hosted.node.upgrade().ok_or("the hosted node stopped")?;
            node.replica.withhold_outcome_signatures(true).await;
            for index in 0..8 {
                node.replica.postpone_maintenance(true).await;
                hosted
                    .database
                    .write(async |tx| {
                        tx.execute(
                            "INSERT INTO items(key) VALUES(?)",
                            vec![rocky_core::SqlValue::Text(format!("overlap {index}"))],
                        )
                        .await?;
                        tx.execute(
                            "INSERT INTO notes(key) VALUES(?)",
                            vec![rocky_core::SqlValue::Text(format!("overlap {index}"))],
                        )
                        .await?;
                        Ok::<(), crate::Error>(())
                    })
                    .await?;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                node.replica.postpone_maintenance(false).await;
                tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            }
            assert!(node.replica.owes_outcomes().await?);
            node.replica.withhold_outcome_signatures(false).await;
            let released = tokio::time::Instant::now();
            until(async || Ok(!node.replica.owes_outcomes().await?)).await?;
            let waited = released.elapsed();
            assert!(
                waited <= std::time::Duration::from_secs(20),
                "a pass that finds a commit not yet durable keeps the owed-outcome deadline: waited {waited:?}"
            );
            Ok(())
        })
        .await
}
