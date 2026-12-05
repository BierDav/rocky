use super::*;

fn near_limit(alerts: &[crate::Alert]) -> bool {
    alerts
        .iter()
        .any(|alert| matches!(alert.kind, crate::AlertKind::HistoryNearLimit { .. }))
}

async fn limit_to_three_quarters_full(node: &Node) -> Result<(), Failure> {
    let usage = node.replica.retention_usage().await?;
    let limits = node.replica.retention_limits().await;
    node.replica
        .set_retention_limits(rocky_secure::RetentionLimits {
            hard_bytes: usize::try_from(usage.budgeted_bytes * 4 / 3)?,
            ..limits
        })
        .await?;
    Ok(())
}

#[tokio::test]
async fn a_member_near_its_history_limit_alerts_and_refuses_writes_until_a_checkpoint_prunes_it()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            admin.follow_main().await?;
            let member = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&admin, crate::Access::Full)),
            )
            .await?;
            let transport = change_driven::transport(&member).await?;
            for handle in 1..=8 {
                add(&admin, handle).await?;
                add(&member, 100 + handle).await?;
            }
            member.sync(&*transport).await?;
            assert!(!near_limit(&member.observed_status().await?.alerts));

            limit_to_three_quarters_full(&member).await?;
            limit_to_three_quarters_full(&admin).await?;
            let raised = member.observed_status().await?;
            let hard_bytes = member.replica.retention_usage().await?.hard_bytes;
            assert!(
                raised.alerts.iter().any(|alert| alert.kind
                    == crate::AlertKind::HistoryNearLimit { hard_bytes }
                    && alert.since.is_some()),
                "{:?}",
                raised.alerts
            );
            assert!(
                near_limit(&member.health_report().await?.alerts),
                "the member's health report carries the alert to admin devices"
            );
            assert!(
                !near_limit(&admin.observed_status().await?.alerts),
                "an admin device publishes checkpoints itself and raises no history alert"
            );
            admin
                .replica
                .set_retention_limits(rocky_secure::RetentionLimits::default())
                .await?;

            let mut refused = None;
            for handle in 200..=255 {
                if let Err(error) = add(&member, handle).await {
                    refused = Some(crate::Error::from_failure(&error));
                    break;
                }
            }
            let refused = refused.ok_or("the member wrote past its history limit")?;
            assert_eq!(refused.kind(), &crate::ErrorKind::HistoryFull, "{refused}");
            assert!(!refused.retryable(), "{refused}");
            assert!(near_limit(&member.observed_status().await?.alerts));

            let prune_all = crate::RetentionPolicy {
                copies: 1,
                window: 0,
                ..Default::default()
            };
            for scope in member.app_scopes() {
                member
                    .replica
                    .set_retention_policy(scope, prune_all.clone())
                    .await?;
            }
            member.sync(&*transport).await?;
            admin.seal_for_members().await?;
            member.sync(&*transport).await?;
            member.replica.compact(member.domain().scope, 0).await?;
            let usage = member.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 < usage.hard_bytes,
                "the admin's checkpoint prunes the member's history below half: {usage:?}"
            );
            assert!(!near_limit(&member.observed_status().await?.alerts));
            add(&member, 99).await?;
            admin.detach().await;
            member.detach().await;
            Ok(())
        })
        .await
}

const FIRST_WRITES: i64 = 64;

async fn write_then_halve_the_budget(node: &Node) -> Result<u64, Failure> {
    let one_copy_and_a_short_window = crate::RetentionPolicy {
        copies: 1,
        window: 16,
        ..Default::default()
    };
    for scope in node.app_scopes() {
        node.replica
            .set_retention_policy(scope, one_copy_and_a_short_window.clone())
            .await?;
    }
    for key in 0..FIRST_WRITES {
        add_numbered(node, key).await?;
    }
    let hard_bytes = node.replica.retention_usage().await?.budgeted_bytes * 2;
    let limits = node.replica.retention_limits().await;
    node.replica
        .set_retention_limits(rocky_secure::RetentionLimits {
            hard_bytes: usize::try_from(hard_bytes)?,
            ..limits
        })
        .await?;
    Ok(hard_bytes)
}

#[tokio::test]
async fn the_only_device_of_a_database_keeps_writing_past_its_history_limit() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let only = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            only.follow_main().await?;
            assert!(only.only_device().await?);
            let hard_bytes = write_then_halve_the_budget(&only).await?;
            let mut key = FIRST_WRITES;
            let mut written_bytes = 0;
            while written_bytes <= hard_bytes {
                let before = only.replica.retention_usage().await?.budgeted_bytes;
                add_numbered(&only, key).await?;
                let after = only.replica.retention_usage().await?.budgeted_bytes;
                written_bytes += after.saturating_sub(before);
                only.recover_locally().await?;
                key += 1;
            }
            let usage = only.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 <= usage.hard_bytes,
                "relief keeps the history below half its limit: {usage:?}"
            );
            assert_eq!(
                read_rows(&only, "SELECT count(*) FROM items").await?,
                [[SqlValue::Integer(key)]]
            );
            only.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_admin_with_a_member_keeps_history_the_member_lacks_until_it_holds_it()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            admin.follow_main().await?;
            let member = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&admin, crate::Access::Full)),
            )
            .await?;
            let transport = change_driven::transport(&member).await?;
            member.sync(&*transport).await?;
            assert!(!admin.only_device().await?);
            assert!(!member.only_device().await?);
            write_then_halve_the_budget(&admin).await?;
            let mut key = FIRST_WRITES;
            let refused = loop {
                match add_numbered(&admin, key).await {
                    Ok(()) => admin.recover_locally().await?,
                    Err(error) => break crate::Error::from_failure(&error),
                };
                key += 1;
                assert!(key < 4 * FIRST_WRITES, "the admin wrote past its limit");
            };
            assert_eq!(refused.kind(), &crate::ErrorKind::HistoryFull, "{refused}");

            member.sync(&*transport).await?;
            member.sync(&*transport).await?;
            admin.seal_for_members().await?;
            let usage = admin.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 <= usage.hard_bytes,
                "the member's copy releases the admin's history: {usage:?}"
            );
            add_numbered(&admin, key).await?;
            member.sync(&*transport).await?;
            assert_eq!(
                read_rows(&member, "SELECT count(*) FROM items").await?,
                [[SqlValue::Integer(key + 1)]]
            );
            admin.detach().await;
            member.detach().await;
            Ok(())
        })
        .await
}
