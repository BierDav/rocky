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
