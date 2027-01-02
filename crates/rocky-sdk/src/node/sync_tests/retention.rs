use super::*;

fn near_limit(alerts: &[crate::Alert]) -> bool {
    alerts
        .iter()
        .any(|alert| matches!(alert.kind, crate::AlertKind::HistoryNearLimit { .. }))
}

pub(super) async fn limit_to_three_quarters_full(node: &Node) -> Result<(), Failure> {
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
async fn a_full_member_alerts_and_refuses_writes_until_an_admins_seal_lets_it_prune()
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
                near_limit(&admin.observed_status().await?.alerts),
                "an admin device seals on its own only in contact with others"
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
            admin.seal_for_members(tips::SealMode::AllowEmpty).await?;
            member.sync(&*transport).await?;
            member.recover_locally().await?;
            let usage = member.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 < usage.hard_bytes,
                "the admin's seal lets the member prune its history below half: {usage:?}"
            );
            assert!(!near_limit(&member.observed_status().await?.alerts));
            add(&member, 99).await?;
            admin.detach().await;
            member.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_admin_warns_only_locally_that_its_writes_await_confirmation() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            admin.follow_main().await?;
            let full = Some((&admin, crate::Access::Full));
            let member = enrolled(&root.path().join("b"), &hub, "b", full).await?;
            let transport = change_driven::transport(&member).await?;
            for handle in 1..=8 {
                add(&admin, handle).await?;
            }
            member.sync(&*transport).await?;
            admin.seal_for_members(tips::SealMode::AllowEmpty).await?;
            limit_to_three_quarters_full(&admin).await?;
            let waits_for = |alerts: &[crate::Alert]| {
                alerts.iter().find_map(|alert| match &alert.kind {
                    crate::AlertKind::WritesAwaitConfirmation { nodes } => Some(nodes.clone()),
                    _ => None,
                })
            };
            let shown = waits_for(&admin.observed_status().await?.alerts);
            let nodes = shown.ok_or("the admin shows no warning")?;
            let named: Vec<_> = nodes.iter().map(|(node, _)| node.key()).collect();
            assert_eq!(named, [member.replica.node_key()]);
            assert_eq!(waits_for(&admin.health_report().await?.alerts), None);
            admin.detach().await;
            member.detach().await;
            Ok(())
        })
        .await
}

pub(super) async fn retain_by_default(node: &Node) -> Result<(), Failure> {
    let settings = node.settings_snapshot().await;
    crate::database::retain(&node.replica, &settings, &node.domain()).await
}

#[tokio::test]
async fn members_keep_writing_past_their_history_limit_while_an_admin_seals() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            admin.follow_main().await?;
            let full = || Some((&admin, crate::Access::Full));
            let first = enrolled(&root.path().join("b"), &hub, "b", full()).await?;
            let second = enrolled(&root.path().join("c"), &hub, "c", full()).await?;
            let members = [&first, &second];
            for node in [&admin, &first, &second] {
                retain_by_default(node).await?;
            }
            const ROUNDS: i64 = 12;
            const ROUND_WRITES: i64 = 12;
            let mut key = 0;
            let mut hard_bytes = None;
            let mut written_bytes = 0;
            for _ in 0..ROUNDS {
                for member in members {
                    let before = member.replica.retention_usage().await?.budgeted_bytes;
                    for _ in 0..ROUND_WRITES {
                        add_numbered(member, key).await?;
                        key += 1;
                    }
                    let after = member.replica.retention_usage().await?.budgeted_bytes;
                    written_bytes += after - before;
                    let hard_bytes = match hard_bytes {
                        Some(hard_bytes) => hard_bytes,
                        None => *hard_bytes.insert((after - before) * 8),
                    };
                    let limits = member.replica.retention_limits().await;
                    member
                        .replica
                        .set_retention_limits(rocky_secure::RetentionLimits {
                            hard_bytes: usize::try_from(hard_bytes)?,
                            ..limits
                        })
                        .await?;
                    member
                        .sync(&*change_driven::transport(member).await?)
                        .await?;
                }
                admin.seal_for_members(tips::SealMode::AllowEmpty).await?;
                for member in members {
                    member
                        .sync(&*change_driven::transport(member).await?)
                        .await?;
                    member.recover_locally().await?;
                    let usage = member.replica.retention_usage().await?;
                    assert!(
                        usage.budgeted_bytes * 2 < usage.hard_bytes,
                        "relief keeps a member below half its limit: {usage:?}"
                    );
                }
            }
            let hard_bytes = hard_bytes.ok_or("the members wrote")?;
            assert!(
                written_bytes > 2 * hard_bytes,
                "the members wrote {written_bytes} bytes against a limit of {hard_bytes}"
            );
            admin
                .sync(&*change_driven::transport(&admin).await?)
                .await?;
            let every_row = "SELECT key,title FROM items ORDER BY key";
            let expected = read_rows(&admin, every_row).await?;
            assert_eq!(expected.len(), usize::try_from(key)?);
            for member in members {
                assert_eq!(read_rows(member, every_row).await?, expected);
                assert!(!near_limit(&member.observed_status().await?.alerts));
            }
            for node in [&admin, &first, &second] {
                node.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_write_at_the_history_limit_waits_only_while_a_sync_could_shrink_it()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let only = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            only.follow_main().await?;
            write_then_cap_history(&only, |written| written).await?;
            only.yield_to_history_relief().await?;

            only.sync_state.send_replace(SyncActivityState::Syncing);
            let waiting = only.yield_to_history_relief();
            tokio::pin!(waiting);
            tokio::select! {
                biased;
                yielded = &mut waiting => return Err(format!("the write did not wait: {yielded:?}").into()),
                looked = async {
                    for _ in 0..32 {
                        only.replica.retention_usage().await?;
                    }
                    Ok::<_, Failure>(())
                } => looked?,
            }
            only.sync_state.send_replace(SyncActivityState::Idle);
            waiting.await?;

            only.sync_state.send_replace(SyncActivityState::Syncing);
            let waiting = only.yield_to_history_relief();
            tokio::pin!(waiting);
            assert!(
                futures_util::poll!(&mut waiting).is_pending(),
                "a history at its limit pauses the write"
            );
            cap_history(&only, |written| written * 2).await?;
            tokio::time::pause();
            let shrunk = tokio::time::Instant::now();
            waiting.await?;
            assert!(
                shrunk.elapsed() < crate::TRANSACTION_TIMEOUT / 2,
                "a write resumes once the history shrinks, though the sync goes on"
            );
            tokio::time::resume();

            cap_history(&only, |written| written).await?;
            let writer = only.sql_session(SqlOptions::default()).await?;
            writer.run("BEGIN", Vec::new()).await?;
            let waiting = only.yield_to_history_relief();
            tokio::pin!(waiting);
            assert!(futures_util::poll!(&mut waiting).is_pending());
            only.sync_state.send_replace(SyncActivityState::Idle);
            assert!(
                futures_util::poll!(&mut waiting).is_ready(),
                "the end of a sync frees a write even while another one holds the replica"
            );
            writer.run("ROLLBACK", Vec::new()).await?;
            only.detach().await;
            Ok(())
        })
        .await
}

const FIRST_WRITES: i64 = 64;

async fn write_then_cap_history(node: &Node, cap: impl FnOnce(u64) -> u64) -> Result<u64, Failure> {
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
    cap_history(node, cap).await
}

pub(super) async fn cap_history(node: &Node, cap: impl FnOnce(u64) -> u64) -> Result<u64, Failure> {
    let hard_bytes = cap(node.replica.retention_usage().await?.budgeted_bytes);
    let limits = node.replica.retention_limits().await;
    node.replica
        .set_retention_limits(rocky_secure::RetentionLimits {
            hard_bytes: usize::try_from(hard_bytes)?,
            ..limits
        })
        .await?;
    Ok(hard_bytes)
}

async fn write_more_than_the_limit_recovering_after_each(
    node: &Node,
    first: i64,
    hard_bytes: u64,
) -> Result<i64, Failure> {
    let mut key = first;
    let mut written_bytes = 0;
    while written_bytes <= hard_bytes {
        let before = node.replica.retention_usage().await?.budgeted_bytes;
        add_numbered(node, key).await?;
        let after = node.replica.retention_usage().await?.budgeted_bytes;
        written_bytes += after.saturating_sub(before);
        node.recover_locally().await?;
        key += 1;
    }
    Ok(key)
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
            assert!(only.only_device().await?.is_some());
            let hard_bytes = write_then_cap_history(&only, |budgeted| budgeted * 2).await?;
            let key =
                write_more_than_the_limit_recovering_after_each(&only, FIRST_WRITES, hard_bytes)
                    .await?;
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
async fn the_only_device_relieves_a_full_history_of_fewer_operations_than_its_retention_window()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let only = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            only.follow_main().await?;
            retain_by_default(&only).await?;
            let mut window = usize::MAX;
            for scope in only.app_scopes() {
                let policy = only
                    .replica
                    .retention_policy(scope)
                    .await?
                    .ok_or("every table has the default retention policy")?;
                window = window.min(policy.window);
            }
            let first_writes = FIRST_WRITES / 2;
            for key in 0..first_writes {
                add_numbered(&only, key).await?;
            }
            let hard_bytes = cap_history(&only, |budgeted| budgeted * 2).await?;
            let key =
                write_more_than_the_limit_recovering_after_each(&only, first_writes, hard_bytes)
                    .await?;
            assert!(
                usize::try_from(key)? < window,
                "the history filled before the table held a window of {window} operations"
            );
            let usage = only.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 <= usage.hard_bytes,
                "relief prunes inside the window: {usage:?}"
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
            assert!(admin.only_device().await?.is_none());
            assert!(member.only_device().await?.is_none());
            write_then_cap_history(&admin, |budgeted| budgeted * 2).await?;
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
            admin.seal_for_members(tips::SealMode::AllowEmpty).await?;
            let usage = admin.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 > usage.hard_bytes,
                "the member hasn't followed the seal yet: {usage:?}"
            );
            member.sync(&*transport).await?;
            member.sync(&*transport).await?;
            admin.seal_for_members(tips::SealMode::AllowEmpty).await?;
            let usage = admin.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 <= usage.hard_bytes,
                "the member's confirmation releases the admin's history: {usage:?}"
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

fn kept_at_least_half(usage: rocky_secure::RetentionUsage) -> bool {
    usage.budgeted_bytes * 2 >= usage.hard_bytes
}

#[tokio::test]
async fn an_invitation_redeemed_before_the_joiner_syncs_keeps_the_copies_rule()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            admin.follow_main().await?;
            assert!(admin.only_device().await?.is_some());
            let joiner = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&admin, crate::Access::Full)),
            )
            .await?;
            assert!(
                admin.only_device().await?.is_none(),
                "a redeemed invitation admits a device the admin has not synced with"
            );
            write_then_cap_history(&admin, |budgeted| budgeted * 2).await?;
            admin.recover_locally().await?;
            let usage = admin.replica.retention_usage().await?;
            assert!(
                kept_at_least_half(usage),
                "the admin keeps the history its joiner lacks: {usage:?}"
            );
            let transport = change_driven::transport(&joiner).await?;
            joiner.sync(&*transport).await?;
            joiner.sync(&*transport).await?;
            assert_eq!(
                read_rows(&joiner, "SELECT count(*) FROM items").await?,
                [[SqlValue::Integer(FIRST_WRITES)]]
            );
            admin.detach().await;
            joiner.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn revoking_the_only_invitee_lets_the_admin_relieve_its_history_alone_again()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            admin.follow_main().await?;
            let invitee = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&admin, crate::Access::Full)),
            )
            .await?;
            assert!(admin.only_device().await?.is_none());
            let identity = invitee.settings.lock().await.identity;
            invitee.detach().await;
            admin
                .revoke(crate::enrollment::Revoke::Identity(identity))
                .await?;
            assert!(
                admin.only_device().await?.is_some(),
                "a revoked invitee's redemption holds no copy the admin waits for"
            );
            admin.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_admin_is_alone_again_once_the_last_other_person_is_removed() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            admin.follow_main().await?;
            let invited = Some((&admin, crate::Access::Full));
            let member = enrolled(&root.path().join("b"), &hub, "b", invited).await?;
            listing::joined(&member, &admin).await?;
            change_driven::targets(&member, std::slice::from_ref(&admin)).await?;
            member.sync_once().await?;
            let listed = admin.membership().await?;
            let device = member.replica.node_key();
            assert!(listed.all().any(|(_, linked)| linked.node == device));
            assert!(admin.only_device().await?.is_none());
            let person = member.settings.lock().await.identity;
            member.detach().await;
            admin
                .revoke(crate::enrollment::Revoke::Identity(person))
                .await?;
            assert!(admin.only_device().await?.is_some());
            admin.detach().await;
            Ok(())
        })
        .await
}

async fn edit_open_invitations(
    node: &Node,
    edit: impl Fn(&mut serde_json::Value) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let key = crate::invitation::AUTHORITY_INVITATIONS_KEY;
    let (bytes, _) = node
        .replica
        .get_authority_state(key)
        .await?
        .ok_or("no invitation book")?;
    let mut book: serde_json::Value = serde_json::from_slice(&bytes)?;
    for pending in book["open"]
        .as_object_mut()
        .ok_or("open invitations")?
        .values_mut()
    {
        edit(pending)?;
    }
    node.replica
        .put_authority_state(key, &serde_json::to_vec(&book)?, crate::enrollment::now()?)
        .await?;
    Ok(())
}

#[tokio::test]
async fn an_invitation_expiring_before_its_redemption_records_the_joiner_leaves_the_admin_unclaimed()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            admin.follow_main().await?;
            let pause = Pause::new();
            *admin
                .redemption_hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner) =
                Some(super::invitations::RedemptionHook::Pause(pause.clone()));
            let joiner_root = root.path().join("b");
            let (joiner, claimed) = tokio::join!(
                enrolled(&joiner_root, &hub, "b", Some((&admin, crate::Access::Full))),
                async {
                    pause.reached.notified().await;
                    let expired = edit_open_invitations(&admin, |pending| {
                        pending["expires"] = 0.into();
                        Ok(())
                    })
                    .await;
                    let (claimed, ()) = tokio::join!(admin.only_device(), async {
                        pause.open.add_permits(1);
                    });
                    expired.and(claimed)
                }
            );
            let joiner = joiner?;
            assert!(
                claimed?.is_none(),
                "a redemption still recording its joiner keeps the admin from claiming to be alone"
            );
            assert!(admin.only_device().await?.is_none());
            admin.detach().await;
            joiner.detach().await;
            Ok(())
        })
        .await
}

const INTERRUPTED_REDEMPTION_SECONDS: u64 = 10;

async fn leave_an_unrecorded_redemption(node: &Node) -> Result<(), Failure> {
    node.invite(&crate::Invite::new(crate::Access::Full))
        .await?;
    let redeemer = (
        PrivateKey::new().public_key(),
        PrivateKey::new().public_key(),
    );
    let expires = crate::enrollment::now()? + INTERRUPTED_REDEMPTION_SECONDS;
    edit_open_invitations(node, |pending| {
        pending["redeemed"] = serde_json::to_value(redeemer)?;
        pending["expires"] = expires.into();
        Ok(())
    })
    .await
}

#[tokio::test]
async fn recovery_relieves_history_once_a_redemption_left_by_an_interrupted_enrollment_expires()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _wall_clock_follows_tokio_time = rocky_platform::entropy::simulation::seed(93);
            tokio::time::pause();
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let only = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            only.follow_main().await?;
            write_then_cap_history(&only, |budgeted| budgeted * 2).await?;
            leave_an_unrecorded_redemption(&only).await?;
            assert!(only.only_device().await?.is_none());
            let recovery = tokio::task::spawn_local(only.clone().drive_recovery());
            tokio::time::sleep(Duration::from_secs(INTERRUPTED_REDEMPTION_SECONDS + 5)).await;
            recovery.abort();
            let usage = only.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 < usage.hard_bytes,
                "recovery relieves the history once the interrupted redemption expires: {usage:?}"
            );
            only.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn recovery_waits_out_an_interrupted_redemption_for_relief_a_refused_write_requests_later()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _wall_clock_follows_tokio_time = rocky_platform::entropy::simulation::seed(94);
            tokio::time::pause();
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let only = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            only.follow_main().await?;
            let hard_bytes = write_then_cap_history(&only, |budgeted| budgeted * 5 / 2).await?;
            let written = only.replica.retention_usage().await?.budgeted_bytes;
            leave_an_unrecorded_redemption(&only).await?;
            let recovery = tokio::task::spawn_local(only.clone().drive_recovery());
            tokio::time::sleep(Duration::from_secs(2)).await;
            let past_the_remaining_budget = hard_bytes - written + written / 4;
            let large = "x".repeat(usize::try_from(past_the_remaining_budget)?);
            let refused = add_titled(&only, FIRST_WRITES, large)
                .await
                .err()
                .ok_or("a write past the remaining budget succeeded")?;
            assert_eq!(
                crate::Error::from_failure(&refused).kind(),
                &crate::ErrorKind::HistoryFull
            );
            assert!(only.replica.retention_usage().await?.relief_requested);
            tokio::time::sleep(Duration::from_secs(INTERRUPTED_REDEMPTION_SECONDS + 5)).await;
            recovery.abort();
            let usage = only.replica.retention_usage().await?;
            assert!(
                !usage.relief_requested,
                "recovery relieves the request once the interrupted redemption expires: {usage:?}"
            );
            only.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn recovery_waits_out_an_interrupted_redemption_for_relief_a_successful_write_makes_due()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _wall_clock_follows_tokio_time = rocky_platform::entropy::simulation::seed(95);
            tokio::time::pause();
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let only = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            only.follow_main().await?;
            write_then_cap_history(&only, |budgeted| budgeted * 5 / 2).await?;
            let written = only.replica.retention_usage().await?.budgeted_bytes;
            leave_an_unrecorded_redemption(&only).await?;
            let recovery = tokio::task::spawn_local(only.clone().drive_recovery());
            tokio::time::sleep(Duration::from_secs(2)).await;
            let past_half = "x".repeat(usize::try_from(written / 2)?);
            add_titled(&only, FIRST_WRITES, past_half).await?;
            let usage = only.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 >= usage.hard_bytes && !usage.relief_requested,
                "the write succeeds and takes the history past half: {usage:?}"
            );
            tokio::time::sleep(Duration::from_secs(INTERRUPTED_REDEMPTION_SECONDS + 5)).await;
            recovery.abort();
            let usage = only.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 < usage.hard_bytes,
                "recovery relieves the history once the interrupted redemption expires: {usage:?}"
            );
            only.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn recovery_keeps_working_while_a_redemption_is_in_flight() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let only = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            only.follow_main().await?;
            write_then_cap_history(&only, |budgeted| budgeted * 2).await?;
            tokio::time::pause();
            let redemption_in_flight = only.begin_redemption().await;
            let recovered = tokio::select! {
                recovered = only.recover_locally() => Some(recovered),
                () = tokio::time::sleep(Duration::from_secs(60)) => None,
            };
            assert!(
                recovered.is_some(),
                "a local recovery pass finishes without waiting for the redemption"
            );
            let usage = only.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 >= usage.hard_bytes,
                "the device claims no history relief while a redemption is in flight: {usage:?}"
            );
            drop(redemption_in_flight);
            only.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn recovery_relieves_history_once_a_redemption_holding_it_off_ends_without_admitting_anyone()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let only = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            only.follow_main().await?;
            write_then_cap_history(&only, |budgeted| budgeted * 2).await?;
            tokio::time::pause();
            let redemption_in_flight = only.begin_redemption().await;
            let recovery = tokio::task::spawn_local(only.clone().drive_recovery());
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(redemption_in_flight);
            tokio::time::sleep(Duration::from_secs(5)).await;
            recovery.abort();
            let usage = only.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 < usage.hard_bytes,
                "recovery relieves the history once the redemption ends: {usage:?}"
            );
            only.detach().await;
            Ok(())
        })
        .await
}

async fn link_another_device(
    node: &Node,
    identity: &dyn crate::IdentityProvider,
) -> Result<(), Failure> {
    let settings = node.settings_snapshot().await;
    let mut known = node.replica.revocations().await;
    known.link(
        settings
            .credentials
            .certificate()
            .ok_or("certificate")?
            .clone(),
    )?;
    let membership = known.membership()?;
    let chain = settings.identity_links().certify_member(
        identity,
        &PrivateKey::new(),
        membership.next_sequence(settings.identity)?,
        membership
            .head(settings.identity)
            .map(|head| head.certificate),
    )?;
    drop(settings);
    node.accept_link(chain.certificate().ok_or("certificate")?.clone())
        .await?;
    Ok(())
}

#[tokio::test]
async fn a_link_accepted_while_relief_waits_to_prune_keeps_the_copies_rule() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let key = crate::RootKey::generate();
            let only = owned(
                &root.path().join("a"),
                &hub,
                "a",
                &Schema::parse(SCHEMA)?,
                &key,
            )
            .await?;
            only.follow_main().await?;
            write_then_cap_history(&only, |budgeted| budgeted * 2).await?;
            let pause = Pause::new();
            *only
                .relief_pause
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(pause.clone());
            let (relieved, linked) = tokio::join!(only.recover_locally(), async {
                pause.reached.notified().await;
                let linked = link_another_device(&only, &key.identity()).await;
                pause.open.add_permits(1);
                linked
            });
            linked?;
            relieved?;
            assert!(only.only_device().await?.is_none());
            let usage = only.replica.retention_usage().await?;
            assert!(
                kept_at_least_half(usage),
                "a device linked before pruning resumed restores the copies rule: {usage:?}"
            );
            only.detach().await;
            Ok(())
        })
        .await
}

async fn add_titled(node: &Node, handle: i64, title: String) -> Result<(), Failure> {
    let sql = node.sql_session(SqlOptions::default()).await?;
    sql.run("BEGIN", Vec::new()).await?;
    sql.run(
        "INSERT INTO items(key,title) VALUES(?,?)",
        vec![SqlValue::Text(handle.to_string()), SqlValue::Text(title)],
    )
    .await?;
    sql.commit(commitment("rocky.sdk.mutation.v1", &handle.to_le_bytes()))
        .await?;
    Ok(())
}

#[tokio::test]
async fn the_only_device_relieves_history_for_a_write_refused_below_half_its_limit()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let only = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            only.follow_main().await?;
            let hard_bytes = write_then_cap_history(&only, |budgeted| budgeted * 5 / 2).await?;
            let written = only.replica.retention_usage().await?.budgeted_bytes;
            let pruned_to_its_window_at_most = written * 5 / 8;
            let large = hard_bytes - pruned_to_its_window_at_most - written / FIRST_WRITES as u64;
            let title = "x".repeat(usize::try_from(large)?);
            let refused = add_titled(&only, FIRST_WRITES, title.clone())
                .await
                .err()
                .ok_or("a write past the remaining budget succeeded")?;
            assert_eq!(
                crate::Error::from_failure(&refused).kind(),
                &crate::ErrorKind::HistoryFull
            );
            let usage = only.replica.retention_usage().await?;
            assert!(
                usage.budgeted_bytes * 2 < usage.hard_bytes && usage.relief_requested,
                "the refused write asks for relief below half the limit: {usage:?}"
            );
            only.recover_locally().await?;
            add_titled(&only, FIRST_WRITES, title).await?;
            assert_eq!(
                read_rows(&only, "SELECT count(*) FROM items").await?,
                [[SqlValue::Integer(FIRST_WRITES + 1)]]
            );
            only.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn sealing_a_tip_another_pass_already_sealed_leaves_its_successor_open() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let only = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            only.follow_main().await?;
            add_numbered(&only, 0).await?;
            let scope = only.domain().scope;
            let observed = only.replica.tip_observation(scope).await?;
            assert!(observed.operations_since_seal > 0);
            only.seal_followed(scope).await?;
            let successor = only.replica.followed_tip().await;
            assert_ne!(successor, observed.tip);
            only.seal_observed(scope, observed.tip, tips::SealMode::AllowEmpty)
                .await?;
            assert_eq!(only.replica.followed_tip().await, successor);
            assert!(
                only.replica
                    .tip_graph(scope)
                    .await?
                    .seal(successor)?
                    .is_none(),
                "a seal bound to a tip another pass sealed does not seal its successor"
            );
            only.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_seal_abandons_what_it_leaves_out_of_a_removed_device() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let schema = schema_with_notes()?;
            let a = enrolled_schema(&root.path().join("a"), &hub, "a", None, &schema).await?;
            let invited = Some((&a, crate::Access::Full));
            let b = enrolled_schema(&root.path().join("b"), &hub, "b", invited, &schema).await?;
            a.follow_main().await?;
            super::status::committed_frames(&b, "notes", "nobody has it").await?;
            for frame in super::status::committed_frames(&b, "items", "behind a gap").await? {
                a.replica.receive(frame).await?;
            }
            add_numbered(&a, 0).await?;
            let removed = b.settings.lock().await.identity;
            a.revoke(crate::enrollment::Revoke::Identity(removed))
                .await?;
            let scope = a.domain().scope;
            let graph = a.replica.tip_graph(scope).await?;
            let tip = a.replica.followed_tip().await;
            let seal = graph.parent_seal(tip)?.ok_or("no seal")?;
            let abandoned = &seal.statement.abandoned;
            assert_eq!(
                abandoned
                    .iter()
                    .map(|mark| mark.sequence)
                    .collect::<Vec<_>>(),
                [1]
            );
            assert!(
                seal.statement
                    .advances
                    .iter()
                    .all(|mark| mark.author != abandoned[0].author),
                "the seal covers nothing of the removed device"
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        })
        .await
}

pub(super) fn schema_with_notes() -> Result<Schema, Failure> {
    let mut schema: serde_json::Value = serde_json::from_str(SCHEMA)?;
    let mut notes = schema["tables"][0].clone();
    notes["name"] = "notes".into();
    schema["tables"]
        .as_array_mut()
        .ok_or("no tables")?
        .push(notes);
    Ok(Schema::parse(&schema.to_string())?)
}

type Gap = Vec<rocky_secure::EncryptedFrame>;

async fn admin_with_a_gap(
    root: &std::path::Path,
    hub: &Arc<Hub>,
) -> Result<(Arc<Node>, Gap), Failure> {
    let count = crate::RoutineSealing::DEFAULT_TRANSACTIONS.get();
    admin_with_writes_behind_a_gap(root, hub, count).await
}

pub(super) async fn admin_with_writes_behind_a_gap(
    root: &std::path::Path,
    hub: &Arc<Hub>,
    count: u64,
) -> Result<(Arc<Node>, Gap), Failure> {
    let schema = schema_with_notes()?;
    let admin = enrolled_schema(&root.join("a"), hub, "a", None, &schema).await?;
    admin.follow_main().await?;
    let invited = Some((&admin, crate::Access::Full));
    let member = enrolled_schema(&root.join("b"), hub, "b", invited, &schema).await?;
    member.detach().await;
    let missing = super::status::committed_frames(&member, "notes", "missing").await?;
    for index in 0..count {
        for frame in super::status::committed_frames(&member, "items", &index.to_string()).await? {
            admin.replica.receive(frame).await?;
        }
    }
    let scope = admin.domain().scope;
    admin.seal_followed(scope).await?;
    let observed = admin.replica.tip_observation(scope).await?;
    assert!(observed.operations_since_seal >= count);
    assert!(admin.replica.unsealed_replayed_transactions().await? >= count);
    assert_nothing_to_seal(&admin).await?;
    admin.stays_in_contact.store(true, Ordering::SeqCst);
    Ok((admin, missing))
}

async fn assert_nothing_to_seal(admin: &Node) -> Result<(), Failure> {
    let tip = admin.replica.followed_tip().await;
    let cut = admin
        .replica
        .seal_contents(admin.domain().scope, tip, false)
        .await?;
    assert!(cut.advances.is_empty() && cut.abandoned.is_empty());
    Ok(())
}

async fn fill(admin: &Node, missing: Gap) -> Result<(), Failure> {
    for frame in missing {
        admin.replica.receive(frame).await?;
    }
    Ok(())
}

fn assert_no_seal_failed(admin: &Node) {
    let events = admin.activity.after(0).events;
    assert!(
        !events.iter().any(|event| matches!(
            event.detail,
            crate::activity::ActivityKind::RoutineSealFailed { .. }
                | crate::activity::ActivityKind::MemberSealFailed { .. }
        )),
        "{events:?}"
    );
}

#[tokio::test]
async fn routine_sealing_does_not_repeat_an_empty_seal_at_a_gap() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (admin, missing) = admin_with_a_gap(root.path(), &hub).await?;
            let before = admin.replica.followed_tip().await;
            for _ in 0..2 {
                assert!(admin.seal_routinely().await.is_none());
            }
            assert_eq!(admin.replica.followed_tip().await, before);
            fill(&admin, missing).await?;
            assert!(admin.seal_routinely().await.is_none());
            assert_ne!(admin.replica.followed_tip().await, before);
            assert_no_seal_failed(&admin);
            admin.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn transactions_behind_a_gap_do_not_make_every_new_write_seal() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (admin, missing) = admin_with_a_gap(root.path(), &hub).await?;
            let before = admin.replica.followed_tip().await;
            let count = crate::RoutineSealing::DEFAULT_TRANSACTIONS.get();
            for index in 1..count {
                super::status::committed_frames(&admin, "items", &format!("own {index}")).await?;
                if index < 4 || index + 1 == count {
                    assert!(admin.seal_routinely().await.is_none());
                    assert_eq!(
                        admin.replica.followed_tip().await,
                        before,
                        "{index} coverable transactions moved the tip"
                    );
                }
            }
            super::status::committed_frames(&admin, "items", "own last").await?;
            assert!(admin.seal_routinely().await.is_none());
            let sealed = admin.replica.followed_tip().await;
            assert_ne!(sealed, before);
            fill(&admin, missing).await?;
            assert!(admin.seal_routinely().await.is_none());
            assert_ne!(admin.replica.followed_tip().await, sealed);
            assert_no_seal_failed(&admin);
            admin.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn writes_behind_a_gap_do_not_make_relief_seal_every_new_write() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (admin, missing) = admin_with_a_gap(root.path(), &hub).await?;
            limit_to_three_quarters_full(&admin).await?;
            let before = admin.replica.followed_tip().await;
            for index in 0..3 {
                super::status::committed_frames(&admin, "items", &format!("own {index}")).await?;
                assert!(admin.replica.retention_usage().await?.relief_due());
                admin.recover_locally().await?;
                assert_eq!(
                    admin.replica.followed_tip().await,
                    before,
                    "relief sealed for {} coverable writes",
                    index + 1
                );
            }
            fill(&admin, missing).await?;
            admin.recover_locally().await?;
            assert_ne!(admin.replica.followed_tip().await, before);
            assert_no_seal_failed(&admin);
            admin.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn history_relief_does_not_repeat_an_empty_seal_at_a_gap() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (admin, missing) = admin_with_a_gap(root.path(), &hub).await?;
            limit_to_three_quarters_full(&admin).await?;
            assert!(admin.only_device().await?.is_none());
            let before = admin.replica.followed_tip().await;
            for _ in 0..2 {
                assert!(admin.replica.retention_usage().await?.relief_due());
                admin.recover_locally().await?;
            }
            assert_eq!(admin.replica.followed_tip().await, before);
            fill(&admin, missing).await?;
            assert!(admin.replica.retention_usage().await?.relief_due());
            admin.recover_locally().await?;
            assert_ne!(admin.replica.followed_tip().await, before);
            assert_no_seal_failed(&admin);
            admin.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn sealing_under_a_replaced_key_does_not_repeat_an_empty_seal_at_a_gap() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let (admin, missing) = admin_with_a_gap(root.path(), &hub).await?;
            let invited = Some((&admin, crate::Access::Full));
            let schema = schema_with_notes()?;
            let leaving =
                enrolled_schema(&root.path().join("c"), &hub, "c", invited, &schema).await?;
            let removed = leaving.settings.lock().await.identity;
            leaving.detach().await;
            admin
                .revoke(crate::enrollment::Revoke::Identity(removed))
                .await?;
            let scope = admin.domain().scope;
            assert_nothing_to_seal(&admin).await?;
            let before = admin.replica.followed_tip().await;
            for _ in 0..2 {
                assert_eq!(
                    admin.replica.earlier_epoch_writes(scope).await?,
                    rocky_secure::EarlierEpochWrites::Waiting
                );
                assert!(admin.publish_for_members().await.is_none());
            }
            assert_eq!(admin.replica.followed_tip().await, before);
            fill(&admin, missing).await?;
            assert!(admin.publish_for_members().await.is_none());
            assert_ne!(admin.replica.followed_tip().await, before);
            assert_no_seal_failed(&admin);
            admin.detach().await;
            Ok(())
        })
        .await
}
