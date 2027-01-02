use super::history_cost::seal_writes;
use super::listing::{contact_of, exchange, joined, owned, promote};
use super::retention::{
    admin_with_writes_behind_a_gap, cap_history, limit_to_three_quarters_full, retain_by_default,
    schema_with_notes,
};
use super::*;

const OWN: i64 = 1_000_000;
const OTHERS: i64 = 2_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rights {
    Member,
    Admin,
}

struct Stuck {
    _root: tempfile::TempDir,
    owner: Arc<Node>,
    device: Arc<Node>,
    other: Arc<Node>,
    written: std::cell::Cell<i64>,
}

#[derive(Debug, Default)]
#[expect(
    dead_code,
    reason = "The numbers are read through their debug form in the measured output."
)]
pub(super) struct Spent {
    statements: u64,
    steps: u64,
    hops: usize,
    visits: usize,
    headers: usize,
}

pub(super) async fn spent<T>(
    work: impl Future<Output = Result<T, Failure>>,
) -> Result<Spent, Failure> {
    rocky_secure::HistoryCost::take();
    let statements = rocky_storage::sqlite::statements();
    let steps = rocky_storage::sqlite::steps();
    work.await?;
    let cost = rocky_secure::HistoryCost::take();
    Ok(Spent {
        statements: rocky_storage::sqlite::statements() - statements,
        steps: rocky_storage::sqlite::steps() - steps,
        hops: cost.frame_hops + cost.cut_hops,
        visits: cost.settled_visits + cost.path_visits,
        headers: cost.cut_headers,
    })
}

impl Stuck {
    async fn behind_seals_it_cannot_finalize(
        rights: Rights,
        seals: usize,
        kept: i64,
    ) -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let (owner, key) = owned(&root.path().join("owner"), &hub, &Schema::parse(SCHEMA)?).await?;
        owner.follow_main().await?;
        let full = || Some((&owner, crate::Access::Full));
        let device = enrolled(&root.path().join("device"), &hub, "device", full()).await?;
        let other = enrolled(&root.path().join("other"), &hub, "other", full()).await?;
        if rights == Rights::Admin {
            promote(&owner, &key, &device).await?;
        }
        for node in [&owner, &device, &other] {
            retain_by_default(node).await?;
        }
        for node in [&device, &other] {
            joined(node, &owner).await?;
        }
        let contact = {
            let link = other.network.read().await;
            other
                .settings
                .lock()
                .await
                .contact(&other.vault, &*link.as_ref().ok_or("link")?.transport)
                .await?
                .0
        };
        device
            .configure(|settings| settings.add_peer(&device.vault, &contact))
            .await?;
        let stuck = Self {
            _root: root,
            owner,
            device,
            other,
            written: std::cell::Cell::new(0),
        };
        for _ in 0..kept / 2 {
            stuck.device_writes().await?;
        }
        let unseen = seal_writes(&stuck.owner, seals).await?;
        for node in [&stuck.device, &stuck.other] {
            node.replica.receive_tip_statements(&unseen).await?;
        }
        for _ in kept / 2..kept {
            stuck.device_writes().await?;
        }
        cap_history(&stuck.device, |budgeted| budgeted * 3 / 2).await?;
        stuck.device.stays_in_contact.store(true, Ordering::SeqCst);
        Ok(stuck)
    }
    fn next(&self) -> i64 {
        self.written.replace(self.written.get() + 1)
    }
    async fn device_writes(&self) -> Result<(), Failure> {
        add_numbered(&self.device, OWN + self.next()).await
    }
    async fn device_receives(&self) -> Result<(), Failure> {
        add_numbered(&self.other, OTHERS + self.next()).await?;
        self.device_exchanges().await
    }
    async fn device_exchanges(&self) -> Result<(), Failure> {
        let (peer, contact) = contact_of(&self.device, &self.other).await?;
        exchange(&self.device, (peer, &contact)).await
    }
    async fn seals(&self) -> Result<usize, Failure> {
        let scope = self.device.domain().scope;
        Ok(self
            .device
            .replica
            .shared_tip_graph(scope)
            .await?
            .seals()
            .len())
    }
    async fn detach(self) {
        for node in [&self.owner, &self.device, &self.other] {
            node.detach().await;
        }
    }
}

#[tokio::test]
async fn measured_work_of_a_stuck_device() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            for (seals, kept) in [(8, 40), (16, 40), (32, 40), (8, 80), (8, 160), (32, 160)] {
                let stuck =
                    Stuck::behind_seals_it_cannot_finalize(Rights::Member, seals, kept).await?;
                let device = &stuck.device;
                device.recover_locally().await?;
                device.observed_status().await?;
                stuck.device_exchanges().await?;
                let label = format!("full-history seals={seals} kept={kept}");
                let write = spent(stuck.device_writes()).await?;
                println!("{label} write={write:?}");
                let replica = spent(async { Ok(device.replica.recover_locally().await?) }).await?;
                println!("{label} replica_recovery={replica:?}");
                let relief = spent(device.relieve_history()).await?;
                println!("{label} relief={relief:?}");
                let blockers = spent(device.blockers()).await?;
                println!("{label} blockers={blockers:?}");
                let again = spent(device.recover_locally()).await?;
                println!("{label} pass_with_nothing_new={again:?}");
                stuck.device_writes().await?;
                let pass = spent(device.recover_locally()).await?;
                println!("{label} pass_after_a_write={pass:?}");
                let status = spent(device.observed_status()).await?;
                println!("{label} status_after_a_write={status:?}");
                let status = spent(device.observed_status()).await?;
                println!("{label} status_with_nothing_new={status:?}");
                let receive = spent(stuck.device_receives()).await?;
                println!("{label} write_and_exchange={receive:?}");
                let pass = spent(device.recover_locally()).await?;
                println!("{label} pass_after_a_frame={pass:?}");
                stuck.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn relief_waits_while_nothing_can_be_freed_and_runs_once_the_missing_writes_arrive()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _wall_clock_follows_tokio_time = rocky_platform::entropy::simulation::seed(95);
            tokio::time::pause();
            let stuck = Stuck::behind_seals_it_cannot_finalize(Rights::Member, 8, 160).await?;
            let device = &stuck.device;
            stuck.device_exchanges().await?;
            cap_history(device, |budgeted| budgeted * 19 / 10).await?;
            assert!(!device.blockers().await?.is_empty());
            let attempts = || device.replica.lock_measurements().relief_attempts();
            let recovery = tokio::task::spawn_local(device.clone().drive_recovery());
            tokio::time::sleep(Duration::from_secs(600)).await;
            let quiet = attempts();
            println!("full-history attempts in ten quiet minutes: {quiet}");
            assert!(quiet > 0);
            for _ in 0..8 {
                stuck.device_writes().await?;
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            assert_eq!(attempts(), quiet, "own writes can free nothing");
            for _ in 0..4 {
                stuck.device_receives().await?;
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            assert_eq!(attempts(), quiet, "writes of others can free nothing");
            let usage = device.replica.retention_usage().await?;
            assert!(usage.relief_due() && !usage.relief_requested, "{usage:?}");

            let (peer, contact) = contact_of(device, &stuck.owner).await?;
            exchange(device, (peer, &contact)).await?;
            tokio::time::sleep(Duration::from_secs(10)).await;
            assert!(attempts() > quiet);
            stuck
                .owner
                .seal_for_members(tips::SealMode::RequireProgress)
                .await?;
            exchange(device, (peer, &contact)).await?;
            let (peer, contact) = contact_of(&stuck.other, &stuck.owner).await?;
            exchange(&stuck.other, (peer, &contact)).await?;
            stuck.device_exchanges().await?;
            tokio::time::sleep(Duration::from_secs(10)).await;
            let usage = device.replica.retention_usage().await?;
            assert!(!usage.relief_due(), "{usage:?}");
            recovery.abort();
            stuck.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn writes_a_full_device_refuses_do_not_each_try_relief() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _wall_clock_follows_tokio_time = rocky_platform::entropy::simulation::seed(96);
            tokio::time::pause();
            let stuck = Stuck::behind_seals_it_cannot_finalize(Rights::Member, 8, 40).await?;
            let device = &stuck.device;
            cap_history(device, |budgeted| budgeted).await?;
            let attempts = || device.replica.lock_measurements().relief_attempts();
            let recovery = tokio::task::spawn_local(device.clone().drive_recovery());
            tokio::time::sleep(Duration::from_secs(60)).await;
            let quiet = attempts();
            assert!(quiet > 0);
            for _ in 0..8 {
                let refused = stuck.device_writes().await.err().ok_or("no write fits")?;
                assert_eq!(
                    crate::Error::from_failure(&refused).kind(),
                    &crate::ErrorKind::HistoryFull
                );
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            assert!(device.replica.retention_usage().await?.relief_requested);
            assert_eq!(attempts(), quiet, "a refused write frees nothing");
            recovery.abort();
            stuck.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn measured_seals_of_an_admin_that_cannot_finalize() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            for kept in [130, 260] {
                let stuck =
                    Stuck::behind_seals_it_cannot_finalize(Rights::Admin, 4, kept).await?;
                let device = &stuck.device;
                let limits = rocky_secure::RetentionLimits::default();
                device.replica.set_retention_limits(limits).await?;
                let before = stuck.seals().await?;
                for pass in 0..6 {
                    if pass > 0 {
                        stuck.device_writes().await?;
                    }
                    let skipped = device.seal_routinely().await;
                    println!(
                        "full-history kept={kept} pass={pass} seals={} skipped={skipped:?} unsealed={}",
                        stuck.seals().await? - before,
                        device.replica.unsealed_replayed_transactions().await?
                    );
                }
                stuck.detach().await;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn an_admin_that_cannot_finalize_seals_again_only_after_another_whole_batch()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let batch = i64::try_from(crate::RoutineSealing::DEFAULT_TRANSACTIONS.get())?;
            let stuck = Stuck::behind_seals_it_cannot_finalize(Rights::Admin, 2, batch).await?;
            let device = &stuck.device;
            let limits = rocky_secure::RetentionLimits::default();
            device.replica.set_retention_limits(limits).await?;
            let before = stuck.seals().await?;
            assert!(device.seal_routinely().await.is_none());
            assert_eq!(stuck.seals().await?, before + 1);
            for _ in 1..batch {
                stuck.device_writes().await?;
                assert!(device.seal_routinely().await.is_none());
            }
            assert!(
                device.replica.unsealed_replayed_transactions().await? >= 2 * batch as u64 - 1,
                "none of the seals became final"
            );
            assert_eq!(
                stuck.seals().await?,
                before + 1,
                "transactions a seal already covers make no further seal due"
            );
            stuck.device_writes().await?;
            assert!(device.seal_routinely().await.is_none());
            assert_eq!(stuck.seals().await?, before + 2);
            stuck.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn retained_bytes_a_seal_already_covers_make_no_further_seal_due() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let stuck = Stuck::behind_seals_it_cannot_finalize(Rights::Admin, 2, 40).await?;
            let device = &stuck.device;
            cap_history(device, |budgeted| budgeted * 3).await?;
            let before = stuck.seals().await?;
            assert!(device.seal_routinely().await.is_none());
            assert_eq!(
                stuck.seals().await?,
                before + 1,
                "a quarter of the limit in unsealed writes makes a seal due"
            );
            for _ in 0..5 {
                stuck.device_writes().await?;
                assert!(device.seal_routinely().await.is_none());
            }
            assert_eq!(stuck.seals().await?, before + 1);
            for _ in 0..40 {
                stuck.device_writes().await?;
            }
            assert!(device.seal_routinely().await.is_none());
            assert_eq!(stuck.seals().await?, before + 2);
            stuck.detach().await;
            Ok(())
        })
        .await
}

pub(super) async fn seals_on(node: &Node) -> Result<usize, Failure> {
    let graph = node.replica.shared_tip_graph(node.domain().scope).await?;
    Ok(graph.seals().len())
}

async fn sealing_steps_of_a_pass(node: &Node) -> Result<(), Failure> {
    assert!(node.seal_routinely().await.is_none());
    node.finalize_seals().await;
    assert!(node.publish_for_members().await.is_none());
    node.recover_locally().await?;
    Ok(())
}

#[tokio::test]
async fn writes_arriving_from_a_removed_device_do_not_each_make_a_seal_due() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let batch = crate::RoutineSealing::DEFAULT_TRANSACTIONS.get();
            let (admin, _missing) =
                admin_with_writes_behind_a_gap(root.path(), &hub, batch).await?;
            let schema = schema_with_notes()?;
            let invited = Some((&admin, crate::Access::Full));
            let path = root.path().join("gone");
            let gone = enrolled_schema(&path, &hub, "gone", invited, &schema).await?;
            gone.detach().await;
            let mut late = Vec::new();
            for index in 0..8 {
                let key = format!("late {index}");
                late.push(super::status::committed_frames(&gone, "items", &key).await?);
            }
            let identity = gone.settings.lock().await.identity;
            admin
                .revoke(crate::enrollment::Revoke::Identity(identity))
                .await?;
            limit_to_three_quarters_full(&admin).await?;
            let before = seals_on(&admin).await?;
            for _ in 0..4 {
                sealing_steps_of_a_pass(&admin).await?;
            }
            println!(
                "full-history removed: quiet={}",
                seals_on(&admin).await? - before
            );
            assert_eq!(seals_on(&admin).await?, before, "nothing new arrived");
            for frames in late {
                for frame in frames {
                    let _: Result<_, rocky_secure::Error> = admin.replica.receive(frame).await;
                }
                sealing_steps_of_a_pass(&admin).await?;
            }
            println!(
                "full-history removed: late={}",
                seals_on(&admin).await? - before
            );
            assert_eq!(
                seals_on(&admin).await?,
                before,
                "eight late writes of a removed device stay below every threshold"
            );
            admin.detach().await;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn weighing_the_next_seal_costs_the_same_however_many_writes_wait_behind_a_gap()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut costs = Vec::new();
            for waiting in [128, 256, 512] {
                let root = tempfile::tempdir()?;
                let hub = Arc::new(Hub::default());
                let (admin, _missing) =
                    admin_with_writes_behind_a_gap(root.path(), &hub, waiting).await?;
                let routine = async || {
                    assert!(admin.seal_routinely().await.is_none());
                    Ok(())
                };
                routine().await?;
                let quiet = spent(routine()).await?;
                super::status::committed_frames(&admin, "items", "own").await?;
                let written = spent(routine()).await?;
                println!(
                    "full-history weighing waiting={waiting} quiet={quiet:?} written={written:?}"
                );
                costs.push((quiet, written));
                admin.detach().await;
            }
            for (quiet, written) in &costs {
                assert_eq!(
                    quiet.headers + written.headers,
                    0,
                    "no kept header is decoded"
                );
            }
            assert!(costs[2].0.steps <= costs[0].0.steps + 8, "{costs:?}");
            assert!(costs[2].1.steps <= costs[0].1.steps + 8, "{costs:?}");
            Ok(())
        })
        .await
}

#[tokio::test]
async fn admins_sealing_in_turn_do_not_answer_each_others_seals() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let schema = Schema::parse(SCHEMA)?;
            let (owner, key) = owned(&root.path().join("owner"), &hub, &schema).await?;
            owner.follow_main().await?;
            let invited = Some((&owner, crate::Access::Full));
            let second = enrolled(&root.path().join("second"), &hub, "second", invited).await?;
            promote(&owner, &key, &second).await?;
            for node in [&owner, &second] {
                retain_by_default(node).await?;
                node.stays_in_contact.store(true, Ordering::SeqCst);
            }
            joined(&second, &owner).await?;
            let contact = contact_of(&second, &owner).await?;
            let round = async || {
                for node in [&second, &owner] {
                    exchange(&second, (contact.0, &contact.1)).await?;
                    sealing_steps_of_a_pass(node).await?;
                }
                Ok::<_, Failure>(())
            };
            round().await?;
            let before = seals_on(&owner).await?;
            for key in 0..i64::try_from(crate::RoutineSealing::DEFAULT_TRANSACTIONS.get())? {
                add_numbered(&owner, key).await?;
            }
            sealing_steps_of_a_pass(&owner).await?;
            assert_eq!(seals_on(&owner).await?, before + 1);
            for node in [&owner, &second] {
                cap_history(node, |budgeted| budgeted * 3 / 2).await?;
            }
            for _ in 0..5 {
                round().await?;
            }
            assert_eq!(
                [seals_on(&owner).await?, seals_on(&second).await?],
                [before + 1; 2],
                "a seal and its outcomes are no reason for the other admin to seal"
            );
            for node in [&owner, &second] {
                let limits = rocky_secure::RetentionLimits::default();
                node.replica.set_retention_limits(limits).await?;
            }
            for step in 0..5 {
                for index in 0..10 {
                    add_numbered(&owner, OWN + step * 10 + index).await?;
                    add_numbered(&second, OTHERS + step * 10 + index).await?;
                }
                round().await?;
            }
            assert_eq!(
                [seals_on(&owner).await?, seals_on(&second).await?],
                [before + 1; 2],
                "a hundred writes of both stay below the threshold of either"
            );
            owner.detach().await;
            second.detach().await;
            Ok(())
        })
        .await
}

async fn admin_with_old_key_writes_behind_a_gap(
    root: &std::path::Path,
    hub: &Arc<Hub>,
) -> Result<Arc<Node>, Failure> {
    let (admin, _missing) = admin_with_writes_behind_a_gap(root, hub, 8).await?;
    let schema = schema_with_notes()?;
    let invited = Some((&admin, crate::Access::Full));
    let leaving = enrolled_schema(&root.join("leaving"), hub, "leaving", invited, &schema).await?;
    let removed = leaving.settings.lock().await.identity;
    leaving.detach().await;
    admin
        .revoke(crate::enrollment::Revoke::Identity(removed))
        .await?;
    let scope = admin.domain().scope;
    assert_ne!(
        admin.replica.earlier_epoch_writes(scope).await?,
        rocky_secure::EarlierEpochWrites::Covered
    );
    Ok(admin)
}

#[tokio::test]
async fn writes_under_an_old_key_behind_a_gap_do_not_make_every_new_write_seal()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = admin_with_old_key_writes_behind_a_gap(root.path(), &hub).await?;
            sealing_steps_of_a_pass(&admin).await?;
            let before = seals_on(&admin).await?;
            for index in 0..8 {
                super::status::committed_frames(&admin, "items", &format!("own {index}")).await?;
                sealing_steps_of_a_pass(&admin).await?;
            }
            let seals = seals_on(&admin).await? - before;
            println!("full-history old key: eight own writes made {seals} seals");
            admin.detach().await;
            assert_eq!(seals, 0, "no seal can cover the write behind the gap");
            Ok(())
        })
        .await
}

#[tokio::test]
async fn recovery_does_not_wake_itself_while_old_key_writes_wait_behind_a_gap()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _wall_clock_follows_tokio_time = rocky_platform::entropy::simulation::seed(97);
            tokio::time::pause();
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let admin = admin_with_old_key_writes_behind_a_gap(root.path(), &hub).await?;
            let mut quiet = Vec::new();
            for blocked in [false, true] {
                if blocked {
                    let failure = SyncFailure {
                        refused: false,
                        since: None,
                    };
                    admin
                        .sync_failures
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(
                            (PrivateKey::new().public_key(), admin.app_scopes()[0]),
                            failure,
                        );
                }
                assert_eq!(admin.blockers().await?.is_empty(), !blocked);
                let recovery = tokio::task::spawn_local(admin.clone().drive_recovery());
                let before = *admin.sync_events.borrow();
                tokio::time::sleep(Duration::from_secs(120)).await;
                recovery.abort();
                quiet.push(*admin.sync_events.borrow() - before);
            }
            println!("full-history old key: wakes in two quiet minutes {quiet:?}");
            admin.detach().await;
            assert!(quiet.iter().all(|wakes| *wakes <= 5), "{quiet:?}");
            Ok(())
        })
        .await
}

#[tokio::test]
async fn giving_up_writes_of_a_removed_device_makes_no_routine_seal_due() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let schema = schema_with_notes()?;
            let (owner, key) = owned(&root.path().join("owner"), &hub, &schema).await?;
            owner.follow_main().await?;
            let invited = || Some((&owner, crate::Access::Full));
            let path = root.path().join("second");
            let second = enrolled_schema(&path, &hub, "second", invited(), &schema).await?;
            promote(&owner, &key, &second).await?;
            joined(&second, &owner).await?;
            let path = root.path().join("gone");
            let gone = enrolled_schema(&path, &hub, "gone", invited(), &schema).await?;
            gone.detach().await;
            let identity = gone.settings.lock().await.identity;
            super::status::committed_frames(&gone, "notes", "nobody has it").await?;
            for index in 0..4 {
                let key = format!("behind the gap {index}");
                for frame in super::status::committed_frames(&gone, "items", &key).await? {
                    second.replica.receive(frame).await?;
                }
            }
            owner
                .revoke(crate::enrollment::Revoke::Identity(identity))
                .await?;
            let (peer, contact) = contact_of(&second, &owner).await?;
            if let Err(error) = exchange(&second, (peer, &contact)).await {
                assert!(error.is::<crate::sync::Learned>(), "{error}");
                exchange(&second, (peer, &contact)).await?;
            }
            let scope = second.domain().scope;
            let tip = second.replica.followed_tip().await;
            let next = second.replica.seal_contents(scope, tip, false).await?;
            assert!(!next.abandoned.is_empty(), "the next seal gives them up");

            second.stays_in_contact.store(true, Ordering::SeqCst);
            let before = seals_on(&second).await?;
            for _ in 0..4 {
                assert!(second.seal_routinely().await.is_none());
            }
            let routine = seals_on(&second).await? - before;
            for index in 0..8 {
                super::status::committed_frames(&second, "items", &format!("own {index}")).await?;
                sealing_steps_of_a_pass(&second).await?;
            }
            let every_step = seals_on(&second).await? - before;
            println!("full-history given up: routine={routine} every_step={every_step}");
            assert_eq!(routine, 0, "four given-up writes are no whole batch");
            assert!(every_step <= 1, "they are given up once: {every_step}");
            owner.detach().await;
            second.detach().await;
            Ok(())
        })
        .await
}
