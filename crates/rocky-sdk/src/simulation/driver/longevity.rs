use super::{
    Action, Change, Failure, Fixture, LISTS, STEP_TIME, Simulation, list_partition, node_name,
};
use crate::{Access, Invite, Removal, transport::memory::Draws};
use rocky_platform::entropy::simulation;
use std::time::Instant;

mod growth;

const SEED: u64 = 80617;
const DEPARTING: usize = 1;
const RETURNING: usize = 7;
const LATE: usize = 8;
const YEAR: usize = 365_000;
const BATCH: usize = 128;
const ROUTINE: Pace = Pace {
    batch: BATCH,
    seals_each_batch: false,
};
const FIRST_SIZE_REPORT: usize = 128;
const SMOKE: usize = 10;
const ADMINS: [usize; 3] = [0, 1, 2];
const ISLANDS: [(usize, usize); 2] = [(1, 4), (2, 5)];

#[derive(Clone, Copy, Debug)]
struct Pace {
    batch: usize,
    seals_each_batch: bool,
}

impl Simulation {
    async fn enroll(&mut self, device: usize) -> Result<(), Failure> {
        let code = self
            .database(0)?
            .invite(Invite::new(Access::Full))
            .await?
            .code;
        self.members[device].join(&self.hub, &code).await?;
        if device <= 2 || device == LATE {
            self.sync(device).await?;
        }
        Ok(())
    }

    async fn promote(&self, device: usize) -> Result<(), Failure> {
        let member = self.database(device)?;
        let root = self.members[0].root.clone().ok_or("owner key")?;
        self.database(0)?
            .make_admin(member.me().await?.person, root)
            .await?;
        member.renew().await?;
        assert!(member.status().await?.admin());
        Ok(())
    }

    async fn remove_departing_admin(&mut self) -> Result<(), Failure> {
        let root = self.members[0].root.clone().ok_or("owner key")?;
        let person = self.database(DEPARTING)?.me().await?.person;
        self.database(0)?
            .revoke_admin(person, Removal::Departed, root)
            .await?;
        self.members[DEPARTING].close().await?;
        self.members[DEPARTING].revoked = true;
        Ok(())
    }

    async fn replace_admin(&mut self, next: usize) -> Result<(), Failure> {
        self.remove_departing_admin().await?;
        self.enroll(LATE).await?;
        self.promote(next).await?;
        assert_eq!(self.live().len(), 8);
        Ok(())
    }

    async fn bases(&self, device: usize) -> Result<String, Failure> {
        use std::fmt::Write;
        let short = |bytes: &[u8]| data_encoding::HEXLOWER.encode(&bytes[..4]);
        let Some(node) = self.members[device]
            .running
            .as_ref()
            .and_then(|r| r.node.upgrade())
        else {
            return Ok(format!("DUMP {} closed\n", node_name(device)));
        };
        let graph = node.replica.tip_graph(node.domain().scope).await?;
        let mut path = Vec::new();
        for (tip, _) in graph.bookmark_path("main")? {
            if let Some(seal) = graph.seal(tip)? {
                path.push((
                    seal.id()?,
                    format!("{:?}", seal.statement.action)
                        .chars()
                        .take(8)
                        .collect::<String>(),
                ));
            }
        }
        let mut out = String::new();
        let from = path.len().saturating_sub(4);
        writeln!(
            out,
            "DUMP {} path {} {:?} key {}",
            node_name(device),
            path.len(),
            path[from..]
                .iter()
                .map(|(id, signer)| format!("{}/{signer}", short(id)))
                .collect::<Vec<_>>(),
            node.replica.key_epochs(node.app_scopes()[0]).await.len()
        )?;
        for scope in node.app_scopes() {
            let status = node.replica.checkpoint_status(scope).await?;
            let base = status.checkpoint.as_ref().map(|signed| {
                (
                    signed.id().map(|id| short(&id)),
                    signed
                        .statement
                        .seal
                        .map(|seal| (short(&seal), path.iter().position(|(id, _)| *id == seal))),
                    short(signed.signer().as_bytes()),
                )
            });
            let mut listed = Vec::new();
            for (at, (seal, _)) in path.iter().enumerate().skip(path.len().saturating_sub(8)) {
                for record in graph.checkpoints_at(*seal)? {
                    if record.statement.table == scope {
                        listed.push(format!(
                            "{at}:{}/{}",
                            short(&record.statement.checkpoint),
                            short(record.statement.signer.as_bytes())
                        ));
                    }
                }
            }
            writeln!(
                out,
                "DUMP {} {} base {base:?} covered {} uncovered {} pending {} listed {listed:?}",
                node_name(device),
                rocky_core::scope_label(&scope),
                status.covered,
                status.uncovered,
                status.pending
            )?;
        }
        Ok(out)
    }

    async fn trace_bases(&mut self, when: &str) -> Result<(), Failure> {
        let state = self.bases(0).await?;
        if state != self.traced {
            eprintln!("DUMP owner changed {when}\n{state}");
            self.traced = state;
        }
        Ok(())
    }

    async fn commit(&mut self, device: usize, change: Change) -> Result<(), Failure> {
        let step = self.authored.len();
        if std::env::var_os("ROCKY_SIM_TRACE").is_some() && step >= 500 {
            self.trace_bases(&format!("before step {step}")).await?;
        }
        simulation::pass(STEP_TIME);
        if std::env::var_os("ROCKY_SIM_TRACE").is_some() {
            eprintln!("{step} {} {change:?}", node_name(device));
        }
        if let Err(error) = self.change(device, step, &change).await {
            if std::env::var_os("ROCKY_SIM_TRACE").is_some() {
                for node in 0..=LATE {
                    eprintln!("{}", self.bases(node).await?);
                }
                let database = self.database(device)?;
                for pass in 0..=3 {
                    if pass > 0 {
                        eprintln!("repair {pass} {:?}", self.sync(device).await);
                    }
                    eprintln!(
                        "blocked step {step} pass {pass} {:?} {:?}",
                        database.status().await?.blockers(),
                        database.compaction().await?
                    );
                    if database.status().await?.blockers().is_empty() {
                        break;
                    }
                }
            }
            return Err(format!("step {step} {} {change:?}: {error}", node_name(device)).into());
        }
        Ok(())
    }

    async fn race(&mut self, admins: [usize; 3], first: bool) -> Result<(), Failure> {
        let [a, b, c] = admins.map(|device| self.database(device));
        let (a, b, c) = (a?, b?, c?);
        let tip = a.tip_status().await?.tip;
        assert_eq!(b.tip_status().await?.tip, tip);
        assert_eq!(c.tip_status().await?.tip, tip);
        for &peer in &admins[1..] {
            self.step(0, &Action::Sever(0, peer)).await?;
        }
        if first {
            self.step(0, &Action::Partition(LISTS[1].into())).await?;
            let partition = list_partition(LISTS[1]);
            assert!(!a.partition_status(&partition).await?.epochs.is_empty());
            assert!(c.partition_status(&partition).await?.epochs.is_empty());
        }
        for device in admins {
            let list = LISTS[usize::from(device == 0)].into();
            let code = if first { 220 } else { 230 } + device as u8;
            self.commit(device, Change::Board { list, code, cap: 6 })
                .await?;
        }
        let (owner, second, third) = tokio::join!(a.seal(), b.seal(), c.seal());
        assert!(owner? && second? && third?);
        for &peer in &admins[1..] {
            self.step(0, &Action::Heal(0, peer)).await?;
        }
        for &peer in &admins[1..] {
            self.sync(peer).await?;
        }
        let graph = self.owner_graph().await?;
        let rivals = graph
            .seals()
            .iter()
            .filter(|seal| data_encoding::HEXLOWER.encode(&seal.statement.tip.0) == tip)
            .count();
        assert_eq!(rivals, 3, "rivals at {tip}");
        Ok(())
    }

    fn owner_routes_only(&self, limited: bool) {
        for a in 1..=LATE {
            for b in a + 1..=LATE {
                self.hub.set_down(&node_name(a), &node_name(b), limited);
            }
        }
    }

    async fn exchange_with_owner(&mut self) -> Result<(), Failure> {
        for device in self.live() {
            if device != 0 && self.members[device].running.is_some() {
                self.sync(device).await?;
            }
        }
        Ok(())
    }

    async fn owner_graph(&self) -> Result<rocky_credentials::TipGraph, Failure> {
        let node = self.members[0]
            .running
            .as_ref()
            .and_then(|r| r.node.upgrade())
            .ok_or("owner stopped")?;
        Ok(node.replica.tip_graph(node.domain().scope).await?)
    }

    fn owner_file(&self) -> std::path::PathBuf {
        self.members[0]
            .directory
            .join(crate::enrollment::REPLICA_FILE)
    }

    async fn trusted_by_the_owner(
        &self,
        graph: &rocky_credentials::TipGraph,
    ) -> Result<growth::Trusted, Failure> {
        let node = self.members[0]
            .running
            .as_ref()
            .and_then(|r| r.node.upgrade())
            .ok_or("owner stopped")?;
        Ok(growth::Trusted {
            publisher: node.settings_snapshot().await.publisher,
            removals: node.replica.revocations().await,
            genesis_schema: graph.genesis_schema,
        })
    }

    async fn mixed_writes(&mut self, draws: &mut Draws, target: usize) -> Result<(), Failure> {
        let live: Vec<_> = self
            .live()
            .into_iter()
            .filter(|&node| self.members[node].running.is_some())
            .collect();
        while self.authored.len() < target {
            let device = live[draws.below(live.len() as u64) as usize];
            let list = LISTS[draws.below(2) as usize].to_owned();
            if target - self.authored.len() >= 3 && draws.chance(120) {
                let pair = Change::Pair {
                    list: list.clone(),
                    code: 0,
                    name: 240,
                    points: 1 + draws.below(5) as u8,
                };
                self.commit(device, pair).await?;
                self.commit(
                    device,
                    Change::Upsert {
                        list: list.clone(),
                        code: 0,
                        cap: 8,
                    },
                )
                .await?;
                self.commit(device, Change::DropBoard { list, board: 0 })
                    .await?;
                continue;
            }
            let code = 1 + draws.below(32) as u8;
            let cap = 7 + draws.below(6) as u8;
            self.commit(device, Change::Upsert { list, code, cap })
                .await?;
        }
        Ok(())
    }

    async fn outage(&mut self, draws: &mut Draws) -> Result<(), Failure> {
        let writer = 4 + draws.below(3) as usize;
        let list = LISTS[draws.below(2) as usize].to_owned();
        self.step(0, &Action::Sever(0, writer)).await?;
        let card = draws.below(200) as u8;
        self.commit(
            writer,
            Change::Pair {
                list: list.clone(),
                code: 200,
                name: card,
                points: 1,
            },
        )
        .await?;
        self.commit(
            writer,
            Change::Raise {
                list: list.clone(),
                card,
                by: 1,
            },
        )
        .await?;
        self.commit(
            writer,
            Change::DropBoard {
                list,
                board: draws.below(200) as u8,
            },
        )
        .await?;
        for device in [writer, 0] {
            self.commit(
                device,
                Change::Board {
                    list: LISTS[0].into(),
                    code: 150,
                    cap: (device + 1) as u8,
                },
            )
            .await?;
        }
        assert_eq!(self.members[writer].sync().await?.peers, 0);
        self.step(0, &Action::Heal(0, writer)).await?;
        let start = *self.hub.written().borrow();
        let limit = 100 + draws.below(500) as usize;
        self.hub.cut_after(Some(limit));
        let interrupted = self.members[writer].sync().await;
        self.hub.cut_after(None);
        assert_eq!(*self.hub.written().borrow() - start, limit);
        assert_eq!(interrupted?.peers, 0);
        self.step(0, &Action::Restart(writer)).await?;
        Ok(())
    }

    async fn settled(&mut self) -> Result<(), Failure> {
        let mut pending = Vec::new();
        for pass in 0..8 {
            if pass != 0 {
                self.owner_routes_only(false);
                tokio::time::advance(super::RECOVERY_DRIVER_SETTLE).await;
                self.sync(0).await?;
            }
            self.exchange_with_owner().await?;
            self.owner_routes_only(true);
            let graph = self.owner_graph().await?;
            let path = graph.bookmark_path("main")?;
            let (tip, _) = path.last().ok_or("no seal")?;
            let latest = graph.seal(*tip)?.ok_or("unsealed path")?.id()?;
            let expected = data_encoding::HEXLOWER.encode(&latest);
            pending.clear();
            for device in self.live() {
                if self.members[device].running.is_none() {
                    continue;
                }
                let database = self.database(device)?;
                let status = database.status().await?;
                let seal = database.compaction().await?;
                if !status.blockers().is_empty()
                    || status.bootstrapping()
                    || seal.finalized.as_deref() != Some(&expected)
                    || seal.waiting.is_some()
                    || seal.rebootstrap.is_some()
                    || self.holdings(device).await?.len() != self.lists.len()
                {
                    pending.push(format!(
                        "{} {:?} {seal:?}",
                        node_name(device),
                        status.blockers()
                    ));
                }
            }
            if pending.is_empty() {
                return Ok(());
            }
        }
        Err(format!("after 8 passes: {pending:?}").into())
    }

    async fn same_outcomes(&self) -> Result<(), Failure> {
        for authored in &self.authored {
            let owner = self
                .database(0)?
                .transaction_outcome(authored.token)
                .await?;
            for device in self.live() {
                let outcome = self
                    .database(device)?
                    .transaction_outcome(authored.token)
                    .await?;
                if outcome != owner {
                    return Err(format!(
                        "{} has {outcome:?} for step {}, the owner {owner:?}",
                        node_name(device),
                        authored.step
                    )
                    .into());
                }
            }
        }
        Ok(())
    }

    async fn owner_clears_what_everyone_follows(&mut self) -> Result<(), Failure> {
        const KEPT_PER_TABLE: u64 = 256;
        self.owner_routes_only(false);
        self.sync(0).await?;
        self.owner_routes_only(true);
        let running = self.members[0].running.as_ref();
        let node = running
            .and_then(|running| running.node.upgrade())
            .ok_or("owner stopped")?;
        for scope in node.app_scopes() {
            let kept = node.replica.checkpoint_status(scope).await?.covered;
            assert!(
                kept <= KEPT_PER_TABLE,
                "{} keeps {kept} covered entries after {} transactions",
                rocky_core::scope_label(&scope),
                self.authored.len()
            );
        }
        Ok(())
    }

    async fn checkpoint(&mut self, code: u8) -> Result<(), Failure> {
        self.exchange_with_owner().await?;
        let list = LISTS[0].to_owned();
        self.commit(0, Change::Board { list, code, cap: 6 }).await?;
        let owner = self.database(0)?;
        let started = Instant::now();
        assert!(owner.seal().await?);
        let sealing = started.elapsed();
        self.settled().await?;
        self.owner_clears_what_everyone_follows().await?;
        let graph = self.owner_graph().await?;
        let seals = graph.seals().len();
        let path = graph.bookmark_path("main")?.len();
        let statements = owner.history_usage().await?.tip_statements;
        growth::print_kinds(&graph, self.authored.len())?;
        let trusted = self.trusted_by_the_owner(&graph).await?;
        self.members[0].close().await?;
        let file = self.owner_file();
        growth::print_tables(&file, self.authored.len())?;
        let split = growth::OpeningSplit::measure(&file, &trusted)?;
        let (size, count) = {
            let connection = rusqlite::Connection::open_with_flags(
                file,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            connection.query_row(
                "SELECT page_count * page_size, (SELECT count(*) FROM secure_tip_statements)
                 FROM pragma_page_count, pragma_page_size",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )?
        };
        let twins = self.same_answers_of(&self.members[0]).await?;
        for (twin, name) in twins.iter().zip(["with", "without"]) {
            println!(
                "fleet-twin tx={} blocks={name} open_us={} scans={} decodes={} checks={} blocks_read={} block_bytes={}",
                self.authored.len(),
                twin.micros,
                twin.cost.raw_scans,
                twin.cost.stored_decodes,
                twin.cost.historic_checks,
                twin.cost.blocks_read,
                twin.cost.block_bytes
            );
        }
        rocky_secure::HistoryCost::take();
        let started = Instant::now();
        self.reopen(0).await?;
        self.database(0)?
            .query("SELECT count(*) FROM boards", crate::params![])
            .await?
            .collect()
            .await?;
        let opening = started.elapsed();
        let cost = rocky_secure::HistoryCost::take();
        split.print(self.authored.len(), opening, &cost);
        self.owner_routes_only(false);
        self.sync(0).await?;
        let live = self.live();
        assert_eq!(live.len(), 8);
        self.harvest().await?;
        if let Err(message) = self.invariants(&live).await {
            if let Some(step) = message
                .split("step ")
                .nth(1)
                .and_then(|v| v.split(',').next())
                .and_then(|v| v.parse::<usize>().ok())
            {
                let transaction = self.authored[step].token;
                for &device in &live {
                    eprintln!(
                        "{} step {step}: {:?}",
                        node_name(device),
                        self.database(device)?
                            .transaction_outcome(transaction)
                            .await?
                    );
                }
            }
            return Err(message.into());
        }
        let latest = self
            .database(0)?
            .compaction()
            .await?
            .finalized
            .ok_or("owner is not finalized")?;
        for device in live {
            let database = self.database(device)?;
            assert_eq!(
                database.compaction().await?.finalized.as_ref(),
                Some(&latest)
            );
            assert!(database.status().await?.blockers().is_empty());
        }
        self.owner_routes_only(true);
        let start = *self.hub.written().borrow();
        let idle = self.database(5)?.sync_now().await?;
        let bytes = *self.hub.written().borrow() - start;
        assert_eq!((idle.reconciled(), idle.pulled(), idle.pushed()), (1, 0, 0));
        println!(
            "fleet tx={} seals={seals} path={path} statements={count} statement_bytes={statements} sqlite_bytes={size} open_us={} seal_us={} idle_bytes={bytes}",
            self.authored.len(),
            opening.as_micros(),
            sealing.as_micros()
        );
        assert!(size > statements as i64);
        assert!(count > 0 && count <= 100 + seals as i64 * 32);
        assert!(statements > 0 && statements <= 256 * 1024 + seals as u64 * 64 * 1024);
        assert!((1..=64 * 1024).contains(&bytes));
        Ok(())
    }

    async fn admins_seal_and_prune_in_isolation(
        &mut self,
        round: usize,
        new_cap: u8,
    ) -> Result<(), Failure> {
        const FIRST_REWRITTEN_CODE: usize = 100;
        for (admin, member) in ISLANDS {
            for device in [admin, member] {
                self.step(0, &Action::Sever(0, device)).await?;
            }
            self.hub
                .set_down(&node_name(admin), &node_name(member), false);
        }
        for seal in 0..2 {
            for admin in ADMINS {
                for (list, name) in LISTS.iter().enumerate() {
                    for write in 0..3 {
                        let change = Change::Upsert {
                            list: (*name).to_owned(),
                            code: (FIRST_REWRITTEN_CODE + admin * 20 + seal * 6 + list * 3 + write)
                                as u8,
                            cap: new_cap,
                        };
                        self.commit(admin, change).await?;
                    }
                }
                let unused = round / LISTS.len() * 6 + admin * 2 + seal;
                if unused >= FIRST_REWRITTEN_CODE {
                    return Err("the islands have no unused board left for this round".into());
                }
                let unused = unused as u8;
                let board_with_card = Change::Pair {
                    list: LISTS[round % LISTS.len()].to_owned(),
                    code: unused,
                    name: unused,
                    points: 1,
                };
                self.commit(admin, board_with_card).await?;
            }
            for device in self.live() {
                if !ADMINS.contains(&device) {
                    self.sync(device).await?;
                }
            }
            for admin in ADMINS {
                assert!(self.database(admin)?.seal().await?);
            }
            for device in self.live() {
                if !ADMINS.contains(&device) {
                    self.sync(device).await?;
                }
            }
            for admin in ADMINS {
                self.database(admin)?.compact(0).await?;
            }
        }
        for (admin, member) in ISLANDS {
            self.hub
                .set_down(&node_name(admin), &node_name(member), true);
            for device in [admin, member] {
                self.step(0, &Action::Heal(0, device)).await?;
            }
            self.step(0, &Action::Restart(admin)).await?;
        }
        Ok(())
    }

    async fn everyone_writes(&mut self, new_cap: u8) -> Result<(), Failure> {
        for device in self.live() {
            for list in LISTS.iter() {
                let change = Change::Upsert {
                    list: (*list).to_owned(),
                    code: 200 + device as u8,
                    cap: new_cap,
                };
                self.commit(device, change).await?;
            }
        }
        Ok(())
    }

    async fn most_signing_keys(&mut self) -> Result<i64, Failure> {
        let mut most = 0;
        for admin in ADMINS {
            self.members[admin].close().await?;
            let connection = rusqlite::Connection::open_with_flags(
                self.members[admin]
                    .directory
                    .join(crate::enrollment::REPLICA_FILE),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            let keys: i64 = connection.query_row(
                "SELECT count(DISTINCT author) FROM secure_own_logs WHERE authored>0",
                [],
                |row| row.get(0),
            )?;
            println!("islands {} wrote with {keys} keys", node_name(admin));
            most = most.max(keys);
        }
        Ok(most)
    }

    async fn repeated_islands(&mut self, rounds: usize) -> Result<(), Failure> {
        self.owner_routes_only(true);
        self.members[0].create(&self.hub).await?;
        self.step(0, &Action::Partition(LISTS[0].into())).await?;
        for device in 1..LATE {
            self.enroll(device).await?;
            if ADMINS.contains(&device) {
                self.promote(device).await?;
            }
        }
        self.race(ADMINS, true).await?;
        self.settled().await?;
        for round in 0..rounds {
            let new_cap = 1 + (round % 12) as u8;
            self.admins_seal_and_prune_in_isolation(round, new_cap)
                .await
                .map_err(|error| format!("round {round}, apart: {error}"))?;
            self.settled()
                .await
                .map_err(|error| format!("round {round}, reunited: {error}"))?;
            self.everyone_writes(new_cap)
                .await
                .map_err(|error| format!("round {round}, writing again: {error}"))?;
            self.exchange_with_owner().await?;
            assert!(self.database(0)?.seal().await?);
            self.settled()
                .await
                .map_err(|error| format!("round {round}, sealed: {error}"))?;
            self.harvest().await?;
            self.invariants(&self.live())
                .await
                .map_err(|error| format!("round {round}: {error}"))?;
            println!("islands round {round} settled");
        }
        assert!(
            self.most_signing_keys().await? > 1,
            "an admin that lost its line twice signs with a second key"
        );
        Ok(())
    }

    async fn exercise(
        &mut self,
        seed: u64,
        transactions: usize,
        pace: Pace,
        next: usize,
    ) -> Result<(), Failure> {
        let mut draws = Draws::new(seed);
        self.owner_routes_only(true);
        self.members[0].create(&self.hub).await?;
        self.step(0, &Action::Partition(LISTS[0].into())).await?;
        for device in 1..LATE {
            self.enroll(device).await?;
            if device <= 2 {
                self.promote(device).await?;
            }
        }
        self.race([0, DEPARTING, 2], true).await?;
        self.settled().await?;
        self.outage(&mut draws).await?;
        self.mixed_writes(&mut draws, SMOKE - 1).await?;
        self.checkpoint(100).await?;
        if transactions == SMOKE {
            return Ok(());
        }
        self.members[RETURNING].close().await?;
        let mut changed = false;
        let mut year = 1;
        let mut size_report = FIRST_SIZE_REPORT;
        loop {
            let end = transactions.min(year * YEAR);
            while self.authored.len() + 1 < end {
                if !changed && self.authored.len() >= (transactions / 2).min(YEAR / 2) {
                    self.settled().await?;
                    self.replace_admin(next).await?;
                    self.settled().await?;
                    self.race([0, next, 2], false).await?;
                    self.settled().await?;
                    changed = true;
                }
                let stop = if changed {
                    end - 1
                } else {
                    (transactions / 2).min(YEAR / 2)
                };
                let batch = (self.authored.len() + pace.batch).min(stop);
                let offline = draws.chance(200).then(|| 4 + draws.below(3) as usize);
                if let Some(device) = offline {
                    self.members[device].close().await?;
                }
                self.mixed_writes(&mut draws, batch).await?;
                self.trace_bases("batch end").await?;
                self.exchange_with_owner().await?;
                self.trace_bases("after exchange").await?;
                self.sync(0).await?;
                if pace.seals_each_batch {
                    self.database(0)?.seal().await?;
                    self.settled().await?;
                }
                self.trace_bases("after own sync").await?;
                if let Some(device) = offline {
                    self.reopen(device).await?;
                }
                self.harvest().await?;
                if self.authored.len() >= size_report {
                    growth::print_tables(&self.owner_file(), self.authored.len())?;
                    size_report *= 2;
                }
            }
            self.reopen(RETURNING).await?;
            self.checkpoint(100 + year as u8).await?;
            if end == transactions {
                break;
            }
            self.members[RETURNING].close().await?;
            year += 1;
        }
        self.owner_routes_only(false);
        assert!(changed);
        assert_eq!(self.authored.len(), transactions);
        Ok(())
    }
}

async fn run(seed: u64, transactions: usize, pace: Pace, next: usize) -> Result<(), Failure> {
    assert!(transactions == SMOKE || (32..=5 * YEAR).contains(&transactions));
    assert!(pace.batch > 0);
    println!("fleet seed={seed} transactions={transactions} {pace:?}");
    let _seeded = simulation::seed(seed);
    let root = tempfile::tempdir()?;
    let mut fleet = Simulation::new(root.path(), seed, Fixture::Relational, LATE + 1);
    let result = fleet.exercise(seed, transactions, pace, next).await;
    fleet.stop().await;
    result
}

#[tokio::test(start_paused = true)]
async fn eight_devices_recover_and_agree_after_rival_seals() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(run(SEED, SMOKE, ROUTINE, LATE))
        .await
}

async fn islands(seed: u64, rounds: usize) -> Result<(), Failure> {
    println!("islands seed={seed} rounds={rounds}");
    let _seeded = simulation::seed(seed);
    let root = tempfile::tempdir()?;
    let mut fleet = Simulation::new(root.path(), seed, Fixture::Relational, LATE + 1);
    let result = fleet.repeated_islands(rounds).await;
    fleet.stop().await;
    result
}

#[tokio::test(start_paused = true)]
async fn admins_that_pruned_on_a_losing_line_write_again_after_every_reunion() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(islands(SEED, 2))
        .await
}

#[tokio::test(start_paused = true)]
#[ignore = "nightly, ROCKY_SIM_SEED and ROCKY_ISLAND_ROUNDS select the replay"]
async fn long_islands() -> Result<(), Failure> {
    let read = |name: &str, default: u64| match std::env::var(name) {
        Ok(value) => value.parse(),
        Err(_) => Ok(default),
    };
    let seed = read("ROCKY_SIM_SEED", SEED)?;
    let rounds = read("ROCKY_ISLAND_ROUNDS", 24)? as usize;
    tokio::task::LocalSet::new()
        .run_until(islands(seed, rounds))
        .await
}

#[tokio::test(start_paused = true)]
#[ignore = "nightly, ROCKY_SIM_SEED, ROCKY_LONG_TRANSACTIONS, ROCKY_LONG_BATCH and ROCKY_LONG_SEALS select the replay"]
async fn long_run() -> Result<(), Failure> {
    let seed = std::env::var("ROCKY_SIM_SEED")
        .ok()
        .map(|seed| seed.parse())
        .transpose()?
        .unwrap_or(SEED);
    let count = std::env::var("ROCKY_LONG_TRANSACTIONS")
        .ok()
        .map(|count| count.parse())
        .transpose()?
        .unwrap_or(5 * YEAR);
    let pace = Pace {
        batch: std::env::var("ROCKY_LONG_BATCH")
            .ok()
            .map(|size| size.parse())
            .transpose()?
            .unwrap_or(BATCH),
        seals_each_batch: std::env::var_os("ROCKY_LONG_SEALS").is_some(),
    };
    tokio::task::LocalSet::new()
        .run_until(run(seed, count, pace, LATE))
        .await
}

async fn reproduce(
    devices: usize,
    admins: usize,
    new_list: bool,
    same_key: bool,
) -> Result<(), Failure> {
    let _seeded = simulation::seed(SEED);
    let root = tempfile::tempdir()?;
    let mut fleet = Simulation::new(root.path(), SEED, Fixture::Relational, devices);
    fleet.owner_routes_only(true);
    fleet.members[0].create(&fleet.hub).await?;
    fleet.step(0, &Action::Partition(LISTS[0].into())).await?;
    for device in 1..devices {
        fleet.enroll(device).await?;
        if device < admins {
            fleet.promote(device).await?;
        } else {
            fleet.sync(device).await?;
        }
    }
    fleet.exchange_with_owner().await?;
    if new_list {
        fleet.step(0, &Action::Partition(LISTS[1].into())).await?;
    }
    for device in 0..admins {
        let list = LISTS[usize::from(new_list && device == 0)].into();
        let code = if same_key { 250 } else { 240 + device as u8 };
        fleet
            .commit(
                device,
                Change::Pair {
                    list,
                    code,
                    name: code,
                    points: 2,
                },
            )
            .await?;
    }
    for device in 0..admins {
        assert!(fleet.database(device)?.seal().await?);
    }
    fleet.exchange_with_owner().await?;
    fleet.settled().await?;
    fleet.same_outcomes().await?;
    assert!(
        fleet.database(0)?.seal().await?,
        "the winning seal leaves the writes of the losing admins to the next seal"
    );
    fleet.settled().await?;
    fleet.harvest().await?;
    fleet.invariants(&fleet.live()).await?;
    for device in 0..devices {
        fleet.step(0, &Action::Restart(device)).await?;
    }
    fleet.settled().await?;
    fleet.harvest().await?;
    let result = fleet.invariants(&fleet.live()).await;
    fleet.stop().await;
    Ok(result?)
}

#[tokio::test(start_paused = true)]
#[ignore = "isolate pending frames after rival seals"]
async fn rival_pairs() -> Result<(), Failure> {
    for args in [
        (3, 2, false, true),
        (4, 3, true, true),
        (5, 3, true, true),
        (6, 3, true, true),
        (7, 3, true, true),
        (8, 3, false, true),
        (8, 3, true, false),
    ] {
        let (devices, admins, new_list, same_key) = args;
        tokio::task::LocalSet::new()
            .run_until(reproduce(devices, admins, new_list, same_key))
            .await
            .map_err(|error| format!("rival pairs {args:?}: {error}"))?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
#[ignore = "diagnose an unsealed write by the incoming admin"]
async fn earlier_author_promoted() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(run(SEED, 32, ROUTINE, 3))
        .await
}

fn board(code: u8) -> Change {
    Change::Board {
        list: LISTS[0].into(),
        code,
        cap: 6,
    }
}

async fn before_promotion(fleet: &mut Simulation, remove: bool) -> Result<(), Failure> {
    fleet.members[0].create(&fleet.hub).await?;
    fleet.step(0, &Action::Partition(LISTS[0].into())).await?;
    if remove {
        fleet.enroll(1).await?;
        fleet.promote(1).await?;
    }
    fleet.enroll(2).await?;
    fleet.commit(2, board(23)).await?;
    fleet.sync(2).await?;
    if remove {
        fleet.remove_departing_admin().await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_owner_can_write_offline_after_an_admin_departs() -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let _seeded = simulation::seed(SEED);
            let root = tempfile::tempdir()?;
            let mut fleet = Simulation::new(root.path(), SEED, Fixture::Relational, 3);
            before_promotion(&mut fleet, true).await?;
            fleet.step(0, &Action::Sever(0, 2)).await?;
            fleet.commit(0, board(99)).await?;
            assert_eq!(fleet.authored.len(), 2);
            fleet.step(0, &Action::Heal(0, 2)).await?;
            assert!(fleet.database(0)?.seal().await?);
            fleet.settled().await?;
            fleet.harvest().await?;
            let result = fleet.invariants(&[0, 2]).await;
            fleet.stop().await;
            Ok(result?)
        })
        .await
}

async fn promote_writer(race: bool, remove: bool) -> Result<(), Failure> {
    let _seeded = simulation::seed(SEED);
    let root = tempfile::tempdir()?;
    let mut fleet = Simulation::new(root.path(), SEED, Fixture::Relational, 3);
    before_promotion(&mut fleet, remove).await?;
    fleet.promote(2).await?;
    fleet.sync(2).await?;
    if remove {
        fleet.settled().await?;
    }
    if race {
        fleet.commit(0, board(30)).await?;
        fleet.commit(2, board(31)).await?;
        assert!(fleet.database(0)?.seal().await?);
        assert!(fleet.database(2)?.seal().await?);
        fleet.sync(2).await?;
        fleet.settled().await?;
    }
    fleet.commit(0, board(100)).await?;
    assert!(fleet.database(0)?.seal().await?);
    fleet.settled().await?;
    fleet.harvest().await?;
    let result = fleet.invariants(&[0, 2]).await;
    fleet.stop().await;
    Ok(result?)
}

#[tokio::test(start_paused = true)]
#[ignore = "isolate outcome changes on promotion"]
async fn promotion_cases() -> Result<(), Failure> {
    for race in [false, true] {
        for remove in [false, true] {
            tokio::task::LocalSet::new()
                .run_until(promote_writer(race, remove))
                .await
                .map_err(|error| format!("promotion race={race} remove={remove}: {error}"))?;
        }
    }
    Ok(())
}
