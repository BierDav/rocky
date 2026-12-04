mod report;
mod tally;
mod tests;

use super::{
    cluster::{Member, SCHEMA},
    schedule::node_name,
};
use crate::{Failure, SqlValue, transport::memory::Hub};
use rocky_core::BlockerKind;
use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, Instant},
};
use tally::Tally;
pub(super) use tally::{Counts, Exchanges, Phase, Tallied, Walls, error_kind};
use tracing_subscriber::layer::SubscriberExt;

const STEP: Duration = Duration::from_millis(1);
const STALLED_AFTER: Duration = Duration::from_secs(24 * 3600);
const CHURN_YIELDS: usize = 4;
const SETTLE_ROUNDS: usize = 4;
const NESTED_SEALS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Arrival {
    Invited,
    Returning,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Shape {
    pub(super) arrival: Arrival,
    pub(super) scopes: usize,
    pub(super) servers: usize,
    pub(super) eras: usize,
    pub(super) races: usize,
    pub(super) rows: usize,
    pub(super) spread: usize,
    pub(super) churn: usize,
    pub(super) rounds: usize,
}
impl Shape {
    pub(super) const PRODUCTION: Self = Self {
        arrival: Arrival::Invited,
        scopes: 49,
        servers: 3,
        eras: 12,
        races: 10,
        rows: 1,
        spread: 8,
        churn: 6,
        rounds: 30,
    };
    fn lists(&self) -> Vec<String> {
        (0..self.scopes.saturating_sub(1))
            .map(|list| format!("l{list:02}"))
            .collect()
    }
    fn races_in(&self, era: usize) -> bool {
        era < self.races
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct History {
    pub(super) scopes: usize,
    pub(super) logs: usize,
    pub(super) most_logs: usize,
    pub(super) signers: usize,
    pub(super) rows: usize,
    pub(super) seals: usize,
    pub(super) seals_refused: usize,
    pub(super) checkpoints: usize,
    pub(super) pruned: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Stage {
    pub(super) tallied: Tallied,
    pub(super) simulated: Duration,
    pub(super) failures: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Counted {
    pub(super) history: History,
    pub(super) arrival: Stage,
    pub(super) catch_up: Stage,
    pub(super) passes: usize,
    pub(super) caught_up: bool,
    pub(super) converged: bool,
    pub(super) churned: usize,
    pub(super) stuck: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Clock {
    pub(super) wall: Duration,
    pub(super) walls: Walls,
}

pub(super) struct Measured {
    pub(super) seed: u64,
    pub(super) shape: Shape,
    pub(super) counted: Counted,
    pub(super) arrival: Clock,
    pub(super) catch_up: Clock,
    pub(super) history: Duration,
}

pub(super) fn measure(seed: u64, shape: Shape) -> Result<Measured, Failure> {
    let thread = std::thread::Builder::new()
        .name(format!("catch-up-{seed}"))
        .spawn(move || -> Result<Measured, Failure> {
            let tally = Tally::default();
            let _counted = tracing::subscriber::set_default(
                tracing_subscriber::registry().with(tally.clone()),
            );
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()?;
            tokio::task::LocalSet::new().block_on(&runtime, run(seed, shape, tally))
        })?;
    match thread.join() {
        Ok(measured) => measured,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

struct Cluster {
    hub: Arc<Hub>,
    servers: Vec<Member>,
    newcomer: Member,
    lists: Vec<String>,
    draws: crate::transport::memory::Draws,
    written: usize,
    history: History,
}

async fn run(seed: u64, shape: Shape, tally: Tally) -> Result<Measured, Failure> {
    let _replays_seed_on_this_thread = rocky_platform::entropy::simulation::seed(seed);
    let root = tempfile::tempdir()?;
    let mut cluster = Cluster {
        hub: Arc::new(Hub::seeded(seed)),
        servers: (0..shape.servers.max(1))
            .map(|server| Member::new(root.path(), &node_name(server), SCHEMA))
            .collect(),
        newcomer: Member::new(root.path(), &node_name(shape.servers.max(1)), SCHEMA),
        lists: shape.lists(),
        draws: crate::transport::memory::Draws::new(seed),
        written: 0,
        history: History::default(),
    };
    let started = Instant::now();
    stalling(cluster.build(&shape)).await??;
    let history_wall = started.elapsed();
    let held = cluster.rows(&cluster.servers[0]).await?;
    cluster.history.rows = held.len();
    cluster.observe_history().await?;
    let history = cluster.history.clone();
    tally.take();

    let (simulated, wall) = (tokio::time::Instant::now(), Instant::now());
    let mut arrival = Stage::default();
    if let Err(error) = stalling(cluster.arrive(shape.arrival)).await? {
        arrival.failures.push(error_kind(&error.to_string()));
    }
    let (tallied, walls) = tally.take();
    arrival.tallied = tallied;
    arrival.simulated = simulated.elapsed();
    let arrival_clock = Clock {
        wall: wall.elapsed(),
        walls,
    };

    let (simulated, wall) = (tokio::time::Instant::now(), Instant::now());
    let mut catch_up = Stage::default();
    let mut passes = 0;
    let mut caught_up = cluster.newcomer.running.is_some() && cluster.caught_up(&held).await;
    let mut churned = 0;
    while !caught_up && passes < shape.rounds && cluster.newcomer.running.is_some() {
        passes += 1;
        rocky_platform::entropy::simulation::pass(STEP);
        let database = cluster.newcomer.database()?.clone();
        let (synced, churn) =
            stalling(async { tokio::join!(database.sync_now(), cluster.churn(shape.churn)) })
                .await?;
        churned += churn?;
        if let Err(error) = synced
            && !matches!(
                error.kind(),
                crate::ErrorKind::Service(crate::ServiceError::NoPeerReached(_))
            )
        {
            catch_up.failures.push(error_kind(&error.to_string()));
        }
        caught_up = cluster.caught_up(&held).await;
        if !caught_up {
            tally.paused(stalling(cluster.sync_servers(true))).await??;
        }
    }
    let (tallied, walls) = tally.take();
    catch_up.tallied = tallied;
    catch_up.simulated = simulated.elapsed();
    let catch_up_clock = Clock {
        wall: wall.elapsed(),
        walls,
    };

    let (converged, stuck) = match caught_up {
        true => tally.paused(stalling(cluster.settle())).await?,
        false => (false, Some(cluster.describe().await)),
    };
    cluster.stop().await;
    Ok(Measured {
        seed,
        shape,
        counted: Counted {
            history,
            arrival,
            catch_up,
            passes,
            caught_up,
            converged,
            churned,
            stuck,
        },
        arrival: arrival_clock,
        catch_up: catch_up_clock,
        history: history_wall,
    })
}

async fn stalling<T>(work: impl Future<Output = T>) -> Result<T, Failure> {
    tokio::time::timeout(STALLED_AFTER, work)
        .await
        .map_err(|_| "the simulation stalled".into())
}

fn text(value: &str) -> SqlValue {
    SqlValue::Text(value.into())
}

impl Cluster {
    async fn build(&mut self, shape: &Shape) -> Result<(), Failure> {
        let hub = self.hub.clone();
        self.servers[0].create(&hub).await?;
        for list in &self.lists {
            self.servers[0]
                .database()?
                .create_partition(&crate::Partition::new("list", vec![text(list)]))
                .await?;
        }
        for server in 1..self.servers.len() {
            self.admit_server(server).await?;
        }
        if shape.arrival == Arrival::Returning {
            self.invite_newcomer().await?;
            self.newcomer.sync().await?;
            self.newcomer.close().await?;
        }
        self.sync_servers(false).await?;
        for era in 0..shape.eras {
            for server in 0..self.servers.len() {
                self.write_era(server, shape).await?;
            }
            self.sync_servers(false).await?;
            match shape.races_in(era) {
                true => self.race().await?,
                false => self.seal(0).await,
            }
            self.sync_servers(false).await?;
            for server in 0..self.servers.len() {
                self.compact(server).await;
            }
            self.sync_servers(false).await?;
        }
        Ok(())
    }
    async fn admit_server(&mut self, server: usize) -> Result<(), Failure> {
        let code = self.servers[0]
            .database()?
            .invite(crate::Invite::new(crate::Access::Full))
            .await?
            .code;
        let hub = self.hub.clone();
        self.servers[server].join(&hub, &code).await?;
        let person = self.servers[server]
            .database()?
            .status()
            .await?
            .authority
            .principal;
        let root = self.servers[0]
            .root
            .clone()
            .ok_or("the owner holds no root key")?;
        self.servers[0].database()?.make_admin(person, root).await?;
        self.servers[server].database()?.renew().await?;
        self.introduce_server(server).await
    }
    async fn invite_newcomer(&mut self) -> Result<(), Failure> {
        let code = self.servers[0]
            .database()?
            .invite(crate::Invite::new(crate::Access::Full))
            .await?
            .code;
        let hub = self.hub.clone();
        self.newcomer.join(&hub, &code).await?;
        self.introduce_newcomer().await
    }
    async fn introduce_server(&self, server: usize) -> Result<(), Failure> {
        let contact = self.servers[server].contact().await?;
        for other in (0..self.servers.len()).filter(|other| *other != server) {
            if self.servers[other].running.is_none() {
                continue;
            }
            self.servers[other].database()?.add_peer(&contact).await?;
            self.servers[server]
                .database()?
                .add_peer(&self.servers[other].contact().await?)
                .await?;
        }
        Ok(())
    }
    async fn introduce_newcomer(&self) -> Result<(), Failure> {
        let contact = self.newcomer.contact().await?;
        for server in &self.servers {
            server.database()?.add_peer(&contact).await?;
            self.newcomer
                .database()?
                .add_peer(&server.contact().await?)
                .await?;
        }
        Ok(())
    }
    async fn arrive(&mut self, arrival: Arrival) -> Result<(), Failure> {
        match arrival {
            Arrival::Invited => self.invite_newcomer().await,
            Arrival::Returning => {
                let hub = self.hub.clone();
                self.newcomer.open(&hub).await
            }
        }
    }
    async fn write_era(&mut self, server: usize, shape: &Shape) -> Result<(), Failure> {
        let offset = self.draws.below(self.lists.len().max(1) as u64) as usize;
        let mut lists = self.lists.clone();
        lists.rotate_left(offset);
        for touched in lists.chunks(shape.spread.max(1)) {
            for _ in 0..shape.rows {
                self.write(server, touched).await?;
            }
        }
        Ok(())
    }
    async fn write(&mut self, server: usize, lists: &[String]) -> Result<(), Failure> {
        rocky_platform::entropy::simulation::pass(STEP);
        self.written += 1;
        let key = format!("w{:06}", self.written);
        let lists = lists.to_vec();
        self.servers[server]
            .database()?
            .write(async |transaction| {
                transaction
                    .execute(
                        "INSERT INTO items(key, title) VALUES(?, ?)",
                        vec![text(&key), text(&key)],
                    )
                    .await?;
                for list in &lists {
                    transaction
                        .execute(
                            "INSERT INTO parts(list, key) VALUES(?, ?)",
                            vec![text(list), text(&key)],
                        )
                        .await?;
                }
                Ok::<_, Failure>(())
            })
            .await
    }
    async fn seal(&mut self, server: usize) {
        rocky_platform::entropy::simulation::pass(STEP);
        let sealed = match self.servers[server].database() {
            Ok(database) => database.seal().await.is_ok(),
            Err(_) => false,
        };
        match sealed {
            true => self.history.seals += 1,
            false => self.history.seals_refused += 1,
        }
    }
    async fn compact(&mut self, server: usize) {
        rocky_platform::entropy::simulation::pass(STEP);
        if let Ok(database) = self.servers[server].database()
            && let Ok(report) = database.compact(0).await
        {
            self.history.pruned += report.pruned;
        }
    }
    fn servers_down(&self, down: bool) {
        for a in 0..self.servers.len() {
            for b in a + 1..self.servers.len() {
                self.hub.set_down(&node_name(a), &node_name(b), down);
            }
        }
    }
    async fn race(&mut self) -> Result<(), Failure> {
        self.servers_down(true);
        for server in 0..self.servers.len() {
            for _ in 0..NESTED_SEALS {
                self.seal(server).await;
                let list = self.draws.below(self.lists.len().max(1) as u64) as usize;
                let touched: Vec<String> = self.lists.iter().skip(list).take(1).cloned().collect();
                self.write(server, &touched).await?;
            }
        }
        self.servers_down(false);
        self.sync_servers(false).await?;
        Ok(())
    }
    async fn sync_servers(&self, isolated: bool) -> Result<(), Failure> {
        let newcomer = &self.newcomer.name;
        if isolated {
            for server in &self.servers {
                self.hub.set_down(&server.name, newcomer, true);
            }
        }
        let mut synced = Ok(());
        for server in &self.servers {
            rocky_platform::entropy::simulation::pass(STEP);
            if let Err(error) = server.sync().await {
                synced = Err(error.into());
                break;
            }
        }
        if isolated {
            for server in &self.servers {
                self.hub.set_down(&server.name, newcomer, false);
            }
        }
        synced
    }
    async fn churn(&mut self, writes: usize) -> Result<usize, Failure> {
        let mut churned = 0;
        for step in 0..writes {
            for _ in 0..CHURN_YIELDS {
                tokio::task::yield_now().await;
            }
            let server = self.draws.below(self.servers.len() as u64) as usize;
            let list = self.draws.below(self.lists.len().max(1) as u64) as usize;
            let touched: Vec<String> = self.lists.iter().skip(list).take(2).cloned().collect();
            self.write(server, &touched).await?;
            churned += 1;
            if step % 3 == 2 {
                self.compact(server).await;
            }
        }
        self.seal(0).await;
        for server in 0..self.servers.len() {
            for _ in 0..CHURN_YIELDS {
                tokio::task::yield_now().await;
            }
            self.compact(server).await;
        }
        Ok(churned)
    }
    async fn rows(&self, member: &Member) -> Result<BTreeSet<(String, String)>, Failure> {
        let database = member.database()?;
        let mut held = BTreeSet::new();
        for (sql, list) in [
            ("SELECT list, key FROM parts", true),
            ("SELECT key, key FROM items", false),
        ] {
            for row in database.query(sql, Vec::new()).await?.collect().await? {
                let key: String = row.get_at(1)?;
                let list = match list {
                    true => row.get_at(0)?,
                    false => String::new(),
                };
                held.insert((list, key));
            }
        }
        Ok(held)
    }
    async fn blockers(&self) -> Vec<rocky_core::Blocker> {
        match self
            .newcomer
            .running
            .as_ref()
            .and_then(|running| running.node.upgrade())
        {
            Some(node) => node.blockers().await.unwrap_or_default(),
            None => Vec::new(),
        }
    }
    async fn caught_up(&self, held: &BTreeSet<(String, String)>) -> bool {
        let waiting = self.blockers().await.iter().any(|blocker| {
            matches!(
                blocker.kind,
                BlockerKind::SealRebootstrap { .. } | BlockerKind::StagedImport { .. }
            )
        });
        !waiting
            && self
                .rows(&self.newcomer)
                .await
                .is_ok_and(|rows| rows.is_superset(held))
    }
    async fn settle(&self) -> (bool, Option<String>) {
        for _ in 0..SETTLE_ROUNDS {
            let _ = self.sync_servers(false).await;
            if let Ok(database) = self.newcomer.database() {
                let _ = database.sync_now().await;
            }
            let _ = self.sync_servers(false).await;
            let (Ok(served), Ok(held)) = (
                self.rows(&self.servers[0]).await,
                self.rows(&self.newcomer).await,
            ) else {
                continue;
            };
            if served == held {
                return (true, None);
            }
        }
        (false, Some(self.describe().await))
    }
    async fn describe(&self) -> String {
        let mut kinds: Vec<String> = self
            .blockers()
            .await
            .iter()
            .map(|blocker| format!("{:?}", blocker.kind))
            .map(|kind| {
                kind.split([' ', '{', '('])
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect();
        kinds.sort();
        kinds.dedup();
        let rows = match self.rows(&self.newcomer).await {
            Ok(rows) => format!("{} rows", rows.len()),
            Err(error) => format!("unreadable: {}", error_kind(&error.to_string())),
        };
        format!("blockers {kinds:?}, {rows}")
    }
    async fn observe_history(&mut self) -> Result<(), Failure> {
        let node = self.servers[0]
            .running
            .as_ref()
            .and_then(|running| running.node.upgrade())
            .ok_or("the owner is not running")?;
        let scopes = node.scopes();
        let mut signers = BTreeSet::new();
        self.history.scopes = scopes.len();
        for scope in scopes {
            let frontier = node.replica.frontier(scope).await?;
            self.history.logs += frontier.logs.len();
            self.history.most_logs = self.history.most_logs.max(frontier.logs.len());
            signers.extend(frontier.logs.iter().map(|log| log.author));
        }
        drop(node);
        self.history.signers = signers.len();
        let inspection = self.servers[0].database()?.inspect_tips().await?;
        self.history.checkpoints = inspection
            .seals
            .iter()
            .map(|seal| seal.checkpoints.len())
            .sum();
        Ok(())
    }
    async fn stop(&mut self) {
        let _ = self.newcomer.close().await;
        for server in &mut self.servers {
            let _ = server.close().await;
        }
    }
}
