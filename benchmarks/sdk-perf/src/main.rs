mod local;
mod measure;
mod network;
#[cfg(feature = "probes")]
mod rebootstrap;
#[cfg(feature = "probes")]
mod reopen;
mod tables;
mod workload;

use measure::Report;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::Duration,
};
use workload::Fixture;

pub type Failure = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "usage:
  rocky-sdk-perf seed --dir DIR --rows N [--seed S] [--shape rebootstrap|pending]
  rocky-sdk-perf run --scenario NAME --fixture DIR --work DIR [--seed S] [--run R] [--rev REV] [--quick] [--drop-caches]
  rocky-sdk-perf scenarios";

const SCENARIOS: [&str; 12] = [
    "commit_small",
    "commit_to_event",
    "commit_rebootstrap",
    "open_rebootstrap",
    "rebootstrap_steady",
    "read",
    "read_import",
    "writes_sustained",
    "open",
    "sync",
    "bootstrap",
    "bootstrap_tables",
];

pub struct Context {
    pub runtime: tokio::runtime::Runtime,
    pub report: Report,
    pub fixture: Fixture,
    pub work: PathBuf,
    pub seed: u64,
    pub quick: bool,
    pub drop_caches: bool,
}

impl Context {
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }
    pub fn scaled(&self, full: usize) -> usize {
        if self.quick { (full / 10).max(1) } else { full }
    }
    pub fn scaled_duration(&self, full: Duration) -> Duration {
        if self.quick { full / 5 } else { full }
    }
    pub fn directory(&self, name: &str) -> PathBuf {
        self.work.join(name)
    }
}

struct Arguments {
    flags: HashMap<String, String>,
    switches: Vec<String>,
}

impl Arguments {
    fn parse(arguments: impl Iterator<Item = String>) -> Result<Self, Failure> {
        let mut flags = HashMap::new();
        let mut switches = Vec::new();
        let mut arguments = arguments.peekable();
        while let Some(argument) = arguments.next() {
            let name = argument
                .strip_prefix("--")
                .ok_or_else(|| format!("unexpected argument {argument}\n{USAGE}"))?
                .to_owned();
            match arguments.peek() {
                Some(value) if !value.starts_with("--") => {
                    flags.insert(name, arguments.next().unwrap_or_default());
                }
                _ => switches.push(name),
            }
        }
        Ok(Self { flags, switches })
    }
    fn required(&self, name: &str) -> Result<&str, Failure> {
        self.flags
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("missing --{name}\n{USAGE}").into())
    }
    fn number(&self, name: &str, default: u64) -> Result<u64, Failure> {
        self.flags
            .get(name)
            .map_or(Ok(default), |value| value.parse().map_err(Failure::from))
    }
    fn switch(&self, name: &str) -> bool {
        self.switches.iter().any(|switch| switch == name)
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, Failure> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}

fn seed(arguments: &Arguments) -> Result<(), Failure> {
    let directory = Path::new(arguments.required("dir")?);
    let rows = arguments.number("rows", 10_000)?;
    let seed = arguments.number("seed", 1)?;
    let started = std::time::Instant::now();
    match arguments.flags.get("shape").map(String::as_str) {
        None => drop(runtime()?.block_on(Fixture::create(directory, rows, seed))?),
        #[cfg(feature = "probes")]
        Some(name) => {
            let shape = reopen::Shape::named(name)
                .ok_or_else(|| format!("unknown fixture shape {name}"))?;
            runtime()?.block_on(reopen::seed(directory, rows, seed, shape))?
        }
        #[cfg(not(feature = "probes"))]
        Some(other) => return Err(format!("unknown fixture shape {other}").into()),
    }
    eprintln!(
        "seeded {rows} rows into {} in {:.1} s",
        directory.display(),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

fn run(arguments: &Arguments) -> Result<(), Failure> {
    let scenario = arguments.required("scenario")?;
    let work = PathBuf::from(arguments.required("work")?);
    if work.exists() {
        std::fs::remove_dir_all(&work)?;
    }
    std::fs::create_dir_all(&work)?;
    let context = Context {
        runtime: runtime()?,
        report: Report {
            rev: arguments
                .flags
                .get("rev")
                .cloned()
                .unwrap_or_else(|| "unknown".into()),
            run: u32::try_from(arguments.number("run", 1)?)?,
            process: scenario.into(),
        },
        fixture: Fixture::load(Path::new(arguments.required("fixture")?))?,
        work: work.clone(),
        seed: arguments.number("seed", 1)?,
        quick: arguments.switch("quick"),
        drop_caches: arguments.switch("drop-caches"),
    };
    let result = match scenario {
        "commit_small" => local::commit_small(&context),
        "commit_to_event" => local::commit_to_event(&context),
        #[cfg(feature = "probes")]
        "commit_rebootstrap" => rebootstrap::commit_rebootstrap(&context),
        #[cfg(feature = "probes")]
        "open_rebootstrap" => reopen::open_rebootstrap(&context),
        #[cfg(feature = "probes")]
        "rebootstrap_steady" => rebootstrap::rebootstrap_steady(&context),
        "read" => local::read(&context),
        "writes_sustained" => local::writes_sustained(&context),
        "open" => local::open(&context),
        "read_import" => network::read_import(&context),
        "sync" => network::sync(&context),
        "bootstrap" => network::bootstrap(&context),
        "bootstrap_tables" => tables::bootstrap_tables(&context),
        other => Err(format!("unknown scenario {other}; one of {SCENARIOS:?}").into()),
    };
    if let Err(error) = &result {
        context.report.failure(scenario, &error.to_string());
    }
    context.runtime.shutdown_timeout(Duration::from_secs(10));
    std::fs::remove_dir_all(&work)?;
    result
}

fn main() -> std::process::ExitCode {
    let mut arguments = std::env::args().skip(1);
    let command = arguments.next().unwrap_or_default();
    let result = Arguments::parse(arguments).and_then(|arguments| match command.as_str() {
        "seed" => seed(&arguments),
        "run" => run(&arguments),
        "scenarios" => {
            println!("{}", SCENARIOS.join("\n"));
            Ok(())
        }
        _ => Err(USAGE.into()),
    });
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
