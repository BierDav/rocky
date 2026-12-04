use super::*;

const SMALL: Shape = Shape {
    arrival: Arrival::Invited,
    scopes: 4,
    servers: 2,
    eras: 2,
    races: 1,
    rows: 1,
    spread: 3,
    churn: 2,
    rounds: 6,
};
const SEED: u64 = 1;
const SCOPES_ONE_OFFER_FRAME_HOLDS: usize = 33;
const REGRESSION: Shape = Shape {
    scopes: SCOPES_ONE_OFFER_FRAME_HOLDS,
    ..Shape::PRODUCTION
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Spent {
    passes: usize,
    exchanges: u64,
    failed_exchanges: u64,
    round_trips: u64,
    pages_requested: u64,
    pages_refused: u64,
    restarts: u64,
    cursor_resets: u64,
    drain_waits: u64,
    kib: u64,
}
impl Spent {
    fn of(counted: &Counted) -> Self {
        let mut spent = Self {
            passes: counted.passes,
            ..Self::default()
        };
        for stage in [&counted.arrival, &counted.catch_up] {
            let tallied = &stage.tallied;
            spent.exchanges += tallied.exchanges.started;
            spent.failed_exchanges += tallied.exchanges.failed;
            spent.drain_waits += tallied.exchanges.drain_waits;
            spent.round_trips += tallied.total(|counts| counts.round_trips);
            spent.kib += tallied.total(|counts| counts.bytes) / 1024;
            let pages = tallied.phase(Phase::CheckpointPages);
            spent.pages_requested += pages.pages_requested;
            spent.pages_refused += pages.pages_refused;
            spent.restarts += pages.restarts;
            spent.cursor_resets += pages.cursor_resets;
        }
        spent
    }
    fn over(&self, budget: &Self) -> Vec<String> {
        let checks = [
            ("passes", self.passes as u64, budget.passes as u64),
            ("exchanges", self.exchanges, budget.exchanges),
            (
                "failed exchanges",
                self.failed_exchanges,
                budget.failed_exchanges,
            ),
            ("round trips", self.round_trips, budget.round_trips),
            (
                "pages requested",
                self.pages_requested,
                budget.pages_requested,
            ),
            ("pages refused", self.pages_refused, budget.pages_refused),
            ("import restarts", self.restarts, budget.restarts),
            ("cursor resets", self.cursor_resets, budget.cursor_resets),
            ("drain waits", self.drain_waits, budget.drain_waits),
            ("KiB", self.kib, budget.kib),
        ];
        checks
            .into_iter()
            .filter(|(_, spent, allowed)| spent > allowed)
            .map(|(what, spent, allowed)| format!("{what}: {spent} > {allowed}"))
            .collect()
    }
}

fn catches_up_within(shape: Shape, budget: Spent) -> Result<(), Failure> {
    let measured = measure(SEED, shape)?;
    let table = report::table(&measured);
    println!("{table}");
    let counted = &measured.counted;
    assert!(
        counted.caught_up && counted.converged,
        "the newcomer did not catch up\n{table}"
    );
    let spent = Spent::of(counted);
    println!("{spent:?}");
    let over = spent.over(&budget);
    assert!(
        over.is_empty(),
        "catch-up spent more than main's budget: {over:?}\n{spent:?}\n{table}"
    );
    Ok(())
}

fn without_bytes(counted: &Counted) -> (Counted, u64) {
    let mut counted = counted.clone();
    let mut bytes = 0;
    for stage in [&mut counted.arrival, &mut counted.catch_up] {
        for counts in stage.tallied.phases.values_mut() {
            bytes += std::mem::take(&mut counts.bytes);
        }
    }
    (counted, bytes)
}

#[test]
fn a_small_catch_up_converges_and_repeats_its_counts() -> Result<(), Failure> {
    const BYTES_DRIFT_PER_MILLE: u64 = 10;
    for arrival in [Arrival::Invited, Arrival::Returning] {
        let shape = Shape { arrival, ..SMALL };
        let first = measure(7, shape)?;
        let table = report::table(&first);
        assert!(
            first.counted.caught_up && first.counted.converged,
            "{table}"
        );
        assert!(
            Spent::of(&first.counted).round_trips > 0,
            "the tally saw no round trips\n{table}"
        );
        let (counted, bytes) = without_bytes(&first.counted);
        let (again, bytes_again) = without_bytes(&measure(7, shape)?.counted);
        assert_eq!(counted, again, "{table}");
        assert!(
            bytes.abs_diff(bytes_again) * 1000 <= bytes * BYTES_DRIFT_PER_MILLE,
            "message bytes drift past 1%: {bytes} then {bytes_again}"
        );
    }
    Ok(())
}

#[test]
#[ignore = "a fresh join to 33 scopes of production history catches up within main's counts, about 10 min in release: cargo test --release -p rocky-sdk --lib simulation::catch_up::tests::a_fresh_join_catches_up_within_budget -- --ignored --nocapture"]
fn a_fresh_join_catches_up_within_budget() -> Result<(), Failure> {
    catches_up_within(
        REGRESSION,
        Spent {
            passes: 1,
            exchanges: 14,
            failed_exchanges: 2,
            round_trips: 1_850,
            pages_requested: 57,
            pages_refused: 7,
            restarts: 7,
            cursor_resets: 2,
            drain_waits: 2,
            kib: 6_800,
        },
    )
}

#[test]
#[ignore = "a member offline across the seals and compactions of 33 scopes of production history catches up within main's counts, about 10 min in release: cargo test --release -p rocky-sdk --lib simulation::catch_up::tests::a_returning_member_catches_up_within_budget -- --ignored --nocapture"]
fn a_returning_member_catches_up_within_budget() -> Result<(), Failure> {
    catches_up_within(
        Shape {
            arrival: Arrival::Returning,
            ..REGRESSION
        },
        Spent {
            passes: 1,
            exchanges: 11,
            failed_exchanges: 5,
            round_trips: 4_600,
            pages_requested: 41,
            pages_refused: 3,
            restarts: 3,
            cursor_resets: 2,
            drain_waits: 2,
            kib: 22_300,
        },
    )
}

fn requested(name: &str, default: usize) -> usize {
    std::env::var(format!("ROCKY_CATCH_UP_{name}"))
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

#[test]
#[ignore = "benchmarks/catch-up/run.py drives it: prints a per-phase table and appends JSON lines to ROCKY_CATCH_UP_OUT; ROCKY_CATCH_UP_ARRIVAL (invited, returning or both), _SEED, _SCOPES, _SERVERS, _ERAS, _RACES, _ROWS, _SPREAD, _CHURN, _ROUNDS"]
fn catch_up_bench() -> Result<(), Failure> {
    let base = Shape::PRODUCTION;
    let arrivals = match std::env::var("ROCKY_CATCH_UP_ARRIVAL").as_deref() {
        Ok("invited") => vec![Arrival::Invited],
        Ok("returning") => vec![Arrival::Returning],
        _ => vec![Arrival::Invited, Arrival::Returning],
    };
    let seed = requested("SEED", SEED as usize) as u64;
    for arrival in arrivals {
        let shape = Shape {
            arrival,
            scopes: requested("SCOPES", base.scopes),
            servers: requested("SERVERS", base.servers),
            eras: requested("ERAS", base.eras),
            races: requested("RACES", base.races),
            rows: requested("ROWS", base.rows),
            spread: requested("SPREAD", base.spread),
            churn: requested("CHURN", base.churn),
            rounds: requested("ROUNDS", base.rounds),
        };
        let measured = measure(seed, shape)?;
        println!("{}", report::table(&measured));
        if let Ok(path) = std::env::var("ROCKY_CATCH_UP_OUT") {
            use std::io::Write as _;
            let mut out = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            for line in report::json_lines(&measured) {
                writeln!(out, "{line}")?;
            }
        }
    }
    Ok(())
}
