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

#[test]
fn a_small_catch_up_counts_the_same_twice() -> Result<(), Failure> {
    for arrival in [Arrival::Invited, Arrival::Returning] {
        let shape = Shape { arrival, ..SMALL };
        let first = measure(7, shape)?;
        eprintln!("{}", report::table(&first));
        let second = measure(7, shape)?;
        assert_eq!(first.counted, second.counted);
    }
    Ok(())
}

fn requested(name: &str, default: usize) -> usize {
    std::env::var(format!("ROCKY_CATCH_UP_{name}"))
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

#[test]
#[ignore = "benchmark: prints a per-phase table, appends JSON lines to ROCKY_CATCH_UP_OUT; ROCKY_CATCH_UP_ARRIVAL (invited, returning or both), _SEED, _SCOPES, _SERVERS, _ERAS, _RACES, _ROWS, _SPREAD, _CHURN, _ROUNDS: cargo test --release -p rocky-sdk --lib simulation::catch_up::tests::catch_up_bench -- --ignored --nocapture"]
fn catch_up_bench() -> Result<(), Failure> {
    let base = Shape::PRODUCTION;
    let arrivals = match std::env::var("ROCKY_CATCH_UP_ARRIVAL").as_deref() {
        Ok("invited") => vec![Arrival::Invited],
        Ok("returning") => vec![Arrival::Returning],
        _ => vec![Arrival::Invited, Arrival::Returning],
    };
    let seed = requested("SEED", 1) as u64;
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
