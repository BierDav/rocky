use super::{Clock, Counts, Measured, Phase, Stage};
use std::{collections::BTreeMap, fmt::Write as _};

const HEADER: [&str; 15] = [
    "phase",
    "exch",
    "failed",
    "trips",
    "served",
    "refused",
    "pages req",
    "served",
    "refused",
    "staged",
    "imports",
    "restarts",
    "resets",
    "KiB",
    "sim s",
];

fn millis(duration: std::time::Duration) -> String {
    format!("{:.1}", duration.as_secs_f64() * 1000.0)
}

fn seconds(duration: std::time::Duration) -> String {
    format!("{:.1}", duration.as_secs_f64())
}

fn row(name: &str, counts: &Counts) -> Vec<String> {
    vec![
        name.to_owned(),
        counts.exchanges.to_string(),
        counts.failed_exchanges.to_string(),
        counts.round_trips.to_string(),
        counts.served.to_string(),
        counts.refused.to_string(),
        counts.pages_requested.to_string(),
        counts.pages_served.to_string(),
        counts.pages_refused.to_string(),
        counts.pages_staged.to_string(),
        counts.imports.to_string(),
        counts.restarts.to_string(),
        counts.cursor_resets.to_string(),
        (counts.bytes / 1024).to_string(),
        seconds(counts.simulated),
    ]
}

fn stage(text: &mut String, name: &str, stage: &Stage, clock: &Clock) {
    let tallied = &stage.tallied;
    let exchanges = &tallied.exchanges;
    let _ = writeln!(
        text,
        "\n{name}: {} simulated s, {} wall ms; {} exchanges ({} failed), {} links ({} refused), {} drains ({} waited, {} failed, {} simulated s)",
        seconds(stage.simulated),
        millis(clock.wall),
        exchanges.started,
        exchanges.failed,
        exchanges.links,
        exchanges.links_refused,
        exchanges.drains,
        exchanges.drain_waits,
        exchanges.drains_failed,
        seconds(exchanges.draining),
    );
    let mut rows = vec![
        HEADER
            .iter()
            .map(|cell| (*cell).to_owned())
            .chain(["wall ms".to_owned()])
            .collect::<Vec<_>>(),
    ];
    for phase in Phase::ALL {
        let mut cells = row(phase.name(), &tallied.phase(phase));
        cells.push(millis(
            clock.walls.phases.get(&phase).copied().unwrap_or_default(),
        ));
        rows.push(cells);
    }
    let widths: Vec<usize> = (0..rows[0].len())
        .map(|column| rows.iter().map(|row| row[column].len()).max().unwrap_or(0))
        .collect();
    for row in &rows {
        let mut line = String::new();
        for (column, cell) in row.iter().enumerate() {
            match column {
                0 => {
                    let _ = write!(line, "{cell:<width$}", width = widths[column]);
                }
                _ => {
                    let _ = write!(line, "  {cell:>width$}", width = widths[column]);
                }
            }
        }
        let _ = writeln!(text, "{}", line.trim_end());
    }
    let mut errors: BTreeMap<String, u64> = BTreeMap::new();
    for (kind, count) in &exchanges.errors {
        *errors.entry(format!("exchange ended: {kind}")).or_default() += count;
    }
    for phase in Phase::ALL {
        for (kind, count) in &tallied.phase(phase).errors {
            *errors
                .entry(format!("{}: {kind}", phase.name()))
                .or_default() += count;
        }
    }
    for failure in &stage.failures {
        *errors.entry(format!("pass failed: {failure}")).or_default() += 1;
    }
    for (kind, count) in errors {
        let _ = writeln!(text, "  {count:>5}  {kind}");
    }
}

pub(in crate::simulation) fn table(measured: &Measured) -> String {
    let counted = &measured.counted;
    let history = &counted.history;
    let mut text = format!(
        "catch-up seed {} {:?}\nhistory: {} scopes, {} signer logs ({} most in one scope), {} signers, {} rows, {} seals ({} refused), {} checkpoints, {} pruned, built in {} wall ms\n",
        measured.seed,
        measured.shape,
        history.scopes,
        history.logs,
        history.most_logs,
        history.signers,
        history.rows,
        history.seals,
        history.seals_refused,
        history.checkpoints,
        history.pruned,
        millis(measured.history),
    );
    let _ = writeln!(
        text,
        "outcome: caught up {} after {} passes with {} churn writes, converged {}{}",
        counted.caught_up,
        counted.passes,
        counted.churned,
        counted.converged,
        counted
            .stuck
            .as_ref()
            .map_or(String::new(), |stuck| format!(", stuck: {stuck}")),
    );
    stage(&mut text, "arrival", &counted.arrival, &measured.arrival);
    stage(&mut text, "catch-up", &counted.catch_up, &measured.catch_up);
    text
}

pub(in crate::simulation) fn json_lines(measured: &Measured) -> Vec<serde_json::Value> {
    let counted = &measured.counted;
    let shape = &measured.shape;
    let mut lines = vec![serde_json::json!({
        "type": "catch_up",
        "seed": measured.seed,
        "shape": {
            "arrival": format!("{:?}", shape.arrival),
            "scopes": shape.scopes,
            "servers": shape.servers,
            "eras": shape.eras,
            "races": shape.races,
            "rows": shape.rows,
            "spread": shape.spread,
            "churn": shape.churn,
            "rounds": shape.rounds,
        },
        "history": {
            "scopes": counted.history.scopes,
            "logs": counted.history.logs,
            "most_logs": counted.history.most_logs,
            "signers": counted.history.signers,
            "rows": counted.history.rows,
            "seals": counted.history.seals,
            "seals_refused": counted.history.seals_refused,
            "checkpoints": counted.history.checkpoints,
            "pruned": counted.history.pruned,
            "wall_ms": measured.history.as_secs_f64() * 1000.0,
        },
        "caught_up": counted.caught_up,
        "converged": counted.converged,
        "passes": counted.passes,
        "churned": counted.churned,
        "stuck": counted.stuck,
    })];
    for (name, stage, clock) in [
        ("arrival", &counted.arrival, &measured.arrival),
        ("catch_up", &counted.catch_up, &measured.catch_up),
    ] {
        let exchanges = &stage.tallied.exchanges;
        lines.push(serde_json::json!({
            "type": "stage",
            "stage": name,
            "simulated_s": stage.simulated.as_secs_f64(),
            "wall_ms": clock.wall.as_secs_f64() * 1000.0,
            "exchanges": exchanges.started,
            "failed": exchanges.failed,
            "errors": exchanges.errors,
            "links": exchanges.links,
            "links_refused": exchanges.links_refused,
            "drains": exchanges.drains,
            "drain_waits": exchanges.drain_waits,
            "drains_failed": exchanges.drains_failed,
            "draining_s": exchanges.draining.as_secs_f64(),
            "pass_failures": stage.failures,
        }));
        for phase in Phase::ALL {
            let counts = stage.tallied.phase(phase);
            lines.push(serde_json::json!({
                "type": "phase",
                "stage": name,
                "phase": phase.name(),
                "exchanges": counts.exchanges,
                "failed_exchanges": counts.failed_exchanges,
                "round_trips": counts.round_trips,
                "served": counts.served,
                "refused": counts.refused,
                "pages_requested": counts.pages_requested,
                "pages_served": counts.pages_served,
                "pages_refused": counts.pages_refused,
                "pages_staged": counts.pages_staged,
                "imports": counts.imports,
                "restarts": counts.restarts,
                "cursor_resets": counts.cursor_resets,
                "messages": counts.messages,
                "bytes": counts.bytes,
                "simulated_s": counts.simulated.as_secs_f64(),
                "wall_ms": clock.walls.phases.get(&phase).copied().unwrap_or_default().as_secs_f64() * 1000.0,
                "errors": counts.errors,
            }));
        }
    }
    lines
}
