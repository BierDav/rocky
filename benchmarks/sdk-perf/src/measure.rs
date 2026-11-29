use std::time::{Duration, Instant};

const SPIN_MARGIN: Duration = Duration::from_micros(200);

#[derive(Default)]
pub struct Samples(Vec<Duration>);

impl Samples {
    pub fn push(&mut self, value: Duration) {
        self.0.push(value);
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn values(&self) -> &[Duration] {
        &self.0
    }
    pub fn summary(&self) -> serde_json::Value {
        let mut sorted = self.0.clone();
        sorted.sort_unstable();
        let rank = |quantile: f64| -> f64 {
            if sorted.is_empty() {
                return 0.0;
            }
            let position = (quantile * sorted.len() as f64).ceil() as usize;
            micros(sorted[position.clamp(1, sorted.len()) - 1])
        };
        let total: Duration = sorted.iter().sum();
        let mean = if sorted.is_empty() {
            0.0
        } else {
            micros(total) / sorted.len() as f64
        };
        serde_json::json!({
            "n": sorted.len(),
            "p50": rank(0.50),
            "p95": rank(0.95),
            "p99": rank(0.99),
            "max": rank(1.0),
            "mean": round(mean),
        })
    }
}

fn micros(value: Duration) -> f64 {
    round(value.as_secs_f64() * 1e6)
}

fn round(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

pub struct Pacer {
    start: Instant,
    interval: Duration,
    next: u32,
}

impl Pacer {
    pub fn new(interval: Duration) -> Self {
        Self {
            start: Instant::now() + interval,
            interval,
            next: 0,
        }
    }
    pub fn starting(start: Instant, interval: Duration) -> Self {
        Self {
            start,
            interval,
            next: 0,
        }
    }
    pub fn upcoming(&self) -> Instant {
        self.start + self.interval * self.next
    }
    pub fn wait(&mut self) -> Instant {
        let scheduled = self.upcoming();
        self.next += 1;
        let now = Instant::now();
        if scheduled > now + SPIN_MARGIN {
            std::thread::sleep(scheduled - now - SPIN_MARGIN);
        }
        while Instant::now() < scheduled {
            std::hint::spin_loop();
        }
        scheduled
    }
}

pub struct Report {
    pub rev: String,
    pub run: u32,
    pub process: String,
}

impl Report {
    pub fn failure(&self, scenario: &str, error: &str) {
        let line = serde_json::json!({
            "kind": "failure",
            "rev": self.rev,
            "run": self.run,
            "scenario": scenario,
            "error": error,
        });
        println!("{line}");
    }
    pub fn emit(
        &self,
        scenario: &str,
        variant: &str,
        metric: &str,
        samples: &Samples,
        extra: serde_json::Value,
    ) {
        let mut line = serde_json::json!({
            "kind": "result",
            "rev": self.rev,
            "run": self.run,
            "process": self.process,
            "scenario": scenario,
            "variant": variant,
            "metric": metric,
            "unit": "us",
        });
        if let (Some(line), Some(stats)) = (line.as_object_mut(), samples.summary().as_object()) {
            line.extend(stats.clone());
            if let Some(extra) = extra.as_object() {
                line.extend(extra.clone());
            }
        }
        println!("{line}");
        eprintln!(
            "{scenario}/{variant} {metric}: p50 {} p99 {} max {} us (n={}){}",
            line["p50"],
            line["p99"],
            line["max"],
            line["n"],
            line.get("ops_per_s")
                .map(|ops| format!(" {ops} ops/s"))
                .unwrap_or_default()
        );
    }
}

pub fn rate(count: usize, elapsed: Duration) -> f64 {
    round(count as f64 / elapsed.as_secs_f64())
}
