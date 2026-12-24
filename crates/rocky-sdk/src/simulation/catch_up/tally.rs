use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tracing::{
    Metadata, Subscriber,
    field::{Field, Visit},
    span,
    subscriber::Interest,
};
use tracing_subscriber::{Layer, layer::Context, registry::LookupSpan};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::simulation) enum Phase {
    Admission,
    TipGraph,
    CheckpointPages,
    Rows,
    HeldChanges,
    Publication,
    Replies,
}
impl Phase {
    pub(in crate::simulation) const ALL: [Self; 7] = [
        Self::Admission,
        Self::TipGraph,
        Self::CheckpointPages,
        Self::Rows,
        Self::HeldChanges,
        Self::Publication,
        Self::Replies,
    ];
    fn of(family: &str) -> Self {
        match family {
            "opening" | "revocations" | "holdings" | "chains" | "link state" | "ready"
            | "contacts" | "delivery" => Self::Admission,
            "tips" | "placements" => Self::TipGraph,
            "checkpoints" => Self::CheckpointPages,
            "rows" | "frontiers" => Self::Rows,
            "held changes" => Self::HeldChanges,
            "publication" => Self::Publication,
            _ => Self::Replies,
        }
    }
    pub(in crate::simulation) fn name(self) -> &'static str {
        match self {
            Self::Admission => "admission",
            Self::TipGraph => "tip graph",
            Self::CheckpointPages => "checkpoint pages",
            Self::Rows => "row reconciliation",
            Self::HeldChanges => "held changes",
            Self::Publication => "publication",
            Self::Replies => "replies",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::simulation) struct Counts {
    pub(in crate::simulation) exchanges: u64,
    pub(in crate::simulation) round_trips: u64,
    pub(in crate::simulation) served: u64,
    pub(in crate::simulation) refused: u64,
    pub(in crate::simulation) pages_requested: u64,
    pub(in crate::simulation) pages_served: u64,
    pub(in crate::simulation) pages_refused: u64,
    pub(in crate::simulation) pages_staged: u64,
    pub(in crate::simulation) imports: u64,
    pub(in crate::simulation) restarts: u64,
    pub(in crate::simulation) cursor_resets: u64,
    pub(in crate::simulation) failed_exchanges: u64,
    pub(in crate::simulation) errors: BTreeMap<String, u64>,
    pub(in crate::simulation) messages: u64,
    pub(in crate::simulation) bytes: u64,
    pub(in crate::simulation) simulated: Duration,
}
impl Counts {
    fn error(&mut self, kind: String) {
        *self.errors.entry(kind).or_default() += 1;
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::simulation) struct Exchanges {
    pub(in crate::simulation) started: u64,
    pub(in crate::simulation) failed: u64,
    pub(in crate::simulation) errors: BTreeMap<String, u64>,
    pub(in crate::simulation) links: u64,
    pub(in crate::simulation) links_refused: u64,
    pub(in crate::simulation) drains: u64,
    pub(in crate::simulation) drain_waits: u64,
    pub(in crate::simulation) drains_failed: u64,
    pub(in crate::simulation) simulated: Duration,
    pub(in crate::simulation) draining: Duration,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::simulation) struct Tallied {
    pub(in crate::simulation) phases: BTreeMap<Phase, Counts>,
    pub(in crate::simulation) exchanges: Exchanges,
}
impl Tallied {
    pub(in crate::simulation) fn phase(&self, phase: Phase) -> Counts {
        self.phases.get(&phase).cloned().unwrap_or_default()
    }
    pub(in crate::simulation) fn total(&self, of: impl Fn(&Counts) -> u64) -> u64 {
        self.phases.values().map(of).sum()
    }
}

#[derive(Clone, Debug, Default)]
pub(in crate::simulation) struct Walls {
    pub(in crate::simulation) phases: BTreeMap<Phase, Duration>,
    pub(in crate::simulation) exchanges: Duration,
    pub(in crate::simulation) draining: Duration,
}

#[derive(Default)]
struct State {
    tallied: Tallied,
    walls: Walls,
}

#[derive(Clone, Default)]
pub(in crate::simulation) struct Tally {
    state: Arc<Mutex<State>>,
    paused: Arc<AtomicBool>,
}
impl Tally {
    pub(in crate::simulation) fn take(&self) -> (Tallied, Walls) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = std::mem::take(&mut *state);
        (taken.tallied, taken.walls)
    }
    pub(in crate::simulation) async fn paused<T>(&self, work: impl Future<Output = T>) -> T {
        self.paused.store(true, Ordering::Relaxed);
        let done = work.await;
        self.paused.store(false, Ordering::Relaxed);
        done
    }
    fn update(&self, change: impl FnOnce(&mut State)) {
        if self.paused.load(Ordering::Relaxed) {
            return;
        }
        change(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

const SPANS: [&str; 11] = [
    "exchange",
    "admission",
    "ready",
    "session",
    "serve",
    "request",
    "checkpoint_export",
    "checkpoint_import",
    "checkpoint_pages",
    "drain",
    "page_apply",
];
const DISPATCHED: &str = "dispatched";

fn watched(metadata: &Metadata<'_>) -> bool {
    match metadata.is_event() {
        true => metadata.name() == DISPATCHED,
        false => SPANS.contains(&metadata.name()),
    }
}

#[derive(Default)]
struct Fields(BTreeMap<&'static str, String>);
impl Fields {
    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
    fn flag(&self, name: &str) -> bool {
        self.get(name) == Some("true")
    }
    fn number(&self, name: &str) -> u64 {
        self.get(name)
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    }
    fn failed(&self) -> bool {
        self.get("outcome").is_some_and(|outcome| outcome != "ok")
    }
    fn succeeded(&self) -> bool {
        self.get("outcome") == Some("ok")
    }
    fn kind(&self) -> String {
        match (self.get("outcome"), self.get("reason"), self.get("error")) {
            (Some(outcome), Some(reason), _) => format!("{outcome} {reason}"),
            (_, None, Some(error)) => error_kind(error),
            (Some(outcome), None, None) => outcome.to_owned(),
            (None, _, _) => "unfinished".into(),
        }
    }
}
impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name(), format!("{value:?}"));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name(), value.to_owned());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name(), value.to_string());
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name(), value.to_string());
    }
}

pub(in crate::simulation) fn error_kind(text: &str) -> String {
    let mut kind = String::new();
    for word in text.split_whitespace() {
        let identifying = word.chars().filter(char::is_ascii_hexdigit).count() >= 8
            || word.chars().any(|letter| letter.is_ascii_digit());
        if !kind.is_empty() {
            kind.push(' ');
        }
        kind.push_str(if identifying { "#" } else { word });
        if kind.len() >= 72 {
            break;
        }
    }
    kind
}

struct Opened {
    fields: Fields,
    simulated: tokio::time::Instant,
    wall: std::time::Instant,
}
#[derive(Default)]
struct Touched {
    phases: BTreeSet<Phase>,
    last: Option<Phase>,
}

impl<S> Layer<S> for Tally
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
{
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        match watched(metadata) {
            true => Interest::always(),
            false => Interest::never(),
        }
    }
    fn enabled(&self, metadata: &Metadata<'_>, _: Context<'_, S>) -> bool {
        watched(metadata)
    }
    fn on_new_span(
        &self,
        attributes: &span::Attributes<'_>,
        id: &span::Id,
        context: Context<'_, S>,
    ) {
        let Some(span) = context.span(id) else {
            return;
        };
        let mut fields = Fields::default();
        attributes.record(&mut fields);
        let mut extensions = span.extensions_mut();
        extensions.insert(Opened {
            fields,
            simulated: tokio::time::Instant::now(),
            wall: std::time::Instant::now(),
        });
        if span.name() == "exchange" {
            extensions.insert(Touched::default());
        }
    }
    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, context: Context<'_, S>) {
        if let Some(span) = context.span(id)
            && let Some(opened) = span.extensions_mut().get_mut::<Opened>()
        {
            values.record(&mut opened.fields);
        }
    }
    fn on_event(&self, event: &tracing::Event<'_>, context: Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let serving = context
            .event_span(event)
            .into_iter()
            .flat_map(|span| span.scope())
            .find(|span| span.name() == "serve")
            .and_then(|span| {
                span.extensions()
                    .get::<Opened>()
                    .and_then(|opened| opened.fields.get("family").map(Phase::of))
            });
        let phase = match (fields.flag("serving"), serving) {
            (true, Some(phase)) => phase,
            _ => Phase::of(fields.get("family").unwrap_or_default()),
        };
        let bytes = fields.number("bytes");
        self.update(|state| {
            let counts = state.tallied.phases.entry(phase).or_default();
            counts.messages += 1;
            counts.bytes += bytes;
        });
    }
    fn on_close(&self, id: span::Id, context: Context<'_, S>) {
        let Some(span) = context.span(&id) else {
            return;
        };
        let Some(opened) = span.extensions_mut().remove::<Opened>() else {
            return;
        };
        let simulated = opened.simulated.elapsed();
        let wall = opened.wall.elapsed();
        let fields = &opened.fields;
        let touch = |phase: Phase| {
            if let Some(exchange) = span.scope().skip(1).find(|span| span.name() == "exchange")
                && let Some(touched) = exchange.extensions_mut().get_mut::<Touched>()
            {
                touched.phases.insert(phase);
                touched.last = Some(phase);
            }
        };
        match span.name() {
            "exchange" => {
                let touched = span
                    .extensions_mut()
                    .remove::<Touched>()
                    .unwrap_or_default();
                let failed = fields.failed();
                let kind = fields.kind();
                self.update(|state| {
                    let exchanges = &mut state.tallied.exchanges;
                    exchanges.started += 1;
                    exchanges.simulated += simulated;
                    state.walls.exchanges += wall;
                    if failed {
                        exchanges.failed += 1;
                        *exchanges.errors.entry(kind.clone()).or_default() += 1;
                    }
                    for phase in &touched.phases {
                        let counts = state.tallied.phases.entry(*phase).or_default();
                        counts.exchanges += 1;
                        if failed && touched.last == Some(*phase) {
                            counts.failed_exchanges += 1;
                            counts.error(format!("exchange: {kind}"));
                        }
                    }
                });
            }
            "admission" | "ready" => {
                touch(Phase::Admission);
                let admission = span.name() == "admission";
                self.update(|state| {
                    if admission {
                        state.tallied.exchanges.links += 1;
                        state.tallied.exchanges.links_refused += u64::from(fields.failed());
                    }
                    let counts = state.tallied.phases.entry(Phase::Admission).or_default();
                    counts.round_trips += u64::from(fields.flag("dialing"));
                    counts.simulated += simulated;
                    *state.walls.phases.entry(Phase::Admission).or_default() += wall;
                    if fields.failed() {
                        counts.error(format!("{}: {}", span.name(), fields.kind()));
                    }
                });
            }
            "request" => {
                let phase = Phase::of(fields.get("family").unwrap_or_default());
                touch(phase);
                self.update(|state| {
                    let counts = state.tallied.phases.entry(phase).or_default();
                    counts.round_trips += 1;
                    counts.simulated += simulated;
                    *state.walls.phases.entry(phase).or_default() += wall;
                    if fields.failed() {
                        counts.error(format!("request: {}", fields.kind()));
                    }
                });
            }
            "serve" => {
                let phase = Phase::of(fields.get("family").unwrap_or_default());
                self.update(|state| {
                    let counts = state.tallied.phases.entry(phase).or_default();
                    counts.served += 1;
                    if fields.failed() {
                        counts.refused += 1;
                        counts.error(format!("refused: {}", fields.kind()));
                    }
                });
            }
            "checkpoint_export" => self.update(|state| {
                let counts = state
                    .tallied
                    .phases
                    .entry(Phase::CheckpointPages)
                    .or_default();
                counts.pages_requested += 1;
                counts.pages_served += u64::from(fields.succeeded());
                counts.pages_refused += u64::from(fields.failed());
                if !fields.succeeded() {
                    counts.error(format!("page export: {}", fields.kind()));
                }
            }),
            "checkpoint_import" => {
                touch(Phase::CheckpointPages);
                self.update(|state| {
                    let counts = state
                        .tallied
                        .phases
                        .entry(Phase::CheckpointPages)
                        .or_default();
                    counts.imports += 1;
                    counts.restarts += u64::from(fields.flag("replaced"));
                    counts.cursor_resets += u64::from(fields.flag("cursor_lost"));
                    if fields.failed() {
                        counts.error(format!("import: {}", fields.kind()));
                    }
                });
            }
            "checkpoint_pages" => self.update(|state| {
                let counts = state
                    .tallied
                    .phases
                    .entry(Phase::CheckpointPages)
                    .or_default();
                match fields.succeeded() {
                    true => counts.pages_staged += fields.number("pages"),
                    false => counts.error(format!("staging: {}", fields.kind())),
                }
            }),
            "page_apply" => self.update(|state| {
                if fields.failed() {
                    let counts = state.tallied.phases.entry(Phase::Rows).or_default();
                    counts.error(format!("page apply: {}", fields.kind()));
                }
            }),
            "drain" => self.update(|state| {
                let exchanges = &mut state.tallied.exchanges;
                exchanges.drains += 1;
                exchanges.drain_waits += u64::from(fields.number("waits") > 0);
                exchanges.drains_failed += u64::from(fields.failed());
                exchanges.draining += simulated;
                state.walls.draining += wall;
            }),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::field::Empty;
    use tracing_subscriber::layer::SubscriberExt;

    fn tallied(spans: impl FnOnce()) -> Tallied {
        let tally = Tally::default();
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(tally.clone()),
            spans,
        );
        tally.take().0
    }

    #[test]
    fn the_tally_attributes_round_trips_refusals_and_restarts_to_their_phase() {
        let tallied = tallied(|| {
            let exchange = tracing::info_span!("exchange", outcome = Empty, error = Empty);
            {
                let _entered = exchange.enter();
                let session = tracing::debug_span!("session", channel = 1);
                drop(
                    tracing::debug_span!(parent: &session, "request", family = "tips", outcome = "ok"),
                );
                drop(
                    tracing::debug_span!(parent: &session, "request", family = "checkpoints", outcome = "refused"),
                );
                drop(
                    tracing::debug_span!(parent: &session, "request", family = "acknowledgment", outcome = Empty),
                );
                drop(tracing::debug_span!(
                    "checkpoint_import",
                    replaced = true,
                    cursor_lost = true,
                    outcome = "ok"
                ));
                tracing::trace!(name: "dispatched", family = "tips", bytes = 100_u64, serving = false);
            }
            exchange
                .record("outcome", "error")
                .record("error", "link drain timeout after 123 s");
            drop(tracing::debug_span!(
                "serve",
                family = "checkpoints",
                outcome = "application",
                reason = "checkpoint_source_changed"
            ));
        });
        let tips = tallied.phase(Phase::TipGraph);
        assert_eq!((tips.exchanges, tips.round_trips, tips.bytes), (1, 1, 100));
        assert_eq!(
            tips.failed_exchanges, 0,
            "the exchange failed after leaving the tip graph"
        );
        let pages = tallied.phase(Phase::CheckpointPages);
        assert_eq!((pages.round_trips, pages.served, pages.refused), (1, 1, 1));
        assert_eq!(
            (pages.imports, pages.restarts, pages.cursor_resets),
            (1, 1, 1)
        );
        assert_eq!(pages.failed_exchanges, 1);
        assert_eq!(
            pages
                .errors
                .get("refused: application checkpoint_source_changed"),
            Some(&1)
        );
        assert_eq!(
            tallied.exchanges.errors.get("link drain timeout after # s"),
            Some(&1)
        );
        let replies = tallied.phase(Phase::Replies);
        assert_eq!(
            (replies.round_trips, replies.errors.len()),
            (1, 0),
            "a one-way message expects no reply, so its request never records an outcome"
        );
    }

    #[test]
    fn pages_count_as_staged_only_when_their_staging_call_succeeded() {
        let tallied = tallied(|| {
            drop(tracing::debug_span!(
                "checkpoint_pages",
                pages = 4,
                outcome = "ok"
            ));
            drop(tracing::debug_span!(
                "checkpoint_pages",
                pages = 3,
                outcome = "storage"
            ));
            drop(tracing::debug_span!(
                "checkpoint_pages",
                pages = 2,
                outcome = Empty
            ));
        });
        let pages = tallied.phase(Phase::CheckpointPages);
        assert_eq!(pages.pages_staged, 4);
        assert_eq!(pages.errors.get("staging: storage"), Some(&1));
        assert_eq!(pages.errors.get("staging: unfinished"), Some(&1));
    }

    #[test]
    fn a_canceled_page_export_is_neither_served_nor_refused() {
        let tallied = tallied(|| {
            drop(tracing::debug_span!("checkpoint_export", outcome = "ok"));
            drop(tracing::debug_span!(
                "checkpoint_export",
                outcome = "application",
                reason = "checkpoint_source_changed"
            ));
            drop(tracing::debug_span!("checkpoint_export", outcome = Empty));
        });
        let pages = tallied.phase(Phase::CheckpointPages);
        assert_eq!(
            (
                pages.pages_requested,
                pages.pages_served,
                pages.pages_refused
            ),
            (3, 1, 1)
        );
        assert_eq!(pages.errors.get("page export: unfinished"), Some(&1));
    }
}
