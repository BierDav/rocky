use crate::{Error, PublicKey};
use tracing::{Span, field::Empty};
use web_time::Instant;

pub(crate) fn peer(key: &PublicKey) -> String {
    let mut hex = key.to_hex();
    hex.truncate(12);
    hex
}
pub(crate) fn session(channel: u16) -> Span {
    tracing::debug_span!("session", channel)
}
pub(crate) fn serve(session: &Span, channel: u16, family: &'static str) -> Span {
    tracing::debug_span!(
        parent: session,
        "serve",
        channel,
        family,
        outcome = Empty,
        reason = Empty
    )
}
pub(crate) fn outcome<T>(span: &Span, result: &Result<T, Error>) {
    match result {
        Ok(_) => span.record("outcome", "ok"),
        Err(error) => span
            .record("outcome", error.category())
            .record("reason", reason(error)),
    };
}
pub(crate) fn reason(error: &Error) -> &'static str {
    use super::{
        CheckpointHeldBack, CheckpointNoLongerRepairs, CheckpointPageUnavailable,
        CheckpointSourceChanged, CheckpointSuperseded, LastCopyKept, MissingOperation,
        RequestRefusal, Revoked,
        link::{AuthorityChanged, Busy},
    };
    let Error::Application(cause) = error else {
        return match error {
            Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut => "timed_out",
            Error::Rejected(_) => RequestRefusal::of(error).code(),
            other => other.category(),
        };
    };
    if let Some(refusal) = cause.downcast_ref::<RequestRefusal>() {
        return refusal.code();
    }
    let known: [(bool, &'static str); 10] = [
        (
            cause.is::<CheckpointSourceChanged>(),
            "checkpoint_source_changed",
        ),
        (
            cause.is::<CheckpointPageUnavailable>(),
            "checkpoint_page_unavailable",
        ),
        (cause.is::<CheckpointSuperseded>(), "checkpoint_superseded"),
        (cause.is::<CheckpointHeldBack>(), "checkpoint_held_back"),
        (cause.is::<LastCopyKept>(), "last_copy_kept"),
        (
            cause.is::<CheckpointNoLongerRepairs>(),
            "checkpoint_no_longer_repairs",
        ),
        (cause.is::<MissingOperation>(), "missing_operation"),
        (cause.is::<AuthorityChanged>(), "authority_changed"),
        (cause.is::<Busy>(), "busy"),
        (cause.is::<Revoked>(), "revoked"),
    ];
    known
        .into_iter()
        .find_map(|(matches, code)| matches.then_some(code))
        .unwrap_or("application")
}
pub(crate) struct Request {
    span: Span,
    started: Instant,
    bytes: usize,
    deadline: rocky_platform::time::Instant,
}
impl Request {
    pub(crate) fn start(session: &Span, channel: u16, family: &'static str) -> Self {
        Self {
            span: tracing::debug_span!(
                parent: session,
                "request",
                channel,
                family,
                bytes = Empty,
                duration_ms = Empty,
                outcome = Empty
            ),
            started: Instant::now(),
            bytes: 0,
            deadline: rocky_platform::time::Instant::now() + super::REQUEST_LIMIT,
        }
    }
    pub(crate) fn deadline(&self) -> rocky_platform::time::Instant {
        self.deadline
    }
    pub(crate) fn sent(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_add(bytes);
    }
    pub(crate) fn received(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_add(bytes);
    }
    pub(crate) fn finish(self, outcome: &'static str) {
        self.span.record("bytes", self.bytes as u64);
        self.span.record(
            "duration_ms",
            self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
        );
        self.span.record("outcome", outcome);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct AdapterFailure;
    impl std::fmt::Display for AdapterFailure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("adapter secret: token=hunter2")
        }
    }
    impl std::error::Error for AdapterFailure {}

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn failure_spans_name_an_allowlisted_reason_and_never_the_error_text() {
        let cases: [(Error, &str); 6] = [
            (Error::Application(Box::new(AdapterFailure)), "application"),
            (
                Error::Application(Box::new(crate::network::CheckpointSourceChanged)),
                "checkpoint_source_changed",
            ),
            (
                Error::Application(Box::new(crate::network::RequestRefusal::Unavailable)),
                "unavailable",
            ),
            (
                Error::Rejected(
                    "native checkpoints frame quota: 300000 exceeds 262144 bytes".into(),
                ),
                "over_budget",
            ),
            (
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "link drain timeout",
                )),
                "timed_out",
            ),
            (Error::Corrupt("row 7 of a secret table".into()), "corrupt"),
        ];
        for (error, expected) in cases {
            assert_eq!(reason(&error), expected, "{error}");
        }
    }
}
