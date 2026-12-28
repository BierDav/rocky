use super::*;
use rocky_platform::time::{Instant, timeout_at};
use tokio::sync::watch;

pub(super) enum Limit {
    Request(Instant),
    Rows(watch::Receiver<Instant>),
    Queued {
        since: Instant,
        progress: watch::Receiver<Instant>,
    },
}

impl Limit {
    pub(super) fn request() -> Self {
        Self::Request(Instant::now() + REQUEST_LIMIT)
    }

    fn deadline(&self) -> Instant {
        match self {
            Self::Request(deadline) => *deadline,
            Self::Rows(progress) => *progress.borrow(),
            Self::Queued { since, progress } => (*progress.borrow()).max(*since) + REQUEST_LIMIT,
        }
    }

    pub(super) async fn run<T>(
        self,
        work: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        tokio::pin!(work);
        loop {
            let until = self.deadline();
            match timeout_at(until, &mut work).await {
                Ok(result) => return result,
                Err(_) if self.deadline() > until => {}
                Err(_) => return Err(link::timed_out("request lifetime timeout")),
            }
        }
    }
}

impl NativeSession {
    pub(super) fn row_limit(&mut self) -> Limit {
        let (progress, deadline) = watch::channel(Instant::now() + REQUEST_LIMIT);
        self.row_progress = Some(progress);
        Limit::Rows(deadline)
    }

    pub(super) fn advance_rows(&self) {
        if let Some(progress) = &self.row_progress {
            let now = Instant::now();
            progress.send_if_modified(|until| {
                if now >= *until {
                    return false;
                }
                *until = now + REQUEST_LIMIT;
                true
            });
        }
    }

    pub(super) fn request_deadline(&self, request: Option<&trace::Request>) -> Instant {
        if let Some(progress) = &self.row_progress
            && !progress.is_closed()
        {
            return *progress.borrow();
        }
        request.map_or_else(|| Instant::now() + REQUEST_LIMIT, trace::Request::deadline)
    }

    pub(super) async fn row_message(&mut self) -> Result<Message, Error> {
        let until = self.request_deadline(None);
        match timeout_at(until, self.receive()).await {
            Ok(result) => result,
            Err(_) => {
                if let SessionIo::Channel(channel) = &mut self.stream {
                    channel.retire();
                }
                self.finish_requests("timeout");
                Err(link::timed_out("row progress timeout"))
            }
        }
    }
}
