use super::*;
use rocky_platform::time::{Instant, timeout_at};
use tokio::sync::watch;

const SESSION_AT_FRAGMENT_TIMEOUT: Duration =
    TIMEOUT.saturating_mul((MAX_SECURE_BYTES / IO_CHUNK) as u32);

pub(super) enum Limit {
    Request(Instant),
    Transfer(watch::Receiver<Instant>),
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
            Self::Transfer(progress) => *progress.borrow(),
            Self::Queued { since, progress } => ((*progress.borrow()).max(*since) + REQUEST_LIMIT)
                .min(*since + SESSION_AT_FRAGMENT_TIMEOUT),
        }
    }

    pub(super) async fn run<T>(
        self,
        work: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        self.within(work)
            .await
            .ok_or_else(|| link::timed_out("request lifetime timeout"))?
    }

    pub(super) async fn within<T>(self, work: impl Future<Output = T>) -> Option<T> {
        tokio::pin!(work);
        loop {
            let until = self.deadline();
            match timeout_at(until, &mut work).await {
                Ok(result) => return Some(result),
                Err(_) if self.deadline() > until => {}
                Err(_) => return None,
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Transfer {
    progress: Option<watch::Sender<Instant>>,
}

impl Transfer {
    pub(super) fn start(&mut self) -> Limit {
        let (progress, deadline) = watch::channel(Instant::now() + REQUEST_LIMIT);
        self.progress = Some(progress);
        Limit::Transfer(deadline)
    }

    pub(super) fn advance(&self) {
        if let Some(progress) = &self.progress
            && !progress.is_closed()
        {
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

    pub(super) fn limit(&self, request: Option<&trace::Request>) -> Limit {
        if let Some(progress) = &self.progress
            && !progress.is_closed()
        {
            return Limit::Transfer(progress.subscribe());
        }
        request.map_or_else(Limit::request, |request| Limit::Request(request.deadline()))
    }
}

impl NativeSession {
    pub(super) async fn row_message(&mut self) -> Result<Message, Error> {
        match self.transfer.limit(None).within(self.receive()).await {
            Some(result) => result,
            None => {
                if let SessionIo::Channel(channel) = &mut self.stream {
                    channel.retire();
                }
                self.finish_requests("timeout");
                Err(link::timed_out("row progress timeout"))
            }
        }
    }
}
