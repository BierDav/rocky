use super::*;
use crate::network::link::channels::{ROW_WINDOW_BYTES, ROW_WINDOW_MESSAGES};

const PAGES: usize = 24;
const WEIGHT: usize = 2 * 1024 * 1024;

#[derive(Default)]
pub(super) struct Window {
    messages: usize,
    pages: usize,
    bytes: usize,
    weight: usize,
}

impl Window {
    pub(super) fn charge(&mut self, bytes: usize, page: Option<usize>) -> Result<(), Error> {
        self.messages += 1;
        self.bytes += bytes.next_multiple_of(4096);
        if let Some(weight) = page {
            self.pages += 1;
            self.weight = self.weight.saturating_add(weight);
        }
        if self.messages > ROW_WINDOW_MESSAGES
            || self.pages > PAGES
            || self.bytes > ROW_WINDOW_BYTES
            || self.weight > WEIGHT
        {
            return Err(denied("row window quota"));
        }
        Ok(())
    }

    pub(super) fn full(&self) -> bool {
        self.messages == ROW_WINDOW_MESSAGES
            || self.pages == PAGES
            || self.bytes + MAX_SECURE_FRAME > ROW_WINDOW_BYTES
            || self.weight + MAX_PAGE_BYTES > WEIGHT
    }
}

pub(super) struct Grant {
    start: usize,
    budget: usize,
    window: Window,
}

impl Grant {
    pub(super) fn new(session: &NativeSession, budget: usize) -> Self {
        Self {
            start: session.remaining,
            budget: budget.min(session.remaining),
            window: Window::default(),
        }
    }

    pub(super) fn remaining(&self, session: &NativeSession) -> usize {
        self.budget.saturating_sub(self.start - session.remaining)
    }

    pub(super) async fn send(
        &mut self,
        session: &mut NativeSession,
        message: impl Into<Message>,
        page: Option<usize>,
        last: bool,
    ) -> Result<(), Error> {
        let before = session.remaining;
        session.send(message).await?;
        self.window.charge(before - session.remaining, page)?;
        if !last && self.window.full() {
            session.send(RowMessage::Flush).await?;
            match session.receive().await? {
                Message::Rows(RowMessage::Credit { through }) if through == session.sent => {
                    self.window = Window::default();
                }
                _ => return Err(denied("invalid row credit")),
            }
        }
        Ok(())
    }
}

impl NativeSession {
    pub(super) async fn range_reply<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        window: &mut Window,
        quota: usize,
    ) -> Result<Option<RangePage>, Error> {
        loop {
            let before = self.remaining;
            let message = self.receive().await?;
            if let SessionIo::Channel(io) = &self.stream {
                io.require_open()?;
            }
            let bytes = before - self.remaining;
            match message {
                Message::Chains(chains) => {
                    window.charge(bytes, None)?;
                    self.learn_chains(chains);
                }
                Message::Rows(RowMessage::Flush) if window.full() => {
                    replica.flush().await?;
                    #[cfg(test)]
                    self.cut_at(RowCut::BeforeCredit)?;
                    self.send(RowMessage::Credit {
                        through: self.received,
                    })
                    .await?;
                    #[cfg(test)]
                    self.cut_at(RowCut::AfterCredit)?;
                    *window = Window::default();
                }
                Message::Rows(RowMessage::Stop) => {
                    self.finish_oldest_request("exhausted");
                    return Ok(None);
                }
                Message::Rows(RowMessage::RangeFrames {
                    frontier,
                    frames,
                    voids,
                    next,
                    behind,
                    state,
                }) => {
                    let page = RangePage {
                        scope: frontier.scope,
                        frontier,
                        frames,
                        voids,
                        next,
                        behind,
                        state: state.map(|value| *value),
                    };
                    let weight = page.weight();
                    if weight > quota || page.frames.len() + page.voids.len() > MAX_SECURE_PAGE {
                        return Err(denied("native page quota"));
                    }
                    window.charge(bytes, Some(weight))?;
                    if next.is_none() {
                        self.finish_oldest_request("ok");
                    }
                    return Ok(Some(page));
                }
                Message::Refused { reason } => {
                    self.finish_oldest_request("refused");
                    return Err(Error::Application(Box::new(reason)));
                }
                Message::Close { reason } => return Err(link::refusal(reason)),
                _ => return Err(denied("unexpected range response")),
            }
        }
    }
}

impl RangePage {
    pub(super) fn weight(&self) -> usize {
        self.frames
            .iter()
            .map(EncryptedFrame::weight)
            .chain(self.voids.iter().map(SignedVoid::weight))
            .fold(0, usize::saturating_add)
    }
}
