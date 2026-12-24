use super::*;
use rocky_core::net::{NotAccepted, SessionStream};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const LENGTH: usize = 4;
const JOINED: usize = 64 * 1024;

pub(super) fn framed(header: &impl Serialize) -> Result<Vec<u8>, Failure> {
    let bytes = rocky_credentials::encode(header)?;
    let mut frame = u32::try_from(bytes.len())?.to_be_bytes().to_vec();
    frame.extend(bytes);
    Ok(frame)
}

fn not_accepted(cause: impl Into<Failure>) -> io::Error {
    io::Error::other(NotAccepted(cause.into()))
}

pub(super) fn cause(error: io::Error) -> Failure {
    NotAccepted::cause(error).unwrap_or_else(Into::into)
}

struct Answer {
    bytes: Vec<u8>,
    overdue: BoxFuture<'static, ()>,
}
impl Answer {
    fn wanted(&self) -> io::Result<usize> {
        let Some(length) = self.bytes.first_chunk::<LENGTH>() else {
            return Ok(LENGTH);
        };
        match u32::from_be_bytes(*length) as usize {
            length @ 1..=MAX_HEADER => Ok(LENGTH + length),
            _ => Err(not_accepted("message quota")),
        }
    }
    fn accepted(&self) -> Result<(), Failure> {
        let accepted: Accepted = rocky_credentials::decode_bounded(
            self.bytes.get(LENGTH..).unwrap_or_default(),
            MAX_HEADER,
        )?;
        if accepted.version != VERSION {
            return Err(ScopeRefusal::UnsupportedVersion.into());
        }
        accepted.result.map_err(Into::into)
    }
    fn poll(
        &mut self,
        io: &mut (impl SessionStream + ?Sized),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let missing = self.wanted()?.saturating_sub(self.bytes.len());
            if missing == 0 {
                return Poll::Ready(self.accepted().map_err(not_accepted));
            }
            let mut chunk = [0; LENGTH + MAX_HEADER];
            let mut read = ReadBuf::new(chunk.get_mut(..missing).unwrap_or_default());
            match Pin::new(&mut *io).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) if read.filled().is_empty() => {
                    return Poll::Ready(Err(not_accepted(io::Error::from(
                        io::ErrorKind::UnexpectedEof,
                    ))));
                }
                Poll::Ready(Ok(())) => self.bytes.extend(read.filled()),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(not_accepted(error))),
                Poll::Pending => {
                    ready!(self.overdue.as_mut().poll(cx));
                    return Poll::Ready(Err(not_accepted(io::Error::from(
                        io::ErrorKind::TimedOut,
                    ))));
                }
            }
        }
    }
}

pub(super) struct Opening {
    io: Stream,
    unsent: Vec<u8>,
    joined: bool,
    unflushed: bool,
    answer: Option<Answer>,
}
impl Opening {
    fn new(io: Stream, unsent: Vec<u8>, answer: Option<Answer>) -> Self {
        Self {
            io,
            unsent,
            joined: false,
            unflushed: true,
            answer,
        }
    }
    pub(super) fn dialed(io: Stream, hello: Vec<u8>) -> Self {
        let answer = Answer {
            bytes: Vec::new(),
            overdue: Box::pin(rocky_platform::time::sleep(TIMEOUT)),
        };
        Self::new(io, hello, Some(answer))
    }
    #[cfg(not(target_family = "wasm"))]
    pub(super) fn accepted(io: Stream, accepted: Vec<u8>) -> Self {
        Self::new(io, accepted, None)
    }
    pub(super) async fn wait_until_accepted(&mut self) -> Result<(), Failure> {
        std::future::poll_fn(|cx| {
            ready!(self.poll_sent(cx))?;
            self.poll_answered(cx)
        })
        .await
        .map_err(cause)
    }
    fn poll_answered(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(answer) = &mut self.answer {
            ready!(answer.poll(&mut self.io, cx))?;
            self.answer = None;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_unsent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.unsent.is_empty() {
            let written = ready!(Pin::new(&mut self.io).poll_write(cx, &self.unsent))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.unsent.drain(..written);
        }
        Poll::Ready(Ok(()))
    }
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_unsent(cx))?;
        ready!(Pin::new(&mut self.io).poll_flush(cx))?;
        self.unflushed = false;
        Poll::Ready(Ok(()))
    }
    fn poll_received(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_answered(cx))?;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl AsyncRead for Opening {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let received = this.poll_received(cx, buf);
        let peer_may_wait_for_the_header = received.is_pending() && this.unflushed;
        if peer_may_wait_for_the_header {
            ready!(this.poll_sent(cx))?;
        }
        received
    }
}
impl AsyncWrite for Opening {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.joined || this.unsent.is_empty() {
            ready!(this.poll_unsent(cx))?;
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        this.joined = true;
        let joined = buf.get(..JOINED).unwrap_or(buf);
        this.unsent.extend(joined);
        match this.poll_unsent(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(joined.len())),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_sent(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_unsent(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
