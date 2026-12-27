use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, PoisonError},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex, watch},
};

pub(super) struct Admissions(Mutex<watch::Sender<()>>);

impl Default for Admissions {
    fn default() -> Self {
        Self(Mutex::new(watch::channel(()).0))
    }
}

impl Admissions {
    pub(super) async fn subscribe(&self) -> watch::Receiver<()> {
        self.0.lock().await.subscribe()
    }

    pub(super) async fn stop(&self) {
        let admissions = self.0.lock().await;
        admissions.send_replace(());
        admissions.closed().await;
    }
}

enum Progress {
    UntilStopped(Pin<Box<dyn Future<Output = ()> + Send>>),
    Stopped,
    Decided,
}

#[derive(Clone)]
pub(super) struct Admission(Arc<std::sync::Mutex<Progress>>);

impl Admission {
    pub(super) fn new(mut active: watch::Receiver<()>) -> Self {
        let stopped = Box::pin(async move {
            let _ = active.changed().await;
        });
        Self(Arc::new(std::sync::Mutex::new(Progress::UntilStopped(
            stopped,
        ))))
    }

    pub(super) fn decided(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Progress::Decided;
    }

    fn check(&self, cx: &mut Context<'_>) -> io::Result<()> {
        let mut progress = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *progress {
            Progress::Decided => return Ok(()),
            Progress::UntilStopped(stopped) if stopped.as_mut().poll(cx).is_pending() => {
                return Ok(());
            }
            Progress::UntilStopped(_) | Progress::Stopped => {}
        }
        *progress = Progress::Stopped;
        Err(io::ErrorKind::ConnectionAborted.into())
    }
}

pub(super) struct Stream {
    io: crate::transport::Stream,
    admission: Admission,
}

impl Stream {
    pub(super) fn new(io: crate::transport::Stream, admission: Admission) -> Self {
        Self { io, admission }
    }

    fn running(&mut self, cx: &mut Context<'_>) -> io::Result<Pin<&mut crate::transport::Stream>> {
        self.admission.check(cx)?;
        Ok(Pin::new(&mut self.io))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.running(cx)?.poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.running(cx)?.poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.running(cx)?.poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.running(cx)?.poll_shutdown(cx)
    }
}
