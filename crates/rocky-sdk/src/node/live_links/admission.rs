use std::{
    future::Future,
    io,
    pin::Pin,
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

pub(super) struct Stream {
    io: crate::transport::Stream,
    stopped: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl Stream {
    pub(super) fn new(io: crate::transport::Stream, mut active: watch::Receiver<()>) -> Self {
        Self {
            io,
            stopped: Some(Box::pin(async move {
                let _ = active.changed().await;
            })),
        }
    }

    fn running(&mut self, cx: &mut Context<'_>) -> io::Result<Pin<&mut crate::transport::Stream>> {
        if let Some(stopped) = &mut self.stopped
            && stopped.as_mut().poll(cx).is_pending()
        {
            return Ok(Pin::new(&mut self.io));
        }
        self.stopped = None;
        Err(io::ErrorKind::ConnectionAborted.into())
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
