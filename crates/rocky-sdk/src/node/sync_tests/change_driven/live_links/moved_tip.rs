use super::*;
use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::oneshot,
};

const FRAMES_THROUGH_THE_OPENING: usize = 3;
const STREAM_BYTES: usize = 1 << 20;
const MINUTES: usize = 60;

struct HeldAfterTheOpening {
    io: DuplexStream,
    header: Vec<u8>,
    remaining: usize,
    frames: usize,
    settled: Option<oneshot::Sender<()>>,
    resume: Option<oneshot::Receiver<()>>,
}
impl HeldAfterTheOpening {
    fn new(io: DuplexStream) -> (Self, oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (settled, waiting) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        let held = Self {
            io,
            header: Vec::new(),
            remaining: 0,
            frames: 0,
            settled: Some(settled),
            resume: Some(resume),
        };
        (held, waiting, release)
    }
    fn count(&mut self, bytes: &[u8]) {
        for byte in bytes {
            if self.remaining > 0 {
                self.remaining -= 1;
                self.frames += usize::from(self.remaining == 0);
            } else {
                self.header.push(*byte);
                if let Ok(length) = <[u8; 4]>::try_from(self.header.as_slice()) {
                    self.remaining = u32::from_be_bytes(length) as usize;
                    self.header.clear();
                }
            }
        }
    }
}
impl AsyncRead for HeldAfterTheOpening {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.frames == FRAMES_THROUGH_THE_OPENING {
            if let Some(settled) = self.settled.take() {
                let _ = settled.send(());
            }
            if let Some(resume) = &mut self.resume {
                let _ = ready!(Pin::new(resume).poll(cx));
                self.resume = None;
            }
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        self.count(&buf.filled()[before..]);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for HeldAfterTheOpening {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DuringTheHandshake {
    Nothing,
    OwnSeal,
}

async fn reconnect(a: &Arc<Node>, b: &Arc<Node>, event: DuringTheHandshake) -> Result<(), Failure> {
    let (a_service, b_service) = (a.current().ok_or("service")?, b.current().ok_or("service")?);
    let b_key = Settings::node_key(&b.vault)?.public_key();
    let (a_settings, b_settings) = (
        a.settings.lock().await.clone(),
        b.settings.lock().await.clone(),
    );
    let (near, far) = tokio::io::duplex(STREAM_BYTES);
    let (near, settled, release) = HeldAfterTheOpening::new(near);
    let passes = (a.syncing.lock().await, b.syncing.lock().await);
    let publications = (
        a_service.live.publishing.lock().await,
        b_service.live.publishing.lock().await,
    );
    let (dialed, accepted, moved) = tokio::join!(
        a.admit_link(
            a_service.clone(),
            Stream::new(near),
            Some(rocky_secure::PeerId::of(b_key)),
            a_settings,
            None,
        ),
        b.admit_link(b_service.clone(), Stream::new(far), None, b_settings, None),
        async {
            settled.await?;
            if event == DuringTheHandshake::OwnSeal {
                let before = a.replica.followed_tip().await;
                a.seal_followed(a.domain().scope).await?;
                assert_ne!(a.replica.followed_tip().await, before);
            }
            release.send(()).map_err(|()| "the handshake ended early")?;
            Ok::<_, Failure>(())
        }
    );
    dialed?;
    accepted?;
    moved?;
    assert_eq!(
        a_service
            .live
            .linked_scope(b_key, a.app_scopes()[0])
            .is_some(),
        event == DuringTheHandshake::Nothing,
        "only the seal makes the dialer refuse every table of this session"
    );
    drop((passes, publications));
    Ok(())
}

async fn a_later_write_arrives_after(event: DuringTheHandshake) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let root = tempfile::tempdir()?;
            let hub = Arc::new(Hub::default());
            let a = enrolled(&root.path().join("a"), &hub, "a", None).await?;
            a.follow_main().await?;
            let b = enrolled(
                &root.path().join("b"),
                &hub,
                "b",
                Some((&a, crate::Access::Full)),
            )
            .await?;
            targets(&a, std::slice::from_ref(&b)).await?;
            relink(&a, &hub, "a", true).await?;
            start(&a, true).await?;
            start(&b, true).await?;
            let b_key = Settings::node_key(&b.vault)?.public_key();
            until(|| {
                a.current().is_some_and(|s| s.live.len() == 1)
                    && b.current().is_some_and(|s| s.live.len() == 1)
            })
            .await;
            assert_eq!(
                a.current().ok_or("service")?.live.dialed(b_key),
                Some(true),
                "the reconnect replaces a link of the same direction"
            );
            settled(&a).await;
            settled(&b).await;
            assert!(b.replica.followed_bookmark().await.is_some());
            assert_eq!(
                a.replica.followed_tip().await,
                b.replica.followed_tip().await
            );

            reconnect(&a, &b, event).await?;
            for _ in 0..5 {
                let_every_task_run().await;
                tokio::time::advance(Duration::from_secs(60)).await;
            }
            let_every_task_run().await;
            until(|| {
                a.current().is_some_and(|s| s.live.len() == 1)
                    && b.current().is_some_and(|s| s.live.len() == 1)
            })
            .await;
            settled(&a).await;
            settled(&b).await;
            assert_eq!(
                a.replica.followed_tip().await,
                b.replica.followed_tip().await,
                "the exchange after the reconnect carries the moved tip"
            );

            add(&a, 1).await?;
            for _ in 0..MINUTES {
                let_every_task_run().await;
                if rows(&b).await? == ["1"] {
                    break;
                }
                tokio::time::advance(Duration::from_secs(60)).await;
            }
            assert_eq!(
                rows(&b).await?,
                ["1"],
                "the devices are linked and follow one tip, yet a write made after the reconnect waits for {MINUTES} minutes"
            );
            a.detach().await;
            b.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_write_after_a_plain_reconnect_reaches_the_linked_peer() -> Result<(), Failure> {
    a_later_write_arrives_after(DuringTheHandshake::Nothing).await
}

#[tokio::test(start_paused = true)]
async fn a_write_after_sealing_during_a_reconnect_reaches_the_linked_peer() -> Result<(), Failure> {
    a_later_write_arrives_after(DuringTheHandshake::OwnSeal).await
}
