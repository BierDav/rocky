use super::*;
use crate::network::link::testing;
use std::{
    future::Future,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::oneshot,
};

const FRAMES_THROUGH_THE_OPENING: usize = 3;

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

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_session_repairs_the_peer_tip_that_a_late_reply_on_an_older_link_overwrote() {
    let f = Fixture::new();
    let dir = Scratch::new().await;
    let (alice, bob) = (PrivateKey::new(), PrivateKey::new());
    let a = super::super::revocations::open(&f, &dir, "late-a.db", &alice).await;
    let b = super::super::revocations::open(&f, &dir, "late-b.db", &bob).await;
    let end = |key: &PrivateKey| (key.clone(), f.credentials(key, f.full()));
    let ((alice_key, alice_chain), (bob_key, bob_chain)) = (end(&alice), end(&bob));
    let genesis = a.followed_tip().await;
    let (mut older, mut serving) = testing::sessions(
        (&a, alice_key.clone(), alice_chain.clone()),
        (&b, bob_key.clone(), bob_chain.clone()),
    )
    .await
    .unwrap();
    let mut late = pin!(older.sync_tip_graph(&a));
    tokio::select! {
        biased;
        () = async {
            for _ in ["graph digest", "followed tip"] {
                serving.serve_once(&b).await.unwrap();
            }
        } => {}
        result = &mut late => panic!("the reply was read before it was late: {result:?}"),
    }

    let sealed = seal(&f, 0);
    let successor = sealed.successor().unwrap().unwrap();
    let statements = [
        movement(&f, "main", None, genesis),
        TipStatement::Seal(sealed),
        movement(&f, "main", Some(genesis), successor),
    ];
    for replica in [&a, &b] {
        replica.receive_tip_statements(&statements).await.unwrap();
        replica
            .follow_bookmark(f.public.domain, "main")
            .await
            .unwrap();
        assert_eq!(replica.followed_tip().await, successor);
    }

    let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
    let (near, settled, release) = HeldAfterTheOpening::new(near);
    let ((dialed, accepted), ()) = tokio::join!(
        testing::links(
            near,
            far,
            (&a, alice_key, alice_chain),
            (&b, bob_key, bob_chain),
        ),
        async {
            settled.await.unwrap();
            assert_eq!(a.admitted_tip(bob.public_key()).await, Some(successor));
            let (late, membership) = tokio::join!(late, serving.serve_once(&b));
            late.unwrap();
            membership.unwrap();
            assert_eq!(
                a.admitted_tip(bob.public_key()).await,
                Some(genesis),
                "the older link's reply is the last one recorded"
            );
            release.send(()).unwrap();
        }
    );
    let (dialed, accepted) = (dialed.unwrap(), accepted.unwrap());
    assert!(
        dialed.held.is_empty(),
        "the stale record refuses every table of a session whose openings agree"
    );
    let (mut dialed, accepted) = testing::greeted((dialed, &a), (accepted, &b))
        .await
        .unwrap();
    let comparison = std::mem::take(&mut dialed.comparison);
    assert!(comparison.agrees());
    let (mut client, mut server) = testing::opened(dialed, accepted).await.unwrap();
    let (repaired, served) = tokio::join!(
        async {
            client.sync_tip_graph_since(&a, &comparison).await.unwrap();
            let repaired = client.follows_same_tip(&a).await;
            client.close().await.unwrap();
            repaired
        },
        server.serve_to_end(&b),
    );
    served.unwrap();
    assert!(
        repaired,
        "both devices follow one tip, yet the first exchange keeps the stale record and syncs no table"
    );
}
