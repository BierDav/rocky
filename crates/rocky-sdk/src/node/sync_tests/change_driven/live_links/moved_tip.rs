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
const EARLIER_FAILURES: usize = 6;
const SECONDS_TO_RELINK: usize = 3;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DuringTheHandshake {
    Nothing,
    DialerSeals,
    AcceptorSeals,
    DialerSwitchesSchema,
}

struct Pair {
    _root: tempfile::TempDir,
    owner: Arc<Node>,
    member: Arc<Node>,
    event: DuringTheHandshake,
}

impl Pair {
    async fn linked(event: DuringTheHandshake) -> Result<Self, Failure> {
        let root = tempfile::tempdir()?;
        let hub = Arc::new(Hub::default());
        let owner = enrolled(&root.path().join("owner"), &hub, "owner", None).await?;
        owner.follow_main().await?;
        let member = enrolled(
            &root.path().join("member"),
            &hub,
            "member",
            Some((&owner, crate::Access::Full)),
        )
        .await?;
        let pair = Self {
            _root: root,
            owner,
            member,
            event,
        };
        let (dialer, acceptor) = pair.sides();
        targets(dialer, std::slice::from_ref(acceptor)).await?;
        let name = match event {
            DuringTheHandshake::AcceptorSeals => "member",
            _ => "owner",
        };
        relink(dialer, &hub, name, true).await?;
        start(&pair.owner, true).await?;
        start(&pair.member, true).await?;
        pair.until_linked().await;
        assert_eq!(
            dialer
                .current()
                .ok_or("service")?
                .live
                .dialed(acceptor.replica.node_key()),
            Some(true),
            "the reconnect replaces a link of the same direction"
        );
        assert!(pair.member.replica.followed_bookmark().await.is_some());
        pair.assert_one_tip("before the reconnect").await;
        Ok(pair)
    }

    fn sides(&self) -> (&Arc<Node>, &Arc<Node>) {
        match self.event {
            DuringTheHandshake::AcceptorSeals => (&self.member, &self.owner),
            _ => (&self.owner, &self.member),
        }
    }

    fn both_linked(&self) -> bool {
        [&self.owner, &self.member]
            .iter()
            .all(|node| node.current().is_some_and(|link| link.live.len() == 1))
    }

    async fn until_linked(&self) {
        until(|| self.both_linked()).await;
        settled(&self.owner).await;
        settled(&self.member).await;
    }

    async fn assert_one_tip(&self, when: &str) {
        assert_eq!(
            self.owner.replica.followed_tip().await,
            self.member.replica.followed_tip().await,
            "{when}"
        );
    }

    fn owner_links_a_table(&self) -> bool {
        self.owner.current().is_some_and(|service| {
            service
                .live
                .linked_scope(self.member.replica.node_key(), self.owner.app_scopes()[0])
                .is_some()
        })
    }

    async fn reconnect(&self) -> Result<(), Failure> {
        let (dialer, acceptor) = self.sides();
        let services = (
            dialer.current().ok_or("service")?,
            acceptor.current().ok_or("service")?,
        );
        let settings = (
            dialer.settings.lock().await.clone(),
            acceptor.settings.lock().await.clone(),
        );
        let (near, far) = tokio::io::duplex(STREAM_BYTES);
        let (near, far, settled, release) = match self.event {
            DuringTheHandshake::AcceptorSeals => {
                let (far, settled, release) = HeldAfterTheOpening::new(far);
                (Stream::new(near), Stream::new(far), settled, release)
            }
            _ => {
                let (near, settled, release) = HeldAfterTheOpening::new(near);
                (Stream::new(near), Stream::new(far), settled, release)
            }
        };
        let passes = (dialer.syncing.lock().await, acceptor.syncing.lock().await);
        let publications = (
            services.0.live.publishing.lock().await,
            services.1.live.publishing.lock().await,
        );
        let (dialed, accepted, moved) = tokio::join!(
            dialer.admit_link(
                services.0.clone(),
                near,
                Some(rocky_secure::PeerId::of(acceptor.replica.node_key())),
                settings.0,
                None,
            ),
            acceptor.admit_link(services.1.clone(), far, None, settings.1, None),
            async {
                settled.await?;
                self.happens().await?;
                release.send(()).map_err(|()| "the handshake ended early")?;
                Ok::<_, Failure>(())
            }
        );
        dialed?;
        accepted?;
        moved?;
        assert_eq!(
            self.owner_links_a_table(),
            self.event == DuringTheHandshake::Nothing,
            "only a moved tip makes the owner refuse every table of this session"
        );
        drop((passes, publications));
        Ok(())
    }

    async fn happens(&self) -> Result<(), Failure> {
        let before = self.owner.replica.followed_tip().await;
        match self.event {
            DuringTheHandshake::Nothing => return Ok(()),
            DuringTheHandshake::DialerSeals | DuringTheHandshake::AcceptorSeals => {
                self.owner.seal_followed(self.owner.domain().scope).await?;
            }
            DuringTheHandshake::DialerSwitchesSchema => switch_schema(&self.owner).await?,
        }
        assert_ne!(self.owner.replica.followed_tip().await, before);
        Ok(())
    }

    async fn a_later_write_arrives(&self) -> Result<(), Failure> {
        for _ in 0..5 {
            let_every_task_run().await;
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        for _ in 0..MINUTES {
            let_every_task_run().await;
            if self.both_linked()
                && self.owner.replica.followed_tip().await
                    == self.member.replica.followed_tip().await
            {
                break;
            }
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        assert!(
            self.both_linked(),
            "no link {MINUTES} minutes after the reconnect"
        );
        self.assert_one_tip("the exchange after the reconnect carries the moved tip")
            .await;

        add(&self.owner, 1).await?;
        for _ in 0..MINUTES {
            let_every_task_run().await;
            if rows(&self.member).await? == ["1"] {
                break;
            }
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        assert_eq!(
            rows(&self.member).await?,
            ["1"],
            "the devices are linked and follow one tip, yet a write made after the reconnect waits for {MINUTES} minutes"
        );
        Ok(())
    }

    async fn member_installs_the_schema_later(&self) -> Result<(), Failure> {
        for _ in 0..MINUTES {
            let_every_task_run().await;
            if self.member.replica.pending_schema().await?.is_some() {
                break;
            }
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        let pending = self
            .member
            .replica
            .pending_schema()
            .await?
            .ok_or("the member never heard of the new schema")?;
        assert!(!self.owner_links_a_table());
        let (domain, body) = second_schema(&self.owner).await?;
        self.member
            .replica
            .install_tip_schema(pending.tip, domain.manifest(), body)
            .await?;
        self.member.wake_sync();
        Ok(())
    }

    fn fail_earlier_dials(&self) {
        let peer = self.member.replica.node_key();
        let mut retries = self.owner.retries.lock().unwrap();
        let state = retries
            .entry(peer)
            .or_insert_with(|| self.owner.peer_retry(peer));
        for _ in 0..EARLIER_FAILURES {
            state.link_retry.failed();
        }
        state.link_retry.wake();
    }

    async fn detach(&self) {
        self.owner.detach().await;
        self.member.detach().await;
    }
}

async fn second_schema(owner: &Node) -> Result<(Arc<crate::domain::Domain>, Vec<u8>), Failure> {
    let schema = Schema::parse(crate::node::sync_tests::line_nodes::SCHEMA_V2)?;
    let settings = owner.settings.lock().await.clone();
    let engine = rocky_core::EngineIdentity::current();
    let domain = crate::domain::Domain::at(
        &schema,
        *settings.publisher.as_bytes(),
        settings.mesh,
        settings.domain,
        2,
        engine,
    )?;
    let body = crate::tip_schemas::Record::new(&schema, 2, engine).bytes()?;
    Ok((domain, body))
}

async fn switch_schema(node: &Node) -> Result<(), Failure> {
    use rocky_credentials::{SEAL_FORMAT, SealAction, SealStatement, SignedSeal};
    let (domain, body) = second_schema(node).await?;
    let scope = node.domain().scope;
    let tip = node.replica.followed_tip().await;
    let signer = node
        .hold_chain(node.tip_signer(scope).await?, scope)
        .await?;
    let seal = signer.endorse::<SignedSeal>(SealStatement {
        format: SEAL_FORMAT,
        scope,
        tip,
        advances: node.replica.seal_frontier(scope, false).await?,
        abandoned: vec![],
        action: SealAction::Continue {
            schema: domain.manifest().hash(),
        },
    })?;
    let target = seal.successor()?.ok_or("schema target")?;
    let movement = Node::bookmark_move(&signer, scope, "main", Some(tip), Some(target))?;
    drop(signer);
    node.replica
        .publish_tip_statements(&[rocky_secure::TipStatement::Seal(seal), movement])
        .await?;
    node.replica
        .install_tip_schema(target, domain.manifest(), body)
        .await?;
    assert!(node.follow_schema().await?);
    Ok(())
}

async fn a_later_write_arrives_after(event: DuringTheHandshake) -> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let pair = Pair::linked(event).await?;
            pair.reconnect().await?;
            pair.a_later_write_arrives().await?;
            pair.detach().await;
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
    a_later_write_arrives_after(DuringTheHandshake::DialerSeals).await
}

#[tokio::test(start_paused = true)]
async fn a_write_after_the_acceptor_sealed_during_a_reconnect_reaches_the_linked_peer()
-> Result<(), Failure> {
    a_later_write_arrives_after(DuringTheHandshake::AcceptorSeals).await
}

#[tokio::test(start_paused = true)]
async fn a_link_reopened_after_a_tip_move_does_not_wait_for_earlier_failures() -> Result<(), Failure>
{
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let pair = Pair::linked(DuringTheHandshake::DialerSeals).await?;
            pair.fail_earlier_dials();
            pair.reconnect().await?;
            for _ in 0..SECONDS_TO_RELINK {
                let_every_task_run().await;
                tokio::time::advance(Duration::from_secs(1)).await;
            }
            let_every_task_run().await;
            assert!(
                pair.owner_links_a_table(),
                "the link is not back {SECONDS_TO_RELINK} s after the exchange that closed it"
            );
            pair.a_later_write_arrives().await?;
            pair.detach().await;
            Ok(())
        }))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_write_after_a_schema_the_peer_installs_later_reaches_the_linked_peer()
-> Result<(), Failure> {
    tokio::task::LocalSet::new()
        .run_until(frozen(async {
            let pair = Pair::linked(DuringTheHandshake::DialerSwitchesSchema).await?;
            pair.reconnect().await?;
            pair.member_installs_the_schema_later().await?;
            pair.a_later_write_arrives().await?;
            pair.detach().await;
            Ok(())
        }))
        .await
}
