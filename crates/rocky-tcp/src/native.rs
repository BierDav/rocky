use super::*;
use rocky_core::net::{SessionStream, scheme};
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::OwnedSemaphorePermit,
};

#[derive(Clone, Debug)]
pub(super) struct Listener {
    bind: SocketAddr,
    advertise: Option<String>,
    websocket: bool,
}

impl Options {
    /// Listens on `bind`, a loopback, LAN or mesh address; port 0 picks a free port.
    pub fn new(bind: SocketAddr) -> Self {
        Self {
            listener: Some(Listener {
                bind,
                advertise: None,
                websocket: false,
            }),
            roots: Vec::new(),
        }
    }
    /// The `tcp://`, `ws://` or `wss://` URL peers dial, as when the bound address is not reachable
    /// from them; without it, peers dial the bound address. A dial-only attachment ignores it.
    pub fn advertise(mut self, route: impl Into<String>) -> Self {
        if let Some(listener) = &mut self.listener {
            listener.advertise = Some(route.into());
        }
        self
    }
    /// Also accepts WebSocket handshakes on the listener, advertising `ws://` with the bound
    /// address unless `advertise` names another route.
    #[cfg(feature = "websocket")]
    pub fn websocket(mut self) -> Self {
        if let Some(listener) = &mut self.listener {
            listener.websocket = true;
        }
        self
    }
    /// DER-encoded root certificates a `wss://` dial trusts besides the public web roots, as for a
    /// server whose certificate a private CA issued; `start` fails on one that does not parse.
    #[cfg(feature = "websocket")]
    pub fn root_certificates(mut self, der: impl IntoIterator<Item = Vec<u8>>) -> Self {
        self.roots.extend(der);
        self
    }
    pub(super) async fn serve(&self, owned: bool) -> Result<Attachment, Failure> {
        let dialer = Dialer::new(&self.roots)?;
        let Some(options) = &self.listener else {
            return Ok(Attachment::build(None, None, owned, dialer));
        };
        if let Some(advertise) = &options.advertise
            && !scheme(advertise).is_some_and(|scheme| [TCP, WS, WSS].contains(&scheme))
        {
            return Err(format!("advertise a tcp://, ws:// or wss:// URL, not {advertise}").into());
        }
        let listener = TcpListener::bind(options.bind).await?;
        let local = listener.local_addr()?;
        let advertise = options.advertise.clone().unwrap_or_else(|| {
            let scheme = if options.websocket { WS } else { TCP };
            format!("{scheme}://{local}")
        });
        let attachment = Attachment::build(Some(local), Some(advertise), owned, dialer);
        let websocket = options.websocket;
        let shared = Arc::downgrade(&attachment.0);
        let mut closed = attachment.0.closed.subscribe();
        rocky_platform::task::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = closed.wait_for(|closed| *closed) => break,
                    accepted = listener.accept() => accepted,
                };
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let Some(shared) = shared.upgrade() else {
                    break;
                };
                rocky_platform::task::spawn(async move {
                    let _ = accepted_tcp(shared, stream, websocket).await;
                });
            }
        });
        Ok(attachment)
    }
}

impl Attachment {
    /// An attachment with no listener of its own, for connections an application's HTTP server
    /// upgrades and hands to `admit_websocket`; `advertise` is the public `ws://` or `wss://` URL.
    #[cfg(feature = "websocket")]
    pub fn external(advertise: impl Into<String>) -> Self {
        Self::build(None, Some(advertise.into()), false, Dialer::default())
    }
    /// Serves a connection the application's HTTP server already upgraded to WebSocket.
    #[cfg(feature = "websocket")]
    pub async fn admit_websocket(
        &self,
        upgraded: impl SessionStream + 'static,
    ) -> Result<(), Failure> {
        let mut stream = websocket::stream(upgraded).await;
        if *self.0.closed.borrow() {
            close_refused(&self.0, &mut stream).await;
            return Err("the TCP attachment is closed".into());
        }
        admit(self.0.clone(), stream).await
    }
}

#[derive(Default)]
pub(super) struct Dialer {
    #[cfg(feature = "websocket")]
    tls: websocket::Tls,
}
impl Dialer {
    #[cfg(feature = "websocket")]
    fn new(roots: &[Vec<u8>]) -> Result<Self, Failure> {
        Ok(Self {
            tls: websocket::Tls::new(roots)?,
        })
    }
    #[cfg(not(feature = "websocket"))]
    fn new(_roots: &[Vec<u8>]) -> Result<Self, Failure> {
        Ok(Self {})
    }
    pub(super) async fn open(&self, address: &str) -> Result<Box<dyn SessionStream>, Failure> {
        match scheme(address) {
            Some(TCP) => {
                let host = address
                    .strip_prefix("tcp://")
                    .ok_or_else(|| unsupported(address))?;
                let stream = TcpStream::connect(host.trim_end_matches('/')).await?;
                stream.set_nodelay(true)?;
                Ok(Box::new(stream))
            }
            #[cfg(feature = "websocket")]
            Some(WS | WSS) => websocket::dial(address, &self.tls).await,
            _ => Err(unsupported(address)),
        }
    }
}

enum Admitted {
    Rpc(Arc<Inbox>, OwnedSemaphorePermit),
    Stream(Arc<Inbox>, Protocol),
}

fn inbox_for(shared: &Shared, hello: &Hello) -> Result<Admitted, ScopeRefusal> {
    if hello.version != VERSION {
        return Err(ScopeRefusal::UnsupportedVersion);
    }
    let key = match hello.protocol {
        Wire::Coordinate => None,
        Wire::Rpc | Wire::Link => Some(hello.scope.ok_or(ScopeRefusal::UnknownScope)?),
    };
    let inbox = shared
        .inboxes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
        .and_then(Weak::upgrade)
        .ok_or(ScopeRefusal::UnknownScope)?;
    if !inbox.listening.load(Ordering::SeqCst) || *inbox.closed.borrow() {
        return Err(ScopeRefusal::NotListening);
    }
    if inbox.sender.capacity() == 0 {
        return Err(ScopeRefusal::Busy);
    }
    match hello.protocol {
        Wire::Rpc => {
            let permit = shared
                .rpc
                .clone()
                .try_acquire_owned()
                .map_err(|_| ScopeRefusal::Busy)?;
            Ok(Admitted::Rpc(inbox, permit))
        }
        Wire::Link | Wire::Coordinate => Ok(Admitted::Stream(inbox, hello.protocol.into())),
    }
}

async fn accepted_tcp(
    shared: Arc<Shared>,
    stream: TcpStream,
    websocket: bool,
) -> Result<(), Failure> {
    stream.set_nodelay(true)?;
    if websocket {
        #[cfg(feature = "websocket")]
        {
            let stream =
                rocky_platform::time::timeout(TIMEOUT, websocket::accept(stream)).await??;
            return admit(shared, stream).await;
        }
    }
    admit(shared, stream).await
}

pub(super) async fn admit(
    shared: Arc<Shared>,
    mut stream: impl SessionStream + 'static,
) -> Result<(), Failure> {
    let hello = rocky_platform::time::timeout(TIMEOUT, async {
        rocky_credentials::decode_bounded::<Hello>(
            &framing::read_bounded(&mut stream, MAX_HEADER).await?,
            MAX_HEADER,
        )
        .map_err(Failure::from)
    })
    .await
    .map_err(Failure::from)
    .and_then(|read| read);
    let hello = match hello {
        Ok(hello) => hello,
        Err(error) => {
            close_refused(&shared, &mut stream).await;
            return Err(error);
        }
    };
    let admitted = inbox_for(&shared, &hello);
    let accepted = opening::framed(&Accepted {
        version: VERSION,
        result: admitted.as_ref().map(|_| ()).map_err(Clone::clone),
    })?;
    let rides_with_the_first_answer = matches!(admitted, Ok(Admitted::Stream(_, Protocol::Link)));
    let mut stream = Opening::accepted(Stream::new(stream), accepted);
    if !rides_with_the_first_answer {
        let told = rocky_platform::time::timeout(TIMEOUT, stream.flush())
            .await
            .map_err(Failure::from)
            .and_then(|told| told.map_err(Failure::from));
        if let Err(error) = told {
            close_refused(&shared, &mut stream).await;
            return Err(error);
        }
    }
    let admitted = match admitted {
        Ok(admitted) => admitted,
        Err(refusal) => {
            shared.refused.fetch_add(1, Ordering::Relaxed);
            close_refused(&shared, &mut stream).await;
            return Err(refusal.into());
        }
    };
    match admitted {
        Admitted::Rpc(inbox, permit) => {
            let _permit = permit;
            let mut closed = inbox.closed.subscribe();
            let mut stream = Stream::new(stream);
            let served = tokio::select! {
                served = rocky_platform::time::timeout(2 * TIMEOUT, framing::serve(&mut stream, &inbox.sender)) => served.map_err(Failure::from).and_then(|served| served),
                _ = closed.wait_for(|closed| *closed) => Ok(()),
            };
            close_within_grace(&mut stream).await;
            served?;
        }
        Admitted::Stream(inbox, protocol) => {
            if inbox
                .sender
                .try_send(Incoming::Stream(
                    protocol,
                    lingering(&shared, Box::new(stream)),
                ))
                .is_err()
            {
                shared.refused.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    Ok(())
}

async fn close_within_grace(stream: &mut (impl SessionStream + ?Sized)) {
    let _ = rocky_platform::time::timeout(framing::CLOSE_GRACE, framing::close(stream)).await;
}

async fn close_refused(shared: &Shared, stream: &mut (impl SessionStream + ?Sized)) {
    if let Ok(_closing) = shared.closing_refusals.clone().try_acquire_owned() {
        close_within_grace(stream).await;
    }
}

pub(super) fn lingering(shared: &Shared, io: Box<dyn SessionStream>) -> Stream {
    Stream::new(Lingering {
        io,
        shut: false,
        settled: false,
        budget: shared.lingering.clone(),
    })
}

struct Lingering {
    io: Box<dyn SessionStream>,
    shut: bool,
    settled: bool,
    budget: Arc<Semaphore>,
}
impl Lingering {
    fn settle_on_failure<T>(&mut self, polled: &Poll<std::io::Result<T>>) {
        if matches!(polled, Poll::Ready(Err(_))) {
            self.settled = true;
        }
    }
}
impl AsyncRead for Lingering {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.io).poll_read(cx, buf);
        let peer_ended = buf.remaining() > 0 && buf.filled().len() == before;
        if matches!(polled, Poll::Ready(Ok(()))) && peer_ended {
            self.settled = true;
        }
        self.settle_on_failure(&polled);
        polled
    }
}
impl AsyncWrite for Lingering {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let polled = Pin::new(&mut self.io).poll_write(cx, buf);
        self.settle_on_failure(&polled);
        polled
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let polled = Pin::new(&mut self.io).poll_flush(cx);
        self.settle_on_failure(&polled);
        polled
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let polled = Pin::new(&mut self.io).poll_shutdown(cx);
        if matches!(polled, Poll::Ready(Ok(()))) {
            self.shut = true;
        }
        self.settle_on_failure(&polled);
        polled
    }
}
impl Drop for Lingering {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let (Some(home), Ok(permit)) = (
            rocky_platform::task::Home::current(),
            self.budget.clone().try_acquire_owned(),
        ) else {
            return;
        };
        let mut io = std::mem::replace(
            &mut self.io,
            Box::new(tokio::io::join(tokio::io::empty(), tokio::io::sink())),
        );
        let shut = self.shut;
        home.spawn(async move {
            let _permit = permit;
            let _ = rocky_platform::time::timeout(framing::CLOSE_GRACE, async {
                if !shut {
                    io.shutdown().await?;
                }
                framing::drain(&mut io).await
            })
            .await;
        });
    }
}
