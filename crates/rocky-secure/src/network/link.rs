use super::*;
use rocky_credentials::PeerId;
use tokio::io::{ReadHalf, WriteHalf};

pub(crate) const HANDSHAKE_VERSION: u32 = 49;
pub const CHANNELS: u16 = 6;
pub(super) mod admission;
pub use crate::replica::sync_roots::{PublicationStamp, PublicationView};
pub use admission::{Admitted, Comparison, Greeting};
pub mod channels;
mod lanes;
pub use lanes::{Reader, Writer};
pub const FRAME_BYTES: usize = 64 * 1024;
pub const SIGNAL_SCOPES: usize = 64;
const ADMISSION_LIMIT: std::time::Duration = REQUEST_LIMIT;
pub const HEALTH_BYTES: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CloseReason {
    Authority,
    Duplicate,
    NetworkingDisabled,
    WorkerDisabled,
    Detached,
    Busy,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Message {
    Changed {
        scopes: Vec<ResourceScope>,
        #[serde(with = "rocky_core::byte_arrays::one")]
        token: [u8; 32],
        control: bool,
    },
    Reconcile {
        generation: u64,
        started: bool,
    },
    Channel(channels::Packet),
    Close {
        reason: CloseReason,
    },
    Health(#[serde(with = "serde_bytes")] Vec<u8>),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub channel: u16,
    pub through: Vec<u64>,
    pub direction: bool,
    pub message: Message,
}
impl Frame {
    pub fn new(direction: bool, message: Message) -> Self {
        Self {
            through: Vec::new(),
            channel: match message {
                Message::Changed { .. } | Message::Reconcile { .. } => 1,
                _ => 0,
            },
            direction,
            message,
        }
    }
    fn validate(&self) -> Result<(), Error> {
        if !self.through.is_empty()
            && (self.through.len() != 5
                || !matches!(self.message, Message::Reconcile { started: false, .. }))
        {
            return Err(denied("link delivery barrier"));
        }
        let channel = match &self.message {
            Message::Channel(packet) => {
                packet.validate()?;
                if self.channel < 2 {
                    return Err(denied("link request channel"));
                }
                self.channel
            }
            Message::Changed { .. } | Message::Reconcile { .. } => 1,
            _ => 0,
        };
        if self.channel >= CHANNELS || self.channel != channel {
            return Err(denied("link channel quota"));
        }
        if let Message::Changed { scopes, .. } = &self.message
            && (scopes.is_empty()
                || scopes.len() > SIGNAL_SCOPES
                || scopes
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != scopes.len())
        {
            return Err(denied("link signal scope quota"));
        }
        if let Message::Health(bytes) = &self.message
            && (bytes.is_empty() || bytes.len() > HEALTH_BYTES)
        {
            return Err(denied("link health quota"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeState {
    pub token: Commitment,
    pub frontier: ScopeFrontier,
    importing: bool,
}
impl ScopeState {
    pub fn settled(&self) -> bool {
        !self.importing && self.applied_all()
    }

    fn applied_all(&self) -> bool {
        self.frontier.logs.iter().all(|log| log.held == log.applied)
    }
}

pub struct Link {
    pub publication_view: std::sync::Arc<PublicationView>,
    pub peer: PublicKey,
    pub comparison: Comparison,
    pub held: Vec<ResourceScope>,
    pub offered: Vec<ResourceScope>,
    pub direction: bool,
    pub expires: u64,
    pub clock_offset: i64,
    pub credentials: CredentialChain,
    pub local_states: std::collections::BTreeMap<ResourceScope, ScopeState>,
    pub states: std::collections::BTreeMap<ResourceScope, Commitment>,
    pub channels: channels::Channels,
    pub reader: Reader,
    pub writer: Writer,
}
type Buffered = tokio::io::BufWriter<Box<dyn SessionStream>>;
struct FrameReader {
    stream: ReadHalf<Buffered>,
    peer: PublicKey,
    signing: Commitment,
    sequence: u64,
}
struct FrameWriter {
    stream: WriteHalf<Buffered>,
    local: PrivateKey,
    signing: Commitment,
    sequence: u64,
}
#[derive(Debug)]
pub struct AuthorityChanged;
impl std::fmt::Display for AuthorityChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("link authority changed during handshake")
    }
}
impl std::error::Error for AuthorityChanged {}
#[derive(Debug)]
pub struct HistoryAdvanced {
    pub received: usize,
    pub first_sent: Option<Commitment>,
}
impl std::fmt::Display for HistoryAdvanced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another connection is needed to finish exchanging tip history")
    }
}
impl std::error::Error for HistoryAdvanced {}
#[derive(Debug)]
pub struct Busy;
impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("live link budget is busy")
    }
}
impl std::error::Error for Busy {}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkEnded {
    Link,
    BeforeReconcileFinish,
    Writer,
    LaneWriter,
}
impl std::fmt::Display for LinkEnded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Link => "link ended",
            Self::BeforeReconcileFinish => "link ended before reconcile finish",
            Self::Writer => "link writer ended",
            Self::LaneWriter => "link lane writer ended",
        })
    }
}
impl std::error::Error for LinkEnded {}
pub(crate) fn ended(how: LinkEnded) -> Error {
    Error::Application(Box::new(how))
}
pub(super) fn refusal(reason: CloseReason) -> Error {
    match reason {
        CloseReason::Busy => Error::Application(Box::new(Busy)),
        CloseReason::Authority => Error::Application(Box::new(AuthorityChanged)),
        _ => denied("link ready response"),
    }
}
pub(super) fn timed_out(message: &'static str) -> Error {
    Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, message))
}
#[derive(Default, PartialEq, Eq)]
pub enum AdmissionPhase {
    #[default]
    Provisional,
    Full,
}

impl Link {
    pub async fn accept<A: RowApplication>(
        stream: impl SessionStream + 'static,
        replica: &EncryptedReplica<A>,
        local: PrivateKey,
        credentials: CredentialChain,
        budget: usize,
        phase: &mut AdmissionPhase,
    ) -> Result<Admitted, Error> {
        Box::pin(Self::open_as(
            stream,
            replica,
            (local, credentials),
            None,
            HANDSHAKE_VERSION,
            budget,
            phase,
        ))
        .await
    }
    pub async fn open<A: RowApplication>(
        stream: impl SessionStream + 'static,
        replica: &EncryptedReplica<A>,
        local: PrivateKey,
        credentials: CredentialChain,
        expected: Option<PeerId>,
    ) -> Result<Admitted, Error> {
        Box::pin(Self::open_as(
            stream,
            replica,
            (local, credentials),
            expected,
            HANDSHAKE_VERSION,
            MAX_SECURE_BYTES,
            &mut AdmissionPhase::default(),
        ))
        .await
    }
    #[cfg(feature = "test-support")]
    pub async fn open_with_budget<A: RowApplication>(
        stream: impl SessionStream + 'static,
        replica: &EncryptedReplica<A>,
        local: PrivateKey,
        credentials: CredentialChain,
        expected: Option<PeerId>,
        budget: usize,
    ) -> Result<Admitted, Error> {
        Box::pin(Self::open_as(
            stream,
            replica,
            (local, credentials),
            expected,
            HANDSHAKE_VERSION,
            budget,
            &mut AdmissionPhase::default(),
        ))
        .await
    }
    #[cfg(test)]
    pub(crate) async fn open_as_version<A: RowApplication>(
        stream: impl SessionStream + 'static,
        replica: &EncryptedReplica<A>,
        (local, credentials): (PrivateKey, CredentialChain),
        expected: Option<PeerId>,
        version: u32,
    ) -> Result<Admitted, Error> {
        Box::pin(Self::open_as(
            stream,
            replica,
            (local, credentials),
            expected,
            version,
            MAX_SECURE_BYTES,
            &mut AdmissionPhase::default(),
        ))
        .await
    }
    async fn open_as<A: RowApplication>(
        stream: impl SessionStream + 'static,
        replica: &EncryptedReplica<A>,
        local: (PrivateKey, CredentialChain),
        expected: Option<PeerId>,
        version: u32,
        budget: usize,
        phase: &mut AdmissionPhase,
    ) -> Result<Admitted, Error> {
        let span = tracing::debug_span!(
            "admission",
            dialing = expected.is_some(),
            peer = tracing::field::Empty,
            scopes = tracing::field::Empty,
            outcome = tracing::field::Empty,
            reason = tracing::field::Empty
        );
        let result = tracing::Instrument::instrument(
            async {
                timeout(
                    ADMISSION_LIMIT,
                    Self::admit(stream, replica, local, expected, version, budget, phase),
                )
                .await
                .map_err(|_| timed_out("link admission timeout"))?
            },
            span.clone(),
        )
        .await;
        if let Ok(link) = &result {
            span.record("peer", crate::network::trace::peer(&link.peer));
            span.record("scopes", link.held.len() as u64);
        }
        crate::network::trace::outcome(&span, &result);
        result
    }
}
impl Link {
    pub async fn drive(
        self,
        incoming: tokio::sync::mpsc::Sender<NativeSession>,
    ) -> Result<(), Error> {
        let Self {
            mut reader,
            mut writer,
            mut channels,
            ..
        } = self;
        let mut outgoing =
            std::mem::replace(&mut channels.outgoing, tokio::sync::mpsc::channel(1).1);
        let receive = async {
            loop {
                let frame = match reader.receive().await {
                    Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Ok(());
                    }
                    frame => frame?,
                };
                match frame.message {
                    Message::Channel(_) => {
                        if let Some(session) = channels.accept(frame)? {
                            incoming
                                .send(session)
                                .await
                                .map_err(|_| ended(LinkEnded::Link))?;
                        }
                    }
                    Message::Reconcile {
                        generation,
                        started,
                    } => channels.reconcile(frame.direction, generation, started)?,
                    Message::Close { .. } => return Ok(()),
                    _ => {}
                }
            }
        };
        let handle = channels.handle.clone();
        let send = async {
            while let Some(frame) = outgoing.recv().await {
                handle.write(&mut writer, frame, &mut outgoing).await?;
            }
            writer.finish().await
        };
        tokio::select! {
            result = receive => result,
            result = send => result,
        }
    }
}
pub async fn scope_state<A: RowApplication>(
    replica: &EncryptedReplica<A>,
    scope: ResourceScope,
) -> Result<ScopeState, Error> {
    scope_states(replica, &[scope])
        .await?
        .pop()
        .map(|(_, state)| state)
        .ok_or_else(|| Error::Corrupt("missing scope state".into()))
}

pub async fn scope_token<A: RowApplication>(
    replica: &EncryptedReplica<A>,
    scope: ResourceScope,
) -> Result<Commitment, Error> {
    Ok(scope_state(replica, scope).await?.token)
}

#[cfg(test)]
pub(crate) async fn scope_tokens<A: RowApplication>(
    replica: &EncryptedReplica<A>,
    scopes: &[ResourceScope],
) -> Result<Vec<(ResourceScope, Commitment)>, Error> {
    Ok(scope_states(replica, scopes)
        .await?
        .into_iter()
        .map(|(scope, state)| (scope, state.token))
        .collect())
}

#[cfg(test)]
thread_local! {
    pub(super) static SCOPE_TOKEN_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

async fn scope_states<A: RowApplication>(
    replica: &EncryptedReplica<A>,
    scopes: &[ResourceScope],
) -> Result<Vec<(ResourceScope, ScopeState)>, Error> {
    if scopes.is_empty() {
        return Ok(Vec::new());
    }
    let (read, flusher, commit) = {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        let revocations = inner
            .config
            .revocations
            .exchange_digest(now()?)
            .map_err(credential)?;
        let mut read = Vec::with_capacity(scopes.len());
        for &scope in scopes {
            let frontier = inner.frontier(scope).await?;
            let logs: Vec<_> = frontier
                .logs
                .iter()
                .map(|log| (log.author, log.held))
                .collect();
            let metadata = inner.graph_token(scope.domain)?;
            let bytes = encode(&(logs, metadata, revocations))?;
            #[cfg(test)]
            SCOPE_TOKEN_BYTES.update(|total| total + bytes.len());
            read.push((
                scope,
                bytes,
                frontier,
                inner.import_incomplete(scope).await?,
            ));
        }
        (read, inner.flusher.clone(), inner.locked_commit())
    };
    flusher.run(commit).await?;
    Ok(read
        .into_iter()
        .map(|(scope, bytes, frontier, importing)| {
            (
                scope,
                ScopeState {
                    token: rocky_core::commitment("rocky.link-scope.v2", &bytes),
                    frontier,
                    importing,
                },
            )
        })
        .collect())
}
impl FrameWriter {
    pub async fn finish(&mut self) -> Result<(), Error> {
        timeout(TIMEOUT, self.stream.shutdown())
            .await
            .map_err(|_| timed_out("link finish timeout"))?
            .map_err(Error::Io)
    }
    pub async fn flush(&mut self) -> Result<(), Error> {
        timeout(TIMEOUT, self.stream.flush())
            .await
            .map_err(|_| timed_out("link write timeout"))?
            .map_err(Error::Io)
    }
    pub async fn write(&mut self, frame: Frame) -> Result<usize, Error> {
        frame.validate()?;
        let bytes = encode(&frame)?;
        let frame = encode(&SignedMessage {
            sequence: self.sequence,
            signature: self
                .local
                .sign(&frame_signing_bytes(&self.signing, self.sequence, &bytes)?),
            bytes,
        })?;
        if frame.len() > FRAME_BYTES {
            return Err(denied("link frame quota"));
        }
        let expired = || timed_out("link write timeout");
        let framed = length_prefixed(&frame);
        write_progress(&mut self.stream, &framed, expired).await?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| denied("link sequence exhausted"))?;
        Ok(framed.len())
    }
}
pub(super) fn closed_by_peer() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "the peer closed the link",
    )
}
impl FrameReader {
    pub async fn receive(&mut self) -> Result<Frame, Error> {
        let first = self.stream.read_u8().await.map_err(|error| {
            Error::Io(match error.kind() {
                std::io::ErrorKind::UnexpectedEof => closed_by_peer(),
                _ => error,
            })
        })?;
        let expired = || timed_out("link read timeout");
        let mut header = [first, 0, 0, 0];
        read_progress(&mut self.stream, &mut header[1..], expired).await?;
        let length = u32::from_be_bytes(header) as usize;
        if length == 0 || length > FRAME_BYTES {
            return Err(denied("link frame quota"));
        }
        let mut bytes = vec![0; length];
        read_progress(&mut self.stream, &mut bytes, expired).await?;
        let signed: SignedMessage = decode(&bytes)?;
        if signed.sequence != self.sequence
            || !self.peer.verify(
                &frame_signing_bytes(&self.signing, signed.sequence, &signed.bytes)?,
                &signed.signature,
            )
        {
            return Err(denied("link signature/sequence"));
        }
        let frame: Frame = decode(&signed.bytes)?;
        frame.validate()?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| denied("link sequence exhausted"))?;
        Ok(frame)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn channels_are_bounded_and_control_has_its_own_channel() {
        let close = || Message::Close {
            reason: CloseReason::NetworkingDisabled,
        };
        assert!(Frame::new(false, close()).validate().is_ok());
        assert!(
            Frame {
                channel: CHANNELS,
                through: Vec::new(),
                direction: false,
                message: close()
            }
            .validate()
            .is_err()
        );
        assert!(
            Frame {
                channel: 1,
                through: Vec::new(),
                direction: false,
                message: close()
            }
            .validate()
            .is_err()
        );
        assert!(
            Frame::new(
                false,
                Message::Changed {
                    scopes: vec![],
                    token: [0; 32],
                    control: false,
                }
            )
            .validate()
            .is_err()
        );
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn scope_bounds_and_maximal_frame_fit_the_byte_quota() {
        let scope = ResourceScope {
            domain: rocky_core::Scope {
                mesh: rocky_core::MeshId([255; 16]),
                app: rocky_core::AppId([255; 16]),
                domain: rocky_core::DomainId([255; 16]),
            },
            table: [255; 32],
            encryption: [255; 32],
        };
        let scopes: Vec<_> = (0..SIGNAL_SCOPES)
            .map(|index| ResourceScope {
                table: {
                    let mut table = scope.table;
                    table[0] = index as u8;
                    table
                },
                ..scope
            })
            .collect();
        let frame = Frame::new(
            true,
            Message::Changed {
                scopes: scopes.clone(),
                token: [255; 32],
                control: false,
            },
        );
        frame.validate().unwrap();
        let bytes = encode(&frame).unwrap();
        let signed = SignedMessage {
            sequence: u64::MAX,
            bytes,
            signature: PrivateKey::new().sign(b"bounds"),
        };
        assert!(encode(&signed).unwrap().len() <= FRAME_BYTES);
        assert!(
            Frame::new(
                false,
                Message::Changed {
                    scopes: vec![scope; 2],
                    token: [0; 32],
                    control: false,
                }
            )
            .validate()
            .is_err()
        );
        let mut too_many = scopes;
        too_many.push(ResourceScope {
            table: [254; 32],
            ..scope
        });
        assert!(
            Frame::new(
                false,
                Message::Changed {
                    scopes: too_many,
                    token: [0; 32],
                    control: false,
                }
            )
            .validate()
            .is_err()
        );
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn only_current_link_name_and_handshake_label() {
        assert_eq!(
            session_label(HANDSHAKE_VERSION),
            "rocky.link.v49",
            "the cryptographic handshake accepts one current version"
        );
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod paused_clock_tests {
    use super::*;

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_signed_link_frame_can_arrive_across_multiple_read_deadlines() {
        let signer = PrivateKey::from_bytes(&[7; 32]);
        let binding = [3; 32];
        let frame = Frame {
            channel: 2,
            through: Vec::new(),
            direction: false,
            message: Message::Channel(channels::Packet::Data {
                generation: 0,
                bytes: vec![1; IO_CHUNK],
                last: true,
            }),
        };
        let body = encode(&frame).unwrap();
        let bytes = encode(&SignedMessage {
            sequence: 0,
            signature: signer.sign(&frame_signing_bytes(&binding, 0, &body).unwrap()),
            bytes: body,
        })
        .unwrap();
        assert!(bytes.len() > IO_CHUNK);
        let (near, mut far) = tokio::io::duplex(IO_CHUNK * 2);
        let (stream, _) = tokio::io::split(tokio::io::BufWriter::new(
            Box::new(near) as Box<dyn SessionStream>
        ));
        let mut reader = FrameReader {
            stream,
            peer: signer.public_key(),
            signing: binding,
            sequence: 0,
        };
        let deliver = async {
            far.write_u32(bytes.len() as u32).await.unwrap();
            for chunk in bytes.chunks(IO_CHUNK) {
                rocky_platform::time::sleep(TIMEOUT * 3 / 5).await;
                far.write_all(chunk).await.unwrap();
            }
        };
        let (received, ()) = tokio::join!(reader.receive(), deliver);
        assert!(
            matches!(received.unwrap().message, Message::Channel(channels::Packet::Data { bytes, last: true, .. }) if bytes == vec![1; IO_CHUNK])
        );
        assert_eq!(reader.sequence, 1);
    }
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_trickled_hello_cannot_hold_admission_past_its_limit() {
        let f = crate::tests::Fixture::new();
        let dir = rocky_platform::fs::Scratch::new().await;
        let node = PrivateKey::new();
        let replica = crate::tests::revocations::open(&f, &dir, "b.db", &node).await;
        let chain = f.credentials(&node, f.full());
        let (near, mut far) = tokio::io::duplex(IO_CHUNK * 2);
        let within_each_read_deadline = TIMEOUT * 9 / 10;
        let trickle_taking_minutes = async {
            far.write_u32(MAX_SECURE_FRAME as u32).await.unwrap();
            loop {
                rocky_platform::time::sleep(within_each_read_deadline).await;
                if far.write_all(&[0; IO_CHUNK]).await.is_err() {
                    break;
                }
            }
        };
        tokio::pin!(trickle_taking_minutes);
        let admitted = tokio::select! {
            admitted = Link::open(near, &replica, node.clone(), chain, None) => admitted,
            () = &mut trickle_taking_minutes => unreachable!(),
        };
        let Err(error) = admitted else {
            panic!("a trickled hello was admitted");
        };
        assert!(
            error.to_string().contains("link admission timeout"),
            "{error}"
        );
    }
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn oversized_and_empty_headers_are_refused_before_body_read() {
        for length in [0, FRAME_BYTES as u32 + 1] {
            let (near, mut far) = tokio::io::duplex(16);
            let (stream, _) = tokio::io::split(tokio::io::BufWriter::new(
                Box::new(near) as Box<dyn SessionStream>
            ));
            let mut reader = FrameReader {
                stream,
                peer: PrivateKey::new().public_key(),
                signing: [0; 32],
                sequence: 0,
            };
            far.write_u32(length).await.unwrap();
            assert!(
                reader
                    .receive()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("link frame quota")
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    pub(crate) type End<'a, A> = (&'a EncryptedReplica<A>, PrivateKey, CredentialChain);
    pub(crate) async fn sessions<A: RowApplication, B: RowApplication>(
        client: End<'_, A>,
        server: End<'_, B>,
    ) -> Result<(NativeSession, NativeSession), Error> {
        let (near, far) = tokio::io::duplex(64 * 1024);
        sessions_over(near, far, client, server).await
    }
    #[cfg(not(target_family = "wasm"))]
    pub(crate) async fn connected() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (near, far) = tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
        let (near, far) = (near.unwrap(), far.unwrap().0);
        for end in [&near, &far] {
            end.set_nodelay(true).expect(
                "request frames must not wait for Nagle's algorithm and delayed acknowledgments",
            );
        }
        (near, far)
    }
    #[cfg(target_family = "wasm")]
    pub(crate) async fn connected() -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
        tokio::io::duplex(64 * 1024)
    }
    pub(crate) async fn links<A: RowApplication, B: RowApplication>(
        near: impl SessionStream + 'static,
        far: impl SessionStream + 'static,
        (client, client_key, client_chain): End<'_, A>,
        (server, server_key, server_chain): End<'_, B>,
    ) -> (Result<Admitted, Error>, Result<Admitted, Error>) {
        let expected = server_key.public_key();
        tokio::join!(
            Link::open(
                near,
                client,
                client_key,
                client_chain,
                Some(PeerId::of(expected))
            ),
            Link::open(far, server, server_key, server_chain, None),
        )
    }
    pub(crate) async fn links_with_budget<A: RowApplication, B: RowApplication>(
        (client, client_key, client_chain): End<'_, A>,
        (server, server_key, server_chain): End<'_, B>,
        budget: usize,
    ) -> (Result<Admitted, Error>, Result<Admitted, Error>) {
        let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
        let expected = PeerId::of(server_key.public_key());
        let mut dialed = AdmissionPhase::default();
        let mut accepted = AdmissionPhase::default();
        tokio::join!(
            Link::admit(
                near,
                client,
                (client_key, client_chain),
                Some(expected),
                HANDSHAKE_VERSION,
                budget,
                &mut dialed
            ),
            Link::admit(
                far,
                server,
                (server_key, server_chain),
                None,
                HANDSHAKE_VERSION,
                budget,
                &mut accepted
            ),
        )
    }
    pub(crate) async fn greeted<A: RowApplication, B: RowApplication>(
        (dialed, client): (Admitted, &EncryptedReplica<A>),
        (accepted, server): (Admitted, &EncryptedReplica<B>),
    ) -> Result<(Link, Link), Error> {
        let greeting = Greeting::default();
        let (near, far) = tokio::join!(
            dialed.ready(client, &greeting),
            accepted.ready(server, &greeting)
        );
        Ok((near?.0, far?.0))
    }
    pub(crate) async fn requests<A: RowApplication, B: RowApplication>(
        dialed: (Admitted, &EncryptedReplica<A>),
        accepted: (Admitted, &EncryptedReplica<B>),
    ) -> Result<(NativeSession, NativeSession), Error> {
        let (dialed, accepted) = greeted(dialed, accepted).await?;
        opened(dialed, accepted).await
    }
    pub(crate) async fn opened(
        dialed: Link,
        accepted: Link,
    ) -> Result<(NativeSession, NativeSession), Error> {
        let handle = dialed.channels.handle.clone();
        let (served, mut incoming) = tokio::sync::mpsc::channel(4);
        rocky_platform::task::spawn(dialed.drive(tokio::sync::mpsc::channel(1).0));
        rocky_platform::task::spawn(accepted.drive(served));
        let session = handle.open_announced().await?;
        let answering = incoming
            .recv()
            .await
            .ok_or_else(|| ended(LinkEnded::Link))?;
        Ok((session, answering))
    }
    #[cfg(not(target_family = "wasm"))]
    pub(crate) async fn every_row_window(
        session: &NativeSession,
    ) -> Result<Vec<tokio::sync::OwnedSemaphorePermit>, Error> {
        let SessionIo::Channel(io) = &session.stream else {
            return Err(denied("a row window outside a link"));
        };
        let mut held = Vec::new();
        for _ in 0..channels::ROW_WINDOWS {
            held.push(io.row_window().await?);
        }
        Ok(held)
    }
    pub(crate) async fn harvested_hello(stream: &mut impl SessionStream) -> Result<Vec<u8>, Error> {
        read_frame(stream).await
    }
    pub(crate) async fn replay_hello(
        mut stream: impl SessionStream,
        hello: &[u8],
        forger: &PrivateKey,
    ) -> Result<(), Error> {
        write_frame(&mut stream, hello).await?;
        let answered = read_frame(&mut stream).await?;
        write_frame(&mut stream, &encode(&forger.sign(&answered))?).await
    }
    pub(crate) async fn sessions_over<A: RowApplication, B: RowApplication>(
        near: impl SessionStream + 'static,
        far: impl SessionStream + 'static,
        client: End<'_, A>,
        server: End<'_, B>,
    ) -> Result<(NativeSession, NativeSession), Error> {
        let (left, right) = (client.0, server.0);
        let (dialed, accepted) = links(near, far, client, server).await;
        requests((dialed?, left), (accepted?, right)).await
    }
}
