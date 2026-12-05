use super::*;
use tokio::io::{ReadHalf, WriteHalf};

pub(crate) const HANDSHAKE_VERSION: u32 = 40;
pub const CHANNELS: u16 = 6;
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
    Ready {
        persistent: bool,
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
}

pub struct Link {
    pub peer: PublicKey,
    #[cfg(test)]
    pub(crate) handshake_bytes: usize,
    #[cfg(test)]
    pub(crate) statements_sent: usize,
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
struct FrameReader {
    stream: ReadHalf<Box<dyn SessionStream>>,
    peer: PublicKey,
    signing: Commitment,
    sequence: u64,
}
struct FrameWriter {
    stream: WriteHalf<Box<dyn SessionStream>>,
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
pub(super) fn timed_out(message: &'static str) -> Error {
    Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, message))
}
impl Link {
    pub async fn ready(&mut self, persistent: bool) -> Result<bool, Error> {
        let span = tracing::debug_span!(
            "ready",
            peer = crate::network::trace::peer(&self.peer),
            persistent,
            outcome = tracing::field::Empty,
            reason = tracing::field::Empty
        );
        let result =
            tracing::Instrument::instrument(self.ready_inner(persistent), span.clone()).await;
        crate::network::trace::outcome(&span, &result);
        result
    }
    async fn ready_inner(&mut self, persistent: bool) -> Result<bool, Error> {
        let sent = self
            .writer
            .send(Frame::new(self.direction, Message::Ready { persistent }))
            .await;
        let frame = timeout(TIMEOUT, self.reader.receive())
            .await
            .map_err(|_| timed_out("link ready timeout"))??;
        match frame.message {
            Message::Ready { persistent: remote } if frame.direction != self.direction => {
                sent?;
                Ok(persistent && remote)
            }
            Message::Close {
                reason: CloseReason::Busy,
            } => Err(Error::Application(Box::new(Busy))),
            Message::Close {
                reason: CloseReason::Authority,
            } => Err(Error::Application(Box::new(AuthorityChanged))),
            _ => Err(denied("link ready response")),
        }
    }

    pub async fn open<A: RowApplication>(
        stream: impl SessionStream + 'static,
        replica: &EncryptedReplica<A>,
        local: PrivateKey,
        credentials: CredentialChain,
        expected: Option<PublicKey>,
    ) -> Result<Self, Error> {
        Box::pin(Self::open_as(
            stream,
            replica,
            (local, credentials),
            expected,
            HANDSHAKE_VERSION,
        ))
        .await
    }
    #[cfg(test)]
    pub(crate) async fn open_as_version<A: RowApplication>(
        stream: impl SessionStream + 'static,
        replica: &EncryptedReplica<A>,
        (local, credentials): (PrivateKey, CredentialChain),
        expected: Option<PublicKey>,
        version: u32,
    ) -> Result<Self, Error> {
        Box::pin(Self::open_as(
            stream,
            replica,
            (local, credentials),
            expected,
            version,
        ))
        .await
    }
    async fn open_as<A: RowApplication>(
        stream: impl SessionStream + 'static,
        replica: &EncryptedReplica<A>,
        local: (PrivateKey, CredentialChain),
        expected: Option<PublicKey>,
        version: u32,
    ) -> Result<Self, Error> {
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
                    Self::admit(stream, replica, local, expected, version),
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
    async fn admit<A: RowApplication>(
        stream: impl SessionStream + 'static,
        replica: &EncryptedReplica<A>,
        (local, credentials): (PrivateKey, CredentialChain),
        expected: Option<PublicKey>,
        version: u32,
    ) -> Result<Self, Error> {
        let side = if expected.is_some() {
            Side::Initiator
        } else {
            Side::Acceptor
        };
        let (mut session, clock_offset) = NativeSession::handshake(
            Box::new(stream),
            replica,
            (local, credentials.clone()),
            (side, expected),
            MAX_SECURE_BYTES,
            version,
        )
        .await?;
        #[cfg(test)]
        let handshake_bytes = MAX_SECURE_BYTES - session.remaining;
        let mut scopes = Vec::new();
        let mut after = None;
        loop {
            let (page, next) = replica
                .held_scopes(session.local.public_key(), &credentials, after)
                .await?;
            scopes.extend(page);
            if next.is_none() {
                break;
            }
            after = next;
        }
        {
            let inner = replica.inner.lock(crate::replica::Class::Background).await;
            for grant in inner.local_grants(now()?)?.iter() {
                if grant.rows == rocky_core::RowSelection::All
                    && (grant.rights.contains(&rocky_core::Right::Read)
                        || grant.rights.contains(&rocky_core::Right::Custody))
                    && inner.holds(grant.scope).await?
                {
                    scopes.push(grant.scope);
                }
            }
        }
        scopes.sort();
        scopes.dedup();
        session
            .exchange_link_holdings(replica, &scopes, side)
            .await?;
        let mut local_states = std::collections::BTreeMap::new();
        let states = if side == Side::Initiator {
            session
                .offer_link_states(replica, &mut local_states)
                .await?;
            session.accept_link_states().await?
        } else {
            let states = session.accept_link_states().await?;
            session
                .offer_link_states(replica, &mut local_states)
                .await?;
            states
        };
        let held = session.proved.iter().copied().collect();
        let channels = channels::Channels::new(&session, side == Side::Acceptor);
        let SessionIo::Native(stream) = session.stream else {
            return Err(denied("link handshake requires a transport"));
        };
        let (read, write) = tokio::io::split(stream);
        Ok(Self {
            peer: session.peer,
            #[cfg(test)]
            handshake_bytes,
            #[cfg(test)]
            statements_sent: session.sent_counts.statements,
            channels,
            states,
            local_states,
            held,
            offered: session.offered.iter().copied().collect(),
            direction: side == Side::Acceptor,
            expires: credentials.expires().min(session.credentials.expires()),
            clock_offset,
            credentials: session.credentials.clone(),
            reader: Reader::new(FrameReader {
                stream: read,
                peer: session.peer,
                signing: session.signing,
                sequence: session.received,
            }),
            writer: Writer::new(FrameWriter {
                stream: write,
                local: session.local,
                signing: session.signing,
                sequence: session.sent,
            }),
        })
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
                handle.write(&mut writer, frame, &outgoing).await?;
            }
            writer.finish().await
        };
        tokio::select! {
            result = receive => result,
            result = send => result,
        }
    }
}
pub async fn scope_token<A: RowApplication>(
    replica: &EncryptedReplica<A>,
    scope: ResourceScope,
) -> Result<Commitment, Error> {
    let mut tokens = scope_tokens(replica, &[scope]).await?;
    tokens
        .pop()
        .map(|(_, token)| token)
        .ok_or_else(|| Error::Corrupt("missing scope token".into()))
}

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
        let mut metadata_by_domain =
            std::collections::HashMap::<rocky_core::Scope, Vec<Commitment>>::new();
        let mut read = Vec::with_capacity(scopes.len());
        for &scope in scopes {
            let frontier = inner.frontier(scope).await?;
            let logs: Vec<_> = frontier
                .logs
                .iter()
                .map(|log| (log.author, log.held))
                .collect();
            let metadata = match metadata_by_domain.entry(scope.domain) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let mut metadata = Vec::new();
                    if let Some(graph) = inner.graphs.get(&scope.domain) {
                        for seal in graph.seals() {
                            metadata.push(seal.id().map_err(credential)?);
                        }
                        for opening in graph.openings() {
                            metadata.push(opening.id().map_err(credential)?);
                        }
                        for movement in graph.moves() {
                            metadata.push(movement.id().map_err(credential)?);
                        }
                        for checkpoint in graph.checkpoints() {
                            metadata.push(checkpoint.id().map_err(credential)?);
                        }
                    }
                    metadata.sort_unstable();
                    metadata.dedup();
                    entry.insert(metadata)
                }
            };
            let bytes = encode(&(logs, metadata.as_slice(), revocations))?;
            read.push((scope, bytes, frontier));
        }
        (read, inner.flusher.clone(), inner.locked_commit())
    };
    flusher.run(commit).await?;
    Ok(read
        .into_iter()
        .map(|(scope, bytes, frontier)| {
            (
                scope,
                ScopeState {
                    token: rocky_core::commitment("rocky.link-scope.v2", &bytes),
                    frontier,
                },
            )
        })
        .collect())
}
impl NativeSession {
    async fn offer_link_states<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        local_states: &mut std::collections::BTreeMap<ResourceScope, ScopeState>,
    ) -> Result<(), Error> {
        let scopes: Vec<_> = self.proved.iter().copied().collect();
        for batch in scopes.chunks(SIGNAL_SCOPES) {
            let states = scope_states(replica, batch).await?;
            let tokens = states
                .iter()
                .map(|(scope, state)| (*scope, state.token))
                .collect();
            local_states.extend(states);
            self.send(super::Message::LinkState(tokens)).await?;
            self.acknowledged("link state acknowledgement").await?;
        }
        self.send(super::Message::Acknowledged).await
    }
    async fn accept_link_states(
        &mut self,
    ) -> Result<std::collections::BTreeMap<ResourceScope, Commitment>, Error> {
        let mut states = std::collections::BTreeMap::new();
        loop {
            match self.receive().await? {
                super::Message::Acknowledged => {
                    if states.len() != self.offered.len() {
                        return Err(denied("incomplete link state"));
                    }
                    return Ok(states);
                }
                super::Message::LinkState(batch)
                    if !batch.is_empty() && batch.len() <= SIGNAL_SCOPES =>
                {
                    for (scope, token) in batch {
                        if !self.offered.contains(&scope) || states.insert(scope, token).is_some() {
                            return Err(denied("unproved link state"));
                        }
                    }
                    self.send(super::Message::Acknowledged).await?;
                }
                _ => return Err(denied("link state response")),
            }
        }
    }
    async fn exchange_link_holdings<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
        side: Side,
    ) -> Result<(), Error> {
        if side == Side::Initiator {
            self.offer_link_holdings(replica, scopes).await?;
            self.accept_link_holdings(replica).await
        } else {
            self.accept_link_holdings(replica).await?;
            self.offer_link_holdings(replica, scopes).await
        }
    }
    async fn offer_link_holdings<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
    ) -> Result<(), Error> {
        for batch in scopes.chunks(SIGNAL_SCOPES) {
            let allowed = replica
                .peer_holds(self.peer, &self.credentials, batch)
                .await?;
            if allowed.is_empty() {
                continue;
            }
            let proofs = replica.holding_proofs(self.binding, &allowed).await?;
            let partitions = replica
                .tuple_proofs(self.peer, &self.credentials, &allowed)
                .await?;
            for message in holdings::prove_pages(&allowed, &proofs, &partitions)? {
                let HoldingMessage::Prove { ref scopes, .. } = message else {
                    return Err(denied("link holding response"));
                };
                let requested = scopes.clone();
                self.send(message).await?;
                let HoldingMessage::Proved { scopes: accepted } =
                    self.reply::<HoldingMessage>().await?
                else {
                    return Err(denied("link holding response"));
                };
                if accepted.iter().any(|scope| !requested.contains(scope))
                    || accepted
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        != accepted.len()
                {
                    return Err(denied("link unoffered holding"));
                }
                self.offered.extend(accepted);
            }
        }
        self.send(super::Message::Acknowledged).await
    }
    async fn accept_link_holdings<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(), Error> {
        loop {
            match self.receive().await? {
                super::Message::Acknowledged => return Ok(()),
                super::Message::Holdings(HoldingMessage::Prove {
                    scopes,
                    proofs,
                    partitions,
                }) => {
                    self.accept_link_proofs(replica, &scopes, &proofs, &partitions)
                        .await?;
                    let accepted = replica
                        .admissible_scopes(
                            self.peer,
                            &self.credentials,
                            &scopes,
                            &self.proved,
                            false,
                        )
                        .await;
                    for scope in &scopes {
                        if !accepted.contains(scope) {
                            self.proved.remove(scope);
                        }
                    }
                    self.proved.extend(accepted.iter().copied());
                    self.send(HoldingMessage::Proved { scopes: accepted })
                        .await?;
                }
                _ => return Err(denied("link holding request")),
            }
        }
    }
}
impl FrameWriter {
    pub async fn finish(&mut self) -> Result<(), Error> {
        timeout(TIMEOUT, self.stream.shutdown())
            .await
            .map_err(|_| timed_out("link finish timeout"))?
            .map_err(Error::Io)
    }
    pub async fn send(&mut self, frame: Frame) -> Result<(), Error> {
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
        write_progress(
            &mut self.stream,
            &(frame.len() as u32).to_be_bytes(),
            expired,
        )
        .await?;
        write_progress(&mut self.stream, &frame, expired).await?;
        timeout(TIMEOUT, self.stream.flush())
            .await
            .map_err(|_| expired())?
            .map_err(Error::Io)?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| denied("link sequence exhausted"))?;
        Ok(())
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
            "rocky.link.v40",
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
        let (stream, _) = tokio::io::split(Box::new(near) as Box<dyn SessionStream>);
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
            let (stream, _) = tokio::io::split(Box::new(near) as Box<dyn SessionStream>);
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
    ) -> (Result<Link, Error>, Result<Link, Error>) {
        let expected = server_key.public_key();
        tokio::join!(
            Link::open(near, client, client_key, client_chain, Some(expected)),
            Link::open(far, server, server_key, server_chain, None),
        )
    }
    pub(crate) async fn requests(
        mut dialed: Link,
        mut accepted: Link,
    ) -> Result<(NativeSession, NativeSession), Error> {
        let (near, far) = tokio::join!(dialed.ready(false), accepted.ready(false));
        near?;
        far?;
        let handle = dialed.channels.handle.clone();
        let (served, mut incoming) = tokio::sync::mpsc::channel(4);
        rocky_platform::task::spawn(dialed.drive(tokio::sync::mpsc::channel(1).0));
        rocky_platform::task::spawn(accepted.drive(served));
        let session = handle.open().await?;
        let answering = incoming
            .recv()
            .await
            .ok_or_else(|| ended(LinkEnded::Link))?;
        Ok((session, answering))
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
        let (dialed, accepted) = links(near, far, client, server).await;
        requests(dialed?, accepted?).await
    }
}
