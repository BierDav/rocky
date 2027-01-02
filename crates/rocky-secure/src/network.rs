use super::*;
use p2panda_core::Signature;
use rocky_core::{Commitment, ResourceScope, RowApplication};
use rocky_platform::time::timeout;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(test)]
mod budgets;
mod chains;
mod checkpoints;
pub use checkpoints::{SealImports, counts_against_checkpoint};
mod contacts;
pub mod link;
pub use contacts::{ContactFuture, ContactHandler, ContactHint, ContactRequest, ContactResponse};
mod deadline;
mod delivery;
mod frontiers;
mod held;
use held::HeldMessage;
pub(crate) mod holdings;
mod placements;
pub(crate) mod publication;
mod revocations;
mod rows;
use publication::PublicationMessage;
pub use publication::{PublicationOutcome, PublicationReceipt, PublicationRepairReason};
mod tips;
pub(crate) mod trace;
use chains::{ChainMessage, ChainTable};
use checkpoints::CheckpointMessage;
use contacts::ContactMessage;
use delivery::DeliveryMessage;
pub use delivery::{DELIVERY_PAGE, Delivered, Deliveries, DeliveryFuture, Held, Outgoing};
pub use frontiers::FrontierExchange;
use frontiers::FrontierMessage;
use holdings::HoldingMessage;
use placements::PlacementMessage;
use revocations::RevocationMessage;
use rows::RowMessage;
#[cfg(feature = "qualification")]
pub use rows::take_row_window_peak;
pub use rows::{CatchUp, Pushed, ScopeSync};
use tips::TipMessage;

pub use rocky_core::net::SessionStream;

const TIMEOUT: Duration = Duration::from_secs(10);
const WORKING_INTERVAL: Duration = Duration::from_secs(4);
const REQUEST_LIMIT: Duration = Duration::from_secs(120);
const IO_CHUNK: usize = 8 * 1024;
pub(crate) const MAX_PAGE_BYTES: usize = MAX_SECURE_FRAME / 2;
pub const PEER_REVOKED: &str = "the peer is revoked";
pub const REVOKED: &str = "this device is revoked";
#[derive(Debug)]
pub struct Revoked(pub Box<SignedRevocation>);
impl std::fmt::Display for Revoked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REVOKED)
    }
}
impl std::error::Error for Revoked {}
const AUTHENTICATION_FAILED: &str = "link authentication failed";
const BUDGET_EXHAUSTED: &str = "native session byte budget exhausted";

#[derive(Serialize, Deserialize)]
struct Hello {
    version: u32,
    node: PublicKey,
    #[serde(with = "rocky_core::byte_arrays::one")]
    challenge: [u8; 32],
    credentials: CredentialChain,
    #[serde(with = "rocky_core::byte_arrays::one")]
    exchange: [u8; 32],
    clock: u64,
}
fn session_label(version: u32) -> String {
    format!("rocky.link.v{version}")
}
fn frame_signing_bytes(
    binding: &Commitment,
    sequence: u64,
    bytes: &[u8],
) -> Result<Vec<u8>, Error> {
    let body = rocky_core::commitment("rocky.native-frame-body.v2", bytes);
    signing_bytes(
        "rocky.native-frame.v2",
        &(
            serde_bytes::Bytes::new(binding),
            sequence,
            serde_bytes::Bytes::new(&body),
        ),
    )
}
fn frame_binding(binding: &[u8]) -> Commitment {
    rocky_core::commitment("rocky.native-frame-binding.v2", binding)
}
#[derive(Serialize, Deserialize)]
struct SignedMessage {
    sequence: u64,
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
    signature: Signature,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointPageUnavailable;
impl std::fmt::Display for CheckpointPageUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("checkpoint page unavailable")
    }
}
impl std::error::Error for CheckpointPageUnavailable {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingOperation;
impl std::fmt::Display for MissingOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("missing stored operation")
    }
}
impl std::error::Error for MissingOperation {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointHeldBack;
impl std::fmt::Display for CheckpointHeldBack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the checkpoint no admin listed waits for the application's approval")
    }
}
impl std::error::Error for CheckpointHeldBack {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointNoLongerRepairs;
impl std::fmt::Display for CheckpointNoLongerRepairs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the staged checkpoint no longer repairs the scope at the followed path")
    }
}
impl std::error::Error for CheckpointNoLongerRepairs {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastCopyKept;
impl std::fmt::Display for LastCopyKept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this device keeps the only known copy of some writes")
    }
}
impl std::error::Error for LastCopyKept {}

pub fn refuses_candidate(error: &Error) -> bool {
    matches!(error, Error::Application(cause)
        if cause.is::<CheckpointHeldBack>()
            || cause.is::<CheckpointNoLongerRepairs>()
            || cause.is::<LastCopyKept>())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointSourceChanged;
impl std::fmt::Display for CheckpointSourceChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("checkpoint source changed; restart the page")
    }
}
impl std::error::Error for CheckpointSourceChanged {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointSuperseded(pub &'static str);
impl std::fmt::Display for CheckpointSuperseded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for CheckpointSuperseded {}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum RequestRefusal {
    NotPermitted,
    Unavailable,
    OverBudget,
    Malformed,
    WrongTip,
}
impl std::fmt::Display for RequestRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotPermitted => "request not permitted",
            Self::Unavailable => "request unavailable",
            Self::OverBudget => "request over budget",
            Self::Malformed => "malformed request",
            Self::WrongTip => "request on wrong tip",
        })
    }
}
impl std::error::Error for RequestRefusal {}
impl RequestRefusal {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::NotPermitted => "not_permitted",
            Self::Unavailable => "unavailable",
            Self::OverBudget => "over_budget",
            Self::Malformed => "malformed",
            Self::WrongTip => "wrong_tip",
        }
    }
    pub(crate) fn of(error: &Error) -> Self {
        match error {
            Error::Application(cause) => {
                if let Some(refusal) = cause.downcast_ref::<Self>() {
                    *refusal
                } else {
                    Self::Unavailable
                }
            }
            Error::Quota { .. } | Error::TooLarge { .. } | Error::HistoryFull => Self::OverBudget,
            Error::Conflict | Error::Incompatible(_) => Self::WrongTip,
            Error::Protocol(_) | Error::Corrupt(_) => Self::Malformed,
            Error::Rejected(reason) if reason.contains("quota") || reason.contains("budget") => {
                Self::OverBudget
            }
            Error::Rejected(reason)
                if reason.contains("unexpected")
                    || reason.contains("invalid")
                    || reason.contains("outside")
                    || reason.contains("incomplete") =>
            {
                Self::Malformed
            }
            Error::Rejected(reason) if reason.contains("tip") => Self::WrongTip,
            Error::Rejected(_) => Self::NotPermitted,
            _ => Self::Unavailable,
        }
    }
}
#[derive(Serialize, Deserialize)]
enum Message {
    Refused { reason: RequestRefusal },
    Acknowledged,
    Rows(RowMessage),
    Checkpoints(CheckpointMessage),
    Frontiers(FrontierMessage),
    Revocations(RevocationMessage),
    Holdings(HoldingMessage),
    Contacts(ContactMessage),
    Delivery(DeliveryMessage),
    Chains(ChainMessage),
    Opening(link::admission::Opening),
    LinkState(Vec<(ResourceScope, link::admission::StateSummary)>),
    Ready(ContactMessage),
    Close { reason: link::CloseReason },
    HeldChanges(HeldMessage),
    Tips(TipMessage),
    Placements(PlacementMessage),
    Publication(PublicationMessage),
}
impl Message {
    fn awaits_answer(&self) -> bool {
        !matches!(self, Self::Rows(RowMessage::Held(_)))
    }
    fn family(&self) -> &'static str {
        match self {
            Self::Refused { .. } => "refusal",
            Self::Acknowledged => "acknowledgment",
            Self::Rows(_) => "rows",
            Self::Checkpoints(_) => "checkpoints",
            Self::Frontiers(_) => "frontiers",
            Self::Revocations(_) => "revocations",
            Self::Holdings(_) => "holdings",
            Self::Contacts(_) => "contacts",
            Self::Delivery(_) => "delivery",
            Self::Chains(_) => "chains",
            Self::Opening(_) => "opening",
            Self::LinkState(_) => "link state",
            Self::Ready(_) => "ready",
            Self::Close { .. } => "close",
            Self::HeldChanges(_) => "held changes",
            Self::Tips(_) => "tips",
            Self::Placements(_) => "placements",
            Self::Publication(_) => "publication",
        }
    }
}
macro_rules! families {
    ($($variant:ident($family:ident)),* $(,)?) => {$(
        impl From<$family> for Message {
            fn from(message: $family) -> Self {
                Self::$variant(message)
            }
        }
        impl TryFrom<Message> for $family {
            type Error = Error;
            fn try_from(message: Message) -> Result<Self, Error> {
                match message {
                    Message::$variant(message) => Ok(message),
                    _ => Err(denied("unexpected native response")),
                }
            }
        }
    )*};
}
families!(
    Rows(RowMessage),
    Checkpoints(CheckpointMessage),
    Frontiers(FrontierMessage),
    Revocations(RevocationMessage),
    Holdings(HoldingMessage),
    Contacts(ContactMessage),
    Delivery(DeliveryMessage),
    Chains(ChainMessage),
    HeldChanges(HeldMessage),
    Tips(TipMessage),
    Placements(PlacementMessage),
);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Initiator,
    Acceptor,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QueueClass {
    Control,
    Bulk,
    RowWindow,
}

enum SessionIo {
    Native(tokio::io::BufWriter<Box<dyn SessionStream>>),
    Channel(Box<link::channels::Io>),
}
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RowCut {
    Page(usize),
    Commit(usize),
    BeforeCredit,
    AfterCredit,
    BeforeHeld,
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub(crate) struct SentCounts {
    pub row_cut: Option<RowCut>,
    pub credits: usize,
    pub placement_requests: usize,
    pub statements: usize,
    pub ranges: usize,
    pub acknowledgments: usize,
    pub checkpoint_requests: usize,
    pub seal_offers: Vec<(ResourceScope, Commitment)>,
    pub checkpoint_offers: usize,
    pub checkpoint_origins: usize,
    pub checkpoint_pages: usize,
    pub held_frames: usize,
    pub held_token_requests: usize,
    pub held_token_scopes: usize,
}
pub struct NativeSession {
    #[cfg(test)]
    pub(crate) disconnect_before_pull: bool,
    #[cfg(test)]
    pub(crate) sent_counts: SentCounts,
    #[cfg(test)]
    settled_bytes: usize,
    stream: SessionIo,
    local: PrivateKey,
    peer: PublicKey,
    credentials: CredentialChain,
    presented: CredentialChain,
    peer_chain: crate::wire::Chain,
    chains: ChainTable,
    row_receipt: Option<(u64, rows::Offered)>,
    transfer: deadline::Transfer,
    page_origins: checkpoints::PageOrigins,
    signing: Commitment,
    binding: Commitment,
    proved: std::collections::BTreeSet<ResourceScope>,
    offered: std::collections::BTreeSet<ResourceScope>,
    tip_incoming: Vec<crate::TipStatement>,
    tip_graph: Option<tips::GraphSnapshot>,
    contact_requests: usize,
    contact_handed: usize,
    contact_received: usize,
    contact_key: Commitment,
    sent: u64,
    received: u64,
    remaining: usize,
    span: tracing::Span,
    request: Option<trace::Request>,
    pipelined: std::collections::VecDeque<trace::Request>,
    serving: bool,
}
pub(crate) fn refuse_revoked(
    held: &RevocationSet,
    presented: &CredentialChain,
    peer: &CredentialChain,
) -> Result<(), Error> {
    if let Some(statement) = held.revoking_holder(presented).map_err(credential)? {
        return Err(Error::Application(Box::new(Revoked(Box::new(
            statement.clone(),
        )))));
    }
    if held.revoking(peer).map_err(credential)?.is_some() {
        return Err(denied(PEER_REVOKED));
    }
    if held.ends_chain(presented).map_err(credential)?
        || held.ends_chain(peer).map_err(credential)?
    {
        return Err(denied("membership certificate is void"));
    }
    Ok(())
}
impl NativeSession {
    async fn handshake<A: RowApplication>(
        stream: Box<dyn SessionStream>,
        replica: &EncryptedReplica<A>,
        (local, credentials): (PrivateKey, CredentialChain),
        (side, expected): (Side, Option<rocky_credentials::PeerId>),
        byte_budget: usize,
        version: u32,
        phase: &mut link::AdmissionPhase,
    ) -> Result<(Self, i64), Error> {
        if replica.private_schema().await? {
            return Err(denied("schema publication is private"));
        }
        if byte_budget == 0 || byte_budget > MAX_SECURE_BYTES {
            return Err(denied("session peer/budget"));
        }
        let mut stream = tokio::io::BufWriter::with_capacity(IO_CHUNK, stream);
        let own = local.public_key();
        let mut challenge = [0; 32];
        rocky_platform::entropy::fill(&mut challenge);
        let (exchange_secret, exchange) = rocky_credentials::Exchange::new();
        let hello = Hello {
            version,
            node: own,
            challenge,
            credentials,
            exchange,
            clock: micros()?,
        };
        let local_bytes = encode(&hello)?;
        let peer_bytes = match side {
            Side::Initiator => {
                write_frame(&mut stream, &local_bytes).await?;
                read_frame(&mut stream).await?
            }
            Side::Acceptor => read_frame(&mut stream).await?,
        };
        let received = micros()?;
        let peer: Hello = decode(&peer_bytes).map_err(|_| denied(AUTHENTICATION_FAILED))?;
        if peer.version != version {
            return Err(denied(AUTHENTICATION_FAILED));
        }
        *phase = link::AdmissionPhase::Full;
        if peer.node == own
            || expected.is_some_and(|expected| expected != rocky_credentials::PeerId::of(peer.node))
        {
            return Err(denied("unexpected link peer"));
        }
        if side == Side::Acceptor {
            replica.admit_chain(peer.node, &peer.credentials).await?;
            write_frame(&mut stream, &local_bytes).await?;
        }
        let mut parts = [(hello.node, local_bytes), (peer.node, peer_bytes)];
        parts.sort_by_key(|(key, _)| *key);
        let binding = signing_bytes(&session_label(version), &parts)?;
        let proof = encode(&local.sign(&binding))?;
        if side == Side::Acceptor {
            write_frame(&mut stream, &proof).await?;
        }
        let signature: Signature = decode(&read_frame(&mut stream).await?)?;
        if !peer.node.verify(&binding, &signature) {
            return Err(denied(AUTHENTICATION_FAILED));
        }
        if side == Side::Initiator {
            write_frame(&mut stream, &proof).await?;
        }
        let offset = clock_offset(peer.clock, received)?;
        if side == Side::Initiator {
            replica.admit_chain(peer.node, &peer.credentials).await?;
        }
        let shared = exchange_secret.shared(&peer.exchange).map_err(credential)?;
        let contact_key = rocky_core::commitment(
            "rocky.discovery-session-key.v1",
            &encode(&(shared, &binding))?,
        );
        let session = Self {
            stream: SessionIo::Native(stream),
            local,
            peer: peer.node,
            peer_chain: crate::wire::Chain::new(peer.credentials.clone())?,
            chains: Default::default(),
            row_receipt: None,
            transfer: Default::default(),
            page_origins: Default::default(),
            credentials: peer.credentials,
            presented: hello.credentials.clone(),
            signing: frame_binding(&binding),
            binding: rocky_core::commitment("rocky.holding-session.v1", &binding),
            proved: Default::default(),
            offered: Default::default(),
            tip_incoming: Vec::new(),
            tip_graph: None,
            #[cfg(test)]
            disconnect_before_pull: false,
            #[cfg(test)]
            sent_counts: SentCounts::default(),
            #[cfg(test)]
            settled_bytes: 0,
            contact_requests: 0,
            contact_handed: 0,
            contact_received: 0,
            contact_key,
            sent: 0,
            received: 0,
            remaining: byte_budget,
            span: trace::session(0),
            request: None,
            pipelined: Default::default(),
            serving: false,
        };
        Ok((session, offset))
    }
    pub fn peer(&self) -> PublicKey {
        self.peer
    }
    #[cfg(test)]
    pub(crate) async fn serve_to_end<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(), Error> {
        let served = self.serve(replica).await;
        if let SessionIo::Channel(channel) = &mut self.stream {
            channel.close().await?;
        }
        served
    }
    #[cfg(any(test, feature = "qualification"))]
    pub(crate) fn with_budget(mut self, bytes: usize) -> Self {
        self.remaining = self.remaining.min(bytes);
        self
    }
    pub async fn close(mut self) -> Result<(), Error> {
        match &mut self.stream {
            SessionIo::Channel(channel) => channel.close().await,
            SessionIo::Native(stream) => timeout(TIMEOUT, stream.shutdown())
                .await
                .map_err(|_| link::timed_out("native write timeout"))?
                .map_err(Error::Io),
        }
    }
    async fn send(&mut self, message: impl Into<Message>) -> Result<(), Error> {
        let message = message.into();
        let class = match &message {
            Message::Rows(RowMessage::RangeFrames { .. } | RowMessage::Push { .. })
            | Message::Chains(_)
            | Message::Checkpoints(CheckpointMessage::CheckpointRows { .. }) => QueueClass::Bulk,
            _ => QueueClass::Control,
        };
        self.dispatch(message, class).await
    }
    async fn dispatch(&mut self, message: Message, class: QueueClass) -> Result<(), Error> {
        #[cfg(test)]
        match &message {
            Message::Tips(
                TipMessage::Statements { statements, .. }
                | TipMessage::Push { statements, .. }
                | TipMessage::History { statements, .. },
            ) => self.sent_counts.statements += statements.len(),
            Message::Placements(PlacementMessage::Request(_)) => {
                self.sent_counts.placement_requests += 1
            }
            Message::Rows(RowMessage::Range { .. }) => self.sent_counts.ranges += 1,
            Message::Rows(RowMessage::Held(_)) => self.sent_counts.acknowledgments += 1,
            Message::Rows(RowMessage::Credit { .. }) => self.sent_counts.credits += 1,
            Message::Checkpoints(CheckpointMessage::SealOffer { scope, seal }) => {
                self.sent_counts.seal_offers.push((*scope, *seal))
            }
            Message::Checkpoints(CheckpointMessage::CheckpointOffers { .. }) => {
                self.sent_counts.checkpoint_offers += 1
            }
            Message::Checkpoints(CheckpointMessage::CheckpointPull { .. }) => {
                if self.disconnect_before_pull
                    && let SessionIo::Channel(channel) = &self.stream
                {
                    channel.disconnect();
                }
                self.sent_counts.checkpoint_requests += 1
            }
            Message::Checkpoints(CheckpointMessage::CheckpointOrigin { .. }) => {
                self.sent_counts.checkpoint_origins += 1
            }
            Message::Checkpoints(CheckpointMessage::CheckpointRows { .. }) => {
                self.sent_counts.checkpoint_pages += 1
            }
            Message::HeldChanges(
                HeldMessage::Page { frames, .. } | HeldMessage::Push { frames, .. },
            ) => self.sent_counts.held_frames += frames.len(),
            Message::HeldChanges(HeldMessage::Tokens { tokens }) => {
                self.sent_counts.held_token_requests += 1;
                self.sent_counts.held_token_scopes += tokens.len();
            }
            _ => {}
        }
        let bytes = encode(&message)?;
        let signature = self
            .local
            .sign(&frame_signing_bytes(&self.signing, self.sent, &bytes)?);
        let frame = encode(&SignedMessage {
            sequence: self.sent,
            bytes,
            signature,
        })?;
        let family = message.family();
        if frame.len() > MAX_SECURE_FRAME {
            return Err(denied(&format!(
                "native {family} frame quota: {} exceeds {MAX_SECURE_FRAME} bytes",
                frame.len()
            )));
        }
        let length = frame.len();
        if let SessionIo::Channel(io) = &self.stream
            && io.publication.is_some()
        {
            let part = match &message {
                Message::Publication(message) => message.part_name(),
                _ => family,
            };
            tracing::debug!(parent: &self.span, family, part, signed_native_bytes = length, sequence = self.sent, "publication_message");
        }
        self.spend(length)?;
        if !self.serving {
            let channel = self.channel();
            self.request
                .get_or_insert_with(|| trace::Request::start(&self.span, channel, family))
                .sent(length);
        }
        let limit = self.transfer.limit(self.request.as_ref());
        let written = limit
            .within(async {
                match &mut self.stream {
                    SessionIo::Channel(channel) => channel.send(frame, class, &self.transfer).await,
                    SessionIo::Native(stream) => write_frame(stream, &frame).await,
                }
            })
            .await;
        match written {
            Some(result) => result?,
            None => {
                if let SessionIo::Channel(channel) = &mut self.stream {
                    channel.retire();
                }
                return Err(link::timed_out("request lifetime timeout"));
            }
        }
        if matches!(
            message,
            Message::Checkpoints(
                CheckpointMessage::CheckpointRows { .. }
                    | CheckpointMessage::CheckpointOrigin { .. }
            ) | Message::Chains(_)
        ) {
            self.transfer.advance();
        }
        tracing::trace!(name: "dispatched", family, bytes = length, serving = self.serving);
        #[cfg(any(test, feature = "qualification"))]
        if let SessionIo::Channel(io) = &self.stream {
            let part = io.publication.map(|_| match &message {
                Message::Publication(message) => message.part_name(),
                _ => family,
            });
            let receipt = match &message {
                Message::Publication(PublicationMessage::Receipt(receipt)) => Some(receipt),
                _ => None,
            };
            io.record_sent(&message, family, part, length, receipt);
        }
        self.sent = self
            .sent
            .checked_add(1)
            .ok_or_else(|| denied("session sequence exhausted"))?;
        Ok(())
    }
    async fn flush(&mut self) -> Result<(), Error> {
        match &mut self.stream {
            SessionIo::Channel(_) => Ok(()),
            SessionIo::Native(stream) => flush_frames(stream).await,
        }
    }
    fn channel(&self) -> u16 {
        match &self.stream {
            SessionIo::Channel(channel) => channel.channel(),
            SessionIo::Native(_) => 0,
        }
    }
    fn pipeline(&mut self) {
        self.pipelined.extend(self.request.take());
    }
    fn oldest_request(&mut self) -> Option<&mut trace::Request> {
        self.pipelined.front_mut().or(self.request.as_mut())
    }
    fn finish_oldest_request(&mut self, outcome: &'static str) {
        if let Some(request) = self.pipelined.pop_front().or_else(|| self.request.take()) {
            request.finish(outcome);
        }
    }
    fn finish_requests(&mut self, outcome: &'static str) {
        for request in self.pipelined.drain(..).chain(self.request.take()) {
            request.finish(outcome);
        }
    }
    async fn tell(&mut self, message: impl Into<Message>) -> Result<(), Error> {
        self.pipeline();
        let sent = self.send(message).await;
        if let Some(told) = self.request.take() {
            told.finish(if sent.is_ok() { "ok" } else { "error" });
        }
        sent
    }
    async fn receive(&mut self) -> Result<Message, Error> {
        self.receive_with_idle(false).await
    }
    async fn receive_with_idle(&mut self, idle: bool) -> Result<Message, Error> {
        let bytes = match &mut self.stream {
            SessionIo::Channel(channel) => {
                channel.receive_with_progress(idle, &self.transfer).await
            }
            SessionIo::Native(stream) => read_frame(stream).await,
        };
        let bytes = match bytes {
            Ok(bytes) => bytes,
            Err(error) => {
                self.finish_requests(error.category());
                return Err(error);
            }
        };
        if let Some(request) = self.oldest_request() {
            request.received(bytes.len());
        }
        self.spend(bytes.len())?;
        if let SessionIo::Channel(io) = &mut self.stream
            && io.publication.is_some()
        {
            publication::charge(&bytes, &mut io.decoded)?;
        }
        let message: SignedMessage = decode(&bytes)?;
        if message.sequence != self.received
            || !self.peer.verify(
                &frame_signing_bytes(&self.signing, message.sequence, &message.bytes)?,
                &message.signature,
            )
        {
            return Err(denied("native frame signature/sequence"));
        }
        self.received = self
            .received
            .checked_add(1)
            .ok_or_else(|| denied("session sequence exhausted"))?;
        if let SessionIo::Channel(io) = &mut self.stream
            && io.publication.is_some()
        {
            publication::charge(&message.bytes, &mut io.decoded)?;
        }
        let message = decode(&message.bytes)?;
        if let SessionIo::Channel(io) = &mut self.stream
            && io.publication.is_some()
        {
            publication::charge_metadata(&message, &mut io.decoded)?;
            publication::charge_references(&message, &self.chains, &mut io.decoded)?;
        }
        Ok(message)
    }
    async fn answered(&mut self) -> Result<Message, Error> {
        let limit = self
            .transfer
            .limit(self.pipelined.front().or(self.request.as_ref()));
        self.answered_with_limit(limit).await
    }
    async fn answered_with_limit(&mut self, limit: deadline::Limit) -> Result<Message, Error> {
        match limit.within(self.answered_with_idle(false)).await {
            Some(result) => result,
            None => {
                if let SessionIo::Channel(channel) = &mut self.stream {
                    channel.retire();
                }
                self.finish_requests("timeout");
                Err(link::timed_out("request lifetime timeout"))
            }
        }
    }
    async fn answered_request(&mut self) -> Result<Message, Error> {
        self.answered_with_idle(true).await
    }
    async fn answered_with_idle(&mut self, idle: bool) -> Result<Message, Error> {
        loop {
            match self.receive_with_idle(idle).await? {
                Message::Chains(message) => self.learn_chains(message),
                Message::Refused { reason } => {
                    self.finish_oldest_request("refused");
                    return Err(Error::Application(Box::new(reason)));
                }
                Message::Close { reason } => return Err(link::refusal(reason)),
                message => {
                    self.finish_oldest_request("ok");
                    return Ok(message);
                }
            }
        }
    }
    async fn reply<T: TryFrom<Message, Error = Error>>(&mut self) -> Result<T, Error> {
        self.answered().await?.try_into()
    }
    async fn acknowledged(&mut self, refusal: &str) -> Result<(), Error> {
        match self.answered().await? {
            Message::Acknowledged => Ok(()),
            _ => Err(denied(refusal)),
        }
    }
    fn budget_low(&self, quota: usize) -> bool {
        self.remaining < 2 * quota.min(MAX_SECURE_FRAME) + 64 * 1024
    }
    fn spend(&mut self, bytes: usize) -> Result<(), Error> {
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or_else(|| denied(BUDGET_EXHAUSTED))?;
        Ok(())
    }
    pub async fn serve<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(), Error> {
        if self.is_publication() {
            return self.receive_publication(replica).await.map(|_| ());
        }
        loop {
            match self.serve_once(replica).await {
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(());
                }
                other => other?,
            }
        }
    }
    pub async fn serve_once<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(), Error> {
        let message = self.answered_request().await?;
        self.respond(replica, message, None, None).await
    }
    async fn announce(&mut self) -> Result<(), Error> {
        match &mut self.stream {
            SessionIo::Channel(channel) => channel.announce().await,
            SessionIo::Native(_) => Ok(()),
        }
    }
    fn working(&self) -> impl Future<Output = Result<(), Error>> + use<> {
        let progress = match &self.stream {
            SessionIo::Channel(channel) => Some(channel.progress()),
            SessionIo::Native(_) => None,
        };
        async move {
            match progress {
                Some(progress) => progress.run().await,
                None => std::future::pending().await,
            }
        }
    }
    async fn respond<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        message: Message,
        deliveries: Option<&dyn Deliveries>,
        handler: Option<&dyn ContactHandler>,
    ) -> Result<(), Error> {
        let span = trace::serve(&self.span, self.channel(), message.family());
        let awaits_answer = message.awaits_answer();
        let work = self.working();
        self.serving = true;
        let result = {
            let answer = async {
                let _window = if let Message::Rows(RowMessage::Upload { scope, .. }) = &message {
                    deadline::Limit::request()
                        .run(async {
                            self.require_holding(replica, *scope).await?;
                            replica
                                .authorize_scope_peer(self.peer, &self.credentials, *scope)
                                .await
                        })
                        .await?;
                    let window = self.receive_window().await?;
                    self.send(RowMessage::Granted).await?;
                    window
                } else {
                    None
                };
                let limit = match &message {
                    Message::Rows(RowMessage::Range { .. } | RowMessage::Upload { .. })
                    | Message::Checkpoints(CheckpointMessage::CheckpointPull { .. })
                    | Message::HeldChanges(HeldMessage::Pull { .. }) => self.transfer.start(),
                    _ => deadline::Limit::request(),
                };
                limit
                    .run(async {
                        match (message, deliveries, handler) {
                            (Message::Contacts(message), _, Some(handler)) => {
                                self.answer_contact(replica, handler, message).await
                            }
                            (Message::Delivery(message), Some(deliveries), _) => {
                                self.answer_delivery(deliveries, message).await
                            }
                            (message, _, _) => self.answer(replica, message).await,
                        }
                    })
                    .await
            };
            let result = tokio::select! {
                biased;
                result = tracing::Instrument::instrument(answer, span.clone()) => result,
                result = work => result,
            };
            trace::outcome(&span, &result);
            result
        };
        let result = match result {
            Ok(()) => Ok(()),
            Err(_) if !awaits_answer => Ok(()),
            Err(error) => {
                self.tip_incoming.clear();
                self.send(Message::Refused {
                    reason: RequestRefusal::of(&error),
                })
                .await
            }
        };
        self.serving = false;
        result
    }
    async fn answer<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        message: Message,
    ) -> Result<(), Error> {
        self.guard_message(replica, &message).await?;
        match message {
            Message::Revocations(RevocationMessage::Exchange) => {
                self.send(Message::Acknowledged).await?;
                self.refresh_authority(replica, false).await
            }
            Message::Holdings(message) => self.answer_holdings(replica, message).await,
            Message::Rows(message) => self.answer_rows(replica, message).await,
            Message::Checkpoints(message) => self.answer_checkpoints(replica, message).await,
            Message::Frontiers(message) => self.answer_frontiers(replica, message).await,
            Message::HeldChanges(message) => self.answer_held(replica, message).await,
            Message::Tips(message) => {
                let result = self.answer_tips(replica, message).await;
                self.finish_tip_request(result)
            }
            Message::Placements(message) => self.answer_placements(replica, message).await,
            Message::Delivery(_) => Err(denied("this peer serves no envelope delivery")),
            _ => Err(denied("unexpected native request")),
        }
    }
}
async fn read_progress(
    stream: &mut (impl AsyncRead + Unpin),
    bytes: &mut [u8],
    expired: fn() -> Error,
) -> Result<(), Error> {
    for chunk in bytes.chunks_mut(IO_CHUNK) {
        timeout(TIMEOUT, stream.read_exact(chunk))
            .await
            .map_err(|_| expired())?
            .map_err(Error::Io)?;
    }
    Ok(())
}
fn clock_offset(peer_clock: u64, received: u64) -> Result<i64, Error> {
    i64::try_from(i128::from(peer_clock) - i128::from(received))
        .map_err(|_| denied("link peer clock"))
}
async fn write_progress(
    stream: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
    expired: fn() -> Error,
) -> Result<(), Error> {
    for chunk in bytes.chunks(IO_CHUNK) {
        timeout(TIMEOUT, stream.write_all(chunk))
            .await
            .map_err(|_| expired())?
            .map_err(Error::Io)?;
    }
    Ok(())
}
async fn write_frame(stream: &mut impl SessionStream, bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > MAX_SECURE_FRAME {
        return Err(denied("native frame quota"));
    }
    let expired = || link::timed_out("native write timeout");
    write_progress(stream, &length_prefixed(bytes), expired).await
}
fn length_prefixed(frame: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4 + frame.len());
    bytes.extend((frame.len() as u32).to_be_bytes());
    bytes.extend(frame);
    bytes
}
async fn flush_frames(stream: &mut impl SessionStream) -> Result<(), Error> {
    timeout(TIMEOUT, stream.flush())
        .await
        .map_err(|_| link::timed_out("native write timeout"))?
        .map_err(Error::Io)
}
async fn read_frame(stream: &mut impl SessionStream) -> Result<Vec<u8>, Error> {
    let flushed = flush_frames(stream).await;
    let what_the_peer_said_before_it_left = next_frame(stream).await;
    match (what_the_peer_said_before_it_left, flushed) {
        (Ok(frame), _) => Ok(frame),
        (Err(_), Err(unsent)) => Err(unsent),
        (Err(error), Ok(())) => Err(error),
    }
}
async fn next_frame(stream: &mut impl SessionStream) -> Result<Vec<u8>, Error> {
    let expired = || link::timed_out("native read timeout");
    let mut header = [0; 4];
    stream
        .read_exact(&mut header[..1])
        .await
        .map_err(Error::Io)?;
    read_progress(stream, &mut header[1..], expired).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_SECURE_FRAME {
        return Err(denied("native frame quota"));
    }
    let mut bytes = vec![0; length];
    read_progress(stream, &mut bytes, expired).await?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn admission_waits_while_the_peer_works_before_its_next_frame() {
        let (mut near, mut far) = tokio::io::duplex(64);
        let deliver = async {
            rocky_platform::time::sleep(TIMEOUT * 2).await;
            write_frame(&mut far, &[7]).await.unwrap();
        };
        let (received, ()) = tokio::join!(read_frame(&mut near), deliver);
        assert_eq!(received.unwrap(), vec![7]);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn a_refusal_is_read_even_when_the_peer_hung_up_before_our_last_write() {
        let (near, mut far) = tokio::io::duplex(64);
        write_frame(&mut far, &[7]).await.unwrap();
        drop(far);
        let mut near = tokio::io::BufWriter::new(near);
        write_frame(&mut near, &[1]).await.unwrap();
        assert_eq!(read_frame(&mut near).await.unwrap(), vec![7]);
        assert!(read_frame(&mut near).await.is_err());
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_started_admission_header_must_keep_making_progress() {
        let (mut near, mut far) = tokio::io::duplex(64);
        let start = rocky_platform::time::Instant::now();
        let deliver = async {
            rocky_platform::time::sleep(TIMEOUT * 2).await;
            far.write_all(&[0]).await.unwrap();
            std::future::pending::<()>().await;
        };
        tokio::pin!(deliver);
        let received = tokio::select! {
            received = read_frame(&mut near) => received,
            () = &mut deliver => unreachable!(),
        };
        let error = received.unwrap_err();
        assert!(error.to_string().contains("native read timeout"));
        assert!(
            matches!(&error, Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut),
            "a stalled peer is a timeout, not a rejection: {error:?}"
        );
        assert_eq!(
            RequestRefusal::of(&error),
            RequestRefusal::Unavailable,
            "a peer whose own link timed out does not refuse as not permitted"
        );
        assert_eq!(start.elapsed(), TIMEOUT * 3);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn missing_checkpoint_page_is_unavailable_not_not_permitted() {
        let error = Error::Application(Box::new(CheckpointPageUnavailable));
        assert_eq!(
            RequestRefusal::of(&error),
            RequestRefusal::Unavailable,
            "a missing checkpoint page must not surface as a permission refusal"
        );
        assert_ne!(RequestRefusal::of(&error), RequestRefusal::NotPermitted);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_checkpoint_source_change_is_unavailable_not_not_permitted() {
        let error = Error::Application(Box::new(CheckpointSourceChanged));
        assert_eq!(
            RequestRefusal::of(&error),
            RequestRefusal::Unavailable,
            "a page whose source changed mid-export is retried, not refused"
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn every_transient_serving_error_is_typed_and_refused_as_unavailable() {
        use link::LinkEnded;
        let link_ends = [
            LinkEnded::Link,
            LinkEnded::BeforeReconcileFinish,
            LinkEnded::Writer,
            LinkEnded::LaneWriter,
        ];
        let transient = link_ends.into_iter().map(link::ended).chain([
            Error::Application(Box::new(MissingOperation)),
            Error::Application(Box::new(CheckpointPageUnavailable)),
            Error::Application(Box::new(CheckpointSourceChanged)),
            Error::Application(Box::new(CheckpointSuperseded("no checkpoint to transfer"))),
            link::timed_out("request lifetime timeout"),
        ]);
        for error in transient {
            assert_eq!(
                RequestRefusal::of(&error),
                RequestRefusal::Unavailable,
                "{error} is retried, not refused"
            );
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_link_end_keeps_its_text_but_not_its_classification_by_text() {
        let ended = link::ended(link::LinkEnded::Link);
        assert_eq!(
            ended.to_string(),
            "application rejected request: link ended"
        );
        assert_eq!(
            RequestRefusal::of(&denied("link ended")),
            RequestRefusal::NotPermitted,
            "only the type marks a link end as transient"
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn permission_and_authentication_refusals_stay_not_permitted() {
        for reason in [
            AUTHENTICATION_FAILED,
            PEER_REVOKED,
            "acknowledgment right denied",
        ] {
            assert_eq!(
                RequestRefusal::of(&denied(reason)),
                RequestRefusal::NotPermitted,
                "{reason} stays a permission refusal"
            );
        }
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn native_frame_reads_follow_bounded_chunk_progress() {
        let (mut near, mut far) = tokio::io::duplex(IO_CHUNK * 2);
        let deliver = async {
            far.write_u32((IO_CHUNK * 3) as u32).await.unwrap();
            for value in 0..3 {
                rocky_platform::time::sleep(TIMEOUT * 3 / 5).await;
                far.write_all(&vec![value; IO_CHUNK]).await.unwrap();
            }
        };
        let (received, ()) = tokio::join!(read_frame(&mut near), deliver);
        let expected: Vec<_> = (0..3).flat_map(|value| vec![value; IO_CHUNK]).collect();
        assert_eq!(received.unwrap(), expected);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn native_frame_writes_follow_a_slow_reader() {
        let (mut near, mut far) = tokio::io::duplex(IO_CHUNK);
        let send = async move { write_frame(&mut near, &vec![7; IO_CHUNK * 3]).await };
        let receive = async {
            assert_eq!(far.read_u32().await.unwrap() as usize, IO_CHUNK * 3);
            let mut bytes = vec![0; IO_CHUNK * 3];
            for chunk in bytes.chunks_mut(IO_CHUNK) {
                rocky_platform::time::sleep(TIMEOUT * 3 / 5).await;
                far.read_exact(chunk).await.unwrap();
            }
            bytes
        };
        let (sent, received) = tokio::join!(send, receive);
        sent.unwrap();
        assert_eq!(received, vec![7; IO_CHUNK * 3]);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn native_frame_trickles_still_time_out() {
        let (mut near, mut far) = tokio::io::duplex(IO_CHUNK);
        let deliver = async {
            far.write_u32(IO_CHUNK as u32).await.unwrap();
            for _ in 0..4 {
                rocky_platform::time::sleep(TIMEOUT * 3 / 10).await;
                far.write_all(&[1]).await.unwrap();
            }
        };
        let (received, ()) = tokio::join!(read_frame(&mut near), deliver);
        assert!(
            received
                .unwrap_err()
                .to_string()
                .contains("native read timeout")
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_message_signature_binds_session_sequence_and_body_and_the_body_travels_as_bytes() {
        let binding = frame_binding(&[7; 4096]);
        let body = vec![200u8; 70_000];
        let signed = frame_signing_bytes(&binding, 5, &body).unwrap();
        assert!(signed.len() < 128);
        let mut other = body.clone();
        other[69_999] = 0;
        for changed in [
            frame_signing_bytes(&frame_binding(&[8; 4096]), 5, &body),
            frame_signing_bytes(&binding, 6, &body),
            frame_signing_bytes(&binding, 5, &other),
        ] {
            assert_ne!(changed.unwrap(), signed);
        }
        let key = PrivateKey::new();
        let frame = encode(&SignedMessage {
            sequence: 5,
            signature: key.sign(&signed),
            bytes: body,
        })
        .unwrap();
        assert!(frame.len() < 70_200, "{}", frame.len());
    }
}
