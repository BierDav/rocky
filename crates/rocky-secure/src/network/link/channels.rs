use super::*;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex, PoisonError},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

const FRAGMENT: usize = IO_CHUNK;
const QUEUE: usize = 64;
const BULK_BACKLOG: usize = 16;
const QUEUE_BYTES: usize = 4 * MAX_SECURE_FRAME;
pub(crate) const ROW_WINDOW_BYTES: usize = QUEUE_BYTES - 4096;
pub(crate) const ROW_WINDOW_MESSAGES: usize = QUEUE - 2;
pub(super) const ROW_WINDOWS: usize = 2;
type Queued = (Vec<u8>, OwnedSemaphorePermit);

#[cfg(any(test, feature = "qualification"))]
#[derive(Clone, Debug, Default)]
pub struct Traffic {
    pub reconciliations: u64,
    pub admitted_scopes: usize,
    pub queried_scopes: usize,
    pub trades: usize,
    pub ranges: usize,
    pub row_frames: usize,
    pub published_frames: usize,
    pub sessions: usize,
    pub signed_bytes: usize,
    pub data_frames: usize,
    pub families: BTreeMap<&'static str, usize>,
    pub publication_parts: BTreeMap<&'static str, usize>,
    pub intakes: usize,
    pub last_queue_us: Option<u64>,
    pub receipts: usize,
    pub repair_scopes: usize,
    pub repair_all: usize,
    pub repair_reasons: BTreeMap<crate::network::PublicationRepairReason, usize>,
    pub peak_channels: usize,
    pub peak_queued_bytes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Packet {
    Open {
        generation: u64,
    },
    Publication {
        generation: u64,
        bytes: usize,
    },
    Data {
        generation: u64,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
        last: bool,
    },
    End {
        generation: u64,
    },
    Working {
        generation: u64,
    },
}
impl Packet {
    pub(super) fn validate(&self) -> Result<(), Error> {
        if let Self::Data { bytes, .. } = self
            && (bytes.is_empty() || bytes.len() > FRAGMENT)
        {
            return Err(denied("link fragment quota"));
        }
        Ok(())
    }
    fn generation(&self) -> u64 {
        match self {
            Self::Open { generation }
            | Self::Publication { generation, .. }
            | Self::Data { generation, .. }
            | Self::End { generation }
            | Self::Working { generation } => *generation,
        }
    }
}
#[derive(Clone)]
struct Admission {
    local: PrivateKey,
    peer: PublicKey,
    credentials: CredentialChain,
    presented: CredentialChain,
    peer_chain: crate::wire::Chain,
    binding: Commitment,
    proved: BTreeSet<ResourceScope>,
    offered: BTreeSet<ResourceScope>,
    contact_key: Commitment,
}
struct Slot {
    generation: u64,
    first_trade: bool,
    publication: Option<(usize, rocky_platform::time::Instant)>,
    receive: Option<mpsc::Sender<Queued>>,
    queued: Arc<Semaphore>,
    bytes: Vec<u8>,
    total: usize,
    fragments: usize,
    closed: bool,
    ended: bool,
    finished: bool,
    progress: u64,
    end_unwritten: bool,
}
impl Slot {
    fn new(
        generation: u64,
        publication: Option<(usize, rocky_platform::time::Instant)>,
        receive: mpsc::Sender<Queued>,
    ) -> Self {
        Self {
            generation,
            first_trade: false,
            publication,
            receive: Some(receive),
            queued: Arc::new(Semaphore::new(QUEUE_BYTES)),
            bytes: Vec::new(),
            total: 0,
            fragments: 0,
            closed: false,
            ended: false,
            finished: false,
            progress: 0,
            end_unwritten: false,
        }
    }
}
struct FirstTrade {
    scope: ResourceScope,
    report: Option<ScopeFrontier>,
}

#[derive(Default)]
struct State {
    #[cfg(any(test, feature = "qualification"))]
    traffic: Traffic,
    closed: bool,
    retired_frames: u64,
    next: u64,
    remote: BTreeMap<u16, u64>,
    reconciling: BTreeMap<bool, u64>,
    next_reconcile: u64,
    remote_reconcile: u64,
    first_trade: Option<FirstTrade>,
    flushed_reconcile: Option<u64>,
    slots: BTreeMap<(bool, u16), Slot>,
    ended_before_the_link: BTreeMap<(bool, u16), u64>,
    unsent_ends: BTreeSet<((bool, u16), u64)>,
    deferred: VecDeque<Frame>,
    #[cfg(any(test, feature = "qualification"))]
    session_bytes: Option<usize>,
    #[cfg(test)]
    after_end_queued: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
}
impl State {
    fn ended_by_peer(&self, key: (bool, u16), generation: u64) -> bool {
        match self.slots.get(&key) {
            Some(slot) => slot.generation == generation && slot.ended,
            None => self.ended_before_the_link.get(&key) == Some(&generation),
        }
    }
    fn release(&mut self, key: (bool, u16)) {
        if self
            .slots
            .get(&key)
            .is_some_and(|slot| slot.closed && slot.ended && !slot.end_unwritten)
        {
            self.slots.remove(&key);
        }
    }
}
#[derive(Clone)]
pub struct Handle {
    admission: Admission,
    direction: bool,
    state: Arc<Mutex<State>>,
    send: mpsc::Sender<Outbound>,
    bulk: Arc<Semaphore>,
    events: tokio::sync::watch::Sender<()>,
    readmit: Arc<tokio::sync::Notify>,
    row_windows: Arc<Semaphore>,
    peer_window_progress: tokio::sync::watch::Sender<rocky_platform::time::Instant>,
}
pub struct Outbound {
    frame: Frame,
    _bulk: Option<OwnedSemaphorePermit>,
}
impl Outbound {
    fn control(frame: Frame) -> Self {
        Self { frame, _bulk: None }
    }

    pub(crate) fn into_frame(self) -> Frame {
        self.frame
    }
}
pub struct Channels {
    pub handle: Handle,
    pub outgoing: mpsc::Receiver<Outbound>,
}
#[derive(PartialEq, Eq)]
enum Lifecycle {
    Opening,
    Open,
    Retired,
}
pub(crate) struct Io {
    handle: Handle,
    key: (bool, u16),
    generation: u64,
    receive: mpsc::Receiver<Queued>,
    sent: Arc<tokio::sync::Notify>,
    lifecycle: Lifecycle,
    #[cfg(all(test, not(target_family = "wasm")))]
    fragment_delay: Duration,
    pub(crate) publication: Option<(usize, rocky_platform::time::Instant)>,
    pub(crate) decoded: usize,
    pub(crate) opened: web_time::Instant,
}
impl Channels {
    pub(super) fn new(session: &NativeSession, direction: bool) -> Self {
        let (send, outgoing) = mpsc::channel(QUEUE);
        Self {
            handle: Handle {
                admission: Admission {
                    local: session.local.clone(),
                    peer: session.peer,
                    credentials: session.credentials.clone(),
                    presented: session.presented.clone(),
                    peer_chain: session.peer_chain.clone(),
                    binding: session.binding,
                    proved: session.proved.clone(),
                    offered: session.offered.clone(),
                    contact_key: session.contact_key,
                },
                direction,
                state: Default::default(),
                send,
                bulk: Arc::new(Semaphore::new(BULK_BACKLOG)),
                events: tokio::sync::watch::channel(()).0,
                readmit: Default::default(),
                row_windows: Arc::new(Semaphore::new(ROW_WINDOWS)),
                peer_window_progress: tokio::sync::watch::channel(
                    rocky_platform::time::Instant::now(),
                )
                .0,
            },
            outgoing,
        }
    }
    pub fn reconcile(&self, direction: bool, generation: u64, started: bool) -> Result<(), Error> {
        if direction == self.handle.direction {
            return Err(denied("link reconcile direction"));
        }
        let mut state = self
            .handle
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(ended(LinkEnded::Link));
        }
        if started {
            if generation != 0 {
                state.first_trade = None;
            }
            if state.reconciling.contains_key(&direction) || generation < state.remote_reconcile {
                return Err(denied("link reconcile lifecycle"));
            }
            state.remote_reconcile = generation
                .checked_add(1)
                .ok_or_else(|| denied("link reconcile generation exhausted"))?;
            state.reconciling.insert(direction, generation);
        } else {
            if state.reconciling.get(&direction) != Some(&generation) {
                return Err(denied("link reconcile lifecycle"));
            }
            state.reconciling.remove(&direction);
        }
        self.handle.events.send_replace(());
        Ok(())
    }
    pub fn accept(&self, frame: Frame) -> Result<Option<NativeSession>, Error> {
        frame.validate()?;
        let Message::Channel(packet) = frame.message else {
            return Err(denied("link channel message"));
        };
        let key = (frame.direction, frame.channel);
        let generation = packet.generation();
        let mut state = self
            .handle
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(ended(LinkEnded::Link));
        }
        if matches!(packet, Packet::Open { .. } | Packet::Publication { .. }) {
            let publication = match packet {
                Packet::Publication { bytes, .. } => {
                    if bytes == 0
                        || bytes > crate::network::publication::MAX_BYTES
                        || state.slots.iter().any(|(key, slot)| {
                            key.0 == frame.direction && slot.publication.is_some()
                        })
                    {
                        return Err(denied("publication open quota"));
                    }
                    Some((bytes, rocky_platform::time::Instant::now() + REQUEST_LIMIT))
                }
                _ => None,
            };
            if frame.direction == self.handle.direction
                || state.slots.contains_key(&key)
                || generation < state.remote.get(&frame.channel).copied().unwrap_or(0)
            {
                return Err(denied("link channel open quota/sequence"));
            }
            state.remote.insert(
                frame.channel,
                generation
                    .checked_add(1)
                    .ok_or_else(|| denied("link channel generation exhausted"))?,
            );
            let (send, receive) = mpsc::channel(QUEUE);
            let mut slot = Slot::new(generation, publication, send);
            slot.first_trade = state.first_trade.is_some()
                && publication.is_none()
                && state.reconciling.get(&frame.direction) == Some(&0);
            state.slots.insert(key, slot);
            #[cfg(any(test, feature = "qualification"))]
            {
                state.traffic.sessions = state.traffic.sessions.saturating_add(1);
            }
            return Ok(Some(self.handle.session(
                key,
                generation,
                receive,
                publication,
            )?));
        }
        let slot = state
            .slots
            .get_mut(&key)
            .ok_or_else(|| denied("unknown link channel"))?;
        if slot.generation != generation {
            return Err(denied("stale link channel"));
        }
        if slot.finished && matches!(packet, Packet::Data { .. }) {
            return Err(denied("data after publication finish"));
        }
        if slot.closed {
            if matches!(packet, Packet::End { .. }) {
                slot.ended = true;
                state.release(key);
                self.handle.events.send_replace(());
            } else {
                state.retired_frames = state.retired_frames.saturating_add(1);
                tracing::debug!(
                    channel = key.1,
                    generation,
                    retired_frames = state.retired_frames,
                    "retired_channel_frame"
                );
            }
            return Ok(None);
        }
        if slot.ended {
            return Err(denied("data after link channel end"));
        }
        match packet {
            Packet::Data { bytes, last, .. } => {
                if let Some((limit, deadline)) = slot.publication {
                    if rocky_platform::time::Instant::now() >= deadline
                        || (!last && bytes.len() != FRAGMENT)
                    {
                        return Err(denied("publication fragment/deadline quota"));
                    }
                    let messages = if key.0 == self.handle.direction {
                        1
                    } else {
                        crate::network::publication::MAX_PARTS + 2
                    };
                    let max_fragments = messages + limit.div_ceil(FRAGMENT);
                    slot.fragments = slot
                        .fragments
                        .checked_add(1)
                        .filter(|n| *n <= max_fragments)
                        .ok_or_else(|| denied("publication fragment count quota"))?;
                }
                slot.total = slot
                    .total
                    .checked_add(bytes.len())
                    .filter(|total| {
                        *total
                            <= slot
                                .publication
                                .map_or(MAX_SECURE_BYTES, |(limit, _)| limit)
                    })
                    .ok_or_else(|| denied("link channel byte quota"))?;
                if slot.bytes.len() + bytes.len() > MAX_SECURE_FRAME {
                    return Err(denied("link channel message quota"));
                }
                slot.bytes.extend(bytes);
                self.handle.events.send_replace(());
                if last {
                    let Some(receive) = &slot.receive else {
                        return Err(denied("data after link channel end"));
                    };
                    let message = std::mem::take(&mut slot.bytes);
                    let within_byte_budget = u32::try_from(message.len())
                        .ok()
                        .and_then(|bytes| slot.queued.clone().try_acquire_many_owned(bytes).ok());
                    match within_byte_budget.map(|permit| receive.try_send((message, permit))) {
                        Some(Ok(())) => {
                            #[cfg(any(test, feature = "qualification"))]
                            {
                                let held =
                                    QUEUE_BYTES.saturating_sub(slot.queued.available_permits());
                                state.traffic.peak_queued_bytes =
                                    state.traffic.peak_queued_bytes.max(held);
                            }
                        }
                        None | Some(Err(mpsc::error::TrySendError::Full(_)))
                            if !receive.is_closed() =>
                        {
                            return Err(denied("link channel queue quota"));
                        }
                        _ => {
                            slot.closed = true;
                            slot.receive.take();
                            state.retired_frames = state.retired_frames.saturating_add(1);
                        }
                    }
                }
            }
            Packet::Working { .. } => {
                if let Some((_, deadline)) = slot.publication
                    && (rocky_platform::time::Instant::now() >= deadline
                        || slot.progress > REQUEST_LIMIT.as_secs() / WORKING_INTERVAL.as_secs())
                {
                    return Err(denied("publication progress/deadline quota"));
                }
                slot.progress = slot.progress.saturating_add(1);
                self.handle.events.send_replace(());
            }
            Packet::End { .. } => {
                slot.bytes.clear();
                slot.ended = true;
                slot.receive.take();
            }
            Packet::Open { .. } | Packet::Publication { .. } => {
                return Err(denied("duplicate link channel"));
            }
        }
        Ok(None)
    }
}
pub struct Reconcile {
    handle: Handle,
    generation: u64,
    needs_finish: bool,
}
impl Reconcile {
    fn finish(&self) -> Frame {
        Frame::new(
            self.handle.direction,
            Message::Reconcile {
                generation: self.generation,
                started: false,
            },
        )
    }

    pub async fn close(mut self) -> Result<(), Error> {
        if self.handle.is_closed() {
            return Err(ended(LinkEnded::Link));
        }
        timeout(TIMEOUT, self.handle.enqueue(self.finish(), false))
            .await
            .map_err(|_| timed_out("link reconcile close timeout"))??;
        self.needs_finish = false;
        let mut events = self.handle.events.subscribe();
        timeout(TIMEOUT, async {
            loop {
                events.borrow_and_update();
                if self
                    .handle
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .flushed_reconcile
                    == Some(self.generation)
                {
                    return Ok(());
                }
                if self.handle.is_closed() {
                    return Err(ended(LinkEnded::BeforeReconcileFinish));
                }
                events.changed().await.map_err(|_| ended(LinkEnded::Link))?;
            }
        })
        .await
        .map_err(|_| timed_out("link reconcile finish timeout"))??;
        Ok(())
    }
}
impl Drop for Reconcile {
    fn drop(&mut self) {
        let mut state = self
            .handle
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.needs_finish {
            self.handle.queue_locked(&mut state, self.finish());
        }
        if state.reconciling.get(&self.handle.direction) == Some(&self.generation) {
            state.reconciling.remove(&self.handle.direction);
            self.handle.events.send_replace(());
        }
    }
}
impl Handle {
    #[cfg(any(test, feature = "qualification"))]
    pub fn is_idle(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .slots
            .is_empty()
    }
    #[cfg(any(test, feature = "qualification"))]
    pub fn traffic(&self) -> Traffic {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Traffic {
            reconciliations: state.next_reconcile,
            admitted_scopes: self
                .admission
                .proved
                .intersection(&self.admission.offered)
                .count(),
            ..state.traffic.clone()
        }
    }
    fn queue_locked(&self, state: &mut State, frame: Frame) {
        if state.closed || self.send.is_closed() {
            return;
        }
        if state.deferred.is_empty()
            && let Ok(room) = self.send.try_reserve()
        {
            room.send(Outbound::control(frame));
        } else {
            state.deferred.push_back(frame);
        }
    }
    fn next_deferred(&self, state: &mut State) -> Option<Frame> {
        let frame = state.deferred.pop_front()?;
        if state.deferred.is_empty() {
            self.events.send_replace(());
        }
        Some(frame)
    }
    async fn enqueue(&self, frame: Frame, bulk: bool) -> Result<(), Error> {
        let permit = if bulk {
            Some(
                self.bulk
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| ended(LinkEnded::Link))?,
            )
        } else {
            None
        };
        loop {
            let place = self
                .send
                .reserve()
                .await
                .map_err(|_| ended(LinkEnded::Link))?;
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(earlier) = self.next_deferred(&mut state) {
                place.send(Outbound::control(earlier));
            } else {
                place.send(Outbound {
                    frame,
                    _bulk: permit,
                });
                return Ok(());
            }
        }
    }
    fn end(&self, key: (bool, u16), generation: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = state
            .slots
            .get_mut(&key)
            .filter(|slot| slot.generation == generation)
        {
            slot.closed = true;
            slot.end_unwritten = true;
            slot.receive.take();
            slot.bytes.clear();
        }
        if !state.closed {
            state.unsent_ends.insert((key, generation));
        }
        self.queue_locked(
            &mut state,
            Frame {
                channel: key.1,
                through: Vec::new(),
                direction: key.0,
                message: Message::Channel(Packet::End { generation }),
            },
        );
    }
    fn writing(&self, frame: &Frame) -> Option<((bool, u16), u64)> {
        let Message::Channel(Packet::End { generation }) = frame.message else {
            return None;
        };
        let key = (frame.direction, frame.channel);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = state
            .slots
            .get_mut(&key)
            .filter(|slot| slot.generation == generation)
        {
            slot.end_unwritten = false;
            state.release(key);
        }
        Some((key, generation))
    }
    fn sent(&self, ends: &[((bool, u16), u64)]) {
        if ends.is_empty() {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for end in ends {
            state.unsent_ends.remove(end);
        }
        self.events.send_replace(());
    }
    pub async fn write(
        &self,
        writer: &mut Writer,
        frame: Outbound,
        outgoing: &mut mpsc::Receiver<Outbound>,
    ) -> Result<(), Error> {
        let mut finished = None;
        let mut ends = Vec::new();
        let mut batch = VecDeque::from([frame.into_frame()]);
        let mut written = 0;
        while let Some(frame) = batch.pop_front() {
            if let Message::Reconcile {
                generation,
                started: false,
            } = frame.message
            {
                finished = Some(generation);
            }
            ends.extend(self.writing(&frame));
            written += writer.write(frame).await?;
            if !batch.is_empty() {
                continue;
            }
            batch.extend(self.take_deferred(outgoing));
            if batch.is_empty() && written < FRAGMENT {
                batch.extend(outgoing.try_recv().map(Outbound::into_frame));
            }
        }
        writer.flush().await?;
        self.sent(&ends);
        if let Some(generation) = finished {
            self.flushed_reconcile(generation);
        }
        Ok(())
    }
    fn take_deferred(&self, outgoing: &mpsc::Receiver<Outbound>) -> Vec<Frame> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !outgoing.is_empty() {
            return Vec::new();
        }
        std::iter::from_fn(|| self.next_deferred(&mut state)).collect()
    }
    #[cfg(test)]
    fn pause_after_end_queued(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached, reaching) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .after_end_queued = Some((reached, released));
        (reaching, release)
    }
    #[cfg(test)]
    async fn hold_after_end_queued(&self) {
        let held = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .after_end_queued
            .take();
        if let Some((reached, released)) = held {
            let _ = reached.send(());
            let _ = released.await;
        }
    }
    #[cfg(any(test, feature = "qualification"))]
    pub fn limit_session_bytes(&self, bytes: Option<usize>) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .session_bytes = bytes;
    }
    pub fn retired_frames(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retired_frames
    }
    pub async fn readmission_requested(&self) {
        self.readmit.notified().await;
    }
    pub fn same_link(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }
    pub(super) fn watch_first_trade(&self, scope: ResourceScope) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.first_trade = Some(FirstTrade {
            scope,
            report: None,
        });
    }
    pub(super) async fn first_peer_report(&self) -> Option<ScopeFrontier> {
        let mut events = self.events.subscribe();
        timeout(Duration::from_secs(1), async {
            loop {
                events.borrow_and_update();
                {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if state.closed || state.remote_reconcile > 1 || state.first_trade.is_none() {
                        return None;
                    }
                    if state.remote_reconcile == 1
                        && !state.reconciling.contains_key(&!self.direction)
                        && state
                            .slots
                            .values()
                            .all(|slot| !slot.first_trade || slot.closed)
                    {
                        return state.first_trade.take()?.report;
                    }
                }
                events.changed().await.ok()?;
            }
        })
        .await
        .ok()
        .flatten()
    }
    pub fn is_closed(&self) -> bool {
        self.send.is_closed()
            || self
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .closed
    }
    pub fn close(&self) {
        self.row_windows.close();
        self.bulk.close();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.closed = true;
        state.unsent_ends.clear();
        let slots = std::mem::take(&mut state.slots);
        state.ended_before_the_link.extend(
            slots
                .into_iter()
                .filter(|(_, slot)| slot.ended)
                .map(|(key, slot)| (key, slot.generation)),
        );
        state.reconciling.clear();
        self.events.send_replace(());
    }
    pub fn flushed_reconcile(&self, generation: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.flushed_reconcile = Some(generation);
        self.events.send_replace(());
    }
    pub async fn begin_reconcile(&self) -> Result<Reconcile, Error> {
        let generation = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.closed {
                return Err(ended(LinkEnded::Link));
            }
            if state.reconciling.contains_key(&self.direction) {
                return Err(denied("link reconcile already active"));
            }
            let generation = state.next_reconcile;
            state.next_reconcile = generation
                .checked_add(1)
                .ok_or_else(|| denied("link reconcile generation exhausted"))?;
            state.reconciling.insert(self.direction, generation);
            generation
        };
        let mut lease = Reconcile {
            handle: self.clone(),
            generation,
            needs_finish: false,
        };
        timeout(
            TIMEOUT,
            self.enqueue(
                Frame::new(
                    self.direction,
                    Message::Reconcile {
                        generation,
                        started: true,
                    },
                ),
                false,
            ),
        )
        .await
        .map_err(|_| timed_out("link reconcile start timeout"))??;
        lease.needs_finish = true;
        Ok(lease)
    }

    pub async fn drain(&self) -> Result<(), Error> {
        let span = tracing::debug_span!(
            "drain",
            waits = tracing::field::Empty,
            outcome = tracing::field::Empty,
            reason = tracing::field::Empty
        );
        let result = tracing::Instrument::instrument(self.drain_within(&span), span.clone()).await;
        crate::network::trace::outcome(&span, &result);
        result
    }
    async fn drain_within(&self, span: &tracing::Span) -> Result<(), Error> {
        let mut events = self.events.subscribe();
        let mut waits = 0_u64;
        timeout(TIMEOUT, async {
            loop {
                events.borrow_and_update();
                let drained = {
                    let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.closed
                        || (state.slots.values().all(|slot| slot.closed)
                            && state.reconciling.is_empty()
                            && state.deferred.is_empty())
                };
                if drained {
                    return Ok(());
                }
                waits += 1;
                span.record("waits", waits);
                events.changed().await.map_err(|_| ended(LinkEnded::Link))?;
            }
        })
        .await
        .map_err(|_| timed_out("link drain timeout"))?
    }

    pub(crate) fn publication_peer(
        &self,
    ) -> (PublicKey, &CredentialChain, &BTreeSet<ResourceScope>) {
        (
            self.admission.peer,
            &self.admission.credentials,
            &self.admission.proved,
        )
    }

    pub async fn open(&self) -> Result<NativeSession, Error> {
        self.open_mode(None).await
    }
    #[cfg(any(test, feature = "test-support"))]
    pub async fn open_announced(&self) -> Result<NativeSession, Error> {
        let mut session = self.open().await?;
        if let SessionIo::Channel(io) = &mut session.stream {
            io.announce().await?;
        }
        Ok(session)
    }
    pub(crate) async fn open_publication(&self, bytes: usize) -> Result<NativeSession, Error> {
        self.open_mode(Some(bytes)).await
    }
    async fn open_mode(&self, publication: Option<usize>) -> Result<NativeSession, Error> {
        let deadline = rocky_platform::time::Instant::now() + REQUEST_LIMIT;
        let incoming = publication.map(|_| (crate::network::publication::RECEIPT_BYTES, deadline));
        let mut events = self.events.subscribe();
        let (key, generation, receive) = timeout(TIMEOUT, async {
            loop {
                events.borrow_and_update();
                let reserved = {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if state.closed {
                        return Err(ended(LinkEnded::Link));
                    }
                    if publication.is_some()
                        && state.slots.iter().any(|(key, slot)| {
                            key.0 == self.direction && slot.publication.is_some()
                        })
                    {
                        return Err(denied("publication already active"));
                    }
                    if let Some(channel) = (2..CHANNELS)
                        .find(|channel| !state.slots.contains_key(&(self.direction, *channel)))
                    {
                        let generation = state.next;
                        state.next = generation
                            .checked_add(1)
                            .ok_or_else(|| denied("link channel generation exhausted"))?;
                        let key = (self.direction, channel);
                        let (send, receive) = mpsc::channel(QUEUE);
                        state
                            .slots
                            .insert(key, Slot::new(generation, incoming, send));
                        #[cfg(any(test, feature = "qualification"))]
                        {
                            state.traffic.sessions = state.traffic.sessions.saturating_add(1);
                            let open = state
                                .slots
                                .iter()
                                .filter(|(key, slot)| key.0 == self.direction && !slot.closed)
                                .count();
                            state.traffic.peak_channels = state.traffic.peak_channels.max(open);
                        }
                        Some((key, generation, receive))
                    } else {
                        None
                    }
                };
                if let Some(reserved) = reserved {
                    return Ok::<_, Error>(reserved);
                }
                events.changed().await.map_err(|_| ended(LinkEnded::Link))?;
            }
        })
        .await
        .map_err(|_| timed_out("link channel quota timeout"))??;
        let mut session = self.session(key, generation, receive, incoming)?;
        if let Some(bytes) = publication
            && let SessionIo::Channel(io) = &mut session.stream
        {
            self.send_frame(key, Packet::Publication { generation, bytes }, false)
                .await?;
            io.lifecycle = Lifecycle::Open;
        }
        #[cfg(any(test, feature = "qualification"))]
        let session = match self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .session_bytes
        {
            Some(bytes) => session.with_budget(bytes),
            None => session,
        };
        Ok(session)
    }
    fn session(
        &self,
        key: (bool, u16),
        generation: u64,
        receive: mpsc::Receiver<Queued>,
        publication: Option<(usize, rocky_platform::time::Instant)>,
    ) -> Result<NativeSession, Error> {
        let admission = &self.admission;
        let binding = signing_bytes(
            "rocky.link-channel.v1",
            &(admission.binding, key, generation),
        )?;
        Ok(NativeSession {
            stream: SessionIo::Channel(Box::new(Io {
                handle: self.clone(),
                key,
                generation,
                receive,
                sent: Default::default(),
                #[cfg(all(test, not(target_family = "wasm")))]
                fragment_delay: Duration::ZERO,
                lifecycle: if key.0 == self.direction {
                    Lifecycle::Opening
                } else {
                    Lifecycle::Open
                },
                publication,
                decoded: 0,
                opened: web_time::Instant::now(),
            })),
            local: admission.local.clone(),
            peer: admission.peer,
            credentials: admission.credentials.clone(),
            presented: admission.presented.clone(),
            peer_chain: admission.peer_chain.clone(),
            chains: Default::default(),
            row_receipt: None,
            transfer: Default::default(),
            page_origins: Default::default(),
            signing: frame_binding(&binding),
            binding: admission.binding,
            proved: admission.proved.clone(),
            offered: admission.offered.clone(),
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
            contact_key: admission.contact_key,
            sent: 0,
            received: 0,
            remaining: MAX_SECURE_BYTES,
            span: crate::network::trace::session(key.1),
            request: None,
            pipelined: Default::default(),
            serving: false,
        })
    }
    async fn send_frame(
        &self,
        (direction, channel): (bool, u16),
        packet: Packet,
        bulk: bool,
    ) -> Result<(), Error> {
        if self.is_closed() {
            return Err(ended(LinkEnded::Link));
        }
        let frame = Frame {
            channel,
            through: Vec::new(),
            direction,
            message: Message::Channel(packet),
        };
        timeout(TIMEOUT, self.enqueue(frame, bulk))
            .await
            .map_err(|_| timed_out("link channel write timeout"))?
    }
}
#[derive(Clone)]
pub(crate) struct Progress {
    handle: Handle,
    sent: Arc<tokio::sync::Notify>,
    key: (bool, u16),
    generation: u64,
}
impl Progress {
    pub(crate) async fn run(&self) -> Result<(), Error> {
        loop {
            tokio::select! {
                biased;
                () = self.sent.notified() => continue,
                () = rocky_platform::time::sleep(WORKING_INTERVAL) => {}
            }
            self.handle
                .send_frame(
                    self.key,
                    Packet::Working {
                        generation: self.generation,
                    },
                    false,
                )
                .await?;
        }
    }
}
impl Io {
    pub(crate) fn require_open(&self) -> Result<(), Error> {
        if self.lifecycle != Lifecycle::Open || self.handle.is_closed() {
            return Err(ended(LinkEnded::Link));
        }
        Ok(())
    }
    pub(crate) fn record_peer_window_progress(&self) {
        if self.handle.peer_window_progress.receiver_count() > 0 {
            self.handle
                .peer_window_progress
                .send_replace(rocky_platform::time::Instant::now());
        }
    }

    pub(crate) fn peer_window_progress(
        &self,
    ) -> tokio::sync::watch::Receiver<rocky_platform::time::Instant> {
        self.handle.peer_window_progress.subscribe()
    }

    pub(crate) fn row_window(
        &self,
    ) -> impl Future<Output = Result<OwnedSemaphorePermit, Error>> + use<> {
        let windows = self.handle.row_windows.clone();
        async move {
            windows
                .acquire_owned()
                .await
                .map_err(|_| ended(LinkEnded::Link))
        }
    }
    pub(in crate::network) async fn await_upload_window(
        &mut self,
        available: impl Future<Output = Result<OwnedSemaphorePermit, Error>>,
    ) -> Result<OwnedSemaphorePermit, Error> {
        tokio::select! {
            biased;
            message = self.receive.recv() => match message {
                Some(_) => {
                    self.retire();
                    Err(denied("upload data before window grant"))
                }
                None => Err(Error::Io(super::closed_by_peer())),
            },
            permit = available => permit,
        }
    }

    pub(in crate::network) fn note_peer_report(&self, frontier: &ScopeFrontier) {
        if self.key.0 == self.handle.direction {
            return;
        }
        let mut state = self
            .handle
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.remote_reconcile == 1
            && !state.closed
            && state.slots.get(&self.key).is_some_and(|slot| {
                slot.first_trade && !slot.closed && slot.generation == self.generation
            })
            && let Some(trade) = &mut state.first_trade
            && trade.scope == frontier.scope
        {
            trade.report = Some(frontier.clone());
        }
    }

    pub(crate) fn require_readmission(&self) {
        self.handle.close();
        self.handle.readmit.notify_one();
    }
    #[cfg(any(test, feature = "qualification"))]
    pub(crate) fn record_trade(&self) {
        let mut state = self
            .handle
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.traffic.trades += 1;
    }
    #[cfg(any(test, feature = "qualification"))]
    pub(in crate::network) fn record_sent(
        &self,
        message: &crate::network::Message,
        family: &'static str,
        part: Option<&'static str>,
        bytes: usize,
        receipt: Option<&crate::network::PublicationReceipt>,
    ) {
        let mut state = self
            .handle
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        use crate::network::{FrontierMessage, Message as Request, PublicationMessage, RowMessage};
        let traffic = &mut state.traffic;
        match message {
            Request::Frontiers(FrontierMessage::FrontiersQuery { frontiers, .. }) => {
                traffic.queried_scopes += frontiers.len()
            }
            Request::Rows(RowMessage::Range { .. }) => traffic.ranges += 1,
            Request::Rows(
                RowMessage::RangeFrames { frames, .. } | RowMessage::Push { frames, .. },
            ) => traffic.row_frames += frames.len(),
            Request::Publication(PublicationMessage::Page { frames, .. }) => {
                traffic.published_frames += frames.len()
            }
            _ => {}
        }
        traffic.signed_bytes = traffic.signed_bytes.saturating_add(bytes);
        *traffic.families.entry(family).or_default() += 1;
        if let Some(part) = part {
            *traffic.publication_parts.entry(part).or_default() += 1;
        }
        if let Some(receipt) = receipt {
            traffic.receipts = traffic.receipts.saturating_add(1);
            traffic.repair_scopes = traffic.repair_scopes.saturating_add(receipt.repair.len());
            traffic.repair_all = traffic
                .repair_all
                .saturating_add(usize::from(receipt.repair_all));
            for reason in &receipt.reasons {
                *traffic.repair_reasons.entry(*reason).or_default() += 1;
            }
        }
    }
    #[cfg(any(test, feature = "qualification"))]
    pub(crate) fn record_intake(&self) {
        let mut state = self
            .handle
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.traffic.intakes = state.traffic.intakes.saturating_add(1);
        state.traffic.last_queue_us =
            Some(self.opened.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
    }
    pub(crate) fn finish_publication(&mut self) -> Result<(), Error> {
        let mut state = self
            .handle
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let slot = state
            .slots
            .get_mut(&self.key)
            .filter(|slot| slot.generation == self.generation)
            .ok_or_else(|| denied("publication channel retired"))?;
        if self.publication.is_none()
            || !self.receive.is_empty()
            || !slot.bytes.is_empty()
            || slot.finished
        {
            return Err(denied("data after publication finish"));
        }
        slot.finished = true;
        Ok(())
    }
    pub(crate) fn progress(&self) -> Progress {
        Progress {
            handle: self.handle.clone(),
            sent: self.sent.clone(),
            key: self.key,
            generation: self.generation,
        }
    }
    pub(crate) fn retire(&mut self) {
        match std::mem::replace(&mut self.lifecycle, Lifecycle::Retired) {
            Lifecycle::Opening => {
                let mut state = self
                    .handle
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                state.slots.remove(&self.key);
                self.handle.events.send_replace(());
            }
            Lifecycle::Open => self.handle.end(self.key, self.generation),
            Lifecycle::Retired => {}
        }
    }

    #[cfg(test)]
    pub(crate) fn disconnect(&self) {
        self.handle.close();
    }
    pub(crate) fn channel(&self) -> u16 {
        self.key.1
    }
    pub(in crate::network) async fn announce(&mut self) -> Result<(), Error> {
        if self.lifecycle == Lifecycle::Opening {
            self.handle
                .send_frame(
                    self.key,
                    Packet::Open {
                        generation: self.generation,
                    },
                    false,
                )
                .await?;
            self.lifecycle = Lifecycle::Open;
        }
        self.require_open()
    }

    pub(in crate::network) async fn send(
        &mut self,
        bytes: Vec<u8>,
        class: QueueClass,
        transfer: &deadline::Transfer,
    ) -> Result<(), Error> {
        if bytes.is_empty() || bytes.len() > MAX_SECURE_FRAME {
            return Err(denied("link channel message quota"));
        }
        self.announce().await?;
        let count = bytes.len().div_ceil(FRAGMENT);
        for (index, bytes) in bytes.chunks(FRAGMENT).enumerate() {
            #[cfg(all(test, not(target_family = "wasm")))]
            if !self.fragment_delay.is_zero() {
                tokio::time::sleep(self.fragment_delay).await;
            }
            self.handle
                .send_frame(
                    self.key,
                    Packet::Data {
                        generation: self.generation,
                        bytes: bytes.to_vec(),
                        last: index + 1 == count,
                    },
                    class != QueueClass::Control,
                )
                .await?;
            if class == QueueClass::RowWindow {
                self.record_peer_window_progress();
            }
            if bytes.len() == FRAGMENT {
                transfer.advance();
            }
        }
        self.sent.notify_one();
        #[cfg(any(test, feature = "qualification"))]
        {
            let mut state = self
                .handle
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.traffic.data_frames = state.traffic.data_frames.saturating_add(count);
        }
        Ok(())
    }
    #[cfg(test)]
    async fn receive(&mut self) -> Result<Vec<u8>, Error> {
        self.receive_with_idle(false).await
    }
    #[cfg(test)]
    async fn receive_with_idle(&mut self, idle: bool) -> Result<Vec<u8>, Error> {
        self.receive_with_progress(idle, &deadline::Transfer::default())
            .await
    }
    pub(in crate::network) async fn receive_with_progress(
        &mut self,
        idle: bool,
        transfer: &deadline::Transfer,
    ) -> Result<Vec<u8>, Error> {
        if self.lifecycle == Lifecycle::Opening {
            self.announce().await?;
        }
        let mut events = self.handle.events.subscribe();
        let received = || {
            self.handle
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .slots
                .get(&self.key)
                .filter(|slot| slot.generation == self.generation)
                .map_or((0, 0, false), |slot| {
                    (slot.total, slot.progress, !slot.bytes.is_empty())
                })
        };
        let (mut covered, mut progress, started) = received();
        let mut deadline =
            (!idle || started).then(|| rocky_platform::time::Instant::now() + TIMEOUT);
        loop {
            tokio::select! {
                biased;
                queued = self.receive.recv() => {
                    return queued
                        .map(|(bytes, _dropped_permit_returns_bytes_to_budget)| bytes)
                        .ok_or_else(|| Error::Io(super::closed_by_peer()));
                }
                _ = async {
                    match deadline {
                        Some(deadline) => rocky_platform::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {
                    self.retire();
                    return Err(timed_out("link channel read timeout"));
                }
                changed = events.changed() => {
                    changed.map_err(|_| Error::Io(super::closed_by_peer()))?;
                    let (total, working, _) = received();
                    let fragment = total.saturating_sub(covered) >= FRAGMENT;
                    if fragment {
                        transfer.advance();
                    }
                    if fragment || (deadline.is_some() && working > progress)
                        || (deadline.is_none() && total > covered) {
                        progress = working;
                        covered = total;
                        deadline = Some(rocky_platform::time::Instant::now() + TIMEOUT);
                    }
                }
            }
        }
    }
    pub async fn close(&mut self) -> Result<(), Error> {
        if self.lifecycle == Lifecycle::Opening {
            self.retire();
            return if self.handle.is_closed() {
                Err(ended(LinkEnded::Link))
            } else {
                Ok(())
            };
        }
        if self.lifecycle == Lifecycle::Open {
            if self.handle.is_closed() {
                let ended_by_peer = self
                    .handle
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .ended_by_peer(self.key, self.generation);
                return match ended_by_peer {
                    true => Ok(()),
                    false => Err(ended(LinkEnded::Link)),
                };
            }
            self.retire();
            #[cfg(test)]
            self.handle.hold_after_end_queued().await;
        }
        let mut events = self.handle.events.subscribe();
        timeout(TIMEOUT, async {
            loop {
                events.borrow_and_update();
                let pending = {
                    let state = self
                        .handle
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let end_unsent = state.unsent_ends.contains(&(self.key, self.generation));
                    let peer_still_records_the_publication = self.publication.is_some()
                        && state
                            .slots
                            .get(&self.key)
                            .is_some_and(|slot| slot.generation == self.generation);
                    end_unsent || peer_still_records_the_publication
                };
                if !pending {
                    return Ok(());
                }
                events.changed().await.map_err(|_| ended(LinkEnded::Link))?;
            }
        })
        .await
        .map_err(|_| timed_out("link channel close timeout"))?
    }
}
impl Drop for Io {
    fn drop(&mut self) {
        self.retire();
    }
}

impl Drop for Channels {
    fn drop(&mut self) {
        self.handle.close();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn publication_limits_apply_before_reassembly_and_retention() {
        let channels = channels();
        for bytes in [0, crate::network::publication::MAX_BYTES + 1] {
            assert!(
                channels
                    .accept(frame(
                        2,
                        Packet::Publication {
                            generation: 0,
                            bytes
                        }
                    ))
                    .is_err()
            );
            assert!(channels.handle.state.lock().unwrap().slots.is_empty());
        }
        let mut session = channels
            .accept(frame(
                2,
                Packet::Publication {
                    generation: 0,
                    bytes: 2,
                },
            ))
            .unwrap()
            .unwrap();
        assert!(
            channels
                .accept(frame(
                    3,
                    Packet::Publication {
                        generation: 1,
                        bytes: 2
                    }
                ))
                .is_err()
        );
        assert!(
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![1],
                        last: false
                    }
                ))
                .is_err()
        );
        channels
            .accept(frame(
                2,
                Packet::Data {
                    generation: 0,
                    bytes: vec![1, 2],
                    last: true,
                },
            ))
            .unwrap();
        assert!(
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![3],
                        last: true
                    }
                ))
                .is_err()
        );
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("channel");
        };
        assert_eq!(io.receive().await.unwrap(), [1, 2]);
        io.finish_publication().unwrap();
        assert!(
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![4],
                        last: true
                    }
                ))
                .is_err()
        );
        assert!(
            channels.handle.state.lock().unwrap().slots[&(true, 2)]
                .bytes
                .is_empty()
        );
    }

    #[test]
    fn publication_outer_framing_bound_uses_the_signed_encoder() {
        for packet in [
            Packet::Publication {
                generation: u64::MAX,
                bytes: crate::network::publication::MAX_BYTES,
            },
            Packet::Data {
                generation: u64::MAX,
                bytes: vec![255; FRAGMENT],
                last: false,
            },
            Packet::Working {
                generation: u64::MAX,
            },
            Packet::End {
                generation: u64::MAX,
            },
        ] {
            let data = match &packet {
                Packet::Data { bytes, .. } => bytes.len(),
                _ => 0,
            };
            let encoded =
                crate::network::publication::sized_encoding(&frame(CHANNELS - 1, packet)).unwrap();
            assert!(encoded.len() - data <= 256);
            assert!(encoded.len() <= FRAME_BYTES);
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn publication_tiny_fragments_and_progress_have_independent_count_bounds() {
        let channels = channels();
        let mut session = channels
            .accept(frame(
                2,
                Packet::Publication {
                    generation: 0,
                    bytes: crate::network::publication::MAX_BYTES,
                },
            ))
            .unwrap()
            .unwrap();
        let SessionIo::Channel(io) = &mut session.stream else {
            unreachable!()
        };
        let limit = crate::network::publication::MAX_PARTS
            + 2
            + crate::network::publication::MAX_BYTES.div_ceil(FRAGMENT);
        for _ in 0..limit {
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![1],
                        last: true,
                    },
                ))
                .unwrap();
            drop(io.receive.try_recv().unwrap());
        }
        assert!(
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![1],
                        last: true
                    }
                ))
                .is_err()
        );
        {
            let state = channels.handle.state.lock().unwrap();
            let slot = &state.slots[&(true, 2)];
            assert_eq!(slot.total, limit);
            assert!(slot.bytes.is_empty());
        }
        drop(session);
        let channels = self::channels();
        let _session = channels
            .accept(frame(
                2,
                Packet::Publication {
                    generation: 0,
                    bytes: crate::network::publication::MAX_BYTES,
                },
            ))
            .unwrap()
            .unwrap();
        for _ in 0..31 {
            channels
                .accept(frame(2, Packet::Working { generation: 0 }))
                .unwrap();
        }
        assert!(
            channels
                .accept(frame(2, Packet::Working { generation: 0 }))
                .is_err()
        );
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn publication_lifetime_starts_at_open_before_handler_dispatch() {
        let channels = channels();
        let _session = channels
            .accept(frame(
                2,
                Packet::Publication {
                    generation: 0,
                    bytes: crate::network::publication::MAX_BYTES,
                },
            ))
            .unwrap()
            .unwrap();
        for _ in 0..(REQUEST_LIMIT.as_secs() / WORKING_INTERVAL.as_secs() - 1) {
            tokio::time::advance(WORKING_INTERVAL).await;
            channels
                .accept(frame(2, Packet::Working { generation: 0 }))
                .unwrap();
        }
        tokio::time::advance(WORKING_INTERVAL).await;
        assert!(
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![1],
                        last: true
                    }
                ))
                .is_err()
        );
        let slot = &channels.handle.state.lock().unwrap().slots[&(true, 2)];
        assert_eq!(slot.total, 0);
        assert!(slot.bytes.is_empty());
    }
    fn drain(channels: &mut Channels) -> Vec<Frame> {
        let mut written = Vec::new();
        while let Ok(frame) = channels.outgoing.try_recv() {
            written.push(frame.into_frame());
        }
        written.extend(channels.handle.take_deferred(&channels.outgoing));
        let ends: Vec<_> = written
            .iter()
            .filter_map(|frame| channels.handle.writing(frame))
            .collect();
        channels.handle.sent(&ends);
        written
    }
    fn ends(frames: &[Frame]) -> Vec<(bool, u16, u64)> {
        frames
            .iter()
            .filter_map(|frame| match frame.message {
                Message::Channel(Packet::End { generation }) => {
                    Some((frame.direction, frame.channel, generation))
                }
                _ => None,
            })
            .collect()
    }
    fn fill(channels: &Channels) {
        let refill = async {
            loop {
                channels
                    .handle
                    .send_frame((true, 5), Packet::Working { generation: 9 }, false)
                    .await
                    .unwrap();
            }
        };
        let refill = tokio::task::unconstrained(refill);
        tokio::pin!(refill);
        assert!(futures_now(&mut refill).is_none());
        assert_eq!(channels.outgoing.len(), QUEUE);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn refilling_row_streams_cannot_starve_an_end_or_reconcile_finish() {
        let mut channels = channels();
        let reconcile = channels.handle.begin_reconcile().await.unwrap();
        drain(&mut channels);
        let open = |channel| {
            channels
                .accept(frame(channel, Packet::Open { generation: 0 }))
                .unwrap()
                .unwrap()
        };
        let (first, second, third) = (open(2), open(3), open(4));
        let stream = |mut session: NativeSession| async move {
            let scope = crate::tests::Fixture::new().public;
            loop {
                session
                    .send(RowMessage::Push {
                        scope,
                        frames: vec![EncryptedFrame::bare(vec![1], vec![1; FRAGMENT * 25])],
                        voids: Vec::new(),
                    })
                    .await
                    .unwrap();
            }
        };
        let (a, b) = (stream(first), stream(second));
        tokio::pin!(a, b);
        assert!(futures_now(&mut a).is_none());
        assert!(futures_now(&mut b).is_none());
        assert_eq!(channels.outgoing.len(), 16);
        drop(third);
        drop(reconcile);
        let mut written = Vec::new();
        while written.len() < QUEUE {
            written.push(channels.outgoing.try_recv().unwrap().into_frame());
            written.extend(channels.handle.take_deferred(&channels.outgoing));
            rocky_platform::task::yield_now().await;
            assert!(futures_now(&mut a).is_none());
            assert!(futures_now(&mut b).is_none());
        }
        assert_eq!(ends(&written), [(true, 4, 0)]);
        assert!(matches!(
            written[16].message,
            Message::Channel(Packet::End { .. })
        ));
        assert!(matches!(
            written[17].message,
            Message::Reconcile { started: false, .. }
        ));
        for channel in [2, 3] {
            assert!(written[18..].iter().any(|frame| frame.channel == channel));
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn refilling_a_full_queue_cannot_overtake_a_deferred_end_or_reconcile_finish() {
        let mut channels = channels();
        let reconcile = channels.handle.begin_reconcile().await.unwrap();
        drain(&mut channels);
        let session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        fill(&channels);
        drop(session);
        drop(reconcile);
        let mut written = Vec::new();
        while written.len() < QUEUE + 2 {
            written.push(channels.outgoing.try_recv().unwrap().into_frame());
            written.extend(channels.handle.take_deferred(&channels.outgoing));
            rocky_platform::task::yield_now().await;
            fill(&channels);
        }
        assert_eq!(ends(&written[QUEUE..]), [(true, 2, 0)]);
        assert!(matches!(
            written[QUEUE + 1].message,
            Message::Reconcile { started: false, .. }
        ));
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn chain_batches_make_progress_through_a_slow_bulk_queue() {
        let mut channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let fixture = crate::tests::Fixture::new();
        let chain =
            crate::wire::Chain::new(fixture.credentials(&PrivateKey::new(), fixture.full()))
                .unwrap();
        let count = (126 * 1024) / chain.encoded_bytes;
        let limit = session.transfer.start();
        let stream = async {
            for _ in 0..4 {
                session
                    .send(ChainMessage::Carry {
                        chains: vec![chain.clone(); count],
                    })
                    .await?;
            }
            Ok(())
        };
        let slow_reader = async {
            loop {
                tokio::time::sleep(TIMEOUT / 2).await;
                drop(channels.outgoing.recv().await.unwrap());
            }
        };
        tokio::select! {
            result = limit.run(stream) => result.unwrap(),
            () = slow_reader => unreachable!(),
        }
        assert_eq!(session.sent, 4);
    }

    fn checkpoint_rows(scope: ResourceScope, fragments: usize) -> CheckpointMessage {
        CheckpointMessage::CheckpointRows {
            page: Box::new(CheckpointPage {
                scope,
                checkpoint: [0; 32],
                after: None,
                rows: EncryptedPackage {
                    scope,
                    generation: rocky_core::KeyEpoch::new(1, &[1; 32]),
                    kind: PackageKind::Checkpoint,
                    bytes: vec![1; FRAGMENT * fragments],
                },
                next: None,
                origin: [0; 32],
                source: None,
            }),
            last: true,
        }
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_stalled_checkpoint_writer_still_times_out_at_the_bulk_limit() {
        let channels = channels();
        let mut server = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let page = checkpoint_rows(crate::tests::Fixture::new().public, BULK_BACKLOG + 1);
        let start = tokio::time::Instant::now();
        let limit = server.transfer.start();
        let error = limit.run(server.send(page)).await.unwrap_err();
        assert!(error.to_string().contains("link channel write timeout"));
        assert_eq!(start.elapsed(), TIMEOUT);
        assert_eq!(channels.outgoing.len(), BULK_BACKLOG);
        assert_eq!(server.sent, 0);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn checkpoint_pages_share_the_row_backlog_and_leave_short_messages_room() {
        let channels = channels();
        let open = |channel| {
            channels
                .accept(frame(channel, Packet::Open { generation: 0 }))
                .unwrap()
                .unwrap()
        };
        let (mut rows, mut pages, mut other) = (open(2), open(3), open(4));
        let scope = crate::tests::Fixture::new().public;
        rows.send(RowMessage::Push {
            scope,
            frames: vec![EncryptedFrame::bare(vec![1], vec![1; FRAGMENT * 7])],
            voids: Vec::new(),
        })
        .await
        .unwrap();
        let page = pages.send(checkpoint_rows(scope, 12));
        tokio::pin!(page);
        assert!(futures_now(&mut page).is_none());
        assert_eq!(channels.outgoing.len(), 16);
        let short = other.send(RowMessage::Stop);
        tokio::pin!(short);
        futures_now(&mut short)
            .expect("a short message has room")
            .unwrap();
        assert_eq!(channels.outgoing.len(), 17);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn an_end_a_full_queue_refused_follows_the_queued_frames_and_frees_the_slot() {
        let mut channels = channels();
        let session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        fill(&channels);
        drop(session);
        channels
            .accept(frame(2, Packet::End { generation: 0 }))
            .unwrap();
        assert!(channels.handle.state.lock().unwrap().slots[&(true, 2)].end_unwritten);
        assert!(
            channels.handle.take_deferred(&channels.outgoing).is_empty(),
            "a deferred End never overtakes frames queued before it"
        );
        let written = drain(&mut channels);
        assert_eq!(written.len(), QUEUE + 1);
        assert_eq!(ends(&written[QUEUE..]), [(true, 2, 0)]);
        assert!(channels.handle.state.lock().unwrap().slots.is_empty());
        channels
            .accept(frame(2, Packet::Open { generation: 1 }))
            .unwrap()
            .unwrap();

        let publication = channels.handle.open_publication(8).await.unwrap();
        drain(&mut channels);
        fill(&channels);
        drop(publication);
        let ours = |packet| Frame {
            channel: 2,
            through: Vec::new(),
            direction: false,
            message: Message::Channel(packet),
        };
        channels
            .accept(ours(Packet::End { generation: 0 }))
            .unwrap();
        assert!(channels.handle.open_publication(8).await.is_err());
        assert_eq!(ends(&drain(&mut channels)), [(false, 2, 0)]);
        assert!(
            channels.handle.open_publication(8).await.is_ok(),
            "an opener's publication slot frees once its End is written and the peer's arrives"
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn a_peer_reopening_a_channel_as_soon_as_it_reads_our_end_is_accepted() {
        let mut channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        channels
            .accept(frame(2, Packet::End { generation: 0 }))
            .unwrap();
        let (queued, resume) = channels.handle.pause_after_end_queued();
        let closing = async {
            let SessionIo::Channel(io) = &mut session.stream else {
                panic!("channel");
            };
            io.close().await
        };
        let peer = async {
            queued.await.unwrap();
            assert_eq!(ends(&drain(&mut channels)), [(true, 2, 0)]);
            let reopened = channels.accept(frame(2, Packet::Open { generation: 1 }));
            resume.send(()).unwrap();
            reopened
        };
        let (closed, reopened) = tokio::join!(closing, peer);
        closed.unwrap();
        assert!(
            reopened.unwrap().is_some(),
            "the slot is closed before the peer can read its End, so the peer's next Open on that channel is not a quota violation"
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn deferred_open_skips_both_frames_for_an_unused_channel() {
        let mut channels = channels();
        let session = channels.handle.open().await.unwrap();
        assert!(drain(&mut channels).is_empty());
        session.close().await.unwrap();
        assert!(drain(&mut channels).is_empty());
        assert!(channels.handle.is_idle());
        let next = channels.handle.open().await.unwrap();
        drop(next);
        assert!(drain(&mut channels).is_empty());
        assert!(channels.handle.is_idle());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn deferred_open_orders_two_channels_by_first_request() {
        let mut channels = channels();
        let mut first = channels.handle.open().await.unwrap();
        let mut second = channels.handle.open().await.unwrap();
        assert!(drain(&mut channels).is_empty());
        for (session, channel, expected) in [(&mut second, 3, 1), (&mut first, 2, 0)] {
            session
                .send(crate::network::Message::Acknowledged)
                .await
                .unwrap();
            session
                .send(crate::network::Message::Acknowledged)
                .await
                .unwrap();
            let frames = drain(&mut channels);
            assert_eq!(frames.len(), 3);
            assert!(frames.iter().all(|frame| frame.channel == channel));
            assert!(
                matches!(frames[0].message, Message::Channel(Packet::Open {generation}) if generation == expected)
            );
            assert!(frames[1..].iter().all(|frame| matches!(frame.message, Message::Channel(Packet::Data {generation,..}) if generation == expected)));
        }
        drop((first, second));
        assert_eq!(ends(&drain(&mut channels)), [(false, 2, 0), (false, 3, 1)]);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn deferred_open_detects_link_loss_before_the_first_request() {
        let mut channels = channels();
        let mut request = channels.handle.open().await.unwrap();
        let unused = channels.handle.open().await.unwrap();
        channels.handle.close();
        assert!(
            request
                .send(crate::network::Message::Acknowledged)
                .await
                .is_err()
        );
        assert!(unused.close().await.is_err());
        drop(request);
        assert!(drain(&mut channels).is_empty());
        assert!(channels.handle.is_idle());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn only_a_publication_waits_for_the_peer_to_end_its_side_too() {
        for publication in [false, true] {
            let mut channels = channels();
            let mut session = match publication {
                true => channels.handle.open_publication(8).await.unwrap(),
                false => channels.handle.open_announced().await.unwrap(),
            };
            let SessionIo::Channel(io) = &mut session.stream else {
                panic!("channel");
            };
            let closing = io.close();
            tokio::pin!(closing);
            assert!(futures_now(&mut closing).is_none(), "our own end is unsent");
            assert_eq!(ends(&drain(&mut channels)), [(false, 2, 0)]);
            let closed_without_the_peer = futures_now(&mut closing).is_some();
            assert_eq!(
                closed_without_the_peer, !publication,
                "a publisher starts its next pass only once the peer recorded this one"
            );
            if publication {
                channels
                    .accept(Frame {
                        channel: 2,
                        through: Vec::new(),
                        direction: false,
                        message: Message::Channel(Packet::End { generation: 0 }),
                    })
                    .unwrap();
                closing.await.unwrap();
            }
        }
    }

    fn futures_now<F: std::future::Future + Unpin>(future: &mut F) -> Option<F::Output> {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match std::pin::Pin::new(future).poll(&mut cx) {
            std::task::Poll::Ready(output) => Some(output),
            std::task::Poll::Pending => None,
        }
    }

    async fn closed_after_the_link(peer_ended_first: bool) -> Result<(), Error> {
        let channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        if peer_ended_first {
            channels
                .accept(frame(2, Packet::End { generation: 0 }))
                .unwrap();
        }
        channels.handle.close();
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("channel");
        };
        assert!(io.receive().await.is_err());
        io.close().await
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn a_session_its_peer_ended_closes_cleanly_even_after_the_link_is_gone() {
        assert!(closed_after_the_link(true).await.is_ok());
        assert!(
            closed_after_the_link(false).await.is_err(),
            "a link that breaks inside a session is a failure"
        );
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn an_unqueued_open_releases_its_slot_without_sending_an_end() {
        for publication in [None, Some(1)] {
            for cancel in [true, false] {
                let mut channels = channels();
                let handle = channels.handle.clone();
                fill(&channels);
                let open = || async {
                    match publication {
                        Some(bytes) => handle.open_publication(bytes).await,
                        None => handle.open_announced().await,
                    }
                };
                let mut opening = Box::pin(open());
                assert!(futures_now(&mut opening).is_none());
                assert!(!handle.is_idle());
                if cancel {
                    drop(opening);
                } else {
                    assert!(
                        matches!(opening.await, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
                    );
                }
                let written = drain(&mut channels);
                assert!(ends(&written).is_empty());
                assert!(handle.is_idle());
                let session = open().await.unwrap();
                assert_eq!(session.channel(), 2);
                drop(session);
                assert_eq!(ends(&drain(&mut channels)), [(false, 2, 1)]);
            }
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn cancelling_a_blocked_reconcile_start_sends_no_finish() {
        let mut channels = channels();
        fill(&channels);
        let mut starting = Box::pin(channels.handle.begin_reconcile());
        assert!(futures_now(&mut starting).is_none());
        drop(starting);
        assert_eq!(drain(&mut channels).len(), QUEUE);
        assert!(channels.handle.state.lock().unwrap().reconciling.is_empty());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn cancelling_a_reconcile_during_flush_sends_only_one_finish() {
        let mut channels = channels();
        let reconcile = channels.handle.begin_reconcile().await.unwrap();
        drain(&mut channels);
        let mut closing = Box::pin(reconcile.close());
        assert!(futures_now(&mut closing).is_none());
        assert_eq!(channels.outgoing.len(), 1);
        drop(closing);
        let written = drain(&mut channels);
        assert_eq!(written.len(), 1);
        assert!(matches!(
            written[0].message,
            Message::Reconcile {
                generation: 0,
                started: false
            }
        ));
        assert!(channels.handle.state.lock().unwrap().reconciling.is_empty());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn the_next_reconcile_starts_behind_a_cancelled_pass_on_a_full_link() {
        let mut channels = channels();
        let first = channels.handle.begin_reconcile().await.unwrap();
        drain(&mut channels);
        fill(&channels);
        drop(first);

        let handle = channels.handle.clone();
        let mut next = Box::pin(handle.begin_reconcile());
        assert!(futures_now(&mut next).is_none());
        channels.outgoing.try_recv().unwrap();
        assert!(futures_now(&mut next).is_none());
        channels.outgoing.try_recv().unwrap();
        drop(next.await.unwrap());
        let markers = drain(&mut channels)
            .into_iter()
            .filter_map(|frame| match frame.message {
                Message::Reconcile {
                    generation,
                    started,
                } => Some((generation, started)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(markers, [(0, false), (1, true), (1, false)]);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn a_dropped_reconcile_finish_waits_for_the_queue_instead_of_vanishing() {
        let mut channels = channels();
        let reconcile = channels.handle.begin_reconcile().await.unwrap();
        drain(&mut channels);
        fill(&channels);
        drop(reconcile);
        let handle = channels.handle.clone();
        let mut draining = Box::pin(handle.drain());
        assert!(futures_now(&mut draining).is_none());
        let written = drain(&mut channels);
        draining.await.unwrap();
        assert!(matches!(
            written.last().unwrap().message,
            Message::Reconcile {
                generation: 0,
                started: false
            }
        ));
        assert!(channels.handle.state.lock().unwrap().reconciling.is_empty());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn an_end_inside_a_message_aborts_only_its_channel() {
        let channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let mut other = channels
            .accept(frame(3, Packet::Open { generation: 1 }))
            .unwrap()
            .unwrap();
        channels
            .accept(frame(
                2,
                Packet::Data {
                    generation: 0,
                    bytes: vec![1],
                    last: false,
                },
            ))
            .unwrap();
        channels
            .accept(frame(2, Packet::End { generation: 0 }))
            .unwrap();
        channels
            .accept(frame(
                3,
                Packet::Data {
                    generation: 1,
                    bytes: vec![2],
                    last: true,
                },
            ))
            .unwrap();
        let (SessionIo::Channel(aborted), SessionIo::Channel(open)) =
            (&mut session.stream, &mut other.stream)
        else {
            panic!("channels");
        };
        assert!(aborted.receive().await.is_err());
        assert_eq!(open.receive().await.unwrap(), [2]);
    }

    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn pace_fragments(session: &mut NativeSession, delay: Duration) {
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("channel")
        };
        io.fragment_delay = delay;
    }

    pub(crate) fn channels() -> Channels {
        let credentials = CredentialChain(vec![]);
        let (send, outgoing) = mpsc::channel(QUEUE);
        Channels {
            handle: Handle {
                admission: Admission {
                    local: PrivateKey::from_bytes(&[7; 32]),
                    peer: PrivateKey::from_bytes(&[8; 32]).public_key(),
                    peer_chain: crate::wire::Chain::new(credentials.clone()).unwrap(),
                    presented: credentials.clone(),
                    credentials,
                    binding: [1; 32],
                    proved: Default::default(),
                    offered: Default::default(),
                    contact_key: [2; 32],
                },
                direction: false,
                state: Default::default(),
                send,
                bulk: Arc::new(Semaphore::new(BULK_BACKLOG)),
                events: tokio::sync::watch::channel(()).0,
                readmit: Default::default(),
                row_windows: Arc::new(Semaphore::new(ROW_WINDOWS)),
                peer_window_progress: tokio::sync::watch::channel(
                    rocky_platform::time::Instant::now(),
                )
                .0,
            },
            outgoing,
        }
    }
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn reconnect_a_missing_first_trade_falls_back_before_the_session_timeout() {
        let channels = channels();
        channels
            .handle
            .watch_first_trade(crate::tests::Fixture::new().public);
        let mut waiting = Box::pin(channels.handle.first_peer_report());
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("a trade may still arrive"),
            () = tokio::task::yield_now() => {}
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::select! {
            biased;
            report = &mut waiting => assert!(report.is_none()),
            () = tokio::task::yield_now() => panic!("still waiting for an optional report"),
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn only_channels_opened_in_the_first_reconcile_can_supply_its_report() {
        let frontier = ScopeFrontier {
            scope: crate::tests::Fixture::new().public,
            logs: Vec::new(),
        };
        for during in [true, false] {
            let channels = channels();
            channels.handle.watch_first_trade(frontier.scope);
            channels.reconcile(true, 0, true).unwrap();
            if !during {
                channels.reconcile(true, 0, false).unwrap();
            }
            let session = channels
                .accept(frame(2, Packet::Open { generation: 0 }))
                .unwrap()
                .unwrap();
            if during {
                channels.reconcile(true, 0, false).unwrap();
            }
            let SessionIo::Channel(io) = &session.stream else {
                panic!("channel");
            };
            io.note_peer_report(&frontier);
            drop(session);
            assert_eq!(
                channels.handle.first_peer_report().await.as_ref(),
                during.then_some(&frontier),
                "a later channel cannot complete an earlier comparison"
            );
            assert!(channels.handle.first_peer_report().await.is_none());
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn row_data_leaves_room_for_a_short_answer_on_another_channel() {
        let mut channels = channels();
        let mut sender = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let mut other = channels
            .accept(frame(3, Packet::Open { generation: 1 }))
            .unwrap()
            .unwrap();
        let push = sender.send(RowMessage::Push {
            scope: crate::tests::Fixture::new().public,
            frames: vec![EncryptedFrame::bare(vec![1], vec![1; FRAGMENT * 25])],
            voids: Vec::new(),
        });
        tokio::pin!(push);
        tokio::select! {
            biased;
            result = &mut push => panic!("a row burst filled the shared queue: {result:?}"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(channels.outgoing.len(), 16);
        let short = other.send(RowMessage::Stop);
        tokio::pin!(short);
        futures_now(&mut short)
            .expect("a waiting row cannot reserve short message capacity")
            .unwrap();
        let drain = async {
            let mut rows = 0;
            while let Some(frame) = channels.outgoing.recv().await {
                let frame = frame.into_frame();
                if frame.channel == 3 {
                    return rows;
                }
                rows += 1;
                channels.handle.writing(&frame);
                rocky_platform::task::yield_now().await;
            }
            panic!("lost the short answer")
        };
        let delivery = async {
            tokio::pin!(drain);
            tokio::select! {
                result = &mut push => { result.unwrap(); drain.await }
                count = &mut drain => count,
            }
        };
        let ahead = delivery.await;
        assert!(
            ahead <= 17,
            "{ahead} row fragments delayed the short answer"
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn row_windows_share_a_link_and_release_on_cancel_or_close() {
        let channels = channels();
        let mut sessions = Vec::new();
        for channel in 2..5 {
            sessions.push(
                channels
                    .accept(frame(channel, Packet::Open { generation: 0 }))
                    .unwrap()
                    .unwrap(),
            );
        }
        let io = |index: usize| match &sessions[index].stream {
            SessionIo::Channel(io) => io,
            _ => panic!("request channel"),
        };
        let first = io(0).row_window().await.unwrap();
        let _second = io(1).row_window().await.unwrap();
        let third = io(2).row_window();
        tokio::pin!(third);
        tokio::select! {
            biased;
            _ = &mut third => panic!("third full window"),
            () = std::future::ready(()) => {}
        }
        drop(first);
        let _third = third.await.unwrap();
        channels.handle.close();
        assert!(io(0).row_window().await.is_err());
    }
    fn frame(channel: u16, packet: Packet) -> Frame {
        Frame {
            channel,
            through: Vec::new(),
            direction: true,
            message: Message::Channel(packet),
        }
    }
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_timed_out_generation_discards_late_fragments_then_reuses_its_slot() {
        let mut channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("channel");
        };
        assert!(io.receive().await.is_err());
        channels.handle.drain().await.unwrap();
        for last in [false, true] {
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![7],
                        last,
                    },
                ))
                .unwrap();
        }
        assert_eq!(channels.handle.retired_frames(), 2);
        assert_eq!(ends(&drain(&mut channels)), [(true, 2, 0)]);
        channels
            .accept(frame(2, Packet::End { generation: 0 }))
            .unwrap();
        let mut next = channels
            .accept(frame(2, Packet::Open { generation: 1 }))
            .unwrap()
            .unwrap();
        channels
            .accept(frame(
                2,
                Packet::Data {
                    generation: 1,
                    bytes: vec![9],
                    last: true,
                },
            ))
            .unwrap();
        let SessionIo::Channel(io) = &mut next.stream else {
            panic!("channel");
        };
        assert_eq!(io.receive().await.unwrap(), vec![9]);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn losing_the_channel_owner_wakes_reconcile_before_the_writer_drops_its_queue() {
        let mut channels = channels();
        let _outgoing = std::mem::replace(&mut channels.outgoing, mpsc::channel(1).1);
        let handle = channels.handle.clone();
        let reconcile = handle.begin_reconcile().await.unwrap();
        let closing = reconcile.close();
        tokio::pin!(closing);
        tokio::select! {
            result = &mut closing => panic!("reconcile finished before writer or shutdown: {result:?}"),
            _ = rocky_platform::task::yield_now() => {}
        }
        drop(channels);
        assert!(
            rocky_platform::time::timeout(Duration::from_millis(100), &mut closing)
                .await
                .expect("shutdown did not wake reconcile")
                .is_err()
        );
        assert!(handle.is_closed());
        assert!(handle.open().await.is_err());
        assert!(handle.begin_reconcile().await.is_err());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn dropping_a_receiver_retires_its_partial_message() {
        let mut channels = channels();
        let session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        channels
            .accept(frame(
                2,
                Packet::Data {
                    generation: 0,
                    bytes: vec![1],
                    last: false,
                },
            ))
            .unwrap();
        drop(session);
        channels
            .accept(frame(
                2,
                Packet::Data {
                    generation: 0,
                    bytes: vec![2],
                    last: true,
                },
            ))
            .unwrap();
        assert_eq!(ends(&drain(&mut channels)), [(true, 2, 0)]);
        channels
            .accept(frame(2, Packet::End { generation: 0 }))
            .unwrap();
        assert_eq!(channels.handle.retired_frames(), 1);
        assert!(channels.handle.state.lock().unwrap().slots.is_empty());
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn late_working_cannot_start_an_idle_channels_read_timeout() {
        let channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("channel")
        };
        let request = io.receive_with_idle(true);
        tokio::pin!(request);
        assert!(futures_now(&mut request).is_none());
        channels
            .accept(frame(2, Packet::Working { generation: 0 }))
            .unwrap();
        assert!(futures_now(&mut request).is_none());
        tokio::time::advance(TIMEOUT * 2).await;
        assert!(futures_now(&mut request).is_none());
        channels
            .accept(frame(
                2,
                Packet::Data {
                    generation: 0,
                    bytes: vec![1],
                    last: false,
                },
            ))
            .unwrap();
        assert!(futures_now(&mut request).is_none());
        tokio::time::advance(TIMEOUT).await;
        assert!(
            matches!(request.await, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn working_renews_only_its_channel_and_the_request_still_has_a_lifetime_limit() {
        let channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let start = rocky_platform::time::Instant::now();
        let work = async {
            loop {
                rocky_platform::time::sleep(WORKING_INTERVAL).await;
                channels
                    .accept(frame(2, Packet::Working { generation: 0 }))
                    .unwrap();
            }
        };
        tokio::pin!(work);
        let result = tokio::select! {
            result = session.answered() => result,
            () = &mut work => unreachable!(),
        };
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("request lifetime timeout")
        );
        assert_eq!(start.elapsed(), REQUEST_LIMIT);
        assert!(channels.handle.state.lock().unwrap().slots[&(true, 2)].closed);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn flowing_row_credits_postpone_working_until_the_channel_is_quiet() {
        let mut channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let work = session.working();
        let observe = async {
            for through in 1..=4 {
                rocky_platform::time::sleep(Duration::from_secs(3)).await;
                session.send(RowMessage::Credit { through }).await.unwrap();
                assert!(matches!(
                    channels.outgoing.recv().await.unwrap().into_frame().message,
                    Message::Channel(Packet::Data { .. })
                ));
            }
            let quiet = rocky_platform::time::Instant::now();
            assert!(matches!(
                channels.outgoing.recv().await.unwrap().into_frame().message,
                Message::Channel(Packet::Working { .. })
            ));
            assert_eq!(quiet.elapsed(), WORKING_INTERVAL);
        };
        tokio::select! {
            () = observe => {}
            result = work => panic!("worker ended: {result:?}"),
        }
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_slow_response_sends_working_every_four_seconds() {
        let mut channels = channels();
        let session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let SessionIo::Channel(io) = &session.stream else {
            panic!("channel");
        };
        let progress = io.progress();
        let start = rocky_platform::time::Instant::now();
        let observed = async {
            for index in 1..=4 {
                let frame = channels.outgoing.recv().await.unwrap().into_frame();
                assert!(matches!(
                    frame.message,
                    Message::Channel(Packet::Working { generation: 0 })
                ));
                assert_eq!(start.elapsed(), WORKING_INTERVAL * index);
            }
        };
        tokio::pin!(observed);
        tokio::select! {
            () = &mut observed => {},
            result = progress.run() => panic!("progress ended: {result:?}"),
        }
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn fragments_close_and_generation_reuse_are_bounded() {
        let mut channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        assert!(
            channels
                .accept(frame(2, Packet::Open { generation: 1 }))
                .is_err()
        );
        channels
            .accept(frame(
                2,
                Packet::Data {
                    generation: 0,
                    bytes: vec![1, 2],
                    last: false,
                },
            ))
            .unwrap();
        channels
            .accept(frame(
                2,
                Packet::Data {
                    generation: 0,
                    bytes: vec![3],
                    last: true,
                },
            ))
            .unwrap();
        assert_eq!(
            match &mut session.stream {
                SessionIo::Channel(channel) => channel.receive().await.unwrap(),
                _ => panic!("request channel"),
            },
            [1, 2, 3]
        );
        channels
            .accept(frame(2, Packet::End { generation: 0 }))
            .unwrap();
        let (outgoing, handle) = (&mut channels.outgoing, &channels.handle);
        let (closed, written) = tokio::join!(session.close(), async {
            let frame = outgoing.recv().await.unwrap().into_frame();
            let end = handle.writing(&frame).unwrap();
            handle.sent(&[end]);
            frame
        });
        closed.unwrap();
        assert!(channels.handle.state.lock().unwrap().slots.is_empty());
        assert!(matches!(
            written.message,
            Message::Channel(Packet::End { generation: 0 })
        ));
        assert!(
            channels
                .accept(frame(2, Packet::Open { generation: 0 }))
                .is_err()
        );
        let _next = channels
            .accept(frame(2, Packet::Open { generation: 1 }))
            .unwrap()
            .unwrap();
        assert!(
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![4],
                        last: true
                    }
                ))
                .is_err()
        );
    }
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_requester_can_apply_an_answer_before_asking_again() {
        let channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("request channel")
        };
        let deliver = async {
            rocky_platform::time::sleep(TIMEOUT * 2).await;
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![7],
                        last: true,
                    },
                ))
                .unwrap();
        };
        let (received, ()) = tokio::join!(io.receive_with_idle(true), deliver);
        assert_eq!(received.unwrap(), vec![7]);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_queued_partial_request_is_already_started() {
        let channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        channels
            .accept(frame(
                2,
                Packet::Data {
                    generation: 0,
                    bytes: vec![7],
                    last: false,
                },
            ))
            .unwrap();
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("request channel")
        };
        let start = rocky_platform::time::Instant::now();
        assert!(
            io.receive_with_idle(true)
                .await
                .unwrap_err()
                .to_string()
                .contains("link channel read timeout")
        );
        assert_eq!(start.elapsed(), TIMEOUT);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn a_started_request_cannot_stall_after_idle() {
        let channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("request channel")
        };
        let start = rocky_platform::time::Instant::now();
        let deliver = async {
            rocky_platform::time::sleep(TIMEOUT * 2).await;
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![7],
                        last: false,
                    },
                ))
                .unwrap();
        };
        let (received, ()) = tokio::join!(io.receive_with_idle(true), deliver);
        assert!(
            received
                .unwrap_err()
                .to_string()
                .contains("link channel read timeout")
        );
        assert_eq!(start.elapsed(), TIMEOUT * 3);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn progressing_reassembly_outlives_one_read_deadline() {
        let channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("request channel");
        };
        let deliver = async {
            for index in 0..3 {
                rocky_platform::time::sleep(TIMEOUT * 3 / 5).await;
                channels
                    .accept(frame(
                        2,
                        Packet::Data {
                            generation: 0,
                            bytes: vec![index; FRAGMENT],
                            last: index == 2,
                        },
                    ))
                    .unwrap();
            }
        };
        let (received, ()) = tokio::join!(io.receive(), deliver);
        let expected: Vec<_> = (0..3).flat_map(|index| vec![index; FRAGMENT]).collect();
        assert_eq!(received.unwrap(), expected);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn reassembly_still_times_out_after_progress_stops() {
        let channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("request channel");
        };
        let read = async {
            let start = rocky_platform::time::Instant::now();
            assert!(
                io.receive()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("link channel read timeout")
            );
            assert_eq!(start.elapsed(), TIMEOUT * 8 / 5);
        };
        let deliver = async {
            rocky_platform::time::sleep(TIMEOUT * 3 / 5).await;
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![1; FRAGMENT],
                        last: false,
                    },
                ))
                .unwrap();
        };
        tokio::join!(read, deliver);
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(start_paused = true)]
    async fn trickles_and_other_channels_do_not_extend_a_read_deadline() {
        let channels = channels();
        let mut session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let _other = channels
            .accept(frame(3, Packet::Open { generation: 1 }))
            .unwrap();
        let SessionIo::Channel(io) = &mut session.stream else {
            panic!("request channel");
        };
        let read = async {
            let start = rocky_platform::time::Instant::now();
            let error = io.receive().await.unwrap_err();
            assert!(error.to_string().contains("link channel read timeout"));
            assert_eq!(start.elapsed(), TIMEOUT);
        };
        let deliver = async {
            for index in 0..4 {
                rocky_platform::time::sleep(TIMEOUT * 3 / 10).await;
                channels
                    .accept(frame(
                        2,
                        Packet::Data {
                            generation: 0,
                            bytes: vec![0],
                            last: false,
                        },
                    ))
                    .unwrap();
                channels
                    .accept(frame(
                        3,
                        Packet::Data {
                            generation: 1,
                            bytes: vec![index; FRAGMENT],
                            last: false,
                        },
                    ))
                    .unwrap();
            }
        };
        tokio::join!(read, deliver);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn a_flood_of_large_messages_holds_only_the_byte_budget_while_small_ones_flow() {
        let channels = channels();
        let large = |channels: &Channels| {
            let fragments = MAX_SECURE_FRAME / FRAGMENT;
            (0..fragments).try_for_each(|index| {
                channels
                    .accept(frame(
                        2,
                        Packet::Data {
                            generation: 0,
                            bytes: vec![1; FRAGMENT],
                            last: index + 1 == fragments,
                        },
                    ))
                    .map(drop)
            })
        };
        let mut slow = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        let held = QUEUE_BYTES / MAX_SECURE_FRAME;
        assert!(held < QUEUE);
        for _ in 0..held {
            large(&channels).unwrap();
        }
        assert_eq!(channels.handle.traffic().peak_queued_bytes, QUEUE_BYTES);
        let mut other = channels
            .accept(frame(3, Packet::Open { generation: 1 }))
            .unwrap()
            .unwrap();
        for _ in 0..QUEUE {
            channels
                .accept(frame(
                    3,
                    Packet::Data {
                        generation: 1,
                        bytes: vec![2],
                        last: true,
                    },
                ))
                .unwrap();
        }
        let SessionIo::Channel(io) = &mut other.stream else {
            panic!("request channel");
        };
        assert_eq!(
            io.receive().await.unwrap(),
            [2],
            "another channel's small messages still flow up to the count bound"
        );
        let SessionIo::Channel(io) = &mut slow.stream else {
            panic!("request channel");
        };
        assert_eq!(io.receive().await.unwrap().len(), MAX_SECURE_FRAME);
        large(&channels).expect("reading returns a message's bytes to the budget");
        let Err(Error::Rejected(reason)) = large(&channels) else {
            panic!("an over-budget message must be refused");
        };
        assert_eq!(reason, "link channel queue quota");
        assert_eq!(channels.handle.traffic().peak_queued_bytes, QUEUE_BYTES);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn oversized_reassembly_and_slow_channel_queues_are_refused() {
        let channels = channels();
        let _session = channels
            .accept(frame(2, Packet::Open { generation: 0 }))
            .unwrap()
            .unwrap();
        for _ in 0..MAX_SECURE_FRAME / FRAGMENT {
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![1; FRAGMENT],
                        last: false,
                    },
                ))
                .unwrap();
        }
        assert!(
            channels
                .accept(frame(
                    2,
                    Packet::Data {
                        generation: 0,
                        bytes: vec![1],
                        last: true
                    }
                ))
                .is_err()
        );
        let _other = channels
            .accept(frame(3, Packet::Open { generation: 1 }))
            .unwrap()
            .unwrap();
        for _ in 0..QUEUE {
            channels
                .accept(frame(
                    3,
                    Packet::Data {
                        generation: 1,
                        bytes: vec![1],
                        last: true,
                    },
                ))
                .unwrap();
        }
        assert!(
            channels
                .accept(frame(
                    3,
                    Packet::Data {
                        generation: 1,
                        bytes: vec![1],
                        last: true
                    }
                ))
                .is_err()
        );
        assert!(
            Packet::Data {
                generation: 2,
                bytes: vec![0; FRAGMENT + 1],
                last: true
            }
            .validate()
            .is_err()
        );
        assert!(
            Packet::Data {
                generation: 2,
                bytes: vec![],
                last: true
            }
            .validate()
            .is_err()
        );
    }
}

#[cfg(test)]
mod reconcile_tests {
    use super::*;
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn a_previous_finish_cannot_release_a_new_reconcile() {
        let mut channels = super::tests::channels();
        let first = channels.handle.begin_reconcile().await.unwrap();
        channels.handle.flushed_reconcile(0);
        assert!(channels.handle.begin_reconcile().await.is_err());
        drop(first);
        let second = channels.handle.begin_reconcile().await.unwrap();
        channels.handle.flushed_reconcile(0);
        assert_eq!(
            channels
                .handle
                .state
                .lock()
                .unwrap()
                .reconciling
                .get(&false),
            Some(&1)
        );
        let close = second.close();
        let write = async {
            loop {
                let frame = channels.outgoing.recv().await.unwrap().into_frame();
                if let Message::Reconcile {
                    generation,
                    started: false,
                } = frame.message
                {
                    channels.handle.flushed_reconcile(generation);
                    if generation == 1 {
                        break;
                    }
                }
            }
        };
        let (closed, ()) = tokio::join!(close, write);
        closed.unwrap();
        assert!(channels.handle.state.lock().unwrap().reconciling.is_empty());
    }
}
