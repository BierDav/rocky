use super::*;
use rocky_core::net::NotAccepted;
use rocky_secure::{
    PeerId,
    network::link::{self, CloseReason, Frame, Message},
};
use std::collections::BTreeSet;
mod admission;
mod comparison;
use comparison::NextPass;
pub(super) mod io;
mod liveness;
mod scope_reading;
#[cfg(test)]
pub(super) use scope_reading::ScopeReadGate;
pub(super) use scope_reading::{ScopeReadSite, ScopeReading, ScopeToken};

pub(super) const BUDGET: usize = 32;

#[derive(Clone)]
struct ChangeHint {
    scopes: Vec<ResourceScope>,
    control: bool,
}
#[derive(Clone, Copy)]
pub(super) enum DialTarget<'a> {
    Known(PublicKey, &'a Contact),
    Saved(PeerId, &'a Contact),
}

impl DialTarget<'_> {
    pub(super) fn id(self) -> PeerId {
        match self {
            Self::Known(peer, _) => PeerId::of(peer),
            Self::Saved(id, _) => id,
        }
    }
    pub(super) fn already_resolved(self, settings: &Settings) -> bool {
        let Self::Saved(id, expected) = self else {
            return false;
        };
        settings.resolved_refs.contains(&id)
            && settings.peers.keys().any(|peer| {
                PeerId::of(*peer) == id && Self::Known(*peer, expected).checked(settings).is_some()
            })
    }
    pub(super) fn checked(self, settings: &Settings) -> Option<&Contact> {
        let (expected, current) = match self {
            Self::Known(peer, expected)
                if !settings.peer_removed(&peer) && !settings.revocations.revokes(&peer) =>
            {
                (expected, settings.peers.get(&peer))
            }
            Self::Saved(id, expected) if !settings.revocations.revokes_reference(&id) => {
                (expected, settings.unresolved_contact(id))
            }
            _ => return None,
        };
        current.filter(|contact| *contact == expected)
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static SIGNAL_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct Entry {
    opened_at: u64,
    id: u64,
    dialed: bool,
    persistent: bool,
    shorts: usize,
    receiving: usize,
    publishing: bool,
    republish: bool,
    mailbox_pending: bool,
    cursor_generation: u64,
    publication_view: Arc<link::PublicationView>,
    examined: Option<link::PublicationStamp>,
    control_generation: Option<u64>,
    admission: Option<sync::Admission>,
    next_pass: Option<NextPass>,
    peer_at_open: Option<(ResourceScope, ScopeToken)>,
    handle: link::channels::Handle,
    authority: watch::Receiver<u64>,
    close: watch::Sender<Option<CloseReason>>,
    released: watch::Sender<bool>,
    changed: watch::Sender<Option<ChangeHint>>,
    public_tips: watch::Receiver<()>,
    tokens: BTreeMap<ResourceScope, ScopeToken>,
    cursors: BTreeMap<ResourceScope, rocky_secure::ScopeFrontier>,
}
impl Entry {
    fn lacks_tables(&self) -> bool {
        self.persistent && self.cursors.is_empty()
    }
    fn usable(&self) -> bool {
        self.close.borrow().is_none()
            && !*self.released.borrow()
            && !self.handle.is_closed()
            && !self.authority.has_changed().unwrap_or(true)
    }
    fn draining_short(&self) -> bool {
        !self.persistent
            && *self.released.borrow()
            && self.close.borrow().is_none()
            && !self.handle.is_closed()
    }
}
pub(super) struct Registry {
    admissions: admission::Admissions,
    #[cfg(test)]
    pub(super) publishing: Mutex<()>,
    #[cfg(test)]
    pub(super) control_hints: AtomicU64,
    entries: std::sync::Mutex<BTreeMap<PublicKey, Entry>>,
    opening: std::sync::Mutex<BTreeMap<PublicKey, usize>>,
    accepting: std::sync::Mutex<BTreeMap<PublicKey, usize>>,
    next: AtomicU64,
    events: watch::Sender<()>,
    #[cfg(test)]
    pub closing: AtomicU64,
    #[cfg(test)]
    pub(super) authority_close_gate: std::sync::Mutex<Option<Arc<Semaphore>>>,
    #[cfg(test)]
    pub(super) push_gate: std::sync::Mutex<Option<Arc<Semaphore>>>,
    #[cfg(test)]
    scope_read_gate: std::sync::Mutex<Option<Arc<ScopeReadGate>>>,
    #[cfg(test)]
    pub(super) dropped_pushes: AtomicU64,
    #[cfg(test)]
    pub(super) redial_gate: std::sync::Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    #[cfg(test)]
    pub(super) handshake_bytes: std::sync::Mutex<Option<usize>>,
    #[cfg(test)]
    pub(super) session_bytes: std::sync::Mutex<Option<usize>>,
}
impl Default for Registry {
    fn default() -> Self {
        Self {
            admissions: Default::default(),
            #[cfg(test)]
            publishing: Mutex::new(()),
            #[cfg(test)]
            control_hints: Default::default(),
            entries: Default::default(),
            opening: Default::default(),
            accepting: Default::default(),
            next: AtomicU64::new(0),
            events: watch::channel(()).0,
            #[cfg(test)]
            closing: AtomicU64::new(0),
            #[cfg(test)]
            authority_close_gate: Default::default(),
            #[cfg(test)]
            push_gate: Default::default(),
            #[cfg(test)]
            scope_read_gate: Default::default(),
            #[cfg(test)]
            dropped_pushes: AtomicU64::new(0),
            #[cfg(test)]
            redial_gate: Default::default(),
            #[cfg(test)]
            handshake_bytes: Default::default(),
            #[cfg(test)]
            session_bytes: Default::default(),
        }
    }
}
pub(super) struct Opening<'a> {
    node: &'a Node,
    service: &'a Link,
    peer: PublicKey,
}
impl Drop for Opening<'_> {
    fn drop(&mut self) {
        let mut opening = self
            .service
            .live
            .opening
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = opening.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                opening.remove(&self.peer);
            }
        }
        drop(opening);
        self.node.link_status_changed();
    }
}
struct Accepting<'a> {
    registry: &'a Registry,
    peer: PublicKey,
}
impl Drop for Accepting<'_> {
    fn drop(&mut self) {
        let mut accepting = self
            .registry
            .accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = accepting.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                accepting.remove(&self.peer);
            }
        }
        drop(accepting);
        self.registry.events.send_replace(());
    }
}
pub(super) struct HeldLink {
    service: Arc<Link>,
    peer: PublicKey,
    id: Option<u64>,
}
impl HeldLink {
    pub(super) fn new(service: Arc<Link>, peer: PublicKey) -> Self {
        let id = service.live.hold(peer);
        Self { service, peer, id }
    }
}
impl Drop for HeldLink {
    fn drop(&mut self) {
        self.service.live.close_short(self.peer, self.id);
    }
}
pub(super) struct ShortLink<'a> {
    registry: &'a Registry,
    peer: PublicKey,
    id: Option<u64>,
}
impl Drop for ShortLink<'_> {
    fn drop(&mut self) {
        self.registry.close_short(self.peer, self.id);
    }
}
struct Claim<'a> {
    registry: &'a Registry,
    peer: PublicKey,
    id: u64,
    held: bool,
}
impl Claim<'_> {
    fn rerun(&mut self) -> bool {
        let mut entries = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries
            .get_mut(&self.peer)
            .filter(|entry| entry.id == self.id)
        else {
            self.held = false;
            return false;
        };
        if entry.republish && entry.receiving == 0 {
            entry.republish = false;
            return true;
        }
        entry.publishing = false;
        entry.republish = false;
        self.held = false;
        false
    }
}
impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if !self.held {
            return;
        }
        let mut entries = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries
            .get_mut(&self.peer)
            .filter(|entry| entry.id == self.id)
        {
            entry.publishing = false;
            entry.republish = false;
        }
    }
}
struct Receiving<'a> {
    registry: &'a Registry,
    peer: PublicKey,
    id: Option<u64>,
}
impl Drop for Receiving<'_> {
    fn drop(&mut self) {
        let mut entries = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries
            .get_mut(&self.peer)
            .filter(|entry| Some(entry.id) == self.id)
        {
            entry.receiving = entry.receiving.saturating_sub(1);
        }
        drop(entries);
        self.registry.events.send_replace(());
    }
}
impl Registry {
    #[cfg(test)]
    pub(super) fn traffic(&self) -> Vec<link::channels::Traffic> {
        let handles: Vec<_> = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|entry| entry.handle.clone())
            .collect();
        handles.into_iter().map(|handle| handle.traffic()).collect()
    }
    #[cfg(test)]
    pub(super) fn is_idle(&self) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .all(|entry| entry.handle.is_idle())
    }
    #[cfg(test)]
    pub(super) fn publishing_or_receiving(&self) -> bool {
        self.publishing.try_lock().is_err()
            || self
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .any(|entry| entry.publishing || entry.receiving != 0)
    }
    #[cfg(test)]
    pub(super) fn receiving_push(&self) -> bool {
        self.entries
            .lock()
            .unwrap()
            .values()
            .any(|entry| entry.receiving != 0)
    }
    pub(super) fn mail_arrived(&self, peer: PublicKey) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&peer).filter(|entry| entry.persistent) {
            entry.mailbox_pending = true;
            drop(entries);
            self.events.send_replace(());
        }
    }

    fn mailbox_link(&self, peer: PublicKey, id: u64) -> Option<link::channels::Handle> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries
            .get_mut(&peer)
            .filter(|entry| entry.id == id && entry.usable())?;
        std::mem::take(&mut entry.mailbox_pending).then(|| entry.handle.clone())
    }

    fn claim_publications(&self) -> Vec<(PublicKey, u64)> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter_mut()
            .filter(|(_, entry)| entry.receiving == 0)
            .filter_map(|(peer, entry)| {
                if entry.publishing {
                    entry.republish = true;
                    return None;
                }
                entry.publishing = true;
                Some((*peer, entry.id))
            })
            .collect()
    }

    fn receiving(&self, peer: PublicKey) -> Receiving<'_> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let id = entries.get_mut(&peer).map(|entry| {
            entry.receiving += 1;
            entry.id
        });
        Receiving {
            registry: self,
            peer,
            id,
        }
    }
    pub(super) fn is_winner(&self, peer: PublicKey, id: u64) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .is_some_and(|entry| entry.id == id && entry.usable())
    }
    pub(super) fn begin_control(
        &self,
        peer: PublicKey,
        handle: &link::channels::Handle,
        generation: u64,
        scoped: bool,
    ) -> Option<(u64, bool, bool)> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries
            .get_mut(&peer)
            .filter(|entry| handle.same_link(&entry.handle))?;
        let previous = entry.control_generation.take();
        Some((
            entry.id,
            entry.persistent,
            !scoped || previous != Some(generation),
        ))
    }
    pub(super) fn finish_control(&self, peer: PublicKey, id: Option<u64>, generation: u64) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&peer).filter(|entry| Some(entry.id) == id) {
            entry.control_generation = Some(generation);
        }
    }
    pub(super) fn lacks_tables(&self, peer: PublicKey, link: &link::channels::Handle) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .is_some_and(|entry| entry.handle.same_link(link) && entry.lacks_tables())
    }
    pub(super) fn readmit_without_tables(
        &self,
        peer: PublicKey,
        id: u64,
        exchanged: &[ResourceScope],
    ) {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get(&peer).filter(|entry| entry.id == id)
            && entry.lacks_tables()
            && !exchanged.is_empty()
        {
            entry.close.send_replace(Some(CloseReason::Detached));
        }
    }
    pub fn nodes(&self) -> Vec<PublicKey> {
        let mut nodes: Vec<_> = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect();
        nodes.extend(
            self.opening
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .keys()
                .copied(),
        );
        nodes
    }
    pub fn status(&self, peer: PublicKey) -> crate::PeerLink {
        let source = {
            let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            entries.get(&peer).map(|entry| {
                (
                    entry.opened_at,
                    entry.close.borrow().is_some()
                        || *entry.released.borrow()
                        || entry.handle.is_closed()
                        || entry.authority.has_changed().unwrap_or(true),
                )
            })
        };
        if let Some((opened, closing)) = source {
            return crate::PeerLink {
                state: if closing {
                    crate::LinkState::Closing
                } else {
                    crate::LinkState::Open
                },
                opened_at_epoch_seconds: Some(opened),
            };
        }
        let opening = self.opening.lock().unwrap_or_else(PoisonError::into_inner);
        crate::PeerLink {
            state: if opening.contains_key(&peer) {
                crate::LinkState::Opening
            } else {
                crate::LinkState::Closed
            },
            opened_at_epoch_seconds: None,
        }
    }

    fn accepting(&self, peer: PublicKey) -> Accepting<'_> {
        *self
            .accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(peer)
            .or_default() += 1;
        Accepting {
            registry: self,
            peer,
        }
    }
    pub(super) fn accepts(&self, peer: PublicKey) -> bool {
        self.accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&peer)
    }
    async fn replacement_settled(&self, peer: PublicKey) {
        let mut events = self.events.subscribe();
        while self.accepts(peer) {
            if events.changed().await.is_err() {
                return;
            }
        }
    }
    pub async fn usable_link_or_dial_slot(
        &self,
        peer: PublicKey,
        automatic: bool,
    ) -> Result<Option<link::channels::Handle>, Failure> {
        let mut events = self.events.subscribe();
        rocky_platform::time::timeout(Duration::from_secs(10), async {
            loop {
                events.borrow_and_update();
                {
                    let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
                    match entries.get(&peer) {
                        Some(entry) if entry.usable() => return Ok(Some(entry.handle.clone())),
                        Some(entry)
                            if automatic
                                || (!entry.persistent && !entry.dialed)
                                || entry.draining_short() => {}
                        _ if self.accepts(peer) => {}
                        _ => return Ok(None),
                    }
                }
                events.changed().await.map_err(|_| "link registry ended")?;
            }
        })
        .await
        .unwrap_or_else(|_| {
            let the_peer_stalls_its_own_link = self.accepts(peer);
            match the_peer_stalls_its_own_link {
                true => Ok(None),
                false => Err("previous link did not finish".into()),
            }
        })
    }

    pub fn inbound_short(&self, peer: PublicKey) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .is_some_and(|entry| !entry.persistent && !entry.dialed)
    }

    pub fn close_peer(&self, peer: PublicKey) {
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
        {
            entry.close.send_replace(Some(CloseReason::Detached));
        }
    }

    pub fn short(&self, peer: PublicKey) -> ShortLink<'_> {
        ShortLink {
            registry: self,
            peer,
            id: self.hold(peer),
        }
    }
    fn hold(&self, peer: PublicKey) -> Option<u64> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get_mut(&peer).map(|entry| {
            entry.shorts += 1;
            entry.id
        })
    }

    fn close_short(&self, peer: PublicKey, id: Option<u64>) {
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&peer)
            && Some(entry.id) == id
        {
            entry.shorts = entry.shorts.saturating_sub(1);
            if entry.shorts == 0 && !entry.persistent {
                entry.released.send_replace(true);
            }
        }
    }

    pub fn handle(&self, peer: PublicKey) -> Option<link::channels::Handle> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .filter(|entry| entry.usable())
            .map(|entry| entry.handle.clone())
    }
    pub(super) async fn stop_admissions(&self) {
        self.admissions.stop().await;
    }
    pub async fn wait_empty(&self) {
        self.wait_while_registered(|_| true).await;
    }
    pub(super) async fn wait_closed(&self, closing: &BTreeSet<u64>) {
        self.wait_while_registered(|entry| closing.contains(&entry.id))
            .await;
    }
    async fn wait_while_registered(&self, matches: impl Fn(&Entry) -> bool) {
        let mut events = self.events.subscribe();
        loop {
            events.borrow_and_update();
            if !self
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .any(&matches)
            {
                return;
            }
            if events.changed().await.is_err() {
                return;
            }
        }
    }
    pub fn close(&self, reason: CloseReason) -> BTreeSet<u64> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut closing = BTreeSet::new();
        for entry in entries.values() {
            entry.close.send_replace(Some(reason));
            closing.insert(entry.id);
        }
        closing
    }
    pub fn contains(&self, peer: PublicKey) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .is_some_and(Entry::usable)
    }
    pub(super) fn persistent_peers(&self) -> Vec<PublicKey> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, entry)| entry.persistent && entry.usable())
            .map(|(peer, _)| *peer)
            .collect()
    }
    pub(super) fn peer(&self, id: PeerId) -> Option<PublicKey> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(node, entry)| PeerId::of(**node) == id && entry.usable())
            .map(|(node, _)| *node)
    }
    pub(super) fn registered(&self, peer: PublicKey) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&peer)
    }
    #[cfg(test)]
    pub fn dialed(&self, peer: PublicKey) -> Option<bool> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .map(|entry| entry.dialed)
    }
    #[cfg(test)]
    pub fn id(&self, peer: PublicKey) -> Option<u64> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .map(|entry| entry.id)
    }
    #[cfg(test)]
    pub(super) fn published_once(&self, peer: PublicKey) -> bool {
        self.entries
            .lock()
            .unwrap()
            .get(&peer)
            .is_some_and(|entry| entry.cursor_generation != 0)
    }
    #[cfg(test)]
    pub(super) fn examined_publication(
        &self,
        peer: PublicKey,
        id: u64,
    ) -> Option<(Arc<link::PublicationView>, link::PublicationStamp)> {
        let entries = self.entries.lock().unwrap();
        let entry = entries.get(&peer).filter(|entry| entry.id == id)?;
        Some((entry.publication_view.clone(), entry.examined?))
    }
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}
impl Node {
    pub(super) fn opening<'a>(&'a self, service: &'a Link, peer: PublicKey) -> Opening<'a> {
        *service
            .live
            .opening
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(peer)
            .or_default() += 1;
        self.link_status_changed();
        Opening {
            node: self,
            service,
            peer,
        }
    }
    fn link_status_changed(&self) {
        self.link_revision.fetch_add(1, Ordering::SeqCst);
        let status = self.sync_status.borrow().clone();
        self.synced(status);
    }

    pub(super) async fn publish_links(self: Arc<Self>, service: Arc<Link>) {
        let mut stage = service.stage.subscribe();
        let mut frames = self.replica.observe_frames().await;
        let mut membership = self.replica.observe_membership().await;
        let mut tips = self.replica.observe_public_tip_inserts().await;
        let mut revisions = self.replica.observe_revision();
        let mut ready = service.live.events.subscribe();
        let mut passes = stream::FuturesUnordered::new();
        let mut pace = PublicationPace::new(LOCAL_SETTLE);
        loop {
            tokio::select! {
                _ = stage.wait_for(|stage| *stage != Stage::Open) => break,
                changed = membership.changed() => { if changed.is_err() { break; } },
                changed = tips.changed() => { if changed.is_err() { break; } },
                changed = frames.changed() => { if changed.is_err() { break; } },
                changed = ready.changed() => { if changed.is_err() { break; } },
                changed = revisions.changed() => { if changed.is_err() { break; } },
                Some(()) = passes.next(), if !passes.is_empty() => continue,
            }
            pace.start(&mut passes).await;
            membership.borrow_and_update();
            tips.borrow_and_update();
            frames.borrow_and_update();
            ready.borrow_and_update();
            revisions.borrow_and_update();
            if self.sync_mode() == crate::SyncMode::Live {
                for (peer, id) in service.live.claim_publications() {
                    passes.push(self.publish_peer(&service, peer, id));
                }
            }
        }
    }
    async fn publish_peer(&self, service: &Link, peer: PublicKey, id: u64) {
        let mut claim = Claim {
            registry: &service.live,
            peer,
            id,
            held: true,
        };
        loop {
            if let Some(handle) = service.live.mailbox_link(peer, id)
                && let Err(error) = self.forward_mail(peer, &handle).await
            {
                self.activity
                    .record_changed(crate::activity::ActivityKind::LinkSignalFailed {
                        peer,
                        error: error.to_string(),
                    });
                if service.live.is_winner(peer, id) {
                    self.link_pending(peer);
                }
            }
            if let Err(error) = self.signal_link(service, peer, id).await {
                self.activity
                    .record_changed(crate::activity::ActivityKind::LinkSignalFailed {
                        peer: (peer).to_owned(),
                        error: (error.to_string()).to_owned(),
                    });
            }
            self.signal_public_tips(service, peer, id);
            if !claim.rerun() {
                return;
            }
        }
    }
    pub(super) async fn open_links(self: &Arc<Self>, service: &Arc<Link>) {
        if self.sync_mode() != crate::SyncMode::Live || self.settings.require_current().is_err() {
            return;
        }
        let settings = self.settings.lock().await.clone();
        let targets = self.dialed(&settings, true);
        let guard = self.sync_guard().await;
        let attempts = stream::iter(targets)
            .map(|(peer, contact)| {
                let node = self.clone();
                let service = service.clone();
                let guard = &guard;
                async move {
                    if service.live.registered(peer)
                        || !node
                            .retries
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get(&peer)
                            .is_none_or(|retry| {
                                !retry.short
                                    && retry.link_retry.ready()
                                    && (retry.link || retry.retry.ready())
                            })
                    {
                        return;
                    }
                    let _opening = node.opening(&service, peer);
                    let mut attempt = node.observations.begin(
                        peer.to_hex(),
                        crate::AttemptOperation::OpenLink,
                        crate::AttemptStage::Dial,
                    );
                    let result = node
                        .dial_link(
                            &service,
                            &*service.transport,
                            DialTarget::Known(peer, &contact),
                            guard,
                            &mut attempt,
                        )
                        .await;
                    let failure = result
                        .as_ref()
                        .err()
                        .map(|error| crate::status::failure(error, &attempt.current_stage()));
                    attempt.finish(failure);
                    if let Err(error) = result {
                        {
                            let settings = node.settings.lock().await;
                            if settings.peer_removed(&peer) || !settings.peers.contains_key(&peer) {
                                return;
                            }
                            let mut retries =
                                node.retries.lock().unwrap_or_else(PoisonError::into_inner);
                            let state =
                                retries.entry(peer).or_insert_with(|| node.peer_retry(peer));
                            if service.live.registered(peer) {
                                return;
                            }
                            state.link = true;
                            state.link_retry.failed();
                        }
                        let _ = node.absorb_revocations(Some(&error)).await;
                        if node.learned.load(Ordering::SeqCst) {
                            node.wake_sync();
                        }
                        node.activity.record_changed(
                            crate::activity::ActivityKind::LinkAttemptFailed {
                                peer: (peer).to_owned(),
                                error: (error.to_string()).to_owned(),
                            },
                        );
                    }
                }
            })
            .buffer_unordered(4);
        tokio::pin!(attempts);
        while attempts.next().await.is_some() {}
    }
    pub(super) async fn dial_link(
        self: &Arc<Self>,
        service: &Arc<Link>,
        transport: &dyn Transport,
        target: DialTarget<'_>,
        guard: &SyncGuard,
        attempt: &mut crate::status::Attempt,
    ) -> Result<(), Failure> {
        let mut sent = BTreeSet::new();
        loop {
            let mut active = service.live.admissions.subscribe().await;
            let current = self.settings.lock().await.clone();
            let (id, contact) = guard.check(self, target, &current)?;
            if *service.stage.borrow() != Stage::Open
                || self
                    .current()
                    .is_none_or(|current| !Arc::ptr_eq(&current, service))
            {
                return Err(Box::new(guard.stop(id)));
            }
            let addresses = contact.addresses(transport);
            let stream = tokio::select! {
                biased;
                _ = active.changed() => return Err(Box::new(guard.stop(id))),
                result = guard.open_session(transport, &addresses, self.domain().scope) => result.map_err(ServiceError::dial_failed)?,
            };
            let settings = self.settings.lock().await.clone();
            if active.has_changed().unwrap_or(true) {
                return Err(Box::new(guard.stop(id)));
            }
            drop(active);
            guard.check(self, target, &settings)?;
            attempt.stage(crate::AttemptStage::Admission);
            let result = self
                .admit_link(service.clone(), stream, Some(id), settings, None)
                .await;
            let Some(rocky_secure::Error::Application(cause)) = result
                .as_ref()
                .err()
                .and_then(|error| error.downcast_ref::<rocky_secure::Error>())
            else {
                return result;
            };
            let Some(progress) = cause.downcast_ref::<link::HistoryAdvanced>() else {
                return result;
            };
            if progress.received == 0 && !progress.first_sent.is_some_and(|id| sent.insert(id)) {
                return Err("peer did not retain the tip history it acknowledged".into());
            }
            attempt.stage(crate::AttemptStage::Dial);
        }
    }

    pub(super) async fn admit_link(
        self: &Arc<Self>,
        service: Arc<Link>,
        stream: Stream,
        expected: Option<PeerId>,
        settings: Shared<Settings>,
        handshake_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<(), Failure> {
        self.admit_stream(
            service,
            stream,
            expected,
            settings,
            handshake_permit,
            &mut link::AdmissionPhase::default(),
        )
        .await
    }

    pub(super) async fn admit_stream(
        self: &Arc<Self>,
        service: Arc<Link>,
        mut stream: Stream,
        expected: Option<PeerId>,
        settings: Shared<Settings>,
        handshake_permit: Option<tokio::sync::OwnedSemaphorePermit>,
        phase: &mut link::AdmissionPhase,
    ) -> Result<(), Failure> {
        let active = service.live.admissions.subscribe().await;
        if !self.online.load(Ordering::SeqCst) || *service.stage.borrow() != Stage::Open {
            return Err("live links are disabled".into());
        }
        if let Some(statement) = self.revocation_notice.revoked(&settings).await? {
            return Err(Box::new(crate::enrollment::Revoked(statement)));
        }
        settings.require_current()?;
        let pass = self.passes_started.load(Ordering::SeqCst);
        let public_tips = self.replica.observe_public_tip_inserts().await;
        let mut next_pass = if expected.is_none() && self.sync_mode() == crate::SyncMode::Live {
            Some(NextPass::observe(self, &public_tips).await)
        } else {
            None
        };
        let mut authority = self.replica.observe_authority().await;
        let revocations_before = match expected {
            Some(peer)
                if self
                    .settings
                    .lock()
                    .await
                    .unresolved_contact(peer)
                    .is_some() =>
            {
                Some(self.replica.revocation_digest().await?)
            }
            _ => None,
        };
        let local = PrivateKey::from_bytes(&self.vault.get("node")?);
        let own = local.public_key();
        let lanes = stream.take_lanes();
        let undecided = admission::Admission::new(active.clone());
        let stream = admission::Stream::new(stream, undecided.clone());
        #[cfg(test)]
        let budget = service
            .live
            .handshake_bytes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unwrap_or(rocky_secure::MAX_SECURE_BYTES);
        #[cfg(not(test))]
        let budget = rocky_secure::MAX_SECURE_BYTES;
        let opened = if expected.is_none() {
            Box::pin(link::Link::accept(
                stream,
                &self.replica,
                local,
                settings.credentials.clone(),
                budget,
                phase,
            ))
            .await
        } else {
            #[cfg(test)]
            let opening = link::Link::open_with_budget(
                stream,
                &self.replica,
                local,
                settings.credentials.clone(),
                expected,
                budget,
            );
            #[cfg(not(test))]
            let opening = link::Link::open(
                stream,
                &self.replica,
                local,
                settings.credentials.clone(),
                expected,
            );
            Box::pin(opening).await
        };
        let already_linked = || expected.is_some_and(|peer| service.live.peer(peer).is_some());
        let admitted = match opened {
            Err(rocky_secure::Error::Application(cause)) if cause.is::<link::HistoryAdvanced>() => {
                self.absorb_revocations(None).await?;
                drop((active, undecided));
                if authority.has_changed()? {
                    return Err(Box::new(sync::Learned));
                }
                #[cfg(test)]
                if expected.is_some() {
                    let gate = service
                        .live
                        .redial_gate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .take();
                    if let Some((entered, resume)) = gate {
                        let _ = entered.send(());
                        resume.await?;
                    }
                }
                return match expected {
                    None => Ok(()),
                    Some(_) => Err(Box::new(rocky_secure::Error::Application(cause))),
                };
            }
            Err(_) if already_linked() => return Ok(()),
            Err(error) => return Err(admission_failure(error)),
            Ok(admitted) => admitted,
        };
        let accepting = expected
            .is_none()
            .then(|| service.live.accepting(admitted.peer));
        self.observe_peer_clock(admitted.peer, admitted.clock_offset);
        if !self.online.load(Ordering::SeqCst)
            || *service.stage.borrow() != Stage::Open
            || authority.has_changed()?
        {
            admitted.refuse(CloseReason::Authority).await;
            return Err(authority_changed());
        }
        authority.borrow_and_update();
        self.absorb_revocations(None).await?;
        if authority.has_changed()? {
            admitted.refuse(CloseReason::Authority).await;
            return Err(authority_changed());
        }
        drop(handshake_permit);
        let permit = if expected.is_none() {
            match service.live_budget.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    service.refused.fetch_add(1, Ordering::Relaxed);
                    admitted.refuse(CloseReason::Busy).await;
                    return Err("live link budget is busy".into());
                }
            }
        } else {
            None
        };
        if let Some(next) = &mut next_pass {
            next.before_greeting(self, admitted.peer);
        }
        let greeting = self.greeting(&admitted).await?;
        let (mut opened, theirs) = match admitted.ready(&self.replica, &greeting).await {
            Err(_) if already_linked() => return Ok(()),
            Err(error) => return Err(admission_failure(error)),
            Ok(ready) => ready,
        };
        opened.attach_lanes(lanes)?;
        let persistent = greeting.persistent && theirs.persistent;
        let admission = sync::Admission {
            pass,
            comparison: std::mem::take(&mut opened.comparison),
            deliveries: theirs.deliveries,
            held_changes: greeting.held_changes || theirs.held_changes,
            discovery_differs: greeting.discovery.is_none()
                || greeting.discovery != theirs.discovery,
            revocations_before,
        };
        let peer = opened.peer;
        let dialed = expected.is_some();
        let preferred = own < peer;
        let id = service.live.next.fetch_add(1, Ordering::Relaxed);
        let close = watch::channel(None).0;
        let released = watch::channel(false).0;
        let changed = watch::channel(None).0;
        let mut tokens = BTreeMap::new();
        let mut cursors = BTreeMap::new();
        for (scope, state) in std::mem::take(&mut opened.local_states) {
            let reading = ScopeReading::from_handshake(&service.live, scope, state).await?;
            tokens.insert(scope, reading.token());
            cursors.insert(scope, reading.into_frontier());
        }
        let peer_tokens: BTreeMap<_, _> = opened
            .states
            .iter()
            .map(|(scope, token)| (*scope, ScopeToken::from_handshake(*token)))
            .collect();
        let initial: Vec<_> = tokens
            .iter()
            .filter(|(scope, token)| peer_tokens.get(scope) != Some(token))
            .map(|(scope, _)| *scope)
            .take(link::SIGNAL_SCOPES)
            .collect();
        let differs = !initial.is_empty()
            || !admission.comparison.agrees()
            || admission.deliveries
            || admission.held_changes
            || greeting.discovery != theirs.discovery;
        let covered = persistent
            && admission.comparison.complete()
            && initial.len() <= 1
            && !admission.deliveries
            && !admission.held_changes
            && !admission.discovery_differs;
        let peer_at_open = match initial.as_slice() {
            [scope] if covered => peer_tokens.get(scope).map(|token| (*scope, *token)),
            _ => None,
        };
        if !initial.is_empty() && !covered {
            changed.send_replace(Some(ChangeHint {
                scopes: initial,
                control: false,
            }));
        }
        self.learn_handed_contacts(peer, theirs.contacts).await?;
        let hears_reports =
            theirs.collects_health && self.hears_collector(peer, &opened.credentials).await;
        let we_close_this_link_soon = dialed && !persistent;
        let reports = match hears_reports {
            true if we_close_this_link_soon => liveness::HealthReports::AtTheEnd,
            true => liveness::HealthReports::AtOnce,
            false => liveness::HealthReports::Unwanted,
        };
        let refused = {
            self.replica.flush().await?;
            let mut admission_excludes_revocation_receipt = self.settings.lock().await;
            if let Some(statement) = self
                .revocation_notice
                .revoked(&admission_excludes_revocation_receipt)
                .await?
            {
                return Err(Box::new(crate::enrollment::Revoked(statement)));
            }
            if dialed && admission_excludes_revocation_receipt.peer_removed(&peer) {
                return Err(refused("the contact was removed during link admission"));
            }
            if dialed {
                admission_excludes_revocation_receipt.bind_saved_contact(peer);
            }
            let mut reached = self.reached()?;
            let mut retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
            let mut entries = service
                .live
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let existing_link_wins = entries.get(&peer).is_some_and(|old| {
                let crossed_dial = old.dialed != dialed;
                let restarted_peer_relinks = persistent;
                let old_direction_kept = match crossed_dial {
                    true => old.dialed == preferred,
                    false => !restarted_peer_relinks,
                };
                old_direction_kept && (old.usable() || old.draining_short())
            });
            undecided.decided();
            let mode = self.sync_mode();
            if mode == crate::SyncMode::Off {
                Some(CloseReason::NetworkingDisabled)
            } else if *service.stage.borrow() != Stage::Open {
                Some(CloseReason::Detached)
            } else if active.has_changed().unwrap_or(true) {
                Some(CloseReason::NetworkingDisabled)
            } else if persistent && mode != crate::SyncMode::Live {
                Some(CloseReason::WorkerDisabled)
            } else if authority.has_changed()? {
                Some(CloseReason::Authority)
            } else if existing_link_wins {
                Some(CloseReason::Duplicate)
            } else {
                let opened_at = now()?;
                let state = retries.entry(peer).or_insert_with(|| self.peer_retry(peer));
                if persistent || dialed {
                    state.request_comparison();
                    state.differs |= differs;
                }
                let next_pass = next_pass
                    .filter(|_| {
                        covered
                            && !entries.contains_key(&peer)
                            && self.passes_started.load(Ordering::SeqCst) == pass
                    })
                    .and_then(|next| next.schedule(state));
                let resume = state.retry.deadline().is_some()
                    && (state.retry.needs_exchange()
                        || !matches!(state.pending, RepairWork::Compare));
                if resume || (!persistent && !dialed) {
                    state.generation = state.generation.wrapping_add(1);
                }
                state.link = false;
                state.short = !persistent;
                state.link_retry.wake();
                state.retry.wake();
                if let Some(last) = reached.get_mut(&peer) {
                    last.error = None;
                }
                if let Some(old) = entries.insert(
                    peer,
                    Entry {
                        opened_at,
                        id,
                        dialed,
                        persistent,
                        shorts: 0,
                        receiving: 0,
                        publishing: false,
                        republish: false,
                        mailbox_pending: persistent,
                        cursor_generation: 0,
                        publication_view: opened.publication_view.clone(),
                        examined: None,
                        control_generation: None,
                        admission: Some(admission),
                        next_pass,
                        peer_at_open,
                        handle: opened.channels.handle.clone(),
                        authority: authority.clone(),
                        close: close.clone(),
                        released: released.clone(),
                        changed: changed.clone(),
                        public_tips,
                        tokens,
                        cursors,
                    },
                ) {
                    old.close.send_replace(Some(CloseReason::Duplicate));
                    self.activity
                        .record(crate::activity::ActivityKind::LinkClosed {
                            peer: (peer).to_owned(),
                            reason: ("duplicate").to_owned(),
                            error: None,
                        });
                }
                if persistent || dialed {
                    self.link_events.send_replace(());
                    if resume {
                        self.wake_sync();
                    }
                }
                None
            }
        };
        drop((accepting, active));
        if let Some(reason) = refused {
            let _ = rocky_platform::time::timeout(liveness::CLOSE, async {
                let _ = opened
                    .writer
                    .send(Frame::new(opened.direction, Message::Close { reason }))
                    .await;
                opened.writer.finish().await
            })
            .await;
            return match reason {
                CloseReason::Authority => Err(authority_changed()),
                _ => Ok(()),
            };
        }
        self.mark_met(peer);
        service.live.events.send_replace(());
        self.activity
            .record(crate::activity::ActivityKind::LinkOpened {
                peer: (peer).to_owned(),
                reason: (if dialed { "dialed" } else { "accepted" }).to_owned(),
            });
        self.link_status_changed();
        let node = self.clone();
        let closing = close.clone();
        let mut asked_to_close = close.subscribe();
        let released_rx = released.subscribe();
        let changed_tx = changed.clone();
        let running = self.signed(async move {
            let started = rocky_platform::time::Instant::now();
            let _permit = permit;
            let result = node
                .run_link(
                    &service,
                    opened,
                    liveness::Signals {
                        closing,
                        released: released_rx,
                        changed: changed_tx,
                        authority,
                    },
                    reports,
                )
                .await;
            node.link_ended(peer);
            if matches!(result, Ok(CloseReason::Duplicate)) {
                let mut stage = service.stage.subscribe();
                tokio::select! {
                    _ = stage.wait_for(|stage| *stage != Stage::Open) => {}
                    _ = asked_to_close.wait_for(Option::is_some) => {}
                    () = service.live.replacement_settled(peer) => {}
                }
            }
            let still_open = *service.stage.borrow() == Stage::Open;
            let authority_close = matches!(result, Ok(CloseReason::Authority));
            let redial_authority = authority_close
                && still_open
                && (persistent || dialed)
                && node.sync_mode() == crate::SyncMode::Live;
            let redial_closed = still_open
                && result.is_ok()
                && !authority_close
                && persistent
                && dialed
                && node.sync_mode() == crate::SyncMode::Live;
            let failed = still_open && result.is_err();
            let removed = {
                let mut reached = node.reached();
                let mut retries = node.retries.lock().unwrap_or_else(PoisonError::into_inner);
                let mut entries = service
                    .live
                    .entries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if entries.get(&peer).is_some_and(|entry| entry.id == id) {
                    if redial_authority {
                        if let Some(state) = retries.get_mut(&peer) {
                            state.redial_after_authority_change(started.elapsed());
                        }
                    } else if redial_closed || failed {
                        let state = retries.entry(peer).or_insert_with(|| node.peer_retry(peer));
                        state.generation = state.generation.wrapping_add(1);
                        state.link_retry.survived(started.elapsed());
                        if failed {
                            state.retry.survived(started.elapsed());
                        }
                        state.link = persistent;
                        if persistent {
                            state
                                .link_retry
                                .failed_for(crate::scheduling::RetryCause::LinkEnded);
                            if state.pending.pending() {
                                state.retry.wait_at_least_as_long_as(&state.link_retry);
                            }
                        } else {
                            state.repair_all();
                            state
                                .retry
                                .failed_for(crate::scheduling::RetryCause::Repair);
                        }
                    }
                    if let Err(error) = &result
                        && still_open
                        && let Ok(reached) = &mut reached
                    {
                        let last = reached.entry(peer).or_insert_with(|| Reached {
                            at: now().unwrap_or_default(),
                            error: None,
                            refused: vec![],
                            waiting: vec![],
                            held: vec![],
                        });
                        last.error = Some(error.to_string());
                    }
                    entries.remove(&peer);
                    true
                } else {
                    false
                }
            };
            if removed {
                service.live.events.send_replace(());
                node.activity
                    .record(crate::activity::ActivityKind::LinkClosed {
                        peer: (peer).to_owned(),
                        reason: result
                            .as_ref()
                            .map_or("error", |reason| liveness::close_reason(*reason))
                            .to_owned(),
                        error: result.as_ref().err().map(ToString::to_string),
                    });
                node.link_status_changed();
                node.topics_changed();
                if result.is_ok() && !persistent && !dialed && node.automatic.load(Ordering::SeqCst)
                {
                    node.link_pending(peer);
                }
                if redial_authority || redial_closed || failed {
                    node.link_events.send_replace(());
                }
            }
        });
        self.background.spawn("live_link", running);
        Ok(())
    }
    fn signal_public_tips(&self, service: &Link, peer: PublicKey, id: u64) {
        let mut entries = service
            .live
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get_mut(&peer).filter(|entry| entry.id == id) else {
            return;
        };
        if !entry.public_tips.borrow_and_update().has_changed() {
            return;
        }
        if entry.cursors.is_empty() {
            drop(entries);
            self.link_pending(peer);
            return;
        }
        entry.changed.send_modify(|pending| {
            let hint = pending.get_or_insert_with(|| ChangeHint {
                scopes: entry
                    .cursors
                    .keys()
                    .take(link::SIGNAL_SCOPES)
                    .copied()
                    .collect(),
                control: true,
            });
            hint.control = true;
        });
        #[cfg(test)]
        service.live.control_hints.fetch_add(1, Ordering::SeqCst);
    }
    pub(super) async fn signal_link(
        &self,
        service: &Link,
        peer: PublicKey,
        id: u64,
    ) -> Result<(), Failure> {
        #[cfg(test)]
        drop(service.live.publishing.lock().await);
        let Some((generation, view, examined)) = service
            .live
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .filter(|entry| entry.id == id && entry.receiving == 0)
            .map(|entry| {
                (
                    entry.cursor_generation,
                    entry.publication_view.clone(),
                    entry.examined,
                )
            })
        else {
            return Ok(());
        };
        let before = view.read(&self.replica).await;
        if let Some((last, current)) = examined.zip(before)
            && last.same_inputs(current)
        {
            self.replica.flush().await?;
            if view.read(&self.replica).await == before
                && service
                    .live
                    .entries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&peer)
                    .is_some_and(|entry| {
                        entry.id == id
                            && entry.receiving == 0
                            && entry.cursor_generation == generation
                    })
            {
                return Ok(());
            }
        }
        let Some((cursor_generation, handle, old, cursors, peer_at_open)) = service
            .live
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .filter(|entry| entry.id == id && entry.receiving == 0)
            .map(|entry| {
                (
                    entry.cursor_generation,
                    entry.handle.clone(),
                    entry.tokens.clone(),
                    entry.cursors.clone(),
                    entry.peer_at_open,
                )
            })
        else {
            return Ok(());
        };
        let mut tokens = old.clone();
        let mut next = cursors.clone();
        let mut scopes = BTreeSet::new();
        let mut control = false;
        let mut changed = Vec::new();
        for scope in cursors.keys() {
            #[cfg(test)]
            SIGNAL_READS.update(|count| count + 1);
            let token =
                if let Some((_, remote)) = peer_at_open.filter(|(target, _)| target == scope) {
                    let state = link::scope_state(&self.replica, *scope).await?;
                    let current = ScopeToken::from_handshake(state.token);
                    if current == remote && state.settled() {
                        next.insert(*scope, state.frontier);
                        tokens.insert(*scope, current);
                        continue;
                    }
                    current
                } else {
                    ScopeToken::read(self, *scope).await?
                };
            if old.get(scope) != Some(&token) {
                changed.push(*scope);
                tokens.insert(*scope, token);
            }
        }
        if !changed.is_empty() {
            let selected: Vec<_> = next
                .values()
                .filter(|cursor| {
                    cursors.len() <= link::SIGNAL_SCOPES || changed.contains(&cursor.scope)
                })
                .cloned()
                .collect();
            let outcome = match handle.publish_committed(&self.replica, &selected).await {
                Ok(outcome) => outcome,
                Err(error) => {
                    self.link_pending_scopes(peer, &changed);
                    return Err(error.into());
                }
            };
            match outcome {
                rocky_secure::network::PublicationOutcome::Published(receipt) => {
                    for frontier in &receipt.frontiers {
                        match next.get_mut(&frontier.scope) {
                            Some(cursor) => acknowledge(cursor, frontier),
                            None => {
                                next.insert(frontier.scope, frontier.clone());
                            }
                        }
                    }
                    if receipt.repair_all {
                        control = true;
                        self.link_pending(peer);
                    }
                    tracing::debug!(?peer, reasons = ?receipt.reasons, repair_all = receipt.repair_all, "publication receipt");
                    scopes.extend(receipt.repair);
                    for scope in changed {
                        let metadata_only = next.get(&scope) == cursors.get(&scope);
                        if metadata_only {
                            control = true;
                            scopes.insert(scope);
                        }
                    }
                }
                rocky_secure::network::PublicationOutcome::Repair {
                    scopes: failed,
                    reason,
                } => {
                    tracing::debug!(?peer, %reason, "publication preflight requires repair");
                    for scope in failed {
                        let frontier = self.replica.frontier(scope).await?;
                        if next.get(&scope) != Some(&frontier) {
                            let reading = ScopeReading::racing_commit_stays_in_repair(
                                self,
                                &service.live,
                                ScopeReadSite::FailedPushRepair,
                                scope,
                                frontier,
                            )
                            .await?;
                            tokens.insert(scope, reading.token());
                            next.insert(scope, reading.into_frontier());
                            scopes.insert(scope);
                        } else if changed.contains(&scope) {
                            scopes.insert(scope);
                        }
                    }
                }
            }
        }
        self.replica.flush().await?;
        let examined = if generation == cursor_generation
            && scopes.is_empty()
            && before.is_some()
            && view.read(&self.replica).await == before
        {
            before
        } else {
            None
        };
        let mut entries = service
            .live
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get_mut(&peer).filter(|entry| {
            entry.id == id && entry.receiving == 0 && entry.cursor_generation == cursor_generation
        }) else {
            return Ok::<_, Failure>(());
        };
        if let Some((scope, _)) = entry.peer_at_open
            && old.get(&scope) != tokens.get(&scope)
        {
            entry.peer_at_open = None;
        }
        entry.examined = examined;
        entry.tokens = tokens;
        entry.cursors = next;
        entry.cursor_generation = entry.cursor_generation.wrapping_add(1);
        if !scopes.is_empty() {
            if let Some(pending) = entry.changed.borrow().as_ref() {
                scopes.extend(&pending.scopes);
                control |= pending.control;
            }
            control |= scopes.len() > link::SIGNAL_SCOPES;
            let unsent = scopes.iter().skip(link::SIGNAL_SCOPES);
            for scope in unsent {
                if let Some(old_token) = old.get(scope) {
                    entry.tokens.insert(*scope, *old_token);
                }
            }
            #[cfg(test)]
            if control {
                service.live.control_hints.fetch_add(1, Ordering::SeqCst);
            }
            entry.changed.send_replace(Some(ChangeHint {
                scopes: scopes.into_iter().take(link::SIGNAL_SCOPES).collect(),
                control,
            }));
        }
        Ok::<_, Failure>(())
    }
    async fn received_publication(
        &self,
        service: &Link,
        peer: PublicKey,
        id: Option<u64>,
        receipt: &rocky_secure::network::PublicationReceipt,
    ) -> Result<(), Failure> {
        for shared in &receipt.frontiers {
            let scope = shared.scope;
            let token = ScopeToken::read(self, scope).await?;
            let reading = ScopeReading::racing_commit_stays_dirty(
                self,
                &service.live,
                ScopeReadSite::Receipt,
                scope,
                token,
            )
            .await?;
            let mut entries = service
                .live
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = entries.get_mut(&peer).filter(|e| Some(e.id) == id) else {
                return Ok(());
            };
            let Some(cursor) = entry.cursors.get_mut(&scope) else {
                continue;
            };
            acknowledge(cursor, shared);
            entry.examined = None;
            entry.peer_at_open = None;
            entry.cursor_generation = entry.cursor_generation.wrapping_add(1);
            if cursor == reading.frontier() {
                entry.tokens.insert(scope, reading.token());
            }
        }
        Ok(())
    }
    pub(in crate::node) async fn signal_token(
        &self,
        scopes: &[ResourceScope],
    ) -> Result<[u8; 32], Failure> {
        let mut state = Vec::new();
        for scope in scopes {
            state.push((*scope, link::scope_token(&self.replica, *scope).await?));
        }
        self.replica.flush().await?;
        Ok(commitment(
            "rocky.link-batch.v1",
            &serde_json::to_vec(&state)?,
        ))
    }
    fn link_pending_scopes(&self, peer: PublicKey, scopes: &[ResourceScope]) {
        let mut retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
        let state = retries.entry(peer).or_insert_with(|| self.peer_retry(peer));
        state.repair_scopes(scopes);
        state.differs = true;
        drop(retries);
        self.link_events.send_replace(());
    }
    fn link_pending(&self, peer: PublicKey) {
        let mut retries = self.retries.lock().unwrap_or_else(PoisonError::into_inner);
        let state = retries.entry(peer).or_insert_with(|| self.peer_retry(peer));
        state.repair_all();
        state.differs = true;
        drop(retries);
        self.link_events.send_replace(());
    }
}

fn authority_changed() -> Failure {
    Box::new(rocky_secure::Error::Application(Box::new(
        link::AuthorityChanged,
    )))
}
fn admission_failure(error: rocky_secure::Error) -> Failure {
    match error {
        rocky_secure::Error::Io(io) => match NotAccepted::cause(io) {
            Ok(cause) => ServiceError::dial_failed(cause),
            Err(io) => Box::new(rocky_secure::Error::Io(io)),
        },
        error => Box::new(error),
    }
}

fn acknowledge(
    cursor: &mut rocky_secure::ScopeFrontier,
    acknowledged: &rocky_secure::ScopeFrontier,
) {
    for log in &acknowledged.logs {
        if let Some(held) = cursor.logs.iter_mut().find(|h| h.author == log.author) {
            held.held = held.held.max(log.held);
            held.applied = held.applied.max(log.applied);
        } else {
            cursor.logs.push(*log);
        }
    }
    cursor.logs.sort_by_key(|l| l.author);
}

#[cfg(test)]
pub(super) fn control_probe(
    near: link::Link,
    far: link::Link,
) -> (
    std::sync::mpsc::Receiver<Result<(), Failure>>,
    rocky_platform::task::JoinHandle<()>,
) {
    let (near_direction, far_direction) = (near.direction, far.direction);
    let mut near = io::Io::start(near, None);
    let mut far = io::Io::start(far, None);
    let (done, answer) = std::sync::mpsc::sync_channel(1);
    let task = rocky_platform::task::spawn(async move {
        let result: Result<(), Failure> = async {
            near.send(Frame::new(
                near_direction,
                Message::Close {
                    reason: CloseReason::Duplicate,
                },
            ))
            .await?;
            let _ = far.receive().await?;
            far.send(Frame::new(
                far_direction,
                Message::Close {
                    reason: CloseReason::Duplicate,
                },
            ))
            .await?;
            let _ = near.receive().await?;
            Ok(())
        }
        .await;
        let _ = done.send(result);
    });
    (answer, task)
}

#[cfg(test)]
async fn next_close(io: &mut io::Io) -> Result<CloseReason, Failure> {
    match io.receive().await? {
        io::Incoming::Closed(reason)
        | io::Incoming::Signal(Frame {
            message: Message::Close { reason },
            ..
        }) => Ok(reason),
        _ => Err("the link did not close first".into()),
    }
}
#[cfg(test)]
pub(super) async fn close_of_our_own(link: link::Link) -> Result<CloseReason, Failure> {
    let authority = watch::channel(0).0;
    let stage = watch::channel(Stage::Open).0;
    let close = watch::channel(Some(CloseReason::Detached)).0;
    let cancellation = io::Cancellation {
        authority: authority.subscribe(),
        stage: stage.subscribe(),
        close: close.subscribe(),
    };
    next_close(&mut io::Io::start(link, Some(cancellation))).await
}
#[cfg(test)]
pub(super) async fn close_after_a_failed_write(link: link::Link) -> Result<CloseReason, Failure> {
    let too_late = Frame::new(
        link.direction,
        Message::Close {
            reason: CloseReason::Duplicate,
        },
    );
    let mut io = io::Io::start(link, None);
    if io.send(too_late).await.is_ok() {
        return Err("the peer still reads".into());
    }
    next_close(&mut io).await
}
#[cfg(test)]
pub(super) async fn close_by_the_peer(link: link::Link) -> Result<CloseReason, Failure> {
    next_close(&mut io::Io::start(link, None)).await
}
