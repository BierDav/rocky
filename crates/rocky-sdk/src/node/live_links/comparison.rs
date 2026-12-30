use super::*;

pub(super) struct NextPass {
    frames: watch::Receiver<()>,
    revision: watch::Receiver<u64>,
    public_tips: watch::Receiver<()>,
    imports: watch::Receiver<u64>,
    control: watch::Receiver<u64>,
    requests: watch::Receiver<u64>,
    generation: u64,
    work: u64,
}

impl NextPass {
    pub(super) async fn observe(node: &Node, public_tips: &watch::Receiver<()>) -> Self {
        let mut revision = node.replica.observe_revision();
        revision.borrow_and_update();
        Self {
            frames: node.replica.observe_frames().await,
            revision,
            public_tips: public_tips.clone(),
            imports: node.replica.observe_imports().await,
            control: node.sync_control.subscribe(),
            requests: node.sync_events.subscribe(),
            generation: 0,
            work: 0,
        }
    }

    pub(super) fn before_greeting(&mut self, node: &Node, peer: PublicKey) {
        let retries = node.retries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = retries.get(&peer) {
            self.generation = state.generation;
            self.work = state.work_generation;
        }
    }

    fn only_comparison(state: &PeerRetry) -> bool {
        matches!(state.pending, RepairWork::Compare)
            && !state.retry.failing()
            && !state.link_retry.failing()
            && state.retry.deadline().is_none()
            && state.link_retry.deadline().is_none()
    }

    pub(super) fn schedule(mut self, state: &PeerRetry) -> Option<Self> {
        self.work = self.work.wrapping_add(1);
        (Self::only_comparison(state)
            && self.generation == state.generation
            && self.work == state.work_generation)
            .then_some(self)
    }

    fn current(&self, node: &Node, peer: PublicKey) -> bool {
        !self.requests.has_changed().unwrap_or(true)
            && !self.control.has_changed().unwrap_or(true)
            && !self.public_tips.has_changed().unwrap_or(true)
            && !self.imports.has_changed().unwrap_or(true)
            && node.sync_mode() == crate::SyncMode::Live
            && node
                .retries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&peer)
                .is_some_and(|state| {
                    Self::only_comparison(state)
                        && state.generation == self.generation
                        && state.work_generation == self.work
                })
    }
}

impl Node {
    pub(in crate::node) async fn take_admission(
        &self,
        live: &Registry,
        peer: PublicKey,
        id: Option<u64>,
        handle: &link::channels::Handle,
        automatic: bool,
    ) -> Result<Option<sync::Admission>, Failure> {
        let pass = self.passes_started.load(Ordering::SeqCst);
        let same = |entry: &Entry| {
            Some(entry.id) == id && entry.usable() && handle.same_link(&entry.handle)
        };
        let (mut admission, next) = {
            let mut entries = live.entries.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = entries.get_mut(&peer).filter(|e| same(e)) else {
                return Ok(None);
            };
            let Some(admission) = entry.admission.take() else {
                return Ok(None);
            };
            (admission, entry.next_pass.take())
        };
        if admission.pass == pass {
            return Ok(Some(admission));
        }
        let Some(next) = next else { return Ok(None) };
        if !automatic
            || admission.pass.checked_add(1) != Some(pass)
            || !next.current(self, peer)
            || next.frames.has_changed().unwrap_or(true)
            || next.revision.has_changed().unwrap_or(true)
        {
            return Ok(None);
        }
        if !admission.comparison.differing.is_empty()
            && !admission
                .comparison
                .after_peer_trade(&self.replica, handle)
                .await?
        {
            return Ok(None);
        }
        let current = self.passes_started.load(Ordering::SeqCst) == pass
            && next.current(self, peer)
            && live
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&peer)
                .is_some_and(same);
        Ok(current.then_some(admission))
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
impl Registry {
    pub(in crate::node) fn scheduled_comparison(&self, peer: PublicKey) -> bool {
        self.entries.lock().unwrap()[&peer].next_pass.is_some()
    }

    pub(in crate::node) fn has_admission(&self, peer: PublicKey) -> bool {
        self.entries.lock().unwrap()[&peer].admission.is_some()
    }
}
