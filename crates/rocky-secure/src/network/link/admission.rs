use super::*;
use crate::network::{
    Message as SessionMessage, contacts::ContactHint, holdings::HoldingProof, tips::GraphSnapshot,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::network) struct Opening {
    #[serde(with = "rocky_core::byte_arrays::one")]
    revocations: Commitment,
    graph: Option<GraphState>,
    offers: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphState {
    #[serde(with = "rocky_core::byte_arrays::one")]
    statements: Commitment,
    followed: rocky_core::TipId,
}
impl Opening {
    fn agrees_with(&self, theirs: &Self) -> bool {
        self.revocations == theirs.revocations && self.graph.is_some() && self.graph == theirs.graph
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::network) struct StateSummary {
    #[serde(with = "rocky_core::byte_arrays::one")]
    token: Commitment,
    applied: bool,
    importing: bool,
}
impl From<&ScopeState> for StateSummary {
    fn from(state: &ScopeState) -> Self {
        Self {
            token: state.token,
            applied: state.applied_all(),
            importing: state.importing,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Greeting {
    pub persistent: bool,
    pub deliveries: bool,
    pub held_changes: bool,
    pub collects_health: bool,
    pub contacts: Vec<ContactHint>,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub discovery: Option<Commitment>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Comparison {
    pub level: BTreeMap<ResourceScope, ScopeFrontier>,
    pub differing: BTreeSet<ResourceScope>,
    agreed: Option<Opening>,
    complete: bool,
    trade_tokens: Option<[Commitment; 2]>,
}
impl Comparison {
    pub fn agrees(&self) -> bool {
        self.agreed.is_some()
    }

    pub fn complete(&self) -> bool {
        self.complete
    }

    pub async fn after_peer_trade<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        handle: &channels::Handle,
    ) -> Result<bool, Error> {
        if !self.complete || self.differing.len() != 1 {
            return Ok(false);
        }
        let Some(report) = handle.first_peer_report().await else {
            return Ok(false);
        };
        let scope = report.scope;
        if !self.differing.contains(&scope) || handle.is_closed() {
            return Ok(false);
        }
        let state = scope_state(replica, scope).await?;
        if !state.settled()
            || state.frontier != report
            || !self
                .trade_tokens
                .is_some_and(|tokens| tokens.contains(&state.token))
        {
            return Ok(false);
        }
        self.differing.remove(&scope);
        self.level.insert(scope, report);
        Ok(true)
    }

    fn of(
        ours: &BTreeMap<ResourceScope, ScopeState>,
        theirs: &BTreeMap<ResourceScope, StateSummary>,
        agreed: Option<Opening>,
    ) -> Self {
        let mut comparison = Self {
            complete: agreed.is_some()
                && ours.len() <= SIGNAL_SCOPES
                && ours.keys().eq(theirs.keys())
                && ours.values().all(ScopeState::settled)
                && theirs
                    .values()
                    .all(|state| !state.importing && state.applied),
            agreed,
            ..Self::default()
        };
        for (scope, theirs) in theirs {
            let Some(ours) = ours.get(scope) else {
                continue;
            };
            if ours.importing || theirs.importing {
                continue;
            }
            if ours.token != theirs.token {
                comparison.differing.insert(*scope);
            } else if ours.applied_all() && theirs.applied {
                comparison.level.insert(*scope, ours.frontier.clone());
            }
        }
        if comparison.complete
            && comparison.differing.len() == 1
            && let Some(scope) = comparison.differing.first()
        {
            comparison.trade_tokens = Some([ours[scope].token, theirs[scope].token]);
        }
        comparison
    }
}

struct Offer {
    scopes: Vec<ResourceScope>,
    proofs: Vec<(ResourceScope, Vec<HoldingProof>)>,
    partitions: Vec<crate::replica::PartitionOffer>,
}

enum Awaited {
    Greeting(BTreeMap<ResourceScope, StateSummary>),
    States(Vec<Vec<ResourceScope>>),
}

pub struct Admitted {
    pub peer: PublicKey,
    pub clock_offset: i64,
    pub held: Vec<ResourceScope>,
    pub local_states: BTreeMap<ResourceScope, ScopeState>,
    #[cfg(test)]
    pub(crate) handshake_bytes: usize,
    #[cfg(test)]
    pub(crate) statements_sent: usize,
    session: NativeSession,
    awaited: Awaited,
    agreed: Option<Opening>,
    expires: u64,
}
impl Admitted {
    pub fn credentials(&self) -> &CredentialChain {
        &self.session.credentials
    }

    pub async fn holds_back_changes<A: RowApplication>(
        &self,
        replica: &EncryptedReplica<A>,
    ) -> Result<bool, Error> {
        if !replica.has_listed_statements().await? {
            return Ok(false);
        }
        if self.held.len() > SIGNAL_SCOPES || !self.session.follows_same_tip(replica).await {
            return Ok(true);
        }
        replica.holds_back_changes(&self.held).await
    }

    pub async fn refuse(mut self, reason: CloseReason) {
        if self
            .session
            .send(SessionMessage::Close { reason })
            .await
            .is_ok()
        {
            let _ = self.session.close().await;
        }
    }

    pub async fn ready<A: RowApplication>(
        self,
        replica: &EncryptedReplica<A>,
        greeting: &Greeting,
    ) -> Result<(Link, Greeting), Error> {
        let span = tracing::debug_span!(
            "ready",
            peer = crate::network::trace::peer(&self.peer),
            persistent = greeting.persistent,
            outcome = tracing::field::Empty,
            reason = tracing::field::Empty
        );
        let limit = match self.awaited {
            Awaited::Greeting(_) => TIMEOUT,
            Awaited::States(_) => ADMISSION_LIMIT,
        };
        let result = tracing::Instrument::instrument(
            async {
                let ready = timeout(limit, self.greet(greeting))
                    .await
                    .map_err(|_| timed_out("link ready timeout"))??;
                ready.0.record_level_scopes(replica).await?;
                Ok(ready)
            },
            span.clone(),
        )
        .await;
        crate::network::trace::outcome(&span, &result);
        result
    }

    async fn greet(self, greeting: &Greeting) -> Result<(Link, Greeting), Error> {
        let Self {
            mut session,
            awaited,
            local_states,
            held,
            agreed,
            expires,
            clock_offset,
            ..
        } = self;
        let sent = session.send_greeting(greeting).await;
        let direction = matches!(awaited, Awaited::States(_));
        let states = match awaited {
            Awaited::Greeting(states) => states,
            Awaited::States(offered) => {
                session.receive_accepted(&offered).await?;
                session.receive_states().await?
            }
        };
        let greeting = session.receive_greeting().await?;
        sent?;
        let comparison = Comparison::of(&local_states, &states, agreed);
        let channels = channels::Channels::new(&session, direction);
        if direction
            && greeting.persistent
            && comparison.trade_tokens.is_some()
            && let Some(scope) = comparison.differing.first()
        {
            channels.handle.watch_first_trade(*scope);
        }
        let SessionIo::Native(stream) = session.stream else {
            return Err(denied("link handshake requires a transport"));
        };
        let (read, write) = tokio::io::split(stream);
        let sent: BTreeMap<_, _> = local_states
            .iter()
            .map(|(scope, state)| (*scope, StateSummary::from(state)))
            .collect();
        let reports = rocky_core::commitment(
            "rocky.link-admission-reports.v1",
            &encode(&(&sent, &states))?,
        );
        let publication_view = PublicationView::new(
            session.peer,
            session.credentials.clone(),
            expires,
            local_states.keys().copied(),
            reports,
        )?;
        let link = Link {
            publication_view: std::sync::Arc::new(publication_view),
            peer: session.peer,
            channels,
            comparison,
            states: states
                .into_iter()
                .map(|(scope, state)| (scope, state.token))
                .collect(),
            local_states,
            held,
            offered: session.offered.iter().copied().collect(),
            direction,
            expires,
            clock_offset,
            credentials: session.credentials,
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
        };
        Ok((link, greeting))
    }
}

impl Link {
    async fn record_level_scopes<A: RowApplication>(
        &self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(), Error> {
        let level: Vec<_> = self.comparison.level.values().cloned().collect();
        for batch in level.chunks(SIGNAL_SCOPES) {
            replica
                .inner
                .lock(crate::replica::Class::Background)
                .await
                .record_frontiers(self.peer, &self.credentials, batch)
                .await?;
        }
        Ok(())
    }

    pub(super) async fn admit<A: RowApplication>(
        stream: impl SessionStream + 'static,
        replica: &EncryptedReplica<A>,
        (local, credentials): (PrivateKey, CredentialChain),
        expected: Option<PeerId>,
        version: u32,
        byte_budget: usize,
        phase: &mut AdmissionPhase,
    ) -> Result<Admitted, Error> {
        let side = if expected.is_some() {
            Side::Initiator
        } else {
            Side::Acceptor
        };
        let expires = credentials.expires();
        let (mut session, clock_offset) = NativeSession::handshake(
            Box::new(stream),
            replica,
            (local, credentials),
            (side, expected),
            byte_budget,
            version,
            phase,
        )
        .await?;
        let admitted = match side {
            Side::Initiator => session.open_admission(replica).await,
            Side::Acceptor => session.answer_admission(replica).await,
        };
        let peer_waits_for_the_last_message = side == Side::Acceptor || admitted.is_err();
        let told = match peer_waits_for_the_last_message {
            true => session.flush().await,
            false => Ok(()),
        };
        let (awaited, local_states, agreed) = admitted?;
        told?;
        Ok(Admitted {
            peer: session.peer,
            clock_offset,
            held: session.proved.iter().copied().collect(),
            local_states,
            #[cfg(test)]
            handshake_bytes: session.settled_bytes,
            #[cfg(test)]
            statements_sent: session.sent_counts.statements,
            expires: expires.min(session.credentials.expires()),
            session,
            awaited,
            agreed,
        })
    }
}

type LocalStates = BTreeMap<ResourceScope, ScopeState>;

impl NativeSession {
    async fn open_admission<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(Awaited, LocalStates, Option<Opening>), Error> {
        let mut scopes = self.linked_scopes(replica).await?;
        let (mut ours, graph) = self.opening(replica).await?;
        ours.offers = ours.graph.is_some() && scopes.len() <= SIGNAL_SCOPES;
        self.send(SessionMessage::Opening(ours.clone())).await?;
        let mut offered = Vec::new();
        if ours.offers {
            offered = self.send_offers(replica, &scopes, true).await?;
        }
        let theirs = self.receive_opening().await?;
        let agreed = self.settle(replica, true, (&ours, graph), &theirs).await?;
        if !(ours.offers && agreed.is_some()) {
            scopes = self.linked_scopes(replica).await?;
            offered = self.send_offers(replica, &scopes, false).await?;
        }
        self.receive_accepted(&offered).await?;
        let offers = self.receive_offers(true).await?;
        let states = self.receive_states().await?;
        self.serving = true;
        self.answer_offers(replica, offers).await?;
        let local_states = self.send_states(replica).await?;
        Ok((Awaited::Greeting(states), local_states, agreed))
    }

    async fn answer_admission<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(Awaited, LocalStates, Option<Opening>), Error> {
        self.serving = true;
        let theirs = self.receive_opening().await?;
        let (mut ours, graph) = self.opening(replica).await?;
        if ours.revocations != theirs.revocations {
            ours.graph = None;
        }
        let answers_early_offers = ours.agrees_with(&theirs);
        let early = match theirs.offers {
            true => Some(self.receive_offers(answers_early_offers).await?),
            false => None,
        };
        self.send(SessionMessage::Opening(ours.clone())).await?;
        let agreed = self.settle(replica, false, (&ours, graph), &theirs).await?;
        let offers = match early.filter(|_| answers_early_offers) {
            Some(offers) => offers,
            None => self.receive_offers(true).await?,
        };
        self.answer_offers(replica, offers).await?;
        let scopes = self.linked_scopes(replica).await?;
        let offered = self.send_offers(replica, &scopes, false).await?;
        let local_states = self.send_states(replica).await?;
        Ok((Awaited::States(offered), local_states, agreed))
    }

    async fn opening<A: RowApplication>(
        &self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(Opening, Option<GraphSnapshot>), Error> {
        let held = replica.revocations().await;
        let revocations = held.exchange_digest(now()?).map_err(credential)?;
        let known = match refuse_revoked(&held, &self.presented, &self.credentials) {
            Ok(()) => self.graph_state(replica).await.ok(),
            Err(_) => None,
        };
        let (graph, snapshot) = known.unzip();
        Ok((
            Opening {
                revocations,
                graph,
                offers: false,
            },
            snapshot,
        ))
    }

    async fn graph_state<A: RowApplication>(
        &self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(GraphState, GraphSnapshot), Error> {
        let graph = self.graph_snapshot(replica).await?;
        let state = GraphState {
            statements: graph.digest,
            followed: replica
                .allowed_followed_tip(&self.presented, &self.credentials)
                .await?,
        };
        Ok((state, graph))
    }

    async fn receive_opening(&mut self) -> Result<Opening, Error> {
        match self.answered().await? {
            SessionMessage::Opening(opening) => Ok(opening),
            _ => Err(denied("unexpected link opening")),
        }
    }

    async fn settle<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        initiator: bool,
        (ours, graph): (&Opening, Option<GraphSnapshot>),
        theirs: &Opening,
    ) -> Result<Option<Opening>, Error> {
        let equal_revocations = ours.revocations == theirs.revocations;
        if !equal_revocations {
            let presented = self.presented.clone();
            let sent = self
                .reconcile_revocations(replica, &presented, initiator)
                .await?;
            if let Some(statement) = sent {
                return Err(Error::Application(Box::new(Revoked(Box::new(statement)))));
            }
        }
        refuse_revoked(
            &replica.revocations().await,
            &self.presented,
            &self.credentials,
        )?;
        match (graph, &ours.graph, &theirs.graph) {
            (Some(graph), Some(ours), Some(theirs)) if equal_revocations => {
                let followed = match ours.statements == theirs.statements {
                    true => theirs.followed,
                    false => {
                        self.reconcile_graph(replica, Some(initiator), &graph)
                            .await?;
                        self.swap_followed(replica, initiator).await?
                    }
                };
                replica
                    .admit_followed_tip(self.peer, &self.presented, &self.credentials, followed)
                    .await?;
                if ours.statements == theirs.statements {
                    replica.knows_all_members_of(self.peer).await?;
                }
            }
            _ => self.exchange_tips(replica, initiator).await?,
        }
        #[cfg(test)]
        {
            self.settled_bytes = MAX_SECURE_BYTES - self.remaining;
        }
        Ok(ours.agrees_with(theirs).then(|| ours.clone()))
    }

    pub async fn refresh_revocations_since<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        admission: &Comparison,
    ) -> Result<(), Error> {
        let held = replica.revocations().await;
        let digest = held.exchange_digest(now()?).map_err(credential)?;
        match &admission.agreed {
            Some(agreed) if agreed.revocations == digest => Ok(()),
            _ => self.refresh_revocations(replica).await,
        }
    }

    pub async fn sync_tip_graph_since<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        admission: &Comparison,
    ) -> Result<(), Error> {
        let agreed = admission
            .agreed
            .as_ref()
            .and_then(|agreed| agreed.graph.as_ref());
        if let Some(agreed) = agreed
            && let Ok((graph, _)) = self.graph_state(replica).await
            && graph == *agreed
            && self.follows_same_tip(replica).await
        {
            return Ok(());
        }
        self.sync_tip_graph(replica).await
    }

    pub async fn changed_scopes_since<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
        admission: &Comparison,
    ) -> Result<crate::network::FrontierExchange, Error> {
        if !self.follows_same_tip(replica).await {
            return self.changed_scopes(replica, scopes).await;
        }
        let mut unsure = Vec::new();
        let mut changed = BTreeSet::new();
        for scope in scopes {
            match admission.level.get(scope) {
                Some(level) if replica.frontier(*scope).await? == *level => {
                    replica.pulled(*scope).await?;
                }
                Some(_) => {
                    changed.insert(*scope);
                }
                None if admission.differing.contains(scope) => {
                    changed.insert(*scope);
                }
                None => unsure.push(*scope),
            }
        }
        let mut exchange = match unsure.is_empty() {
            true => Default::default(),
            false => self.changed_scopes(replica, &unsure).await?,
        };
        changed.extend(exchange.changed);
        exchange.changed = scopes
            .iter()
            .copied()
            .filter(|scope| changed.contains(scope))
            .collect();
        Ok(exchange)
    }

    async fn linked_scopes<A: RowApplication>(
        &self,
        replica: &EncryptedReplica<A>,
    ) -> Result<Vec<ResourceScope>, Error> {
        let mut scopes = Vec::new();
        let mut after = None;
        loop {
            let (page, next) = replica
                .held_scopes(self.local.public_key(), &self.presented, after)
                .await?;
            scopes.extend(page);
            if next.is_none() {
                break;
            }
            after = next;
        }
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
        let templates: BTreeSet<_> = inner.partition_templates().collect();
        scopes.retain(|scope| !templates.contains(scope));
        scopes.sort();
        scopes.dedup();
        Ok(scopes)
    }

    async fn send_offers<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        scopes: &[ResourceScope],
        assuming_the_same_tip: bool,
    ) -> Result<Vec<Vec<ResourceScope>>, Error> {
        let mut offered = Vec::new();
        for batch in scopes.chunks(SIGNAL_SCOPES) {
            let allowed = match assuming_the_same_tip {
                true => {
                    replica
                        .peer_holds_on_the_same_tip(self.peer, &self.credentials, batch)
                        .await?
                }
                false => {
                    replica
                        .peer_holds(self.peer, &self.credentials, batch)
                        .await?
                }
            };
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
                offered.push(scopes.clone());
                self.send(message).await?;
            }
        }
        self.send(SessionMessage::Acknowledged).await?;
        Ok(offered)
    }

    async fn receive_offers(&mut self, keep: bool) -> Result<Vec<Offer>, Error> {
        let mut offers = Vec::new();
        loop {
            match self.answered().await? {
                SessionMessage::Acknowledged => return Ok(offers),
                SessionMessage::Holdings(HoldingMessage::Prove {
                    scopes,
                    proofs,
                    partitions,
                }) => {
                    if keep {
                        offers.push(Offer {
                            scopes,
                            proofs,
                            partitions,
                        });
                    }
                }
                _ => return Err(denied("link holding request")),
            }
        }
    }

    async fn answer_offers<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        offers: Vec<Offer>,
    ) -> Result<(), Error> {
        for Offer {
            scopes,
            proofs,
            partitions,
        } in offers
        {
            self.accept_link_proofs(replica, &scopes, &proofs, &partitions)
                .await?;
            let accepted = replica
                .admissible_scopes(self.peer, &self.credentials, &scopes, &self.proved, false)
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
        Ok(())
    }

    async fn receive_accepted(&mut self, offered: &[Vec<ResourceScope>]) -> Result<(), Error> {
        for requested in offered {
            let HoldingMessage::Proved { scopes: accepted } =
                self.reply::<HoldingMessage>().await?
            else {
                return Err(denied("link holding response"));
            };
            if accepted.iter().any(|scope| !requested.contains(scope))
                || accepted.iter().collect::<BTreeSet<_>>().len() != accepted.len()
            {
                return Err(denied("link unoffered holding"));
            }
            self.offered.extend(accepted);
        }
        Ok(())
    }

    async fn send_states<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<LocalStates, Error> {
        let mut local_states = BTreeMap::new();
        let scopes: Vec<_> = self.proved.iter().copied().collect();
        for batch in scopes.chunks(SIGNAL_SCOPES) {
            let states = scope_states(replica, batch).await?;
            let summaries = states
                .iter()
                .map(|(scope, state)| (*scope, StateSummary::from(state)))
                .collect();
            local_states.extend(states);
            self.send(SessionMessage::LinkState(summaries)).await?;
        }
        self.send(SessionMessage::Acknowledged).await?;
        Ok(local_states)
    }

    async fn receive_states(&mut self) -> Result<BTreeMap<ResourceScope, StateSummary>, Error> {
        let mut states = BTreeMap::new();
        loop {
            match self.answered().await? {
                SessionMessage::Acknowledged => {
                    if states.len() != self.offered.len() {
                        return Err(denied("incomplete link state"));
                    }
                    return Ok(states);
                }
                SessionMessage::LinkState(batch)
                    if !batch.is_empty() && batch.len() <= SIGNAL_SCOPES =>
                {
                    for (scope, state) in batch {
                        if !self.offered.contains(&scope) || states.insert(scope, state).is_some() {
                            return Err(denied("unproved link state"));
                        }
                    }
                }
                _ => return Err(denied("link state response")),
            }
        }
    }
}
