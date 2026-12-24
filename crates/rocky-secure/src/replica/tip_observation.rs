use super::*;
use rocky_core::Scope;
use rocky_credentials::{AuthorMark, PeerId, TipGraph};

#[derive(Clone, Debug)]
pub struct PeerScopeFrontier {
    pub scope: ResourceScope,
    pub logs: Vec<FrontierLog>,
}
#[derive(Clone, Debug)]
pub struct TipDevice {
    pub node: PeerId,
    pub tip: Option<TipId>,
    pub frontiers: Vec<PeerScopeFrontier>,
}
#[derive(Clone, Debug)]
pub struct TipObservation {
    pub bookmark: Option<String>,
    pub tip: TipId,
    pub operations_since_seal: u64,
    pub devices: Vec<TipDevice>,
}
#[derive(Clone, Debug)]
pub struct TipNodeObservation {
    pub node: PeerId,
    pub followed_tip: Option<TipId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EarlierEpochWrites {
    Covered,
    Unsealed,
    Unbased,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealContents {
    pub advances: Vec<AuthorMark>,
    pub abandoned: Vec<AuthorMark>,
}

impl SealContents {
    const MARKS_BEFORE_ABANDONED_ONES_WAIT_FOR_THE_NEXT_SEAL: usize = 2048;

    fn within_a_signed_seal(advances: Vec<AuthorMark>, mut abandoned: Vec<AuthorMark>) -> Self {
        abandoned.truncate(
            Self::MARKS_BEFORE_ABANDONED_ONES_WAIT_FOR_THE_NEXT_SEAL.saturating_sub(advances.len()),
        );
        Self {
            advances,
            abandoned,
        }
    }
}

struct SealCut {
    tip: TipId,
    inherited: BTreeMap<WriterId, u64>,
    frontier: Vec<AuthorMark>,
    abandoned: Vec<AuthorMark>,
}

struct SeenAuthors {
    marks: BTreeMap<WriterId, u64>,
    chains: BTreeMap<(WriterId, rocky_core::Commitment), SeenChain>,
}

#[derive(Default)]
struct SeenChain {
    visible: Option<u64>,
    hidden: Option<u64>,
}

impl SeenAuthors {
    fn after(inherited: &BTreeMap<WriterId, u64>) -> Self {
        Self {
            marks: inherited.clone(),
            chains: BTreeMap::new(),
        }
    }
}

impl SeenChain {
    fn last_left_out(&self, covered: Option<&u64>) -> Option<u64> {
        let visible = self.visible.filter(|last| Some(last) > covered);
        visible.max(self.hidden)
    }
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn domain_headers(
        &self,
        scope: Scope,
    ) -> Result<Vec<headers::ScannedHeader>, Error> {
        self.domain_headers_from(scope, true).await
    }
    async fn domain_headers_from(
        &self,
        scope: Scope,
        pending: bool,
    ) -> Result<Vec<headers::ScannedHeader>, Error> {
        let mut headers = Vec::new();
        for row in rows(
            &self.conn,
            if pending {
                "SELECT header FROM secure_operations UNION ALL SELECT header FROM secure_voids"
            } else {
                "SELECT header FROM secure_operations WHERE status<>'pending' UNION ALL SELECT header FROM secure_voids"
            },
        )
        .await?
        {
            #[cfg(any(test, feature = "qualification"))]
            self.flusher
                .measurements
                .work(lock::WorkUnit::DomainHeader, 1);
            let [SqlValue::Blob(bytes)] = row.as_slice() else {
                return Err(Error::Corrupt("tip observation header".into()));
            };
            let header: p2panda_core::Header<Extensions> = decode(bytes)?;
            if header.extensions.scope.domain == scope {
                headers.push(headers::ScannedHeader::new(header));
            }
        }
        Ok(headers)
    }
    fn visible_header(
        &self,
        graph: &TipGraph,
        header: &headers::ScannedHeader,
    ) -> Result<bool, Error> {
        let author = header.author.ok_or_else(|| denied("node author missing"))?;
        self.visible_frame(
            graph,
            header.tip,
            author,
            header.author_sequence,
            self.workspace.tip,
        )
    }
    pub(crate) async fn seal_frontier(
        &self,
        scope: Scope,
        close: bool,
    ) -> Result<Vec<AuthorMark>, Error> {
        Ok(self.seal_cut(scope, close).await?.frontier)
    }
    async fn seal_cut(&self, scope: Scope, close: bool) -> Result<SealCut, Error> {
        if close {
            self.refuse_pruned_close(scope).await?;
        }
        let graph = self.scope_graph(scope)?;
        let inherited = self.inherited_marks(&graph)?;
        let mut seen = SeenAuthors::after(&inherited);
        let headers = self
            .domain_headers_from(scope, self.engine_matches())
            .await?;
        self.fold_authors(&graph, &mut seen, headers)?;
        self.gap_free_cut(&graph, scope, seen, inherited, close)
            .await
    }
    async fn gap_free_cut(
        &self,
        graph: &TipGraph,
        scope: Scope,
        seen: SeenAuthors,
        inherited: BTreeMap<WriterId, u64>,
        close: bool,
    ) -> Result<SealCut, Error> {
        let accounted = self.accounted_positions(scope, close).await?;
        let open = OpenMembers {
            replayed: self.continued_transactions().await?,
            pending_scopes: self.pending_scopes(scope).await?,
        };
        let mut gap_free = BTreeMap::new();
        for (&author, &mark) in &seen.marks {
            let sealed = inherited.get(&author).copied();
            let first_unsealed = sealed.map_or(0, |sealed| sealed.saturating_add(1));
            let first_unaccounted = accounted
                .get(&author)
                .map_or(first_unsealed, |runs| runs.through(first_unsealed));
            let reach = match first_unaccounted.checked_sub(1) {
                Some(last) if first_unaccounted > first_unsealed => self
                    .before_open_transaction(&open, author, first_unsealed..=mark.min(last))
                    .await?
                    .or(sealed),
                _ => sealed,
            };
            if let Some(reach) = reach {
                gap_free.insert(author, reach);
            }
        }
        Ok(SealCut {
            tip: self.workspace.tip,
            inherited,
            abandoned: self
                .abandoned_writes(graph, scope, &seen, &gap_free)
                .await?,
            frontier: into_marks(gap_free),
        })
    }
    async fn abandoned_writes(
        &self,
        graph: &TipGraph,
        domain: Scope,
        seen: &SeenAuthors,
        covered: &BTreeMap<WriterId, u64>,
    ) -> Result<Vec<AuthorMark>, Error> {
        if !self.config.revocations.has_revocations() {
            return Ok(Vec::new());
        }
        let mut abandoned = BTreeMap::<WriterId, u64>::new();
        let mut abandon = |author, sequence: u64| {
            let last = abandoned.entry(author).or_default();
            *last = sequence.max(*last);
        };
        for ((author, chain), seen) in &seen.chains {
            if let Some(sequence) = seen.last_left_out(covered.get(author))
                && let Some(chain) = self.find_chain(*chain).await?
                && self.revoked_chain(&chain)?
            {
                abandon(*author, sequence);
            }
        }
        for head in self.kept_revoked_heads().await? {
            let header = headers::ScannedHeader::new(head.verify()?);
            let author = header.author.ok_or_else(|| denied("node author missing"))?;
            let sequence = header.author_sequence;
            if header.scope.domain == domain
                && (covered.get(&author) < Some(&sequence)
                    || !self.visible_header(graph, &header)?)
                && self.revoked_chain(head.chain())?
            {
                abandon(author, sequence);
            }
        }
        if let Some(parent) = graph.parent_seal(self.workspace.tip).map_err(credential)? {
            for known in graph.abandoned_writes(parent).map_err(credential)?.iter() {
                if abandoned
                    .get(&known.author)
                    .is_some_and(|last| *last <= known.sequence)
                {
                    abandoned.remove(&known.author);
                }
            }
        }
        Ok(into_marks(abandoned))
    }
    async fn continued_transactions(&self) -> Result<BTreeMap<(WriterId, u64), Membership>, Error> {
        let corrupt = || Error::Corrupt("replayed member".into());
        let mut continued = BTreeMap::new();
        for row in rows(
            &self.conn,
            "SELECT author,sequence,member,members FROM secure_replayed WHERE sealed=0 AND members>1",
        )
        .await?
        {
            let [
                SqlValue::Blob(author),
                SqlValue::Integer(sequence),
                SqlValue::Integer(member),
                SqlValue::Integer(members),
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            continued.insert(
                (
                    stored_writer(author)?,
                    u64::try_from(*sequence).map_err(|_| corrupt())?,
                ),
                Membership::Member {
                    index: u64::try_from(*member).map_err(|_| corrupt())?,
                    count: u64::try_from(*members).map_err(|_| corrupt())?,
                },
            );
        }
        Ok(continued)
    }
    async fn pending_scopes(&self, domain: Scope) -> Result<Vec<PendingScope>, Error> {
        let mut pending = Vec::new();
        for row in rows(
            &self.conn,
            "SELECT DISTINCT scope FROM secure_position_ranges WHERE kind=0 AND pending=1",
        )
        .await?
        {
            let [SqlValue::Blob(bytes)] = row.as_slice() else {
                return Err(Error::Corrupt("pending position scope".into()));
            };
            let scope: ResourceScope = decode(bytes)?;
            if scope.domain == domain {
                pending.push(PendingScope {
                    encoded: bytes.clone(),
                    keyed: self.opening_keys().any(|key| key.scope == scope),
                });
            }
        }
        Ok(pending)
    }
    async fn before_open_transaction(
        &self,
        open: &OpenMembers,
        author: WriterId,
        unsealed: std::ops::RangeInclusive<u64>,
    ) -> Result<Option<u64>, Error> {
        let (first_unsealed, mut reach) = unsealed.into_inner();
        loop {
            let mut behind = Vec::new();
            for sequence in (0..=reach).rev().take(MAX_BUNDLE_FRAMES) {
                let membership = match open.replayed.get(&(author, sequence)) {
                    Some(membership) => *membership,
                    None => {
                        self.pending_membership(&open.pending_scopes, author, sequence)
                            .await?
                    }
                };
                behind.push(membership);
                if membership != Membership::Unreadable {
                    break;
                }
            }
            match open_transaction_start(reach, &behind) {
                Some(start) if start > first_unsealed => reach = start - 1,
                Some(_) => return Ok(None),
                None => return Ok(Some(reach)),
            }
        }
    }
    async fn pending_membership(
        &self,
        pending: &[PendingScope],
        author: WriterId,
        sequence: u64,
    ) -> Result<Membership, Error> {
        let sequence =
            i64::try_from(sequence).map_err(|_| Error::Corrupt("author sequence".into()))?;
        for scope in pending {
            let rows = collect_rows(
                self.conn
                    .query(
                        "SELECT hash FROM secure_position_sources WHERE scope=? AND author=? AND sequence=? AND kind=0 AND pending=1",
                        bindings(vec![
                            SqlValue::Blob(scope.encoded.clone()),
                            writer_value(author),
                            SqlValue::Integer(sequence),
                        ]),
                    )
                    .await?,
            )
            .await?;
            let Some(row) = rows.first() else {
                continue;
            };
            let [SqlValue::Blob(hash)] = row.as_slice() else {
                return Err(Error::Corrupt("pending position".into()));
            };
            if !scope.keyed {
                return Ok(Membership::Unreadable);
            }
            let Some(frame) = self.frame(checkpoint::hash_of(hash)?).await? else {
                return Ok(Membership::Unreadable);
            };
            let extension = &frame.operation_ref()?.header.extensions;
            if self
                .opening_key(extension.scope, extension.generation)
                .is_none()
            {
                return Ok(Membership::Unreadable);
            }
            let payload = match self.row_payload(&frame) {
                Ok(payload) => payload,
                Err(error) if quarantine::local_failure(&error) => return Err(error),
                Err(_) => return Ok(Membership::Unreadable),
            };
            return Ok(payload
                .membership()
                .filter(|membership| membership.members.len() > 1)
                .map_or(Membership::Boundary, |membership| Membership::Member {
                    index: u64::from(membership.index),
                    count: membership.members.len() as u64,
                }));
        }
        Ok(Membership::Boundary)
    }
    async fn refuse_pruned_close(&self, scope: Scope) -> Result<(), Error> {
        for record in rows(&self.conn, "SELECT id,scope FROM secure_scope_state").await? {
            let [SqlValue::Integer(id), SqlValue::Blob(bytes)] = record.as_slice() else {
                return Err(Error::Corrupt("scope".into()));
            };
            let resource: ResourceScope = decode(bytes)?;
            if resource.domain == scope && self.has_pruned_prefix(resource).await? {
                let pruning_bounded_by_inherited_base = match self.base_seal(*id).await? {
                    Some(base) => self
                        .path_seals(scope)?
                        .iter()
                        .any(|seal| seal.id().ok() == Some(base)),
                    None => false,
                };
                if pruning_bounded_by_inherited_base {
                    continue;
                }
                return Err(denied(
                    "a close seal needs retained history; pruned logs have no author frontier",
                ));
            }
        }
        Ok(())
    }
    pub(super) fn inherited_marks(
        &self,
        graph: &TipGraph,
    ) -> Result<BTreeMap<WriterId, u64>, Error> {
        let Some(parent) = graph.parent_seal(self.workspace.tip).map_err(credential)? else {
            return Ok(BTreeMap::new());
        };
        Ok(graph
            .seal_frontier(parent)
            .map_err(credential)?
            .iter()
            .map(|mark| (mark.author, mark.sequence))
            .collect())
    }
    fn fold_authors(
        &self,
        graph: &TipGraph,
        seen: &mut SeenAuthors,
        headers: Vec<headers::ScannedHeader>,
    ) -> Result<(), Error> {
        for header in headers {
            let author = header.author.ok_or_else(|| denied("node author missing"))?;
            let visible = self.visible_header(graph, &header)?;
            let chain = seen.chains.entry((author, header.chain)).or_default();
            let sequence = header.author_sequence;
            if visible {
                chain.visible = chain.visible.max(Some(sequence));
                let mark = seen.marks.entry(author).or_default();
                *mark = (*mark).max(sequence);
            } else {
                chain.hidden = chain.hidden.max(Some(sequence));
            }
        }
        Ok(())
    }
    fn sealed_baseline(&self, graph: &TipGraph) -> Result<Arc<[AuthorMark]>, Error> {
        Ok(match graph.seal(self.workspace.tip).map_err(credential)? {
            Some(seal) => graph.seal_frontier(seal).map_err(credential)?,
            None => graph
                .parent_seal(self.workspace.tip)
                .map_err(credential)?
                .map(|seal| graph.seal_frontier(seal))
                .transpose()
                .map_err(credential)?
                .unwrap_or_default(),
        })
    }
    async fn observed_devices(&self, scope: Scope) -> Result<Vec<TipDevice>, Error> {
        let mut peers = BTreeMap::<PeerId, BTreeMap<ResourceScope, Vec<FrontierLog>>>::new();
        for row in rows(
            &self.conn,
            "SELECT peer,scope,author,held,applied FROM secure_peer_frontiers ORDER BY peer,scope,author",
        )
        .await?
        {
            let [
                SqlValue::Blob(peer),
                SqlValue::Blob(resource),
                SqlValue::Blob(author),
                SqlValue::Integer(held),
                SqlValue::Integer(applied),
            ] = row.as_slice()
            else {
                return Err(Error::Corrupt("peer frontier".into()));
            };
            let resource: ResourceScope = decode(resource)?;
            if resource.domain != scope {
                continue;
            }
            let peer = PeerId::from_bytes(
                peer.as_slice()
                    .try_into()
                    .map_err(|_| Error::Corrupt("peer id".into()))?,
            );
            let count = |value: &i64| {
                u64::try_from(*value).map_err(|_| Error::Corrupt("negative peer frontier".into()))
            };
            peers
                .entry(peer)
                .or_default()
                .entry(resource)
                .or_default()
                .push(FrontierLog {
                    author: checkpoint::key_of(author)?,
                    held: count(held)?,
                    applied: count(applied)?,
                });
        }
        for peer in self.known_peers.admitted() {
            peers.entry(*peer).or_default();
        }
        Ok(peers
            .into_iter()
            .map(|(node, frontiers)| TipDevice {
                node,
                tip: self.known_peers.tip(&node),
                frontiers: frontiers
                    .into_iter()
                    .map(|(scope, logs)| PeerScopeFrontier { scope, logs })
                    .collect(),
            })
            .collect())
    }
}

struct OpenMembers {
    replayed: BTreeMap<(WriterId, u64), Membership>,
    pending_scopes: Vec<PendingScope>,
}
struct PendingScope {
    encoded: Vec<u8>,
    keyed: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Membership {
    Member { index: u64, count: u64 },
    Boundary,
    Unreadable,
}
fn open_transaction_start(reach: u64, behind: &[Membership]) -> Option<u64> {
    let (offset, Membership::Member { index, count }) = behind
        .iter()
        .enumerate()
        .find(|(_, membership)| **membership != Membership::Unreadable)
        .map(|(offset, membership)| (offset as u64, *membership))?
    else {
        return None;
    };
    let start = reach.checked_sub(offset)?.checked_sub(index)?;
    let last = start.checked_add(count.checked_sub(1)?)?;
    (last > reach).then_some(start)
}
fn into_marks(marks: BTreeMap<WriterId, u64>) -> Vec<AuthorMark> {
    marks
        .into_iter()
        .map(|(author, sequence)| AuthorMark { author, sequence })
        .collect()
}
fn covers(frontier: &[AuthorMark], header: &Extensions, author: WriterId) -> bool {
    frontier
        .iter()
        .any(|mark| mark.author == author && header.author_sequence <= mark.sequence)
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn seal_frontier(&self, scope: Scope, close: bool) -> Result<Vec<AuthorMark>, Error> {
        Ok(self.seal_cut(scope, close).await?.frontier)
    }
    pub async fn seal_contents(
        &self,
        scope: Scope,
        tip: TipId,
        close: bool,
    ) -> Result<SealContents, Error> {
        let SealCut {
            tip: observed,
            inherited,
            mut frontier,
            abandoned,
        } = self.seal_cut(scope, close).await?;
        if observed != tip {
            return Err(Error::Conflict);
        }
        frontier.retain(|mark| inherited.get(&mark.author) != Some(&mark.sequence));
        Ok(SealContents::within_a_signed_seal(frontier, abandoned))
    }
    async fn seal_cut(&self, scope: Scope, close: bool) -> Result<SealCut, Error> {
        {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            if !inner.engine_matches() {
                return inner.seal_cut(scope, close).await;
            }
        }
        self.fold_headers(
            scope,
            |inner| {
                let graph = inner.scope_graph(scope)?;
                let inherited = inner.inherited_marks(&graph)?;
                Ok((SeenAuthors::after(&inherited), inherited, graph))
            },
            async |inner, (seen, _, graph), headers| inner.fold_authors(graph, seen, headers),
            async |inner, (seen, inherited, graph)| {
                if close {
                    inner.refuse_pruned_close(scope).await?;
                }
                inner
                    .gap_free_cut(&graph, scope, seen, inherited, close)
                    .await
            },
        )
        .await
    }
    pub async fn earlier_epoch_writes(&self, scope: Scope) -> Result<EarlierEpochWrites, Error> {
        if !self.earlier_epoch_due().await {
            return Ok(EarlierEpochWrites::Covered);
        }
        let found = self
            .fold_headers(
                scope,
                |inner| {
                    let graph = inner.scope_graph(scope)?;
                    let sealed = inner.sealed_baseline(&graph)?;
                    Ok(EpochScan {
                        graph,
                        sealed,
                        bases: BTreeMap::new(),
                        found: EarlierEpochWrites::Covered,
                    })
                },
                async |inner, scan, headers| {
                    if scan.found != EarlierEpochWrites::Unsealed {
                        inner.scan_earlier_epochs(scan, headers).await?;
                    }
                    Ok(())
                },
                async |inner, scan| {
                    inner
                        .earlier_epoch
                        .store(scan.found != EarlierEpochWrites::Covered, Ordering::Relaxed);
                    inner.epochs_scanned = Some(inner.workspace.tip);
                    Ok(scan.found)
                },
            )
            .await?;
        Ok(found)
    }
    pub async fn earlier_epoch_due(&self) -> bool {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .earlier_epoch_due()
    }
    pub async fn device_credential_valid(&self) -> bool {
        let Ok(time) = now() else {
            return false;
        };
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .device_credential_valid(time)
    }
}

impl<A: RowApplication> Inner<A> {
    fn earlier_epoch_due(&self) -> bool {
        self.earlier_epoch.load(Ordering::Relaxed)
            || self.epochs_scanned != Some(self.workspace.tip)
    }
}

struct EpochScan {
    graph: Arc<TipGraph>,
    sealed: Arc<[AuthorMark]>,
    bases: BTreeMap<ResourceScope, Option<Arc<[AuthorMark]>>>,
    found: EarlierEpochWrites,
}

impl<A: RowApplication> Inner<A> {
    async fn scan_earlier_epochs(
        &mut self,
        scan: &mut EpochScan,
        headers: Vec<headers::ScannedHeader>,
    ) -> Result<(), Error> {
        for header in headers {
            let Some(author) = header.author else {
                continue;
            };
            let current = self
                .config
                .keys
                .iter()
                .find(|key| key.scope == header.scope)
                .map(|key| key.generation);
            if current.is_none_or(|current| header.generation >= current)
                || !self.visible_header(&scan.graph, &header)?
            {
                continue;
            }
            if !covers(&scan.sealed, &header, author) {
                scan.found = EarlierEpochWrites::Unsealed;
                return Ok(());
            }
            if !scan.bases.contains_key(&header.scope) {
                let frontier = match self.served_checkpoint(header.scope).await? {
                    Some((_, signed)) => match signed.statement.seal {
                        Some(seal) => Some(
                            scan.graph
                                .seal_frontier(scan.graph.seal_by_id(seal).map_err(credential)?)
                                .map_err(credential)?,
                        ),
                        None => None,
                    },
                    None => None,
                };
                scan.bases.insert(header.scope, frontier);
            }
            if let Some(Some(base)) = scan.bases.get(&header.scope)
                && !covers(base, &header, author)
            {
                scan.found = EarlierEpochWrites::Unbased;
            }
        }
        Ok(())
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn tip_observation(&self, scope: Scope) -> Result<TipObservation, Error> {
        self.fold_headers(
            scope,
            |inner| {
                let graph = inner.scope_graph(scope)?;
                Ok((inner.sealed_baseline(&graph)?, graph, None, 0))
            },
            async |inner, (baseline, graph, verdict_frames, operations), headers| {
                let verdict_frames = match verdict_frames {
                    Some(known) => known,
                    None => verdict_frames.insert(inner.verdict_frames().await?),
                };
                for header in headers {
                    let author = header.author.ok_or_else(|| denied("node author missing"))?;
                    let writes = !verdict_frames.contains(&(author, header.author_sequence));
                    if writes
                        && !covers(baseline, &header, author)
                        && inner.visible_header(graph, &header)?
                    {
                        *operations += 1;
                    }
                }
                Ok(())
            },
            async |inner, (_, _, _, operations_since_seal)| {
                Ok(TipObservation {
                    bookmark: inner
                        .workspace
                        .followed
                        .as_ref()
                        .filter(|(domain, _)| *domain == scope)
                        .map(|(_, name)| name.clone()),
                    tip: inner.workspace.tip,
                    operations_since_seal,
                    devices: inner.observed_devices(scope).await?,
                })
            },
        )
        .await
    }
    pub async fn tip_nodes(&self, scope: Scope) -> Result<Vec<TipNodeObservation>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.scope_graph(scope)?;
        let local = PeerId::of(inner.config.node.public_key());
        let mut nodes = vec![TipNodeObservation {
            node: local,
            followed_tip: Some(inner.workspace.tip),
        }];
        for device in inner.observed_devices(scope).await? {
            if device.node != local {
                nodes.push(TipNodeObservation {
                    node: device.node,
                    followed_tip: device.tip,
                });
            }
        }
        Ok(nodes)
    }
    pub async fn line_node_needed(&self) -> bool {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        now().is_ok_and(|time| inner.needs_line_node(time))
            && inner
                .publication_in_flight()
                .await
                .is_ok_and(|in_flight| !in_flight)
    }
    pub async fn record_line_node_failure(
        &self,
        failure: Option<rocky_core::LineNodeFailure>,
    ) -> bool {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let changed = inner.line_node_failure != failure;
        inner.line_node_failure = failure;
        changed
    }
    #[cfg(any(test, feature = "test-support"))]
    pub async fn lose_node_author(&self) {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .node_author = None;
    }
    pub async fn retirable_line_nodes(
        &self,
        nodes: impl IntoIterator<Item = PublicKey>,
    ) -> Result<Vec<PublicKey>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let Some((scope, _)) = inner.workspace.followed else {
            return Ok(Vec::new());
        };
        let target = inner.workspace.tip;
        let mut retirable = Vec::new();
        for node in nodes {
            if !inner.node_continues(scope, target, node).await?
                && !inner.authored_unsealed_on_line(node).await?
            {
                retirable.push(node);
            }
        }
        Ok(retirable)
    }
}

const RETIREMENT_PAGE: i64 = 64;

impl<A: RowApplication> Inner<A> {
    pub(super) fn valid_node_credential(
        &self,
        chain: &CredentialChain,
        node: PublicKey,
        time: u64,
    ) -> bool {
        self.verified_chain(chain, &self.config.revocations, time)
            .and_then(|verified| {
                verified
                    .selectors(node, &self.config.revocations, time)
                    .map_err(credential)
            })
            .is_ok()
    }
    pub(super) fn require_device_credential(&self, time: u64) -> Result<(), Error> {
        self.local_grants(time).map(drop)
    }
    pub(super) fn device_credential_valid(&self, time: u64) -> bool {
        self.valid_node_credential(
            &self.config.credentials,
            self.config.node.public_key(),
            time,
        )
    }
    pub(super) fn needs_line_node(&self, time: u64) -> bool {
        self.workspace.followed.is_some()
            && self.device_credential_valid(time)
            && match &self.node_author {
                None => true,
                Some(author) => {
                    author.key.public_key() != self.config.node.public_key()
                        && !self.valid_node_credential(
                            &author.credentials,
                            author.key.public_key(),
                            time,
                        )
                }
            }
    }
    async fn authored_unsealed_on_line(&self, node: PublicKey) -> Result<bool, Error> {
        let author = node.as_bytes().to_vec();
        let logs = collect_rows(
            self.conn
                .query(
                    "SELECT DISTINCT scope FROM secure_operations WHERE author=?",
                    [author.clone()],
                )
                .await?,
        )
        .await?;
        for log in logs {
            let [SqlValue::Blob(log)] = log.as_slice() else {
                return Err(Error::Corrupt("operation log".into()));
            };
            let mut below = i64::MAX;
            'log: loop {
                let page = collect_rows(
                    self.conn
                        .query(
                            "SELECT sequence,header FROM secure_operations WHERE author=? AND scope=? AND sequence<? AND status NOT IN ('rejected','abandoned') ORDER BY sequence DESC LIMIT ?",
                            bindings(vec![
                                SqlValue::Blob(author.clone()),
                                SqlValue::Blob(log.clone()),
                                SqlValue::Integer(below),
                                SqlValue::Integer(RETIREMENT_PAGE),
                            ]),
                        )
                        .await?,
                )
                .await?;
                if page.is_empty() {
                    break;
                }
                for record in page {
                    let [SqlValue::Integer(sequence), SqlValue::Blob(header)] = record.as_slice()
                    else {
                        return Err(Error::Corrupt("operation header".into()));
                    };
                    below = *sequence;
                    let header: p2panda_core::Header<Extensions> = decode(header)?;
                    let extensions = &header.extensions;
                    let Some(writer) = extensions.author(&header.public_key) else {
                        return Ok(true);
                    };
                    match self.frame_reach_at(
                        extensions.scope.domain,
                        extensions.tip,
                        writer,
                        extensions.author_sequence,
                        header.timestamp,
                    ) {
                        Ok(tips::FrameReach::Sealed) => break 'log,
                        Ok(tips::FrameReach::Live) | Err(_) => return Ok(true),
                        Ok(tips::FrameReach::Held | tips::FrameReach::Unfollowed) => {}
                    }
                }
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::{Membership, SealContents, open_transaction_start};
    use rocky_credentials::{AuthorMark, SEAL_FORMAT, SealAction, SealStatement, SignedSeal};

    fn marks(authors: std::ops::Range<u32>) -> Vec<AuthorMark> {
        authors
            .map(|author| {
                let mut id = [255; 32];
                id[..4].copy_from_slice(&author.to_be_bytes());
                AuthorMark {
                    author: rocky_core::WriterId::from_bytes(id),
                    sequence: i64::MAX as u64,
                }
            })
            .collect()
    }

    #[test]
    fn more_abandoned_writes_than_one_seal_holds_never_stop_a_device_from_sealing() {
        let scope = rocky_core::Scope {
            mesh: rocky_core::MeshId([255; 16]),
            app: rocky_core::AppId([255; 16]),
            domain: rocky_core::DomainId([255; 16]),
        };
        let sign = |contents: SealContents| {
            let statement = SealStatement {
                format: SEAL_FORMAT,
                scope,
                tip: rocky_core::TipId([255; 32]),
                advances: contents.advances,
                abandoned: contents.abandoned,
                action: SealAction::Continue { schema: [255; 32] },
            };
            SignedSeal::sign(statement, &crate::PrivateKey::new()).unwrap()
        };
        let mut waiting = marks(0..5000);
        for listed in [2048, 2048, 904] {
            let sealed = sign(SealContents::within_a_signed_seal(
                Vec::new(),
                waiting.clone(),
            ));
            assert_eq!(sealed.statement.abandoned.len(), listed);
            waiting.drain(..listed);
        }
        assert!(waiting.is_empty(), "later seals list the rest");
        let full = sign(SealContents::within_a_signed_seal(
            marks(0..3000),
            marks(3000..6000),
        ));
        assert!(full.statement.abandoned.is_empty());
    }

    #[test]
    fn a_mark_on_an_unreadable_middle_member_steps_back_before_a_known_first_member() {
        let first_of_three = Membership::Member { index: 0, count: 3 };
        assert_eq!(
            open_transaction_start(11, &[Membership::Unreadable, first_of_three]),
            Some(10)
        );
    }

    #[test]
    fn a_mark_past_a_whole_transaction_or_on_unknown_ciphertext_stays() {
        let last_of_two = Membership::Member { index: 1, count: 2 };
        assert_eq!(
            open_transaction_start(11, &[Membership::Unreadable, last_of_two]),
            None
        );
        assert_eq!(open_transaction_start(11, &[last_of_two]), None);
        assert_eq!(
            open_transaction_start(11, &[Membership::Unreadable, Membership::Boundary]),
            None
        );
        assert_eq!(open_transaction_start(11, &[Membership::Unreadable]), None);
    }

    #[test]
    fn a_mark_on_a_non_last_member_steps_back_before_its_first() {
        let second_of_three = Membership::Member { index: 1, count: 3 };
        assert_eq!(open_transaction_start(11, &[second_of_three]), Some(10));
    }
}
