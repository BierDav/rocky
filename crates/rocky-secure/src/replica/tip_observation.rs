use super::abandoned_writes::SeenAuthors;
use super::headers::{HeaderPaths, HeaderScan, HeaderSource, Settled};
use super::*;
use rocky_core::Scope;
use rocky_credentials::{AuthorMark, PeerId, TipGraph};

pub(super) const PENDING_SCOPES: &str = statistics::each_distinct!(
    "scope",
    "secure_operations INDEXED BY secure_operations_pending WHERE status='pending'"
);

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
    Waiting,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealContents {
    pub advances: Vec<AuthorMark>,
    pub abandoned: Vec<AuthorMark>,
}

impl SealContents {
    const MARKS_BEFORE_ABANDONED_ONES_WAIT_FOR_THE_NEXT_SEAL: usize = 2048;

    fn within_a_signed_seal(
        inherited: &BTreeMap<WriterId, u64>,
        mut advances: Vec<AuthorMark>,
        mut abandoned: Vec<AuthorMark>,
    ) -> Self {
        advances.retain(|mark| inherited.get(&mark.author) != Some(&mark.sequence));
        abandoned.truncate(
            Self::MARKS_BEFORE_ABANDONED_ONES_WAIT_FOR_THE_NEXT_SEAL.saturating_sub(advances.len()),
        );
        Self {
            advances,
            abandoned,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NewlySealed {
    pub transactions: u64,
    pub operations: u64,
    pub bytes: u64,
}

impl NewlySealed {
    fn with_given_up(mut self, (operations, bytes): (u64, u64)) -> Self {
        self.transactions = self.transactions.saturating_add(operations);
        self.operations = self.operations.saturating_add(operations);
        self.bytes = self.bytes.saturating_add(bytes);
        self
    }
}

pub(super) struct GivenUp {
    basis: EpochsWaiting,
    counted: (u64, u64),
}

struct SealCut {
    tip: TipId,
    inherited: BTreeMap<WriterId, u64>,
    frontier: Vec<AuthorMark>,
    abandoned: Vec<AuthorMark>,
}

impl<A: RowApplication> Inner<A> {
    #[cfg(test)]
    async fn every_header(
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
    #[cfg(test)]
    async fn compare_seen_authors(
        &self,
        scope: Scope,
        inherited: &BTreeMap<WriterId, u64>,
        seen: &SeenAuthors,
    ) -> Result<(), Error> {
        let (cost, visited) = (HistoryCost::take(), tips::VISITED_TIPS.get());
        let mut paths = HeaderPaths::new(self, scope)?;
        let mut every = SeenAuthors::after(inherited);
        let headers = self.every_header(scope, self.engine_matches()).await?;
        self.fold_authors(&mut every, &mut paths, headers)?;
        HistoryCost::count(|counted| *counted = cost);
        tips::VISITED_TIPS.set(visited);
        match every == *seen {
            true => Ok(()),
            false => Err(Error::Corrupt(
                "the writes after the last seal differ from the headers".into(),
            )),
        }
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
        let mut paths = HeaderPaths::new(self, scope)?;
        let inherited = self.inherited_marks(&paths.graph)?;
        let mut seen = SeenAuthors::after(&inherited);
        let settled = Settled {
            everywhere: inherited.clone(),
            ..Default::default()
        };
        let open = self
            .open_writes(scope, &settled, self.engine_matches())
            .await?;
        let mut scan = HeaderScan::start(self, scope, HeaderSource::Open(open))?;
        while let Some(headers) = scan.page(self).await? {
            self.fold_authors(&mut seen, &mut paths, headers)?;
        }
        self.gap_free_cut(&paths.graph, scope, seen, inherited, close)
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
        #[cfg(test)]
        self.compare_seen_authors(scope, &inherited, &seen).await?;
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
            abandoned: into_marks(
                self.abandoned_writes(graph, scope, &seen, &gap_free)
                    .await?,
            ),
            frontier: into_marks(gap_free),
        })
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
        for row in rows(&self.conn, PENDING_SCOPES).await? {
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
        seen: &mut SeenAuthors,
        paths: &mut HeaderPaths,
        headers: Vec<headers::ScannedHeader>,
    ) -> Result<(), Error> {
        #[cfg(any(test, feature = "test-support"))]
        let before = HistoryCost::frame_hops();
        #[cfg(any(test, feature = "test-support"))]
        HistoryCost::count(|c| c.cut_headers += headers.len());
        for header in headers {
            let author = header.author.ok_or_else(|| denied("node author missing"))?;
            let visible = paths.visible::<A>(&header, author)?;
            seen.add(author, &header, visible);
        }
        #[cfg(any(test, feature = "test-support"))]
        HistoryCost::count(|c| c.cut_hops += c.frame_hops - before);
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
            frontier,
            abandoned,
        } = self.seal_cut(scope, close).await?;
        if observed != tip {
            return Err(Error::Conflict);
        }
        Ok(SealContents::within_a_signed_seal(
            &inherited, frontier, abandoned,
        ))
    }
    pub async fn newly_sealed_at_most(&self, scope: Scope) -> Result<NewlySealed, Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .newly_sealed_at_most(scope)
            .await
    }
    pub async fn newly_sealed(&self, scope: Scope) -> Result<NewlySealed, Error> {
        let before_the_scan = self
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .what_epochs_wait_for()?;
        let SealCut {
            tip,
            inherited,
            frontier,
            abandoned,
        } = self.seal_cut(scope, false).await?;
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        if inner.workspace.tip != tip {
            return Err(Error::Conflict);
        }
        let SealContents {
            advances: frontier,
            abandoned,
        } = SealContents::within_a_signed_seal(&inherited, frontier, abandoned);
        let named = inner.named_as_abandoned(scope)?;
        let mut given_up = NewMarks::new();
        for mark in abandoned {
            let covered = frontier
                .binary_search_by_key(&mark.author, |known| known.author)
                .ok()
                .map(|at| frontier[at].sequence)
                .or(inherited.get(&mark.author).copied());
            let after = covered.max(named.get(&mark.author).copied());
            given_up.insert(mark.author, (after, mark.sequence));
        }
        let given_up = inner
            .writes_within(scope, &given_up, Counted::Every)
            .await?;
        let mut covered = NewMarks::new();
        for mark in frontier {
            let before = inherited.get(&mark.author).copied();
            covered.insert(mark.author, (before, mark.sequence));
        }
        let sealed = inner.sealed_within(scope, &covered).await?;
        *inner
            .given_up
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(GivenUp {
            basis: before_the_scan,
            counted: given_up,
        });
        Ok(sealed.with_given_up(given_up))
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
            async |inner, graph| {
                let inherited = inner.inherited_marks(graph)?;
                let settled = Settled {
                    everywhere: inherited.clone(),
                    ..Default::default()
                };
                Ok(((SeenAuthors::after(&inherited), inherited), settled))
            },
            async |inner, (seen, _), paths, headers| inner.fold_authors(seen, paths, headers),
            async |inner, (seen, inherited), graph| {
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
        let observed = {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            if inner.epochs_waiting()? {
                return Ok(EarlierEpochWrites::Waiting);
            }
            if !inner.earlier_epoch_due() {
                return Ok(EarlierEpochWrites::Covered);
            }
            inner.what_epochs_wait_for()?
        };
        let (found, unsealed) = self
            .fold_headers(
                scope,
                async |inner, graph| {
                    let sealed = inner.sealed_baseline(graph)?;
                    let settled = inner.settled_epochs(scope, graph, &sealed).await?;
                    Ok((EpochScan::after(sealed), settled))
                },
                async |inner, scan, paths, headers| {
                    inner.scan_earlier_epochs(scan, paths, headers).await
                },
                async |inner, scan, _| {
                    #[cfg(test)]
                    inner.compare_earlier_epochs(scope, &scan).await?;
                    let covered =
                        scan.found == EarlierEpochWrites::Covered && scan.unsealed.is_empty();
                    inner.earlier_epoch.store(!covered, Ordering::Relaxed);
                    inner.epochs_scanned = Some(inner.workspace.tip);
                    Ok((scan.found, scan.unsealed))
                },
            )
            .await?;
        if unsealed.is_empty() {
            return Ok(found);
        }
        let cut = self.seal_cut(scope, false).await?;
        let a_seal_helps = !cut.abandoned.is_empty()
            || cut.frontier.iter().any(|mark| {
                unsealed
                    .get(&mark.author)
                    .is_some_and(|first| *first <= mark.sequence)
            });
        if a_seal_helps {
            return Ok(EarlierEpochWrites::Unsealed);
        }
        if found == EarlierEpochWrites::Unbased {
            return Ok(found);
        }
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .epochs_waiting = Some(observed);
        Ok(EarlierEpochWrites::Waiting)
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
        (self.earlier_epoch.load(Ordering::Relaxed)
            || self.epochs_scanned != Some(self.workspace.tip))
            && !self.epochs_waiting().unwrap_or(false)
    }
    fn epochs_waiting(&self) -> Result<bool, Error> {
        match &self.epochs_waiting {
            Some(waiting) => Ok(*waiting == self.what_epochs_wait_for()?),
            None => Ok(false),
        }
    }
    fn what_epochs_wait_for(&self) -> Result<EpochsWaiting, Error> {
        Ok(EpochsWaiting {
            tip: self.workspace.tip,
            authority: self.authority,
            keys: self
                .config
                .keys
                .iter()
                .map(|key| (key.scope, key.generation))
                .collect(),
            writes: self.writes_to(&EPOCH_TABLES)?,
        })
    }
}

type NewMarks = BTreeMap<WriterId, (Option<u64>, u64)>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Counted {
    Writes,
    Every,
}

const NEW_POSITIONS: &str = "secure_position_sources p WHERE p.scope=?1 AND p.author=?2 AND p.sequence>?3 AND p.sequence<=?4 AND p.kind=0";

impl<A: RowApplication> Inner<A> {
    async fn newly_sealed_at_most(&self, scope: Scope) -> Result<NewlySealed, Error> {
        let inherited = self.inherited_marks(self.graph_for(scope)?)?;
        let mut new = NewMarks::new();
        for (author, runs) in self.accounted_positions(scope, false).await? {
            let sealed = inherited.get(&author).copied();
            let first_unsealed = sealed.map_or(0, |sealed| sealed.saturating_add(1));
            let first_unaccounted = runs.through(first_unsealed);
            if first_unaccounted > first_unsealed {
                new.insert(author, (sealed, first_unaccounted - 1));
            }
        }
        let given_up = self.given_up_at_most(scope, &inherited).await?;
        Ok(self
            .sealed_within(scope, &new)
            .await?
            .with_given_up(given_up))
    }
    async fn given_up_at_most(
        &self,
        scope: Scope,
        inherited: &BTreeMap<WriterId, u64>,
    ) -> Result<(u64, u64), Error> {
        if !self.config.revocations.has_revocations() {
            return Ok((0, 0));
        }
        let basis = self.what_epochs_wait_for()?;
        let known = self
            .given_up
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|known| known.basis == basis)
            .map(|known| known.counted);
        if let Some(counted) = known {
            return Ok(counted);
        }
        let named = self.named_as_abandoned(scope)?;
        let mut unsealed = NewMarks::new();
        for range in self.position_ranges(scope).await?.iter() {
            let author = range.author();
            let before = inherited.get(&author).max(named.get(&author)).copied();
            if before < Some(range.end) {
                let (_, last) = unsealed.entry(author).or_insert((before, range.end));
                *last = range.end.max(*last);
            }
        }
        let mut of_revoked_chains = NewMarks::new();
        for (author, marks) in unsealed {
            if self
                .names_a_revoked_chain(scope, &NewMarks::from([(author, marks)]))
                .await?
            {
                of_revoked_chains.insert(author, marks);
            }
        }
        self.writes_within(scope, &of_revoked_chains, Counted::Every)
            .await
    }
    async fn names_a_revoked_chain(&self, domain: Scope, new: &NewMarks) -> Result<bool, Error> {
        for span in self.new_positions(domain, new).await? {
            let sql = format!(
                "SELECT DISTINCT o.chain FROM (SELECT p.hash FROM {NEW_POSITIONS}) n CROSS JOIN secure_operations o ON o.hash=n.hash"
            );
            for row in collect_rows(self.conn.query(sql, bindings(span)).await?).await? {
                let [SqlValue::Blob(digest)] = row.as_slice() else {
                    return Err(Error::Corrupt("unsealed credential chain".into()));
                };
                if let Some(chain) = self.find_chain(checkpoint::row_of(digest)?).await?
                    && self.chain_revoked_for_good(&chain)?
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    fn named_as_abandoned(&self, scope: Scope) -> Result<BTreeMap<WriterId, u64>, Error> {
        let graph = self.graph_for(scope)?;
        let Some(parent) = graph.parent_seal(self.workspace.tip).map_err(credential)? else {
            return Ok(BTreeMap::new());
        };
        Ok(graph
            .abandoned_writes(parent)
            .map_err(credential)?
            .iter()
            .map(|mark| (mark.author, mark.sequence))
            .collect())
    }
    async fn new_positions(
        &self,
        domain: Scope,
        new: &NewMarks,
    ) -> Result<Vec<Vec<SqlValue>>, Error> {
        let mut spans = BTreeSet::new();
        for range in self.position_ranges(domain).await?.iter() {
            let Some(&(before, last)) = new.get(&range.author()) else {
                continue;
            };
            let first = before.map_or(0, |before| before.saturating_add(1));
            if first <= last && range.end >= first && range.start <= last {
                spans.insert((range.scope, range.author(), first, last));
            }
        }
        spans
            .into_iter()
            .map(|(scope, author, first, last)| {
                let stored = |sequence: u64| i64::try_from(sequence).unwrap_or(i64::MAX);
                Ok(vec![
                    SqlValue::Blob(encode(&scope)?),
                    crate::writer::writer_value(author),
                    SqlValue::Integer(stored(first) - 1),
                    SqlValue::Integer(stored(last)),
                ])
            })
            .collect()
    }
    async fn sealed_within(&self, domain: Scope, new: &NewMarks) -> Result<NewlySealed, Error> {
        let mut transactions = BTreeSet::new();
        for span in self.new_positions(domain, new).await? {
            let sql = format!(
                "SELECT DISTINCT r.txn FROM (SELECT p.hash FROM {NEW_POSITIONS}) n CROSS JOIN secure_replayed r ON r.hash=n.hash WHERE r.sealed=0"
            );
            for row in collect_rows(self.conn.query(sql, bindings(span)).await?).await? {
                let [SqlValue::Blob(transaction)] = row.as_slice() else {
                    return Err(Error::Corrupt("unsealed transaction".into()));
                };
                transactions.insert(transaction.clone());
            }
        }
        let (operations, bytes) = self.writes_within(domain, new, Counted::Writes).await?;
        Ok(NewlySealed {
            transactions: transactions.len() as u64,
            operations,
            bytes,
        })
    }
    async fn writes_within(
        &self,
        domain: Scope,
        new: &NewMarks,
        counted: Counted,
    ) -> Result<(u64, u64), Error> {
        let only = match counted {
            Counted::Every => "",
            Counted::Writes => {
                " AND o.status IN ('applied','pending') AND NOT EXISTS(SELECT 1 FROM secure_seal_verdicts v WHERE v.hash=o.hash)"
            }
        };
        let (mut operations, mut bytes) = (0u64, 0u64);
        for span in self.new_positions(domain, new).await? {
            let sql = format!(
                "SELECT COUNT(*),COALESCE(SUM(LENGTH(o.header)+LENGTH(o.body)),0) FROM (SELECT p.hash FROM {NEW_POSITIONS}) n CROSS JOIN secure_operations o ON o.hash=n.hash WHERE 1{only}"
            );
            let found = collect_rows(self.conn.query(sql, bindings(span)).await?).await?;
            let Some([SqlValue::Integer(count), SqlValue::Integer(size)]) =
                found.first().map(Vec::as_slice)
            else {
                return Err(Error::Corrupt("unsealed writes".into()));
            };
            operations = operations.saturating_add(*count as u64);
            bytes = bytes.saturating_add(*size as u64);
        }
        Ok((operations, bytes))
    }
}

const EPOCH_TABLES: [(&str, bool); 5] = [
    ("secure_operations", true),
    ("secure_position_sources", true),
    ("secure_replayed", true),
    ("secure_checkpoints", true),
    ("secure_revoked_heads", true),
];

#[derive(PartialEq, Eq)]
pub(super) struct EpochsWaiting {
    tip: TipId,
    authority: u64,
    keys: Vec<(ResourceScope, rocky_core::KeyEpoch)>,
    writes: u64,
}

struct EpochScan {
    unsealed: BTreeMap<WriterId, u64>,
    sealed: Arc<[AuthorMark]>,
    bases: BTreeMap<ResourceScope, Option<Arc<[AuthorMark]>>>,
    found: EarlierEpochWrites,
}
impl EpochScan {
    fn after(sealed: Arc<[AuthorMark]>) -> Self {
        Self {
            unsealed: BTreeMap::new(),
            sealed,
            bases: BTreeMap::new(),
            found: EarlierEpochWrites::Covered,
        }
    }
}
fn marks_by_author(frontier: &[AuthorMark]) -> BTreeMap<WriterId, u64> {
    frontier
        .iter()
        .map(|mark| (mark.author, mark.sequence))
        .collect()
}

impl<A: RowApplication> Inner<A> {
    async fn settled_epochs(
        &self,
        domain: Scope,
        graph: &TipGraph,
        sealed: &[AuthorMark],
    ) -> Result<Settled, Error> {
        let mut only_up_to = BTreeMap::new();
        for record in rows(&self.conn, "SELECT id,scope FROM secure_scope_state").await? {
            let [SqlValue::Integer(id), SqlValue::Blob(scope)] = record.as_slice() else {
                return Err(Error::Corrupt("scope".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            if scope.domain == domain
                && let Some(base) = self.base_seal(*id).await?
            {
                let covered = graph
                    .seal_by_id(base)
                    .and_then(|seal| graph.seal_frontier(seal))
                    .map(|frontier| marks_by_author(&frontier))
                    .unwrap_or_default();
                only_up_to.insert(scope, covered);
            }
        }
        Ok(Settled {
            everywhere: marks_by_author(sealed),
            only_up_to,
        })
    }
    #[cfg(test)]
    async fn compare_earlier_epochs(
        &mut self,
        scope: Scope,
        scan: &EpochScan,
    ) -> Result<(), Error> {
        let (cost, visited) = (HistoryCost::take(), tips::VISITED_TIPS.get());
        let mut paths = HeaderPaths::new(self, scope)?;
        let mut every = EpochScan::after(scan.sealed.clone());
        let headers = self.every_header(scope, true).await?;
        self.scan_earlier_epochs(&mut every, &mut paths, headers)
            .await?;
        HistoryCost::count(|counted| *counted = cost);
        tips::VISITED_TIPS.set(visited);
        match every.found == scan.found && every.unsealed == scan.unsealed {
            true => Ok(()),
            false => Err(Error::Corrupt(
                "the open writes of earlier epochs differ from the headers".into(),
            )),
        }
    }
    async fn scan_earlier_epochs(
        &mut self,
        scan: &mut EpochScan,
        paths: &mut HeaderPaths,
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
                || !paths.visible::<A>(&header, author)?
            {
                continue;
            }
            if !covers(&scan.sealed, &header, author) {
                let first = scan
                    .unsealed
                    .entry(author)
                    .or_insert(header.author_sequence);
                *first = (*first).min(header.author_sequence);
                continue;
            }
            let base = match scan.bases.entry(header.scope) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let frontier = match self.served_checkpoint(header.scope).await? {
                        Some((_, signed)) => match signed.statement.seal {
                            Some(seal) => Some(
                                paths
                                    .graph
                                    .seal_frontier(
                                        paths.graph.seal_by_id(seal).map_err(credential)?,
                                    )
                                    .map_err(credential)?,
                            ),
                            None => None,
                        },
                        None => None,
                    };
                    entry.insert(frontier)
                }
            };
            if let Some(base) = base
                && !covers(base, &header, author)
            {
                scan.found = EarlierEpochWrites::Unbased;
            }
        }
        Ok(())
    }
}

struct SinceSeal {
    baseline: Arc<[AuthorMark]>,
    verdict_frames: BTreeSet<(WriterId, u64)>,
    operations: u64,
}

impl<A: RowApplication> Inner<A> {
    fn count_since_the_seal(
        since: &mut SinceSeal,
        paths: &mut HeaderPaths,
        headers: Vec<headers::ScannedHeader>,
    ) -> Result<(), Error> {
        for header in headers {
            let author = header.author.ok_or_else(|| denied("node author missing"))?;
            if !since
                .verdict_frames
                .contains(&(author, header.author_sequence))
                && !covers(&since.baseline, &header, author)
                && paths.visible::<A>(&header, author)?
            {
                since.operations += 1;
            }
        }
        Ok(())
    }
    #[cfg(test)]
    async fn compare_since_the_seal(&self, scope: Scope, since: &SinceSeal) -> Result<(), Error> {
        let (cost, visited) = (HistoryCost::take(), tips::VISITED_TIPS.get());
        let mut paths = HeaderPaths::new(self, scope)?;
        let mut every = SinceSeal {
            baseline: since.baseline.clone(),
            verdict_frames: since.verdict_frames.clone(),
            operations: 0,
        };
        let headers = self.every_header(scope, true).await?;
        Self::count_since_the_seal(&mut every, &mut paths, headers)?;
        HistoryCost::count(|counted| *counted = cost);
        tips::VISITED_TIPS.set(visited);
        match every.operations == since.operations {
            true => Ok(()),
            false => Err(Error::Corrupt(
                "the writes since the last seal differ from the headers".into(),
            )),
        }
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn tip_observation(&self, scope: Scope) -> Result<TipObservation, Error> {
        self.fold_headers(
            scope,
            async |inner, graph| {
                let baseline = inner.sealed_baseline(graph)?;
                let settled = Settled {
                    everywhere: marks_by_author(&baseline),
                    ..Default::default()
                };
                let since = SinceSeal {
                    baseline,
                    verdict_frames: inner.verdict_frames().await?,
                    operations: 0,
                };
                Ok((since, settled))
            },
            async |_, since, paths, headers| {
                Inner::<A>::count_since_the_seal(since, paths, headers)
            },
            async |inner, since, _| {
                #[cfg(test)]
                inner.compare_since_the_seal(scope, &since).await?;
                Ok(TipObservation {
                    bookmark: inner
                        .workspace
                        .followed
                        .as_ref()
                        .filter(|(domain, _)| *domain == scope)
                        .map(|(_, name)| name.clone()),
                    tip: inner.workspace.tip,
                    operations_since_seal: since.operations,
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
        (now().is_ok_and(|time| inner.needs_line_node(time))
            || inner.author_needs_a_new_log().await.unwrap_or(false))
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
                && !inner.peers_may_hold_entries_deleted_here(node).await?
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
            && !self.node_author_valid(time)
    }
    pub(super) async fn author_needs_a_new_log(&self) -> Result<bool, Error> {
        match &self.node_author {
            Some(author)
                if self.workspace.followed.is_some() && self.device_credential_valid(now()?) =>
            {
                self.needs_a_new_log(author.key.public_key()).await
            }
            _ => Ok(false),
        }
    }
    pub(super) fn signs_with_a_retired_key(&self, time: u64) -> bool {
        self.node_author.is_some() && !self.node_author_valid(time)
    }
    fn node_author_valid(&self, time: u64) -> bool {
        self.node_author.as_ref().is_some_and(|author| {
            let key = author.key.public_key();
            key == self.config.node.public_key()
                || self.valid_node_credential(&author.credentials, key, time)
        })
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
    use std::collections::BTreeMap;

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
                &BTreeMap::new(),
                Vec::new(),
                waiting.clone(),
            ));
            assert_eq!(sealed.statement.abandoned.len(), listed);
            waiting.drain(..listed);
        }
        assert!(waiting.is_empty(), "later seals list the rest");
        let full = sign(SealContents::within_a_signed_seal(
            &BTreeMap::new(),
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

    #[test]
    fn unchanged_marks_take_no_room_from_abandoned_ones() {
        let unchanged = marks(0..2048);
        let inherited = unchanged
            .iter()
            .map(|mark| (mark.author, mark.sequence))
            .collect();
        let sealed = SealContents::within_a_signed_seal(&inherited, unchanged, marks(3000..3001));
        assert_eq!(sealed.advances, []);
        assert_eq!(sealed.abandoned, marks(3000..3001));
    }
}
