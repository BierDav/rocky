use super::*;
use rocky_core::{LineNodeFailure, Scope, domain_label, scope_label};
use rocky_credentials::PeerId;
use std::collections::VecDeque;

#[derive(Default)]
pub(super) struct FinalizationObservation {
    current: Option<(Scope, BlockerKind, u64)>,
    replies: BTreeMap<PeerId, VecDeque<PlacementReply>>,
}

struct PlacementReply {
    peer: PublicKey,
    request: PlacementRequest,
    offered: Vec<u64>,
}

impl FinalizationObservation {
    pub(super) fn retain_peers(&mut self, peers: &BTreeSet<PeerId>) {
        self.replies.retain(|peer, _| peers.contains(peer));
    }
    pub(super) fn reply(
        &mut self,
        known: &admission::KnownPeers,
        peer: PublicKey,
        request: PlacementRequest,
        offered: Vec<u64>,
    ) {
        let id = PeerId::of(peer);
        if !self.replies.contains_key(&id) {
            let peers = known.placement_peers().copied().collect();
            self.retain_peers(&peers);
            if !peers.contains(&id) {
                return;
            }
        }
        let pages = self.replies.entry(id).or_default();
        if pages.len() == placements::MAX_REQUESTS {
            pages.pop_front();
        }
        pages.push_back(PlacementReply {
            peer,
            request,
            offered,
        });
    }
    pub(super) fn observe(&mut self, domain: Scope, kind: &BlockerKind, time: u64) -> u64 {
        if let Some((prior, observed, since)) = &self.current
            && *prior == domain
            && observed == kind
        {
            return *since;
        }
        self.current = Some((domain, kind.clone(), time));
        time
    }
    pub(super) fn clear(&mut self, domain: Scope) {
        if self
            .current
            .as_ref()
            .is_some_and(|(prior, _, _)| *prior == domain)
        {
            self.current = None;
        }
    }
    fn source(&self, peers: &BTreeSet<PeerId>, gap: &rocky_core::MissingFrames) -> ClearsBy {
        let mut exhausted = !peers.is_empty();
        for peer in peers {
            let reply = self.replies.get(peer).and_then(|pages| {
                pages.iter().rev().find(|page| {
                    let request = page.request;
                    request.seal == gap.seal
                        && request.author == gap.author
                        && (request.from == gap.from || page.offered.contains(&gap.from))
                })
            });
            match reply {
                Some(page) if page.offered.contains(&gap.from) => {
                    return ClearsBy::Peer {
                        node: page.peer.to_hex(),
                    };
                }
                Some(_) => (),
                None => exhausted = false,
            }
        }
        if exhausted {
            ClearsBy::NoPeer
        } else {
            ClearsBy::AnyPeer
        }
    }
}

fn blocker(scope: String, kind: BlockerKind, clears_by: ClearsBy) -> Blocker {
    Blocker {
        scope,
        kind,
        clears_by,
        since: None,
    }
}
pub(super) fn refuse(blockers: Vec<Blocker>) -> Result<(), Error> {
    if blockers.is_empty() {
        Ok(())
    } else {
        Err(Error::Blocked(blockers))
    }
}

const STATE_TABLES: &[&str] = &[
    "secure_rebootstrap",
    "secure_compaction_lost",
    "secure_finalized",
    "secure_seal_anchors",
    "secure_seal_bounds",
    "secure_checkpoints",
    "secure_subscriptions",
    "secure_roles",
    "secure_restoration_guards",
    "secure_seal_drops",
    "secure_partitions",
    "secure_followed_tip",
    "secure_replayed_rederive",
    "secure_replayed_stuck",
    "secure_rebuild_scopes",
    "secure_quarantine",
];

#[derive(Default)]
pub(super) struct DomainReadiness {
    domain: Vec<Blocker>,
    scopes: BTreeMap<ResourceScope, Vec<Blocker>>,
    nothing_waits: bool,
}
impl DomainReadiness {
    pub(super) fn nothing_waits(&self) -> bool {
        self.nothing_waits
    }
    fn add(&mut self, scope: ResourceScope, blocker: Blocker) {
        self.scopes.entry(scope).or_default().push(blocker);
    }
    fn of(&self, scope: ResourceScope) -> Vec<Blocker> {
        let mut blockers = self.domain.clone();
        blockers.extend(self.scopes.get(&scope).into_iter().flatten().cloned());
        blockers
    }
    pub(super) fn keeps_a_last_copy(&self) -> bool {
        self.scopes
            .values()
            .flatten()
            .any(|blocker| matches!(blocker.kind, BlockerKind::LastCopy { .. }))
    }
    fn all(&self) -> Vec<Blocker> {
        let mut blockers = self.domain.clone();
        blockers.extend(self.scopes.values().flatten().cloned());
        blockers
    }
}

const ALIGNMENT_TABLES: &[&str] = &[
    "secure_replayed",
    "secure_replayed_base_rows",
    "secure_replayed_base_source",
    "secure_replayed_seals",
    "secure_replayed_seal_rows",
    "secure_replayed_fields",
    "secure_applied",
    "secure_operations",
    "secure_keys",
];

#[derive(PartialEq, Eq)]
struct AlignmentCauses {
    domain: Scope,
    context: ReadinessContext,
    state: u64,
    epoch: u64,
    keys: Vec<(ResourceScope, rocky_core::KeyEpoch)>,
    direct: BTreeSet<ResourceScope>,
}

#[derive(PartialEq, Eq)]
pub(super) struct AlignmentStamp {
    causes: AlignmentCauses,
    written: u64,
}

const ROWS_REPEATED_AT_ANY_CHANGE: u64 = 1_024;
const ROWS_EARNED_BY_A_RECOVERY_PASS: u64 = 4_096;
const REPEATS_EARNED_BEFORE_ONE_WITHOUT_A_CHANGE: u64 = 16;
const POSTPONED_REPEAT_WAKES_AFTER: std::time::Duration = std::time::Duration::from_secs(1);

struct CostlyAnswer<T> {
    stamp: AlignmentStamp,
    answer: T,
    cost: u64,
    earned: u64,
}
impl<T: Clone> CostlyAnswer<T> {
    fn rows_written_until(&self, stamp: &AlignmentStamp) -> u64 {
        stamp.written.wrapping_sub(self.stamp.written)
    }
    fn postpones_a_repeat(&self, stamp: &AlignmentStamp) -> bool {
        self.stamp.causes == stamp.causes && self.rows_written_until(stamp) > 0
    }
    fn still_holds(&self, stamp: &AlignmentStamp) -> Option<T> {
        let written = self.rows_written_until(stamp);
        let repeating_is_paid_for = match written {
            0 => {
                self.earned / REPEATS_EARNED_BEFORE_ONE_WITHOUT_A_CHANGE
                    >= self.cost.max(ROWS_REPEATED_AT_ANY_CHANGE)
            }
            _ => {
                self.cost <= ROWS_REPEATED_AT_ANY_CHANGE
                    || written.saturating_add(self.earned) >= self.cost
            }
        };
        (self.stamp.causes == stamp.causes && !repeating_is_paid_for).then(|| self.answer.clone())
    }
}

pub(crate) struct Readiness {
    writes: Arc<crate::sqlite::Writes>,
    tables: Vec<(String, bool)>,
    alignment_tables: Vec<String>,
    cache: std::sync::Mutex<ReadinessCache>,
}
#[derive(Default)]
struct ReadinessCache {
    alignment: Option<CostlyAnswer<BTreeMap<ResourceScope, usize>>>,
    rederived: Option<CostlyAnswer<replay::Rederived>>,
    generation: u64,
    domains: BTreeMap<Scope, (u64, u64, ReadinessContext, Arc<DomainReadiness>)>,
}
#[derive(PartialEq, Eq)]
pub(super) struct ReadinessContext {
    authority: u64,
    manifest: Commitment,
    tip: TipId,
    followed: Option<(Scope, String)>,
    graph_sizes: Option<[usize; 5]>,
    custody: Vec<ResourceScope>,
}
impl Readiness {
    pub(super) fn new(conn: &ScopedConnection) -> Result<Self, Error> {
        let names = conn.names();
        let physical = |table: &'static str| names.physical(table).unwrap_or(table).to_owned();
        let tables = STATE_TABLES
            .iter()
            .map(|table| (physical(table), true))
            .chain([(physical("secure_scope_state"), false)])
            .collect::<Vec<_>>();
        let alignment_tables: Vec<_> = ALIGNMENT_TABLES.iter().map(|name| physical(name)).collect();
        Ok(Self {
            writes: conn.connection().watch_writes(
                tables
                    .iter()
                    .cloned()
                    .chain(alignment_tables.iter().cloned().map(|name| (name, true))),
            )?,
            tables,
            alignment_tables,
            cache: Default::default(),
        })
    }
    fn cache(&self) -> std::sync::MutexGuard<'_, ReadinessCache> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub(super) fn invalidate(&self) {
        let mut cache = self.cache();
        cache.generation = cache.generation.wrapping_add(1);
        cache.domains.clear();
    }
    pub(super) fn writes(&self) -> u64 {
        self.write_count()
    }
    fn write_count(&self) -> u64 {
        self.writes.selected_count(
            self.tables
                .iter()
                .map(|(table, updates)| (table.as_str(), *updates)),
        )
    }
    fn get(&self, domain: Scope, context: &ReadinessContext) -> Option<Arc<DomainReadiness>> {
        let cache = self.cache();
        let writes = self.write_count();
        cache
            .domains
            .get(&domain)
            .filter(|(generation, seen, known, _)| {
                *generation == cache.generation && *seen == writes && known == context
            })
            .map(|(.., readiness)| readiness.clone())
    }
    fn put(
        &self,
        domain: Scope,
        (generation, writes): (u64, u64),
        context: ReadinessContext,
        readiness: Arc<DomainReadiness>,
    ) {
        let mut cache = self.cache();
        if cache.generation == generation && self.write_count() == writes {
            cache
                .domains
                .insert(domain, (generation, writes, context, readiness));
        }
    }
    fn mark(&self) -> (u64, u64) {
        (self.cache().generation, self.write_count())
    }
}

impl<A: RowApplication> Inner<A> {
    pub(super) fn alignment_stamp(&self, domain: Scope) -> Result<AlignmentStamp, Error> {
        let readiness = &self.readiness;
        Ok(AlignmentStamp {
            causes: AlignmentCauses {
                domain,
                context: self.readiness_context(domain)?,
                state: readiness.writes(),
                epoch: self.context_epoch.load(Ordering::Relaxed),
                keys: self
                    .config
                    .keys
                    .iter()
                    .map(|key| (key.scope, key.generation))
                    .collect(),
                direct: self.direct.clone(),
            },
            written: self.replay_rows_written(),
        })
    }
    fn replay_rows_written(&self) -> u64 {
        self.readiness.writes.selected_count(
            self.readiness
                .alignment_tables
                .iter()
                .map(|table| (table.as_str(), true)),
        )
    }
    pub(super) fn replay_work(&self) -> u64 {
        self.alignment_rows
            .load(Ordering::Relaxed)
            .wrapping_add(self.replay_rows_written())
    }
    pub(super) fn known_rederive_wait(&self, stamp: &AlignmentStamp) -> Option<replay::Rederived> {
        self.readiness
            .cache()
            .rederived
            .as_ref()
            .and_then(|known| known.still_holds(stamp))
    }
    pub(super) fn remember_rederive_wait(
        &self,
        stamp: AlignmentStamp,
        answer: replay::Rederived,
        cost: u64,
    ) {
        let mut cache = self.readiness.cache();
        let cost = match &cache.rederived {
            Some(known) if known.answer == answer => cost.max(known.cost),
            _ => cost,
        };
        cache.rederived = Some(CostlyAnswer {
            stamp,
            answer,
            cost,
            earned: 0,
        });
    }
    pub(super) fn forget_rederive_wait(&self) {
        self.readiness.cache().rederived = None;
    }
    pub(super) fn postponed_repeat(&self) -> Result<Option<std::time::Duration>, Error> {
        let wanted = self.rederive_marked.load(Ordering::Relaxed)
            || self.unchecked_rules.wait_for_a_rebuild();
        let Some(typed) = self.workspace.typed.as_ref().filter(|_| wanted) else {
            return Ok(None);
        };
        let stamp = self.alignment_stamp(typed.domain)?;
        let cache = self.readiness.cache();
        let postponed = cache
            .rederived
            .as_ref()
            .is_some_and(|known| known.postpones_a_repeat(&stamp))
            || cache
                .alignment
                .as_ref()
                .is_some_and(|known| known.postpones_a_repeat(&stamp));
        Ok(postponed.then_some(POSTPONED_REPEAT_WAKES_AFTER))
    }
    pub(super) fn earn_costly_repeats(&self) {
        let mut cache = self.readiness.cache();
        let ReadinessCache {
            alignment,
            rederived,
            ..
        } = &mut *cache;
        for earned in [
            alignment.as_mut().map(|known| &mut known.earned),
            rederived.as_mut().map(|known| &mut known.earned),
        ]
        .into_iter()
        .flatten()
        {
            *earned = earned.saturating_add(ROWS_EARNED_BY_A_RECOVERY_PASS);
        }
    }
    pub(super) fn cached_alignment(
        &self,
        stamp: &AlignmentStamp,
    ) -> Option<BTreeMap<ResourceScope, usize>> {
        self.readiness
            .cache()
            .alignment
            .as_ref()
            .and_then(|known| known.still_holds(stamp))
    }
    pub(super) fn remember_alignment(
        &self,
        stamp: AlignmentStamp,
        answer: BTreeMap<ResourceScope, usize>,
        cost: u64,
    ) {
        self.readiness.cache().alignment = Some(CostlyAnswer {
            stamp,
            answer,
            cost,
            earned: 0,
        });
    }

    pub(super) fn readiness_context(&self, domain: Scope) -> Result<ReadinessContext, Error> {
        let time = now()?;
        let custody = if self.device_credential_valid(time) {
            self.custody_scopes(time)?
                .into_iter()
                .filter(|scope| scope.domain == domain)
                .collect()
        } else {
            Vec::new()
        };
        let graph_sizes = self.graphs.get(&domain).map(|graph| {
            [
                graph.seals().len(),
                graph.openings().len(),
                graph.moves().len(),
                graph.checkpoints().len(),
                graph.revoked().len(),
            ]
        });
        Ok(ReadinessContext {
            authority: self.authority,
            manifest: self.manifest,
            tip: self.workspace.tip,
            followed: self.workspace.followed.clone(),
            graph_sizes,
            custody,
        })
    }
    pub(super) async fn readiness(&self, domain: Scope) -> Result<Arc<DomainReadiness>, Error> {
        let context = self.readiness_context(domain)?;
        if let Some(readiness) = self.readiness.get(domain, &context) {
            return Ok(readiness);
        }
        let mark = self.readiness.mark();
        let readiness = Arc::new(self.derive_readiness(domain).await?);
        self.readiness.put(domain, mark, context, readiness.clone());
        Ok(readiness)
    }
    async fn derive_readiness(&self, domain: Scope) -> Result<DomainReadiness, Error> {
        let mut readiness = DomainReadiness::default();
        if !self.device_credential_valid(now()?) {
            return Ok(readiness);
        }
        if self.graphs.contains_key(&domain) {
            for (scope, id) in self.domain_scopes(domain).await? {
                if self.waits_for_direct_import(scope)
                    && let Some(staging) = self.staging(id).await?
                    && staging.signed.statement.seal.is_none()
                {
                    readiness.add(
                        scope,
                        blocker(
                            scope_label(&scope),
                            BlockerKind::StagedImport {
                                sealed: false,
                                pages_complete: staging.complete,
                            },
                            ClearsBy::AnyPeer,
                        ),
                    );
                }
            }
        }
        let needs = self.seal_rebootstraps(domain).await?;
        if self.compaction_lost(domain).await?.is_some() {
            readiness.domain.push(blocker(
                domain_label(&domain),
                BlockerKind::LostCompaction,
                if needs.is_empty() {
                    ClearsBy::LocalWork
                } else {
                    ClearsBy::AnyPeer
                },
            ));
        }
        let mut unaligned = BTreeSet::new();
        let mut need_a_peer = BTreeSet::new();
        for need in needs {
            if need.replay == FrameReplay::Peers {
                need_a_peer.insert(need.scope);
            }
            if need.alignment.is_some() {
                unaligned.insert(need.scope);
                unaligned.extend(self.linked_resource_scopes(need.scope)?);
            }
            if let Some(kind) = self.last_copy(need.scope).await? {
                readiness.add(
                    need.scope,
                    blocker(scope_label(&need.scope), kind, ClearsBy::AnyPeer),
                );
                continue;
            }
            readiness.add(
                need.scope,
                blocker(
                    scope_label(&need.scope),
                    BlockerKind::SealRebootstrap {
                        replay: need.replay,
                        listed: need.listed.len() as u64,
                    },
                    match need.replay {
                        FrameReplay::Local => ClearsBy::LocalWork,
                        FrameReplay::Peers => ClearsBy::AnyPeer,
                        FrameReplay::Never if need.alignment.is_some() => ClearsBy::AnyPeer,
                        FrameReplay::Never => ClearsBy::Admin,
                    },
                ),
            );
        }
        let lists = self.lists_checkpoints();
        for candidate in self.unlisted_candidates(domain).await? {
            readiness.add(
                candidate.scope,
                blocker(
                    scope_label(&candidate.scope),
                    BlockerKind::UnlistedCheckpoint {
                        seal: candidate.seal.as_ref().map(hex),
                        checkpoint: candidate.checkpoint.into(),
                        signer: candidate.signer.to_hex(),
                    },
                    match lists {
                        true => ClearsBy::Application,
                        false => ClearsBy::AnyPeer,
                    },
                ),
            );
        }
        for scope in self.queued_rebuilds().await? {
            if scope.domain == domain {
                readiness.add(
                    scope,
                    blocker(
                        scope_label(&scope),
                        BlockerKind::Rederiving {
                            reason: Some(crypto::PAYLOAD_KEY_MISSING.into()),
                        },
                        ClearsBy::AnyPeer,
                    ),
                );
            }
        }
        let mut rederiving = BTreeSet::new();
        let mut followed = None;
        readiness.nothing_waits = true;
        for record in rows(
            &self.conn,
            &format!("SELECT s.scope,MAX(r.marked) FROM (SELECT scope AS id,1 AS marked FROM secure_replayed_rederive UNION ALL SELECT id,0 FROM ({})) r CROSS JOIN secure_scope_state s ON s.id=r.id GROUP BY s.id UNION ALL SELECT NULL,0 WHERE EXISTS(SELECT 1 FROM secure_operations INDEXED BY secure_operations_pending WHERE status='pending') OR EXISTS(SELECT 1 FROM secure_restoration_guards)", super::compaction::TABLES_WITH_UNPROVEN_CUTS),
        )
        .await?
        {
            if matches!(record.as_slice(), [SqlValue::Null, _]) {
                readiness.nothing_waits = false;
                continue;
            }
            let [SqlValue::Blob(bytes), SqlValue::Integer(marked)] = record.as_slice() else {
                return Err(Error::Corrupt("rederived scope".into()));
            };
            let scope: ResourceScope = decode(bytes)?;
            if scope.domain != domain || (*marked == 0 && !self.replayed_scope(scope)) {
                continue;
            }
            rederiving.insert(scope);
            if *marked == 0 {
                if followed.is_none() {
                    followed = Some(self.readiness_scopes_at(domain, now()?).await?);
                }
                let holds_linked_tables_up = followed
                    .iter()
                    .flatten()
                    .any(|(followed, _)| *followed == scope);
                if !holds_linked_tables_up {
                    continue;
                }
            }
            for linked in self.linked_resource_scopes(scope)? {
                rederiving.insert(linked);
            }
        }
        if !rederiving.is_empty() {
            let reason = match rows(
                &self.conn,
                "SELECT violation FROM secure_replayed_stuck LIMIT 1",
            )
            .await?
            .first()
            .map(Vec::as_slice)
            {
                Some([SqlValue::Text(violation)]) => Some(violation.clone()),
                _ => None,
            };
            for scope in rederiving {
                let reason = if unaligned.contains(&scope) {
                    Some(replay::NO_COMMON_SEAL.to_owned())
                } else {
                    reason.clone()
                };
                let clears_by = if reason.is_some() || need_a_peer.contains(&scope) {
                    ClearsBy::AnyPeer
                } else {
                    ClearsBy::LocalWork
                };
                readiness.add(
                    scope,
                    blocker(
                        scope_label(&scope),
                        BlockerKind::Rederiving { reason },
                        clears_by,
                    ),
                );
            }
        }
        Ok(readiness)
    }
    pub(super) async fn awaiting_listed_checkpoint(
        &self,
        domain: Scope,
    ) -> Result<BTreeSet<ResourceScope>, Error> {
        if !self.graphs.contains_key(&domain) {
            return Ok(BTreeSet::new());
        }
        let readiness = self.readiness(domain).await?;
        Ok(readiness
            .scopes
            .iter()
            .filter(|(_, blockers)| {
                blockers.iter().any(|blocker| {
                    matches!(
                        blocker.kind,
                        BlockerKind::SealRebootstrap {
                            replay: FrameReplay::Never,
                            ..
                        }
                    )
                })
            })
            .map(|(scope, _)| *scope)
            .collect())
    }
    pub(super) async fn workspace_blockers(&self, domain: Scope) -> Result<Vec<Blocker>, Error> {
        Ok(self.readiness(domain).await?.all())
    }
    pub(super) async fn domain_blockers(&self, domain: Scope) -> Result<Vec<Blocker>, Error> {
        Ok(self.readiness(domain).await?.domain.clone())
    }
    pub(super) async fn scope_blockers(&self, scope: ResourceScope) -> Result<Vec<Blocker>, Error> {
        Ok(self.readiness(scope.domain).await?.of(scope))
    }
    pub(super) async fn incomplete_blockers(
        &self,
        readiness: &DomainReadiness,
        scopes: &[ResourceScope],
    ) -> Result<Vec<Blocker>, Error> {
        let labels: BTreeSet<String> = scopes.iter().map(scope_label).collect();
        let mut pending = PendingCounts::default();
        let mut after = (Vec::new(), Vec::new());
        while let Some(last) = self
            .pending_heads(&mut pending, after, usize::MAX >> 1)
            .await?
        {
            after = last;
        }
        let mut blockers: Vec<Blocker> = scopes
            .iter()
            .flat_map(|scope| readiness.of(*scope))
            .collect();
        blockers.extend(
            pending
                .blockers()
                .into_iter()
                .filter(|blocker| labels.contains(&blocker.scope)),
        );
        if blockers.is_empty() {
            for scope in scopes {
                if self.restoring(*scope).await? && self.holds(*scope).await? {
                    blockers.push(blocker(
                        scope_label(scope),
                        BlockerKind::RestorationGuard,
                        ClearsBy::AnyPeer,
                    ));
                }
            }
        }
        blockers.sort();
        blockers.dedup();
        Ok(blockers)
    }
    pub(super) fn readable_blockers(
        &self,
        scope: ResourceScope,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<Blocker>, Error>> + Send + '_>>
    {
        Box::pin(async move {
            let readiness = self.readiness(scope.domain).await?;
            self.readable_in(&readiness, scope).await
        })
    }
    pub(super) async fn readable_in(
        &self,
        readiness: &DomainReadiness,
        scope: ResourceScope,
    ) -> Result<Vec<Blocker>, Error> {
        let mut blockers = readiness.of(scope);
        if blockers
            .iter()
            .any(|blocker| matches!(blocker.kind, BlockerKind::SealRebootstrap { .. }))
            && self.authenticated_direct_import(scope).await?
        {
            blockers.retain(|blocker| !matches!(blocker.kind, BlockerKind::SealRebootstrap { .. }));
        }
        if readiness.keeps_a_last_copy() {
            blockers.retain(|blocker| !matches!(blocker.kind, BlockerKind::LostCompaction));
        }
        if blockers
            .iter()
            .any(|blocker| matches!(blocker.kind, BlockerKind::LastCopy { .. }))
            && !self.table_was_cleared(scope).await?
        {
            blockers.retain(|blocker| {
                !matches!(
                    blocker.kind,
                    BlockerKind::LastCopy { .. } | BlockerKind::Rederiving { .. }
                )
            });
        }
        Ok(blockers)
    }
    pub(super) async fn line_node_blockers(&self) -> Result<Vec<Blocker>, Error> {
        let time = now()?;
        let device_valid = self.device_credential_valid(time);
        let stage_has_another_writer = self.stage_has_another_writer().await?;
        if device_valid
            && !stage_has_another_writer
            && let Some(author) = &self.node_author
            && self.valid_node_credential(&author.credentials, author.key.public_key(), time)
        {
            return Ok(Vec::new());
        }
        let can_mint = (self.needs_line_node(time)
            || (device_valid && self.workspace.followed.is_none() && self.node_author.is_none()))
            && !stage_has_another_writer
            && !self.publication_in_flight().await?;
        let (failure, clears_by) = if can_mint {
            let failure = self.line_node_failure.clone();
            let clears_by = failure
                .as_ref()
                .map_or(ClearsBy::LocalWork, LineNodeFailure::clears_by);
            (failure, clears_by)
        } else {
            (None, ClearsBy::Application)
        };
        let domain = match (&self.workspace.followed, &self.workspace.typed) {
            (Some((domain, _)), _) => *domain,
            (None, Some(typed)) => typed.domain,
            (None, None) => return Ok(Vec::new()),
        };
        Ok(vec![blocker(
            domain_label(&domain),
            BlockerKind::LineNode { failure },
            clears_by,
        )])
    }
    pub(super) async fn new_log_blocker(&self) -> Result<Option<Blocker>, Error> {
        let Some((domain, _)) = &self.workspace.followed else {
            return Ok(None);
        };
        if !self.author_needs_a_new_log().await? {
            return Ok(None);
        }
        let failure = self.line_node_failure.clone();
        let clears_by = failure
            .as_ref()
            .map_or(ClearsBy::LocalWork, LineNodeFailure::clears_by);
        Ok(Some(blocker(
            domain_label(domain),
            BlockerKind::LineNode { failure },
            clears_by,
        )))
    }
    pub(super) async fn refuse_write(&self, mut blockers: Vec<Blocker>) -> Result<(), Error> {
        if !blockers.is_empty() {
            blockers.extend(self.new_log_blocker().await?);
        }
        refuse(blockers)
    }
    pub(super) async fn signing_author(&self) -> Result<&identity::NodeAuthor, Error> {
        match &self.node_author {
            Some(author) => Ok(author),
            None => Err(self.missing_line_node().await),
        }
    }
    pub(super) async fn missing_line_node(&self) -> Error {
        match self.line_node_blockers().await {
            Ok(blockers) if blockers.is_empty() => denied("this device follows no tip to write on"),
            Ok(blockers) => Error::Blocked(blockers),
            Err(error) => error,
        }
    }
    async fn pending_heads(
        &self,
        pending: &mut PendingCounts,
        after: (Vec<u8>, Vec<u8>),
        limit: usize,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT h.scope,h.author,h.sequence,o.hash,h.n,q.reason FROM (SELECT scope,author,min(sequence) AS sequence,count(*) AS n FROM secure_operations INDEXED BY secure_operations_pending WHERE status='pending' AND (scope,author)>(?,?) GROUP BY scope,author ORDER BY scope,author LIMIT ?) h CROSS JOIN secure_operations o INDEXED BY secure_operations_scope ON o.author=h.author AND o.scope=h.scope AND o.sequence=h.sequence LEFT JOIN secure_quarantine q ON q.hash=o.hash ORDER BY h.scope,h.author",
                    bindings(vec![
                        SqlValue::Blob(after.0),
                        SqlValue::Blob(after.1),
                        SqlValue::Integer(limit as i64),
                    ]),
                )
                .await?,
        )
        .await?;
        let mut last = None;
        let full = records.len() == limit;
        for record in records {
            let [
                SqlValue::Blob(scope),
                SqlValue::Blob(author),
                SqlValue::Integer(sequence),
                SqlValue::Blob(hash),
                SqlValue::Integer(count),
                failure,
            ] = record.as_slice()
            else {
                return Err(Error::Corrupt("pending operation".into()));
            };
            last = Some((scope.clone(), author.clone()));
            let head = (*sequence, hash.clone(), scope.clone(), author.clone());
            let Some((first, hash, ..)) = self.first_not_set_apart(head).await? else {
                continue;
            };
            let later;
            let (count, failure) = if first == *sequence {
                (count, failure)
            } else {
                later = self.pending_from(scope, author, first, &hash).await?;
                (&later.0, &later.1)
            };
            let scope: ResourceScope = decode(scope)?;
            if let SqlValue::Text(reason) = failure {
                *pending
                    .quarantined
                    .entry((scope_label(&scope), reason.clone()))
                    .or_default() += *count as u64;
                continue;
            }
            let hash = checkpoint::hash_of(&hash)?;
            let reason = self
                .waits
                .get(&hash)
                .copied()
                .unwrap_or(WaitReason::Unexamined);
            if let Some((author, stamp)) = self.ahead.get(&hash) {
                let seconds = stamp.saturating_sub(micros()?).div_ceil(1_000_000);
                let entry = pending
                    .ahead
                    .entry((scope_label(&scope), author.to_hex()))
                    .or_default();
                entry.0 += *count as u64;
                entry.1 = entry.1.max(seconds);
                continue;
            }
            *pending
                .counts
                .entry((scope_label(&scope), reason))
                .or_default() += *count as u64;
        }
        Ok(last.filter(|_| full))
    }
    async fn pending_from(
        &self,
        scope: &[u8],
        author: &[u8],
        first: i64,
        hash: &[u8],
    ) -> Result<(i64, SqlValue), Error> {
        let records = collect_rows(self.conn.query(
            "SELECT count(*),(SELECT reason FROM secure_quarantine WHERE hash=?) FROM secure_operations INDEXED BY secure_operations_pending WHERE status='pending' AND scope=? AND author=? AND sequence>=?",
            bindings(vec![
                SqlValue::Blob(hash.to_vec()),
                SqlValue::Blob(scope.to_vec()),
                SqlValue::Blob(author.to_vec()),
                SqlValue::Integer(first),
            ]),
        ).await?).await?;
        match records.first().map(Vec::as_slice) {
            Some([SqlValue::Integer(count), failure]) => Ok((*count, failure.clone())),
            _ => Err(Error::Corrupt("pending operation".into())),
        }
    }
    async fn scope_state_blockers(&self) -> Result<Vec<Blocker>, Error> {
        let mut blockers = Vec::new();
        let mut staged = BTreeSet::new();
        for record in rows(
            &self.conn,
            "SELECT s.scope,r.signed,r.complete FROM secure_rebootstrap r CROSS JOIN secure_scope_state s ON s.id=r.scope WHERE r.direct=1",
        )
        .await?
        {
            let [
                SqlValue::Blob(scope),
                SqlValue::Blob(signed),
                SqlValue::Integer(complete),
            ] = record.as_slice()
            else {
                return Err(Error::Corrupt("staged import".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            staged.insert(scope);
            blockers.push(blocker(
                scope_label(&scope),
                BlockerKind::StagedImport {
                    sealed: SignedCheckpoint::from_bytes(signed)?
                        .statement
                        .seal
                        .is_some(),
                    pages_complete: *complete == 1,
                },
                ClearsBy::AnyPeer,
            ));
        }
        for scope in &self.bootstrap_intent {
            if !staged.contains(scope) && self.import_incomplete(*scope).await? {
                blockers.push(blocker(
                    scope_label(scope),
                    BlockerKind::Importing,
                    ClearsBy::AnyPeer,
                ));
            }
        }
        for record in rows(&self.conn, "SELECT scope FROM secure_restoration_guards").await? {
            let [SqlValue::Blob(scope)] = record.as_slice() else {
                return Err(Error::Corrupt("restoration guard".into()));
            };
            let scope = decode::<ResourceScope>(scope)?;
            if !self.holds(scope).await? {
                continue;
            }
            blockers.push(blocker(
                scope_label(&scope),
                BlockerKind::RestorationGuard,
                ClearsBy::AnyPeer,
            ));
        }
        Ok(blockers)
    }
    pub(super) async fn finalization_blocker(
        &mut self,
        domain: Scope,
    ) -> Result<Option<Blocker>, Error> {
        if self.workspace.followed.as_ref().map(|(scope, _)| *scope) != Some(domain) {
            return Ok(None);
        }
        let time = now()?;
        if !self.device_credential_valid(time) {
            self.finalization_observation = Default::default();
            return Ok(None);
        }
        let Some(wait) = self.finalization_waits(domain).await? else {
            self.finalization_observation.clear(domain);
            return Ok(None);
        };
        let mut current = blocker(domain_label(&domain), wait.reason.blocker(), wait.clears_by);
        let observation = &mut self.finalization_observation;
        current.since = Some(observation.observe(domain, &current.kind, time));
        if let BlockerKind::MissingFrames { gap } = &current.kind
            && !observation.replies.is_empty()
        {
            let own = PeerId::of(self.config.node.public_key());
            let peers = self
                .known_peers
                .placement_peers()
                .filter(|peer| **peer != own && !self.config.revocations.revokes_reference(peer))
                .copied()
                .collect();
            observation.retain_peers(&peers);
            current.clears_by = observation.source(&peers, gap);
        }
        Ok(Some(current))
    }
}

#[derive(Default)]
struct PendingCounts {
    counts: BTreeMap<(String, WaitReason), u64>,
    quarantined: BTreeMap<(String, String), u64>,
    ahead: BTreeMap<(String, String), (u64, u64)>,
}
impl PendingCounts {
    fn blockers(self) -> Vec<Blocker> {
        let undecryptable = |reason: &str| reason == super::quarantine::UNDECRYPTABLE;
        self.counts
            .into_iter()
            .map(|((scope, reason), count)| {
                blocker(
                    scope,
                    BlockerKind::PendingFrames { reason, count },
                    reason.clears_by(),
                )
            })
            .chain(
                self.quarantined
                    .into_iter()
                    .map(|((scope, reason), count)| {
                        let clears_by = if undecryptable(&reason) {
                            ClearsBy::AnyPeer
                        } else {
                            ClearsBy::LocalWork
                        };
                        blocker(scope, BlockerKind::Quarantined { reason, count }, clears_by)
                    }),
            )
            .chain(
                self.ahead
                    .into_iter()
                    .map(|((scope, node), (count, seconds))| {
                        blocker(
                            scope,
                            BlockerKind::ClockAhead {
                                node,
                                count,
                                seconds,
                            },
                            ClearsBy::Clock,
                        )
                    }),
            )
            .collect()
    }
}

const PENDING_HEADS: usize = if cfg!(test) { 1 } else { 64 };
const BLOCKER_PASSES: usize = 4;
const LISTING_TABLES: &[&str] = &[
    "secure_scope_state",
    "secure_position_ranges",
    "secure_logs",
];

struct BlockerSource {
    writes: Arc<crate::sqlite::Writes>,
    tables: Vec<String>,
    count: u64,
    authority: u64,
    tip: TipId,
}
impl BlockerSource {
    fn start<A: RowApplication>(inner: &Inner<A>) -> Result<Self, Error> {
        let names = inner.conn.names();
        let tables: Vec<String> = STATE_TABLES
            .iter()
            .chain(LISTING_TABLES)
            .map(|table| names.physical(table).unwrap_or(table).to_owned())
            .collect();
        let writes = inner
            .conn
            .connection()
            .watch_writes(tables.iter().map(|table| (table.clone(), true)))?;
        Ok(Self {
            count: writes.selected_count(tables.iter().map(|table| (table.as_str(), true))),
            writes,
            tables,
            authority: inner.authority,
            tip: inner.workspace.tip,
        })
    }
    fn check<A: RowApplication>(&self, inner: &Inner<A>) -> Result<(), Error> {
        let count = self
            .writes
            .selected_count(self.tables.iter().map(|table| (table.as_str(), true)));
        if count != self.count
            || self.authority != inner.authority
            || self.tip != inner.workspace.tip
        {
            return Err(Error::RetryExhausted);
        }
        Ok(())
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn awaiting_listed_checkpoint(
        &self,
        domain: Scope,
    ) -> Result<BTreeSet<ResourceScope>, Error> {
        self.inner
            .lock(Class::Background)
            .await
            .awaiting_listed_checkpoint(domain)
            .await
    }
    pub async fn blockers(&self) -> Result<Vec<Blocker>, Error> {
        for _ in 0..BLOCKER_PASSES {
            match self.blocker_pass().await {
                Err(Error::RetryExhausted) => continue,
                result => return result,
            }
        }
        let mut inner = self.inner.lock(Class::Background).await;
        #[cfg(any(test, feature = "qualification"))]
        inner
            .flusher
            .measurements
            .work(super::lock::WorkUnit::ScanFallback, 1);
        let mut blockers = Vec::new();
        for domain in blocker_domains(&inner) {
            blockers.extend(inner.domain_listing(domain).await?);
        }
        blockers.extend(inner.state_listing().await?);
        let mut pending = PendingCounts::default();
        let mut after = (Vec::new(), Vec::new());
        while let Some(last) = inner
            .pending_heads(&mut pending, after, usize::MAX >> 1)
            .await?
        {
            after = last;
        }
        Ok(listed(blockers, pending))
    }
    async fn blocker_pass(&self) -> Result<Vec<Blocker>, Error> {
        let (source, domains) = {
            let inner = self.inner.lock(Class::Background).await;
            (BlockerSource::start(&inner)?, blocker_domains(&inner))
        };
        let step = async || {
            rocky_platform::task::yield_now().await;
            let inner = self.inner.lock(Class::Background).await;
            source.check(&inner)?;
            Ok::<_, Error>(inner)
        };
        let mut blockers = Vec::new();
        for domain in domains {
            blockers.extend(step().await?.domain_listing(domain).await?);
        }
        blockers.extend(step().await?.state_listing().await?);
        let mut pending = PendingCounts::default();
        let mut after = (Vec::new(), Vec::new());
        loop {
            let inner = step().await?;
            match inner
                .pending_heads(&mut pending, after, PENDING_HEADS)
                .await?
            {
                Some(last) => after = last,
                None => return Ok(listed(blockers, pending)),
            }
        }
    }
}

pub(super) fn hex(bytes: &Commitment) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn blocker_domains<A: RowApplication>(inner: &Inner<A>) -> BTreeSet<Scope> {
    let mut domains: BTreeSet<Scope> = inner.graphs.keys().copied().collect();
    if let Some(typed) = &inner.workspace.typed {
        domains.insert(typed.domain);
    }
    domains
}
fn listed(mut blockers: Vec<Blocker>, pending: PendingCounts) -> Vec<Blocker> {
    blockers.extend(pending.blockers());
    let awaits_a_base: BTreeSet<_> = blockers
        .iter()
        .filter(|blocker| {
            matches!(
                blocker.kind,
                BlockerKind::Importing
                    | BlockerKind::StagedImport { .. }
                    | BlockerKind::SealRebootstrap { .. }
                    | BlockerKind::UnlistedCheckpoint { .. }
            )
        })
        .map(|blocker| blocker.scope.clone())
        .collect();
    blockers.retain(|blocker| {
        !matches!(blocker.kind, BlockerKind::OnlyInPeersBase { .. })
            || !awaits_a_base.contains(&blocker.scope)
    });
    blockers.sort();
    blockers.dedup();
    blockers
}
impl<A: RowApplication> Inner<A> {
    async fn domain_listing(&mut self, domain: Scope) -> Result<Vec<Blocker>, Error> {
        let mut blockers = self.workspace_blockers(domain).await?;
        if self.graphs.contains_key(&domain) {
            blockers.extend(self.finalization_blocker(domain).await?);
        }
        Ok(blockers)
    }
    async fn state_listing(&self) -> Result<Vec<Blocker>, Error> {
        let mut blockers = self.line_node_blockers().await?;
        blockers.extend(self.new_log_blocker().await?);
        blockers.extend(self.scope_state_blockers().await?);
        blockers.extend(self.lane_blockers().await?);
        blockers.extend(self.writes_only_in_peers_bases().await?);
        Ok(blockers)
    }
}
