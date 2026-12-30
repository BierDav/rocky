use super::checkpoint::{
    CHECKPOINT_FORMAT, CheckpointStatement, LogPosition, Overlay, PruneBlock, Pruning,
    STEP_OPERATIONS, STEP_ROWS, SetSummary, Sets,
};
use super::*;
use rocky_core::Scope;
use rocky_credentials::SignedSeal;
mod anchors;
mod base_transition;
pub(super) use base_transition::{IncrementalBaseTransition, SCHEMA as TRANSITION_SCHEMA};
mod closed_cut;
mod cuts;
pub(super) use closed_cut::{author_mark, names, names_its_transaction, waits_for_a_later_seal};
pub(crate) use cuts::TABLES_WITH_UNPROVEN_CUTS;
pub(super) use history_transition::SCHEMA as HISTORY_SCHEMA;
mod history_transition;
mod incremental;
mod indexed;
pub(super) mod left_out;
pub(crate) use left_out::LEFT_OUT_OF_BASE;
mod oracle;
mod row_positions;
pub(super) use indexed::check_schema as check_incremental_schema;
mod readiness;
pub(super) use readiness::TableIntroductions;
pub(super) mod rebootstrap;
mod relief;
mod unlisted;
mod verdicts;
#[cfg(test)]
pub(crate) use rebootstrap::LISTING_SCANS;
pub(crate) use rebootstrap::TableShortOfASeal;
pub use rebootstrap::{FrameReplay, SealRebootstrap};
pub(super) use rebootstrap::{ListedOnPath, ListingContext};
pub use unlisted::UnlistedCandidate;
pub(crate) use unlisted::UnlistedRepair;
pub(in crate::replica) use unlisted::{InstallGate, UnlistedGate};
pub(super) use verdicts::SCHEMA as VERDICT_SCHEMA;
#[cfg(test)]
pub(crate) use verdicts::VERDICT_WAITS;

pub const ARRIVED_SEALS_PER_PASS: usize = 4;
const MAX_IDLE_BASE_LAG: usize = 8;
const SNAPSHOT_WAIT: &str = "compaction waits for the replayed rows at the seal";

pub(super) const FIRST_DEAD_ROW: &str =
    "SELECT 1 FROM secure_rows INDEXED BY secure_rows_dead WHERE scope=? AND live=0 LIMIT 1";
pub(super) const NEXT_DEAD_ROWS: &str = "SELECT row,fields FROM secure_rows INDEXED BY secure_rows_dead WHERE scope=(SELECT id FROM secure_scope_state WHERE scope=?1) AND row>?2 AND live=0 ORDER BY row LIMIT ?3";

pub(super) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS secure_seal_anchors(scope INTEGER PRIMARY KEY,frontier BLOB NOT NULL) WITHOUT ROWID",
    FINALIZED,
    "CREATE INDEX IF NOT EXISTS secure_compacted_era ON secure_finalized(domain,depth) WHERE compacted=1",
    SEAL_BOUNDS,
    "CREATE INDEX IF NOT EXISTS secure_seal_era ON secure_seal_bounds(domain,depth)",
    "CREATE INDEX IF NOT EXISTS secure_seal_position ON secure_seal_bounds(scope,position,depth)",
    "CREATE INDEX IF NOT EXISTS secure_unpositioned_cuts ON secure_seal_bounds(domain,scope) WHERE position IS NULL",
    SEAL_DROPS,
    COMPACTION_LOST,
];
const FINALIZED: &str = "CREATE TABLE IF NOT EXISTS secure_finalized(domain BLOB NOT NULL,depth INTEGER NOT NULL,seal BLOB NOT NULL,compacted INTEGER NOT NULL,PRIMARY KEY(domain,depth)) WITHOUT ROWID";
const SEAL_BOUNDS: &str = "CREATE TABLE IF NOT EXISTS secure_seal_bounds(scope INTEGER NOT NULL,depth INTEGER NOT NULL,position INTEGER,seal BLOB NOT NULL,domain BLOB NOT NULL,PRIMARY KEY(scope,depth)) WITHOUT ROWID";
const SEAL_DROPS: &str = "CREATE TABLE IF NOT EXISTS secure_seal_drops(scope INTEGER NOT NULL,depth INTEGER NOT NULL,row BLOB NOT NULL,fields BLOB,seal BLOB NOT NULL,PRIMARY KEY(scope,depth,row)) WITHOUT ROWID";
const COMPACTION_LOST: &str = "CREATE TABLE IF NOT EXISTS secure_compaction_lost(domain BLOB PRIMARY KEY,seal BLOB NOT NULL) WITHOUT ROWID";

impl checkpoint::CheckpointStatement {
    fn empty_partition_off(&self, seal: Commitment) -> bool {
        self.partition.is_some() && self.frontier.is_empty() && self.seal != Some(seal)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SealCut {
    pub(super) depth: i64,
    pub(super) position: i64,
    pub(super) seal: Commitment,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Finalized {
    depth: i64,
    seal: Commitment,
    compacted: bool,
}

pub(crate) const DEVICE_CREDENTIAL_EXPIRED: &str =
    "the device credential expired; renew it to continue compaction";

pub(super) const LINE_KEY_RETIRED: &str =
    "the line key is no longer valid, replace it to continue compaction";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompactReport {
    pub finalized: Option<Commitment>,
    pub compacted: Option<Commitment>,
    pub pruned: u64,
    pub waiting: Option<String>,
    pub blocked: Vec<(ResourceScope, PruneBlock)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompactionStatus {
    pub finalized: Option<Commitment>,
    pub compacted: Option<Commitment>,
    pub uncompacted: Vec<Commitment>,
    pub waiting: Option<String>,
    pub rebootstrap: Option<Commitment>,
}

enum Proof {
    Unchanged,
    Advanced,
    Waits(FinalizationWait),
}

pub(super) struct FinalizationWait {
    pub(super) reason: FinalizationReason,
    pub(super) clears_by: rocky_core::ClearsBy,
}

pub(super) enum FinalizationReason {
    Message(String),
    Missing(rocky_core::MissingFrames, Option<String>),
    Verdict {
        reason: &'static str,
        scopes: BTreeSet<ResourceScope>,
    },
}
fn verdict_message(reason: &str, scopes: &BTreeSet<ResourceScope>) -> String {
    let scopes: Vec<_> = scopes.iter().map(rocky_core::scope_label).collect();
    format!("{reason} in {}", scopes.join(", "))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Finalizing {
    Sealing,
    Rehearsal,
}

#[derive(Default)]
pub(super) struct FinalizationProgress {
    pub(super) finalized: usize,
    pub(super) stated: bool,
    pub(super) waiting: Option<String>,
    yielded: bool,
}
impl FinalizationProgress {
    fn waits(self, reason: impl Into<String>) -> Self {
        Self {
            waiting: Some(reason.into()),
            ..self
        }
    }
}
impl FinalizationReason {
    fn message(self) -> String {
        match self {
            Self::Message(message) => message,
            Self::Missing(gap, detail) => detail.unwrap_or_else(|| gap.to_string()),
            Self::Verdict { reason, scopes } => verdict_message(reason, &scopes),
        }
    }
    pub(super) fn blocker(&self) -> rocky_core::BlockerKind {
        match self {
            Self::Message(reason) => rocky_core::BlockerKind::FinalizationWaiting {
                reason: reason.clone(),
            },
            Self::Missing(gap, _) => rocky_core::BlockerKind::MissingFrames { gap: gap.clone() },
            Self::Verdict { reason, scopes } => rocky_core::BlockerKind::FinalizationWaiting {
                reason: verdict_message(reason, scopes),
            },
        }
    }
}
impl FinalizationWait {
    fn peer(reason: String) -> Self {
        Self {
            reason: FinalizationReason::Message(reason),
            clears_by: rocky_core::ClearsBy::AnyPeer,
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Recompaction {
    domain: Scope,
    seal: Commitment,
    changes: u64,
    authority: u64,
    tip: TipId,
    epoch: u64,
    keys: usize,
    custody: BTreeSet<ResourceScope>,
    revocations: Commitment,
}

#[derive(PartialEq, Eq)]
struct UnlockedWork {
    changes: u64,
    epoch: u64,
    revocations: Commitment,
}

impl<A: RowApplication> Inner<A> {
    fn recompaction(
        &self,
        domain: Scope,
        seal: Commitment,
        credential_time: u64,
    ) -> Result<Recompaction, Error> {
        Ok(Recompaction {
            domain,
            seal,
            changes: self.conn.connection().total_changes()?,
            authority: self.authority,
            tip: self.workspace.tip,
            epoch: self.context_epoch.load(Ordering::Relaxed),
            keys: self.config.keys.len(),
            custody: self.custody_scopes(credential_time)?,
            revocations: self.revocation_digest()?,
        })
    }
    fn changes_while_unlocked(&self) -> Result<UnlockedWork, Error> {
        Ok(UnlockedWork {
            changes: self.conn.connection().total_changes()?,
            epoch: self.context_epoch.load(Ordering::Relaxed),
            revocations: self.revocation_digest()?,
        })
    }
    pub(super) fn path_seals(&self, domain: Scope) -> Result<Arc<[SignedSeal]>, Error> {
        Ok(self.followed_path(domain)?.seals)
    }
    pub(super) fn path_ids(&self, domain: Scope) -> Result<Arc<[Commitment]>, Error> {
        Ok(self.followed_path(domain)?.ids)
    }
    pub(super) fn followed_path(&self, domain: Scope) -> Result<super::tips::FollowedPath, Error> {
        let Some(graph) = self.graphs.get(&domain) else {
            return Ok(Default::default());
        };
        if self.workspace.followed.as_ref().map(|(scope, _)| *scope) != Some(domain) {
            return Ok(Default::default());
        }
        self.path_at(graph, self.workspace.tip)
    }
    pub(super) fn path_at(
        &self,
        graph: &rocky_credentials::TipGraph,
        tip: TipId,
    ) -> Result<super::tips::FollowedPath, Error> {
        let mut cache = self
            .graph_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (graph.scope, tip);
        if let Some(path) = cache.paths.get(&key) {
            return Ok(path.clone());
        }
        let seals = tip_path_seals(graph, tip)?;
        let ids = seals
            .iter()
            .map(|seal| seal.id().map_err(credential))
            .collect::<Result<Vec<_>, _>>()?;
        let mut continuations = HashMap::new();
        let mut start = 0;
        let open = seals
            .last()
            .is_none_or(|last| last.statement.tip != tip)
            .then_some(tip);
        for (index, current) in seals
            .iter()
            .map(|seal| seal.statement.tip)
            .chain(open)
            .enumerate()
        {
            if index > 0 {
                let prior = &seals[index - 1].statement;
                if current != TipId(ids[index - 1])
                    || !matches!(prior.action,rocky_credentials::SealAction::Continue { schema }
                        if graph.schema_any(prior.tip).ok() == Some(schema))
                {
                    start = index;
                }
            }
            continuations.insert(current, (index, start));
        }
        let path = super::tips::FollowedPath {
            seals: seals.into(),
            continuations: Arc::new(continuations),
            indices: Arc::new(ids.iter().enumerate().map(|(at, id)| (*id, at)).collect()),
            ids: ids.into(),
        };
        cache.paths.insert(key, path.clone());
        Ok(path)
    }
    pub(super) fn path_index(
        &self,
        domain: Scope,
        seal: Commitment,
    ) -> Result<Option<usize>, Error> {
        Ok(self.followed_path(domain)?.indices.get(&seal).copied())
    }
    pub(super) async fn latest_finalized_on_path(
        &self,
        domain: Scope,
    ) -> Result<Option<Commitment>, Error> {
        let path = self.followed_path(domain)?;
        let mut stored = self
            .conn
            .query(
                "SELECT seal FROM secure_finalized WHERE domain=? ORDER BY depth DESC",
                [encode(&domain)?],
            )
            .await?;
        while let Some(row) = stored.next().await? {
            #[cfg(test)]
            self.finalized_expansions.fetch_add(1, Ordering::Relaxed);
            let id = checkpoint::row_of(&row.get::<Vec<u8>>(0)?)?;
            if path.indices.contains_key(&id) {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }
    async fn finalized(&self, domain: Scope) -> Result<Vec<Finalized>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT depth,seal,compacted FROM secure_finalized WHERE domain=? ORDER BY depth",
                    [encode(&domain)?],
                )
                .await?,
        )
        .await?;
        records
            .into_iter()
            .map(|record| match record.as_slice() {
                [
                    SqlValue::Integer(depth),
                    SqlValue::Blob(seal),
                    SqlValue::Integer(compacted),
                ] => Ok(Finalized {
                    depth: *depth,
                    seal: checkpoint::row_of(seal)?,
                    compacted: *compacted != 0,
                }),
                _ => Err(Error::Corrupt("finalized seal".into())),
            })
            .collect()
    }
    pub(in crate::replica) async fn finalized_through(
        &self,
        domain: Scope,
        required: Commitment,
    ) -> Result<bool, Error> {
        let Some(required) = self.path_index(domain, required)? else {
            return Ok(false);
        };
        let latest = self.finalized_row(
            "SELECT depth,seal FROM secure_finalized WHERE domain=? ORDER BY depth DESC LIMIT 1",
            vec![SqlValue::Blob(encode(&domain)?)],
        ).await?;
        let Some((_, last)) = latest else {
            return Ok(false);
        };
        Ok(self
            .path_index(domain, last)?
            .is_some_and(|at| required <= at)
            && self.compaction_lost(domain).await?.is_none())
    }

    pub(super) async fn finalized_depth(
        &self,
        domain: Scope,
        seal: Commitment,
    ) -> Result<Option<i64>, Error> {
        Ok(self
            .finalized(domain)
            .await?
            .into_iter()
            .find(|known| known.seal == seal)
            .map(|known| known.depth))
    }
    async fn finalized_row(
        &self,
        sql: &str,
        values: Vec<SqlValue>,
    ) -> Result<Option<(i64, Commitment)>, Error> {
        match collect_rows(self.conn.query(sql, bindings(values)).await?)
            .await?
            .first()
            .map(Vec::as_slice)
        {
            Some([SqlValue::Integer(depth), SqlValue::Blob(seal)]) => {
                Ok(Some((*depth, checkpoint::row_of(seal)?)))
            }
            None => Ok(None),
            _ => Err(Error::Corrupt("finalized seal".into())),
        }
    }
    pub(super) async fn finalized_seals(
        &self,
        domain: Scope,
    ) -> Result<Vec<(i64, Commitment)>, Error> {
        let finalized = self.finalized(domain).await?;
        let mut seals = Vec::with_capacity(finalized.len());
        if let Some(oldest) = finalized.first()
            && let Some(at) = self.path_index(domain, oldest.seal)?
        {
            for (index, seal) in self.path_ids(domain)?[..at].iter().enumerate() {
                let behind = i64::try_from(at - index)
                    .map_err(|_| Error::Corrupt("seal path depth".into()))?;
                let depth = oldest.depth - behind;
                if depth >= 1 {
                    seals.push((depth, *seal));
                }
            }
        }
        seals.extend(finalized.iter().map(|known| (known.depth, known.seal)));
        #[cfg(test)]
        self.finalized_expansions
            .fetch_add(seals.len() as u64, Ordering::Relaxed);
        Ok(seals)
    }
    pub(super) async fn seal_bounds(&self, id: i64) -> Result<Vec<SealCut>, Error> {
        self.read_cuts(
            vec![SqlValue::Integer(id)],
            "AND position IS NOT NULL ORDER BY depth",
        )
        .await
    }
    async fn read_cuts(
        &self,
        params: Vec<SqlValue>,
        selection: &'static str,
    ) -> Result<Vec<SealCut>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    format!(
                        "SELECT depth,position,seal FROM secure_seal_bounds WHERE scope=? {selection}"
                    ),
                    bindings(params),
                )
                .await?,
        )
        .await?;
        records
            .into_iter()
            .map(|record| match record.as_slice() {
                [
                    SqlValue::Integer(depth),
                    SqlValue::Integer(position),
                    SqlValue::Blob(seal),
                ] => Ok(SealCut {
                    depth: *depth,
                    position: *position,
                    seal: checkpoint::row_of(seal)?,
                }),
                _ => Err(Error::Corrupt("seal bound".into())),
            })
            .collect()
    }
    pub(super) async fn latest_cut(&self, id: i64) -> Result<Option<SealCut>, Error> {
        self.read_cuts(
            vec![SqlValue::Integer(id)],
            "AND position IS NOT NULL ORDER BY depth DESC LIMIT 1",
        )
        .await
        .map(|mut cuts| cuts.pop())
    }
    pub(super) async fn cut_at(&self, id: i64, depth: i64) -> Result<Option<SealCut>, Error> {
        self.read_cuts(
            vec![SqlValue::Integer(id), SqlValue::Integer(depth)],
            "AND depth=? AND position IS NOT NULL",
        )
        .await
        .map(|mut cuts| cuts.pop())
    }
    pub(super) async fn seal_finalized(&self, scope: ResourceScope) -> Result<bool, Error> {
        if !self.graphs.contains_key(&scope.domain) {
            return Ok(false);
        }
        let Some(id) = self.find_scope_id(scope).await? else {
            return Ok(false);
        };
        if self.latest_cut(id).await?.is_some() {
            return Ok(true);
        }
        Ok(self
            .checkpoint_record(id, true)
            .await?
            .and_then(|record| record.signed)
            .is_some_and(|signed| signed.statement.seal.is_some()))
    }
    pub(super) fn ignores_base(&self) -> bool {
        self.rebuilding_tip && !self.tip_base
    }
    pub(super) async fn replay_sealed(
        &self,
        request: checkpoint::ReplayRequest,
        sets: &mut Sets,
        ledger: &mut identity::IdentityLedger,
    ) -> Result<Option<i64>, Error> {
        let (id, overlay, after, through) =
            (request.id, request.overlay, request.after, request.through);
        let bounds = self.seal_bounds(id).await?;
        let end = bounds
            .iter()
            .map(|cut| cut.position)
            .filter(|position| *position > after && *position <= through)
            .min()
            .unwrap_or(through);
        let last = self
            .replay(
                checkpoint::ReplayRequest {
                    through: end,
                    ..request
                },
                sets,
                ledger,
            )
            .await?;
        if last == Some(end) {
            for cut in bounds.iter().filter(|cut| cut.position == end) {
                self.apply_drops(id, cut, overlay, sets).await?;
            }
        }
        Ok(last)
    }
    async fn apply_drops(
        &self,
        id: i64,
        cut: &SealCut,
        overlay: Overlay,
        sets: &mut Sets,
    ) -> Result<(), Error> {
        let drops = collect_rows(
            self.conn
                .query(
                    "SELECT row,fields FROM secure_seal_drops WHERE scope=? AND depth=? AND seal=? ORDER BY row",
                    bindings(vec![SqlValue::Integer(id),SqlValue::Integer(cut.depth),SqlValue::Blob(cut.seal.to_vec())]),
                )
                .await?,
        )
        .await?;
        for record in drops {
            let (row, fields) = match record.as_slice() {
                [SqlValue::Blob(row), SqlValue::Null] => (checkpoint::row_of(row)?, Vec::new()),
                [SqlValue::Blob(row), SqlValue::Blob(fields)] => {
                    (checkpoint::row_of(row)?, fields.clone())
                }
                _ => return Err(Error::Corrupt("seal drop".into())),
            };
            let old = self.replay_row(overlay, id, row).await?;
            match (&old, fields.is_empty()) {
                (Some(old), true) => sets.remove_stored(self, &row, old).await?,
                (old, false) => {
                    sets.replace_stored(self, &row, old.as_deref(), &fields)
                        .await?
                }
                (None, true) => continue,
            }
            self.conn
                .execute(
                    format!("INSERT OR REPLACE INTO {} VALUES(?,?,?)", overlay.table()),
                    bindings(vec![
                        SqlValue::Integer(id),
                        SqlValue::Blob(row.to_vec()),
                        SqlValue::Blob(fields),
                    ]),
                )
                .await?;
        }
        Ok(())
    }
    pub(super) async fn last_bound(&self, id: i64) -> Result<i64, Error> {
        if let Some(cut) = self.latest_cut(id).await? {
            return Ok(cut.position);
        }
        Ok(self
            .checkpoint_record(id, true)
            .await?
            .filter(|record| {
                record
                    .signed
                    .as_ref()
                    .is_some_and(|signed| signed.statement.seal.is_some())
            })
            .map_or(0, |record| record.position))
    }
    #[cfg(test)]
    pub(super) async fn scan_held_positions(
        &self,
        domain: Scope,
        scopes: &[(ResourceScope, Option<i64>)],
        held_scopes: &BTreeSet<ResourceScope>,
    ) -> Result<Positions, Error> {
        let mut held = BTreeMap::<WriterId, BTreeSet<u64>>::new();
        let mut last = BTreeMap::<(ResourceScope, WriterId), u64>::new();
        let ready: BTreeSet<ResourceScope> = scopes.iter().map(|(scope, _)| *scope).collect();
        let based = self.base_frontiers(domain, scopes, held_scopes).await?;
        for record in rows(
            &self.conn,
            "SELECT header,status='pending',0 FROM secure_operations UNION ALL SELECT header,0,0 FROM secure_voids UNION ALL SELECT header,0,1 FROM secure_placements",
        )
        .await?
        {
            let [SqlValue::Blob(bytes), SqlValue::Integer(pending), SqlValue::Integer(placed)] =
                record.as_slice()
            else {
                return Err(Error::Corrupt("frame header".into()));
            };
            let e = self.oracle_header(bytes)?;
            if e.scope.domain != domain {
                continue;
            }
            let Some(author) = e.author else { continue };
            if *pending != 0
                && ready.contains(&e.scope)
                && self.has_scope_key(e.scope)
                && self.visible_frame(
                    self.graph_for(domain)?,
                    e.tip,
                    author,
                    e.author_sequence,
                    self.workspace.tip,
                )?
            {
                continue;
            }
            if *placed != 0
                && held_scopes.contains(&e.scope)
                && ready.contains(&e.scope)
                && based
                    .get(&(e.scope, author))
                    .is_none_or(|covered| e.author_sequence > *covered)
            {
                continue;
            }
            held.entry(author).or_default().insert(e.author_sequence);
            if *placed != 0 {
                continue;
            }
            if ready.contains(&e.scope) {
                let mark = last.entry((e.scope, author)).or_insert(e.author_sequence);
                *mark = (*mark).max(e.author_sequence);
            }
        }
        Ok((held, last))
    }
    #[cfg(test)]
    pub(crate) async fn scan_positions_for_test(
        &self,
        domain: Scope,
        scopes: &[(ResourceScope, Option<i64>)],
        held: &BTreeSet<ResourceScope>,
    ) -> Result<Positions, Error> {
        let _oracle = self.position_oracles.start();
        self.scan_held_positions(domain, scopes, held).await
    }
    #[cfg(test)]
    pub(crate) async fn seal_waits_for_test(
        &self,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, Option<i64>)],
    ) -> Result<Option<String>, Error> {
        self.seal_waits(seal.statement.scope, seal, None, scopes, now()?)
            .await
            .map(|wait| wait.map(|wait| wait.reason.message()))
    }
    pub(in crate::replica) async fn seal_waits(
        &self,
        domain: Scope,
        seal: &SignedSeal,
        previous: Option<&SignedSeal>,
        scopes: &[(ResourceScope, Option<i64>)],
        credential_time: u64,
    ) -> Result<Option<FinalizationWait>, Error> {
        for (scope, _) in scopes {
            if self.import_incomplete(*scope).await? {
                return Ok(Some(FinalizationWait::peer(
                    "a scope is being imported".into(),
                )));
            }
        }
        if let Some(wait) = self
            .checkpoint_finalization_wait(domain, seal, scopes, credential_time)
            .await?
        {
            return Ok(Some(wait));
        }
        self.seal_coverage_waits_with_unverified(
            domain,
            seal,
            previous,
            scopes,
            None,
            credential_time,
        )
        .await
    }
    async fn finalization_wait(
        &mut self,
        domain: Scope,
        seal: &SignedSeal,
        previous: Option<&SignedSeal>,
        scopes: &[(ResourceScope, Option<i64>)],
        credential_time: u64,
    ) -> Result<Option<FinalizationWait>, Error> {
        let wait = self
            .unrecorded_wait(domain, seal, previous, scopes, credential_time)
            .await?;
        self.record_wait(domain, wait.as_ref(), credential_time);
        Ok(wait)
    }
    async fn unrecorded_wait(
        &mut self,
        domain: Scope,
        seal: &SignedSeal,
        previous: Option<&SignedSeal>,
        scopes: &[(ResourceScope, Option<i64>)],
        credential_time: u64,
    ) -> Result<Option<FinalizationWait>, Error> {
        match self
            .seal_waits(domain, seal, previous, scopes, credential_time)
            .await?
        {
            Some(wait) => Ok(Some(wait)),
            None => self.cut_wait(domain, seal, scopes).await,
        }
    }
    fn record_wait(
        &mut self,
        domain: Scope,
        wait: Option<&FinalizationWait>,
        credential_time: u64,
    ) {
        if let Some(wait) = wait {
            self.finalization_observation
                .observe(domain, &wait.reason.blocker(), credential_time);
        } else {
            self.finalization_observation.clear(domain);
        }
    }
    pub(in crate::replica) async fn seal_coverage_waits_with_unverified(
        &self,
        domain: Scope,
        seal: &SignedSeal,
        previous: Option<&SignedSeal>,
        scopes: &[(ResourceScope, Option<i64>)],
        known_unverified: Option<&BTreeSet<ResourceScope>>,
        credential_time: u64,
    ) -> Result<Option<FinalizationWait>, Error> {
        let seal_id = seal.id().map_err(credential)?;
        let at = self.path_index(domain, seal_id)?;
        let introductions = self.table_introductions(domain)?;
        let mut open = Vec::new();
        for (scope, id) in scopes {
            if introductions.before_table(scope.table, at) {
                continue;
            }
            if let Some(id) = id {
                let based_at = match self.base_seal(*id).await? {
                    Some(base) => self.path_index(domain, base)?,
                    None => None,
                };
                if based_at.is_some() && based_at >= at {
                    continue;
                }
                if based_at.is_none() && self.has_pruned_prefix(*scope).await? {
                    return Ok(Some(FinalizationWait::peer(Self::unverified_reason(
                        *scope,
                    ))));
                }
            }
            open.push((*scope, *id));
        }
        let unverified = match known_unverified {
            Some(unverified) => std::borrow::Cow::Borrowed(unverified),
            None => std::borrow::Cow::Owned(
                self.unverified_scopes_at(domain, credential_time)
                    .await?
                    .into_iter()
                    .map(|(scope, _)| scope)
                    .collect(),
            ),
        };
        let held_scopes = self.custody_scopes(credential_time)?;
        let (held, last) = self.held_positions(domain, &open, &held_scopes).await?;
        let frontier = self.resolved_frontier(seal)?;
        for (scope, id) in &open {
            if let Some(id) = id
                && self.has_scope_key(*scope)
                && self.has_seal_anchor(*id).await?
                && self.pending_at(*scope, seal, &frontier).await?
            {
                return Ok(Some(FinalizationWait::peer(Self::unverified_reason(
                    *scope,
                ))));
            }
            if let Some(id) = id
                && self.misses_left_out(*scope, *id).await?
            {
                return Ok(Some(FinalizationWait::peer(LEFT_OUT_OF_BASE.into())));
            }
            let previous = if unverified.contains(scope) {
                None
            } else {
                previous
            };
            if let Some((author, first_missing)) = self
                .blocking_gaps(
                    &frontier,
                    &self
                        .seal_starts(*id, previous, introductions.frontier(scope.table, at))
                        .await?,
                    *scope,
                    &held,
                    &last,
                    1,
                )
                .await?
                .into_iter()
                .next()
            {
                let unverified = unverified.contains(scope)
                    || match id {
                        Some(id) => self.has_seal_anchor(*id).await?,
                        None => false,
                    };
                let through = frontier
                    .iter()
                    .find(|mark| mark.author == author)
                    .ok_or_else(|| Error::Corrupt("missing seal author".into()))?
                    .sequence;
                return Ok(Some(FinalizationWait {
                    reason: FinalizationReason::Missing(
                        rocky_core::MissingFrames::new(author, first_missing, through, seal_id),
                        unverified.then(|| Self::unverified_reason(*scope)),
                    ),
                    clears_by: rocky_core::ClearsBy::AnyPeer,
                }));
            }
            if self.has_pruned_prefix(*scope).await? && id.is_none() {
                return Ok(Some(FinalizationWait::peer(Self::unverified_reason(
                    *scope,
                ))));
            }
        }
        Ok(None)
    }
    async fn seal_drops(
        &self,
        scope: ResourceScope,
        indexed: bool,
    ) -> Result<Vec<(Commitment, Option<Materialized>)>, Error> {
        if self.replayed_scope(scope) {
            return Ok(Vec::new());
        }
        let sql = if indexed {
            NEXT_DEAD_ROWS
        } else {
            "SELECT row,fields FROM secure_row_records WHERE scope=?1 AND row>?2 ORDER BY row LIMIT ?3"
        };
        let blob = encode(&scope)?;
        let mut drops = Vec::new();
        let mut after = Vec::new();
        loop {
            let records = collect_rows(
                self.conn
                    .query(
                        sql,
                        bindings(vec![
                            SqlValue::Blob(blob.clone()),
                            SqlValue::Blob(after.clone()),
                            SqlValue::Integer(STEP_ROWS as i64),
                        ]),
                    )
                    .await?,
            )
            .await?;
            if records.is_empty() {
                return Ok(drops);
            }
            for record in records {
                let [SqlValue::Blob(key), SqlValue::Blob(fields)] = record.as_slice() else {
                    return Err(Error::Corrupt("stored row".into()));
                };
                after = key.clone();
                if self.decode_record(fields).await?.deleted {
                    drops.push((checkpoint::row_of(key)?, None));
                }
            }
        }
    }
    async fn seal_changes(
        &self,
        domain: Scope,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, i64)],
        indexed: bool,
    ) -> Result<Vec<SealChange>, Error> {
        let graph = self.graph_for(domain)?;
        let mut paths = tips::SealPaths::sealed(seal);
        let mut changes = Vec::new();
        for (scope, id) in scopes {
            let bound = self.last_bound(*id).await?;
            let mut change = SealChange {
                scope: *scope,
                id: *id,
                bound,
                through: bound,
                excluded: BTreeMap::new(),
                changed: false,
                replayed: self.replayed_scope(*scope),
            };
            if self.sealed_by_base(*id, seal).await? {
                change.excluded = self.applied_after(*id, bound).await?;
            } else if indexed {
                (change.through, change.excluded) =
                    self.indexed_seal_cut(*scope, *id, bound, seal).await?;
            } else {
                let records = collect_rows(
                self.conn
                    .query(
                        "SELECT a.position,a.hash,o.header FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>? ORDER BY a.position",
                        [*id, bound],
                    )
                    .await?,
            )
            .await?;
                for record in records {
                    let [
                        SqlValue::Integer(position),
                        SqlValue::Blob(hash),
                        SqlValue::Blob(header),
                    ] = record.as_slice()
                    else {
                        return Err(Error::Corrupt(
                            "an applied operation after the last finalized seal is not retained"
                                .into(),
                        ));
                    };
                    let header: p2panda_core::Header<Extensions> = decode(header)?;
                    let e = &header.extensions;
                    let author = e
                        .author(&header.public_key)
                        .ok_or_else(|| denied("node author missing"))?;
                    if paths
                        .path::<A>(graph, e.tip)?
                        .admits(author, e.author_sequence)?
                    {
                        change.through = *position;
                    } else {
                        change.excluded.insert(*position, hash.clone());
                    }
                }
                if self
                    .exclude_dependents((*id, bound), seal, &mut change.excluded)
                    .await?
                {
                    change.through = self.last_included(*id, bound, &change.excluded).await?;
                }
            }
            changes.push(change);
        }
        self.keep_transactions_whole(self.seal_depth(domain, seal).await?, seal, &mut changes)
            .await?;
        for change in &mut changes {
            change.changed = change.through > change.bound || !change.excluded.is_empty();
            if !change.changed && !change.replayed {
                change.changed = if indexed {
                    self.has_indexed_seal_drops(change.id).await?
                } else {
                    !self.seal_drops(change.scope, false).await?.is_empty()
                };
            }
        }
        Ok(changes)
    }
}

type SkippedCut = (SignedSeal, Vec<(ResourceScope, Option<i64>)>);

struct SealChange {
    scope: ResourceScope,
    id: i64,
    bound: i64,
    through: i64,
    excluded: BTreeMap<i64, Vec<u8>>,
    changed: bool,
    replayed: bool,
}

fn offset(path: &[SignedSeal], finalized: &[Finalized]) -> Option<usize> {
    match finalized.first() {
        None => Some(0),
        Some(first) => path
            .iter()
            .position(|seal| seal.id().is_ok_and(|id| id == first.seal)),
    }
}

#[cfg(test)]
type Positions = (
    BTreeMap<WriterId, BTreeSet<u64>>,
    BTreeMap<(ResourceScope, WriterId), u64>,
);
impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) async fn blocking_gaps(
        &self,
        frontier: &[rocky_credentials::AuthorMark],
        starts: &BTreeMap<WriterId, u64>,
        scope: ResourceScope,
        held: &BTreeMap<WriterId, positions::Runs>,
        last: &BTreeMap<(ResourceScope, WriterId), u64>,
        limit: usize,
    ) -> Result<Vec<(WriterId, u64)>, Error> {
        let mut gaps = Vec::new();
        for mark in frontier {
            let from = starts.get(&mark.author).copied().unwrap_or(0);
            let positions = held.get(&mark.author);
            if from > mark.sequence || highest_missing(positions, from, mark.sequence).is_none() {
                continue;
            }
            let mut threshold = from;
            if last
                .get(&(scope, mark.author))
                .is_some_and(|end| *end > from)
            {
                threshold = threshold.max(self.contiguous_position(scope, mark.author).await?);
            }
            append_gaps(&mut gaps, mark, positions, threshold, limit);
            if gaps.len() >= limit {
                break;
            }
        }
        Ok(gaps)
    }
}
fn append_gaps(
    gaps: &mut Vec<(WriterId, u64)>,
    mark: &rocky_credentials::AuthorMark,
    positions: Option<&positions::Runs>,
    threshold: u64,
    limit: usize,
) {
    let mut expected = threshold;
    for (start, end) in positions.into_iter().flat_map(|p| p.0.iter()) {
        if *end < expected {
            continue;
        }
        if *start > mark.sequence {
            break;
        }
        while expected < *start && expected <= mark.sequence {
            gaps.push((mark.author, expected));
            if gaps.len() >= limit {
                return;
            }
            expected += 1;
        }
        expected = expected.max(end.saturating_add(1));
    }
    while expected <= mark.sequence {
        gaps.push((mark.author, expected));
        if gaps.len() >= limit {
            return;
        }
        let Some(next) = expected.checked_add(1) else {
            break;
        };
        expected = next;
    }
}

fn highest_missing(positions: Option<&positions::Runs>, from: u64, to: u64) -> Option<u64> {
    let mut expected = to;
    if let Some(positions) = positions {
        for (start, end) in positions.0.iter().rev() {
            if *start > expected {
                continue;
            }
            if *end < expected {
                return Some(expected);
            }
            if *start <= from {
                return None;
            }
            expected = start - 1;
        }
    }
    Some(expected)
}

impl<A: RowApplication> Inner<A> {
    async fn seal_depth(&self, domain: Scope, seal: &SignedSeal) -> Result<i64, Error> {
        let id = seal.id().map_err(credential)?;
        if let Some(depth) = self.finalized_depth(domain, id).await? {
            return Ok(depth);
        }
        if let Some((depth, _)) = self
            .finalized_seals(domain)
            .await?
            .into_iter()
            .find(|(_, known)| *known == id)
        {
            return Ok(depth);
        }
        match collect_rows(
            self.conn
                .query(
                    "SELECT COALESCE(MAX(depth),0)+1 FROM secure_finalized WHERE domain=?",
                    [encode(&domain)?],
                )
                .await?,
        )
        .await?
        .first()
        .map(Vec::as_slice)
        {
            Some([SqlValue::Integer(depth)]) => Ok(*depth),
            _ => Err(Error::Corrupt("finalized depth".into())),
        }
    }
    async fn move_excluded(&self, change: &SealChange) -> Result<(), Error> {
        for (position, hash) in &change.excluded {
            let births = collect_rows(self.conn.query("SELECT author,signer,sequence FROM secure_birth_positions WHERE scope=? AND position=?", [change.id, *position]).await?).await?;
            let touched = collect_rows(
                self.conn
                    .query(
                        "SELECT row FROM secure_row_positions WHERE position=?",
                        [*position],
                    )
                    .await?,
            )
            .await?;
            for row in &touched {
                let [SqlValue::Blob(row)] = row.as_slice() else {
                    return Err(Error::Corrupt("row position".into()));
                };
                self.conn
                    .execute(
                        "INSERT OR IGNORE INTO secure_finalization_rows VALUES(?,?)",
                        bindings(vec![
                            SqlValue::Integer(change.id),
                            SqlValue::Blob(row.clone()),
                        ]),
                    )
                    .await?;
            }
            self.conn
                .execute("DELETE FROM secure_applied WHERE position=?", [*position])
                .await?;
            self.conn
                .execute(
                    "INSERT INTO secure_applied(scope,hash) VALUES(?,?)",
                    bindings(vec![
                        SqlValue::Integer(change.id),
                        SqlValue::Blob(hash.clone()),
                    ]),
                )
                .await?;
            for birth in births {
                let [author, signer, sequence] = birth.as_slice() else {
                    return Err(Error::Corrupt("birth position".into()));
                };
                self.conn.execute("INSERT INTO secure_birth_positions SELECT ?,position,?,?,? FROM secure_applied WHERE hash=?", bindings(vec![SqlValue::Integer(change.id), author.clone(), signer.clone(), sequence.clone(), SqlValue::Blob(hash.clone())])).await?;
            }
            for row in touched {
                let [SqlValue::Blob(row)] = row.as_slice() else {
                    return Err(Error::Corrupt("row position".into()));
                };
                self.conn.execute("INSERT INTO secure_row_positions SELECT ?,?,position FROM secure_applied WHERE hash=?", bindings(vec![SqlValue::Integer(change.id), SqlValue::Blob(row.clone()), SqlValue::Blob(hash.clone())])).await?;
            }
        }
        Ok(())
    }
    async fn finalize_seal_impl(
        &mut self,
        domain: Scope,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, Option<i64>)],
        (incremental, finalizing): (bool, Finalizing),
        credential_time: u64,
    ) -> Result<(), Error> {
        let mut materialized = Vec::new();
        for (scope, _) in scopes {
            if self.deferred_at(*scope, seal).await? {
                continue;
            }
            let id = self.scope_id(*scope).await?;
            materialized.push((*scope, id));
            let ordinary = self
                .checkpoint_record(id, false)
                .await?
                .is_some_and(|record| {
                    record
                        .signed
                        .as_ref()
                        .is_none_or(|signed| signed.statement.seal.is_none())
                });
            if ordinary {
                self.clear_checkpoints(*scope, id).await?;
            }
        }
        let changes = self
            .seal_changes(domain, seal, &materialized, incremental)
            .await?;
        let settlement = self.settle(domain, seal, &changes).await?;
        if finalizing == Finalizing::Sealing
            && let Some(wait) = settlement.wait()
        {
            return Err(Error::Rejected(wait.reason.message()));
        }
        let depth = self.seal_depth(domain, seal).await?;
        let changed: Vec<&SealChange> = changes.iter().filter(|change| change.changed).collect();
        let restored: Vec<&SealChange> = changed
            .iter()
            .copied()
            .filter(|change| !change.replayed)
            .collect();
        self.conn
            .execute("DELETE FROM secure_finalization_rows", ())
            .await?;
        for change in &changed {
            self.move_excluded(change).await?;
        }
        let mut whole = BTreeSet::new();
        for change in &restored {
            let last = match collect_rows(
                self.conn
                    .query(
                        "SELECT COALESCE(MAX(position),0) FROM secure_applied WHERE scope=?",
                        [change.id],
                    )
                    .await?,
            )
            .await?
            .first()
            .map(Vec::as_slice)
            {
                Some([SqlValue::Integer(last)]) => *last,
                _ => return Err(Error::Corrupt("applied positions".into())),
            };
            if (incremental || !self.has_scope_key(change.scope))
                && change.excluded.is_empty()
                && change.through >= last
            {
                whole.insert(change.id);
            }
        }
        for change in restored.iter().filter(|change| !whole.contains(&change.id)) {
            if incremental {
                self.restore_seal_rows(change.scope, change.through).await?;
            } else {
                self.restore_rows(change.scope, change.through).await?;
            }
        }
        for change in restored.iter().filter(|change| !whole.contains(&change.id)) {
            if !incremental {
                self.reproject(change.scope).await?;
            }
        }
        let mut drops = Vec::new();
        for change in &restored {
            let mut rows = Vec::new();
            for (row, record) in self.seal_drops(change.scope, incremental).await? {
                let fields = match record {
                    Some(record) => Some(self.encode_record(&record).await?),
                    None => None,
                };
                rows.push((row, fields));
            }
            drops.push((change.scope, change.id, rows));
        }
        let unchanged: BTreeSet<i64> = drops
            .iter()
            .filter(|(_, id, rows)| whole.contains(id) && rows.is_empty())
            .map(|(_, id, _)| *id)
            .collect();
        if incremental {
            for (scope, id, rows) in &drops {
                for (row, fields) in rows {
                    self.conn
                        .execute(
                            "INSERT OR IGNORE INTO secure_finalization_rows VALUES(?,?)",
                            bindings(vec![SqlValue::Integer(*id), SqlValue::Blob(row.to_vec())]),
                        )
                        .await?;
                    self.replace_seal_row(*scope, *row, fields.as_deref())
                        .await?;
                }
            }
        }
        let before_known_seals = self
            .finalized(domain)
            .await?
            .first()
            .is_some_and(|oldest| depth < oldest.depth);
        if !before_known_seals {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_finalized VALUES(?,?,?,0)",
                    bindings(vec![
                        SqlValue::Blob(encode(&domain)?),
                        SqlValue::Integer(depth),
                        SqlValue::Blob(seal.id().map_err(credential)?.to_vec()),
                    ]),
                )
                .await?;
        }
        let cuts: Vec<_> = changes
            .iter()
            .filter(|change| change.replayed)
            .map(|change| (change.id, change.through))
            .collect();
        let seal_id = seal.id().map_err(credential)?;
        if !incremental
            || finalizing == Finalizing::Rehearsal
            || !self
                .advance_ordered_era(seal, &cuts, depth, &settlement.stated)
                .await?
        {
            self.order_behind_seal(&cuts, depth, &settlement.stated, credential_time)
                .await?;
        }
        for change in &changes {
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO secure_seal_bounds VALUES(?,?,?,?,?)",
                    bindings(vec![
                        SqlValue::Integer(change.id),
                        SqlValue::Integer(depth),
                        SqlValue::Integer(change.through),
                        SqlValue::Blob(seal_id.to_vec()),
                        SqlValue::Blob(encode(&domain)?),
                    ]),
                )
                .await?;
            self.seal_replayed(change.id, change.bound, change.through, seal_id)
                .await?;
            self.prune_shadowed_outcomes(Some(change.id)).await?;
        }
        self.note_unfollowed_verdicts(seal_id, &settlement).await?;
        if !before_known_seals {
            self.owe_verdicts(domain, depth, seal_id).await?;
        }
        let taken: Vec<_> = changes
            .iter()
            .filter(|change| change.replayed && !before_known_seals)
            .map(|change| (change.scope, change.id))
            .collect();
        self.take_seal_rows(seal_id, &taken).await?;
        for (_, id) in &taken {
            self.release_seal_rows(domain, *id, depth).await?;
        }
        for (_, id, rows) in drops {
            for (row, fields) in rows {
                self.conn
                    .execute(
                        "INSERT INTO secure_seal_drops VALUES(?,?,?,?,?)",
                        bindings(vec![
                            SqlValue::Integer(id),
                            SqlValue::Integer(depth),
                            SqlValue::Blob(row.to_vec()),
                            fields.map_or(SqlValue::Null, SqlValue::Blob),
                            SqlValue::Blob(seal_id.to_vec()),
                        ]),
                    )
                    .await?;
            }
        }
        for change in restored
            .iter()
            .filter(|change| !unchanged.contains(&change.id))
        {
            if incremental {
                self.replay_seal_tail(change.scope, change.through).await?;
                let ledger = self
                    .row_replay_ledger(change.scope, change.id, i64::MAX, self.workspace.tip)
                    .await?;
                self.replace_ledger(change.scope, ledger).await?;
            } else {
                self.restore_rows(change.scope, i64::MAX).await?;
                self.reproject(change.scope).await?;
            }
        }
        self.conn
            .execute("DELETE FROM secure_finalization_rows", ())
            .await?;
        if (depth as usize).is_multiple_of(MAX_IDLE_BASE_LAG) {
            self.prune_placements(seal, credential_time, Some(depth))
                .await?;
        }
        self.conn
            .execute(
                "UPDATE secure_metadata SET revision=revision+1 WHERE id=1",
                (),
            )
            .await?;
        Ok(())
    }
    pub(super) async fn finalize_ready(
        &mut self,
        domain: Scope,
        credential_time: u64,
    ) -> Result<FinalizationProgress, Error> {
        self.finalize_at_most(domain, usize::MAX, credential_time)
            .await
    }
    pub(super) async fn finalize_at_most(
        &mut self,
        domain: Scope,
        limit: usize,
        credential_time: u64,
    ) -> Result<FinalizationProgress, Error> {
        let span = tracing::debug_span!(
            "finalize",
            domain = rocky_core::domain_label(&domain),
            finalized = tracing::field::Empty,
            waiting = tracing::field::Empty,
            outcome = tracing::field::Empty
        );
        let result = tracing::Instrument::instrument(
            async {
                let mut progress = self
                    .finalize_ready_inner(domain, limit, credential_time)
                    .await?;
                progress.stated |= self
                    .state_finalized_verdicts(domain, credential_time)
                    .await?;
                Ok(progress)
            },
            span.clone(),
        )
        .await;
        if let Ok(progress) = &result {
            span.record("finalized", progress.finalized as u64);
            span.record("waiting", progress.waiting.is_some());
        }
        crate::network::trace::outcome(&span, &result);
        result
    }
    async fn finalize_ready_inner(
        &mut self,
        domain: Scope,
        limit: usize,
        credential_time: u64,
    ) -> Result<FinalizationProgress, Error> {
        let started = web_time::Instant::now();
        let mut progress = FinalizationProgress::default();
        if self.schema_switching().await? {
            return Ok(progress.waits("the schema switch is unfinished"));
        }
        if let Some(reason) = self
            .rederive_before_a_seal(domain, &mut progress, credential_time)
            .await?
        {
            return Ok(progress.waits(reason));
        }
        self.verdict_waits.remove(&domain);
        let mut held_back = BTreeSet::new();
        if !rows(&self.conn, "SELECT 1 FROM secure_pulled LIMIT 1")
            .await?
            .is_empty()
            && self.compaction_lost(domain).await?.is_none()
        {
            transaction!(self, |inner| {
                inner
                    .install_needed_pulled_at(domain, credential_time)
                    .await
            })?;
        }
        loop {
            if progress.finalized >= limit {
                return Ok(progress);
            }
            if progress.finalized > 0 && started.elapsed() >= std::time::Duration::from_millis(150)
            {
                progress.yielded = true;
                return Ok(progress);
            }
            if let Some(reason) = self
                .rederive_before_a_seal(domain, &mut progress, credential_time)
                .await?
            {
                return Ok(progress.waits(reason));
            }
            if self.compaction_lost(domain).await?.is_some() {
                return Ok(progress.waits("the compacted seal lost a race"));
            }
            if let Some((seal, behind)) = self
                .next_skipped_cut(domain, &held_back, credential_time)
                .await?
            {
                if let Some(wait) = self
                    .finalization_wait(domain, &seal, None, &behind, credential_time)
                    .await?
                {
                    let only_these_tables_wait = self
                        .answer_verdict_wait(&seal, &wait, &behind, &mut progress, credential_time)
                        .await?;
                    progress = progress.waits(wait.reason.message());
                    if only_these_tables_wait {
                        held_back.extend(behind.iter().map(|(scope, _)| *scope));
                        continue;
                    }
                    return Ok(progress);
                }
                if !self
                    .finalize_unless_a_key_is_missing(domain, &seal, &behind, credential_time)
                    .await?
                {
                    return Ok(progress.waits(super::replay::KEY_WAITS));
                }
                progress.finalized += 1;
                continue;
            }
            let path = self.path_seals(domain)?;
            let finalized = self.finalized(domain).await?;
            let Some(start) = offset(&path, &finalized) else {
                return Ok(progress.waits("the finalized seals left the path"));
            };
            let next = start + finalized.len();
            let Some(seal) = path.get(next).cloned() else {
                let proof = self
                    .prove_at_last_finalized(domain, &held_back, &mut progress, credential_time)
                    .await?;
                match proof {
                    Proof::Unchanged => {}
                    Proof::Advanced => self.record_wait(domain, None, credential_time),
                    Proof::Waits(wait) => {
                        self.record_wait(domain, Some(&wait), credential_time);
                        return Ok(progress.waits(wait.reason.message()));
                    }
                }
                return Ok(progress);
            };
            let previous = next
                .checked_sub(1)
                .and_then(|index| path.get(index))
                .cloned();
            let mut scopes = self.readiness_scopes_at(domain, credential_time).await?;
            scopes.retain(|(scope, _)| !held_back.contains(scope));
            if let Some(wait) = self
                .finalization_wait(domain, &seal, previous.as_ref(), &scopes, credential_time)
                .await?
            {
                self.answer_verdict_wait(&seal, &wait, &scopes, &mut progress, credential_time)
                    .await?;
                if matches!(
                    self.prove_at_last_finalized(
                        domain,
                        &held_back,
                        &mut progress,
                        credential_time
                    )
                    .await?,
                    Proof::Advanced
                ) {
                    continue;
                }
                return Ok(progress.waits(wait.reason.message()));
            }
            self.cut_wal().await;
            if !self
                .finalize_unless_a_key_is_missing(domain, &seal, &scopes, credential_time)
                .await?
            {
                return Ok(progress.waits(super::replay::KEY_WAITS));
            }
            #[cfg(test)]
            if let Some(finalized) = self.seal_finalized_hook.take() {
                finalized();
            }
            progress.finalized += 1;
        }
    }
    async fn rederive_before_a_seal(
        &mut self,
        domain: Scope,
        progress: &mut FinalizationProgress,
        credential_time: u64,
    ) -> Result<Option<String>, Error> {
        let (rederived, waits) = self.retry_rederive_at(domain, credential_time).await?;
        progress.finalized += usize::from(rederived);
        if !self
            .rederive_marked
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Ok(waits);
        }
        let unproven = self
            .tables_with_unproven_cuts(domain, credential_time)
            .await?;
        if let Some(wait) = unproven.wait {
            self.record_wait(domain, Some(&wait), credential_time);
            return Ok(Some(wait.reason.message()));
        }
        Ok(waits)
    }
    async fn finalize_unless_a_key_is_missing(
        &mut self,
        domain: Scope,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, Option<i64>)],
        credential_time: u64,
    ) -> Result<bool, Error> {
        match transaction!(self, |inner| inner
            .finalize_seal(domain, seal, scopes, credential_time)
            .await)
        {
            Err(Error::Rejected(reason)) if reason == super::replay::KEY_WAITS => Ok(false),
            finalized => finalized.map(|()| true),
        }
    }
    async fn prove_at_last_finalized(
        &mut self,
        domain: Scope,
        held_back: &BTreeSet<ResourceScope>,
        progress: &mut FinalizationProgress,
        credential_time: u64,
    ) -> Result<Proof, Error> {
        let mut unverified = self.unverified_scopes_at(domain, credential_time).await?;
        unverified.retain(|(scope, _)| !held_back.contains(scope));
        let finalized = self.finalized(domain).await?;
        let (false, Some(last)) = (unverified.is_empty(), finalized.last()) else {
            return Ok(Proof::Unchanged);
        };
        let seal = self
            .graph_for(domain)?
            .seal_by_id(last.seal)
            .map_err(credential)?
            .clone();
        if let Some(wait) = self
            .unrecorded_wait(domain, &seal, None, &unverified, credential_time)
            .await?
        {
            self.answer_verdict_wait(&seal, &wait, &unverified, progress, credential_time)
                .await?;
            return Ok(Proof::Waits(wait));
        }
        if !self
            .finalize_unless_a_key_is_missing(domain, &seal, &unverified, credential_time)
            .await?
        {
            return Ok(Proof::Waits(FinalizationWait::peer(
                super::replay::KEY_WAITS.into(),
            )));
        }
        let proven = self
            .unverified_scopes_at(domain, credential_time)
            .await?
            .iter()
            .filter(|(scope, _)| !held_back.contains(scope))
            .count()
            < unverified.len();
        progress.finalized += usize::from(proven);
        Ok(match proven {
            true => Proof::Advanced,
            false => Proof::Unchanged,
        })
    }
    async fn answer_verdict_wait(
        &mut self,
        seal: &SignedSeal,
        wait: &FinalizationWait,
        scopes: &[(ResourceScope, Option<i64>)],
        progress: &mut FinalizationProgress,
        credential_time: u64,
    ) -> Result<bool, Error> {
        let FinalizationReason::Verdict {
            scopes: waiting, ..
        } = &wait.reason
        else {
            return Ok(false);
        };
        let domain = seal.statement.scope;
        let seal_id = seal.id().map_err(credential)?;
        let waits = self.verdict_waits.entry(domain).or_default();
        for scope in waiting {
            waits.entry(*scope).or_insert(seal_id);
        }
        progress.stated |= transaction!(self, |inner| {
            inner
                .state_verdicts_decided_early(domain, seal, scopes, credential_time)
                .await
        })?;
        Ok(true)
    }
    async fn next_skipped_cut(
        &self,
        domain: Scope,
        held_back: &BTreeSet<ResourceScope>,
        credential_time: u64,
    ) -> Result<Option<SkippedCut>, Error> {
        let mut behind = Vec::new();
        for (scope, id) in self.unverified_scopes_at(domain, credential_time).await? {
            if let Some(id) = id
                && self.replayed_scope(scope)
                && !held_back.contains(&scope)
                && !self.base_off_path(scope, id).await?
            {
                behind.push((scope, id));
            }
        }
        if behind.is_empty() {
            return Ok(None);
        }
        let seals = self.finalized_seals(domain).await?;
        let graph = self.graph_for(domain)?;
        let mut first: Option<(i64, SkippedCut)> = None;
        for (scope, id) in behind {
            let uncovered = self.uncovered_marks(id).await?;
            if uncovered.is_empty() {
                continue;
            }
            let base = self.base_seal(id).await?;
            let covered = seals
                .iter()
                .filter(|(_, seal)| Some(*seal) == base)
                .map(|(depth, _)| *depth)
                .chain(self.latest_cut(id).await?.map(|cut| cut.depth))
                .max()
                .unwrap_or(0);
            for (depth, seal) in seals.iter().filter(|(depth, _)| *depth > covered) {
                if first.as_ref().is_some_and(|(first, _)| first < depth) {
                    break;
                }
                let seal = graph.seal_by_id(*seal).map_err(credential)?;
                let covers_one = self.resolved_frontier(seal)?.iter().any(|mark| {
                    uncovered
                        .get(&mark.author)
                        .is_some_and(|earliest| *earliest <= mark.sequence)
                });
                if !covers_one || self.deferred_at(scope, seal).await? {
                    continue;
                }
                match &mut first {
                    Some((first, (_, scopes))) if first == depth => {
                        scopes.push((scope, Some(id)));
                    }
                    _ => first = Some((*depth, (seal.clone(), vec![(scope, Some(id))]))),
                }
                break;
            }
        }
        Ok(first.map(|(_, cut)| cut))
    }
    async fn uncovered_marks(&self, id: i64) -> Result<BTreeMap<WriterId, u64>, Error> {
        let corrupt = || Error::Corrupt("uncovered position".into());
        collect_rows(
            self.conn
                .query(
                    "SELECT p.author,MIN(p.sequence) FROM secure_applied a JOIN secure_position_sources p ON p.hash=a.hash AND p.kind=0 WHERE a.scope=? AND a.position>? GROUP BY p.author",
                    [id, self.last_bound(id).await?],
                )
                .await?,
        )
        .await?
        .iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Blob(author), SqlValue::Integer(sequence)] => Ok((
                stored_writer(author)?,
                u64::try_from(*sequence).map_err(|_| corrupt())?,
            )),
            _ => Err(corrupt()),
        })
        .collect()
    }
    async fn waits_for_key(&self, scope: ResourceScope) -> Result<bool, Error> {
        let blob = encode(&scope)?;
        for (hash, reason) in &self.waits {
            if *reason == WaitReason::OpeningKey
                && rows(
                    &self.conn,
                    &format!(
                        "SELECT scope FROM secure_operations WHERE hash=x'{}'",
                        hash.to_hex()
                    ),
                )
                .await?
                .first()
                .is_some_and(|record| record.as_slice() == [SqlValue::Blob(blob.clone())])
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) async fn finalization_waits(
        &mut self,
        domain: Scope,
    ) -> Result<Option<FinalizationWait>, Error> {
        let unproven = self.tables_with_unproven_cuts(domain, now()?).await?;
        if let Some(wait) = unproven.wait {
            self.record_wait(domain, Some(&wait), now()?);
            return Ok(Some(wait));
        }
        if !unproven.ready.is_empty() {
            return Ok(
                super::replay::Rederived::NotTried(super::replay::NOT_TRIED_YET)
                    .waits()
                    .map(FinalizationWait::peer),
            );
        }
        if let Some(reason) = self.rederive_waits(domain).await? {
            return Ok(Some(FinalizationWait::peer(reason)));
        }
        if let Some((seal, behind)) = self
            .next_skipped_cut(domain, &BTreeSet::new(), now()?)
            .await?
        {
            return self
                .finalization_wait(domain, &seal, None, &behind, now()?)
                .await;
        }
        let finalized = self.finalized(domain).await?;
        let path = self.path_seals(domain)?;
        let next = offset(&path, &finalized).map(|start| start + finalized.len());
        Ok(match next.and_then(|next| path.get(next)) {
            Some(seal) => {
                let previous = next
                    .and_then(|next| next.checked_sub(1))
                    .and_then(|index| path.get(index))
                    .cloned();
                let scopes = self.readiness_scopes(domain).await?;
                self.finalization_wait(domain, seal, previous.as_ref(), &scopes, now()?)
                    .await?
            }
            None => {
                let unverified = self.unverified_scopes(domain).await?;
                match (unverified.first(), finalized.last()) {
                    (Some(_), Some(last)) => {
                        let seal = self
                            .graph_for(domain)?
                            .seal_by_id(last.seal)
                            .map_err(credential)?
                            .clone();
                        self.finalization_wait(domain, &seal, None, &unverified, now()?)
                            .await?
                    }
                    _ => None,
                }
            }
        })
    }
    pub(in crate::replica) async fn clear_checkpoints(
        &mut self,
        _scope: ResourceScope,
        id: i64,
    ) -> Result<(), Error> {
        for table in [
            "secure_checkpoints",
            "secure_checkpoint_base",
            "secure_checkpoint_overlay",
            "secure_checkpoint_scratch",
            "secure_checkpoint_pages",
            "secure_checkpoint_stubs",
        ] {
            self.conn
                .execute(format!("DELETE FROM {table} WHERE scope=?"), [id])
                .await?;
        }
        self.verified_at.remove(&id);
        Ok(())
    }
    pub(super) async fn compaction_lost(&self, domain: Scope) -> Result<Option<Commitment>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT seal FROM secure_compaction_lost WHERE domain=?",
                    [encode(&domain)?],
                )
                .await?,
        )
        .await?;
        match records.first().map(Vec::as_slice) {
            Some([SqlValue::Blob(seal)]) => Ok(Some(checkpoint::row_of(seal)?)),
            None => Ok(None),
            _ => Err(Error::Corrupt("lost compaction".into())),
        }
    }
    pub(super) async fn revalidate_finalized(
        &mut self,
        domain: Scope,
        restore: bool,
    ) -> Result<bool, Error> {
        if !self.graphs.contains_key(&domain) {
            return Ok(false);
        }
        let path = self.path_seals(domain)?;
        let finalized = self.finalized(domain).await?;
        let mut valid = 0;
        let start = offset(&path, &finalized).unwrap_or(path.len());
        for (known, seal) in finalized.iter().zip(&path[start..]) {
            if known.seal != seal.id().map_err(credential)? {
                break;
            }
            valid += 1;
        }
        let cuts_stand = if valid < finalized.len() {
            false
        } else if let Some((depth, seal)) = self.newest_cut(domain).await?
            && finalized.last().is_none_or(|last| last.depth < depth)
        {
            self.follows_decision(seal)?
        } else {
            true
        };
        if cuts_stand {
            self.conn
                .execute(
                    "DELETE FROM secure_compaction_lost WHERE domain=?",
                    [encode(&domain)?],
                )
                .await?;
            return Ok(false);
        }
        if let Some(compacted) = finalized[valid..]
            .iter()
            .rev()
            .find(|known| known.compacted)
        {
            for (scope, id) in self.domain_scopes(domain).await? {
                if self.base_seal(id).await?.is_none() {
                    self.anchor_seal_coverage(scope, id).await?;
                }
            }
            self.discard_displaced_cuts(domain).await?;
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO secure_compaction_lost VALUES(?,?)",
                    bindings(vec![
                        SqlValue::Blob(encode(&domain)?),
                        SqlValue::Blob(compacted.seal.to_vec()),
                    ]),
                )
                .await?;
            return Ok(false);
        }
        let removed = self.discard_displaced_cuts(domain).await?;
        self.reopen_finalized(domain, &finalized, valid, restore, removed)
            .await
    }
    pub(super) async fn newest_finalized_seal(
        &self,
        domain: Scope,
    ) -> Result<Option<&SignedSeal>, Error> {
        match collect_rows(
            self.conn
                .query(
                    "SELECT seal FROM secure_finalized WHERE domain=? ORDER BY depth DESC LIMIT 1",
                    [encode(&domain)?],
                )
                .await?,
        )
        .await?
        .first()
        .map(Vec::as_slice)
        {
            Some([SqlValue::Blob(newest)]) => {
                let newest = checkpoint::row_of(newest)?;
                Ok(self.graph_for(domain)?.seal_by_id(newest).ok())
            }
            None => Ok(None),
            _ => Err(Error::Corrupt("finalized seal".into())),
        }
    }
    async fn reopen_finalized(
        &mut self,
        domain: Scope,
        finalized: &[Finalized],
        valid: usize,
        restore: bool,
        removed: BTreeSet<i64>,
    ) -> Result<bool, Error> {
        if let Some(first) = finalized.get(valid) {
            self.conn
                .execute(
                    "DELETE FROM secure_finalized WHERE domain=? AND depth>=?",
                    bindings(vec![
                        SqlValue::Blob(encode(&domain)?),
                        SqlValue::Integer(first.depth),
                    ]),
                )
                .await?;
        }
        let mut reopened = false;
        let open = self.open_era(domain).await?;
        for (scope, id) in self.domain_scopes(domain).await? {
            if self.replayed_scope(scope) {
                self.conn
                    .execute(
                        "DELETE FROM secure_base_transition WHERE scope=? AND seal NOT IN (SELECT seal FROM secure_finalized)",
                        [id],
                    )
                    .await?;
                self.forget_seal_rows(id, 0).await?;
                reopened |= self.join_open_era(id, open).await?;
                reopened |= removed.contains(&id);
            } else if restore && removed.contains(&id) {
                self.restore_rows(scope, i64::MAX).await?;
                self.reproject(scope).await?;
            }
        }
        if reopened && restore {
            match self.replay_from_frames(now()?).await {
                Err(Error::Rejected(reason)) if reason == super::replay::KEY_WAITS => {
                    for (scope, id) in self.domain_scopes(domain).await? {
                        if self.replayed_scope(scope) {
                            self.mark_rederive(Some(id)).await?;
                        }
                    }
                }
                replayed => replayed?.map_err(|broken| broken.refuses(Rebuilding::LostSeal))?,
            }
        }
        Ok(reopened)
    }
    async fn compaction_target(
        &self,
        domain: Scope,
        keep: usize,
        credential_time: u64,
    ) -> Result<Option<(Finalized, SignedSeal)>, Error> {
        self.graph_for(domain)?;
        let path = self.path_seals(domain)?;
        let finalized = self.finalized(domain).await?;
        let mut replayed = false;
        for (scope, _) in self.domain_scopes_at(domain, credential_time).await? {
            replayed |= self.replayed_scope(scope);
        }
        let released = match finalized.last() {
            Some(newest) if replayed => newest.depth - replay::SEAL_SNAPSHOTS,
            _ => i64::MIN,
        };
        let mut target = None;
        for known in finalized {
            if known.compacted || known.depth <= released {
                continue;
            }
            let Some(index) = path
                .iter()
                .position(|seal| seal.id().is_ok_and(|id| id == known.seal))
            else {
                break;
            };
            if path.len() - 1 - index < keep {
                break;
            }
            target = Some((known, path[index].clone()));
        }
        Ok(target)
    }
    async fn compacted_target(
        &self,
        domain: Scope,
    ) -> Result<Option<(Finalized, SignedSeal)>, Error> {
        let path = self.path_seals(domain)?;
        let Some(known) = self
            .finalized(domain)
            .await?
            .into_iter()
            .rev()
            .find(|known| known.compacted)
        else {
            return Ok(None);
        };
        Ok(path
            .iter()
            .find(|seal| seal.id().is_ok_and(|id| id == known.seal))
            .cloned()
            .map(|seal| (known, seal)))
    }
    async fn compact_replayed(
        &mut self,
        scope: ResourceScope,
        id: i64,
        (target, seal, key_epoch): (&Finalized, &SignedSeal, rocky_core::KeyEpoch),
        previous: Option<&(i64, SignedCheckpoint)>,
        through: i64,
        history: Option<&history_transition::PreparedHistory>,
    ) -> Result<bool, Error> {
        let base = previous.filter(|(_, signed)| signed.statement.seal.is_some());
        let folds_exact_ledger = history.is_some() && !self.ledger_waits(scope).await?;
        if let Some(history) = history {
            if history.through != through {
                return Err(Error::Conflict);
            }
            self.validate_base_history(id, history).await?;
            self.conn
                .execute("DELETE FROM secure_base_history WHERE scope=?", [id])
                .await?;
        }
        let prepared = self.prepared_base(id, target.seal).await?;
        let taken = if prepared.is_some() {
            None
        } else {
            self.seal_rows(id, target.seal).await?
        };
        let seal_rows = || {
            prepared.as_ref().map(Sets::rows_summary).or_else(|| {
                taken
                    .as_ref()
                    .map(|rows| replay::base_sets(rows).rows_summary())
            })
        };
        let passes_on = match base {
            Some((_, signed)) => self.passes_on(id, signed).await?,
            None => false,
        };
        let covers_nothing_new = base.is_some_and(|(position, _)| *position == through);
        let unchanged = match base {
            Some((_, signed)) => {
                covers_nothing_new
                    && passes_on
                    && seal_rows().is_none_or(|summary| summary == signed.statement.rows)
                    && signed.statement.key_epoch() == Some(key_epoch)
                    && signed.statement.revocations == self.revocation_digest()?
                    && !signed.statement.empty_partition_off(target.seal)
            }
            None => false,
        };
        let realigned = match base {
            Some((_, signed)) if unchanged && signed.statement.seal != Some(target.seal) => {
                self.idle_base_due(scope.domain, signed, target)?
                    || self.trails_linked_base(scope, id).await?
            }
            _ => false,
        };
        if unchanged && !realigned {
            self.fold_replayed_cuts(id, target.depth - 1, through)
                .await?;
            if prepared.is_some() {
                self.publish_prepared_base(id, target).await?;
            } else {
                self.queue_base_cleanup(id, target.depth).await?;
            }
            return Ok(false);
        }
        let outcomes = if prepared.is_some() || taken.is_some() {
            self.seal_outcomes(id, target.seal).await?
        } else {
            None
        };
        let rows = match taken {
            Some(rows) => rows,
            None if prepared.is_some() => Vec::new(),
            None if realigned
                || (covers_nothing_new && !passes_on)
                || base.is_some_and(|(_, signed)| signed.statement.seal == Some(target.seal)) =>
            {
                self.stored_images("secure_replayed_base", id, None).await?
            }
            None if collect_rows(
                self.conn
                    .query(
                        "SELECT 1 FROM secure_applied WHERE scope=? AND position>? LIMIT 1",
                        [id, through],
                    )
                    .await?,
            )
            .await?
            .is_empty() =>
            {
                self.replayed_images(scope).await?
            }
            None => return Err(Error::Rejected(SNAPSHOT_WAIT.into())),
        };
        let outcomes = match outcomes {
            Some(outcomes) => outcomes,
            None => self.sealed_outcomes(id).await?,
        };
        let borrowed = prepared.is_some();
        let sets = prepared.unwrap_or_else(|| replay::base_sets(&rows));
        let (frontier, operations) = match history {
            Some(history) => (history.frontier.clone(), history.operations),
            None => self.covered_frontier(id, base, through).await?,
        };
        let tip = seal.statement.tip;
        let schema = self
            .generation_of(self.manifest_of_tip(tip)?, false)?
            .schema;
        let (handles, handle_digest) = self.handle_set().await?;
        let identities = match history {
            Some(history) => history.identities.clone(),
            None => self
                .covered_identity_marks(
                    id,
                    base.map_or(&[][..], |(_, signed)| &signed.statement.identities),
                    &frontier,
                )
                .await?
                .ok_or_else(|| Error::Corrupt("a covered operation is unavailable".into()))?,
        };
        let frontier: Vec<LogPosition> = frontier.into_values().collect();
        let statement = CheckpointStatement {
            format: CHECKPOINT_FORMAT,
            seal: Some(target.seal),
            partition: self.partitions.get(&scope).cloned(),
            identities,
            moves: checkpoint::REPLAYED_MOVES,
            tip,
            schema,
            revocations: self.revocation_digest()?,
            scope,
            state: checkpoint::CheckpointState::Keyed { key_epoch },
            sequence: previous.map_or(0, |(_, signed)| signed.statement.sequence) + 1,
            previous: previous.map(|(_, signed)| signed.id()).transpose()?,
            clock: frontier.iter().map(|log| log.clock).max().unwrap_or(0),
            frontier,
            left_out: self.left_out_logs(id, seal, through, history).await?,
            operations,
            rows: sets.rows_summary(),
            tombstones: 0,
            creations: sets.creations_summary(),
            handles: SetSummary {
                count: handles,
                digest: handle_digest.digest(),
            },
            custody: match history {
                Some(history) => history.custody.clone(),
                None => self.custody_summary(id, through).await?,
            },
            outcomes,
        };
        #[cfg(test)]
        self.assert_no_covered_write_is_open(id, &statement).await?;
        let signed = self.sign_checkpoint(statement)?;
        self.clear_seal_anchor(id).await?;
        for table in [
            "secure_checkpoints",
            "secure_checkpoint_pages",
            "secure_checkpoint_stubs",
        ] {
            self.conn
                .execute(format!("DELETE FROM {table} WHERE scope=?"), [id])
                .await?;
        }
        self.conn
            .execute(
                "INSERT INTO secure_checkpoints VALUES(?,?,?,?,?)",
                bindings(vec![
                    SqlValue::Integer(id),
                    SqlValue::Integer(signed.statement.sequence as i64),
                    SqlValue::Integer(through),
                    SqlValue::Blob(sets.to_bytes()),
                    SqlValue::Blob(signed.to_bytes()?),
                ]),
            )
            .await?;
        self.fold_replayed_cuts(id, target.depth, base.map_or(0, |(position, _)| *position))
            .await?;
        if borrowed {
            self.publish_prepared_base(id, target).await?;
        } else {
            self.store_base(id, &rows, Some(target.depth)).await?;
        }
        for mark in &signed.statement.identities {
            self.put_identity_mark(
                scope,
                &mark.mark(),
                identity::Raise::Statement { own: mark.own },
            )
            .await?;
        }
        if folds_exact_ledger {
            for mark in signed
                .statement
                .identities
                .iter()
                .filter_map(checkpoint::CoveredMark::own_mark)
            {
                self.fold_ledger(scope, &mark).await?;
            }
        } else {
            self.reseed_ledger(scope, id).await?;
        }
        Ok(true)
    }
    pub(super) async fn covered_frontier(
        &self,
        id: i64,
        base: Option<&(i64, SignedCheckpoint)>,
        through: i64,
    ) -> Result<(BTreeMap<PublicKey, LogPosition>, u64), Error> {
        let mut frontier = BTreeMap::<PublicKey, LogPosition>::new();
        let mut operations = base.map_or(0, |(_, signed)| signed.statement.operations);
        if let Some((_, signed)) = base {
            for log in &signed.statement.frontier {
                frontier.insert(log.author, log.clone());
            }
        }
        let from = base.map_or(0, |(position, _)| *position);
        for record in collect_rows(
            self.conn
                .query(
                    "SELECT a.hash,o.header FROM secure_applied a JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>? AND a.position<=? ORDER BY a.position",
                    [id, from, through],
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(hash), SqlValue::Blob(header)] = record.as_slice() else {
                return Err(Error::Corrupt("covered operation".into()));
            };
            #[cfg(any(test, feature = "qualification"))]
            self.flusher.measurements.work(lock::WorkUnit::TransitionHistoryRecord, 1);
            let header: p2panda_core::Header<Extensions> = decode(header)?;
            operations += 1;
            let log = LogPosition {
                author: header.public_key,
                sequence: header.seq_num,
                hash: checkpoint::hash_of(hash)?,
                clock: header.timestamp,
            };
            if frontier
                .get(&log.author)
                .is_none_or(|known| known.sequence < log.sequence)
            {
                frontier.insert(log.author, log);
            }
        }
        Ok((frontier, operations))
    }
    async fn mark_compacted(&self, domain: Scope, depth: i64) -> Result<(), Error> {
        for sql in [
            "UPDATE secure_finalized SET compacted=1 WHERE domain=? AND depth=?",
            "DELETE FROM secure_finalized WHERE domain=? AND depth<?",
        ] {
            self.conn
                .execute(
                    sql,
                    bindings(vec![
                        SqlValue::Blob(encode(&domain)?),
                        SqlValue::Integer(depth),
                    ]),
                )
                .await?;
        }
        Ok(())
    }
    fn idle_base_due(
        &self,
        domain: Scope,
        base: &SignedCheckpoint,
        target: &Finalized,
    ) -> Result<bool, Error> {
        let Some(seal) = base.statement.seal else {
            return Ok(false);
        };
        Ok(
            matches!((self.path_index(domain, seal)?, self.path_index(domain, target.seal)?),
            (Some(from), Some(to)) if to.saturating_sub(from) >= MAX_IDLE_BASE_LAG),
        )
    }
    async fn compact_scope(
        &mut self,
        scope: ResourceScope,
        id: i64,
        (target, seal, readiness_time): (&Finalized, &SignedSeal, u64),
        history: Option<&history_transition::PreparedHistory>,
    ) -> Result<bool, Error> {
        let previous = self
            .checkpoint_record(id, true)
            .await?
            .and_then(|record| record.signed.map(|signed| (record.position, signed)));
        let base = previous
            .as_ref()
            .filter(|(_, signed)| signed.statement.seal.is_some());
        let mut cursor = base.map_or(0, |(position, _)| *position);
        let bound = self
            .cut_at(id, target.depth)
            .await?
            .filter(|cut| cut.seal == target.seal)
            .map(|cut| cut.position);
        if bound.is_none()
            && base.is_none_or(|(_, signed)| signed.statement.seal != Some(target.seal))
        {
            return Ok(false);
        }
        if self
            .seal_waits(
                scope.domain,
                seal,
                Some(seal),
                &[(scope, Some(id))],
                readiness_time,
            )
            .await?
            .is_some()
        {
            return Ok(false);
        }
        #[cfg(test)]
        match self.scope_compaction_hook.take() {
            Some((0, keyed)) => keyed(),
            Some((skip, keyed)) => self.scope_compaction_hook = Some((skip - 1, keyed)),
            None => {}
        }
        let credential_time = now()?;
        if !self.device_credential_valid(credential_time) {
            return Err(denied(DEVICE_CREDENTIAL_EXPIRED));
        }
        let Ok((key_epoch, _)) = self.scope_key_at(scope, credential_time) else {
            return self
                .compact_no_frames(
                    scope,
                    id,
                    (target.depth, target.seal, credential_time),
                    seal,
                    bound,
                )
                .await;
        };
        let through = bound.unwrap_or(cursor);
        if self.replayed_scope(scope) {
            if let Some((_, signed)) = &previous {
                self.retain_checkpoint_exports(scope, id, signed).await;
            }
            return self
                .compact_replayed(
                    scope,
                    id,
                    (target, seal, key_epoch),
                    previous.as_ref(),
                    through,
                    history,
                )
                .await;
        }
        let reusable = match base {
            Some((_, signed)) => {
                self.passes_on(id, signed).await?
                    && signed.statement.key_epoch() == Some(key_epoch)
                    && signed.statement.revocations == self.revocation_digest()?
                    && !self.idle_base_due(scope.domain, signed, target)?
            }
            None => false,
        };
        let empty_partition =
            base.is_some_and(|(_, signed)| signed.statement.empty_partition_off(target.seal));
        if reusable && through == cursor && !empty_partition {
            let mut drops = self
                .conn
                .query(
                    "SELECT 1 FROM secure_seal_drops WHERE scope=? AND depth<=? LIMIT 1",
                    [id, target.depth],
                )
                .await?;
            if drops.next().await?.is_none() {
                self.conn
                    .execute(
                        "DELETE FROM secure_seal_bounds WHERE scope=? AND depth<?",
                        [id, target.depth],
                    )
                    .await?;
                return Ok(false);
            }
        }
        if let Some((_, signed)) = &previous {
            self.retain_checkpoint_exports(scope, id, signed).await;
        }
        let mut sets = match self.checkpoint_record(id, true).await? {
            Some(record) if base.is_some() => record.sets,
            _ => Sets::new(),
        };
        self.conn
            .execute("DELETE FROM secure_checkpoint_overlay WHERE scope=?", [id])
            .await?;
        let target_tip = seal.statement.tip;
        sets = self
            .prime_path_base(scope, id, Overlay::Build, target_tip, sets)
            .await?;
        let mut ledger = identity::IdentityLedger::based(
            base.map_or(&[][..], |(_, signed)| &signed.statement.identities),
        )?;
        while let Some(last) = self
            .replay_sealed(
                checkpoint::ReplayRequest {
                    scope,
                    id,
                    overlay: Overlay::Build,
                    target: target_tip,
                    after: cursor,
                    through,
                    limit: STEP_OPERATIONS,
                    mode: checkpoint::ReplayMode::Mint,
                },
                &mut sets,
                &mut ledger,
            )
            .await?
        {
            cursor = last;
        }
        let (frontier, operations) = self.covered_frontier(id, base, through).await?;
        for sql in [
            "DELETE FROM secure_checkpoint_base WHERE scope=?1 AND row IN (SELECT row FROM secure_checkpoint_overlay WHERE scope=?1)",
            "INSERT INTO secure_checkpoint_rows SELECT scope,row,fields FROM secure_checkpoint_overlay WHERE scope=?1 AND fields<>X''",
            "DELETE FROM secure_checkpoint_overlay WHERE scope=?1",
        ] {
            self.conn.execute(sql, [id]).await?;
        }
        sets.creations = 0;
        sets.creation_digest = checkpoint::LtHash16::new();
        let base_creations = self.index_page_headers(id).await?;
        for creation in base_creations.iter().copied() {
            let (_, clock) = self
                .stub(creation)
                .await?
                .ok_or_else(|| Error::Corrupt("base row creation is unknown".into()))?;
            sets.create(creation, clock);
        }
        let tip = seal.statement.tip;
        let schema = self
            .generation_of(self.manifest_of_tip(tip)?, false)?
            .schema;
        let (handles, handle_digest) = self.handle_set().await?;
        let identities = self
            .covered_identity_marks(
                id,
                base.map_or(&[][..], |(_, signed)| &signed.statement.identities),
                &frontier,
            )
            .await?
            .ok_or_else(|| Error::Corrupt("a covered operation is unavailable".into()))?;
        self.check_covered_identities("secure_checkpoint_rows", id, &identities)
            .await?;
        let frontier: Vec<LogPosition> = frontier.into_values().collect();
        let statement = CheckpointStatement {
            format: CHECKPOINT_FORMAT,
            seal: Some(target.seal),
            partition: self.partitions.get(&scope).cloned(),
            identities,
            moves: self.imported_moves(id).await?,
            tip,
            schema,
            revocations: self.revocation_digest()?,
            scope,
            state: checkpoint::CheckpointState::Keyed { key_epoch },
            sequence: previous
                .as_ref()
                .map_or(0, |(_, signed)| signed.statement.sequence)
                + 1,
            previous: previous
                .as_ref()
                .map(|(_, signed)| signed.id())
                .transpose()?,
            clock: frontier.iter().map(|log| log.clock).max().unwrap_or(0),
            frontier,
            left_out: self.left_out_logs(id, seal, through, None).await?,
            operations,
            rows: sets.rows_summary(),
            tombstones: sets.tombstones,
            creations: sets.creations_summary(),
            handles: SetSummary {
                count: handles,
                digest: handle_digest.digest(),
            },
            custody: self.custody_summary(id, through).await?,
            outcomes: checkpoint::SealedOutcomes::default(),
        };
        #[cfg(test)]
        self.assert_no_covered_write_is_open(id, &statement).await?;
        let signed = self.sign_checkpoint(statement)?;
        self.clear_seal_anchor(id).await?;
        for table in [
            "secure_checkpoints",
            "secure_checkpoint_pages",
            "secure_checkpoint_stubs",
        ] {
            self.conn
                .execute(format!("DELETE FROM {table} WHERE scope=?"), [id])
                .await?;
        }
        self.conn
            .execute(
                "INSERT INTO secure_checkpoints VALUES(?,?,?,?,?)",
                bindings(vec![
                    SqlValue::Integer(id),
                    SqlValue::Integer(signed.statement.sequence as i64),
                    SqlValue::Integer(through),
                    SqlValue::Blob(sets.to_bytes()),
                    SqlValue::Blob(signed.to_bytes()?),
                ]),
            )
            .await?;
        for table in ["secure_seal_bounds", "secure_seal_drops"] {
            self.conn
                .execute(
                    format!("DELETE FROM {table} WHERE scope=? AND depth<=?"),
                    [id, target.depth],
                )
                .await?;
        }
        self.conn
            .execute(
                "DELETE FROM secure_compaction_live_creations WHERE scope=?",
                [id],
            )
            .await?;
        for creation in base_creations {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_compaction_live_creations VALUES(?,?)",
                    bindings(vec![
                        SqlValue::Integer(id),
                        SqlValue::Blob(creation.as_bytes().to_vec()),
                    ]),
                )
                .await?;
        }
        let blob = encode(&scope)?;
        let mut after = Vec::new();
        loop {
            let records = collect_rows(
                self.conn
                    .query(
                        "SELECT row,fields FROM secure_row_records WHERE scope=? AND row>? ORDER BY row LIMIT ?",
                        bindings(vec![SqlValue::Blob(blob.clone()), SqlValue::Blob(after.clone()), SqlValue::Integer(STEP_ROWS as i64)]),
                    )
                    .await?,
            )
            .await?;
            if records.is_empty() {
                break;
            }
            for record in records {
                let [SqlValue::Blob(key), SqlValue::Blob(fields)] = record.as_slice() else {
                    return Err(Error::Corrupt("stored row".into()));
                };
                after = key.clone();
                let record = self.decode_record(fields).await?;
                self.conn
                    .execute(
                        "INSERT OR IGNORE INTO secure_compaction_live_creations VALUES(?,?)",
                        bindings(vec![
                            SqlValue::Integer(id),
                            SqlValue::Blob(record.creation.as_bytes().to_vec()),
                        ]),
                    )
                    .await?;
            }
        }
        self.conn
            .execute(
                "DELETE FROM secure_stubs WHERE scope=?1 AND (creation=0 OR hash NOT IN (SELECT hash FROM secure_compaction_live_creations WHERE scope=?1))",
                [id],
            )
            .await?;
        self.conn
            .execute(
                "DELETE FROM secure_compaction_live_creations WHERE scope=?",
                [id],
            )
            .await?;
        for mark in &signed.statement.identities {
            self.put_identity_mark(
                scope,
                &mark.mark(),
                identity::Raise::Statement { own: mark.own },
            )
            .await?;
        }
        self.reseed_ledger(scope, id).await?;
        Ok(true)
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn unserved_bases(&self, domain: Scope) -> Result<bool, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.graph_for(domain)?;
        let credential_time = now()?;
        if !inner.device_credential_valid(credential_time) {
            return Ok(false);
        }
        for (scope, _) in inner.readiness_scopes_at(domain, credential_time).await? {
            if inner.served_checkpoint(scope).await?.is_none() {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub async fn listed_replacements(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<Commitment>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.listed_replacements(scope).await
    }
    pub(crate) async fn tables_short_of_the_next_seal(
        &self,
        domain: Scope,
    ) -> Result<Vec<TableShortOfASeal>, Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .tables_short_of_the_next_seal(domain, now()?)
            .await
    }
    pub(crate) async fn quarantine_replacement_allowed(
        &self,
        signed: &SignedCheckpoint,
    ) -> Result<bool, Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .quarantine_replacement_allowed(signed, now()?)
            .await
    }
    pub async fn compact(&self, domain: Scope, keep: usize) -> Result<CompactReport, Error> {
        self.compact_for(domain, keep, Pruning::ByPolicy).await
    }
    pub async fn compact_as_only_replica(
        &self,
        domain: Scope,
        alone_since: MembershipRevision,
        relieving: ReliefRequests,
    ) -> Result<CompactReport, Error> {
        self.compact_for(domain, 0, Pruning::AsOnlyReplica(alone_since, relieving))
            .await
    }
    async fn compact_for(
        &self,
        domain: Scope,
        keep: usize,
        pruning: Pruning,
    ) -> Result<CompactReport, Error> {
        let span = tracing::debug_span!(
            "compact",
            domain = rocky_core::domain_label(&domain),
            pruned = tracing::field::Empty,
            outcome = tracing::field::Empty
        );
        let result = tracing::Instrument::instrument(
            self.compact_inner(domain, keep, pruning),
            span.clone(),
        )
        .await;
        if let Ok(report) = &result {
            span.record("pruned", report.pruned);
        }
        crate::network::trace::outcome(&span, &result);
        result
    }
    async fn compact_to<'a>(
        &'a self,
        mut inner: Guard<tokio::sync::MutexGuard<'a, Inner<A>>>,
        domain: Scope,
        (target, seal): &(Finalized, SignedSeal),
        credential_time: u64,
    ) -> Result<(Guard<tokio::sync::MutexGuard<'a, Inner<A>>>, bool), Error> {
        if inner.signs_with_a_retired_key(credential_time) {
            return Err(denied(LINE_KEY_RETIRED));
        }
        let authority = inner.authority;
        let at = inner.path_index(domain, target.seal)?;
        let mut undisturbed = true;
        for (scope, id) in inner.readiness_scopes_at(domain, credential_time).await? {
            if id.is_none()
                && inner
                    .seal_waits(domain, seal, None, &[(scope, id)], credential_time)
                    .await?
                    .is_none()
            {
                transaction!(inner, |inner| inner
                    .finalize_seal_impl(
                        domain,
                        seal,
                        &[(scope, id)],
                        (true, Finalizing::Sealing),
                        credential_time,
                    )
                    .await)?;
            }
        }
        let mut scopes = Vec::new();
        let held = inner.domain_scopes_at(domain, credential_time).await?;
        for &(scope, id) in &held {
            if let Some(base) = inner.base_seal(id).await?
                && inner.path_index(domain, base)? > at
            {
                continue;
            }
            scopes.push((scope, id));
        }
        let mut history = BTreeMap::new();
        for &(scope, id) in &scopes {
            loop {
                let more = inner.prepare_base_step(scope, target.seal).await?;
                #[cfg(any(test, feature = "qualification"))]
                inner.crash_at(|point| point == CrashPoint::BasePrepared)?;
                #[cfg(test)]
                let pause = inner.base_prepare_pause.take();
                let before = inner.changes_while_unlocked()?;
                drop(inner);
                #[cfg(test)]
                if let Some((entered, resume)) = pause {
                    let _ = entered.send(());
                    let _ = resume.await;
                }
                rocky_platform::task::yield_now().await;
                inner = self.inner.lock(Class::Background).await;
                undisturbed &= inner.changes_while_unlocked()? == before;
                if inner.authority != authority
                    || inner.path_index(domain, target.seal)? != at
                    || !inner
                        .finalized(domain)
                        .await?
                        .iter()
                        .any(|known| known.seal == target.seal)
                {
                    return Err(Error::Conflict);
                }
                if !more {
                    if inner
                        .snapshot_replaced_while_preparing(id, target.seal)
                        .await?
                    {
                        continue;
                    }
                    break;
                }
            }
            if inner.replayed_scope(scope) {
                let Some(mut work) = inner.begin_base_history(scope, id, target).await? else {
                    continue;
                };
                loop {
                    let more = inner.base_history_step(id, &mut work).await?;
                    let before = inner.changes_while_unlocked()?;
                    drop(inner);
                    rocky_platform::task::yield_now().await;
                    inner = self.inner.lock(Class::Background).await;
                    undisturbed &= inner.changes_while_unlocked()? == before;
                    if inner.authority != authority
                        || inner.path_index(domain, target.seal)? != at
                        || !inner
                            .finalized(domain)
                            .await?
                            .iter()
                            .any(|known| known.seal == target.seal)
                    {
                        return Err(Error::Conflict);
                    }
                    if !more {
                        break;
                    }
                }
                history.insert(id, work.finish());
            }
        }
        if inner.domain_scopes_at(domain, credential_time).await? != held {
            return Err(Error::Conflict);
        }
        for &(_, id) in &scopes {
            if let Some(base) = inner.base_seal(id).await?
                && inner.path_index(domain, base)? > at
            {
                return Err(Error::Conflict);
            }
            if inner
                .snapshot_replaced_while_preparing(id, target.seal)
                .await?
            {
                return Err(Error::Conflict);
            }
        }
        inner
            .publish_compaction(domain, &scopes, (target, seal, credential_time), &history)
            .await?;
        #[cfg(any(test, feature = "qualification"))]
        inner.crash_at(|point| point == CrashPoint::BasePublished)?;
        #[cfg(any(test, feature = "qualification"))]
        if let Some(published) = inner.compaction_published_hook.take() {
            published();
        }
        transaction!(inner, |inner| inner
            .prune_placements(seal, credential_time, None)
            .await)?;
        while inner.base_cleanup_step().await? {
            let before = inner.changes_while_unlocked()?;
            drop(inner);
            rocky_platform::task::yield_now().await;
            inner = self.inner.lock(Class::Background).await;
            undisturbed &= inner.changes_while_unlocked()? == before;
            if inner.authority != authority {
                return Err(Error::Conflict);
            }
        }
        Ok((inner, undisturbed))
    }
    async fn deferred_compaction<'a>(
        &'a self,
        mut inner: Guard<tokio::sync::MutexGuard<'a, Inner<A>>>,
        domain: Scope,
        reason: String,
    ) -> Result<CompactReport, Error> {
        let finalized = inner.finalized(domain).await?;
        inner = flush_guard(inner, &self.inner).await?;
        inner.publish_revision().await?;
        Ok(CompactReport {
            finalized: finalized.last().map(|known| known.seal),
            compacted: finalized
                .iter()
                .rev()
                .find(|known| known.compacted)
                .map(|known| known.seal),
            waiting: Some(reason),
            ..CompactReport::default()
        })
    }
    async fn finalize_in_slices<'a>(
        &'a self,
        mut inner: Guard<tokio::sync::MutexGuard<'a, Inner<A>>>,
        domain: Scope,
        credential_time: u64,
    ) -> Result<(Guard<tokio::sync::MutexGuard<'a, Inner<A>>>, Option<String>), Error> {
        loop {
            let progress = inner.finalize_ready(domain, credential_time).await?;
            if !progress.yielded {
                return Ok((inner, progress.waiting));
            }
            inner.publish_revision().await?;
            drop(inner);
            rocky_platform::task::yield_now().await;
            inner = self.inner.lock(Class::Background).await;
            inner.graph_for(domain)?;
            inner.require_device_credential(credential_time)?;
        }
    }

    async fn compact_inner(
        &self,
        domain: Scope,
        keep: usize,
        pruning: Pruning,
    ) -> Result<CompactReport, Error> {
        let _alone = self.one_compaction.lock().await;
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.graph_for(domain)?;
        let credential_time = now()?;
        inner.require_device_credential(credential_time)?;
        let waiting;
        (inner, waiting) = self
            .finalize_in_slices(inner, domain, credential_time)
            .await?;
        if !inner.device_credential_valid(now()?) {
            return self
                .deferred_compaction(inner, domain, DEVICE_CREDENTIAL_EXPIRED.into())
                .await;
        }
        let rederiving = inner
            .rederive_marked
            .load(std::sync::atomic::Ordering::Relaxed)
            && inner
                .retry_rederive_at(domain, credential_time)
                .await?
                .1
                .is_some();
        let (target, recompacting) = match inner
            .compaction_target(domain, keep, credential_time)
            .await?
        {
            Some(target) => (Some(target), false),
            None => (inner.compacted_target(domain).await?, true),
        };
        let unchanged = match &target {
            Some((known, _)) if recompacting => {
                inner.recompacted.as_ref()
                    == Some(&inner.recompaction(domain, known.seal, credential_time)?)
            }
            _ => false,
        };
        if let Some(target) = target.filter(|_| !rederiving && !unchanged) {
            inner.recompacted = None;
            let revocations = inner.revocation_digest()?;
            let undisturbed;
            (inner, undisturbed) = match self
                .compact_to(inner, domain, &target, credential_time)
                .await
            {
                Ok(compacted) => compacted,
                Err(Error::Rejected(reason))
                    if matches!(
                        reason.as_str(),
                        DEVICE_CREDENTIAL_EXPIRED | LINE_KEY_RETIRED | SNAPSHOT_WAIT
                    ) =>
                {
                    let inner = self.inner.lock(crate::replica::Class::Background).await;
                    return self.deferred_compaction(inner, domain, reason).await;
                }
                Err(error) => return Err(error),
            };
            #[cfg(test)]
            crate::replica::compacted_to();
            let compacted = inner.recompaction(domain, target.0.seal, credential_time)?;
            if undisturbed && compacted.revocations == revocations {
                inner.recompacted = Some(compacted);
            }
        }
        let mut report = CompactReport {
            waiting,
            ..CompactReport::default()
        };
        inner = flush_guard(inner, &self.inner).await?;
        for (scope, _) in inner.domain_scopes_at(domain, credential_time).await? {
            loop {
                inner = flush_guard(inner, &self.inner).await?;
                let step = inner.prune_step(scope, pruning).await?;
                report.pruned += step.pruned;
                if step.more {
                    continue;
                }
                if let Some(block) = step
                    .blocked
                    .filter(|block| !matches!(block, PruneBlock::NoPolicy))
                {
                    report.blocked.push((scope, block));
                }
                break;
            }
        }
        if let Pruning::AsOnlyReplica(since, relieving) = pruning
            && since == inner.membership_revision
        {
            inner.relieved = inner.relieved.max(relieving);
        }
        if report.pruned > 0 {
            inner.reclaim_free_pages().await;
        }
        let finalized = inner.finalized(domain).await?;
        report.finalized = finalized.last().map(|known| known.seal);
        report.compacted = finalized
            .iter()
            .rev()
            .find(|known| known.compacted)
            .map(|known| known.seal);
        inner = flush_guard(inner, &self.inner).await?;
        inner.publish_revision().await?;
        if !inner.device_credential_valid(now()?) {
            report.waiting = Some(DEVICE_CREDENTIAL_EXPIRED.into());
        }
        Ok(report)
    }
    pub async fn finalize_path(&self, domain: Scope) -> Result<(), Error> {
        self.finalize_path_at(domain, now()?).await
    }
    pub(crate) async fn finalize_path_at(
        &self,
        domain: Scope,
        credential_time: u64,
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.graph_for(domain)?;
        inner.require_device_credential(credential_time)?;
        (inner, _) = self
            .finalize_in_slices(inner, domain, credential_time)
            .await?;
        inner = flush_guard(inner, &self.inner).await?;
        inner.publish_revision().await?;
        drop(inner);
        self.state_owed_outcomes(credential_time).await
    }
    pub async fn finalize_arrived(&self, domain: Scope) -> Result<usize, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.graph_for(domain)?;
        let credential_time = now()?;
        inner.require_device_credential(credential_time)?;
        let progress = inner
            .finalize_at_most(domain, ARRIVED_SEALS_PER_PASS, credential_time)
            .await?;
        if progress.finalized > 0 || progress.stated {
            inner = flush_guard(inner, &self.inner).await?;
            inner.publish_revision().await?;
        }
        drop(inner);
        match self.state_owed_outcomes(credential_time).await {
            Err(error) if progress.finalized == 0 => return Err(error),
            Err(error) => tracing::warn!(%error, "the next pass states the owed outcomes"),
            Ok(()) => {}
        }
        Ok(progress.finalized)
    }
    pub async fn needs_base_at(&self, domain: Scope, seal: Commitment) -> Result<bool, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        for (_, id) in inner.domain_scopes(domain).await? {
            if inner.base_seal(id).await? != Some(seal) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub async fn finalized_through(
        &self,
        domain: Scope,
        required: Commitment,
    ) -> Result<bool, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.finalized_through(domain, required).await
    }

    pub async fn compaction_status(&self, domain: Scope) -> Result<CompactionStatus, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.graph_for(domain)?;
        let finalized = inner.finalized(domain).await?;
        let waiting = inner
            .finalization_waits(domain)
            .await?
            .map(|wait| wait.reason.message());
        let rebootstrap = inner.compaction_lost(domain).await?;
        Ok(CompactionStatus {
            finalized: finalized.last().map(|known| known.seal),
            compacted: finalized
                .iter()
                .rev()
                .find(|known| known.compacted)
                .map(|known| known.seal),
            uncompacted: finalized
                .iter()
                .filter(|known| !known.compacted)
                .map(|known| known.seal)
                .collect(),
            waiting,
            rebootstrap,
        })
    }
}

impl<A: RowApplication> Inner<A> {
    async fn snapshot_replaced_while_preparing(
        &self,
        id: i64,
        seal: Commitment,
    ) -> Result<bool, Error> {
        Ok(self.seal_outcomes(id, seal).await?.is_some()
            && self.prepared_base(id, seal).await?.is_none())
    }
    async fn realign_trailing_links(
        &mut self,
        scopes: &[(ResourceScope, i64)],
        target: (&Finalized, &SignedSeal, u64),
    ) -> Result<(), Error> {
        let mut trailing: Vec<(ResourceScope, i64)> = scopes
            .iter()
            .copied()
            .filter(|(scope, _)| self.replayed_scope(*scope))
            .collect();
        loop {
            let mut realigned = false;
            let mut still = Vec::with_capacity(trailing.len());
            for (scope, id) in trailing {
                if self.trails_linked_base(scope, id).await?
                    && self.compact_scope(scope, id, target, None).await?
                {
                    realigned = true;
                } else {
                    still.push((scope, id));
                }
            }
            if !realigned {
                return Ok(());
            }
            trailing = still;
        }
    }
    async fn publish_compaction(
        &mut self,
        domain: Scope,
        scopes: &[(ResourceScope, i64)],
        target: (&Finalized, &SignedSeal, u64),
        history: &BTreeMap<i64, history_transition::PreparedHistory>,
    ) -> Result<(), Error> {
        if scopes.iter().any(|(scope, _)| self.replayed_scope(*scope)) {
            let ordered = self.cascade_targets_first(scopes)?;
            self.cut_wal().await;
            transaction!(self, |inner| {
                for &(scope, id) in &ordered {
                    if inner.import_incomplete(scope).await? {
                        return Err(Error::Conflict);
                    }
                    inner
                        .compact_scope(scope, id, target, history.get(&id))
                        .await?;
                    inner.fault(checkpoint::Stage::Compact)?;
                }
                inner.realign_trailing_links(&ordered, target).await?;
                inner.mark_compacted(domain, target.0.depth).await
            })?;
            for &(_, id) in scopes {
                self.verified_at.insert(id, self.commit);
            }
        } else {
            for (index, &(scope, id)) in scopes.iter().enumerate() {
                self.cut_wal().await;
                transaction!(self, |inner| {
                    if inner.import_incomplete(scope).await? {
                        return Err(Error::Conflict);
                    }
                    inner
                        .compact_scope(scope, id, target, history.get(&id))
                        .await?;
                    inner.fault(checkpoint::Stage::Compact)?;
                    if index + 1 == scopes.len() {
                        inner.mark_compacted(domain, target.0.depth).await?;
                    }
                    Ok(())
                })?;
                self.verified_at.insert(id, self.commit);
            }
            if scopes.is_empty() {
                transaction!(self, |inner| inner
                    .mark_compacted(domain, target.0.depth)
                    .await)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn finalize_one_cut_for_test(&self, domain: Scope) {
        let mut inner = self.inner.lock(Class::Background).await;
        let progress = inner
            .finalize_at_most(domain, 1, now().unwrap())
            .await
            .unwrap();
        assert_eq!(progress.finalized, 1, "{:?}", progress.waiting);
    }
    pub(crate) async fn path_position(&self, domain: Scope, seal: Commitment) -> Option<usize> {
        let inner = self.inner.lock(Class::Background).await;
        inner.path_index(domain, seal).unwrap()
    }
    pub(crate) async fn bump_authority_for_test(&self) {
        self.inner.lock(Class::Background).await.bump_authority();
    }
    pub(crate) async fn context_epoch(&self) -> u64 {
        self.inner
            .lock(Class::Background)
            .await
            .context_epoch
            .load(Ordering::Relaxed)
    }
    pub(crate) async fn scope_base_seal(&self, scope: ResourceScope) -> Option<Commitment> {
        let inner = self.inner.lock(Class::Background).await;
        let id = inner.find_scope_id(scope).await.unwrap()?;
        inner.base_seal(id).await.unwrap()
    }
    pub(crate) async fn removing_seal(&self, domain: Scope) -> Option<usize> {
        let inner = self.inner.lock(Class::Background).await;
        inner.last_removing_seal(domain).unwrap()
    }
    pub(crate) async fn set_catalog_entry_keeping_caches(
        &self,
        manifest: Commitment,
        definition: Option<rocky_core::ApplicationManifest>,
    ) -> Option<rocky_core::ApplicationManifest> {
        let mut inner = self.inner.lock(Class::Background).await;
        match definition {
            Some(definition) => inner.catalog.insert(manifest, definition),
            None => inner.catalog.remove(&manifest),
        }
    }
    pub(crate) async fn walk_path_seals(&self, domain: Scope) -> Vec<SignedSeal> {
        let inner = self.inner.lock(Class::Background).await;
        tip_path_seals(inner.graph_for(domain).unwrap(), inner.workspace.tip).unwrap()
    }
}

pub(super) fn tip_path_seals(
    graph: &rocky_credentials::TipGraph,
    tip: TipId,
) -> Result<Vec<SignedSeal>, Error> {
    let mut seals = Vec::new();
    if let Some(own) = graph.seal(tip).map_err(credential)? {
        seals.push(own.clone());
    }
    let mut cursor = tip;
    let mut visited = BTreeSet::new();
    while visited.insert(cursor) {
        let parent = match graph.continuing(cursor).map_err(credential)? {
            Some(seal) => seal,
            None => match graph.opening(cursor).map_err(credential)? {
                Some(opening) => graph
                    .seal_by_id(opening.statement.seal)
                    .map_err(|_| denied("unknown seal"))?,
                None => break,
            },
        };
        cursor = parent.statement.tip;
        seals.push(parent.clone());
    }
    seals.reverse();
    Ok(seals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_gap_at_the_maximum_sequence_terminates() {
        let author = WriterId::from_bytes([1; 32]);
        let mark = rocky_credentials::AuthorMark {
            author,
            sequence: u64::MAX,
        };
        let mut gaps = Vec::new();
        append_gaps(&mut gaps, &mark, None, u64::MAX, 32);
        assert_eq!(gaps, vec![(author, u64::MAX)]);
    }
}
