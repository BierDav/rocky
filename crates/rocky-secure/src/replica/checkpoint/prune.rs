use super::*;
use crate::replica::compaction::{KeptLog, NotKept};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PruneBlock {
    NoCheckpoint,
    NoPolicy,
    Durability,
    Unacknowledged {
        peer: rocky_credentials::PeerId,
        operation: Hash,
    },
    SoleCopy {
        operation: Hash,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::replica) enum Pruning {
    ByPolicy,
    AsOnlyReplica(MembershipRevision, ReliefRequests),
    ToRelieve {
        window: Window,
        own_entries: OwnEntries,
        bytes: u64,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::replica) enum OwnEntries {
    KeptUntilTheirSealIsSafe,
    Released,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::replica) enum Window {
    Kept,
    Released,
}
impl Pruning {
    fn alone_at(self, current: MembershipRevision) -> bool {
        matches!(self, Self::AsOnlyReplica(since, _) if since == current)
    }
    fn window(self, policy: &RetentionPolicy, current: MembershipRevision) -> usize {
        match self {
            Self::ToRelieve {
                window: Window::Released,
                ..
            } => 0,
            _ if self.alone_at(current) => 0,
            _ => policy.window,
        }
    }
    fn own_entries(self) -> OwnEntries {
        match self {
            Self::ToRelieve { own_entries, .. } => own_entries,
            Self::ByPolicy | Self::AsOnlyReplica(..) => OwnEntries::KeptUntilTheirSealIsSafe,
        }
    }
    fn wanted_bytes(self) -> u64 {
        match self {
            Self::ToRelieve { bytes, .. } => bytes,
            Self::ByPolicy | Self::AsOnlyReplica(..) => u64::MAX,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruneReport {
    pub pruned: u64,
    pub blocked: Option<PruneBlock>,
}
pub(in crate::replica) struct PruneStep {
    pub pruned: u64,
    pub blocked: Option<PruneBlock>,
    pub more: bool,
    pub through: i64,
}
impl PruneStep {
    fn blocked(block: PruneBlock) -> Self {
        Self {
            pruned: 0,
            blocked: Some(block),
            more: false,
            through: 0,
        }
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn prune(&self, scope: ResourceScope) -> Result<PruneReport, Error> {
        let mut report = PruneReport {
            pruned: 0,
            blocked: None,
        };
        let mut after = 0;
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .advance_safe_seal(scope.domain)
            .await?;
        loop {
            let mut inner = flush_guard(
                self.inner.lock(crate::replica::Class::Background).await,
                &self.inner,
            )
            .await?;
            let step = inner.prune_step(scope, Pruning::ByPolicy, after).await?;
            report.pruned += step.pruned;
            after = step.through;
            report.blocked = step.blocked;
            if !step.more {
                return Ok(report);
            }
        }
    }
}

impl<A: RowApplication> Inner<A> {
    pub(crate) async fn retention_policy(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<RetentionPolicy>, Error> {
        let mut result = self
            .conn
            .query(
                "SELECT policy FROM secure_retention WHERE scope=?",
                [encode(&scope)?],
            )
            .await?;
        if let Some(row) = result.next().await? {
            return Ok(Some(decode(&row.get::<Vec<u8>>(0)?)?));
        }
        if !self.partitions.contains_key(&scope) {
            return Ok(None);
        }
        for row in rows(&self.conn, "SELECT scope,policy FROM secure_retention").await? {
            let [SqlValue::Blob(collection), SqlValue::Blob(policy)] = row.as_slice() else {
                return Err(Error::Corrupt("retention policy".into()));
            };
            let collection: ResourceScope = decode(collection)?;
            if collection.domain == scope.domain
                && collection.table == scope.table
                && !self.partitions.contains_key(&collection)
            {
                return Ok(Some(decode(policy)?));
            }
        }
        Ok(None)
    }
    pub(in crate::replica) async fn prune_step(
        &mut self,
        scope: ResourceScope,
        pruning: Pruning,
        after: i64,
    ) -> Result<PruneStep, Error> {
        let Some(id) = self.find_scope_id(scope).await? else {
            return Ok(PruneStep::blocked(PruneBlock::NoCheckpoint));
        };
        let Some(record) = self.checkpoint_record(id, true).await? else {
            return Ok(PruneStep::blocked(PruneBlock::NoCheckpoint));
        };
        self.verify_record(scope, &record)?;
        let covers_no_operation = record
            .signed
            .as_ref()
            .is_some_and(|signed| signed.statement.no_frames());
        if covers_no_operation {
            return Ok(PruneStep::blocked(PruneBlock::NoCheckpoint));
        }
        let Some(policy) = self.retention_policy(scope).await? else {
            return Ok(PruneStep::blocked(PruneBlock::NoPolicy));
        };
        let kept = self.kept_by(scope, pruning.own_entries()).await?;
        let alone = pruning.alone_at(self.membership_revision);
        let window = pruning.window(&policy, self.membership_revision);
        let checkpoint_survives_power_loss = self
            .verified_at
            .get(&id)
            .is_some_and(|commit| self.flusher.durable() >= *commit);
        if !checkpoint_survives_power_loss {
            if self.flusher.durable() < self.commit {
                return Ok(PruneStep::blocked(PruneBlock::Durability));
            }
            self.verified_at.insert(id, self.flusher.durable());
        }
        let bound = collect_rows(
            self.conn
                .query(
                    "SELECT position FROM secure_applied WHERE scope=? AND position<=? ORDER BY position DESC LIMIT 1 OFFSET ?",
                    [id, record.position, window as i64],
                )
                .await?,
        )
        .await?;
        let bound = match bound.first().map(Vec::as_slice) {
            Some([SqlValue::Integer(bound)]) => Some(*bound),
            None => None,
            Some(_) => return Err(Error::Corrupt("prune bound".into())),
        };
        let covered_outcomes = record
            .signed
            .as_ref()
            .filter(|signed| signed.statement.seal.is_some())
            .map(|signed| signed.statement.outcomes.clone());
        transaction!(self, |inner| {
            let mut step = match bound {
                Some(bound) => {
                    inner
                        .prune_applied(
                            scope,
                            id,
                            (after, bound),
                            &policy,
                            (alone, pruning.wanted_bytes()),
                            &kept,
                        )
                        .await?
                }
                None => PruneStep {
                    pruned: 0,
                    blocked: None,
                    more: false,
                    through: after,
                },
            };
            if step.pruned > 0 && inner.replayed_scope(scope) {
                inner.conn.execute(
                    "DELETE FROM secure_seal_bounds WHERE scope=?1 AND position<=?2 AND position<COALESCE((SELECT MIN(position) FROM secure_applied WHERE scope=?1),?2+1) AND depth<=(SELECT depth FROM secure_finalized WHERE domain=?3 AND compacted=1)",
                    bindings(vec![SqlValue::Integer(id),SqlValue::Integer(record.position),SqlValue::Blob(encode(&scope.domain)?)]),
                ).await?;
            }
            let forgotten = inner
                .forget_pruned_replayed(scope, id, covered_outcomes.as_ref())
                .await?;
            step.more |= forgotten == STEP_OPERATIONS;
            inner.forget_handles(STEP_OPERATIONS).await?;
            inner.fault(Stage::Prune)?;
            Ok(step)
        })
    }
    pub(in crate::replica) async fn kept_by(
        &self,
        scope: ResourceScope,
        own_entries: OwnEntries,
    ) -> Result<Vec<KeptLog>, Error> {
        match own_entries {
            OwnEntries::KeptUntilTheirSealIsSafe => self.own_entries_to_keep(scope).await,
            OwnEntries::Released => Ok(Vec::new()),
        }
    }
    async fn peers_holding(
        &self,
        scope: &[u8],
        header: &p2panda_core::Header<Extensions>,
        hash: &[u8],
    ) -> Result<BTreeSet<rocky_credentials::PeerId>, Error> {
        let (mut peers, _) = self
            .covering_peers(scope, header.public_key, header.seq_num)
            .await?;
        for peer in collect_rows(
            self.conn
                .query("SELECT peer FROM secure_ack WHERE hash=?", [hash.to_vec()])
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(peer)] = peer.as_slice() else {
                return Err(Error::Corrupt("acknowledgment".into()));
            };
            peers.insert(super::super::roles::peer_id(peer)?);
        }
        Ok(peers)
    }
    pub(in crate::replica) async fn holders(
        &self,
        scope: ResourceScope,
        operation: Hash,
    ) -> Result<Option<BTreeSet<rocky_credentials::PeerId>>, Error> {
        let kept = collect_rows(
            self.conn
                .query(
                    "SELECT header FROM secure_operations WHERE hash=?",
                    [operation.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?;
        match kept.first().map(Vec::as_slice) {
            Some([SqlValue::Blob(header)]) => Ok(Some(
                self.peers_holding(&encode(&scope)?, &decode(header)?, operation.as_bytes())
                    .await?,
            )),
            None => Ok(None),
            Some(_) => Err(Error::Corrupt("kept operation header".into())),
        }
    }
    async fn prune_applied(
        &mut self,
        scope: ResourceScope,
        id: i64,
        (after, bound): (i64, i64),
        policy: &RetentionPolicy,
        (alone, wanted_bytes): (bool, u64),
        kept: &[KeptLog],
    ) -> Result<PruneStep, Error> {
        let blob = encode(&scope)?;
        let NotKept { condition, values } = NotKept::among(kept);
        let mut parameters = vec![
            SqlValue::Integer(id),
            SqlValue::Integer(after),
            SqlValue::Integer(bound),
        ];
        parameters.extend(values);
        parameters.push(SqlValue::Integer(STEP_OPERATIONS as i64));
        let candidates = collect_rows(
            self.conn
                .query(
                    format!("SELECT a.hash,o.header,LENGTH(o.header)+LENGTH(o.body),a.position FROM secure_applied a JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>? AND a.position<=?{condition} ORDER BY a.position LIMIT ?"),
                    bindings(parameters),
                )
                .await?,
        )
        .await?;
        #[cfg(any(test, feature = "qualification"))]
        self.flusher
            .measurements
            .work(lock::WorkUnit::PruneCandidate, candidates.len() as u64);
        let mut step = PruneStep {
            pruned: 0,
            blocked: None,
            more: candidates.len() == STEP_OPERATIONS,
            through: after,
        };
        let mut bytes = 0;
        for candidate in candidates {
            if u64::try_from(bytes).is_ok_and(|freed| freed >= wanted_bytes) {
                break;
            }
            let [
                SqlValue::Blob(hash),
                SqlValue::Blob(encoded),
                SqlValue::Integer(size),
                SqlValue::Integer(position),
            ] = candidate.as_slice()
            else {
                return Err(Error::Corrupt("prune candidate".into()));
            };
            let operation = hash_of(hash)?;
            let header: p2panda_core::Header<Extensions> = decode(encoded)?;
            let peers = self.peers_holding(&blob, &header, hash).await?;
            step.blocked = policy
                .required
                .difference(&policy.behind)
                .find(|peer| !peers.contains(*peer))
                .map(|peer| PruneBlock::Unacknowledged {
                    peer: *peer,
                    operation,
                })
                .or_else(|| {
                    (!alone && peers.len() < policy.copies)
                        .then_some(PruneBlock::SoleCopy { operation })
                });
            if step.blocked.is_some() {
                step.more = false;
                break;
            }
            self.place_superseded(&header, encoded).await?;
            for sql in [
                "DELETE FROM secure_operations WHERE hash=?",
                "DELETE FROM secure_outbox WHERE hash=?",
                "DELETE FROM secure_unoffered WHERE hash=?",
                "DELETE FROM secure_ack WHERE hash=?",
                "DELETE FROM secure_applied WHERE hash=?",
                "DELETE FROM secure_publication_frames WHERE hash=?",
            ] {
                self.conn.execute(sql, [hash.clone()]).await?;
            }
            self.clear_applied_cache();
            self.conn
                .execute(
                    "UPDATE secure_logs SET pruned_prefix=MAX(pruned_prefix,?) WHERE scope=? AND author=?",
                    bindings(vec![
                        SqlValue::Integer(header.seq_num as i64),
                        SqlValue::Integer(id),
                        SqlValue::Blob(header.public_key.as_bytes().to_vec()),
                    ]),
                )
                .await?;
            bytes += *size;
            step.through = *position;
            step.pruned += 1;
        }
        if step.pruned > 0 {
            self.sweep_chains().await?;
            self.conn
                .execute(
                    "UPDATE secure_retained SET records=records-?,bytes=bytes-?",
                    [step.pruned as i64, bytes],
                )
                .await?;
        }
        Ok(step)
    }
}
