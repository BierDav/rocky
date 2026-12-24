use super::super::lanes::OwnRecords;
use super::outcomes::{knew_more, states};
use super::*;
use rocky_core::replay::OutcomeRecord;
use std::collections::btree_map::Entry;

const OWED_PER_LOCK: usize = 8;
const RECORDS_PER_READ: i64 = 64;

pub(crate) struct OwedOutcomes {
    any: AtomicBool,
    logs_that_state_all: std::sync::Mutex<BTreeSet<i64>>,
}

impl OwedOutcomes {
    pub(in crate::replica) fn unknown_since_the_start() -> Self {
        Self {
            any: AtomicBool::new(true),
            logs_that_state_all: Default::default(),
        }
    }
    pub(crate) fn any(&self) -> bool {
        self.any.load(Ordering::Relaxed)
    }
    fn logs_that_state_all(&self) -> std::sync::MutexGuard<'_, BTreeSet<i64>> {
        self.logs_that_state_all
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub(super) fn owe(&self, logs: &BTreeSet<i64>) {
        self.logs_that_state_all().retain(|log| !logs.contains(log));
        self.any.store(true, Ordering::Relaxed);
    }
    pub(super) fn look_again(&self) {
        self.any.store(true, Ordering::Relaxed);
    }
    fn owe_in_every_log(&self) {
        self.logs_that_state_all().clear();
        self.any.store(true, Ordering::Relaxed);
    }
}

struct OwedUntilFinished(Option<Arc<OwedOutcomes>>);

impl OwedUntilFinished {
    fn finish(mut self) {
        self.0 = None;
    }
}

impl Drop for OwedUntilFinished {
    fn drop(&mut self) {
        if let Some(owed) = &self.0 {
            owed.owe_in_every_log();
        }
    }
}

struct Decided {
    members: Vec<u16>,
    logs: BTreeSet<i64>,
    dropped: Option<DropReason>,
    clock: u64,
    after_a_seal: bool,
    stated: bool,
}

struct OwedOutcome {
    transaction: Commitment,
    stated_except_in: BTreeSet<i64>,
}

impl<A: RowApplication> Inner<A> {
    async fn take_owed_outcomes(&self, time: u64) -> Result<Vec<OwedOutcome>, Error> {
        let Some(node) = self.signing_node() else {
            return Ok(Vec::new());
        };
        if !self.owed_outcomes.any() || self.rederives_later().await? {
            return Ok(Vec::new());
        }
        let decided = self.decided_transactions(node).await?;
        let grants = self.local_grants(time)?;
        let state_all = self.owed_outcomes.logs_that_state_all().clone();
        let mut owed = BTreeMap::<Commitment, BTreeSet<i64>>::new();
        let mut ready = BTreeSet::new();
        let mut waits = false;
        for id in decided
            .values()
            .flat_map(|known| &known.logs)
            .collect::<BTreeSet<_>>()
        {
            let scope = self.scope_of_id(*id).await?;
            if !self.takes_outcomes(scope, &grants).await? {
                continue;
            }
            let mut unsure = BTreeMap::new();
            let mut unstated = Vec::new();
            for (transaction, known) in &decided {
                if known.logs.contains(id) {
                    if !known.stated {
                        unstated.push(*transaction);
                    } else if !state_all.contains(id) {
                        unsure.insert(*transaction, known);
                    }
                }
            }
            if unstated.is_empty() && unsure.is_empty() {
                continue;
            }
            match self.outcome_log(scope, node).await? {
                OwnRecords::Now => {
                    for transaction in unstated {
                        owed.entry(transaction).or_default();
                    }
                    for transaction in self.not_stated_in(scope, node, unsure).await? {
                        owed.entry(transaction).or_default().insert(*id);
                    }
                    ready.insert(*id);
                }
                OwnRecords::Later => waits = true,
                OwnRecords::Never => {}
            }
        }
        let unproven = self.unproven_tables(&decided).await?;
        owed.retain(|transaction, stated_except_in| {
            let proven = decided
                .get(transaction)
                .is_none_or(|known| !known.after_a_seal || known.logs.is_disjoint(&unproven));
            if !proven {
                ready.retain(|log| !stated_except_in.contains(log));
                waits = true;
            }
            proven
        });
        self.owed_outcomes.logs_that_state_all().extend(ready);
        self.owed_outcomes.any.store(waits, Ordering::Relaxed);
        Ok(owed
            .into_iter()
            .map(|(transaction, stated_except_in)| OwedOutcome {
                transaction,
                stated_except_in,
            })
            .collect())
    }

    async fn unproven_tables(
        &self,
        decided: &BTreeMap<Commitment, Decided>,
    ) -> Result<BTreeSet<i64>, Error> {
        let mut unverified = BTreeMap::new();
        let mut unproven = BTreeSet::new();
        let after_a_seal = decided.values().filter(|known| known.after_a_seal);
        for id in after_a_seal
            .flat_map(|known| &known.logs)
            .collect::<BTreeSet<_>>()
        {
            let scope = self.scope_of_id(*id).await?;
            let unverified = match unverified.entry(scope.domain) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(new) => new.insert(self.unverified_scopes(scope.domain).await?),
            };
            let mut proven_together = self.linked_scopes_of(scope).await?;
            proven_together.push(*id);
            if unverified
                .iter()
                .any(|(_, id)| id.is_some_and(|id| proven_together.contains(&id)))
            {
                unproven.insert(*id);
            }
        }
        Ok(unproven)
    }

    async fn not_stated_in(
        &self,
        scope: ResourceScope,
        node: PublicKey,
        mut unsure: BTreeMap<Commitment, &Decided>,
    ) -> Result<Vec<Commitment>, Error> {
        let corrupt = || Error::Corrupt("own record".into());
        let scope = encode(&scope)?;
        let oldest = unsure.values().map(|known| known.clock).min().unwrap_or(0);
        let mut missing = Vec::new();
        let mut before = i64::MAX;
        'log: while !unsure.is_empty() {
            let newest_first = collect_rows(
                self.conn
                    .query(
                        "SELECT o.sequence,o.hash FROM secure_operations o WHERE o.author=? AND o.scope=? AND o.sequence<? AND o.status='applied' AND NOT EXISTS(SELECT 1 FROM secure_replayed r WHERE r.hash=o.hash) ORDER BY o.sequence DESC LIMIT ?",
                        bindings(vec![
                            SqlValue::Blob(node.as_bytes().to_vec()),
                            SqlValue::Blob(scope.clone()),
                            SqlValue::Integer(before),
                            SqlValue::Integer(RECORDS_PER_READ),
                        ]),
                    )
                    .await?,
            )
            .await?;
            if newest_first.is_empty() {
                break;
            }
            for row in newest_first {
                let [SqlValue::Integer(sequence), SqlValue::Blob(hash)] = row.as_slice() else {
                    return Err(corrupt());
                };
                before = *sequence;
                let hash = super::super::checkpoint::hash_of(hash)?;
                let frame = self.frame(hash).await?.ok_or_else(corrupt)?;
                if frame.operation_ref()?.header.timestamp < oldest {
                    break 'log;
                }
                let Ok(payload) = self.row_payload(&frame) else {
                    continue;
                };
                if let Some(record) = payload.outcome()
                    && let Some(known) = unsure.remove(&record.transaction)
                    && !states(record, &known.members, known.dropped)
                {
                    missing.push(record.transaction);
                }
            }
        }
        missing.extend(unsure.into_keys());
        Ok(missing)
    }

    async fn decided_transactions(
        &self,
        node: PublicKey,
    ) -> Result<BTreeMap<Commitment, Decided>, Error> {
        let corrupt = || Error::Corrupt("replayed member".into());
        let mut decided = BTreeMap::new();
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT r.txn,r.member,r.scope,r.era,r.clock,r.dropped,o.record FROM secure_replayed r LEFT JOIN secure_outcomes o ON o.txn=r.txn AND o.publisher=? WHERE r.sealed=0 AND r.members>1 AND r.dropped IS NOT 'admission' ORDER BY r.txn,r.member",
                    [node.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?
        {
            let [
                SqlValue::Blob(transaction),
                SqlValue::Integer(member),
                SqlValue::Integer(scope),
                SqlValue::Integer(era),
                SqlValue::Integer(clock),
                dropped,
                stated,
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            let clock = u64::try_from(*clock).map_err(|_| corrupt())?;
            let transaction = super::super::checkpoint::row_of(transaction)?;
            let (known, _) = match decided.entry(transaction) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(new) => {
                    let stated: Option<OutcomeRecord> = match stated {
                        SqlValue::Blob(record) => Some(decode(record)?),
                        _ => None,
                    };
                    let known = Decided {
                        members: Vec::new(),
                        logs: BTreeSet::new(),
                        dropped: match dropped {
                            SqlValue::Text(reason) => Some(super::reason_named(reason)?),
                            _ => None,
                        },
                        clock,
                        after_a_seal: true,
                        stated: false,
                    };
                    new.insert((known, stated))
                }
            };
            known
                .members
                .push(u16::try_from(*member).map_err(|_| corrupt())?);
            known.logs.insert(*scope);
            known.clock = known.clock.min(clock);
            known.after_a_seal &= *era > 0;
        }
        Ok(decided
            .into_iter()
            .map(|(transaction, (mut known, record))| {
                if let Some(record) = record {
                    if knew_more(&record, &known.members) {
                        known.members = record.replayed.iter().map(|(member, _)| *member).collect();
                        known.dropped = record.dropped;
                    }
                    known.stated = states(&record, &known.members, known.dropped);
                }
                (transaction, known)
            })
            .collect())
    }

    async fn state_owed_outcome(&self, owed: &OwedOutcome, time: u64) -> Result<(), Error> {
        let corrupt = || Error::Corrupt("replayed member".into());
        let transaction = owed.transaction;
        let mut hashes = Vec::new();
        let mut members = Vec::new();
        let mut dropped = None;
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT hash,member,dropped FROM secure_replayed WHERE txn=? ORDER BY member",
                    [transaction.to_vec()],
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(hash), SqlValue::Integer(member), reason] = row.as_slice() else {
                return Err(corrupt());
            };
            if let SqlValue::Text(reason) = reason {
                dropped = Some(super::reason_named(reason)?);
            }
            hashes.push(super::super::checkpoint::hash_of(hash)?);
            members.push(u16::try_from(*member).map_err(|_| corrupt())?);
        }
        if owed.stated_except_in.is_empty()
            && self.followed_drop(transaction, &members).await?.is_some()
        {
            return Ok(());
        }
        let mut frames = Vec::with_capacity(hashes.len());
        for hash in hashes {
            match self.frame(hash).await? {
                Some(frame) if !self.names_removed_table(&frame)? => frames.push(frame),
                _ => return Ok(()),
            }
        }
        let held: Vec<_> = frames.iter().zip(members).collect();
        self.publish_to_logs(transaction, &held, dropped, &owed.stated_except_in, time)
            .await
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    #[cfg(test)]
    pub(crate) async fn owed_outcomes(&self) -> Arc<OwedOutcomes> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.owed_outcomes.clone()
    }
    #[cfg(test)]
    pub(crate) async fn takes_owed_outcomes(&self) -> usize {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let time = crate::now().unwrap();
        inner.take_owed_outcomes(time).await.unwrap().len()
    }
    pub(in crate::replica) async fn state_owed_outcomes(&self, time: u64) -> Result<(), Error> {
        let (owed, unfinished) = {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            let owed = inner.take_owed_outcomes(time).await?;
            (owed, OwedUntilFinished(Some(inner.owed_outcomes.clone())))
        };
        let mut failed = None;
        for step in owed.chunks(OWED_PER_LOCK) {
            rocky_platform::task::yield_now().await;
            let mut inner = self.inner.lock(crate::replica::Class::Background).await;
            let before = inner.frames_written.load(Ordering::Relaxed);
            for outcome in step {
                let stated = transaction!(inner, |inner| {
                    inner.state_owed_outcome(outcome, time).await
                });
                if let Err(error) = stated {
                    inner.owed_outcomes.owe(&outcome.stated_except_in);
                    tracing::debug!(%error, "an owed outcome waits for a writable log");
                    if matches!(error, Error::Corrupt(_) | Error::Storage(_)) {
                        failed.get_or_insert(error);
                    }
                }
            }
            if inner.frames_written.load(Ordering::Relaxed) > before {
                inner = flush_guard(inner, &self.inner).await?;
                inner.publish_revision().await?;
            }
        }
        unfinished.finish();
        failed.map_or(Ok(()), Err)
    }
}
