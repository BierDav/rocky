use super::super::lanes::OwnRecords;
use super::*;
use rocky_core::replay::{BaseMark, OutcomeRecord};
use std::collections::btree_map::Entry;

const OWED_PER_LOCK: usize = 8;
const OUTCOMES_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_outcomes(txn BLOB NOT NULL,publisher BLOB NOT NULL,sequence INTEGER NOT NULL,record BLOB NOT NULL,PRIMARY KEY(txn,publisher)) WITHOUT ROWID";
const OUTCOME_DIVERGENCE_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_outcome_divergence(txn BLOB NOT NULL,publisher BLOB NOT NULL,stored TEXT NOT NULL,refused TEXT NOT NULL,PRIMARY KEY(txn,publisher)) WITHOUT ROWID";
pub(crate) const REPLAYED_PREFIX: &str = "SELECT author,MAX(sequence) FROM secure_replayed WHERE scope=?1 AND era=?2 AND (era,clock,author,sequence)<(?2,?3,?4,?5) GROUP BY author ORDER BY author";
pub(in crate::replica) const SCHEMA: &[&str] = &[OUTCOMES_TABLE, OUTCOME_DIVERGENCE_TABLE];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeDivergence {
    pub transaction: Commitment,
    pub publisher: PublicKey,
    pub stored: String,
    pub refused: String,
}

pub(in crate::replica) fn engine() -> String {
    format!(
        "rocky-secure {} {}",
        env!("CARGO_PKG_VERSION"),
        sqlite::engine()
    )
}

struct ReplayPosition {
    order: Order,
    after_seal: Option<Commitment>,
}

fn states(record: &OutcomeRecord, members: &[u16], dropped: Option<DropReason>) -> bool {
    let stated = record.replayed.iter().map(|(member, _)| member);
    record.dropped == dropped && stated.eq(members)
}

impl<A: RowApplication> Inner<A> {
    async fn replay_position(
        &self,
        held: &[(&EncryptedFrame, u16)],
    ) -> Result<ReplayPosition, Error> {
        let corrupt = || Error::Corrupt("replayed position".into());
        let mut least: Option<(Order, rocky_core::Scope)> = None;
        for (frame, _) in held {
            let operation = frame.operation_ref()?;
            let rows = collect_rows(
                self.conn
                    .query(
                        "SELECT era,clock,author,sequence FROM secure_replayed WHERE hash=?",
                        [operation.hash.as_bytes().to_vec()],
                    )
                    .await?,
            )
            .await?;
            let order = order_of(rows.first().ok_or_else(corrupt)?)?;
            if least.as_ref().is_none_or(|(known, _)| order < *known) {
                least = Some((order, operation.header.extensions.scope.domain));
            }
        }
        let (order, domain) = least.ok_or_else(corrupt)?;
        let after_seal = match order.0 {
            0 => None,
            era => Some(
                self.finalized_seal_at(domain, era)
                    .await?
                    .ok_or_else(corrupt)?,
            ),
        };
        Ok(ReplayPosition { order, after_seal })
    }

    async fn prefix(&self, scope: i64, position: &ReplayPosition) -> Result<Vec<BaseMark>, Error> {
        let rows = collect_rows(
            self.conn
                .query(
                    REPLAYED_PREFIX,
                    bindings(order_bindings(scope, &position.order)?),
                )
                .await?,
        )
        .await?;
        rows.iter()
            .map(|row| match row.as_slice() {
                [SqlValue::Blob(author), SqlValue::Integer(sequence)] => Ok(BaseMark {
                    author: stored_writer(author)?,
                    sequence: *sequence as u64,
                }),
                _ => Err(Error::Corrupt("replayed prefix".into())),
            })
            .collect()
    }

    async fn follows_a_seal_unverified_here(
        &self,
        held: &[(&EncryptedFrame, u16)],
        position: &ReplayPosition,
    ) -> Result<bool, Error> {
        let mut domains = BTreeSet::new();
        let mut scopes = BTreeMap::new();
        for (frame, _) in held {
            let scope = frame.operation_ref()?.header.extensions.scope;
            domains.insert(scope.domain);
            scopes.insert(self.scope_id(scope).await?, scope);
            for linked in self.linked_resource_scopes(scope)? {
                if let Some(id) = self.find_scope_id(linked).await? {
                    scopes.insert(id, linked);
                }
            }
        }
        for (&id, &scope) in &scopes {
            if self
                .base_outside_seal(scope.domain, id, position.after_seal)
                .await?
            {
                return Ok(true);
            }
        }
        if position.after_seal.is_none() {
            return Ok(false);
        }
        let scopes: BTreeSet<i64> = scopes.into_keys().collect();
        for domain in domains {
            if self
                .unverified_scopes(domain)
                .await?
                .iter()
                .any(|(_, id)| id.is_some_and(|id| scopes.contains(&id)))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn linked_prefixes(
        &self,
        held: &[(&EncryptedFrame, u16)],
        position: &ReplayPosition,
    ) -> Result<Option<Commitment>, Error> {
        let mut own = BTreeSet::new();
        let mut linked = BTreeSet::new();
        for (frame, _) in held {
            let id = self
                .scope_id(frame.operation_ref()?.header.extensions.scope)
                .await?;
            own.insert(id);
            linked.extend(self.linked_scopes(id).await?);
        }
        let mut prefixes = Vec::with_capacity(linked.len());
        for id in linked.difference(&own) {
            let rows = collect_rows(
                self.conn
                    .query("SELECT scope FROM secure_scope_state WHERE id=?", [*id])
                    .await?,
            )
            .await?;
            let Some([SqlValue::Blob(scope)]) = rows.first().map(Vec::as_slice) else {
                return Err(Error::Corrupt("replayed scope".into()));
            };
            prefixes.push((scope.clone(), self.prefix(*id, position).await?));
        }
        if prefixes.is_empty() {
            return Ok(None);
        }
        prefixes.sort();
        Ok(Some(rocky_core::commitment(
            "rocky.outcome.linked.v1",
            &encode(&prefixes)?,
        )))
    }

    async fn outcome_records(
        &self,
        transaction: Commitment,
    ) -> Result<Vec<(Vec<u8>, i64, OutcomeRecord)>, Error> {
        collect_rows(
            self.conn
                .query(
                    "SELECT publisher,sequence,record FROM secure_outcomes WHERE txn=?",
                    [transaction.to_vec()],
                )
                .await?,
        )
        .await?
        .into_iter()
        .map(|row| match row.as_slice() {
            [
                SqlValue::Blob(publisher),
                SqlValue::Integer(sequence),
                SqlValue::Blob(record),
            ] => Ok((publisher.clone(), *sequence, decode(record)?)),
            _ => Err(Error::Corrupt("outcome record".into())),
        })
        .collect()
    }

    async fn store_outcome(
        &self,
        publisher: &[u8],
        sequence: u64,
        record: &OutcomeRecord,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO secure_outcomes VALUES(?,?,?,?)",
                bindings(vec![
                    SqlValue::Blob(record.transaction.to_vec()),
                    SqlValue::Blob(publisher.to_vec()),
                    SqlValue::Integer(sequence as i64),
                    SqlValue::Blob(encode(record)?),
                ]),
            )
            .await?;
        Ok(())
    }

    pub(super) async fn remote_drop(
        &self,
        transaction: Commitment,
        held: &[u16],
    ) -> Result<Option<DropReason>, Error> {
        let own = self.config.node.public_key();
        Ok(self
            .outcome_records(transaction)
            .await?
            .into_iter()
            .filter(|(publisher, ..)| publisher.as_slice() != own.as_bytes())
            .filter(|(.., record)| {
                record
                    .replayed
                    .iter()
                    .any(|(member, _)| !held.contains(member))
            })
            .find_map(|(.., record)| record.dropped))
    }

    async fn states_already(
        &self,
        node: PublicKey,
        transaction: Commitment,
        members: &[u16],
        dropped: Option<DropReason>,
    ) -> Result<bool, Error> {
        Ok(self
            .outcome_records(transaction)
            .await?
            .iter()
            .filter(|(publisher, ..)| publisher.as_slice() == node.as_bytes())
            .any(|(.., record)| states(record, members, dropped)))
    }

    pub(in crate::replica) async fn publish_outcome(
        &self,
        transaction: Commitment,
        held: &[(&EncryptedFrame, u16)],
        dropped: Option<DropReason>,
        time: u64,
    ) -> Result<(), Error> {
        let settled = self
            .publish_unless_it_waits(transaction, held, dropped, time)
            .await?;
        if !settled {
            self.owes_outcomes.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
    async fn publish_unless_it_waits(
        &self,
        transaction: Commitment,
        held: &[(&EncryptedFrame, u16)],
        dropped: Option<DropReason>,
        time: u64,
    ) -> Result<bool, Error> {
        const SETTLED: bool = true;
        const WAITS: bool = false;
        let Some(node) = self.signing_node() else {
            return Ok(WAITS);
        };
        if self.rederives_later().await? {
            return Ok(WAITS);
        }
        let grants = self.local_grants(time)?;
        let mut members = Vec::with_capacity(held.len());
        let mut logs = Vec::new();
        for (frame, member) in held {
            let operation = frame.operation_ref()?;
            let scope = operation.header.extensions.scope;
            let id = self.scope_id(scope).await?;
            members.push((*member, id));
            let writes = grants.iter().any(|grant| {
                grant.scope == scope
                    && [Right::Insert, Right::Update, Right::Delete]
                        .iter()
                        .any(|right| grant.rights.contains(right))
            });
            if writes && self.holds(scope).await? {
                logs.push((scope, id));
            }
        }
        members.sort_by_key(|(member, _)| *member);
        let numbers: Vec<_> = members.iter().map(|(member, _)| *member).collect();
        if logs.is_empty()
            || self
                .states_already(node, transaction, &numbers, dropped)
                .await?
        {
            return Ok(SETTLED);
        }
        for (scope, _) in &logs {
            match self.outcome_log(*scope, node).await? {
                OwnRecords::Now => {}
                OwnRecords::Later => return Ok(WAITS),
                OwnRecords::Never => return Ok(SETTLED),
            }
        }
        let position = self.replay_position(held).await?;
        if self.follows_a_seal_unverified_here(held, &position).await? {
            return Ok(WAITS);
        }
        let mut replayed = Vec::with_capacity(members.len());
        for (member, id) in members {
            replayed.push((member, self.prefix(id, &position).await?));
        }
        let linked = self.linked_prefixes(held, &position).await?;
        let record = OutcomeRecord {
            transaction,
            after_seal: position.after_seal,
            replayed,
            linked,
            dropped,
            engine: engine(),
        };
        self.sign_outcome(&record, &logs, node, time).await?;
        Ok(SETTLED)
    }

    async fn rederives_later(&self) -> Result<bool, Error> {
        Ok(self.rederive_marked.load(Ordering::Relaxed)
            && !rows(&self.conn, "SELECT 1 FROM secure_replayed_rederive LIMIT 1")
                .await?
                .is_empty())
    }
    async fn outcome_log(
        &self,
        scope: ResourceScope,
        node: PublicKey,
    ) -> Result<OwnRecords, Error> {
        if self.ensure_tip_writable(scope.domain).is_err() {
            return Ok(OwnRecords::Later);
        }
        self.own_records(scope, node).await
    }
    fn signing_node(&self) -> Option<PublicKey> {
        self.node_author
            .as_ref()
            .map(|author| author.key.public_key())
    }
    async fn take_owed_outcomes(&self) -> Result<Vec<Commitment>, Error> {
        let Some(node) = self.signing_node() else {
            return Ok(Vec::new());
        };
        if !self.owes_outcomes.load(Ordering::Relaxed) || self.rederives_later().await? {
            return Ok(Vec::new());
        }
        let mut logs = BTreeMap::new();
        let mut ready = Vec::new();
        let mut waits = false;
        for (transaction, scopes) in self.unstated_transactions(node).await? {
            let mut records = OwnRecords::Now;
            for id in scopes {
                let log = match logs.entry(id) {
                    Entry::Occupied(known) => *known.get(),
                    Entry::Vacant(new) => {
                        let scope = self.scope_of_id(id).await?;
                        *new.insert(self.outcome_log(scope, node).await?)
                    }
                };
                if log != OwnRecords::Now {
                    records = log;
                }
            }
            match records {
                OwnRecords::Now => ready.push(transaction),
                OwnRecords::Later => waits = true,
                OwnRecords::Never => {}
            }
        }
        self.owes_outcomes.store(waits, Ordering::Relaxed);
        Ok(ready)
    }
    async fn unstated_transactions(
        &self,
        node: PublicKey,
    ) -> Result<Vec<(Commitment, BTreeSet<i64>)>, Error> {
        let corrupt = || Error::Corrupt("replayed member".into());
        let mut decided = BTreeMap::new();
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT r.txn,r.member,r.scope,r.dropped,o.record FROM secure_replayed r LEFT JOIN secure_outcomes o ON o.txn=r.txn AND o.publisher=? WHERE r.sealed=0 AND r.members>1 AND r.dropped IS NOT 'admission' ORDER BY r.txn,r.member",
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
                dropped,
                stated,
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            let transaction = super::super::checkpoint::row_of(transaction)?;
            let (members, scopes, ..) = match decided.entry(transaction) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(new) => {
                    let dropped = match dropped {
                        SqlValue::Text(reason) => Some(super::reason_named(reason)?),
                        _ => None,
                    };
                    let stated: Option<OutcomeRecord> = match stated {
                        SqlValue::Blob(record) => Some(decode(record)?),
                        _ => None,
                    };
                    new.insert((Vec::new(), BTreeSet::new(), dropped, stated))
                }
            };
            members.push(u16::try_from(*member).map_err(|_| corrupt())?);
            scopes.insert(*scope);
        }
        decided.retain(|_, (members, _, dropped, stated)| {
            stated
                .as_ref()
                .is_none_or(|record| !states(record, members, *dropped))
        });
        Ok(decided
            .into_iter()
            .map(|(transaction, (_, scopes, ..))| (transaction, scopes))
            .collect())
    }
    async fn state_owed_outcome(&self, transaction: Commitment, time: u64) -> Result<(), Error> {
        let corrupt = || Error::Corrupt("replayed member".into());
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
        if self.remote_drop(transaction, &members).await?.is_some() {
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
        self.publish_outcome(transaction, &held, dropped, time)
            .await
    }
    pub(in crate::replica) async fn own_pending(
        &self,
        scope: ResourceScope,
        node: PublicKey,
    ) -> Result<bool, Error> {
        Ok(!collect_rows(
            self.conn
                .query(
                    "SELECT 1 FROM secure_operations WHERE scope=? AND author=? AND status='pending' LIMIT 1",
                    [encode(&scope)?, node.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?
        .is_empty())
    }
    async fn sign_outcome(
        &self,
        record: &OutcomeRecord,
        logs: &[(ResourceScope, i64)],
        node: PublicKey,
        time: u64,
    ) -> Result<(), Error> {
        record.check().map_err(denied)?;
        let mut sequence = 0;
        for (scope, id) in logs {
            let tip = self.author_tip(*scope, *id, node).await?;
            let frame = self
                .author_record_frame(
                    (*scope, tip),
                    time,
                    RowPayload::outcome_record(record.clone())?,
                )
                .await?;
            sequence = frame.operation_ref()?.header.extensions.author_sequence;
        }
        self.store_outcome(node.as_bytes(), sequence, record).await
    }

    pub(in crate::replica) async fn note_outcome_divergence(
        &self,
        transaction: Commitment,
        publisher: PublicKey,
        stored: &str,
        refused: &str,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO secure_outcome_divergence VALUES(?,?,?,?)",
                bindings(vec![
                    SqlValue::Blob(transaction.to_vec()),
                    SqlValue::Blob(publisher.as_bytes().to_vec()),
                    SqlValue::Text(stored.into()),
                    SqlValue::Text(refused.into()),
                ]),
            )
            .await?;
        Ok(())
    }

    pub(in crate::replica) async fn apply_outcome(
        &self,
        frame: &EncryptedFrame,
        record: &OutcomeRecord,
        time: u64,
    ) -> Result<Result<(), String>, Error> {
        let header = &frame.operation_ref()?.header;
        let publisher = header.public_key;
        let sequence = header.extensions.author_sequence;
        let stored = self.outcome_records(record.transaction).await?;
        if stored.iter().any(|(stored, at, _)| {
            stored.as_slice() == publisher.as_bytes() && *at as u64 >= sequence
        }) {
            return Ok(Ok(()));
        }
        if let Some((.., other)) = stored.iter().find(|(stored, _, other)| {
            stored.as_slice() != publisher.as_bytes()
                && other.after_seal == record.after_seal
                && other.replayed == record.replayed
                && other.linked == record.linked
                && other.dropped != record.dropped
        }) {
            tracing::warn!(
                stored = %other.engine,
                refused = %record.engine,
                "divergent outcome records"
            );
            self.note_outcome_divergence(
                record.transaction,
                publisher,
                &other.engine,
                &record.engine,
            )
            .await?;
            return Ok(Err(format!(
                "divergent outcome records for one transaction: {} and {}",
                other.engine, record.engine
            )));
        }
        self.store_outcome(publisher.as_bytes(), sequence, record)
            .await?;
        let held = collect_rows(
            self.conn
                .query(
                    "SELECT era,clock,author,sequence,scope,member,dropped FROM secure_replayed WHERE txn=? AND sealed=0",
                    [record.transaction.to_vec()],
                )
                .await?,
        )
        .await?;
        let mut starts = Vec::with_capacity(held.len());
        let mut members = Vec::with_capacity(held.len());
        let mut dropped = false;
        for row in &held {
            let [
                ..,
                SqlValue::Integer(scope),
                SqlValue::Integer(member),
                outcome,
            ] = row.as_slice()
            else {
                return Err(Error::Corrupt("replayed member".into()));
            };
            starts.push((*scope, order_of(row)?));
            members.push(*member as u16);
            dropped |= !matches!(outcome, SqlValue::Null);
        }
        if held.is_empty()
            || self
                .remote_drop(record.transaction, &members)
                .await?
                .is_some()
                == dropped
        {
            return Ok(Ok(()));
        }
        self.deferring_foreign_keys(async || {
            let redo = self.rewind(starts).await?;
            Box::pin(self.redo(redo, time)).await?;
            self.withhold_and_mark_rederive().await
        })
        .await?;
        Ok(Ok(()))
    }
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn forge_outcome_for_test(
        &self,
        transaction: Commitment,
        scopes: &[ResourceScope],
        forge: impl Fn(&mut OutcomeRecord),
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock(Class::Background).await;
        let time = now()?;
        let scopes = scopes.to_vec();
        transaction!(inner, |inner| {
            let node = inner.config.node.public_key();
            let (.., mut record) = inner
                .outcome_records(transaction)
                .await?
                .into_iter()
                .find(|(publisher, ..)| publisher.as_slice() == node.as_bytes())
                .ok_or(Error::Closed)?;
            forge(&mut record);
            let mut logs = Vec::new();
            for scope in &scopes {
                logs.push((*scope, inner.scope_id(*scope).await?));
            }
            inner.sign_outcome(&record, &logs, node, time).await
        })
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
impl<A: RowApplication> Inner<A> {
    pub(crate) async fn replayed_prefix_for_test(
        &self,
        scope: i64,
        order: (i64, Stamp),
    ) -> Result<Vec<BaseMark>, Error> {
        self.prefix(
            scope,
            &ReplayPosition {
                order,
                after_seal: None,
            },
        )
        .await
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn outcome_divergences(&self) -> Result<Vec<OutcomeDivergence>, Error> {
        let inner = self.inner.lock(Class::Background).await;
        let corrupt = || Error::Corrupt("outcome divergence".into());
        collect_rows(
            inner
                .conn
                .query(
                    "SELECT txn,publisher,stored,refused FROM secure_outcome_divergence ORDER BY txn,publisher",
                    (),
                )
                .await?,
        )
        .await?
        .into_iter()
        .map(|row| match row.as_slice() {
            [
                SqlValue::Blob(txn),
                SqlValue::Blob(publisher),
                SqlValue::Text(stored),
                SqlValue::Text(refused),
            ] => Ok(OutcomeDivergence {
                transaction: txn.as_slice().try_into().map_err(|_| corrupt())?,
                publisher: PublicKey::from_bytes(publisher.as_slice().try_into().map_err(|_| corrupt())?)
                    .map_err(|_| corrupt())?,
                stored: stored.clone(),
                refused: refused.clone(),
            }),
            _ => Err(corrupt()),
        })
        .collect()
    }
}

struct OwedUntilFinished(Option<Arc<AtomicBool>>);

impl OwedUntilFinished {
    fn finish(mut self) {
        self.0 = None;
    }
}

impl Drop for OwedUntilFinished {
    fn drop(&mut self) {
        if let Some(owes_outcomes) = &self.0 {
            owes_outcomes.store(true, Ordering::Relaxed);
        }
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    #[cfg(test)]
    pub(crate) async fn owes_outcomes(&self) -> Arc<AtomicBool> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.owes_outcomes.clone()
    }
    pub(in crate::replica) async fn state_owed_outcomes(&self, time: u64) -> Result<(), Error> {
        let (owed, unfinished) = {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            let owed = inner.take_owed_outcomes().await?;
            (owed, OwedUntilFinished(Some(inner.owes_outcomes.clone())))
        };
        let mut failed = None;
        for step in owed.chunks(OWED_PER_LOCK) {
            rocky_platform::task::yield_now().await;
            let mut inner = self.inner.lock(crate::replica::Class::Background).await;
            let before = inner.frames_written.load(Ordering::Relaxed);
            for transaction in step {
                let stated = transaction!(inner, |inner| {
                    inner.state_owed_outcome(*transaction, time).await
                });
                if let Err(error) = stated {
                    inner.owes_outcomes.store(true, Ordering::Relaxed);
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
