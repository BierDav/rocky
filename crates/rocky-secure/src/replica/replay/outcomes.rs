use super::super::lanes::OwnRecords;
use super::*;
use rocky_core::replay::{BaseMark, OutcomeRecord};

const OUTCOMES_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_outcomes(txn BLOB NOT NULL,publisher BLOB NOT NULL,sequence INTEGER NOT NULL,record BLOB NOT NULL,PRIMARY KEY(txn,publisher)) WITHOUT ROWID";
const OUTCOME_DIVERGENCE_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_outcome_divergence(txn BLOB NOT NULL,publisher BLOB NOT NULL,stored TEXT NOT NULL,refused TEXT NOT NULL,PRIMARY KEY(txn,publisher)) WITHOUT ROWID";
pub(crate) const REPLAYED_PREFIX: &str = "SELECT author,MAX(sequence) FROM secure_replayed WHERE scope=?1 AND era=?2 AND (era,clock,author,sequence)<(?2,?3,?4,?5) GROUP BY author ORDER BY author";
pub(in crate::replica) const SCHEMA: &[&str] = &[OUTCOMES_TABLE, OUTCOME_DIVERGENCE_TABLE];

#[cfg(test)]
thread_local! {
    pub(crate) static OUTCOMES_TO_REFUSE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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

pub(super) fn states(record: &OutcomeRecord, members: &[u16], dropped: Option<DropReason>) -> bool {
    let stated = record.replayed.iter().map(|(member, _)| member);
    record.dropped == dropped && stated.eq(members)
}

pub(super) fn knew_more(record: &OutcomeRecord, held: &[u16]) -> bool {
    record
        .replayed
        .iter()
        .any(|(member, _)| !held.contains(member))
}

fn refuses_only_the_own_record(error: &Error) -> bool {
    !quarantine::local_failure(error) && !matches!(error, Error::Corrupt(_))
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
            era => {
                let depth = usize::try_from(era).map_err(|_| corrupt())?;
                Some(*self.path_ids(domain)?.get(depth - 1).ok_or_else(corrupt)?)
            }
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

    pub(super) async fn followed_drop(
        &self,
        transaction: Commitment,
        held: &[u16],
    ) -> Result<Option<DropReason>, Error> {
        Ok(self
            .outcome_records(transaction)
            .await?
            .into_iter()
            .filter(|(.., record)| knew_more(record, held))
            .find_map(|(.., record)| record.dropped))
    }

    pub(super) async fn own_outcome(
        &self,
        node: PublicKey,
        transaction: Commitment,
    ) -> Result<Option<OutcomeRecord>, Error> {
        Ok(self
            .outcome_records(transaction)
            .await?
            .into_iter()
            .find(|(publisher, ..)| publisher.as_slice() == node.as_bytes())
            .map(|(.., record)| record))
    }

    pub(in crate::replica) async fn publish_outcome(
        &self,
        transaction: Commitment,
        held: &[(&EncryptedFrame, u16)],
        dropped: Option<DropReason>,
        time: u64,
    ) -> Result<(), Error> {
        self.publish_to_logs(transaction, held, dropped, &BTreeSet::new(), time)
            .await
    }
    pub(super) async fn publish_to_logs(
        &self,
        transaction: Commitment,
        held: &[(&EncryptedFrame, u16)],
        dropped: Option<DropReason>,
        lacking: &BTreeSet<i64>,
        time: u64,
    ) -> Result<(), Error> {
        let published = self
            .publish_unless_it_waits(transaction, held, dropped, lacking, time)
            .await;
        let settled = match published {
            Err(error) if refuses_only_the_own_record(&error) => {
                tracing::debug!(%error, "an outcome waits until this device can state it");
                false
            }
            published => published?,
        };
        if !settled {
            self.owed_outcomes.owe(lacking);
        }
        Ok(())
    }
    async fn publish_unless_it_waits(
        &self,
        transaction: Commitment,
        held: &[(&EncryptedFrame, u16)],
        dropped: Option<DropReason>,
        lacking: &BTreeSet<i64>,
        time: u64,
    ) -> Result<bool, Error> {
        const SETTLED: bool = true;
        const WAITS: bool = false;
        let Some(node) = self.signing_node() else {
            return Ok(WAITS);
        };
        if self.rederives_later().await? || self.has_a_rule_to_check_again(transaction).await? {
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
            if self.takes_outcomes(scope, &grants).await? {
                logs.push((scope, id));
            }
        }
        members.sort_by_key(|(member, _)| *member);
        let numbers: Vec<_> = members.iter().map(|(member, _)| *member).collect();
        let own = self.own_outcome(node, transaction).await?;
        let (fuller, own) = match own {
            Some(own) if knew_more(&own, &numbers) => (Some(own), None),
            own => (None, own),
        };
        if fuller.is_some() || own.is_some_and(|own| states(&own, &numbers, dropped)) {
            let not_asked_for = logs.iter().map(|(_, id)| *id);
            self.owed_outcomes
                .look_again_unless_all_state(not_asked_for.filter(|id| !lacking.contains(id)));
            logs.retain(|(_, id)| lacking.contains(id));
        }
        let mut ready = Vec::with_capacity(logs.len());
        let mut waiting = BTreeSet::new();
        for (scope, id) in logs {
            match self.outcome_log(scope, node).await? {
                OwnRecords::Now => ready.push((scope, id)),
                OwnRecords::Later => {
                    waiting.insert(id);
                }
                OwnRecords::Never => {}
            }
        }
        if !waiting.is_empty() {
            self.owed_outcomes.owe(&waiting);
        }
        if ready.is_empty() {
            return Ok(SETTLED);
        }
        if let Some(fuller) = fuller {
            self.sign_outcome(&fuller, &ready, node, time).await?;
            return Ok(SETTLED);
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
        self.sign_outcome(&record, &ready, node, time).await?;
        Ok(SETTLED)
    }

    pub(super) async fn takes_outcomes(
        &self,
        scope: ResourceScope,
        grants: &[rocky_core::ResourceGrant],
    ) -> Result<bool, Error> {
        let writes = grants.iter().any(|grant| {
            grant.scope == scope
                && [Right::Insert, Right::Update, Right::Delete]
                    .iter()
                    .any(|right| grant.rights.contains(right))
        });
        Ok(writes && self.holds(scope).await?)
    }

    pub(in crate::replica) async fn rederives_later(&self) -> Result<bool, Error> {
        if !self.rederive_marked.load(Ordering::Relaxed) {
            return Ok(false);
        }
        if !rows(&self.conn, "SELECT 1 FROM secure_replayed_rederive LIMIT 1")
            .await?
            .is_empty()
        {
            return Ok(true);
        }
        Ok(match self.workspace.typed.as_ref() {
            Some(typed) => !self
                .followed_scopes_with_unproven_cuts(typed.domain, now()?)
                .await?
                .is_empty(),
            None => false,
        })
    }
    pub(super) async fn outcome_log(
        &self,
        scope: ResourceScope,
        node: PublicKey,
    ) -> Result<OwnRecords, Error> {
        if self.ensure_tip_writable(scope.domain).is_err() {
            return Ok(OwnRecords::Later);
        }
        self.own_records(scope, node).await
    }
    pub(super) fn signing_node(&self) -> Option<PublicKey> {
        self.node_author
            .as_ref()
            .map(|author| author.key.public_key())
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
        let before_the_record = self.savepoint("own_outcome").await?;
        let signed = self.sign_in_every_log(record, logs, node, time).await;
        if signed.is_err() {
            self.rollback_to(&before_the_record).await?;
            self.invalidate_context();
        }
        self.conn.execute("RELEASE own_outcome", ()).await?;
        signed
    }
    async fn sign_in_every_log(
        &self,
        record: &OutcomeRecord,
        logs: &[(ResourceScope, i64)],
        node: PublicKey,
        time: u64,
    ) -> Result<(), Error> {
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
        #[cfg(test)]
        if let Some(left) = OUTCOMES_TO_REFUSE.get().checked_sub(1) {
            OUTCOMES_TO_REFUSE.set(left);
            return Err(denied("this device may not sign now"));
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
    ) -> Result<(), Error> {
        let header = &frame.operation_ref()?.header;
        let publisher = header.public_key;
        let sequence = header.extensions.author_sequence;
        let stored = self.outcome_records(record.transaction).await?;
        if stored.iter().any(|(stored, at, _)| {
            stored.as_slice() == publisher.as_bytes() && *at as u64 >= sequence
        }) {
            return Ok(());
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
            return self
                .note_outcome_divergence(
                    record.transaction,
                    publisher,
                    &other.engine,
                    &record.engine,
                )
                .await;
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
                .followed_drop(record.transaction, &members)
                .await?
                .is_some()
                == dropped
        {
            return Ok(());
        }
        self.deferring_foreign_keys(async || {
            let redo = self.rewind(starts).await?;
            Box::pin(self.redo(redo, time)).await?;
            self.withhold_and_mark_rederive().await
        })
        .await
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
