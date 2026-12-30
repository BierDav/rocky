use super::super::lanes::OwnRecords;
use super::super::replay::{Dropped, StatedOutcomes, outcomes::engine, reason_named};
use super::*;
use rocky_core::replay::{MAX_SEAL_VERDICTS, SealVerdict, SealVerdicts};

const VERDICTS: &str = "CREATE TABLE IF NOT EXISTS secure_seal_verdicts(seal BLOB NOT NULL,txn BLOB NOT NULL,hash BLOB NOT NULL,scope BLOB NOT NULL,publisher BLOB NOT NULL,verdict BLOB NOT NULL,engine TEXT NOT NULL,PRIMARY KEY(seal,txn,hash)) WITHOUT ROWID";
const UNSTATED: &str = "CREATE TABLE IF NOT EXISTS secure_unstated_seals(domain BLOB NOT NULL,depth INTEGER NOT NULL,seal BLOB NOT NULL,PRIMARY KEY(domain,depth)) WITHOUT ROWID";
pub(in crate::replica) const SCHEMA: &[&str] = &[
    VERDICTS,
    UNSTATED,
    "CREATE INDEX IF NOT EXISTS secure_seal_verdicts_hash ON secure_seal_verdicts(hash)",
    "CREATE TRIGGER IF NOT EXISTS secure_seal_verdicts_delete AFTER DELETE ON secure_operations BEGIN DELETE FROM secure_seal_verdicts WHERE hash=OLD.hash; END",
];
pub(crate) const VERDICT_WAITS: &str =
    "a seal waits for the outcome of a transaction this device cannot decide alone";
pub(crate) const VERDICT_CONTRADICTED: &str =
    "devices state different outcomes at a seal for a transaction this device cannot decide alone";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Statement {
    Agreed(SealVerdict),
    Contradicted,
}

#[derive(Default)]
pub(super) struct Settlement {
    pub(super) stated: StatedOutcomes,
    undecided: BTreeSet<Commitment>,
    waiting: BTreeSet<ResourceScope>,
    contradicted: bool,
    settled: BTreeSet<(i64, Commitment)>,
}

impl Settlement {
    pub(super) fn wait(&self) -> Option<FinalizationWait> {
        (!self.undecided.is_empty()).then(|| FinalizationWait {
            reason: FinalizationReason::Verdict {
                reason: match self.contradicted {
                    true => VERDICT_CONTRADICTED,
                    false => VERDICT_WAITS,
                },
                scopes: self.waiting.clone(),
            },
            clears_by: rocky_core::ClearsBy::AnyPeer,
        })
    }
}

struct CutTransaction {
    first: Stamp,
    members: i64,
    held: BTreeSet<i64>,
}

#[derive(Default)]
pub(super) struct OwedVerdicts {
    by_scope: BTreeMap<ResourceScope, BTreeMap<Commitment, SealVerdict>>,
    log_busy: bool,
}

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) fn linked_tables_held(
        &self,
        own: ResourceScope,
    ) -> Result<Option<Vec<ResourceScope>>, Error> {
        let corrupt = || Error::Corrupt("replayed scope".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let schema = typed.rows.schema();
        let own_name = &typed.rows.table(&own.table).ok_or_else(corrupt)?.sql_name;
        let Some(names) = typed.linked_tables(own_name) else {
            return Ok(Some(Vec::new()));
        };
        let mut held = Vec::new();
        for name in names
            .iter()
            .filter(|name| !name.eq_ignore_ascii_case(own_name))
        {
            let (Some(projected), Some(logical)) = (typed.by_name(name), schema.table(name)) else {
                return Ok(None);
            };
            if logical.partition_by.is_empty() {
                held.push(projected.scope);
            } else if let Some(scope) = self.group_member(own, projected.scope.table) {
                held.push(scope);
            } else {
                return Ok(None);
            }
        }
        Ok(Some(held))
    }
    async fn placed_before(
        &self,
        id: i64,
        seal: &SignedSeal,
        depth: i64,
        changes: &[SealChange],
    ) -> Result<bool, Error> {
        Ok(changes.iter().any(|change| change.id == id)
            && !self.sealed_by_base(id, seal).await?
            && self
                .latest_cut(id)
                .await?
                .is_none_or(|cut| cut.depth < depth))
    }
    async fn scopes_decided_here(
        &self,
        seal: &SignedSeal,
        depth: i64,
        changes: &[SealChange],
    ) -> Result<BTreeSet<i64>, Error> {
        let mut placed = BTreeSet::new();
        for change in changes.iter().filter(|change| change.replayed) {
            if self.has_scope_key(change.scope)
                && self.placed_before(change.id, seal, depth, changes).await?
            {
                placed.insert(change.id);
            }
        }
        let already_finalized = self
            .finalized(seal.statement.scope)
            .await?
            .last()
            .is_some_and(|last| depth <= last.depth);
        let mut decided = BTreeSet::new();
        'scopes: for change in changes.iter().filter(|change| placed.contains(&change.id)) {
            let Some(linked) = self.linked_tables_held(change.scope)? else {
                continue;
            };
            for scope in linked {
                let undecided = match self.find_scope_id(scope).await? {
                    Some(id) => !placed.contains(&id),
                    None => already_finalized,
                };
                if undecided || !self.holds_rows(scope).await? {
                    continue 'scopes;
                }
            }
            decided.insert(change.id);
        }
        Ok(decided)
    }
    async fn statements_at(
        &self,
        seal: Commitment,
    ) -> Result<BTreeMap<Commitment, Statement>, Error> {
        let corrupt = || Error::Corrupt("seal verdict".into());
        let mut statements = BTreeMap::new();
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT txn,verdict FROM secure_seal_verdicts WHERE seal=?",
                    [seal.to_vec()],
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(txn), SqlValue::Blob(verdict)] = row.as_slice() else {
                return Err(corrupt());
            };
            let verdict: SealVerdict = decode(verdict)?;
            statements
                .entry(checkpoint::row_of(txn)?)
                .and_modify(|known| {
                    if *known != Statement::Agreed(verdict) {
                        *known = Statement::Contradicted;
                    }
                })
                .or_insert(Statement::Agreed(verdict));
        }
        Ok(statements)
    }
    pub(super) async fn left_out_by_statement(
        &self,
        seal: &SignedSeal,
        depth: i64,
        changes: &[SealChange],
    ) -> Result<BTreeSet<Vec<u8>>, Error> {
        let corrupt = || Error::Corrupt("replayed member".into());
        let stated = self
            .statements_at(seal.id().map_err(credential)?)
            .await?
            .into_iter()
            .filter(|(_, known)| *known == Statement::Agreed(SealVerdict::LeftOut))
            .map(|(transaction, _)| transaction)
            .collect::<Vec<_>>();
        if stated.is_empty() {
            return Ok(BTreeSet::new());
        }
        let decided = self.scopes_decided_here(seal, depth, changes).await?;
        let mut left_out = BTreeSet::new();
        for transaction in stated {
            let held = collect_rows(
                self.conn
                    .query(
                        "SELECT scope,members FROM secure_replayed WHERE txn=? AND sealed=0",
                        [transaction.to_vec()],
                    )
                    .await?,
            )
            .await?;
            let mut alone = !held.is_empty();
            for row in &held {
                let [SqlValue::Integer(scope), SqlValue::Integer(members)] = row.as_slice() else {
                    return Err(corrupt());
                };
                alone &= decided.contains(scope)
                    && usize::try_from(*members).is_ok_and(|members| members == held.len());
            }
            if !alone {
                left_out.insert(transaction.to_vec());
            }
        }
        Ok(left_out)
    }
    async fn splits_a_transaction(&self, changes: &[SealChange]) -> Result<bool, Error> {
        let taking_part = changes
            .iter()
            .filter(|change| change.replayed)
            .map(|change| change.id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        Ok(!rows(
            &self.conn,
            &format!("SELECT 1 FROM secure_replayed WHERE sealed=0 AND members>1 GROUP BY txn HAVING SUM(scope IN ({taking_part}))<MAX(members) LIMIT 1"),
        )
        .await?
        .is_empty())
    }
    async fn shared_in_cut(
        &self,
        change: &SealChange,
        linked: bool,
        cut: &mut BTreeMap<Commitment, CutTransaction>,
    ) -> Result<(), Error> {
        let mut after = change.bound;
        loop {
            let page = collect_rows(
                self.conn
                    .query(
                        "SELECT a.position,r.txn,r.clock,r.author,r.sequence,r.members FROM secure_applied a JOIN secure_replayed r ON r.hash=a.hash WHERE a.scope=?1 AND a.position>?2 AND a.position<=?3 AND r.sealed=0 AND (?4=1 OR r.members>1) ORDER BY a.position LIMIT ?5",
                        [
                            change.id,
                            after,
                            change.through,
                            i64::from(linked),
                            STEP_OPERATIONS as i64,
                        ],
                    )
                    .await?,
            )
            .await?;
            for row in &page {
                let [
                    SqlValue::Integer(position),
                    SqlValue::Blob(txn),
                    SqlValue::Integer(clock),
                    SqlValue::Blob(author),
                    SqlValue::Integer(sequence),
                    SqlValue::Integer(members),
                ] = row.as_slice()
                else {
                    return Err(Error::Corrupt("seal transaction member".into()));
                };
                after = *position;
                if !change.holds(*position) {
                    continue;
                }
                let stamp = Stamp {
                    clock: stored_clock(*clock)?,
                    author: stored_writer(author)?,
                    sequence: *sequence as u64,
                };
                let known = cut
                    .entry(checkpoint::row_of(txn)?)
                    .or_insert_with(|| CutTransaction {
                        first: stamp.clone(),
                        members: *members,
                        held: BTreeSet::new(),
                    });
                known.held.insert(change.id);
                if stamp < known.first {
                    known.first = stamp;
                }
            }
            if page.len() < STEP_OPERATIONS {
                return Ok(());
            }
        }
    }
    pub(super) async fn settle(
        &self,
        domain: Scope,
        seal: &SignedSeal,
        changes: &[SealChange],
    ) -> Result<Settlement, Error> {
        let depth = self.seal_depth(domain, seal).await?;
        let decided = self.scopes_decided_here(seal, depth, changes).await?;
        let mut settlement = Settlement::default();
        if changes
            .iter()
            .filter(|change| change.replayed)
            .all(|change| decided.contains(&change.id))
            && !self.splits_a_transaction(changes).await?
        {
            return Ok(settlement);
        }
        let mut reach = BTreeMap::new();
        let mut cut = BTreeMap::new();
        for change in changes.iter().filter(|change| change.replayed) {
            let mut reached = self.linked_scopes(change.id).await?;
            reached.push(change.id);
            let linked = self
                .linked_tables_held(change.scope)?
                .is_none_or(|linked| !linked.is_empty());
            reach.insert(change.id, reached);
            self.shared_in_cut(change, linked, &mut cut).await?;
        }
        let statements = self.statements_at(seal.id().map_err(credential)?).await?;
        let mut ordered: Vec<_> = cut.into_iter().collect();
        ordered.sort_by(|(_, a), (_, b)| a.first.cmp(&b.first));
        let mut behind_undecided = BTreeSet::new();
        for (transaction, cut) in ordered {
            let reached: BTreeSet<i64> = cut
                .held
                .iter()
                .flat_map(|id| reach.get(id).into_iter().flatten().copied())
                .collect();
            let decided_here = usize::try_from(cut.members).is_ok_and(|all| all == cut.held.len())
                && cut.held.is_subset(&decided)
                && reached.is_disjoint(&behind_undecided);
            let stated = statements.get(&transaction);
            let known = decided_here
                || match stated {
                    Some(Statement::Agreed(SealVerdict::Applied)) => {
                        settlement.stated.insert(transaction, None);
                        true
                    }
                    Some(Statement::Agreed(SealVerdict::Dropped(reason))) => {
                        settlement
                            .stated
                            .insert(transaction, Some(Dropped::from(*reason)));
                        true
                    }
                    Some(Statement::Agreed(SealVerdict::LeftOut) | Statement::Contradicted)
                    | None => false,
                };
            if known {
                settlement
                    .settled
                    .extend(cut.held.iter().map(|id| (*id, transaction)));
                continue;
            }
            settlement.contradicted |= matches!(stated, Some(Statement::Contradicted));
            settlement.undecided.insert(transaction);
            settlement.waiting.extend(
                changes
                    .iter()
                    .filter(|change| cut.held.contains(&change.id))
                    .map(|change| change.scope),
            );
            behind_undecided.extend(reached);
        }
        Ok(settlement)
    }
    pub(in crate::replica) async fn keep_verdicts(
        &self,
        frame: &EncryptedFrame,
        record: &SealVerdicts,
    ) -> Result<(), Error> {
        let operation = frame.operation_ref()?;
        let publisher = operation.header.public_key;
        let known = self.statements_at(record.seal).await?;
        let sealed_here = self.outcomes_sealed_at(record).await?;
        for (transaction, verdict) in &record.verdicts {
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO secure_seal_verdicts VALUES(?,?,?,?,?,?,?)",
                    bindings(vec![
                        SqlValue::Blob(record.seal.to_vec()),
                        SqlValue::Blob(transaction.to_vec()),
                        SqlValue::Blob(operation.hash.as_bytes().to_vec()),
                        SqlValue::Blob(encode(&operation.header.extensions.scope)?),
                        SqlValue::Blob(publisher.as_bytes().to_vec()),
                        SqlValue::Blob(encode(verdict)?),
                        SqlValue::Text(record.engine.clone()),
                    ]),
                )
                .await?;
            let differs = known
                .get(transaction)
                .is_some_and(|known| *known != Statement::Agreed(*verdict))
                || sealed_here
                    .get(transaction)
                    .is_some_and(|sealed| sealed != verdict);
            if differs {
                self.note_outcome_divergence(*transaction, publisher, &engine(), &record.engine)
                    .await?;
            }
        }
        Ok(())
    }
    async fn outcomes_sealed_at(
        &self,
        record: &SealVerdicts,
    ) -> Result<BTreeMap<Commitment, SealVerdict>, Error> {
        let corrupt = || Error::Corrupt("sealed outcome".into());
        let mut sealed = BTreeMap::new();
        let finalized = collect_rows(
            self.conn
                .query(
                    "SELECT depth FROM secure_finalized WHERE seal=?",
                    [record.seal.to_vec()],
                )
                .await?,
        )
        .await?;
        let Some([SqlValue::Integer(depth)]) = finalized.first().map(Vec::as_slice) else {
            return Ok(sealed);
        };
        for transaction in record.verdicts.keys() {
            if let Some(row) = collect_rows(
                self.conn
                    .query(
                        "SELECT dropped FROM secure_replayed WHERE txn=? AND sealed=1 AND era=? LIMIT 1",
                        bindings(vec![
                            SqlValue::Blob(transaction.to_vec()),
                            SqlValue::Integer(depth - 1),
                        ]),
                    )
                    .await?,
            )
            .await?
            .first()
            {
                sealed.insert(
                    *transaction,
                    match row.as_slice() {
                        [SqlValue::Null] => SealVerdict::Applied,
                        [SqlValue::Text(reason)] => SealVerdict::Dropped(reason_named(reason)?),
                        _ => return Err(corrupt()),
                    },
                );
            }
        }
        Ok(sealed)
    }
    pub(super) async fn note_unfollowed_verdicts(
        &self,
        seal: Commitment,
        settlement: &Settlement,
    ) -> Result<(), Error> {
        let corrupt = || Error::Corrupt("seal verdict".into());
        for (transaction, stated) in &settlement.stated {
            for row in collect_rows(
                self.conn
                    .query(
                        "SELECT r.dropped,v.publisher,v.engine FROM secure_replayed r JOIN secure_seal_verdicts v ON v.txn=r.txn AND v.seal=? WHERE r.txn=? AND r.sealed=1 LIMIT 1",
                        [seal.to_vec(), transaction.to_vec()],
                    )
                    .await?,
            )
            .await?
            {
                let [dropped, SqlValue::Blob(publisher), SqlValue::Text(stated_by)] =
                    row.as_slice()
                else {
                    return Err(corrupt());
                };
                let sealed = match dropped {
                    SqlValue::Text(reason) => Some(reason_named(reason)?),
                    _ => None,
                };
                if sealed != stated.as_ref().map(|dropped| dropped.reason) {
                    let publisher = PublicKey::from_bytes(&checkpoint::row_of(publisher)?)
                        .map_err(|_| corrupt())?;
                    self.note_outcome_divergence(*transaction, publisher, &engine(), stated_by)
                        .await?;
                }
            }
        }
        Ok(())
    }
    async fn verdict_log(
        &self,
        scope: ResourceScope,
        node: Option<PublicKey>,
        time: u64,
    ) -> Result<OwnRecords, Error> {
        let writes = self.local_grants(time)?.iter().any(|grant| {
            grant.scope == scope
                && [Right::Insert, Right::Update, Right::Delete]
                    .iter()
                    .any(|right| grant.rights.contains(right))
        });
        if !writes || !self.holds_rows(scope).await? {
            return Ok(OwnRecords::Never);
        }
        Ok(match node {
            Some(node) => self.own_records(scope, node).await?,
            None => OwnRecords::Later,
        })
    }
    async fn owed_verdicts(
        &self,
        domain: Scope,
        seal: &SignedSeal,
        depth: i64,
        time: u64,
    ) -> Result<OwedVerdicts, Error> {
        let corrupt = || Error::Corrupt("sealed outcome".into());
        let mut owed = OwedVerdicts::default();
        let node = self
            .node_author
            .as_ref()
            .map(|author| author.key.public_key());
        let graph = self.graph_for(domain)?;
        let mut paths = tips::SealPaths::sealed(seal);
        let seal_id = seal.id().map_err(credential)?;
        for (scope, id) in self.domain_scopes_at(domain, time).await? {
            if !self.replayed_scope(scope) {
                continue;
            }
            let finalized_here = self.sealed_by_base(id, seal).await?
                || self
                    .cut_at(id, depth)
                    .await?
                    .is_some_and(|cut| cut.seal == seal_id);
            if !finalized_here {
                continue;
            }
            let log = self.verdict_log(scope, node, time).await?;
            if matches!(log, OwnRecords::Never) {
                continue;
            }
            let linked = self
                .linked_tables_held(scope)?
                .is_none_or(|linked| !linked.is_empty());
            let mut verdicts = BTreeMap::new();
            for row in collect_rows(
                self.conn
                    .query(
                        "SELECT txn,dropped FROM secure_replayed WHERE scope=?1 AND era=?2 AND sealed=1 AND deciding_seal=?3 AND (?4=1 OR members>1)",
                        bindings(vec![
                            SqlValue::Integer(id),
                            SqlValue::Integer(depth - 1),
                            SqlValue::Blob(seal_id.to_vec()),
                            SqlValue::Integer(i64::from(linked)),
                        ]),
                    )
                    .await?,
            )
            .await?
            {
                let (txn, verdict) = match row.as_slice() {
                    [SqlValue::Blob(txn), SqlValue::Null] => (txn, SealVerdict::Applied),
                    [SqlValue::Blob(txn), SqlValue::Text(reason)] => {
                        (txn, SealVerdict::Dropped(reason_named(reason)?))
                    }
                    _ => return Err(corrupt()),
                };
                verdicts.insert(checkpoint::row_of(txn)?, verdict);
            }
            for row in collect_rows(
                self.conn
                    .query(
                        "SELECT r.txn,p.author,p.sequence,p.tip FROM secure_replayed r JOIN secure_position_sources p ON p.hash=r.hash AND p.kind=0 WHERE r.scope=? AND r.era>=? AND r.members>1",
                        [id, depth],
                    )
                    .await?,
            )
            .await?
            {
                let [
                    SqlValue::Blob(txn),
                    SqlValue::Blob(author),
                    SqlValue::Integer(sequence),
                    SqlValue::Blob(tip),
                ] = row.as_slice()
                else {
                    return Err(corrupt());
                };
                if paths.path::<A>(graph, TipId(checkpoint::row_of(tip)?))?
                    .admits(stored_writer(author)?, *sequence as u64)?
                {
                    verdicts.insert(checkpoint::row_of(txn)?, SealVerdict::LeftOut);
                }
            }
            for row in collect_rows(
                self.conn
                    .query(
                        "SELECT DISTINCT txn,verdict FROM secure_seal_verdicts WHERE seal=? AND scope=?",
                        [seal_id.to_vec(), encode(&scope)?],
                    )
                    .await?,
            )
            .await?
            {
                let [SqlValue::Blob(txn), SqlValue::Blob(verdict)] = row.as_slice() else {
                    return Err(corrupt());
                };
                let transaction = checkpoint::row_of(txn)?;
                if verdicts.get(&transaction) == Some(&decode(verdict)?) {
                    verdicts.remove(&transaction);
                }
            }
            if verdicts.is_empty() {
                continue;
            }
            match log {
                OwnRecords::Later => owed.log_busy = true,
                _ => {
                    owed.by_scope.insert(scope, verdicts);
                }
            }
        }
        Ok(owed)
    }
    async fn state_verdicts(
        &self,
        seal: Commitment,
        owed: OwedVerdicts,
        time: u64,
    ) -> Result<bool, Error> {
        let mut stated = false;
        let node = match &self.node_author {
            Some(author) => author.key.public_key(),
            None => return Ok(false),
        };
        for (scope, verdicts) in owed.by_scope {
            let id = self.scope_id(scope).await?;
            let mut verdicts: Vec<_> = verdicts.into_iter().collect();
            while !verdicts.is_empty() {
                let rest = verdicts.split_off(verdicts.len().min(MAX_SEAL_VERDICTS));
                let record = SealVerdicts {
                    seal,
                    engine: engine(),
                    verdicts: std::mem::replace(&mut verdicts, rest).into_iter().collect(),
                };
                record.check().map_err(denied)?;
                let tip = self.author_tip(scope, id, node).await?;
                let frame = self
                    .author_record_frame(
                        (scope, tip),
                        time,
                        RowPayload::seal_verdicts(record.clone())?,
                    )
                    .await?;
                self.keep_verdicts(&frame, &record).await?;
                stated = true;
            }
        }
        Ok(stated)
    }
    pub(super) async fn owe_verdicts(
        &self,
        domain: Scope,
        depth: i64,
        seal: Commitment,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO secure_unstated_seals VALUES(?,?,?)",
                bindings(vec![
                    SqlValue::Blob(encode(&domain)?),
                    SqlValue::Integer(depth),
                    SqlValue::Blob(seal.to_vec()),
                ]),
            )
            .await?;
        Ok(())
    }
    pub(in crate::replica) async fn verdict_frames(
        &self,
    ) -> Result<BTreeSet<(WriterId, u64)>, Error> {
        let corrupt = || Error::Corrupt("seal verdict position".into());
        rows(
            &self.conn,
            "SELECT DISTINCT p.author,p.sequence FROM secure_seal_verdicts v JOIN secure_position_sources p ON p.hash=v.hash AND p.kind=0",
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
    async fn unstated_seals(&self, domain: Scope) -> Result<Vec<(i64, Commitment)>, Error> {
        collect_rows(
            self.conn
                .query(
                    "SELECT depth,seal FROM secure_unstated_seals WHERE domain=? ORDER BY depth",
                    [encode(&domain)?],
                )
                .await?,
        )
        .await?
        .iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Integer(depth), SqlValue::Blob(seal)] => {
                Ok((*depth, checkpoint::row_of(seal)?))
            }
            _ => Err(Error::Corrupt("unstated seal".into())),
        })
        .collect()
    }
    pub(in crate::replica) async fn oldest_unstated_era(
        &self,
        domain: Scope,
    ) -> Result<Option<i64>, Error> {
        Ok(self
            .unstated_seals(domain)
            .await?
            .first()
            .map(|(depth, _)| depth - 1))
    }
    pub(super) async fn state_finalized_verdicts(
        &mut self,
        domain: Scope,
        time: u64,
    ) -> Result<bool, Error> {
        if self.rederives_later().await? {
            return Ok(false);
        }
        let mut stated = false;
        for (depth, seal) in self.unstated_seals(domain).await? {
            let result = transaction!(self, |inner| {
                inner.state_verdicts_at(domain, (depth, seal), time).await
            });
            match result {
                Ok(published) => stated |= published,
                Err(error @ (Error::Corrupt(_) | Error::Storage(_))) => return Err(error),
                Err(error) => {
                    tracing::debug!(%error, depth, "seal verdicts wait for a writable log");
                }
            }
        }
        Ok(stated)
    }
    async fn state_verdicts_at(
        &self,
        domain: Scope,
        (depth, seal): (i64, Commitment),
        time: u64,
    ) -> Result<bool, Error> {
        let still_final = self.follows_decision(seal)?
            && self
                .finalized(domain)
                .await?
                .last()
                .is_some_and(|last| last.depth >= depth);
        let owed = if still_final {
            let signed = self
                .graph_for(domain)?
                .seal_by_id(seal)
                .map_err(credential)?;
            self.owed_verdicts(domain, signed, depth, time).await?
        } else {
            OwedVerdicts::default()
        };
        if !owed.by_scope.is_empty() {
            self.ensure_tip_writable(domain)?;
        }
        if !owed.log_busy {
            self.conn
                .execute(
                    "DELETE FROM secure_unstated_seals WHERE domain=? AND depth=?",
                    bindings(vec![
                        SqlValue::Blob(encode(&domain)?),
                        SqlValue::Integer(depth),
                    ]),
                )
                .await?;
        }
        self.state_verdicts(seal, owed, time).await
    }
    pub(super) async fn state_verdicts_decided_early(
        &mut self,
        domain: Scope,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, Option<i64>)],
        time: u64,
    ) -> Result<bool, Error> {
        if self.ensure_tip_writable(domain).is_err() {
            return Ok(false);
        }
        let mut materialized = Vec::new();
        for (scope, id) in scopes {
            if let Some(id) = id
                && !self.deferred_at(*scope, seal).await?
            {
                materialized.push((*scope, *id));
            }
        }
        let changes = self.seal_changes(domain, seal, &materialized, true).await?;
        let settlement = self.settle(domain, seal, &changes).await?;
        if !self
            .decides_unstated(seal, &settlement, &changes, time)
            .await?
        {
            return Ok(false);
        }
        let seal_id = seal.id().map_err(credential)?;
        self.conn.execute("SAVEPOINT early_verdicts", ()).await?;
        let state = self.take_oracle_state();
        let owed = async {
            self.finalize_seal_impl(domain, seal, scopes, (true, Finalizing::Rehearsal), time)
                .await?;
            let depth = self.seal_depth(domain, seal).await?;
            self.owed_verdicts(domain, seal, depth, time).await
        }
        .await;
        self.restore_oracle_state(state);
        self.conn.execute("ROLLBACK TO early_verdicts", ()).await?;
        self.conn.execute("RELEASE early_verdicts", ()).await?;
        self.invalidate_context();
        self.clear_applied_cache();
        let mut owed = owed?;
        for verdicts in owed.by_scope.values_mut() {
            verdicts.retain(|transaction, _| !settlement.undecided.contains(transaction));
        }
        owed.by_scope.retain(|_, verdicts| !verdicts.is_empty());
        self.state_verdicts(seal_id, owed, time).await
    }
    async fn decides_unstated(
        &self,
        seal: &SignedSeal,
        settlement: &Settlement,
        changes: &[SealChange],
        time: u64,
    ) -> Result<bool, Error> {
        let node = self
            .node_author
            .as_ref()
            .map(|author| author.key.public_key());
        let seal_id = seal.id().map_err(credential)?;
        for change in changes.iter().filter(|change| change.replayed) {
            if !matches!(
                self.verdict_log(change.scope, node, time).await?,
                OwnRecords::Now
            ) {
                continue;
            }
            let stated: BTreeSet<Commitment> = collect_rows(
                self.conn
                    .query(
                        "SELECT DISTINCT txn FROM secure_seal_verdicts WHERE seal=? AND scope=?",
                        [seal_id.to_vec(), encode(&change.scope)?],
                    )
                    .await?,
            )
            .await?
            .iter()
            .map(|row| match row.as_slice() {
                [SqlValue::Blob(txn)] => checkpoint::row_of(txn),
                _ => Err(Error::Corrupt("seal verdict".into())),
            })
            .collect::<Result<_, _>>()?;
            if settlement
                .settled
                .iter()
                .any(|(id, transaction)| *id == change.id && !stated.contains(transaction))
                || self
                    .left_out_transactions(change, seal)
                    .await?
                    .iter()
                    .any(|transaction| !stated.contains(transaction))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    async fn left_out_transactions(
        &self,
        change: &SealChange,
        seal: &SignedSeal,
    ) -> Result<Vec<Commitment>, Error> {
        let corrupt = || Error::Corrupt("left out transaction".into());
        let graph = self.graph_for(change.scope.domain)?;
        let mut paths = tips::SealPaths::sealed(seal);
        let mut left_out = Vec::new();
        for hash in change.excluded.values() {
            for row in collect_rows(
                self.conn
                    .query(
                        "SELECT r.txn,p.author,p.sequence,p.tip FROM secure_replayed r JOIN secure_position_sources p ON p.hash=r.hash AND p.kind=0 WHERE r.hash=? AND r.members>1",
                        [hash.clone()],
                    )
                    .await?,
            )
            .await?
            {
                let [
                    SqlValue::Blob(txn),
                    SqlValue::Blob(author),
                    SqlValue::Integer(sequence),
                    SqlValue::Blob(tip),
                ] = row.as_slice()
                else {
                    return Err(corrupt());
                };
                if paths.path::<A>(graph, TipId(checkpoint::row_of(tip)?))?
                    .admits(stored_writer(author)?, *sequence as u64)?
                {
                    left_out.push(checkpoint::row_of(txn)?);
                }
            }
        }
        Ok(left_out)
    }
}
