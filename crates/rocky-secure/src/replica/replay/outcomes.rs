use super::*;
use rocky_core::replay::{BaseMark, OutcomeRecord};

const OUTCOMES_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_outcomes(txn BLOB NOT NULL,publisher BLOB NOT NULL,sequence INTEGER NOT NULL,record BLOB NOT NULL,PRIMARY KEY(txn,publisher)) WITHOUT ROWID";
const OUTCOME_MEMBERS_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_outcome_members(txn BLOB NOT NULL,member INTEGER NOT NULL,PRIMARY KEY(txn,member)) WITHOUT ROWID";
const EXPECTED_OUTCOMES_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_outcome_expected(txn BLOB NOT NULL,scope BLOB NOT NULL,author BLOB NOT NULL,record BLOB NOT NULL,outcome BLOB NOT NULL,seal BLOB,settled INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(txn,scope)) WITHOUT ROWID";
const UNSETTLED_INDEX: &str = "CREATE INDEX IF NOT EXISTS secure_outcome_expected_unsettled ON secure_outcome_expected(author) WHERE settled=0";
const OWN_OUTCOMES_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_own_outcomes(hash BLOB PRIMARY KEY NOT NULL,txn BLOB NOT NULL,scope BLOB NOT NULL,author BLOB NOT NULL,sequence INTEGER NOT NULL,outcome BLOB NOT NULL) WITHOUT ROWID";
const LOG_CARRIES_EXPECTED: &str = "EXISTS(SELECT 1 FROM secure_own_outcomes c WHERE c.txn=e.txn AND c.scope=e.scope AND c.author=e.author AND c.outcome=e.outcome AND NOT EXISTS(SELECT 1 FROM secure_operations o WHERE o.hash=c.hash AND o.status<>'applied') AND NOT EXISTS(SELECT 1 FROM secure_own_outcomes l WHERE l.txn=e.txn AND l.scope=e.scope AND l.author=e.author AND l.sequence>c.sequence AND NOT EXISTS(SELECT 1 FROM secure_operations n WHERE n.hash=l.hash AND n.status<>'applied')))";
const UNREPLAYED: &str = "NOT EXISTS(SELECT 1 FROM secure_replayed r WHERE r.txn=e.txn)";
const REPLAYED_AGAIN: &str = "CREATE TRIGGER IF NOT EXISTS secure_outcome_expected_replayed AFTER INSERT ON secure_replayed BEGIN DELETE FROM secure_outcome_expected WHERE txn=NEW.txn AND seal IS NULL; END";
const REPLAY_FORGOTTEN: &str = "CREATE TRIGGER IF NOT EXISTS secure_outcome_expected_forgotten AFTER DELETE ON secure_replayed BEGIN DELETE FROM secure_outcome_expected WHERE txn=OLD.txn AND (seal IS NULL OR settled=1) AND NOT EXISTS(SELECT 1 FROM secure_replayed WHERE txn=OLD.txn); END";
const OWN_OUTCOME_ADDED: &str = "CREATE TRIGGER IF NOT EXISTS secure_own_outcomes_added AFTER INSERT ON secure_own_outcomes BEGIN UPDATE secure_outcome_expected SET settled=0 WHERE txn=NEW.txn AND scope=NEW.scope AND settled=1; END";
const OWN_OUTCOME_REMOVED: &str = "CREATE TRIGGER IF NOT EXISTS secure_own_outcomes_removed AFTER DELETE ON secure_own_outcomes BEGIN UPDATE secure_outcome_expected SET settled=0 WHERE txn=OLD.txn AND scope=OLD.scope AND settled=1; END";
const OWN_OUTCOME_STATUS: &str = "CREATE TRIGGER IF NOT EXISTS secure_own_outcomes_status AFTER UPDATE OF status ON secure_operations WHEN OLD.status IS NOT NEW.status BEGIN UPDATE secure_outcome_expected SET settled=0 WHERE txn=(SELECT txn FROM secure_own_outcomes WHERE hash=NEW.hash) AND scope=(SELECT scope FROM secure_own_outcomes WHERE hash=NEW.hash) AND settled=1; END";
const OWN_OUTCOME_OPERATION_REMOVED: &str = "CREATE TRIGGER IF NOT EXISTS secure_own_outcomes_operation_removed AFTER DELETE ON secure_operations WHEN OLD.status<>'applied' BEGIN UPDATE secure_outcome_expected SET settled=0 WHERE txn=(SELECT txn FROM secure_own_outcomes WHERE hash=OLD.hash) AND scope=(SELECT scope FROM secure_own_outcomes WHERE hash=OLD.hash) AND settled=1; END";
const UNAPPLIED_FRAME_REMOVED: &str = "CREATE TRIGGER IF NOT EXISTS secure_own_outcomes_unapplied BEFORE DELETE ON secure_operations WHEN OLD.status='held' BEGIN DELETE FROM secure_own_outcomes WHERE hash=OLD.hash; END";
const OWN_OUTCOMES_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS secure_own_outcomes_txn ON secure_own_outcomes(txn,scope)";
const OUTCOME_DIVERGENCE_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_outcome_divergence(txn BLOB NOT NULL,publisher BLOB NOT NULL,stored TEXT NOT NULL,refused TEXT NOT NULL,PRIMARY KEY(txn,publisher)) WITHOUT ROWID";
pub(crate) const REPLAYED_PREFIX: &str = "SELECT author,MAX(sequence) FROM secure_replayed WHERE scope=?1 AND era=?2 AND (era,clock,author,sequence)<(?2,?3,?4,?5) GROUP BY author ORDER BY author";
pub(in crate::replica) const SCHEMA: &[&str] = &[
    OUTCOMES_TABLE,
    OUTCOME_MEMBERS_TABLE,
    EXPECTED_OUTCOMES_TABLE,
    UNSETTLED_INDEX,
    OWN_OUTCOMES_TABLE,
    OWN_OUTCOMES_INDEX,
    OUTCOME_DIVERGENCE_TABLE,
    REPLAYED_AGAIN,
    REPLAY_FORGOTTEN,
    UNAPPLIED_FRAME_REMOVED,
    OWN_OUTCOME_ADDED,
    OWN_OUTCOME_REMOVED,
    OWN_OUTCOME_STATUS,
    OWN_OUTCOME_OPERATION_REMOVED,
];

pub(in crate::replica) async fn check_schema(conn: &ScopedConnection) -> Result<(), Error> {
    let mut actual = BTreeMap::new();
    for row in rows(
        conn,
        "SELECT name,sql FROM sqlite_schema WHERE name GLOB 'secure_outcome*' OR name GLOB 'secure_own_outcome*'",
    )
    .await?
    {
        let [SqlValue::Text(name), SqlValue::Text(sql)] = row.as_slice() else {
            return Err(Error::Corrupt("outcome schema object".into()));
        };
        actual.insert(name.clone(), sql.clone());
    }
    let expected: BTreeMap<_, _> = SCHEMA
        .iter()
        .map(|sql| sql.replacen("IF NOT EXISTS ", "", 1))
        .map(|sql| {
            (
                sql.split_whitespace()
                    .nth(2)
                    .unwrap_or_default()
                    .split('(')
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
                sql,
            )
        })
        .collect();
    if actual != expected {
        return Err(Error::Corrupt(
            "secure outcome schema differs from current format".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeDivergence {
    pub transaction: Commitment,
    pub publisher: PublicKey,
    pub stored: String,
    pub refused: String,
}

fn engine() -> String {
    format!(
        "rocky-secure {} {}",
        env!("CARGO_PKG_VERSION"),
        sqlite::engine()
    )
}

#[derive(Default)]
pub(in crate::replica) struct UnverifiedOutcomes(
    std::sync::Arc<std::sync::Mutex<Option<BTreeSet<Commitment>>>>,
);

impl UnverifiedOutcomes {
    fn marks(&self) -> std::sync::MutexGuard<'_, Option<BTreeSet<Commitment>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(in crate::replica) fn open(&self) -> FinalizationMarks {
        *self.marks() = Some(BTreeSet::new());
        FinalizationMarks(Self(self.0.clone()))
    }

    fn mark(&self, transaction: Commitment) {
        if let Some(marked) = self.marks().as_mut() {
            marked.insert(transaction);
        }
    }

    #[cfg(test)]
    fn open_for_test(&self) -> bool {
        self.marks().is_some()
    }
}

pub(in crate::replica) struct FinalizationMarks(UnverifiedOutcomes);

impl FinalizationMarks {
    pub(in crate::replica) fn close(self) -> BTreeSet<Commitment> {
        self.0.marks().take().unwrap_or_default()
    }
}

impl Drop for FinalizationMarks {
    fn drop(&mut self) {
        *self.0.marks() = None;
    }
}

struct ReplayedMembers {
    frames: Vec<(EncryptedFrame, u16)>,
    dropped: Option<DropReason>,
    missing: usize,
    members: usize,
    sealed: bool,
}

impl ReplayedMembers {
    fn held(&self) -> Vec<(&EncryptedFrame, u16)> {
        self.frames
            .iter()
            .map(|(frame, index)| (frame, *index))
            .collect()
    }
}

enum Expected {
    Record(OutcomeRecord, Vec<ResourceScope>),
    AfterUnverifiedSeal,
    Nothing,
}

enum Owed {
    Sign(OutcomeRecord),
    Wait,
    Drop,
}

struct ReplayPosition {
    order: Order,
    after_seal: Option<Commitment>,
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
        let prefix = self.prefix_unbounded(scope, position).await?;
        if prefix.len() > rocky_core::replay::MAX_OUTCOME_MEMBERS {
            return Err(denied("outcome prefix quota"));
        }
        Ok(prefix)
    }

    async fn prefix_unbounded(
        &self,
        scope: i64,
        position: &ReplayPosition,
    ) -> Result<Vec<BaseMark>, Error> {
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
        time: u64,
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
                .unverified_scopes_at(domain, time)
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
            prefixes.push((scope.clone(), self.prefix_unbounded(*id, position).await?));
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
        for (member, _) in &record.replayed {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_outcome_members VALUES(?,?)",
                    bindings(vec![
                        SqlValue::Blob(record.transaction.to_vec()),
                        SqlValue::Integer(i64::from(*member)),
                    ]),
                )
                .await?;
        }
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

    pub(in crate::replica) async fn publish_outcome(
        &self,
        transaction: Commitment,
        held: &[(&EncryptedFrame, u16)],
        dropped: Option<DropReason>,
        time: u64,
        now: bool,
    ) -> Result<(), Error> {
        if self.node_author.is_none() || self.rederive_pending().await? {
            return Ok(());
        }
        let expected = self
            .expected_outcome(transaction, held, dropped, time)
            .await?;
        let recorded = matches!(expected, Expected::Record(..));
        self.expect_outcome(transaction, expected).await?;
        if now && recorded {
            self.publish_owed_outcomes(Some(transaction), time).await?;
        }
        Ok(())
    }

    async fn expect_outcome(
        &self,
        transaction: Commitment,
        expected: Expected,
    ) -> Result<(), Error> {
        let Some(author) = self
            .node_author
            .as_ref()
            .map(|author| author.key.public_key().as_bytes().to_vec())
        else {
            return Ok(());
        };
        let (record, logs) = match expected {
            Expected::Record(record, logs) => (record, logs),
            Expected::AfterUnverifiedSeal => {
                self.unverified_outcomes.mark(transaction);
                return Ok(());
            }
            Expected::Nothing => return Ok(()),
        };
        let encoded = encode(&record)?;
        let outcome = comparable(&record)?;
        for scope in logs {
            if self.stamped_on_path(transaction, scope).await? {
                continue;
            }
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO secure_outcome_expected VALUES(?,?,?,?,?,NULL,0)",
                    [
                        transaction.to_vec(),
                        encode(&scope)?,
                        author.clone(),
                        encoded.clone(),
                        outcome.to_vec(),
                    ],
                )
                .await?;
        }
        Ok(())
    }

    async fn rederive_pending(&self) -> Result<bool, Error> {
        Ok(self
            .rederive_marked
            .load(std::sync::atomic::Ordering::Relaxed)
            && !rows(&self.conn, "SELECT 1 FROM secure_replayed_rederive LIMIT 1")
                .await?
                .is_empty())
    }

    async fn expected_outcome(
        &self,
        transaction: Commitment,
        held: &[(&EncryptedFrame, u16)],
        dropped: Option<DropReason>,
        time: u64,
    ) -> Result<Expected, Error> {
        let grants = self.local_grants(time)?;
        let mut members = Vec::with_capacity(held.len());
        let mut logs = Vec::new();
        for (frame, member) in held {
            let operation = frame.operation_ref()?;
            let scope = operation.header.extensions.scope;
            let id = self.scope_id(scope).await?;
            members.push((*member, id));
            if self.may_author_outcome(scope, &grants).await? {
                logs.push(scope);
            }
        }
        if logs.is_empty() {
            return Ok(Expected::Nothing);
        }
        let position = self.replay_position(held).await?;
        if self
            .follows_a_seal_unverified_here(held, &position, time)
            .await?
        {
            return Ok(Expected::AfterUnverifiedSeal);
        }
        let mut replayed = Vec::with_capacity(members.len());
        for (member, id) in members {
            replayed.push((member, self.prefix(id, &position).await?));
        }
        replayed.sort_by_key(|(member, _)| *member);
        let linked = self.linked_prefixes(held, &position).await?;
        let record = OutcomeRecord {
            transaction,
            after_seal: position.after_seal,
            replayed,
            linked,
            dropped,
            engine: engine(),
        };
        Ok(Expected::Record(record, logs))
    }

    pub(in crate::replica) async fn resolve_marked_outcomes(
        &self,
        marked: BTreeSet<Commitment>,
        time: u64,
    ) -> Result<(), Error> {
        for transaction in marked {
            if let Some(expected) = self.verified_outcome(transaction, time).await? {
                self.expect_outcome(transaction, expected).await?;
                self.stamp_sealed_outcome(transaction, time).await?;
            }
        }
        Ok(())
    }

    pub(in crate::replica) async fn stamp_outcomes_sealed_now(
        &self,
        sealed_now: &[Commitment],
        time: u64,
    ) -> Result<(), Error> {
        let Some(author) = self.node_author.as_ref() else {
            return Ok(());
        };
        let author = author.key.public_key().as_bytes().to_vec();
        for transaction in sealed_now {
            let unstamped = collect_rows(
                self.conn
                    .query(
                        format!("SELECT 1 FROM secure_outcome_expected e WHERE e.txn=?1 AND e.author=?2 AND e.seal IS NULL AND NOT {LOG_CARRIES_EXPECTED} LIMIT 1"),
                        [transaction.to_vec(), author.clone()],
                    )
                    .await?,
            )
            .await?;
            if !unstamped.is_empty() {
                self.stamp_sealed_outcome(*transaction, time).await?;
            }
        }
        Ok(())
    }

    async fn stamp_sealed_outcome(&self, transaction: Commitment, time: u64) -> Result<(), Error> {
        let Some(domain) = self.workspace.typed.as_ref().map(|typed| typed.domain) else {
            return Ok(());
        };
        if self.rederive_pending().await? {
            return Ok(());
        }
        let era = match collect_rows(
            self.conn
                .query(
                    "SELECT MIN(era),MIN(sealed) FROM secure_replayed WHERE txn=?",
                    [transaction.to_vec()],
                )
                .await?,
        )
        .await?
        .first()
        .map(Vec::as_slice)
        {
            Some([SqlValue::Integer(era), SqlValue::Integer(1)]) => *era,
            _ => return Ok(()),
        };
        let Some(seal) = self.finalized_seal_at(domain, era + 1).await? else {
            return Ok(());
        };
        let replayed = self.replayed_members(transaction).await?;
        if replayed.missing > 0 {
            return Ok(());
        }
        match self.replayed_outcome(transaction, &replayed, time).await? {
            Some(Expected::Record(record, logs)) => {
                for scope in logs {
                    self.owe_record(transaction, scope, &record, Some(seal))
                        .await?;
                }
            }
            Some(Expected::AfterUnverifiedSeal) => self.unverified_outcomes.mark(transaction),
            Some(Expected::Nothing) | None => {}
        }
        Ok(())
    }

    async fn owe_record(
        &self,
        transaction: Commitment,
        scope: ResourceScope,
        record: &OutcomeRecord,
        seal: Option<Commitment>,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE secure_outcome_expected SET record=?,outcome=?,seal=?,settled=0 WHERE txn=? AND scope=? AND seal IS NULL",
                bindings(vec![
                    SqlValue::Blob(encode(record)?),
                    SqlValue::Blob(comparable(record)?.to_vec()),
                    seal.map_or(SqlValue::Null, |seal| SqlValue::Blob(seal.to_vec())),
                    SqlValue::Blob(transaction.to_vec()),
                    SqlValue::Blob(encode(&scope)?),
                ]),
            )
            .await?;
        Ok(())
    }

    async fn replayed_outcome(
        &self,
        transaction: Commitment,
        replayed: &ReplayedMembers,
        time: u64,
    ) -> Result<Option<Expected>, Error> {
        if replayed.frames.is_empty() {
            return Ok(None);
        }
        match self
            .expected_outcome(transaction, &replayed.held(), replayed.dropped, time)
            .await
        {
            Ok(expected) => Ok(Some(expected)),
            Err(error) if error.reason() == FailureReason::Denial => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn verified_outcome(
        &self,
        transaction: Commitment,
        time: u64,
    ) -> Result<Option<Expected>, Error> {
        if self.node_author.is_none() || self.rederive_pending().await? {
            return Ok(None);
        }
        let replayed = self.replayed_members(transaction).await?;
        if replayed.members < 2 || replayed.missing > 0 || replayed.frames.len() != replayed.members
        {
            return Ok(None);
        }
        Ok(
            match self.replayed_outcome(transaction, &replayed, time).await? {
                Some(expected @ Expected::Record(..)) => Some(expected),
                _ => None,
            },
        )
    }

    pub(in crate::replica) async fn forget_expected_outcomes_of(
        &self,
        scope: &[u8],
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM secure_outcome_expected WHERE scope=?",
                [scope.to_vec()],
            )
            .await?;
        Ok(())
    }

    async fn replayed_members(&self, transaction: Commitment) -> Result<ReplayedMembers, Error> {
        let mut replayed = ReplayedMembers {
            frames: Vec::new(),
            dropped: None,
            missing: 0,
            members: 0,
            sealed: false,
        };
        for member in collect_rows(
            self.conn
                .query(
                    "SELECT hash,member,dropped,members,sealed FROM secure_replayed WHERE txn=? ORDER BY member",
                    [transaction.to_vec()],
                )
                .await?,
        )
        .await?
        {
            let [
                SqlValue::Blob(hash),
                SqlValue::Integer(index),
                reason,
                SqlValue::Integer(members),
                SqlValue::Integer(sealed),
            ] = member.as_slice()
            else {
                return Err(Error::Corrupt("replayed member".into()));
            };
            replayed.sealed |= *sealed == 1;
            replayed.members =
                usize::try_from(*members).map_err(|_| Error::Corrupt("replayed member".into()))?;
            if let SqlValue::Text(name) = reason {
                replayed.dropped = Some(reason_named(name)?);
            }
            let index =
                u16::try_from(*index).map_err(|_| Error::Corrupt("replayed member".into()))?;
            match self.frame(super::super::checkpoint::hash_of(hash)?).await? {
                Some(frame) => replayed.frames.push((frame, index)),
                None => replayed.missing += 1,
            }
        }
        Ok(replayed)
    }

    pub(in crate::replica) async fn record_own_outcome(
        &self,
        frame: &EncryptedFrame,
        record: &OutcomeRecord,
    ) -> Result<(), Error> {
        let operation = frame.operation_ref()?;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO secure_own_outcomes VALUES(?,?,?,?,?,?)",
                bindings(vec![
                    SqlValue::Blob(operation.hash.as_bytes().to_vec()),
                    SqlValue::Blob(record.transaction.to_vec()),
                    SqlValue::Blob(encode(&operation.header.extensions.scope)?),
                    SqlValue::Blob(operation.header.public_key.as_bytes().to_vec()),
                    SqlValue::Integer(
                        i64::try_from(operation.header.seq_num)
                            .map_err(|_| Error::Corrupt("own outcome sequence".into()))?,
                    ),
                    SqlValue::Blob(comparable(record)?.to_vec()),
                ]),
            )
            .await?;
        Ok(())
    }

    pub(in crate::replica) async fn note_own_outcome(
        &self,
        frame: &EncryptedFrame,
        record: &OutcomeRecord,
    ) -> Result<(), Error> {
        if self
            .signs_as_this_device(frame.operation_ref()?.header.public_key)
            .await?
        {
            self.record_own_outcome(frame, record).await?;
        }
        Ok(())
    }

    async fn signs_as_this_device(&self, publisher: PublicKey) -> Result<bool, Error> {
        if self.own_authors().contains(&publisher) {
            return Ok(true);
        }
        Ok(!collect_rows(
            self.conn
                .query(
                    "SELECT 1 FROM secure_line_nodes WHERE node=?",
                    [publisher.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?
        .is_empty())
    }

    pub(in crate::replica) async fn forget_expected_outcomes_replayed_in(
        &self,
        scope: i64,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM secure_outcome_expected WHERE seal IS NULL AND (txn IN (SELECT txn FROM secure_replayed WHERE scope=?1) OR scope=(SELECT scope FROM secure_scope_state WHERE id=?1))",
                [scope],
            )
            .await?;
        Ok(())
    }

    async fn holds_settled_expectations(&self) -> Result<bool, Error> {
        let Some(author) = self.node_author.as_ref() else {
            return Ok(false);
        };
        Ok(!collect_rows(
            self.conn
                .query(
                    format!("SELECT 1 FROM secure_outcome_expected e WHERE e.settled=0 AND (e.author<>?1 OR {LOG_CARRIES_EXPECTED}) LIMIT 1"),
                    [author.key.public_key().as_bytes().to_vec()],
                )
                .await?,
        )
        .await?
        .is_empty())
    }

    pub(in crate::replica) async fn forget_settled_expectations(&self) -> Result<(), Error> {
        let Some(author) = self.node_author.as_ref() else {
            return Ok(());
        };
        let author = author.key.public_key().as_bytes().to_vec();
        self.conn
            .execute(
                format!("DELETE FROM secure_outcome_expected WHERE (txn,scope) IN (SELECT e.txn,e.scope FROM secure_outcome_expected e WHERE e.settled=0 AND {UNREPLAYED} AND (e.author<>?1 OR {LOG_CARRIES_EXPECTED}))"),
                [author.clone()],
            )
            .await?;
        self.conn
            .execute(
                format!("UPDATE secure_outcome_expected SET settled=1 WHERE (txn,scope) IN (SELECT e.txn,e.scope FROM secure_outcome_expected e WHERE e.settled=0 AND (e.author<>?1 OR {LOG_CARRIES_EXPECTED}))"),
                [author],
            )
            .await?;
        Ok(())
    }

    pub(in crate::replica) async fn forget_unowed_own_outcomes(&self) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM secure_own_outcomes WHERE NOT EXISTS(SELECT 1 FROM secure_operations o WHERE o.hash=secure_own_outcomes.hash) AND NOT EXISTS(SELECT 1 FROM secure_outcome_expected e WHERE e.txn=secure_own_outcomes.txn)",
                (),
            )
            .await?;
        Ok(())
    }

    async fn unsigned_outcomes(
        &self,
        only: Option<Commitment>,
        limit: i64,
    ) -> Result<Vec<Vec<SqlValue>>, Error> {
        let Some(author) = self.node_author.as_ref() else {
            return Ok(Vec::new());
        };
        let mut params = vec![
            SqlValue::Blob(author.key.public_key().as_bytes().to_vec()),
            SqlValue::Integer(limit),
        ];
        if let Some(transaction) = only {
            params.push(SqlValue::Blob(transaction.to_vec()));
        }
        collect_rows(
            self.conn
                .query(unsigned_outcomes_query(only.is_some()), bindings(params))
                .await?,
        )
        .await
    }

    async fn may_author_outcome(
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
        Ok(writes && self.tables.contains(&scope.table) && self.holds(scope).await?)
    }

    pub(in crate::replica) async fn settle_owed_outcomes(&mut self) -> Result<bool, Error> {
        let owed = !self.unsigned_outcomes(None, 1).await?.is_empty();
        if !owed {
            if self.holds_settled_expectations().await? {
                transaction!(self, |inner| inner.forget_settled_expectations().await)?;
            }
            return Ok(false);
        }
        #[cfg(any(test, feature = "test-support"))]
        if self.failing_outcome_settles {
            return Err(Error::InjectedFailure);
        }
        let time = now()?;
        transaction!(self, |inner| {
            inner.forget_settled_expectations().await?;
            inner.publish_owed_outcomes(None, time).await
        })
    }

    pub(in crate::replica) async fn publish_owed_outcomes(
        &self,
        only: Option<Commitment>,
        time: u64,
    ) -> Result<bool, Error> {
        let Some(node) = self
            .node_author
            .as_ref()
            .map(|author| author.key.public_key())
        else {
            return Ok(false);
        };
        if self.rederive_pending().await? {
            return Ok(false);
        }
        let grants = match self.local_grants(time) {
            Ok(grants) => grants,
            Err(error) if error.reason() == FailureReason::Denial => return Ok(false),
            Err(error) => return Err(error),
        };
        let corrupt = || Error::Corrupt("owed outcome".into());
        let mut signed_any = false;
        for row in self.unsigned_outcomes(only, i64::MAX).await? {
            let [
                SqlValue::Blob(txn),
                SqlValue::Blob(scope),
                SqlValue::Blob(record),
                seal,
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            let transaction: Commitment = txn.as_slice().try_into().map_err(|_| corrupt())?;
            let resource: ResourceScope = decode(scope)?;
            let seal = match seal {
                SqlValue::Null => None,
                SqlValue::Blob(seal) => {
                    Some(Commitment::try_from(seal.as_slice()).map_err(|_| corrupt())?)
                }
                _ => return Err(corrupt()),
            };
            let id = match self.find_scope_id(resource).await? {
                Some(id)
                    if self.stamp_on_path(resource, seal)?
                        && self.may_author_outcome(resource, &grants).await? =>
                {
                    id
                }
                _ => {
                    self.forget_owed_outcome(transaction, resource).await?;
                    continue;
                }
            };
            if self.own_pending(resource, node).await? || !self.may_sign_now(resource).await? {
                continue;
            }
            let stored: OutcomeRecord = decode(record)?;
            let record = match self
                .owed_record(transaction, resource, &stored, seal, time)
                .await?
            {
                Owed::Sign(record) => record,
                Owed::Wait => continue,
                Owed::Drop => {
                    self.forget_owed_outcome(transaction, resource).await?;
                    continue;
                }
            };
            self.conn.execute("SAVEPOINT owed_outcome", ()).await?;
            let signed = async {
                if comparable(&record)? != comparable(&stored)? {
                    self.owe_record(transaction, resource, &record, seal)
                        .await?;
                }
                record.check().map_err(denied)?;
                let tip = self.author_tip(resource, id, node).await?;
                self.author_outcome_frame((resource, tip), time, &record)
                    .await
            }
            .await;
            match signed {
                Ok(frame) => {
                    self.conn.execute("RELEASE owed_outcome", ()).await?;
                    let sequence = frame.operation_ref()?.header.extensions.author_sequence;
                    self.store_outcome(node.as_bytes(), sequence, &record)
                        .await?;
                    signed_any = true;
                }
                Err(error) => {
                    self.conn.execute("ROLLBACK TO owed_outcome", ()).await?;
                    self.conn.execute("RELEASE owed_outcome", ()).await?;
                    self.invalidate_context();
                    self.invalidate_held_refresh();
                    if !matches!(error.reason(), FailureReason::Denial | FailureReason::Quota) {
                        return Err(error);
                    }
                }
            }
        }
        if signed_any {
            self.signed_since_commit
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(signed_any)
    }

    async fn owed_record(
        &self,
        transaction: Commitment,
        scope: ResourceScope,
        stored: &OutcomeRecord,
        seal: Option<Commitment>,
        time: u64,
    ) -> Result<Owed, Error> {
        if seal.is_some() {
            return Ok(Owed::Sign(stored.clone()));
        }
        let replayed = self.replayed_members(transaction).await?;
        let open_replay_covers_record = !replayed.sealed
            && replayed.missing == 0
            && stored.replayed.iter().all(|(member, _)| {
                replayed
                    .frames
                    .iter()
                    .any(|(_, replayed)| replayed == member)
            });
        if !open_replay_covers_record {
            return Ok(Owed::Drop);
        }
        Ok(
            match self.replayed_outcome(transaction, &replayed, time).await? {
                Some(Expected::Record(record, logs)) if logs.contains(&scope) => Owed::Sign(record),
                Some(Expected::AfterUnverifiedSeal) => Owed::Wait,
                Some(Expected::Record(..) | Expected::Nothing) | None => Owed::Drop,
            },
        )
    }

    async fn stamped_on_path(
        &self,
        transaction: Commitment,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        let stamped = collect_rows(
            self.conn
                .query(
                    "SELECT seal FROM secure_outcome_expected WHERE txn=? AND scope=? AND seal IS NOT NULL",
                    [transaction.to_vec(), encode(&scope)?],
                )
                .await?,
        )
        .await?;
        match stamped.first().map(Vec::as_slice) {
            Some([SqlValue::Blob(seal)]) => self.stamp_on_path(
                scope,
                Some(
                    seal.as_slice()
                        .try_into()
                        .map_err(|_| Error::Corrupt("expected outcome seal".into()))?,
                ),
            ),
            Some(_) => Err(Error::Corrupt("expected outcome seal".into())),
            None => Ok(false),
        }
    }

    fn stamp_on_path(&self, scope: ResourceScope, seal: Option<Commitment>) -> Result<bool, Error> {
        Ok(match seal {
            Some(seal) => self.path_index(scope.domain, seal)?.is_some(),
            None => true,
        })
    }

    async fn forget_owed_outcome(
        &self,
        transaction: Commitment,
        scope: ResourceScope,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM secure_outcome_expected WHERE txn=? AND scope=?",
                [transaction.to_vec(), encode(&scope)?],
            )
            .await?;
        Ok(())
    }

    async fn may_sign_now(&self, scope: ResourceScope) -> Result<bool, Error> {
        #[cfg(any(test, feature = "test-support"))]
        if self.withheld_outcome_signatures {
            return Ok(false);
        }
        if self.ensure_tip_writable(scope.domain).is_err()
            || !self.config.keys.iter().any(|key| key.scope == scope)
        {
            return Ok(false);
        }
        match self.refuse_intent_blockers(scope).await {
            Ok(()) => Ok(true),
            Err(error) if error.reason() == FailureReason::Denial => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn own_pending(&self, scope: ResourceScope, node: PublicKey) -> Result<bool, Error> {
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
    #[cfg(test)]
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
                .author_outcome_frame((*scope, tip), time, record)
                .await?;
            sequence = frame.operation_ref()?.header.extensions.author_sequence;
        }
        self.store_outcome(node.as_bytes(), sequence, record).await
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
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO secure_outcome_divergence VALUES(?,?,?,?)",
                    bindings(vec![
                        SqlValue::Blob(record.transaction.to_vec()),
                        SqlValue::Blob(publisher.as_bytes().to_vec()),
                        SqlValue::Text(other.engine.clone()),
                        SqlValue::Text(record.engine.clone()),
                    ]),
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
    pub(crate) async fn unsigned_outcomes_for_test(
        &self,
    ) -> Vec<(Commitment, Vec<u8>, OutcomeRecord)> {
        let inner = self.inner.lock(Class::Background).await;
        inner.expectations_follow_replay_for_test().await;
        inner
            .unsigned_outcomes(None, i64::MAX)
            .await
            .unwrap()
            .iter()
            .map(|row| match row.as_slice() {
                [
                    SqlValue::Blob(txn),
                    SqlValue::Blob(scope),
                    SqlValue::Blob(record),
                    _,
                ] => (
                    txn.as_slice().try_into().unwrap(),
                    scope.clone(),
                    decode(record).unwrap(),
                ),
                other => panic!("unsigned outcome {other:?}"),
            })
            .collect()
    }

    pub(crate) async fn unsigned_outcomes_plan_for_test(&self) -> Vec<String> {
        let inner = self.inner.lock(Class::Background).await;
        let author = inner.node_author.as_ref().unwrap().key.public_key();
        collect_rows(
            inner
                .conn
                .query(
                    format!("EXPLAIN QUERY PLAN {}", unsigned_outcomes_query(false)),
                    bindings(vec![
                        SqlValue::Blob(author.as_bytes().to_vec()),
                        SqlValue::Integer(1),
                    ]),
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap()
        .into_iter()
        .filter_map(|row| match row.last() {
            Some(SqlValue::Text(detail)) => Some(detail.clone()),
            _ => None,
        })
        .collect()
    }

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
        self.prefix_unbounded(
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

    pub async fn publish_missing_outcomes(&self) -> Result<(), Error> {
        let mut inner = self.inner.lock(Class::Background).await;
        let time = now()?;
        if transaction!(inner, |inner| {
            inner.publish_missing_outcomes(time).await
        })? {
            inner = flush_guard(inner, &self.inner).await?;
            inner.publish_revision().await?;
        }
        Ok(())
    }

    pub(in crate::replica) async fn settle_owed<'a>(
        &'a self,
        mut inner: Guard<tokio::sync::MutexGuard<'a, Inner<A>>>,
    ) -> Result<Guard<tokio::sync::MutexGuard<'a, Inner<A>>>, Error> {
        if inner.settle_owed_outcomes().await? {
            inner = flush_guard(inner, &self.inner).await?;
            inner.publish_revision().await?;
        }
        Ok(inner)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn withhold_outcome_signatures(&self, withheld: bool) {
        self.inner
            .lock(Class::Background)
            .await
            .withheld_outcome_signatures = withheld;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn fail_outcome_settles(&self, failing: bool) {
        self.inner
            .lock(Class::Background)
            .await
            .failing_outcome_settles = failing;
    }

    pub async fn owes_outcomes(&self) -> Result<bool, Error> {
        let inner = self.inner.lock(Class::Background).await;
        Ok(!inner.unsigned_outcomes(None, 1).await?.is_empty())
    }

    pub async fn awaiting_outcomes(&self) -> Result<Vec<Commitment>, Error> {
        let inner = self.inner.lock(Class::Background).await;
        collect_rows(
            inner
                .conn
                .query(
                    "SELECT DISTINCT r.txn FROM secure_replayed r JOIN secure_applied a ON a.hash=r.hash JOIN secure_seal_bounds b ON b.scope=r.scope AND a.position<=b.position WHERE r.sealed=0 ORDER BY r.txn",
                    (),
                )
                .await?,
        )
        .await?
        .into_iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Blob(txn)] => txn
                .as_slice()
                .try_into()
                .map_err(|_| Error::Corrupt("replayed transaction".into())),
            _ => Err(Error::Corrupt("replayed transaction".into())),
        })
        .collect()
    }
}

impl<A: RowApplication> Inner<A> {
    async fn publish_missing_outcomes(&self, time: u64) -> Result<bool, Error> {
        let corrupt = || Error::Corrupt("replayed member".into());
        let open = collect_rows(
            self.conn
                .query(
                    "SELECT txn FROM secure_replayed r WHERE sealed=0 AND members>1 GROUP BY txn HAVING COUNT(*)=MAX(members) AND (SELECT COUNT(*) FROM secure_outcome_members m WHERE m.txn=r.txn)<MAX(members)",
                    (),
                )
                .await?,
        )
        .await?;
        for row in open {
            let [SqlValue::Blob(txn)] = row.as_slice() else {
                return Err(corrupt());
            };
            let transaction: Commitment = txn.as_slice().try_into().map_err(|_| corrupt())?;
            let replayed = self.replayed_members(transaction).await?;
            if replayed.missing > 0 {
                return Err(corrupt());
            }
            self.publish_outcome(transaction, &replayed.held(), replayed.dropped, time, true)
                .await?;
        }
        self.publish_owed_outcomes(None, time).await?;
        Ok(self
            .signed_since_commit
            .load(std::sync::atomic::Ordering::Relaxed))
    }
}

#[cfg(test)]
impl<A: RowApplication> Inner<A> {
    async fn expectations_follow_replay_for_test(&self) {
        assert!(
            !self.unverified_outcomes.open_for_test(),
            "a mark outlives the seal finalization that made it"
        );
        for row in rows(
            &self.conn,
            "SELECT DISTINCT scope FROM secure_outcome_expected",
        )
        .await
        .unwrap()
        {
            let [SqlValue::Blob(scope)] = row.as_slice() else {
                panic!("expected outcome scope {row:?}");
            };
            let scope: ResourceScope = decode(scope).unwrap();
            assert!(
                self.tables.contains(&scope.table),
                "an expected outcome outlives its table's removal from the schema: {scope:?}"
            );
        }
        if self.rederive_pending().await.unwrap() {
            return;
        }
        let time = now().unwrap();
        for row in self.unsigned_outcomes(None, i64::MAX).await.unwrap() {
            let [
                SqlValue::Blob(txn),
                SqlValue::Blob(scope),
                SqlValue::Blob(record),
                seal,
            ] = row.as_slice()
            else {
                panic!("unsigned outcome {row:?}");
            };
            let transaction: Commitment = txn.as_slice().try_into().unwrap();
            let scope: ResourceScope = decode(scope).unwrap();
            let stored: OutcomeRecord = decode(record).unwrap();
            let seal = match seal {
                SqlValue::Blob(seal) => Some(seal.as_slice().try_into().unwrap()),
                _ => {
                    let replayed = self.replayed_members(transaction).await.unwrap();
                    assert!(
                        replayed.missing + replayed.frames.len() > 0,
                        "an unstamped expectation outlives its transaction's replay: {transaction:?}"
                    );
                    None
                }
            };
            if self.stamp_on_path(scope, seal).unwrap()
                && let Ok(Owed::Sign(signed)) = self
                    .owed_record(transaction, scope, &stored, seal, time)
                    .await
            {
                assert_eq!(
                    comparable(&signed).unwrap(),
                    comparable(&stored).unwrap(),
                    "a stored expectation differs from what would be signed now for {transaction:?}: {signed:?}"
                );
            }
        }
    }
}

fn unsigned_outcomes_query(only: bool) -> String {
    let only = if only { "AND e.txn=?3" } else { "" };
    format!(
        "SELECT e.txn,e.scope,e.record,e.seal FROM secure_outcome_expected e WHERE e.author=?1 AND e.settled=0 AND NOT {LOG_CARRIES_EXPECTED} {only} ORDER BY e.txn,e.scope LIMIT ?2"
    )
}

fn comparable(record: &OutcomeRecord) -> Result<Commitment, Error> {
    Ok(rocky_core::commitment(
        "rocky.outcome.comparable.v1",
        &encode(&(
            &record.after_seal,
            &record.replayed,
            &record.linked,
            &record.dropped,
        ))?,
    ))
}
