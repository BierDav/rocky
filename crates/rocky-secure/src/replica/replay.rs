use super::compaction::{author_mark, names_its_transaction};
use super::*;
use rocky_core::TableClass;
use rocky_core::replay::{DropReason, Intent, TransactionOutcome};
use rocky_storage::partition_sql::{TablePartitions, split_intent};
use std::collections::hash_map::Entry;

mod base;
mod bystanders;
mod constraints;
mod deferral;
mod import_order;
pub use import_order::DependencyNode;
pub(crate) mod outcomes;
pub(super) mod owed;
mod rebuild;
pub(super) use rebuild::{NO_COMMON_SEAL, NOT_TRIED_YET, NotRebuilt, Rederived, partition_rows};
mod references;
mod restrictions;
mod sealed;
pub(crate) mod unchecked;
pub(super) use base::{SCHEMA as BASE_SCHEMA, add_row, add_rows, base_sets, fields_of, remove_row};
use bystanders::{Bystanders, plan_table};
pub(super) use constraints::{
    Written, cascades, check_member_order, checked, leaf_first, leaf_first_ranks, linked_tables,
    note, with_referencing, written,
};
pub(super) use deferral::PragmaFreeDeferral;
pub(super) use references::SettledScopes;
pub(super) use restrictions::restricted;
pub(super) use unchecked::{SkippedRules, UncheckedRules};

const REPLAYED_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_replayed(scope INTEGER NOT NULL,era INTEGER NOT NULL,clock INTEGER NOT NULL,author BLOB NOT NULL,sequence INTEGER NOT NULL,hash BLOB NOT NULL UNIQUE,txn BLOB NOT NULL,member INTEGER NOT NULL,members INTEGER NOT NULL,dropped TEXT,sealed INTEGER NOT NULL,undo BLOB,violated TEXT,births BLOB,deciding_seal BLOB,verdict_unknown INTEGER NOT NULL,CHECK(sealed=0 OR deciding_seal IS NOT NULL),CHECK(verdict_unknown=0 OR (sealed=1 AND dropped IS NULL)),PRIMARY KEY(scope,era,clock,author,sequence)) WITHOUT ROWID";
const REPLAYED_UNSEALED_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS secure_replayed_unsealed ON secure_replayed(txn) WHERE sealed=0";
const REPLAYED_CLOCK_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS secure_replayed_clock ON secure_replayed(clock)";
const REPLAYED_AUTHOR_INDEX: &str = "CREATE INDEX IF NOT EXISTS secure_replayed_author ON secure_replayed(scope,era,author,sequence,clock)";
pub(crate) const KEPT_OUTCOMES: i64 = 4096;
pub(super) const UNSEALED_WRITES_OF_A_CUT: &str = "SELECT era,clock,author,sequence,hash FROM secure_replayed WHERE +scope=? AND +sealed=0 AND (era<>? OR dropped='admission') AND hash IN (SELECT hash FROM secure_applied WHERE scope=? AND position>? AND position<=?) ORDER BY clock,author,sequence";
const KEPT_OUTCOMES_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_kept_outcomes(hash BLOB PRIMARY KEY,txn BLOB NOT NULL,scope INTEGER NOT NULL,author BLOB NOT NULL,clock INTEGER NOT NULL,sequence INTEGER NOT NULL,dropped TEXT,sealed INTEGER NOT NULL,violated TEXT,based INTEGER NOT NULL,deciding_seal BLOB) WITHOUT ROWID";
const REPLAYED_REDERIVE_TABLE: &str =
    "CREATE TABLE IF NOT EXISTS secure_replayed_rederive(scope INTEGER PRIMARY KEY)";
const REPLAYED_STUCK_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_replayed_stuck(id INTEGER PRIMARY KEY CHECK(id=1),inputs BLOB NOT NULL,violation TEXT NOT NULL)";
const SCHEMA_DROPS_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_schema_drops(txn BLOB PRIMARY KEY,node BLOB NOT NULL,written INTEGER NOT NULL,reason TEXT NOT NULL) WITHOUT ROWID";
pub(super) const SCHEMA: &[&str] = &[
    REPLAYED_TABLE,
    "CREATE INDEX IF NOT EXISTS secure_replayed_txn ON secure_replayed(txn)",
    REPLAYED_UNSEALED_INDEX,
    REPLAYED_CLOCK_INDEX,
    REPLAYED_AUTHOR_INDEX,
    KEPT_OUTCOMES_TABLE,
    "CREATE INDEX IF NOT EXISTS secure_kept_outcomes_txn ON secure_kept_outcomes(txn)",
    REPLAYED_REDERIVE_TABLE,
    REPLAYED_STUCK_TABLE,
    SCHEMA_DROPS_TABLE,
];

const MIGRATION_CAPTURE: (usize, usize) = (usize::MAX, usize::MAX);
const OUTCOME_MEMBERS: &str = "SELECT dropped,sealed AND NOT verdict_unknown,violated,verdict_unknown,deciding_seal,0 FROM secure_replayed WHERE txn=?1 UNION ALL SELECT k.dropped,k.sealed,k.violated,k.based,k.deciding_seal,EXISTS(SELECT 1 FROM secure_replayed r WHERE r.hash=k.hash) FROM secure_kept_outcomes k WHERE k.txn=?1";

#[derive(Clone)]
pub(super) struct Undo {
    pub(super) table: String,
    pub(super) key: Vec<SqlValue>,
    pub(super) before: Option<Vec<SqlValue>>,
}

pub(super) struct Replayed {
    undo: Vec<Undo>,
    births: Vec<checkpoint::IdentityMark>,
    written: Vec<Written>,
    rule_unchecked: bool,
}

#[derive(Clone)]
pub(super) struct Dropped {
    pub(super) reason: DropReason,
    pub(super) violated: Option<String>,
}
impl From<DropReason> for Dropped {
    fn from(reason: DropReason) -> Self {
        Self {
            reason,
            violated: None,
        }
    }
}

pub(super) type Order = (i64, Stamp);
pub(super) type StatedOutcomes = BTreeMap<Commitment, Option<Dropped>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftOut {
    No,
    ByARevokedAuthor,
    NamedByTheSeal,
}

struct ReturningDecision {
    era: i64,
    seal: Commitment,
    dropped: Option<Dropped>,
}

#[derive(Clone, Copy)]
struct Rules<'a> {
    returning: Option<&'a ReturningDecision>,
    stated: Option<&'a StatedOutcomes>,
    seal_decides_before_era: i64,
    publishes: bool,
    arriving: &'a [Hash],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Decided {
    ByAStatement,
    WithASeal,
    WhileOpen,
}

impl Rules<'_> {
    const ARRIVAL: Self = Self {
        returning: None,
        stated: None,
        seal_decides_before_era: i64::MIN,
        publishes: true,
        arriving: &[],
    };
    const UNPUBLISHED: Self = Self {
        publishes: false,
        ..Self::ARRIVAL
    };
}

struct RedoMember {
    hash: Hash,
    member: u16,
    admitted: bool,
}
struct Redo {
    transaction: Commitment,
    members: Vec<RedoMember>,
    order: Order,
}

#[derive(Default)]
pub(super) struct ArrivalTail {
    pub(super) cost: std::time::Duration,
    pub(super) projected: bool,
    later: BTreeMap<(Order, Commitment), Redo>,
    transactions: BTreeSet<Commitment>,
}

impl ArrivalTail {
    pub(super) fn extend(&mut self, added: Self) {
        if !added.later.is_empty() {
            self.cost += added.cost;
        }
        self.projected |= added.projected;
        self.later.extend(added.later);
        self.transactions.extend(added.transactions);
    }
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn advance_arrivals(
        &self,
        tail: &mut ArrivalTail,
        next: Option<&EncryptedFrame>,
        time: u64,
    ) -> Result<(), Error> {
        if tail.later.is_empty() {
            return Ok(());
        }
        let mut through = None;
        let before = match next {
            Some(frame) if !self.applied_before(frame.id()?).await? => {
                let header = &frame.operation_ref()?.header;
                let Ok(payload) = self.row_payload(frame) else {
                    return Ok(());
                };
                if payload.verdicts().is_some() {
                    return Ok(());
                }
                if let Some(record) = payload.outcome() {
                    if !tail.transactions.contains(&record.transaction) {
                        return Ok(());
                    }
                    through = Some(record.transaction);
                }
                match payload.membership() {
                    Some(membership) if !tail.transactions.contains(&membership.transaction) => {
                        Some((
                            self.open_era(header.extensions.scope.domain).await?,
                            stamp(header),
                        ))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        let mut due = Vec::new();
        while let Some(entry) = tail.later.first_entry() {
            if before
                .as_ref()
                .is_some_and(|stop| entry.get().order >= *stop)
            {
                break;
            }
            let redo = entry.remove();
            tail.transactions.remove(&redo.transaction);
            let stop = through == Some(redo.transaction);
            due.push(redo);
            if stop {
                break;
            }
        }
        if tail.later.is_empty() {
            tail.cost = std::time::Duration::ZERO;
        }
        if due.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        if matches!(self.group_fault, Some(group::GroupFault::RefuseTail)) {
            return Err(denied("merged redo refused"));
        }
        Box::pin(self.redo(due, time)).await
    }

    async fn finish_arrival(
        &self,
        redo: Vec<Redo>,
        time: u64,
        tail: Option<&mut ArrivalTail>,
    ) -> Result<(), Error> {
        if let Some(tail) = tail {
            tail.projected = true;
            let started = web_time::Instant::now();
            for transaction in &redo {
                for member in &transaction.members {
                    let frame = self
                        .frame(member.hash)
                        .await?
                        .ok_or_else(|| Error::Corrupt("rewound frame is missing".into()))?;
                    let extension = &frame.operation_ref()?.header.extensions;
                    if self
                        .opening_key(extension.scope, extension.generation)
                        .is_none()
                    {
                        return Err(Error::Rejected(KEY_WAITS.into()));
                    }
                }
            }
            if !redo.is_empty() {
                tail.cost += started.elapsed();
                tail.cost = tail.cost.saturating_mul(2);
            }
            for transaction in redo {
                tail.transactions.insert(transaction.transaction);
                tail.later.insert(
                    (transaction.order.clone(), transaction.transaction),
                    transaction,
                );
            }
            Ok(())
        } else {
            Box::pin(self.redo(redo, time)).await?;
            self.withhold_and_mark_rederive().await
        }
    }
}

pub(super) type Replaying<'a> = (
    &'a EncryptedFrame,
    &'a Intent,
    &'a [rocky_core::ResourceGrant],
    u16,
);

pub(super) fn values_blob(values: &[SqlValue]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in values {
        value.encode(&mut bytes);
    }
    bytes
}

pub(super) fn blob_values(mut bytes: &[u8]) -> Result<Vec<SqlValue>, Error> {
    let mut values = Vec::new();
    while !bytes.is_empty() {
        values
            .push(SqlValue::decode(&mut bytes).map_err(|_| Error::Corrupt("undo record".into()))?);
    }
    Ok(values)
}

pub(super) fn undo_blob(undo: &[Undo]) -> Result<SqlValue, Error> {
    if undo.is_empty() {
        return Ok(SqlValue::Null);
    }
    let rows: Vec<_> = undo
        .iter()
        .map(|undo| {
            (
                undo.table.as_str(),
                serde_bytes::ByteBuf::from(values_blob(&undo.key)),
                undo.before
                    .as_deref()
                    .map(|before| serde_bytes::ByteBuf::from(values_blob(before))),
            )
        })
        .collect();
    Ok(SqlValue::Blob(encode(&rows)?))
}

pub(super) fn undo_of(bytes: &[u8]) -> Result<Vec<Undo>, Error> {
    let rows: Vec<(String, serde_bytes::ByteBuf, Option<serde_bytes::ByteBuf>)> =
        decode_bounded(bytes, usize::MAX)?;
    rows.into_iter()
        .map(|(table, key, before)| {
            Ok(Undo {
                table,
                key: blob_values(&key)?,
                before: before.map(|before| blob_values(&before)).transpose()?,
            })
        })
        .collect()
}

fn order_of(row: &[SqlValue]) -> Result<Order, Error> {
    match row {
        [
            SqlValue::Integer(era),
            SqlValue::Integer(clock),
            SqlValue::Blob(author),
            SqlValue::Integer(sequence),
            ..,
        ] => Ok((
            *era,
            Stamp {
                clock: stored_clock(*clock)?,
                author: stored_writer(author)?,
                sequence: *sequence as u64,
            },
        )),
        _ => Err(Error::Corrupt("replayed order".into())),
    }
}

pub(crate) fn order_bindings(scope: i64, (era, stamp): &Order) -> Result<Vec<SqlValue>, Error> {
    Ok(vec![
        SqlValue::Integer(scope),
        SqlValue::Integer(*era),
        clock_value(stamp.clock)?,
        writer_value(stamp.author),
        SqlValue::Integer(stamp.sequence as i64),
    ])
}

const OPEN_ERA: &str = "(SELECT MAX(COALESCE((SELECT MAX(depth) FROM secure_seal_bounds WHERE domain=d.id),0),COALESCE((SELECT depth FROM secure_finalized WHERE domain=d.id AND compacted=1 AND NOT EXISTS(SELECT 1 FROM secure_compaction_lost WHERE domain=d.id) LIMIT 1),0)) FROM (SELECT ? AS id) d)";

pub(crate) const KEY_WAITS: &str = "a rewound transaction waits for its partition key";

struct Rewound {
    transaction: Commitment,
    member: RedoMember,
    undo: Vec<Undo>,
}
type Rewinding = BTreeMap<(Order, i64), Rewound>;

fn admitted_before(dropped: &SqlValue) -> bool {
    !matches!(dropped, SqlValue::Text(reason) if reason == "admission")
}

struct SealOrder {
    starts: Vec<(i64, Order)>,
    moved: BTreeSet<Hash>,
    covered: BTreeSet<Hash>,
}

const REPLAY_CAPTURE: (usize, usize) = (MAX_BUNDLE_ROWS, MAX_BUNDLE_BYTES);

pub(super) fn stamp(header: &p2panda_core::Header<Extensions>) -> Stamp {
    Stamp {
        clock: header.timestamp,
        author: writer(&header.public_key),
        sequence: header.extensions.author_sequence,
    }
}

fn reason_name(reason: DropReason) -> &'static str {
    match reason {
        DropReason::Constraint => "constraint",
        DropReason::Admission => "admission",
        DropReason::Restricted => "restricted",
        DropReason::Schema => "schema",
        DropReason::Engine => "engine",
    }
}

pub(crate) const SEAL_SNAPSHOTS: i64 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaDrop {
    pub transaction: Commitment,
    pub node: PublicKey,
    pub written: u64,
    pub reason: DropReason,
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn schema_drops(&self) -> Result<Vec<SchemaDrop>, Error> {
        let inner = self.inner.lock(Class::Interactive).await;
        collect_rows(
            inner
                .conn
                .query(
                    "SELECT txn,node,written,reason FROM secure_schema_drops ORDER BY written,txn",
                    (),
                )
                .await?,
        )
        .await?
        .into_iter()
        .map(|row| match row.as_slice() {
            [
                SqlValue::Blob(transaction),
                SqlValue::Blob(node),
                SqlValue::Integer(written),
                SqlValue::Text(reason),
            ] => Ok(SchemaDrop {
                transaction: transaction
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Corrupt("schema drop transaction".into()))?,
                node: node
                    .as_slice()
                    .try_into()
                    .ok()
                    .and_then(|bytes| PublicKey::from_bytes(bytes).ok())
                    .ok_or_else(|| Error::Corrupt("schema drop node".into()))?,
                written: u64::try_from(*written)
                    .map_err(|_| Error::Corrupt("schema drop time".into()))?,
                reason: reason_named(reason)?,
            }),
            _ => Err(Error::Corrupt("schema drop".into())),
        })
        .collect()
    }

    pub async fn acknowledge_schema_drop(&self, transaction: Commitment) -> Result<bool, Error> {
        let inner = self.inner.lock(Class::Interactive).await;
        let removed = inner
            .conn
            .execute(
                "DELETE FROM secure_schema_drops WHERE txn=?",
                [transaction.to_vec()],
            )
            .await?;
        Ok(removed > 0)
    }

    pub async fn unsealed_replayed_transactions(&self) -> Result<u64, Error> {
        let inner = self.inner.lock(Class::Background).await;
        let rows = collect_rows(
            inner
                .conn
                .query(
                    "SELECT COUNT(DISTINCT txn) FROM secure_replayed WHERE sealed=0",
                    (),
                )
                .await?,
        )
        .await?;
        match rows.first().map(Vec::as_slice) {
            Some([SqlValue::Integer(count)]) => Ok(*count as u64),
            _ => Err(Error::Corrupt("unsealed replayed count".into())),
        }
    }

    pub fn transaction_of(&self, handle: Commitment) -> Commitment {
        super::bundle::transaction_id(self.node, &handle)
    }

    pub async fn transaction_violation(
        &self,
        transaction: Commitment,
    ) -> Result<Option<String>, Error> {
        let inner = self.inner.lock(Class::Interactive).await;
        Ok(inner
            .outcome_of(transaction)
            .await?
            .and_then(|(_, violated)| violated))
    }

    pub async fn writer_outcome(
        &self,
        author: PublicKey,
        transaction: Commitment,
    ) -> Result<Option<TransactionOutcome>, Error> {
        let inner = self.inner.lock(Class::Interactive).await;
        let found = collect_rows(inner.conn.query(
            "SELECT author FROM secure_replayed WHERE txn=?1 UNION SELECT author FROM secure_kept_outcomes WHERE txn=?1",
            [transaction.to_vec()],
        ).await?).await?;
        if !matches!(found.as_slice(), [row] if matches!(row.as_slice(), [SqlValue::Blob(key)] if key.as_slice() == author.as_bytes()))
        {
            return Ok(None);
        }
        Ok(inner
            .outcome_of(transaction)
            .await?
            .map(|(outcome, _)| outcome))
    }

    pub async fn transaction_outcome(
        &self,
        transaction: Commitment,
    ) -> Result<Option<TransactionOutcome>, Error> {
        let inner = self.inner.lock(Class::Interactive).await;
        Ok(inner
            .outcome_of(transaction)
            .await?
            .map(|(outcome, _)| outcome))
    }
}

#[derive(Default)]
pub(super) struct DecisionPath {
    graph: std::sync::Weak<rocky_credentials::TipGraph>,
    bookmark: String,
    target: Option<TipId>,
    seals: Option<HashSet<Commitment>>,
    covering: HashMap<Commitment, tips::SealPaths>,
}

impl<A: RowApplication> Inner<A> {
    fn resolve_decision_path(
        &self,
        domain: rocky_core::Scope,
        name: &str,
    ) -> Result<std::sync::MutexGuard<'_, DecisionPath>, Error> {
        let graph = self
            .graphs
            .get(&domain)
            .ok_or_else(|| denied("unknown tip graph"))?;
        let mut path = self
            .decision_path
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if path.graph.as_ptr() != Arc::as_ptr(graph) || path.bookmark != name {
            *path = DecisionPath {
                graph: Arc::downgrade(graph),
                bookmark: name.into(),
                target: graph.bookmark(name).map_err(credential)?,
                seals: None,
                covering: HashMap::new(),
            };
        }
        Ok(path)
    }

    pub(super) fn bookmark_target(
        &self,
        domain: rocky_core::Scope,
        name: &str,
    ) -> Result<Option<TipId>, Error> {
        Ok(self.resolve_decision_path(domain, name)?.target)
    }

    pub(super) fn follows_decision(&self, seal: Commitment) -> Result<bool, Error> {
        let Some((domain, name)) = &self.workspace.followed else {
            return Ok(false);
        };
        let mut path = self.resolve_decision_path(*domain, name)?;
        let Some(target) = path.target else {
            return Ok(false);
        };
        if let Some(seals) = &path.seals {
            return Ok(seals.contains(&seal));
        }
        let ids = self.path_at(self.graph_for(*domain)?, target)?.ids;
        Ok(path
            .seals
            .insert(ids.iter().copied().collect())
            .contains(&seal))
    }

    async fn belongs_before_a_cut(
        &self,
        id: i64,
        header: &p2panda_core::Header<Extensions>,
    ) -> Result<bool, Error> {
        if header.extensions.tip == self.workspace.tip {
            return Ok(false);
        }
        let Some(newest) = self.latest_cut(id).await? else {
            return Ok(false);
        };
        Ok(self.follows_decision(newest.seal)?
            && self.seal_covers(newest.seal, header)?
            && self.base_seal(id).await? != Some(newest.seal))
    }

    fn seal_covers(
        &self,
        seal: Commitment,
        header: &p2panda_core::Header<Extensions>,
    ) -> Result<bool, Error> {
        let Some((domain, name)) = &self.workspace.followed else {
            return Ok(false);
        };
        let graph = self.graph_for(*domain)?;
        let mut path = self.resolve_decision_path(*domain, name)?;
        let paths = match path.covering.entry(seal) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(unknown) => {
                let signed = graph.seal_by_id(seal).map_err(credential)?;
                unknown.insert(self.sealed_paths(signed)?)
            }
        };
        let extension = &header.extensions;
        let author = extension
            .author(&header.public_key)
            .ok_or_else(|| denied("node author missing"))?;
        paths.admits::<A>(graph, extension.tip, author, extension.author_sequence)
    }

    pub(super) fn decision_stands(&self, deciding_seal: &SqlValue) -> Result<bool, Error> {
        match deciding_seal {
            SqlValue::Blob(seal) => self.follows_decision(checkpoint::row_of(seal)?),
            SqlValue::Null => Ok(false),
            _ => Err(Error::Corrupt("deciding seal".into())),
        }
    }

    pub(super) async fn outcome_of(
        &self,
        transaction: Commitment,
    ) -> Result<Option<(TransactionOutcome, Option<String>)>, Error> {
        let corrupt = || Error::Corrupt("replayed outcome".into());
        let mut decided: Option<(u8, Option<TransactionOutcome>, Option<String>)> = None;
        for row in collect_rows(
            self.conn
                .query(OUTCOME_MEMBERS, [transaction.to_vec()])
                .await?,
        )
        .await?
        {
            let [
                dropped,
                SqlValue::Integer(sealed),
                violated,
                SqlValue::Integer(based),
                deciding_seal,
                SqlValue::Integer(returned),
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            let violated = match violated {
                SqlValue::Text(violated) => Some(violated.clone()),
                _ => None,
            };
            let reason = match dropped {
                SqlValue::Text(name) => Some(reason_named(name)?),
                SqlValue::Null => None,
                _ => return Err(corrupt()),
            };
            let drop = |reason, sealed| Some(TransactionOutcome::Dropped { reason, sealed });
            let on_path = self.decision_stands(deciding_seal)?;
            if *returned != 0 && !(*sealed != 0 && on_path) {
                continue;
            }
            let (rank, outcome) = match (reason, *sealed != 0 && on_path, *based != 0 && on_path) {
                (Some(reason), true, _) => (0, drop(reason, true)),
                (None, true, _) => (1, Some(TransactionOutcome::Applied { sealed: true })),
                (None, false, true) => (2, Some(TransactionOutcome::Unknown)),
                (Some(reason), false, _) => (3, drop(reason, false)),
                (None, false, false) => (4, Some(TransactionOutcome::Applied { sealed: false })),
            };
            if decided.as_ref().is_none_or(|(best, ..)| rank < *best) {
                let violated = matches!(outcome, Some(TransactionOutcome::Dropped { .. }))
                    .then_some(violated)
                    .flatten();
                decided = Some((rank, outcome, violated));
            }
        }
        let Some((rank, outcome, violated)) = decided else {
            return self.checkpoint_listed_drop(transaction).await;
        };
        if rank > 1
            && let Some(listed @ (TransactionOutcome::Dropped { sealed: true, .. }, _)) =
                self.checkpoint_listed_drop(transaction).await?
        {
            return Ok(Some(listed));
        }
        Ok(outcome.map(|outcome| (outcome, violated)))
    }
}

#[cfg(any(test, feature = "qualification"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrunedPosition {
    At((i64, rocky_core::SecureStamp)),
    NoLaterThan((i64, rocky_core::SecureStamp)),
}

#[cfg(any(test, feature = "qualification"))]
impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn replayed_positions(
        &self,
    ) -> Result<BTreeMap<Commitment, ((i64, rocky_core::SecureStamp), bool)>, Error> {
        let inner = self.inner.lock(Class::Background).await;
        let rows = collect_rows(
            inner
                .conn
                .query(
                    "SELECT era,clock,author,sequence,txn,sealed FROM secure_replayed",
                    (),
                )
                .await?,
        )
        .await?;
        let mut positions: BTreeMap<Commitment, (Order, bool)> = BTreeMap::new();
        for row in &rows {
            let [.., SqlValue::Blob(txn), SqlValue::Integer(sealed)] = row.as_slice() else {
                return Err(Error::Corrupt("replayed position".into()));
            };
            let txn = Commitment::try_from(txn.as_slice())
                .map_err(|_| Error::Corrupt("replayed transaction".into()))?;
            let (order, sealed) = (order_of(row)?, *sealed != 0);
            match positions.get_mut(&txn) {
                Some((least, all)) => {
                    if order < *least {
                        *least = order;
                    }
                    *all &= sealed;
                }
                None => {
                    positions.insert(txn, (order, sealed));
                }
            }
        }
        Ok(positions)
    }
    pub async fn pruned_sealed_positions(
        &self,
        domain: rocky_core::Scope,
    ) -> Result<BTreeMap<Commitment, PrunedPosition>, Error> {
        let corrupt = || Error::Corrupt("pruned position".into());
        let inner = self.inner.lock(Class::Background).await;
        let path = inner.followed_path(domain)?;
        let covered_before = |era: usize, author: WriterId, sequence: u64| {
            let Some(earlier) = era.checked_sub(1).and_then(|at| path.seals.get(at)) else {
                return Ok(false);
            };
            let covered = inner.resolved_frontier(earlier)?;
            Ok::<_, Error>(
                covered
                    .iter()
                    .any(|mark| mark.author == author && mark.sequence >= sequence),
            )
        };
        let mut positions: BTreeMap<Commitment, PrunedPosition> = BTreeMap::new();
        for row in collect_rows(
            inner
                .conn
                .query(
                    "SELECT clock,author,sequence,txn,deciding_seal FROM secure_kept_outcomes k WHERE sealed=1 AND based=0 AND deciding_seal IS NOT NULL AND NOT EXISTS(SELECT 1 FROM secure_replayed r WHERE r.txn=k.txn)",
                    (),
                )
                .await?,
        )
        .await?
        {
            let [
                SqlValue::Integer(clock),
                SqlValue::Blob(author),
                SqlValue::Integer(sequence),
                SqlValue::Blob(txn),
                SqlValue::Blob(seal),
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            let seal = checkpoint::row_of(seal)?;
            let Some(era) = path.indices.get(&seal) else {
                continue;
            };
            let a_base_may_have_named_a_later_seal =
                covered_before(*era, stored_writer(author)?, *sequence as u64)?;
            let order = (
                *era as i64,
                Stamp {
                    clock: stored_clock(*clock)?,
                    author: stored_writer(author)?,
                    sequence: *sequence as u64,
                },
            );
            let txn = Commitment::try_from(txn.as_slice()).map_err(|_| corrupt())?;
            let position = if a_base_may_have_named_a_later_seal {
                PrunedPosition::NoLaterThan(order)
            } else {
                PrunedPosition::At(order)
            };
            positions
                .entry(txn)
                .and_modify(|least| *least = least.clone().min(position.clone()))
                .or_insert(position);
        }
        Ok(positions)
    }
    pub async fn base_covers(
        &self,
        scope: ResourceScope,
        stamp: &rocky_core::SecureStamp,
    ) -> Result<bool, Error> {
        let inner = self.inner.lock(Class::Background).await;
        let Some(id) = inner.find_scope_id(scope).await? else {
            return Ok(false);
        };
        let Some(base) = inner
            .checkpoint_record(id, true)
            .await?
            .and_then(|record| record.signed)
            .map(|signed| signed.statement)
        else {
            return Ok(false);
        };
        let Some(seal) = base.seal else {
            return Ok(false);
        };
        if base.leaves_out(stamp.author, stamp.sequence) {
            return Ok(false);
        }
        let path = inner.path_seals(scope.domain)?;
        let Some(seal) = path
            .iter()
            .find(|known| known.id().is_ok_and(|known| known == seal))
        else {
            return Ok(false);
        };
        Ok(inner
            .resolved_frontier(seal)?
            .iter()
            .any(|mark| mark.author == stamp.author && mark.sequence >= stamp.sequence))
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn append_record_for_test(
        &self,
        scope: ResourceScope,
        record: Vec<u8>,
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock(Class::Background).await;
        transaction!(inner, |inner| {
            let id = inner.scope_id(scope).await?;
            let tip = inner
                .author_tip(scope, id, inner.config.node.public_key())
                .await?;
            inner
                .author_record_frame((scope, tip), now()?, record.clone())
                .await?;
            Ok(())
        })
    }

    pub(crate) async fn seal_replayed_for_test(&self, scope: ResourceScope) -> Result<(), Error> {
        let mut inner = self.inner.lock(Class::Background).await;
        let id = inner.find_scope_id(scope).await?.ok_or(Error::Closed)?;
        transaction!(inner, |inner| inner
            .seal_replayed(id, 0, i64::MAX, [0; 32])
            .await)
    }
}

pub(super) fn table_carried(
    path: Option<&super::schemas::PathFields>,
    schema: &rocky_core::LogicalSchema,
    table: &rocky_core::LogicalTable,
) -> bool {
    path.is_none_or(|path| path.tables.contains(&schema.table_id(table)))
}
pub(super) fn column_carried(
    path: Option<&super::schemas::PathFields>,
    schema: &rocky_core::LogicalSchema,
    table: &rocky_core::LogicalTable,
    installed: &rocky_core::LogicalColumn,
    rebuilt: &rocky_core::LogicalColumn,
) -> bool {
    let local =
        |column: &rocky_core::LogicalColumn| column.class == rocky_core::ColumnClass::LocalOnly;
    table_carried(path, schema, table)
        && path.is_none_or(|path| {
            (local(installed) && local(rebuilt))
                || path.fields.contains(&schema.field_id(table, rebuilt))
        })
}
fn missing_parent(child: &str, parent: &str) -> String {
    format!("a row of {child} references a missing row of {parent}")
}
#[derive(Clone, Debug)]
pub(super) struct BrokenReference(pub(super) String);
#[derive(Clone, Copy, Debug)]
pub(super) enum Rebuilding {
    SchemaProjection,
    Projection,
    TipSwitch,
    LostSeal,
    Rebootstrap,
    FullRebuild,
}
impl BrokenReference {
    pub(super) fn refuses(self, rebuilding: Rebuilding) -> Error {
        let refused = match rebuilding {
            Rebuilding::SchemaProjection => "the projection rebuild would keep rows",
            Rebuilding::Projection => "rebuilding the projection would replay rows",
            Rebuilding::TipSwitch => "switching tips would replay rows",
            Rebuilding::LostSeal => "reopening a lost finalized seal would replay rows",
            Rebuilding::Rebootstrap => "the rebootstrap would replay rows",
            Rebuilding::FullRebuild => "the full rebuild would replay rows",
        };
        Error::Incompatible(format!("{refused} that break a foreign key: {}", self.0))
    }
}
struct SetAside<'a> {
    rebuilt: &'a rocky_core::LogicalTable,
    installed: &'a rocky_core::LogicalTable,
    copied: Vec<(String, String)>,
}
fn set_aside_name(name: &str) -> String {
    format!("secure_rebuild_{name}")
}
pub(super) fn reason_named(name: &str) -> Result<DropReason, Error> {
    Ok(match name {
        "constraint" => DropReason::Constraint,
        "admission" => DropReason::Admission,
        "restricted" => DropReason::Restricted,
        "schema" => DropReason::Schema,
        "engine" => DropReason::Engine,
        _ => return Err(Error::Corrupt("replayed drop reason".into())),
    })
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn linked_scopes(&self, scope: i64) -> Result<Vec<i64>, Error> {
        self.linked_scopes_of(self.scope_of_id(scope).await?).await
    }
    pub(super) async fn scope_of_id(&self, id: i64) -> Result<ResourceScope, Error> {
        let stored = collect_rows(
            self.conn
                .query("SELECT scope FROM secure_scope_state WHERE id=?", [id])
                .await?,
        )
        .await?;
        let Some([SqlValue::Blob(blob)]) = stored.first().map(Vec::as_slice) else {
            return Err(Error::Corrupt("replayed scope".into()));
        };
        decode(blob)
    }
    pub(super) async fn linked_scopes_of(&self, own: ResourceScope) -> Result<Vec<i64>, Error> {
        let mut ids = Vec::new();
        for scope in self.linked_resource_scopes(own)? {
            if let Some(id) = self.find_scope_id(scope).await? {
                ids.push(id);
            }
        }
        Ok(ids)
    }
    pub(super) fn linked_resource_scopes(
        &self,
        own: ResourceScope,
    ) -> Result<Vec<ResourceScope>, Error> {
        let Some(typed) = self.workspace.typed.as_ref() else {
            return Ok(Vec::new());
        };
        let schema = typed.rows.schema();
        let Some((logical, tables)) = typed
            .rows
            .table(&own.table)
            .and_then(|table| schema.table(&table.sql_name))
            .and_then(|logical| Some((logical, typed.linked_tables(&logical.sql_name)?)))
        else {
            return Ok(Vec::new());
        };
        let values = |logical, scope| {
            self.partitions
                .get(scope)
                .map(|tuple| super::partition::partition_values(schema, logical, tuple))
                .transpose()
        };
        let own_values = if logical.partition_by.is_empty() {
            None
        } else {
            values(logical, &own)?
        };
        let mut scopes = Vec::new();
        for name in tables
            .iter()
            .filter(|name| !name.eq_ignore_ascii_case(&logical.sql_name))
        {
            let (Some(projected), Some(other)) = (typed.by_name(name), schema.table(name)) else {
                continue;
            };
            if other.partition_by.is_empty() {
                scopes.push(projected.scope);
                continue;
            }
            for candidate in self.partitions.keys().filter(|candidate| {
                candidate.domain == projected.scope.domain
                    && candidate.table == projected.scope.table
            }) {
                if own_values.is_none() || values(other, candidate)? == own_values {
                    scopes.push(*candidate);
                }
            }
        }
        Ok(scopes)
    }

    async fn rewinding(&self, starts: Vec<(i64, Order)>) -> Result<Rewinding, Error> {
        let corrupt = || Error::Corrupt("replayed member".into());
        let mut work: BTreeSet<_> = starts
            .into_iter()
            .map(|(scope, from)| (from, scope))
            .collect();
        let mut rewound = Rewinding::new();
        let mut visited = BTreeMap::<i64, Order>::new();
        let mut companions = BTreeSet::new();
        let mut links: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
        while let Some((from, scope)) = work.pop_first() {
            if visited.get(&scope).is_some_and(|seen| *seen <= from) {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(entry) = links.entry(scope) {
                entry.insert(self.linked_scopes(scope).await?);
            }
            for linked in links.get(&scope).into_iter().flatten() {
                work.insert((from.clone(), *linked));
            }
            let mut query = "SELECT era,clock,author,sequence,hash,txn,member,undo,dropped FROM secure_replayed WHERE scope=? AND sealed=0 AND (era,clock,author,sequence)>=(?,?,?,?)".to_owned();
            let mut params = order_bindings(scope, &from)?;
            if let Some(before) = visited.insert(scope, from) {
                query.push_str(" AND (era,clock,author,sequence)<(?,?,?,?)");
                params.extend(order_bindings(scope, &before)?.into_iter().skip(1));
            }
            let later = collect_rows(self.conn.query(query, bindings(params)).await?).await?;
            for row in later {
                let order = order_of(&row)?;
                let [
                    ..,
                    SqlValue::Blob(hash),
                    SqlValue::Blob(txn),
                    SqlValue::Integer(member),
                    undo,
                    dropped,
                ] = row.as_slice()
                else {
                    return Err(corrupt());
                };
                let hash = Hash::try_from(hash.as_slice()).map_err(|_| corrupt())?;
                let transaction: Commitment = txn.as_slice().try_into().map_err(|_| corrupt())?;
                let undo = match undo {
                    SqlValue::Null => Vec::new(),
                    SqlValue::Blob(undo) => undo_of(undo)?,
                    _ => return Err(corrupt()),
                };
                rewound.insert(
                    (order, scope),
                    Rewound {
                        transaction,
                        member: RedoMember {
                            hash,
                            member: *member as u16,
                            admitted: admitted_before(dropped),
                        },
                        undo,
                    },
                );
                if !companions.insert(transaction) {
                    continue;
                }
                for other in collect_rows(
                    self.conn
                        .query(
                            "SELECT era,clock,author,sequence,scope FROM secure_replayed WHERE txn=? AND sealed=0",
                            [transaction.to_vec()],
                        )
                        .await?,
                )
                .await?
                {
                    let [.., SqlValue::Integer(other_scope)] = other.as_slice() else {
                        return Err(corrupt());
                    };
                    let order = order_of(&other)?;
                    if !rewound.contains_key(&(order.clone(), *other_scope)) {
                        work.insert((order, *other_scope));
                    }
                }
            }
        }
        Ok(rewound)
    }

    async fn rewind(&self, starts: Vec<(i64, Order)>) -> Result<Vec<Redo>, Error> {
        let rewound = self.rewinding(starts).await?;
        struct RewindGroup {
            order: Order,
            hashes: Vec<Hash>,
            undo: Vec<Undo>,
        }
        let mut by_txn: BTreeMap<Commitment, RewindGroup> = BTreeMap::new();
        for ((order, _), rewound) in &rewound {
            let (hash, undo) = (rewound.member.hash, &rewound.undo);
            by_txn
                .entry(rewound.transaction)
                .and_modify(|group| {
                    if *order < group.order {
                        group.order = order.clone();
                    }
                    group.hashes.push(hash);
                    group.undo.extend(undo.iter().cloned());
                })
                .or_insert_with(|| RewindGroup {
                    order: order.clone(),
                    hashes: vec![hash],
                    undo: undo.clone(),
                });
        }
        let mut groups: Vec<RewindGroup> = by_txn.into_values().collect();
        groups.sort_by(|a, b| b.order.cmp(&a.order));
        let mut plans = BTreeMap::new();
        for group in groups {
            self.undo(&group.undo, &mut plans).await?;
            for hash in group.hashes {
                self.conn
                    .execute(
                        "DELETE FROM secure_replayed WHERE hash=?",
                        [hash.as_bytes().to_vec()],
                    )
                    .await?;
                #[cfg(any(test, feature = "qualification"))]
                self.crash_at(|point| point == CrashPoint::Rewind)?;
            }
        }
        let scopes: BTreeSet<i64> = rewound.keys().map(|(_, scope)| *scope).collect();
        for id in scopes {
            let based = self
                .checkpoint_record(id, true)
                .await?
                .and_then(|record| record.signed)
                .map(|signed| signed.statement.identities)
                .unwrap_or_default();
            self.reset_replay_ledger(id, &based).await?;
        }
        let mut redo: Vec<Redo> = Vec::new();
        let mut indices = HashMap::new();
        for (
            (order, _),
            Rewound {
                transaction,
                member,
                ..
            },
        ) in rewound
        {
            let index = *indices.entry(transaction).or_insert_with(|| {
                redo.push(Redo {
                    transaction,
                    members: Vec::new(),
                    order,
                });
                redo.len() - 1
            });
            redo[index].members.push(member);
        }
        Ok(redo)
    }

    async fn undo(
        &self,
        undo: &[Undo],
        plans: &mut BTreeMap<String, rocky_storage::capture::Table>,
    ) -> Result<(), Error> {
        for undo in undo {
            self.touch(&undo.table);
        }
        self.restore(undo, plans).await
    }
    async fn restore(
        &self,
        undo: &[Undo],
        plans: &mut BTreeMap<String, rocky_storage::capture::Table>,
    ) -> Result<(), Error> {
        if undo.is_empty() {
            return Ok(());
        }
        let corrupt = || Error::Corrupt("undo record".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let schema = typed.rows.schema();
        for undo in undo {
            plan_table(typed, plans, &undo.table)?.ok_or_else(corrupt)?;
            for child in cascades(schema, &undo.table) {
                plan_table(typed, plans, &child)?;
            }
        }
        let plans = &*plans;
        let ranks = leaf_first_ranks(schema);
        let rank_of = |name: &str| {
            ranks
                .get(&name.to_ascii_lowercase())
                .copied()
                .unwrap_or(usize::MAX)
        };
        let tables = undo
            .iter()
            .map(|undo| {
                plans
                    .get(&undo.table.to_ascii_lowercase())
                    .ok_or_else(corrupt)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut deletes: Vec<_> = tables
            .iter()
            .zip(undo)
            .enumerate()
            .filter(|(_, (_, undo))| undo.before.is_none())
            .collect();
        deletes.sort_by_key(|(index, (_, undo))| (rank_of(&undo.table), std::cmp::Reverse(*index)));
        let mut restores: Vec<_> = tables
            .iter()
            .zip(undo)
            .enumerate()
            .filter_map(|(index, (table, undo))| {
                undo.before
                    .as_ref()
                    .map(|before| (index, *table, undo, before))
            })
            .collect();
        restores
            .sort_by_key(|(index, _, undo, _)| (std::cmp::Reverse(rank_of(&undo.table)), *index));
        let mut bystanders = Bystanders::new(schema, plans, undo);
        self.deferring_foreign_keys(async || {
            for (_, (table, undo)) in deletes {
                bystanders.keep(self, &undo.table, &undo.key).await?;
                self.conn
                    .execute(&table.delete_by_key(), bindings(undo.key.clone()))
                    .await?;
            }
            let mut collided = Vec::new();
            for (index, table, undo, before) in restores {
                match self.restore_in_place(table, &undo.key, before).await {
                    Ok(_) => {}
                    Err(error) if error.is_constraint() => {
                        collided.push((index, table, undo, before));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            collided.sort_by_key(|(index, _, undo, _)| {
                (rank_of(&undo.table), std::cmp::Reverse(*index))
            });
            for (_, table, undo, _) in &collided {
                bystanders.keep(self, &undo.table, &undo.key).await?;
                self.conn
                    .execute(&table.delete_by_key(), bindings(undo.key.clone()))
                    .await?;
            }
            collided.sort_by_key(|(index, _, undo, _)| {
                (std::cmp::Reverse(rank_of(&undo.table)), *index)
            });
            for (_, table, _, before) in &collided {
                self.conn
                    .execute(&table.insert_image(), bindings(table.stored(before)))
                    .await?;
            }
            let mut kept: Vec<_> = bystanders.kept().collect();
            kept.sort_by_key(|(table, _, _)| std::cmp::Reverse(rank_of(&table.name)));
            for (table, key, image) in kept {
                self.restore_in_place(table, key, image).await?;
            }
            Ok(())
        })
        .await
    }
    pub(super) async fn restore_in_place(
        &self,
        table: &rocky_storage::capture::Table,
        key: &[SqlValue],
        before: &[SqlValue],
    ) -> rocky_storage::sqlite::Result<u64> {
        let mut values = table.stored(before);
        values.extend(key.iter().cloned());
        match self
            .conn
            .execute(&table.update_image(), bindings(values))
            .await
        {
            Ok(0) => {
                self.conn
                    .execute(&table.insert_image(), bindings(table.stored(before)))
                    .await
            }
            other => other,
        }
    }
    async fn keep_trigger_bodies_on_rename(&self, keep: bool) -> Result<(), Error> {
        let pragma = if keep {
            "PRAGMA legacy_alter_table=ON"
        } else {
            "PRAGMA legacy_alter_table=OFF"
        };
        self.conn.execute(pragma, ()).await?;
        Ok(())
    }
    async fn set_aside<'a>(
        &self,
        installed: &'a rocky_core::LogicalSchema,
        schema: &rocky_core::LogicalSchema,
        tables: &[&'a rocky_core::LogicalTable],
        path: Option<&super::schemas::PathFields>,
    ) -> Result<Vec<SetAside<'a>>, Error> {
        let mut copies = Vec::new();
        for table in tables {
            let Some(before) = installed.counterpart(table) else {
                continue;
            };
            let name = &before.sql_name;
            let created = !rows(
                &self.conn,
                &format!(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='{}'",
                    name.replace('\'', "''")
                ),
            )
            .await?
            .is_empty();
            if !created {
                continue;
            }
            let kept: Vec<(String, String)> = before
                .columns
                .iter()
                .filter_map(|column| {
                    let kept = table.counterpart(column).filter(|kept| {
                        !matches!(kept.class, rocky_core::ColumnClass::Derived { .. })
                            && column_carried(path, schema, table, column, kept)
                    })?;
                    let name = typed::quoted(&column.sql_name);
                    let value = match (&kept.default, kept.not_null && !column.not_null) {
                        (Some(default), true) => format!("COALESCE({name},{default})"),
                        _ => name,
                    };
                    Some((typed::quoted(&kept.sql_name), value))
                })
                .collect();
            self.conn
                .execute(
                    format!(
                        "ALTER TABLE {} RENAME TO {}",
                        typed::quoted(name),
                        typed::quoted(&set_aside_name(name))
                    ),
                    (),
                )
                .await?;
            copies.push(SetAside {
                rebuilt: table,
                installed: before,
                copied: kept,
            });
        }
        Ok(copies)
    }
    pub(super) async fn rebuild_replayed(
        &self,
        installed: &rocky_core::LogicalSchema,
        schema: &rocky_core::LogicalSchema,
        tables: &[&rocky_core::LogicalTable],
        path: Option<&super::schemas::PathFields>,
    ) -> Result<Result<(), BrokenReference>, Error> {
        self.deferring_foreign_keys_or_rollback(async || {
            let rebuild_replayed_point = self.savepoint("rebuild_replayed").await?;
            let result = async {
                self.keep_trigger_bodies_on_rename(true).await?;
                let set_aside = self.set_aside(installed, schema, tables, path).await;
                self.keep_trigger_bodies_on_rename(false).await?;
                let copies = set_aside?;
                for copy in &copies {
                    self.release_index_names(&set_aside_name(&copy.installed.sql_name))
                        .await?;
                }
                let indexes: Vec<_> = tables
                    .iter()
                    .flat_map(|table| table.indexes.iter().map(move |index| (*table, index)))
                    .collect();
                for table in tables {
                    self.conn.execute(table.create_sql.clone(), ()).await?;
                    self.touch(&table.sql_name);
                }
                self.refill_rebuilt(tables, &copies, indexes).await
            }
            .await;
            match result {
                Ok(Ok(())) => {
                    self.conn.execute("RELEASE rebuild_replayed", ()).await?;
                    Ok(Ok(()))
                }
                Ok(Err(broken)) => {
                    self.rollback_to(&rebuild_replayed_point).await?;
                    self.conn.execute("RELEASE rebuild_replayed", ()).await?;
                    Ok(Err(broken))
                }
                Err(error) => {
                    let _ = self.rollback_to(&rebuild_replayed_point).await;
                    let _ = self.conn.execute("RELEASE rebuild_replayed", ()).await;
                    Err(error)
                }
            }
        })
        .await
    }
    async fn refill_rebuilt(
        &self,
        tables: &[&rocky_core::LogicalTable],
        copies: &[SetAside<'_>],
        other_indexes: Vec<(&rocky_core::LogicalTable, &rocky_core::LogicalIndex)>,
    ) -> Result<Result<(), BrokenReference>, Error> {
        for copy in copies {
            if !copy.copied.is_empty() {
                let (columns, values): (Vec<_>, Vec<_>) = copy.copied.iter().cloned().unzip();
                self.conn
                    .execute(
                        format!(
                            "INSERT INTO {}({}) SELECT {} FROM {}",
                            typed::quoted(&copy.rebuilt.sql_name),
                            columns.join(","),
                            values.join(","),
                            typed::quoted(&set_aside_name(&copy.installed.sql_name)),
                        ),
                        (),
                    )
                    .await?;
            }
        }
        for table in leaf_first(copies.iter().map(|copy| copy.installed)) {
            self.conn
                .execute(
                    format!(
                        "DROP TABLE {}",
                        typed::quoted(&set_aside_name(&table.sql_name))
                    ),
                    (),
                )
                .await?;
        }
        for (_, index) in other_indexes {
            self.conn.execute(index.create_sql.clone(), ()).await?;
        }
        Ok(match self.orphan_in(tables).await? {
            Some(violation) => Err(BrokenReference(violation)),
            None => Ok(()),
        })
    }
    async fn orphan_in(
        &self,
        tables: &[&rocky_core::LogicalTable],
    ) -> Result<Option<String>, Error> {
        for table in tables.iter().filter(|table| !table.foreign_keys.is_empty()) {
            if let Some([_, _, SqlValue::Text(parent), ..]) = collect_rows(
                self.conn
                    .query(
                        "SELECT * FROM pragma_foreign_key_check(?) LIMIT 1",
                        [table.sql_name.clone()],
                    )
                    .await?,
            )
            .await?
            .first()
            .map(Vec::as_slice)
            {
                return Ok(Some(missing_parent(&table.sql_name, parent)));
            }
        }
        Ok(None)
    }
    async fn release_index_names(&self, renamed: &str) -> Result<(), Error> {
        let declared = collect_rows(
            self.conn
                .query(
                    "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=?1 AND sql IS NOT NULL",
                    [renamed.to_string()],
                )
                .await?,
        )
        .await?;
        for index in declared {
            let [SqlValue::Text(name)] = index.as_slice() else {
                return Err(Error::Corrupt("index of a rebuilt table".into()));
            };
            self.conn
                .execute(format!("DROP INDEX {}", typed::quoted(name)), ())
                .await?;
        }
        Ok(())
    }

    pub(super) async fn reshape_undo(
        &self,
        before: &rocky_core::LogicalSchema,
        after: &rocky_core::LogicalSchema,
        path: Option<&super::schemas::PathFields>,
    ) -> Result<(), Error> {
        let mut changed = BTreeMap::new();
        for table in after.tables.iter().filter(|table| {
            table.class == TableClass::Replayed && table_carried(path, after, table)
        }) {
            let Some(old) = before.counterpart(table) else {
                continue;
            };
            let sources: Vec<Result<usize, SqlValue>> = table
                .columns
                .iter()
                .map(|column| {
                    old.columns
                        .iter()
                        .enumerate()
                        .find(|(_, o)| o.identity() == column.identity())
                        .filter(|(_, installed)| {
                            column_carried(path, after, table, installed, column)
                        })
                        .map(|(from, _)| from)
                        .ok_or_else(|| rocky_core::default_value(column).unwrap_or(SqlValue::Null))
                })
                .collect();
            let identity = old.columns.len() == sources.len()
                && sources
                    .iter()
                    .enumerate()
                    .all(|(index, source)| source.as_ref().is_ok_and(|from| *from == index));
            if identity && old.sql_name == table.sql_name {
                continue;
            }
            changed.insert(
                old.sql_name.to_ascii_lowercase(),
                (table.sql_name.clone(), (!identity).then_some(sources)),
            );
        }
        let removed: BTreeSet<String> = before
            .tables
            .iter()
            .filter(|table| {
                table.class == TableClass::Replayed
                    && after
                        .counterpart(table)
                        .is_none_or(|table| !table_carried(path, after, table))
            })
            .map(|table| table.sql_name.to_ascii_lowercase())
            .collect();
        if changed.is_empty() && removed.is_empty() {
            return Ok(());
        }
        let corrupt = || Error::Corrupt("undo record".into());
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT hash,undo FROM secure_replayed WHERE sealed=0 AND undo IS NOT NULL",
                    (),
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(hash), SqlValue::Blob(undo)] = row.as_slice() else {
                return Err(corrupt());
            };
            let mut undo = undo_of(undo)?;
            let kept = undo.len();
            undo.retain(|entry| !removed.contains(&entry.table.to_ascii_lowercase()));
            let mut touched = undo.len() != kept;
            for entry in &mut undo {
                let Some((renamed, sources)) = changed.get(&entry.table.to_ascii_lowercase())
                else {
                    continue;
                };
                if entry.table != *renamed {
                    entry.table.clone_from(renamed);
                    touched = true;
                }
                if let (Some(before), Some(sources)) = (&entry.before, sources) {
                    entry.before = Some(
                        sources
                            .iter()
                            .map(|source| match source {
                                Ok(index) => before.get(*index).cloned().ok_or_else(corrupt),
                                Err(default) => Ok(default.clone()),
                            })
                            .collect::<Result<_, _>>()?,
                    );
                    touched = true;
                }
            }
            if touched {
                self.conn
                    .execute(
                        "UPDATE secure_replayed SET undo=? WHERE hash=?",
                        bindings(vec![undo_blob(&undo)?, SqlValue::Blob(hash.clone())]),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    pub(crate) fn replayed_scope(&self, scope: ResourceScope) -> bool {
        self.workspace.typed.as_ref().is_some_and(|typed| {
            typed.by_scope(scope).is_some_and(|projected| {
                typed
                    .rows
                    .schema()
                    .table(&projected.table.sql_name)
                    .is_some_and(|table| table.class == TableClass::Replayed)
            })
        })
    }

    pub(super) async fn replayed_on_path(&self, id: i64) -> Result<bool, Error> {
        let floor = match self.checkpoint_record(id, true).await? {
            None => 0,
            Some(record) => {
                if let Some(seal) = record
                    .signed
                    .as_ref()
                    .and_then(|signed| signed.statement.seal)
                    && let Some(typed) = &self.workspace.typed
                    && !self
                        .path_seals(typed.domain)?
                        .iter()
                        .any(|known| known.id().ok() == Some(seal))
                {
                    return Ok(false);
                }
                record.position
            }
        };
        for record in collect_rows(
            self.conn
                .query(
                    "SELECT a.hash,r.hash IS NOT NULL FROM secure_applied a LEFT JOIN secure_replayed r ON r.hash=a.hash WHERE a.scope=?1 AND (r.hash IS NOT NULL OR a.position>?2) UNION ALL SELECT r.hash,1 FROM secure_replayed r JOIN secure_operations o ON o.hash=r.hash WHERE r.scope=?1 AND NOT EXISTS(SELECT 1 FROM secure_applied a WHERE a.hash=r.hash)",
                    [id, floor],
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(hash), SqlValue::Integer(replayed)] = record.as_slice() else {
                return Err(Error::Corrupt("replayed transaction".into()));
            };
            let frame = self.frame(super::checkpoint::hash_of(hash)?).await?;
            let visible = match &frame {
                Some(frame) if self.visible_in_workspace(frame.operation_ref()?)? => {
                    let extension = &frame.operation_ref()?.header.extensions;
                    if self.opening_key(extension.scope, extension.generation).is_none() {
                        return Ok(false);
                    }
                    self.row_payload(frame)?.intent().is_some()
                }
                _ => false,
            };
            if visible != (*replayed != 0) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn revoked_open_author(&self) -> Result<bool, Error> {
        if !self.config.revocations.has_revocations() {
            return Ok(false);
        }
        let mut chains = self.conn.query(
            "SELECT DISTINCT COALESCE(o.chain,x'') FROM secure_replayed r LEFT JOIN secure_operations o ON o.hash=r.hash WHERE r.sealed=0",
            (),
        ).await?;
        while let Some(row) = chains.next().await? {
            let digest = row.get::<Vec<u8>>(0)?;
            if digest.is_empty() {
                return Ok(true);
            }
            let chain = self.stored_chain(checkpoint::row_of(&digest)?).await?;
            if self.revoked_chain(&chain)?
                || self.chain_revoked_for_good(&chain)?
                || self
                    .config
                    .revocations
                    .revoking(chain.credentials())
                    .map_err(credential)?
                    .is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn open_answers_settled(
        &self,
        domain: rocky_core::Scope,
        suffix: &BTreeSet<i64>,
        judged_without_the_missing: &BTreeSet<i64>,
    ) -> Result<bool, Error> {
        if self.rederive_marked.load(Ordering::Relaxed)
            && !self
                .waiting_to_rederive(domain)
                .await?
                .scopes
                .is_disjoint(suffix)
        {
            return Ok(false);
        }
        let Some(typed) = self.workspace.typed.as_ref() else {
            return Ok(false);
        };
        let schema = typed.rows.schema();
        if !typed.has_linked_tables()
            && !schema
                .tables
                .iter()
                .any(|table| !table.foreign_keys.is_empty())
        {
            return Ok(true);
        }
        let mut dependencies = BTreeSet::new();
        for &id in suffix {
            let scope = self.scope_of_id(id).await?;
            let Some(table) = typed.by_scope(scope) else {
                return Ok(false);
            };
            let Some(logical) = schema.table(&table.table.sql_name) else {
                return Ok(false);
            };
            let mut linked = match self.linked_tables_held(scope)? {
                Some(linked) => linked,
                None if judged_without_the_missing.contains(&id) => {
                    self.linked_resource_scopes(scope)?
                }
                None => return Ok(false),
            };
            if judged_without_the_missing.contains(&id) {
                let mut held = Vec::with_capacity(linked.len());
                for scope in linked {
                    if self.holds_rows(scope).await? {
                        held.push(scope);
                    }
                }
                linked = held;
            }
            if !linked.is_empty() || !logical.foreign_keys.is_empty() {
                dependencies.insert(scope);
                dependencies.extend(linked);
            }
        }
        for scope in dependencies {
            if !self.reference_is_settled(scope, false).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) async fn advance_ordered_era(
        &self,
        seal: &rocky_credentials::SignedSeal,
        cuts: &[(i64, i64)],
        era: i64,
        stated: &StatedOutcomes,
    ) -> Result<bool, Error> {
        let domain = seal.statement.scope;
        if cuts.is_empty()
            || !stated.is_empty()
            || self.open_era(domain).await? != era - 1
            || self.revoked_open_author().await?
        {
            return Ok(false);
        }
        let abandoned = self
            .graph_for(domain)?
            .abandoned_writes(seal)
            .map_err(credential)?;
        let bounds: BTreeMap<_, _> = cuts.iter().copied().collect();
        let mut last = None;
        let mut first = None;
        let mut shared = HashMap::new();
        let mut suffix = BTreeSet::new();
        let mut notes = BTreeMap::<i64, BTreeSet<String>>::new();
        let mut judged_without_a_note = BTreeSet::new();
        let path = self.followed_path(domain)?;
        let installed = path.places.get(&self.workspace.tip);
        let mut open = self.conn.query(
            "SELECT r.era,r.clock,r.author,r.sequence,r.scope,r.dropped IS 'admission',r.txn,r.members,COALESCE(a.position,0),COALESCE(p.tip,x''),CASE WHEN r.dropped IS NULL THEN COALESCE(r.violated,'') ELSE '' END FROM secure_replayed r LEFT JOIN secure_applied a ON a.hash=r.hash AND a.scope=r.scope LEFT JOIN secure_position_sources p ON p.hash=r.hash AND p.kind=0 WHERE r.sealed=0",
            (),
        ).await?;
        while let Some(row) = open.next().await? {
            let scope = row.get::<i64>(4)?;
            let Some(bound) = bounds.get(&scope) else {
                return Ok(false);
            };
            let position = row.get::<i64>(8)?;
            if position == 0 || row.get::<i64>(0)? != era - 1 || row.get::<i64>(5)? != 0 {
                return Ok(false);
            }
            let note = row.get::<String>(10)?;
            let noted = !note.is_empty();
            if noted {
                notes.entry(scope).or_default().insert(note);
            }
            let covered = position <= *bound;
            let members = row.get::<i64>(7)?;
            if members > 1 {
                let (side, remaining) = shared
                    .entry(row.get::<Vec<u8>>(6)?)
                    .or_insert((covered, members));
                if *side != covered {
                    return Ok(false);
                }
                *remaining -= 1;
            }
            let stamp = (
                row.get::<i64>(1)?,
                row.get::<Vec<u8>>(2)?,
                row.get::<i64>(3)?,
            );
            if !covered
                && !abandoned.is_empty()
                && compaction::names(
                    &abandoned,
                    rocky_credentials::AuthorMark {
                        author: stored_writer(&stamp.1)?,
                        sequence: u64::try_from(stamp.2)
                            .map_err(|_| Error::Corrupt("replayed sequence".into()))?,
                    },
                )
            {
                return Ok(false);
            }
            if covered {
                last = last.max(Some(stamp));
            } else {
                let source = row.get::<Vec<u8>>(9)?;
                let Some(installed) = installed else {
                    return Ok(false);
                };
                if source.is_empty()
                    || path
                        .places
                        .get(&TipId(checkpoint::row_of(&source)?))
                        .is_none_or(|place| place.continued_from != installed.continued_from)
                {
                    return Ok(false);
                }
                suffix.insert(scope);
                if !noted {
                    judged_without_a_note.insert(scope);
                }
                if first.as_ref().is_none_or(|old| stamp < *old) {
                    first = Some(stamp);
                }
            }
            if first.is_some() && last >= first {
                return Ok(false);
            }
        }
        drop(open);
        if shared.values().any(|(_, remaining)| *remaining != 0) {
            return Ok(false);
        }
        for (id, notes) in &notes {
            if !self
                .were_judged_with_the_tables_held_now(*id, notes)
                .await?
            {
                return Ok(false);
            }
        }
        if first.is_some() {
            let judged_without_the_missing: BTreeSet<_> = notes
                .into_keys()
                .filter(|id| !judged_without_a_note.contains(id))
                .collect();
            if !self.holds_replay_keys(Some(&bounds)).await?
                || !self
                    .open_answers_settled(domain, &suffix, &judged_without_the_missing)
                    .await?
            {
                return Ok(false);
            }
            for (scope, through) in cuts {
                self.conn.execute(
                    "UPDATE secure_replayed SET era=?1 WHERE scope=?2 AND era=?1-1 AND sealed=0 AND hash IN (SELECT hash FROM secure_applied WHERE scope=?2 AND position>?3)",
                    [era,*scope,*through],
                ).await?;
            }
        }
        Ok(true)
    }

    pub(super) async fn order_behind_seal(
        &self,
        cuts: &[(i64, i64)],
        era: i64,
        stated: &StatedOutcomes,
        time: u64,
    ) -> Result<(), Error> {
        let SealOrder {
            starts,
            moved,
            covered,
        } = self.seal_order(cuts, &BTreeSet::new(), era, stated).await?;
        if starts.is_empty() {
            return Ok(());
        }
        self.deferring_foreign_keys(async || {
            let mut redo = self.rewind(starts).await?;
            for redo in &mut redo {
                if redo.members.iter().any(|known| moved.contains(&known.hash)) {
                    redo.order.0 = era;
                } else if redo
                    .members
                    .iter()
                    .any(|known| covered.contains(&known.hash))
                {
                    redo.order.0 = era - 1;
                }
                let sealed = redo.order.0 < era;
                for member in &mut redo.members {
                    member.admitted |= sealed;
                }
            }
            redo.sort_by(|a, b| a.order.cmp(&b.order));
            let rules = Rules {
                returning: None,
                stated: Some(stated),
                seal_decides_before_era: era,
                publishes: false,
                arriving: &[],
            };
            Box::pin(self.redo_under(redo, time, rules)).await?;
            let withheld = self.withhold_all_orphans().await?;
            for id in withheld {
                let scope = self.scope_of_id(id).await?;
                let linked = self.linked_resource_scopes(scope)?;
                if linked.iter().any(|scope| !self.has_scope_key(*scope)) {
                    return Err(Error::Rejected(KEY_WAITS.into()));
                }
                self.mark_rederive(Some(id)).await?;
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn seal_order_waits_for_key(
        &self,
        cuts: &[(i64, i64)],
        left_out: &BTreeSet<Hash>,
        era: i64,
        stated: &StatedOutcomes,
    ) -> Result<bool, Error> {
        if self.holds_replay_keys(None).await? {
            return Ok(false);
        }
        let order = self.seal_order(cuts, left_out, era, stated).await?;
        self.lacks_a_key(&self.rewinding(order.starts).await?).await
    }

    async fn lacks_a_key(&self, rewound: &Rewinding) -> Result<bool, Error> {
        for Rewound { member, .. } in rewound.values() {
            let hash = &member.hash;
            if let Some(frame) = self.frame(*hash).await? {
                let extension = &frame.operation_ref()?.header.extensions;
                if self
                    .opening_key(extension.scope, extension.generation)
                    .is_none()
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    async fn seal_order(
        &self,
        cuts: &[(i64, i64)],
        left_out: &BTreeSet<Hash>,
        era: i64,
        stated: &StatedOutcomes,
    ) -> Result<SealOrder, Error> {
        let corrupt = || Error::Corrupt("replayed member".into());
        let mut starts = Vec::new();
        let mut moved = BTreeSet::new();
        let mut covered = BTreeSet::new();
        let target = era - 1;
        for (scope, through) in cuts {
            let bound = self.last_bound(*scope).await?;
            let rows = collect_rows(
                self.conn
                    .query(
                        UNSEALED_WRITES_OF_A_CUT,
                        [*scope, target, *scope, bound, *through],
                    )
                    .await?,
            )
            .await?;
            let mut start: Option<Order> = None;
            for row in &rows {
                let [.., SqlValue::Blob(hash)] = row.as_slice() else {
                    return Err(corrupt());
                };
                let hash = Hash::try_from(hash.as_slice()).map_err(|_| corrupt())?;
                if left_out.contains(&hash) {
                    continue;
                }
                let (current, stamp) = order_of(row)?;
                let order = (target.min(current), stamp);
                if start.as_ref().is_none_or(|start| order < *start) {
                    start = Some(order);
                }
                covered.insert(hash);
            }
            if let Some(start) = start {
                starts.push((*scope, start));
            }
            let rows = collect_rows(
                self.conn
                    .query(
                        "SELECT r.era,r.clock,r.author,r.sequence,r.hash,a.position FROM secure_replayed r JOIN secure_applied a ON a.hash=r.hash WHERE r.scope=? AND r.sealed=0 AND r.era<? AND a.scope=? ORDER BY r.era,r.clock,r.author,r.sequence",
                        [*scope, era, *scope],
                    )
                    .await?,
            )
            .await?;
            for row in rows {
                let [.., SqlValue::Blob(hash), SqlValue::Integer(position)] = row.as_slice() else {
                    return Err(corrupt());
                };
                let hash = Hash::try_from(hash.as_slice()).map_err(|_| corrupt())?;
                if *position <= *through && !left_out.contains(&hash) {
                    continue;
                }
                let order = order_of(&row)?;
                match starts.iter_mut().find(|(known, _)| known == scope) {
                    Some((_, start)) if order < *start => *start = order,
                    Some(_) => {}
                    None => starts.push((*scope, order)),
                }
                moved.insert(hash);
            }
        }
        for (scope, order) in self.replayed_against_statement(cuts, stated).await? {
            match starts.iter_mut().find(|(known, _)| *known == scope) {
                Some((_, start)) => *start = order.min(start.clone()),
                None => starts.push((scope, order)),
            }
        }
        Ok(SealOrder {
            starts,
            moved,
            covered,
        })
    }

    async fn replayed_against_statement(
        &self,
        cuts: &[(i64, i64)],
        stated: &StatedOutcomes,
    ) -> Result<Vec<(i64, Order)>, Error> {
        let mut differing = Vec::new();
        for (transaction, outcome) in stated {
            for row in collect_rows(
                self.conn
                    .query(
                        "SELECT era,clock,author,sequence,dropped,scope FROM secure_replayed WHERE txn=? AND sealed=0",
                        [transaction.to_vec()],
                    )
                    .await?,
            )
            .await?
            {
                let [.., dropped, SqlValue::Integer(scope)] = row.as_slice() else {
                    return Err(Error::Corrupt("replayed member".into()));
                };
                let recorded = match dropped {
                    SqlValue::Text(reason) => Some(reason_named(reason)?),
                    _ => None,
                };
                if recorded != outcome.as_ref().map(|dropped| dropped.reason)
                    && cuts.iter().any(|(cut, _)| cut == scope)
                {
                    differing.push((*scope, order_of(&row)?));
                }
            }
        }
        Ok(differing)
    }

    pub(super) async fn seal_replayed(
        &self,
        scope: i64,
        after: i64,
        through: i64,
        seal: Commitment,
    ) -> Result<(), Error> {
        const SEALING: &str = "+scope=?1 AND +sealed=0 AND hash IN (SELECT hash FROM secure_applied WHERE scope=?1 AND position>?2 AND position<=?3)";
        if let Some(author) = self.node_author.as_ref().map(|author| author.writer) {
            for row in collect_rows(
                self.conn
                    .query(
                        format!(
                            "SELECT DISTINCT txn FROM secure_replayed WHERE {SEALING} AND author=?4"
                        ),
                        bindings(vec![
                            SqlValue::Integer(scope),
                            SqlValue::Integer(after),
                            SqlValue::Integer(through),
                            writer_value(author),
                        ]),
                    )
                    .await?,
            )
            .await?
            {
                let [SqlValue::Blob(txn)] = row.as_slice() else {
                    return Err(Error::Corrupt("replayed transaction".into()));
                };
                self.touch_sealed(
                    txn.as_slice()
                        .try_into()
                        .map_err(|_| Error::Corrupt("replayed transaction".into()))?,
                );
            }
        }
        self.conn
            .execute(
                format!("INSERT OR IGNORE INTO secure_schema_drops SELECT txn,(SELECT o.author FROM secure_operations o WHERE o.hash=secure_replayed.hash),clock,dropped FROM secure_replayed WHERE {SEALING} AND dropped='constraint' AND EXISTS(SELECT 1 FROM secure_operations o WHERE o.hash=secure_replayed.hash)"),
                [scope, after, through],
            )
            .await?;
        self.conn
            .execute(
                format!(
                    "UPDATE secure_replayed SET sealed=1,undo=NULL,deciding_seal=?4,violated=CASE WHEN dropped IS NOT NULL THEN violated END WHERE {SEALING}"
                ),
                bindings(vec![
                    SqlValue::Integer(scope),
                    SqlValue::Integer(after),
                    SqlValue::Integer(through),
                    SqlValue::Blob(seal.to_vec()),
                ]),
            )
            .await?;
        #[cfg(any(test, feature = "qualification"))]
        self.crash_at(|point| point == CrashPoint::UndoDeletion)?;
        Ok(())
    }

    async fn replay_intents(
        &self,
        intents: &[Replaying<'_>],
        deferred_all: bool,
        decided: Decided,
    ) -> Result<(Vec<Replayed>, Option<Dropped>), Error> {
        let mut replayed = Vec::with_capacity(intents.len());
        for (frame, intent, grants, _) in intents {
            match self.replay_intent(frame, intent, grants)? {
                Ok(changed) => replayed.push(changed),
                Err(reason) => return Ok((replayed, Some(reason))),
            }
        }
        if decided == Decided::ByAStatement {
            return Ok((replayed, None));
        }
        let mut written = Vec::new();
        for row in replayed.iter().flat_map(|replayed| &replayed.written) {
            note(&mut written, row.clone());
        }
        let undo: Vec<&[Undo]> = replayed
            .iter()
            .map(|replayed| replayed.undo.as_slice())
            .collect();
        let mut settled =
            SettledScopes::where_a_seal_covers_every_table(decided == Decided::WithASeal);
        let dropped = self
            .replayed_violation(&written, &undo, deferred_all, &mut settled)
            .await?
            .map(|violated| Dropped {
                reason: DropReason::Constraint,
                violated: Some(violated),
            });
        for replayed in &mut replayed {
            replayed.rule_unchecked = settled.leaves_a_rule_unchecked();
        }
        if dropped.is_none() && settled.leaves_a_link_open() {
            for (frame, ..) in intents {
                let id = self.scope_id(frame.scope()?).await?;
                self.mark_rederive(Some(id)).await?;
            }
        }
        Ok((replayed, dropped))
    }

    fn any_deferred_fk(&self, intents: &[Replaying<'_>]) -> bool {
        let Some(typed) = self.workspace.typed.as_ref() else {
            return false;
        };
        let schema = typed.rows.schema();
        intents.iter().any(|(frame, ..)| {
            frame
                .scope()
                .ok()
                .and_then(|scope| typed.rows.table(&scope.table))
                .and_then(|table| schema.table(&table.sql_name))
                .is_some_and(|logical| logical.foreign_keys.iter().any(|key| key.deferred))
        })
    }

    async fn run_intents_in_savepoint(
        &self,
        intents: &[Replaying<'_>],
        deferred_all: bool,
        check_unsettled: bool,
        decided: Decided,
    ) -> Result<(Vec<Replayed>, Option<Dropped>, bool), Error> {
        let intents_point = self.savepoint("intents").await?;
        let outcome = async {
            let (mut replayed, dropped) =
                self.replay_intents(intents, deferred_all, decided).await?;
            let mut withheld = false;
            if dropped.is_some() {
                self.rollback_to(&intents_point).await?;
                self.clear_applied_cache();
                replayed.clear();
            } else if check_unsettled && self.has_foreign_key_violation().await? {
                self.rollback_to(&intents_point).await?;
                self.clear_applied_cache();
                replayed.clear();
                withheld = true;
            }
            Ok::<_, Error>((replayed, dropped, withheld))
        }
        .await;
        match outcome {
            Ok(result) => {
                self.conn.execute("RELEASE intents", ()).await?;
                Ok(result)
            }
            Err(error) => {
                let _ = self.rollback_to(&intents_point).await;
                let _ = self.conn.execute("RELEASE intents", ()).await;
                self.clear_applied_cache();
                Err(error)
            }
        }
    }

    async fn unsettled_fk_drop(
        &self,
        intents: &[Replaying<'_>],
        decided: Decided,
    ) -> Result<bool, Error> {
        let (_, deferred_drop) = self
            .deferring_foreign_keys(async || {
                let intents_fk_point = self.savepoint("intents_fk").await?;
                let res = self.replay_intents(intents, true, decided).await;
                let rb = self.rollback_to(&intents_fk_point).await;
                let rel = self.conn.execute("RELEASE intents_fk", ()).await;
                self.clear_applied_cache();
                let res = res?;
                rb?;
                rel?;
                Ok(res)
            })
            .await?;
        Ok(deferred_drop.is_none())
    }

    fn replay_transaction<'a>(
        &'a self,
        (transaction, members): (Commitment, u16),
        intents: &'a [Replaying<'a>],
        era: Option<i64>,
        time: u64,
        rules: Rules<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'a>> {
        Box::pin(async move {
            #[cfg(test)]
            self.replayed_transactions.fetch_add(1, Ordering::Relaxed);
            let deciding_seal = rules.returning.map(|prior| prior.seal);
            let stated = rules
                .returning
                .map(|prior| &prior.dropped)
                .or_else(|| rules.stated.and_then(|stated| stated.get(&transaction)));
            if let Some(Some(dropped)) = stated {
                for (frame, .., member) in intents {
                    self.record_replayed(
                        frame,
                        (transaction, *member, members),
                        Some(dropped),
                        &[],
                        era,
                        deciding_seal,
                    )
                    .await?;
                }
                return Ok(());
            }
            if members > 1 && stated.is_none() {
                let held: Vec<u16> = intents.iter().map(|(.., member)| *member).collect();
                let removed = match intents.first() {
                    Some((frame, ..)) => self.names_removed_table(frame)?,
                    None => false,
                };
                let remote = match removed {
                    true => Some(DropReason::Schema),
                    false if era.is_none_or(|era| era >= rules.seal_decides_before_era) => {
                        self.followed_drop(transaction, &held).await?
                    }
                    false => None,
                };
                if let Some(reason) = remote {
                    for (frame, .., member) in intents {
                        self.record_replayed(
                            frame,
                            (transaction, *member, members),
                            Some(&reason.into()),
                            &[],
                            era,
                            deciding_seal,
                        )
                        .await?;
                    }
                    return Ok(());
                }
            }
            let decided = match stated {
                Some(_) => Decided::ByAStatement,
                None if era.is_some_and(|era| era < rules.seal_decides_before_era) => {
                    Decided::WithASeal
                }
                None => Decided::WhileOpen,
            };
            let deferring = self.is_deferring_foreign_keys().await?;
            let defer = intents.len() > 1 || deferring;
            let check_unsettled =
                !deferring && (intents.len() > 1 || self.any_deferred_fk(intents));
            let (replayed, mut dropped, mut withheld) = match defer {
                true => {
                    self.deferring_foreign_keys(async || {
                        Box::pin(self.run_intents_in_savepoint(
                            intents,
                            true,
                            check_unsettled,
                            decided,
                        ))
                        .await
                    })
                    .await?
                }
                false => {
                    Box::pin(self.run_intents_in_savepoint(
                        intents,
                        false,
                        check_unsettled,
                        decided,
                    ))
                    .await?
                }
            };
            if !defer
                && let Some(Dropped {
                    reason: DropReason::Constraint,
                    violated: Some(ref violated),
                }) = dropped
                && violated.contains("FOREIGN KEY")
                && Box::pin(self.unsettled_fk_drop(intents, decided)).await?
            {
                dropped = None;
                withheld = true;
            }
            if deciding_seal.is_some() && dropped.is_some() {
                dropped = None;
                withheld = true;
            }
            if withheld {
                for (frame, ..) in intents {
                    let id = self.scope_id(frame.scope()?).await?;
                    self.mark_rederive(Some(id)).await?;
                }
            }
            for (index, (frame, _, _, member)) in intents.iter().enumerate() {
                let (undo, births) = replayed.get(index).map_or((&[][..], &[][..]), |replayed| {
                    (replayed.undo.as_slice(), replayed.births.as_slice())
                });
                self.record_replayed(
                    frame,
                    (transaction, *member, members),
                    dropped.as_ref(),
                    undo,
                    era,
                    deciding_seal,
                )
                .await?;
                if replayed
                    .get(index)
                    .is_some_and(|replayed| replayed.rule_unchecked)
                {
                    let skipped = self.skipped_rules_of([frame.scope()?]).await?;
                    self.note_skipped_rule(frame, &skipped).await?;
                }
                let scope = frame.scope()?;
                self.store_births(frame, births).await?;
                if !births.is_empty()
                    && (rules.arriving.contains(&frame.id()?) || self.births_count(frame).await?)
                {
                    self.raise_ledger(scope, births).await?;
                }
                for birth in births {
                    self.put_identity_mark(scope, birth, identity::Raise::Own)
                        .await?;
                }
                if dropped.is_none()
                    && let Some(table) = self
                        .workspace
                        .typed
                        .as_ref()
                        .and_then(|typed| typed.rows.table(&frame.scope().ok()?.table))
                {
                    self.touch(&table.sql_name);
                }
            }
            if members > 1 && !rules.publishes {
                self.owed_outcomes.look_again();
            }
            if members > 1 && rules.publishes {
                let mut others = Vec::new();
                for record in collect_rows(
                    self.conn
                        .query(
                            "SELECT hash,member FROM secure_replayed WHERE txn=? ORDER BY member",
                            [transaction.to_vec()],
                        )
                        .await?,
                )
                .await?
                {
                    let [SqlValue::Blob(hash), SqlValue::Integer(member)] = record.as_slice()
                    else {
                        return Err(Error::Corrupt("replayed member".into()));
                    };
                    let hash = super::checkpoint::hash_of(hash)?;
                    if intents
                        .iter()
                        .all(|(frame, ..)| frame.operation_ref().map(|o| o.hash).ok() != Some(hash))
                        && let Some(frame) = self.frame(hash).await?
                    {
                        let member = u16::try_from(*member)
                            .map_err(|_| Error::Corrupt("replayed member".into()))?;
                        others.push((frame, member));
                    }
                }
                let mut held: Vec<_> = intents
                    .iter()
                    .map(|(frame, .., member)| (*frame, *member))
                    .chain(others.iter().map(|(frame, member)| (frame, *member)))
                    .collect();
                held.sort_by_key(|(frame, _)| {
                    frame
                        .operation_ref()
                        .map(|operation| stamp(&operation.header))
                        .ok()
                });
                self.publish_outcome(
                    transaction,
                    &held,
                    dropped.as_ref().map(|dropped| dropped.reason),
                    time,
                )
                .await?;
            }
            #[cfg(any(test, feature = "qualification"))]
            self.crash_at(|point| point == CrashPoint::Apply)?;
            Ok(())
        })
    }

    async fn take_replay_decision(&self, hash: Hash) -> Result<Option<ReturningDecision>, Error> {
        let sql = "DELETE FROM secure_replayed WHERE hash=? RETURNING era,sealed AND NOT verdict_unknown,deciding_seal,dropped,violated";
        let records = collect_rows(self.conn.query(sql, [hash.as_bytes().to_vec()]).await?).await?;
        let Some(record) = records.first() else {
            return Ok(None);
        };
        let [
            SqlValue::Integer(era),
            SqlValue::Integer(sealed),
            seal,
            dropped,
            violated,
        ] = record.as_slice()
        else {
            return Err(Error::Corrupt("returning replay decision".into()));
        };
        let (1, SqlValue::Blob(seal)) = (*sealed, seal) else {
            return Ok(None);
        };
        let seal = checkpoint::row_of(seal)?;
        if !self.follows_decision(seal)? {
            return Ok(None);
        }
        let dropped = match dropped {
            SqlValue::Null => None,
            SqlValue::Text(reason) => Some(Dropped {
                reason: reason_named(reason)?,
                violated: match violated {
                    SqlValue::Text(value) => Some(value.clone()),
                    _ => None,
                },
            }),
            _ => return Err(Error::Corrupt("returning replay decision".into())),
        };
        Ok(Some(ReturningDecision {
            era: *era,
            seal,
            dropped,
        }))
    }

    async fn precedes_a_sealed_write(&self, id: i64, order: &Order) -> Result<bool, Error> {
        Ok(!collect_rows(self.conn.query(
            "SELECT 1 FROM secure_replayed r JOIN secure_applied a ON a.hash=r.hash WHERE r.scope=? AND r.sealed=1 AND r.dropped IS NULL AND (r.era,r.clock,r.author,r.sequence)>(?,?,?,?) LIMIT 1",
            bindings(order_bindings(id, order)?),
        ).await?).await?.is_empty())
    }

    pub(super) async fn replay_arrival(
        &self,
        transaction: (Commitment, u16),
        intents: &[Replaying<'_>],
        time: u64,
        returning: Option<Hash>,
        mut tail: Option<&mut ArrivalTail>,
    ) -> Result<(), Error> {
        let decision = match returning {
            Some(hash) => self.take_replay_decision(hash).await?,
            None => None,
        };
        let mut starts = Vec::with_capacity(intents.len());
        let mut era = decision.as_ref().map(|prior| prior.era);
        for (frame, intent, ..) in intents {
            self.note_left_out_heads(frame, &intent.base).await?;
            let header = &frame.operation_ref()?.header;
            let scope = header.extensions.scope;
            let era = match era {
                Some(era) => era,
                None => *era.insert(self.open_era(scope.domain).await?),
            };
            let id = self.scope_id(scope).await?;
            if decision.is_none() && self.belongs_before_a_cut(id, header).await? {
                self.mark_rederive(Some(id)).await?;
            }
            starts.push((id, (era, stamp(header))));
        }
        for (id, order) in &starts {
            if decision
                .as_ref()
                .is_some_and(|prior| prior.dropped.is_none())
                && self.precedes_a_sealed_write(*id, order).await?
            {
                self.mark_rederive(Some(*id)).await?;
            }
        }
        if transaction.1 > 1 {
            for row in collect_rows(
                self.conn
                    .query(
                        "SELECT scope,era,clock,author,sequence FROM secure_replayed WHERE txn=? AND sealed=0",
                        [transaction.0.to_vec()],
                    )
                    .await?,
            )
            .await?
            {
                let [SqlValue::Integer(scope), rest @ ..] = row.as_slice() else {
                    return Err(Error::Corrupt("replayed member".into()));
                };
                starts.push((*scope, order_of(rest)?));
            }
        }
        let mut position = starts
            .iter()
            .map(|(_, order)| order.clone())
            .min()
            .ok_or_else(|| Error::Corrupt("an arriving transaction has no member".into()))?;
        self.deferring_foreign_keys_without_schema_changes(async || {
            let started = web_time::Instant::now();
            let mut redo = self.rewind(starts).await?;
            if !redo.is_empty()
                && let Some(tail) = tail.as_deref_mut()
            {
                tail.cost += started.elapsed();
            }
            let own = redo
                .iter()
                .position(|redo| redo.transaction == transaction.0)
                .map(|index| redo.remove(index));
            if let Some(own) = &own {
                position = position.min(own.order.clone());
            }
            let after = redo.split_off(redo.partition_point(|redo| redo.order < position));
            Box::pin(self.redo(redo, time)).await?;
            let redo = after;
            let mut admitted = true;
            if decision.is_none() {
                for (frame, .., member) in intents {
                    let header = &frame.operation_ref()?.header;
                    let place = (i64::from(*member), i64::from(transaction.1));
                    let open = self.open_era(header.extensions.scope.domain).await?;
                    admitted &= self.left_out(header, place, open).await? == LeftOut::No;
                }
            }
            let own = own.map_or_else(Vec::new, |own| own.members);
            let mut opened = Vec::with_capacity(own.len());
            for RedoMember {
                hash,
                member,
                admitted,
            } in own
            {
                let frame = self
                    .frame(hash)
                    .await?
                    .ok_or_else(|| Error::Corrupt("rewound frame is missing".into()))?;
                let extension = &frame.operation_ref()?.header.extensions;
                if self
                    .opening_key(extension.scope, extension.generation)
                    .is_none()
                {
                    return Err(Error::Rejected(KEY_WAITS.into()));
                }
                let payload = self.row_payload(&frame)?;
                let grants = self.replay_authority(&frame, admitted);
                opened.push((frame, payload, grants, member));
            }
            let mut joined: Vec<Replaying<'_>> = intents.to_vec();
            admitted &= opened.iter().all(|(.., grants, _)| grants.is_some());
            for (frame, payload, grants, member) in &opened {
                let intent = payload
                    .intent()
                    .ok_or_else(|| Error::Corrupt("rewound frame carries no intent".into()))?;
                joined.push((frame, intent, grants.as_deref().unwrap_or(&[]), *member));
            }
            if !admitted {
                for (frame, .., member) in &joined {
                    self.record_replayed(
                        frame,
                        (transaction.0, *member, transaction.1),
                        Some(&DropReason::Admission.into()),
                        &[],
                        era,
                        None,
                    )
                    .await?;
                }
                return self.finish_arrival(redo, time, tail).await;
            }
            joined.sort_by_key(|(frame, ..)| {
                frame
                    .operation_ref()
                    .map(|operation| stamp(&operation.header))
                    .ok()
            });
            let arriving = intents
                .iter()
                .map(|(frame, ..)| frame.id())
                .collect::<Result<Vec<_>, _>>()?;
            let rules = Rules {
                returning: decision.as_ref(),
                publishes: decision.is_none(),
                arriving: &arriving,
                ..Rules::ARRIVAL
            };
            Box::pin(self.replay_transaction(transaction, &joined, era, time, rules)).await?;
            self.finish_arrival(redo, time, tail).await
        })
        .await
    }

    async fn left_out(
        &self,
        header: &p2panda_core::Header<Extensions>,
        place: (i64, i64),
        era: i64,
    ) -> Result<LeftOut, Error> {
        let extension = &header.extensions;
        let domain = extension.scope.domain;
        let Some(seal) = self.newest_finalized_seal(domain).await? else {
            return Ok(LeftOut::No);
        };
        let graph = self.graph_for(domain)?;
        let abandoned = graph.abandoned_writes(seal).map_err(credential)?;
        let revocations = &self.config.revocations;
        if abandoned.is_empty() && !revocations.has_revocations()
            || era < self.open_era(domain).await?
        {
            return Ok(LeftOut::No);
        }
        let mut paths = self.sealed_paths(seal)?;
        let path = paths.path::<A>(graph, extension.tip)?;
        if !path.reaches_source() {
            return Ok(LeftOut::No);
        }
        if names_its_transaction(author_mark(header)?, Some(place), &path, &abandoned)? {
            return Ok(LeftOut::NamedByTheSeal);
        }
        let revoked = revocations.has_revocations()
            && self.chain_revoked_for_good(&self.stored_chain(extension.chain).await?)?;
        Ok(match revoked {
            true => LeftOut::ByARevokedAuthor,
            false => LeftOut::No,
        })
    }

    pub(super) async fn drop_left_out_writes_of_revoked_authors(
        &self,
        domain: rocky_core::Scope,
        time: u64,
    ) -> Result<(), Error> {
        if !self.config.revocations.has_revocations() {
            return Ok(());
        }
        let corrupt = || Error::Corrupt("left out write".into());
        let mut starts = Vec::new();
        for row in rows(
            &self.conn,
            "SELECT r.era,r.clock,r.author,r.sequence,r.member,r.members,r.scope,o.header FROM secure_replayed r JOIN secure_operations o ON o.hash=r.hash WHERE r.sealed=0 AND r.dropped IS NOT 'admission'",
        )
        .await?
        {
            let order = order_of(&row)?;
            let [
                ..,
                SqlValue::Integer(member),
                SqlValue::Integer(members),
                SqlValue::Integer(id),
                SqlValue::Blob(header),
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            let place = (*member, *members);
            let header: p2panda_core::Header<Extensions> = decode(header)?;
            if header.extensions.scope.domain == domain
                && self.replayed_scope(header.extensions.scope)
                && self.left_out(&header, place, order.0).await? != LeftOut::No
            {
                starts.push((*id, order));
            }
        }
        if starts.is_empty() {
            return Ok(());
        }
        let rewound = self.rewinding(starts.clone()).await?;
        if self.lacks_a_key(&rewound).await? {
            for id in rewound.keys().map(|(_, id)| *id).collect::<BTreeSet<_>>() {
                self.mark_rederive(Some(id)).await?;
            }
            return Ok(());
        }
        self.deferring_foreign_keys(async || {
            let redo = self.rewind(starts).await?;
            Box::pin(self.redo(redo, time)).await?;
            self.withhold_and_mark_rederive().await
        })
        .await
    }

    pub(super) async fn redo_removed_writes(&self, time: u64) -> Result<(), Error> {
        let mut starts = Vec::new();
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT era,clock,author,sequence,hash,scope FROM secure_replayed WHERE sealed=0 AND dropped IS NULL",
                    (),
                )
                .await?,
        )
        .await?
        {
            let order = order_of(&row)?;
            let [.., SqlValue::Blob(hash), SqlValue::Integer(scope)] = row.as_slice() else {
                return Err(Error::Corrupt("replayed member".into()));
            };
            if let Some(frame) = self.frame(super::checkpoint::hash_of(hash)?).await?
                && self.names_removed_table(&frame)?
            {
                starts.push((*scope, order));
            }
        }
        if starts.is_empty() {
            return Ok(());
        }
        self.deferring_foreign_keys(async || {
            let redo = self.rewind(starts).await?;
            Box::pin(self.redo(redo, time)).await?;
            self.withhold_and_mark_rederive().await
        })
        .await
    }

    pub(super) async fn join_open_era(&self, id: i64, open: i64) -> Result<bool, Error> {
        let eras = collect_rows(
            self.conn
                .query(
                    "SELECT DISTINCT era FROM secure_replayed WHERE scope=? AND sealed=0 AND era>?",
                    [id, open],
                )
                .await?,
        )
        .await?;
        self.conn
            .execute(
                "UPDATE secure_replayed SET era=? WHERE scope=? AND sealed=0 AND era>?",
                [open, id, open],
            )
            .await?;
        Ok(eras.len() > 1)
    }

    pub(super) async fn open_era(&self, domain: rocky_core::Scope) -> Result<i64, Error> {
        match collect_rows(
            self.conn
                .query(format!("SELECT {OPEN_ERA}"), [encode(&domain)?])
                .await?,
        )
        .await?
        .first()
        .map(Vec::as_slice)
        {
            Some([SqlValue::Integer(era)]) => Ok(*era),
            _ => Err(Error::Corrupt("replay era".into())),
        }
    }

    fn redo(
        &self,
        redo: Vec<Redo>,
        time: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Error>> + Send + '_>> {
        Box::pin(async move { self.redo_under(redo, time, Rules::ARRIVAL).await })
    }
    fn replay_authority(
        &self,
        frame: &EncryptedFrame,
        admitted_before: bool,
    ) -> Option<Vec<rocky_core::ResourceGrant>> {
        match admitted_before {
            true => self.historical_frame_authority(frame).ok(),
            false => self.admitted_frame_authority(frame).ok(),
        }
    }
    async fn redo_under(&self, redo: Vec<Redo>, time: u64, rules: Rules<'_>) -> Result<(), Error> {
        for (index, redo) in redo.into_iter().enumerate() {
            #[cfg(any(test, feature = "qualification"))]
            if index > 0 {
                self.crash_at(|point| point == CrashPoint::Redo)?;
            }
            #[cfg(not(any(test, feature = "qualification")))]
            let _ = index;
            let mut opened = Vec::with_capacity(redo.members.len());
            for RedoMember {
                hash,
                member,
                admitted,
            } in redo.members
            {
                let frame = self
                    .frame(hash)
                    .await?
                    .ok_or_else(|| Error::Corrupt("rewound frame is missing".into()))?;
                let extension = &frame.operation_ref()?.header.extensions;
                if self
                    .opening_key(extension.scope, extension.generation)
                    .is_none()
                {
                    return Err(Error::Rejected(KEY_WAITS.into()));
                }
                let payload = self.row_payload(&frame)?;
                let left_out = match redo.order.0 >= rules.seal_decides_before_era {
                    true => {
                        let header = &frame.operation_ref()?.header;
                        let members = payload
                            .membership()
                            .map_or(1, |membership| membership.members.len() as i64);
                        let place = (i64::from(member), members);
                        self.left_out(header, place, redo.order.0).await?
                    }
                    false => LeftOut::No,
                };
                let grants = match left_out {
                    LeftOut::No => self.replay_authority(&frame, admitted),
                    LeftOut::ByARevokedAuthor => self.replay_authority(&frame, false),
                    LeftOut::NamedByTheSeal => None,
                };
                opened.push((frame, payload, grants, member));
            }
            let mut intents = Vec::with_capacity(opened.len());
            let mut members = 1;
            for (frame, payload, grants, member) in &opened {
                let intent = payload
                    .intent()
                    .ok_or_else(|| Error::Corrupt("rewound frame carries no intent".into()))?;
                members = payload
                    .membership()
                    .map_or(1, |membership| membership.members.len() as u16);
                intents.push((frame, intent, grants, *member));
            }
            let transaction = (redo.transaction, members);
            let era = Some(redo.order.0);
            if intents.iter().any(|(_, _, grants, _)| grants.is_none()) {
                for (frame, _, _, member) in &intents {
                    self.record_replayed(
                        frame,
                        (redo.transaction, *member, members),
                        Some(&DropReason::Admission.into()),
                        &[],
                        era,
                        None,
                    )
                    .await?;
                }
                continue;
            }
            let intents: Vec<Replaying<'_>> = intents
                .iter()
                .map(|(frame, intent, grants, member)| {
                    (*frame, *intent, grants.as_deref().unwrap_or(&[]), *member)
                })
                .collect();
            Box::pin(self.replay_transaction(transaction, &intents, era, time, rules)).await?;
        }
        Ok(())
    }

    pub(super) async fn record_replayed(
        &self,
        frame: &EncryptedFrame,
        (transaction, member, members): (Commitment, u16, u16),
        dropped: Option<&Dropped>,
        undo: &[Undo],
        era: Option<i64>,
        deciding_seal: Option<Commitment>,
    ) -> Result<(), Error> {
        let operation = frame.operation_ref()?;
        let header = &operation.header;
        let stamp = stamp(header);
        let id = self.scope_id(header.extensions.scope).await?;
        if let Some(dropped) = dropped {
            self.touch_dropped(transaction, dropped.reason);
            if dropped.reason == DropReason::Schema {
                self.conn
                    .execute(
                        "INSERT OR IGNORE INTO secure_schema_drops VALUES(?,?,?,?)",
                        bindings(vec![
                            SqlValue::Blob(transaction.to_vec()),
                            SqlValue::Blob(header.public_key.as_bytes().to_vec()),
                            clock_value(stamp.clock)?,
                            SqlValue::Text("schema".into()),
                        ]),
                    )
                    .await?;
            }
        }
        self.conn
            .execute(
                format!("INSERT INTO secure_replayed VALUES(?,COALESCE(?,{OPEN_ERA}),?,?,?,?,?,?,?,?,?,?,?,NULL,?,0)"),
                bindings(vec![
                    SqlValue::Integer(id),
                    era.map_or(SqlValue::Null, SqlValue::Integer),
                    SqlValue::Blob(encode(&header.extensions.scope.domain)?),
                    clock_value(stamp.clock)?,
                    writer_value(stamp.author),
                    SqlValue::Integer(stamp.sequence as i64),
                    SqlValue::Blob(operation.hash.as_bytes().to_vec()),
                    SqlValue::Blob(transaction.to_vec()),
                    SqlValue::Integer(i64::from(member)),
                    SqlValue::Integer(i64::from(members)),
                    dropped.map_or(SqlValue::Null, |dropped| {
                        SqlValue::Text(reason_name(dropped.reason).into())
                    }),
                    SqlValue::Integer(i64::from(deciding_seal.is_some())),
                    if deciding_seal.is_some() { SqlValue::Null } else { undo_blob(undo)? },
                    dropped
                        .and_then(|dropped| dropped.violated.clone())
                        .map_or(SqlValue::Null, SqlValue::Text),
                    deciding_seal.map_or(SqlValue::Null, |seal| SqlValue::Blob(seal.to_vec())),
                ]),
            )
            .await?;
        let mut latest = self
            .latest_replayed_clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(clock) = latest.as_mut() {
            *clock = (*clock).max(stamp.clock);
        }
        Ok(())
    }

    pub(super) async fn record_births(
        &self,
        frame: &EncryptedFrame,
        births: &[checkpoint::IdentityMark],
    ) -> Result<(), Error> {
        if births.is_empty() {
            return Ok(());
        }
        self.store_births(frame, births).await?;
        self.raise_ledger(frame.scope()?, births).await
    }
    async fn store_births(
        &self,
        frame: &EncryptedFrame,
        births: &[checkpoint::IdentityMark],
    ) -> Result<(), Error> {
        if births.is_empty() {
            return Ok(());
        }
        self.conn
            .execute(
                "UPDATE secure_replayed SET births=? WHERE hash=?",
                [encode(&births)?, frame.id()?.as_bytes().to_vec()],
            )
            .await?;
        Ok(())
    }
    fn replay_intent(
        &self,
        frame: &EncryptedFrame,
        intent: &Intent,
        grants: &[rocky_core::ResourceGrant],
    ) -> Result<Result<Replayed, Dropped>, Error> {
        let header = &frame.operation_ref()?.header;
        let scope = header.extensions.scope;
        let typed = self
            .workspace
            .typed
            .as_ref()
            .ok_or_else(|| denied("no typed tables"))?;
        let schema = typed.rows.schema();
        let Some(table) = typed.rows.table(&scope.table) else {
            return Ok(Err(DropReason::Schema.into()));
        };
        let logical = schema
            .table(&table.sql_name)
            .filter(|logical| logical.class == TableClass::Replayed)
            .ok_or_else(|| denied("an intent names a table that is not replayed"))?;
        let held = match self.authenticated_partition(scope)? {
            Some(tuple) => vec![super::partition::partition_values(schema, logical, tuple)?],
            None => Vec::new(),
        };
        let rules = BTreeMap::from([(
            logical.sql_name.to_ascii_lowercase(),
            TablePartitions {
                columns: super::partition::partition_columns(logical)?,
                complete: held.is_empty(),
                held,
                waiting: Vec::new(),
            },
        )]);
        let renames = if schema.renames()
            && self
                .graph_for(scope.domain)?
                .schema_any(header.extensions.tip)
                .map_err(credential)?
                != self.manifest
        {
            rocky_storage::renamed::Renames::of(schema)
        } else {
            rocky_storage::renamed::Renames::default()
        };
        let mut copies = Vec::with_capacity(intent.statements.len());
        for statement in &intent.statements {
            let Ok(sql) = renames.apply(&statement.sql) else {
                return Ok(Err(DropReason::Schema.into()));
            };
            if self.check_key_writes(&sql).is_err() {
                return Ok(Err(DropReason::Schema.into()));
            }
            match split_intent(&sql, &statement.params, &schema.views, &rules, |_| {
                Err::<Vec<Vec<SqlValue>>, _>(())
            }) {
                Ok(split) if split.len() <= 1 => copies.extend(split),
                _ => return Ok(Err(DropReason::Schema.into())),
            }
        }
        let reached = cascades(schema, &logical.sql_name);
        let off_path = self.off_path(header, schema, logical);
        let mut scopes = BTreeSet::from([scope]);
        scopes.extend(
            checked(schema, &with_referencing(schema, &reached))
                .iter()
                .filter_map(|name| typed.by_name(name).map(|projected| projected.scope)),
        );
        let mut plan = typed.plan(&scopes)?;
        let conn = self.conn.connection();
        plan.bind_physical_columns(conn)?;
        let plan = Arc::new(plan);
        let capture = conn.capture()?;
        let state = conn.session()?;
        let poisoned = || Error::Corrupt("capture poisoned".into());
        let capture_limits = if frame.migration.is_some() {
            MIGRATION_CAPTURE
        } else {
            REPLAY_CAPTURE
        };
        capture
            .lock()
            .map_err(|_| poisoned())?
            .arm(plan.clone(), capture_limits);
        let ran = (|| {
            for copy in copies {
                state
                    .gate
                    .lock()
                    .map_err(|_| poisoned())?
                    .arm(Some(plan.clone()));
                capture.lock().map_err(|_| poisoned())?.begin_statement();
                let result = conn.session_run(
                    &copy.statement.sql,
                    storage::bindings(copy.statement.params),
                    0,
                    true,
                );
                let assigned = {
                    let mut gate = state.gate.lock().map_err(|_| poisoned())?;
                    let assigned = gate.assigned();
                    gate.arm(None);
                    assigned
                };
                let failed = !matches!(result, Ok(sqlite::Run::Done(_)));
                capture
                    .lock()
                    .map_err(|_| poisoned())?
                    .end_statement(failed, &assigned);
                match result {
                    Ok(sqlite::Run::Done(_)) => {}
                    Err(error) if error.is_constraint() => {
                        return Ok(Some(Dropped {
                            reason: DropReason::Constraint,
                            violated: Some(error.to_string()),
                        }));
                    }
                    Err(sqlite::Error::Denied | sqlite::Error::Unsupported(_)) => {
                        return Ok(Some(DropReason::Schema.into()));
                    }
                    Err(_) if conn.describe(&copy.statement.sql).is_err() => {
                        return Ok(Some(DropReason::Schema.into()));
                    }
                    _ => return Ok(Some(DropReason::Engine.into())),
                }
            }
            Ok::<_, Error>(None)
        })();
        let touched = {
            let mut sink = capture.lock().map_err(|_| poisoned())?;
            let touched = match (&ran, sink.failure()) {
                (Ok(None), None) => sink
                    .freeze()
                    .map(Some)
                    .map_err(|_| Error::Corrupt("replay capture".into())),
                (Ok(None), Some(_)) => Ok(None),
                _ => Ok(Some(Vec::new())),
            };
            sink.disarm();
            touched
        };
        if let Some(reason) = ran? {
            return Ok(Err(reason));
        }
        let Some(touched) = touched? else {
            return Ok(Err(DropReason::Engine.into()));
        };
        let (mut undo, mut births, mut written) = (Vec::new(), Vec::new(), Vec::new());
        for touched in touched {
            let captured = &plan.tables[touched.table];
            let own = captured.name.eq_ignore_ascii_case(&logical.sql_name);
            let Some(changed) = schema
                .table(&captured.name)
                .filter(|_| reached.contains(&captured.name.to_ascii_lowercase()))
            else {
                return Ok(Err(DropReason::Engine.into()));
            };
            if own && !off_path.is_empty() {
                keep_off_path(conn, captured, &touched, &off_path)?;
            }
            let Some((change, image)) =
                replayed_change(conn, typed, &self.partitions, captured, &touched)?
            else {
                continue;
            };
            let mut named = change.clone();
            if let Some(after) = named.after.as_mut().filter(|_| named.before.is_none()) {
                after.retain(|field, _| !off_path.iter().any(|(_, id, _)| id == field));
            }
            if own && (change.scope != scope || !named.permitted_by(grants)) {
                return Ok(Err(DropReason::Admission.into()));
            }
            if let Some(violated) = restricted(
                conn,
                schema,
                changed,
                touched.before.as_deref(),
                change.right(),
            )? {
                return Ok(Err(Dropped {
                    reason: DropReason::Restricted,
                    violated: Some(violated),
                }));
            }
            match self.replayed_birth(&change, header.extensions.author(&header.public_key)) {
                Ok(Some(identity)) => births.push(checkpoint::IdentityMark {
                    author: identity.writer(),
                    signer: header.public_key,
                    sequence: identity.sequence(),
                }),
                Ok(None) => {}
                Err(_) => return Ok(Err(DropReason::Admission.into())),
            }
            note(&mut written, constraints::written(changed, &image)?);
            undo.push(Undo {
                table: captured.name.clone(),
                key: touched.key,
                before: touched.before,
            });
        }
        Ok(Ok(Replayed {
            undo,
            births,
            written,
            rule_unchecked: false,
        }))
    }

    fn off_path(
        &self,
        header: &p2panda_core::Header<Extensions>,
        schema: &rocky_core::LogicalSchema,
        logical: &rocky_core::LogicalTable,
    ) -> Vec<(usize, Commitment, SqlValue)> {
        let extension = &header.extensions;
        let Ok(path) = self.path_fields(extension.scope.domain, extension.tip) else {
            return Vec::new();
        };
        let declared: BTreeSet<_> = self
            .definition
            .fields
            .iter()
            .map(|field| field.id)
            .collect();
        logical
            .columns
            .iter()
            .enumerate()
            .filter_map(|(index, column)| {
                let id = schema.field_id(logical, column);
                (declared.contains(&id) && !path.fields.contains(&id)).then(|| {
                    let default = rocky_core::default_value(column).unwrap_or(SqlValue::Null);
                    (index, id, default)
                })
            })
            .collect()
    }
    pub(super) fn replayed_birth(
        &self,
        change: &RowChange,
        author: Option<WriterId>,
    ) -> Result<Option<rocky_core::RowIdentity>, Error> {
        if change.before.is_some() {
            return Ok(None);
        }
        let Some(identity) = self
            .app
            .row_identity(change)
            .map_err(|error| denied(&error))?
        else {
            return Ok(None);
        };
        if Some(identity.writer()) != author {
            return Err(denied("a replayed insert names another author's identity"));
        }
        if !self
            .conn
            .connection()
            .rows(
                "SELECT 1 FROM secure_identity_ledger WHERE scope=? AND author=? AND sequence>=?",
                storage::bindings(vec![
                    SqlValue::Blob(encode(&change.scope)?),
                    writer_value(identity.writer()),
                    SqlValue::Integer(identity.sequence() as i64),
                ]),
            )?
            .is_empty()
        {
            return Err(denied("a replayed insert reuses an identity"));
        }
        Ok(Some(identity))
    }
}

fn keep_off_path(
    conn: &sqlite::Connection,
    captured: &rocky_storage::capture::Table,
    touched: &rocky_storage::capture::Touched,
    off_path: &[(usize, Commitment, SqlValue)],
) -> Result<(), Error> {
    let corrupt = || Error::Corrupt("replayed row image".into());
    let Some(values) = conn
        .rows(&captured.select, storage::bindings(touched.key.clone()))?
        .into_iter()
        .next()
    else {
        return Ok(());
    };
    let mut image = captured.image(&values).map_err(|_| corrupt())?;
    let mut changed = false;
    for (index, _, default) in off_path {
        let kept = touched
            .before
            .as_ref()
            .map_or(Some(default), |before| before.get(*index))
            .ok_or_else(corrupt)?;
        let value = image.get_mut(*index).ok_or_else(corrupt)?;
        if value != kept {
            *value = kept.clone();
            changed = true;
        }
    }
    if changed {
        let mut values = captured.stored(&image);
        values.extend(touched.key.iter().cloned());
        conn.rows(&captured.update_image(), storage::bindings(values))?;
    }
    Ok(())
}

pub(super) fn replayed_change(
    conn: &sqlite::Connection,
    typed: &typed::Typed,
    partitions: &BTreeMap<ResourceScope, rocky_core::PartitionTuple>,
    captured: &rocky_storage::capture::Table,
    touched: &rocky_storage::capture::Touched,
) -> Result<Option<(RowChange, Vec<SqlValue>)>, Error> {
    let corrupt = |what: &str| Error::Corrupt(format!("replayed row {what}"));
    let projected = typed
        .by_name(&captured.name)
        .ok_or_else(|| corrupt("table"))?;
    let after = match conn
        .rows(&captured.select, storage::bindings(touched.key.clone()))?
        .first()
    {
        Some(values) => Some(captured.image(values).map_err(|_| corrupt("image"))?),
        None => None,
    };
    let Some(anchor) = after.as_ref().or(touched.before.as_ref()) else {
        return Ok(None);
    };
    let fields = |image: &Vec<SqlValue>| {
        typed
            .rows
            .fields(&projected.table, image)
            .map_err(|_| corrupt("fields"))
    };
    let change = RowChange {
        scope: typed.row_scope(projected, anchor, partitions)?,
        row: typed
            .rows
            .row_id(typed.domain.domain, &projected.table, anchor)
            .map_err(|_| corrupt("key"))?,
        before: touched.before.as_ref().map(fields).transpose()?,
        after: after.as_ref().map(fields).transpose()?,
    };
    let image = anchor.clone();
    Ok(change.right().is_some().then_some((change, image)))
}
