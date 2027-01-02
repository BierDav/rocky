use super::*;

type ReplayChecked<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<Result<Replayed, BrokenReference>, Error>>
            + Send
            + 'a,
    >,
>;
use rocky_credentials::SignedSeal;

pub(in crate::replica) const NO_COMMON_SEAL: &str =
    "linked tables need a peer checkpoint at a common seal or later";

pub(in crate::replica) const NOT_TRIED_YET: &str = "not tried yet";

const UNEXAMINED_FRAMES: &str = "a scope holds unexamined frames";

const LACKS_WRITES_BEFORE_A_SEAL: &str = "a table lacks writes that a final seal covers";

pub(in crate::replica) const LEFT_OUT_OF_THE_REBUILD: &str =
    "the table waits for writes or a checkpoint from a peer";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::replica) enum Rederived {
    Unmarked,
    Done,
    NotTried(&'static str),
    Waiting(&'static str),
    Stuck(String),
}
struct RebuildStart {
    domain: rocky_core::Scope,
    cleared: Vec<i64>,
    lacking: BTreeSet<i64>,
    unfollowed: BTreeSet<i64>,
    inputs: Vec<u8>,
}

impl Rederived {
    pub(in crate::replica) fn waits(&self) -> Option<String> {
        match self {
            Self::Unmarked | Self::Done => None,
            Self::NotTried(reason) | Self::Waiting(reason) => Some(format!(
                "the replayed rows wait to be derived again: {reason}"
            )),
            Self::Stuck(violation) => Some(format!(
                "the replayed rows cannot be derived again: {violation}"
            )),
        }
    }
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn mark_rederive_for_test(&self, scope: ResourceScope) -> Result<(), Error> {
        let inner = self.inner.lock(Class::Background).await;
        let id = inner.find_scope_id(scope).await?.ok_or(Error::Closed)?;
        inner
            .conn
            .execute("INSERT INTO secure_replayed_rederive VALUES(?)", [id])
            .await?;
        inner
            .rederive_marked
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    pub(crate) async fn know_a_costly_wait_and_write_for_test(
        &self,
        domain: rocky_core::Scope,
    ) -> Result<(), Error> {
        let inner = self.inner.lock(Class::Background).await;
        let stamp = inner.alignment_stamp(domain)?;
        inner.remember_rederive_wait(stamp, Rederived::Waiting("a test waits"), 5_000);
        inner
            .conn
            .execute("UPDATE secure_applied SET position=position", ())
            .await?;
        Ok(())
    }

    #[cfg(all(test, not(target_family = "wasm")))]
    pub(crate) async fn make_the_alignment_costly_and_write_for_test(
        &self,
        domain: rocky_core::Scope,
    ) {
        let inner = self.inner.lock(Class::Background).await;
        let stamp = inner.alignment_stamp(domain).unwrap();
        let known = inner.cached_alignment(&stamp).unwrap();
        inner.remember_alignment(stamp, known, 5_000);
        inner
            .conn
            .execute("UPDATE secure_applied SET position=position", ())
            .await
            .unwrap();
    }

    pub(crate) async fn forget_why_frames_wait(&self) {
        self.inner.lock(Class::Background).await.waits.clear();
    }
}

pub(in crate::replica) fn partition_rows(table: &str, scope: i64) -> String {
    format!("{table} of scope {scope}")
}

#[must_use]
pub(in crate::replica) struct LinkedReplay(Vec<Redo>);

#[derive(Default)]
pub(in crate::replica) struct WaitingToRederive {
    pub(in crate::replica) scopes: BTreeSet<i64>,
    pub(in crate::replica) tables: BTreeSet<String>,
}

struct RecordedDecision {
    transaction: Commitment,
    dropped: Option<Dropped>,
    stands: bool,
}

struct Replayed {
    withheld: Vec<i64>,
    unaligned: BTreeSet<i64>,
    left_out: BTreeSet<i64>,
}

#[derive(Default)]
pub(in crate::replica) struct NotRebuilt {
    pub(in crate::replica) unaligned: BTreeSet<i64>,
    pub(in crate::replica) left_out: BTreeSet<i64>,
}

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) async fn rewind_linked_replay(
        &self,
        id: i64,
    ) -> Result<LinkedReplay, Error> {
        let mut group = self.linked_scopes(id).await?;
        group.push(id);
        let mut earliest: Option<Order> = None;
        for scope in group {
            if let Some(row) = collect_rows(
                self.conn
                    .query(
                        "SELECT era,clock,author,sequence FROM secure_replayed WHERE scope=? AND sealed=0 ORDER BY era,clock,author,sequence LIMIT 1",
                        [scope],
                    )
                    .await?,
            )
            .await?
            .first()
            {
                let order = order_of(row)?;
                if earliest.as_ref().is_none_or(|earliest| order < *earliest) {
                    earliest = Some(order);
                }
            }
        }
        let Some(from) = earliest else {
            return Ok(LinkedReplay(Vec::new()));
        };
        let own: BTreeSet<Hash> = collect_rows(
            self.conn
                .query(
                    "SELECT hash FROM secure_replayed WHERE scope=? AND sealed=0",
                    [id],
                )
                .await?,
        )
        .await?
        .iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Blob(hash)] => super::super::checkpoint::hash_of(hash),
            _ => Err(Error::Corrupt("replayed member".into())),
        })
        .collect::<Result<_, _>>()?;
        self.keep_outcomes(id).await?;
        let mut redo = self
            .deferring_foreign_keys(async || {
                let redo = self.rewind(vec![(id, from)]).await?;
                self.withhold_and_mark_rederive().await?;
                Ok(redo)
            })
            .await?;
        for redo in &mut redo {
            redo.members.retain(|known| !own.contains(&known.hash));
        }
        redo.retain(|redo| !redo.members.is_empty());
        Ok(LinkedReplay(redo))
    }
    pub(in crate::replica) async fn redo_linked_replay(
        &self,
        LinkedReplay(redo): LinkedReplay,
        time: u64,
    ) -> Result<(), Error> {
        self.deferring_foreign_keys(async || {
            self.redo_under(redo, time, Rules::UNPUBLISHED).await?;
            self.withhold_and_mark_rederive().await
        })
        .await
    }
    pub(in crate::replica) async fn withhold_and_mark_rederive(&self) -> Result<(), Error> {
        for scope_id in self.withhold_all_orphans().await? {
            self.mark_rederive(Some(scope_id)).await?;
        }
        Ok(())
    }
    pub(in crate::replica) async fn mark_rederive(&self, id: Option<i64>) -> Result<(), Error> {
        if let Some(id) = id {
            self.conn
                .execute(
                    "INSERT INTO secure_replayed_rederive VALUES(?) ON CONFLICT DO NOTHING",
                    [id],
                )
                .await?;
            self.rederive_marked
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }
    pub(super) async fn withhold_all_orphans(&self) -> Result<Vec<i64>, Error> {
        let mut withheld = BTreeSet::new();
        loop {
            let violations = rows(
                &self.conn,
                "SELECT DISTINCT \"table\", rowid FROM pragma_foreign_key_check",
            )
            .await?;
            if violations.is_empty() {
                break;
            }
            for record in violations {
                let [SqlValue::Text(table), SqlValue::Integer(rowid)] = record.as_slice() else {
                    return Err(Error::Corrupt("foreign key check".into()));
                };
                if let Some(typed) = self.workspace.typed.as_ref()
                    && let Some(projected) = typed.by_name(table)
                {
                    let scope = if typed.partitioned(projected) {
                        let schema = typed.rows.schema();
                        let logical = schema
                            .table(&projected.table.sql_name)
                            .ok_or_else(|| Error::Corrupt("replayed scope".into()))?;
                        let selected = logical
                            .columns
                            .iter()
                            .map(|column| typed::quoted(&column.sql_name))
                            .collect::<Vec<_>>()
                            .join(",");
                        match collect_rows(
                            self.conn
                                .query(
                                    &format!(
                                        "SELECT {selected} FROM {} WHERE rowid=?",
                                        typed::quoted(&projected.table.sql_name)
                                    ),
                                    [*rowid],
                                )
                                .await?,
                        )
                        .await?
                        .first()
                        {
                            Some(columns) => {
                                typed.registered_row_scope(projected, columns, &self.partitions)?
                            }
                            None => None,
                        }
                    } else {
                        Some(projected.scope)
                    };
                    if let Some(scope) = scope
                        && let Some(id) = self.find_scope_id(scope).await?
                    {
                        withheld.insert(id);
                    }
                    self.touch(&projected.table.sql_name);
                }
                self.conn
                    .execute(
                        format!("DELETE FROM {} WHERE rowid=?", typed::quoted(table)),
                        [*rowid],
                    )
                    .await?;
            }
        }
        Ok(withheld.into_iter().collect())
    }
    async fn delete_with_referencing_descendants(
        &self,
        parent: &str,
        parent_rows: &[Vec<SqlValue>],
    ) -> Result<usize, Error> {
        let corrupt = || Error::Corrupt("replayed scope".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let schema = typed.rows.schema();
        let mut plans = BTreeMap::new();
        for table in schema
            .tables
            .iter()
            .filter(|table| table.class == TableClass::Replayed)
        {
            plan_table(typed, &mut plans, &table.sql_name)?;
        }
        let parent_lower = parent.to_ascii_lowercase();
        let mut work: Vec<(String, Vec<SqlValue>)> = parent_rows
            .iter()
            .cloned()
            .map(|row| (parent_lower.clone(), row))
            .collect();
        let mut initial = BTreeSet::new();
        let mut parent_keys = Vec::new();
        if let Some(plan) = plans.get(&parent_lower) {
            for row in parent_rows {
                if let Some(key) = plan
                    .key
                    .iter()
                    .map(|index| row.get(*index).cloned())
                    .collect::<Option<Vec<_>>>()
                    && initial.insert((parent_lower.clone(), values_blob(&key)))
                {
                    parent_keys.push(key);
                }
            }
        }
        let mut seen = initial;
        let mut targets: Vec<(String, Vec<SqlValue>)> = Vec::new();
        while let Some((name, image)) = work.pop() {
            let Some(logical) = schema.table(&name) else {
                continue;
            };
            for child in schema
                .tables
                .iter()
                .filter(|child| child.class == TableClass::Replayed)
            {
                let child_name = child.sql_name.to_ascii_lowercase();
                let Some(plan) = plans.get(&child_name) else {
                    continue;
                };
                for reference in child
                    .foreign_keys
                    .iter()
                    .filter(|reference| reference.table.eq_ignore_ascii_case(&name))
                {
                    let referenced = match reference.references.is_empty() {
                        true => &logical.primary_key,
                        false => &reference.references,
                    };
                    let values = referenced
                        .iter()
                        .map(|column| {
                            logical
                                .columns
                                .iter()
                                .position(|known| known.sql_name.eq_ignore_ascii_case(column))
                                .and_then(|position| image.get(position).cloned())
                                .ok_or_else(|| Error::Corrupt("referenced column".into()))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    if values.iter().any(|value| matches!(value, SqlValue::Null)) {
                        continue;
                    }
                    let matching = reference
                        .columns
                        .iter()
                        .map(|column| format!("{}=?", typed::quoted(column)))
                        .collect::<Vec<_>>()
                        .join(" AND ");
                    let referencing = collect_rows(
                        self.conn
                            .query(&format!("{} WHERE {matching}", plan.scan), bindings(values))
                            .await?,
                    )
                    .await?;
                    for row in referencing {
                        let key = plan
                            .key
                            .iter()
                            .map(|index| row.get(*index).cloned())
                            .collect::<Option<Vec<_>>>()
                            .ok_or_else(|| Error::Corrupt("referencing row key".into()))?;
                        let id = (child_name.clone(), values_blob(&key));
                        if seen.insert(id) {
                            targets.push((child_name.clone(), key));
                            work.push((child_name.clone(), row));
                        }
                    }
                }
            }
        }
        let ranks = leaf_first_ranks(schema);
        targets.sort_by_key(|(name, _)| ranks.get(name).copied().unwrap_or(usize::MAX));
        let count = targets.len();
        self.deferring_foreign_keys(async || {
            for (name, key) in targets {
                if let Some(plan) = plans.get(&name) {
                    self.touch(&plan.name);
                    self.conn
                        .execute(&plan.delete_by_key(), bindings(key))
                        .await?;
                }
            }
            if let Some(plan) = plans.get(&parent_lower) {
                for key in parent_keys {
                    self.touch(&plan.name);
                    self.conn
                        .execute(&plan.delete_by_key(), bindings(key))
                        .await?;
                }
            }
            Ok(())
        })
        .await?;
        Ok(count)
    }
    pub(in crate::replica) async fn replace_replayed_with_staged(
        &mut self,
        scope: ResourceScope,
        source: TipId,
        id: i64,
    ) -> Result<(), Error> {
        self.keep_outcomes(id).await?;
        self.conn
            .execute(
                "DELETE FROM secure_replayed WHERE scope=?1 AND (sealed=0 OR deciding_seal NOT IN(SELECT seal FROM secure_seal_bounds WHERE scope=?1) OR NOT EXISTS(SELECT 1 FROM secure_applied_before a WHERE a.hash=secure_replayed.hash)) AND hash NOT IN (SELECT hash FROM secure_applied WHERE scope=?1)",
                [id],
            )
            .await?;
        let Some((table_name, condition, values)) = self.scope_rows(scope)? else {
            return Ok(());
        };
        let corrupt = || Error::Corrupt("replayed scope".into());
        let table = {
            let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
            let projected = typed.by_scope(scope).ok_or_else(corrupt)?;
            typed
                .plan(&BTreeSet::from([scope]))?
                .tables
                .into_iter()
                .find(|table| table.name.eq_ignore_ascii_case(&projected.table.sql_name))
                .ok_or_else(corrupt)?
        };
        self.touch(&table.name);
        let ordinals = self.stored_field_ordinals().await?;
        let mut kept_keys = BTreeSet::new();
        let mut collided = Vec::new();
        let mut after = None;
        loop {
            let rows = self
                .stored_page("secure_replayed_staged", id, after, &ordinals)
                .await?;
            let Some((last, _)) = rows.last() else {
                break;
            };
            after = Some(*last);
            let images = self.current_images(scope, source, &rows)?;
            for (_, image) in images {
                let key = table
                    .key
                    .iter()
                    .map(|index| image.get(*index).cloned())
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(corrupt)?;
                kept_keys.insert(values_blob(&key));
                match self.restore_in_place(&table, &key, &image).await {
                    Ok(_) => {}
                    Err(error) if error.is_constraint() => collided.push((key, image)),
                    Err(error) => return Err(error.into()),
                }
            }
        }
        let existing = collect_rows(
            self.conn
                .query(
                    &format!("{} WHERE {condition}", table.scan),
                    bindings(values),
                )
                .await?,
        )
        .await?;
        let mut obsolete = Vec::new();
        for row in existing {
            let key = table
                .key
                .iter()
                .map(|index| row.get(*index).cloned())
                .collect::<Option<Vec<_>>>()
                .ok_or_else(corrupt)?;
            if !kept_keys.contains(&values_blob(&key)) {
                obsolete.push((key, row));
            }
        }
        let mut touched_children = false;
        for (key, image) in &obsolete {
            let before = self.conn.connection().total_changes()?;
            match self
                .conn
                .execute(&table.delete_by_key(), bindings(key.clone()))
                .await
            {
                Ok(_) => {
                    if self.conn.connection().total_changes()? - before > 1 {
                        touched_children = true;
                    }
                }
                Err(error) if error.is_constraint() => {
                    self.delete_with_referencing_descendants(
                        &table_name,
                        std::slice::from_ref(image),
                    )
                    .await?;
                    touched_children = true;
                }
                Err(error) => return Err(error.into()),
            }
        }
        let mut pending = collided;
        loop {
            let mut next = Vec::new();
            let mut progressed = false;
            for (key, image) in pending {
                match self.restore_in_place(&table, &key, &image).await {
                    Ok(_) => progressed = true,
                    Err(error) if error.is_constraint() => next.push((key, image)),
                    Err(error) => return Err(error.into()),
                }
            }
            pending = next;
            if !progressed || pending.is_empty() {
                break;
            }
        }
        let still_collided = pending;
        for (key, _) in &still_collided {
            let before = self.conn.connection().total_changes()?;
            match self
                .conn
                .execute(&table.delete_by_key(), bindings(key.clone()))
                .await
            {
                Ok(_) => {
                    if self.conn.connection().total_changes()? - before > 1 {
                        touched_children = true;
                    }
                }
                Err(error) if error.is_constraint() => {
                    let current = collect_rows(
                        self.conn
                            .query(&table.select, bindings(key.clone()))
                            .await?,
                    )
                    .await?;
                    self.delete_with_referencing_descendants(&table_name, &current)
                        .await?;
                    touched_children = true;
                }
                Err(error) => return Err(error.into()),
            }
        }
        let withheld = match still_collided.is_empty() {
            true => Vec::new(),
            false => {
                self.deferring_foreign_keys(async || {
                    for (_, image) in &still_collided {
                        self.conn
                            .execute(&table.insert_image(), bindings(table.stored(image)))
                            .await?;
                    }
                    self.withhold_all_orphans().await
                })
                .await?
            }
        };
        if touched_children || !withheld.is_empty() {
            self.mark_rederive(Some(id)).await?;
            for scope_id in withheld {
                self.mark_rederive(Some(scope_id)).await?;
            }
        }
        Ok(())
    }
    pub(in crate::replica) async fn clear_replayed(
        &mut self,
        scope: ResourceScope,
    ) -> Result<(), Error> {
        let id = self.find_scope_id(scope).await?;
        if let Some(id) = id {
            self.keep_outcomes(id).await?;
            self.conn
                .execute("DELETE FROM secure_replayed WHERE scope=?", [id])
                .await?;
        }
        let Some((table, condition, values)) = self.scope_rows(scope)? else {
            return Ok(());
        };
        self.touch(&table);
        let quoted = typed::quoted(&table);
        let held = self
            .count(
                &format!("SELECT COUNT(*) FROM {quoted} WHERE {condition}"),
                values.clone(),
            )
            .await?;
        let before = self.conn.connection().total_changes()?;
        match self
            .conn
            .execute(
                format!("DELETE FROM {quoted} WHERE {condition}"),
                bindings(values.clone()),
            )
            .await
        {
            Ok(_) => {
                let changed = self.conn.connection().total_changes()? - before;
                if changed > held as u64 {
                    self.mark_rederive(id).await?;
                }
            }
            Err(error) if error.is_constraint() => {
                let corrupt = || Error::Corrupt("replayed scope".into());
                let scan = {
                    let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
                    typed
                        .plan(&BTreeSet::from([scope]))?
                        .tables
                        .into_iter()
                        .find(|plan| plan.name.eq_ignore_ascii_case(&table))
                        .ok_or_else(corrupt)?
                        .scan
                };
                let existing = collect_rows(
                    self.conn
                        .query(&format!("{scan} WHERE {condition}"), bindings(values))
                        .await?,
                )
                .await?;
                self.delete_with_referencing_descendants(&table, &existing)
                    .await?;
                self.mark_rederive(id).await?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
    pub(in crate::replica) async fn holds_replayed_rows(
        &self,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        let Some((table, condition, values)) = self.scope_rows(scope)? else {
            return Ok(false);
        };
        Ok(self
            .count(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM {} WHERE {condition})",
                    typed::quoted(&table)
                ),
                values,
            )
            .await?
            != 0)
    }
    async fn count(&self, sql: &str, values: Vec<SqlValue>) -> Result<i64, Error> {
        match collect_rows(self.conn.query(sql, bindings(values)).await?)
            .await?
            .first()
            .map(Vec::as_slice)
        {
            Some([SqlValue::Integer(count)]) => Ok(*count),
            _ => Err(Error::Corrupt("replayed row count".into())),
        }
    }
    async fn keep_outcomes(&self, id: i64) -> Result<(), Error> {
        self.release_displaced_decisions().await?;
        self.keep_outcomes_where(
            "scope=? AND (author IN (SELECT node FROM secure_author_sequences) OR NOT EXISTS(SELECT 1 FROM secure_operations o WHERE o.hash=secure_replayed.hash))",
            vec![SqlValue::Integer(id)],
        )
        .await?;
        self.prune_kept_outcomes(KEPT_OUTCOMES).await
    }
    pub(in crate::replica) async fn keep_outcomes_where(
        &self,
        condition: &'static str,
        values: Vec<SqlValue>,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                format!("INSERT INTO secure_kept_outcomes SELECT hash,txn,scope,author,clock,sequence,dropped,sealed AND NOT verdict_unknown,violated,verdict_unknown,deciding_seal FROM secure_replayed WHERE {condition} ON CONFLICT(hash) DO UPDATE SET dropped=excluded.dropped,sealed=excluded.sealed,violated=excluded.violated,based=excluded.based,deciding_seal=excluded.deciding_seal WHERE secure_kept_outcomes.based=0 AND secure_kept_outcomes.sealed<=excluded.sealed"),
                bindings(values),
            )
            .await?;
        Ok(())
    }
    pub(in crate::replica) async fn release_displaced_decisions(&self) -> Result<(), Error> {
        for row in rows(
            &self.conn,
            "SELECT DISTINCT k.deciding_seal FROM secure_kept_outcomes k JOIN secure_replayed r ON r.hash=k.hash WHERE k.sealed=1 AND k.based=0 AND r.sealed=0",
        )
        .await?
        {
            let [seal] = row.as_slice() else {
                return Err(Error::Corrupt("kept decision".into()));
            };
            if !self.decision_stands(seal)? {
                self.conn
                    .execute(
                        "UPDATE secure_kept_outcomes SET sealed=0,deciding_seal=NULL WHERE sealed=1 AND based=0 AND deciding_seal IS ? AND EXISTS(SELECT 1 FROM secure_replayed r WHERE r.hash=secure_kept_outcomes.hash)",
                        bindings(vec![seal.clone()]),
                    )
                    .await?;
            }
        }
        Ok(())
    }
    pub(crate) async fn prune_kept_outcomes(&self, limit: i64) -> Result<(), Error> {
        for membership in ["IN", "NOT IN"] {
            self.conn
                .execute(
                    format!(
                        "DELETE FROM secure_kept_outcomes WHERE hash IN(SELECT hash FROM secure_kept_outcomes WHERE author {membership} (SELECT node FROM secure_author_sequences) ORDER BY clock DESC,hash LIMIT -1 OFFSET ?)"
                    ),
                    [limit],
                )
                .await?;
        }
        Ok(())
    }
    pub(in crate::replica) fn scope_rows(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<(String, String, Vec<SqlValue>)>, Error> {
        let corrupt = || Error::Corrupt("replayed scope".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let projected = typed.by_scope(scope).ok_or_else(corrupt)?;
        let schema = typed.rows.schema();
        let logical = schema
            .table(&projected.table.sql_name)
            .ok_or_else(corrupt)?;
        if logical.partition_by.is_empty() {
            return Ok(Some((logical.sql_name.clone(), "1".into(), Vec::new())));
        }
        let Some(tuple) = self.partitions.get(&scope) else {
            return Ok(None);
        };
        let condition = logical
            .partition_by
            .iter()
            .map(|column| format!("{}=?", typed::quoted(column)))
            .collect::<Vec<_>>()
            .join(" AND ");
        let values = super::super::partition::partition_values(schema, logical, tuple)?;
        Ok(Some((logical.sql_name.clone(), condition, values)))
    }
    async fn marked_to_rederive(&self) -> Result<Vec<(i64, Option<ResourceScope>)>, Error> {
        rows(
            &self.conn,
            "SELECT r.scope,s.scope FROM secure_replayed_rederive r LEFT JOIN secure_scope_state s ON s.id=r.scope",
        )
        .await?
        .iter()
        .map(|record| match record.as_slice() {
            [SqlValue::Integer(id), SqlValue::Blob(blob)] => Ok((*id, Some(decode(blob)?))),
            [SqlValue::Integer(id), SqlValue::Null] => Ok((*id, None)),
            _ => Err(Error::Corrupt("rederived scope".into())),
        })
        .collect()
    }
    async fn start_of_a_rebuild(
        &self,
        marked: &[(i64, Option<ResourceScope>)],
        importing: Option<ResourceScope>,
        time: u64,
    ) -> Result<Result<RebuildStart, Rederived>, Error> {
        let waits = |reason| Ok(Err(Rederived::NotTried(reason)));
        let Some(typed) = self.workspace.typed.as_ref() else {
            return waits("the replayed tables are not installed");
        };
        let domain = typed.domain;
        let waiting: BTreeMap<ResourceScope, bool> = self
            .seal_rebootstraps_at(domain, time)
            .await?
            .into_iter()
            .map(|need| {
                let writes_would_do = need.replay == FrameReplay::Peers && need.alignment.is_none();
                (need.scope, writes_would_do)
            })
            .collect();
        let lacking = self.tables_left_out_of_a_rebuild(domain, time).await?;
        let unfollowed = self
            .unfollowed_tables_with_unproven_cuts(domain, time)
            .await?;
        let mut lacks_writes = false;
        let mut cleared = Vec::new();
        for (id, scope) in marked {
            let Some(scope) = *scope else {
                cleared.push(*id);
                continue;
            };
            if scope.domain != domain {
                continue;
            }
            if unfollowed.contains(id) {
                cleared.push(*id);
                continue;
            }
            if lacking.contains(id) {
                lacks_writes = true;
                continue;
            }
            cleared.push(*id);
            if let Some(writes_would_do) = waiting.get(&scope)
                && !(*writes_would_do && self.lacks_only_later_writes(scope, *id).await?)
            {
                return waits("a scope needs a seal rebootstrap");
            }
            if self.has_unexamined_frames(scope).await? {
                return waits(UNEXAMINED_FRAMES);
            }
        }
        if self
            .direct
            .iter()
            .any(|scope| scope.domain == domain && Some(*scope) != importing)
        {
            return waits("a direct import fills a scope");
        }
        if cleared.is_empty() && lacks_writes {
            return waits(LACKS_WRITES_BEFORE_A_SEAL);
        }
        let inputs = self.rederive_inputs().await?;
        if let Some([SqlValue::Blob(stuck), SqlValue::Text(violation)]) = rows(
            &self.conn,
            "SELECT inputs,violation FROM secure_replayed_stuck",
        )
        .await?
        .first()
        .map(Vec::as_slice)
            && *stuck == inputs
        {
            return Ok(Err(Rederived::Stuck(violation.clone())));
        }
        Ok(Ok(RebuildStart {
            domain,
            cleared,
            lacking,
            unfollowed,
            inputs,
        }))
    }
    pub(super) async fn judged_by_a_rebuild_now(
        &self,
        domain: rocky_core::Scope,
        noted: impl IntoIterator<Item = (i64, Option<ResourceScope>)>,
    ) -> Result<Option<BTreeSet<i64>>, Error> {
        let mut marked = self.marked_to_rederive().await?;
        marked.extend(noted);
        let start = match self.start_of_a_rebuild(&marked, None, now()?).await? {
            Ok(start) => start,
            Err(Rederived::NotTried(UNEXAMINED_FRAMES)) => return Ok(None),
            Err(_) => return Ok(Some(BTreeSet::new())),
        };
        if !self.cuts_a_rebuild_waits_for(domain).await?.is_empty()
            || !self.holds_the_keys_of_a_rebuild(&start).await?
        {
            return Ok(Some(BTreeSet::new()));
        }
        Ok(Some(start.cleared.into_iter().collect()))
    }
    async fn holds_the_keys_of_a_rebuild(&self, start: &RebuildStart) -> Result<bool, Error> {
        for scope in self.scopes_lacking_a_key().await? {
            if scope.domain != start.domain || !self.replayed_scope(scope) {
                continue;
            }
            let id = self.find_scope_id(scope).await?;
            let Some(id) = id.filter(|id| !start.lacking.contains(id)) else {
                continue;
            };
            let base = self.path_base(id).await?;
            let floor = base.map_or(0, |((_, position), _)| position);
            let applied = super::super::keys::APPLIED_WRITES;
            if !self.holds_the_keys_of(applied, id, floor).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub(in crate::replica) fn rederive_replayed(
        &self,
        importing: Option<ResourceScope>,
        time: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Rederived, Error>> + Send + '_>>
    {
        Box::pin(async move {
            let corrupt = || Error::Corrupt("rederived scope".into());
            let marked = self.marked_to_rederive().await?;
            if marked.is_empty() {
                return Ok(Rederived::Unmarked);
            }
            let RebuildStart {
                domain,
                cleared,
                lacking,
                unfollowed,
                inputs,
            } = match self.start_of_a_rebuild(&marked, importing, time).await? {
                Ok(start) => start,
                Err(waits) => return Ok(waits),
            };
            let rederive_point = self.savepoint("rederive").await?;
            let rebuilt = async {
                for id in &cleared {
                    self.conn
                        .execute("DELETE FROM secure_replayed_rederive WHERE scope=?", [*id])
                        .await?;
                }
                Box::pin(self.replay_checked(time, true)).await
            }
            .await;
            let mut marked_again = false;
            for record in rows(&self.conn, "SELECT scope FROM secure_replayed_rederive").await? {
                let [SqlValue::Integer(id)] = record.as_slice() else {
                    return Err(corrupt());
                };
                let stayed_marked =
                    !cleared.contains(id) && marked.iter().any(|(before, _)| before == id);
                marked_again |= !stayed_marked && !lacking.contains(id);
            }
            let undo = async || -> Result<(), Error> {
                self.rollback_to(&rederive_point).await?;
                self.conn.execute("RELEASE rederive", ()).await?;
                self.clear_applied_cache();
                Ok(())
            };
            match rebuilt {
                Ok(Ok(Replayed {
                    withheld,
                    unaligned,
                    ..
                })) if !marked_again
                    && unaligned.is_empty()
                    && withheld.iter().all(|id| lacking.contains(id)) =>
                {
                    self.conn.execute("RELEASE rederive", ()).await?;
                    let mut owed: BTreeSet<_> = withheld.into_iter().collect();
                    let replayed: BTreeSet<_> = self
                        .replay_scopes(domain)
                        .await?
                        .into_iter()
                        .map(|(id, _)| id)
                        .filter(|id| !unfollowed.contains(id))
                        .collect();
                    if cleared.iter().any(|id| !replayed.contains(id)) {
                        owed.extend(lacking.difference(&unfollowed));
                    }
                    for id in &owed {
                        self.mark_rederive(Some(*id)).await?;
                    }
                    self.conn
                        .execute("DELETE FROM secure_replayed_stuck", ())
                        .await?;
                    self.prune_shadowed_outcomes(None).await?;
                    Ok(Rederived::Done)
                }
                Ok(Ok(Replayed {
                    withheld,
                    unaligned,
                    ..
                })) => {
                    undo().await?;
                    for id in &unaligned {
                        self.mark_rederive(Some(*id)).await?;
                    }
                    Ok(Rederived::Waiting(
                        if !withheld.is_empty() || marked_again {
                            "a referenced parent is not ready"
                        } else {
                            NO_COMMON_SEAL
                        },
                    ))
                }
                Ok(Err(BrokenReference(violation))) => {
                    undo().await?;
                    self.record_stuck(inputs, &violation).await?;
                    Ok(Rederived::Stuck(violation))
                }
                Err(Error::Rejected(reason)) if reason == KEY_WAITS => {
                    undo().await?;
                    Ok(Rederived::Waiting(KEY_WAITS))
                }
                Err(error) => {
                    undo().await?;
                    Err(error)
                }
            }
        })
    }
    async fn record_stuck(&self, inputs: Vec<u8>, violation: &str) -> Result<(), Error> {
        tracing::warn!(%violation, "replayed rows cannot be derived again");
        self.conn
            .execute(
                "INSERT OR REPLACE INTO secure_replayed_stuck VALUES(1,?,?)",
                bindings(vec![
                    SqlValue::Blob(inputs),
                    SqlValue::Text(violation.into()),
                ]),
            )
            .await?;
        Ok(())
    }
    pub(in crate::replica) async fn rederive_later(
        &mut self,
        scopes: &[i64],
        BrokenReference(violation): BrokenReference,
    ) -> Result<(), Error> {
        for id in scopes {
            self.conn
                .execute(
                    "INSERT INTO secure_replayed_rederive VALUES(?) ON CONFLICT DO NOTHING",
                    [*id],
                )
                .await?;
        }
        self.rederive_marked
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let inputs = self.rederive_inputs().await?;
        self.record_stuck(inputs, &violation).await
    }
    pub(in crate::replica) async fn retry_rederive(
        &mut self,
        domain: rocky_core::Scope,
    ) -> Result<(bool, Option<String>), Error> {
        self.retry_rederive_at(domain, now()?).await
    }
    pub(in crate::replica) async fn retry_rederive_at(
        &mut self,
        domain: rocky_core::Scope,
        time: u64,
    ) -> Result<(bool, Option<String>), Error> {
        if !self
            .rederive_marked
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Ok((false, None));
        }
        let (placed, unproven) = self.place_cuts_once_proven(domain, time).await?;
        if self
            .workspace
            .typed
            .as_ref()
            .is_some_and(|typed| typed.domain != domain)
        {
            return Ok((placed, unproven));
        }
        let stamp = self.alignment_stamp(domain)?;
        if let Some(known) = self.known_rederive_wait(&stamp) {
            return Ok((placed, known.waits()));
        }
        let work = self.replay_work();
        let result = transaction!(self, |inner| {
            let result = inner.rederive_replayed(None, time).await?;
            if result == Rederived::Done {
                inner
                    .conn
                    .execute(
                        "UPDATE secure_metadata SET revision=revision+1 WHERE id=1",
                        (),
                    )
                    .await?;
            }
            Ok(result)
        })?;
        match result {
            Rederived::Unmarked | Rederived::Done => {
                let remaining = !rows(
                    &self.conn,
                    &format!(
                        "SELECT scope FROM secure_replayed_rederive UNION ALL {} LIMIT 1",
                        super::super::compaction::TABLES_WITH_UNPROVEN_CUTS
                    ),
                )
                .await?
                .is_empty();
                self.rederive_marked
                    .store(remaining, std::sync::atomic::Ordering::Relaxed);
                if result == Rederived::Done {
                    self.publish_revision().await?;
                }
            }
            Rederived::NotTried(_) => self.forget_rederive_wait(),
            Rederived::Waiting(_) | Rederived::Stuck(_) => self.remember_rederive_wait(
                self.alignment_stamp(domain)?,
                result.clone(),
                self.replay_work().wrapping_sub(work),
            ),
        }
        Ok((
            placed || result == Rederived::Done,
            result.waits().or(unproven),
        ))
    }
    async fn place_cuts_once_proven(
        &mut self,
        domain: rocky_core::Scope,
        time: u64,
    ) -> Result<(bool, Option<String>), Error> {
        let unproven = self.tables_with_unproven_cuts(domain, time).await?;
        let waits = match unproven.lacking.is_empty() {
            true => None,
            false => Rederived::NotTried(LACKS_WRITES_BEFORE_A_SEAL).waits(),
        };
        if unproven.ready.is_empty() {
            return Ok((false, waits));
        }
        match transaction!(self, |inner| inner.place_proven_cuts(domain, time).await) {
            Ok(placed) => {
                self.publish_revision().await?;
                Ok((placed, waits))
            }
            Err(Error::Rejected(reason)) if reason == KEY_WAITS => {
                Ok((false, Rederived::Waiting(KEY_WAITS).waits()))
            }
            Err(error) => Err(error),
        }
    }
    pub(in crate::replica) async fn rederive_waits(
        &self,
        domain: rocky_core::Scope,
    ) -> Result<Option<String>, Error> {
        if !self
            .rederive_marked
            .load(std::sync::atomic::Ordering::Relaxed)
            || self
                .workspace
                .typed
                .as_ref()
                .is_none_or(|typed| typed.domain != domain)
            || rows(&self.conn, "SELECT 1 FROM secure_replayed_rederive LIMIT 1")
                .await?
                .is_empty()
        {
            return Ok(None);
        }
        if !self.alignment_cuts(domain).await?.is_empty() {
            return Ok(Rederived::Waiting(NO_COMMON_SEAL).waits());
        }
        let stuck = rows(&self.conn, "SELECT violation FROM secure_replayed_stuck").await?;
        Ok(match stuck.first().map(Vec::as_slice) {
            Some([SqlValue::Text(violation)]) => Rederived::Stuck(violation.clone()),
            _ => Rederived::NotTried(NOT_TRIED_YET),
        }
        .waits())
    }
    async fn rederive_inputs(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = values_blob(
            rows(
                &self.conn,
                "SELECT (SELECT COALESCE(MAX(seq),0) FROM sqlite_sequence WHERE name='secure_applied'),(SELECT COUNT(*) FROM secure_operations WHERE status='pending'),(SELECT COALESCE(group_concat(c,','),'') FROM (SELECT scope||':'||sequence||':'||position AS c FROM secure_checkpoints ORDER BY scope,sequence)),(SELECT COALESCE(group_concat(f,','),'') FROM (SELECT hex(seal) AS f FROM secure_finalized ORDER BY domain,depth)),(SELECT COALESCE(group_concat(h,','),'') FROM (SELECT hex(scope) AS h FROM secure_subscriptions ORDER BY scope)),(SELECT COUNT(*) FROM secure_scope_state)",
            )
            .await?
            .first()
            .ok_or_else(|| Error::Corrupt("rederive inputs".into()))?,
        );
        bytes.extend_from_slice(&self.workspace.tip.0);
        Ok(rocky_core::commitment("rocky.rederive.inputs.v1", &bytes).to_vec())
    }
    fn replayed_tables(&self) -> Vec<&rocky_core::LogicalTable> {
        let Some(typed) = self.workspace.typed.as_ref() else {
            return Vec::new();
        };
        typed
            .rows
            .schema()
            .tables
            .iter()
            .filter(|table| {
                table.class == TableClass::Replayed && typed.by_name(&table.sql_name).is_some()
            })
            .collect()
    }
    async fn broken_reference(
        &self,
        touching: Option<&str>,
    ) -> Result<Option<BrokenReference>, Error> {
        let mut settled = references::SettledScopes::default();
        for child in self.replayed_tables() {
            let touches = |parent: &str| {
                touching.is_none_or(|table| {
                    table.eq_ignore_ascii_case(&child.sql_name)
                        || table.eq_ignore_ascii_case(parent)
                })
            };
            if !child.foreign_keys.iter().any(|key| touches(&key.table)) {
                continue;
            }
            let orphans = self
                .orphans_of_settled_parents(child, None, &mut settled)
                .await?;
            if let Some(orphan) = orphans.iter().find(|orphan| touches(&orphan.parent)) {
                return Ok(Some(BrokenReference(missing_parent(
                    &child.sql_name,
                    &orphan.parent,
                ))));
            }
        }
        Ok(None)
    }
    pub(in crate::replica) async fn mark_rederive_if_orphaned(
        &mut self,
        scope: ResourceScope,
        id: i64,
        incoming_seal: Option<Commitment>,
    ) -> Result<(), Error> {
        let Some(table) = self
            .workspace
            .typed
            .as_ref()
            .and_then(|typed| typed.by_scope(scope))
            .map(|projected| projected.table.sql_name.clone())
        else {
            return Ok(());
        };
        if self.broken_reference(Some(&table)).await?.is_some() {
            self.mark_rederive(Some(id)).await?;
            return Ok(());
        }
        let based_at = match incoming_seal {
            Some(seal) => self.path_index(scope.domain, seal)?,
            None => None,
        };
        for linked in self.linked_resource_scopes(scope)? {
            let Some(linked_id) = self.find_scope_id(linked).await? else {
                continue;
            };
            let replays_sealed_members = !collect_rows(
                self.conn
                    .query(
                        "SELECT 1 FROM secure_replayed WHERE scope=? AND sealed=1 LIMIT 1",
                        [linked_id],
                    )
                    .await?,
            )
            .await?
            .is_empty();
            let linked_based_at = self.base_path_index(linked.domain, linked_id).await?;
            let stale_cascade = match (based_at, linked_based_at) {
                (Some(own), Some(other)) if own < other => {
                    self.cascades_by_reusable_key(scope, linked)
                }
                (Some(own), Some(other)) if other < own => {
                    self.cascades_by_reusable_key(linked, scope)
                }
                _ => false,
            };
            if replays_sealed_members || stale_cascade {
                self.mark_rederive(Some(id)).await?;
                return Ok(());
            }
        }
        Ok(())
    }
    async fn base_path_index(
        &self,
        domain: rocky_core::Scope,
        id: i64,
    ) -> Result<Option<usize>, Error> {
        match self.base_seal(id).await? {
            Some(seal) => self.path_index(domain, seal),
            None => Ok(None),
        }
    }
    pub(in crate::replica) async fn trails_linked_base(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<bool, Error> {
        let own = self.base_path_index(scope.domain, id).await?;
        for linked in self.linked_resource_scopes(scope)? {
            let Some(linked_id) = self.find_scope_id(linked).await? else {
                continue;
            };
            if self.base_path_index(linked.domain, linked_id).await? > own {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(in crate::replica) fn cascade_targets_first(
        &self,
        scopes: &[(ResourceScope, i64)],
    ) -> Result<Vec<(ResourceScope, i64)>, Error> {
        let present: BTreeSet<ResourceScope> = scopes.iter().map(|(scope, _)| *scope).collect();
        let mut targets = BTreeMap::new();
        for (scope, _) in scopes {
            let cascaded: BTreeSet<ResourceScope> = self
                .linked_resource_scopes(*scope)?
                .into_iter()
                .filter(|linked| {
                    linked != scope
                        && present.contains(linked)
                        && self.cascades_by_reusable_key(*scope, *linked)
                })
                .collect();
            targets.insert(*scope, cascaded);
        }
        let mut ordered: Vec<(ResourceScope, i64)> = Vec::with_capacity(scopes.len());
        let mut placed = BTreeSet::new();
        let mut pending = scopes.to_vec();
        while !pending.is_empty() {
            let (ready, waiting): (Vec<_>, Vec<_>) = pending.into_iter().partition(|(scope, _)| {
                targets
                    .get(scope)
                    .is_none_or(|cascaded| cascaded.is_subset(&placed))
            });
            if ready.is_empty() {
                ordered.extend(waiting);
                break;
            }
            placed.extend(ready.iter().map(|(scope, _)| *scope));
            ordered.extend(ready);
            pending = waiting;
        }
        Ok(ordered)
    }
    pub(in crate::replica) async fn prune_shadowed_outcomes(
        &self,
        id: Option<i64>,
    ) -> Result<(), Error> {
        match id {
            Some(id) => self.conn.execute(
                "DELETE FROM secure_kept_outcomes AS k WHERE scope=?1 AND EXISTS(SELECT 1 FROM secure_replayed r WHERE r.hash=k.hash AND r.scope=?1 AND (r.sealed>r.verdict_unknown OR k.sealed=0))",
                [id],
            ).await?,
            None => self.conn.execute(
                "DELETE FROM secure_kept_outcomes AS k WHERE EXISTS(SELECT 1 FROM secure_replayed r WHERE r.hash=k.hash AND (r.sealed>r.verdict_unknown OR k.sealed=0))",
                (),
            ).await?,
        };
        Ok(())
    }

    pub(in crate::replica) async fn replay_from_frames(
        &self,
        time: u64,
    ) -> Result<Result<(), BrokenReference>, Error> {
        Ok(self.replay_deferring_unaligned(time).await?.map(drop))
    }

    pub(in crate::replica) async fn replay_deferring_unaligned(
        &self,
        time: u64,
    ) -> Result<Result<NotRebuilt, BrokenReference>, Error> {
        match Box::pin(self.replay_checked(time, true)).await? {
            Ok(Replayed {
                withheld,
                unaligned,
                left_out,
            }) => {
                for id in withheld.iter().chain(&unaligned) {
                    self.mark_rederive(Some(*id)).await?;
                }
                Ok(Ok(NotRebuilt {
                    unaligned,
                    left_out,
                }))
            }
            Err(broken) => Ok(Err(broken)),
        }
    }

    pub(in crate::replica) async fn replay_for_audit(
        &self,
        scope: ResourceScope,
        time: u64,
    ) -> Result<Result<(), BrokenReference>, Error> {
        match Box::pin(self.replay_checked(time, false)).await? {
            Ok(Replayed { unaligned, .. }) if !unaligned.is_empty() => {
                Err(Error::Blocked(self.unaligned_blockers(&unaligned).await?))
            }
            Ok(Replayed { left_out, .. }) => {
                super::super::blockers::refuse(self.left_out_blockers(scope, &left_out).await?)?;
                Ok(Ok(()))
            }
            Err(broken) => Ok(Err(broken)),
        }
    }

    pub(in crate::replica) async fn waiting_to_rederive(
        &self,
        domain: rocky_core::Scope,
    ) -> Result<WaitingToRederive, Error> {
        let mut waiting = WaitingToRederive::default();
        let mut marked = BTreeSet::new();
        for record in rows(&self.conn, "SELECT scope FROM secure_replayed_rederive").await? {
            let [SqlValue::Integer(id)] = record.as_slice() else {
                return Err(Error::Corrupt("rederived scope".into()));
            };
            marked.insert(*id);
        }
        let Some(typed) = self.workspace.typed.as_ref() else {
            return Ok(waiting);
        };
        let unproven = self
            .followed_scopes_with_unproven_cuts(domain, now()?)
            .await?;
        marked.extend(unproven.iter().map(|(id, _)| *id));
        let scopes = self.replay_scopes(domain).await?;
        for component in self.linked_components(&scopes).await? {
            if !component.iter().any(|(id, _)| marked.contains(id)) {
                continue;
            }
            for (id, scope) in component {
                waiting.scopes.insert(id);
                if let Some(projected) = typed.by_scope(scope) {
                    waiting.tables.insert(match typed.partitioned(projected) {
                        true => partition_rows(&projected.table.sql_name, id),
                        false => projected.table.sql_name.clone(),
                    });
                }
            }
        }
        Ok(waiting)
    }

    pub(in crate::replica) async fn unaligned_blockers(
        &self,
        unaligned: &BTreeSet<i64>,
    ) -> Result<Vec<rocky_core::Blocker>, Error> {
        self.rederiving_blockers(
            unaligned,
            Some(NO_COMMON_SEAL),
            rocky_core::ClearsBy::AnyPeer,
        )
        .await
    }

    pub(in crate::replica) async fn left_out_blockers(
        &self,
        scope: ResourceScope,
        left_out: &BTreeSet<i64>,
    ) -> Result<Vec<rocky_core::Blocker>, Error> {
        let mut left = BTreeSet::new();
        left.extend(
            self.find_scope_id(scope)
                .await?
                .filter(|id| left_out.contains(id)),
        );
        self.rederiving_blockers(
            &left,
            Some(LEFT_OUT_OF_THE_REBUILD),
            rocky_core::ClearsBy::AnyPeer,
        )
        .await
    }

    pub(in crate::replica) async fn rederiving_blockers(
        &self,
        ids: &BTreeSet<i64>,
        reason: Option<&str>,
        clears_by: rocky_core::ClearsBy,
    ) -> Result<Vec<rocky_core::Blocker>, Error> {
        let mut blockers = Vec::with_capacity(ids.len());
        for id in ids {
            let scope = self.scope_of_id(*id).await?;
            blockers.push(rocky_core::Blocker {
                scope: rocky_core::scope_label(&scope),
                kind: rocky_core::BlockerKind::Rederiving {
                    reason: reason.map(str::to_owned),
                },
                clears_by: clears_by.clone(),
                since: None,
            });
        }
        Ok(blockers)
    }

    fn replay_checked(&self, time: u64, publish_outcomes: bool) -> ReplayChecked<'_> {
        Box::pin(async move {
            self.deferring_foreign_keys_or_rollback(async || {
                let replay_checked_point = self.savepoint("replay_checked").await?;
                let result = async {
                    let lacking = match self.workspace.typed.as_ref() {
                        Some(typed) => {
                            self.tables_left_out_of_a_rebuild(typed.domain, time)
                                .await?
                        }
                        None => BTreeSet::new(),
                    };
                    let unaligned =
                        Box::pin(self.replay_unchecked(time, publish_outcomes, &lacking)).await?;
                    if !unaligned.is_empty() {
                        return Ok(Ok(Replayed {
                            withheld: Vec::new(),
                            unaligned,
                            left_out: lacking,
                        }));
                    }
                    if let Some(broken) = self.broken_reference(None).await? {
                        return Ok(Err(broken));
                    }
                    let withheld = self.withhold_all_orphans().await?;
                    if publish_outcomes && withheld.is_empty() {
                        self.snapshot_rebuilt_cuts(&lacking).await?;
                    }
                    Ok(Ok(Replayed {
                        withheld,
                        unaligned,
                        left_out: lacking,
                    }))
                }
                .await;
                match result {
                    Ok(Ok(replayed)) => {
                        self.conn.execute("RELEASE replay_checked", ()).await?;
                        Ok(Ok(replayed))
                    }
                    Ok(Err(broken)) => {
                        self.rollback_to(&replay_checked_point).await?;
                        self.conn.execute("RELEASE replay_checked", ()).await?;
                        self.clear_applied_cache();
                        Ok(Err(broken))
                    }
                    Err(error) => {
                        let _ = self.rollback_to(&replay_checked_point).await;
                        let _ = self.conn.execute("RELEASE replay_checked", ()).await;
                        self.clear_applied_cache();
                        Err(error)
                    }
                }
            })
            .await
        })
    }

    pub(in crate::replica) async fn replay_scopes(
        &self,
        domain: rocky_core::Scope,
    ) -> Result<Vec<(i64, ResourceScope)>, Error> {
        let mut scopes = Vec::new();
        for record in rows(&self.conn, "SELECT id,scope FROM secure_scope_state").await? {
            let [SqlValue::Integer(id), SqlValue::Blob(scope)] = record.as_slice() else {
                return Err(Error::Corrupt("replayed history".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            if scope.domain == domain && self.replayed_scope(scope) {
                scopes.push((*id, scope));
            }
        }
        Ok(scopes)
    }

    pub(in crate::replica) async fn alignment_cuts(
        &self,
        domain: rocky_core::Scope,
    ) -> Result<BTreeMap<ResourceScope, usize>, Error> {
        if !self.rederive_marked.load(Ordering::Relaxed)
            || self
                .workspace
                .typed
                .as_ref()
                .is_none_or(|typed| typed.domain != domain)
            || rows(&self.conn, "SELECT 1 FROM secure_replayed_rederive LIMIT 1")
                .await?
                .is_empty()
        {
            return Ok(BTreeMap::new());
        }
        self.cuts_a_rebuild_waits_for(domain).await
    }

    async fn cuts_a_rebuild_waits_for(
        &self,
        domain: rocky_core::Scope,
    ) -> Result<BTreeMap<ResourceScope, usize>, Error> {
        let stamp = self.alignment_stamp(domain)?;
        if let Some(cached) = self.cached_alignment(&stamp) {
            return Ok(cached);
        }
        let work = self.replay_work();
        let scopes = self.replay_scopes(domain).await?;
        let open = self.open_era(domain).await?;
        let path = self.path_seals(domain)?;
        let only_asking = self.savepoint("alignment").await?;
        let found = self.misaligned(&scopes, &path, (domain, open)).await;
        self.rollback_to(&only_asking).await?;
        self.conn.execute("RELEASE alignment", ()).await?;
        self.clear_applied_cache();
        let cuts = found?;
        if self.conn.is_autocommit()? {
            let after_undoing = self.alignment_stamp(domain)?;
            let cost = self.replay_work().wrapping_sub(work);
            self.remember_alignment(after_undoing, cuts.clone(), cost);
        }
        Ok(cuts)
    }

    async fn misaligned(
        &self,
        scopes: &[(i64, ResourceScope)],
        path: &[SignedSeal],
        (domain, open): (rocky_core::Scope, i64),
    ) -> Result<BTreeMap<ResourceScope, usize>, Error> {
        let mut cuts = BTreeMap::new();
        self.take_returned_writes_into_their_cuts(scopes).await?;
        for component in self.linked_components(scopes).await? {
            if component.len() < 2
                || component
                    .iter()
                    .any(|(_, scope)| self.waits_for_direct_import(*scope))
            {
                continue;
            }
            let mut bases = BTreeSet::new();
            for (id, _) in &component {
                bases.insert(self.base_path_index(domain, *id).await?);
            }
            if bases.len() < 2 {
                continue;
            }
            match self.aligned_starts(&component, path, open).await {
                Ok(Alignment::Behind { scope, cut }) => {
                    cuts.insert(scope, cut);
                }
                Ok(Alignment::Ready(_)) => {}
                Err(Error::Rejected(reason)) if reason == KEY_WAITS => {}
                Err(error) => return Err(error),
            }
        }
        Ok(cuts)
    }

    async fn replay_unchecked(
        &self,
        time: u64,
        publish_outcomes: bool,
        lacking: &BTreeSet<i64>,
    ) -> Result<BTreeSet<i64>, Error> {
        let corrupt = || Error::Corrupt("replayed history".into());
        let Some(typed) = self.workspace.typed.as_ref() else {
            return Ok(BTreeSet::new());
        };
        let domain = typed.domain;
        let mut scopes = self.replay_scopes(domain).await?;
        scopes.retain(|(id, _)| !lacking.contains(id));
        let open = self.open_era(domain).await?;
        let path = self.path_seals(domain)?;
        self.take_returned_writes_into_their_cuts(&scopes).await?;
        let mut planned = BTreeMap::new();
        let mut unaligned = BTreeSet::new();
        for component in self.linked_components(&scopes).await? {
            match self.aligned_starts(&component, &path, open).await? {
                Alignment::Ready(starts) => planned.extend(starts),
                Alignment::Behind { .. } => unaligned.extend(component.iter().map(|(id, _)| *id)),
            }
        }
        if !unaligned.is_empty() {
            return Ok(unaligned);
        }
        let mut members = Vec::new();
        let mut bounds = BTreeMap::new();
        let mut restored = Vec::new();
        let mut covered_members = BTreeMap::new();
        let mut based = BTreeMap::new();
        for (id, scope) in &scopes {
            let Planned {
                mut start,
                scanned,
                inputs,
                ..
            } = planned.remove(id).ok_or_else(corrupt)?;
            members.extend(scanned.members);
            covered_members.insert(*id, (start.floor, scanned.kept));
            based.insert(*id, std::mem::take(&mut start.based));
            if let Some((tip, rows)) = start.rows {
                restored.push((*scope, tip, rows));
            }
            bounds.insert(*id, inputs.covered);
        }
        let schema = typed.rows.schema();
        for table in leaf_first(schema.tables.iter().filter(|logical| {
            logical.class == TableClass::Replayed && typed.by_name(&logical.sql_name).is_some()
        })) {
            self.touch(&table.sql_name);
            if lacking.is_empty() {
                self.conn
                    .execute(
                        format!("DELETE FROM {}", typed::quoted(&table.sql_name)),
                        (),
                    )
                    .await?;
                continue;
            }
            for (_, scope) in &scopes {
                if let Some((name, condition, values)) = self.scope_rows(*scope)?
                    && name == table.sql_name
                {
                    self.conn
                        .execute(
                            format!("DELETE FROM {} WHERE {condition}", typed::quoted(&name)),
                            bindings(values),
                        )
                        .await?;
                }
            }
        }
        let mut taking_part = BTreeMap::new();
        for (_, _, transaction, _) in &members {
            *taking_part.entry(*transaction).or_insert(0) += 1;
        }
        let mut stated = self.sealed_without_deciding(&scopes, &taking_part).await?;
        self.state_decisions_shared_with(lacking, &mut stated)
            .await?;
        self.release_displaced_decisions().await?;
        let mut kept_pruned = false;
        for (id, _) in &scopes {
            let (floor, kept_members) = covered_members.remove(id).unwrap_or_default();
            for record in collect_rows(
                self.conn
                    .query(
                        "SELECT r.hash,a.position IS NULL AND NOT EXISTS(SELECT 1 FROM secure_operations o WHERE o.hash=r.hash),r.sealed=1 AND a.position IS NULL AND EXISTS(SELECT 1 FROM secure_applied_before b WHERE b.hash=r.hash),r.deciding_seal FROM secure_replayed r LEFT JOIN secure_applied a ON a.hash=r.hash WHERE (r.sealed=0 OR a.position IS NULL OR a.position>?) AND r.scope=?",
                        [floor, *id],
                    )
                    .await?,
            )
            .await?
            {
                let [
                    SqlValue::Blob(bytes),
                    SqlValue::Integer(pruned),
                    SqlValue::Integer(returns),
                    deciding_seal,
                ] = record.as_slice()
                else {
                    return Err(corrupt());
                };
                if *returns != 0 && self.decision_stands(deciding_seal)? {
                    continue;
                }
                let hash = super::super::checkpoint::hash_of(bytes)?;
                if !kept_members.contains(&hash) {
                    if *pruned != 0 {
                        self.keep_outcomes_where("hash=?1", vec![SqlValue::Blob(bytes.clone())])
                            .await?;
                        kept_pruned = true;
                    }
                    self.conn
                        .execute(
                            "DELETE FROM secure_replayed WHERE hash=?",
                            [bytes.clone()],
                        )
                        .await?;
                }
            }
        }
        if kept_pruned {
            self.prune_kept_outcomes(KEPT_OUTCOMES).await?;
        }
        for (id, _) in &scopes {
            self.reset_replay_ledger(*id, based.get(id).map_or(&[][..], Vec::as_slice))
                .await?;
        }
        let ranks = leaf_first_ranks(schema);
        restored.sort_by_key(|(scope, _, _)| {
            std::cmp::Reverse(
                typed
                    .by_scope(*scope)
                    .and_then(|projected| ranks.get(&projected.table.sql_name.to_ascii_lowercase()))
                    .copied()
                    .unwrap_or(usize::MAX),
            )
        });
        for (scope, source, rows) in &restored {
            self.insert_images(*scope, *source, rows).await?;
        }
        for (id, _) in &scopes {
            self.remember_cleared_table(*id).await?;
        }
        members.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
        let mut redo: Vec<Redo> = Vec::new();
        for (order, _, transaction, member) in members {
            match redo.iter_mut().find(|redo| redo.transaction == transaction) {
                Some(redo) => redo.members.push(member),
                None => redo.push(Redo {
                    transaction,
                    members: vec![member],
                    order,
                }),
            }
        }
        let rules = Rules {
            returning: None,
            stated: Some(&stated),
            seal_decides_before_era: i64::MIN,
            publishes: publish_outcomes,
            arriving: &[],
        };
        self.redo_under(redo, time, rules).await?;
        for (id, scope) in &scopes {
            self.reseed_ledger(*scope, *id).await?;
        }
        for (id, cuts) in bounds {
            let mut after = 0;
            for cut in cuts {
                if cut.position > after {
                    self.seal_replayed(id, after, cut.position, cut.seal)
                        .await?;
                    after = cut.position;
                }
            }
            if after > 0 {
                self.prune_shadowed_outcomes(Some(id)).await?;
            }
        }
        Ok(BTreeSet::new())
    }

    async fn sealed_without_deciding(
        &self,
        scopes: &[(i64, ResourceScope)],
        taking_part: &BTreeMap<Commitment, i64>,
    ) -> Result<StatedOutcomes, Error> {
        let mut stated = StatedOutcomes::new();
        let mut partly = BTreeSet::new();
        for (id, scope) in scopes {
            let mut holds_every_linked_table = false;
            if let Some(linked) = self.linked_tables_held(*scope)? {
                holds_every_linked_table = true;
                for scope in linked {
                    holds_every_linked_table &= self.holds_rows(scope).await?;
                }
            }
            for row in collect_rows(
                self.conn
                    .query(
                        "SELECT txn,dropped,violated,deciding_seal,sealed AND NOT verdict_unknown,members FROM secure_replayed WHERE scope=?1 AND (members>1 OR (?2=0 AND sealed=1))",
                        [*id, i64::from(holds_every_linked_table)],
                    )
                    .await?,
            )
            .await?
            {
                let Some((SqlValue::Integer(members), decision)) = row.split_last() else {
                    return Err(Error::Corrupt("sealed outcome".into()));
                };
                let recorded = self.recorded_decision(decision)?;
                let Some(taking_part) = taking_part.get(&recorded.transaction) else {
                    continue;
                };
                let whole = taking_part >= members;
                if whole && holds_every_linked_table {
                    continue;
                }
                if recorded.stands {
                    stated.insert(recorded.transaction, recorded.dropped);
                } else if !whole {
                    partly.insert(recorded.transaction);
                }
            }
        }
        partly.retain(|transaction| !stated.contains_key(transaction));
        if !partly.is_empty() {
            for row in rows(
                &self.conn,
                "SELECT txn,dropped,violated,deciding_seal,sealed FROM secure_kept_outcomes WHERE sealed=1 AND deciding_seal IS NOT NULL",
            )
            .await?
            {
                let kept = self.recorded_decision(&row)?;
                if kept.stands && partly.contains(&kept.transaction) {
                    stated.insert(kept.transaction, kept.dropped);
                }
            }
        }
        Ok(stated)
    }

    async fn state_decisions_shared_with(
        &self,
        lacking: &BTreeSet<i64>,
        stated: &mut StatedOutcomes,
    ) -> Result<(), Error> {
        for id in lacking {
            for row in rows(
                &self.conn,
                &format!("SELECT DISTINCT m.txn,m.dropped,m.violated,m.deciding_seal,m.sealed AND NOT m.verdict_unknown FROM secure_replayed r JOIN secure_replayed m ON m.txn=r.txn WHERE r.scope={id} AND r.members>1"),
            )
            .await?
            {
                let recorded = self.recorded_decision(&row)?;
                if recorded.stands {
                    stated.insert(recorded.transaction, recorded.dropped);
                } else if recorded.dropped.is_some() {
                    stated
                        .entry(recorded.transaction)
                        .or_insert(recorded.dropped);
                }
            }
        }
        Ok(())
    }

    fn recorded_decision(&self, row: &[SqlValue]) -> Result<RecordedDecision, Error> {
        let corrupt = || Error::Corrupt("sealed outcome".into());
        let [
            SqlValue::Blob(transaction),
            reason,
            violated,
            deciding_seal,
            SqlValue::Integer(sealed),
        ] = row
        else {
            return Err(corrupt());
        };
        Ok(RecordedDecision {
            transaction: super::super::checkpoint::row_of(transaction)?,
            dropped: match reason {
                SqlValue::Null => None,
                SqlValue::Text(reason) => Some(Dropped {
                    reason: reason_named(reason)?,
                    violated: match violated {
                        SqlValue::Text(violated) => Some(violated.clone()),
                        _ => None,
                    },
                }),
                _ => return Err(corrupt()),
            },
            stands: *sealed != 0 && self.decision_stands(deciding_seal)?,
        })
    }

    async fn linked_components(
        &self,
        scopes: &[(i64, ResourceScope)],
    ) -> Result<Vec<Vec<(i64, ResourceScope)>>, Error> {
        let replayed: BTreeMap<i64, ResourceScope> = scopes.iter().copied().collect();
        let mut seen = BTreeSet::new();
        let mut components = Vec::new();
        for (id, scope) in scopes {
            if !seen.insert(*id) {
                continue;
            }
            let mut component = Vec::new();
            let mut work = vec![(*id, *scope)];
            while let Some((id, scope)) = work.pop() {
                component.push((id, scope));
                for linked in self.linked_scopes_of(scope).await? {
                    if let Some(scope) = replayed.get(&linked)
                        && seen.insert(linked)
                    {
                        work.push((linked, *scope));
                    }
                }
            }
            components.push(component);
        }
        Ok(components)
    }

    async fn aligned_starts(
        &self,
        component: &[(i64, ResourceScope)],
        path: &[SignedSeal],
        open: i64,
    ) -> Result<Alignment, Error> {
        let corrupt = || Error::Corrupt("replayed history".into());
        let mut plans = BTreeMap::new();
        for (id, scope) in component {
            let covered = self.seal_bounds(*id).await?;
            let recorded: BTreeSet<Hash> = collect_rows(
                self.conn
                    .query("SELECT hash FROM secure_replayed WHERE scope=?", [*id])
                    .await?,
            )
            .await?
            .iter()
            .map(|record| match record.as_slice() {
                [SqlValue::Blob(hash)] => super::super::checkpoint::hash_of(hash),
                _ => Err(corrupt()),
            })
            .collect::<Result<_, _>>()?;
            self.alignment_rows
                .fetch_add(recorded.len() as u64, Ordering::Relaxed);
            let inputs = ScanInputs {
                scope: *scope,
                covered,
                recorded,
            };
            let (start, scanned) = self
                .usable_start(*id, &inputs, path, path.len(), open)
                .await?;
            plans.insert(
                *id,
                Planned {
                    newest: start.end,
                    start,
                    scanned,
                    inputs,
                },
            );
        }
        let mut pinned = BTreeSet::new();
        loop {
            let movable: Vec<&Planned> = plans
                .iter()
                .filter(|(id, _)| !pinned.contains(*id))
                .map(|(_, plan)| plan)
                .collect();
            let cut = self.common_cut(&movable, path).await?;
            let ahead: Vec<i64> = plans
                .iter()
                .filter(|(id, plan)| plan.start.end > cut && !pinned.contains(*id))
                .map(|(id, _)| *id)
                .collect();
            if ahead.is_empty() {
                break;
            }
            for id in ahead {
                let plan = plans.get_mut(&id).ok_or_else(corrupt)?;
                if let Some(((base, _), _)) = self.path_base(id).await?
                    && cut <= base
                    && plan.newest > base
                {
                    pinned.insert(id);
                    continue;
                }
                let (start, scanned) = self.usable_start(id, &plan.inputs, path, cut, open).await?;
                plan.start = start;
                plan.scanned = scanned;
            }
        }
        for id in &pinned {
            let ahead = plans.get(id).ok_or_else(corrupt)?;
            let base = ahead.start.end;
            let seal = base
                .checked_sub(1)
                .and_then(|index| path.get(index))
                .ok_or_else(corrupt)?;
            for behind in plans.values().filter(|plan| plan.start.end < base) {
                let stale_cascade = !behind.start.empty()
                    && self.cascades_by_reusable_key(behind.inputs.scope, ahead.inputs.scope);
                if stale_cascade || self.covers_any(behind, seal).await? {
                    return Ok(Alignment::Behind {
                        scope: behind.inputs.scope,
                        cut: base - 1,
                    });
                }
            }
        }
        Ok(Alignment::Ready(plans))
    }

    fn cascades_by_reusable_key(&self, child: ResourceScope, parent: ResourceScope) -> bool {
        let Some(typed) = self.workspace.typed.as_ref() else {
            return false;
        };
        let schema = typed.rows.schema();
        let table = |scope| {
            typed
                .by_scope(scope)
                .and_then(|projected| schema.table(&projected.table.sql_name))
        };
        let (Some(child), Some(parent)) = (table(child), table(parent)) else {
            return false;
        };
        child.foreign_keys.iter().any(|key| {
            key.table.eq_ignore_ascii_case(&parent.sql_name)
                && key.acts_on_delete()
                && !(parent.generated_id()
                    && key
                        .references
                        .iter()
                        .any(|column| column.eq_ignore_ascii_case(rocky_core::GENERATED_ID)))
        })
    }

    async fn common_cut(&self, plans: &[&Planned], path: &[SignedSeal]) -> Result<usize, Error> {
        let mut cut = match plans
            .iter()
            .filter(|plan| !plan.start.empty())
            .map(|plan| plan.start.end)
            .min()
        {
            Some(cut) => cut,
            None => plans
                .iter()
                .map(|plan| plan.start.end)
                .max()
                .unwrap_or_default(),
        };
        loop {
            let Some(seal) = cut.checked_sub(1).and_then(|index| path.get(index)) else {
                return Ok(cut);
            };
            let mut lowered = cut;
            for plan in plans.iter().filter(|plan| plan.start.end < cut) {
                if self.covers_any(plan, seal).await? {
                    lowered = lowered.min(plan.start.end);
                }
            }
            if lowered == cut {
                return Ok(cut);
            }
            cut = lowered;
        }
    }

    async fn covers_any(&self, plan: &Planned, seal: &SignedSeal) -> Result<bool, Error> {
        let corrupt = || Error::Corrupt("replayed history".into());
        let seal_id = seal.id().map_err(credential)?;
        let cut = plan.inputs.covered.iter().find(|cut| cut.seal == seal_id);
        for ((era, _), _, _, RedoMember { hash, .. }) in &plan.scanned.members {
            if cut.is_some_and(|cut| *era >= cut.depth) {
                continue;
            }
            let frame = self
                .frame(*hash)
                .await?
                .ok_or_else(|| Error::Corrupt("replayed history is pruned".into()))?;
            let operation = frame.operation()?;
            let extension = &operation.header.extensions;
            let author = extension
                .author(&operation.header.public_key)
                .ok_or_else(corrupt)?;
            if Self::covers_exact(
                self.graph_for(extension.scope.domain)?,
                extension.tip,
                author,
                extension.author_sequence,
                seal,
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn usable_start(
        &self,
        id: i64,
        inputs: &ScanInputs,
        path: &[SignedSeal],
        end: usize,
        open: i64,
    ) -> Result<(Start, ScannedMembers), Error> {
        let mut start = self.start_before(id, path, end).await?;
        loop {
            self.alignment_rows.fetch_add(
                start.rows.as_ref().map_or(0, |(_, rows)| rows.len() as u64),
                Ordering::Relaxed,
            );
            let serves = match &start.rows {
                Some((tip, rows)) => self.images_serve(inputs.scope, *tip, rows)?,
                None => true,
            };
            if serves && let Some(scanned) = self.scan_members(id, &start, inputs, open).await? {
                return Ok((start, scanned));
            }
            start = self.older_start(id, path, &start).await?;
        }
    }

    async fn older_start(
        &self,
        id: i64,
        path: &[SignedSeal],
        start: &Start,
    ) -> Result<Start, Error> {
        if start.base {
            return Ok(Start::default());
        }
        match (&start.seal, start.end.checked_sub(1)) {
            (Some(_), Some(end)) => self.start_before(id, path, end).await,
            _ => Err(Error::Corrupt(
                "a replayed scope's covered members are missing".into(),
            )),
        }
    }
    async fn path_base(&self, id: i64) -> Result<Option<((usize, i64), SignedCheckpoint)>, Error> {
        let Some(record) = self.checkpoint_record(id, true).await? else {
            return Ok(None);
        };
        let Some(signed) = record.signed else {
            return Ok(None);
        };
        let Some(seal) = signed.statement.seal else {
            return Ok(None);
        };
        #[cfg(test)]
        self.alignment_visits.fetch_add(1, Ordering::Relaxed);
        Ok(self
            .path_index(signed.statement.scope.domain, seal)?
            .map(|index| ((index, record.position), signed)))
    }
    async fn remember_cleared_table(&self, id: i64) -> Result<(), Error> {
        self.conn
            .execute("DELETE FROM secure_cleared_tables WHERE scope=?", [id])
            .await?;
        let record = self.checkpoint_record(id, true).await?;
        let Some(signed) = record.and_then(|record| record.signed) else {
            return Ok(());
        };
        let statement = signed.statement;
        if let Some(seal) = statement.seal
            && !statement.frontier.is_empty()
            && self.path_index(statement.scope.domain, seal)?.is_none()
        {
            self.conn
                .execute("INSERT INTO secure_cleared_tables VALUES(?)", [id])
                .await?;
        }
        Ok(())
    }
    pub(in crate::replica) async fn table_was_cleared(
        &self,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        let Some(id) = self.find_scope_id(scope).await? else {
            return Ok(false);
        };
        let marked = self
            .conn
            .query("SELECT 1 FROM secure_cleared_tables WHERE scope=?", [id])
            .await?
            .next()
            .await?;
        Ok(marked.is_some())
    }
    async fn start_before(&self, id: i64, path: &[SignedSeal], end: usize) -> Result<Start, Error> {
        let base = self
            .path_base(id)
            .await?
            .filter(|((index, _), _)| *index < end);
        let floor = base.as_ref().map_or(0, |((_, position), _)| *position);
        let based = base
            .as_ref()
            .map(|(_, signed)| signed.statement.identities.clone())
            .unwrap_or_default();
        for index in (0..end).rev() {
            if base.as_ref().is_some_and(|((at, _), _)| *at >= index) {
                break;
            }
            #[cfg(test)]
            self.alignment_visits.fetch_add(1, Ordering::Relaxed);
            let seal = &path[index];
            let seal_id = seal.id().map_err(credential)?;
            if let Some(rows) = self.seal_rows(id, seal_id).await? {
                return Ok(Start {
                    end: index + 1,
                    floor,
                    seal: Some((seal_id, seal.clone())),
                    rows: Some((seal.statement.tip, rows)),
                    based,
                    base: false,
                });
            }
        }
        Ok(match base {
            Some(((index, _), signed)) => Start {
                end: index + 1,
                floor,
                seal: None,
                rows: Some((
                    signed.statement.tip,
                    self.stored_images("secure_replayed_base", id, None).await?,
                )),
                based,
                base: true,
            },
            None => Start::default(),
        })
    }
    pub(in crate::replica) async fn reset_replay_ledger(
        &self,
        id: i64,
        based: &[checkpoint::CoveredMark],
    ) -> Result<(), Error> {
        let scope: ResourceScope = match rows(
            &self.conn,
            &format!("SELECT scope FROM secure_scope_state WHERE id={id}"),
        )
        .await?
        .first()
        .map(Vec::as_slice)
        {
            Some([SqlValue::Blob(scope)]) => decode(scope)?,
            _ => return Err(Error::Corrupt("replayed births".into())),
        };
        let mut ledger = identity::IdentityLedger::based(based)?;
        for mark in self.applied_births(scope, id).await? {
            ledger.merge(mark)?;
        }
        self.replace_ledger(scope, ledger).await
    }
    async fn scan_members(
        &self,
        id: i64,
        start: &Start,
        inputs: &ScanInputs,
        open: i64,
    ) -> Result<Option<ScannedMembers>, Error> {
        let corrupt = || Error::Corrupt("replayed history".into());
        let snapshot = start
            .seal
            .as_ref()
            .map(|(seal_id, seal)| (seal, inputs.covered.iter().find(|cut| cut.seal == *seal_id)));
        let mut members = Vec::new();
        let mut kept = BTreeSet::new();
        let applied = collect_rows(
            self.conn
                .query(
                    "SELECT position,hash FROM secure_applied WHERE scope=? AND position>? ORDER BY position",
                    [id, start.floor],
                )
                .await?,
        )
        .await?;
        self.alignment_rows
            .fetch_add(applied.len() as u64, Ordering::Relaxed);
        for record in applied {
            let [SqlValue::Integer(position), SqlValue::Blob(hash)] = record.as_slice() else {
                return Err(corrupt());
            };
            let hash = super::super::checkpoint::hash_of(hash)?;
            let frame = self
                .frame(hash)
                .await?
                .ok_or_else(|| Error::Corrupt("replayed history is pruned".into()))?;
            let operation = frame.operation()?;
            if !self.visible_in_workspace(&operation)? {
                continue;
            }
            let extension = &operation.header.extensions;
            if self
                .opening_key(extension.scope, extension.generation)
                .is_none()
            {
                return Err(Error::Rejected(KEY_WAITS.into()));
            }
            let payload = self.row_payload(&frame)?;
            let (Some(_), Some(membership)) = (payload.intent(), payload.membership()) else {
                continue;
            };
            if let Some((seal, cut)) = snapshot
                && cut.is_none_or(|cut| *position <= cut.position)
                && Self::covers_exact(
                    self.graph_for(extension.scope.domain)?,
                    extension.tip,
                    extension
                        .author(&operation.header.public_key)
                        .ok_or_else(corrupt)?,
                    extension.author_sequence,
                    seal,
                )?
            {
                if !inputs.recorded.contains(&hash) {
                    return Ok(None);
                }
                kept.insert(hash);
                continue;
            }
            let cut = inputs
                .covered
                .partition_point(|cut| cut.position < *position);
            let era = inputs.covered.get(cut).map_or(open, |cut| cut.depth - 1);
            members.push((
                (era, stamp(&operation.header)),
                id,
                membership.transaction,
                RedoMember {
                    hash,
                    member: membership.index,
                    admitted: true,
                },
            ));
        }
        Ok(Some(ScannedMembers { members, kept }))
    }
}

type Member = (Order, i64, Commitment, RedoMember);

struct ScannedMembers {
    members: Vec<Member>,
    kept: BTreeSet<Hash>,
}

type Images = Vec<(Commitment, Vec<u8>)>;

struct ScanInputs {
    scope: ResourceScope,
    covered: Vec<super::super::compaction::SealCut>,
    recorded: BTreeSet<Hash>,
}

enum Alignment {
    Ready(BTreeMap<i64, Planned>),
    Behind { scope: ResourceScope, cut: usize },
}

struct Planned {
    newest: usize,
    start: Start,
    scanned: ScannedMembers,
    inputs: ScanInputs,
}

impl Start {
    fn empty(&self) -> bool {
        self.rows.as_ref().is_none_or(|(_, rows)| rows.is_empty())
    }
}

#[derive(Default)]
struct Start {
    end: usize,
    floor: i64,
    seal: Option<(Commitment, SignedSeal)>,
    rows: Option<(TipId, Images)>,
    based: Vec<checkpoint::CoveredMark>,
    base: bool,
}
