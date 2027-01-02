use super::super::blockers::AlignmentStamp;
use super::constraints::RowsOfARule;
use super::*;

const WAITS_FOR_A_KEY: &str = "a rule waits for the key of ";
const NOT_HELD: &str = "a rule reads tables that are not held here: ";
pub(super) const WAITING: &str =
    "sealed=0 AND dropped IS NULL AND violated LIKE 'a rule waits for the key of %'";
const NOTES_OF_A_TRANSACTION: &str = "SELECT scope,violated FROM secure_replayed WHERE txn=? AND sealed=0 AND dropped IS NULL AND violated IS NOT NULL";
pub(crate) const SCOPES_WITH_NOTES: &str = "SELECT DISTINCT +scope,violated FROM secure_replayed WHERE sealed=0 AND dropped IS NULL AND violated IS NOT NULL";
pub(crate) const CLEAR_OUTDATED_NOTES: &str = "UPDATE secure_replayed SET violated=NULL WHERE +scope=?1 AND sealed=0 AND dropped IS NULL AND violated IS NOT NULL AND violated IS NOT ?2";

pub(in crate::replica) type SkippedRules = Vec<(ResourceScope, String)>;

struct HeldTables {
    authority: u64,
    role_and_subscription_writes: [u64; 2],
    projection: Option<Arc<typed::Typed>>,
}

impl HeldTables {
    fn are_those_of(&self, other: &Self) -> bool {
        self.authority == other.authority
            && self.role_and_subscription_writes == other.role_and_subscription_writes
            && match (&self.projection, &other.projection) {
                (Some(own), Some(other)) => Arc::ptr_eq(own, other),
                (None, None) => true,
                _ => false,
            }
    }
}

struct Rechecked {
    held: HeldTables,
    undecided_at: Option<AlignmentStamp>,
}

#[derive(Default)]
pub(in crate::replica) struct UncheckedRules {
    may_be_noted_in: std::sync::Mutex<Option<BTreeSet<i64>>>,
    rechecked_with: std::sync::Mutex<Option<Rechecked>>,
    #[cfg(test)]
    pub(crate) never_rechecked: AtomicBool,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) rechecks: AtomicU64,
}

impl UncheckedRules {
    fn scopes(&self) -> std::sync::MutexGuard<'_, Option<BTreeSet<i64>>> {
        self.may_be_noted_in
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn rechecked_with(&self) -> std::sync::MutexGuard<'_, Option<Rechecked>> {
        self.rechecked_with
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub(in crate::replica) fn wait_for_a_rebuild(&self) -> bool {
        self.rechecked_with()
            .as_ref()
            .is_some_and(|before| before.undecided_at.is_some())
    }
    fn surely_none(&self) -> bool {
        self.scopes().as_ref().is_some_and(BTreeSet::is_empty)
    }
}

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) async fn skipped_rules_of(
        &self,
        scopes: impl IntoIterator<Item = ResourceScope>,
    ) -> Result<SkippedRules, Error> {
        let mut skipped = Vec::new();
        for scope in scopes {
            if let Some(note) = self.tables_missing_for_a_rule(scope).await? {
                skipped.push((scope, note));
            }
        }
        Ok(skipped)
    }

    pub(in crate::replica) async fn note_skipped_rule(
        &self,
        frame: &EncryptedFrame,
        skipped: &SkippedRules,
    ) -> Result<(), Error> {
        let scope = frame.scope()?;
        let Some((_, note)) = skipped.iter().find(|(noted, _)| *noted == scope) else {
            return Ok(());
        };
        let id = self.scope_id(scope).await?;
        self.conn
            .execute(
                "UPDATE secure_replayed SET violated=? WHERE hash=? AND sealed=0 AND dropped IS NULL",
                bindings(vec![
                    SqlValue::Text(note.clone()),
                    SqlValue::Blob(frame.id()?.as_bytes().to_vec()),
                ]),
            )
            .await?;
        if let Some(scopes) = self.unchecked_rules.scopes().as_mut() {
            scopes.insert(id);
        }
        let judged_when_staged = self.publishing;
        if judged_when_staged {
            *self.unchecked_rules.rechecked_with() = None;
        }
        Ok(())
    }

    pub(super) async fn were_judged_with_the_tables_held_now(
        &self,
        id: i64,
        notes: &BTreeSet<String>,
    ) -> Result<bool, Error> {
        let missing = match self.stored_scope(id).await? {
            Some(scope) => self.tables_missing_for_a_rule(scope).await?,
            None => None,
        };
        Ok(missing.is_some_and(|missing| {
            !missing.starts_with(WAITS_FOR_A_KEY) && notes.iter().all(|note| *note == missing)
        }))
    }

    pub(super) async fn has_a_rule_to_check_again(
        &self,
        transaction: Commitment,
    ) -> Result<bool, Error> {
        if self.unchecked_rules.surely_none() {
            return Ok(false);
        }
        for row in collect_rows(
            self.conn
                .query(NOTES_OF_A_TRANSACTION, [transaction.to_vec()])
                .await?,
        )
        .await?
        {
            let [SqlValue::Integer(id), SqlValue::Text(note)] = row.as_slice() else {
                return Err(Error::Corrupt("note of a skipped rule".into()));
            };
            let notes = BTreeSet::from([note.clone()]);
            if !self
                .were_judged_with_the_tables_held_now(*id, &notes)
                .await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(in crate::replica) async fn recheck_skipped_rules(
        &mut self,
        domain: rocky_core::Scope,
    ) -> Result<(), Error> {
        #[cfg(test)]
        if self.unchecked_rules.never_rechecked.load(Ordering::Relaxed) {
            return Ok(());
        }
        if self.workspace.typed.is_none() || self.scopes_with_unchecked_rules().await?.is_empty() {
            return Ok(());
        }
        let held = self.tables_held_now();
        if self.nothing_changed_since_the_recheck(&held, domain)? {
            return Ok(());
        }
        #[cfg(any(test, feature = "test-support"))]
        self.unchecked_rules
            .rechecks
            .fetch_add(1, Ordering::Relaxed);
        let (mut noted, mut outdated) = (BTreeSet::new(), BTreeMap::new());
        for (id, notes) in self.notes_by_scope().await? {
            let scope = self.stored_scope(id).await?;
            let missing = match scope {
                Some(scope) => self.tables_missing_for_a_rule(scope).await?,
                None => None,
            };
            if missing.is_some() {
                noted.insert(id);
            }
            if notes.iter().any(|note| Some(note) != missing.as_ref()) {
                outdated.insert(id, (scope, missing));
            }
        }
        if !outdated.is_empty() {
            let asked = outdated.iter().map(|(id, (scope, _))| (*id, *scope));
            let Some(judged) = self.judged_by_a_rebuild_now(domain, asked).await? else {
                return Ok(());
            };
            transaction!(self, |inner| {
                for (id, (_, missing)) in outdated.iter().filter(|(id, _)| judged.contains(id)) {
                    inner
                        .conn
                        .execute(
                            CLEAR_OUTDATED_NOTES,
                            bindings(vec![
                                SqlValue::Integer(*id),
                                missing.clone().map_or(SqlValue::Null, SqlValue::Text),
                            ]),
                        )
                        .await?;
                    inner.mark_rederive(Some(*id)).await?;
                }
                Ok(())
            })?;
            outdated.retain(|id, _| !judged.contains(id));
        }
        noted.extend(outdated.keys());
        *self.unchecked_rules.scopes() = Some(noted);
        *self.unchecked_rules.rechecked_with() = Some(Rechecked {
            held,
            undecided_at: match outdated.is_empty() {
                true => None,
                false => Some(self.alignment_stamp(domain)?),
            },
        });
        Ok(())
    }

    fn nothing_changed_since_the_recheck(
        &self,
        held: &HeldTables,
        domain: rocky_core::Scope,
    ) -> Result<bool, Error> {
        if !self.unchecked_rules.wait_for_a_rebuild() {
            let before = self.unchecked_rules.rechecked_with();
            return Ok(before
                .as_ref()
                .is_some_and(|before| before.held.are_those_of(held)));
        }
        if self.postponed_repeat()?.is_some() {
            return Ok(false);
        }
        let stamp = self.alignment_stamp(domain)?;
        let before = self.unchecked_rules.rechecked_with();
        Ok(before.as_ref().is_some_and(|before| {
            before.held.are_those_of(held) && before.undecided_at.as_ref() == Some(&stamp)
        }))
    }

    fn tables_held_now(&self) -> HeldTables {
        HeldTables {
            authority: self.authority,
            role_and_subscription_writes: self.metadata.role_and_subscription_writes(),
            projection: self.workspace.typed.clone(),
        }
    }

    async fn scopes_with_unchecked_rules(&self) -> Result<BTreeSet<i64>, Error> {
        let known = self.unchecked_rules.scopes().clone();
        if let Some(known) = known {
            return Ok(known);
        }
        let found: BTreeSet<_> = self.notes_by_scope().await?.into_keys().collect();
        *self.unchecked_rules.scopes() = Some(found.clone());
        Ok(found)
    }

    async fn notes_by_scope(&self) -> Result<BTreeMap<i64, BTreeSet<String>>, Error> {
        let mut notes = BTreeMap::<_, BTreeSet<_>>::new();
        for row in rows(&self.conn, SCOPES_WITH_NOTES).await? {
            let [SqlValue::Integer(id), SqlValue::Text(note)] = row.as_slice() else {
                return Err(Error::Corrupt("note of a skipped rule".into()));
            };
            notes.entry(*id).or_default().insert(note.clone());
        }
        Ok(notes)
    }

    async fn stored_scope(&self, id: i64) -> Result<Option<ResourceScope>, Error> {
        let stored = collect_rows(
            self.conn
                .query("SELECT scope FROM secure_scope_state WHERE id=?", [id])
                .await?,
        )
        .await?;
        match stored.first().map(Vec::as_slice) {
            Some([SqlValue::Blob(scope)]) => Ok(Some(decode(scope)?)),
            _ => Ok(None),
        }
    }

    async fn tables_missing_for_a_rule(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<String>, Error> {
        let Some(typed) = self.workspace.typed.as_ref() else {
            return Ok(None);
        };
        let schema = typed.rows.schema();
        let Some((logical, linked)) = typed
            .by_scope(scope)
            .and_then(|projected| schema.table(&projected.table.sql_name))
            .and_then(|logical| Some((logical, typed.linked_tables(&logical.sql_name)?)))
        else {
            return Ok(None);
        };
        let partition = match self.partitions.get(&scope) {
            Some(tuple) => super::super::partition::partition_values(schema, logical, tuple)?,
            None => Vec::new(),
        };
        let mut reason = None;
        for assertion in &schema.assertions {
            if !linked.iter().any(|name| assertion.reads_table(name)) {
                continue;
            }
            match self.rows_of_a_rule(assertion.tables(), &partition).await? {
                RowsOfARule::Held => {}
                RowsOfARule::WaitForAKey => reason = Some(WAITS_FOR_A_KEY),
                RowsOfARule::NotHeld => reason = reason.or(Some(NOT_HELD)),
            }
        }
        let Some(reason) = reason else {
            return Ok(None);
        };
        let mut missing = Vec::new();
        for name in linked {
            match self.rows_of_a_table(name, &partition).await? {
                RowsOfARule::Held => {}
                RowsOfARule::WaitForAKey => missing.push(format!("{name} (no key)")),
                RowsOfARule::NotHeld => missing.push(name.clone()),
            }
        }
        Ok(Some(format!("{reason}{}", missing.join(", "))))
    }
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    #[cfg(all(test, not(target_family = "wasm")))]
    pub(crate) async fn never_recheck_rules_for_test(&self) {
        let inner = self.inner.lock(Class::Background).await;
        inner
            .unchecked_rules
            .never_rechecked
            .store(true, Ordering::Relaxed);
    }
    #[cfg(all(test, not(target_family = "wasm")))]
    pub(crate) async fn only_mark_unchecked_rules_for_test(&self) {
        let mut inner = self.inner.lock(Class::Background).await;
        inner
            .unchecked_rules
            .never_rechecked
            .store(false, Ordering::Relaxed);
        let domain = inner.workspace.typed.as_ref().unwrap().domain;
        inner.recheck_skipped_rules(domain).await.unwrap();
    }
    pub(crate) async fn another_write_was_checked_for_test(&self) {
        let inner = self.inner.lock(Class::Background).await;
        *inner.unchecked_rules.rechecked_with() = Some(Rechecked {
            held: inner.tables_held_now(),
            undecided_at: None,
        });
    }
    #[cfg(all(test, not(target_family = "wasm")))]
    pub(crate) async fn change_rules_in_place_for_test(
        &self,
        schema: rocky_core::LogicalSchema,
        domain: rocky_core::Scope,
        readers: BTreeMap<String, Commitment>,
    ) {
        let mut inner = self.inner.lock(Class::Background).await;
        let in_place = inner.switch_in_place(schema, domain, &readers).await;
        assert!(in_place.unwrap());
    }
    pub(crate) async fn note_for_test(&self, transaction: Commitment, note: &str) {
        let inner = self.inner.lock(Class::Background).await;
        let noted = "UPDATE secure_replayed SET violated=? WHERE txn=?";
        let values = vec![
            SqlValue::Text(note.into()),
            SqlValue::Blob(transaction.to_vec()),
        ];
        let changed = inner.conn.execute(noted, bindings(values)).await.unwrap();
        assert!(changed > 0);
        *inner.unchecked_rules.scopes() = None;
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn rechecks_of_skipped_rules(&self) -> u64 {
        let inner = self.inner.lock(Class::Background).await;
        inner.unchecked_rules.rechecks.load(Ordering::Relaxed)
    }
}
