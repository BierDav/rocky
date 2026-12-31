use super::constraints::RowsOfARule;
use super::*;

const WAITS_FOR_A_KEY: &str = "a rule waits for the key of a linked table";
pub(super) const UNCHECKED: &str = "sealed=0 AND dropped IS NULL AND violated IS NOT NULL";

#[derive(Default)]
pub(in crate::replica) struct UncheckedRules {
    may_be_noted_in: std::sync::Mutex<Option<BTreeSet<i64>>>,
    #[cfg(test)]
    pub(crate) never_rechecked: AtomicBool,
}

impl UncheckedRules {
    fn scopes(&self) -> std::sync::MutexGuard<'_, Option<BTreeSet<i64>>> {
        self.may_be_noted_in
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn surely_none(&self) -> bool {
        self.scopes().as_ref().is_some_and(BTreeSet::is_empty)
    }
}

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) async fn note_unchecked_rule(
        &self,
        frame: &EncryptedFrame,
    ) -> Result<(), Error> {
        let scope = frame.scope()?;
        let judged_when_staged = self.publishing;
        if !judged_when_staged && !self.a_rule_waits_for_a_key(scope).await? {
            return Ok(());
        }
        let id = self.scope_id(scope).await?;
        self.conn
            .execute(
                "UPDATE secure_replayed SET violated=? WHERE hash=? AND sealed=0 AND dropped IS NULL",
                bindings(vec![
                    SqlValue::Text(WAITS_FOR_A_KEY.into()),
                    SqlValue::Blob(frame.id()?.as_bytes().to_vec()),
                ]),
            )
            .await?;
        if let Some(scopes) = self.unchecked_rules.scopes().as_mut() {
            scopes.insert(id);
        }
        Ok(())
    }

    pub(super) async fn has_an_unchecked_rule(
        &self,
        transaction: Commitment,
    ) -> Result<bool, Error> {
        if self.unchecked_rules.surely_none() {
            return Ok(false);
        }
        Ok(!collect_rows(
            self.conn
                .query(
                    format!("SELECT 1 FROM secure_replayed WHERE txn=? AND {UNCHECKED} LIMIT 1"),
                    [transaction.to_vec()],
                )
                .await?,
        )
        .await?
        .is_empty())
    }

    pub(in crate::replica) async fn recheck_rules_with_every_key(&mut self) -> Result<(), Error> {
        #[cfg(test)]
        if self.unchecked_rules.never_rechecked.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut ready = BTreeSet::new();
        for id in self.scopes_with_unchecked_rules().await? {
            let waits = match self.stored_scope(id).await? {
                Some(scope) => self.a_rule_waits_for_a_key(scope).await?,
                None => false,
            };
            if !waits {
                ready.insert(id);
            }
        }
        if ready.is_empty() {
            return Ok(());
        }
        transaction!(self, |inner| {
            for id in &ready {
                let noted = inner
                    .conn
                    .execute(
                        format!(
                            "UPDATE secure_replayed SET violated=NULL WHERE scope=? AND {UNCHECKED}"
                        ),
                        [*id],
                    )
                    .await?;
                if noted > 0 {
                    inner.mark_rederive(Some(*id)).await?;
                }
            }
            Ok(())
        })?;
        if let Some(scopes) = self.unchecked_rules.scopes().as_mut() {
            scopes.retain(|id| !ready.contains(id));
        }
        Ok(())
    }

    async fn scopes_with_unchecked_rules(&self) -> Result<BTreeSet<i64>, Error> {
        let known = self.unchecked_rules.scopes().clone();
        if let Some(known) = known {
            return Ok(known);
        }
        let found = rows(
            &self.conn,
            &format!("SELECT DISTINCT scope FROM secure_replayed WHERE {UNCHECKED}"),
        )
        .await?
        .iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Integer(id)] => Ok(*id),
            _ => Err(Error::Corrupt("replayed scope".into())),
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
        *self.unchecked_rules.scopes() = Some(found.clone());
        Ok(found)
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

    async fn a_rule_waits_for_a_key(&self, scope: ResourceScope) -> Result<bool, Error> {
        let Some(typed) = self.workspace.typed.as_ref() else {
            return Ok(true);
        };
        let schema = typed.rows.schema();
        let Some(logical) = typed
            .by_scope(scope)
            .and_then(|projected| schema.table(&projected.table.sql_name))
        else {
            return Ok(false);
        };
        let Some(linked) = typed.linked_tables(&logical.sql_name) else {
            return Ok(false);
        };
        let partition = match self.partitions.get(&scope) {
            Some(tuple) => super::super::partition::partition_values(schema, logical, tuple)?,
            None if logical.partition_by.is_empty() => Vec::new(),
            None => return Ok(true),
        };
        for assertion in &schema.assertions {
            if linked.iter().any(|name| assertion.reads_table(name))
                && self.rows_of_a_rule(assertion.tables(), &partition).await?
                    == RowsOfARule::WaitForAKey
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn never_recheck_rules_for_test(&self) {
        let inner = self.inner.lock(Class::Background).await;
        inner
            .unchecked_rules
            .never_rechecked
            .store(true, Ordering::Relaxed);
    }
    pub(crate) async fn only_mark_unchecked_rules_for_test(&self) {
        let mut inner = self.inner.lock(Class::Background).await;
        inner
            .unchecked_rules
            .never_rechecked
            .store(false, Ordering::Relaxed);
        inner.recheck_rules_with_every_key().await.unwrap();
    }
}
