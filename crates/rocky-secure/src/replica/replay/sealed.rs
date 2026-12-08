use super::*;
use crate::replica::checkpoint::{
    CheckpointStatement, MAX_SEALED_OUTCOMES, MAX_SEALED_VIOLATION, SealedOutcome, SealedOutcomes,
    SealedTransaction,
};

struct ReplayedPrefixHorizon {
    era: i64,
    clock: i64,
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn cover_for_test(
        &self,
        scope: ResourceScope,
        outcomes: &SealedOutcomes,
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock(Class::Background).await;
        let id = inner.find_scope_id(scope).await?.ok_or(Error::Closed)?;
        let outcomes = outcomes.clone();
        transaction!(inner, |inner| {
            let members = rows(
                &inner.conn,
                &format!("SELECT hash FROM secure_replayed WHERE scope={id}"),
            )
            .await?;
            for row in members {
                let [SqlValue::Blob(hash)] = row.as_slice() else {
                    return Err(Error::Corrupt("replayed member".into()));
                };
                inner.keep_covered(id, hash, &outcomes).await?;
            }
            Ok(())
        })
    }
}

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) async fn leaves_open(&self, id: i64, depth: i64) -> Result<bool, Error> {
        let mut scopes = self.linked_scopes(id).await?;
        scopes.push(id);
        for scope in scopes {
            if !collect_rows(
                self.conn
                    .query(
                        "SELECT 1 FROM secure_replayed r JOIN secure_applied a ON a.hash=r.hash JOIN secure_seal_bounds b ON b.scope=r.scope AND b.depth=?2 WHERE r.scope=?1 AND r.sealed=0 AND a.position<=b.position LIMIT 1",
                        [scope, depth],
                    )
                    .await?,
            )
            .await?
            .is_empty()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(in crate::replica) async fn sealed_outcomes(
        &self,
        id: i64,
    ) -> Result<SealedOutcomes, Error> {
        let corrupt = || Error::Corrupt("sealed outcome".into());
        let base = self
            .checkpoint_record(id, true)
            .await?
            .and_then(|record| record.signed)
            .filter(|signed| signed.statement.seal.is_some())
            .map(|signed| signed.statement.outcomes)
            .unwrap_or_default();
        let mut horizon = base.horizon;
        let mut listed: BTreeMap<Stamp, SealedTransaction> = base
            .listed
            .into_iter()
            .map(|listed| (listed.stamp.clone(), listed))
            .collect();
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT clock,author,sequence,txn,dropped,violated FROM secure_replayed WHERE scope=? AND sealed=1 AND dropped IS NOT NULL",
                    [id],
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
                SqlValue::Text(reason),
                violated,
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            let stamp = Stamp {
                clock: stored_clock(*clock)?,
                author: stored_writer(author)?,
                sequence: *sequence as u64,
            };
            let outcome = SealedOutcome::Dropped {
                reason: reason_named(reason)?,
                violation: match violated {
                    SqlValue::Text(violation) => Some(bounded(violation)),
                    _ => None,
                },
            };
            listed.insert(
                stamp.clone(),
                SealedTransaction {
                    stamp,
                    transaction: txn.as_slice().try_into().map_err(|_| corrupt())?,
                    outcome,
                },
            );
        }
        while listed.len() > MAX_SEALED_OUTCOMES {
            if let Some((stamp, _)) = listed.pop_first() {
                horizon = horizon.max(Some(stamp));
            }
        }
        Ok(SealedOutcomes {
            listed: listed.into_values().collect(),
            horizon,
        })
    }

    pub(in crate::replica::replay) async fn checkpoint_listed_drop(
        &self,
        transaction: Commitment,
    ) -> Result<Option<(TransactionOutcome, Option<String>)>, Error> {
        for row in rows(&self.conn, "SELECT DISTINCT scope FROM secure_checkpoints").await? {
            let [SqlValue::Integer(id)] = row.as_slice() else {
                return Err(Error::Corrupt("checkpoint scope".into()));
            };
            let Some(signed) = self
                .checkpoint_record(*id, true)
                .await?
                .and_then(|record| record.signed)
                .filter(|signed| signed.statement.seal.is_some())
            else {
                continue;
            };
            if let Some(SealedOutcome::Dropped { reason, violation }) = signed
                .statement
                .outcomes
                .listed
                .into_iter()
                .find(|listed| listed.transaction == transaction)
                .map(|listed| listed.outcome)
            {
                return Ok(Some((
                    TransactionOutcome::Dropped {
                        reason,
                        sealed: true,
                    },
                    violation,
                )));
            }
        }
        Ok(None)
    }

    pub(in crate::replica) async fn keep_covered(
        &self,
        id: i64,
        hash: &[u8],
        outcomes: &SealedOutcomes,
    ) -> Result<(), Error> {
        let corrupt = || Error::Corrupt("replayed member".into());
        let Some(author) = self.node_author.as_ref().map(|author| author.writer) else {
            return Ok(());
        };
        let rows = collect_rows(
            self.conn
                .query(
                    "SELECT txn,clock,sequence,dropped,sealed FROM secure_replayed WHERE hash=? AND scope=? AND author=?",
                    bindings(vec![
                        SqlValue::Blob(hash.to_vec()),
                        SqlValue::Integer(id),
                        writer_value(author),
                    ]),
                )
                .await?,
        )
        .await?;
        let Some(
            [
                SqlValue::Blob(txn),
                SqlValue::Integer(clock),
                SqlValue::Integer(sequence),
                dropped,
                SqlValue::Integer(sealed),
            ],
        ) = rows.first().map(Vec::as_slice)
        else {
            return Ok(());
        };
        let transaction: Commitment = txn.as_slice().try_into().map_err(|_| corrupt())?;
        let stamp = Stamp {
            clock: stored_clock(*clock)?,
            author,
            sequence: *sequence as u64,
        };
        let listed = outcomes.of(&stamp, &transaction);
        let sealed_here = *sealed != 0;
        if sealed_here {
            let recorded = match dropped {
                SqlValue::Text(reason) => Some(reason_named(reason)?),
                _ => None,
            };
            let stated = match listed {
                Some(Some(SealedOutcome::Dropped { reason, .. })) => Some(Some(*reason)),
                Some(None) => Some(None),
                None => None,
            };
            if stated.is_some_and(|stated| stated != recorded) {
                return Err(denied("checkpoint outcomes contradict a sealed outcome"));
            }
        }
        let (dropped, sealed, violated) = self.based_outcome(listed, transaction);
        self.conn
            .execute(
                "INSERT OR REPLACE INTO secure_kept_outcomes VALUES(?,?,?,?,?,?,?,?,?,1)",
                bindings(vec![
                    SqlValue::Blob(hash.to_vec()),
                    SqlValue::Blob(transaction.to_vec()),
                    SqlValue::Integer(id),
                    writer_value(author),
                    SqlValue::Integer(*clock),
                    SqlValue::Integer(*sequence),
                    dropped,
                    SqlValue::Integer(sealed),
                    violated,
                ]),
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn cover_kept(
        &self,
        scope: ResourceScope,
        id: i64,
        statement: &CheckpointStatement,
    ) -> Result<(), Error> {
        let corrupt = || Error::Corrupt("kept outcome".into());
        let Some(seal) = statement.seal else {
            return Ok(());
        };
        let Ok(seal) = self.graph_for(scope.domain)?.seal_by_id(seal) else {
            return Ok(());
        };
        for mark in &seal.statement.frontier {
            let through = i64::try_from(mark.sequence).map_err(|_| corrupt())?;
            for row in collect_rows(
                self.conn
                    .query(
                        "SELECT hash,txn,clock,sequence FROM secure_kept_outcomes WHERE scope=? AND author=? AND based=0 AND sealed=0 AND sequence<=?",
                        bindings(vec![
                            SqlValue::Integer(id),
                            writer_value(mark.author),
                            SqlValue::Integer(through),
                        ]),
                    )
                    .await?,
            )
            .await?
            {
                let [
                    SqlValue::Blob(hash),
                    SqlValue::Blob(txn),
                    SqlValue::Integer(clock),
                    SqlValue::Integer(sequence),
                ] = row.as_slice()
                else {
                    return Err(corrupt());
                };
                let transaction: Commitment = txn.as_slice().try_into().map_err(|_| corrupt())?;
                let stamp = Stamp {
                    clock: stored_clock(*clock)?,
                    author: mark.author,
                    sequence: *sequence as u64,
                };
                let listed = statement.outcomes.of(&stamp, &transaction);
                let (dropped, sealed, violated) = self.based_outcome(listed, transaction);
                self.conn
                    .execute(
                        "UPDATE secure_kept_outcomes SET dropped=?,sealed=?,violated=?,based=1 WHERE hash=?",
                        bindings(vec![
                            dropped,
                            SqlValue::Integer(sealed),
                            violated,
                            SqlValue::Blob(hash.clone()),
                        ]),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    async fn replayed_prefix_horizon(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<Option<ReplayedPrefixHorizon>, Error> {
        let corrupt = || Error::Corrupt("replayed horizon".into());
        let mut era = self.open_era(scope.domain).await?;
        let mut group = self.linked_scopes(id).await?;
        group.push(id);
        for member in group {
            let rows = collect_rows(
                self.conn
                    .query(
                        "SELECT MIN(era),EXISTS(SELECT 1 FROM secure_seal_bounds WHERE scope=?1) FROM secure_replayed WHERE scope=?1 AND sealed=0",
                        [member],
                    )
                    .await?,
            )
            .await?;
            match rows.first().map(Vec::as_slice) {
                Some([SqlValue::Null, _]) => {}
                Some([SqlValue::Integer(_), SqlValue::Integer(0)]) => return Ok(None),
                Some([SqlValue::Integer(unsealed), SqlValue::Integer(_)]) => {
                    era = era.min(*unsealed);
                }
                _ => return Err(corrupt()),
            }
        }
        let latest = collect_rows(
            self.conn
                .query("SELECT MAX(clock) FROM secure_replayed", ())
                .await?,
        )
        .await?;
        match latest.first().map(Vec::as_slice) {
            Some([SqlValue::Integer(clock)]) => {
                Ok(Some(ReplayedPrefixHorizon { era, clock: *clock }))
            }
            Some([SqlValue::Null]) => Ok(None),
            _ => Err(corrupt()),
        }
    }

    pub(in crate::replica) async fn forget_pruned_replayed(
        &self,
        scope: ResourceScope,
        id: i64,
        covered: Option<&SealedOutcomes>,
    ) -> Result<usize, Error> {
        let corrupt = || Error::Corrupt("pruned replayed member".into());
        let Some(horizon) = self.replayed_prefix_horizon(scope, id).await? else {
            return Ok(0);
        };
        let seals = self.seals_by_depth(scope.domain).await?;
        let mut after: Option<Order> = None;
        let mut forgotten = 0;
        loop {
            let mut params = vec![
                SqlValue::Integer(id),
                SqlValue::Integer(horizon.era),
                SqlValue::Integer(horizon.clock),
                SqlValue::Integer(checkpoint::STEP_ROWS as i64),
            ];
            let resume = match &after {
                Some(order) => {
                    params.extend(order_bindings(id, order)?.into_iter().skip(1));
                    "AND (era,clock,author,sequence)>(?5,?6,?7,?8)"
                }
                None => "",
            };
            let page = collect_rows(
                self.conn
                    .query(
                        format!("SELECT era,clock,author,sequence,hash,txn,dropped FROM secure_replayed r WHERE scope=?1 {resume} AND era<?2 AND clock<?3 AND sealed=1 AND NOT EXISTS(SELECT 1 FROM secure_applied a WHERE a.hash=r.hash) AND NOT EXISTS(SELECT 1 FROM secure_operations o WHERE o.hash=r.hash) ORDER BY era,clock,author,sequence LIMIT ?4"),
                        bindings(params),
                    )
                    .await?,
            )
            .await?;
            for row in &page {
                let (_, stamp) = order_of(row)?;
                let [
                    SqlValue::Integer(era),
                    ..,
                    SqlValue::Blob(hash),
                    SqlValue::Blob(txn),
                    dropped,
                ] = row.as_slice()
                else {
                    return Err(corrupt());
                };
                let transaction: Commitment = txn.as_slice().try_into().map_err(|_| corrupt())?;
                let dropped_outcome_survives_in_base = match dropped {
                    SqlValue::Null => true,
                    SqlValue::Text(_) => covered.is_some_and(|covered| {
                        matches!(covered.of(&stamp, &transaction), Some(Some(_)))
                            || covered
                                .horizon
                                .as_ref()
                                .is_some_and(|horizon| stamp <= *horizon)
                    }),
                    _ => return Err(corrupt()),
                };
                if !dropped_outcome_survives_in_base {
                    continue;
                }
                self.conn
                    .execute(
                        "INSERT INTO secure_kept_outcomes SELECT hash,txn,scope,author,clock,sequence,dropped,sealed,violated,0 FROM secure_replayed WHERE hash=? ON CONFLICT(hash) DO UPDATE SET dropped=excluded.dropped,sealed=excluded.sealed,violated=excluded.violated WHERE secure_kept_outcomes.based=0",
                        [hash.clone()],
                    )
                    .await?;
                let seal = seals.get(&(era + 1)).ok_or_else(corrupt)?;
                self.retain_unsettled_expectations(txn, seal).await?;
                self.conn
                    .execute("DELETE FROM secure_replayed WHERE hash=?", [hash.clone()])
                    .await?;
                forgotten += 1;
                if forgotten == checkpoint::STEP_OPERATIONS {
                    break;
                }
            }
            if forgotten == checkpoint::STEP_OPERATIONS || page.len() < checkpoint::STEP_ROWS {
                break;
            }
            after = page.last().map(Vec::as_slice).map(order_of).transpose()?;
        }
        if forgotten > 0 {
            self.prune_kept_outcomes(KEPT_OUTCOMES).await?;
        }
        Ok(forgotten)
    }

    fn based_outcome(
        &self,
        listed: Option<Option<&SealedOutcome>>,
        transaction: Commitment,
    ) -> (SqlValue, i64, SqlValue) {
        let decided = match listed {
            Some(Some(SealedOutcome::Dropped { reason, violation })) => (
                SqlValue::Text(reason_name(*reason).into()),
                1,
                violation.clone().map_or(SqlValue::Null, SqlValue::Text),
            ),
            Some(None) => (SqlValue::Null, 1, SqlValue::Null),
            None => (SqlValue::Null, 0, SqlValue::Null),
        };
        if decided.1 == 1 {
            self.touch_sealed(transaction);
        }
        decided
    }
}

fn bounded(violation: &str) -> String {
    let mut end = violation.len().min(MAX_SEALED_VIOLATION);
    while !violation.is_char_boundary(end) {
        end -= 1;
    }
    violation[..end].to_owned()
}

#[cfg(test)]
mod violation_tests {
    use super::*;

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_listed_violation_is_cut_to_its_bound_at_a_character_boundary() {
        let short = "fk_task_owner";
        assert_eq!(bounded(short), short);
        let wide = "é".repeat(MAX_SEALED_VIOLATION);
        let cut = bounded(&wide);
        assert_eq!(cut.len(), MAX_SEALED_VIOLATION);
        assert!(wide.starts_with(&cut));
        let odd = format!("a{wide}");
        let cut = bounded(&odd);
        assert_eq!(cut.len(), MAX_SEALED_VIOLATION - 1);
        assert!(odd.starts_with(&cut));
    }
}
