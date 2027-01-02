use super::*;

impl<A: RowApplication> Inner<A> {
    pub(super) async fn finalize_seal(
        &mut self,
        domain: Scope,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, Option<i64>)],
        credential_time: u64,
    ) -> Result<(), Error> {
        #[cfg(test)]
        let expected = if self.compare_finalization {
            let started = web_time::Instant::now();
            self.conn
                .execute("SAVEPOINT finalization_oracle", ())
                .await?;
            let state = self.take_oracle_state();
            let before = self.replayed_transactions.load(Ordering::Relaxed);
            let result = async {
                self.finalize_seal_impl(
                    domain,
                    seal,
                    scopes,
                    (false, Finalizing::Sealing),
                    credential_time,
                )
                .await?;
                self.seal_snapshot().await
            }
            .await;
            self.reference_seal_replays +=
                self.replayed_transactions.swap(before, Ordering::Relaxed) - before;
            self.restore_oracle_state(state);
            self.conn
                .execute("ROLLBACK TO finalization_oracle", ())
                .await?;
            self.conn.execute("RELEASE finalization_oracle", ()).await?;
            self.invalidate_context();
            self.finalization_oracle_time += started.elapsed();
            Some(result?)
        } else {
            None
        };
        #[cfg(test)]
        let started = web_time::Instant::now();
        self.finalize_seal_impl(
            domain,
            seal,
            scopes,
            (true, Finalizing::Sealing),
            credential_time,
        )
        .await?;
        #[cfg(test)]
        if self.fail_before_commit > 0 {
            self.fail_before_commit -= 1;
            return Err(Error::InjectedFailure);
        }

        #[cfg(test)]
        {
            self.finalization_time += started.elapsed();
            if let Some(expected) = expected {
                let started = web_time::Instant::now();
                let actual = self.seal_snapshot().await?;
                self.finalization_oracle_time += started.elapsed();
                if actual != expected {
                    return Err(Error::Corrupt(format!(
                        "incremental finalization differs from full rebuild: {}",
                        differing(&expected, &actual).collect::<Vec<_>>().join(", ")
                    )));
                }
            }
        }
        Ok(())
    }
}

type Snapshot = BTreeMap<String, Vec<Vec<SqlValue>>>;

fn differing<'a>(expected: &'a Snapshot, actual: &'a Snapshot) -> impl Iterator<Item = &'a str> {
    expected
        .iter()
        .filter(|(key, value)| actual.get(*key) != Some(*value))
        .map(|(key, _)| key.as_str())
}

impl<A: RowApplication> Inner<A> {
    #[cfg(test)]
    async fn seal_snapshot(&self) -> Result<Snapshot, Error> {
        let mut snapshot = self.finalization_snapshot().await?;
        for (name, query) in [
            (
                "sealed answers",
                "SELECT hash,txn,era,sealed,deciding_seal,dropped,violated,undo,verdict_unknown FROM secure_replayed ORDER BY hash",
            ),
            (
                "rederive marks",
                "SELECT scope FROM secure_replayed_rederive ORDER BY scope",
            ),
            (
                "kept outcomes",
                "SELECT * FROM secure_kept_outcomes ORDER BY hash",
            ),
            (
                "finalized",
                "SELECT * FROM secure_finalized ORDER BY domain,depth",
            ),
            (
                "seal bounds",
                "SELECT * FROM secure_seal_bounds ORDER BY scope,depth",
            ),
            (
                "owed verdicts",
                "SELECT * FROM secure_unstated_seals ORDER BY domain,depth",
            ),
            (
                "seal outcomes",
                "SELECT * FROM secure_replayed_seals ORDER BY scope,seal",
            ),
            (
                "retained seal images",
                "SELECT * FROM secure_replayed_seal_rows ORDER BY scope,seal,version,row",
            ),
            (
                "base sources",
                "SELECT * FROM secure_replayed_base_source ORDER BY scope",
            ),
        ] {
            snapshot.insert(name.into(), rows(&self.conn, query).await?);
        }
        Ok(snapshot)
    }

    async fn finalization_snapshot(&self) -> Result<Snapshot, Error> {
        let mut snapshot = BTreeMap::new();
        let records = rows(
            &self.conn,
            "SELECT scope,row,fields FROM secure_rows ORDER BY scope,row",
        )
        .await?;
        let mut canonical = Vec::new();
        for record in records {
            let [scope, row, SqlValue::Blob(bytes)] = record.as_slice() else {
                return Err(Error::Corrupt("snapshot row".into()));
            };
            canonical.push(vec![
                scope.clone(),
                row.clone(),
                SqlValue::Blob(self.canonical_record(bytes).await?),
            ]);
        }
        snapshot.insert("rows".into(), canonical);
        snapshot.insert("scope digests".into(), rows(&self.conn, "SELECT scope,rows,tombstones,digest,applied FROM secure_scope_state ORDER BY scope").await?);
        for table in [
            "secure_applied",
            "secure_scope_shapes",
            "secure_row_positions",
            "secure_birth_positions",
            "secure_identity_marks",
            "secure_identity_own",
            "secure_identity_summary",
        ] {
            snapshot.insert(
                table.into(),
                rows(&self.conn, &format!("SELECT * FROM {table} ORDER BY 1,2")).await?,
            );
        }
        snapshot.insert("usable identity ledger".into(), rows(&self.conn,"SELECT l.* FROM secure_identity_ledger l WHERE NOT EXISTS(SELECT 1 FROM secure_rebuild_scopes q WHERE q.scope=l.scope) ORDER BY l.scope,l.author").await?);
        let mut drops = Vec::new();
        for record in rows(
            &self.conn,
            "SELECT scope,depth,row,fields FROM secure_seal_drops ORDER BY scope,depth,row",
        )
        .await?
        {
            let [scope, depth, row, fields] = record.as_slice() else {
                return Err(Error::Corrupt("snapshot seal drop".into()));
            };
            let fields = match fields {
                SqlValue::Blob(bytes) => SqlValue::Blob(self.canonical_record(bytes).await?),
                SqlValue::Null => SqlValue::Null,
                _ => return Err(Error::Corrupt("snapshot seal drop".into())),
            };
            drops.push(vec![scope.clone(), depth.clone(), row.clone(), fields]);
        }
        snapshot.insert("seal drops".into(), drops);
        if let Some(typed) = &self.workspace.typed {
            let scopes = self.replay_scopes(typed.domain).await?;
            for table in &typed.tables {
                let order = (1..=table.table.fields.len())
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                let name = &table.table.sql_name;
                let quoted = typed::quoted(name);
                let sql = format!("SELECT * FROM {quoted} ORDER BY {order}");
                let all = rows(&self.conn, &sql).await?;
                if !typed.partitioned(table) || !self.replayed_scope(table.scope) {
                    snapshot.insert(name.clone(), all);
                    continue;
                }
                let mut in_no_partition = all.len();
                for (id, scope) in &scopes {
                    if typed
                        .by_scope(*scope)
                        .is_none_or(|projected| projected.table.sql_name != *name)
                    {
                        continue;
                    }
                    let Some((_, condition, values)) = self.scope_rows(*scope)? else {
                        continue;
                    };
                    let sql = format!("SELECT * FROM {quoted} WHERE {condition} ORDER BY {order}");
                    let held = collect_rows(
                        self.conn
                            .query(&sql, crate::storage::bindings(values))
                            .await?,
                    )
                    .await?;
                    in_no_partition = in_no_partition.saturating_sub(held.len());
                    snapshot.insert(replay::partition_rows(name, *id), held);
                }
                snapshot.insert(
                    format!("{name} in no partition"),
                    vec![vec![SqlValue::Integer(in_no_partition as i64)]],
                );
            }
        }
        Ok(snapshot)
    }

    pub(in crate::replica) async fn audit_rebuilt_projection(
        &self,
        scope: ResourceScope,
    ) -> Result<(), Error> {
        let rebuilds_every_replayed_scope = self.replayed_scope(scope);
        let exposing_only_verified_prefix = std::iter::once(scope)
            .chain(self.direct.iter().copied())
            .find(|staged| self.direct.contains(staged) && self.replayed_scope(*staged))
            .filter(|_| rebuilds_every_replayed_scope);
        if let Some(staged) = exposing_only_verified_prefix {
            let id = self
                .find_scope_id(staged)
                .await?
                .ok_or_else(|| Error::Corrupt("direct import scope".into()))?;
            let staging = self
                .staging(id)
                .await?
                .ok_or_else(|| Error::Corrupt("direct import staging".into()))?;
            return Err(Error::Blocked(vec![rocky_core::Blocker {
                scope: rocky_core::scope_label(&staged),
                kind: rocky_core::BlockerKind::StagedImport {
                    sealed: staging.signed.statement.seal.is_some(),
                    pages_complete: staging.complete,
                },
                clears_by: rocky_core::ClearsBy::AnyPeer,
                since: None,
            }]));
        }
        let typed_image_partial =
            self.schema_switching().await? || self.plan_status().await?.is_some();
        if typed_image_partial {
            return Ok(());
        }
        if self
            .workspace
            .typed
            .as_ref()
            .is_none_or(|typed| typed.by_scope(scope).is_none())
        {
            return Ok(());
        }
        let canonical_drops = |drops: Vec<(Commitment, Option<Materialized>)>| {
            drops
                .into_iter()
                .map(|(row, record)| Ok((row, record.as_ref().map(encode).transpose()?)))
                .collect::<Result<Vec<_>, Error>>()
        };
        let full_drops = canonical_drops(self.seal_drops(scope, false).await?)?;
        let indexed_drops = canonical_drops(self.seal_drops(scope, true).await?)?;
        if full_drops != indexed_drops {
            return Err(Error::Corrupt(
                "seal drop index differs from full scan".into(),
            ));
        }
        let expected = self.finalization_snapshot().await?;
        self.conn.execute("SAVEPOINT projection_oracle", ()).await?;
        let state = self.take_oracle_state();
        let actual = async {
            if self.replayed_scope(scope) {
                self.replay_for_audit(scope, now()?)
                    .await?
                    .map_err(|broken| broken.refuses(Rebuilding::FullRebuild))?;
            } else {
                self.reproject(scope).await?;
            }
            self.finalization_snapshot().await
        }
        .await;
        self.restore_oracle_state(state);
        self.conn
            .execute("ROLLBACK TO projection_oracle", ())
            .await?;
        self.conn.execute("RELEASE projection_oracle", ()).await?;
        self.invalidate_context();
        let actual = actual?;
        if expected != actual {
            let waiting = self.waiting_to_rederive(scope.domain).await?;
            if differing(&expected, &actual).all(|key| waiting.tables.contains(key)) {
                return Err(Error::Blocked(
                    self.rederiving_blockers(
                        &waiting.scopes,
                        None,
                        rocky_core::ClearsBy::LocalWork,
                    )
                    .await?,
                ));
            }
            return Err(Error::Corrupt(format!(
                "projection differs from full rebuild: {}",
                differing(&expected, &actual).collect::<Vec<_>>().join(", ")
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn defer_finalization_for_test(&self, scope: ResourceScope, deferred: bool) {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        if deferred {
            inner.direct.insert(scope);
        } else {
            inner.direct.remove(&scope);
        }
    }
}

impl<A> Inner<A> {
    pub(in crate::replica) fn take_oracle_state(&self) -> queries::Touched {
        std::mem::take(
            &mut *self
                .workspace
                .queries
                .touched
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
    pub(in crate::replica) fn restore_oracle_state(&self, touched: queries::Touched) {
        *self
            .workspace
            .queries
            .touched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = touched;
    }
}
