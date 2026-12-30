use super::typed::quoted;
use super::*;
use rocky_core::Scope;

mod discarded_writes;
pub(super) use discarded_writes::FRAME_RECORDS;

pub(super) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS secure_staged_schema(publication BLOB PRIMARY KEY,stage BLOB NOT NULL,state TEXT NOT NULL CHECK(state IN('staged','committed','released'))) WITHOUT ROWID",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchemaStage {
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub publication: Commitment,
    pub scope: Scope,
    pub bookmark: String,
    pub source: TipId,
    pub target: TipId,
    pub from_version: u32,
    pub statements: Vec<TipStatement>,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub program: Vec<u8>,
    pub parents: Vec<String>,
}

impl SchemaStage {
    pub fn check_size(&self) -> Result<(), Error> {
        if encode(self)?.len() > MAX_SECURE_FRAME {
            return Err(Error::Quota {
                resource: "schema stage",
                limit: MAX_SECURE_FRAME,
            });
        }
        Ok(())
    }
}

pub(super) fn migration_parent_name(publication: Commitment, index: usize) -> String {
    let hex: String = publication
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("secure_frozen_migration_{hex}_{index}")
}

impl<A: RowApplication> Inner<A> {
    async fn freeze_migration_parents(&self, stage: &SchemaStage) -> Result<(), Error> {
        let typed = self
            .workspace
            .typed
            .as_ref()
            .ok_or_else(|| denied("migration parents require typed tables"))?;
        for (index, table) in stage.parents.iter().enumerate() {
            let table = typed
                .by_name(table)
                .ok_or_else(|| denied("unknown migration parent table"))?;
            let frozen = migration_parent_name(stage.publication, index);
            self.conn
                .execute(
                    format!(
                        "CREATE TABLE {} AS SELECT * FROM {}",
                        quoted(&frozen),
                        quoted(&table.table.sql_name)
                    ),
                    (),
                )
                .await?;
        }
        Ok(())
    }
    async fn drop_migration_parents(&self, stage: &SchemaStage) -> Result<(), Error> {
        for index in 0..stage.parents.len() {
            self.conn
                .execute(
                    format!(
                        "DROP TABLE IF EXISTS {}",
                        quoted(&migration_parent_name(stage.publication, index))
                    ),
                    (),
                )
                .await?;
        }
        Ok(())
    }
    pub(super) async fn check_schema_stage(
        &self,
        stage: &SchemaStage,
        proposed: &TipCandidate<'_>,
    ) -> Result<(), Error> {
        if self.private_schema().await? {
            return Err(denied("a schema publication is already pending"));
        }
        let graph = self.graph_for(stage.scope)?;
        if self.workspace.followed.as_ref() != Some(&(stage.scope, stage.bookmark.clone()))
            || self.workspace.tip != stage.source
            || graph.bookmark(&stage.bookmark).map_err(credential)? != Some(stage.source)
            || graph.seal(stage.source).map_err(credential)?.is_some()
        {
            return Err(denied(
                "schema publication must leave its followed open tip",
            ));
        }
        let candidate = proposed.graph(stage.scope)?;
        if !candidate
            .succeeds(stage.source, stage.target)
            .map_err(credential)?
            || candidate.bookmark(&stage.bookmark).map_err(credential)? != Some(stage.target)
        {
            return Err(denied("schema publication does not advance its bookmark"));
        }

        let close = stage
            .statements
            .iter()
            .find_map(|statement| match statement {
                TipStatement::Seal(seal) => Some(seal),
                _ => None,
            })
            .ok_or_else(|| denied("schema publication has no seal"))?;
        let include_pending =
            matches!(close.statement.action, rocky_credentials::SealAction::Close);
        if candidate.seal_frontier(close).map_err(credential)?.as_ref()
            != self.seal_frontier(stage.scope, include_pending).await?
        {
            return Err(denied("source frontier changed before schema staging"));
        }
        Ok(())
    }
    pub(super) async fn record_schema_stage(&self, stage: &SchemaStage) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT INTO secure_staged_schema VALUES(?,?,'staged')",
                [stage.publication.to_vec(), encode(stage)?],
            )
            .await?;
        if !stage.parents.is_empty() {
            self.freeze_migration_parents(stage).await?;
        }
        Ok(())
    }
    pub(super) async fn discard_schema_stage(&self, stage: &SchemaStage) -> Result<(), Error> {
        for statement in &stage.statements {
            self.conn
                .execute(
                    "DELETE FROM secure_tip_statements WHERE digest=? AND staged=1",
                    [statement.id()?.to_vec()],
                )
                .await?;
        }
        self.conn
            .execute(
                "DELETE FROM secure_staged_schema WHERE publication=? AND state='staged'",
                [stage.publication.to_vec()],
            )
            .await?;
        self.drop_migration_parents(stage).await
    }
    pub(super) async fn private_schema(&self) -> Result<bool, Error> {
        Ok(!rows(
            &self.conn,
            "SELECT 1 FROM secure_staged_schema WHERE state!='released' LIMIT 1",
        )
        .await?
        .is_empty())
    }
    pub(super) async fn commit_schema_stage(
        &mut self,
        publication: Commitment,
    ) -> Result<(), Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT stage FROM secure_staged_schema WHERE publication=?",
                    [publication.to_vec()],
                )
                .await?,
        )
        .await?;
        let Some([SqlValue::Blob(bytes)]) = records.first().map(Vec::as_slice) else {
            return Ok(());
        };
        let stage: SchemaStage = decode(bytes)?;
        self.conn.execute("UPDATE secure_staged_schema SET state='committed' WHERE publication=? AND state='staged'", [publication.to_vec()]).await?;
        if !stage
            .statements
            .iter()
            .any(|s| matches!(s, TipStatement::Opening(_)))
        {
            self.release_schema_stage(&stage).await?;
        }
        self.drop_migration_parents(&stage).await?;
        Ok(())
    }
    async fn release_schema_stage(
        &mut self,
        stage: &SchemaStage,
    ) -> Result<rocky_credentials::TipGraph, Error> {
        if stage
            .statements
            .iter()
            .any(|s| matches!(s, TipStatement::Opening(_)))
        {
            self.require_migration_endorsement(stage.publication)
                .await?;
        }
        let mut graph = Arc::unwrap_or_clone(self.scope_graph(stage.scope)?);
        graph
            .exclude_revoked(&self.config.revocations)
            .map_err(credential)?;
        for statement in &stage.statements {
            statement.verify(
                self.config.publisher,
                &graph,
                Some((&self.config.revocations, now()?)),
            )?;
        }
        if graph.bookmark(&stage.bookmark).map_err(credential)? != Some(stage.target)
            || !graph
                .succeeds(stage.source, stage.target)
                .map_err(credential)?
        {
            return Err(denied("staged schema no longer wins its bookmark"));
        }
        let mut released = Vec::new();
        for statement in &stage.statements {
            let id = statement.id()?;
            let changed = self
                .conn
                .execute(
                    "UPDATE secure_tip_statements SET staged=0 WHERE digest=? AND staged=1",
                    [id.to_vec()],
                )
                .await?;
            if changed != 0 {
                released.push(statement);
            }
        }
        self.public_tips_on_commit |= !released.is_empty();
        self.record_verified_history(released).await?;
        self.conn
            .execute(
                "UPDATE secure_staged_schema SET state='released' WHERE publication=?",
                [stage.publication.to_vec()],
            )
            .await?;
        self.conn
            .execute(
                "UPDATE secure_metadata SET revision=revision+1 WHERE id=1",
                (),
            )
            .await?;
        Ok(graph)
    }
    pub(super) async fn release_and_reload(&mut self, stage: &SchemaStage) -> Result<(), Error> {
        let (graphs, tip) = (self.graphs.clone(), self.workspace.tip);
        let result = transaction!(self, |inner| {
            let released = inner.release_schema_stage(stage).await?;
            let mut opening = tips::OpeningTips::after_release(
                &inner.graphs,
                released,
                inner.config.publisher,
                &inner.config.revocations,
            )?;
            inner.load_opening_tips(&mut opening).await?;
            opening.write_restored(inner).await?;
            inner.reseed_domain_ledgers(stage.scope).await
        });
        if result.is_err() {
            self.graphs = graphs;
            self.workspace.tip = tip;
            self.invalidate_context();
        }
        result
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn stage_schema(&self, stage: SchemaStage) -> Result<(), Error> {
        stage.check_size()?;
        if !(2..=3).contains(&stage.statements.len()) {
            return Err(denied("schema statement count"));
        }
        if stage.statements.iter().any(|s| s.scope() != stage.scope) {
            return Err(denied("schema publication scope"));
        }
        let candidate = {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            let prepared = tips::PreparedCandidate::build(&inner, &stage.statements).await?;
            inner
                .check_schema_stage(&stage, &prepared.candidate)
                .await?;
            prepared.check(&inner, super::tips::TipOrigin::Published)?;
            prepared
        };
        #[cfg(test)]
        let pause = self
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .schema_stage_pause
            .take();
        #[cfg(test)]
        if let Some(pause) = pause {
            pause.reached.send(()).map_err(|_| Error::InjectedFailure)?;
            pause.resume.await.map_err(|_| Error::InjectedFailure)?;
        }
        self.admit_tip_statements(candidate, Some(&stage), super::tips::TipOrigin::Published)
            .await?;
        Ok(())
    }
    pub async fn private_schema(&self) -> Result<bool, Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .private_schema()
            .await
    }
    pub async fn schema_stage_recorded(&self, publication: Commitment) -> Result<bool, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        Ok(!collect_rows(
            inner
                .conn
                .query(
                    "SELECT 1 FROM secure_staged_schema WHERE publication=?",
                    [publication.to_vec()],
                )
                .await?,
        )
        .await?
        .is_empty())
    }
    pub async fn staged_schema(&self) -> Result<Option<(SchemaStage, bool)>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let records = rows(
            &inner.conn,
            "SELECT stage,state FROM secure_staged_schema WHERE state!='released'",
        )
        .await?;
        match records.first().map(Vec::as_slice) {
            Some([SqlValue::Blob(bytes), SqlValue::Text(state)]) => {
                Ok(Some((decode(bytes)?, state == "committed")))
            }
            None => Ok(None),
            _ => Err(Error::Corrupt("staged schema publication".into())),
        }
    }
}

#[cfg(test)]
pub(super) struct StagePause {
    reached: tokio::sync::oneshot::Sender<()>,
    resume: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn pause_schema_staging(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached, ready) = tokio::sync::oneshot::channel();
        let (resume, wait) = tokio::sync::oneshot::channel();
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .schema_stage_pause = Some(StagePause {
            reached,
            resume: wait,
        });
        (ready, resume)
    }
}
