use super::*;
use checkpoint::LeftOutLog;

pub(crate) const LEFT_OUT_OF_BASE: &str =
    "a seal waits for writes that the seal of the imported checkpoint left out";

pub(in crate::replica) fn applied_after_a_position(writes: usize) -> String {
    format!(
        "SELECT hash FROM secure_applied WHERE +scope=? AND +position>? AND hash IN ({})",
        vec!["?"; writes].join(",")
    )
}

#[derive(Clone, Default)]
pub(super) struct LeftOutLogs(BTreeMap<[u8; 32], LeftOutLog>);

impl LeftOutLogs {
    pub(super) fn add(&mut self, author: PublicKey, log_sequence: u64, author_sequence: u64) {
        self.0
            .entry(*author.as_bytes())
            .and_modify(|log| {
                log.through = log.through.max(log_sequence);
                log.first_write = log.first_write.min(author_sequence);
            })
            .or_insert(LeftOutLog {
                author,
                through: log_sequence,
                first_write: author_sequence,
            });
    }
}

pub(super) struct SealCoverage<'a> {
    graph: &'a rocky_credentials::TipGraph,
    seal: &'a SignedSeal,
    paths: BTreeMap<TipId, tips::FramePath<'a>>,
}

impl<'a> SealCoverage<'a> {
    pub(super) fn new(graph: &'a rocky_credentials::TipGraph, seal: &'a SignedSeal) -> Self {
        Self {
            graph,
            seal,
            paths: BTreeMap::new(),
        }
    }
    pub(super) fn covers<A: RowApplication>(
        &mut self,
        tip: TipId,
        author: WriterId,
        sequence: u64,
    ) -> Result<bool, Error> {
        let path = match self.paths.entry(tip) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(Inner::<A>::sealed_frame_path(self.graph, tip, self.seal)?)
            }
        };
        path.admits(author, sequence)
    }
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn left_out_logs(
        &self,
        id: i64,
        seal: &SignedSeal,
        through: i64,
        history: Option<&history_transition::PreparedHistory>,
    ) -> Result<Vec<LeftOutLog>, Error> {
        let corrupt = || Error::Corrupt("left out position".into());
        let own_seal = Some(seal.id().map_err(credential)?);
        if let Some(base) = self.base_statement(id).await?
            && base.seal == own_seal
        {
            return Ok(base.left_out);
        }
        let (mut logs, after) = history.map_or_else(
            || (LeftOutLogs::default(), through),
            |history| (history.left_out.clone(), history.last.max(through)),
        );
        let mut coverage = SealCoverage::new(self.graph_for(seal.statement.scope)?, seal);
        let positions = collect_rows(
            self.conn
                .query(
                    "SELECT p.signer,p.tip,p.author,p.sequence,p.log_sequence FROM secure_applied a JOIN secure_position_sources p ON p.hash=a.hash AND p.kind=0 WHERE a.scope=? AND a.position>?",
                    [id, after],
                )
                .await?,
        )
        .await?;
        #[cfg(any(test, feature = "qualification"))]
        self.flusher
            .measurements
            .work(lock::WorkUnit::LeftOutPosition, positions.len() as u64);
        for row in positions {
            let [
                SqlValue::Blob(signer),
                SqlValue::Blob(tip),
                SqlValue::Blob(author),
                SqlValue::Integer(sequence),
                SqlValue::Integer(log_sequence),
            ] = row.as_slice()
            else {
                return Err(corrupt());
            };
            let writer = stored_writer(author)?;
            let sequence = u64::try_from(*sequence).map_err(|_| corrupt())?;
            if coverage.covers::<A>(TipId(checkpoint::row_of(tip)?), writer, sequence)? {
                let signer =
                    PublicKey::from_bytes(&checkpoint::row_of(signer)?).map_err(|_| corrupt())?;
                logs.add(
                    signer,
                    u64::try_from(*log_sequence).map_err(|_| corrupt())?,
                    sequence,
                );
            }
        }
        Ok(logs.0.into_values().collect())
    }
    pub(super) async fn first_seal_past_missing_left_out(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<Option<usize>, Error> {
        if !self.misses_left_out(scope, id).await? {
            return Ok(None);
        }
        let Some(base) = self.base_seal(id).await? else {
            return Ok(None);
        };
        Ok(self.path_index(scope.domain, base)?.map(|base| base + 1))
    }
    async fn base_statement(
        &self,
        id: i64,
    ) -> Result<Option<checkpoint::CheckpointStatement>, Error> {
        Ok(self
            .checkpoint_record(id, true)
            .await?
            .and_then(|record| record.signed)
            .map(|signed| signed.statement))
    }
    pub(super) async fn sealed_by_base(&self, id: i64, seal: &SignedSeal) -> Result<bool, Error> {
        let domain = seal.statement.scope;
        let Some(base) = self.base_seal(id).await? else {
            return Ok(false);
        };
        let base = self.path_index(domain, base)?;
        let seal = self.path_index(domain, seal.id().map_err(credential)?)?;
        Ok(seal.is_some() && base >= seal)
    }
    pub(in crate::replica) async fn outside_last_cut(
        &self,
        scope: ResourceScope,
        applied: &BTreeSet<Hash>,
    ) -> Result<BTreeSet<Hash>, Error> {
        if applied.is_empty() {
            return Ok(BTreeSet::new());
        }
        let id = self.scope_id(scope).await?;
        let mut params = vec![
            SqlValue::Integer(id),
            SqlValue::Integer(self.last_bound(id).await?),
        ];
        params.extend(
            applied
                .iter()
                .map(|hash| SqlValue::Blob(hash.as_bytes().to_vec())),
        );
        collect_rows(
            self.conn
                .query(applied_after_a_position(applied.len()), bindings(params))
                .await?,
        )
        .await?
        .iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Blob(hash)] => checkpoint::hash_of(hash),
            _ => Err(Error::Corrupt("applied head".into())),
        })
        .collect()
    }
    pub(super) async fn applied_after(
        &self,
        id: i64,
        bound: i64,
    ) -> Result<BTreeMap<i64, Vec<u8>>, Error> {
        collect_rows(
            self.conn
                .query(
                    "SELECT position,hash FROM secure_applied WHERE scope=? AND position>?",
                    [id, bound],
                )
                .await?,
        )
        .await?
        .into_iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Integer(position), SqlValue::Blob(hash)] => Ok((*position, hash.clone())),
            _ => Err(Error::Corrupt("left out position".into())),
        })
        .collect()
    }
    pub(super) async fn misses_left_out(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<bool, Error> {
        let Some(statement) = self.base_statement(id).await? else {
            return Ok(false);
        };
        let keyed = self.has_scope_key(scope);
        for log in &statement.left_out {
            let first = statement
                .frontier
                .iter()
                .find(|included| included.author == log.author)
                .map_or(0, |included| included.sequence.saturating_add(1));
            if first > log.through {
                continue;
            }
            let held = collect_rows(
                self.conn
                    .query(
                        "SELECT COUNT(DISTINCT log_sequence) FROM secure_position_sources WHERE scope=? AND signer=? AND kind<>2 AND (?=0 OR applied=1) AND log_sequence BETWEEN ? AND ?",
                        bindings(vec![
                            SqlValue::Blob(encode(&scope)?),
                            SqlValue::Blob(log.author.as_bytes().to_vec()),
                            SqlValue::Integer(i64::from(keyed)),
                            SqlValue::Integer(first as i64),
                            SqlValue::Integer(log.through as i64),
                        ]),
                    )
                    .await?,
            )
            .await?;
            let Some([SqlValue::Integer(held)]) = held.first().map(Vec::as_slice) else {
                return Err(Error::Corrupt("left out log".into()));
            };
            if u64::try_from(*held).is_ok_and(|held| held < log.through - first + 1) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn base_for_test(
        &self,
        scope: ResourceScope,
    ) -> Option<checkpoint::CheckpointStatement> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let id = inner.find_scope_id(scope).await.unwrap()?;
        inner.base_statement(id).await.unwrap()
    }
}
