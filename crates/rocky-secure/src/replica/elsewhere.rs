use super::incoming::{Head, head};
use super::positions::Runs;
use super::*;

const PENDING_AFTER: &str = "SELECT sequence,hash,scope,author FROM secure_operations INDEXED BY secure_operations_pending WHERE scope=? AND author=? AND sequence>? AND status='pending' ORDER BY sequence LIMIT 1";

type LogRuns = BTreeMap<(Vec<u8>, Vec<u8>), Runs>;
type InputCounts = (u64, u64, usize, usize, usize);

#[derive(Default)]
pub(super) struct Elsewhere {
    line: Option<(u64, TipId)>,
    left_out: LogRuns,
    counted: Option<InputCounts>,
    inputs: Commitment,
    set_apart: LogRuns,
}

fn end_of_run(runs: &LogRuns, (sequence, _, scope, signer): &Head) -> Result<Option<i64>, Error> {
    let at = log_position(*sequence)?;
    runs.get(&(scope.clone(), signer.clone()))
        .and_then(|runs| runs.end_of(at))
        .map(stored_position)
        .transpose()
}
fn log_position(sequence: i64) -> Result<u64, Error> {
    u64::try_from(sequence).map_err(|_| Error::Corrupt("pending log position".into()))
}
fn stored_position(sequence: u64) -> Result<i64, Error> {
    i64::try_from(sequence).map_err(|_| Error::Corrupt("pending log position".into()))
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn pending_after(
        &self,
        (_, _, scope, signer): &Head,
        sequence: i64,
    ) -> Result<Option<Head>, Error> {
        collect_rows(
            self.conn
                .query(
                    PENDING_AFTER,
                    bindings(vec![
                        SqlValue::Blob(scope.clone()),
                        SqlValue::Blob(signer.clone()),
                        SqlValue::Integer(sequence),
                    ]),
                )
                .await?,
        )
        .await?
        .pop()
        .map(head)
        .transpose()
    }
    pub(super) async fn first_not_set_apart(&self, mut item: Head) -> Result<Option<Head>, Error> {
        loop {
            let Some(set_apart) = end_of_run(&self.set_apart_writes()?.set_apart, &item)? else {
                return Ok(Some(item));
            };
            let Some(left_out) = self.left_out_through(&item).await? else {
                return Ok(Some(item));
            };
            match self.pending_after(&item, set_apart.min(left_out)).await? {
                Some(next) => item = next,
                None => return Ok(None),
            }
        }
    }
    pub(super) fn set_apart(
        &self,
        frame: &EncryptedFrame,
        reason: WaitReason,
    ) -> Result<bool, Error> {
        let waits_for_an_input = matches!(
            reason,
            WaitReason::Schema | WaitReason::ReadGrant | WaitReason::OpeningKey
        );
        if !waits_for_an_input || self.frame_reach(frame)? != tips::FrameReach::Held {
            return Ok(false);
        }
        let header = &frame.operation_ref()?.header;
        let log = (
            encode(&header.extensions.scope)?,
            header.public_key.as_bytes().to_vec(),
        );
        self.set_apart_writes()?
            .set_apart
            .entry(log)
            .or_default()
            .insert(header.seq_num, header.seq_num);
        Ok(true)
    }
    fn set_apart_writes(&self) -> Result<std::sync::MutexGuard<'_, Elsewhere>, Error> {
        let mut elsewhere = self.locked_elsewhere();
        let counted = (
            self.context_epoch.load(Ordering::Relaxed),
            self.authority,
            self.config.keys.len(),
            self.history.len(),
            self.catalog.len(),
        );
        if elsewhere.counted != Some(counted) {
            let keys: BTreeSet<_> = self
                .opening_keys()
                .map(|key| (key.scope, key.generation))
                .collect();
            let schemas: BTreeSet<_> = self.catalog.keys().copied().collect();
            let inputs = rocky_core::commitment(
                "rocky.elsewhere-inputs.v1",
                &encode(&(self.authority, self.manifest, keys, schemas))?,
            );
            if elsewhere.inputs != inputs {
                elsewhere.set_apart.clear();
                elsewhere.inputs = inputs;
            }
            elsewhere.counted = Some(counted);
        }
        Ok(elsewhere)
    }
    fn locked_elsewhere(&self) -> std::sync::MutexGuard<'_, Elsewhere> {
        self.elsewhere
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn left_out_writes(&self) -> std::sync::MutexGuard<'_, Elsewhere> {
        let line = (
            self.context_epoch.load(Ordering::Relaxed),
            self.workspace.tip,
        );
        let mut elsewhere = self.locked_elsewhere();
        if elsewhere.line != Some(line) {
            elsewhere.left_out.clear();
            elsewhere.line = Some(line);
        }
        elsewhere
    }
    pub(super) async fn left_out_through(&self, item: &Head) -> Result<Option<i64>, Error> {
        let known = end_of_run(&self.left_out_writes().left_out, item)?;
        if known.is_some() {
            return Ok(known);
        }
        let (log_sequence, hash, scope, signer) = item;
        let corrupt = || Error::Corrupt("pending write position".into());
        let position = collect_rows(self.conn.query(
            "SELECT p.tip,p.author,p.sequence,(SELECT r.end+r.delta FROM secure_log_ranges r WHERE r.scope=p.scope AND r.author=p.signer AND r.tip=p.tip AND r.applied=p.applied AND r.domain_author=p.author AND r.delta=p.sequence-p.log_sequence AND r.start<=p.log_sequence ORDER BY r.start DESC LIMIT 1) FROM secure_position_sources p WHERE p.hash=? AND p.kind=0",
            [hash.clone()],
        ).await?).await?;
        let Some(
            [
                SqlValue::Blob(tip),
                SqlValue::Blob(author),
                SqlValue::Integer(sequence),
                SqlValue::Integer(end),
            ],
        ) = position.first().map(Vec::as_slice)
        else {
            return Err(corrupt());
        };
        let domain = decode::<ResourceScope>(scope)?.domain;
        let author = stored_writer(author)?;
        let (first, end) = (
            u64::try_from(*sequence).map_err(|_| corrupt())?,
            u64::try_from(*end).map_err(|_| corrupt())?,
        );
        if end < first {
            return Err(corrupt());
        }
        let path = Self::frame_path(
            self.graph_for(domain)?,
            TipId(checkpoint::row_of(tip)?),
            self.workspace.tip,
        )?;
        let through = match path.admitted_runs(author, (first, end))?.first() {
            Some((admitted, _)) if *admitted == first => return Ok(None),
            Some((admitted, _)) => admitted - 1,
            None => end,
        };
        let start = log_position(*log_sequence)?;
        let through = start + (through - first);
        self.left_out_writes()
            .left_out
            .entry((scope.clone(), signer.clone()))
            .or_default()
            .insert(start, through);
        stored_position(through).map(Some)
    }
}
