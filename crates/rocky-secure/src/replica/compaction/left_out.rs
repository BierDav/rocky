use super::*;
use checkpoint::LeftOutLog;

pub(super) const LEFT_OUT_OF_BASE: &str =
    "a seal waits for writes that the seal of the imported checkpoint left out";

impl<A: RowApplication> Inner<A> {
    pub(super) async fn left_out_logs(
        &self,
        id: i64,
        seal: &SignedSeal,
        through: i64,
    ) -> Result<Vec<LeftOutLog>, Error> {
        let corrupt = || Error::Corrupt("left out position".into());
        let graph = self.graph_for(seal.statement.scope)?;
        let mut logs = BTreeMap::<[u8; 32], u64>::new();
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT p.signer,p.tip,p.author,p.sequence,p.log_sequence FROM secure_applied a JOIN secure_position_sources p ON p.hash=a.hash AND p.kind=0 WHERE a.scope=? AND a.position>?",
                    [id, through],
                )
                .await?,
        )
        .await?
        {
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
            let covered = Self::sealed_frame_path(graph, TipId(checkpoint::row_of(tip)?), seal)?
                .admits(
                    stored_writer(author)?,
                    u64::try_from(*sequence).map_err(|_| corrupt())?,
                )?;
            if covered {
                let last = logs.entry(checkpoint::row_of(signer)?).or_default();
                *last = (*last).max(u64::try_from(*log_sequence).map_err(|_| corrupt())?);
            }
        }
        logs.into_iter()
            .map(|(author, through)| {
                Ok(LeftOutLog {
                    author: PublicKey::from_bytes(&author).map_err(|_| corrupt())?,
                    through,
                })
            })
            .collect()
    }
    pub(super) async fn misses_left_out(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<bool, Error> {
        let Some(statement) = self
            .checkpoint_record(id, true)
            .await?
            .and_then(|record| record.signed)
            .map(|signed| signed.statement)
        else {
            return Ok(false);
        };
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
                        "SELECT COUNT(DISTINCT log_sequence) FROM secure_position_sources WHERE scope=? AND signer=? AND kind<>2 AND applied=1 AND log_sequence BETWEEN ? AND ?",
                        bindings(vec![
                            SqlValue::Blob(encode(&scope)?),
                            SqlValue::Blob(log.author.as_bytes().to_vec()),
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
