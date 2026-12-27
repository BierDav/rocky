use super::*;

pub(in crate::replica) async fn check_schema(conn: &ScopedConnection) -> Result<(), Error> {
    for sql in crate::store::SCHEMA
        .iter()
        .chain(records::SCHEMA)
        .chain(records::SHAPE_SCHEMA)
        .chain(checkpoint::SCHEMA)
        .filter(|sql| {
            sql.contains("secure_shapes_")
                || sql.contains("secure_scope_shapes")
                || sql.contains("secure_record_shapes")
                || sql.contains("secure_record_shape_fields")
                || sql.contains("secure_rows_shape")
                || sql.contains("secure_birth_position")
                || sql.contains("secure_rows(")
                || sql.contains("secure_rows_dead ")
                || sql.contains("secure_row_positions")
                || sql.contains("secure_row_position_operations")
                || sql.contains("secure_finalization_rows")
                || sql.contains("secure_seal_operation_positions")
        })
    {
        let sql = sql.replace(" IF NOT EXISTS", "");
        let name = sql
            .split_whitespace()
            .nth(2)
            .unwrap_or_default()
            .split('(')
            .next()
            .unwrap_or_default();
        let actual = collect_rows(
            conn.query("SELECT sql FROM sqlite_schema WHERE name=?", [name])
                .await?,
        )
        .await?;
        if actual != vec![vec![SqlValue::Text(sql.clone())]] {
            return Err(Error::Corrupt(format!(
                "incremental finalization schema differs: {name}"
            )));
        }
    }
    Ok(())
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn indexed_seal_cut(
        &self,
        scope: ResourceScope,
        id: i64,
        bound: i64,
        seal: &SignedSeal,
    ) -> Result<(i64, BTreeMap<i64, Vec<u8>>), Error> {
        let last = collect_rows(
            self.conn
                .query(
                    "SELECT COALESCE(MAX(position),0) FROM secure_applied WHERE scope=?",
                    [id],
                )
                .await?,
        )
        .await?;
        let Some([SqlValue::Integer(last)]) = last.first().map(Vec::as_slice) else {
            return Err(Error::Corrupt("applied scope positions".into()));
        };
        if *last <= bound {
            return Ok((bound, BTreeMap::new()));
        }
        let graph = self.graph_for(scope.domain)?;
        let blob = encode(&scope)?;
        let runs = collect_rows(self.conn.query("SELECT tip,domain_author,min(start+delta),max(end+delta) FROM secure_log_ranges WHERE scope=? AND applied=1 GROUP BY tip,domain_author", [blob.clone()]).await?).await?;
        let mut excluded = BTreeMap::new();
        let mut paths = None;
        for run in runs {
            let [
                SqlValue::Blob(tip),
                SqlValue::Blob(author),
                SqlValue::Integer(start),
                SqlValue::Integer(end),
            ] = run.as_slice()
            else {
                return Err(Error::Corrupt("seal position run".into()));
            };
            let source = TipId(checkpoint::row_of(tip)?);
            let paths = match &mut paths {
                Some(known) => known,
                None => paths.insert(tips::SealPaths::sealed(graph, seal)?),
            };
            let path = paths.path::<A>(graph, source)?;
            let writer = stored_writer(author)?;
            if *start < 0 || end < start {
                return Err(Error::Corrupt("seal position run bounds".into()));
            }
            let mut left_out = Vec::new();
            let mut next = *start;
            for (first, last) in path.admitted_runs(writer, (*start as u64, *end as u64))? {
                if next < first as i64 {
                    left_out.push((next, first as i64 - 1));
                }
                next = last as i64 + 1;
            }
            if next <= *end {
                left_out.push((next, *end));
            }
            for (first, last) in left_out {
                let params = vec![
                    SqlValue::Blob(blob.clone()),
                    SqlValue::Blob(tip.clone()),
                    SqlValue::Blob(author.clone()),
                    SqlValue::Integer(first),
                    SqlValue::Integer(id),
                    SqlValue::Integer(bound),
                    SqlValue::Integer(last),
                ];
                for row in collect_rows(self.conn.query("SELECT a.position,a.hash FROM secure_position_sources p JOIN secure_applied a ON a.hash=p.hash WHERE p.scope=?1 AND p.tip=?2 AND p.author=?3 AND p.sequence BETWEEN ?4 AND ?7 AND p.kind=0 AND a.scope=?5 AND a.position>?6", bindings(params)).await?).await? {
                    let [SqlValue::Integer(position), SqlValue::Blob(hash)] = row.as_slice() else { return Err(Error::Corrupt("seal excluded position".into())) };
                    excluded.insert(*position, hash.clone());
                }
            }
        }
        let mut through = self.last_included(id, bound, &excluded).await?;
        if self
            .exclude_dependents((id, bound), seal, &mut excluded)
            .await?
        {
            through = self.last_included(id, bound, &excluded).await?;
        }
        Ok((through, excluded))
    }
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn has_indexed_seal_drops(&self, id: i64) -> Result<bool, Error> {
        Ok(!collect_rows(self.conn.query(FIRST_DEAD_ROW, [id]).await?)
            .await?
            .is_empty())
    }
}
