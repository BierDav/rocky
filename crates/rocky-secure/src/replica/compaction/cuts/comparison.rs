use super::*;

impl<A: RowApplication> Inner<A> {
    pub(super) async fn cut_membership(&self, id: i64) -> Result<Vec<Vec<SqlValue>>, Error> {
        let mut snapshot = Vec::new();
        for sql in [
            "SELECT hash FROM secure_applied WHERE scope=? ORDER BY position",
            "SELECT b.depth,b.position IS NULL,b.position=0,(SELECT COUNT(*) FROM secure_applied a WHERE a.scope=b.scope AND a.position<=b.position) FROM secure_seal_bounds b WHERE b.scope=? ORDER BY b.depth",
            "SELECT p.row,a.hash FROM secure_row_positions p LEFT JOIN secure_applied a ON a.position=p.position WHERE p.scope=? ORDER BY p.row,a.hash",
            "SELECT p.author,p.signer,p.sequence,a.hash FROM secure_birth_positions p LEFT JOIN secure_applied a ON a.position=p.position WHERE p.scope=? ORDER BY p.author,p.sequence,a.hash",
        ] {
            snapshot.extend(collect_rows(self.conn.query(sql, [id]).await?).await?);
        }
        Ok(snapshot)
    }

    pub(super) async fn reference_cuts(
        &self,
        scope: ResourceScope,
        id: i64,
        mut bound: i64,
        cuts: &[SealCut],
    ) -> Result<Vec<Vec<SqlValue>>, Error> {
        self.conn.execute("SAVEPOINT reference_cuts", ()).await?;
        for cut in cuts {
            let seal = self.known_seal(scope, cut.seal)?;
            let mut change = self.covered_after(scope, id, bound, seal).await?;
            self.keep_transactions_whole(cut.depth, seal, std::slice::from_mut(&mut change))
                .await?;
            self.place_cut(cut.depth, &change).await?;
            bound = change.through;
        }
        let expected = self.cut_membership(id).await?;
        self.conn.execute("ROLLBACK TO reference_cuts", ()).await?;
        self.conn.execute("RELEASE reference_cuts", ()).await?;
        Ok(expected)
    }
}

#[cfg(not(target_family = "wasm"))]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn compare_reset_histories(&self, scope: ResourceScope, seeds: u64) {
        use rand::{RngExt, SeedableRng, rngs::StdRng, seq::SliceRandom};
        let inner = self.inner.lock(Class::Background).await;
        let id = inner.find_scope_id(scope).await.unwrap().unwrap();
        let original: Vec<_> = inner
            .applied_after(id, 0)
            .await
            .unwrap()
            .into_iter()
            .collect();
        let cuts = inner.cuts_after_the_base(id).await.unwrap();
        assert!(cuts.len() >= 4);
        let mut totals = [0; 4];
        for seed in (cuts.len() as u64 * seeds)..(cuts.len() as u64 + 1) * seeds {
            let mut rng = StdRng::seed_from_u64(seed);
            inner
                .conn
                .execute("SAVEPOINT reset_history", ())
                .await
                .unwrap();
            let mut writes = original.clone();
            writes.shuffle(&mut rng);
            for (position, hash) in &writes {
                inner.append_position(id, *position, hash).await.unwrap();
            }
            for cut in &cuts[..cuts.len() - 1] {
                if rng.random_ratio(1, 4) {
                    inner
                        .conn
                        .execute(
                            "DELETE FROM secure_seal_bounds WHERE scope=? AND depth=?",
                            [id, cut.depth],
                        )
                        .await
                        .unwrap();
                }
            }
            if rng.random_bool(0.5) {
                inner.conn.execute("UPDATE secure_replayed SET sealed=0,deciding_seal=NULL WHERE scope=? AND members>1", [id]).await.unwrap();
                if rng.random_bool(0.5) {
                    let verdict = rocky_core::replay::SealVerdict::LeftOut;
                    inner.conn.execute(
                        "INSERT OR REPLACE INTO secure_seal_verdicts SELECT b.seal,r.txn,r.hash,o.scope,o.author,?1,'test' FROM secure_replayed r JOIN secure_operations o ON o.hash=r.hash JOIN secure_seal_bounds b ON b.scope=r.scope WHERE r.scope=?2 AND r.members>1",
                        bindings(vec![SqlValue::Blob(encode(&verdict).unwrap()),SqlValue::Integer(id)]),
                    ).await.unwrap();
                }
            }
            if rng.random_ratio(1, 4) {
                inner.conn.execute(
                    "INSERT OR IGNORE INTO secure_left_out_heads SELECT hash,author,sequence+1000 FROM secure_position_sources WHERE hash=? AND kind=0",
                    [writes[0].1.clone()],
                ).await.unwrap();
            }
            inner
                .conn
                .execute(
                    "UPDATE secure_seal_bounds SET position=0 WHERE scope=?",
                    [id],
                )
                .await
                .unwrap();
            let selected = inner.cuts_after_the_base(id).await.unwrap();
            crate::HistoryCost::take();
            let expected = inner.reference_cuts(scope, id, 0, &selected).await.unwrap();
            let old = crate::HistoryCost::take();
            inner.plan_reset(scope, id, 0, &selected).await.unwrap();
            let new = crate::HistoryCost::take();
            assert_eq!(
                inner.cut_membership(id).await.unwrap(),
                expected,
                "seed {seed}"
            );
            assert!(new.reset_moves <= writes.len(), "seed {seed}");
            assert_eq!(new.reset_headers, writes.len(), "seed {seed}");
            totals[0] += old.reset_moves;
            totals[1] += new.reset_moves;
            totals[2] += old.reset_headers;
            totals[3] += new.reset_headers;
            inner
                .conn
                .execute("ROLLBACK TO reset_history", ())
                .await
                .unwrap();
            inner
                .conn
                .execute("RELEASE reset_history", ())
                .await
                .unwrap();
        }
        println!(
            "reset plans writes={} seeds={seeds} moves={} -> {} headers={} -> {}",
            original.len(),
            totals[0],
            totals[1],
            totals[2],
            totals[3]
        );
        assert!(totals[0] > totals[1]);
        assert!(totals[2] > totals[3]);
    }
}
