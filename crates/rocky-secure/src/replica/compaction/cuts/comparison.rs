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
        let mut open_elsewhere = 0;
        let mut stated = 0;
        let mut abandoned = 0;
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
                if rng.random_ratio(1, 4) {
                    let linked=inner.conn.execute(
                        "UPDATE secure_replayed SET era=?1,sealed=0,deciding_seal=NULL WHERE scope<>?2 AND txn IN(SELECT txn FROM secure_replayed WHERE scope=?2 AND members>1)",
                        [cuts.last().unwrap().depth+1,id],
                    ).await.unwrap();
                    open_elsewhere += usize::from(linked > 0);
                } else if rng.random_bool(0.5) {
                    inner.conn.execute("DELETE FROM secure_seal_verdicts WHERE txn IN (SELECT txn FROM secure_replayed WHERE scope=? AND members>1)",[id]).await.unwrap();
                    let verdict = rocky_core::replay::SealVerdict::LeftOut;
                    let added=inner.conn.execute(
                        "INSERT OR REPLACE INTO secure_seal_verdicts SELECT b.seal,r.txn,r.hash,o.scope,o.author,?1,'test' FROM secure_replayed r JOIN secure_operations o ON o.hash=r.hash JOIN secure_seal_bounds b ON b.scope=r.scope WHERE r.scope=?2 AND r.members>1",
                        bindings(vec![SqlValue::Blob(encode(&verdict).unwrap()),SqlValue::Integer(id)]),
                    ).await.unwrap();
                    stated += usize::from(added > 0);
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
            abandoned += usize::from(
                selected.first().is_some_and(|cut| cut.seal == cuts[0].seal)
                    && !inner
                        .known_seal(scope, cuts[0].seal)
                        .unwrap()
                        .statement
                        .abandoned
                        .is_empty(),
            );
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
        println!(
            "reset coverage open_elsewhere={open_elsewhere} left_out={stated} abandoned={abandoned}"
        );
        assert!(open_elsewhere > 0 && stated > 0 && abandoned > 0);
        assert!(totals[0] > totals[1]);
        assert!(totals[2] > totals[3]);
    }
}

#[cfg(not(target_family = "wasm"))]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn compare_reset_segments(
        &self,
        scope: ResourceScope,
        own: WriterId,
        remote: Hash,
    ) {
        use rand::{SeedableRng, rngs::StdRng, seq::SliceRandom};
        let inner = self.inner.lock(Class::Background).await;
        let id = inner.find_scope_id(scope).await.unwrap().unwrap();
        let path = inner.followed_path(scope.domain).unwrap();
        let graph = inner.graph_for(scope.domain).unwrap();
        let cuts = inner.cuts_after_the_base(id).await.unwrap();
        assert_eq!(cuts.len(), 4);
        let seals: Vec<_> = cuts
            .iter()
            .map(|cut| inner.known_seal(scope, cut.seal).unwrap())
            .collect();
        let segments: BTreeSet<_> = seals
            .iter()
            .map(|seal| path.places[&seal.statement.tip].continued_from)
            .collect();
        let schemas: BTreeSet<_> = seals
            .iter()
            .map(|seal| graph.schema(seal.statement.tip).unwrap())
            .collect();
        let log=collect_rows(inner.conn.query(
            "SELECT o.header FROM secure_operations o JOIN secure_applied a ON a.hash=o.hash WHERE a.scope=? AND o.author=? ORDER BY o.sequence",
            bindings(vec![SqlValue::Integer(id),writer_value(own)])
        ).await.unwrap()).await.unwrap();
        let headers: Vec<p2panda_core::Header<Extensions>> = log
            .iter()
            .map(|row| {
                let [SqlValue::Blob(header)] = row.as_slice() else {
                    panic!("test header")
                };
                decode(header).unwrap()
            })
            .collect();
        let hashes: Vec<_> = headers
            .iter()
            .map(|h| h.hash().as_bytes().to_vec())
            .collect();
        assert!(headers[0].previous.is_empty() && headers[0].backlink.is_none());
        assert_eq!(headers[2].backlink, Some(headers[1].hash()));
        assert_eq!(headers[3].backlink, Some(headers[2].hash()));
        assert!(headers[4].previous.contains(&remote));
        let mut coverage = BTreeMap::<&str, usize>::new();
        for seed in 0..128 {
            let mut rng = StdRng::seed_from_u64(seed);
            inner
                .conn
                .execute("SAVEPOINT segmented_reset", ())
                .await
                .unwrap();
            let case = seed % 4;
            if case == 0 {
                let changed=inner.conn.execute(
                    "UPDATE secure_replayed SET txn=?1,member=sequence,members=2,sealed=0,deciding_seal=NULL WHERE hash IN (?1,?2)",
                    [hashes[0].clone(),hashes[1].clone()],
                ).await.unwrap();
                assert_eq!(changed, 2);
                let mut first = tips::SealPaths::sealed(seals[0]);
                let route = first.path::<A>(graph, headers[0].extensions.tip).unwrap();
                assert!(route.admits(own, 0).unwrap() && !route.admits(own, 1).unwrap());
            } else {
                let omitted = if case == 1 {
                    hashes[2].clone()
                } else {
                    remote.as_bytes().to_vec()
                };
                let changed=match case {
                    1=>{
                        inner.conn.execute(
                            "INSERT INTO secure_left_out_heads SELECT hash,author,sequence+1000 FROM secure_position_sources WHERE hash=? AND kind=0",
                            [hashes[1].clone()],
                        ).await.unwrap();
                        inner.conn.execute("INSERT INTO secure_voids SELECT scope,author,sequence,hash,header,NULL FROM secure_operations WHERE hash=?",[omitted.clone()]).await.unwrap()
                    }
                    2=>inner.conn.execute("INSERT INTO secure_revoked_heads SELECT o.hash,o.scope,o.header,c.chain FROM secure_operations o JOIN secure_chains c ON c.digest=o.chain WHERE o.hash=?",[omitted.clone()]).await.unwrap(),
                    _=>inner.conn.execute("UPDATE secure_operations SET status='pending' WHERE hash=?",[omitted.clone()]).await.unwrap(),
                };
                assert_eq!(changed, 1);
                for table in ["secure_replayed", "secure_applied"] {
                    inner
                        .conn
                        .execute(
                            format!("DELETE FROM {table} WHERE hash=?"),
                            [omitted.clone()],
                        )
                        .await
                        .unwrap();
                }
                if case != 3 {
                    inner
                        .conn
                        .execute("DELETE FROM secure_operations WHERE hash=?", [omitted])
                        .await
                        .unwrap();
                }
            }
            let mut writes: Vec<_> = inner
                .applied_after(id, 0)
                .await
                .unwrap()
                .into_iter()
                .collect();
            writes.shuffle(&mut rng);
            for (position, hash) in &writes {
                inner.append_position(id, *position, hash).await.unwrap();
            }
            inner
                .conn
                .execute(
                    "UPDATE secure_seal_bounds SET position=0 WHERE scope=?",
                    [id],
                )
                .await
                .unwrap();
            let expected = inner.reference_cuts(scope, id, 0, &cuts).await.unwrap();
            inner.plan_reset(scope, id, 0, &cuts).await.unwrap();
            assert_eq!(
                inner.cut_membership(id).await.unwrap(),
                expected,
                "segmented seed {seed}"
            );
            let (name, index, cut) = match case {
                0 => ("split", 0, 0),
                1 => ("void", 3, 1),
                2 => ("kept revoked head", 4, 1),
                _ => ("pending", 4, 1),
            };
            let blocked=collect_rows(inner.conn.query(
                "SELECT 1 FROM secure_applied a JOIN secure_seal_bounds b ON b.scope=a.scope WHERE a.hash=? AND b.depth=? AND a.position>b.position",
                bindings(vec![SqlValue::Blob(hashes[index].clone()),SqlValue::Integer(cuts[cut].depth)])
            ).await.unwrap()).await.unwrap();
            assert_eq!(blocked.len(), 1, "{name} seed {seed}");
            *coverage.entry(name).or_default() += 1;
            *coverage.entry("independent writers").or_default() += 1;
            *coverage.entry("schema change").or_default() += usize::from(schemas.len() > 1);
            *coverage.entry("second segment").or_default() += usize::from(segments.len() > 1);
            inner
                .conn
                .execute("ROLLBACK TO segmented_reset", ())
                .await
                .unwrap();
            inner
                .conn
                .execute("RELEASE segmented_reset", ())
                .await
                .unwrap();
        }
        println!("reset coverage {coverage:?}");
        for name in [
            "split",
            "independent writers",
            "void",
            "kept revoked head",
            "pending",
            "schema change",
            "second segment",
        ] {
            assert!(
                coverage.get(name).is_some_and(|count| *count > 0),
                "missing {name}"
            );
        }
    }
}
