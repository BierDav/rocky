use super::*;
use crate::sqlite::Value;

const SNAPSHOT_TABLES: [(&str, &str); 3] = [
    ("secure_replayed_seals", "seal"),
    ("secure_replayed_snapshots", "seal,version"),
    ("secure_replayed_seal_rows", "seal,version,row"),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Compared {
    pub(crate) cuts: usize,
    pub(crate) unproven: usize,
    pub(crate) skipped: usize,
    pub(crate) released: usize,
    pub(crate) off_path: usize,
}

type Listed = Vec<(i64, Commitment)>;

impl<A: RowApplication> Inner<A> {
    fn read_now(&self, sql: &str, params: Vec<Value>) -> Vec<Vec<Value>> {
        self.conn
            .connection()
            .rows(&self.conn.sql(sql), params)
            .unwrap()
    }

    fn undo_to(&self, savepoint: &str) {
        for sql in [
            format!("ROLLBACK TO {savepoint}"),
            format!("RELEASE {savepoint}"),
        ] {
            self.conn.connection().run_now(&sql).unwrap();
        }
    }

    async fn every_settled_seal(&self, domain: Scope) -> Listed {
        let settled: Listed = self
            .read_now(
                "SELECT depth,seal FROM secure_finalized WHERE domain=? ORDER BY depth",
                vec![Value::Blob(encode(&domain).unwrap())],
            )
            .iter()
            .map(|row| match row.as_slice() {
                [Value::Integer(depth), Value::Blob(seal)] => {
                    (*depth, checkpoint::row_of(seal).unwrap())
                }
                other => panic!("{other:?}"),
            })
            .collect();
        let mut seals = Vec::new();
        if let Some((oldest, seal)) = settled.first()
            && let Some(at) = self.path_index(domain, *seal).unwrap()
        {
            for (index, seal) in self.path_ids(domain).unwrap()[..at].iter().enumerate() {
                let depth = oldest - i64::try_from(at - index).unwrap();
                if depth >= 1 {
                    seals.push((depth, *seal));
                }
            }
        }
        seals.extend(settled);
        seals
    }

    async fn skipped_cut_from_every_seal(
        &self,
        domain: Scope,
        seals: &Listed,
        time: u64,
    ) -> Option<(Commitment, Vec<(ResourceScope, Option<i64>)>)> {
        let graph = self.graph_for(domain).unwrap();
        let mut found = BTreeMap::<i64, (Commitment, Vec<_>)>::new();
        for (scope, id) in self.unverified_scopes_at(domain, time).await.unwrap() {
            let Some(id) = id else { continue };
            if !self.replayed_scope(scope) || self.base_off_path(scope, id).await.unwrap() {
                continue;
            }
            let uncovered = self.uncovered_marks(id).await.unwrap();
            let base = self.base_seal(id).await.unwrap();
            let covered = seals
                .iter()
                .filter(|(_, seal)| Some(*seal) == base)
                .map(|(depth, _)| *depth)
                .chain(self.latest_cut(id).await.unwrap().map(|cut| cut.depth))
                .max()
                .unwrap_or(0);
            for (depth, id_of_seal) in seals.iter().filter(|(depth, _)| *depth > covered) {
                let seal = graph.seal_by_id(*id_of_seal).unwrap();
                let covers_one = self.resolved_frontier(seal).unwrap().iter().any(|mark| {
                    uncovered
                        .get(&mark.author)
                        .is_some_and(|earliest| *earliest <= mark.sequence)
                });
                if covers_one && !self.deferred_at(scope, seal).await.unwrap() {
                    found
                        .entry(*depth)
                        .or_insert((*id_of_seal, Vec::new()))
                        .1
                        .push((scope, Some(id)));
                    break;
                }
            }
        }
        found.into_values().next()
    }

    fn snapshots_of(&self, id: i64) -> Vec<Vec<Vec<Value>>> {
        SNAPSHOT_TABLES
            .iter()
            .map(|(table, order)| {
                self.read_now(
                    &format!("SELECT * FROM {table} WHERE scope=? ORDER BY {order}"),
                    vec![Value::Integer(id)],
                )
            })
            .collect()
    }

    async fn compare_released_snapshots(&self, domain: Scope, id: i64, depth: i64) -> bool {
        let before = self.snapshots_of(id);
        self.conn
            .connection()
            .run_now("SAVEPOINT released")
            .unwrap();
        for (table, _) in SNAPSHOT_TABLES {
            self.read_now(
                &format!("DELETE FROM {table} WHERE scope=?1 AND seal IN(SELECT seal FROM secure_finalized WHERE domain=?2 AND compacted=0 AND depth<=?3) AND seal NOT IN(SELECT seal FROM secure_replayed_base_source WHERE scope=?1) AND seal NOT IN(SELECT seal FROM secure_base_transition WHERE scope=?1)"),
                vec![
                    Value::Integer(id),
                    Value::Blob(encode(&domain).unwrap()),
                    Value::Integer(depth - super::super::replay::SEAL_SNAPSHOTS),
                ],
            );
        }
        let expected = self.snapshots_of(id);
        self.undo_to("released");
        self.conn
            .connection()
            .run_now("SAVEPOINT released")
            .unwrap();
        self.release_seal_rows(domain, id, depth).await.unwrap();
        assert_eq!(self.snapshots_of(id), expected, "released through {depth}");
        self.undo_to("released");
        assert_eq!(self.snapshots_of(id), before);
        before != expected
    }

    fn compare_paths_to(&self, domain: Scope, seal: &SignedSeal) {
        let graph = self.graph_for(domain).unwrap();
        let mut remembered = self.sealed_paths(seal).unwrap();
        let mut walked = tips::SealPaths::sealed(seal);
        let Ok(frontier) = self.resolved_frontier(seal) else {
            return;
        };
        for source in graph
            .seals()
            .iter()
            .map(|known| known.statement.tip)
            .chain([self.workspace.tip])
        {
            let remembered = remembered.path::<A>(graph, source).unwrap();
            let walked = walked.path::<A>(graph, source).unwrap();
            assert_eq!(remembered.reaches_source(), walked.reaches_source());
            assert_eq!(remembered.passes_its_source(), walked.passes_its_source());
            for mark in frontier.iter() {
                assert_eq!(
                    remembered
                        .admitted_through(mark.author, (0, u64::MAX))
                        .unwrap(),
                    walked.admitted_through(mark.author, (0, u64::MAX)).unwrap()
                );
                assert_eq!(
                    remembered.open_to_a_later_seal(mark.author),
                    walked.open_to_a_later_seal(mark.author)
                );
            }
        }
    }

    pub(crate) async fn compare_remembered_lookups(&self) -> Compared {
        let mut compared = Compared::default();
        let Some((domain, _)) = self.workspace.followed.clone() else {
            return compared;
        };
        let time = now().unwrap();
        let every = self.every_settled_seal(domain).await;
        let mut depths = BTreeSet::from([0]);
        for row in self.read_now(
            "SELECT depth,position FROM secure_seal_bounds WHERE domain=?",
            vec![Value::Blob(encode(&domain).unwrap())],
        ) {
            let [Value::Integer(depth), position] = row.as_slice() else {
                panic!("{row:?}")
            };
            depths.insert(*depth);
            compared.cuts += 1;
            compared.unproven += usize::from(*position == Value::Null);
        }
        for covered in depths {
            let after: Listed = every
                .iter()
                .filter(|(depth, _)| *depth > covered)
                .copied()
                .collect();
            assert_eq!(
                self.settled_seals_after(domain, covered).await.unwrap(),
                after
            );
        }
        for seal in self.graph_for(domain).unwrap().seals() {
            let id = seal.id().unwrap();
            let known = every.iter().find(|(_, known)| *known == id);
            assert_eq!(
                self.known_seal_depth(domain, id).await.unwrap(),
                known.map(|(depth, _)| *depth)
            );
            self.finalized_depth(domain, id).await.unwrap();
            self.compare_paths_to(domain, seal);
        }
        self.next_unsettled(domain).await.unwrap();
        let skipped = self
            .next_skipped_cut(domain, &BTreeSet::new(), time)
            .await
            .unwrap()
            .map(|(seal, scopes)| (seal.id().unwrap(), scopes));
        let expected = self.skipped_cut_from_every_seal(domain, &every, time).await;
        assert_eq!(skipped, expected);
        compared.skipped = usize::from(skipped.is_some());
        let newest = every.last().map_or(0, |(depth, _)| *depth);
        for (scope, id) in self.domain_scopes(domain).await.unwrap() {
            compared.off_path += usize::from(self.base_off_path(scope, id).await.unwrap());
            for depth in 0..=newest + super::super::replay::SEAL_SNAPSHOTS + 1 {
                compared.released +=
                    usize::from(self.compare_released_snapshots(domain, id, depth).await);
            }
        }
        compared
    }

    async fn compare_after(&self, change: &str, params: Vec<Value>) -> Compared {
        let connection = self.conn.connection();
        connection.run_now("SAVEPOINT changed").unwrap();
        self.read_now(change, params);
        let compared = self.compare_remembered_lookups().await;
        self.undo_to("changed");
        compared
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn path_visits_of_a_write_on_the_followed_tip(&self) -> usize {
        let inner = self.inner.lock(Class::Background).await;
        let (domain, _) = inner.workspace.followed.clone().unwrap();
        let tip = inner.workspace.tip;
        inner.invalidate_context();
        crate::HistoryCost::take();
        let path = inner
            .path_to(inner.graph_for(domain).unwrap(), tip, tip)
            .unwrap();
        assert!(path.reaches_source());
        crate::HistoryCost::take().path_visits
    }

    pub(crate) async fn compare_remembered_lookups(&self) -> Compared {
        self.inner
            .lock(Class::Background)
            .await
            .compare_remembered_lookups()
            .await
    }

    pub(crate) async fn compare_lookups_while_cuts_change(&self) -> Compared {
        let inner = self.inner.lock(Class::Background).await;
        let (domain, _) = inner.workspace.followed.clone().unwrap();
        let intact = inner.compare_remembered_lookups().await;
        let mut seen = intact;
        let mut note = |compared: Compared| {
            seen.unproven = seen.unproven.max(compared.unproven);
            seen.skipped += compared.skipped;
            seen.released += compared.released;
        };
        for row in inner.read_now(
            "SELECT scope,depth FROM secure_seal_bounds ORDER BY scope,depth",
            Vec::new(),
        ) {
            let [Value::Integer(id), Value::Integer(depth)] = row.as_slice() else {
                panic!("{row:?}")
            };
            for change in [
                "UPDATE secure_seal_bounds SET position=0 WHERE scope=? AND depth=?",
                "UPDATE secure_seal_bounds SET position=position+1 WHERE scope=? AND depth=?",
                "UPDATE secure_seal_bounds SET position=NULL WHERE scope=? AND depth=?",
                "UPDATE secure_seal_bounds SET position=NULL WHERE scope=? AND depth>=?",
                "DELETE FROM secure_seal_bounds WHERE scope=? AND depth=?",
                "DELETE FROM secure_seal_bounds WHERE scope=? AND depth>=?",
            ] {
                note(
                    inner
                        .compare_after(change, vec![Value::Integer(*id), Value::Integer(*depth)])
                        .await,
                );
            }
        }
        for (depth, _) in inner.every_settled_seal(domain).await {
            for change in [
                "DELETE FROM secure_finalized WHERE domain=? AND depth>=?",
                "DELETE FROM secure_finalized WHERE domain=? AND depth<?",
            ] {
                let params = vec![Value::Blob(encode(&domain).unwrap()), Value::Integer(depth)];
                note(inner.compare_after(change, params).await);
            }
        }
        let connection = inner.conn.connection();
        for (scope, id) in inner.domain_scopes(domain).await.unwrap() {
            connection.run_now("SAVEPOINT recovered").unwrap();
            let reached = inner.newest_reached_seal(scope, id).await.unwrap();
            inner.invalidate_cuts_from(scope, id, 1).await.unwrap();
            note(inner.compare_remembered_lookups().await);
            inner.read_now(
                "DELETE FROM secure_seal_bounds WHERE scope=?",
                vec![Value::Integer(id)],
            );
            inner
                .restore_every_cleaned_cut(scope, id, reached)
                .await
                .unwrap();
            note(inner.compare_remembered_lookups().await);
            inner.doubt_cuts_after(id, None).await.unwrap();
            let doubted = inner.compare_remembered_lookups().await;
            assert!(reached.is_none() || doubted.unproven > 0, "{doubted:?}");
            note(doubted);
            assert_eq!(
                inner
                    .place_proven_cuts(domain, now().unwrap())
                    .await
                    .unwrap(),
                reached.is_some()
            );
            assert_eq!(inner.compare_remembered_lookups().await.unproven, 0);
            inner.undo_to("recovered");
        }
        assert_eq!(inner.compare_remembered_lookups().await, intact);
        seen
    }
}
