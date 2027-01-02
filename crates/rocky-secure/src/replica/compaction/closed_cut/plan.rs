use super::*;

struct ResetWrite {
    position: i64,
    hash: Hash,
    tip: TipId,
    mark: AuthorMark,
    place: Option<(i64, i64)>,
    shared: Option<Vec<u8>>,
    dependencies: Vec<Hash>,
}

struct ResetPlan {
    writes: Vec<ResetWrite>,
    by_hash: HashMap<Hash, usize>,
    by_position: HashMap<i64, usize>,
    first: Vec<Option<usize>>,
    voids: HashMap<Hash, Option<Hash>>,
}

impl ResetPlan {
    fn retain_closed(
        &self,
        taking: &mut HashSet<usize>,
        heads: &HashMap<Hash, SuffixFrame>,
        naming: &HashSet<Hash>,
        mut moved: impl FnMut(&ResetWrite) -> Result<Standing, Error>,
    ) -> Result<(), Error> {
        let mut suffix = Suffix {
            order: Vec::new(),
            frames: heads.clone(),
        };
        for &index in taking.iter() {
            let write = &self.writes[index];
            if naming.contains(&write.hash) {
                suffix
                    .frames
                    .insert(write.hash, SuffixFrame::alone(Standing::LeftOut));
                continue;
            }
            let mut frame = SuffixFrame::alone(Standing::Covered);
            for &dependency in &write.dependencies {
                let mut cursor = Some(dependency);
                for _ in 0..=self.voids.len() {
                    let Some(hash) = cursor else { break };
                    if let Some(&prior) = self.by_hash.get(&hash) {
                        if self.first[prior].is_none() {
                            if !taking.contains(&prior)
                                && let std::collections::hash_map::Entry::Vacant(slot) =
                                    suffix.frames.entry(hash)
                            {
                                slot.insert(SuffixFrame::alone(moved(&self.writes[prior])?));
                            }
                            frame.dependencies.push(hash);
                        }
                        break;
                    }
                    if heads.contains_key(&hash) {
                        frame.dependencies.push(hash);
                        break;
                    }
                    cursor = self.voids.get(&hash).copied().flatten();
                }
            }
            suffix.frames.insert(write.hash, frame);
        }
        let mut holds = HashMap::new();
        for &index in taking.iter() {
            suffix.holds_back(self.writes[index].hash, &mut holds)?;
        }
        taking.retain(|&index| holds.get(&self.writes[index].hash) != Some(&true));
        Ok(())
    }
}

impl<A: RowApplication> Inner<A> {
    async fn reset_writes(&self, id: i64, bound: i64) -> Result<Vec<ResetWrite>, Error> {
        let mut writes = Vec::new();
        let mut after = bound;
        loop {
            let mut rows = self.conn.query(
            "SELECT a.position,a.hash,o.header,COALESCE(r.member,0),COALESCE(r.members,0),CASE WHEN r.sealed=0 AND r.members>1 THEN r.txn ELSE x'' END FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash LEFT JOIN secure_replayed r ON r.hash=a.hash WHERE a.scope=? AND a.position>? ORDER BY a.position LIMIT ?",
            [id,after,STEP_OPERATIONS as i64],
        ).await?;
            let start = writes.len();
            while let Some(row) = rows.next().await? {
                after = row.get(0)?;
                let header: p2panda_core::Header<Extensions> = decode(&row.get::<Vec<u8>>(2)?)?;
                #[cfg(test)]
                crate::HistoryCost::count(|c| c.reset_headers += 1);
                let members = row.get::<i64>(4)?;
                let txn = row.get::<Vec<u8>>(5)?;
                writes.push(ResetWrite {
                    position: after,
                    hash: checkpoint::hash_of(&row.get::<Vec<u8>>(1)?)?,
                    tip: header.extensions.tip,
                    mark: author_mark(&header)?,
                    place: (members > 0).then_some((row.get(3)?, members)),
                    shared: (!txn.is_empty()).then_some(txn),
                    dependencies: header
                        .previous
                        .iter()
                        .chain(header.backlink.iter())
                        .copied()
                        .collect(),
                });
            }
            if writes.len() - start < STEP_OPERATIONS {
                break;
            }
        }
        Ok(writes)
    }

    fn admission_schedule(
        &self,
        scope: ResourceScope,
        cuts: &[SealCut],
        writes: &[ResetWrite],
    ) -> Result<Vec<Vec<usize>>, Error> {
        let path = self.followed_path(scope.domain)?;
        let graph = self.graph_for(scope.domain)?;
        let mut schedule = vec![Vec::new(); cuts.len() + 1];
        let mut advances: BTreeMap<WriterId, Vec<(u64, usize)>> = BTreeMap::new();
        let mut segment = None;
        let mut depths = Vec::new();
        for (index, cut) in cuts.iter().enumerate() {
            let seal = self.known_seal(scope, cut.seal)?;
            let Some(place) = path.places.get(&seal.statement.tip) else {
                break;
            };
            let (depth, start) = (place.index, place.continued_from);
            if path.ids.get(depth) != Some(&cut.seal)
                || segment.is_some_and(|known| known != start)
                || depths.last().is_some_and(|prior| *prior >= depth)
            {
                break;
            }
            segment = Some(start);
            depths.push(depth);
            for mark in self.resolved_frontier(seal)?.iter() {
                let history = advances.entry(mark.author).or_default();
                if history.last().is_none_or(|(last, _)| *last < mark.sequence) {
                    history.push((mark.sequence, index));
                }
            }
        }
        for (index, write) in writes.iter().enumerate() {
            let earliest = if depths.len() == cuts.len()
                && let Some(place) = path.places.get(&write.tip)
                && Some(place.continued_from) == segment
                && graph.schema(write.tip).is_ok()
            {
                let source = depths.partition_point(|&target| target < place.index);
                let covered = advances
                    .get(&write.mark.author)
                    .and_then(|history| {
                        let at = history
                            .partition_point(|(sequence, _)| *sequence < write.mark.sequence);
                        history.get(at).map(|(_, index)| *index)
                    })
                    .unwrap_or(cuts.len());
                source.max(covered)
            } else {
                0
            };
            schedule[earliest].push(index);
        }
        Ok(schedule)
    }

    pub(in crate::replica::compaction) async fn plan_reset(
        &self,
        scope: ResourceScope,
        id: i64,
        bound: i64,
        cuts: &[SealCut],
    ) -> Result<(), Error> {
        let writes = self.reset_writes(id, bound).await?;
        let schedule = self.admission_schedule(scope, cuts, &writes)?;
        let external_heads = !collect_rows(self.conn.query(
            "SELECT 1 FROM secure_revoked_heads WHERE scope=?1 UNION ALL SELECT 1 FROM secure_operations WHERE scope=?1 AND status IN ('rejected','held','pending') UNION ALL SELECT 1 FROM secure_left_out_heads LIMIT 1",
            [encode(&scope)?],
        ).await?).await?.is_empty();
        let mut plan = ResetPlan {
            by_hash: writes
                .iter()
                .enumerate()
                .map(|(index, write)| (write.hash, index))
                .collect(),
            by_position: writes
                .iter()
                .enumerate()
                .map(|(index, write)| (write.position, index))
                .collect(),
            first: vec![None; writes.len()],
            voids: self.void_backlinks(id).await?,
            writes,
        };
        let change = SealChange {
            scope,
            id,
            bound,
            through: bound,
            excluded: BTreeMap::new(),
            changed: false,
            replayed: self.replayed_scope(scope),
        };
        let mut waiting = Vec::new();
        for (at, (cut, arrivals)) in cuts.iter().zip(schedule).enumerate() {
            waiting.extend(arrivals);
            if waiting.is_empty() {
                continue;
            }
            let seal = self.known_seal(scope, cut.seal)?;
            let graph = self.graph_for(scope.domain)?;
            let mut paths = self.sealed_paths(seal)?;
            let mut taking = HashSet::new();
            for &index in &waiting {
                let write = &plan.writes[index];
                if paths
                    .path::<A>(graph, write.tip)?
                    .admits(write.mark.author, write.mark.sequence)?
                {
                    taking.insert(index);
                }
            }
            if taking.is_empty() {
                continue;
            }
            let abandoned = graph.abandoned_writes(seal).map_err(credential)?;
            let (heads, naming) = if external_heads {
                (
                    self.left_out_heads(id, seal).await?,
                    self.writes_naming_a_left_out_head((id, bound), seal, |head| {
                        names(&abandoned, head)
                    })
                    .await?,
                )
            } else {
                Default::default()
            };
            loop {
                plan.retain_closed(&mut taking, &heads, &naming, |before| {
                    let path = paths.path::<A>(graph, before.tip)?;
                    Standing::moved_on(before.mark, before.place, &path, &abandoned)
                })?;
                if !taking
                    .iter()
                    .any(|&index| plan.writes[index].shared.is_some())
                {
                    break;
                }
                let skipped = self.previously_finalized(seal, cut.depth).await?;
                let split = self
                    .split_transactions(
                        seal,
                        cut.depth,
                        skipped,
                        std::slice::from_ref(&change),
                        |_, position| {
                            let index = *plan.by_position.get(&position)?;
                            plan.first[index].is_none().then(|| taking.contains(&index))
                        },
                    )
                    .await?;
                if split.is_empty() {
                    break;
                }
                let count = taking.len();
                taking.retain(|&index| {
                    plan.writes[index]
                        .shared
                        .as_ref()
                        .is_none_or(|txn| !split.contains(txn))
                });
                if taking.len() == count {
                    return Err(Error::Corrupt("split reset transaction".into()));
                }
            }
            for index in taking {
                plan.first[index] = Some(at);
            }
            waiting.retain(|&index| plan.first[index].is_none());
        }
        self.apply_reset_plan(id, bound, cuts, &plan).await
    }

    async fn apply_reset_plan(
        &self,
        id: i64,
        mut bound: i64,
        cuts: &[SealCut],
        plan: &ResetPlan,
    ) -> Result<(), Error> {
        let mut order: Vec<_> = (0..plan.writes.len()).collect();
        order.sort_by_key(|&index| plan.first[index].unwrap_or(cuts.len()));
        let mut appending = false;
        let mut last = bound;
        let mut ordered = order.into_iter().peekable();
        for at in 0..=cuts.len() {
            let mut end = None;
            while let Some(index) =
                ordered.next_if(|&index| plan.first[index].unwrap_or(cuts.len()) == at)
            {
                let write = &plan.writes[index];
                appending |= write.position < last;
                if appending {
                    self.append_position(id, write.position, write.hash.as_bytes())
                        .await?;
                }
                last = write.position;
                end = Some(write);
            }
            let Some(cut) = cuts.get(at) else { break };
            if let Some(write) = end {
                bound = if appending {
                    let mut row = self
                        .conn
                        .query(
                            "SELECT position FROM secure_applied WHERE hash=?",
                            [write.hash.as_bytes().to_vec()],
                        )
                        .await?;
                    row.next()
                        .await?
                        .ok_or_else(|| Error::Corrupt("reset cut position".into()))?
                        .get(0)?
                } else {
                    write.position
                };
            }
            self.conn.execute("UPDATE secure_seal_bounds SET position=?1 WHERE scope=?2 AND depth=?3 AND position<>?1",[bound,id,cut.depth]).await?;
        }
        Ok(())
    }
}
