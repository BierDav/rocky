use super::*;
use crate::replica::checkpoint::{LogPosition, SealedOutcomes};

const LIMIT: i64 = 256 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Aside {
    since: u64,
    parts: BTreeMap<ResourceScope, Part>,
    review: bool,
    confirmed: bool,
}

#[derive(Serialize, Deserialize)]
struct Part {
    base: Commitment,
    tip: TipId,
    sealed: KnownDrops,
    missing: Vec<Entries>,
    gap_at_reset: Option<Vec<Entries>>,
    saved: bool,
    whole: bool,
    replayed: bool,
}

#[derive(Serialize, Deserialize)]
struct KnownDrops {
    listed: BTreeSet<Stamp>,
    horizon: Option<Stamp>,
}
impl KnownDrops {
    fn of(outcomes: &SealedOutcomes) -> Self {
        Self {
            listed: outcomes
                .listed
                .iter()
                .map(|drop| drop.stamp.clone())
                .collect(),
            horizon: outcomes.horizon.clone(),
        }
    }
    fn misses_one_of(&self, outcomes: &SealedOutcomes) -> bool {
        let listed = outcomes.listed.iter().map(|drop| &drop.stamp);
        listed.chain(&outcomes.horizon).any(|stamp| {
            self.horizon.as_ref().is_none_or(|horizon| stamp > horizon)
                && !self.listed.contains(stamp)
        })
    }
}

fn beyond_frontier(gaps: &[Entries], frontier: &[LogPosition]) -> Vec<Entries> {
    gaps.iter()
        .cloned()
        .map(|mut gap| {
            if let Some(log) = frontier.iter().find(|log| log.author == gap.author) {
                gap.after = gap.after.max(log.sequence as i64);
            }
            gap
        })
        .filter(|gap| gap.after < gap.through)
        .collect()
}

impl Aside {
    fn pending(&self) -> bool {
        self.parts.values().any(|part| !part.saved)
    }
    fn missing(&self) -> impl Iterator<Item = &Entries> {
        self.parts.values().flat_map(|part| &part.missing)
    }
    fn undecided(&self) -> bool {
        self.parts.values().any(|part| part.gap_at_reset.is_some())
    }
    fn needless(&self) -> bool {
        let resets = self
            .parts
            .values()
            .filter_map(|part| part.gap_at_reset.as_ref());
        !self.confirmed && self.missing().next().is_none() && resets.flatten().next().is_none()
    }
    fn finished(&self) -> bool {
        self.parts.is_empty()
            || self.needless()
            || !self.pending()
                && !self.undecided()
                && self.missing().next().is_none()
                && !(self.confirmed && self.review)
    }
    fn shown(&self) -> bool {
        self.missing().next().is_some() || self.confirmed && self.review
    }
    fn positions(&self) -> Gaps {
        let parts = self.parts.iter();
        parts
            .map(|(&scope, part)| (scope, part.missing.clone()))
            .collect()
    }
    fn gaps(&self) -> Gaps {
        self.parts
            .iter()
            .filter(|(_, part)| !part.missing.is_empty())
            .map(|(&scope, part)| (scope, part.missing.clone()))
            .collect()
    }
    fn alert(
        &self,
        id: i64,
        scope: ResourceScope,
        waiting: &BTreeMap<Hash, (ResourceScope, PublicKey)>,
    ) -> Result<Blocker, Error> {
        let writers: BTreeSet<_> = self.missing().map(|gap| gap.author.to_hex()).collect();
        let fingerprint = rocky_core::commitment(LAST_COPY, &encode(&(id, self, waiting))?);
        Ok(Blocker {
            scope: rocky_core::scope_label(&scope),
            kind: BlockerKind::LastCopy {
                id: blockers::hex(&fingerprint),
                entries: self.missing().map(Entries::count).sum(),
                waiting: waiting.len() as u64,
                review: self.review,
                saved: true,
                writers: writers.into_iter().collect(),
            },
            clears_by: if self.missing().next().is_none() {
                ClearsBy::Application
            } else {
                ClearsBy::AnyPeer
            },
            since: Some(self.since),
        })
    }
}

impl<A: RowApplication> Inner<A> {
    pub(super) fn aside_limit(&self) -> i64 {
        #[cfg(test)]
        if let Some(limit) = self.last_copies.limit {
            return limit;
        }
        LIMIT
    }
    async fn asides(&self) -> Result<Vec<(i64, Aside)>, Error> {
        if !self.last_copies.saved {
            return Ok(Vec::new());
        }
        let mut result = Vec::new();
        let mut query = self
            .conn
            .query("SELECT id,state FROM secure_asides ORDER BY id", ())
            .await?;
        while let Some(row) = query.next().await? {
            result.push((
                row.get(0)?,
                decode_bounded(&row.get::<Vec<u8>>(1)?, LIMIT as usize)?,
            ));
        }
        Ok(result)
    }
    async fn remove_aside(&self, id: i64) -> Result<(), Error> {
        self.conn
            .execute("DELETE FROM secure_aside_rows WHERE aside=?", [id])
            .await?;
        self.conn
            .execute("DELETE FROM secure_asides WHERE id=?", [id])
            .await?;
        Ok(())
    }
    async fn update_aside(&self, id: i64, aside: &Aside) -> Result<(), Error> {
        if aside.finished() {
            return self.remove_aside(id).await;
        }
        self.conn
            .execute(
                "UPDATE secure_asides SET state=? WHERE id=?",
                bindings(vec![SqlValue::Blob(encode(aside)?), SqlValue::Integer(id)]),
            )
            .await?;
        Ok(())
    }
    pub(super) async fn remove_asides_awaiting(&self, scope: ResourceScope) -> Result<(), Error> {
        for (id, aside) in self.asides().await? {
            if aside.parts.get(&scope).is_some_and(|part| !part.saved) {
                self.remove_aside(id).await?;
            }
        }
        Ok(())
    }
    pub(in crate::replica) async fn forget_held_asides(
        &mut self,
        scope: ResourceScope,
    ) -> Result<(), Error> {
        self.last_copies.refused.remove(&scope);
        self.retry_refused_switches();
        for (id, mut aside) in self.asides().await? {
            if aside.parts.remove(&scope).is_some() {
                self.conn
                    .execute(
                        "DELETE FROM secure_aside_rows WHERE aside=? AND scope=?",
                        bindings(vec![SqlValue::Integer(id), SqlValue::Blob(encode(&scope)?)]),
                    )
                    .await?;
                self.update_aside(id, &aside).await?;
            }
        }
        Ok(())
    }
    pub(super) async fn aside_alerts(&self) -> Result<Vec<Blocker>, Error> {
        let mut alerts = Vec::new();
        for (id, aside) in self.asides().await? {
            let waiting = self.stranded(&aside.positions()).await?;
            for (&scope, part) in &aside.parts {
                if aside.shown() && part.saved && self.holds_rows(scope).await? {
                    alerts.push(aside.alert(id, scope, &waiting)?);
                }
            }
        }
        Ok(alerts)
    }
    pub(super) async fn dismiss_aside(&self, shown: &Blocker) -> Result<bool, Error> {
        for (id, aside) in self.asides().await? {
            let waiting = self.stranded(&aside.positions()).await?;
            for (&scope, part) in &aside.parts {
                if part.saved
                    && self.holds_rows(scope).await?
                    && aside.alert(id, scope, &waiting)?.kind == shown.kind
                    && rocky_core::scope_label(&scope) == shown.scope
                {
                    if aside.pending() {
                        return Err(denied("linked tables are still switching bases"));
                    }
                    self.remove_aside(id).await?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    async fn losing_part(
        &self,
        scope: ResourceScope,
        base: &SignedCheckpoint,
        winner: Option<&SignedCheckpoint>,
    ) -> Result<Part, Error> {
        Ok(Part {
            base: base.id()?,
            tip: base.statement.tip,
            sealed: KnownDrops::of(&base.statement.outcomes),
            missing: self.covered_by_the_lost_base_alone(scope, winner).await?,
            gap_at_reset: None,
            saved: false,
            whole: false,
            replayed: self.replayed_scope(scope),
        })
    }
    async fn new_aside(&self, scope: ResourceScope, time: u64) -> Result<Aside, Error> {
        let mut parts = BTreeMap::new();
        for (member, base) in self.lost_bases_linked_to(scope).await? {
            let mut part = self.losing_part(member, &base, None).await?;
            if let Some(known) = self.known_gap(member, part.base)? {
                part.missing = self.not_held_of(member, known).await?;
            }
            parts.insert(member, part);
        }
        Ok(Aside {
            since: time,
            parts,
            review: false,
            confirmed: false,
        })
    }
    pub(in crate::replica) async fn set_aside_losing_base(
        &mut self,
        scope: ResourceScope,
        id: i64,
        winner: Option<&SignedCheckpoint>,
        time: u64,
    ) -> Result<BTreeSet<PublicKey>, Error> {
        let Some(base) = self.lost_base(scope).await? else {
            return Ok(BTreeSet::new());
        };
        let writers = self
            .set_aside_lost_base(scope, id, (&base, winner), time)
            .await?;
        self.retry_refused_switches();
        Ok(writers)
    }
    async fn set_aside_lost_base(
        &mut self,
        scope: ResourceScope,
        id: i64,
        (base, winner): (&SignedCheckpoint, Option<&SignedCheckpoint>),
        time: u64,
    ) -> Result<BTreeSet<PublicKey>, Error> {
        let found = self
            .asides()
            .await?
            .into_iter()
            .find(|(_, aside)| aside.parts.get(&scope).is_some_and(|part| !part.saved));
        let (existing, mut aside) = match found {
            Some((key, aside)) => (Some(key), aside),
            None => (None, self.new_aside(scope, time).await?),
        };
        let mut part = self.losing_part(scope, base, winner).await?;
        part.saved = true;
        let writers = part.missing.iter().map(|gap| gap.author).collect();
        let replayed = part.replayed;
        let given_up = self.may_go(scope, part.base, &part.missing);
        match winner {
            _ if given_up => part.missing.clear(),
            Some(winner) => {
                aside.confirmed |= !part.missing.is_empty();
                aside.review |= part.sealed.misses_one_of(&winner.statement.outcomes);
            }
            None => {
                part.whole = true;
                part.gap_at_reset = Some(part.missing.clone());
            }
        }
        aside.parts.insert(scope, part);
        let waits_for_others = existing.is_some() && !aside.finished();
        if aside.finished() || given_up && !waits_for_others {
            if let Some(key) = existing {
                self.remove_aside(key).await?;
            }
            return Ok(writers);
        }
        let key = match existing {
            Some(key) => {
                self.update_aside(key, &aside).await?;
                key
            }
            None => {
                let mut inserted = self
                    .conn
                    .query(
                        "INSERT INTO secure_asides(state) VALUES(?) RETURNING id",
                        [encode(&aside)?],
                    )
                    .await?;
                inserted
                    .next()
                    .await?
                    .ok_or_else(|| Error::Corrupt("missing aside id".into()))?
                    .get::<i64>(0)?
            }
        };
        if given_up {
            return Ok(writers);
        }
        self.last_copies.saved = true;
        let (old, new, column) = if replayed {
            ("secure_replayed_base", "secure_replayed_staged", "image")
        } else {
            (
                "secure_checkpoint_rows",
                "secure_rebootstrap_rows",
                "fields",
            )
        };
        let difference = match winner {
            Some(_) => format!(
                "SELECT a.row,a.{column} AS image FROM {old} a LEFT JOIN {new} b ON a.scope=b.scope AND a.row=b.row WHERE a.scope=?1 AND a.{column} IS NOT b.{column} UNION ALL SELECT b.row,NULL FROM {new} b WHERE b.scope=?1 AND NOT EXISTS(SELECT 1 FROM {old} a WHERE a.scope=?1 AND a.row=b.row)"
            ),
            None => format!("SELECT row,{column} AS image FROM {old} WHERE scope=?1"),
        };
        let tip = winner.filter(|_| replayed).map(|w| w.statement.tip);
        if !self
            .save_difference(key, scope, id, &difference, new, tip)
            .await?
        {
            if aside.missing().next().is_none() {
                self.remove_aside(key).await?;
                return Ok(writers);
            }
            let mut gaps = aside.gaps();
            gaps.insert(scope, covered_beyond(base, winner));
            self.refuse_switch(scope, Some(base.id()?), winner, gaps)?;
            return Err(Error::Application(Box::new(crate::network::LastCopyKept)));
        }
        Ok(writers)
    }
}

impl<A: RowApplication> Inner<A> {
    async fn save_difference(
        &self,
        key: i64,
        scope: ResourceScope,
        id: i64,
        difference: &str,
        new: &str,
        tip: Option<TipId>,
    ) -> Result<bool, Error> {
        let used = format!(
            "SELECT COALESCE(SUM(length(state)+64),0) + (SELECT COALESCE(SUM(length(scope)+length(row)+COALESCE(length(image),0)+COALESCE(length(lookup),0)+64),0) FROM secure_aside_rows) + (SELECT COALESCE(SUM(length(?2)+length(row)+COALESCE(length(image),0)+64),0) FROM ({difference})) FROM secure_asides"
        );
        let mut values = vec![SqlValue::Integer(id), SqlValue::Blob(encode(&scope)?)];
        let size = self
            .conn
            .query(&used, bindings(values.clone()))
            .await?
            .next()
            .await?
            .ok_or_else(|| Error::Corrupt("missing aside size".into()))?
            .get::<i64>(0)?;
        if size <= self.aside_limit() {
            values.push(SqlValue::Integer(key));
            self.conn.execute(format!("INSERT INTO secure_aside_rows SELECT ?3,?2,row,image,NULL FROM ({difference})"),bindings(values)).await?;
        }
        let keys = if size <= self.aside_limit()
            && let Some(tip) = tip
        {
            self.absent_row_keys(scope, id, tip, key, size, new).await?
        } else {
            0
        };
        Ok(size.saturating_add(keys) <= self.aside_limit())
    }
    pub(in crate::replica) async fn reduce_reset_copies(
        &self,
        id: i64,
        winner: &CheckpointStatement,
    ) -> Result<(), Error> {
        let scope = winner.scope;
        for (key, mut aside) in self.asides().await? {
            let Some(part) = aside.parts.get_mut(&scope).filter(|part| part.whole) else {
                continue;
            };
            if let Some(gap) = part.gap_at_reset.take() {
                part.missing = beyond_frontier(&part.missing, &winner.frontier);
                aside.confirmed |= !beyond_frontier(&gap, &winner.frontier).is_empty();
                aside.review |= part.sealed.misses_one_of(&winner.outcomes);
            }
            if aside.finished() {
                self.update_aside(key, &aside).await?;
                continue;
            }
            let Some(part) = aside.parts.get_mut(&scope) else {
                continue;
            };
            let (new, column) = if part.replayed {
                ("secure_replayed_base", "image")
            } else {
                ("secure_checkpoint_rows", "fields")
            };
            let missing = format!(
                "SELECT b.row,NULL AS image FROM {new} b WHERE b.scope=?1 AND NOT EXISTS(SELECT 1 FROM secure_aside_rows a WHERE a.aside={key} AND a.scope=?2 AND a.row=b.row)"
            );
            let point = self.savepoint("reduce_reset").await?;
            let tip = part.replayed.then_some(winner.tip);
            if self
                .save_difference(key, scope, id, &missing, new, tip)
                .await?
            {
                self.conn.execute(
                    format!("DELETE FROM secure_aside_rows AS a WHERE a.aside=?1 AND a.scope=?2 AND EXISTS(SELECT 1 FROM {new} b WHERE b.scope=?3 AND b.row=a.row AND b.{column}=a.image)"),
                    bindings(vec![SqlValue::Integer(key),SqlValue::Blob(encode(&scope)?),SqlValue::Integer(id)]),
                ).await?;
                part.whole = false;
            } else {
                self.rollback_to(&point).await?;
            }
            self.conn.execute("RELEASE reduce_reset", ()).await?;
            self.update_aside(key, &aside).await?;
        }
        Ok(())
    }
    async fn uncovered_aside_positions(
        &self,
        scope: ResourceScope,
        gaps: &[Entries],
    ) -> Result<Vec<Entries>, Error> {
        let mut missing = Vec::new();
        if gaps.is_empty() {
            return Ok(missing);
        }
        let mut frontier = Vec::new();
        if let Some(id) = self.find_scope_id(scope).await?
            && let Some(base) = self
                .checkpoint_record(id, true)
                .await?
                .and_then(|record| record.signed)
            && let Some(seal) = base.statement.seal
            && self.finalized_through(scope.domain, seal).await?
        {
            frontier = base.statement.frontier;
        }
        for gap in beyond_frontier(gaps, &frontier) {
            missing.extend(self.not_retained_here(scope, gap).await?);
        }
        Ok(missing)
    }
    async fn still_to_switch(&self, scope: ResourceScope) -> Result<bool, Error> {
        let declared = self
            .workspace
            .typed
            .as_ref()
            .is_none_or(|typed| typed.declared_by_scope(scope).is_some());
        Ok(declared && self.lost_base(scope).await?.is_some())
    }
    async fn sealed_another_drop(&self, aside: &Aside) -> Result<bool, Error> {
        for (&scope, part) in aside.parts.iter().filter(|(_, part)| part.saved) {
            if let Some(id) = self.find_scope_id(scope).await?
                && part.sealed.misses_one_of(&self.sealed_outcomes(id).await?)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(in crate::replica) async fn refresh_asides(&mut self, sealed: bool) -> Result<(), Error> {
        if !self.last_copies.saved {
            return Ok(());
        }
        let mut changed = Vec::new();
        let mut saved = false;
        for (id, mut aside) in self.asides().await? {
            let mut update = false;
            let mut settled = Vec::new();
            for (&scope, part) in &mut aside.parts {
                if !part.saved {
                    if !self.still_to_switch(scope).await? {
                        settled.push(scope);
                    }
                } else if !part.missing.is_empty() {
                    let missing = self.uncovered_aside_positions(scope, &part.missing).await?;
                    if missing != part.missing {
                        part.missing = missing;
                        update = true;
                    }
                }
            }
            for scope in settled {
                aside.parts.remove(&scope);
                update = true;
            }
            if aside.confirmed
                && !aside.review
                && (sealed || aside.finished())
                && self.sealed_another_drop(&aside).await?
            {
                aside.review = true;
                update = true;
            }
            saved |= !aside.finished();
            if update || aside.finished() {
                changed.push((id, aside));
            }
        }
        if !changed.is_empty() {
            transaction!(self, |inner| {
                for (id, aside) in &changed {
                    inner.update_aside(*id, aside).await?;
                }
                inner.resume_restored_logs().await
            })?;
            self.retry_refused_switches();
        }
        self.last_copies.saved = saved;
        Ok(())
    }
}

struct Waiting {
    scope: ResourceScope,
    author: PublicKey,
    sequence: u64,
    transaction: Option<Commitment>,
    dependencies: Vec<Hash>,
    follows_a_missing_entry: bool,
}

impl<A: RowApplication> Inner<A> {
    async fn holds_dependency(&self, hash: Hash) -> Result<bool, Error> {
        let held = self
            .conn
            .query(
                "SELECT 1 FROM secure_operations WHERE hash=?1 UNION ALL SELECT 1 FROM secure_stubs WHERE hash=?1 UNION ALL SELECT 1 FROM secure_voids WHERE hash=?1 LIMIT 1",
                [hash.as_bytes().to_vec()],
            )
            .await?
            .next()
            .await?
            .is_some();
        Ok(held)
    }
    async fn stranded(
        &self,
        gaps: &Gaps,
    ) -> Result<BTreeMap<Hash, (ResourceScope, PublicKey)>, Error> {
        let mut pending = BTreeMap::new();
        let mut waiting = BTreeMap::new();
        let mut transactions = BTreeSet::new();
        if gaps.values().all(Vec::is_empty) {
            return Ok(waiting);
        }
        let mut records = self.conn.query("SELECT hash,header FROM secure_operations INDEXED BY secure_operations_pending WHERE status='pending'", ()).await?;
        while let Some(row) = records.next().await? {
            let header: p2panda_core::Header<Extensions> = decode(&row.get::<Vec<u8>>(1)?)?;
            let scope = header.extensions.scope;
            if !gaps.contains_key(&scope) || !self.holds_rows(scope).await? {
                continue;
            }
            let hash = checkpoint::hash_of(&row.get::<Vec<u8>>(0)?)?;
            let frame = self
                .frame(hash)
                .await?
                .ok_or_else(|| Error::Corrupt("missing pending entry".into()))?;
            let transaction = self
                .row_payload(&frame)
                .ok()
                .and_then(|payload| payload.membership().map(|member| member.transaction));
            let mut follows_a_missing_entry = false;
            for dependency in &header.previous {
                if !self.holds_dependency(*dependency).await? {
                    follows_a_missing_entry = true;
                    break;
                }
            }
            let dependencies = header
                .previous
                .iter()
                .chain(&header.backlink)
                .copied()
                .collect();
            pending.insert(
                hash,
                Waiting {
                    scope,
                    author: header.public_key,
                    sequence: header.seq_num,
                    transaction,
                    dependencies,
                    follows_a_missing_entry,
                },
            );
        }
        loop {
            let before = waiting.len();
            for (&hash, entry) in &pending {
                let Some(missing) = gaps.get(&entry.scope) else {
                    continue;
                };
                if entry.follows_a_missing_entry
                    || missing.iter().any(|gap| {
                        gap.author == entry.author && entry.sequence > gap.through as u64
                    })
                    || entry
                        .dependencies
                        .iter()
                        .any(|key| waiting.contains_key(key))
                    || entry
                        .transaction
                        .is_some_and(|txn| transactions.contains(&txn))
                {
                    waiting.insert(hash, (entry.scope, entry.author));
                    transactions.extend(entry.transaction);
                }
            }
            if waiting.len() == before {
                return Ok(waiting);
            }
        }
    }
    async fn given_up_positions(&self) -> Result<Gaps, Error> {
        let mut gaps = Gaps::new();
        for (&scope, refusal) in &self.last_copies.refused {
            let Some(given_up) = &refusal.given_up else {
                continue;
            };
            let base = self.signed_base(scope).await?;
            if base.as_ref().map(SignedCheckpoint::id).transpose()? == refusal.base {
                continue;
            }
            let covered = base.map_or_else(Vec::new, |base| base.statement.frontier);
            let mut missing = Vec::new();
            for gap in beyond_frontier(given_up, &covered) {
                missing.extend(self.not_retained_here(scope, gap).await?);
            }
            gaps.insert(scope, missing);
        }
        Ok(gaps)
    }
    pub(in crate::replica) async fn replace_stranded_signers(&mut self) -> Result<(), Error> {
        let asides = self.asides().await?.into_iter();
        let mut groups: Vec<_> = asides.map(|(_, aside)| aside.positions()).collect();
        groups.push(self.given_up_positions().await?);
        for gaps in groups {
            let mut authors = BTreeMap::<ResourceScope, BTreeSet<PublicKey>>::new();
            for (scope, author) in self.stranded(&gaps).await?.into_values() {
                authors.entry(scope).or_default().insert(author);
            }
            for (scope, signers) in authors {
                self.end_own_logs(scope, &signers).await?;
            }
        }
        Ok(())
    }
}

impl<A: RowApplication> Inner<A> {
    async fn absent_row_keys(
        &self,
        scope: ResourceScope,
        id: i64,
        tip: TipId,
        aside: i64,
        used: i64,
        new: &str,
    ) -> Result<i64, Error> {
        let corrupt = || Error::Corrupt("saved row key".into());
        let table = &self
            .workspace
            .typed
            .as_ref()
            .and_then(|typed| typed.by_scope(scope))
            .ok_or_else(corrupt)?
            .table;
        let fields = self.stored_field_ordinals().await?;
        let mut bytes = 0i64;
        let blob = encode(&scope)?;
        let mut after = Vec::new();
        loop {
            let records=collect_rows(self.conn.query(format!("SELECT a.row,b.image FROM secure_aside_rows a JOIN {new} b ON b.scope=?1 AND b.row=a.row WHERE a.aside=?2 AND a.scope=?3 AND a.row>?4 AND a.image IS NULL ORDER BY a.row LIMIT 32"),bindings(vec![SqlValue::Integer(id),SqlValue::Integer(aside),SqlValue::Blob(blob.clone()),SqlValue::Blob(after.clone())])).await?).await?;
            if records.is_empty() {
                return Ok(bytes);
            }
            for record in records {
                let [SqlValue::Blob(row), SqlValue::Blob(image)] = record.as_slice() else {
                    return Err(corrupt());
                };
                let images = self.current_images(
                    scope,
                    tip,
                    &[(checkpoint::row_of(row)?, fields.unpack(image)?)],
                )?;
                let (_, values) = images.first().ok_or_else(corrupt)?;
                let key = table
                    .key
                    .iter()
                    .map(|&index| values.get(index).cloned())
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(corrupt)?;
                let lookup = replay::values_blob(&key);
                bytes = bytes.saturating_add(lookup.len() as i64);
                if used.saturating_add(bytes) > self.aside_limit() {
                    return Ok(bytes);
                }
                self.conn
                    .execute(
                        "UPDATE secure_aside_rows SET lookup=? WHERE aside=? AND scope=? AND row=?",
                        bindings(vec![
                            SqlValue::Blob(lookup),
                            SqlValue::Integer(aside),
                            SqlValue::Blob(blob.clone()),
                            SqlValue::Blob(row.clone()),
                        ]),
                    )
                    .await?;
                after.clone_from(row);
            }
        }
    }
    async fn saved_rows(
        &self,
        shown: &Blocker,
        after: Option<Commitment>,
    ) -> Result<Vec<SavedRow>, Error> {
        for (id, aside) in self.asides().await? {
            for (&scope, part) in &aside.parts {
                if !part.saved
                    || rocky_core::scope_label(&scope) != shown.scope
                    || !self.holds_rows(scope).await?
                    || !self.readable(scope)?
                {
                    continue;
                }
                if aside
                    .alert(id, scope, &self.stranded(&aside.positions()).await?)?
                    .kind
                    != shown.kind
                {
                    continue;
                }
                self.require_scope_readable(scope).await?;
                if !part.replayed || self.manifest_of_tip(part.tip)? != self.manifest {
                    return Err(Error::Incompatible(
                        "saved rows require their original SQL schema".into(),
                    ));
                }
                return self.saved_page(id, scope, part.tip, after).await;
            }
        }
        Err(denied("the saved copy has changed or is unavailable"))
    }
    async fn saved_page(
        &self,
        id: i64,
        scope: ResourceScope,
        tip: TipId,
        after: Option<Commitment>,
    ) -> Result<Vec<SavedRow>, Error> {
        let corrupt = || Error::Corrupt("saved SQL row".into());
        let (table, condition, partition) = self.scope_rows(scope)?.ok_or_else(corrupt)?;
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let logical = typed.rows.schema().table(&table).ok_or_else(corrupt)?;
        let keys = &logical.primary_key;
        let predicate = keys
            .iter()
            .map(|column| format!("{}=?", typed::quoted(column)))
            .collect::<Vec<_>>()
            .join(" AND ");
        let exists = format!(
            "SELECT 1 FROM {} WHERE {condition} AND {predicate} LIMIT 1",
            typed::quoted(&table)
        );
        let fields = self.stored_field_ordinals().await?;
        let records=collect_rows(self.conn.query("SELECT row,image,lookup FROM secure_aside_rows WHERE aside=? AND scope=? AND row>? ORDER BY row LIMIT 32",bindings(vec![SqlValue::Integer(id),SqlValue::Blob(encode(&scope)?),SqlValue::Blob(after.map(|cursor|cursor.to_vec()).unwrap_or_default())])).await?).await?;
        let mut result = Vec::new();
        for record in records {
            let [SqlValue::Blob(row), image, lookup] = record.as_slice() else {
                return Err(corrupt());
            };
            let row = checkpoint::row_of(row)?;
            let (values, key) = match (image, lookup) {
                (SqlValue::Null, SqlValue::Blob(lookup)) => (None, replay::blob_values(lookup)?),
                (SqlValue::Blob(packed), SqlValue::Null) => {
                    let (_, image) = self
                        .current_images(scope, tip, &[(row, fields.unpack(packed)?)])?
                        .pop()
                        .ok_or_else(corrupt)?;
                    let key = typed
                        .by_scope(scope)
                        .ok_or_else(corrupt)?
                        .table
                        .key
                        .iter()
                        .map(|&index| image.get(index).cloned())
                        .collect::<Option<Vec<_>>>()
                        .ok_or_else(corrupt)?;
                    let values = logical
                        .columns
                        .iter()
                        .map(|column| column.sql_name.clone())
                        .zip(image)
                        .collect();
                    (Some(values), key)
                }
                _ => return Err(corrupt()),
            };
            if keys.len() != key.len() {
                return Err(corrupt());
            }
            let mut params = partition.clone();
            params.extend_from_slice(&key);
            let present = self
                .conn
                .query(&exists, bindings(params))
                .await?
                .next()
                .await?
                .is_some();
            result.push(SavedRow {
                row,
                key: keys.iter().cloned().zip(key).collect(),
                values,
                present,
            });
        }
        Ok(result)
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn rows_set_aside(
        &self,
        shown: &Blocker,
        after: Option<Commitment>,
    ) -> Result<Vec<SavedRow>, Error> {
        self.inner
            .lock(Class::Background)
            .await
            .saved_rows(shown, after)
            .await
    }
}
