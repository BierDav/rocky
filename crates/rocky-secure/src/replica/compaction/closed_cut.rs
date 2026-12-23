use super::*;

impl<A: RowApplication> Inner<A> {
    pub(super) async fn keep_transactions_whole(
        &self,
        domain: Scope,
        seal: &SignedSeal,
        changes: &mut [SealChange],
        reading: &mut Reading,
    ) -> Result<(), Error> {
        let depth = self.seal_depth(domain, seal).await?;
        let skipped = self
            .finalized(domain)
            .await?
            .last()
            .is_some_and(|last| depth <= last.depth)
            .then_some(depth);
        loop {
            let split = self.split_transactions(seal, skipped, changes).await?;
            if split.is_empty() {
                return Ok(());
            }
            let mut grown = BTreeSet::new();
            for txn in split {
                for row in collect_rows(self.conn.query("SELECT r.scope,a.position,a.hash FROM secure_replayed r JOIN secure_applied a ON a.hash=r.hash WHERE r.txn=? AND r.sealed=0", [txn]).await?).await? {
                    let [
                        SqlValue::Integer(scope),
                        SqlValue::Integer(position),
                        SqlValue::Blob(hash),
                    ] = row.as_slice()
                    else {
                        return Err(Error::Corrupt("seal transaction member".into()));
                    };
                    if let Some((index, change)) = changes
                        .iter_mut()
                        .enumerate()
                        .find(|(_, change)| change.id == *scope)
                        && change.holds(*position)
                    {
                        change.excluded.insert(*position, hash.clone());
                        grown.insert(index);
                    }
                }
            }
            for index in grown {
                let change = &mut changes[index];
                self.exclude_dependents(change.id, change.bound, &mut change.excluded, reading)
                    .await?;
                change.through = self
                    .last_included(change.id, change.bound, &change.excluded)
                    .await?;
            }
        }
    }
    async fn split_transactions(
        &self,
        seal: &SignedSeal,
        skipped: Option<i64>,
        changes: &[SealChange],
    ) -> Result<Vec<Vec<u8>>, Error> {
        let corrupt = || Error::Corrupt("seal transaction position".into());
        let graph = self.graph_for(seal.statement.scope)?;
        let mut held = BTreeSet::new();
        let depth = self.seal_depth(seal.statement.scope, seal).await?;
        let mut moved = self.left_out_by_statement(seal, depth, changes).await?;
        for change in changes.iter().filter(|change| change.replayed) {
            let mut after = change.bound;
            loop {
                let rows = collect_rows(self.conn.query("SELECT a.position,r.txn,r.author,r.sequence,r.member,r.members,p.tip FROM secure_applied a JOIN secure_replayed r ON r.hash=a.hash JOIN secure_position_sources p ON p.hash=a.hash AND p.kind=0 WHERE a.scope=? AND a.position>? AND r.sealed=0 AND r.members>1 ORDER BY a.position LIMIT ?", [change.id, after, STEP_OPERATIONS as i64]).await?).await?;
                for row in &rows {
                    let [
                        SqlValue::Integer(position),
                        SqlValue::Blob(txn),
                        SqlValue::Blob(author),
                        SqlValue::Integer(sequence),
                        SqlValue::Integer(member),
                        SqlValue::Integer(members),
                        SqlValue::Blob(tip),
                    ] = row.as_slice()
                    else {
                        return Err(corrupt());
                    };
                    after = *position;
                    if !change.holds(*position) {
                        moved.insert(txn.clone());
                        continue;
                    }
                    let last_member = sequence
                        .checked_add(members - 1 - member)
                        .and_then(|last| u64::try_from(last).ok())
                        .ok_or_else(corrupt)?;
                    let covers_every_member =
                        Self::sealed_frame_path(graph, TipId(checkpoint::row_of(tip)?), seal)?
                            .admits(stored_writer(author)?, last_member)?;
                    held.insert(txn.clone());
                    let left_open = match skipped {
                        Some(depth) => self.left_open_elsewhere(txn, depth, changes).await?,
                        None => false,
                    };
                    if !covers_every_member || left_open {
                        moved.insert(txn.clone());
                    }
                }
                if rows.len() < STEP_OPERATIONS {
                    break;
                }
            }
        }
        Ok(held.intersection(&moved).cloned().collect())
    }
    async fn left_open_elsewhere(
        &self,
        txn: &[u8],
        depth: i64,
        changes: &[SealChange],
    ) -> Result<bool, Error> {
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT scope FROM secure_replayed WHERE txn=? AND era>=?",
                    bindings(vec![SqlValue::Blob(txn.to_vec()), SqlValue::Integer(depth)]),
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Integer(scope)] = row.as_slice() else {
                return Err(Error::Corrupt("seal transaction member".into()));
            };
            if !changes.iter().any(|change| change.id == *scope) {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) async fn last_included(
        &self,
        id: i64,
        bound: i64,
        excluded: &BTreeMap<i64, Vec<u8>>,
    ) -> Result<i64, Error> {
        let latest = collect_rows(self.conn.query("SELECT position FROM secure_applied WHERE scope=? AND position>? ORDER BY position DESC LIMIT ?", [id, bound, i64::try_from(excluded.len()).map_err(|_| Error::Corrupt("excluded position count".into()))?.saturating_add(1)]).await?).await?;
        for row in latest {
            let [SqlValue::Integer(position)] = row.as_slice() else {
                return Err(Error::Corrupt("seal included position".into()));
            };
            if !excluded.contains_key(position) {
                return Ok(*position);
            }
        }
        Ok(bound)
    }
    pub(super) async fn exclude_dependents(
        &self,
        id: i64,
        bound: i64,
        excluded: &mut BTreeMap<i64, Vec<u8>>,
        reading: &mut Reading,
    ) -> Result<bool, Error> {
        if excluded.is_empty() || self.last_included(id, bound, excluded).await? == bound {
            return Ok(false);
        }
        let suffix = self.unsealed_suffix(id, bound, excluded).await?;
        let mut holds = HashMap::new();
        let mut grew = false;
        for (position, hash) in &suffix.order {
            if !excluded.contains_key(position)
                && self.held_back(*hash, &suffix, &mut holds, reading).await?
            {
                excluded.insert(*position, hash.as_bytes().to_vec());
                grew = true;
            }
        }
        Ok(grew)
    }
    async fn unsealed_suffix(
        &self,
        id: i64,
        bound: i64,
        excluded: &BTreeMap<i64, Vec<u8>>,
    ) -> Result<Suffix, Error> {
        let mut suffix = Suffix::default();
        let mut after = bound;
        loop {
            let rows = collect_rows(self.conn.query("SELECT a.position,a.hash,o.header FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>? ORDER BY a.position LIMIT ?", [id, after, STEP_OPERATIONS as i64]).await?).await?;
            for row in &rows {
                let [SqlValue::Integer(position), SqlValue::Blob(hash), header] = row.as_slice()
                else {
                    return Err(Error::Corrupt("seal dependent position".into()));
                };
                after = *position;
                let left_out = excluded.contains_key(position);
                let dependencies = match header {
                    SqlValue::Blob(header) => {
                        let header: p2panda_core::Header<Extensions> = decode(header)?;
                        header
                            .previous
                            .iter()
                            .chain(header.backlink.iter())
                            .copied()
                            .collect()
                    }
                    _ => {
                        return Err(Error::Corrupt(
                            "an applied operation after the last finalized seal is not retained"
                                .into(),
                        ));
                    }
                };
                let hash = checkpoint::hash_of(hash)?;
                suffix.order.push((*position, hash));
                suffix.frames.insert(
                    hash,
                    SuffixFrame {
                        left_out,
                        dependencies,
                    },
                );
            }
            if rows.len() < STEP_OPERATIONS {
                break;
            }
        }
        let voids = self.void_backlinks(id).await?;
        let known: HashSet<Hash> = suffix.frames.keys().copied().collect();
        for frame in suffix.frames.values_mut() {
            let mut reached = HashSet::new();
            let mut work = std::mem::take(&mut frame.dependencies);
            while let Some(dependency) = work.pop() {
                if !reached.insert(dependency) {
                    continue;
                }
                if known.contains(&dependency) {
                    frame.dependencies.push(dependency);
                } else if let Some(before) = voids.get(&dependency) {
                    work.extend(*before);
                }
            }
        }
        Ok(suffix)
    }
    async fn void_backlinks(&self, id: i64) -> Result<HashMap<Hash, Option<Hash>>, Error> {
        let corrupt = || Error::Corrupt("voided position".into());
        let mut links = HashMap::new();
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT hash,header FROM secure_voids WHERE scope=(SELECT scope FROM secure_scope_state WHERE id=?)",
                    [id],
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(hash), SqlValue::Blob(header)] = row.as_slice() else {
                return Err(corrupt());
            };
            let header: p2panda_core::Header<Extensions> = decode(header)?;
            links.insert(checkpoint::hash_of(hash)?, header.backlink);
        }
        Ok(links)
    }
    async fn held_back(
        &self,
        root: Hash,
        suffix: &Suffix,
        holds: &mut HashMap<Hash, bool>,
        reading: &mut Reading,
    ) -> Result<bool, Error> {
        let mut stack = vec![(root, false)];
        while let Some((hash, expanded)) = stack.pop() {
            if holds.contains_key(&hash) {
                continue;
            }
            let frame = suffix
                .frames
                .get(&hash)
                .ok_or_else(|| Error::Corrupt("seal dependency outside the suffix".into()))?;
            if !expanded {
                stack.push((hash, true));
                stack.extend(
                    frame
                        .dependencies
                        .iter()
                        .filter(|dependency| !holds.contains_key(*dependency))
                        .map(|dependency| (*dependency, false)),
                );
                continue;
            }
            let held = frame
                .dependencies
                .iter()
                .any(|dependency| holds.get(dependency) == Some(&true))
                || (frame.left_out && self.left_out_holds(hash, reading).await?);
            holds.insert(hash, held);
        }
        Ok(holds.get(&root) == Some(&true))
    }
    async fn left_out_holds(&self, hash: Hash, reading: &mut Reading) -> Result<bool, Error> {
        let Some(frame) = self.frame(hash).await? else {
            return Ok(true);
        };
        if !self.can_read(&frame)? {
            if self.applied_rows_here(hash).await? {
                return Ok(true);
            }
            reading.met_unreadable = true;
            return Ok(reading.unreadable == Unreadable::Holds);
        }
        Ok(!self.is_record_frame(&frame) && !self.revoked_chain(frame.chain()?)?)
    }
    async fn applied_rows_here(&self, hash: Hash) -> Result<bool, Error> {
        Ok(!collect_rows(
            self.conn
                .query(
                    "SELECT 1 WHERE EXISTS(SELECT 1 FROM secure_replayed WHERE hash=?1) OR EXISTS(SELECT 1 FROM secure_applied a JOIN secure_row_positions p ON p.position=a.position AND p.scope=a.scope WHERE a.hash=?1)",
                    [hash.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?
        .is_empty())
    }
    fn can_read(&self, frame: &EncryptedFrame) -> Result<bool, Error> {
        let extension = &frame.operation_ref()?.header.extensions;
        Ok(self
            .opening_key(extension.scope, extension.generation)
            .is_some()
            && self.manifest_of_tip(extension.tip).is_ok_and(|manifest| {
                manifest == self.manifest || self.catalog.contains_key(&manifest)
            }))
    }
    pub(super) async fn settled_seal_changes(
        &self,
        domain: Scope,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, i64)],
        indexed: bool,
    ) -> Result<Option<Vec<SealChange>>, Error> {
        let mut holding = Reading::counting(Unreadable::Holds);
        let changes = self
            .seal_changes(domain, seal, scopes, indexed, &mut holding)
            .await?;
        if !holding.met_unreadable {
            return Ok(Some(changes));
        }
        let freeing = self
            .seal_changes(
                domain,
                seal,
                scopes,
                indexed,
                &mut Reading::counting(Unreadable::Frees),
            )
            .await?;
        Ok(changes
            .iter()
            .map(SealChange::cut)
            .eq(freeing.iter().map(SealChange::cut))
            .then_some(changes))
    }
    pub(super) async fn cut_wait(
        &self,
        domain: Scope,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, Option<i64>)],
    ) -> Result<Option<FinalizationWait>, Error> {
        let mut materialized = Vec::new();
        for (scope, id) in scopes {
            if let Some(id) = id
                && !self.deferred_at(*scope, seal).await?
            {
                materialized.push((*scope, *id));
            }
        }
        let Some(changes) = self
            .settled_seal_changes(domain, seal, &materialized, true)
            .await?
        else {
            return Ok(Some(FinalizationWait::peer(UNREADABLE_LEFT_OUT.into())));
        };
        let replayed = changes.iter().filter(|change| change.replayed);
        let cuts: Vec<_> = replayed
            .clone()
            .map(|change| (change.id, change.through))
            .collect();
        let left_out = replayed
            .flat_map(|change| change.excluded.values())
            .map(|hash| checkpoint::hash_of(hash))
            .collect::<Result<_, _>>()?;
        let depth = self.seal_depth(domain, seal).await?;
        let settlement = self.settle(domain, seal, &changes).await?;
        if self
            .seal_order_waits_for_key(&cuts, &left_out, depth, &settlement.stated)
            .await?
        {
            return Ok(Some(FinalizationWait::peer(
                super::super::replay::KEY_WAITS.into(),
            )));
        }
        Ok(settlement.wait())
    }
}

pub(crate) const UNREADABLE_LEFT_OUT: &str =
    "a seal waits for the key or schema to read a frame it leaves out that covered frames build on";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Unreadable {
    Holds,
    Frees,
}

pub(super) struct Reading {
    unreadable: Unreadable,
    met_unreadable: bool,
}

impl Reading {
    fn counting(unreadable: Unreadable) -> Self {
        Self {
            unreadable,
            met_unreadable: false,
        }
    }
}

#[derive(Default)]
struct Suffix {
    order: Vec<(i64, Hash)>,
    frames: HashMap<Hash, SuffixFrame>,
}

struct SuffixFrame {
    left_out: bool,
    dependencies: Vec<Hash>,
}

impl SealChange {
    pub(super) fn holds(&self, position: i64) -> bool {
        position > self.bound && position <= self.through && !self.excluded.contains_key(&position)
    }
    fn cut(&self) -> (i64, i64, Vec<i64>) {
        (
            self.id,
            self.through,
            self.excluded.keys().copied().collect(),
        )
    }
}
