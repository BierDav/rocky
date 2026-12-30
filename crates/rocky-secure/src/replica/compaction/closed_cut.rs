use super::*;
mod plan;
use crate::replica::tips::TargetFramePath;
use rocky_credentials::AuthorMark;

impl<A: RowApplication> Inner<A> {
    pub(super) async fn keep_transactions_whole(
        &self,
        depth: i64,
        seal: &SignedSeal,
        changes: &mut [SealChange],
    ) -> Result<(), Error> {
        let skipped = self.previously_finalized(seal, depth).await?;
        loop {
            let split = self
                .split_transactions(seal, depth, skipped, changes, |change, position| {
                    Some(change.holds(position))
                })
                .await?;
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
                self.exclude_dependents((change.id, change.bound), seal, &mut change.excluded)
                    .await?;
                change.through = self
                    .last_included(change.id, change.bound, &change.excluded)
                    .await?;
            }
        }
    }
    async fn previously_finalized(&self, seal: &SignedSeal, depth: i64) -> Result<bool, Error> {
        Ok(self.finalized_row(
            "SELECT depth,seal FROM secure_finalized WHERE domain=? ORDER BY depth DESC LIMIT 1",
            vec![SqlValue::Blob(encode(&seal.statement.scope)?)],
        ).await?.is_some_and(|(last,_)|depth<=last))
    }
    async fn split_transactions(
        &self,
        seal: &SignedSeal,
        depth: i64,
        skipped: bool,
        changes: &[SealChange],
        membership: impl Fn(&SealChange, i64) -> Option<bool>,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let corrupt = || Error::Corrupt("seal transaction position".into());
        let graph = self.graph_for(seal.statement.scope)?;
        let mut paths = tips::SealPaths::sealed(seal);
        let mut held = BTreeSet::new();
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
                    let Some(included) = membership(change, *position) else {
                        continue;
                    };
                    if !included {
                        moved.insert(txn.clone());
                        continue;
                    }
                    let last_member = sequence
                        .checked_add(members - 1 - member)
                        .and_then(|last| u64::try_from(last).ok())
                        .ok_or_else(corrupt)?;
                    let covers_every_member = paths
                        .path::<A>(graph, TipId(checkpoint::row_of(tip)?))?
                        .admits(stored_writer(author)?, last_member)?;
                    held.insert(txn.clone());
                    let left_open =
                        skipped && self.left_open_elsewhere(txn, depth, changes).await?;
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
        (id, bound): (i64, i64),
        seal: &SignedSeal,
        excluded: &mut BTreeMap<i64, Vec<u8>>,
    ) -> Result<bool, Error> {
        let heads = self.left_out_heads(id, seal).await?;
        let abandoned = self
            .graph_for(seal.statement.scope)?
            .abandoned_writes(seal)
            .map_err(credential)?;
        let naming = self
            .writes_naming_a_left_out_head((id, bound), seal, |head| names(&abandoned, head))
            .await?;
        if excluded.is_empty() && heads.is_empty() && naming.is_empty()
            || self.last_included(id, bound, excluded).await? == bound
        {
            return Ok(false);
        }
        let suffix = self
            .unsealed_suffix((id, bound), seal, excluded, (heads, &naming))
            .await?;
        let mut holds = HashMap::new();
        let mut grew = false;
        for (position, hash) in &suffix.order {
            if !excluded.contains_key(position) && suffix.holds_back(*hash, &mut holds)? {
                excluded.insert(*position, hash.as_bytes().to_vec());
                grew = true;
            }
        }
        Ok(grew)
    }
    async fn left_out_heads(
        &self,
        id: i64,
        seal: &SignedSeal,
    ) -> Result<HashMap<Hash, SuffixFrame>, Error> {
        let corrupt = || Error::Corrupt("left out position".into());
        let graph = self.graph_for(seal.statement.scope)?;
        let mut paths = tips::SealPaths::sealed(seal);
        let abandoned = graph.abandoned_writes(seal).map_err(credential)?;
        let scope = self.scope_of_id(id).await?;
        let mut left_out = HashMap::new();
        for kept in self.kept_revoked_heads_of(scope).await? {
            let written = author_mark(&kept.header)?;
            let path = paths.path::<A>(graph, kept.header.extensions.tip)?;
            if waits_for_a_later_seal(&path, written)? {
                let standing = Standing::left_out(written, &abandoned);
                left_out.insert(kept.header.hash(), SuffixFrame::alone(standing));
            }
        }
        let blob = encode(&scope)?;
        for run in collect_rows(self.conn.query("SELECT tip,domain_author,min(start+delta),max(end+delta) FROM secure_log_ranges WHERE scope=? GROUP BY tip,domain_author", [blob.clone()]).await?).await? {
            let [
                SqlValue::Blob(tip),
                SqlValue::Blob(author),
                SqlValue::Integer(start),
                SqlValue::Integer(end),
            ] = run.as_slice()
            else {
                return Err(corrupt());
            };
            let path = paths.path::<A>(graph, TipId(checkpoint::row_of(tip)?))?;
            if !path.passes_its_source() {
                continue;
            }
            let writer = stored_writer(author)?;
            let start = u64::try_from(*start).map_err(|_| corrupt())?;
            let end = u64::try_from(*end).map_err(|_| corrupt())?;
            let first = path
                .admitted_through(writer, (start, end))?
                .map_or(start, |through| through.saturating_add(1));
            let Some(open) = path.open_to_a_later_seal(writer) else {
                continue;
            };
            let last = end.min(open);
            if first > last {
                continue;
            }
            let stored = |sequence: u64| i64::try_from(sequence).map_err(|_| corrupt());
            let params = vec![
                SqlValue::Blob(blob.clone()),
                SqlValue::Blob(tip.clone()),
                SqlValue::Blob(author.clone()),
                SqlValue::Integer(stored(first)?),
                SqlValue::Integer(stored(last)?),
            ];
            for row in collect_rows(self.conn.query("SELECT p.hash,p.sequence FROM secure_position_sources p JOIN secure_operations o ON o.hash=p.hash WHERE p.scope=? AND p.tip=? AND p.author=? AND p.sequence BETWEEN ? AND ? AND p.kind=0 AND o.status IN ('rejected','held','pending')", bindings(params)).await?).await? {
                let [SqlValue::Blob(hash), SqlValue::Integer(sequence)] = row.as_slice() else {
                    return Err(corrupt());
                };
                let written = AuthorMark {
                    author: writer,
                    sequence: u64::try_from(*sequence).map_err(|_| corrupt())?,
                };
                let standing = Standing::left_out(written, &abandoned);
                left_out.insert(checkpoint::hash_of(hash)?, SuffixFrame::alone(standing));
            }
        }
        Ok(left_out)
    }
    async fn unsealed_suffix(
        &self,
        (id, bound): (i64, i64),
        seal: &SignedSeal,
        excluded: &BTreeMap<i64, Vec<u8>>,
        (heads, naming): (HashMap<Hash, SuffixFrame>, &HashSet<Hash>),
    ) -> Result<Suffix, Error> {
        let graph = self.graph_for(seal.statement.scope)?;
        let mut paths = tips::SealPaths::sealed(seal);
        let abandoned = graph.abandoned_writes(seal).map_err(credential)?;
        let mut suffix = Suffix {
            order: Vec::new(),
            frames: heads,
        };
        let mut after = bound;
        loop {
            let rows = collect_rows(self.conn.query("SELECT a.position,a.hash,o.header,r.member,r.members FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash LEFT JOIN secure_replayed r ON r.hash=a.hash WHERE a.scope=? AND a.position>? ORDER BY a.position LIMIT ?", [id, after, STEP_OPERATIONS as i64]).await?).await?;
            for row in &rows {
                let [
                    SqlValue::Integer(position),
                    SqlValue::Blob(hash),
                    header,
                    member,
                    members,
                ] = row.as_slice()
                else {
                    return Err(Error::Corrupt("seal dependent position".into()));
                };
                after = *position;
                let SqlValue::Blob(header) = header else {
                    return Err(Error::Corrupt(
                        "an applied operation after the last finalized seal is not retained".into(),
                    ));
                };
                #[cfg(test)]
                crate::HistoryCost::count(|c| c.reset_headers += 1);
                let header: p2panda_core::Header<Extensions> = decode(header)?;
                let hash = checkpoint::hash_of(hash)?;
                let standing = match excluded.contains_key(position) {
                    false if naming.contains(&hash) => Standing::LeftOut,
                    false => Standing::Covered,
                    true => {
                        let place = match (member, members) {
                            (SqlValue::Integer(member), SqlValue::Integer(members)) => {
                                Some((*member, *members))
                            }
                            _ => None,
                        };
                        let path = paths.path::<A>(graph, header.extensions.tip)?;
                        Standing::moved_on(author_mark(&header)?, place, &path, &abandoned)?
                    }
                };
                let dependencies = match standing {
                    Standing::Abandoned | Standing::LeftOut => Vec::new(),
                    Standing::Covered => header
                        .previous
                        .iter()
                        .chain(header.backlink.iter())
                        .copied()
                        .collect(),
                };
                suffix.order.push((*position, hash));
                suffix.frames.insert(
                    hash,
                    SuffixFrame {
                        standing,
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
        let changes = self.seal_changes(domain, seal, &materialized, true).await?;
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

struct Suffix {
    order: Vec<(i64, Hash)>,
    frames: HashMap<Hash, SuffixFrame>,
}

impl Suffix {
    fn holds_back(&self, root: Hash, holds: &mut HashMap<Hash, bool>) -> Result<bool, Error> {
        let mut stack = vec![(root, false)];
        while let Some((hash, expanded)) = stack.pop() {
            if holds.contains_key(&hash) {
                continue;
            }
            let frame = self
                .frames
                .get(&hash)
                .ok_or_else(|| Error::Corrupt("seal dependency outside the suffix".into()))?;
            let held = match frame.standing {
                Standing::LeftOut => true,
                Standing::Abandoned => false,
                Standing::Covered if expanded => frame
                    .dependencies
                    .iter()
                    .any(|dependency| holds.get(dependency) == Some(&true)),
                Standing::Covered => {
                    stack.push((hash, true));
                    stack.extend(frame.dependencies.iter().map(|before| (*before, false)));
                    continue;
                }
            };
            holds.insert(hash, held);
        }
        Ok(holds.get(&root) == Some(&true))
    }
}

#[derive(Clone)]
struct SuffixFrame {
    standing: Standing,
    dependencies: Vec<Hash>,
}

impl SuffixFrame {
    fn alone(standing: Standing) -> Self {
        Self {
            standing,
            dependencies: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    Covered,
    LeftOut,
    Abandoned,
}

impl Standing {
    fn moved_on(
        written: AuthorMark,
        place: Option<(i64, i64)>,
        path: &TargetFramePath<'_>,
        abandoned: &[AuthorMark],
    ) -> Result<Self, Error> {
        Ok(
            match names_its_transaction(written, place, path, abandoned)? {
                true => Self::Abandoned,
                false => Self::LeftOut,
            },
        )
    }
    fn left_out(written: AuthorMark, abandoned: &[AuthorMark]) -> Self {
        match names(abandoned, written) {
            true => Self::Abandoned,
            false => Self::LeftOut,
        }
    }
}

pub(in crate::replica) fn waits_for_a_later_seal(
    path: &TargetFramePath<'_>,
    written: AuthorMark,
) -> Result<bool, Error> {
    Ok(path.passes_its_source()
        && !path.admits(written.author, written.sequence)?
        && path
            .open_to_a_later_seal(written.author)
            .is_some_and(|open| written.sequence <= open))
}

pub(in crate::replica) fn names(abandoned: &[AuthorMark], written: AuthorMark) -> bool {
    abandoned
        .binary_search_by_key(&written.author, |mark| mark.author)
        .is_ok_and(|at| written.sequence <= abandoned[at].sequence)
}

pub(in crate::replica) fn names_its_transaction(
    written: AuthorMark,
    place: Option<(i64, i64)>,
    path: &TargetFramePath<'_>,
    abandoned: &[AuthorMark],
) -> Result<bool, Error> {
    let later_members = place.map_or(0, |(member, members)| members - 1 - member);
    for later in 0..=u64::try_from(later_members).unwrap_or(0) {
        let member = AuthorMark {
            author: written.author,
            sequence: written.sequence.saturating_add(later),
        };
        if names(abandoned, member) && !path.admits(member.author, member.sequence)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(in crate::replica) fn author_mark(
    header: &p2panda_core::Header<Extensions>,
) -> Result<AuthorMark, Error> {
    Ok(AuthorMark {
        author: header
            .extensions
            .author(&header.public_key)
            .ok_or_else(|| denied("node author missing"))?,
        sequence: header.extensions.author_sequence,
    })
}

impl SealChange {
    pub(super) fn holds(&self, position: i64) -> bool {
        position > self.bound && position <= self.through && !self.excluded.contains_key(&position)
    }
}

#[cfg(test)]
impl<A: RowApplication> Inner<A> {
    pub(super) async fn assert_no_covered_write_is_open(
        &self,
        id: i64,
        base: &checkpoint::CheckpointStatement,
    ) -> Result<(), Error> {
        for log in &base.frontier {
            let open = collect_rows(
                self.conn
                    .query(
                        "SELECT o.sequence FROM secure_replayed r JOIN secure_operations o ON o.hash=r.hash WHERE r.scope=? AND r.sealed=0 AND o.author=? AND o.sequence<=?",
                        bindings(vec![
                            SqlValue::Integer(id),
                            SqlValue::Blob(log.author.as_bytes().to_vec()),
                            SqlValue::Integer(log.sequence as i64),
                        ]),
                    )
                    .await?,
            )
            .await?;
            assert!(open.is_empty(), "a base covers open writes: {open:?}");
        }
        Ok(())
    }
}
