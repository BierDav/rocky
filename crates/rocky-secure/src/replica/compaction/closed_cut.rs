use super::*;

impl<A: RowApplication> Inner<A> {
    pub(super) async fn keep_transactions_whole(
        &self,
        changes: &mut [SealChange],
    ) -> Result<(), Error> {
        loop {
            let split = self.split_transactions(changes).await?;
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
                self.exclude_dependents(
                    change.id,
                    change.replayed,
                    change.through,
                    &mut change.excluded,
                )
                .await?;
                change.through = self
                    .last_included(change.id, change.bound, &change.excluded)
                    .await?;
            }
        }
    }
    async fn split_transactions(&self, changes: &[SealChange]) -> Result<Vec<Vec<u8>>, Error> {
        let mut held = BTreeSet::new();
        let mut moved = BTreeSet::new();
        for change in changes.iter().filter(|change| change.replayed) {
            let mut after = change.bound;
            loop {
                let rows = collect_rows(self.conn.query("SELECT a.position,r.txn FROM secure_applied a JOIN secure_replayed r ON r.hash=a.hash WHERE a.scope=? AND a.position>? AND r.sealed=0 AND r.members>1 ORDER BY a.position LIMIT ?", [change.id, after, STEP_OPERATIONS as i64]).await?).await?;
                for row in &rows {
                    let [SqlValue::Integer(position), SqlValue::Blob(txn)] = row.as_slice() else {
                        return Err(Error::Corrupt("seal transaction position".into()));
                    };
                    after = *position;
                    if change.holds(*position) {
                        held.insert(txn.clone());
                    } else {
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
        replayed: bool,
        through: i64,
        excluded: &mut BTreeMap<i64, Vec<u8>>,
    ) -> Result<bool, Error> {
        let Some(first) = excluded
            .keys()
            .next()
            .copied()
            .filter(|first| *first < through)
        else {
            return Ok(false);
        };
        let mut after = first - 1;
        let mut behind = HashSet::new();
        let mut grew = false;
        loop {
            let rows = collect_rows(self.conn.query("SELECT a.position,a.hash,o.header,EXISTS(SELECT 1 FROM secure_replayed r WHERE r.hash=a.hash) FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>? AND a.position<=? ORDER BY a.position LIMIT ?", [id, after, through, STEP_OPERATIONS as i64]).await?).await?;
            for row in &rows {
                let [
                    SqlValue::Integer(position),
                    SqlValue::Blob(hash),
                    header,
                    SqlValue::Integer(replays),
                ] = row.as_slice()
                else {
                    return Err(Error::Corrupt("seal dependent position".into()));
                };
                after = *position;
                let left_out = excluded.contains_key(position);
                let depends = match header {
                    SqlValue::Blob(header) => depends_on_any(&decode(header)?, &behind),
                    _ if left_out => false,
                    _ => {
                        return Err(Error::Corrupt(
                            "an applied operation after the last finalized seal is not retained"
                                .into(),
                        ));
                    }
                };
                if depends || (left_out && holds_back(replayed, *replays != 0)) {
                    behind.insert(checkpoint::hash_of(hash)?);
                    grew |= excluded.insert(*position, hash.clone()).is_none();
                }
            }
            if rows.len() < STEP_OPERATIONS {
                return Ok(grew);
            }
        }
    }
}

impl SealChange {
    fn holds(&self, position: i64) -> bool {
        position > self.bound && position <= self.through && !self.excluded.contains_key(&position)
    }
}

pub(super) fn holds_back(replayed_scope: bool, replays: bool) -> bool {
    !replayed_scope || replays
}

pub(super) fn depends_on_any(
    header: &p2panda_core::Header<Extensions>,
    behind: &HashSet<Hash>,
) -> bool {
    header
        .previous
        .iter()
        .chain(header.backlink.iter())
        .any(|dependency| behind.contains(dependency))
}
