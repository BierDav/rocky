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
                self.exclude_dependents(change.id, change.through, &mut change.excluded)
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
        let mut behind = Behind::default();
        let mut grew = false;
        loop {
            let rows = collect_rows(self.conn.query("SELECT a.position,a.hash,o.header FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>? AND a.position<=? ORDER BY a.position LIMIT ?", [id, after, through, STEP_OPERATIONS as i64]).await?).await?;
            for row in &rows {
                let [SqlValue::Integer(position), SqlValue::Blob(hash), header] = row.as_slice()
                else {
                    return Err(Error::Corrupt("seal dependent position".into()));
                };
                after = *position;
                let left_out = excluded.contains_key(position);
                let depends = match header {
                    SqlValue::Blob(header) => {
                        self.depends_on(&mut behind, &decode(header)?).await?
                    }
                    _ if left_out => false,
                    _ => {
                        return Err(Error::Corrupt(
                            "an applied operation after the last finalized seal is not retained"
                                .into(),
                        ));
                    }
                };
                let hash = checkpoint::hash_of(hash)?;
                if depends {
                    behind.holding.insert(hash);
                    grew |= excluded
                        .insert(*position, hash.as_bytes().to_vec())
                        .is_none();
                } else if left_out {
                    behind.left_out.insert(hash);
                }
            }
            if rows.len() < STEP_OPERATIONS {
                return Ok(grew);
            }
        }
    }
    pub(super) async fn depends_on(
        &self,
        behind: &mut Behind,
        header: &p2panda_core::Header<Extensions>,
    ) -> Result<bool, Error> {
        for dependency in header.previous.iter().chain(header.backlink.iter()) {
            if behind.holding.contains(dependency) {
                return Ok(true);
            }
            if behind.left_out.remove(dependency) && !self.changes_no_rows(*dependency).await? {
                behind.holding.insert(*dependency);
                return Ok(true);
            }
        }
        Ok(false)
    }
    async fn changes_no_rows(&self, hash: Hash) -> Result<bool, Error> {
        let Some(frame) = self.frame(hash).await? else {
            return Ok(false);
        };
        if !self.can_read(&frame)? {
            return Err(Error::Rejected(UNREADABLE_LEFT_OUT.into()));
        }
        Ok(self.is_outcome_record(&frame))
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
    pub(super) async fn unreadable_cut_wait(
        &self,
        domain: Scope,
        seal: &SignedSeal,
        scopes: &[(ResourceScope, Option<i64>)],
    ) -> Result<Option<String>, Error> {
        let mut materialized = Vec::new();
        for (scope, id) in scopes {
            if let Some(id) = id
                && !self.deferred_at(*scope, seal).await?
            {
                materialized.push((*scope, *id));
            }
        }
        match self.seal_changes(domain, seal, &materialized, true).await {
            Err(Error::Rejected(reason)) if reason == UNREADABLE_LEFT_OUT => Ok(Some(reason)),
            result => result.map(|_| None),
        }
    }
}

pub(crate) const UNREADABLE_LEFT_OUT: &str =
    "a seal waits for the key or schema to read a frame it leaves out that covered frames build on";

#[derive(Default)]
pub(super) struct Behind {
    pub(super) holding: HashSet<Hash>,
    pub(super) left_out: HashSet<Hash>,
}

impl SealChange {
    fn holds(&self, position: i64) -> bool {
        position > self.bound && position <= self.through && !self.excluded.contains_key(&position)
    }
}
