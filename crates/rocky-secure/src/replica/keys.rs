use super::*;

const KEY_EPOCHS_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_key_epochs(scope BLOB NOT NULL,generation BLOB NOT NULL,key_hash BLOB NOT NULL,PRIMARY KEY(scope,generation))";
pub(super) const SCHEMA: &[&str] = &[KEY_EPOCHS_TABLE];
const OPEN_WRITES: &str = "SELECT COALESCE(o.header,x'') FROM secure_replayed r LEFT JOIN secure_applied a ON a.hash=r.hash LEFT JOIN secure_operations o ON o.hash=r.hash WHERE r.scope=? AND r.sealed=0 AND (a.position IS NULL OR a.position>?)";
pub(super) const APPLIED_WRITES: &str = "SELECT COALESCE(o.header,x'') FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>?";
fn key_hash(key: &[u8; 32]) -> Vec<u8> {
    rocky_core::commitment("rocky.scope-key.v1", key).to_vec()
}
pub(super) fn split(keys: Vec<KeyMaterial>) -> (Vec<KeyMaterial>, Vec<KeyMaterial>) {
    let mut newest: BTreeMap<ResourceScope, rocky_core::KeyEpoch> = BTreeMap::new();
    for key in &keys {
        let generation = newest.entry(key.scope).or_insert(key.generation);
        *generation = (*generation).max(key.generation);
    }
    keys.into_iter()
        .partition(|key| newest.get(&key.scope) == Some(&key.generation))
}

impl<A: RowApplication> Inner<A> {
    pub(crate) fn opening_key(
        &self,
        scope: ResourceScope,
        generation: rocky_core::KeyEpoch,
    ) -> Option<&KeyMaterial> {
        self.config
            .keys
            .iter()
            .chain(&self.history)
            .find(|key| key.scope == scope && key.generation == generation)
    }
    pub(super) fn opening_keys(&self) -> impl Iterator<Item = &KeyMaterial> {
        self.config.keys.iter().chain(&self.history)
    }
    fn held_key_epochs(&self) -> BTreeSet<(ResourceScope, rocky_core::KeyEpoch)> {
        self.opening_keys()
            .map(|key| (key.scope, key.generation))
            .collect()
    }
    pub(super) async fn scopes_lacking_a_key(&self) -> Result<BTreeSet<ResourceScope>, Error> {
        let held = self.held_key_epochs();
        let mut missing = BTreeSet::new();
        for row in rows(&self.conn, "SELECT scope,generation FROM secure_keys UNION ALL SELECT scope,generation FROM secure_key_epochs").await? {
            let [SqlValue::Blob(scope), SqlValue::Blob(generation)] = row.as_slice() else {
                return Err(Error::Corrupt("recorded key epoch".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            if !held.contains(&(scope, decode(generation)?)) {
                missing.insert(scope);
            }
        }
        Ok(missing)
    }
    pub(super) async fn holds_replay_keys(
        &self,
        behind: Option<&BTreeMap<i64, i64>>,
    ) -> Result<bool, Error> {
        for scope in self.scopes_lacking_a_key().await? {
            let Some(id) = self.find_scope_id(scope).await? else {
                continue;
            };
            let through = behind
                .and_then(|bounds| bounds.get(&id))
                .copied()
                .unwrap_or(0);
            if !self.holds_the_keys_of(OPEN_WRITES, id, through).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub(super) async fn holds_the_keys_of(
        &self,
        headers: &str,
        id: i64,
        after: i64,
    ) -> Result<bool, Error> {
        let held = self.held_key_epochs();
        let mut writes = self.conn.query(headers, [id, after]).await?;
        while let Some(row) = writes.next().await? {
            let bytes = row.get::<Vec<u8>>(0)?;
            if bytes.is_empty() {
                return Ok(false);
            }
            let header: p2panda_core::Header<Extensions> = decode(&bytes)?;
            if !held.contains(&(header.extensions.scope, header.extensions.generation)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn awaited_keys(&self) -> Result<BTreeSet<(ResourceScope, rocky_core::KeyEpoch)>, Error> {
        let mut awaited = BTreeSet::new();
        let waiting = self
            .waits
            .iter()
            .filter(|(_, reason)| **reason == WaitReason::OpeningKey);
        let mut waits_for_another_frames_key = false;
        for (hash, _) in waiting {
            let Some(frame) = self.frame(*hash).await? else {
                continue;
            };
            let extension = &frame.operation_ref()?.header.extensions;
            match self.opening_key(extension.scope, extension.generation) {
                None => {
                    awaited.insert((extension.scope, extension.generation));
                }
                Some(_) => waits_for_another_frames_key = true,
            }
        }
        if waits_for_another_frames_key {
            let grants = self.local_grants(now()?)?;
            let used = self.keys_in_use().await?;
            awaited.extend(used.into_iter().filter(|(scope, generation)| {
                self.can_read_key(*scope, &grants)
                    && self.opening_key(*scope, *generation).is_none()
            }));
        }
        Ok(awaited)
    }
    async fn keys_in_use(&self) -> Result<BTreeSet<(ResourceScope, rocky_core::KeyEpoch)>, Error> {
        let mut used = BTreeSet::new();
        for row in rows(&self.conn, "SELECT scope,generation FROM secure_keys UNION ALL SELECT scope,generation FROM secure_key_epochs").await? {
            let [SqlValue::Blob(scope), SqlValue::Blob(generation)] = row.as_slice() else {
                return Err(Error::Corrupt("recorded key epoch".into()));
            };
            used.insert((decode(scope)?, decode(generation)?));
        }
        for row in rows(
            &self.conn,
            "SELECT header FROM secure_operations INDEXED BY secure_operations_pending WHERE status='pending'",
        )
        .await?
        {
            let [SqlValue::Blob(header)] = row.as_slice() else {
                return Err(Error::Corrupt("pending operation".into()));
            };
            let header: p2panda_core::Header<Extensions> = decode(header)?;
            used.insert((header.extensions.scope, header.extensions.generation));
        }
        Ok(used)
    }
    pub(crate) async fn record_key(&self, key: &KeyMaterial) -> Result<(), Error> {
        let current = self
            .config
            .keys
            .iter()
            .any(|current| current.scope == key.scope && current.generation == key.generation);
        if !current {
            self.earlier_epoch.store(true, Ordering::Relaxed);
        }
        let sql = if current {
            "INSERT INTO secure_keys VALUES(?,?,?) ON CONFLICT(scope) DO NOTHING"
        } else {
            "INSERT INTO secure_key_epochs VALUES(?,?,?) ON CONFLICT(scope,generation) DO NOTHING"
        };
        self.conn
            .execute(
                sql,
                bindings(vec![
                    SqlValue::Blob(encode(&key.scope)?),
                    SqlValue::Blob(encode(&key.generation)?),
                    SqlValue::Blob(key_hash(&key.key)),
                ]),
            )
            .await?;
        Ok(())
    }
    async fn current_record(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<(rocky_core::KeyEpoch, Vec<u8>)>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT generation,key_hash FROM secure_keys WHERE scope=?",
                    [encode(&scope)?],
                )
                .await?,
        )
        .await?;
        match records.first().map(Vec::as_slice) {
            None => Ok(None),
            Some([SqlValue::Blob(generation), SqlValue::Blob(hash)]) => {
                Ok(Some((decode(generation)?, hash.clone())))
            }
            _ => Err(denied("corrupt key metadata")),
        }
    }
    async fn matches_record(&self, key: &KeyMaterial) -> Result<(), Error> {
        let mismatch = || denied("key differs from retained crypto state");
        let hash = key_hash(&key.key);
        if let Some((generation, retained)) = self.current_record(key.scope).await?
            && generation == key.generation
            && retained != hash
        {
            return Err(mismatch());
        }
        let earlier = collect_rows(
            self.conn
                .query(
                    "SELECT key_hash FROM secure_key_epochs WHERE scope=? AND generation=?",
                    bindings(vec![
                        SqlValue::Blob(encode(&key.scope)?),
                        SqlValue::Blob(encode(&key.generation)?),
                    ]),
                )
                .await?,
        )
        .await?;
        match earlier.first().map(Vec::as_slice) {
            Some([SqlValue::Blob(retained)]) if *retained != hash => Err(mismatch()),
            _ => Ok(()),
        }
    }
    async fn record_rotation(&self, key: &KeyMaterial) -> Result<(), Error> {
        let scope = encode(&key.scope)?;
        self.conn
            .execute(
                "INSERT INTO secure_key_epochs SELECT scope,generation,key_hash FROM secure_keys WHERE scope=? AND generation<>? ON CONFLICT(scope,generation) DO NOTHING",
                bindings(vec![
                    SqlValue::Blob(scope.clone()),
                    SqlValue::Blob(encode(&key.generation)?),
                ]),
            )
            .await?;
        self.conn
            .execute(
                "INSERT INTO secure_keys VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET generation=excluded.generation,key_hash=excluded.key_hash",
                bindings(vec![
                    SqlValue::Blob(scope),
                    SqlValue::Blob(encode(&key.generation)?),
                    SqlValue::Blob(key_hash(&key.key)),
                ]),
            )
            .await?;
        Ok(())
    }
    pub(super) async fn adopt_keys(&mut self) -> Result<(), Error> {
        let mut rotated = Vec::new();
        for key in self.opening_keys() {
            self.matches_record(key).await?;
        }
        for (index, key) in self.config.keys.iter().enumerate() {
            match self.current_record(key.scope).await? {
                Some((generation, _)) if generation > key.generation => {
                    return Err(denied("key is older than the scope's retained key epoch"));
                }
                Some((generation, _)) if generation < key.generation => rotated.push(index),
                _ => {}
            }
        }
        if rotated.is_empty() {
            return Ok(());
        }
        transaction!(self, |inner| {
            for index in &rotated {
                inner.record_rotation(&inner.config.keys[*index]).await?;
            }
            Ok(())
        })
    }
    async fn epoch_in_use(
        &self,
        scope: ResourceScope,
        generation: rocky_core::KeyEpoch,
    ) -> Result<bool, Error> {
        let mut cursor = Vec::new();
        loop {
            let records = collect_rows(
                self.conn
                    .query(
                        "SELECT hash,header FROM secure_operations WHERE scope=? AND hash>? ORDER BY hash LIMIT 64",
                        [encode(&scope)?, cursor.clone()],
                    )
                    .await?,
            )
            .await?;
            if records.is_empty() {
                return Ok(false);
            }
            for record in records {
                let [SqlValue::Blob(hash), SqlValue::Blob(header)] = record.as_slice() else {
                    return Err(denied("corrupt retained operation"));
                };
                cursor = hash.clone();
                let header: p2panda_core::Header<Extensions> = decode(header)?;
                if header.extensions.generation == generation {
                    return Ok(true);
                }
            }
        }
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn awaited_keys(
        &self,
    ) -> Result<BTreeSet<(ResourceScope, rocky_core::KeyEpoch)>, Error> {
        self.inner
            .lock(Class::Background)
            .await
            .awaited_keys()
            .await
    }
    pub async fn acts_under(&self, credentials: &CredentialChain) -> bool {
        self.inner.lock(Class::Background).await.config.credentials == *credentials
    }
    pub async fn held_key_epochs(&self) -> BTreeSet<(ResourceScope, rocky_core::KeyEpoch)> {
        self.inner.lock(Class::Background).await.held_key_epochs()
    }
    pub async fn uninstalled_keys(
        &self,
        saved: BTreeSet<(ResourceScope, rocky_core::KeyEpoch)>,
    ) -> BTreeSet<(ResourceScope, rocky_core::KeyEpoch)> {
        let inner = self.inner.lock(Class::Background).await;
        let Ok(grants) = now().and_then(|time| inner.local_grants(time)) else {
            return BTreeSet::new();
        };
        let held = inner.held_key_epochs();
        saved
            .into_iter()
            .filter(|key| !held.contains(key) && inner.can_read_key(key.0, &grants))
            .collect()
    }
    pub async fn install_key_epoch(&self, key: KeyMaterial) -> Result<(), Error> {
        self.install_key_epochs(vec![key]).await
    }
    pub async fn install_key_epochs(&self, keys: Vec<KeyMaterial>) -> Result<(), Error> {
        let (mut added, mut refused) = (false, None);
        for key in keys {
            match self.add_key_epoch(key).await {
                Ok(new) => added |= new,
                Err(error) => {
                    refused = Some(error);
                    break;
                }
            }
        }
        if added {
            self.settle().await?;
        }
        refused.map_or(Ok(()), Err)
    }
    pub(crate) async fn add_key_epoch(&self, key: KeyMaterial) -> Result<bool, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let time = now()?;
        let scope = key.scope;
        if let Some(held) = inner.opening_key(key.scope, key.generation) {
            return if held.key == key.key {
                Ok(false)
            } else {
                Err(denied("key differs from retained crypto state"))
            };
        }
        if inner.opening_keys().any(|held| held.key == key.key) {
            return Err(denied(
                "key material is already installed under another scope or epoch",
            ));
        }
        if !key.generation.valid() || !inner.can_read_key(key.scope, &inner.local_grants(time)?) {
            return Err(denied(
                "key requires read permission for every row in its encryption scope",
            ));
        }
        if inner
            .opening_keys()
            .filter(|held| held.scope == scope)
            .count()
            >= 256
        {
            return Err(denied("key epoch capacity reached"));
        }
        inner.matches_record(&key).await?;
        let recorded = inner.current_record(key.scope).await?;
        let current = inner
            .config
            .keys
            .iter()
            .position(|held| held.scope == key.scope);
        match current {
            Some(index) if inner.config.keys[index].generation > key.generation => {
                inner.history.push(key);
            }
            None if recorded.is_some_and(|(generation, _)| generation > key.generation) => {
                return Err(denied("key is older than the scope's retained key epoch"));
            }
            _ => {
                transaction!(inner, |inner| inner.record_rotation(&key).await)?;
                if let Some(index) = current {
                    let previous = inner.config.keys.swap_remove(index);
                    inner.history.push(previous);
                }
                inner.config.keys.push(key);
            }
        }
        inner.bump_authority();
        Ok(true)
    }
    pub async fn retire_key_epoch(
        &self,
        scope: ResourceScope,
        generation: rocky_core::KeyEpoch,
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let Some(index) = inner
            .history
            .iter()
            .position(|key| key.scope == scope && key.generation == generation)
        else {
            return Err(denied("no earlier key epoch to retire"));
        };
        if inner.epoch_in_use(scope, generation).await? {
            return Err(denied(
                "key epoch still opens retained operations; checkpoint and prune first",
            ));
        }
        inner.history.swap_remove(index);
        inner.bump_authority();
        Ok(())
    }
    pub async fn retained_partitions(
        &self,
    ) -> Result<
        Vec<(
            ResourceScope,
            rocky_core::PartitionTuple,
            rocky_core::PartitionName,
            Vec<rocky_core::KeyEpoch>,
        )>,
        Error,
    > {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut retained = Vec::new();
        for (scope, tuple) in &inner.partitions {
            let mut epochs = Vec::new();
            for sql in [
                "SELECT generation FROM secure_keys WHERE scope=?",
                "SELECT generation FROM secure_key_epochs WHERE scope=?",
            ] {
                for row in collect_rows(inner.conn.query(sql, [encode(scope)?]).await?).await? {
                    let [SqlValue::Blob(generation)] = row.as_slice() else {
                        return Err(denied("corrupt key metadata"));
                    };
                    epochs.push(decode::<rocky_core::KeyEpoch>(generation)?);
                }
            }
            epochs.sort_unstable();
            epochs.dedup();
            let name = *inner
                .partition_names
                .get(scope)
                .ok_or_else(|| Error::Corrupt("partition name".into()))?;
            retained.push((*scope, tuple.clone(), name, epochs));
        }
        Ok(retained)
    }
    pub async fn key_epochs(&self, scope: ResourceScope) -> Vec<rocky_core::KeyEpoch> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut epochs: Vec<rocky_core::KeyEpoch> = inner
            .opening_keys()
            .filter(|key| key.scope == scope)
            .map(|key| key.generation)
            .collect();
        epochs.sort_unstable();
        epochs
    }
}
