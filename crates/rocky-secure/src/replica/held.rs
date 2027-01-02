pub(super) mod late;
pub(super) use late::Refreshed;
#[cfg(test)]
pub(crate) use late::STEPS_OF_THE_CHECK;
mod listing;
use super::checkpoint::hash_of;
use super::*;
use p2panda_core::{Header, Signature, validate_header};

const UNOFFERED: &str = "CREATE TABLE IF NOT EXISTS secure_unoffered(hash BLOB PRIMARY KEY,bundle BLOB NOT NULL,members INTEGER NOT NULL,writes BLOB NOT NULL) WITHOUT ROWID";
const VOIDS: &str = "CREATE TABLE IF NOT EXISTS secure_voids(scope BLOB NOT NULL,author BLOB NOT NULL,sequence INTEGER NOT NULL,hash BLOB NOT NULL UNIQUE,header BLOB NOT NULL,record BLOB,PRIMARY KEY(scope,author,sequence)) WITHOUT ROWID";
pub(super) const SCHEMA: &[&str] = &[
    UNOFFERED,
    VOIDS,
    "CREATE TABLE IF NOT EXISTS secure_void_records(digest BLOB PRIMARY KEY,record BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_held(id BLOB PRIMARY KEY,change BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_held_frames(hash BLOB PRIMARY KEY,id BLOB NOT NULL,scope BLOB NOT NULL,frame BLOB NOT NULL,intent INTEGER NOT NULL) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS secure_held_frames_scope ON secure_held_frames(scope,hash)",
    "CREATE INDEX IF NOT EXISTS secure_held_frames_change ON secure_held_frames(id)",
    "CREATE TRIGGER IF NOT EXISTS secure_retire_held_frame AFTER UPDATE OF status ON secure_operations WHEN OLD.status IN ('pending','held') AND NEW.status NOT IN ('pending','held') BEGIN DELETE FROM secure_held_frames WHERE hash=NEW.hash; END",
    "CREATE TRIGGER IF NOT EXISTS secure_forget_held_frame AFTER DELETE ON secure_operations BEGIN DELETE FROM secure_held_frames WHERE hash=OLD.hash; END",
    "CREATE TRIGGER IF NOT EXISTS secure_retire_held_change AFTER DELETE ON secure_held_frames BEGIN DELETE FROM secure_held WHERE id=OLD.id AND NOT EXISTS(SELECT 1 FROM secure_held_frames WHERE id=OLD.id); END",
    "CREATE TABLE IF NOT EXISTS secure_held_resolved(id BLOB PRIMARY KEY,authority BLOB NOT NULL) WITHOUT ROWID",
];
const MAX_VOID_HEADERS: usize = 64;
pub(super) const UNOFFERED_FRAMES: &str = "SELECT u.hash,u.bundle,u.members,u.writes,o.header FROM secure_unoffered u CROSS JOIN secure_operations o ON o.hash=u.hash WHERE NOT EXISTS(SELECT 1 FROM secure_migration_frames m WHERE m.hash=u.hash) ORDER BY o.scope,o.author,o.sequence";
const HELD_WALKS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeldTokens {
    pub(crate) ours: Commitment,
    pub(crate) theirs: Commitment,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeldWalk {
    pub(crate) began_at: HeldTokens,
    pub(crate) next: Option<HeldStep>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeldStep {
    Pulling(Option<Hash>),
    Pushing(Option<Hash>),
}
#[derive(Default)]
pub(crate) struct HeldWalks(BTreeMap<(PublicKey, ResourceScope), HeldWalk>);
impl<A> EncryptedReplica<A> {
    pub(crate) fn held_walk(&self, peer: PublicKey, scope: ResourceScope) -> Option<HeldWalk> {
        self.held_walks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            .get(&(peer, scope))
            .copied()
    }
    pub(crate) fn keep_held_walk(
        &self,
        peer: PublicKey,
        scope: ResourceScope,
        walk: Option<HeldWalk>,
    ) {
        let mut walks = self
            .held_walks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match walk {
            Some(walk) => {
                walks.0.insert((peer, scope), walk);
                while walks.0.len() > HELD_WALKS {
                    walks.0.pop_first();
                }
            }
            None => {
                walks.0.remove(&(peer, scope));
            }
        }
    }
}
const VOID_LABEL: &str = "rocky.void.v1";
type VoidedHeader = (Hash, Header<Extensions>, Vec<u8>);
type UnsignedLogs = BTreeMap<(Vec<u8>, Vec<u8>), Vec<(i64, Vec<u8>)>>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedVoid {
    headers: Vec<serde_bytes::ByteBuf>,
    signature: Signature,
}
impl SignedVoid {
    pub(crate) fn header_bytes(&self) -> impl Iterator<Item = &[u8]> {
        self.headers.iter().map(|header| header.as_ref())
    }

    pub(crate) fn sign(key: &PrivateKey, headers: Vec<Vec<u8>>) -> Result<Self, Error> {
        let headers: Vec<_> = headers
            .into_iter()
            .map(serde_bytes::ByteBuf::from)
            .collect();
        let signature = key.sign(&encode(&(VOID_LABEL, &headers))?);
        Ok(Self { headers, signature })
    }
    pub(crate) fn verify(&self) -> Result<Vec<VoidedHeader>, Error> {
        if self.headers.is_empty() || self.headers.len() > MAX_VOID_HEADERS {
            return Err(denied("void record size"));
        }
        let mut voided: Vec<(Hash, Header<Extensions>, Vec<u8>)> = Vec::new();
        for bytes in &self.headers {
            let header: Header<Extensions> = decode(bytes)?;
            validate_header(&header).map_err(|_| denied("invalid voided header"))?;
            if header.extensions.row_format != ROW_FORMAT || header.seq_num > i64::MAX as u64 {
                return Err(denied("invalid voided header"));
            }
            if let Some((_, first, _)) = voided.first()
                && (first.public_key != header.public_key
                    || first.extensions.scope != header.extensions.scope)
            {
                return Err(denied("a void record covers one author log"));
            }
            if voided
                .last()
                .is_some_and(|(_, last, _)| last.seq_num >= header.seq_num)
            {
                return Err(denied("voided headers out of order"));
            }
            voided.push((header.hash(), header, bytes.to_vec()));
        }
        let author = voided[0].1.public_key;
        if !author.verify(&encode(&(VOID_LABEL, &self.headers))?, &self.signature) {
            return Err(denied("invalid void signature"));
        }
        Ok(voided)
    }
    pub(crate) fn scope(&self) -> Result<ResourceScope, Error> {
        let bytes = self
            .headers
            .first()
            .ok_or_else(|| denied("void record size"))?;
        Ok(decode::<Header<Extensions>>(bytes)?.extensions.scope)
    }
    pub fn weight(&self) -> usize {
        self.headers
            .iter()
            .map(|header| header.len() + 8)
            .sum::<usize>()
            .saturating_add(96)
    }
    pub(super) fn digest(&self) -> Result<Commitment, Error> {
        Ok(rocky_core::commitment("rocky.void.hash.v1", &encode(self)?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldChange {
    pub id: Commitment,
    pub time: u64,
    pub rows: Vec<HeldRow>,
    pub intents: Vec<HeldIntent>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldIntent {
    pub scope: ResourceScope,
    pub table: String,
    pub statements: Vec<rocky_core::replay::IntentStatement>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HeldKind {
    Insert,
    Update,
    Delete,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRow {
    pub scope: ResourceScope,
    pub table: String,
    pub removed: bool,
    pub row: Commitment,
    pub kind: HeldKind,
    pub fields: Vec<HeldField>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldField {
    pub field: Commitment,
    pub name: String,
    pub value: Vec<u8>,
    pub written: bool,
    pub removed: bool,
    pub current: Option<CurrentValue>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentValue {
    pub value: Option<Vec<u8>>,
    pub time: u64,
    pub author: PublicKey,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    time: u64,
    rows: Vec<StoredRow>,
    intents: Vec<StoredIntent>,
}
#[derive(Serialize, Deserialize)]
struct StoredIntent {
    intent: HeldIntent,
    operation: Hash,
}
impl Stored {
    fn is_empty(&self) -> bool {
        self.rows.is_empty() && self.intents.is_empty()
    }
    fn scopes(&self) -> impl Iterator<Item = ResourceScope> + '_ {
        self.rows
            .iter()
            .map(|row| row.scope)
            .chain(self.intents.iter().map(|stored| stored.intent.scope))
    }
    fn add_what_only_the_earlier_one_has(&mut self, earlier: Self) {
        let written: BTreeSet<_> = self.rows.iter().map(StoredRow::write).collect();
        let mut rows = earlier.rows;
        rows.retain(|row| !written.contains(&row.write()));
        self.rows.extend(rows);
        let tables: BTreeSet<_> = self.intents.iter().map(|of| of.intent.scope).collect();
        let mut intents = earlier.intents;
        intents.retain(|of| !tables.contains(&of.intent.scope));
        self.intents.extend(intents);
        self.time = self.time.min(earlier.time);
    }
}
#[derive(Serialize, Deserialize)]
struct StoredRow {
    operation: Option<Hash>,
    scope: ResourceScope,
    table: String,
    #[serde(with = "rocky_core::byte_arrays::one")]
    row: Commitment,
    kind: HeldKind,
    fields: Vec<(
        serde_bytes::ByteArray<32>,
        String,
        serde_bytes::ByteBuf,
        bool,
    )>,
}
impl StoredRow {
    fn write(&self) -> (ResourceScope, Commitment, HeldKind) {
        (self.scope, self.row, self.kind)
    }
}
struct Unoffered {
    hash: Hash,
    bundle: Vec<u8>,
    members: usize,
    writes: Vec<(RowWrite, Commitment)>,
    header: Header<Extensions>,
    header_bytes: Vec<u8>,
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn record_unoffered(
        &self,
        hash: Hash,
        writes: &[RowWrite],
    ) -> Result<(), Error> {
        let rows = writes
            .iter()
            .map(|write| self.storage_row(&write.change))
            .collect::<Result<Vec<_>, _>>()?;
        let pairs: Vec<_> = writes.iter().zip(rows).collect();
        self.conn
            .execute(
                "INSERT INTO secure_unoffered VALUES(?1,?1,1,?2)",
                [hash.as_bytes().to_vec(), encode(&pairs)?],
            )
            .await?;
        Ok(())
    }
    pub(super) async fn record_bundle(
        &self,
        transaction: Commitment,
        frames: &[EncryptedFrame],
    ) -> Result<(), Error> {
        for frame in frames {
            self.conn
                .execute(
                    "UPDATE secure_unoffered SET bundle=?,members=? WHERE hash=?",
                    bindings(vec![
                        SqlValue::Blob(transaction.to_vec()),
                        SqlValue::Integer(frames.len() as i64),
                        SqlValue::Blob(frame.id()?.as_bytes().to_vec()),
                    ]),
                )
                .await?;
        }
        Ok(())
    }
    pub(crate) async fn record_offered_before_sending(
        &mut self,
        hashes: &[Hash],
    ) -> Result<(), Error> {
        for hash in hashes {
            let mut found = self
                .conn
                .query(
                    "SELECT 1 FROM secure_publication_unsent WHERE hash=?",
                    [hash.as_bytes().to_vec()],
                )
                .await?;
            if found.next().await?.is_some() {
                return Err(denied("a publication still being authored is never sent"));
            }
        }
        let mut unoffered = Vec::new();
        for hash in hashes {
            let mut found = self
                .conn
                .query(
                    "SELECT 1 FROM secure_unoffered WHERE hash=?",
                    [hash.as_bytes().to_vec()],
                )
                .await?;
            if found.next().await?.is_some() {
                unoffered.push(hash.as_bytes().to_vec());
            }
        }
        if unoffered.is_empty() {
            return Ok(());
        }
        transaction!(@keeping_frontier_cache self, |inner| {
            for hash in &unoffered {
                inner
                    .conn
                    .execute("DELETE FROM secure_unoffered WHERE hash=?", [hash.clone()])
                    .await?;
            }
            Ok(())
        })?;
        Ok(())
    }
    pub(super) async fn offer_covered(
        &mut self,
        scope: ResourceScope,
        logs: &[(PublicKey, u64)],
    ) -> Result<(), Error> {
        let mut hashes = Vec::new();
        for (author, sequence) in logs {
            for record in collect_rows(
                self.conn
                    .query(
                        "SELECT o.hash FROM secure_operations o JOIN secure_unoffered u ON u.hash=o.hash WHERE o.scope=? AND o.author=? AND o.sequence<=?",
                        bindings(vec![
                            SqlValue::Blob(encode(&scope)?),
                            SqlValue::Blob(author.as_bytes().to_vec()),
                            SqlValue::Integer(*sequence as i64),
                        ]),
                    )
                    .await?,
            )
            .await?
            {
                let [SqlValue::Blob(hash)] = record.as_slice() else {
                    return Err(Error::Corrupt("unoffered frame".into()));
                };
                hashes.push(hash_of(hash)?);
            }
        }
        self.record_offered_before_sending(&hashes).await
    }
    pub(super) async fn hold_removed(
        &self,
        scope: rocky_core::Scope,
        target: TipId,
    ) -> Result<usize, Error> {
        let frames = self.unoffered().await?;
        if frames.is_empty() {
            return Ok(0);
        }
        let graph = self.graph_for(scope)?;
        let mut paths = tips::SealPaths::new(target);
        let mut removed_at = BTreeMap::<TipId, (HashSet<_>, HashSet<_>)>::new();
        let mut removed = Vec::with_capacity(frames.len());
        for frame in &frames {
            let extension = &frame.header.extensions;
            let author = extension
                .author(&frame.header.public_key)
                .ok_or_else(|| denied("node author missing"))?;
            if extension.scope.domain != scope
                || !paths.admits::<A>(graph, extension.tip, author, extension.author_sequence)?
            {
                removed.push(None);
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(entry) =
                removed_at.entry(extension.tip)
            {
                let path = self.path_fields_to(scope, extension.tip, target)?;
                let manifest = graph.schema_any(extension.tip).map_err(credential)?;
                let before = self
                    .definition_at(&manifest)
                    .ok_or_else(|| denied("source schema missing"))?;
                let tables: HashSet<_> = before
                    .entities
                    .iter()
                    .map(|table| table.id)
                    .filter(|table| !path.tables.contains(table))
                    .collect();
                let fields: HashSet<_> = before
                    .fields
                    .iter()
                    .map(|field| field.id)
                    .filter(|field| !path.fields.contains(field))
                    .collect();
                entry.insert((tables, fields));
            }
            removed.push(Some(extension.tip));
        }
        if removed_at
            .values()
            .all(|(tables, fields)| tables.is_empty() && fields.is_empty())
        {
            return Ok(0);
        }
        let defaults = self
            .defaults(
                &removed_at
                    .values()
                    .flat_map(|(_, fields)| fields.iter().copied())
                    .collect(),
            )
            .await?;
        let null = {
            let mut bytes = Vec::new();
            SqlValue::Null.encode(&mut bytes);
            bytes
        };
        let touches = |index: usize| {
            let frame = &frames[index];
            let Some((tables, fields)) = removed[index].and_then(|tip| removed_at.get(&tip)) else {
                return false;
            };
            tables.contains(&frame.header.extensions.scope.table)
                || frame.writes.iter().any(|(write, _)| {
                    tables.contains(&write.change.scope.table)
                        || write.change.after.as_ref().is_some_and(|after| {
                            write.published_fields().iter().any(|field| {
                                fields.contains(field)
                                    && after.get(field).is_some_and(|value| {
                                        value != defaults.get(field).unwrap_or(&null)
                                    })
                            })
                        })
                })
        };
        let bundles = whole_bundles(&frames);
        let held: BTreeSet<Vec<u8>> = bundles
            .iter()
            .filter(|(_, members)| members.iter().any(|index| touches(*index)))
            .map(|(bundle, _)| bundle.clone())
            .collect();
        self.void_closure(&frames, &bundles, held, true).await
    }
    async fn void_closure(
        &self,
        frames: &[Unoffered],
        bundles: &BTreeMap<Vec<u8>, Vec<usize>>,
        seeds: BTreeSet<Vec<u8>>,
        hold_seeds: bool,
    ) -> Result<usize, Error> {
        let names = self.item_names().await?;
        let mut held = seeds.clone();
        loop {
            let voided: HashSet<Hash> = held
                .iter()
                .flat_map(|bundle| &bundles[bundle])
                .map(|index| frames[*index].hash)
                .collect();
            let before = held.len();
            for (bundle, members) in bundles {
                if !held.contains(bundle)
                    && members.iter().any(|index| {
                        frames[*index]
                            .header
                            .previous
                            .iter()
                            .any(|hash| voided.contains(hash))
                    })
                {
                    held.insert(bundle.clone());
                }
            }
            if held.len() == before {
                break;
            }
        }
        let mut scopes = BTreeSet::new();
        let mut recorded = 0;
        for bundle in &held {
            let members: Vec<&Unoffered> = bundles[bundle].iter().map(|i| &frames[*i]).collect();
            for frame in &members {
                scopes.insert(frame.header.extensions.scope);
            }
            if !hold_seeds && seeds.contains(bundle) {
                continue;
            }
            recorded += 1;
            let id: Commitment = bundle
                .as_slice()
                .try_into()
                .map_err(|_| Error::Corrupt("unoffered bundle".into()))?;
            let mut stored = Stored {
                time: members
                    .iter()
                    .map(|frame| frame.header.timestamp)
                    .min()
                    .unwrap_or(0),
                rows: Vec::new(),
                intents: Vec::new(),
            };
            for frame in &members {
                for (write, row) in &frame.writes {
                    stored.rows.push(stored_row(write, *row, &names, None));
                }
            }
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO secure_held VALUES(?,?)",
                    [id.to_vec(), encode(&stored)?],
                )
                .await?;
        }
        for frame in held
            .iter()
            .flat_map(|bundle| &bundles[bundle])
            .map(|i| &frames[*i])
        {
            self.no_frames_intake(&frame.header).await?;
            self.conn
                .execute(
                    "INSERT INTO secure_voids VALUES(?,?,?,?,?,NULL)",
                    bindings(vec![
                        SqlValue::Blob(encode(&frame.header.extensions.scope)?),
                        SqlValue::Blob(frame.header.public_key.as_bytes().to_vec()),
                        SqlValue::Integer(frame.header.seq_num as i64),
                        SqlValue::Blob(frame.hash.as_bytes().to_vec()),
                        SqlValue::Blob(frame.header_bytes.clone()),
                    ]),
                )
                .await?;
            positions::insert(&self.conn, &frame.header, 1, false, true).await?;
            self.delete_voided(frame.hash).await?;
        }
        self.sign_voids().await?;
        for scope in scopes {
            if self.tables.contains(&scope.table) {
                self.queue_rebuild(scope).await?;
            }
        }
        Ok(recorded)
    }
    async fn unoffered(&self) -> Result<Vec<Unoffered>, Error> {
        let mut frames = Vec::new();
        for record in rows(&self.conn, UNOFFERED_FRAMES).await? {
            let [
                SqlValue::Blob(hash),
                SqlValue::Blob(bundle),
                SqlValue::Integer(members),
                SqlValue::Blob(writes),
                SqlValue::Blob(header),
            ] = record.as_slice()
            else {
                return Err(Error::Corrupt("unoffered frame".into()));
            };
            frames.push(Unoffered {
                hash: hash_of(hash)?,
                bundle: bundle.clone(),
                members: usize::try_from(*members)
                    .map_err(|_| Error::Corrupt("unoffered frame".into()))?,
                writes: decode(writes)?,
                header: decode(header)?,
                header_bytes: header.clone(),
            });
        }
        Ok(frames)
    }
    fn log_key(&self, author: PublicKey) -> Result<&PrivateKey, Error> {
        if self.config.node.public_key() == author {
            return Ok(&self.config.node);
        }
        self.node_author
            .iter()
            .map(|node| &node.key)
            .find(|key| key.public_key() == author)
            .ok_or_else(|| denied("a held frame's log key is not registered"))
    }
    async fn item_names(&self) -> Result<BTreeMap<Commitment, String>, Error> {
        let mut names = BTreeMap::new();
        let manifests: Vec<_> = std::iter::once(&self.definition)
            .chain(self.catalog.values())
            .collect();
        for manifest in &manifests {
            for table in &manifest.entities {
                names.entry(table.id).or_insert_with(|| table.name.clone());
            }
            for field in &manifest.fields {
                let name = field.name.split_once('.').map_or(&*field.name, |(_, f)| f);
                names.entry(field.id).or_insert_with(|| name.to_owned());
            }
        }
        if let Some((schema, _, _)) = self.installed_typed().await? {
            for table in &schema.tables {
                names.insert(schema.table_id(table), table.sql_name.clone());
                for column in &table.columns {
                    names.insert(schema.field_id(table, column), column.sql_name.clone());
                }
            }
        }
        Ok(names)
    }
    async fn defaults(
        &self,
        fields: &HashSet<Commitment>,
    ) -> Result<BTreeMap<Commitment, Vec<u8>>, Error> {
        let mut defaults = BTreeMap::new();
        if let Some((schema, _, _)) = self.installed_typed().await? {
            for table in &schema.tables {
                for column in &table.columns {
                    let id = schema.field_id(table, column);
                    if fields.contains(&id)
                        && let Some(value) = rocky_core::default_value(column)
                    {
                        let mut bytes = Vec::new();
                        value.encode(&mut bytes);
                        defaults.insert(id, bytes);
                    }
                }
            }
        }
        Ok(defaults)
    }

    pub(super) async fn sign_voids(&self) -> Result<(), Error> {
        let mut logs = UnsignedLogs::new();
        for record in rows(
            &self.conn,
            "SELECT scope,author,sequence,header FROM secure_voids WHERE record IS NULL ORDER BY scope,author,sequence",
        )
        .await?
        {
            let [
                SqlValue::Blob(scope),
                SqlValue::Blob(author),
                SqlValue::Integer(sequence),
                SqlValue::Blob(header),
            ] = record.as_slice()
            else {
                return Err(Error::Corrupt("voided position".into()));
            };
            logs.entry((scope.clone(), author.clone()))
                .or_default()
                .push((*sequence, header.clone()));
        }
        for ((scope, author), positions) in logs {
            let Ok(key) = self.log_key(super::checkpoint::key_of(&author)?) else {
                continue;
            };
            for chunk in positions.chunks(MAX_VOID_HEADERS) {
                let record = SignedVoid::sign(
                    key,
                    chunk.iter().map(|(_, header)| header.clone()).collect(),
                )?;
                let digest = record.digest()?;
                self.conn
                    .execute(
                        "INSERT OR IGNORE INTO secure_void_records VALUES(?,?)",
                        [digest.to_vec(), encode(&record)?],
                    )
                    .await?;
                for (sequence, _) in chunk {
                    self.conn
                        .execute(
                            "UPDATE secure_voids SET record=? WHERE scope=? AND author=? AND sequence=?",
                            bindings(vec![
                                SqlValue::Blob(digest.to_vec()),
                                SqlValue::Blob(scope.clone()),
                                SqlValue::Blob(author.clone()),
                                SqlValue::Integer(*sequence),
                            ]),
                        )
                        .await?;
                }
            }
        }
        Ok(())
    }
    async fn delete_voided(&self, hash: Hash) -> Result<(), Error> {
        let scope = self
            .frame(hash)
            .await?
            .ok_or_else(|| Error::Corrupt("voided frame".into()))?
            .operation_ref()?
            .header
            .extensions
            .scope;
        let bytes = hash.as_bytes().to_vec();
        let mut size = self
            .conn
            .query(
                "SELECT LENGTH(header)+LENGTH(body) FROM secure_operations WHERE hash=?",
                [bytes.clone()],
            )
            .await?;
        let size = match size.next().await? {
            Some(row) => row.get::<i64>(0)?,
            None => return Err(Error::Corrupt("held frame is not retained".into())),
        };
        for sql in [
            "DELETE FROM secure_operations WHERE hash=?",
            "DELETE FROM secure_applied WHERE hash=?",
            "DELETE FROM secure_unoffered WHERE hash=?",
            "DELETE FROM secure_outbox WHERE hash=?",
            "DELETE FROM secure_ack WHERE hash=?",
        ] {
            self.conn.execute(sql, [bytes.clone()]).await?;
        }
        self.conn
            .execute(
                "UPDATE secure_retained SET records=records-1,bytes=bytes-?",
                [size],
            )
            .await?;
        if let Some(id) = self.find_scope_id(scope).await? {
            self.reseed_ledger(scope, id).await?;
        }
        Ok(())
    }
    pub(super) async fn author_tip(
        &self,
        scope: ResourceScope,
        id: i64,
        author: PublicKey,
    ) -> Result<Option<checkpoint::Log>, Error> {
        let tip = self.consumed_tip(scope, id, author).await?;
        let mut found = self
            .conn
            .query(
                "SELECT header FROM secure_operations WHERE scope=? AND author=? AND status='held' ORDER BY sequence DESC LIMIT 1",
                [encode(&scope)?, author.as_bytes().to_vec()],
            )
            .await?;
        let held: Option<Header<Extensions>> = match found.next().await? {
            Some(row) => Some(decode(&row.get::<Vec<u8>>(0)?)?),
            None => None,
        };
        match held {
            Some(held)
                if tip
                    .as_ref()
                    .is_none_or(|tip| held.seq_num as i64 > tip.sequence) =>
            {
                Ok(Some(checkpoint::Log {
                    sequence: held.seq_num as i64,
                    hash: held.hash(),
                    clock: held.timestamp,
                    pruned_prefix: tip.map_or(-1, |tip| tip.pruned_prefix),
                }))
            }
            _ => Ok(tip),
        }
    }
    async fn consumed_tip(
        &self,
        scope: ResourceScope,
        id: i64,
        author: PublicKey,
    ) -> Result<Option<checkpoint::Log>, Error> {
        let tip = self.log(id, author).await?;
        let Some(voided) = self.voided_tip(scope, author).await? else {
            return Ok(tip);
        };
        if tip
            .as_ref()
            .is_some_and(|tip| tip.sequence as u64 > voided.seq_num)
        {
            return Ok(tip);
        }
        if let Some(tip) = &tip
            && tip.sequence as u64 == voided.seq_num
            && tip.hash != voided.hash()
        {
            return Err(Error::Corrupt(
                "applied and voided author positions conflict".into(),
            ));
        }
        Ok(Some(checkpoint::Log {
            sequence: voided.seq_num as i64,
            hash: voided.hash(),
            clock: voided.timestamp,
            pruned_prefix: tip.map_or(-1, |tip| tip.pruned_prefix),
        }))
    }
    async fn voided_tip(
        &self,
        scope: ResourceScope,
        author: PublicKey,
    ) -> Result<Option<Header<Extensions>>, Error> {
        let mut found = self.conn.query(
            "SELECT header FROM secure_voids WHERE scope=? AND author=? ORDER BY sequence DESC LIMIT 1",
            [encode(&scope)?, author.as_bytes().to_vec()],
        ).await?;
        match found.next().await? {
            Some(row) => decode(&row.get::<Vec<u8>>(0)?).map(Some),
            None => Ok(None),
        }
    }
    pub(super) async fn voided_header(
        &self,
        hash: Hash,
    ) -> Result<Option<Header<Extensions>>, Error> {
        let mut found = self
            .conn
            .query(
                "SELECT header FROM secure_voids WHERE hash=?",
                [hash.as_bytes().to_vec()],
            )
            .await?;
        match found.next().await? {
            Some(row) => Ok(Some(decode(&row.get::<Vec<u8>>(0)?)?)),
            None => Ok(None),
        }
    }
    pub(super) async fn voided_dependency(
        &self,
        header: &Header<Extensions>,
        id: Hash,
    ) -> Result<Option<bool>, Error> {
        let Some(voided) = self.voided_header(id).await? else {
            return Ok(None);
        };
        if voided.extensions.scope != header.extensions.scope
            || voided.timestamp >= header.timestamp
        {
            return Err(denied("wrong encrypted dependency scope/clock"));
        }
        if header.backlink == Some(id) {
            p2panda_core::validate_backlink(&voided, header)
                .map_err(|_| denied("invalid log predecessor"))?;
        }
        let mut current = voided;
        loop {
            let Some(previous) = current.backlink else {
                return Ok(Some(true));
            };
            if self.frame(previous).await?.is_some() {
                return Ok(Some(self.status(previous).await? == ReceiveStatus::Applied));
            }
            if let Some(earlier) = self.voided_header(previous).await? {
                current = earlier;
                continue;
            }
            return Ok(Some(self.pruned_log_position(&current, previous).await?));
        }
    }
    async fn pruned_log_position(
        &self,
        header: &Header<Extensions>,
        previous: Hash,
    ) -> Result<bool, Error> {
        let Some(scope) = self.find_scope_id(header.extensions.scope).await? else {
            return Ok(false);
        };
        let Some(log) = self.log(scope, header.public_key).await? else {
            return Ok(false);
        };
        let predecessor = header.seq_num as i64 - 1;
        Ok((predecessor == log.sequence && log.hash == previous)
            || predecessor <= log.pruned_prefix)
    }
    pub(super) async fn voids_before(
        &self,
        frames: &[EncryptedFrame],
    ) -> Result<Vec<SignedVoid>, Error> {
        let mut digests = BTreeSet::new();
        let mut records = Vec::new();
        for frame in frames {
            let mut next = frame.operation_ref()?.header.backlink;
            while let Some(hash) = next {
                let found = collect_rows(
                    self.conn
                        .query(
                            "SELECT v.header,r.digest,r.record FROM secure_voids v JOIN secure_void_records r ON r.digest=v.record WHERE v.hash=?",
                            [hash.as_bytes().to_vec()],
                        )
                        .await?,
                )
                .await?;
                let Some(
                    [
                        SqlValue::Blob(header),
                        SqlValue::Blob(digest),
                        SqlValue::Blob(record),
                    ],
                ) = found.first().map(Vec::as_slice)
                else {
                    break;
                };
                if digests.insert(digest.clone()) {
                    records.push(decode(record)?);
                }
                next = decode::<Header<Extensions>>(header)?.backlink;
            }
        }
        Ok(records)
    }
    pub(super) async fn admit_void(
        &self,
        record: &SignedVoid,
        time: u64,
    ) -> Result<ReceiveStatus, Error> {
        let voided = record.verify()?;
        let scope = voided[0].1.extensions.scope;
        let local = self.local_grants(time)?;
        if !local.iter().any(|grant| {
            grant.scope == scope
                && grant.rows == RowSelection::All
                && (grant.rights.contains(&Right::Custody) || grant.rights.contains(&Right::Read))
        }) {
            return Err(denied("incoming custody denied"));
        }
        let author = voided[0].1.public_key;
        let log = match self.find_scope_id(scope).await? {
            Some(id) => self.log(id, author).await?,
            None => None,
        };
        let covered = |header: &Header<Extensions>| {
            log.as_ref()
                .is_some_and(|log| log.sequence >= header.seq_num as i64)
        };
        let mut fresh = Vec::new();
        let mut covered_one = false;
        for (hash, header, bytes) in &voided {
            let position = collect_rows(
                self.conn
                    .query(
                        "SELECT hash FROM secure_operations WHERE scope=?1 AND author=?2 AND sequence=?3 UNION ALL SELECT hash FROM secure_voids WHERE scope=?1 AND author=?2 AND sequence=?3",
                        bindings(vec![
                            SqlValue::Blob(encode(&scope)?),
                            SqlValue::Blob(author.as_bytes().to_vec()),
                            SqlValue::Integer(header.seq_num as i64),
                        ]),
                    )
                    .await?,
            )
            .await?;
            let voided_here = self.voided_header(*hash).await?.is_some();
            if self.frame(*hash).await?.is_some()
                || (!voided_here && !position.is_empty())
                || (voided_here && position.len() != 1)
            {
                return Ok(ReceiveStatus::Rejected);
            }
            if !voided_here && !covered(header) {
                fresh.push((*hash, header, bytes));
            } else if !voided_here {
                covered_one = true;
            }
        }
        if fresh.is_empty() {
            let accepted = collect_rows(
                self.conn
                    .query(
                        "SELECT 1 FROM secure_void_records WHERE digest=?",
                        [record.digest()?.to_vec()],
                    )
                    .await?,
            )
            .await?;
            return Ok(match covered_one && accepted.is_empty() {
                true => ReceiveStatus::Rejected,
                false => ReceiveStatus::Duplicate,
            });
        }
        for (_, header, _) in &fresh {
            self.no_frames_intake(header).await?;
        }
        let digest = record.digest()?;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO secure_void_records VALUES(?,?)",
                [digest.to_vec(), encode(record)?],
            )
            .await?;
        for (hash, header, bytes) in fresh {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_voids VALUES(?,?,?,?,?,?)",
                    bindings(vec![
                        SqlValue::Blob(encode(&scope)?),
                        SqlValue::Blob(author.as_bytes().to_vec()),
                        SqlValue::Integer(header.seq_num as i64),
                        SqlValue::Blob(hash.as_bytes().to_vec()),
                        SqlValue::Blob(bytes.clone()),
                        SqlValue::Blob(digest.to_vec()),
                    ]),
                )
                .await?;
            positions::insert(&self.conn, header, 1, false, true).await?;
            self.settle_placement(header).await?;
        }
        Ok(ReceiveStatus::Applied)
    }
    pub(super) async fn voided_position(
        &self,
        scope: ResourceScope,
        author: PublicKey,
        sequence: u64,
    ) -> Result<bool, Error> {
        let mut found = self
            .conn
            .query(
                "SELECT 1 FROM secure_voids WHERE scope=? AND author=? AND sequence=?",
                bindings(vec![
                    SqlValue::Blob(encode(&scope)?),
                    SqlValue::Blob(author.as_bytes().to_vec()),
                    SqlValue::Integer(sequence as i64),
                ]),
            )
            .await?;
        Ok(found.next().await?.is_some())
    }
    pub(super) async fn voids_from(
        &self,
        scope: ResourceScope,
        author: PublicKey,
        start: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Commitment, SignedVoid)>, Error> {
        let mut voids = Vec::new();
        for record in collect_rows(
            self.conn
                .query(
                    "SELECT v.sequence,r.digest,r.record FROM secure_voids v JOIN secure_void_records r ON r.digest=v.record WHERE v.scope=? AND v.author=? AND v.sequence>=? ORDER BY v.sequence LIMIT ?",
                    bindings(vec![
                        SqlValue::Blob(encode(&scope)?),
                        SqlValue::Blob(author.as_bytes().to_vec()),
                        SqlValue::Integer(start as i64),
                        SqlValue::Integer(limit as i64),
                    ]),
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Integer(sequence), SqlValue::Blob(digest), SqlValue::Blob(bytes)] =
                record.as_slice()
            else {
                return Err(Error::Corrupt("void record".into()));
            };
            voids.push((
                *sequence as u64,
                digest
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Corrupt("void record".into()))?,
                decode(bytes)?,
            ));
        }
        Ok(voids)
    }
    pub(super) async fn resolve_held(&self, id: Commitment) -> Result<(), Error> {
        let mut found = self
            .conn
            .query("SELECT 1 FROM secure_held WHERE id=?", [id.to_vec()])
            .await?;
        if found.next().await?.is_none() {
            return Err(denied("no such held change"));
        }
        drop(found);
        self.record_held_resolution(id, &self.local_grants(now()?)?)
            .await
    }
    async fn held_row(&self, row: StoredRow) -> Result<HeldRow, Error> {
        let removed = !self.tables.contains(&row.scope.table);
        let current = match removed {
            true => None,
            false => self
                .row(row.scope, row.row)
                .await?
                .filter(|row| !row.deleted),
        };
        Ok(HeldRow {
            scope: row.scope,
            table: row.table,
            removed,
            row: row.row,
            kind: row.kind,
            fields: row
                .fields
                .into_iter()
                .map(|(field, name, value, written)| {
                    let field = field.into_array();
                    let removed = removed || !self.fields.contains(&field);
                    HeldField {
                        current: (written && !removed)
                            .then(|| {
                                current.as_ref().and_then(|current| {
                                    let stamp = current.stamps.get(&field)?;
                                    Some(CurrentValue {
                                        value: current.fields.get(&field).cloned(),
                                        time: stamp.clock,
                                        author: *current.authors.get(&stamp.author)?,
                                    })
                                })
                            })
                            .flatten(),
                        field,
                        name,
                        value: value.into_vec(),
                        written,
                        removed,
                    }
                })
                .collect(),
        })
    }
}

fn whole_bundles(frames: &[Unoffered]) -> BTreeMap<Vec<u8>, Vec<usize>> {
    let mut bundles: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    for (index, frame) in frames.iter().enumerate() {
        bundles.entry(frame.bundle.clone()).or_default().push(index);
    }
    bundles.retain(|_, members| members.len() == frames[members[0]].members);
    bundles
}

fn item_name(id: &Commitment, names: &BTreeMap<Commitment, String>) -> String {
    names
        .get(id)
        .cloned()
        .unwrap_or_else(|| id.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn stored_row(
    write: &RowWrite,
    row: Commitment,
    names: &BTreeMap<Commitment, String>,
    operation: Option<Hash>,
) -> StoredRow {
    let change = &write.change;
    let kind = match (&change.before, &change.after) {
        (None, _) => HeldKind::Insert,
        (Some(_), None) => HeldKind::Delete,
        (Some(_), Some(_)) => HeldKind::Update,
    };
    let written = write.published_fields();
    let image = change.after.as_ref().or(change.before.as_ref());
    let name = |id: &Commitment| item_name(id, names);
    StoredRow {
        operation,
        scope: change.scope,
        table: name(&change.scope.table),
        row,
        kind,
        fields: image
            .into_iter()
            .flatten()
            .map(|(field, value)| {
                (
                    serde_bytes::ByteArray::new(*field),
                    name(field),
                    serde_bytes::ByteBuf::from(value.clone()),
                    kind != HeldKind::Delete && written.contains(field),
                )
            })
            .collect(),
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn held_changes(&self) -> Result<Vec<HeldChange>, Error> {
        for _ in 1..listing::LISTING_PASSES {
            self.refresh_closed_held(None).await?;
            match self.list_held_changes().await {
                Err(Error::RetryExhausted) => continue,
                listed => return listed,
            }
        }
        self.refresh_closed_held(None).await?;
        self.list_held_changes().await
    }
    pub async fn drop_held(&self, id: Commitment) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        transaction!(inner, |inner| inner.resolve_held(id).await)?;
        inner.publish_revision().await
    }
    pub async fn receive_voids(&self, records: &[SignedVoid]) -> Vec<Result<ReceiveStatus, Error>> {
        if records.is_empty() {
            return Vec::new();
        }
        let results = {
            let mut inner = self.inner.lock(crate::replica::Class::Background).await;
            let time = match now() {
                Ok(time) => time,
                Err(error) => return records.iter().map(|_| Err(shared(&error))).collect(),
            };
            let admitted = transaction!(inner, |inner| {
                let mut results = Vec::with_capacity(records.len());
                for record in records {
                    let void_point = inner.savepoint("void").await?;
                    let result = inner.admit_void(record, time).await;
                    if result.is_err() {
                        inner.rollback_to(&void_point).await?;
                        inner.invalidate_context();
                    }
                    inner.conn.execute("RELEASE void", ()).await?;
                    results.push(result);
                }
                Ok(results)
            });
            match admitted {
                Ok(results) => results,
                Err(error) => return records.iter().map(|_| Err(shared(&error))).collect(),
            }
        };
        if let Err(error) = self.settle().await {
            return records.iter().map(|_| Err(shared(&error))).collect();
        }
        results
    }
}

fn shared(error: &Error) -> Error {
    Error::Rejected(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocky_core::{AppId, DomainId, MeshId};

    fn table(table: u8) -> ResourceScope {
        ResourceScope {
            domain: rocky_core::Scope {
                mesh: MeshId([1; 16]),
                app: AppId([2; 16]),
                domain: DomainId([3; 16]),
            },
            encryption: [table; 32],
            table: [table; 32],
        }
    }
    fn row(scope: ResourceScope, row: u8, kind: HeldKind) -> StoredRow {
        StoredRow {
            operation: None,
            scope,
            table: "rows".into(),
            row: [row; 32],
            kind,
            fields: Vec::new(),
        }
    }
    fn change(rows: Vec<StoredRow>, tables: &[ResourceScope], time: u64) -> Stored {
        let statements_to = |scope: &ResourceScope| StoredIntent {
            intent: HeldIntent {
                scope: *scope,
                table: "statements".into(),
                statements: Vec::new(),
            },
            operation: Hash::from_bytes([time as u8; 32]),
        };
        Stored {
            time,
            rows,
            intents: tables.iter().map(statements_to).collect(),
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_change_set_aside_again_without_one_frame_keeps_that_frames_rows_of_the_same_table() {
        let more_than_a_frame = ROWS_PER_FRAME as u8 + 8;
        let of_frames = |rows: std::ops::Range<u8>| {
            rows.map(|number| row(table(1), number, HeldKind::Insert))
                .collect::<Vec<_>>()
        };
        let earlier = change(of_frames(0..more_than_a_frame), &[], 1);
        let mut again = change(of_frames(ROWS_PER_FRAME as u8..more_than_a_frame), &[], 2);
        again.add_what_only_the_earlier_one_has(earlier);
        let mut listed: Vec<_> = again.rows.iter().map(|row| row.row[0]).collect();
        listed.sort_unstable();
        assert_eq!(listed, (0..more_than_a_frame).collect::<Vec<_>>());
        assert_eq!(again.time, 1);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_row_moved_in_a_change_set_aside_again_keeps_its_deletion_and_its_insertion() {
        let moved = |kind| row(table(1), 7, kind);
        let earlier = change(
            vec![moved(HeldKind::Delete), moved(HeldKind::Insert)],
            &[],
            1,
        );
        let mut again = change(vec![moved(HeldKind::Insert)], &[], 1);
        again.add_what_only_the_earlier_one_has(earlier);
        let kinds: Vec<_> = again.rows.iter().map(|row| row.kind).collect();
        assert_eq!(kinds, [HeldKind::Insert, HeldKind::Delete]);
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_change_set_aside_again_lists_each_tables_statements_once() {
        let earlier = change(Vec::new(), &[table(1), table(2)], 1);
        let mut again = change(Vec::new(), &[table(2), table(3)], 2);
        again.add_what_only_the_earlier_one_has(earlier);
        let listed = again
            .intents
            .iter()
            .map(|of| (of.intent.scope, of.operation.as_bytes()[0]));
        let listed: Vec<_> = listed.collect();
        assert_eq!(listed, [(table(2), 2), (table(3), 2), (table(1), 1)]);
    }
}
