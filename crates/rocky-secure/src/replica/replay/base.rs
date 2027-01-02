use super::*;
use crate::replica::checkpoint::Sets;

const REPLAYED_SEALS_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_replayed_seals(scope INTEGER NOT NULL,seal BLOB NOT NULL,outcomes BLOB NOT NULL,version INTEGER NOT NULL,PRIMARY KEY(scope,seal)) WITHOUT ROWID";
const REPLAYED_BASE_ROWS_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_replayed_base_rows(scope INTEGER NOT NULL,row BLOB NOT NULL,image BLOB NOT NULL,PRIMARY KEY(scope,row)) WITHOUT ROWID";
const REPLAYED_BASE_SOURCE_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_replayed_base_source(scope INTEGER PRIMARY KEY,seal BLOB NOT NULL,version INTEGER NOT NULL) WITHOUT ROWID";
const REPLAYED_FIELDS_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_replayed_fields(ordinal INTEGER PRIMARY KEY,field BLOB NOT NULL UNIQUE)";
const SEAL_UNDONE_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_seal_undone(tbl TEXT NOT NULL,key BLOB NOT NULL,era INTEGER NOT NULL,clock INTEGER NOT NULL,author BLOB NOT NULL,sequence INTEGER NOT NULL,image BLOB,PRIMARY KEY(tbl,key)) WITHOUT ROWID";
pub(in crate::replica) const SCHEMA: &[&str] = &[
    REPLAYED_SEALS_TABLE,
    "CREATE TABLE IF NOT EXISTS secure_replayed_snapshot_clock(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL)",
    "INSERT OR IGNORE INTO secure_replayed_snapshot_clock VALUES(1,0)",
    "CREATE TABLE IF NOT EXISTS secure_replayed_snapshots(scope INTEGER NOT NULL,seal BLOB NOT NULL,version INTEGER NOT NULL,PRIMARY KEY(scope,seal,version)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_replayed_seal_rows(scope INTEGER NOT NULL,seal BLOB NOT NULL,version INTEGER NOT NULL,row BLOB NOT NULL,image BLOB NOT NULL,PRIMARY KEY(scope,seal,version,row)) WITHOUT ROWID",
    REPLAYED_BASE_ROWS_TABLE,
    REPLAYED_BASE_SOURCE_TABLE,
    "CREATE VIEW IF NOT EXISTS secure_replayed_base AS SELECT r.scope,r.row,r.image FROM secure_replayed_base_rows r WHERE NOT EXISTS(SELECT 1 FROM secure_replayed_base_source s WHERE s.scope=r.scope) UNION ALL SELECT r.scope,r.row,r.image FROM secure_replayed_base_source s JOIN secure_replayed_seal_rows r ON r.scope=s.scope AND r.seal=s.seal AND r.version=s.version",
    "CREATE TRIGGER IF NOT EXISTS secure_replayed_base_delete INSTEAD OF DELETE ON secure_replayed_base BEGIN DELETE FROM secure_replayed_base_rows WHERE scope=OLD.scope AND row=OLD.row; DELETE FROM secure_replayed_seal_rows WHERE scope=OLD.scope AND row=OLD.row AND (seal,version)=(SELECT seal,version FROM secure_replayed_base_source WHERE scope=OLD.scope); END",
    "CREATE TABLE IF NOT EXISTS secure_replayed_staged(scope INTEGER NOT NULL,row BLOB NOT NULL,image BLOB NOT NULL,PRIMARY KEY(scope,row)) WITHOUT ROWID",
    REPLAYED_FIELDS_TABLE,
    SEAL_UNDONE_TABLE,
];

const ROW_LABEL: &str = "rocky.replayed-row.v1";

fn fields_blob(fields: &RowFields) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (field, value) in fields {
        bytes.extend_from_slice(field);
        bytes.extend_from_slice(value);
    }
    bytes
}

fn blob_fields(bytes: &[u8]) -> Result<RowFields, Error> {
    let mut fields = RowFields::new();
    for (field, value) in image_fields(bytes)? {
        if fields.insert(*field, value.to_vec()).is_some() {
            return Err(Error::Corrupt("replayed base image".into()));
        }
    }
    Ok(fields)
}

type ImageField<'a> = (&'a [u8; 32], &'a [u8]);

fn image_fields(mut bytes: &[u8]) -> Result<Vec<ImageField<'_>>, Error> {
    let corrupt = || Error::Corrupt("replayed base image".into());
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let (field, rest) = bytes.split_first_chunk::<32>().ok_or_else(corrupt)?;
        let (value, rest) = split_value(rest).ok_or_else(corrupt)?;
        fields.push((field, value));
        bytes = rest;
    }
    Ok(fields)
}

fn split_value(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut rest = bytes;
    SqlValue::decode(&mut rest).ok()?;
    Some(bytes.split_at(bytes.len() - rest.len()))
}

fn key_bytes(key: &[usize], image: &[SqlValue]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for index in key {
        if let Some(value) = image.get(*index) {
            value.encode(&mut bytes);
        }
    }
    bytes
}

pub(in crate::replica) fn fields_of<'a>(
    images: impl IntoIterator<Item = &'a [u8]>,
) -> Result<BTreeSet<[u8; 32]>, Error> {
    let mut fields = BTreeSet::new();
    for image in images {
        for (field, _) in image_fields(image)? {
            fields.insert(*field);
        }
    }
    Ok(fields)
}

#[derive(Default)]
pub(in crate::replica) struct FieldOrdinals {
    ordinals: BTreeMap<[u8; 32], u64>,
    fields: BTreeMap<u64, [u8; 32]>,
}

impl FieldOrdinals {
    pub(in crate::replica) fn pack(&self, image: &[u8]) -> Result<Vec<u8>, Error> {
        let mut packed = Vec::with_capacity(image.len() / 4);
        for (field, value) in image_fields(image)? {
            let mut ordinal = *self
                .ordinals
                .get(field)
                .ok_or_else(|| Error::Corrupt("replayed field ordinal".into()))?;
            loop {
                let byte = (ordinal & 0x7f) as u8;
                ordinal >>= 7;
                if ordinal == 0 {
                    packed.push(byte);
                    break;
                }
                packed.push(byte | 0x80);
            }
            packed.extend_from_slice(value);
        }
        Ok(packed)
    }
    pub(in crate::replica) fn unpack(&self, packed: &[u8]) -> Result<Vec<u8>, Error> {
        let mut image = Vec::with_capacity(packed.len() * 4);
        for (ordinal, value) in packed_fields(packed)? {
            image.extend_from_slice(
                self.fields
                    .get(&ordinal)
                    .ok_or_else(|| Error::Corrupt("replayed stored image".into()))?,
            );
            image.extend_from_slice(value);
        }
        Ok(image)
    }
}

fn packed_fields(mut packed: &[u8]) -> Result<Vec<(u64, &[u8])>, Error> {
    let corrupt = || Error::Corrupt("replayed stored image".into());
    let mut fields = Vec::new();
    while !packed.is_empty() {
        let mut ordinal = 0u64;
        let mut shift = 0;
        loop {
            let (&byte, rest) = packed.split_first().ok_or_else(corrupt)?;
            packed = rest;
            if shift > 56 {
                return Err(corrupt());
            }
            ordinal |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        let (value, rest) = split_value(packed).ok_or_else(corrupt)?;
        fields.push((ordinal, value));
        packed = rest;
    }
    Ok(fields)
}

fn unpack_records(
    records: Vec<Vec<SqlValue>>,
    ordinals: &FieldOrdinals,
) -> Result<Vec<(Commitment, Vec<u8>)>, Error> {
    records
        .into_iter()
        .map(|record| match record.as_slice() {
            [SqlValue::Blob(row), SqlValue::Blob(image)] => {
                Ok((checkpoint::row_of(row)?, ordinals.unpack(image)?))
            }
            _ => Err(Error::Corrupt("replayed base row".into())),
        })
        .collect()
}

pub(in crate::replica) fn add_row(sets: &mut Sets, row: &Commitment, image: &[u8]) {
    sets.rows += 1;
    sets.digest
        .add(ROW_LABEL, &[row.as_slice(), image].concat());
}

pub(in crate::replica) fn remove_row(sets: &mut Sets, row: &Commitment, image: &[u8]) {
    sets.rows -= 1;
    sets.digest
        .remove(ROW_LABEL, &[row.as_slice(), image].concat());
}

const ROWS_PER_DIGEST_TASK: usize = 512;

pub(in crate::replica) async fn add_rows(
    sets: &mut Sets,
    rows: Vec<(Commitment, Vec<u8>)>,
) -> Result<(), Error> {
    let mut rows = rows.into_iter();
    let mut tasks = Vec::new();
    loop {
        let chunk: Vec<_> = rows.by_ref().take(ROWS_PER_DIGEST_TASK).collect();
        if chunk.is_empty() {
            break;
        }
        tasks.push(rocky_platform::task::spawn_blocking(move || {
            base_sets(&chunk)
        }));
    }
    for task in tasks {
        sets.merge_rows(&task.await.map_err(|_| Error::Closed)?);
    }
    Ok(())
}

pub(in crate::replica) fn base_sets(rows: &[(Commitment, Vec<u8>)]) -> Sets {
    let mut sets = Sets::new();
    for (row, image) in rows {
        add_row(&mut sets, row, image);
    }
    sets
}

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) async fn chunk_field_ordinals<'a>(
        &self,
        images: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<FieldOrdinals, Error> {
        let mut needed = BTreeSet::new();
        for image in images {
            needed.extend(
                packed_fields(image)?
                    .into_iter()
                    .map(|(ordinal, _)| ordinal),
            );
        }
        let mut ordinals = FieldOrdinals::default();
        for ordinal in needed {
            let records = collect_rows(
                self.conn
                    .query(
                        "SELECT field FROM secure_replayed_fields WHERE ordinal=?",
                        [ordinal as i64],
                    )
                    .await?,
            )
            .await?;
            let Some([SqlValue::Blob(field)]) = records.first().map(Vec::as_slice) else {
                return Err(Error::Corrupt("replayed field ordinal".into()));
            };
            ordinals.fields.insert(ordinal, checkpoint::row_of(field)?);
        }
        #[cfg(any(test, feature = "qualification"))]
        self.flusher.measurements.work(
            lock::WorkUnit::TransitionDictionaryField,
            ordinals.fields.len() as u64,
        );
        Ok(ordinals)
    }
    pub(in crate::replica) async fn field_ordinals(
        &self,
        fields: BTreeSet<[u8; 32]>,
    ) -> Result<FieldOrdinals, Error> {
        let ordinals = self.stored_field_ordinals().await?;
        let missing: Vec<_> = fields
            .into_iter()
            .filter(|field| !ordinals.ordinals.contains_key(field))
            .collect();
        if missing.is_empty() {
            return Ok(ordinals);
        }
        for field in missing {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_replayed_fields(field) VALUES(?)",
                    [field.to_vec()],
                )
                .await?;
        }
        self.stored_field_ordinals().await
    }
    pub(in crate::replica) async fn stored_field_ordinals(&self) -> Result<FieldOrdinals, Error> {
        let mut ordinals = FieldOrdinals::default();
        for record in rows(
            &self.conn,
            "SELECT ordinal,field FROM secure_replayed_fields",
        )
        .await?
        {
            let [SqlValue::Integer(ordinal), SqlValue::Blob(field)] = record.as_slice() else {
                return Err(Error::Corrupt("replayed field ordinal".into()));
            };
            let ordinal = u64::try_from(*ordinal)
                .map_err(|_| Error::Corrupt("replayed field ordinal".into()))?;
            let field: [u8; 32] = field
                .as_slice()
                .try_into()
                .map_err(|_| Error::Corrupt("replayed field ordinal".into()))?;
            ordinals.ordinals.insert(field, ordinal);
            ordinals.fields.insert(ordinal, field);
        }
        Ok(ordinals)
    }
    pub(in crate::replica) async fn replayed_images(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<(Commitment, Vec<u8>)>, Error> {
        let corrupt = || Error::Corrupt("replayed scope".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let projected = typed.by_scope(scope).ok_or_else(corrupt)?;
        let table = typed
            .plan(&BTreeSet::from([scope]))?
            .tables
            .into_iter()
            .find(|table| table.name.eq_ignore_ascii_case(&projected.table.sql_name))
            .ok_or_else(corrupt)?;
        let records = self
            .conn
            .connection()
            .rows(&table.scan, Vec::new())
            .map_err(Error::from)?;
        #[cfg(test)]
        crate::replica::held_at_once(records.len());
        let mut rows = Vec::new();
        for values in records {
            let image = table
                .image(&values)
                .map_err(|_| Error::Corrupt("replayed row image".into()))?;
            if typed.row_scope(projected, &image, &self.partitions)? != scope {
                continue;
            }
            let row = typed
                .rows
                .row_id(typed.domain.domain, &projected.table, &image)
                .map_err(|_| Error::Corrupt("replayed row key".into()))?;
            let fields = typed
                .rows
                .fields(&projected.table, &image)
                .map_err(|_| Error::Corrupt("replayed row image".into()))?;
            rows.push((row, fields_blob(&fields)));
        }
        rows.sort_unstable();
        Ok(rows)
    }

    pub(super) async fn snapshot_rebuilt_cuts(&self, lacking: &BTreeSet<i64>) -> Result<(), Error> {
        let Some(typed) = self.workspace.typed.as_ref() else {
            return Ok(());
        };
        let Some(seal) = self.newest_finalized_seal(typed.domain).await? else {
            return Ok(());
        };
        let seal = seal.id().map_err(credential)?;
        if !self.follows_decision(seal)? {
            return Ok(());
        }
        let missing=collect_rows(
            self.conn.query(
                "SELECT b.scope FROM secure_seal_bounds b JOIN secure_finalized f ON f.domain=b.domain AND f.depth=b.depth AND f.seal=b.seal WHERE b.domain=?1 AND b.depth=(SELECT MAX(depth) FROM secure_finalized WHERE domain=?1) AND f.compacted=0 AND b.position IS NOT NULL AND NOT EXISTS(SELECT 1 FROM secure_replayed_seals s WHERE s.scope=b.scope AND s.seal=b.seal)",
                [encode(&typed.domain)?],
            ).await?,
        ).await?;
        let mut scopes = Vec::new();
        for row in missing {
            let [SqlValue::Integer(id)] = row.as_slice() else {
                return Err(Error::Corrupt("rebuilt seal scope".into()));
            };
            if lacking.contains(id) {
                continue;
            }
            scopes.push((self.scope_of_id(*id).await?, *id));
        }
        self.take_seal_rows(seal, &scopes).await
    }

    pub(in crate::replica) async fn take_seal_rows(
        &self,
        seal: Commitment,
        scopes: &[(ResourceScope, i64)],
    ) -> Result<(), Error> {
        let mut decided = Vec::new();
        for (scope, id) in scopes {
            if self.replayed_scope(*scope) && self.has_scope_key(*scope) {
                decided.push((*scope, *id));
            }
        }
        if decided.is_empty() {
            return Ok(());
        }
        let mut versions = BTreeMap::new();
        for (scope, id) in &decided {
            let outcomes = self.sealed_outcomes(*id).await?;
            self.conn
                .execute(
                    "UPDATE secure_replayed_snapshot_clock SET version=version+1 WHERE id=1",
                    (),
                )
                .await?;
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO secure_replayed_seals SELECT ?,?,?,version FROM secure_replayed_snapshot_clock WHERE id=1",
                    bindings(vec![
                        SqlValue::Integer(*id),
                        SqlValue::Blob(seal.to_vec()),
                        SqlValue::Blob(encode(&outcomes)?),
                    ]),
                )
                .await?;
            self.conn.execute(
                "INSERT INTO secure_replayed_snapshots SELECT scope,seal,version FROM secure_replayed_seals WHERE scope=? AND seal=?",
                bindings(vec![SqlValue::Integer(*id), SqlValue::Blob(seal.to_vec())]),
            ).await?;
            let version = match rows(
                &self.conn,
                "SELECT version FROM secure_replayed_snapshot_clock WHERE id=1",
            )
            .await?
            .first()
            .map(Vec::as_slice)
            {
                Some([SqlValue::Integer(version)]) => *version,
                _ => return Err(Error::Corrupt("replayed snapshot clock".into())),
            };
            versions.insert(*scope, (*id, version));
        }
        self.undo_open_members().await?;
        let mut tables: BTreeMap<_, Vec<ResourceScope>> = BTreeMap::new();
        for (scope, _) in &decided {
            tables.entry(scope.table).or_default().push(*scope);
        }
        for table in tables.values() {
            self.take_table_rows(seal, table, &versions).await?;
        }
        self.conn
            .execute("DELETE FROM secure_seal_undone", ())
            .await?;
        Ok(())
    }
    async fn undo_open_members(&self) -> Result<(), Error> {
        let mut after = None;
        loop {
            let (filter, mut params) = match &after {
                Some(after) => (
                    "AND (scope,era,clock,author,sequence)>(?,?,?,?,?)",
                    Vec::clone(after),
                ),
                None => ("", Vec::new()),
            };
            params.push(SqlValue::Integer(checkpoint::STEP_OPERATIONS as i64));
            let records = collect_rows(
                self.conn
                    .query(
                        format!(
                            "SELECT scope,era,clock,author,sequence,undo,txn,members FROM secure_replayed WHERE sealed=0 AND undo IS NOT NULL {filter} ORDER BY scope,era,clock,author,sequence LIMIT ?"
                        ),
                        bindings(params),
                    )
                    .await?,
            )
            .await?;
            #[cfg(test)]
            crate::replica::held_at_once(records.len());
            let Some(last) = records.last() else {
                return Ok(());
            };
            let order = last
                .get(..5)
                .ok_or_else(|| Error::Corrupt("replayed member".into()))?;
            after = Some(order.to_vec());
            for record in &records {
                let [
                    _,
                    era,
                    clock,
                    author,
                    sequence,
                    SqlValue::Blob(undo),
                    SqlValue::Blob(transaction),
                    SqlValue::Integer(members),
                ] = record.as_slice()
                else {
                    return Err(Error::Corrupt("replayed member".into()));
                };
                let [era, clock, author, sequence] = match *members {
                    1 => [era, clock, author, sequence].map(SqlValue::clone),
                    _ => self.unsealed_transaction_position(transaction).await?,
                };
                for undo in super::undo_of(undo)? {
                    self.conn
                        .execute(
                            "INSERT INTO secure_seal_undone VALUES(?,?,?,?,?,?,?) ON CONFLICT(tbl,key) DO UPDATE SET era=excluded.era,clock=excluded.clock,author=excluded.author,sequence=excluded.sequence,image=excluded.image WHERE (excluded.era,excluded.clock,excluded.author,excluded.sequence)<(era,clock,author,sequence)",
                            bindings(vec![
                                SqlValue::Text(undo.table.to_ascii_lowercase()),
                                SqlValue::Blob(super::values_blob(&undo.key)),
                                era.clone(),
                                clock.clone(),
                                author.clone(),
                                sequence.clone(),
                                undo.before
                                    .as_deref()
                                    .map_or(SqlValue::Null, |before| {
                                        SqlValue::Blob(super::values_blob(before))
                                    }),
                            ]),
                        )
                        .await?;
                }
            }
        }
    }
    async fn unsealed_transaction_position(
        &self,
        transaction: &[u8],
    ) -> Result<[SqlValue; 4], Error> {
        let first = collect_rows(
            self.conn
                .query(
                    "SELECT era,clock,author,sequence FROM secure_replayed WHERE txn=? AND sealed=0 ORDER BY era,clock,author,sequence LIMIT 1",
                    [transaction.to_vec()],
                )
                .await?,
        )
        .await?
        .pop()
        .ok_or_else(|| Error::Corrupt("replayed transaction".into()))?;
        first
            .try_into()
            .map_err(|_| Error::Corrupt("replayed transaction".into()))
    }
    async fn take_table_rows(
        &self,
        seal: Commitment,
        scopes: &[ResourceScope],
        versions: &BTreeMap<ResourceScope, (i64, i64)>,
    ) -> Result<(), Error> {
        let corrupt = || Error::Corrupt("replayed scope".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let first = *scopes.first().ok_or_else(corrupt)?;
        let projected = typed.by_scope(first).ok_or_else(corrupt)?;
        let table = typed
            .plan(&scopes.iter().copied().collect())?
            .tables
            .into_iter()
            .find(|table| table.name.eq_ignore_ascii_case(&projected.table.sql_name))
            .ok_or_else(corrupt)?;
        let logical = typed
            .rows
            .schema()
            .table(&projected.table.sql_name)
            .ok_or_else(corrupt)?;
        let name = table.name.to_ascii_lowercase();
        let columns: Vec<String> = logical
            .columns
            .iter()
            .map(|column| typed::quoted(&column.sql_name))
            .collect();
        let without_rowid = crate::scoped_connection::tables(&[&logical.create_sql])
            .first()
            .is_some_and(|(_, without_rowid)| *without_rowid);
        let cursor: Vec<String> = match without_rowid {
            true => table
                .key
                .iter()
                .map(|key| columns.get(*key).cloned().ok_or_else(corrupt))
                .collect::<Result<_, _>>()?,
            false => vec!["rowid".into()],
        };
        if cursor.is_empty() {
            return Err(corrupt());
        }
        let select = format!(
            "SELECT {},{} FROM {}",
            columns.join(","),
            cursor.join(","),
            typed::quoted(&table.physical)
        );
        let order = format!(
            "ORDER BY {} LIMIT {}",
            cursor.join(","),
            checkpoint::STEP_ROWS
        );
        let next = format!(
            "{select} WHERE ({})>({}) {order}",
            cursor.join(","),
            vec!["?"; cursor.len()].join(",")
        );
        let first = format!("{select} {order}");
        let mut after: Option<Vec<crate::sqlite::Value>> = None;
        loop {
            let records = match &after {
                Some(after) => self.conn.connection().rows(&next, after.clone()),
                None => self.conn.connection().rows(&first, Vec::new()),
            }
            .map_err(Error::from)?;
            #[cfg(test)]
            crate::replica::held_at_once(records.len());
            let Some(last) = records.last() else {
                break;
            };
            after = Some(last.get(columns.len()..).ok_or_else(corrupt)?.to_vec());
            let mut images = Vec::with_capacity(records.len());
            for values in &records {
                let image = table
                    .image(values.get(..columns.len()).ok_or_else(corrupt)?)
                    .map_err(|_| Error::Corrupt("replayed row image".into()))?;
                let undone = collect_rows(
                    self.conn
                        .query(
                            "SELECT 1 FROM secure_seal_undone WHERE tbl=? AND key=?",
                            bindings(vec![
                                SqlValue::Text(name.clone()),
                                SqlValue::Blob(key_bytes(&table.key, &image)),
                            ]),
                        )
                        .await?,
                )
                .await?;
                if undone.is_empty() {
                    images.push(image);
                }
            }
            self.store_seal_images(seal, projected, images, versions)
                .await?;
        }
        let mut after = Vec::new();
        loop {
            let records = collect_rows(
                self.conn
                    .query(
                        "SELECT key,image FROM secure_seal_undone WHERE tbl=? AND key>? AND image IS NOT NULL ORDER BY key LIMIT ?",
                        bindings(vec![
                            SqlValue::Text(name.clone()),
                            SqlValue::Blob(after.clone()),
                            SqlValue::Integer(checkpoint::STEP_ROWS as i64),
                        ]),
                    )
                    .await?,
            )
            .await?;
            #[cfg(test)]
            crate::replica::held_at_once(records.len());
            if records.is_empty() {
                return Ok(());
            }
            let mut images = Vec::with_capacity(records.len());
            for record in records {
                let [SqlValue::Blob(key), SqlValue::Blob(image)] = record.as_slice() else {
                    return Err(Error::Corrupt("replayed member".into()));
                };
                after.clone_from(key);
                images.push(super::blob_values(image)?);
            }
            self.store_seal_images(seal, projected, images, versions)
                .await?;
        }
    }
    async fn store_seal_images(
        &self,
        seal: Commitment,
        projected: &typed::Projected,
        images: Vec<Vec<SqlValue>>,
        versions: &BTreeMap<ResourceScope, (i64, i64)>,
    ) -> Result<(), Error> {
        let corrupt = || Error::Corrupt("replayed scope".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let mut taken = Vec::with_capacity(images.len());
        for image in images {
            let Some((id, version)) =
                versions.get(&typed.row_scope(projected, &image, &self.partitions)?)
            else {
                continue;
            };
            let row = typed
                .rows
                .row_id(typed.domain.domain, &projected.table, &image)
                .map_err(|_| Error::Corrupt("replayed row key".into()))?;
            let fields = typed
                .rows
                .fields(&projected.table, &image)
                .map_err(|_| Error::Corrupt("replayed row image".into()))?;
            taken.push((*id, *version, row, fields_blob(&fields)));
        }
        let ordinals = self
            .field_ordinals(fields_of(
                taken.iter().map(|(_, _, _, image)| image.as_slice()),
            )?)
            .await?;
        for (id, version, row, image) in taken {
            self.conn
                .execute(
                    "INSERT INTO secure_replayed_seal_rows VALUES(?,?,?,?,?)",
                    bindings(vec![
                        SqlValue::Integer(id),
                        SqlValue::Blob(seal.to_vec()),
                        SqlValue::Integer(version),
                        SqlValue::Blob(row.to_vec()),
                        SqlValue::Blob(ordinals.pack(&image)?),
                    ]),
                )
                .await?;
        }
        Ok(())
    }
    pub(in crate::replica) async fn release_seal_rows(
        &self,
        domain: rocky_core::Scope,
        id: i64,
        depth: i64,
    ) -> Result<(), Error> {
        let kept = collect_rows(self.conn.query(
            "SELECT DISTINCT seal FROM secure_replayed_snapshots WHERE scope=?1 AND seal NOT IN(SELECT seal FROM secure_replayed_base_source WHERE scope=?1) AND seal NOT IN(SELECT seal FROM secure_base_transition WHERE scope=?1)",
            [id],
        ).await?)
        .await?;
        for row in kept {
            let [SqlValue::Blob(seal)] = row.as_slice() else {
                return Err(Error::Corrupt("replayed snapshot seal".into()));
            };
            if !self
                .settled_without_a_base(
                    domain,
                    checkpoint::row_of(seal)?,
                    depth - super::SEAL_SNAPSHOTS,
                )
                .await?
            {
                continue;
            }
            for table in [
                "secure_replayed_seals",
                "secure_replayed_snapshots",
                "secure_replayed_seal_rows",
            ] {
                self.conn
                    .execute(
                        format!("DELETE FROM {table} WHERE scope=? AND seal=?"),
                        bindings(vec![SqlValue::Integer(id), SqlValue::Blob(seal.clone())]),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    pub(in crate::replica) async fn seal_rows(
        &self,
        id: i64,
        seal: Commitment,
    ) -> Result<Option<Vec<(Commitment, Vec<u8>)>>, Error> {
        if collect_rows(
            self.conn
                .query(
                    "SELECT 1 FROM secure_replayed_seals WHERE scope=? AND seal=?",
                    bindings(vec![SqlValue::Integer(id), SqlValue::Blob(seal.to_vec())]),
                )
                .await?,
        )
        .await?
        .is_empty()
        {
            return Ok(None);
        }
        self.stored_images("secure_replayed_seal_rows", id, Some(seal))
            .await
            .map(Some)
    }
    pub(in crate::replica) async fn seal_outcomes(
        &self,
        id: i64,
        seal: Commitment,
    ) -> Result<Option<crate::replica::checkpoint::SealedOutcomes>, Error> {
        match collect_rows(
            self.conn
                .query(
                    "SELECT outcomes FROM secure_replayed_seals WHERE scope=? AND seal=?",
                    bindings(vec![SqlValue::Integer(id), SqlValue::Blob(seal.to_vec())]),
                )
                .await?,
        )
        .await?
        .first()
        .map(Vec::as_slice)
        {
            Some([SqlValue::Blob(outcomes)]) => {
                let outcomes: checkpoint::SealedOutcomes = decode(outcomes)?;
                outcomes
                    .check()
                    .map_err(|reason| Error::Corrupt(reason.into()))?;
                #[cfg(any(test, feature = "qualification"))]
                self.flusher.measurements.work(
                    lock::WorkUnit::TransitionOutcomeRecord,
                    outcomes.listed.len() as u64,
                );
                Ok(Some(outcomes))
            }
            Some(_) => Err(Error::Corrupt("sealed outcomes".into())),
            None => Ok(None),
        }
    }
    pub(in crate::replica) async fn stored_images(
        &self,
        table: &str,
        id: i64,
        seal: Option<Commitment>,
    ) -> Result<Vec<(Commitment, Vec<u8>)>, Error> {
        let (sql, params) = match seal {
            Some(seal) => (
                format!(
                    "SELECT row,image FROM {table} WHERE scope=?1 AND seal=?2 AND version=(SELECT version FROM secure_replayed_seals WHERE scope=?1 AND seal=?2) ORDER BY row"
                ),
                vec![SqlValue::Integer(id), SqlValue::Blob(seal.to_vec())],
            ),
            None => (
                format!("SELECT row,image FROM {table} WHERE scope=? ORDER BY row"),
                vec![SqlValue::Integer(id)],
            ),
        };
        let ordinals = self.stored_field_ordinals().await?;
        let records = collect_rows(self.conn.query(sql, bindings(params)).await?).await?;
        #[cfg(test)]
        crate::replica::held_at_once(records.len());
        unpack_records(records, &ordinals)
    }
    pub(in crate::replica) async fn stored_page(
        &self,
        table: &str,
        id: i64,
        after: Option<Commitment>,
        ordinals: &FieldOrdinals,
    ) -> Result<Vec<(Commitment, Vec<u8>)>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    format!(
                        "SELECT row,image FROM {table} WHERE scope=? AND row>? ORDER BY row LIMIT ?"
                    ),
                    bindings(vec![
                        SqlValue::Integer(id),
                        SqlValue::Blob(after.map(|row| row.to_vec()).unwrap_or_default()),
                        SqlValue::Integer(checkpoint::STEP_ROWS as i64),
                    ]),
                )
                .await?,
        )
        .await?;
        #[cfg(test)]
        crate::replica::held_at_once(records.len());
        unpack_records(records, ordinals)
    }
    pub(in crate::replica) async fn store_base(
        &self,
        id: i64,
        rows: &[(Commitment, Vec<u8>)],
        depth: Option<i64>,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM secure_replayed_base_source WHERE scope=?",
                [id],
            )
            .await?;
        self.conn
            .execute("DELETE FROM secure_base_transition WHERE scope=?", [id])
            .await?;
        self.conn
            .execute("DELETE FROM secure_cleared_tables WHERE scope=?", [id])
            .await?;
        self.conn
            .execute("DELETE FROM secure_replayed_base_rows WHERE scope=?", [id])
            .await?;
        let fields = fields_of(rows.iter().map(|(_, image)| image.as_slice()))?;
        let ordinals = self.field_ordinals(fields).await?;
        for (row, image) in rows {
            self.conn
                .execute(
                    "INSERT INTO secure_replayed_base_rows VALUES(?,?,?)",
                    bindings(vec![
                        SqlValue::Integer(id),
                        SqlValue::Blob(row.to_vec()),
                        SqlValue::Blob(ordinals.pack(image)?),
                    ]),
                )
                .await?;
        }
        self.forget_seal_rows(id, depth.unwrap_or(i64::MAX)).await
    }
    pub(in crate::replica) async fn store_staged_base(&self, id: i64) -> Result<(), Error> {
        for sql in [
            "DELETE FROM secure_replayed_base_source WHERE scope=?",
            "DELETE FROM secure_base_transition WHERE scope=?",
            "DELETE FROM secure_cleared_tables WHERE scope=?",
            "DELETE FROM secure_replayed_base_rows WHERE scope=?",
            "INSERT INTO secure_replayed_base_rows SELECT scope,row,image FROM secure_replayed_staged WHERE scope=?",
        ] {
            self.conn.execute(sql, [id]).await?;
        }
        self.forget_seal_rows(id, i64::MAX).await
    }
    pub(in crate::replica) async fn forget_seal_rows(
        &self,
        id: i64,
        through: i64,
    ) -> Result<(), Error> {
        for table in [
            "secure_replayed_seals",
            "secure_replayed_seal_rows",
            "secure_replayed_snapshots",
        ] {
            self.conn
                .execute(
                    format!("DELETE FROM {table} WHERE scope=?1 AND seal NOT IN (SELECT seal FROM secure_finalized WHERE depth>?2) AND seal NOT IN (SELECT seal FROM secure_replayed_base_source WHERE scope=?1) AND seal NOT IN (SELECT seal FROM secure_base_transition WHERE scope=?1)"),
                    [id, through],
                )
                .await?;
        }
        Ok(())
    }
    pub(in crate::replica) fn current_images(
        &self,
        scope: ResourceScope,
        source: TipId,
        rows: &[(Commitment, Vec<u8>)],
    ) -> Result<Vec<(Commitment, Vec<SqlValue>)>, Error> {
        let corrupt = || Error::Corrupt("replayed base image".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let projected = typed.by_scope(scope).ok_or_else(corrupt)?;
        let columns = self.restored_columns(scope, source)?;
        rows.iter()
            .map(|(row, image)| {
                let fields = blob_fields(image)?;
                let image = columns
                    .iter()
                    .map(
                        |(id, kept, default)| match fields.get(id).filter(|_| *kept) {
                            Some(bytes) => {
                                SqlValue::decode(&mut bytes.as_slice()).map_err(|_| corrupt())
                            }
                            None => Ok(default.clone()),
                        },
                    )
                    .collect::<Result<Vec<_>, Error>>()?;
                if typed.row_scope(projected, &image, &self.partitions)? != scope
                    || typed
                        .rows
                        .row_id(typed.domain.domain, &projected.table, &image)
                        .map_err(|_| corrupt())?
                        != *row
                {
                    return Err(denied("replayed base row differs from its scope"));
                }
                Ok((*row, image))
            })
            .collect()
    }
    fn restored_columns(
        &self,
        scope: ResourceScope,
        source: TipId,
    ) -> Result<Vec<(Commitment, bool, SqlValue)>, Error> {
        let corrupt = || Error::Corrupt("replayed base image".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let projected = typed.by_scope(scope).ok_or_else(corrupt)?;
        let schema = typed.rows.schema();
        let logical = schema
            .table(&projected.table.sql_name)
            .ok_or_else(corrupt)?;
        let path = self
            .path_fields_to(scope.domain, source, self.workspace.tip)
            .ok();
        let declared: BTreeSet<_> = self
            .definition
            .fields
            .iter()
            .map(|field| field.id)
            .collect();
        Ok(logical
            .columns
            .iter()
            .map(|column| {
                let id = schema.field_id(logical, column);
                let kept = !declared.contains(&id)
                    || path.as_ref().is_none_or(|path| path.fields.contains(&id));
                let default = rocky_core::default_value(column).unwrap_or(SqlValue::Null);
                (id, kept, default)
            })
            .collect())
    }
    pub(in crate::replica) fn images_serve(
        &self,
        scope: ResourceScope,
        source: TipId,
        rows: &[(Commitment, Vec<u8>)],
    ) -> Result<bool, Error> {
        let kept: Vec<_> = self
            .restored_columns(scope, source)?
            .into_iter()
            .filter_map(|(id, kept, _)| kept.then_some(id))
            .collect();
        for (_, image) in rows {
            let fields = blob_fields(image)?;
            if kept.iter().any(|id| !fields.contains_key(id)) {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub(in crate::replica) fn check_base_identities(
        &self,
        scope: ResourceScope,
        source: TipId,
        rows: &[(Commitment, Vec<u8>)],
        marks: &[crate::replica::checkpoint::CoveredMark],
    ) -> Result<(), Error> {
        self.check_image_identities(scope, &self.current_images(scope, source, rows)?, marks)
    }
    pub(in crate::replica) fn check_image_identities(
        &self,
        scope: ResourceScope,
        images: &[(Commitment, Vec<SqlValue>)],
        marks: &[crate::replica::checkpoint::CoveredMark],
    ) -> Result<(), Error> {
        let corrupt = || Error::Corrupt("replayed scope".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let projected = typed.by_scope(scope).ok_or_else(corrupt)?;
        for (row, image) in images {
            let change = RowChange {
                scope,
                row: *row,
                before: None,
                after: Some(
                    typed
                        .rows
                        .fields(&projected.table, image)
                        .map_err(|_| corrupt())?,
                ),
            };
            if let Some(identity) = self
                .app
                .row_identity(&change)
                .map_err(|error| denied(&error))?
                && !marks.iter().any(|mark| {
                    mark.author == identity.writer()
                        && mark.sequence >= identity.sequence()
                        && mark.own >= identity.sequence()
                })
            {
                return Err(denied("checkpoint identity exceeds its permanent mark"));
            }
        }
        Ok(())
    }
    pub(in crate::replica) async fn restore_current_images(
        &self,
        scope: ResourceScope,
        images: &[(Commitment, Vec<SqlValue>)],
    ) -> Result<bool, Error> {
        self.deferring_foreign_keys(async || {
            self.insert_current_images(scope, images).await?;
            Ok(!self.withhold_all_orphans().await?.is_empty())
        })
        .await
    }
    pub(in crate::replica) async fn insert_images(
        &self,
        scope: ResourceScope,
        source: TipId,
        rows: &[(Commitment, Vec<u8>)],
    ) -> Result<(), Error> {
        self.insert_current_images(scope, &self.current_images(scope, source, rows)?)
            .await
    }
    async fn insert_current_images(
        &self,
        scope: ResourceScope,
        images: &[(Commitment, Vec<SqlValue>)],
    ) -> Result<(), Error> {
        let corrupt = || Error::Corrupt("replayed scope".into());
        let typed = self.workspace.typed.as_ref().ok_or_else(corrupt)?;
        let projected = typed.by_scope(scope).ok_or_else(corrupt)?;
        let table = typed
            .plan(&BTreeSet::from([scope]))?
            .tables
            .into_iter()
            .find(|table| table.name.eq_ignore_ascii_case(&projected.table.sql_name))
            .ok_or_else(corrupt)?;
        self.touch(&table.name);
        for (_, image) in images {
            self.conn
                .execute(&table.insert_image(), bindings(table.stored(image)))
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn rows_digested_in_parallel_tasks_match_one_sequential_digest() {
        let rows: Vec<_> = (0..ROWS_PER_DIGEST_TASK * 2 + 7)
            .map(|index| {
                let index = index as u64;
                (
                    rocky_core::commitment("parallel.row", &index.to_le_bytes()),
                    index.to_be_bytes().to_vec(),
                )
            })
            .collect();
        let mut staged = base_sets(&rows[..3]);
        add_rows(&mut staged, rows[3..].to_vec()).await.unwrap();
        assert!(
            staged == base_sets(&rows),
            "every task's rows count once in the merged digest"
        );
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn random_staged_pages_digest_byte_identically_in_parallel_and_in_sequence() {
        use rand::{RngExt, SeedableRng, rngs::StdRng};
        let mut rng = StdRng::seed_from_u64(0x5eed_d16e57);
        let boundary_page_sizes = [
            0,
            1,
            ROWS_PER_DIGEST_TASK - 1,
            ROWS_PER_DIGEST_TASK,
            ROWS_PER_DIGEST_TASK + 1,
        ];
        for case in 0..64u64 {
            let page_sizes: Vec<usize> = if case < boundary_page_sizes.len() as u64 {
                vec![boundary_page_sizes[case as usize]]
            } else {
                (0..rng.random_range(1..=16))
                    .map(|_| rng.random_range(0..=3 * ROWS_PER_DIGEST_TASK / 2))
                    .collect()
            };
            let pages: Vec<Vec<(Commitment, Vec<u8>)>> = page_sizes
                .iter()
                .map(|&size| {
                    (0..size)
                        .map(|_| {
                            let mut row = [0u8; 32];
                            rng.fill(row.as_mut_slice());
                            let mut image = vec![0u8; rng.random_range(0..=256)];
                            rng.fill(image.as_mut_slice());
                            (row, image)
                        })
                        .collect()
                })
                .collect();
            let mut staged =
                base_sets(&pages.iter().flatten().take(5).cloned().collect::<Vec<_>>());
            staged.tombstones = rng.random_range(0..5);
            staged.create(Hash::new(case.to_le_bytes()), case);
            let mut sequential = staged.clone();
            for (row, image) in pages.iter().flatten() {
                add_row(&mut sequential, row, image);
            }
            let rows = pages.iter().flatten().cloned().collect();
            add_rows(&mut staged, rows).await.unwrap();
            assert_eq!(
                staged.to_bytes(),
                sequential.to_bytes(),
                "case {case}: pages of {page_sizes:?} rows digest differently in parallel"
            );
        }
    }
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_stored_image_unpacks_to_the_full_image() {
        let mut ordinals = FieldOrdinals::default();
        let ordinals_past_one_varint_byte = [(1u64, 1u8), (300, 2), (1 << 20, 3)];
        for (ordinal, byte) in ordinals_past_one_varint_byte {
            ordinals.ordinals.insert([byte; 32], ordinal);
            ordinals.fields.insert(ordinal, [byte; 32]);
        }
        let fields = RowFields::from([
            ([1; 32], encoded(SqlValue::Integer(-7))),
            ([2; 32], encoded(SqlValue::Text("list".into()))),
            ([3; 32], encoded(SqlValue::Null)),
        ]);
        let image = fields_blob(&fields);
        let packed = ordinals.pack(&image).unwrap();
        assert!(packed.len() < image.len());
        assert_eq!(ordinals.unpack(&packed).unwrap(), image);
        assert_eq!(blob_fields(&image).unwrap(), fields);
        let unknown = fields_blob(&RowFields::from([([9; 32], encoded(SqlValue::Null))]));
        assert!(
            ordinals.pack(&unknown).is_err(),
            "a field outside the dictionary is refused, never dropped"
        );
    }

    fn encoded(value: SqlValue) -> Vec<u8> {
        let mut bytes = Vec::new();
        value.encode(&mut bytes);
        bytes
    }
}
