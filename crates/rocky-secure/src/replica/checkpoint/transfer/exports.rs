use super::*;
use web_time::{Duration, Instant};

const EXPORT_LEASES: usize = 16;
const EXPORT_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
const EXPORT_IDLE: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Copy)]
pub(super) struct ExportRequest {
    pub(super) scope: ResourceScope,
    pub(super) peer: PublicKey,
    pub(super) checkpoint: Commitment,
}

impl ExportRequest {
    fn lease_key(self) -> (ResourceScope, PublicKey) {
        (self.scope, self.peer)
    }
}

#[derive(Default)]
pub(in crate::replica) struct ExportLeases {
    leases: BTreeMap<(ResourceScope, PublicKey), Lease>,
}

struct Lease {
    checkpoint: Commitment,
    last_request: Instant,
    paging: bool,
    snapshot: Option<Arc<Snapshot>>,
}

impl ExportLeases {
    pub(in crate::replica) fn expire(&mut self, now: Instant) {
        self.leases
            .retain(|_, lease| now.duration_since(lease.last_request) < EXPORT_IDLE);
    }

    fn lease(&self, request: ExportRequest) -> Option<&Lease> {
        self.leases.get(&request.lease_key()).filter(|lease| {
            lease.checkpoint == request.checkpoint && lease.last_request.elapsed() < EXPORT_IDLE
        })
    }

    pub(super) fn retained(&self, request: ExportRequest) -> Option<&Snapshot> {
        self.lease(request)?.snapshot.as_deref()
    }

    pub(super) fn requested(&mut self, request: ExportRequest) {
        self.start(request, Instant::now());
    }

    fn start(&mut self, request: ExportRequest, now: Instant) {
        self.expire(now);
        let key = request.lease_key();
        if let Some(lease) = self.leases.get_mut(&key)
            && lease.checkpoint == request.checkpoint
        {
            lease.last_request = now;
            return;
        }
        if self.leases.len() == EXPORT_LEASES
            && !self.leases.contains_key(&key)
            && let Some(oldest) = self
                .leases
                .iter()
                .min_by_key(|(_, lease)| lease.last_request)
                .map(|(key, _)| *key)
        {
            self.leases.remove(&oldest);
        }
        self.leases.insert(
            key,
            Lease {
                checkpoint: request.checkpoint,
                last_request: now,
                paging: true,
                snapshot: None,
            },
        );
    }

    pub(super) fn served(&mut self, request: ExportRequest, last: bool) {
        let key = request.lease_key();
        let Some(lease) = self.leases.get_mut(&key) else {
            return;
        };
        if lease.checkpoint == request.checkpoint {
            lease.last_request = Instant::now();
            if last {
                if lease.snapshot.is_some() {
                    lease.paging = false;
                } else {
                    self.leases.remove(&key);
                }
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct ExportRow {
    pub(super) row: Commitment,
    pub(super) fields: Vec<u8>,
    pub(super) clock: Option<u64>,
}

pub(super) struct Snapshot {
    pub(super) signed: SignedCheckpoint,
    pub(super) key: (rocky_core::KeyEpoch, [u8; 32]),
    replayed: bool,
    rows: Vec<ExportRow>,
    pub(super) cuts: BTreeMap<Option<Commitment>, PageCut>,
    pub(super) sources: BTreeMap<Commitment, SignedCheckpoint>,
    pub(super) headers: BTreeMap<Commitment, Commitment>,
}

impl Snapshot {
    pub(super) fn rows(
        &self,
        after: Option<Commitment>,
        through: Option<Commitment>,
        limit: usize,
    ) -> Vec<ExportRow> {
        let start = self.rows.partition_point(|row| Some(row.row) <= after);
        self.rows[start..]
            .iter()
            .take(limit)
            .take_while(|row| through.is_none_or(|through| row.row <= through))
            .cloned()
            .collect()
    }
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn export_rows(
        &self,
        id: i64,
        replayed: bool,
        after: Option<Commitment>,
        through: Option<Commitment>,
        limit: usize,
    ) -> Result<Vec<ExportRow>, Error> {
        let rows_sql = match replayed {
            true => "SELECT row,image FROM secure_replayed_base",
            false => "SELECT row,fields FROM secure_checkpoint_rows",
        };
        let mut rows = self.conn.query(
            format!("{rows_sql} WHERE scope=? AND row>? AND (? IS NULL OR row<=?) ORDER BY row LIMIT ?"),
            bindings(vec![SqlValue::Integer(id), SqlValue::Blob(after.map(|row| row.to_vec()).unwrap_or_default()), through.map_or(SqlValue::Null, |row| SqlValue::Blob(row.to_vec())), through.map_or(SqlValue::Null, |row| SqlValue::Blob(row.to_vec())), SqlValue::Integer(limit as i64)]),
        ).await?;
        let mut batch = Vec::new();
        while let Some(row) = rows.next().await? {
            batch.push(ExportRow {
                row: row_of(&row.get::<Vec<u8>>(0)?)?,
                fields: row.get(1)?,
                clock: None,
            });
        }
        Ok(batch)
    }

    fn validates_retained_checkpoint(
        &self,
        scope: ResourceScope,
        snapshot: &Snapshot,
    ) -> Result<bool, Error> {
        let signs_its_pages = self.checkpoint_key(&snapshot.signed).is_some();
        Ok(self.scope_key(scope)? == snapshot.key
            && self.replayed_scope(scope) == snapshot.replayed
            && (signs_its_pages || snapshot.cuts.contains_key(&None))
            && snapshot.signed.verify_authority(self, now()?).is_ok())
    }

    pub(in crate::replica::checkpoint) fn retained_checkpoint_offer(
        &self,
        peer: PublicKey,
        scope: ResourceScope,
        seal: Option<Commitment>,
    ) -> Result<Option<SignedCheckpoint>, Error> {
        let Some(lease) = self.checkpoint_exports.leases.get(&(scope, peer)) else {
            return Ok(None);
        };
        let Some(snapshot) = lease.snapshot.as_deref() else {
            return Ok(None);
        };
        let signed = &snapshot.signed;
        if !lease.paging || lease.last_request.elapsed() >= EXPORT_IDLE {
            return Ok(None);
        }
        let at = signed.statement.seal;
        let matches = match seal {
            Some(seal) => at == Some(seal),
            None => {
                !self.graphs.contains_key(&scope.domain)
                    || at.is_some_and(|at| {
                        self.path_index(scope.domain, at)
                            .is_ok_and(|at| at.is_some())
                    })
            }
        };
        if !matches || !self.validates_retained_checkpoint(scope, snapshot)? {
            return Ok(None);
        }
        if self.checkpoint_key(signed).is_none() {
            for source in snapshot.sources.values() {
                if !self.passes_page_source(signed, source)? {
                    return Ok(None);
                }
            }
        }
        Ok(Some(signed.clone()))
    }

    pub(super) fn validate_retained_export(
        &self,
        request: ExportRequest,
        credentials: &CredentialChain,
        snapshot: &Snapshot,
    ) -> Result<(), Error> {
        if !self.validates_retained_checkpoint(request.scope, snapshot)? {
            return Err(Error::Application(Box::new(
                crate::network::CheckpointSourceChanged,
            )));
        }
        if snapshot.signed.statement.seal.is_some() {
            self.authorize_seal_peer(request.peer, credentials, request.scope)
        } else {
            self.authorize_peer(request.peer, credentials, request.scope)
        }
    }

    pub(in crate::replica) async fn retain_checkpoint_exports(
        &mut self,
        scope: ResourceScope,
        id: i64,
        signed: &SignedCheckpoint,
    ) {
        self.checkpoint_exports.expire(Instant::now());
        let Ok(checkpoint) = signed.id() else {
            return;
        };
        let needs_snapshot = |(known, _): &(ResourceScope, PublicKey), lease: &Lease| {
            *known == scope
                && lease.checkpoint == checkpoint
                && lease.paging
                && lease.snapshot.is_none()
        };
        if signed.statement.no_frames()
            || !self
                .checkpoint_exports
                .leases
                .iter()
                .any(|(key, lease)| needs_snapshot(key, lease))
        {
            return;
        }
        match self.export_snapshot(scope, id, signed).await {
            Ok(Some(snapshot)) => {
                let snapshot = Arc::new(snapshot);
                for (key, lease) in &mut self.checkpoint_exports.leases {
                    if needs_snapshot(key, lease) {
                        lease.snapshot = Some(snapshot.clone());
                    }
                }
            }
            Ok(None) => {}
            Err(error) => tracing::debug!(%error, "could not retain checkpoint export"),
        }
    }

    async fn export_snapshot(
        &self,
        scope: ResourceScope,
        id: i64,
        signed: &SignedCheckpoint,
    ) -> Result<Option<Snapshot>, Error> {
        let key = self.scope_key(scope)?;
        if signed.statement.key_epoch() != Some(key.0) {
            return Ok(None);
        }
        let replayed = self.replayed_scope(scope);
        let mut snapshot = Snapshot {
            signed: signed.clone(),
            key,
            replayed,
            rows: Vec::new(),
            cuts: BTreeMap::new(),
            sources: BTreeMap::new(),
            headers: BTreeMap::new(),
        };
        let mut bytes = signed.to_bytes()?.len();
        let mut after = None;
        loop {
            let batch = self
                .export_rows(id, replayed, after, None, EXPORT_ROWS)
                .await?;
            if batch.is_empty() {
                break;
            }
            for mut row in batch {
                bytes += row.fields.len() + 2 * size_of::<ExportRow>();
                if bytes > EXPORT_SNAPSHOT_BYTES {
                    return Ok(None);
                }
                if !replayed {
                    let record = self.decode_record(&row.fields).await?;
                    if let Some(proof) = record.proof
                        && let std::collections::btree_map::Entry::Vacant(entry) =
                            snapshot.headers.entry(proof.header())
                    {
                        bytes += 128;
                        if bytes > EXPORT_SNAPSHOT_BYTES {
                            return Ok(None);
                        }
                        entry.insert(self.page_header_first(id, proof.header()).await?);
                    }
                    row.clock =
                        Some(self.creation_clock(record.creation).await?.ok_or_else(|| {
                            Error::Corrupt("checkpoint row creation is unknown".into())
                        })?);
                }
                after = Some(row.row);
                snapshot.rows.push(row);
            }
        }
        const CUT_BYTES: usize = 256;
        let limit = EXPORT_SNAPSHOT_BYTES.saturating_sub(bytes) / CUT_BYTES + 1;
        let mut cuts = self.conn.query(
            "SELECT after,next,signature,cut,origin,statement FROM secure_checkpoint_pages WHERE scope=? ORDER BY after LIMIT ?",
            [id, limit as i64],
        ).await?;
        while let Some(cut) = cuts.next().await? {
            bytes += CUT_BYTES;
            if bytes > EXPORT_SNAPSHOT_BYTES {
                return Ok(None);
            }
            let after: Vec<u8> = cut.get(0)?;
            let after = (!after.is_empty()).then(|| row_of(&after)).transpose()?;
            let next = crate::storage::sql_value(cut.get_value(1)?)?;
            let start = crate::storage::sql_value(cut.get_value(3)?)?;
            let proof = PageCut::stored(
                &start,
                &next,
                &cut.get::<Vec<u8>>(4)?,
                &cut.get::<Vec<u8>>(2)?,
            )?;
            if let crate::sqlite::Value::Blob(source) = cut.get_value(5)? {
                bytes += source.len();
                if bytes > EXPORT_SNAPSHOT_BYTES {
                    return Ok(None);
                }
                snapshot
                    .sources
                    .insert(proof.origin, SignedCheckpoint::from_bytes(&source)?);
            }
            snapshot.cuts.insert(after, proof);
        }
        Ok(Some(snapshot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn checkpoint_export_leases_expire_and_evict_under_pressure() {
        let scope = ResourceScope {
            domain: rocky_core::Scope {
                mesh: rocky_core::MeshId([0; 16]),
                app: rocky_core::AppId([0; 16]),
                domain: rocky_core::DomainId([0; 16]),
            },
            table: [0; 32],
            encryption: [0; 32],
        };
        let request = ExportRequest {
            peer: PrivateKey::new().public_key(),
            scope,
            checkpoint: [0; 32],
        };
        let now = Instant::now();
        let mut leases = ExportLeases::default();
        leases.start(request, now);
        for _ in 0..EXPORT_LEASES {
            leases.start(
                ExportRequest {
                    peer: PrivateKey::new().public_key(),
                    ..request
                },
                now + Duration::from_secs(1),
            );
        }
        assert_eq!(leases.leases.len(), EXPORT_LEASES);
        assert!(!leases.leases.contains_key(&request.lease_key()));
        leases.expire(now + Duration::from_secs(1) + EXPORT_IDLE);
        assert!(leases.leases.is_empty());
    }
}
