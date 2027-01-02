use super::*;

pub(super) mod receipts;

pub(super) const LEDGER_WAITS: &str = "the scope waits for its base before this frame reapplies";
const LEDGER_DIVERGED: &str = "identity ledger or summary differs from its history";

const LEDGER_SOURCES: [(&str, bool); 8] = [
    ("secure_applied", true),
    ("secure_operations", true),
    ("secure_checkpoints", true),
    ("secure_replayed", true),
    ("secure_logs", true),
    ("secure_subscriptions", true),
    ("secure_rebuild_scopes", false),
    ("secure_scope_state", false),
];
#[cfg(test)]
thread_local! {
    pub(crate) static COMPARES_LEDGERS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
pub(super) type SeededLedgers = BTreeMap<rocky_core::Scope, LedgerBasis>;

#[derive(Clone)]
pub(super) struct LedgerBasis {
    graph: Arc<rocky_credentials::TipGraph>,
    tip: TipId,
    sources: u64,
}
impl LedgerBasis {
    fn same_path(&self, now: &Self) -> bool {
        Arc::ptr_eq(&self.graph, &now.graph) && self.tip == now.tip && self.sources == now.sources
    }
}

struct AdmittedOn {
    graph: Arc<rocky_credentials::TipGraph>,
    tip: TipId,
    paths: tips::SealPaths,
}
impl AdmittedOn {
    fn path_of(basis: &LedgerBasis) -> Self {
        Self {
            graph: basis.graph.clone(),
            tip: basis.tip,
            paths: tips::SealPaths::new(basis.tip),
        }
    }
    fn through<A: RowApplication>(
        &mut self,
        range: &positions::AuthorRange,
    ) -> Result<Option<u64>, Error> {
        self.paths
            .path::<A>(&self.graph, range.tip)?
            .admitted_through(range.author, range.sequences)
    }
}

struct CarriedLedgers {
    before: AdmittedOn,
    now: AdmittedOn,
}
impl CarriedLedgers {
    fn between(before: &LedgerBasis, now: &LedgerBasis) -> Option<Self> {
        (before.sources == now.sources).then(|| Self {
            before: AdmittedOn::path_of(before),
            now: AdmittedOn::path_of(now),
        })
    }
    fn admits_as_before<A: RowApplication>(
        &mut self,
        range: &positions::AuthorRange,
    ) -> Result<bool, Error> {
        Ok(self.before.through::<A>(range)? == self.now.through::<A>(range)?)
    }
}

const ROW_KEYS_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_row_keys(scope INTEGER NOT NULL,row BLOB NOT NULL,key BLOB NOT NULL,PRIMARY KEY(scope,row)) WITHOUT ROWID";
pub(super) const SCHEMA: &[&str] = &[
    receipts::SCHEMA[0],
    receipts::SCHEMA[1],
    receipts::SCHEMA[2],
    receipts::SCHEMA[3],
    receipts::SCHEMA[4],
    receipts::SCHEMA[5],
    receipts::SCHEMA[6],
    receipts::SCHEMA[7],
    receipts::SCHEMA[8],
    receipts::SCHEMA[9],
    receipts::SCHEMA[10],
    receipts::SCHEMA[11],
    receipts::SCHEMA[12],
    "CREATE TABLE IF NOT EXISTS secure_author_sequences(node BLOB PRIMARY KEY,sequence INTEGER NOT NULL) WITHOUT ROWID",
    ROW_KEYS_TABLE,
    "CREATE INDEX IF NOT EXISTS secure_row_keys_key ON secure_row_keys(scope,key,row)",
    "CREATE TRIGGER IF NOT EXISTS secure_row_keys_delete AFTER DELETE ON secure_rows BEGIN DELETE FROM secure_row_keys WHERE scope=OLD.scope AND row=OLD.row; END",
];

#[derive(Clone)]
pub(super) struct NodeAuthor {
    pub(super) key: PrivateKey,
    pub(super) credentials: CredentialChain,
    pub(super) chain: Chain,
    pub(super) writer: WriterId,
}

pub(super) struct BirthMark {
    pub mark: checkpoint::IdentityMark,
    pub carried: bool,
}
#[derive(Clone, Copy)]
pub(crate) enum Raise {
    Carried,
    Own,
    Statement { own: u64 },
}

#[derive(Clone, Debug, Default)]
pub(super) struct IdentityLedger(BTreeMap<WriterId, checkpoint::IdentityMark>);

impl IdentityLedger {
    pub(super) fn based(marks: &[checkpoint::CoveredMark]) -> Result<Self, Error> {
        let mut ledger = Self::default();
        for mark in marks.iter().filter_map(checkpoint::CoveredMark::own_mark) {
            ledger.merge(mark)?;
        }
        Ok(ledger)
    }
    pub(super) fn seeded(marks: &[checkpoint::IdentityMark]) -> Result<Self, Error> {
        let mut ledger = Self::default();
        for mark in marks {
            ledger.merge(mark.clone())?;
        }
        Ok(ledger)
    }
    pub(super) fn merge(&mut self, mark: checkpoint::IdentityMark) -> Result<(), Error> {
        match self.0.get_mut(&mark.author) {
            Some(held) if held.signer != mark.signer => {
                Err(Error::Corrupt("an identity author has two signers".into()))
            }
            Some(held) => {
                held.sequence = held.sequence.max(mark.sequence);
                Ok(())
            }
            None => {
                self.0.insert(mark.author, mark);
                Ok(())
            }
        }
    }
    pub(super) fn get(&self, author: WriterId) -> Option<&checkpoint::IdentityMark> {
        self.0.get(&author)
    }
    pub(super) fn into_marks(self) -> Vec<checkpoint::IdentityMark> {
        self.0.into_values().collect()
    }
}

impl NodeAuthor {
    pub(super) fn new(config: &SecureConfig) -> Result<Self, Error> {
        Ok(Self {
            key: config.node.clone(),
            credentials: config.credentials.clone(),
            chain: Chain::new(config.credentials.clone())?,
            writer: node_writer(&config.credentials, &config.node.public_key())?,
        })
    }
}
pub(super) fn node_writer(chain: &CredentialChain, key: &PublicKey) -> Result<WriterId, Error> {
    check_node_chain(chain)?;
    Ok(writer(key))
}
pub(super) fn incarnation(identity: rocky_core::RowIdentity) -> Commitment {
    rocky_core::commitment("rocky.row-incarnation.v3", &identity.to_bytes())
}
pub(super) fn check_node_chain(chain: &CredentialChain) -> Result<(), Error> {
    match chain.0.last() {
        Some(leaf) if leaf.capability.kind == rocky_core::PrincipalKind::Node => Ok(()),
        Some(_) => Err(denied("node credential required")),
        None => Err(denied("node credential missing")),
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn register_credential_signer(&self, key: PrivateKey) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner
            .config
            .credentials
            .historic_provenance(inner.config.publisher, key.public_key())
            .map_err(credential)?;
        inner.credential_signer = Some(key);
        Ok(())
    }
}
impl<A: RowApplication> Inner<A> {
    pub(super) fn replay_eligible_on(
        &self,
        status: &str,
        operation: &p2panda_core::Operation<Extensions>,
        workspace: bool,
        paths: Option<&mut tips::SealPaths>,
    ) -> Result<bool, Error> {
        if status == "abandoned" {
            return Ok(false);
        }
        let e = &operation.header.extensions;
        if !self.graphs.contains_key(&e.scope.domain) {
            return Ok(status != "held");
        }
        if !workspace && status != "held" {
            return Ok(true);
        }
        let Some(paths) = paths else {
            return self.visible_in_workspace(operation);
        };
        let author = e
            .author(&operation.header.public_key)
            .ok_or_else(|| denied("node author missing"))?;
        let place = (e.tip, author, e.author_sequence);
        self.counts_in_ledger(status, e.scope.domain, place, paths)
    }
    fn counts_in_ledger(
        &self,
        status: &str,
        domain: rocky_core::Scope,
        (tip, author, sequence): (TipId, WriterId, u64),
        paths: &mut tips::SealPaths,
    ) -> Result<bool, Error> {
        if status == "abandoned" {
            return Ok(false);
        }
        match self.graphs.get(&domain) {
            Some(graph) => paths.admits::<A>(graph, tip, author, sequence),
            None => Ok(status != "held"),
        }
    }
    pub(super) async fn births_count(&self, frame: &EncryptedFrame) -> Result<bool, Error> {
        let applied = collect_rows(
            self.conn
                .query(
                    "SELECT o.status FROM secure_applied a JOIN secure_operations o ON o.hash=a.hash WHERE a.hash=?",
                    [frame.id()?.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?;
        match applied.first().map(Vec::as_slice) {
            None => Ok(false),
            Some([SqlValue::Text(status)]) => {
                self.replay_eligible_on(status, frame.operation_ref()?, true, None)
            }
            _ => Err(Error::Corrupt("replayed births".into())),
        }
    }
    pub(super) async fn applied_births(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<Vec<checkpoint::IdentityMark>, Error> {
        let corrupt = || Error::Corrupt("replayed births".into());
        let mut paths = tips::SealPaths::new(self.workspace.tip);
        let mut marks = Vec::new();
        for record in collect_rows(
            self.conn
                .query(
                    "SELECT r.births,o.status,p.tip,p.author,p.sequence FROM secure_replayed r JOIN secure_applied a ON a.hash=r.hash LEFT JOIN secure_operations o ON o.hash=r.hash LEFT JOIN secure_position_sources p ON p.hash=r.hash AND p.kind=0 WHERE r.scope=? AND r.births IS NOT NULL",
                    [id],
                )
                .await?,
        )
        .await?
        {
            let [
                SqlValue::Blob(births),
                SqlValue::Text(status),
                SqlValue::Blob(tip),
                SqlValue::Blob(author),
                SqlValue::Integer(sequence),
            ] = record.as_slice()
            else {
                return Err(corrupt());
            };
            let place = (
                TipId(checkpoint::row_of(tip)?),
                stored_writer(author)?,
                u64::try_from(*sequence).map_err(|_| corrupt())?,
            );
            if self.counts_in_ledger(status, scope.domain, place, &mut paths)? {
                marks.extend(decode::<Vec<checkpoint::IdentityMark>>(births)?);
            }
        }
        Ok(marks)
    }
    async fn births_set_aside(&self, id: i64) -> Result<Vec<checkpoint::IdentityMark>, Error> {
        let mut marks = Vec::new();
        for record in collect_rows(
            self.conn
                .query(
                    "SELECT r.births FROM secure_replayed r JOIN secure_operations o ON o.hash=r.hash WHERE r.scope=? AND r.births IS NOT NULL AND o.status IN ('held','pending') AND NOT EXISTS(SELECT 1 FROM secure_applied a WHERE a.hash=r.hash)",
                    [id],
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(births)] = record.as_slice() else {
                return Err(Error::Corrupt("replayed births".into()));
            };
            marks.extend(decode::<Vec<checkpoint::IdentityMark>>(births)?);
        }
        Ok(marks)
    }
    #[cfg(test)]
    pub(crate) async fn compare_ledgers(&self) -> Result<(), Error> {
        if !COMPARES_LEDGERS.get() || self.schema_switch_intent().await?.is_some() {
            return Ok(());
        }
        for record in rows(&self.conn, "SELECT id,scope FROM secure_scope_state").await? {
            let [SqlValue::Integer(id), SqlValue::Blob(scope)] = record.as_slice() else {
                return Err(Error::Corrupt("identity ledger scope".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            if self.ledger_readable(scope) {
                Box::pin(self.compare_ledger(scope, *id)).await?;
            }
        }
        Ok(())
    }
    #[cfg(test)]
    async fn compare_ledger(&self, scope: ResourceScope, id: i64) -> Result<(), Error> {
        use lock::WorkUnit::TransitionLedgerRecord as Reread;
        let measurements = &self.flusher.measurements;
        let (cost, visited) = (crate::HistoryCost::take(), tips::VISITED_TIPS.get());
        let before = measurements.work_snapshot()[Reread as usize];
        let recomputed = self.recomputed_ledger(scope, id).await;
        let reread = measurements.work_snapshot()[Reread as usize] - before;
        measurements.work(Reread, reread.wrapping_neg());
        crate::HistoryCost::count(|counted| *counted = cost);
        tips::VISITED_TIPS.set(visited);
        let recomputed = match recomputed {
            Err(error) if crypto::waits_for_a_key(&error) => return Ok(()),
            recomputed => recomputed?.into_marks(),
        };
        let stored = self.ledger_marks(scope).await?;
        match differing_author(&stored, &recomputed) {
            Some(author) => Err(diverged(
                scope,
                author,
                mark_label(held_mark(&stored, author)),
                "compared with",
                mark_label(held_mark(&recomputed, author)),
            )),
            None => Ok(()),
        }
    }

    pub(super) async fn reserve_author_sequence(&self, node: PublicKey) -> Result<u64, Error> {
        let mut reserved = self.conn.query(
            "INSERT INTO secure_author_sequences VALUES(?,0) ON CONFLICT(node) DO UPDATE SET sequence=sequence+1 WHERE sequence<9223372036854775807 RETURNING sequence",
            [node.as_bytes().to_vec()],
        ).await?;
        let row = reserved
            .next()
            .await?
            .ok_or_else(|| denied("author sequence exhausted"))?;
        Ok(row.get::<i64>(0)? as u64)
    }
    pub(super) fn storage_row(&self, change: &RowChange) -> Result<Commitment, Error> {
        Ok(
            match self
                .app
                .row_identity(change)
                .map_err(|message| denied(&message))?
            {
                Some(id) => incarnation(id),
                None => change.row,
            },
        )
    }
    pub(super) async fn key_row(
        &self,
        scope: ResourceScope,
        key: Commitment,
    ) -> Result<Option<Materialized>, Error> {
        if self.workspace.typed.is_some() {
            self.winner(scope, key).await
        } else {
            self.row(scope, key).await
        }
    }
    pub(super) async fn winner(
        &self,
        scope: ResourceScope,
        key: Commitment,
    ) -> Result<Option<Materialized>, Error> {
        let mut cursor = Vec::new();
        let mut winner: Option<Materialized> = None;
        loop {
            let chunk = collect_rows(self.conn.query(
                "SELECT r.row,r.fields FROM secure_row_keys k JOIN secure_rows r ON r.scope=k.scope AND r.row=k.row WHERE k.scope=(SELECT id FROM secure_scope_state WHERE scope=?) AND k.key=? AND k.row>? ORDER BY k.row LIMIT 256",
                [encode(&scope)?, key_digest(&key), cursor.clone()],
            ).await?).await?;
            for row in &chunk {
                let [SqlValue::Blob(id), SqlValue::Blob(bytes)] = row.as_slice() else {
                    return Err(Error::Corrupt("incarnation row".into()));
                };
                cursor = id.clone();
                let record = self.decode_record(bytes).await?;
                if !record.deleted
                    && record.key == Some(key)
                    && winner.as_ref().is_none_or(|held| {
                        (record.created.as_ref(), record.identity)
                            > (held.created.as_ref(), held.identity)
                    })
                {
                    winner = Some(record);
                }
            }
            if chunk.len() < 256 {
                return Ok(winner);
            }
        }
    }
    pub(super) async fn index_row_key(
        &self,
        scope: &[u8],
        row: &[u8],
        old: Option<&Materialized>,
        record: &Materialized,
    ) -> Result<(), Error> {
        let marked = |record: &Materialized| record.moved_from.is_some() && !record.deleted;
        if marked(record) {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_move_rows VALUES(?,?)",
                    [scope.to_vec(), row.to_vec()],
                )
                .await?;
        } else if old.is_none_or(marked) {
            self.conn
                .execute(
                    "DELETE FROM secure_move_rows WHERE scope=? AND row=?",
                    [scope.to_vec(), row.to_vec()],
                )
                .await?;
        }

        let key = record.key.as_ref().map_or(row, |key| key.as_slice());
        if old.is_some_and(|old| old.key.as_ref().map_or(row, |key| key.as_slice()) == key) {
            return Ok(());
        }
        let key = key_digest(key);
        self.conn.execute(
            "INSERT INTO secure_row_keys VALUES((SELECT id FROM secure_scope_state WHERE scope=?),?,?) ON CONFLICT(scope,row) DO UPDATE SET key=excluded.key",
            [scope.to_vec(), row.to_vec(), key],
        ).await?;
        Ok(())
    }
    pub(super) async fn index_row_keys(&self) -> Result<(), Error> {
        let mut after = (0, Vec::new());
        loop {
            let chunk = collect_rows(self.conn.query(
                "SELECT r.scope,s.scope,r.row,r.fields FROM secure_rows r JOIN secure_scope_state s ON s.id=r.scope LEFT JOIN secure_row_keys k ON k.scope=r.scope AND k.row=r.row WHERE k.row IS NULL AND (r.scope,r.row)>(?,?) ORDER BY r.scope,r.row LIMIT 256",
                bindings(vec![SqlValue::Integer(after.0), SqlValue::Blob(after.1.clone())]),
            ).await?).await?;
            for row in &chunk {
                let [
                    SqlValue::Integer(id),
                    SqlValue::Blob(scope),
                    SqlValue::Blob(row),
                    SqlValue::Blob(bytes),
                ] = row.as_slice()
                else {
                    return Err(Error::Corrupt("incarnation index row".into()));
                };
                self.index_row_key(scope, row, None, &self.decode_record(bytes).await?)
                    .await?;
                after = (*id, row.clone());
            }
            if chunk.len() < 256 {
                return Ok(());
            }
        }
    }
    fn derived_allocation(&self, scope: ResourceScope) -> Option<ResourceScope> {
        let Some(typed) = self.workspace.typed.as_ref() else {
            return Some(scope);
        };
        let table = typed.declared_by_scope(scope)?;
        Some(
            match typed
                .rows
                .schema()
                .table(&table.table.sql_name)
                .is_some_and(|logical| !logical.partition_by.is_empty())
            {
                true => table.scope,
                false => scope,
            },
        )
    }
    pub(super) fn identity_allocation_scope(&self, scope: ResourceScope) -> ResourceScope {
        self.derived_allocation(scope).unwrap_or(scope)
    }
    pub(super) async fn allocation_binding(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<(i64, ResourceScope)>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT t.id,t.scope FROM secure_identity_partitions p JOIN secure_identity_tables t ON t.id=p.allocation WHERE p.scope=?",
                    [encode(&scope)?],
                )
                .await?,
        )
        .await?;
        let Some([SqlValue::Integer(id), SqlValue::Blob(allocation)]) =
            records.first().map(Vec::as_slice)
        else {
            return Ok(None);
        };
        let allocation: ResourceScope = decode(allocation)?;
        if self
            .derived_allocation(scope)
            .is_some_and(|derived| derived != allocation)
        {
            return Err(Error::Corrupt(
                "an identity allocation binding differs from the schema".into(),
            ));
        }
        Ok(Some((*id, allocation)))
    }
    pub(super) async fn bound_allocation(
        &self,
        scope: ResourceScope,
    ) -> Result<(i64, ResourceScope), Error> {
        self.allocation_binding(scope)
            .await?
            .ok_or_else(|| Error::Corrupt("an identity allocation binding is missing".into()))
    }
    pub(super) async fn allocation_of(
        &self,
        scope: ResourceScope,
    ) -> Result<(i64, ResourceScope), Error> {
        if let Some(bound) = self.allocation_binding(scope).await? {
            return Ok(bound);
        }
        let allocation = self
            .derived_allocation(scope)
            .ok_or_else(|| denied("the schema no longer describes this table"))?;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO secure_identity_tables(scope) VALUES(?)",
                [encode(&allocation)?],
            )
            .await?;
        self.conn
            .execute(
                "INSERT INTO secure_identity_partitions SELECT ?,id FROM secure_identity_tables WHERE scope=?",
                [encode(&scope)?, encode(&allocation)?],
            )
            .await?;
        self.bound_allocation(scope).await
    }
    pub(super) async fn optional_allocation_of(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<(i64, ResourceScope)>, Error> {
        match self.allocation_binding(scope).await? {
            Some(binding) => Ok(Some(binding)),
            None if self.derived_allocation(scope).is_some() => {
                self.allocation_of(scope).await.map(Some)
            }
            None => Ok(None),
        }
    }
    pub(super) async fn highest_identity(
        &self,
        scope: ResourceScope,
        author: WriterId,
    ) -> Result<u64, Error> {
        Ok(self
            .identity_marks(scope)
            .await?
            .into_iter()
            .find(|mark| mark.author == author)
            .map_or(0, |mark| mark.sequence))
    }
    pub(super) async fn identity_marks(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<checkpoint::IdentityMark>, Error> {
        self.marks_in("secure_identity_marks", scope).await
    }
    async fn marks_in(
        &self,
        table: &str,
        scope: ResourceScope,
    ) -> Result<Vec<checkpoint::IdentityMark>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    format!(
                        "SELECT author,signer,sequence FROM {table} WHERE scope=? ORDER BY author"
                    ),
                    [encode(&scope)?],
                )
                .await?,
        )
        .await?;
        records
            .into_iter()
            .map(|row| {
                let [
                    SqlValue::Blob(author),
                    SqlValue::Blob(signer),
                    SqlValue::Integer(sequence),
                ] = row.as_slice()
                else {
                    return Err(Error::Corrupt("row identity mark".into()));
                };
                Ok(checkpoint::IdentityMark {
                    author: stored_writer(author)?,
                    signer: PublicKey::from_bytes(
                        signer
                            .as_slice()
                            .try_into()
                            .map_err(|_| denied("invalid identity signer"))?,
                    )
                    .map_err(|error| denied(&error.to_string()))?,
                    sequence: u64::try_from(*sequence)
                        .map_err(|_| denied("invalid identity sequence"))?,
                })
            })
            .collect()
    }
    pub(crate) async fn put_identity_mark(
        &self,
        scope: ResourceScope,
        mark: &checkpoint::IdentityMark,
        raise: Raise,
    ) -> Result<(), Error> {
        let own = match raise {
            Raise::Carried => 0,
            Raise::Own => mark.sequence,
            Raise::Statement { own } if own <= mark.sequence => own,
            Raise::Statement { .. } => return Err(denied("own-birth mark exceeds covered mark")),
        };
        let (_, allocation) = self.allocation_of(scope).await?;
        let scopes = BTreeSet::from([scope, allocation]);
        for scope in &scopes {
            if self
                .identity_marks(*scope)
                .await?
                .iter()
                .any(|held| held.author == mark.author && held.signer != mark.signer)
            {
                return Err(denied("checkpoint writer belongs to another signing key"));
            }
        }
        for scope in scopes {
            self.conn.execute(
                "INSERT INTO secure_identity_marks VALUES(?,?,?,?) ON CONFLICT(scope,author) DO UPDATE SET sequence=MAX(sequence,excluded.sequence)",
                bindings(vec![SqlValue::Blob(encode(&scope)?), writer_value(mark.author), SqlValue::Blob(mark.signer.as_bytes().to_vec()), SqlValue::Integer(mark.sequence as i64)]),
            ).await?;
        }
        if own > 0 {
            self.conn.execute(
                "INSERT INTO secure_identity_own VALUES(?,?,?) ON CONFLICT(scope,author) DO UPDATE SET sequence=MAX(sequence,excluded.sequence)",
                bindings(vec![SqlValue::Blob(encode(&scope)?), writer_value(mark.author), SqlValue::Integer(own as i64)]),
            ).await?;
        }
        if matches!(raise, Raise::Statement { .. }) && own > 0 {
            self.conn.execute(
                "INSERT INTO secure_identity_summary VALUES(?,?,?) ON CONFLICT(scope,author) DO UPDATE SET sequence=MAX(sequence,excluded.sequence)",
                bindings(vec![SqlValue::Blob(encode(&scope)?), writer_value(mark.author), SqlValue::Integer(own as i64)]),
            ).await?;
        }
        Ok(())
    }
    pub(super) async fn fold_ledger(
        &self,
        scope: ResourceScope,
        mark: &checkpoint::IdentityMark,
    ) -> Result<(), Error> {
        if self
            .ledger_marks(scope)
            .await?
            .iter()
            .any(|held| held.author == mark.author && held.signer != mark.signer)
        {
            return Err(Error::Corrupt("an identity author has two signers".into()));
        }
        self.conn.execute(
            "INSERT INTO secure_identity_ledger VALUES(?,?,?,?) ON CONFLICT(scope,author) DO UPDATE SET sequence=MAX(sequence,excluded.sequence)",
            bindings(vec![SqlValue::Blob(encode(&scope)?), writer_value(mark.author), SqlValue::Blob(mark.signer.as_bytes().to_vec()), SqlValue::Integer(mark.sequence as i64)]),
        ).await?;
        Ok(())
    }
    pub(super) async fn ledger_entry(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<checkpoint::IdentityMark>, Error> {
        if self.ledger_waits(scope).await? {
            return Err(Error::Rejected(LEDGER_WAITS.into()));
        }
        self.ledger_marks(scope).await
    }
    async fn ledger_suspended(&self, scope: ResourceScope) -> Result<bool, Error> {
        Ok(!self.ledger_readable(scope) || self.rebuild_queued(scope).await?)
    }
    pub(super) async fn ledger_waits(&self, scope: ResourceScope) -> Result<bool, Error> {
        if self.ledger_suspended(scope).await? {
            return Ok(true);
        }
        if !self.has_pruned_prefix(scope).await? {
            return Ok(false);
        }
        let Some(id) = self.find_scope_id(scope).await? else {
            return Ok(true);
        };
        Ok(self.base_seal(id).await?.is_none() || self.base_off_path(scope, id).await?)
    }
    pub(super) async fn recomputed_ledger(
        &self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<IdentityLedger, Error> {
        self.recomputed_ledger_after(scope, id, None).await
    }
    async fn recomputed_ledger_after(
        &self,
        scope: ResourceScope,
        id: i64,
        mark: Option<(i64, IdentityLedger)>,
    ) -> Result<IdentityLedger, Error> {
        if self.ledger_suspended(scope).await? {
            return Ok(IdentityLedger::default());
        }
        let (mut after, mut ledger) = match (self.checkpoint_record(id, true).await?, mark) {
            (record, Some(mark)) => {
                if let Some(record) = record {
                    self.verify_record(scope, &record)?;
                }
                mark
            }
            (Some(record), None) => {
                let signed = self.verify_record(scope, &record)?;
                (
                    record.position,
                    IdentityLedger::based(&signed.statement.identities)?,
                )
            }
            (None, None) => (0, IdentityLedger::default()),
        };
        let mut paths = tips::SealPaths::new(self.workspace.tip);
        loop {
            let records = collect_rows(self.conn.query(
                "SELECT a.position,o.header,o.body,o.status FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>? ORDER BY a.position LIMIT 256",
                [id, after],
            ).await?).await?;
            #[cfg(any(test, feature = "qualification"))]
            self.flusher
                .measurements
                .work(lock::WorkUnit::TransitionLedgerRecord, records.len() as u64);
            for record in &records {
                let [
                    SqlValue::Integer(position),
                    SqlValue::Blob(header),
                    SqlValue::Blob(body),
                    SqlValue::Text(status),
                ] = record.as_slice()
                else {
                    return Err(Error::Corrupt(
                        "an applied ledger frame is not retained".into(),
                    ));
                };
                after = *position;
                let frame = self.chained_frame(header.clone(), body.clone()).await?;
                let operation = frame.operation_ref()?;
                let same_domain = operation.header.extensions.scope.domain == scope.domain;
                if self.replay_eligible_on(
                    status,
                    operation,
                    true,
                    same_domain.then_some(&mut paths),
                )? {
                    if !operation.header.extensions.births.is_empty() {
                        for birth in self.birth_marks(&frame)? {
                            if !birth.carried {
                                ledger.merge(birth.mark)?;
                            }
                        }
                    }
                    for mark in self.replayed_births(frame.id()?).await? {
                        ledger.merge(mark)?;
                    }
                }
            }
            if records.len() < 256 {
                return Ok(ledger);
            }
        }
    }
    pub(super) async fn raise_ledger(
        &self,
        scope: ResourceScope,
        births: &[checkpoint::IdentityMark],
    ) -> Result<(), Error> {
        if births.is_empty() || self.ledger_suspended(scope).await? {
            return Ok(());
        }
        for birth in births {
            self.fold_ledger(scope, birth).await?;
        }
        Ok(())
    }
    pub(super) async fn replace_ledger(
        &self,
        scope: ResourceScope,
        ledger: IdentityLedger,
    ) -> Result<(), Error> {
        let marks = match self.ledger_suspended(scope).await? {
            true => Vec::new(),
            false => ledger.into_marks(),
        };
        let ledger_unchanged = self.ledger_marks(scope).await? == marks;
        if ledger_unchanged {
            return Ok(());
        }
        self.conn
            .execute(
                "DELETE FROM secure_identity_ledger WHERE scope=?",
                [encode(&scope)?],
            )
            .await?;
        for mark in marks {
            self.fold_ledger(scope, &mark).await?;
        }
        Ok(())
    }
    pub(super) async fn reseed_ledger(&self, scope: ResourceScope, id: i64) -> Result<(), Error> {
        if !self.ledger_readable(scope) {
            return self.queue_rebuild(scope).await;
        }
        match self.recomputed_ledger(scope, id).await {
            Err(error) if crypto::waits_for_a_key(&error) => self.queue_rebuild(scope).await,
            ledger => self.replace_ledger(scope, ledger?).await,
        }
    }
    pub(crate) async fn queue_rebuild(&self, scope: ResourceScope) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO secure_rebuild_scopes VALUES(?)",
                [encode(&scope)?],
            )
            .await?;
        self.replace_ledger(scope, IdentityLedger::default()).await
    }
    fn ledger_readable(&self, scope: ResourceScope) -> bool {
        self.opening_keys().any(|key| key.scope == scope)
    }
    pub(super) async fn rebuild_queued(&self, scope: ResourceScope) -> Result<bool, Error> {
        Ok(!collect_rows(
            self.conn
                .query(
                    "SELECT 1 FROM secure_rebuild_scopes WHERE scope=?",
                    [encode(&scope)?],
                )
                .await?,
        )
        .await?
        .is_empty())
    }
    pub(crate) async fn reseed_domain_ledgers(
        &self,
        domain: rocky_core::Scope,
    ) -> Result<(), Error> {
        let (seeded, now) = match self.seeded_ledgers().as_ref() {
            Some(seeded) => (
                seeded.get(&domain).cloned(),
                self.ledger_basis(self.graphs.get(&domain), self.workspace.tip)
                    .ok(),
            ),
            None => (None, None),
        };
        let mut carried = match (&seeded, &now) {
            (Some(seeded), Some(now)) if seeded.same_path(now) => return Ok(()),
            (Some(seeded), Some(now)) => CarriedLedgers::between(seeded, now),
            _ => None,
        };
        if !matches!(self.schema_switch_intent().await, Ok(None)) {
            carried = None;
        }
        for record in rows(&self.conn, "SELECT id,scope FROM secure_scope_state").await? {
            let [SqlValue::Integer(id), SqlValue::Blob(scope)] = record.as_slice() else {
                return Err(Error::Corrupt("identity ledger scope".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            if scope.domain != domain {
                continue;
            }
            if let Some(carried) = carried.as_mut()
                && self
                    .ledger_carries_over(scope, carried)
                    .await
                    .is_ok_and(|same| same)
            {
                if carried.before.tip != self.workspace.tip {
                    self.carry_audit_mark(scope, *id, carried.before.tip)
                        .await?;
                }
                #[cfg(test)]
                Box::pin(self.compare_ledger(scope, *id)).await?;
                continue;
            }
            self.reseed_ledger(scope, *id).await?;
        }
        if now.is_some()
            && let Ok(now) = self.ledger_basis(self.graphs.get(&domain), self.workspace.tip)
            && let Some(seeded) = self.seeded_ledgers().as_mut()
        {
            seeded.insert(domain, now);
        }
        Ok(())
    }
    async fn ledger_carries_over(
        &self,
        scope: ResourceScope,
        carried: &mut CarriedLedgers,
    ) -> Result<bool, Error> {
        if !self.ledger_readable(scope) && !self.rebuild_queued(scope).await? {
            return Ok(false);
        }
        for range in self.author_ranges(scope).await? {
            if !carried.admits_as_before::<A>(&range)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn seeded_ledgers(&self) -> std::sync::MutexGuard<'_, Option<SeededLedgers>> {
        self.seeded_ledgers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub(crate) fn track_seeded_ledgers(
        &self,
        graphs: &BTreeMap<rocky_core::Scope, Arc<rocky_credentials::TipGraph>>,
        tip: TipId,
    ) {
        let seeded = graphs
            .iter()
            .filter_map(|(domain, graph)| {
                let basis = self.ledger_basis(Some(graph), tip).ok()?;
                Some((*domain, basis))
            })
            .collect();
        *self.seeded_ledgers() = Some(seeded);
    }
    pub(crate) fn untrack_seeded_ledgers(&self) {
        *self.seeded_ledgers() = None;
    }
    fn ledger_basis(
        &self,
        graph: Option<&Arc<rocky_credentials::TipGraph>>,
        tip: TipId,
    ) -> Result<LedgerBasis, Error> {
        Ok(LedgerBasis {
            graph: graph
                .ok_or_else(|| denied("domain has no installed tip graph"))?
                .clone(),
            tip,
            sources: self.ledger_sources()?,
        })
    }
    fn ledger_sources(&self) -> Result<u64, Error> {
        let names = self.conn.names();
        let tables: Vec<(String, bool)> = LEDGER_SOURCES
            .iter()
            .map(|(table, updates)| (names.physical(table).unwrap_or(table).to_owned(), *updates))
            .collect();
        let writes = self.conn.connection().watch_writes(tables.clone())?;
        Ok(writes.selected_count(
            tables
                .iter()
                .map(|(table, updates)| (table.as_str(), *updates)),
        ))
    }
    pub(super) async fn repair_ledgers(
        &self,
        marks: &BTreeMap<i64, checkpoint::AuditMark>,
    ) -> Result<BTreeMap<i64, IdentityLedger>, Error> {
        let mut rebuilt = BTreeMap::new();
        for record in rows(&self.conn, "SELECT id,scope FROM secure_scope_state").await? {
            let [SqlValue::Integer(id), SqlValue::Blob(scope)] = record.as_slice() else {
                return Err(Error::Corrupt("identity ledger scope".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            if self.rebuild_queued(scope).await? {
                self.replace_ledger(scope, IdentityLedger::default())
                    .await?;
                continue;
            }
            if !self.ledger_readable(scope) {
                continue;
            }
            let stored = self.ledger_marks(scope).await?;
            let recomputed = self.verified_ledger(scope, *id, &stored, marks).await?;
            let history = recomputed.clone().into_marks();
            if stored != history {
                let message = if covered_by(&stored, &history) {
                    Some("open raised an identity ledger that fell behind its history")
                } else if counts_writes_set_aside(
                    &stored,
                    &history,
                    &self.births_set_aside(*id).await?,
                ) {
                    Some("open lowered an identity ledger that still counted writes set aside")
                } else {
                    None
                };
                if let Some(message) = message {
                    tracing::warn!(
                        scope = id,
                        stored = stored.len(),
                        recomputed = history.len(),
                        "{message}"
                    );
                    self.replace_ledger(scope, recomputed.clone()).await?;
                }
            }
            rebuilt.insert(*id, recomputed);
        }
        Ok(rebuilt)
    }
    pub(super) async fn verify_identity_ledgers(&self) -> Result<(), Error> {
        self.verify_identity_ledgers_from(&BTreeMap::new(), BTreeMap::new())
            .await
            .map(drop)
    }
    pub(super) async fn verify_identity_ledgers_from(
        &self,
        marks: &BTreeMap<i64, checkpoint::AuditMark>,
        mut rebuilt: BTreeMap<i64, IdentityLedger>,
    ) -> Result<BTreeMap<i64, (ResourceScope, checkpoint::Audited)>, Error> {
        let mut audited = BTreeMap::new();
        if !rows(&self.conn, "SELECT 1 FROM secure_identity_own o LEFT JOIN secure_identity_marks p ON p.scope=o.scope AND p.author=o.author WHERE p.author IS NULL OR o.sequence<0 OR o.sequence>p.sequence OR EXISTS(SELECT 1 FROM secure_identity_tables t JOIN secure_identity_partitions b ON b.allocation=t.id WHERE t.scope=o.scope AND b.scope<>o.scope) LIMIT 1").await?.is_empty() {
            return Err(Error::Corrupt("own-birth floor exceeds permanent marks or names a template scope".into()));
        }
        if !rows(&self.conn, "SELECT 1 FROM secure_identity_ledger l LEFT JOIN secure_identity_marks p ON p.scope=l.scope AND p.author=l.author LEFT JOIN secure_identity_own o ON o.scope=l.scope AND o.author=l.author LEFT JOIN secure_scope_state s ON s.scope=l.scope WHERE s.id IS NULL OR p.author IS NULL OR o.author IS NULL OR l.sequence<0 OR l.sequence>o.sequence OR l.sequence>p.sequence OR l.signer<>p.signer LIMIT 1").await?.is_empty() {
            return Err(Error::Corrupt("identity ledger exceeds its permanent marks or scope".into()));
        }
        if !rows(&self.conn, "SELECT 1 FROM secure_identity_summary s LEFT JOIN secure_identity_own o ON o.scope=s.scope AND o.author=s.author WHERE o.author IS NULL OR s.sequence<0 OR s.sequence>o.sequence OR EXISTS(SELECT 1 FROM secure_identity_tables t JOIN secure_identity_partitions b ON b.allocation=t.id WHERE t.scope=s.scope AND b.scope<>s.scope) LIMIT 1").await?.is_empty() {
            return Err(Error::Corrupt("identity summary exceeds permanent marks or names a template scope".into()));
        }
        for record in rows(&self.conn, "SELECT id,scope FROM secure_scope_state").await? {
            let [SqlValue::Integer(id), SqlValue::Blob(scope)] = record.as_slice() else {
                return Err(Error::Corrupt("identity ledger scope".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            let permanent = self.identity_marks(scope).await?;
            let ledger = self.ledger_marks(scope).await?;
            let queued = self.rebuild_queued(scope).await?;
            let recomputed = match (queued, self.ledger_readable(scope)) {
                (false, true) => Some(match rebuilt.remove(id) {
                    Some(rebuilt) => rebuilt,
                    None => self.verified_ledger(scope, *id, &ledger, marks).await?,
                }),
                _ => None,
            };
            let expected = match (queued, &recomputed) {
                (true, _) => Some(Vec::new()),
                (false, Some(recomputed)) => Some(recomputed.clone().into_marks()),
                (false, None) => None,
            };
            if let Some(expected) = expected
                && let Some(author) = differing_author(&ledger, &expected)
            {
                return Err(diverged(
                    scope,
                    author,
                    mark_label(held_mark(&ledger, author)),
                    "recomputed",
                    mark_label(held_mark(&expected, author)),
                ));
            }
            if let Some(mark) = ledger
                .iter()
                .find(|mark| !covered_by(std::slice::from_ref(*mark), &permanent))
            {
                return Err(diverged(
                    scope,
                    mark.author,
                    mark_label(Some(mark)),
                    "permanent",
                    mark_label(held_mark(&permanent, mark.author)),
                ));
            }
            if let Some((author, sequence)) =
                self.summary_marks(scope)
                    .await?
                    .into_iter()
                    .find(|(author, sequence)| {
                        held_mark(&permanent, *author).is_none_or(|held| held.sequence < *sequence)
                    })
            {
                return Err(diverged(
                    scope,
                    author,
                    format!("summary {sequence}"),
                    "permanent",
                    mark_label(held_mark(&permanent, author)),
                ));
            }
            let resumable = match recomputed {
                Some(recomputed) if !self.ledger_waits(scope).await? => Some(recomputed),
                _ => None,
            };
            audited.insert(
                *id,
                (
                    scope,
                    checkpoint::Audited {
                        tail: None,
                        ledger: resumable,
                    },
                ),
            );
        }
        Ok(audited)
    }
    async fn verified_ledger(
        &self,
        scope: ResourceScope,
        id: i64,
        stored: &[checkpoint::IdentityMark],
        marks: &BTreeMap<i64, checkpoint::AuditMark>,
    ) -> Result<IdentityLedger, Error> {
        if let Some(checkpoint::AuditMark {
            position,
            ledger: Some(ledger),
            ..
        }) = marks.get(&id)
        {
            let resumed = self
                .recomputed_ledger_after(scope, id, Some((*position, ledger.clone())))
                .await?;
            if resumed.clone().into_marks() == stored {
                return Ok(resumed);
            }
        }
        self.recomputed_ledger(scope, id).await
    }
    pub(super) async fn ledger_marks(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<checkpoint::IdentityMark>, Error> {
        self.marks_in("secure_identity_ledger", scope).await
    }
    pub(super) async fn summary_marks(
        &self,
        scope: ResourceScope,
    ) -> Result<BTreeMap<WriterId, u64>, Error> {
        self.sequence_marks("secure_identity_summary", scope).await
    }
    pub(super) async fn own_marks(
        &self,
        scope: ResourceScope,
    ) -> Result<BTreeMap<WriterId, u64>, Error> {
        self.sequence_marks("secure_identity_own", scope).await
    }
    async fn sequence_marks(
        &self,
        table: &str,
        scope: ResourceScope,
    ) -> Result<BTreeMap<WriterId, u64>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    format!("SELECT author,sequence FROM {table} WHERE scope=?"),
                    [encode(&scope)?],
                )
                .await?,
        )
        .await?;
        records
            .into_iter()
            .map(|row| match row.as_slice() {
                [SqlValue::Blob(author), SqlValue::Integer(sequence)] => Ok((
                    stored_writer(author)?,
                    u64::try_from(*sequence)
                        .map_err(|_| Error::Corrupt("summary sequence".into()))?,
                )),
                _ => Err(Error::Corrupt("summary mark".into())),
            })
            .collect()
    }
    pub(super) fn birth_marks(&self, frame: &EncryptedFrame) -> Result<Vec<BirthMark>, Error> {
        let payload = self.row_payload(frame)?;
        self.payload_birth_marks(frame, &payload)
    }
    pub(super) fn payload_birth_marks(
        &self,
        frame: &EncryptedFrame,
        payload: &RowPayload,
    ) -> Result<Vec<BirthMark>, Error> {
        let operation = frame.operation_ref()?;
        let mut marks = Vec::new();
        for write in payload.writes() {
            if !self.tables.contains(&write.change.scope.table) {
                continue;
            }
            let mut write = write.clone();
            for fields in [&mut write.change.before, &mut write.change.after]
                .into_iter()
                .flatten()
            {
                fields.retain(|field, _| self.fields.contains(field));
            }
            if write.change.before.is_none()
                && let Some(identity) = self
                    .app
                    .row_identity(&write.change)
                    .map_err(|message| denied(&message))?
            {
                marks.push(BirthMark {
                    carried: payload.carried(&write.change.row).is_some(),
                    mark: checkpoint::IdentityMark {
                        author: identity.writer(),
                        signer: match payload.carried(&write.change.row) {
                            Some(carried) => carried.proof.signer()?,
                            None => operation.header.public_key,
                        },
                        sequence: identity.sequence(),
                    },
                });
            }
        }
        Ok(marks)
    }
    pub(super) async fn covered_identity_marks(
        &self,
        id: i64,
        previous: &[checkpoint::CoveredMark],
        frontier: &BTreeMap<PublicKey, LogPosition>,
    ) -> Result<Option<Vec<checkpoint::CoveredMark>>, Error> {
        let mut marks = IdentityLedger::default();
        for mark in previous {
            marks.merge(mark.mark())?;
        }
        let mut own = IdentityLedger::based(previous)?;
        let mut after = 0i64;
        loop {
            let records = collect_rows(
                self.conn
                    .query(
                        "SELECT a.position,o.header,o.body FROM secure_applied a LEFT JOIN secure_operations o ON o.hash=a.hash WHERE a.scope=? AND a.position>? ORDER BY a.position LIMIT 256",
                        [id, after],
                    )
                    .await?,
            )
            .await?;
            #[cfg(any(test, feature = "qualification"))]
            self.flusher.measurements.work(
                lock::WorkUnit::TransitionIdentityRecord,
                records.len() as u64,
            );
            for record in &records {
                let (position, header, body) = match record.as_slice() {
                    [
                        SqlValue::Integer(position),
                        SqlValue::Blob(header),
                        SqlValue::Blob(body),
                    ] => (*position, header, body),
                    [SqlValue::Integer(_), SqlValue::Null, SqlValue::Null] => return Ok(None),
                    _ => return Err(Error::Corrupt("covered operation".into())),
                };
                after = position;
                let decoded: p2panda_core::Header<Extensions> = decode(header)?;
                if frontier
                    .get(&decoded.public_key)
                    .is_none_or(|log| log.sequence < decoded.seq_num)
                {
                    continue;
                }
                let frame = self.chained_frame(header.clone(), body.clone()).await?;
                let Ok(births) = self.birth_marks(&frame) else {
                    return Ok(None);
                };
                for birth in births {
                    if !birth.carried {
                        own.merge(birth.mark.clone())?;
                    }
                    marks.merge(birth.mark)?;
                }
                for mark in self.replayed_births(frame.id()?).await? {
                    own.merge(mark.clone())?;
                    marks.merge(mark)?;
                }
            }
            if records.len() < 256 {
                break;
            }
        }
        Ok(Some(
            marks
                .into_marks()
                .into_iter()
                .map(|mark| checkpoint::CoveredMark {
                    own: own.get(mark.author).map_or(0, |own| own.sequence),
                    author: mark.author,
                    signer: mark.signer,
                    sequence: mark.sequence,
                })
                .collect(),
        ))
    }
    pub(super) async fn replayed_births(
        &self,
        hash: Hash,
    ) -> Result<Vec<checkpoint::IdentityMark>, Error> {
        match collect_rows(
            self.conn
                .query(
                    "SELECT births FROM secure_replayed WHERE hash=? AND births IS NOT NULL",
                    [hash.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?
        .first()
        .map(Vec::as_slice)
        {
            Some([SqlValue::Blob(births)]) => decode(births),
            Some(_) => Err(Error::Corrupt("replayed births".into())),
            None => Ok(Vec::new()),
        }
    }
    pub(super) async fn check_covered_identities(
        &self,
        rows: &str,
        id: i64,
        marks: &[checkpoint::CoveredMark],
    ) -> Result<(), Error> {
        let mut after = Vec::new();
        loop {
            let records = collect_rows(
                self.conn
                    .query(
                        format!("SELECT row,fields FROM {rows} WHERE scope=? AND row>? ORDER BY row LIMIT 256"),
                        bindings(vec![SqlValue::Integer(id), SqlValue::Blob(after.clone())]),
                    )
                    .await?,
            )
            .await?;
            for record in &records {
                let [SqlValue::Blob(row), SqlValue::Blob(fields)] = record.as_slice() else {
                    return Err(Error::Corrupt("checkpoint row".into()));
                };
                after = row.clone();
                let record = self.decode_record(fields).await?;
                if let Some(identity) = record.identity
                    && !marks.iter().any(|mark| {
                        mark.author == identity.writer()
                            && mark.sequence >= identity.sequence()
                            && (record.moved_from.is_some() || mark.own >= identity.sequence())
                    })
                {
                    return Err(Error::Corrupt(
                        "checkpoint row identity exceeds its covered mark".into(),
                    ));
                }
            }
            if records.len() < 256 {
                return Ok(());
            }
        }
    }
}
fn held_mark(
    marks: &[checkpoint::IdentityMark],
    author: WriterId,
) -> Option<&checkpoint::IdentityMark> {
    marks.iter().find(|mark| mark.author == author)
}
fn covered_by(marks: &[checkpoint::IdentityMark], bound: &[checkpoint::IdentityMark]) -> bool {
    marks.iter().all(|mark| {
        held_mark(bound, mark.author)
            .is_some_and(|held| held.signer == mark.signer && held.sequence >= mark.sequence)
    })
}
fn counts_writes_set_aside(
    stored: &[checkpoint::IdentityMark],
    history: &[checkpoint::IdentityMark],
    set_aside: &[checkpoint::IdentityMark],
) -> bool {
    stored
        .iter()
        .all(|mark| set_aside.contains(mark) || covered_by(std::slice::from_ref(mark), history))
}
fn differing_author(
    stored: &[checkpoint::IdentityMark],
    expected: &[checkpoint::IdentityMark],
) -> Option<WriterId> {
    stored
        .iter()
        .chain(expected)
        .map(|mark| mark.author)
        .filter(|author| held_mark(stored, *author) != held_mark(expected, *author))
        .min()
}
fn diverged(
    scope: ResourceScope,
    author: WriterId,
    stored: String,
    against: &str,
    expected: String,
) -> Error {
    Error::Corrupt(format!(
        "{LEDGER_DIVERGED}: scope {}, author {}: stored {stored}, {against} {expected}",
        rocky_core::scope_label(&scope),
        short_hex(author.as_bytes()),
    ))
}
fn mark_label(mark: Option<&checkpoint::IdentityMark>) -> String {
    mark.map_or_else(
        || "none".into(),
        |mark| format!("{}@{}", mark.sequence, short_hex(mark.signer.as_bytes())),
    )
}
fn short_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
pub(super) fn key_digest(key: &[u8]) -> Vec<u8> {
    key[..key.len().min(16)].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_covered_mark_seeds_only_own_births_and_requires_the_signed_own_field() {
        let (seven, eight) = (
            PrivateKey::from_bytes(&[221; 32]).public_key(),
            PrivateKey::from_bytes(&[222; 32]).public_key(),
        );
        let marks = [
            checkpoint::CoveredMark {
                author: writer(&seven),
                signer: seven,
                sequence: 9,
                own: 3,
            },
            checkpoint::CoveredMark {
                author: writer(&eight),
                signer: eight,
                sequence: 8,
                own: 0,
            },
        ];
        let ledger = IdentityLedger::based(&marks).unwrap();
        assert_eq!(ledger.get(writer(&seven)).unwrap().sequence, 3);
        assert!(ledger.get(writer(&eight)).is_none());
        let mut unsigned_own = serde_json::to_value(&marks[0]).unwrap();
        unsigned_own.as_array_mut().unwrap().pop();
        assert!(serde_json::from_value::<checkpoint::CoveredMark>(unsigned_own).is_err());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn an_identity_author_with_two_signers_fails_closed() {
        let (one, two) = (PrivateKey::new(), PrivateKey::new());
        let author = writer(&one.public_key());
        let mark = |key: &PrivateKey, sequence| checkpoint::IdentityMark {
            author,
            signer: key.public_key(),
            sequence,
        };
        assert!(IdentityLedger::seeded(&[mark(&one, 3), mark(&two, 1)]).is_err());
        let mut ledger = IdentityLedger::seeded(&[mark(&one, 3)]).unwrap();
        assert!(ledger.merge(mark(&two, 9)).is_err());
        ledger.merge(mark(&one, 2)).unwrap();
        assert_eq!(ledger.get(author).unwrap().sequence, 3);
    }
}
