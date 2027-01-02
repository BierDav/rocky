use super::*;
use rocky_core::Scope;

pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS secure_pulled(slot INTEGER PRIMARY KEY AUTOINCREMENT,scope INTEGER NOT NULL,seal BLOB NOT NULL,signed BLOB NOT NULL,sets BLOB NOT NULL,explicit INTEGER NOT NULL CHECK(explicit IN (0,1)),cursor BLOB,patience INTEGER NOT NULL,UNIQUE(scope,seal),UNIQUE(scope,explicit))",
    "CREATE TABLE IF NOT EXISTS secure_pulled_rows(slot INTEGER NOT NULL,row BLOB NOT NULL,fields BLOB NOT NULL,PRIMARY KEY(slot,row))",
    "CREATE TABLE IF NOT EXISTS secure_pulled_stubs(slot INTEGER NOT NULL,hash BLOB NOT NULL,clock INTEGER NOT NULL,PRIMARY KEY(slot,hash)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_pulled_pages(slot INTEGER NOT NULL,after BLOB NOT NULL,next BLOB,signature BLOB NOT NULL,cut BLOB,origin BLOB NOT NULL,statement BLOB,PRIMARY KEY(slot,after)) WITHOUT ROWID",
    WANTED_SEALS,
];
const WANTED_SEALS: &str = "CREATE TABLE IF NOT EXISTS secure_wanted_seals(domain BLOB NOT NULL,seal BLOB NOT NULL,automatic INTEGER NOT NULL CHECK(automatic IN (0,1)),active INTEGER NOT NULL DEFAULT 0 CHECK(active IN (0,1)),PRIMARY KEY(domain,seal))";
const KEPT: [(&str, &str, &str); 3] = [
    (
        "secure_rebootstrap_rows",
        "secure_pulled_rows",
        "row,fields",
    ),
    (
        "secure_rebootstrap_stubs",
        "secure_pulled_stubs",
        "hash,clock",
    ),
    (
        "secure_rebootstrap_pages",
        "secure_pulled_pages",
        "after,next,signature,cut,origin,statement",
    ),
];
fn kept(replayed: bool, saving: bool) -> [(&'static str, &'static str, &'static str); 3] {
    let mut kept = KEPT;
    if replayed {
        kept[0].0 = "secure_replayed_staged";
        if saving {
            kept[0].2 = "row,image";
        }
    }
    kept
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn want_seal(&self, domain: Scope, seal: Commitment) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let graph = inner.graph_for(domain)?;
        graph.seal_by_id(seal).map_err(credential)?;
        if graph.revoked().contains(&seal) {
            return Err(denied("a requested seal was revoked"));
        }
        transaction!(inner, |inner| {
            inner
                .conn
                .execute(
                    "INSERT INTO secure_wanted_seals(domain,seal,automatic) VALUES(?,?,0) ON CONFLICT(domain,seal) DO UPDATE SET automatic=0",
                    [encode(&domain)?, seal.to_vec()],
                )
                .await?;
            Ok(())
        })?;
        flush_guard(inner, &self.inner).await.map(|_| ())
    }
    pub async fn wanted_seals(&self, domain: Scope) -> Result<Vec<Commitment>, Error> {
        Ok(self
            .wanted_seals_of_every_domain()
            .await?
            .into_iter()
            .filter(|(wanted, _)| *wanted == domain)
            .map(|(_, seal)| seal)
            .collect())
    }
    pub async fn wanted_seals_of_every_domain(&self) -> Result<Vec<(Scope, Commitment)>, Error> {
        Ok(self
            .scheduled_seals()
            .await?
            .into_iter()
            .map(|(domain, seal, _)| (domain, seal))
            .collect())
    }
    pub(crate) async fn scheduled_seals(&self) -> Result<Vec<(Scope, Commitment, bool)>, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        loop {
            let wanted = inner.wanted_seals().await?;
            let mut retired = Vec::new();
            for wish in &wanted {
                let (domain, seal, explicit) = wish;
                if inner
                    .graph_for(*domain)
                    .map_or(true, |graph| graph.revoked().contains(seal))
                    || (!*explicit && inner.bookmark_pull_obsolete(*domain, *seal).await?)
                    || inner.held_seal(*domain, *seal).await?.is_some()
                {
                    retired.push(*wish);
                }
            }
            if retired.is_empty() {
                return Ok(wanted);
            }
            transaction!(inner, |inner| {
                for (domain, seal, explicit) in &retired {
                    inner.forget_wanted_seal(*domain, *seal).await?;
                    if !explicit && !inner.seal_rebootstraps(*domain).await?.is_empty() {
                        inner.want_followed_seal(*domain, *seal).await?;
                    }
                }
                Ok(())
            })?;
            inner = flush_guard(inner, &self.inner).await?;
        }
    }
    pub async fn seal_pull_scopes(
        &self,
        domain: Scope,
        seal: Commitment,
    ) -> Result<Vec<ResourceScope>, Error> {
        let inner = self.inner.lock(Class::Background).await;
        if inner.queued_explicit(domain, seal).await? {
            return Ok(Vec::new());
        }
        Ok(inner
            .missing_pull_scopes(domain, seal)
            .await?
            .into_iter()
            .map(|(scope, _)| scope)
            .collect())
    }
    pub(crate) async fn scheduled_pull_scopes(
        &self,
        domain: Scope,
        seal: Commitment,
    ) -> Result<Vec<(ResourceScope, bool)>, Error> {
        let inner = self.inner.lock(Class::Background).await;
        let prior = if inner.queued_explicit(domain, seal).await? {
            inner.active_explicit(domain).await?
        } else {
            None
        };
        let mut available = Vec::new();
        let mut occupied = Vec::new();
        for (scope, id) in inner.missing_pull_scopes(domain, seal).await? {
            if let Some(prior) = prior
                && inner.has_pulled(id, prior).await?
            {
                occupied.push(scope);
            } else {
                available.push((scope, false));
            }
        }
        let wait_for_progress = !available.is_empty();
        available.extend(occupied.into_iter().map(|scope| (scope, wait_for_progress)));
        Ok(available)
    }
    pub async fn begin_seal_pull(&self, signed: SignedCheckpoint) -> Result<(), Error> {
        self.prepare_seal_pull(signed, DownloadStart::Restart).await
    }
    pub(crate) async fn prepare_seal_pull(
        &self,
        signed: SignedCheckpoint,
        start: DownloadStart,
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        signed.verify_authority(&inner, now()?)?;
        let statement = &signed.statement;
        let scope = statement.scope;
        let seal = statement
            .seal
            .ok_or_else(|| denied("a pulled checkpoint sits at a seal"))?;
        inner
            .graph_for(scope.domain)?
            .seal_by_id(seal)
            .map_err(credential)?;
        let generation = inner.generation_of(inner.manifest_of_tip(statement.tip)?, true)?;
        if statement.schema != generation.schema
            || signed.signer() == inner.config.node.public_key()
            || (!statement.no_frames() && Some(inner.scope_key(scope)?.0) != statement.key_epoch())
        {
            return Err(denied(
                "checkpoint definition/generation/key epoch mismatch",
            ));
        }
        if statement.no_frames() {
            inner.check_no_frames(&signed).await?;
        }
        transaction!(inner, |inner| {
            let id = inner.scope_id(scope).await?;
            inner.start_download(id, &signed, true, start).await?;
            if inner.queued_explicit(scope.domain, seal).await? {
                inner.conn.execute("UPDATE secure_wanted_seals SET active=(seal=?2) WHERE domain=?1 AND automatic=0 AND (active=1 OR seal=?2)",[encode(&scope.domain)?,seal.to_vec()]).await?;
            }
            Ok(())
        })?;
        Ok(())
    }
    pub async fn finish_seal_pull(&self, scope: ResourceScope) -> Result<Commitment, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let id = inner
            .find_scope_id(scope)
            .await?
            .ok_or_else(|| denied("no seal pull in progress"))?;
        let staging = inner
            .staging(id)
            .await?
            .filter(|staging| !staging.direct)
            .ok_or_else(|| denied("no seal pull in progress"))?;
        let statement = staging.signed.statement.clone();
        let seal = statement
            .seal
            .ok_or_else(|| denied("no seal pull in progress"))?;
        if !staging.complete {
            return Err(denied("checkpoint rows are incomplete"));
        }
        let matches = inner.rebootstrap_moves(id).await? == statement.moves
            && staging.sets.rows_summary() == statement.rows
            && staging.sets.tombstones == statement.tombstones
            && staging.sets.creations_summary() == statement.creations;
        let refused = match matches {
            true => match inner.verify_pulled_statement(&staging.signed).await {
                Ok(()) => None,
                Err(error) if refusal(&error) => Some(error),
                Err(error) => return Err(error),
            },
            false => None,
        };
        let verified = matches && refused.is_none();
        transaction!(inner, |inner| {
            if verified {
                inner.keep_pull(id, &staging, None).await?;
            }
            inner.clear_staging(id).await
        })?;
        drop(flush_guard(inner, &self.inner).await?);
        if let Some(error) = refused {
            return Err(error);
        }
        if !verified {
            return Err(Error::Corrupt(
                "checkpoint rows differ from the signed checkpoint".into(),
            ));
        }
        Ok(seal)
    }
}

impl<A: RowApplication> Inner<A> {
    async fn wanted_seals(&self) -> Result<Vec<(Scope, Commitment, bool)>, Error> {
        let mut wanted = Vec::new();
        for record in rows(
            &self.conn,
            "SELECT domain,seal,automatic FROM secure_wanted_seals ORDER BY active DESC,rowid",
        )
        .await?
        {
            let [
                SqlValue::Blob(domain),
                SqlValue::Blob(seal),
                SqlValue::Integer(automatic),
            ] = record.as_slice()
            else {
                return Err(Error::Corrupt("wanted seal".into()));
            };
            wanted.push((decode::<Scope>(domain)?, row_of(seal)?, *automatic == 0));
        }
        Ok(wanted)
    }
    async fn bookmark_pull_obsolete(&self, domain: Scope, seal: Commitment) -> Result<bool, Error> {
        let withdrawn = !self
            .graph_for(domain)?
            .holds_seal(seal)
            .map_err(credential)?;
        if withdrawn || !self.on_followed_line(domain, seal)? {
            return Ok(true);
        }
        Ok(self.finalized_through(domain, seal).await?
            && self.seal_rebootstraps(domain).await?.is_empty())
    }
    async fn missing_pull_scopes(
        &self,
        domain: Scope,
        seal: Commitment,
    ) -> Result<Vec<(ResourceScope, i64)>, Error> {
        let mut scopes = Vec::new();
        for (scope, id) in self.domain_scopes(domain).await? {
            if !self.waits_for_direct_import(scope)
                && self.base_seal(id).await? != Some(seal)
                && !self.has_pulled(id, seal).await?
            {
                scopes.push((scope, id));
            }
        }
        Ok(scopes)
    }
    pub(super) async fn active_explicit(&self, domain: Scope) -> Result<Option<Commitment>, Error> {
        let mut rows = self.conn.query("SELECT seal FROM secure_wanted_seals WHERE domain=? AND automatic=0 ORDER BY active DESC,rowid LIMIT 1",[encode(&domain)?]).await?;
        rows.next()
            .await?
            .map(|row| row_of(&row.get::<Vec<u8>>(0)?))
            .transpose()
    }
    async fn queued_explicit(&self, domain: Scope, seal: Commitment) -> Result<bool, Error> {
        let mut rows = self.conn.query("SELECT 1 FROM secure_wanted_seals WHERE domain=?1 AND seal=?2 AND automatic=0 AND rowid<>(SELECT rowid FROM secure_wanted_seals WHERE domain=?1 AND automatic=0 ORDER BY active DESC,rowid LIMIT 1)",[encode(&domain)?,seal.to_vec()]).await?;
        Ok(rows.next().await?.is_some())
    }
    pub(super) async fn keep_pull(
        &self,
        id: i64,
        staging: &transfer::Staging,
        cursor: Option<Commitment>,
    ) -> Result<(), Error> {
        let statement = &staging.signed.statement;
        let scope = statement.scope;
        let seal = statement
            .seal
            .ok_or_else(|| denied("a pulled checkpoint sits at a seal"))?;
        let active = self.active_explicit(scope.domain).await?;
        let explicit = Some(seal) == active;
        let stored = collect_rows(
            self.conn
                .query(
                    "SELECT slot,seal,explicit FROM secure_pulled WHERE scope=?",
                    [id],
                )
                .await?,
        )
        .await?;
        let mut slots = Vec::new();
        for entry in stored {
            let [
                SqlValue::Integer(slot),
                SqlValue::Blob(old),
                SqlValue::Integer(requested),
            ] = entry.as_slice()
            else {
                return Err(Error::Corrupt("pulled checkpoint slot".into()));
            };
            slots.push((*slot, row_of(old)?, *requested != 0));
        }
        let promote = slots
            .iter()
            .any(|(_, old, requested)| !requested && Some(*old) == active);
        for (slot, old, requested) in slots {
            if old == seal || (Some(old) != active && (requested == explicit || promote)) {
                self.drop_pulled(slot).await?;
            }
        }
        if promote && !explicit {
            self.conn
                .execute("UPDATE secure_pulled SET explicit=1 WHERE scope=?", [id])
                .await?;
        }
        let mut rows = self.conn.query(
            "INSERT INTO secure_pulled(scope,seal,signed,sets,explicit,cursor,patience) VALUES(?,?,?,?,?,?,?) RETURNING slot",
            bindings(vec![SqlValue::Integer(id),SqlValue::Blob(seal.to_vec()),SqlValue::Blob(staging.signed.to_bytes()?),SqlValue::Blob(staging.sets.to_bytes()),SqlValue::Integer(i64::from(explicit)),cursor.map_or(SqlValue::Null,|row|SqlValue::Blob(row.to_vec())),SqlValue::Integer(staging.patience)])
        ).await?;
        let slot = rows
            .next()
            .await?
            .ok_or_else(|| Error::Corrupt("pulled checkpoint slot".into()))?
            .get::<i64>(0)?;
        drop(rows);
        for (staged, kept, fields) in kept(self.replayed_scope(scope), true) {
            self.conn
                .execute(
                    format!("INSERT INTO {kept} SELECT ?,{fields} FROM {staged} WHERE scope=?"),
                    [slot, id],
                )
                .await?;
        }
        Ok(())
    }
    pub(super) async fn separate_pulls(
        &self,
        current: &CheckpointStatement,
        next: &CheckpointStatement,
    ) -> Result<bool, Error> {
        let (Some(first), Some(second)) = (current.seal, next.seal) else {
            return Ok(false);
        };
        if first == second {
            return Ok(false);
        }
        let mut requests = self.conn.query("SELECT COUNT(*) FROM secure_wanted_seals WHERE domain=? AND automatic=0 AND seal IN (?,?)",[encode(&current.scope.domain)?,first.to_vec(),second.to_vec()]).await?;
        let count = requests
            .next()
            .await?
            .ok_or_else(|| Error::Corrupt("request count".into()))?
            .get::<i64>(0)?;
        Ok(count == 1)
    }
    pub(super) async fn resume_pull(
        &self,
        id: i64,
        signed: &SignedCheckpoint,
    ) -> Result<bool, Error> {
        let Some(seal) = signed.statement.seal else {
            return Ok(false);
        };
        let mut rows = self
            .conn
            .query(
                "SELECT slot FROM secure_pulled WHERE scope=? AND seal=? AND cursor IS NOT NULL",
                bindings(vec![SqlValue::Integer(id), SqlValue::Blob(seal.to_vec())]),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(false);
        };
        let slot = row.get::<i64>(0)?;
        drop(rows);
        let Some(known) = self.pulled_record(slot).await? else {
            return Ok(false);
        };
        if !signed.statement.same_content(&known.signed.statement) {
            return Ok(false);
        }
        self.restore_pull(id, slot, signed).await?;
        self.drop_pulled(slot).await?;
        Ok(true)
    }
    async fn restore_pull(
        &self,
        id: i64,
        slot: i64,
        signed: &SignedCheckpoint,
    ) -> Result<(), Error> {
        for (staged, kept, fields) in kept(self.replayed_scope(signed.statement.scope), false) {
            self.conn
                .execute(
                    format!("INSERT INTO {staged} SELECT ?,{fields} FROM {kept} WHERE slot=?"),
                    [id, slot],
                )
                .await?;
        }
        self.conn.execute("INSERT INTO secure_rebootstrap(scope,signed,cursor,complete,sets,direct,patience) SELECT scope,?,cursor,cursor IS NULL,sets,0,patience FROM secure_pulled WHERE slot=?",bindings(vec![SqlValue::Blob(signed.to_bytes()?),SqlValue::Integer(slot)])).await?;
        Ok(())
    }
    async fn preferred_pull(&self, domain: Scope, id: i64) -> Result<Option<i64>, Error> {
        let mut best = None;
        let mut pulls = self
            .conn
            .query(
                "SELECT slot,seal FROM secure_pulled WHERE scope=? AND cursor IS NULL",
                [id],
            )
            .await?;
        while let Some(row) = pulls.next().await? {
            let seal = row_of(&row.get::<Vec<u8>>(1)?)?;
            best = best.max(Some((self.path_index(domain, seal)?, row.get::<i64>(0)?)));
        }
        Ok(best.map(|(_, slot)| slot))
    }
    pub(in crate::replica) async fn want_bookmark_seal(
        &self,
        domain: Scope,
        seal: Commitment,
    ) -> Result<(), Error> {
        let domain = encode(&domain)?;
        self.conn
            .execute(
                "DELETE FROM secure_wanted_seals WHERE domain=? AND automatic=1 AND seal<>?",
                [domain.clone(), seal.to_vec()],
            )
            .await?;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO secure_wanted_seals(domain,seal,automatic) VALUES(?,?,1)",
                [domain, seal.to_vec()],
            )
            .await?;
        Ok(())
    }
    async fn forget_wanted_seal(&self, domain: Scope, seal: Commitment) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM secure_wanted_seals WHERE domain=? AND seal=?",
                [encode(&domain)?, seal.to_vec()],
            )
            .await?;
        Ok(())
    }
    async fn want_followed_seal(&self, domain: Scope, behind: Commitment) -> Result<(), Error> {
        let followed = self
            .workspace
            .followed
            .as_ref()
            .is_some_and(|(followed, _)| *followed == domain);
        if followed
            && let Some(current) = crate::replica::held_seals::bookmark_seal(
                self.graph_for(domain)?,
                self.workspace.tip,
            )?
            && current != behind
        {
            self.want_bookmark_seal(domain, current).await?;
        }
        Ok(())
    }
    pub(in crate::replica) async fn drop_pulled(&self, slot: i64) -> Result<(), Error> {
        for table in std::iter::once("secure_pulled").chain(KEPT.iter().map(|(_, kept, _)| *kept)) {
            self.conn
                .execute(format!("DELETE FROM {table} WHERE slot=?"), [slot])
                .await?;
        }
        Ok(())
    }
    pub(in crate::replica) async fn pulled_record(
        &self,
        slot: i64,
    ) -> Result<Option<PulledRecord>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT s.scope,p.seal,p.signed,p.sets FROM secure_pulled p LEFT JOIN secure_scope_state s ON s.id=p.scope WHERE p.slot=?",
                    [slot],
                )
                .await?,
        )
        .await?;
        let Some(record) = records.first() else {
            return Ok(None);
        };
        let corrupt = |reason: &str| Error::Corrupt(format!("pulled checkpoint {reason}"));
        let [
            SqlValue::Blob(scope),
            SqlValue::Blob(seal),
            SqlValue::Blob(signed),
            SqlValue::Blob(sets),
        ] = record.as_slice()
        else {
            return Err(corrupt("record"));
        };
        let scope: ResourceScope = decode(scope).map_err(|_| corrupt("scope"))?;
        let signed = SignedCheckpoint::from_bytes(signed).map_err(|_| corrupt("statement"))?;
        let sets = Sets::from_bytes(sets).map_err(|_| corrupt("sets"))?;
        let seal = row_of(seal).map_err(|_| corrupt("seal"))?;
        if signed.statement.scope != scope {
            return Err(corrupt("names another scope"));
        }
        if signed.statement.seal != Some(seal) {
            return Err(corrupt("names another seal"));
        }
        signed
            .verify_signature()
            .map_err(|_| corrupt("is not canonical or signed"))?;
        if signed.statement.no_frames()
            && (sets.to_bytes() != Sets::new().to_bytes()
                || !collect_rows(self.conn.query("SELECT 1 FROM secure_pulled_rows WHERE slot=?1 UNION ALL SELECT 1 FROM secure_pulled_pages WHERE slot=?1 UNION ALL SELECT 1 FROM secure_pulled_stubs WHERE slot=?1 LIMIT 1",[slot]).await?).await?.is_empty())
        {
            return Err(corrupt("is not stored as complete empty state"));
        }
        Ok(Some(PulledRecord { signed, sets }))
    }
    pub(super) async fn verify_pulled_statement(
        &self,
        signed: &SignedCheckpoint,
    ) -> Result<(), Error> {
        self.verify_pulled_statement_at(signed, now()?).await
    }
    async fn verify_pulled_statement_at(
        &self,
        signed: &SignedCheckpoint,
        time: u64,
    ) -> Result<(), Error> {
        self.verify_import_statement_at(signed, time).await?;
        let statement = &signed.statement;
        let sealed = statement
            .seal
            .ok_or_else(|| denied("a pulled checkpoint sits at a seal"))?;
        let graph = self.graph_for(statement.scope.domain)?;
        if graph.revoked().contains(&sealed) {
            return Err(denied("a pulled checkpoint's seal was revoked"));
        }
        let seal = graph.seal_by_id(sealed).map_err(credential)?;
        if seal.statement.scope != statement.scope.domain || seal.statement.tip != statement.tip {
            return Err(denied("a pulled checkpoint names its seal's tip"));
        }
        Ok(())
    }
    pub(in crate::replica) async fn has_pulled(
        &self,
        id: i64,
        seal: Commitment,
    ) -> Result<bool, Error> {
        let mut pulls = self
            .conn
            .query(
                "SELECT slot FROM secure_pulled WHERE scope=? AND seal=? AND cursor IS NULL",
                bindings(vec![SqlValue::Integer(id), SqlValue::Blob(seal.to_vec())]),
            )
            .await?;
        let Some(row) = pulls.next().await? else {
            return Ok(false);
        };
        let Some(pulled) = self.pulled_record(row.get::<i64>(0)?).await? else {
            return Ok(false);
        };
        match self.verify_pulled_statement(&pulled.signed).await {
            Ok(()) => Ok(true),
            Err(error) if refusal(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }
    pub(in crate::replica) async fn stale_pulled(&self, slot: i64, id: i64) -> Result<bool, Error> {
        let Some(pulled) = self.pulled_record(slot).await? else {
            return Ok(false);
        };
        match self.verify_pulled_statement(&pulled.signed).await {
            Ok(()) => Ok(self.base_seal(id).await? == pulled.signed.statement.seal),
            Err(error) if refusal(&error) => Ok(true),
            Err(error) => Err(error),
        }
    }
    pub(in crate::replica) async fn revalidate_pulled(&self) -> Result<(), Error> {
        for record in rows(&self.conn, "SELECT slot FROM secure_pulled").await? {
            let [SqlValue::Integer(id)] = record.as_slice() else {
                return Err(Error::Corrupt("pulled checkpoint".into()));
            };
            let Some(pulled) = self.pulled_record(*id).await? else {
                continue;
            };
            match self.verify_pulled_statement(&pulled.signed).await {
                Ok(()) => {}
                Err(error) if refusal(&error) => self.drop_pulled(*id).await?,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    pub(in crate::replica) async fn install_pulled(
        &mut self,
        scope: ResourceScope,
        id: i64,
    ) -> Result<PulledInstall, Error> {
        self.install_pulled_at(scope, id, None, now()?).await
    }
    pub(in crate::replica) async fn install_pulled_at(
        &mut self,
        scope: ResourceScope,
        id: i64,
        minimum: Option<Commitment>,
        time: u64,
    ) -> Result<PulledInstall, Error> {
        let Some(slot) = self.preferred_pull(scope.domain, id).await? else {
            return Ok(PulledInstall::Deferred);
        };
        let PulledRecord { signed, sets } = self
            .pulled_record(slot)
            .await?
            .ok_or_else(|| denied("no state was pulled for this scope"))?;
        match self.verify_pulled_statement_at(&signed, time).await {
            Ok(()) => {}
            Err(error) if refusal(&error) => {
                self.drop_pulled(slot).await?;
                return Ok(PulledInstall::Refused);
            }
            Err(error) => return Err(error),
        }
        if !self.sealed_on_path(&signed.statement)? {
            return Ok(PulledInstall::Deferred);
        }
        match self.check_frontier(id, &signed).await {
            Ok(()) => {}
            Err(error) if refusal(&error) => {
                self.drop_pulled(slot).await?;
                if let Some(seal) = signed.statement.seal {
                    self.forget_wanted_seal(scope.domain, seal).await?;
                    self.want_followed_seal(scope.domain, seal).await?;
                }
                return Ok(PulledInstall::Refused);
            }
            Err(error) => return Err(error),
        }
        if let Some(minimum) = minimum
            && !self.reaches_alignment(&signed, minimum)?
        {
            return Ok(PulledInstall::Deferred);
        }
        if self.waits_for_direct_import(scope) {
            return Ok(PulledInstall::Deferred);
        }
        let holds = self.holds_anything(scope, id).await?;
        match self.install_gate_at(&signed, holds, false, time).await? {
            crate::replica::compaction::InstallGate::Allowed => {}
            crate::replica::compaction::InstallGate::HeldBack
            | crate::replica::compaction::InstallGate::LastCopy => {
                return Ok(PulledInstall::Deferred);
            }
            crate::replica::compaction::InstallGate::NoLongerRepairs => {
                if self
                    .active_explicit(scope.domain)
                    .await?
                    .is_some_and(|active| Some(active) == signed.statement.seal)
                {
                    return Ok(PulledInstall::Deferred);
                }
                self.drop_pulled(slot).await?;
                return Ok(PulledInstall::Refused);
            }
        }
        let point = self.savepoint("install_pulled").await?;
        if let Some(staging) = self.staging(id).await?
            && staging.cursor.is_some()
            && !staging.complete
            && self
                .separate_pulls(&staging.signed.statement, &signed.statement)
                .await?
        {
            self.keep_pull(id, &staging, staging.cursor).await?;
        }
        self.clear_staging(id).await?;
        self.restore_pull(id, slot, &signed).await?;
        let installed = match self
            .switch_to_staged(scope, id, &signed, &sets, false, time)
            .await
        {
            Err(Error::Application(cause)) if cause.is::<crate::network::LastCopyKept>() => {
                self.rollback_to(&point).await?;
                self.conn.execute("RELEASE install_pulled", ()).await?;
                return Ok(PulledInstall::Deferred);
            }
            installed => installed?,
        };
        self.conn.execute("RELEASE install_pulled", ()).await?;
        self.drop_pulled(slot).await?;
        if installed.is_none() {
            return Ok(PulledInstall::Refused);
        }
        self.verified_at.remove(&id);
        self.installed_unlisted(scope, signed.id()?);
        Ok(PulledInstall::Installed)
    }
}

pub(in crate::replica) struct PulledRecord {
    signed: SignedCheckpoint,
    sets: Sets,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::replica) enum PulledInstall {
    Installed,
    Refused,
    Deferred,
}
fn refusal(error: &Error) -> bool {
    crate::replica::identity::receipts::semantic_refusal(error)
}
