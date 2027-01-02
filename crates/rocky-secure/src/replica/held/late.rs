use super::*;
use crate::replica::incoming::Outcome;
use rocky_credentials::SealAction;

const REFRESH_RECORDS: usize = 64;

#[cfg(test)]
thread_local! {
    pub(crate) static STEPS_OF_THE_CHECK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeldFrom {
    Arrival,
    LeftLine,
}

enum PendingWrite {
    Stands,
    Waits,
    Ahead,
    Refused,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::replica) struct RefreshGeneration {
    by_branches: Commitment,
    by_every_seal: Commitment,
}

pub(in crate::replica) struct Refreshed {
    generation: RefreshGeneration,
    left_waiting: bool,
}
impl Refreshed {
    fn covers(&self, current: RefreshGeneration) -> bool {
        match self.left_waiting {
            true => self.generation == current,
            false => self.generation.by_branches == current.by_branches,
        }
    }
}

#[derive(Clone, Default)]
struct Refresh {
    generation: Option<RefreshGeneration>,
    signer: Vec<u8>,
    sequence: i64,
    discover: bool,
    ahead: bool,
    left_waiting: bool,
    records: std::collections::VecDeque<Vec<SqlValue>>,
    version: Option<u64>,
}
const TOKEN_RECORDS: usize = 64;
const PAGE_RECORDS: usize = 32;
pub(in crate::replica) const NEXT_KEPT_WRITES: &str = "SELECT scope,author,sequence,header,hash FROM secure_operations INDEXED BY secure_operations_scope WHERE status IN ('applied','pending') AND (scope,author,sequence)>(?,?,?) ORDER BY scope,author,sequence LIMIT ?";

fn token_array_header(count: u64) -> Vec<u8> {
    match count {
        0..=23 => vec![0x80 | count as u8],
        24..=0xff => vec![0x98, count as u8],
        0x100..=0xffff => [vec![0x99], (count as u16).to_be_bytes().to_vec()].concat(),
        0x1_0000..=0xffff_ffff => [vec![0x9a], (count as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![0x9b], count.to_be_bytes().to_vec()].concat(),
    }
}

struct TokenSource {
    writes: Arc<crate::sqlite::Writes>,
    tables: [String; 2],
    versions: [u64; 2],
    authority: u64,
    tip: TipId,
}
impl TokenSource {
    fn check<A: RowApplication>(&self, inner: &Inner<A>) -> Result<(), Error> {
        if self.authority != inner.authority
            || self.tip != inner.workspace.tip
            || self
                .tables
                .iter()
                .zip(self.versions)
                .any(|(table, version)| self.writes.table_count(table) != version)
        {
            return Err(Error::RetryExhausted);
        }
        Ok(())
    }
}
impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) async fn reconcile_domain(
        &self,
        domain: rocky_core::Scope,
    ) -> Result<(), Error> {
        let graph = self.graph_for(domain)?;
        let mut returning = Vec::new();
        let mut paths = None;
        let mut candidates = self
            .conn
            .query(
                "SELECT hash,header FROM secure_operations WHERE status='held'",
                (),
            )
            .await?;
        while let Some(row) = candidates.next().await? {
            let header: Header<Extensions> = decode(&row.get::<Vec<u8>>(1)?)?;
            let e = &header.extensions;
            if e.scope.domain != domain {
                continue;
            }
            let paths = match &mut paths {
                Some(paths) => paths,
                None => paths.insert(tips::SealPaths::indexed::<A>(graph, self.workspace.tip)?),
            };
            let author = e
                .author(&header.public_key)
                .ok_or_else(|| denied("node author missing"))?;
            if paths.admits::<A>(graph, e.tip, author, e.author_sequence)? {
                returning.push(row.get::<Vec<u8>>(0)?);
            }
        }
        drop(candidates);
        for hash in returning {
            self.conn
                .execute(
                    "UPDATE secure_operations SET status='pending' WHERE hash=? AND status='held'",
                    [hash],
                )
                .await?;
        }
        self.reseed_domain_ledgers(domain).await
    }

    pub(in crate::replica) fn authorize_held_reader(
        &self,
        peer: PublicKey,
        chain: &CredentialChain,
        scope: ResourceScope,
    ) -> Result<(), Error> {
        let grants = self.verify_chain_scopes(chain, peer, now()?, &[scope])?;
        if !self.can_read_key(scope, &grants) {
            return Err(denied("held changes require whole-scope read authority"));
        }
        Ok(())
    }
    async fn stored_member(
        &self,
        frame: &EncryptedFrame,
        payload: &RowPayload,
        time: u64,
        from: HeldFrom,
    ) -> Result<Stored, Error> {
        let operation = frame.operation_ref()?;
        let mut stored = Stored {
            time: operation.header.timestamp,
            rows: Vec::new(),
            intents: Vec::new(),
        };
        let scope = operation.header.extensions.scope;
        let judged = match from {
            HeldFrom::Arrival => {
                let local = self.local_grants(time)?;
                let grants = self.admitted_frame_authority(frame)?;
                if !self.can_read_key(scope, &local) || !self.holds(scope).await? {
                    return Err(denied("held change requires a readable held scope"));
                }
                Some((grants, self.authenticated_partition(scope)?))
            }
            HeldFrom::LeftLine => None,
        };
        if payload.is_record() {
            return Ok(stored);
        }
        let names = self.item_names().await?;
        if let Some(intent) = payload.intent() {
            stored.intents.push(StoredIntent {
                intent: HeldIntent {
                    scope,
                    table: item_name(&scope.table, &names),
                    statements: intent.statements.clone(),
                },
                operation: operation.hash,
            });
            return Ok(stored);
        }
        let writes = payload.writes();
        if writes.is_empty() || writes.len() > ROWS_PER_FRAME {
            return Err(denied("held row change quota"));
        }
        let source = self
            .graph_for(scope.domain)?
            .schema_any(operation.header.extensions.tip)
            .map_err(credential)?;
        let definition = self
            .definition_at(&source)
            .ok_or_else(|| Error::Incompatible("held source tip schema is not installed".into()))?;
        let source_fields: BTreeSet<_> = definition.fields.iter().map(|field| field.id).collect();
        if definition.publisher != *self.config.publisher.as_bytes()
            || definition.app != scope.domain.app
            || !definition
                .domains
                .iter()
                .any(|domain| domain.domain == scope.domain.domain)
            || !definition
                .entities
                .iter()
                .any(|table| table.id == scope.table)
            || writes.iter().any(|write| {
                write
                    .change
                    .before
                    .iter()
                    .chain(&write.change.after)
                    .any(|image| image.keys().any(|field| !source_fields.contains(field)))
            })
        {
            return Err(denied(
                "held frame fields are outside its source tip schema",
            ));
        }
        let owned;
        let application: &dyn RowApplication = if source == self.manifest {
            self.app.as_ref()
        } else {
            owned = self
                .app
                .source_application(definition)
                .map_err(Error::Incompatible)?;
            if owned.manifest().hash() != source {
                return Err(Error::Incompatible(
                    "held source validator has a different manifest".into(),
                ));
            }
            owned.as_ref()
        };
        let source_permissions = if source == self.manifest {
            BTreeSet::new()
        } else {
            application.permission_fields()
        };
        for write in writes {
            if !write.valid()
                || write.change.scope != scope
                || write.published_fields().iter().any(|field| {
                    self.permission_fields.contains(field) || source_permissions.contains(field)
                })
            {
                return Err(denied("held row/field transition denied"));
            }
            if let Some((grants, partition)) = &judged
                && (!write.permitted_by(grants)
                    || application
                        .row_partition(&write.change)
                        .map_err(|error| denied(&error))?
                        .as_ref()
                        != *partition)
            {
                return Err(denied("held row/field transition denied"));
            }
            application
                .validate_write(write)
                .map_err(|error| denied(&error))?;
            let row = match application
                .row_identity(&write.change)
                .map_err(|error| denied(&error))?
            {
                Some(id) => super::identity::incarnation(id),
                None => write.change.row,
            };
            stored
                .rows
                .push(stored_row(write, row, &names, Some(operation.hash)));
        }
        Ok(stored)
    }
    async fn hold_member(
        &self,
        frame: &EncryptedFrame,
        time: u64,
        from: HeldFrom,
        reseeds: &mut BTreeMap<ResourceScope, i64>,
    ) -> Result<(), Error> {
        let operation = frame.operation_ref()?;
        let payload = self.row_payload(frame)?;
        let id = match payload.membership() {
            Some(membership) => {
                self.check_held_membership(frame, membership)?;
                membership.transaction
            }
            None => *operation.hash.as_bytes(),
        };
        #[cfg(any(test, feature = "qualification"))]
        {
            self.flusher
                .measurements
                .work(crate::replica::lock::WorkUnit::HeldMemberFrame, 1);
            self.flusher.measurements.work(
                crate::replica::lock::WorkUnit::HeldMemberRow,
                payload.writes().len() as u64,
            );
        }
        let mut stored = self.stored_member(frame, &payload, time, from).await?;
        let written_rows = stored.rows.len();
        let hash = operation.hash.as_bytes().to_vec();
        let state = collect_rows(self.conn.query(
            "SELECT EXISTS(SELECT 1 FROM secure_migration_frames WHERE hash=?1),EXISTS(SELECT 1 FROM secure_held_resolved WHERE id=?2),EXISTS(SELECT 1 FROM secure_held_frames WHERE hash=?1 AND id=?2)",
            [hash, id.to_vec()],
        ).await?).await?;
        let Some(
            [
                SqlValue::Integer(migration),
                SqlValue::Integer(resolved),
                SqlValue::Integer(known),
            ],
        ) = state.first().map(Vec::as_slice)
        else {
            return Err(Error::Corrupt("held member state".into()));
        };
        let dropped = *resolved != 0 && *known != 0;
        if !dropped && *migration == 0 && !stored.is_empty() {
            if let Some(earlier) = self.stored_held(id).await? {
                stored.add_what_only_the_earlier_one_has(earlier);
            } else if *resolved != 0 {
                self.restore_dropped_members(id, &mut stored, time).await?;
            }
            stored.rows.sort_unstable_by_key(StoredRow::write);
            stored.intents.sort_unstable_by_key(|of| of.intent.scope);
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO secure_held VALUES(?,?)",
                    [id.to_vec(), encode(&stored)?],
                )
                .await?;
        }
        if let Some(record) = payload.verdicts() {
            self.keep_verdicts(frame, record).await?;
        }
        if *migration == 0 {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_held_frames VALUES(?,?,?,?,?)",
                    bindings(vec![
                        SqlValue::Blob(operation.hash.as_bytes().to_vec()),
                        SqlValue::Blob(id.to_vec()),
                        SqlValue::Blob(encode(&operation.header.extensions.scope)?),
                        SqlValue::Blob(encode(frame)?),
                        SqlValue::Integer(i64::from(
                            payload.intent().is_some() || payload.is_record(),
                        )),
                    ]),
                )
                .await?;
        }
        self.leave_line(frame, true, reseeds).await?;
        self.rows_written
            .fetch_add(written_rows as u64, Ordering::Relaxed);
        Ok(())
    }

    async fn leave_line(
        &self,
        frame: &EncryptedFrame,
        decoded: bool,
        reseeds: &mut BTreeMap<ResourceScope, i64>,
    ) -> Result<(), Error> {
        let operation = frame.operation_ref()?;
        let hash = operation.hash.as_bytes().to_vec();
        if let Some(row) = self
            .conn
            .query(
                "DELETE FROM secure_applied WHERE hash=? RETURNING position",
                [hash.clone()],
            )
            .await?
            .next()
            .await?
        {
            let position = row.get::<i64>(0)?;
            reseeds
                .entry(operation.header.extensions.scope)
                .and_modify(|first| *first = (*first).min(position))
                .or_insert(position);
        }
        let status = if decoded { "held" } else { "pending" };
        self.conn
            .execute(
                "UPDATE secure_operations SET status=? WHERE hash=?",
                bindings(vec![SqlValue::Text(status.into()), SqlValue::Blob(hash)]),
            )
            .await?;
        self.clear_applied_cache();
        if decoded {
            self.note_settled(operation.hash);
        }
        self.conn
            .execute(
                "DELETE FROM secure_outbox WHERE hash=?",
                [operation.hash.as_bytes().to_vec()],
            )
            .await?;
        self.conn
            .execute(
                "UPDATE secure_metadata SET revision=revision+1 WHERE id=1",
                (),
            )
            .await?;
        self.frames_written.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub(super) async fn restore_dropped_members(
        &self,
        id: Commitment,
        stored: &mut Stored,
        time: u64,
    ) -> Result<(), Error> {
        let mut earlier = self
            .conn
            .query(
                "SELECT frame FROM secure_held_frames WHERE id=? LIMIT ?",
                bindings(vec![
                    SqlValue::Blob(id.to_vec()),
                    SqlValue::Integer(MAX_BUNDLE_FRAMES as i64),
                ]),
            )
            .await?;
        while let Some(row) = earlier.next().await? {
            let frame: EncryptedFrame = decode_bounded(&row.get::<Vec<u8>>(0)?, MAX_SECURE_FRAME)?;
            let Ok(payload) = self.row_payload(&frame) else {
                continue;
            };
            let old = self
                .stored_member(&frame, &payload, time, HeldFrom::LeftLine)
                .await?;
            stored.add_what_only_the_earlier_one_has(old);
        }
        Ok(())
    }
    pub(in crate::replica) async fn hold_closed_one(
        &self,
        frame: &EncryptedFrame,
        time: u64,
        once_applied: bool,
    ) -> Result<Outcome, Error> {
        let mut reseeds = BTreeMap::new();
        let from = if once_applied {
            HeldFrom::LeftLine
        } else {
            HeldFrom::Arrival
        };
        self.hold_member(frame, time, from, &mut reseeds).await?;
        self.reseed_held(reseeds).await?;
        Ok(Outcome::Applied)
    }
    async fn reseed_held(&self, scopes: BTreeMap<ResourceScope, i64>) -> Result<(), Error> {
        for (scope, first) in scopes {
            if let Some(id) = self.find_scope_id(scope).await? {
                self.invalidate_cuts_from(scope, id, first).await?;
                self.reseed_ledger(scope, id).await?;
            }
        }
        Ok(())
    }

    fn closed_held_generation(
        &self,
        scope: ResourceScope,
        time: u64,
    ) -> Result<RefreshGeneration, Error> {
        let grants = self.local_grants(time)?;
        let graph = self.graph_for(scope.domain)?;
        let keys: Vec<_> = self
            .config
            .keys
            .iter()
            .chain(&self.history)
            .filter(|key| key.scope == scope)
            .map(|key| key.generation)
            .collect();
        let local: Vec<_> = grants.iter().filter(|grant| grant.scope == scope).collect();
        let tip = self.workspace.tip;
        let all_on_open_line = graph.openings().is_empty()
            && graph.revoked().is_empty()
            && graph.seal(tip).map_err(credential)?.is_none()
            && self.path_at(graph, tip)?.seals.len() == graph.seals().len();
        let every_seal = (!all_on_open_line).then_some((
            tip,
            graph.seals().len(),
            graph.openings().len(),
            graph.moves().len(),
            graph.revoked(),
        ));
        let branches = match all_on_open_line {
            true => None,
            false => Some(self.branches_beside_the_line(graph)?),
        };
        let reading = (
            self.manifest,
            keys,
            local,
            self.can_read_key(scope, &grants),
            self.config.revocations.digest(time).map_err(credential)?,
        );
        Ok(RefreshGeneration {
            by_branches: rocky_core::commitment(
                "rocky.held-refresh.v2",
                &encode(&(branches, &reading))?,
            ),
            by_every_seal: rocky_core::commitment(
                "rocky.held-refresh.v1",
                &encode(&(every_seal, &reading))?,
            ),
        })
    }
    fn branches_beside_the_line(
        &self,
        graph: &rocky_credentials::TipGraph,
    ) -> Result<Commitment, Error> {
        let tip = self.workspace.tip;
        let context = tips::BranchContext {
            tip,
            graph: [
                graph.seals().len(),
                graph.openings().len(),
                graph.moves().len(),
            ],
            revoked: graph.revoked().clone(),
        };
        let cache = || {
            self.graph_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some((known, branches)) = cache().branches.get(&graph.scope)
            && *known == context
        {
            return Ok(*branches);
        }
        let path = self.path_at(graph, tip)?;
        let mut turns = Vec::new();
        let mut schema = None;
        for (seal, id) in path.seals.iter().zip(path.ids.iter()) {
            match seal.statement.action {
                SealAction::Close => {
                    turns.push(*id);
                    schema = None;
                }
                SealAction::Continue { schema: next } if schema != Some(next) => {
                    turns.push(next);
                    schema = Some(next);
                }
                SealAction::Continue { .. } => {}
            }
        }
        let continues_the_line = match graph.seal(tip).map_err(credential)? {
            Some(seal)
                if schema.is_some_and(|schema| {
                    seal.statement.action == SealAction::Continue { schema }
                }) =>
            {
                Some(seal.id().map_err(credential)?)
            }
            _ => None,
        };
        let mut beside = BTreeSet::new();
        for seal in graph.seals() {
            let id = seal.id().map_err(credential)?;
            if !path.indices.contains_key(&id) && continues_the_line != Some(id) {
                beside.insert(id);
            }
        }
        let place = |tip: TipId| path.places.get(&tip).map(|place| place.index);
        let other_moves = graph
            .moves()
            .iter()
            .filter(|movement| {
                let from = movement.statement.from.and_then(place);
                let to = movement.statement.to.and_then(place);
                from.is_none() || to != from.map(|from| from + 1)
            })
            .count();
        let branches = rocky_core::commitment(
            "rocky.held-branches.v1",
            &encode(&(
                turns,
                beside,
                graph.openings().len(),
                other_moves,
                graph.revoked(),
            ))?,
        );
        cache().branches.insert(graph.scope, (context, branches));
        Ok(branches)
    }
    fn closed_held_refreshed(&self, scope: ResourceScope, generation: RefreshGeneration) -> bool {
        self.held_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&scope)
            .is_some_and(|known| known.covers(generation))
    }
    #[cfg(test)]
    async fn check_that_no_kept_frame_became_held(
        &self,
        scope: ResourceScope,
        generation: RefreshGeneration,
    ) -> Result<(), Error> {
        let seen = self
            .held_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&scope)
            .is_some_and(|known| known.generation.by_every_seal == generation.by_every_seal);
        if seen {
            return Ok(());
        }
        let (cost, steps) = (crate::HistoryCost::take(), crate::sqlite::steps());
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT header,body FROM secure_operations WHERE scope=? AND status='applied'",
                    [encode(&scope)?],
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(header), SqlValue::Blob(body)] = row.as_slice() else {
                return Err(Error::Corrupt("kept frame".into()));
            };
            let frame = self.stored_frame(header.clone(), body.clone()).await?;
            let extension = &frame.operation_ref()?.header.extensions;
            if self.frame_reach(&frame)? == tips::FrameReach::Held
                && self
                    .opening_key(extension.scope, extension.generation)
                    .is_some()
                && self.can_read_key(extension.scope, &self.local_grants(now()?)?)
            {
                return Err(Error::Corrupt(
                    "a kept frame became held without another branch".into(),
                ));
            }
        }
        crate::HistoryCost::count(|counted| *counted = cost);
        STEPS_OF_THE_CHECK.set(STEPS_OF_THE_CHECK.get() + crate::sqlite::steps() - steps);
        if let Some(known) = self
            .held_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&scope)
        {
            known.generation.by_every_seal = generation.by_every_seal;
        }
        Ok(())
    }
    async fn refresh_closed_held_step(
        &self,
        scope: ResourceScope,
        time: u64,
        pass: &mut Refresh,
    ) -> Result<bool, Error> {
        let generation = self.closed_held_generation(scope, time)?;
        if self.closed_held_refreshed(scope, generation) {
            #[cfg(test)]
            self.check_that_no_kept_frame_became_held(scope, generation)
                .await?;
            return Ok(false);
        }
        if pass.generation != Some(generation) {
            *pass = Refresh {
                generation: Some(generation),
                sequence: -1,
                discover: true,
                ..Refresh::default()
            };
        }
        let table = self
            .conn
            .names()
            .physical("secure_operations")
            .unwrap_or("secure_operations")
            .to_owned();
        let writes = self
            .conn
            .connection()
            .watch_writes([(table.clone(), true)])?;
        let version = writes.table_count(&table);
        if pass
            .version
            .replace(version)
            .is_some_and(|previous| previous != version)
        {
            if !pass.records.is_empty() {
                pass.discover = false;
            }
            pass.records.clear();
        }
        if pass.records.is_empty() {
            if pass.discover {
                let found = collect_rows(self.conn.query(
                    "SELECT signer FROM secure_position_sources WHERE scope=? AND signer>? ORDER BY signer LIMIT 1",
                    [encode(&scope)?, pass.signer.clone()],
                ).await?).await?;
                let Some(record) = found.first() else {
                    if pass.ahead {
                        return Ok(false);
                    }
                    self.held_refresh
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(
                            scope,
                            Refreshed {
                                generation,
                                left_waiting: pass.left_waiting,
                            },
                        );
                    return Ok(false);
                };
                let [SqlValue::Blob(signer)] = record.as_slice() else {
                    return Err(Error::Corrupt("held refresh signer".into()));
                };
                pass.signer = signer.clone();
                pass.sequence = -1;
                pass.discover = false;
                return Ok(true);
            }
            pass.records = collect_rows(self.conn.query(
                "SELECT o.hash,p.scope,p.tip,p.author,p.sequence,o.sequence,o.status FROM secure_operations o LEFT JOIN secure_position_sources p ON p.hash=o.hash AND p.kind=0 WHERE o.author=? AND o.scope=? AND o.sequence>? ORDER BY o.sequence LIMIT ?",
                bindings(vec![SqlValue::Blob(pass.signer.clone()), SqlValue::Blob(encode(&scope)?), SqlValue::Integer(pass.sequence), SqlValue::Integer(REFRESH_RECORDS as i64)]),
            ).await?).await?.into();
            #[cfg(any(test, feature = "qualification"))]
            self.flusher.measurements.work(
                crate::replica::lock::WorkUnit::HeldRefreshRecord,
                pass.records.len() as u64,
            );
            pass.discover = pass.records.len() < REFRESH_RECORDS;
            if pass.records.is_empty() {
                return Ok(true);
            }
        }
        let mut context = tips::refresh::RefreshGraphContext::new(&self.graphs, self.workspace.tip);
        while let Some(record) = pass.records.pop_front() {
            let [
                SqlValue::Blob(hash),
                _,
                _,
                _,
                _,
                SqlValue::Integer(log_sequence),
                SqlValue::Text(status),
            ] = record.as_slice()
            else {
                return Err(Error::Corrupt("closed source frame".into()));
            };
            pass.sequence = *log_sequence;
            if !matches!(status.as_str(), "applied" | "pending") {
                continue;
            }
            let [
                SqlValue::Blob(encoded_scope),
                SqlValue::Blob(tip),
                SqlValue::Blob(author),
                SqlValue::Integer(sequence),
            ] = &record[1..5]
            else {
                return Err(Error::Corrupt("closed source frame".into()));
            };
            let scope: ResourceScope = decode(encoded_scope)?;
            let tip = TipId(
                tip.as_slice()
                    .try_into()
                    .map_err(|_| Error::Corrupt("closed source tip".into()))?,
            );
            let author = rocky_core::WriterId::from_slice(author)
                .map_err(|_| Error::Corrupt("closed source author".into()))?;
            let sequence = u64::try_from(*sequence)
                .map_err(|_| Error::Corrupt("closed source sequence".into()))?;
            if self.frame_reach_at_using(
                scope.domain,
                tip,
                author,
                sequence,
                0,
                Some(&mut context),
            )? != tips::FrameReach::Held
            {
                continue;
            }
            #[cfg(any(test, feature = "qualification"))]
            self.flusher
                .measurements
                .work(crate::replica::lock::WorkUnit::HeldRefreshFrame, 1);
            let (header, body) = match collect_rows(
                self.conn
                    .query(
                        "SELECT header,body FROM secure_operations WHERE hash=?",
                        [hash.clone()],
                    )
                    .await?,
            )
            .await?
            .pop()
            .as_deref()
            {
                Some([SqlValue::Blob(header), SqlValue::Blob(body)]) => {
                    (header.clone(), body.clone())
                }
                _ => return Err(Error::Corrupt("closed source frame".into())),
            };
            let frame = self.stored_frame(header, body).await?;
            let operation = frame.operation_ref()?;
            let extension = &operation.header.extensions;
            if self.stored_status(operation.hash).await?.as_deref() == Some("held") {
                return Ok(true);
            }
            if self.frame_reach(&frame)? == tips::FrameReach::Held
                && self.can_read_key(extension.scope, &self.local_grants(time)?)
                && self
                    .opening_key(extension.scope, extension.generation)
                    .is_some()
            {
                if status == "pending" {
                    match self.checked_before_applying(&frame).await? {
                        PendingWrite::Stands => {}
                        PendingWrite::Ahead => {
                            pass.ahead = true;
                            return Ok(true);
                        }
                        PendingWrite::Waits | PendingWrite::Refused => {
                            pass.left_waiting = true;
                            return Ok(true);
                        }
                    }
                }
                let once_applied =
                    status == "applied" || self.applied_before(operation.hash).await?;
                self.hold_closed_one(&frame, time, once_applied).await?;
            }

            return Ok(true);
        }
        Ok(true)
    }
    pub(in crate::replica) async fn hold_line_writes(
        &self,
        scope: rocky_core::Scope,
        target: TipId,
    ) -> Result<usize, Error> {
        let graph = self.graph_for(scope)?;
        let mut paths = tips::SealPaths::new(target);
        let mut held = 0;
        let mut reseeds = BTreeMap::new();
        let mut after = (Vec::new(), Vec::new(), -1);
        loop {
            let records = collect_rows(
                self.conn
                    .query(
                        NEXT_KEPT_WRITES,
                        bindings(vec![
                            SqlValue::Blob(after.0.clone()),
                            SqlValue::Blob(after.1.clone()),
                            SqlValue::Integer(after.2),
                            SqlValue::Integer(checkpoint::STEP_OPERATIONS as i64),
                        ]),
                    )
                    .await?,
            )
            .await?;
            #[cfg(test)]
            crate::replica::held_at_once(records.len());
            let Some(last) = records.last() else {
                self.reseed_held(reseeds).await?;
                return Ok(held);
            };
            let [
                SqlValue::Blob(log_scope),
                SqlValue::Blob(log_author),
                SqlValue::Integer(sequence),
                ..,
            ] = last.as_slice()
            else {
                return Err(Error::Corrupt("held line frame".into()));
            };
            after = (log_scope.clone(), log_author.clone(), *sequence);
            for record in records {
                let [_, _, _, SqlValue::Blob(header), SqlValue::Blob(bytes)] = record.as_slice()
                else {
                    return Err(Error::Corrupt("held line frame".into()));
                };
                let header: Header<Extensions> = decode(header)?;
                let extension = &header.extensions;
                if extension.scope.domain != scope {
                    continue;
                }
                let author = extension
                    .author(&header.public_key)
                    .ok_or_else(|| denied("node author missing"))?;
                if paths
                    .path::<A>(graph, extension.tip)?
                    .admits(author, extension.author_sequence)?
                {
                    continue;
                }
                let frame = self
                    .frame(hash_of(bytes)?)
                    .await?
                    .ok_or_else(|| Error::Corrupt("held line frame".into()))?;
                let operation = frame.operation_ref()?;
                let applied = match self.stored_status(operation.hash).await?.as_deref() {
                    Some("applied") => true,
                    Some("pending") => false,
                    _ => continue,
                };
                let once_applied = applied || self.applied_before(operation.hash).await?;
                if applied
                    && self
                        .opening_key(extension.scope, extension.generation)
                        .is_none()
                {
                    self.leave_line(&frame, false, &mut reseeds).await?;
                    held += 1;
                    continue;
                }
                if !applied {
                    match self.checked_before_applying(&frame).await? {
                        PendingWrite::Stands => {}
                        PendingWrite::Waits | PendingWrite::Ahead => {
                            if self.conn.execute(
                                "UPDATE secure_operations SET status='held' WHERE hash=?1 AND EXISTS(SELECT 1 FROM secure_held_frames WHERE hash=?1)",
                                [operation.hash.as_bytes().to_vec()],
                            ).await? > 0 {
                                self.note_settled(operation.hash);
                            }
                            continue;
                        }
                        PendingWrite::Refused => {
                            self.reject(operation.hash).await?;
                            continue;
                        }
                    }
                }
                match self
                    .hold_member(&frame, now()?, HeldFrom::LeftLine, &mut reseeds)
                    .await
                {
                    Ok(()) => held += 1,
                    Err(Error::Rejected(_)) if !once_applied => {
                        self.reject(operation.hash).await?;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }

    async fn stored_held(&self, id: Commitment) -> Result<Option<Stored>, Error> {
        let held = collect_rows(
            self.conn
                .query("SELECT change FROM secure_held WHERE id=?", [id.to_vec()])
                .await?,
        )
        .await?;
        match held.first().map(Vec::as_slice) {
            Some([SqlValue::Blob(bytes)]) => decode_bounded(bytes, MAX_BUNDLE_BYTES * 2).map(Some),
            None => Ok(None),
            _ => Err(Error::Corrupt("held change".into())),
        }
    }
    async fn checked_before_applying(&self, frame: &EncryptedFrame) -> Result<PendingWrite, Error> {
        if self.revoked_before_it_applied(frame).await? {
            return Ok(PendingWrite::Refused);
        }
        let operation = frame.operation_ref()?;
        if self.clock_ahead(&operation.header)?.is_some()
            && !self.applied_before(operation.hash).await?
        {
            return Ok(PendingWrite::Ahead);
        }
        let Ok(opened) = self.open_payload(frame) else {
            return Ok(PendingWrite::Waits);
        };
        match self.decode_if_schema_available(frame, &opened.payload) {
            Ok(Some(payload)) if !payload.is_rows() => Ok(PendingWrite::Stands),
            Ok(Some(_)) if self.applied_before(frame.id()?).await? => Ok(PendingWrite::Stands),
            Ok(_) => Ok(PendingWrite::Waits),
            Err(Error::Rejected(_) | Error::Protocol(_)) => Ok(PendingWrite::Refused),
            Err(error) => Err(error),
        }
    }
    pub(in crate::replica) fn is_set_aside_row_write(
        &self,
        frame: &EncryptedFrame,
    ) -> Result<bool, Error> {
        Ok(self.frame_reach(frame)? == tips::FrameReach::Held
            && self
                .row_payload(frame)
                .is_ok_and(|payload| payload.is_rows()))
    }
    async fn can_be_set_aside_here(
        &self,
        frame: &EncryptedFrame,
        time: u64,
    ) -> Result<bool, Error> {
        let header = &frame.operation_ref()?.header;
        let credentials = frame.chain()?.credentials();
        let extension = &header.extensions;
        if self
            .graph_for(extension.scope.domain)?
            .schema_any(extension.tip)
            .is_err()
        {
            return Ok(false);
        }
        if let Err(refused) = self.verify_header_authority(header, credentials, time) {
            let was_valid_when_written = self.historical_frame_authority(frame).is_ok();
            return was_valid_when_written.then_some(false).ok_or(refused);
        }
        let reach = self.frame_reach(frame)?;
        if reach == tips::FrameReach::Unfollowed {
            return Ok(false);
        }
        if self
            .opening_key(extension.scope, extension.generation)
            .is_none()
        {
            self.refuse_no_frames_contradiction_before_queueing(header)
                .await?;
            return Ok(false);
        }
        if self
            .lacks_migration_descriptor(extension.scope.domain, extension.tip)
            .await?
        {
            return Ok(false);
        }
        if reach == tips::FrameReach::Held {
            return Ok(!self.needs_schema_to_hold(frame)?);
        }
        Ok(self
            .row_payload(frame)
            .is_ok_and(|payload| payload.intent().is_some() || payload.is_record()))
    }
    pub(in crate::replica) async fn record_held_resolution(
        &self,
        id: Commitment,
        authority: &[rocky_core::ResourceGrant],
    ) -> Result<(), Error> {
        if let Some(stored) = self.stored_held(id).await?
            && stored.scopes().any(|scope| {
                self.tables.contains(&scope.table) && !self.can_read_key(scope, authority)
            })
        {
            return Err(denied(
                "held resolution requires read authority for every held scope",
            ));
        }
        self.conn.execute("INSERT INTO secure_held_resolved VALUES(?,?) ON CONFLICT(id) DO UPDATE SET authority=excluded.authority", [id.to_vec(), encode(&authority)?]).await?;
        self.conn
            .execute("DELETE FROM secure_held WHERE id=?", [id.to_vec()])
            .await?;
        Ok(())
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub(in crate::replica) async fn refresh_closed_held(
        &self,
        only: Option<ResourceScope>,
    ) -> Result<(), Error> {
        let mut after = 0;
        loop {
            let scope = match only {
                Some(scope) => scope,
                None => {
                    let inner = self.inner.lock(Class::Background).await;
                    let found = collect_rows(inner.conn.query("SELECT id,scope FROM secure_scope_state WHERE id>? ORDER BY id LIMIT 1", [after]).await?).await?;
                    let Some(record) = found.first() else {
                        return Ok(());
                    };
                    let [SqlValue::Integer(id), SqlValue::Blob(scope)] = record.as_slice() else {
                        return Err(Error::Corrupt("held refresh scope".into()));
                    };
                    after = *id;
                    decode(scope)?
                }
            };
            let mut pass = Refresh::default();
            loop {
                rocky_platform::task::yield_now().await;
                let mut inner = self.inner.lock(Class::Background).await;
                let current = inner.closed_held_generation(scope, now()?)?;
                if inner.closed_held_refreshed(scope, current) {
                    #[cfg(test)]
                    inner
                        .check_that_no_kept_frame_became_held(scope, current)
                        .await?;
                    break;
                }
                let saved = pass.clone();
                let more = transaction!(@without_wal_checkpoint inner, |inner| {
                    pass = saved.clone();
                    inner.refresh_closed_held_step(scope, now()?, &mut pass).await
                })?;
                if !more {
                    break;
                }
            }
            if only.is_some() {
                return Ok(());
            }
        }
    }
    #[cfg(test)]
    pub(crate) async fn pause_held_token_for_test(
        &self,
        reached: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
    ) {
        self.inner.lock(Class::Background).await.held_token_pause = Some((reached, resume));
    }
    pub(crate) async fn authorize_held_reader(
        &self,
        peer: PublicKey,
        chain: &CredentialChain,
        scope: ResourceScope,
    ) -> Result<(), Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .authorize_held_reader(peer, chain, scope)
    }
    pub(crate) async fn held_exchange_allowed(
        &self,
        peer: PublicKey,
        chain: &CredentialChain,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let time = now()?;
        let grants = inner.verify_chain_scopes(chain, peer, time, &[scope])?;
        Ok(inner.can_read_key(scope, &grants)
            && inner.can_read_key(scope, &inner.local_grants(time)?)
            && inner.holds(scope).await?)
    }

    pub(crate) async fn holds_back_changes(&self, scopes: &[ResourceScope]) -> Result<bool, Error> {
        for scope in scopes {
            self.refresh_closed_held(Some(*scope)).await?;
            let inner = self.inner.lock(Class::Background).await;
            let held = collect_rows(
                inner
                    .conn
                    .query(
                        "SELECT 1 FROM secure_held_frames WHERE scope=? LIMIT 1",
                        [encode(scope)?],
                    )
                    .await?,
            )
            .await?;
            if !held.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) async fn held_token(
        &self,
        peer: PublicKey,
        chain: &CredentialChain,
        scope: ResourceScope,
    ) -> Result<Commitment, Error> {
        self.authorize_held_reader(peer, chain, scope).await?;
        self.refresh_closed_held(Some(scope)).await?;
        let mut inner = self.inner.lock(Class::Background).await;
        inner = flush_guard(inner, &self.inner).await?;
        let tables = ["secure_held", "secure_held_frames"].map(|table| {
            inner
                .conn
                .names()
                .physical(table)
                .unwrap_or(table)
                .to_owned()
        });
        let writes = inner
            .conn
            .connection()
            .watch_writes(tables.iter().map(|table| (table.clone(), true)))?;
        let source = TokenSource {
            versions: tables.each_ref().map(|table| writes.table_count(table)),
            writes,
            tables,
            authority: inner.authority,
            tip: inner.workspace.tip,
        };
        drop(inner);
        let mut count = 0u64;
        let mut hash = rocky_core::CommitmentBuilder::new("rocky.held-token.v1");
        for hashing in [false, true] {
            if hashing {
                hash.update(&token_array_header(count));
            }
            let mut after = Vec::new();
            loop {
                rocky_platform::task::yield_now().await;
                let inner = self.inner.lock(Class::Background).await;
                source.check(&inner)?;
                let records = collect_rows(inner.conn.query(
                    "SELECT f.hash,h.id IS NOT NULL OR f.intent FROM secure_held_frames f LEFT JOIN secure_held h ON h.id=f.id WHERE f.scope=? AND f.hash>? ORDER BY f.hash LIMIT ?",
                    bindings(vec![SqlValue::Blob(encode(&scope)?), SqlValue::Blob(after.clone()), SqlValue::Integer(TOKEN_RECORDS as i64)]),
                ).await?).await?;
                #[cfg(any(test, feature = "qualification"))]
                inner.flusher.measurements.work(
                    crate::replica::lock::WorkUnit::HeldTokenRecord,
                    records.len() as u64,
                );
                drop(inner);
                if records.is_empty() {
                    break;
                }
                for record in records {
                    let [SqlValue::Blob(key), present] = record.as_slice() else {
                        return Err(Error::Corrupt("held token row".into()));
                    };
                    if key.len() != 32 {
                        return Err(Error::Corrupt("held frame hash".into()));
                    }
                    after = key.clone();
                    if matches!(present, SqlValue::Integer(1)) {
                        if hashing {
                            hash.update(&encode(key)?);
                        } else {
                            count = count.checked_add(1).ok_or(Error::Quota {
                                resource: "held token rows",
                                limit: usize::MAX,
                            })?;
                        }
                    } else if !matches!(present, SqlValue::Integer(0)) {
                        return Err(Error::Corrupt("held token header".into()));
                    }
                }
                #[cfg(test)]
                {
                    let pause = self
                        .inner
                        .lock(Class::Background)
                        .await
                        .held_token_pause
                        .take();
                    if let Some((reached, resume)) = pause {
                        let _ = reached.send(());
                        let _ = resume.await;
                    }
                }
            }
        }
        let inner = self.inner.lock(Class::Background).await;
        source.check(&inner)?;
        let grants = inner.verify_chain_scopes(chain, peer, now()?, &[scope])?;
        if !inner.can_read_key(scope, &grants) {
            return Err(denied("held changes require whole-scope read authority"));
        }
        Ok(hash.finish())
    }
    pub async fn held_frame_page(
        &self,
        peer: PublicKey,
        chain: &CredentialChain,
        scope: ResourceScope,
        after: Option<Hash>,
        quota: usize,
    ) -> Result<(Vec<EncryptedFrame>, Option<Hash>), Error> {
        if quota == 0 || quota > MAX_SECURE_FRAME {
            return Err(denied("held frame page quota"));
        }
        self.authorize_held_reader(peer, chain, scope).await?;
        self.refresh_closed_held(Some(scope)).await?;
        let mut inner = self.inner.lock(Class::Background).await;
        inner = flush_guard(inner, &self.inner).await?;
        let grants = inner.verify_chain_scopes(chain, peer, now()?, &[scope])?;
        if !inner.can_read_key(scope, &grants) {
            return Err(denied("held changes require whole-scope read authority"));
        }
        let records = collect_rows(inner.conn.query(
            "SELECT f.hash,h.id IS NOT NULL OR f.intent FROM secure_held_frames f LEFT JOIN secure_held h ON h.id=f.id WHERE f.scope=? AND f.hash>? ORDER BY f.hash LIMIT ?",
            bindings(vec![SqlValue::Blob(encode(&scope)?), SqlValue::Blob(after.map(|hash| hash.as_bytes().to_vec()).unwrap_or_default()), SqlValue::Integer(PAGE_RECORDS as i64 + 1)]),
        ).await?).await?;
        #[cfg(any(test, feature = "qualification"))]
        inner.flusher.measurements.work(
            crate::replica::lock::WorkUnit::HeldPageRecord,
            records.len() as u64,
        );
        let mut frames: Vec<EncryptedFrame> = Vec::new();
        let mut size = 1024;
        let mut scanned = after;
        for (index, record) in records.into_iter().enumerate() {
            if index == PAGE_RECORDS {
                return Ok((frames, scanned));
            }
            let [SqlValue::Blob(key), present] = record.as_slice() else {
                return Err(Error::Corrupt("held source frame".into()));
            };
            let id = Hash::from_bytes(
                key.as_slice()
                    .try_into()
                    .map_err(|_| Error::Corrupt("held frame hash".into()))?,
            );
            match present {
                SqlValue::Integer(1) => {}
                SqlValue::Integer(0) => {
                    scanned = Some(id);
                    continue;
                }
                _ => return Err(Error::Corrupt("held source header".into())),
            }
            let bytes = collect_rows(
                inner
                    .conn
                    .query(
                        "SELECT frame FROM secure_held_frames WHERE hash=?",
                        [key.clone()],
                    )
                    .await?,
            )
            .await?;
            let Some([SqlValue::Blob(bytes)]) = bytes.first().map(Vec::as_slice) else {
                return Err(Error::Corrupt("held source frame".into()));
            };
            let frame: EncryptedFrame = decode_bounded(bytes, MAX_SECURE_FRAME)?;
            if frame.id()? != id {
                return Err(Error::Corrupt("held frame hash".into()));
            }
            if size + frame.weight() > quota {
                if frames.is_empty() {
                    return Err(denied("held frame does not fit the page quota"));
                }
                return Ok((frames, scanned));
            }
            size += frame.weight();
            frames.push(frame);
            scanned = Some(id);
        }
        Ok((frames, None))
    }
    pub async fn receive_held_frames(&self, frames: Vec<EncryptedFrame>) -> Result<(), Error> {
        let mut acceptable = Vec::with_capacity(frames.len());
        {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            for frame in frames {
                if inner.can_be_set_aside_here(&frame, now()?).await? {
                    acceptable.push(frame);
                }
            }
        }
        for status in self.receive_all(acceptable).await {
            match status? {
                ReceiveStatus::Held
                | ReceiveStatus::Pruned
                | ReceiveStatus::Applied
                | ReceiveStatus::Duplicate
                | ReceiveStatus::PendingDependencies => {}
                _ => return Err(denied("held transfer was not held")),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod token_encoding_tests {
    use super::*;
    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn token_array_headers_match_the_current_encoding_at_length_boundaries() {
        for count in [0, 1, 23, 24, 255, 256, 65_535, 65_536] {
            let encoded = encode(&vec![Vec::<u8>::new(); count]).unwrap();
            let header = token_array_header(count as u64);
            assert!(encoded.starts_with(&header));
            assert_eq!(encoded.len(), header.len() + count);
        }
        assert_eq!(
            token_array_header(1u64 << 32),
            vec![0x9b, 0, 0, 0, 1, 0, 0, 0, 0]
        );
    }
}
