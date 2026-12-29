use super::*;
use rocky_core::Scope;

const EQUIVOCATIONS_TABLE: &str = "CREATE TABLE IF NOT EXISTS secure_equivocations(domain BLOB NOT NULL,author BLOB NOT NULL,sequence INTEGER NOT NULL,first BLOB NOT NULL,second BLOB NOT NULL,PRIMARY KEY(domain,author,sequence)) WITHOUT ROWID";
pub(super) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS secure_placements(domain BLOB NOT NULL,author BLOB NOT NULL,sequence INTEGER NOT NULL,scope BLOB NOT NULL,hash BLOB NOT NULL,header BLOB NOT NULL,PRIMARY KEY(domain,author,sequence)) WITHOUT ROWID",
    EQUIVOCATIONS_TABLE,
];

pub(super) const TABLES_WITH_HEADERS_OF_AUTHOR: &str = concat!(
    statistics::each_distinct!("scope", "secure_position_ranges WHERE TRUE"),
    " AND EXISTS(SELECT 1 FROM secure_position_ranges WHERE scope=value AND author=? AND kind<2)"
);
pub const MAX_PLACEMENTS: usize = 64;
const PLACEMENT_BYTES: usize = MAX_SECURE_FRAME - 1024;
pub(super) const MAX_REQUESTS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementRequest {
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub seal: Commitment,
    pub author: WriterId,
    pub from: u64,
    pub to: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Placement(#[serde(with = "serde_bytes")] pub Vec<u8>);
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlacementPage {
    pub headers: Vec<Placement>,
    pub chains: Vec<CredentialChain>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderSource {
    Payload,
    Void,
    Placement,
}

pub(crate) struct PlacementAnswer {
    request: PlacementRequest,
    offered: Vec<u64>,
    pub(crate) stored: usize,
}
impl PlacementAnswer {
    pub(crate) fn proves_absent(&self, author: WriterId, sequence: u64) -> bool {
        let asked = self.request.author == author
            && (self.request.from..=self.request.to).contains(&sequence);
        let answer_reaches_it = self
            .offered
            .iter()
            .max()
            .is_none_or(|last| *last > sequence);
        asked && answer_reaches_it && !self.offered.contains(&sequence)
    }
}

struct PlacementPlan {
    authority: u64,
    tip: TipId,
    scopes: Vec<(ResourceScope, Option<i64>)>,
    held: BTreeMap<WriterId, super::positions::Runs>,
    last: BTreeMap<(ResourceScope, WriterId), u64>,
    checks: Vec<(
        usize,
        rocky_credentials::SignedSeal,
        Option<rocky_credentials::SignedSeal>,
    )>,
    unverified: BTreeSet<ResourceScope>,
    introductions: Arc<compaction::TableIntroductions>,
}

impl<A: RowApplication> Inner<A> {
    async fn placement_plan(
        &self,
        domain: Scope,
        after_bases_at: &[Commitment],
    ) -> Result<PlacementPlan, Error> {
        let path = self.path_seals(domain)?;
        let first_open = if after_bases_at.is_empty() {
            0
        } else {
            let replaced: BTreeSet<_> = after_bases_at.iter().copied().collect();
            self.path_ids(domain)?
                .iter()
                .position(|seal| replaced.contains(seal))
                .map_or(0, |base| base + 1)
        };
        let scopes = self.readiness_scopes(domain).await?;
        let held_scopes = self.custody_scopes(now()?)?;
        let (held, last) = self.held_positions(domain, &scopes, &held_scopes).await?;
        let mut checks = Vec::new();
        for (index, seal) in path.iter().enumerate().skip(first_open) {
            let id = seal.id().map_err(credential)?;
            if self.finalized_depth(domain, id).await?.is_some() {
                continue;
            }
            checks.push((
                index,
                seal.clone(),
                index.checked_sub(1).map(|previous| path[previous].clone()),
            ));
        }
        let unverified: BTreeSet<_> = self
            .unverified_scopes(domain)
            .await?
            .into_iter()
            .map(|(scope, _)| scope)
            .collect();
        if !unverified.is_empty()
            && let Some(seal) = path.last()
        {
            checks.push((path.len() - 1, seal.clone(), None));
        }
        let graph = self.graph_for(domain)?;
        if let Some((parent, _)) = Self::tip_parent(graph, self.workspace.tip)?
            && let Some((at, seal)) = path
                .iter()
                .enumerate()
                .find(|(_, seal)| seal.statement.tip == parent)
        {
            checks.push((at, seal.clone(), None));
        }
        Ok(PlacementPlan {
            authority: self.authority,
            tip: self.workspace.tip,
            scopes,
            held,
            last,
            checks,
            unverified,
            introductions: self.table_introductions(domain)?,
        })
    }
    async fn placement_page(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        request: PlacementRequest,
    ) -> Result<PlacementPage, Error> {
        let time = now()?;
        self.admit_chain(peer, credentials, time)?;
        if self
            .config
            .revocations
            .revoking(credentials)
            .map_err(credential)?
            .is_some()
        {
            return Err(denied(crate::network::PEER_REVOKED));
        }
        if self.private_schema().await? {
            return Err(denied("schema publication is private"));
        }
        let Some((domain, seal)) = self.graphs.iter().find_map(|(domain, graph)| {
            graph
                .seal_by_id(request.seal)
                .ok()
                .map(|seal| (*domain, seal.clone()))
        }) else {
            return Ok(PlacementPage {
                headers: Vec::new(),
                chains: Vec::new(),
            });
        };
        credentials
            .verify_database(
                self.config
                    .credentials
                    .database_context(self.config.publisher)
                    .map_err(credential)?,
            )
            .map_err(credential)?;
        let (grants, selectors) = credentials
            .verified(
                self.config.publisher,
                &self.config.revocations,
                time,
                self.whole_tables(),
            )
            .map_err(credential)?
            .selectors(peer, &self.config.revocations, time)
            .map_err(credential)?;
        if !grants.iter().any(|grant| grant.scope.domain == domain)
            && !selectors.iter().any(|grant| grant.domain == domain)
        {
            return Err(denied("placement requester is not a domain member"));
        }
        let mark = self
            .resolved_frontier(&seal)?
            .iter()
            .find(|mark| mark.author == request.author)
            .map(|mark| mark.sequence);
        if request.from > request.to
            || request.to - request.from >= MAX_PLACEMENTS as u64
            || mark.is_none_or(|mark| request.to > mark)
        {
            return Err(denied("placement request outside the seal's frontier"));
        }
        let staged = self.unsent().await?;
        let mut headers = BTreeSet::new();
        let mut chains = BTreeMap::new();
        let mut candidates = Vec::new();
        let mut sources = self
            .headers_at(domain, request.author, request.from, request.to)
            .await?;
        let mut placed = self.conn.query(
            "SELECT header FROM secure_placements WHERE domain=? AND author=? AND sequence BETWEEN ? AND ?",
            bindings(vec![
                SqlValue::Blob(encode(&domain)?),
                writer_value(request.author),
                SqlValue::Integer(i64::try_from(request.from).map_err(|_| denied("placement sequence"))?),
                SqlValue::Integer(i64::try_from(request.to).map_err(|_| denied("placement sequence"))?),
            ]),
        ).await?;
        while let Some(row) = placed.next().await? {
            let bytes = row.get::<Vec<u8>>(0)?;
            sources.push((bytes, HeaderSource::Placement));
        }
        drop(placed);
        for (header, source) in sources {
            let decoded: p2panda_core::Header<Extensions> = decode(&header)?;
            let e = &decoded.extensions;
            if e.scope.domain != domain
                || e.author(&decoded.public_key) != Some(request.author)
                || !(request.from..=request.to).contains(&e.author_sequence)
            {
                return Err(Error::Corrupt("indexed placement source".into()));
            }
            candidates.push((decoded, header, source));
        }
        candidates.sort_by(|a, b| {
            a.0.extensions
                .author_sequence
                .cmp(&b.0.extensions.author_sequence)
                .then_with(|| a.1.cmp(&b.1))
        });
        let mut bytes = 0usize;
        let mut paths = tips::SealPaths::sealed(&seal);
        for (decoded, header, source) in candidates {
            let e = &decoded.extensions;
            if staged.contains(&decoded.hash()) {
                continue;
            }
            if source == HeaderSource::Payload
                && !matches!(
                    self.migration_membership(decoded.hash()).await,
                    Ok(None
                        | Some(MigrationMembership {
                            descriptor: Some(_),
                            ..
                        }))
                )
            {
                continue;
            }
            let chain = if source == HeaderSource::Placement {
                let Some(chain) = self.find_chain(e.chain).await? else {
                    continue;
                };
                if !paths
                    .path::<A>(self.graph_for(domain)?, e.tip)?
                    .admits(request.author, e.author_sequence)?
                {
                    continue;
                }
                chain
            } else {
                self.stored_chain(e.chain).await?
            };
            let offered = match self.standing(chain.credentials())? {
                Standing::Unrevoked => true,
                Standing::Departed { at } => {
                    self.written_before_departure(&decoded, request.seal, at)?
                }
                Standing::Distrusted => false,
            };
            if !offered {
                continue;
            }
            if headers.len() == MAX_PLACEMENTS {
                break;
            }
            let placement = Placement(header);
            if headers.contains(&placement) {
                continue;
            }
            let size = encode(&placement)?
                .len()
                .saturating_add(if chains.contains_key(&e.chain) {
                    0
                } else {
                    encode(chain.credentials())?.len()
                });
            if bytes.saturating_add(size) > PLACEMENT_BYTES {
                if headers.is_empty() {
                    return Err(denied("one placement exceeds the native frame quota"));
                }
                break;
            }
            bytes += size;
            chains
                .entry(e.chain)
                .or_insert_with(|| chain.credentials().clone());
            headers.insert(placement);
        }
        Ok(PlacementPage {
            headers: headers.into_iter().collect(),
            chains: chains.into_values().collect(),
        })
    }
    async fn receive_placements(
        &mut self,
        peer: Option<PublicKey>,
        request: PlacementRequest,
        placements: Vec<Placement>,
        chains: Vec<CredentialChain>,
    ) -> Result<PlacementAnswer, Error> {
        if placements.len() > MAX_PLACEMENTS || chains.len() > MAX_PLACEMENTS {
            return Err(denied("placement page quota"));
        }
        let chains = chains
            .into_iter()
            .map(|credentials| {
                crate::wire::Chain::new(credentials).map(|chain| (chain.digest(), chain))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let time = now()?;
        let (domain, seal) = self
            .graphs
            .iter()
            .find_map(|(domain, graph)| {
                graph
                    .seal_by_id(request.seal)
                    .ok()
                    .map(|seal| (*domain, seal.clone()))
            })
            .ok_or_else(|| denied("unknown seal"))?;
        let mark = self
            .resolved_frontier(&seal)?
            .iter()
            .find(|mark| mark.author == request.author)
            .map(|mark| mark.sequence)
            .ok_or_else(|| denied("placement outside the seal's frontier"))?;
        let custody = self.custody_scopes(time)?;
        let mut verified = Vec::new();
        let mut offered = Vec::new();
        let mut paths = tips::SealPaths::sealed(&seal);
        for Placement(bytes) in placements {
            let header = crate::wire::verified_header(&bytes)?;
            let e = &header.extensions;
            let chain = chains
                .get(&e.chain)
                .ok_or_else(|| denied(crate::wire::INCOMPLETE_FRAME))?;
            if e.scope.domain != domain
                || e.author(&header.public_key) != Some(request.author)
                || !(request.from..=request.to.min(mark)).contains(&e.author_sequence)
            {
                return Err(denied("placement outside its request"));
            }
            if !paths
                .path::<A>(self.graph_for(domain)?, e.tip)?
                .admits(request.author, e.author_sequence)?
            {
                return Err(denied("placement not inside the seal's state"));
            }
            self.sealed_placement_authority(&header, chain.credentials(), request.seal, time)?;
            offered.push(e.author_sequence);
            let needs_frame_itself = custody.contains(&e.scope)
                && self.holds(e.scope).await?
                && !self
                    .base_covers(e.scope, request.author, e.author_sequence)
                    .await?;
            if needs_frame_itself {
                continue;
            }
            verified.push((header, bytes, chain));
        }
        let mut stored = 0;
        transaction!(self, |inner| {
            stored = 0;
            for (header, bytes, chain) in &verified {
                if inner.place(domain, header, bytes).await? {
                    inner.keep_chain(chain).await?;
                    stored += 1;
                }
            }
            Ok(())
        })?;
        if let Some(peer) = peer {
            self.finalization_observation
                .reply(&self.known_peers, peer, request, offered.clone());
        }
        Ok(PlacementAnswer {
            request,
            offered,
            stored,
        })
    }
    pub(in crate::replica) async fn place_superseded(
        &self,
        header: &p2panda_core::Header<Extensions>,
        encoded: &[u8],
    ) -> Result<(), Error> {
        let e = &header.extensions;
        let Some(author) = e.author(&header.public_key) else {
            return Ok(());
        };
        let placed = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO secure_placements VALUES(?,?,?,?,?,?)",
                bindings(vec![
                    SqlValue::Blob(encode(&e.scope.domain)?),
                    writer_value(author),
                    SqlValue::Integer(
                        i64::try_from(e.author_sequence)
                            .map_err(|_| denied("author sequence overflow"))?,
                    ),
                    SqlValue::Blob(encode(&e.scope)?),
                    SqlValue::Blob(header.hash().as_bytes().to_vec()),
                    SqlValue::Blob(encoded.to_vec()),
                ]),
            )
            .await?;
        if placed == 0 {
            if let Some(known) = self
                .header_at(e.scope.domain, author, e.author_sequence, header.hash())
                .await?
                && known.hash() != header.hash()
            {
                self.record_equivocation(e.scope.domain, &known, header)
                    .await?;
            }
            return Ok(());
        }
        positions::insert(&self.conn, header, 2, false, false).await
    }
    #[cfg(test)]
    pub(crate) async fn place_superseded_for_test(
        &self,
        header: &p2panda_core::Header<Extensions>,
    ) -> Result<(), Error> {
        self.place_superseded(header, &header.to_bytes()).await
    }
    async fn place(
        &self,
        domain: Scope,
        header: &p2panda_core::Header<Extensions>,
        bytes: &[u8],
    ) -> Result<bool, Error> {
        let e = &header.extensions;
        let author = e
            .author(&header.public_key)
            .ok_or_else(|| denied("node author missing"))?;
        let hash = header.hash();
        if let Some(known) = self
            .header_at(domain, author, e.author_sequence, hash)
            .await?
        {
            if known.hash() != hash {
                self.record_equivocation(domain, &known, header).await?;
            }
            return Ok(false);
        }
        self.no_frames_intake(header).await?;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO secure_placements VALUES(?,?,?,?,?,?)",
                bindings(vec![
                    SqlValue::Blob(encode(&domain)?),
                    writer_value(author),
                    SqlValue::Integer(e.author_sequence as i64),
                    SqlValue::Blob(encode(&e.scope)?),
                    SqlValue::Blob(hash.as_bytes().to_vec()),
                    SqlValue::Blob(bytes.to_vec()),
                ]),
            )
            .await?;
        positions::insert(&self.conn, header, 2, false, false).await?;
        Ok(true)
    }
    async fn headers_at(
        &self,
        domain: Scope,
        author: WriterId,
        from: u64,
        to: u64,
    ) -> Result<Vec<(Vec<u8>, HeaderSource)>, Error> {
        let mut headers = Vec::new();
        let scopes = collect_rows(
            self.conn
                .query(
                    TABLES_WITH_HEADERS_OF_AUTHOR,
                    bindings(vec![writer_value(author)]),
                )
                .await?,
        )
        .await?;
        for scope in scopes {
            let [SqlValue::Blob(scope)] = scope.as_slice() else {
                return Err(Error::Corrupt("position scope".into()));
            };
            if decode::<ResourceScope>(scope)?.domain != domain {
                continue;
            }
            let found = collect_rows(self.conn.query(
                "SELECT o.header,length(o.body)>0 FROM secure_position_sources p JOIN secure_operations o ON o.hash=p.hash WHERE p.scope=?1 AND p.author=?2 AND p.sequence BETWEEN ?3 AND ?4 AND p.kind=0 UNION ALL SELECT v.header,0 FROM secure_position_sources p JOIN secure_voids v ON v.hash=p.hash WHERE p.scope=?1 AND p.author=?2 AND p.sequence BETWEEN ?3 AND ?4 AND p.kind=1",
                bindings(vec![
                    SqlValue::Blob(scope.clone()),
                    writer_value(author),
                    SqlValue::Integer(i64::try_from(from).map_err(|_| denied("placement sequence"))?),
                    SqlValue::Integer(i64::try_from(to).map_err(|_| denied("placement sequence"))?),
                ]),
            ).await?).await?;
            for record in found {
                let [SqlValue::Blob(header), SqlValue::Integer(body)] = record.as_slice() else {
                    return Err(Error::Corrupt("placement header".into()));
                };
                headers.push((
                    header.clone(),
                    if *body != 0 {
                        HeaderSource::Payload
                    } else {
                        HeaderSource::Void
                    },
                ));
            }
        }
        Ok(headers)
    }
    async fn header_at(
        &self,
        domain: Scope,
        author: WriterId,
        sequence: u64,
        incoming: Hash,
    ) -> Result<Option<p2panda_core::Header<Extensions>>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT header FROM secure_placements WHERE domain=? AND author=? AND sequence=?",
                    bindings(vec![
                        SqlValue::Blob(encode(&domain)?),
                        writer_value(author),
                        SqlValue::Integer(sequence as i64),
                    ]),
                )
                .await?,
        )
        .await?;
        if let Some([SqlValue::Blob(bytes)]) = records.first().map(Vec::as_slice) {
            return Ok(Some(decode(bytes)?));
        }
        let mut known = None;
        for (bytes, _) in self.headers_at(domain, author, sequence, sequence).await? {
            let header: p2panda_core::Header<Extensions> = decode(&bytes)?;
            let e = &header.extensions;
            if e.scope.domain == domain
                && e.author(&header.public_key) == Some(author)
                && e.author_sequence == sequence
                && known
                    .as_ref()
                    .is_none_or(|prior: &p2panda_core::Header<Extensions>| {
                        prior.hash() == incoming && header.hash() != incoming
                    })
            {
                known = Some(header);
            }
        }
        Ok(known)
    }
    #[cfg(test)]
    pub(crate) async fn place_verified_for_test(
        &self,
        header: &p2panda_core::Header<Extensions>,
    ) -> Result<bool, Error> {
        self.place(header.extensions.scope.domain, header, &header.to_bytes())
            .await
    }
    pub(super) async fn settle_placement(
        &self,
        header: &p2panda_core::Header<Extensions>,
    ) -> Result<(), Error> {
        let e = &header.extensions;
        let Some(author) = e.author(&header.public_key) else {
            return Ok(());
        };
        let domain = e.scope.domain;
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT header FROM secure_placements WHERE domain=? AND author=? AND sequence=?",
                    bindings(vec![
                        SqlValue::Blob(encode(&domain)?),
                        writer_value(author),
                        SqlValue::Integer(e.author_sequence as i64),
                    ]),
                )
                .await?,
        )
        .await?;
        let Some([SqlValue::Blob(bytes)]) = records.first().map(Vec::as_slice) else {
            return Ok(());
        };
        let placed: p2panda_core::Header<Extensions> = decode(bytes)?;
        if placed.hash() != header.hash() {
            self.record_equivocation(domain, &placed, header).await?;
        }
        self.conn
            .execute(
                "DELETE FROM secure_placements WHERE domain=? AND author=? AND sequence=?",
                bindings(vec![
                    SqlValue::Blob(encode(&domain)?),
                    writer_value(author),
                    SqlValue::Integer(e.author_sequence as i64),
                ]),
            )
            .await?;
        Ok(())
    }
    async fn record_equivocation(
        &self,
        domain: Scope,
        first: &p2panda_core::Header<Extensions>,
        second: &p2panda_core::Header<Extensions>,
    ) -> Result<(), Error> {
        let e = &first.extensions;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO secure_equivocations VALUES(?,?,?,?,?)",
                bindings(vec![
                    SqlValue::Blob(encode(&domain)?),
                    writer_value(writer(&first.public_key)),
                    SqlValue::Integer(e.author_sequence as i64),
                    SqlValue::Blob(encode(first)?),
                    SqlValue::Blob(encode(second)?),
                ]),
            )
            .await?;
        Ok(())
    }
    async fn has_placements(&self, domain: Scope) -> Result<bool, Error> {
        let mut positions = self
            .conn
            .query(
                "SELECT 1 FROM secure_placements WHERE domain=? LIMIT 1",
                [encode(&domain)?],
            )
            .await?;
        Ok(positions.next().await?.is_some())
    }
    pub(super) async fn prune_placements(
        &self,
        seal: &rocky_credentials::SignedSeal,
        credential_time: u64,
        reader_depth: Option<i64>,
    ) -> Result<(), Error> {
        let domain = seal.statement.scope;
        if !self.has_placements(domain).await? {
            return Ok(());
        }
        let mut needed: Option<BTreeMap<WriterId, u64>> = None;
        for (scope, id) in self.readiness_scopes_at(domain, credential_time).await? {
            let deferred = self.deferred_at(scope, seal).await?;
            let id = match id {
                Some(id) => id,
                None if deferred => self.scope_id(scope).await?,
                None => return Ok(()),
            };
            let base = self
                .checkpoint_record(id, true)
                .await?
                .and_then(|record| record.signed);
            let publishes = base.as_ref().is_some_and(|signed| {
                signed.statement.seal.is_some()
                    && (self.lists_checkpoints() || self.owns_key(signed.signer()))
            });
            let verified = match reader_depth {
                Some(depth) => self.cut_at(id, depth).await?.is_some(),
                _ => false,
            };
            if !publishes
                && (verified
                    || (deferred
                        && !self.has_pruned_prefix(scope).await?
                        && !self
                            .replay_has_gaps(scope, id, seal, credential_time)
                            .await?))
            {
                self.merge_position_anchor(id, &self.resolved_frontier(seal)?)
                    .await?;
            } else if base.is_none_or(|signed| signed.statement.seal.is_none()) {
                self.anchor_seal_coverage(scope, id).await?;
            }
            let starts = self.seal_starts(Some(id), None, &[]).await?;
            if let Some(first) = &mut needed {
                first.retain(|author, next| {
                    let Some(start) = starts.get(author) else {
                        return false;
                    };
                    *next = (*next).min(*start);
                    true
                });
            } else {
                needed = Some(starts);
            }
        }
        let mut removed = false;
        for (author, next) in needed.into_iter().flatten() {
            removed |= self
                .conn
                .execute(
                    "DELETE FROM secure_placements WHERE domain=? AND author=? AND sequence<?",
                    bindings(vec![
                        SqlValue::Blob(encode(&domain)?),
                        writer_value(author),
                        SqlValue::Integer(i64::try_from(next).unwrap_or(i64::MAX)),
                    ]),
                )
                .await?
                > 0;
        }
        if removed {
            self.sweep_chains().await?;
        }
        Ok(())
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn wanted_placements(&self) -> Result<Vec<PlacementRequest>, Error> {
        self.wanted_placements_after(&[]).await
    }
    pub(crate) async fn wanted_placements_after(
        &self,
        after_bases_at: &[Commitment],
    ) -> Result<Vec<PlacementRequest>, Error> {
        let plan = {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            let Some((domain, _)) = inner.workspace.followed.clone() else {
                return Ok(Vec::new());
            };
            inner.placement_plan(domain, after_bases_at).await?
        };
        let mut requests: Vec<PlacementRequest> = Vec::new();
        for (at, seal, previous) in &plan.checks {
            let id = seal.id().map_err(credential)?;
            let mut gaps = BTreeSet::new();
            for (scope, scope_id) in &plan.scopes {
                if plan.introductions.before_table(scope.table, Some(*at)) {
                    continue;
                }
                rocky_platform::task::yield_now().await;
                let inner = self.inner.lock(crate::replica::Class::Background).await;
                let plan_outdated =
                    (inner.authority, inner.workspace.tip) != (plan.authority, plan.tip);
                if plan_outdated {
                    return Ok(requests);
                }
                let previous = previous
                    .as_ref()
                    .filter(|_| !plan.unverified.contains(scope));
                let starts = inner
                    .seal_starts(
                        *scope_id,
                        previous,
                        plan.introductions.frontier(scope.table, Some(*at)),
                    )
                    .await?;
                gaps.extend(
                    inner
                        .blocking_gaps(
                            inner.resolved_frontier(seal)?.as_ref(),
                            &starts,
                            *scope,
                            &plan.held,
                            &plan.last,
                            MAX_REQUESTS * MAX_PLACEMENTS,
                        )
                        .await?,
                );
            }
            for (author, position) in gaps {
                if requests.iter().any(|request| {
                    request.author == author && (request.from..=request.to).contains(&position)
                }) {
                    continue;
                }
                if let Some(request) = requests.last_mut()
                    && request.seal == id
                    && request.author == author
                    && request.to + 1 == position
                    && position - request.from < MAX_PLACEMENTS as u64
                {
                    request.to = position;
                    continue;
                }
                if requests.len() == MAX_REQUESTS {
                    return Ok(requests);
                }
                requests.push(PlacementRequest {
                    seal: id,
                    author,
                    from: position,
                    to: position,
                });
            }
        }
        Ok(requests)
    }
    pub async fn placement_page(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        request: PlacementRequest,
    ) -> Result<PlacementPage, Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .placement_page(peer, credentials, request)
            .await
    }
    pub async fn receive_placements(
        &self,
        request: PlacementRequest,
        page: PlacementPage,
    ) -> Result<usize, Error> {
        let answer = self.receive_placements_from(None, request, page).await?;
        Ok(answer.stored)
    }
    pub(crate) async fn receive_placements_from(
        &self,
        peer: impl Into<Option<PublicKey>>,
        request: PlacementRequest,
        page: PlacementPage,
    ) -> Result<PlacementAnswer, Error> {
        let peer = peer.into();
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let answer = inner
            .receive_placements(peer, request, page.headers, page.chains)
            .await?;
        if answer.stored > 0 {
            inner.publish_revision().await?;
        }
        Ok(answer)
    }
    pub async fn equivocations(&self) -> Result<usize, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        match rows(&inner.conn, "SELECT count(*) FROM secure_equivocations")
            .await?
            .first()
            .map(Vec::as_slice)
        {
            Some([SqlValue::Integer(count)]) => Ok(*count as usize),
            _ => Err(Error::Corrupt("equivocations".into())),
        }
    }
}
