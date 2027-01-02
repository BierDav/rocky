use super::*;
use crate::replica::authority;
use rocky_credentials::{AuthorMark, PeerId};

pub(in crate::replica) const SCHEMA: &[&str] = &[
    "CREATE TABLE secure_follow_reports(peer BLOB PRIMARY KEY,tip BLOB NOT NULL,membership BLOB,reported_at INTEGER NOT NULL) WITHOUT ROWID",
];
pub(in crate::replica) const PEERS_WITH_REPORTS: &str =
    "SELECT peer FROM secure_follow_reports ORDER BY peer";

#[derive(Clone, Copy, PartialEq, Eq)]
struct Followed {
    tip: TipId,
    membership: Commitment,
}

struct FollowReport {
    tip: TipId,
    membership: Option<Commitment>,
    reported_at: u64,
}

#[derive(Clone, Copy)]
struct Sought {
    known: Option<usize>,
    finalized: Option<usize>,
    enough: usize,
}

pub struct AwaitedDevice {
    pub node: PublicKey,
    pub last_report: Option<u64>,
}

#[derive(Default)]
pub(in crate::replica) struct FollowReports {
    heard: BTreeMap<PeerId, TipId>,
    accepted: BTreeMap<PeerId, Followed>,
}
impl FollowReports {
    fn unaccepted(&self, peer: PeerId, membership: Commitment) -> Option<Followed> {
        let tip = *self.heard.get(&peer)?;
        let followed = Followed { tip, membership };
        (self.accepted.get(&peer) != Some(&followed)).then_some(followed)
    }
}

pub(in crate::replica) struct KeptLog {
    pub(in crate::replica) author: PublicKey,
    pub(in crate::replica) from: i64,
}

pub(in crate::replica) struct NotKept {
    pub(in crate::replica) condition: String,
    pub(in crate::replica) values: Vec<SqlValue>,
}
impl NotKept {
    pub(in crate::replica) fn among(kept: &[KeptLog]) -> Self {
        Self {
            condition: " AND NOT(o.author=? AND o.sequence>=?)".repeat(kept.len()),
            values: kept
                .iter()
                .flat_map(|log| {
                    [
                        SqlValue::Blob(log.author.as_bytes().to_vec()),
                        SqlValue::Integer(log.from),
                    ]
                })
                .collect(),
        }
    }
}

fn stored_as(domain: Scope) -> String {
    format!("safe-seal/{}", rocky_core::domain_label(&domain))
}

impl<A: RowApplication> Inner<A> {
    fn membership_digest(&self) -> Result<Commitment, Error> {
        let known = &self.config.revocations;
        known.exchange_digest(now()?).map_err(credential)
    }
    async fn own_logs_of(&self, scope: ResourceScope) -> Result<Vec<PublicKey>, Error> {
        let logs = collect_rows(
            self.conn
                .query(
                    "SELECT author FROM secure_own_logs WHERE scope=? AND authored>0",
                    [encode(&scope)?],
                )
                .await?,
        )
        .await?;
        logs.iter()
            .map(|log| match log.as_slice() {
                [SqlValue::Blob(author)] => checkpoint::key_of(author),
                _ => Err(Error::Corrupt("own log".into())),
            })
            .collect()
    }
    fn devices_that_count(&self) -> Result<Option<BTreeSet<PublicKey>>, Error> {
        let known = &self.config.revocations;
        let own = self.config.node.public_key();
        let mut lists_devices = false;
        let mut devices = BTreeSet::new();
        for certificate in known.certificates() {
            lists_devices = true;
            let node = certificate.capability.subject;
            let extended = certificate.capability.extended().map_err(credential)?;
            if node != own
                && !extended.line_signer
                && !known.ends_device_of(certificate.issuer, node)
            {
                devices.insert(node);
            }
        }
        Ok(lists_devices.then_some(devices))
    }
    async fn stored_report(&self, peer: PeerId) -> Result<Option<FollowReport>, Error> {
        let stored = collect_rows(
            self.conn
                .query(
                    "SELECT tip,membership,reported_at FROM secure_follow_reports WHERE peer=?",
                    [peer.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?;
        match stored.first().map(Vec::as_slice) {
            None => Ok(None),
            Some(
                [
                    SqlValue::Blob(tip),
                    membership,
                    SqlValue::Integer(reported_at),
                ],
            ) => Ok(Some(FollowReport {
                tip: decode(tip)?,
                membership: match membership {
                    SqlValue::Blob(digest) => Some(checkpoint::row_of(digest)?),
                    SqlValue::Null => None,
                    _ => return Err(Error::Corrupt("follow report membership".into())),
                },
                reported_at: u64::try_from(*reported_at)
                    .map_err(|_| Error::Corrupt("follow report time".into()))?,
            })),
            Some(_) => Err(Error::Corrupt("follow report".into())),
        }
    }
    fn reached_no_less(&self, tip: TipId, before: TipId) -> Result<bool, Error> {
        let Some((domain, _)) = &self.workspace.followed else {
            return Ok(false);
        };
        if !self.graphs.contains_key(domain) {
            return Ok(false);
        }
        let path = self.followed_path(*domain)?;
        let position = |tip| path.places.get(&tip).map(|place| place.index);
        Ok(position(tip).is_some_and(|at| position(before).is_none_or(|old| at >= old)))
    }
    fn came_back_with_less(&self, tip: TipId, before: TipId) -> Result<bool, Error> {
        if tip == before || self.reached_no_less(tip, before)? {
            return Ok(false);
        }
        let Some((domain, _)) = &self.workspace.followed else {
            return Ok(true);
        };
        let Some(graph) = self.graphs.get(domain) else {
            return Ok(true);
        };
        let both_known = [before, tip].iter().all(|tip| graph.schema(*tip).is_ok());
        Ok(!both_known || !graph.succeeds(before, tip).map_err(credential)?)
    }
    pub(in crate::replica) async fn hear_followed_tip(
        &mut self,
        peer: PeerId,
        tip: TipId,
    ) -> Result<(), Error> {
        let stored = self.stored_report(peer).await?;
        if let Some(stored) = stored.filter(|stored| stored.membership.is_some())
            && self.came_back_with_less(tip, stored.tip)?
        {
            transaction!(@keeping_frontier_cache self, |inner| {
                inner
                    .conn
                    .execute(
                        "UPDATE secure_follow_reports SET membership=NULL WHERE peer=?",
                        [peer.as_bytes().to_vec()],
                    )
                    .await?;
                Ok(())
            })?;
            self.follow_reports.accepted.remove(&peer);
        }
        self.follow_reports.heard.insert(peer, tip);
        Ok(())
    }
    async fn accept_report(&mut self, node: PublicKey, followed: Followed) -> Result<(), Error> {
        let peer = PeerId::of(node);
        let counts = self
            .devices_that_count()?
            .is_some_and(|devices| devices.contains(&node));
        let stored = self.stored_report(peer).await?;
        if let Some(stored) = &stored
            && !self.reached_no_less(followed.tip, stored.tip)?
        {
            return Ok(());
        }
        if counts
            && stored.is_none_or(|stored| {
                stored.tip != followed.tip || stored.membership != Some(followed.membership)
            })
        {
            let reported_at =
                i64::try_from(now()?).map_err(|_| Error::Corrupt("follow report time".into()))?;
            transaction!(@keeping_frontier_cache self, |inner| {
                inner
                    .conn
                    .execute(
                        "INSERT OR REPLACE INTO secure_follow_reports VALUES(?,?,?,?)",
                        bindings(vec![
                            SqlValue::Blob(peer.as_bytes().to_vec()),
                            SqlValue::Blob(encode(&followed.tip)?),
                            SqlValue::Blob(followed.membership.to_vec()),
                            SqlValue::Integer(reported_at),
                        ]),
                    )
                    .await?;
                Ok(())
            })?;
        }
        self.follow_reports.accepted.insert(peer, followed);
        Ok(())
    }
    fn followed_through(&self, domain: Scope, tip: TipId) -> Result<Option<usize>, Error> {
        let graph = self.graph_for(domain)?;
        let path = self.followed_path(domain)?;
        let mut tip = tip;
        for _ in 0..=graph.seals().len() {
            let Ok(Some(seal)) = graph.parent_seal(tip) else {
                return Ok(None);
            };
            if let Some(at) = path.indices.get(&seal.id().map_err(credential)?) {
                return Ok(Some(*at));
            }
            tip = seal.statement.tip;
        }
        Ok(None)
    }
    async fn stored_safe_seal(&self, domain: Scope) -> Result<Option<Commitment>, Error> {
        authority::read_entry(&self.conn, &stored_as(domain))
            .await?
            .map(|(seal, _)| checkpoint::row_of(&seal))
            .transpose()
    }
    pub(in crate::replica) async fn safe_seal(
        &self,
        domain: Scope,
    ) -> Result<Option<Commitment>, Error> {
        match self.stored_safe_seal(domain).await? {
            Some(seal) if self.path_index(domain, seal)?.is_some() => Ok(Some(seal)),
            _ => Ok(None),
        }
    }
    async fn followed_by_signature(
        &self,
        domain: Scope,
        device: PublicKey,
        (known, finalized): (Option<usize>, usize),
    ) -> Result<Option<usize>, Error> {
        let graph = self.graph_for(domain)?;
        let path = self.followed_path(domain)?;
        let signed_by_it = |link: &Option<rocky_credentials::ChainLink>| {
            link.as_ref().is_some_and(|link| link.lane == device)
        };
        let mut through = None;
        for at in (known.map_or(0, |at| at + 1)..=finalized).rev() {
            let listed = graph.checkpoints_at(path.ids[at]).map_err(credential)?;
            if signed_by_it(&path.seals[at].link)
                || listed.iter().any(|record| signed_by_it(&record.link))
            {
                through = Some(at);
                break;
            }
        }
        let marks = self.resolved_frontier(&path.seals[finalized])?;
        let Some(sealed) = mark_of(&marks, &device) else {
            return Ok(through);
        };
        for (scope, _) in self.domain_scopes(domain).await? {
            let beyond = self.first_entry_beyond(scope, device, Some(sealed)).await?;
            if let Some(header) = self.last_entry_before(scope, device, beyond).await? {
                through = through.max(self.followed_through(domain, header.extensions.tip)?);
            }
        }
        Ok(through)
    }
    async fn entry_at_or_after(
        &self,
        scope: ResourceScope,
        author: PublicKey,
        sequence: i64,
    ) -> Result<Option<p2panda_core::Header<Extensions>>, Error> {
        self.entry_found_by(
            "SELECT header FROM secure_operations WHERE author=? AND scope=? AND sequence>=? ORDER BY sequence LIMIT 1",
            (scope, author),
            sequence,
        )
        .await
    }
    async fn last_entry_before(
        &self,
        scope: ResourceScope,
        author: PublicKey,
        sequence: Option<i64>,
    ) -> Result<Option<p2panda_core::Header<Extensions>>, Error> {
        self.entry_found_by(
            "SELECT header FROM secure_operations WHERE author=? AND scope=? AND sequence<? ORDER BY sequence DESC LIMIT 1",
            (scope, author),
            sequence.unwrap_or(i64::MAX),
        )
        .await
    }
    async fn entry_found_by(
        &self,
        sql: &str,
        (scope, author): (ResourceScope, PublicKey),
        sequence: i64,
    ) -> Result<Option<p2panda_core::Header<Extensions>>, Error> {
        let found = collect_rows(
            self.conn
                .query(
                    sql,
                    bindings(vec![
                        SqlValue::Blob(author.as_bytes().to_vec()),
                        SqlValue::Blob(encode(&scope)?),
                        SqlValue::Integer(sequence),
                    ]),
                )
                .await?,
        )
        .await?;
        match found.first().map(Vec::as_slice) {
            Some([SqlValue::Blob(header)]) => Ok(Some(decode(header)?)),
            None => Ok(None),
            Some(_) => Err(Error::Corrupt("retained operation".into())),
        }
    }
    pub(in crate::replica) async fn advance_safe_seal(
        &mut self,
        domain: Scope,
    ) -> Result<(), Error> {
        let (Some(devices), true) = (
            self.devices_that_count()?,
            self.graphs.contains_key(&domain),
        ) else {
            return Ok(());
        };
        let path = self.followed_path(domain)?;
        let known = match self.stored_safe_seal(domain).await? {
            Some(seal) => self.path_index(domain, seal)?,
            None => None,
        };
        let Some(newest) = path.ids.len().checked_sub(1).filter(|at| known < Some(*at)) else {
            return Ok(());
        };
        let revocations = &self.config.revocations;
        if self
            .graph_for(domain)?
            .misses_a_statement_named_by(revocations)
            .map_err(credential)?
        {
            return Ok(());
        }
        let membership = self.membership_digest()?;
        let finalized = match self.latest_finalized_on_path(domain).await? {
            Some(seal) => self.path_index(domain, seal)?,
            None => None,
        };
        let mut safe = newest;
        for device in devices {
            let through = self
                .last_followed_by(
                    domain,
                    device,
                    membership,
                    Sought {
                        known,
                        finalized,
                        enough: safe,
                    },
                )
                .await?;
            match through.filter(|at| known < Some(*at)) {
                Some(at) => safe = safe.min(at),
                None => return Ok(()),
            }
        }
        let seal = path.ids[safe];
        transaction!(self, |inner| {
            let key = stored_as(domain);
            authority::apply_entries(
                &inner.conn,
                &[(key.as_str(), Some(seal.as_slice()))],
                now()?,
            )
            .await
        })
    }
    async fn last_followed_by(
        &self,
        domain: Scope,
        device: PublicKey,
        membership: Commitment,
        sought: Sought,
    ) -> Result<Option<usize>, Error> {
        let reported = match self.stored_report(PeerId::of(device)).await? {
            Some(FollowReport {
                membership: None, ..
            }) => return Ok(None),
            Some(report) if report.membership == Some(membership) => {
                let path = self.followed_path(domain)?;
                path.places
                    .get(&report.tip)
                    .and_then(|place| place.index.checked_sub(1))
            }
            _ => None,
        };
        match sought.finalized.filter(|_| reported < Some(sought.enough)) {
            Some(finalized) => Ok(reported.max(
                self.followed_by_signature(domain, device, (sought.known, finalized))
                    .await?,
            )),
            None => Ok(reported),
        }
    }
    async fn devices_keeping_own_entries(
        &self,
        domain: Scope,
    ) -> Result<Vec<AwaitedDevice>, Error> {
        let Some(newest) = self.latest_finalized_on_path(domain).await? else {
            return Ok(Vec::new());
        };
        let Some(finalized) = self.path_index(domain, newest)? else {
            return Ok(Vec::new());
        };
        let confirmed = self.safe_seal(domain).await?;
        let safe = match confirmed {
            Some(seal) => self.path_index(domain, seal)?,
            None => None,
        };
        if safe >= Some(finalized) || !self.wrote_between(domain, confirmed, newest).await? {
            return Ok(Vec::new());
        }
        let membership = self.membership_digest()?;
        let mut waiting = Vec::new();
        for device in self.devices_that_count()?.unwrap_or_default() {
            let through = self
                .last_followed_by(
                    domain,
                    device,
                    membership,
                    Sought {
                        known: safe,
                        finalized: Some(finalized),
                        enough: finalized,
                    },
                )
                .await?;
            if safe.max(through) < Some(finalized) {
                let report = self.stored_report(PeerId::of(device)).await?;
                waiting.push(AwaitedDevice {
                    node: device,
                    last_report: report.map(|report| report.reported_at),
                });
            }
        }
        Ok(waiting)
    }
    async fn wrote_between(
        &self,
        domain: Scope,
        safe: Option<Commitment>,
        sealed: Commitment,
    ) -> Result<bool, Error> {
        let safe = self.marks_of(domain, safe)?;
        let sealed = self.marks_of(domain, Some(sealed))?;
        for scope in self.scopes_written_here(domain).await? {
            for author in self.own_logs_of(scope).await? {
                let [unsafe_from, unsealed_from] = [
                    self.first_entry_beyond(scope, author, mark_of(&safe, &author))
                        .await?,
                    self.first_entry_beyond(scope, author, mark_of(&sealed, &author))
                        .await?,
                ];
                if unsafe_from != unsealed_from {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    async fn scopes_written_here(&self, domain: Scope) -> Result<Vec<ResourceScope>, Error> {
        let written = collect_rows(
            self.conn
                .query(
                    "SELECT DISTINCT scope FROM secure_own_logs WHERE authored>0",
                    (),
                )
                .await?,
        )
        .await?;
        let mut scopes = Vec::new();
        for record in written {
            let [SqlValue::Blob(scope)] = record.as_slice() else {
                return Err(Error::Corrupt("own log".into()));
            };
            let scope: ResourceScope = decode(scope)?;
            if scope.domain == domain {
                scopes.push(scope);
            }
        }
        Ok(scopes)
    }
    fn marks_of(
        &self,
        domain: Scope,
        seal: Option<Commitment>,
    ) -> Result<Arc<[AuthorMark]>, Error> {
        let Some(seal) = seal else {
            return Ok(Arc::default());
        };
        let graph = self.graph_for(domain)?;
        self.resolved_frontier(graph.seal_by_id(seal).map_err(credential)?)
    }
    pub(in crate::replica) async fn own_entries_to_keep(
        &self,
        scope: ResourceScope,
    ) -> Result<Vec<KeptLog>, Error> {
        let mut kept = Vec::new();
        #[cfg(any(test, feature = "test-support"))]
        if self.own_entries_go_with_their_base {
            return Ok(kept);
        }
        if self.devices_that_count()?.is_none() || !self.graphs.contains_key(&scope.domain) {
            return Ok(kept);
        }
        let safe = self.marks_of(scope.domain, self.safe_seal(scope.domain).await?)?;
        for author in self.own_logs_of(scope).await? {
            let from = self
                .first_entry_beyond(scope, author, mark_of(&safe, &author))
                .await?;
            if let Some(from) = from {
                kept.push(KeptLog { author, from });
            }
        }
        Ok(kept)
    }
    async fn first_entry_beyond(
        &self,
        scope: ResourceScope,
        author: PublicKey,
        sealed: Option<u64>,
    ) -> Result<Option<i64>, Error> {
        let sequence = |header: p2panda_core::Header<Extensions>| {
            i64::try_from(header.seq_num).map_err(|_| Error::Corrupt("log sequence".into()))
        };
        let Some(last) = self.last_entry_before(scope, author, None).await? else {
            return Ok(None);
        };
        let mut end = sequence(last)? + 1;
        let (mut start, mut first) = (0, None);
        while start < end {
            let middle = start + (end - start) / 2;
            match self.entry_at_or_after(scope, author, middle).await? {
                Some(header) if Some(header.extensions.author_sequence) <= sealed => {
                    start = sequence(header)? + 1;
                }
                Some(header) => {
                    first = Some(sequence(header)?);
                    end = middle;
                }
                None => end = middle,
            }
        }
        Ok(first)
    }
}

fn mark_of(marks: &[AuthorMark], author: &PublicKey) -> Option<u64> {
    let writer = crate::writer::writer(author);
    marks
        .binary_search_by_key(&writer, |mark| mark.author)
        .ok()
        .map(|at| marks[at].sequence)
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn devices_holding_back_relief(&self) -> Result<Vec<AwaitedDevice>, Error> {
        let inner = self.inner.lock(Class::Background).await;
        let used = inner.budgeted_bytes().await?;
        if used < checkpoint::relief_due_at(inner.limits.hard_bytes as u64) {
            return Ok(Vec::new());
        }
        match inner.workspace.followed {
            Some((domain, _)) => inner.devices_keeping_own_entries(domain).await,
            None => Ok(Vec::new()),
        }
    }
    pub(crate) async fn may_lack_members_of(&self, peer: PublicKey) -> Result<bool, Error> {
        let inner = self.inner.lock(Class::Background).await;
        let membership = inner.membership_digest()?;
        let waiting = inner
            .follow_reports
            .unaccepted(PeerId::of(peer), membership);
        Ok(waiting.is_some())
    }
    pub(crate) async fn knows_all_members_of(&self, peer: PublicKey) -> Result<(), Error> {
        let mut inner = self.inner.lock(Class::Background).await;
        let membership = inner.membership_digest()?;
        let reported = inner
            .follow_reports
            .unaccepted(PeerId::of(peer), membership);
        let Some(followed) = reported else {
            return Ok(());
        };
        inner.accept_report(peer, followed).await?;
        let Some((domain, _)) = inner.workspace.followed else {
            return Ok(());
        };
        inner.advance_safe_seal(domain).await
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn let_own_entries_go_with_their_base(&self) {
        let mut inner = self.inner.lock(Class::Background).await;
        inner.own_entries_go_with_their_base = true;
    }
}
