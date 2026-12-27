use super::*;
mod candidate;
pub use candidate::TipCandidate;
mod opening;
pub(super) use opening::{OpeningTips, verify_history};
pub(super) mod refresh;
#[cfg(test)]
mod seal_paths_tests;
use rocky_core::Scope;
use rocky_credentials::{
    SealDecision, SignedBookmarkMove, SignedCheckpointRecord, SignedSeal, SignedTipOpening,
    TipGraph,
};
use std::collections::BTreeMap;

#[cfg(test)]
thread_local! {
    pub(crate) static VISITED_TIPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

type SealFrontier = Arc<[rocky_credentials::AuthorMark]>;

pub(crate) const MAX_TIP_STATEMENT_BYTES: usize = SECURE_MESSAGE_BYTES - 1024;

#[cfg(test)]
thread_local! {
    pub(crate) static ORDER_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static STORED_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static VERIFICATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static LISTED_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) struct StatementPage(Vec<Vec<SqlValue>>);

impl StatementPage {
    pub(crate) fn decode(self) -> Result<Vec<TipStatement>, Error> {
        self.0
            .into_iter()
            .map(|record| match record.as_slice() {
                [SqlValue::Blob(bytes)] => decode_bounded(bytes, MAX_TIP_STATEMENT_BYTES),
                _ => Err(Error::Corrupt("tip statement".into())),
            })
            .collect()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum TipRecord<'a> {
    Seal(&'a SignedSeal),
    Opening(&'a SignedTipOpening),
    Checkpoint(&'a SignedCheckpointRecord),
    Bookmark(&'a SignedBookmarkMove),
}

impl<'a> TipRecord<'a> {
    pub(crate) fn all(graph: &'a TipGraph) -> impl Iterator<Item = Self> {
        graph
            .seals()
            .iter()
            .map(Self::Seal)
            .chain(graph.openings().iter().map(Self::Opening))
            .chain(graph.moves().iter().map(Self::Bookmark))
            .chain(graph.checkpoints().iter().map(Self::Checkpoint))
    }

    pub(crate) fn id(self) -> Result<Commitment, Error> {
        match self {
            Self::Seal(s) => s.id(),
            Self::Opening(s) => s.id(),
            Self::Checkpoint(s) => s.id(),
            Self::Bookmark(s) => s.id(),
        }
        .map_err(credential)
    }

    pub(crate) fn statement(self) -> TipStatement {
        match self {
            Self::Seal(s) => TipStatement::Seal(s.clone()),
            Self::Opening(s) => TipStatement::Opening(s.clone()),
            Self::Checkpoint(s) => TipStatement::Checkpoint(Box::new(s.clone())),
            Self::Bookmark(s) => TipStatement::Bookmark(s.clone()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Dependency {
    Statement(Commitment),
    Seal(rocky_core::Scope, rocky_core::TipId),
}

impl TipRecord<'_> {
    fn chain_place(self) -> Option<(PublicKey, rocky_credentials::ChainLink)> {
        let (link, chain) = match self {
            Self::Seal(s) => (s.link, &s.endorsement().chain),
            Self::Opening(s) => (s.link, &s.endorsement().chain),
            Self::Bookmark(s) => (s.link, &s.endorsement().chain),
            Self::Checkpoint(s) => (s.link, &s.endorsement().chain),
        };
        Some((
            rocky_credentials::Endorsement::claimed_signer_of(chain)?,
            link?,
        ))
    }
    pub(crate) fn dependencies(
        self,
        graph: &rocky_credentials::TipGraph,
    ) -> Result<Vec<Dependency>, Error> {
        let mut needs = Vec::with_capacity(3);
        let mut tip = |tip: rocky_core::TipId| {
            if tip != graph.genesis() {
                needs.push(Dependency::Statement(tip.0));
            }
        };
        let link = match self {
            Self::Seal(seal) => {
                tip(seal.statement.tip);
                seal.link
            }
            Self::Opening(opening) => {
                needs.push(Dependency::Statement(opening.statement.seal));
                opening.link
            }
            Self::Checkpoint(record) => {
                needs.push(Dependency::Statement(record.statement.seal));
                record.link
            }
            Self::Bookmark(bookmark) => {
                let from = bookmark.statement.from;
                let to = bookmark.statement.to;
                for endpoint in [from, to].into_iter().flatten() {
                    tip(endpoint);
                }
                if let (Some(from), Some(to)) = (from, to)
                    && !graph.continues_any(from, to).map_err(credential)?
                {
                    needs.push(Dependency::Seal(graph.scope, from));
                }
                bookmark.link
            }
        };
        if let Some(previous) = link.and_then(|link| link.previous) {
            needs.push(Dependency::Statement(previous));
        }
        Ok(needs)
    }

    fn check_dependencies(
        self,
        graph: &TipGraph,
        staged: &BTreeSet<Commitment>,
    ) -> Result<(), Error> {
        if staged.is_empty() && !matches!(self, Self::Bookmark(_)) {
            return Ok(());
        }
        for dependency in self.dependencies(graph)? {
            let private = match dependency {
                Dependency::Statement(id) => staged.contains(&id),
                Dependency::Seal(_, tip) => {
                    let seals = graph.seals_of(tip).map_err(credential)?;
                    if seals.is_empty() {
                        return Err(denied(
                            "backward or sideways move needs a seal of the tip it leaves",
                        ));
                    }
                    seals.iter().all(|id| staged.contains(id))
                }
            };
            if private {
                return Err(Error::Application(Box::new(MigrationPending)));
            }
        }
        Ok(())
    }
}

pub(super) fn graph_statements(graph: &TipGraph) -> Vec<TipStatement> {
    TipRecord::all(graph).map(TipRecord::statement).collect()
}

pub(super) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS secure_tip_graphs(scope BLOB PRIMARY KEY,genesis BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_tip_statements(digest BLOB PRIMARY KEY,statement BLOB NOT NULL,staged INTEGER NOT NULL DEFAULT 0 CHECK(staged IN(0,1))) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS secure_listed_tips ON secure_tip_statements(staged,digest)",
    "CREATE TABLE IF NOT EXISTS secure_followed_tip(id INTEGER PRIMARY KEY CHECK(id=1),scope BLOB NOT NULL,bookmark TEXT NOT NULL,tip BLOB NOT NULL,manifest BLOB NOT NULL)",
    "CREATE TABLE IF NOT EXISTS secure_node_tips(scope BLOB NOT NULL,node BLOB NOT NULL,tip BLOB NOT NULL,PRIMARY KEY(scope,node)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS secure_line_nodes(line BLOB PRIMARY KEY,node BLOB NOT NULL UNIQUE) WITHOUT ROWID",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TipStatement {
    Seal(SignedSeal),
    Opening(SignedTipOpening),
    Bookmark(SignedBookmarkMove),
    Checkpoint(Box<SignedCheckpointRecord>),
}
#[derive(Clone, Copy)]
pub(in crate::replica) enum TipOrigin<'a> {
    Received(Option<(&'a CredentialChain, &'a CredentialChain)>),
    Published,
}

impl TipStatement {
    pub fn id(&self) -> Result<Commitment, Error> {
        if encode(self)?.len() > MAX_TIP_STATEMENT_BYTES {
            return Err(Error::Quota {
                resource: "tip statement",
                limit: MAX_TIP_STATEMENT_BYTES,
            });
        }
        self.record().id()
    }
    pub(crate) fn record(&self) -> TipRecord<'_> {
        match self {
            Self::Seal(s) => TipRecord::Seal(s),
            Self::Opening(s) => TipRecord::Opening(s),
            Self::Bookmark(s) => TipRecord::Bookmark(s),
            Self::Checkpoint(s) => TipRecord::Checkpoint(s),
        }
    }
    pub fn scope(&self) -> Scope {
        match self {
            Self::Seal(s) => s.statement.scope,
            Self::Opening(s) => s.statement.scope,
            Self::Bookmark(s) => s.statement.scope,
            Self::Checkpoint(s) => s.statement.scope,
        }
    }
    pub fn chain_place(&self) -> Option<(PublicKey, rocky_credentials::ChainLink)> {
        self.record().chain_place()
    }
    pub fn append(&self, graph: &mut TipGraph) {
        match self {
            Self::Seal(s) => graph.push_seal(s.clone()),
            Self::Opening(s) => graph.push_opening(s.clone()),
            Self::Bookmark(s) => graph.push_move(s.clone()),
            Self::Checkpoint(s) => graph.push_checkpoint((**s).clone()),
        }
    }
    pub(in crate::replica) fn verify(
        &self,
        publisher: PublicKey,
        graph: &TipGraph,
        current: Option<(&RevocationSet, u64)>,
    ) -> Result<(), Error> {
        #[cfg(test)]
        VERIFICATIONS.update(|n| n + 1);
        #[cfg(any(test, feature = "test-support"))]
        HistoryCost::count(|c| match current {
            None => c.historic_checks += 1,
            Some(_) => c.current_checks += 1,
        });
        match (self, current) {
            (Self::Seal(s), Some((r, t))) => s.verify_current(publisher, graph, r, t),
            (Self::Opening(s), Some((r, t))) => s.verify_current(publisher, graph, r, t),
            (Self::Bookmark(s), Some((r, t))) => s.verify_current(publisher, graph, r, t),
            (Self::Checkpoint(s), Some((r, t))) => s.verify_current(publisher, graph, r, t),
            (Self::Seal(s), None) => s.verify_historic(publisher, graph),
            (Self::Opening(s), None) => s.verify_historic(publisher, graph),
            (Self::Bookmark(s), None) => s.verify_historic(publisher, graph),
            (Self::Checkpoint(s), None) => s.verify_historic(publisher, graph),
        }
        .map_err(credential)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameReach {
    Live,
    Sealed,
    Held,
    Unfollowed,
}

#[derive(Clone)]
pub struct LineNode {
    pub key: PrivateKey,
    pub credentials: CredentialChain,
}

#[derive(Default)]
pub(super) struct GraphCache {
    writable: Option<WritableContext>,
    manifests: HashMap<TipId, Commitment>,
    pub(super) paths: HashMap<(Scope, TipId), FollowedPath>,
    pub(super) table_introductions:
        HashMap<(Scope, TipId), Arc<super::compaction::TableIntroductions>>,
    pub(super) removing: HashMap<RemovingContext, Option<usize>>,
}

#[derive(Clone, Default)]
pub(super) struct FollowedPath {
    pub(super) seals: Arc<[SignedSeal]>,
    pub(super) ids: Arc<[Commitment]>,
    pub(super) indices: Arc<HashMap<Commitment, usize>>,
    pub(super) continuations: Arc<HashMap<TipId, (usize, usize)>>,
}

#[derive(PartialEq, Eq, Hash)]
pub(super) struct RemovingContext {
    pub(super) domain: Scope,
    pub(super) tip: TipId,
    pub(super) followed: bool,
    pub(super) manifest: Commitment,
    pub(super) catalog: usize,
    pub(super) graph: [usize; 2],
}

struct WritableContext {
    scope: Scope,
    tip: TipId,
    followed: Option<(Scope, String)>,
}

impl<A: RowApplication> Inner<A> {
    pub(crate) async fn listed_tip_page(&self, ids: &[Commitment]) -> Result<StatementPage, Error> {
        if ids.is_empty() {
            return Ok(StatementPage(Vec::new()));
        }
        if ids.len() > 32 {
            return Err(denied("tip graph page quota"));
        }
        let parameters = vec!["?"; ids.len()].join(",");
        let query = format!(
            "SELECT statement FROM secure_tip_statements WHERE staged=0 AND digest IN ({parameters}) ORDER BY digest"
        );
        let keys = ids.iter().map(|id| SqlValue::Blob(id.to_vec())).collect();
        let records = collect_rows(self.conn.query(query, bindings(keys)).await?).await?;
        if records.len() != ids.len() {
            return Err(Error::Conflict);
        }
        #[cfg(test)]
        for record in &records {
            if let [SqlValue::Blob(bytes)] = record.as_slice() {
                LISTED_BYTES.update(|total| total + bytes.len());
            }
        }
        Ok(StatementPage(records))
    }
    pub(super) fn resolved_frontier(&self, seal: &SignedSeal) -> Result<SealFrontier, Error> {
        self.graph_for(seal.statement.scope)?
            .seal_frontier(seal)
            .map_err(credential)
    }
    pub(crate) fn graph_for(&self, scope: Scope) -> Result<&TipGraph, Error> {
        self.graphs
            .get(&scope)
            .map(Arc::as_ref)
            .ok_or_else(|| denied("unknown tip graph"))
    }
    pub(crate) fn manifest_of_tip(&self, tip: TipId) -> Result<Commitment, Error> {
        let mut cache = self
            .graph_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(schema) = cache.manifests.get(&tip) {
            return Ok(*schema);
        }
        for graph in self.graphs.values() {
            if let Ok(schema) = graph.schema_any(tip) {
                cache.manifests.insert(tip, schema);
                return Ok(schema);
            }
        }
        Err(Error::Incompatible("unknown tip".into()))
    }
    pub(super) async fn offered(
        &self,
        header: &p2panda_core::Header<Extensions>,
    ) -> Result<bool, Error> {
        self.graph_for(header.extensions.scope.domain)?;
        Ok(!self.private_schema().await?)
    }
    pub(super) async fn allow_tip_graph(
        &self,
        presented: &CredentialChain,
        peer: &CredentialChain,
    ) -> Result<(), Error> {
        if self.private_schema().await? {
            return Err(denied("schema publication is private"));
        }
        crate::network::refuse_revoked(&self.config.revocations, presented, peer)
    }
    pub(crate) fn same_tip_peer(&self, peer: PublicKey) -> Result<(), Error> {
        if self.peer_tip(peer) != Some(self.workspace.tip) {
            return Err(denied("peer follows another tip"));
        }
        Ok(())
    }
    pub(in crate::replica) fn scope_graph(&self, scope: Scope) -> Result<Arc<TipGraph>, Error> {
        if scope.app != self.definition.app || !self.domains.contains(&scope.domain) {
            return Err(denied("tip graph belongs to another domain"));
        }
        self.graphs
            .get(&scope)
            .cloned()
            .ok_or_else(|| denied("domain has no installed tip graph"))
    }
    pub(crate) fn frame_reach(&self, frame: &EncryptedFrame) -> Result<FrameReach, Error> {
        let operation = frame.operation_ref()?;
        let extension = &operation.header.extensions;
        self.frame_reach_at(
            extension.scope.domain,
            extension.tip,
            extension
                .author(&operation.header.public_key)
                .ok_or_else(|| denied("node author missing"))?,
            extension.author_sequence,
            operation.header.timestamp,
        )
    }
    pub(super) fn frame_reach_at(
        &self,
        scope: Scope,
        tip: TipId,
        author: WriterId,
        sequence: u64,
        _timestamp: u64,
    ) -> Result<FrameReach, Error> {
        self.frame_reach_at_using(scope, tip, author, sequence, _timestamp, None)
    }
    pub(super) fn frame_reach_at_using(
        &self,
        scope: Scope,
        tip: TipId,
        author: WriterId,
        sequence: u64,
        _timestamp: u64,
        mut context: Option<&mut refresh::RefreshGraphContext<'_>>,
    ) -> Result<FrameReach, Error> {
        let graph = self.graph_for(scope)?;
        let mut active = match context.as_mut() {
            Some(context) => context.schema_ok(scope, tip, true)?,
            None => graph.schema(tip).is_ok(),
        };
        let mut tip = tip;
        if !active {
            let anchor = graph.late_anchor(tip).map_err(credential)?;
            if anchor != tip {
                (tip, active) = (anchor, true);
            }
        }
        let visible = self.refresh_visible(graph, scope, tip, author, sequence, &mut context)?;
        if !active
            && match context.as_mut() {
                Some(context) => context.schema_ok(scope, tip, false)?,
                None => graph.schema_any(tip).is_ok(),
            }
        {
            return Ok(match visible {
                true if self.settled(graph, scope, tip, author, sequence, &mut context)? => {
                    FrameReach::Sealed
                }
                true => FrameReach::Live,
                false => FrameReach::Held,
            });
        }
        if !visible
            && (tip == self.workspace.tip
                || match context.as_mut() {
                    Some(context) => context.abandoned(self, scope, tip, author, sequence)?,
                    None => self
                        .abandoned_bounds(scope, graph, tip)?
                        .iter()
                        .any(|common| {
                            !common
                                .iter()
                                .any(|mark| mark.author == author && sequence <= mark.sequence)
                        }),
                })
        {
            return Ok(FrameReach::Held);
        }
        let mut cursor = tip;
        let mut visited = BTreeSet::new();
        while visited.insert(cursor) {
            let Some(seal) = (match context.as_mut() {
                Some(context) => context.winner(scope, cursor)?,
                None => graph.seal(cursor).map_err(credential)?,
            }) else {
                break;
            };
            if visible
                && graph
                    .seal_frontier(seal)
                    .map_err(credential)?
                    .iter()
                    .any(|m| m.author == author && sequence <= m.sequence)
            {
                return Ok(FrameReach::Sealed);
            }
            if visible && cursor == self.workspace.tip {
                break;
            }
            match seal.successor().map_err(credential)? {
                Some(next) => cursor = next,
                None => match self.opened_after(scope, seal)? {
                    Some(next) => cursor = next,
                    None if visible => break,
                    None => return Ok(FrameReach::Held),
                },
            }
        }
        Ok(match visible {
            true => FrameReach::Live,
            false => FrameReach::Unfollowed,
        })
    }
    fn opened_after(&self, scope: Scope, seal: &SignedSeal) -> Result<Option<TipId>, Error> {
        let path = self.path_seals(scope)?;
        let id = seal.id().map_err(credential)?;
        let Some(index) = path.iter().position(|known| known.id().ok() == Some(id)) else {
            return Ok(None);
        };
        let next = path
            .get(index + 1)
            .map_or(self.workspace.tip, |next| next.statement.tip);
        let graph = self.graph_for(scope)?;
        for opening in graph.openings() {
            if opening.tip().map_err(credential)? == next {
                return Ok(Self::migrates(graph, seal, opening)?.then_some(next));
            }
        }
        Ok(None)
    }
    fn refresh_visible(
        &self,
        graph: &TipGraph,
        scope: Scope,
        source: TipId,
        author: WriterId,
        sequence: u64,
        context: &mut Option<&mut refresh::RefreshGraphContext<'_>>,
    ) -> Result<bool, Error> {
        match context.as_mut() {
            Some(context) => context.visible::<A>(scope, source, author, sequence),
            None => self.visible_frame(graph, source, author, sequence, self.workspace.tip),
        }
    }
    fn settled(
        &self,
        graph: &TipGraph,
        scope: Scope,
        source: TipId,
        author: WriterId,
        sequence: u64,
        context: &mut Option<&mut refresh::RefreshGraphContext<'_>>,
    ) -> Result<bool, Error> {
        match context.as_mut() {
            Some(context) => context.settled::<A>(scope, source, author, sequence),
            None => Self::frame_path(graph, source, self.workspace.tip)?.settles(author, sequence),
        }
    }
    fn abandoned_bounds(
        &self,
        scope: Scope,
        graph: &TipGraph,
        source: TipId,
    ) -> Result<Vec<SealFrontier>, Error> {
        let Ok(source_line) = graph.line_root(source) else {
            return Ok(Vec::new());
        };
        let mut bounds = Vec::new();
        let names = graph
            .moves()
            .iter()
            .map(|movement| &movement.statement.name)
            .collect::<BTreeSet<_>>();
        for name in names {
            for (from, to) in graph.bookmark_path(name).map_err(credential)? {
                if !Self::line_continues(graph, from, to)?
                    && graph.line_root(from).is_ok_and(|line| line == source_line)
                {
                    bounds.push(self.common_frontier(scope, from, to)?);
                }
            }
        }
        Ok(bounds)
    }
    fn migrates(
        graph: &TipGraph,
        seal: &SignedSeal,
        opening: &rocky_credentials::SignedTipOpening,
    ) -> Result<bool, Error> {
        Ok(
            seal.statement.action == rocky_credentials::SealAction::Close
                && graph.schema_any(seal.statement.tip).map_err(credential)?
                    != opening.statement.schema,
        )
    }
    pub(super) fn line_continues(graph: &TipGraph, from: TipId, to: TipId) -> Result<bool, Error> {
        let path = Self::walk_frame_path(graph, from, to, None, false)?;
        Ok(path.reaches_source() && path.walk.bounds.is_empty())
    }
    pub(super) fn visible_frame(
        &self,
        graph: &TipGraph,
        source: TipId,
        author: WriterId,
        sequence: u64,
        target: TipId,
    ) -> Result<bool, Error> {
        Self::frame_path(graph, source, target)?.admits(author, sequence)
    }
    pub(super) fn frame_path(
        graph: &TipGraph,
        source: TipId,
        target: TipId,
    ) -> Result<FramePath<'_>, Error> {
        Self::walk_frame_path(
            graph,
            source,
            target,
            Self::closing_seal(graph, target)?,
            false,
        )
    }
    fn closing_seal(graph: &TipGraph, tip: TipId) -> Result<Option<&SignedSeal>, Error> {
        Ok(graph
            .seal(tip)
            .map_err(credential)?
            .filter(|seal| seal.statement.action == rocky_credentials::SealAction::Close))
    }
    fn bound_of(graph: &TipGraph, seal: Option<&SignedSeal>) -> Result<Vec<SealFrontier>, Error> {
        seal.map(|seal| graph.seal_frontier(seal).map_err(credential))
            .into_iter()
            .collect()
    }
    pub(super) fn sealed_frame_path<'g>(
        graph: &'g TipGraph,
        source: TipId,
        seal: &SignedSeal,
    ) -> Result<FramePath<'g>, Error> {
        Self::walk_frame_path(graph, source, seal.statement.tip, Some(seal), true)
    }
    pub(super) fn covers_on_followed_path(
        &self,
        source: TipId,
        author: WriterId,
        sequence: u64,
        seal: &SignedSeal,
    ) -> Result<bool, Error> {
        let domain = seal.statement.scope;
        let graph = self.graph_for(domain)?;
        let path = self.followed_path(domain)?;
        if let Some(&(from, _)) = path.continuations.get(&source)
            && let Some(&(to, start)) = path.continuations.get(&seal.statement.tip)
            && (start..=to).contains(&from)
            && path.ids.get(to) == Some(&seal.id().map_err(credential)?)
            && graph.schema(source).is_ok()
        {
            #[cfg(test)]
            VISITED_TIPS.with(|tips| tips.set(tips.get() + 1));
            return TargetFramePath {
                graph,
                bounds: &[self.resolved_frontier(seal)?],
                end: PathEnd::Visible,
                settled: None,
            }
            .admits(author, sequence);
        }
        Self::covers_exact(graph, source, author, sequence, seal)
    }
    pub(super) fn covers_exact(
        graph: &TipGraph,
        source: TipId,
        author: WriterId,
        sequence: u64,
        seal: &rocky_credentials::SignedSeal,
    ) -> Result<bool, Error> {
        Self::walk_frame_path(graph, source, seal.statement.tip, Some(seal), false)?
            .admits(author, sequence)
    }
    fn walk_frame_path<'g>(
        graph: &'g TipGraph,
        source: TipId,
        target: TipId,
        last: Option<&SignedSeal>,
        canonical: bool,
    ) -> Result<FramePath<'g>, Error> {
        let anchor = graph.late_anchor(source).map_err(credential)?;
        let bounds = Self::bound_of(graph, last)?;
        let walk = Self::walk_back(graph, target, bounds, canonical, |cursor, _| {
            cursor == source || cursor == anchor
        })?;
        let settled = match walk.end {
            PathEnd::Hidden => Self::settled_writes(graph, source, target, last, canonical)?,
            PathEnd::Visible | PathEnd::Cyclic => None,
        };
        Ok(FramePath {
            graph,
            walk,
            settled,
        })
    }
    fn settled_writes(
        graph: &TipGraph,
        source: TipId,
        target: TipId,
        last: Option<&SignedSeal>,
        canonical: bool,
    ) -> Result<Option<SettledWrites>, Error> {
        let anchor = graph
            .late_anchor_before_removals(source)
            .map_err(credential)?;
        if anchor == source {
            return Ok(None);
        }
        let bounds = Self::bound_of(graph, last)?;
        let walk = Self::walk_back(graph, target, bounds, canonical, |cursor, _| {
            cursor == anchor
        })?;
        if walk.end != PathEnd::Visible {
            return Ok(None);
        }
        Ok(Some(SettledWrites {
            seals: (anchor, target),
            bounds: walk.bounds,
            last: last.map(|seal| LastSeal::of(graph, seal)).transpose()?,
        }))
    }
    pub(super) fn target_frame_paths(
        graph: &TipGraph,
        target: TipId,
    ) -> Result<TargetFramePaths<'_>, Error> {
        let bounds = Self::bound_of(graph, Self::closing_seal(graph, target)?)?;
        let mut positions = BTreeMap::new();
        let walk = Self::walk_back(graph, target, bounds, false, |cursor, bounds| {
            positions.insert(cursor, bounds.len());
            false
        })?;
        Ok(TargetFramePaths {
            graph,
            target,
            bounds: walk.bounds,
            end: walk.end,
            positions,
            anchors: BTreeMap::new(),
            settled: BTreeMap::new(),
            cyclic: BTreeMap::new(),
        })
    }
    pub(super) fn ledger_view(
        graph: &TipGraph,
        tip: TipId,
        followed: bool,
    ) -> Result<LedgerView, Error> {
        let bounds = Self::bound_of(graph, Self::closing_seal(graph, tip)?)?;
        let mut tips = Vec::new();
        let walk = Self::walk_back(graph, tip, bounds, false, |cursor, bounds| {
            tips.push((cursor, bounds.len()));
            false
        })?;
        Ok(LedgerView {
            tips,
            walk,
            seals: match followed {
                true => super::compaction::tip_path_seals(graph, tip)?,
                false => Vec::new(),
            },
        })
    }
    fn walk_back(
        graph: &TipGraph,
        target: TipId,
        mut bounds: Vec<SealFrontier>,
        canonical: bool,
        mut reached: impl FnMut(TipId, &[SealFrontier]) -> bool,
    ) -> Result<Walk, Error> {
        let mut cursor = target;
        let mut visited = BTreeSet::new();
        while visited.insert(cursor) {
            #[cfg(test)]
            VISITED_TIPS.with(|tips| tips.set(tips.get() + 1));
            if reached(cursor, &bounds) {
                return Ok(Walk {
                    bounds,
                    end: PathEnd::Visible,
                });
            }
            let Some(parent) = Self::frame_parent(graph, cursor, &mut bounds, canonical)? else {
                return Ok(Walk {
                    bounds,
                    end: PathEnd::Hidden,
                });
            };
            cursor = parent;
        }
        Ok(Walk {
            bounds,
            end: PathEnd::Cyclic,
        })
    }
    fn frame_parent(
        graph: &TipGraph,
        cursor: TipId,
        bounds: &mut Vec<SealFrontier>,
        canonical: bool,
    ) -> Result<Option<TipId>, Error> {
        let parent = if let Some(seal) = graph.continuing(cursor).map_err(credential)? {
            if canonical && graph.seal(seal.statement.tip).map_err(credential)? != Some(seal) {
                return Ok(None);
            }
            seal.statement.tip
        } else if let Some(opening) = graph.opening(cursor).map_err(credential)? {
            let seal = graph
                .seal_by_id(opening.statement.seal)
                .map_err(credential)?;
            if !Self::migrates(graph, seal, opening)? {
                bounds.push(graph.seal_frontier(seal).map_err(credential)?);
            }
            seal.statement.tip
        } else {
            return Ok(None);
        };
        #[cfg(any(test, feature = "test-support"))]
        HistoryCost::count(|c| c.frame_hops += 1);
        Ok(Some(parent))
    }

    pub(super) fn ensure_tip_writable(&self, scope: Scope) -> Result<(), Error> {
        if !self.engine_matches() {
            return Err(denied(super::generation::ENGINE_AWAITS_OWNER));
        }
        let mut cached = self
            .graph_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.node_author.is_some()
            && cached.writable.as_ref().is_some_and(|known| {
                known.scope == scope
                    && known.tip == self.workspace.tip
                    && known.followed == self.workspace.followed
            })
        {
            return Ok(());
        }
        if let Some((followed, name)) = &self.workspace.followed
            && *followed == scope
            && self.graph_for(scope)?.bookmark(name).map_err(credential)?
                != Some(self.workspace.tip)
        {
            return Err(denied(
                "followed bookmark moved or was deleted; workspace is read-only",
            ));
        }
        if let Some(graph) = self.graphs.get(&scope)
            && graph
                .seal(self.workspace.tip)
                .map_err(credential)?
                .is_some()
        {
            return Err(denied("followed bookmark points to a sealed tip"));
        }
        if self.node_author.is_none() {
            return Ok(());
        }
        cached.writable = Some(WritableContext {
            scope,
            tip: self.workspace.tip,
            followed: self.workspace.followed.clone(),
        });
        Ok(())
    }
    pub(super) async fn tip_frontier(&self, scope: ResourceScope) -> Result<ScopeFrontier, Error> {
        Ok(self.log_frontier(scope).await?.reported.clone())
    }
    pub(super) async fn log_frontier(
        &self,
        scope: ResourceScope,
    ) -> Result<Arc<frontiers::LogFrontier>, Error> {
        let committed = self.conn.connection().is_autocommit()?;
        if committed && let Some(frontier) = self.cached_frontier(scope) {
            return Ok(frontier);
        }
        let frontier = Arc::new(self.compute_log_frontier(scope).await?);
        if committed && self.conn.connection().is_autocommit()? {
            self.cache_frontier(&frontier);
        }
        Ok(frontier)
    }
    #[cfg(test)]
    pub(super) async fn scan_tip_frontier(
        &self,
        scope: ResourceScope,
    ) -> Result<ScopeFrontier, Error> {
        let mut positions = BTreeMap::<PublicKey, BTreeMap<u64, bool>>::new();
        let mut excluded = BTreeSet::new();
        let records=collect_rows(self.conn.query("SELECT hash,header,status FROM secure_operations WHERE scope=?1 UNION ALL SELECT hash,header,'applied' FROM secure_voids WHERE scope=?1",[encode(&scope)?]).await?).await?;
        let graph = self.graph_for(scope.domain)?;
        let mut paths = BTreeMap::<TipId, FramePath<'_>>::new();
        for record in records {
            let [
                SqlValue::Blob(hash),
                SqlValue::Blob(bytes),
                SqlValue::Text(status),
            ] = record.as_slice()
            else {
                return Err(Error::Corrupt("frontier header".into()));
            };
            let hash = Hash::from_bytes(
                hash.as_slice()
                    .try_into()
                    .map_err(|_| Error::Corrupt("frontier hash".into()))?,
            );
            let header = self.oracle_header(bytes)?;
            if header.hash != hash {
                return Err(Error::Corrupt("frontier header hash".into()));
            }
            let author = header.author.ok_or_else(|| denied("node author missing"))?;
            let path = match paths.entry(header.tip) {
                std::collections::btree_map::Entry::Occupied(path) => path.into_mut(),
                std::collections::btree_map::Entry::Vacant(path) => {
                    path.insert(Self::frame_path(graph, header.tip, self.workspace.tip)?)
                }
            };
            if path.admits(author, header.author_sequence)? {
                positions.entry(header.public_key).or_default().insert(
                    header.seq_num,
                    matches!(status.as_str(), "applied" | "abandoned" | "held"),
                );
            } else if status == "held" {
                excluded.insert((header.public_key, header.seq_num));
            }
        }
        let mut starts = BTreeMap::new();
        if let Some(id) = self.find_scope_id(scope).await? {
            for (author, prefix) in self.pruned_logs(id).await? {
                starts.insert(author, prefix + 1);
            }
        }
        let mut logs = Vec::new();
        for author in positions
            .keys()
            .chain(starts.keys())
            .copied()
            .collect::<BTreeSet<_>>()
        {
            let mut held = starts.get(&author).copied().unwrap_or(0);
            let mut applied = held;
            if let Some(positions) = positions.get(&author) {
                let mut next = held;
                loop {
                    if let Some(is_applied) = positions.get(&next) {
                        if *is_applied && applied == next {
                            applied += 1;
                        }
                        held = next + 1;
                    } else if !excluded.contains(&(author, next)) {
                        break;
                    }
                    next += 1;
                }
            }
            if held > 0 {
                logs.push(FrontierLog {
                    author,
                    held,
                    applied,
                });
            }
        }
        Ok(ScopeFrontier { scope, logs })
    }
    pub(super) async fn load_tip_graphs(&mut self) -> Result<(), Error> {
        self.load_opening_tips(&mut OpeningTips::default()).await
    }
    pub(super) async fn load_opening_tips(
        &mut self,
        opening: &mut OpeningTips,
    ) -> Result<(), Error> {
        self.invalidate_context();
        let mut roots = BTreeMap::new();
        for record in rows(&self.conn, "SELECT scope,genesis FROM secure_tip_graphs").await? {
            let [SqlValue::Blob(scope), SqlValue::Blob(genesis)] = record.as_slice() else {
                return Err(Error::Corrupt("tip graph".into()));
            };
            let scope: Scope = decode(scope)?;
            let schema: Commitment = genesis
                .as_slice()
                .try_into()
                .map_err(|_| Error::Corrupt("genesis schema".into()))?;
            if schema
                != self
                    .config
                    .manifest
                    .verify_historic(self.config.publisher)
                    .map_err(credential)?
                    .hash()
            {
                return Err(Error::Corrupt(
                    "tip graph differs from the domain root".into(),
                ));
            }
            self.known(schema)?;
            roots.insert(scope, schema);
        }
        opening.read(&self.conn, MAX_TIP_STATEMENT_BYTES)?;
        opening.check_store(&roots)?;
        let mut graphs = BTreeMap::new();
        for (scope, root) in roots {
            let graph = opening
                .verify(scope, root, self.config.publisher)?
                .applying(&self.config.revocations)?;
            graphs.insert(scope, graph.clone());
        }
        self.graphs = graphs;
        self.invalidate_context();
        self.workspace.followed = None;
        let root = self
            .config
            .manifest
            .verify_historic(self.config.publisher)
            .map_err(credential)?
            .hash();
        self.workspace.tip = rocky_credentials::genesis_tip(root);
        if let Some(record) = rows(
            &self.conn,
            "SELECT scope,bookmark,tip,manifest FROM secure_followed_tip WHERE id=1",
        )
        .await?
        .first()
        {
            let [
                SqlValue::Blob(scope),
                SqlValue::Text(name),
                SqlValue::Blob(tip),
                SqlValue::Blob(manifest),
            ] = record.as_slice()
            else {
                return Err(Error::Corrupt("followed tip".into()));
            };
            let scope: Scope = decode(scope)?;
            let tip: TipId = decode(tip)?;
            if manifest.as_slice() != self.manifest
                || self.graph_for(scope)?.schema_any(tip).map_err(credential)? != self.manifest
            {
                return Err(Error::Incompatible(
                    "installed application differs from workspace schema".into(),
                ));
            }
            self.workspace.followed = Some((scope, name.clone()));
            self.workspace.tip = tip;
        }
        let genesis = rocky_credentials::genesis_tip(root);
        let original = identity::NodeAuthor::new(&self.config)?;
        self.line_nodes.entry(genesis).or_insert(original);
        self.conn
            .execute(
                "INSERT OR IGNORE INTO secure_line_nodes VALUES(?,?)",
                [
                    encode(&genesis)?,
                    self.config.node.public_key().as_bytes().to_vec(),
                ],
            )
            .await?;
        if let Some((scope, _)) = self.workspace.followed.clone() {
            if self.graph_for(scope)?.schema(self.workspace.tip).is_ok() {
                self.select_line(scope, self.workspace.tip).await?;
            } else {
                self.node_author = None;
            }
        }
        Ok(())
    }
    pub(in crate::replica) async fn resolve_revoked(
        &mut self,
        revocations: &rocky_credentials::RevocationSet,
    ) -> Result<bool, Error> {
        self.forget_revoked_peers(revocations).await?;
        self.invalidate_context();
        let mut changed = false;
        for graph in self.graphs.values_mut() {
            changed |= Arc::make_mut(graph)
                .exclude_revoked(revocations)
                .map_err(credential)?;
        }
        self.revalidate_pulled().await?;
        if changed && let Some((scope, name)) = self.workspace.followed.clone() {
            self.follow_resolved(scope, &name).await?;
            if self.hold_line_writes(scope, self.workspace.tip).await? > 0 {
                self.rebuild_tip_workspace(scope).await?;
            }
        }
        if changed {
            self.invalidate_context();
        }
        if let Some((scope, _)) = self.workspace.followed.clone() {
            if changed {
                self.revalidate_finalized(scope, true).await?;
            }
            self.drop_left_out_writes_of_revoked_authors(scope, now()?)
                .await?;
        }
        if changed {
            for domain in self.graphs.keys().copied().collect::<Vec<_>>() {
                self.reconcile_domain(domain).await?;
            }
        }
        Ok(changed)
    }
    pub(super) async fn store_followed(
        &self,
        scope: Scope,
        name: &str,
        tip: TipId,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO secure_followed_tip VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET scope=excluded.scope,bookmark=excluded.bookmark,tip=excluded.tip,manifest=excluded.manifest",
            bindings(vec![
                SqlValue::Blob(encode(&scope)?),
                SqlValue::Text(name.into()),
                SqlValue::Blob(encode(&tip)?),
                SqlValue::Blob(self.manifest.to_vec()),
            ]),
        ).await?;
        self.conn
            .execute(
                "UPDATE secure_metadata SET identity=? WHERE id=1",
                [generation::identity(tip, self.config.node.public_key())?],
            )
            .await?;
        Ok(())
    }
    async fn can_inherit_ancestor_line_node(&self) -> Result<bool, Error> {
        Ok(self.schema_switch_intent().await?.is_none()
            && rows(
                &self.conn,
                "SELECT 1 FROM secure_staged_schema WHERE state!='released'",
            )
            .await?
            .is_empty())
    }
    async fn nearest_bound_ancestor(&self, ancestors: &[TipId]) -> Result<Option<TipId>, Error> {
        for &ancestor in ancestors {
            let bound = !collect_rows(
                self.conn
                    .query(
                        "SELECT 1 FROM secure_line_nodes WHERE line=?",
                        [encode(&ancestor)?],
                    )
                    .await?,
            )
            .await?
            .is_empty();
            if bound {
                return Ok(Some(ancestor));
            }
        }
        Ok(None)
    }
    pub(super) async fn select_line(&mut self, scope: Scope, target: TipId) -> Result<(), Error> {
        let roots = self
            .graph_for(scope)?
            .author_line_roots(target)
            .map_err(credential)?;
        let root = *roots
            .first()
            .ok_or_else(|| Error::Corrupt("author line root missing".into()))?;
        let lookup = async |line: TipId| -> Result<(bool, Option<identity::NodeAuthor>), Error> {
            let records = collect_rows(
                self.conn
                    .query(
                        "SELECT node FROM secure_line_nodes WHERE line=?",
                        [encode(&line)?],
                    )
                    .await?,
            )
            .await?;
            Ok(match records.first().map(Vec::as_slice) {
                Some([SqlValue::Blob(node)]) => (
                    true,
                    self.line_nodes
                        .get(&line)
                        .filter(|author| author.key.public_key().as_bytes().as_slice() == node)
                        .cloned(),
                ),
                None if line
                    == rocky_credentials::genesis_tip(self.graph_for(scope)?.genesis_schema) =>
                {
                    (false, Some(identity::NodeAuthor::new(&self.config)?))
                }
                _ => (false, None),
            })
        };
        let (has_binding, mut selected) = lookup(root).await?;
        let mut bound_root = root;
        if !has_binding
            && selected.is_none()
            && roots.len() > 1
            && self.can_inherit_ancestor_line_node().await?
        {
            for &ancestor in &roots[1..] {
                let (ancestor_bound, candidate) = lookup(ancestor).await?;
                if let Some(mut author) = candidate {
                    if author.key.public_key() == self.config.node.public_key() {
                        author = identity::NodeAuthor::new(&self.config)?;
                    }
                    if self
                        .verify_chain(&author.credentials, author.key.public_key(), now()?)
                        .is_ok()
                        && self
                            .node_continues(scope, target, author.key.public_key())
                            .await?
                    {
                        selected = Some(author);
                        bound_root = ancestor;
                        break;
                    }
                }
                if ancestor_bound {
                    break;
                }
            }
        }
        if selected
            .as_ref()
            .is_some_and(|author| author.key.public_key() == self.config.node.public_key())
        {
            selected = Some(identity::NodeAuthor::new(&self.config)?);
        }
        if let Some(author) = &selected
            && !self
                .node_continues(scope, target, author.key.public_key())
                .await?
        {
            selected = None;
        }
        if let Some(author) = &selected {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO secure_line_nodes VALUES(?,?)",
                    [
                        encode(&bound_root)?,
                        author.key.public_key().as_bytes().to_vec(),
                    ],
                )
                .await?;
            self.line_nodes.insert(bound_root, author.clone());
        }
        let time = now()?;
        if selected.as_ref().is_some_and(|author| {
            self.valid_node_credential(&author.credentials, author.key.public_key(), time)
        }) {
            self.line_node_failure = None;
        }
        self.node_author = selected;
        Ok(())
    }
    async fn require_held_start(&self, domain: Scope, target: TipId) -> Result<(), Error> {
        match self.missing_start(domain, target).await? {
            None => Ok(()),
            Some(_) => Err(denied(
                "this node does not hold the seal the tip starts from; pull it from a node that keeps it",
            )),
        }
    }
    async fn missing_start(
        &self,
        domain: Scope,
        target: TipId,
    ) -> Result<Option<Commitment>, Error> {
        let graph = self.graph_for(domain)?;
        if target == self.workspace.tip
            || graph
                .continues(self.workspace.tip, target)
                .is_ok_and(|continues| continues)
        {
            return Ok(None);
        }
        let Some(start) = held_seals::bookmark_seal(graph, target)? else {
            return Ok(None);
        };
        let path = compaction::tip_path_seals(graph, target)?
            .iter()
            .map(|seal| seal.id().map_err(credential))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let mut based = true;
        for (scope, id) in self.domain_scopes(domain).await? {
            let on_path = match self.base_seal(id).await? {
                Some(seal) => path.contains(&seal),
                None => true,
            };
            based &= on_path
                || (self.scope_key(scope).is_ok() && !self.has_pruned_prefix(scope).await?)
                || !self.listed_at(graph, scope, &path)?.is_empty();
        }
        if based || self.held_seal(domain, start).await?.is_some() {
            return Ok(None);
        }
        Ok(Some(start))
    }
    pub(super) async fn rebind_node_tips(
        &self,
        scope: Scope,
        from: TipId,
        to: TipId,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE secure_node_tips SET tip=? WHERE scope=? AND tip=?",
                [encode(&to)?, encode(&scope)?, encode(&from)?],
            )
            .await?;
        Ok(())
    }
    pub(super) async fn node_continues(
        &self,
        scope: Scope,
        target: TipId,
        node: PublicKey,
    ) -> Result<bool, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    "SELECT tip FROM secure_node_tips WHERE scope=? AND node=?",
                    [encode(&scope)?, node.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?;
        match records.first().map(Vec::as_slice) {
            None => Ok(true),
            Some([SqlValue::Blob(bytes)]) => {
                let previous: TipId = decode(bytes)?;
                let graph = self.graph_for(scope)?;
                Ok(previous == target
                    || graph.succeeds(previous, target).unwrap_or(false)
                    || graph
                        .rejoins_after_a_lost_continue_race(previous, target)
                        .map_err(credential)?)
            }
            _ => Err(Error::Corrupt("node tip".into())),
        }
    }

    async fn follow_target(
        &mut self,
        scope: Scope,
        name: &str,
        target: TipId,
    ) -> Result<(), Error> {
        self.invalidate_context();
        let tip = self.workspace.tip;
        let followed = self.workspace.followed.clone();
        let author = self.node_author.clone();
        let nodes = self.line_nodes.clone();
        let result = transaction!(self, |inner| {
            inner.workspace.tip = tip;
            inner.workspace.followed = Some((scope, name.into()));
            inner.node_author = author.clone();
            inner.line_nodes = nodes.clone();
            match inner.schema_switch_intent().await? {
                Some((staged, bookmark, _, _)) if staged == scope && bookmark == name => {
                    inner.reconcile_staged_switch().await
                }
                Some(_) => Err(denied(
                    "a staged schema switch must finish or be withdrawn first",
                )),
                None => inner.switch_tip(scope, name, target).await,
            }?;
            if inner.workspace.tip != tip
                && !inner
                    .graph_for(scope)?
                    .continues_any(tip, inner.workspace.tip)
                    .map_err(credential)?
            {
                inner.move_authority_on_commit();
            }
            Ok(())
        });
        if let Err(error) = result {
            self.invalidate_context();
            self.workspace.tip = tip;
            self.workspace.followed = followed;
            self.node_author = author;
            self.line_nodes = nodes;
            return Err(error);
        }
        self.publish_revision().await?;
        Ok(())
    }
    pub(super) async fn switch_tip(
        &mut self,
        scope: Scope,
        name: &str,
        target: TipId,
    ) -> Result<(), Error> {
        self.invalidate_context();
        let graph = self.graph_for(scope)?;
        let schema = graph.schema(target).map_err(credential)?;
        if schema != self.manifest || !self.missing_live_schemas().await?.is_empty() {
            self.conn.execute(
                "INSERT INTO secure_pending_schema VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET scope=excluded.scope,bookmark=excluded.bookmark,tip=excluded.tip,manifest=excluded.manifest",
                bindings(vec![SqlValue::Blob(encode(&scope)?), SqlValue::Text(name.into()), SqlValue::Blob(encode(&target)?), SqlValue::Blob(schema.to_vec())]),
            ).await?;
            if Self::closing_seal(graph, self.workspace.tip)?.is_some()
                && self.hold_line_writes(scope, self.workspace.tip).await? > 0
            {
                self.rebuild_tip_workspace(scope).await?;
            }
            self.reconcile_domain(scope).await?;
            return self.store_followed(scope, name, self.workspace.tip).await;
        }
        self.conn
            .execute("DELETE FROM secure_pending_schema WHERE id=1", ())
            .await?;
        self.invalidate_context();
        let forward = target == self.workspace.tip
            || graph
                .continues(self.workspace.tip, target)
                .is_ok_and(|continues| continues);
        let old_tip = self.workspace.tip;
        let old_author = self.node_author.clone();
        let old_nodes = self.line_nodes.clone();
        let closed = Self::closing_seal(graph, target)?.is_some();
        let hidden = (!forward || closed) && self.hold_line_writes(scope, target).await? > 0;
        self.workspace.tip = target;
        let result = async {
            self.select_line(scope, target).await?;
            if !forward || hidden {
                self.rebuild_tip_workspace(scope).await?;
            }
            self.store_followed(scope, name, target).await?;
            self.reconcile_domain(scope).await
        }
        .await;
        if result.is_err() {
            self.invalidate_context();
            self.workspace.tip = old_tip;
            self.node_author = old_author;
            self.line_nodes = old_nodes;
        }
        result
    }
    fn common_frontier(&self, scope: Scope, from: TipId, to: TipId) -> Result<SealFrontier, Error> {
        let graph = self.graph_for(scope)?;
        let mut ancestors = BTreeSet::new();
        let mut cursor = from;
        while ancestors.insert(cursor) {
            match Self::tip_parent(graph, cursor)? {
                Some((parent, _)) => cursor = parent,
                None => break,
            }
        }
        let mut cursor = to;
        let mut visited = BTreeSet::new();
        while visited.insert(cursor) {
            if ancestors.contains(&cursor) {
                return Ok(graph
                    .seal(cursor)
                    .map_err(credential)?
                    .map(|seal| graph.seal_frontier(seal))
                    .transpose()
                    .map_err(credential)?
                    .unwrap_or_default());
            }
            match Self::tip_parent(graph, cursor)? {
                Some((parent, seal)) => {
                    if ancestors.contains(&parent) {
                        return graph.seal_frontier(seal).map_err(credential);
                    }
                    cursor = parent;
                }
                None => break,
            }
        }
        Ok(Arc::default())
    }
    pub(super) fn tip_parent(
        graph: &TipGraph,
        tip: TipId,
    ) -> Result<Option<(TipId, &SignedSeal)>, Error> {
        Ok(graph
            .parent_seal(tip)
            .map_err(credential)?
            .map(|seal| (seal.statement.tip, seal)))
    }
    async fn replace_compacted_bases_off_path(&mut self, domain: Scope) -> Result<(), Error> {
        let mut installed = false;
        let mut scopes = self.domain_scopes(domain).await?;
        if let Some(typed) = self.workspace.typed.as_ref() {
            let ranks = super::replay::leaf_first_ranks(typed.rows.schema());
            scopes.sort_by_key(|(scope, _)| {
                std::cmp::Reverse(
                    typed
                        .by_scope(*scope)
                        .and_then(|projected| {
                            ranks.get(&projected.table.sql_name.to_ascii_lowercase())
                        })
                        .copied()
                        .unwrap_or(usize::MAX),
                )
            });
        }
        for (scope, id) in scopes {
            if self.base_off_path(scope, id).await?
                && self.install_pulled(scope, id).await?
                    == checkpoint::pulled::PulledInstall::Installed
            {
                installed = true;
            }
        }
        if installed {
            Box::pin(self.settle_seal_rebootstrap(domain)).await?;
        }
        Ok(())
    }
    pub(super) async fn rebuild_tip_workspace(&mut self, domain: Scope) -> Result<(), Error> {
        let reopened = self.revalidate_finalized(domain, false).await?;
        let path = self
            .path_seals(domain)?
            .iter()
            .map(|seal| seal.id().map_err(credential))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let lost = self.compaction_lost(domain).await?.is_some();
        if lost {
            self.replace_compacted_bases_off_path(domain).await?;
        }
        let sideways = match self.schema_switch_intent().await? {
            Some((scope, _, source, target)) => {
                source != target && !Self::line_continues(self.graph_for(scope)?, source, target)?
            }
            None => false,
        };
        let mut replay = reopened || sideways;
        let mut replayed = Vec::new();
        for (scope, id) in self.domain_scopes(domain).await? {
            if lost && self.base_off_path(scope, id).await? {
                continue;
            }
            if self.replayed_scope(scope) {
                replay |= !self.replayed_on_path(id).await?;
                replayed.push((scope, id));
                continue;
            }
            let kept = self
                .checkpoint_record(id, true)
                .await?
                .and_then(|record| record.signed)
                .and_then(|signed| signed.statement.seal)
                .is_some_and(|seal| path.contains(&seal));
            let kept = kept
                || (self.has_pruned_prefix(scope).await?
                    && self.install_pulled(scope, id).await?
                        == checkpoint::pulled::PulledInstall::Installed);
            if !kept && self.has_pruned_prefix(scope).await? {
                if let Some(seal) =
                    held_seals::bookmark_seal(self.graph_for(domain)?, self.workspace.tip)?
                {
                    self.want_bookmark_seal(domain, seal).await?;
                }
                continue;
            }
            self.rebuilding_tip = true;
            self.tip_base = kept;
            let rebuilt = self.rebuild_or_queue(scope, Rebuilding::TipSwitch).await;
            self.rebuilding_tip = false;
            self.tip_base = false;
            rebuilt?;
            if kept {
                continue;
            }
            for table in [
                "secure_checkpoints",
                "secure_checkpoint_base",
                "secure_checkpoint_overlay",
                "secure_checkpoint_scratch",
            ] {
                self.conn
                    .execute(format!("DELETE FROM {table} WHERE scope=?"), [id])
                    .await?;
            }
        }
        if replay {
            match self.replay_from_frames(now()?).await {
                Err(Error::Rejected(reason)) if reason == super::replay::KEY_WAITS => {
                    for (_, id) in replayed {
                        self.mark_rederive(Some(id)).await?;
                    }
                }
                result => result?.map_err(|broken| broken.refuses(Rebuilding::TipSwitch))?,
            }
        }
        self.install_needed_pulled(domain).await?;
        self.reseed_domain_ledgers(domain).await?;
        Ok(())
    }
    pub(super) fn visible_in_workspace(
        &self,
        operation: &p2panda_core::Operation<Extensions>,
    ) -> Result<bool, Error> {
        let e = &operation.header.extensions;
        match self.graphs.get(&e.scope.domain) {
            Some(graph) => self.visible_frame(
                graph,
                e.tip,
                e.author(&operation.header.public_key)
                    .ok_or_else(|| denied("node author missing"))?,
                e.author_sequence,
                self.workspace.tip,
            ),
            None => Err(denied("domain has no installed tip graph")),
        }
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn followed_tip(&self) -> TipId {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .workspace
            .tip
    }
    pub async fn followed_bookmark(&self) -> Option<(Scope, String)> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .workspace
            .followed
            .clone()
    }
    pub async fn tip_graph(&self, scope: Scope) -> Result<TipGraph, Error> {
        Ok(Arc::unwrap_or_clone(self.shared_tip_graph(scope).await?))
    }
    pub async fn shared_tip_graph(&self, scope: Scope) -> Result<Arc<TipGraph>, Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .scope_graph(scope)
    }
    pub async fn receive_tip_statements(
        &self,
        statements: &[TipStatement],
    ) -> Result<usize, Error> {
        self.receive_tips(statements, None).await
    }
    pub(crate) async fn receive_tips(
        &self,
        statements: &[TipStatement],
        session: Option<(&CredentialChain, &CredentialChain)>,
    ) -> Result<usize, Error> {
        if self.holds_all(statements).await? {
            self.settle().await?;
            if let Some((presented, peer)) = session {
                self.tip_graph_allowed(presented, peer).await?;
            }
            return Ok(0);
        }
        let origin = TipOrigin::Received(session);
        let candidate = {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            let candidate = TipCandidate::build(&inner, statements)?;
            candidate.check(&inner, origin)?;
            candidate
        };
        self.admit_tip_statements(candidate, None, origin).await
    }
    pub(crate) async fn held_tip_count(&self, statements: &[Commitment]) -> Result<usize, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut count = 0;
        for chunk in statements.chunks(128) {
            let ids: Vec<_> = chunk.iter().map(|id| SqlValue::Blob(id.to_vec())).collect();
            let parameters = vec!["?"; ids.len()].join(",");
            let query = format!(
                "SELECT digest FROM secure_tip_statements WHERE staged=0 AND digest IN ({parameters})"
            );
            count += collect_rows(inner.conn.query(query, bindings(ids)).await?)
                .await?
                .len();
        }
        Ok(count)
    }
    async fn holds_all(&self, statements: &[TipStatement]) -> Result<bool, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        for statement in statements {
            let found = collect_rows(
                inner
                    .conn
                    .query(
                        "SELECT 1 FROM secure_tip_statements WHERE digest=?",
                        [statement.id()?.to_vec()],
                    )
                    .await?,
            )
            .await?;
            if found.is_empty() {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub async fn preview_tip_statements<'a>(
        &self,
        statements: &'a [TipStatement],
    ) -> Result<TipCandidate<'a>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        TipCandidate::build(&inner, statements)
    }
    pub(in crate::replica) async fn admit_tip_statements(
        &self,
        mut candidate: TipCandidate<'_>,
        stage: Option<&super::staging::SchemaStage>,
        origin: TipOrigin<'_>,
    ) -> Result<usize, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        if let TipOrigin::Received(Some((presented, peer))) = origin {
            inner.allow_tip_graph(presented, peer).await?;
        }
        candidate.refresh(&inner)?;
        if let Some(stage) = stage {
            inner.check_schema_stage(stage, &candidate).await?;
        }
        let mut new = Vec::new();
        let mut seen = BTreeSet::new();
        for statement in candidate.statements {
            let id = statement.id()?;
            if !seen.insert(id) {
                continue;
            }
            let exists = collect_rows(
                inner
                    .conn
                    .query(
                        "SELECT 1 FROM secure_tip_statements WHERE digest=?",
                        [id.to_vec()],
                    )
                    .await?,
            )
            .await?;
            if !exists.is_empty() {
                continue;
            }
            new.push((id, statement));
        }
        if new.is_empty() {
            drop(inner);
            self.settle().await?;
            return Ok(0);
        }
        let staged = if stage.is_none() {
            rows(
                &inner.conn,
                "SELECT digest FROM secure_tip_statements WHERE staged=1",
            )
            .await?
            .into_iter()
            .map(|record| match record.as_slice() {
                [SqlValue::Blob(bytes)] => super::checkpoint::row_of(bytes),
                _ => Err(Error::Corrupt("staged tip statement".into())),
            })
            .collect::<Result<BTreeSet<Commitment>, Error>>()?
        } else {
            BTreeSet::new()
        };
        let changed: BTreeSet<Scope> = new.iter().map(|(_, statement)| statement.scope()).collect();
        let mut graphs = inner.graphs.clone();
        candidate.install_new(&mut graphs, &new, &changed)?;
        for scope in &changed {
            if let Some(graph) = graphs.get_mut(scope) {
                Arc::make_mut(graph)
                    .exclude_revoked(&inner.config.revocations)
                    .map_err(credential)?;
            }
        }
        let mut effective = BTreeMap::<_, std::borrow::Cow<'_, RevocationSet>>::new();
        for (id, statement) in &new {
            let scope = statement.scope();
            let graph = &graphs[&scope];
            let full = &inner.config.revocations;
            let current = match origin {
                TipOrigin::Published => Some((full, now()?)),
                TipOrigin::Received(_)
                    if graph.revoked().contains(id)
                        || statement.chain_place().is_some_and(|(identity, link)| {
                            full.cut(&identity, &link.lane).is_some()
                        }) =>
                {
                    None
                }
                TipOrigin::Received(_) => {
                    let applicable: &RevocationSet = match effective.entry(scope) {
                        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(graph.effective_revocations(full).map_err(credential)?)
                        }
                    };
                    Some((applicable, now()?))
                }
            };
            statement.verify(inner.config.publisher, graph, current)?;
        }
        drop(effective);
        for (_, statement) in &new {
            let graph = graphs.get(&statement.scope()).ok_or(Error::Conflict)?;
            statement.record().check_dependencies(graph, &staged)?;
        }
        let old_graphs = inner.graphs.clone();
        let old_tip = inner.workspace.tip;
        let old_author = inner.node_author.clone();
        let old_nodes = inner.line_nodes.clone();
        let old_followed = inner.workspace.followed.clone();
        let result = transaction!(inner, |inner| {
            inner.invalidate_context();
            inner.track_seeded_ledgers(
                &old_graphs,
                old_tip,
                old_followed.as_ref().map(|(scope, _)| *scope),
            );
            inner.graphs = graphs.clone();
            inner.workspace.tip = old_tip;
            inner.node_author = old_author.clone();
            inner.line_nodes = old_nodes.clone();
            inner.workspace.followed = old_followed.clone();
            for (scope, graph) in &graphs {
                inner
                    .conn
                    .execute(
                        "INSERT OR IGNORE INTO secure_tip_graphs VALUES(?,?)",
                        [encode(scope)?, graph.genesis_schema.to_vec()],
                    )
                    .await?;
            }
            for (id, statement) in &new {
                inner
                    .conn
                    .execute(
                        "INSERT INTO secure_tip_statements(digest,statement,staged) VALUES(?,?,?)",
                        bindings(vec![
                            SqlValue::Blob(id.to_vec()),
                            SqlValue::Blob(encode(statement)?),
                            SqlValue::Integer(i64::from(stage.is_some())),
                        ]),
                    )
                    .await?;
            }
            if let Some(stage) = stage {
                inner.record_schema_stage(stage).await?;
            }
            if let Some((scope, name)) = old_followed.clone() {
                inner.follow_resolved(scope, &name).await?;
            }
            if let Some((scope, _)) = old_followed.clone() {
                if !inner.seal_rebootstraps(scope).await?.is_empty()
                    && let Some(seal) =
                        held_seals::bookmark_seal(inner.graph_for(scope)?, inner.workspace.tip)?
                {
                    inner.want_bookmark_seal(scope, seal).await?;
                }
                inner.revalidate_finalized(scope, true).await?;
            }
            for domain in graphs.keys() {
                inner.reconcile_domain(*domain).await?;
            }
            if inner.workspace.tip != old_tip
                && old_followed.as_ref().is_some_and(|(scope, _)| {
                    inner.graphs.get(scope).is_none_or(|graph| {
                        !graph
                            .continues_any(old_tip, inner.workspace.tip)
                            .unwrap_or(false)
                    })
                })
            {
                inner.move_authority_on_commit();
            }
            inner.public_tips_on_commit = stage.is_none();
            inner.publication_fault(3)
        });
        inner.untrack_seeded_ledgers();
        if let Err(error) = result {
            inner.invalidate_context();
            inner.graphs = old_graphs;
            inner.workspace.tip = old_tip;
            inner.node_author = old_author;
            inner.line_nodes = old_nodes;
            inner.workspace.followed = old_followed;
            return Err(error);
        }
        inner.publish_revision().await?;
        drop(flush_guard(inner, &self.inner).await?);
        self.settle().await?;
        Ok(new.len())
    }
    pub async fn tip_statements(
        &self,
        after: Option<Commitment>,
        limit: usize,
    ) -> Result<Vec<TipStatement>, Error> {
        if limit == 0 || limit > 32 {
            return Err(denied("tip graph page quota"));
        }
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        if inner.private_schema().await? {
            return Err(denied("schema publication is private"));
        }
        inner = flush_guard(inner, &self.inner).await?;
        let cursor = after.map(|id| id.to_vec()).unwrap_or_default();
        let records = collect_rows(inner.conn.query(
            "SELECT statement FROM secure_tip_statements WHERE staged=0 AND digest>? ORDER BY digest LIMIT ?",
            bindings(vec![SqlValue::Blob(cursor), SqlValue::Integer(limit as i64)]),
        ).await?).await?;
        drop(inner);
        StatementPage(records).decode()
    }
    pub(crate) async fn listed_tip_ids(
        &self,
        presented: &CredentialChain,
        peer: &CredentialChain,
    ) -> Result<Vec<Commitment>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let inner = flushed(inner, &self.inner).await?;
        inner.allow_tip_graph(presented, peer).await?;
        let records = collect_rows(
            inner
                .conn
                .query(
                    "SELECT digest FROM secure_tip_statements INDEXED BY secure_listed_tips WHERE staged=0 ORDER BY digest",
                    (),
                )
                .await?,
        )
        .await?;
        drop(inner);
        records
            .iter()
            .map(|record| match record.as_slice() {
                [SqlValue::Blob(id)] => super::checkpoint::row_of(id),
                _ => Err(Error::Corrupt("tip statement id".into())),
            })
            .collect()
    }
    pub(crate) async fn listed_tip_statements(
        &self,
        ids: &[Commitment],
    ) -> Result<Vec<TipStatement>, Error> {
        let page = self
            .inner
            .lock(crate::replica::Class::Background)
            .await
            .listed_tip_page(ids)
            .await?;
        page.decode()
    }
    pub(crate) async fn allowed_followed_tip(
        &self,
        presented: &CredentialChain,
        peer: &CredentialChain,
    ) -> Result<TipId, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.allow_tip_graph(presented, peer).await?;
        Ok(inner.workspace.tip)
    }
    pub(crate) async fn tip_graph_allowed(
        &self,
        presented: &CredentialChain,
        peer: &CredentialChain,
    ) -> Result<(), Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .allow_tip_graph(presented, peer)
            .await
    }
    pub async fn tip_statements_by_id(
        &self,
        ids: &[Commitment],
    ) -> Result<Vec<TipStatement>, Error> {
        if ids.len() > 32 {
            return Err(denied("tip graph page quota"));
        }
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        if inner.private_schema().await? {
            return Err(denied("schema publication is private"));
        }
        inner = flush_guard(inner, &self.inner).await?;
        let mut statements = Vec::new();
        for id in ids {
            let records = collect_rows(
                inner
                    .conn
                    .query(
                        "SELECT statement FROM secure_tip_statements WHERE staged=0 AND digest=?",
                        bindings(vec![SqlValue::Blob(id.to_vec())]),
                    )
                    .await?,
            )
            .await?;
            for record in records {
                match record.as_slice() {
                    [SqlValue::Blob(bytes)] => {
                        statements.push(decode_bounded(bytes, MAX_TIP_STATEMENT_BYTES)?)
                    }
                    _ => return Err(Error::Corrupt("tip statement".into())),
                }
            }
        }
        Ok(statements)
    }
    pub async fn missing_bookmark_start(
        &self,
        scope: Scope,
        name: &str,
    ) -> Result<Option<Commitment>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let target = inner
            .graph_for(scope)?
            .bookmark(name)
            .map_err(credential)?
            .ok_or_else(|| denied("bookmark does not exist"))?;
        inner.missing_start(scope, target).await
    }
    pub async fn follow_bookmark(&self, scope: Scope, name: &str) -> Result<TipId, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let target = inner
            .bookmark_target(scope, name)?
            .ok_or_else(|| denied("bookmark does not exist"))?;
        inner.require_held_start(scope, target).await?;
        inner.follow_target(scope, name, target).await?;
        drop(flush_guard(inner, &self.inner).await?);
        self.settle().await?;
        Ok(target)
    }
    pub async fn enroll_line_node(
        &self,
        identity: &dyn rocky_credentials::IdentityProvider,
    ) -> Result<LineNode, Error> {
        let (mut chain, mut known) = {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            (
                inner.config.credentials.clone(),
                inner.config.revocations.clone(),
            )
        };
        if let Some(certificate) = chain.certificate() {
            known.link(certificate.clone()).map_err(credential)?;
        }
        let owner = identity.public_key().map_err(credential)?;
        if chain.principal() != Some(owner) {
            return Err(denied("line node belongs to another identity"));
        }
        if chain
            .0
            .last()
            .is_some_and(|leaf| leaf.capability.kind == rocky_core::PrincipalKind::Node)
        {
            chain.0.pop();
        }
        let key = PrivateKey::new();
        let membership = known.membership().map_err(credential)?;
        if !membership.can_link(owner, |node| known.identity_unlinks(owner, node)) {
            return Err(denied("identity membership limit reached"));
        }
        let sequence = membership.next_sequence(owner).map_err(credential)?;
        let credentials = chain
            .certify_member(
                identity,
                &key,
                sequence,
                membership.head(owner).map(|head| head.certificate),
            )
            .map_err(credential)?;
        known
            .link(
                credentials
                    .certificate()
                    .ok_or_else(|| denied("missing line certificate"))?
                    .clone(),
            )
            .map_err(credential)?;
        self.learn_revocations(&known).await?;
        Ok(LineNode { key, credentials })
    }
    pub async fn restore_line_node(&self, node: LineNode) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        if node.credentials.principal() != inner.config.credentials.principal() {
            return Err(denied("line node belongs to another identity"));
        }
        inner.verify_chain(&node.credentials, node.key.public_key(), now()?)?;
        let records = collect_rows(
            inner
                .conn
                .query(
                    "SELECT line FROM secure_line_nodes WHERE node=?",
                    [node.key.public_key().as_bytes().to_vec()],
                )
                .await?,
        )
        .await?;
        let line = match records.as_slice() {
            [] => return Err(denied("line node was not registered")),
            [record] => match record.as_slice() {
                [SqlValue::Blob(line)] => line,
                _ => return Err(Error::Corrupt("line node".into())),
            },
            _ => {
                return Err(Error::Corrupt(
                    "a node author log belongs to one line".into(),
                ));
            }
        };
        let root = decode(line)?;
        let author = identity::NodeAuthor {
            writer: identity::node_writer(&node.credentials, &node.key.public_key())?,
            chain: Chain::new(node.credentials.clone())?,
            credentials: node.credentials,
            key: node.key,
        };
        identity::check_node_chain(&author.credentials)?;
        inner.line_nodes.insert(root, author);
        if let Some((scope, _)) = inner.workspace.followed
            && inner.node_author.is_none()
        {
            let target = inner.workspace.tip;
            if inner.graph_for(scope)?.schema(target).is_ok() {
                inner.select_line(scope, target).await?;
            }
        }
        Ok(())
    }
    #[cfg(any(test, feature = "test-support"))]
    pub async fn select_line_node_unchecked(&self, node: LineNode) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.node_author = Some(identity::NodeAuthor {
            writer: identity::node_writer(&node.credentials, &node.key.public_key())?,
            chain: Chain::new(node.credentials.clone())?,
            credentials: node.credentials,
            key: node.key,
        });
        Ok(())
    }
    pub async fn register_line_node(&self, node: LineNode) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let (scope, _) = inner
            .workspace
            .followed
            .as_ref()
            .ok_or_else(|| denied("follow a bookmark first"))?;
        if inner
            .staged_publication_writers()
            .await?
            .iter()
            .any(|writer| *writer != node.key.public_key())
        {
            return Err(denied(
                "a publication needs one writer across its bundles, so a replacement cannot finish it",
            ));
        }
        if !inner
            .node_continues(*scope, inner.workspace.tip, node.key.public_key())
            .await?
        {
            return Err(denied(
                "a node author log cannot cross a fork; enroll another node",
            ));
        }
        let roots = inner
            .graph_for(*scope)?
            .author_line_roots(inner.workspace.tip)
            .map_err(credential)?;
        let root = *roots
            .first()
            .ok_or_else(|| Error::Corrupt("author line root missing".into()))?;
        let owner = inner
            .config
            .credentials
            .principal()
            .ok_or_else(|| denied("identity credential missing"))?;
        if node
            .credentials
            .principal()
            .ok_or_else(|| denied("identity credential missing"))?
            != owner
        {
            return Err(denied("line node belongs to another identity"));
        }
        inner.verify_chain(&node.credentials, node.key.public_key(), now()?)?;
        let selected = identity::NodeAuthor {
            writer: identity::node_writer(&node.credentials, &node.key.public_key())?,
            chain: Chain::new(node.credentials.clone())?,
            credentials: node.credentials,
            key: node.key,
        };
        let bound_root = transaction!(inner, |inner| {
            identity::check_node_chain(&selected.credentials)?;
            let existing = collect_rows(
                inner
                    .conn
                    .query(
                        "SELECT line FROM secure_line_nodes WHERE node=?",
                        [selected.key.public_key().as_bytes().to_vec()],
                    )
                    .await?,
            )
            .await?;
            let bound = match existing.as_slice() {
                [] => {
                    inner.conn.execute("INSERT INTO secure_line_nodes VALUES(?,?) ON CONFLICT(line) DO UPDATE SET node=excluded.node",[encode(&root)?,selected.key.public_key().as_bytes().to_vec()]).await?;
                    root
                }
                [record] => match record.as_slice() {
                    [SqlValue::Blob(bytes)] => {
                        let existing_line: TipId = decode(bytes)?;
                        let target_unbound = collect_rows(
                            inner
                                .conn
                                .query(
                                    "SELECT 1 FROM secure_line_nodes WHERE line=?",
                                    [encode(&root)?],
                                )
                                .await?,
                        )
                        .await?
                        .is_empty();
                        let allows_ancestor = existing_line != root
                            && target_unbound
                            && inner.can_inherit_ancestor_line_node().await?
                            && inner.nearest_bound_ancestor(&roots[1..]).await?
                                == Some(existing_line);
                        if existing_line != root && !allows_ancestor {
                            return Err(denied("a node author log belongs to one line"));
                        }
                        existing_line
                    }
                    _ => return Err(Error::Corrupt("line node".into())),
                },
                _ => return Err(denied("a node author log belongs to one line")),
            };
            Ok(bound)
        })?;
        inner.line_nodes.insert(bound_root, selected.clone());
        inner.node_author = Some(selected);
        inner.line_node_failure = None;
        flush_guard(inner, &self.inner).await.map(|_| ())
    }
    pub async fn own_chain(
        &self,
        scope: Scope,
        identity: PublicKey,
        lane: PublicKey,
    ) -> Result<(rocky_credentials::ChainLink, Vec<TipStatement>), Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let graph = inner.scope_graph(scope)?;
        let staged: BTreeSet<Commitment> = rows(
            &inner.conn,
            "SELECT digest FROM secure_tip_statements WHERE staged=1",
        )
        .await?
        .into_iter()
        .filter_map(|record| match record.as_slice() {
            [SqlValue::Blob(digest)] => Commitment::try_from(digest.as_slice()).ok(),
            _ => None,
        })
        .collect();
        let next = graph
            .next_link_excluding(&identity, &lane, &staged)
            .map_err(credential)?;
        let mut statements = Vec::new();
        for statement in TipRecord::all(&graph) {
            if statement
                .chain_place()
                .is_some_and(|(signer, link)| signer == identity && link.lane == lane)
                && !staged.contains(&statement.id()?)
            {
                statements.push(statement.statement());
            }
        }
        Ok((next, statements))
    }
    pub async fn publish_tip_statements(
        &self,
        statements: &[TipStatement],
    ) -> Result<usize, Error> {
        let candidate = self.preview_tip_statements(statements).await?;
        self.publish_tip_candidate(candidate).await
    }
    pub async fn publish_tip_candidate(
        &self,
        mut candidate: TipCandidate<'_>,
    ) -> Result<usize, Error> {
        {
            let mut inner = self.inner.lock(crate::replica::Class::Background).await;
            candidate.refresh(&inner)?;
            candidate.check(&inner, TipOrigin::Published)?;
            inner.publication_fault(1)?;
        }
        self.admit_tip_statements(candidate, None, TipOrigin::Published)
            .await
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationPending;
impl std::fmt::Display for MigrationPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "a staged schema switch must finish or be withdrawn before this node signs again",
        )
    }
}
impl std::error::Error for MigrationPending {}

#[cfg(test)]
const MAX_FRONTIER_HEADERS: usize = 1 << 18;
#[cfg(test)]
const MAX_STORED_HEADER_BYTES: usize = 32 * 1024 * 1024;

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(super) struct StoredHeader {
    hash: Hash,
    public_key: PublicKey,
    seq_num: u64,
    pub(super) tip: TipId,
    pub(super) scope: ResourceScope,
    pub(super) author: Option<WriterId>,
    pub(super) author_sequence: u64,
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct StoredHeaders {
    entries: HashMap<Hash, (Vec<u8>, StoredHeader)>,
    bytes: usize,
    limits: Option<(usize, usize)>,
}
#[cfg(test)]
impl StoredHeaders {
    fn insert(&mut self, bytes: &[u8], header: StoredHeader) {
        let (count_limit, byte_limit) = self
            .limits
            .unwrap_or((MAX_FRONTIER_HEADERS, MAX_STORED_HEADER_BYTES));
        if let Some((old, _)) = self.entries.remove(&header.hash) {
            self.bytes -= old.len();
        }
        if self.entries.len() >= count_limit || self.bytes.saturating_add(bytes.len()) > byte_limit
        {
            self.entries.clear();
            self.bytes = 0;
        }
        if count_limit != 0 && bytes.len() <= byte_limit {
            self.bytes += bytes.len();
            self.entries.insert(header.hash, (bytes.to_vec(), header));
        }
    }
}
#[cfg(test)]
impl<A: RowApplication> Inner<A> {
    pub(super) fn oracle_header(&self, bytes: &[u8]) -> Result<StoredHeader, Error> {
        let hash = Hash::new(bytes);
        {
            let memo = self
                .frontier_headers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((original, header)) = memo.entries.get(&hash)
                && original == bytes
            {
                return Ok(*header);
            }
        }
        self.position_oracles
            .decodes
            .fetch_add(1, Ordering::Relaxed);
        let header: p2panda_core::Header<Extensions> = decode(bytes)?;
        let e = &header.extensions;
        let fields = StoredHeader {
            hash,
            public_key: header.public_key,
            seq_num: header.seq_num,
            tip: e.tip,
            scope: e.scope,
            author: e.author(&header.public_key),
            author_sequence: e.author_sequence,
        };
        self.frontier_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(bytes, fields);
        Ok(fields)
    }
    pub(crate) fn stored_header_memo_limits(&self, count: usize, bytes: usize) {
        *self
            .frontier_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = StoredHeaders {
            limits: Some((count, bytes)),
            ..Default::default()
        };
    }
    pub(crate) fn stored_header_memo_stats(&self) -> (usize, usize, u64) {
        let memo = self
            .frontier_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            memo.entries.len(),
            memo.bytes,
            self.position_oracles.decodes.load(Ordering::Relaxed),
        )
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum PathEnd {
    Visible,
    Hidden,
    Cyclic,
}
#[derive(PartialEq)]
struct Walk {
    bounds: Vec<SealFrontier>,
    end: PathEnd,
}
pub(super) struct SealPaths {
    target: TipId,
    last: Option<LastSeal>,
    settled: HashMap<TipId, Option<SettledWrites>>,
    cursor: TipId,
    positions: HashMap<TipId, usize>,
    anchors: HashMap<TipId, TipId>,
    bounds: Vec<SealFrontier>,
    end: Option<PathEnd>,
}

impl SealPaths {
    pub(super) fn new(target: TipId) -> Self {
        Self {
            target,
            last: None,
            settled: HashMap::new(),
            cursor: target,
            positions: HashMap::new(),
            anchors: HashMap::new(),
            bounds: Vec::new(),
            end: None,
        }
    }

    pub(super) fn sealed(graph: &TipGraph, seal: &SignedSeal) -> Result<Self, Error> {
        let mut paths = Self::new(seal.statement.tip);
        paths
            .bounds
            .push(graph.seal_frontier(seal).map_err(credential)?);
        paths.last = Some(LastSeal::of(graph, seal)?);
        paths.positions.insert(paths.cursor, 1);
        Ok(paths)
    }

    pub(super) fn admits<A: RowApplication>(
        &mut self,
        graph: &TipGraph,
        source: TipId,
        author: WriterId,
        sequence: u64,
    ) -> Result<bool, Error> {
        self.path::<A>(graph, source)?.admits(author, sequence)
    }

    pub(super) fn path<'p, A: RowApplication>(
        &'p mut self,
        graph: &'p TipGraph,
        source: TipId,
    ) -> Result<TargetFramePath<'p>, Error> {
        if self.positions.is_empty() {
            let closing = Inner::<A>::closing_seal(graph, self.cursor)?;
            self.bounds = Inner::<A>::bound_of(graph, closing)?;
            self.last = closing.map(|seal| LastSeal::of(graph, seal)).transpose()?;
            self.positions.insert(self.cursor, self.bounds.len());
        }
        let anchor = if let Some(&known) = self.anchors.get(&source) {
            known
        } else {
            let anchor = graph.late_anchor(source).map_err(credential)?;
            if anchor != source {
                self.anchors.insert(source, anchor);
            }
            anchor
        };
        loop {
            let len = self
                .positions
                .get(&source)
                .into_iter()
                .chain(self.positions.get(&anchor))
                .min();
            if let Some(&len) = len {
                return Ok(TargetFramePath {
                    graph,
                    bounds: &self.bounds[..len],
                    end: PathEnd::Visible,
                    settled: None,
                });
            }
            if let Some(end) = self.end {
                self.settle(graph, source)?;
                return Ok(TargetFramePath {
                    graph,
                    bounds: &self.bounds,
                    end,
                    settled: self.settled.get(&source).and_then(Option::as_ref),
                });
            }
            let Some(parent) =
                Inner::<A>::frame_parent(graph, self.cursor, &mut self.bounds, true)?
            else {
                self.end = Some(PathEnd::Hidden);
                continue;
            };
            match self.positions.entry(parent) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(self.bounds.len());
                    self.cursor = parent;
                }
                std::collections::hash_map::Entry::Occupied(_) => self.end = Some(PathEnd::Cyclic),
            }
        }
    }

    fn settle(&mut self, graph: &TipGraph, source: TipId) -> Result<(), Error> {
        if self.end != Some(PathEnd::Hidden) || self.settled.contains_key(&source) {
            return Ok(());
        }
        let anchor = graph
            .late_anchor_before_removals(source)
            .map_err(credential)?;
        let settled = match self.positions.get(&anchor) {
            Some(&len) if anchor != source => Some(SettledWrites {
                seals: (anchor, self.target),
                bounds: self.bounds[..len].to_vec(),
                last: self.last.clone(),
            }),
            _ => None,
        };
        self.settled.insert(source, settled);
        Ok(())
    }
}

pub(super) struct FramePath<'g> {
    graph: &'g TipGraph,
    walk: Walk,
    settled: Option<SettledWrites>,
}
struct SettledWrites {
    seals: (TipId, TipId),
    bounds: Vec<SealFrontier>,
    last: Option<LastSeal>,
}
#[derive(Clone)]
struct LastSeal {
    covered: Vec<rocky_credentials::AuthorMark>,
    left_out: SealFrontier,
}
impl LastSeal {
    fn of(graph: &TipGraph, seal: &SignedSeal) -> Result<Self, Error> {
        Ok(Self {
            covered: seal.statement.advances.clone(),
            left_out: graph.abandoned_writes(seal).map_err(credential)?,
        })
    }
    fn decision(&self, author: WriterId, sequence: u64) -> Option<SealDecision> {
        let mark = |marks: &[rocky_credentials::AuthorMark]| {
            marks
                .iter()
                .find(|mark| mark.author == author)
                .map(|mark| mark.sequence)
        };
        mark(&self.covered)
            .filter(|covered| sequence <= *covered)
            .map(|covered| SealDecision::of(sequence, covered, mark(&self.left_out)))
    }
}
impl SettledWrites {
    fn admits(&self, graph: &TipGraph, author: WriterId, sequence: u64) -> Result<bool, Error> {
        Ok(
            reach_of(&self.bounds, author).is_some_and(|reach| sequence <= reach)
                && self
                    .decision(graph, author, sequence)?
                    .is_some_and(|decision| decision.kept),
        )
    }
    fn decision(
        &self,
        graph: &TipGraph,
        author: WriterId,
        sequence: u64,
    ) -> Result<Option<SealDecision>, Error> {
        let first = graph
            .first_seal_decision(self.seals, author, sequence)
            .map_err(credential)?;
        Ok(first.or_else(|| self.last.as_ref()?.decision(author, sequence)))
    }
    fn admitted_runs(
        &self,
        graph: &TipGraph,
        author: WriterId,
        (start, end): (u64, u64),
    ) -> Result<Vec<(u64, u64)>, Error> {
        let mut runs = Vec::<(u64, u64)>::new();
        let Some(reach) = reach_of(&self.bounds, author) else {
            return Ok(runs);
        };
        let end = end.min(reach);
        let mut at = start;
        while at <= end {
            let Some(decision) = self.decision(graph, author, at)? else {
                break;
            };
            let through = decision.through.min(end);
            if decision.kept {
                match runs.last_mut() {
                    Some((_, last)) if *last + 1 == at => *last = through,
                    _ => runs.push((at, through)),
                }
            }
            if through == end {
                break;
            }
            at = through + 1;
        }
        Ok(runs)
    }
    fn size(&self) -> usize {
        frontier_bytes(&self.bounds)
            + self.last.as_ref().map_or(0, |last| {
                std::mem::size_of_val(last.covered.as_slice())
                    + std::mem::size_of_val(last.left_out.as_ref())
            })
    }
}
pub(super) struct TargetFramePaths<'a> {
    graph: &'a TipGraph,
    target: TipId,
    bounds: Vec<SealFrontier>,
    end: PathEnd,
    positions: BTreeMap<TipId, usize>,
    anchors: BTreeMap<TipId, Option<usize>>,
    settled: BTreeMap<TipId, Option<SettledWrites>>,
    cyclic: BTreeMap<TipId, FramePath<'a>>,
}
pub(super) struct TargetFramePath<'a> {
    graph: &'a TipGraph,
    bounds: &'a [SealFrontier],
    end: PathEnd,
    settled: Option<&'a SettledWrites>,
}
#[derive(PartialEq)]
pub(super) struct LedgerView {
    tips: Vec<(TipId, usize)>,
    walk: Walk,
    seals: Vec<rocky_credentials::SignedSeal>,
}
fn frontier_bytes(bounds: &[SealFrontier]) -> usize {
    std::mem::size_of_val(bounds)
        + bounds
            .iter()
            .map(|bound| std::mem::size_of_val(bound.as_ref()))
            .sum::<usize>()
}
fn reach_of(bounds: &[SealFrontier], author: WriterId) -> Option<u64> {
    bounds.iter().try_fold(u64::MAX, |reach, frontier| {
        let at = frontier
            .binary_search_by_key(&author, |mark| mark.author)
            .ok()?;
        Some(reach.min(frontier[at].sequence))
    })
}
impl FramePath<'_> {
    fn view(&self) -> TargetFramePath<'_> {
        TargetFramePath {
            graph: self.graph,
            bounds: &self.walk.bounds,
            end: self.walk.end,
            settled: self.settled.as_ref(),
        }
    }
    pub(super) fn admits(&self, author: WriterId, sequence: u64) -> Result<bool, Error> {
        self.view().admits(author, sequence)
    }
    pub(super) fn admitted_runs(
        &self,
        author: WriterId,
        range: (u64, u64),
    ) -> Result<Vec<(u64, u64)>, Error> {
        self.view().admitted_runs(author, range)
    }
    fn settles(&self, author: WriterId, sequence: u64) -> Result<bool, Error> {
        match &self.settled {
            Some(settled) => settled.admits(self.graph, author, sequence),
            None => Ok(false),
        }
    }
    pub(super) fn reaches_source(&self) -> bool {
        self.walk.end == PathEnd::Visible
    }
}
impl TargetFramePaths<'_> {
    pub(super) fn path<A: RowApplication>(
        &mut self,
        source: TipId,
    ) -> Result<TargetFramePath<'_>, Error> {
        if self.end == PathEnd::Cyclic {
            let path = match self.cyclic.entry(source) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(Inner::<A>::frame_path(self.graph, source, self.target)?)
                }
            };
            return Ok(path.view());
        }
        if let Some(&len) = self.positions.get(&source) {
            return Ok(TargetFramePath {
                graph: self.graph,
                bounds: &self.bounds[..len],
                end: PathEnd::Visible,
                settled: None,
            });
        }
        let position = match self.anchors.entry(source) {
            std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let anchor = self.graph.late_anchor(source).map_err(credential)?;
                *entry.insert(self.positions.get(&anchor).copied())
            }
        };
        Ok(match position {
            Some(len) => TargetFramePath {
                graph: self.graph,
                bounds: &self.bounds[..len],
                end: PathEnd::Visible,
                settled: None,
            },
            None => TargetFramePath {
                graph: self.graph,
                bounds: &self.bounds,
                end: PathEnd::Hidden,
                settled: match self.settled.entry(source) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        let anchor = self
                            .graph
                            .late_anchor_before_removals(source)
                            .map_err(credential)?;
                        entry.insert(match self.positions.get(&anchor) {
                            Some(&len) if anchor != source => Some(SettledWrites {
                                seals: (anchor, self.target),
                                bounds: self.bounds[..len].to_vec(),
                                last: Inner::<A>::closing_seal(self.graph, self.target)?
                                    .map(|seal| LastSeal::of(self.graph, seal))
                                    .transpose()?,
                            }),
                            _ => None,
                        })
                    }
                }
                .as_ref(),
            },
        })
    }
}
impl TargetFramePath<'_> {
    pub(super) fn admits(&self, author: WriterId, sequence: u64) -> Result<bool, Error> {
        if let Some(settled) = self.settled
            && settled.admits(self.graph, author, sequence)?
        {
            return Ok(true);
        }
        if !reach_of(self.bounds, author).is_some_and(|reach| sequence <= reach) {
            return Ok(false);
        }
        match self.end {
            PathEnd::Visible => Ok(true),
            PathEnd::Hidden => Ok(false),
            PathEnd::Cyclic => Err(denied("cyclic tip graph")),
        }
    }
    pub(super) fn admitted_runs(
        &self,
        author: WriterId,
        (start, end): (u64, u64),
    ) -> Result<Vec<(u64, u64)>, Error> {
        if let Some(settled) = self.settled {
            return settled.admitted_runs(self.graph, author, (start, end));
        }
        match (reach_of(self.bounds, author), self.end) {
            (Some(reach), PathEnd::Visible) if start <= reach => Ok(vec![(start, end.min(reach))]),
            (Some(reach), PathEnd::Cyclic) if start <= reach => Err(denied("cyclic tip graph")),
            _ => Ok(Vec::new()),
        }
    }
}

impl<A: RowApplication> Inner<A> {
    #[cfg(test)]
    pub(in crate::replica) fn publication_fault(&mut self, step: u8) -> Result<(), Error> {
        if self.publication_fault == Some(step) {
            self.publication_fault = None;
            return Err(Error::InjectedFailure);
        }
        Ok(())
    }
    #[cfg(not(test))]
    pub(in crate::replica) fn publication_fault(&mut self, _step: u8) -> Result<(), Error> {
        Ok(())
    }
}
impl<A: RowApplication> EncryptedReplica<A> {
    #[cfg(test)]
    pub(crate) async fn fail_publication_after(&self, step: u8) {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .publication_fault = Some(step);
    }
}
