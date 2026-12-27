use super::*;

struct ProposedGraph {
    base: Arc<TipGraph>,
    graph: TipGraph,
}

pub struct TipCandidate<'a> {
    statements: &'a [TipStatement],
    scopes: BTreeMap<Scope, ProposedGraph>,
    removals: Commitment,
}

pub(in crate::replica) struct PreparedCandidate<'a> {
    pub(in crate::replica) candidate: TipCandidate<'a>,
    pub(super) new: Vec<(Commitment, &'a TipStatement)>,
}

impl<'a> TipCandidate<'a> {
    pub(super) fn preview<A: RowApplication>(
        inner: &Inner<A>,
        statements: &'a [TipStatement],
    ) -> Result<Self, Error> {
        let mut candidate = Self::base(inner, statements)?;
        for statement in statements {
            statement.id()?;
            candidate.append(statement)?;
        }
        Ok(candidate)
    }

    pub(super) fn base<A: RowApplication>(
        inner: &Inner<A>,
        statements: &'a [TipStatement],
    ) -> Result<Self, Error> {
        let mut scopes = BTreeMap::new();
        for statement in statements {
            let scope = statement.scope();
            if let std::collections::btree_map::Entry::Vacant(entry) = scopes.entry(scope) {
                let base = inner.scope_graph(scope)?;
                entry.insert(ProposedGraph {
                    graph: (*base).clone(),
                    base,
                });
            }
        }
        Ok(Self {
            statements,
            scopes,
            removals: inner.config.revocations.fingerprint().map_err(credential)?,
        })
    }

    fn append(&mut self, statement: &TipStatement) -> Result<(), Error> {
        let proposal = self
            .scopes
            .get_mut(&statement.scope())
            .ok_or(Error::Conflict)?;
        statement.append(&mut proposal.graph);
        Ok(())
    }

    pub fn graph(&self, scope: Scope) -> Result<&TipGraph, Error> {
        self.scopes
            .get(&scope)
            .map(|p| &p.graph)
            .ok_or_else(|| denied("unknown tip graph"))
    }

    fn current<A: RowApplication>(&self, inner: &Inner<A>) -> Result<bool, Error> {
        Ok(
            self.removals == inner.config.revocations.fingerprint().map_err(credential)?
                && self.scopes.iter().all(|(scope, proposal)| {
                    inner
                        .graphs
                        .get(scope)
                        .is_some_and(|graph| Arc::ptr_eq(graph, &proposal.base))
                }),
        )
    }

    pub(super) fn install(
        self,
        graphs: &mut BTreeMap<Scope, Arc<TipGraph>>,
        changed: &BTreeSet<Scope>,
    ) {
        for (scope, proposal) in self.scopes {
            if changed.contains(&scope) {
                graphs.insert(scope, Arc::new(proposal.graph));
            }
        }
    }
}

impl<'a> PreparedCandidate<'a> {
    pub(super) async fn missing<A: RowApplication>(
        inner: &Inner<A>,
        statements: &'a [TipStatement],
    ) -> Result<Vec<(Commitment, &'a TipStatement)>, Error> {
        let mut new = Vec::new();
        let mut seen = BTreeSet::new();
        for statement in statements {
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
            if exists.is_empty() {
                new.push((id, statement));
            }
        }
        Ok(new)
    }

    pub(in crate::replica) async fn build<A: RowApplication>(
        inner: &Inner<A>,
        statements: &'a [TipStatement],
    ) -> Result<Self, Error> {
        let new = Self::missing(inner, statements).await?;
        Self::from_new(TipCandidate::base(inner, statements)?, new)
    }

    pub(super) async fn from_preview<A: RowApplication>(
        inner: &Inner<A>,
        mut preview: TipCandidate<'a>,
    ) -> Result<Self, Error> {
        if !preview.current(inner)? {
            return Self::build(inner, preview.statements).await;
        }
        let new = Self::missing(inner, preview.statements).await?;
        if new.len() == preview.statements.len() {
            return Ok(Self::prepared(preview, new));
        }
        for proposal in preview.scopes.values_mut() {
            if !proposal.graph.truncate_unindexed_after(&proposal.base) {
                proposal.graph = (*proposal.base).clone();
            }
        }
        Self::from_new(preview, new)
    }

    pub(super) fn from_new(
        mut candidate: TipCandidate<'a>,
        new: Vec<(Commitment, &'a TipStatement)>,
    ) -> Result<Self, Error> {
        for (_, statement) in &new {
            candidate.append(statement)?;
        }
        Ok(Self::prepared(candidate, new))
    }

    fn prepared(candidate: TipCandidate<'a>, new: Vec<(Commitment, &'a TipStatement)>) -> Self {
        for proposal in candidate.scopes.values() {
            if proposal.graph.seals().len() > proposal.base.seals().len() + 1 {
                let _ = proposal.graph.prepare_seal_advances();
            }
        }
        Self { candidate, new }
    }

    pub(super) async fn refresh<A: RowApplication>(
        &mut self,
        inner: &Inner<A>,
    ) -> Result<(), Error> {
        if !self.candidate.current(inner)? {
            *self = Self::build(inner, self.candidate.statements).await?;
        }
        Ok(())
    }

    pub(in crate::replica) fn check<A: RowApplication>(
        &self,
        inner: &Inner<A>,
        origin: TipOrigin<'_>,
    ) -> Result<(), Error> {
        for statement in self.candidate.statements {
            statement.verify(
                inner.config.publisher,
                self.candidate.graph(statement.scope())?,
                match origin {
                    TipOrigin::Received(_) => None,
                    TipOrigin::Published => Some((&inner.config.revocations, now()?)),
                },
            )?;
        }
        Ok(())
    }
}
