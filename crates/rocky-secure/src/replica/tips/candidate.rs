use super::*;

struct ProposedGraph {
    base: Arc<TipGraph>,
    graph: TipGraph,
}

impl ProposedGraph {
    fn prepare_advances(&self) {
        let added = &self.graph.seals()[self.base.seals().len()..];
        if added.len() > 1 {
            let _ = self.graph.seal_verification_order();
        }
    }
}

pub struct TipCandidate<'a> {
    pub(super) statements: &'a [TipStatement],
    scopes: BTreeMap<Scope, ProposedGraph>,
    removals: Commitment,
}

impl<'a> TipCandidate<'a> {
    pub(in crate::replica) fn build<A: RowApplication>(
        inner: &Inner<A>,
        statements: &'a [TipStatement],
    ) -> Result<Self, Error> {
        let mut scopes = BTreeMap::new();
        for statement in statements {
            statement.id()?;
            let scope = statement.scope();
            let proposal = match scopes.entry(scope) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let base = inner.scope_graph(scope)?;
                    entry.insert(ProposedGraph {
                        graph: (*base).clone(),
                        base,
                    })
                }
            };
            statement.append(&mut proposal.graph);
        }
        for proposal in scopes.values() {
            proposal.prepare_advances();
        }
        Ok(Self {
            statements,
            scopes,
            removals: inner.config.revocations.fingerprint().map_err(credential)?,
        })
    }

    pub fn graph(&self, scope: Scope) -> Result<&TipGraph, Error> {
        self.scopes
            .get(&scope)
            .map(|p| &p.graph)
            .ok_or_else(|| denied("unknown tip graph"))
    }

    pub(super) fn refresh<A: RowApplication>(&mut self, inner: &Inner<A>) -> Result<(), Error> {
        if self.removals != inner.config.revocations.fingerprint().map_err(credential)?
            || self.scopes.iter().any(|(scope, proposal)| {
                inner
                    .graphs
                    .get(scope)
                    .is_none_or(|graph| !Arc::ptr_eq(graph, &proposal.base))
            })
        {
            *self = Self::build(inner, self.statements)?;
        }
        Ok(())
    }

    pub(in crate::replica) fn check<A: RowApplication>(
        &self,
        inner: &Inner<A>,
        origin: TipOrigin<'_>,
    ) -> Result<(), Error> {
        for statement in self.statements {
            statement.verify(
                inner.config.publisher,
                self.graph(statement.scope())?,
                match origin {
                    TipOrigin::Received(_) => None,
                    TipOrigin::Published => Some((&inner.config.revocations, now()?)),
                },
            )?;
        }
        Ok(())
    }

    pub(super) fn install_new(
        mut self,
        graphs: &mut BTreeMap<Scope, Arc<TipGraph>>,
        new: &[(Commitment, &TipStatement)],
        changed: &BTreeSet<Scope>,
    ) -> Result<(), Error> {
        if new.len() != self.statements.len() {
            for ProposedGraph { base, graph } in self.scopes.values_mut() {
                graph.seals_mut().truncate(base.seals().len());
                graph.openings_mut().truncate(base.openings().len());
                graph.moves_mut().truncate(base.moves().len());
                graph.checkpoints_mut().truncate(base.checkpoints().len());
            }
            for (_, statement) in new {
                let proposal = self
                    .scopes
                    .get_mut(&statement.scope())
                    .ok_or(Error::Conflict)?;
                statement.append(&mut proposal.graph);
            }
            for proposal in self.scopes.values() {
                proposal.prepare_advances();
            }
        }
        for (scope, proposal) in self.scopes {
            if changed.contains(&scope) {
                graphs.insert(scope, Arc::new(proposal.graph));
            }
        }
        Ok(())
    }
}
