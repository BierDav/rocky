use super::{
    Arc, BTreeMap, BTreeSet, Commitment, Error, Places, SealAction, TipAuthority, TipGraph, TipId,
    denied,
};

#[derive(Clone, Copy)]
enum PathError {
    Unresolved(&'static str),
    Denied(&'static str),
    LosingSeal,
}

impl From<PathError> for Error {
    fn from(error: PathError) -> Self {
        match error {
            PathError::Unresolved(message) | PathError::Denied(message) => denied(message),
            PathError::LosingSeal => Error::LosingSeal,
        }
    }
}

type PathSchema = Result<Commitment, PathError>;

#[derive(Clone, Copy)]
struct AnchorEnd {
    tip: TipId,
    reason: AnchorStop,
}

#[derive(Clone, Copy)]
enum AnchorStop {
    Active(Commitment),
    Revoked,
    Opening,
}

#[derive(Clone, Default)]
pub(super) struct Schemas {
    genesis: Commitment,
    historic: BTreeMap<TipId, Commitment>,
    active: BTreeMap<TipId, PathSchema>,
    anchors: Arc<BTreeMap<TipId, AnchorEnd>>,
}

impl Schemas {
    pub(super) fn clear(&mut self) {
        self.historic.clear();
        self.clear_active();
    }

    pub(super) fn clear_active(&mut self) {
        self.active.clear();
        self.anchors = Arc::default();
    }

    fn get(&self, tip: TipId, active: bool) -> Option<PathSchema> {
        if active {
            self.active.get(&tip).copied()
        } else {
            self.historic.get(&tip).copied().map(Ok)
        }
    }

    fn remember(&mut self, tip: TipId, active: bool, result: PathSchema) {
        if active && !matches!(result, Err(PathError::Unresolved(_))) {
            self.active.insert(tip, result);
        } else if let Ok(schema) = result {
            self.historic.insert(tip, schema);
        }
    }
}

impl TipGraph {
    pub fn schema(&self, tip: TipId) -> Result<Commitment, Error> {
        self.schema_inner(tip, true)
    }

    pub fn schema_any(&self, tip: TipId) -> Result<Commitment, Error> {
        self.schema_inner(tip, false)
    }

    pub fn late_anchor(&self, tip: TipId) -> Result<TipId, Error> {
        if self.schema(tip).is_ok() {
            return Ok(tip);
        }
        let Ok(schema) = self.schema_any(tip) else {
            return Ok(tip);
        };
        let genesis = self.genesis();
        let mut index = self.indexed()?;
        let mut cursor = tip;
        let mut path = Vec::new();
        let end = loop {
            if let Some(&known) = index.schemas.anchors.get(&cursor) {
                break known;
            }
            path.push(cursor);
            let Some(seal) = self.indexed_continuation(&index, cursor) else {
                break AnchorEnd {
                    tip: cursor,
                    reason: AnchorStop::Opening,
                };
            };
            if self.revoked.contains(&cursor.0) {
                break AnchorEnd {
                    tip: cursor,
                    reason: AnchorStop::Revoked,
                };
            }
            if path.len() > self.seals.len() {
                return Err(denied("cyclic tip graph"));
            }
            #[cfg(any(test, feature = "test-support"))]
            crate::testing::count_history(|work| work.source_hops += 1);
            cursor = seal.statement.tip;
            if let Ok(active) = self.resolve_schema(&mut index, genesis, cursor, true) {
                break AnchorEnd {
                    tip: cursor,
                    reason: AnchorStop::Active(active),
                };
            }
        };
        for source in path {
            Arc::make_mut(&mut index.schemas.anchors).insert(source, end);
        }
        Ok(match end.reason {
            AnchorStop::Active(active) if active == schema => end.tip,
            _ => tip,
        })
    }

    fn schema_inner(&self, tip: TipId, active: bool) -> Result<Commitment, Error> {
        let genesis = self.genesis();
        if tip == genesis {
            return Ok(self.genesis_schema);
        }
        let mut index = self.indexed()?;
        if index.schemas.genesis != self.genesis_schema {
            index.schemas.clear();
            index.schemas.genesis = self.genesis_schema;
        }
        self.resolve_schema(&mut index, genesis, tip, active)
            .map_err(Error::from)
    }

    fn resolve_schema(
        &self,
        index: &mut Places,
        genesis: TipId,
        tip: TipId,
        active: bool,
    ) -> PathSchema {
        let mut cursor = tip;
        let mut path = Vec::new();
        let mut visited = BTreeSet::new();
        let mut resolved = loop {
            if cursor == genesis {
                break Ok(self.genesis_schema);
            }
            if let Some(known) = index.schemas.get(cursor, active) {
                break known;
            }
            if !visited.insert(cursor) {
                break Err(PathError::Unresolved("cyclic tip graph"));
            }
            #[cfg(test)]
            super::tests::count_schema_step();
            match self.schema_parent(index, genesis, cursor, active) {
                Ok((parent, schema)) => {
                    path.push((cursor, schema));
                    cursor = parent;
                }
                Err(error) => {
                    index.schemas.remember(cursor, active, Err(error));
                    break Err(error);
                }
            }
        };
        for (tip, schema) in path.into_iter().rev() {
            resolved = resolved.map(|_| schema);
            index.schemas.remember(tip, active, resolved);
        }
        resolved
    }

    fn schema_parent(
        &self,
        index: &mut Places,
        genesis: TipId,
        tip: TipId,
        active: bool,
    ) -> Result<(TipId, Commitment), PathError> {
        if let Some(seal) = self.indexed_continuation(index, tip)
            && let SealAction::Continue { schema } = seal.statement.action
        {
            let parent = seal.statement.tip;
            if active && self.indexed_winner(index, parent) != Some(seal) {
                return Err(PathError::LosingSeal);
            }
            return Ok((parent, schema));
        }
        let (opening, authority) = self
            .indexed_opening(index, tip)
            .ok_or(PathError::Unresolved("unknown tip"))?;
        let seal = self
            .indexed_seal(index, opening.statement.seal)
            .ok_or(PathError::Unresolved("unknown seal"))?;
        let parent = seal.statement.tip;
        let schema = opening.statement.schema;
        if active {
            if self.revoked.contains(&tip.0) {
                return Err(PathError::Denied("tip opening is revoked"));
            }
            if self.indexed_winner(index, parent) != Some(seal) {
                return Err(PathError::Denied("tip opens on a losing seal"));
            }
            if authority == TipAuthority::Issuer
                && (seal.statement.action != SealAction::Close
                    || self.resolve_schema(index, genesis, parent, false)? == schema)
            {
                return Err(PathError::Denied(
                    "an issuer only opens migration successors",
                ));
            }
        }
        Ok((parent, schema))
    }
}
