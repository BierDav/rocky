use super::*;
use std::sync::Arc;

#[derive(Clone, Default)]
pub(super) struct Frontiers {
    genesis: Commitment,
    recent: std::collections::VecDeque<(Commitment, Arc<[AuthorMark]>)>,
}

impl Frontiers {
    fn get(&self, id: Commitment) -> Option<Arc<[AuthorMark]>> {
        self.recent
            .iter()
            .find(|(key, _)| *key == id)
            .map(|(_, marks)| Arc::clone(marks))
    }

    fn remember(&mut self, id: Commitment, marks: Arc<[AuthorMark]>) {
        const RECENT: usize = 8;
        if self.recent.len() == RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back((id, marks));
    }
}

impl TipGraph {
    pub fn parent_seal(&self, tip: TipId) -> Result<Option<&SignedSeal>, Error> {
        let index = self.indexed()?;
        self.indexed_parent_seal(&index, tip)
    }

    fn indexed_parent_seal(
        &self,
        index: &Places,
        tip: TipId,
    ) -> Result<Option<&SignedSeal>, Error> {
        if let Some(seal) = self.indexed_continuation(index, tip) {
            return Ok(Some(seal));
        }
        let Some((opening, _)) = self.indexed_opening(index, tip) else {
            return Ok(None);
        };
        self.indexed_seal(index, opening.statement.seal)
            .map(Some)
            .ok_or_else(|| denied("unknown seal"))
    }

    pub fn seal_frontier(&self, seal: &SignedSeal) -> Result<Arc<[AuthorMark]>, Error> {
        self.check_scope(seal.statement.scope)?;
        let mut index = self.indexed()?;
        if index.frontiers.genesis != self.genesis_schema {
            index.frontiers.recent.clear();
            index.frontiers.genesis = self.genesis_schema;
        }
        let id = seal.id()?;
        let stored = self
            .indexed_seal(&index, id)
            .is_some_and(|known| std::ptr::eq(known, seal) || known == seal);
        if stored && let Some(marks) = index.frontiers.get(id) {
            return Ok(marks);
        }
        let mut chain = vec![seal];
        let mut tip = seal.statement.tip;
        let mut marks = BTreeMap::new();
        let genesis = self.genesis();
        while tip != genesis {
            let parent = self
                .indexed_parent_seal(&index, tip)?
                .ok_or_else(|| denied("missing seal ancestry"))?;
            if chain.len() > self.seals.len() {
                return Err(denied("cyclic seal ancestry"));
            }
            if let Some(base) = index.frontiers.get(parent.id()?) {
                marks.extend(base.iter().map(|m| (m.author, m.sequence)));
                break;
            }
            chain.push(parent);
            tip = parent.statement.tip;
        }
        for signed in chain.into_iter().rev() {
            for mark in &signed.statement.advances {
                if marks
                    .insert(mark.author, mark.sequence)
                    .is_some_and(|old| old > mark.sequence)
                {
                    return Err(denied("seal author sequence regressed"));
                }
            }
        }
        let resolved: Arc<[_]> = marks
            .into_iter()
            .map(|(author, sequence)| AuthorMark { author, sequence })
            .collect();
        if stored {
            index.frontiers.remember(id, Arc::clone(&resolved));
        }
        Ok(resolved)
    }
}
