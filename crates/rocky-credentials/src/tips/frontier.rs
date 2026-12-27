use super::*;
use std::sync::Arc;

#[derive(Clone)]
struct SealedAuthors {
    marks: Arc<[AuthorMark]>,
    abandoned: Arc<[AuthorMark]>,
}

#[derive(Clone, Default)]
pub(super) struct Frontiers {
    genesis: Commitment,
    checked: Option<advances::CheckedAdvances>,
    recent: std::collections::VecDeque<(Commitment, SealedAuthors)>,
}

impl Frontiers {
    fn for_genesis(&mut self, genesis: Commitment) {
        if self.genesis != genesis {
            self.recent.clear();
            self.genesis = genesis;
        }
    }

    fn get(&self, id: Commitment) -> Option<&SealedAuthors> {
        self.recent
            .iter()
            .find(|(key, _)| *key == id)
            .map(|(_, authors)| authors)
    }

    fn remember(&mut self, id: Commitment, authors: SealedAuthors) {
        const RECENT: usize = 8;
        if let Some(position) = self.recent.iter().position(|(key, _)| *key == id) {
            self.recent.remove(position);
        } else if self.recent.len() == RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back((id, authors));
    }
}

impl TipGraph {
    pub fn seal_verification_order(&self) -> Result<Vec<usize>, Error> {
        let mut index = self.indexed()?;
        let mut parents = vec![usize::MAX; self.seals.len()];
        let mut complete = true;
        let mut order = Vec::with_capacity(self.seals.len());
        let genesis = self.genesis();
        for start in 0..self.seals.len() {
            let first = order.len();
            let mut position = start;
            while parents[position] == usize::MAX {
                parents[position] = self.seals.len();
                order.push(position);
                let tip = self.seals[position].statement.tip;
                if tip == genesis {
                    break;
                }
                let Some(parent) = self.indexed_parent_seal(&index, tip)? else {
                    complete = false;
                    break;
                };
                parents[position] = *index
                    .seals
                    .get(&parent.id()?)
                    .ok_or_else(|| denied("unknown parent seal"))?;
                position = parents[position];
            }
            order[first..].reverse();
        }
        let version = advances::CheckedAdvances::version(self);
        if complete
            && index.frontiers.checked != Some(version)
            && let Some(path) = advances::check(&self.seals, &order, parents)
        {
            let frontier = &mut index.frontiers;
            frontier.for_genesis(self.genesis_schema);
            frontier.remember(
                self.seals[path.last].id()?,
                SealedAuthors {
                    marks: path.marks,
                    abandoned: into_marks(path.abandoned),
                },
            );
            frontier.checked = Some(version);
        }
        Ok(order)
    }

    pub(super) fn check_seal_advances(&self, seal: &SignedSeal) -> Result<(), Error> {
        {
            let index = self.indexed()?;
            if index.frontiers.checked == Some(advances::CheckedAdvances::version(self))
                && self
                    .indexed_seal(&index, seal.id()?)
                    .is_some_and(|stored| Arc::ptr_eq(&stored.0, &seal.0) || stored == seal)
            {
                return Ok(());
            }
        }
        self.seal_frontier(seal).map(drop)
    }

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
        Ok(self.sealed_authors(seal)?.marks)
    }

    pub fn abandoned_writes(&self, seal: &SignedSeal) -> Result<Arc<[AuthorMark]>, Error> {
        Ok(self.sealed_authors(seal)?.abandoned)
    }

    fn sealed_authors(&self, seal: &SignedSeal) -> Result<SealedAuthors, Error> {
        self.check_scope(seal.statement.scope)?;
        let mut index = self.indexed()?;
        index.frontiers.for_genesis(self.genesis_schema);
        let id = seal.id()?;
        let stored = self
            .indexed_seal(&index, id)
            .is_some_and(|known| std::ptr::eq(known, seal) || known == seal);
        if stored && let Some(authors) = index.frontiers.get(id) {
            return Ok(authors.clone());
        }
        let mut chain = vec![seal];
        let mut tip = seal.statement.tip;
        let mut marks = BTreeMap::new();
        let mut abandoned = BTreeMap::<_, u64>::new();
        let genesis = self.genesis();
        while tip != genesis {
            let parent = self
                .indexed_parent_seal(&index, tip)?
                .ok_or_else(|| denied("missing seal ancestry"))?;
            if chain.len() > self.seals.len() {
                return Err(denied("cyclic seal ancestry"));
            }
            if let Some(base) = index.frontiers.get(parent.id()?) {
                #[cfg(test)]
                tests::history_cost::inherited(base.marks.len() + base.abandoned.len());
                marks.extend(base.marks.iter().map(|m| (m.author, m.sequence)));
                abandoned.extend(base.abandoned.iter().map(|m| (m.author, m.sequence)));
                break;
            }
            chain.push(parent);
            tip = parent.statement.tip;
        }
        for signed in chain.into_iter().rev() {
            #[cfg(test)]
            tests::history_cost::STEPS.update(|n| n + 1);
            #[cfg(any(test, feature = "test-support"))]
            crate::testing::count_history(|work| work.frontier_folds += 1);
            for mark in &signed.statement.abandoned {
                let last = abandoned.entry(mark.author).or_default();
                *last = mark.sequence.max(*last);
            }
            for mark in &signed.statement.advances {
                if marks
                    .insert(mark.author, mark.sequence)
                    .is_some_and(|old| old > mark.sequence)
                {
                    return Err(denied("seal author sequence regressed"));
                }
            }
        }
        #[cfg(test)]
        tests::history_cost::peak(
            marks.len() + abandoned.len(),
            index
                .frontiers
                .recent
                .iter()
                .map(|(_, f)| f.marks.len() + f.abandoned.len())
                .sum(),
        );
        let resolved = SealedAuthors {
            marks: into_marks(marks),
            abandoned: into_marks(abandoned),
        };
        if stored {
            index.frontiers.remember(id, resolved.clone());
        }
        Ok(resolved)
    }
}

fn into_marks(marks: BTreeMap<rocky_core::WriterId, u64>) -> Arc<[AuthorMark]> {
    marks
        .into_iter()
        .map(|(author, sequence)| AuthorMark { author, sequence })
        .collect()
}

#[cfg(test)]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn history_cost_remembering_a_frontier_refreshes_one_slot() {
    let mut frontiers = Frontiers::default();
    let authors = SealedAuthors {
        marks: Arc::default(),
        abandoned: Arc::default(),
    };
    for key in 0..8 {
        frontiers.remember([key; 32], authors.clone());
    }
    frontiers.remember([1; 32], authors.clone());
    let keys: Vec<_> = frontiers.recent.iter().map(|(id, _)| id[0]).collect();
    assert_eq!(keys, [0, 2, 3, 4, 5, 6, 7, 1]);
    frontiers.remember([8; 32], authors);
    assert!(frontiers.get([0; 32]).is_none());
    assert!(frontiers.get([1; 32]).is_some());
}
