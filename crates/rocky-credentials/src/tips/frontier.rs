use super::*;
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct SealedAuthors {
    pub(super) marks: Arc<[AuthorMark]>,
    pub(super) abandoned: Arc<[AuthorMark]>,
    pub(super) stretch: Stretch,
}

#[derive(Clone, Default)]
pub(super) struct Stretch {
    work: usize,
    halfway: Option<Halfway>,
}

#[derive(Clone)]
struct Halfway {
    seal: Commitment,
    marks: Arc<[AuthorMark]>,
    abandoned: Arc<[AuthorMark]>,
}

pub(super) type Kept = (Commitment, SealedAuthors);

impl Stretch {
    pub(super) fn walk(
        &mut self,
        seal: &SignedSeal,
        totals: usize,
        copy: impl FnOnce() -> (Arc<[AuthorMark]>, Arc<[AuthorMark]>),
    ) -> Result<Option<Kept>, Error> {
        const SHORT_WALK: usize = 64;
        let longest = SHORT_WALK.max(2 * totals);
        self.work += 1 + seal.statement.advances.len() + seal.statement.abandoned.len();
        let paid_by_its_second_half = match self.work >= longest {
            true => self.halfway.take(),
            false => None,
        };
        if paid_by_its_second_half.is_some() {
            self.work = 0;
        }
        if self.halfway.is_none() && self.work >= longest / 2 {
            let (marks, abandoned) = copy();
            self.halfway = Some(Halfway {
                seal: seal.id()?,
                marks,
                abandoned,
            });
        }
        Ok(paid_by_its_second_half.map(|halfway| {
            let authors = SealedAuthors {
                marks: halfway.marks,
                abandoned: halfway.abandoned,
                stretch: Self::default(),
            };
            (halfway.seal, authors)
        }))
    }
}

#[derive(Clone, Default)]
pub(super) struct Frontiers {
    genesis: Commitment,
    checked: usize,
    recent: std::collections::VecDeque<(Commitment, SealedAuthors)>,
    kept: BTreeMap<Commitment, SealedAuthors>,
}

impl Frontiers {
    pub(super) fn for_genesis(&mut self, genesis: Commitment) {
        if self.genesis != genesis {
            self.recent.clear();
            self.kept.clear();
            self.checked = 0;
            self.genesis = genesis;
        }
    }

    fn get(&self, id: Commitment) -> Option<&SealedAuthors> {
        self.kept.get(&id).or_else(|| {
            self.recent
                .iter()
                .find(|(key, _)| *key == id)
                .map(|(_, authors)| authors)
        })
    }

    #[cfg(test)]
    pub(super) fn kept_marks(&self) -> usize {
        self.kept
            .values()
            .map(|authors| authors.marks.len() + authors.abandoned.len())
            .sum()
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
        self.seal_order(&mut index, 0)
    }

    pub fn prepare_seal_advances(&self) -> Result<bool, Error> {
        let mut index = self.indexed()?;
        let checked = index.frontiers.checked;
        self.seal_order(&mut index, checked)?;
        Ok(index.frontiers.checked == self.seals.len())
    }

    fn seal_order(&self, index: &mut Places, from: usize) -> Result<Vec<usize>, Error> {
        let seals = &self.seals[from..];
        let mut parents = vec![usize::MAX; seals.len()];
        let mut bases = Vec::new();
        let mut roots = BTreeMap::new();
        let mut complete = true;
        let mut order = Vec::with_capacity(seals.len());
        let genesis = self.genesis();
        for start in 0..seals.len() {
            let first = order.len();
            let mut position = start;
            while parents[position] == usize::MAX {
                parents[position] = seals.len();
                order.push(position);
                let statement = &seals[position].statement;
                complete &= statement.scope == self.scope;
                let tip = statement.tip;
                if tip == genesis {
                    break;
                }
                let Some(parent) = self.indexed_parent_seal(index, tip)? else {
                    complete = false;
                    break;
                };
                let parent = *index
                    .seals
                    .get(&parent.id()?)
                    .ok_or_else(|| denied("unknown parent seal"))?;
                if parent < from {
                    parents[position] = *roots.entry(parent).or_insert_with(|| {
                        bases.push(parent);
                        seals.len() + bases.len()
                    });
                    break;
                }
                parents[position] = parent - from;
                position = parents[position];
            }
            order[first..].reverse();
        }
        if complete
            && index.frontiers.checked != self.seals.len()
            && let Some(path) = advances::check(seals, &order, parents, &bases, |parent| {
                self.indexed_authors(index, &self.seals[parent])
            })?
        {
            let walked_every_seal = from == 0;
            if walked_every_seal {
                index.frontiers.kept.clear();
            }
            index.frontiers.kept.extend(path.kept);
            index
                .frontiers
                .remember(seals[path.last].id()?, path.authors);
            index.frontiers.checked = self.seals.len();
        }
        Ok(order)
    }

    pub(super) fn check_seal_advances(&self, seal: &SignedSeal) -> Result<(), Error> {
        {
            let index = self.indexed()?;
            if let Some(&position) = index.seals.get(&seal.id()?)
                && position < index.frontiers.checked
                && let Some(stored) = self.seals.get(position)
                && stored.statement.scope == self.scope
                && (Arc::ptr_eq(&stored.0, &seal.0) || stored == seal)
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
        let id = seal.id()?;
        let stored = self
            .indexed_seal(&index, id)
            .is_some_and(|known| std::ptr::eq(known, seal) || known == seal);
        if stored && let Some(authors) = index.frontiers.get(id) {
            return Ok(authors.clone());
        }
        let resolved = self.fold_authors(&mut index, seal)?;
        if stored {
            index.frontiers.remember(id, resolved.clone());
            let checked = index.frontiers.checked;
            if checked + 1 == self.seals.len() && index.seals.get(&id) == Some(&checked) {
                index.frontiers.checked += 1;
            }
        }
        Ok(resolved)
    }

    fn indexed_authors(
        &self,
        index: &mut Places,
        seal: &SignedSeal,
    ) -> Result<SealedAuthors, Error> {
        if let Some(authors) = index.frontiers.get(seal.id()?) {
            return Ok(authors.clone());
        }
        self.fold_authors(index, seal)
    }

    fn fold_authors(&self, index: &mut Places, seal: &SignedSeal) -> Result<SealedAuthors, Error> {
        let mut chain = vec![seal];
        let mut tip = seal.statement.tip;
        let mut marks = BTreeMap::new();
        let mut abandoned = BTreeMap::<_, u64>::new();
        let mut stretch = Stretch::default();
        let genesis = self.genesis();
        while tip != genesis {
            let parent = self
                .indexed_parent_seal(index, tip)?
                .ok_or_else(|| denied("missing seal ancestry"))?;
            if chain.len() > self.seals.len() {
                return Err(denied("cyclic seal ancestry"));
            }
            if let Some(base) = index.frontiers.get(parent.id()?) {
                #[cfg(test)]
                tests::history_cost::inherited(base.marks.len() + base.abandoned.len());
                marks.extend(base.marks.iter().map(|m| (m.author, m.sequence)));
                abandoned.extend(base.abandoned.iter().map(|m| (m.author, m.sequence)));
                stretch = base.stretch.clone();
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
            let kept = stretch.walk(signed, marks.len() + abandoned.len(), || {
                (into_marks(marks.clone()), into_marks(abandoned.clone()))
            })?;
            index.frontiers.kept.extend(kept);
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
        Ok(SealedAuthors {
            marks: into_marks(marks),
            abandoned: into_marks(abandoned),
            stretch,
        })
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
        stretch: Stretch::default(),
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
