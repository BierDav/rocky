use super::*;
use rocky_core::WriterId;

#[derive(Clone, Copy)]
struct Branch {
    first: usize,
    last: usize,
    sibling: usize,
    size: usize,
}

impl Branch {
    fn attach(tree: &mut [Self], parent: usize, child: usize, end: usize) {
        let last = tree[parent].last;
        let child_size = tree[child].size;
        tree[parent].size += child_size;
        if last == end {
            tree[parent].first = child;
            tree[parent].last = child;
        } else if child_size > tree[last].size {
            tree[last].sibling = child;
            tree[parent].last = child;
        } else {
            tree[child].sibling = tree[parent].first;
            tree[parent].first = child;
        }
    }
}

#[derive(Clone, Copy)]
struct Latest {
    sequence: u64,
    depth: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Mark {
    Sealed(WriterId),
    Abandoned(WriterId),
}

#[derive(Default)]
struct Path {
    latest: BTreeMap<Mark, Latest>,
    undo: Vec<(Mark, Option<Latest>)>,
}

struct Fork {
    sibling: usize,
    undo: usize,
    unkept_work: usize,
}

impl Path {
    fn advance(&mut self, sealed: &[AuthorMark], abandoned: &[AuthorMark], depth: usize) -> bool {
        for mark in sealed {
            let key = Mark::Sealed(mark.author);
            let previous = self.latest.get(&key).copied();
            if previous.is_some_and(|prior| prior.sequence > mark.sequence) {
                return false;
            }
            self.replace(key, previous, mark.sequence, depth);
        }
        for mark in abandoned {
            let key = Mark::Abandoned(mark.author);
            let previous = self.latest.get(&key).copied();
            let sequence =
                previous.map_or(mark.sequence, |prior| prior.sequence.max(mark.sequence));
            self.replace(key, previous, sequence, depth);
        }
        #[cfg(test)]
        tests::history_cost::peak(self.latest.len(), self.undo.len());
        true
    }

    fn replace(&mut self, key: Mark, previous: Option<Latest>, sequence: u64, depth: usize) {
        self.latest.insert(key, Latest { sequence, depth });
        if depth != 0 && previous.is_none_or(|prior| prior.depth != depth) {
            self.undo.push((key, previous));
        }
    }

    fn authors(&self, unkept_work: usize) -> frontier::SealedAuthors {
        let mut marks = Vec::new();
        let mut abandoned = Vec::new();
        for (key, &Latest { sequence, .. }) in &self.latest {
            match *key {
                Mark::Sealed(author) => marks.push(AuthorMark { author, sequence }),
                Mark::Abandoned(author) => abandoned.push(AuthorMark { author, sequence }),
            }
        }
        frontier::SealedAuthors {
            marks: marks.into(),
            abandoned: abandoned.into(),
            unkept_work,
        }
    }

    fn restore(&mut self, checkpoint: usize) {
        for (key, previous) in self.undo.drain(checkpoint..) {
            #[cfg(test)]
            tests::history_cost::RESTORES.update(|n| n + 1);
            match previous {
                Some(prior) => self.latest.insert(key, prior),
                None => self.latest.remove(&key),
            };
        }
    }
}

pub(super) struct CheckedPath {
    pub(super) last: usize,
    pub(super) authors: frontier::SealedAuthors,
    pub(super) kept: Vec<(usize, frontier::SealedAuthors)>,
}

pub(super) fn check(
    seals: &[SignedSeal],
    order: &[usize],
    parents: Vec<usize>,
    bases: &[usize],
    mut inherit: impl FnMut(usize) -> Result<frontier::SealedAuthors, Error>,
) -> Result<Option<CheckedPath>, Error> {
    let root = seals.len();
    let mut tree = vec![
        Branch {
            first: root,
            last: root,
            sibling: root,
            size: 1
        };
        root + 1 + bases.len()
    ];
    for &child in order.iter().rev() {
        Branch::attach(&mut tree, parents[child], child, root);
    }
    for base in root + 1..tree.len() {
        Branch::attach(&mut tree, root, base, root);
    }
    #[cfg(test)]
    let parent_bytes =
        parents.capacity() * std::mem::size_of::<usize>() + std::mem::size_of_val(bases);
    drop(parents);
    let mut path = Path::default();
    let mut forks = Vec::new();
    let mut current = tree[root].first;
    let mut visited = 0;
    let mut last = None;
    let mut unkept_work = 0;
    let mut kept = Vec::new();
    while current != root {
        let branch = tree[current];
        if branch.sibling != root {
            forks.push(Fork {
                sibling: branch.sibling,
                undo: path.undo.len(),
                unkept_work,
            });
        }
        let base;
        let (sealed, abandoned) = if let Some(seal) = seals.get(current) {
            #[cfg(test)]
            {
                tests::history_cost::STEPS.update(|n| n + 1);
                tests::history_cost::UPDATES.update(|n| n + seal.statement.advances.len());
            }
            #[cfg(any(test, feature = "test-support"))]
            crate::testing::count_history(|work| work.frontier_folds += 1);
            visited += 1;
            if forks.is_empty() {
                last = Some(current);
            }
            unkept_work += frontier::work_of(seal);
            (
                seal.statement.advances.as_slice(),
                seal.statement.abandoned.as_slice(),
            )
        } else {
            base = inherit(bases[current - root - 1])?;
            #[cfg(test)]
            tests::history_cost::inherited(base.marks.len() + base.abandoned.len());
            unkept_work = base.unkept_work;
            (base.marks.as_ref(), base.abandoned.as_ref())
        };
        if !path.advance(sealed, abandoned, forks.len()) {
            return Ok(None);
        }
        if branch.first != root && frontier::outweighs_keeping(unkept_work, path.latest.len()) {
            unkept_work = 0;
            kept.push((current, path.authors(unkept_work)));
        }
        #[cfg(test)]
        tests::history_cost::depth(forks.len());
        current = branch.first;
        if current == root
            && let Some(fork) = forks.pop()
        {
            path.restore(fork.undo);
            unkept_work = fork.unkept_work;
            current = fork.sibling;
        }
    }
    #[cfg(test)]
    {
        let path_bytes = forks.capacity() * std::mem::size_of::<Fork>()
            + path.undo.capacity() * std::mem::size_of::<(Mark, Option<Latest>)>();
        tests::history_cost::VECTOR_BYTES.set(
            tree.capacity() * std::mem::size_of::<Branch>()
                + std::mem::size_of_val(order)
                + parent_bytes.max(path_bytes),
        );
    }
    if visited != seals.len() {
        return Ok(None);
    }
    Ok(last.map(|last| CheckedPath {
        last,
        authors: path.authors(unkept_work),
        kept,
    }))
}
