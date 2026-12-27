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

#[derive(Default)]
struct Path {
    writers: BTreeMap<WriterId, Latest>,
    undo: Vec<(WriterId, Option<Latest>)>,
}

impl Path {
    fn advance(&mut self, marks: &[AuthorMark], depth: usize) -> bool {
        for &AuthorMark { author, sequence } in marks {
            let previous = self.writers.insert(author, Latest { sequence, depth });
            if previous.is_some_and(|prior| prior.sequence > sequence) {
                return false;
            }
            if depth != 0 && previous.is_none_or(|prior| prior.depth != depth) {
                self.undo.push((author, previous));
            }
        }
        #[cfg(test)]
        tests::history_cost::peak(self.writers.len(), self.undo.len());
        true
    }

    fn restore(&mut self, checkpoint: usize) {
        for (writer, previous) in self.undo.drain(checkpoint..) {
            #[cfg(test)]
            tests::history_cost::RESTORES.update(|n| n + 1);
            match previous {
                Some(prior) => self.writers.insert(writer, prior),
                None => self.writers.remove(&writer),
            };
        }
    }
}

pub(super) struct CheckedPath {
    pub(super) last: usize,
    pub(super) marks: Arc<[AuthorMark]>,
    pub(super) abandoned: BTreeMap<WriterId, u64>,
}

pub(super) fn check(
    seals: &[SignedSeal],
    order: &[usize],
    parents: Vec<usize>,
    bases: &[usize],
    inherit: impl Fn(usize) -> Result<frontier::SealedAuthors, Error>,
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
    let mut abandoned = BTreeMap::<WriterId, u64>::new();
    while current != root {
        let branch = tree[current];
        if branch.sibling != root {
            forks.push((branch.sibling, path.undo.len()));
        }
        let base;
        let (marks, discarded) = if let Some(seal) = seals.get(current) {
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
            (
                seal.statement.advances.as_slice(),
                seal.statement.abandoned.as_slice(),
            )
        } else {
            base = inherit(bases[current - root - 1])?;
            #[cfg(test)]
            tests::history_cost::inherited(base.marks.len() + base.abandoned.len());
            (base.marks.as_ref(), base.abandoned.as_ref())
        };
        if !path.advance(marks, forks.len()) {
            return Ok(None);
        }
        if forks.is_empty() {
            for mark in discarded {
                let prior = abandoned.entry(mark.author).or_default();
                *prior = (*prior).max(mark.sequence);
            }
        }
        #[cfg(test)]
        tests::history_cost::depth(forks.len());
        current = branch.first;
        if current == root
            && let Some((sibling, checkpoint)) = forks.pop()
        {
            path.restore(checkpoint);
            current = sibling;
        }
    }
    #[cfg(test)]
    {
        let path_bytes = forks.capacity() * std::mem::size_of::<(usize, usize)>()
            + path.undo.capacity() * std::mem::size_of::<(WriterId, Option<Latest>)>();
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
        marks: path
            .writers
            .into_iter()
            .map(|(author, latest)| AuthorMark {
                author,
                sequence: latest.sequence,
            })
            .collect(),
        abandoned,
    }))
}
