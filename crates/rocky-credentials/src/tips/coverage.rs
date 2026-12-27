use super::*;
use rocky_core::WriterId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealDecision {
    pub kept: bool,
    pub through: u64,
}
impl SealDecision {
    pub fn of(sequence: u64, covered: u64, left_out: Option<u64>) -> Self {
        match left_out {
            Some(left_out) if sequence <= left_out => Self {
                kept: false,
                through: left_out.min(covered),
            },
            _ => Self {
                kept: true,
                through: covered,
            },
        }
    }
}

#[derive(Clone, Copy)]
struct Mark {
    seal: usize,
    sequence: u64,
}

#[derive(Clone, Default)]
struct Writer {
    covered: Vec<Mark>,
    left_out: Vec<Mark>,
}
impl Writer {
    fn left_out_by(&self, seal: usize) -> Option<u64> {
        self.left_out[..self.left_out.partition_point(|mark| mark.seal <= seal)]
            .last()
            .map(|mark| mark.sequence)
    }
}

#[derive(Clone, Default)]
pub(super) struct Coverage {
    genesis: Commitment,
    seals: Vec<TipId>,
    depths: BTreeMap<TipId, usize>,
    writers: BTreeMap<WriterId, Writer>,
}
impl Coverage {
    fn depth(&self, tip: TipId) -> Option<usize> {
        self.depths.get(&tip).copied()
    }
    fn first_decision(
        &self,
        seals: std::ops::Range<usize>,
        author: WriterId,
        sequence: u64,
    ) -> Option<SealDecision> {
        let writer = self.writers.get(&author)?;
        let from = writer
            .covered
            .partition_point(|mark| mark.seal < seals.start);
        let later = &writer.covered[from..];
        let first = later.get(later.partition_point(|mark| mark.sequence < sequence))?;
        (first.seal < seals.end)
            .then(|| SealDecision::of(sequence, first.sequence, writer.left_out_by(first.seal)))
    }
    fn covers_a_named_write(&self, seals: &std::ops::Range<usize>) -> bool {
        self.writers.values().any(|writer| {
            let from = writer
                .covered
                .partition_point(|mark| mark.seal < seals.start);
            (from..writer.covered.len())
                .take_while(|at| writer.covered[*at].seal < seals.end)
                .any(|at| {
                    let before = at.checked_sub(1).map(|at| writer.covered[at].sequence);
                    writer
                        .left_out_by(writer.covered[at].seal)
                        .is_some_and(|named| before.is_none_or(|before| named > before))
                })
        })
    }
    fn truncate(&mut self, seals: usize) {
        for tip in self.seals.drain(seals..) {
            self.depths.remove(&tip);
        }
        self.writers.retain(|_, writer| {
            for marks in [&mut writer.covered, &mut writer.left_out] {
                marks.truncate(marks.partition_point(|mark| mark.seal < seals));
            }
            !writer.covered.is_empty() || !writer.left_out.is_empty()
        });
    }
    fn append(&mut self, successor: TipId, seal: &SignedSeal) -> Result<(), Error> {
        let at = self.seals.len();
        for mark in &seal.statement.abandoned {
            let writer = self.writers.entry(mark.author).or_default();
            if writer
                .left_out
                .last()
                .is_none_or(|last| last.sequence < mark.sequence)
            {
                writer.left_out.push(Mark {
                    seal: at,
                    sequence: mark.sequence,
                });
            }
        }
        for mark in &seal.statement.advances {
            let writer = self.writers.entry(mark.author).or_default();
            if writer
                .covered
                .last()
                .is_some_and(|last| last.sequence > mark.sequence)
            {
                return Err(denied("seal author sequence regressed"));
            }
            writer.covered.push(Mark {
                seal: at,
                sequence: mark.sequence,
            });
        }
        self.seals.push(successor);
        self.depths.insert(successor, at + 1);
        Ok(())
    }
}

impl TipGraph {
    pub fn first_seal_decision(
        &self,
        (after, target): (TipId, TipId),
        author: WriterId,
        sequence: u64,
    ) -> Result<Option<SealDecision>, Error> {
        let mut index = self.indexed()?;
        self.cover(&mut index, target)?;
        let coverage = &index.coverage;
        match (coverage.depth(after), coverage.depth(target)) {
            (Some(after), Some(target)) if after <= target => {
                Ok(coverage.first_decision(after..target, author, sequence))
            }
            _ => Err(denied("tip is not below the target")),
        }
    }

    pub fn leaves_out_named_writes(&self, (after, target): (TipId, TipId)) -> Result<bool, Error> {
        if after == target {
            return Ok(false);
        }
        let mut index = self.indexed()?;
        self.cover(&mut index, target)?;
        let coverage = &index.coverage;
        Ok(match (coverage.depth(after), coverage.depth(target)) {
            (Some(after), Some(target)) => coverage.covers_a_named_write(&(after..target)),
            _ => false,
        })
    }

    fn cover(&self, index: &mut Places, target: TipId) -> Result<(), Error> {
        if index.coverage.genesis != self.genesis_schema {
            index.coverage = Coverage {
                genesis: self.genesis_schema,
                ..Coverage::default()
            };
        }
        if index.coverage.depths.is_empty() {
            index.coverage.depths.insert(self.genesis(), 0);
        }
        let mut missing = Vec::new();
        let mut tip = target;
        let shared = loop {
            if let Some(depth) = index.coverage.depth(tip) {
                break depth;
            }
            #[cfg(test)]
            tests::count_coverage_step();
            if missing.len() > self.seals.len() {
                return Err(denied("cyclic seal ancestry"));
            }
            let seal = self
                .indexed_parent_seal(index, tip)?
                .ok_or_else(|| denied("missing seal ancestry"))?;
            missing.push((tip, seal));
            tip = seal.statement.tip;
        };
        if missing.is_empty() {
            return Ok(());
        }
        if shared < index.coverage.seals.len() {
            index.coverage.truncate(shared);
        }
        for (successor, seal) in missing.into_iter().rev() {
            if let Err(error) = index.coverage.append(successor, seal) {
                index.coverage = Coverage::default();
                return Err(error);
            }
        }
        Ok(())
    }
}
