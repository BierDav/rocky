use std::num::NonZeroU64;

pub(crate) const DEFAULT_TRANSACTIONS: NonZeroU64 = match NonZeroU64::new(128) {
    Some(transactions) => transactions,
    None => NonZeroU64::MIN,
};

/// When an admin device seals its history on its own so every replica can compact; `After(128)`
/// by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutineSealing {
    /// Seals once this many replayed transactions wait unsealed, or once retained history reaches a
    /// quarter of its hard limit; each live-linked admin with a lower node key adds 32 transactions.
    After(NonZeroU64),
    /// Never seals routinely, so the application seals with `Database::seal`; a device alone with a
    /// full history and writes from an earlier key epoch are still sealed.
    Manual,
}
impl Default for RoutineSealing {
    fn default() -> Self {
        Self::After(DEFAULT_TRANSACTIONS)
    }
}
