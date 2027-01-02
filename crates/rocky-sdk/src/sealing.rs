use std::num::NonZeroU64;

/// When an admin device seals its history on its own so every replica can compact;
/// `After(DEFAULT_TRANSACTIONS)` by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutineSealing {
    /// Seals once this many replayed transactions wait unsealed, or once retained history reaches a
    /// quarter of its hard limit; each live-linked admin with a lower node key adds 32 transactions.
    /// At half the limit the live-linked admin with the lowest node key also seals during a sync;
    /// a device that knows others makes either seal only in contact with one that follows its tip.
    After(NonZeroU64),
    /// Never seals routinely, so the application must call `Database::seal` regularly or members
    /// cannot compact; Rocky still seals to relieve the database's only device, for writes from an
    /// earlier key epoch and for schema migrations.
    Manual,
}
impl RoutineSealing {
    /// The transaction count an admin device seals after by default: 128.
    pub const DEFAULT_TRANSACTIONS: NonZeroU64 = match NonZeroU64::new(128) {
        Some(transactions) => transactions,
        None => NonZeroU64::MIN,
    };
}
impl Default for RoutineSealing {
    fn default() -> Self {
        Self::After(Self::DEFAULT_TRANSACTIONS)
    }
}
