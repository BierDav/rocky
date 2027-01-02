use std::cell::Cell;

#[derive(Clone, Copy, Debug, Default)]
pub struct HistoryCost {
    pub path_probes: usize,
    pub schema_reads: usize,
    pub off_path: usize,
    pub raw_read: usize,
    pub peak_raw: usize,
    pub raw_scans: usize,
    pub stored_decodes: usize,
    pub historic_checks: usize,
    pub blocks_read: usize,
    pub block_bytes: usize,
    pub block_signatures: usize,
    pub current_checks: usize,
    pub cut_headers: usize,
    #[cfg(test)]
    pub(crate) reset_moves: usize,
    #[cfg(test)]
    pub(crate) reset_headers: usize,
    pub cut_hops: usize,
    pub frame_hops: usize,
    pub settled_visits: usize,
    pub path_visits: usize,
}

thread_local! {
    static COST: Cell<HistoryCost> = Cell::new(HistoryCost::default());
}

impl HistoryCost {
    pub fn take() -> Self {
        COST.take()
    }

    pub(crate) fn frame_hops() -> usize {
        COST.get().frame_hops
    }

    pub(crate) fn count(record: impl FnOnce(&mut Self)) {
        let mut cost = COST.get();
        record(&mut cost);
        COST.set(cost);
    }
}
