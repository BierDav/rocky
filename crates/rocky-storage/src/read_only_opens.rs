use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

static OPENED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

pub(crate) fn record(path: &Path) {
    OPENED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(path.to_path_buf());
}

pub fn of(path: &Path) -> usize {
    OPENED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|opened| opened.as_path() == path)
        .count()
}
