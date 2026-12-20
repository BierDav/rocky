use super::{AlertKind, AttachmentState, BlockerKind, DatabaseStatus, EngineStatus};
use std::collections::BTreeMap;

/// Whether the local replica can serve its authorized data. Individual statements still check access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Readiness {
    /// Local work can proceed even without a connection.
    Ready,
    /// The initial download or a checkpoint import has not finished.
    Bootstrapping,
    /// Data is incomplete. Inspect the snapshot's blockers for the affected scopes and remedies.
    Blocked,
    /// The running schema or engine cannot yet serve the application.
    SchemaChange,
    /// Contact an admin to renew expired credentials.
    CredentialsExpired,
    /// This device has logged out or received a verified revocation.
    Removed,
    /// A peer has seen a later copy of this writer. Reopen as a fresh replica.
    Superseded,
}

/// Evidence from the most recent reconciliation. Even a complete pass cannot account for unseen offline writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Convergence {
    /// There is no usable peer observation, including while offline.
    Unknown,
    /// The replica is importing data or running a reconciliation.
    Synchronizing,
    /// A local requirement for convergence is unmet. Check readiness and blockers.
    Blocked,
    /// The issuer could not confirm the reservation on the last renewal. Local writes remain provisional.
    AwaitingAuthority,
    /// The last pass left peers or scopes outstanding.
    Incomplete,
    /// The last pass reconciled or covered every known peer at that time.
    LastPassComplete,
}

impl DatabaseStatus {
    /// Returns local readiness independently of network reachability.
    pub fn readiness(&self) -> Readiness {
        self.readiness_in(None)
    }

    /// Checks one replicated SQL table and its partitions. An unknown table returns None.
    pub fn readiness_for(&self, table: &str) -> Option<Readiness> {
        let table = table.to_ascii_lowercase();
        self.tables
            .values()
            .any(|name| name == &table)
            .then(|| self.readiness_in(Some(&table)))
    }

    fn readiness_in(&self, table: Option<&str>) -> Readiness {
        if self.authority.logged_out || self.authority.verified_revocation.is_some() {
            return Readiness::Removed;
        }
        if self
            .alerts
            .iter()
            .any(|alert| matches!(alert.kind, AlertKind::StoreSuperseded { .. }))
            || self
                .data
                .blockers
                .iter()
                .any(|b| matches!(b.kind, BlockerKind::StoreSuperseded { .. }))
        {
            return Readiness::Superseded;
        }
        if self.credentials_expired() {
            return Readiness::CredentialsExpired;
        }
        let generation = &self.data.generation;
        if generation.engine != EngineStatus::Current
            || generation.waiting_for_issuer
            || generation.rebuilding.is_some()
            || generation.migration.is_some()
        {
            return Readiness::SchemaChange;
        }
        if self.data.blockers.iter().any(|blocker| {
            table.is_none_or(|table| {
                self.tables
                    .get(&blocker.scope)
                    .is_none_or(|name| name == table)
            })
        }) {
            return Readiness::Blocked;
        }
        if self.bootstrapping() {
            return Readiness::Bootstrapping;
        }
        Readiness::Ready
    }

    /// Reports what the last sync established, independently of whether local reads can proceed.
    pub fn convergence(&self) -> Convergence {
        match self.readiness() {
            Readiness::Bootstrapping => return Convergence::Synchronizing,
            Readiness::Ready => {}
            _ => return Convergence::Blocked,
        }
        if self.installation_confirmed == Some(false) {
            return Convergence::AwaitingAuthority;
        }
        if self.network.attachment != AttachmentState::Attached
            || self.sync_mode() == crate::SyncMode::Off
        {
            return Convergence::Unknown;
        }
        if self.syncing() {
            return Convergence::Synchronizing;
        }
        let Some(pass) = self.last_sync().filter(|pass| pass.known() > 0) else {
            return Convergence::Unknown;
        };
        if !pass.complete()
            || pass.peers.iter().any(|peer| {
                !peer.waiting.is_empty()
                    || !peer.refused.is_empty()
                    || peer.retry_pending
                    || peer.upgrade_required
            })
            || self
                .network
                .peers
                .iter()
                .any(|peer| !pass.peers.iter().any(|seen| seen.node == peer.node))
        {
            return Convergence::Incomplete;
        }
        Convergence::LastPassComplete
    }
}

pub(crate) fn table_names(
    domain: &crate::domain::Domain,
    scopes: &[rocky_core::ResourceScope],
) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    for table in domain.logical().typed() {
        if table.sql_name == crate::domain::REGISTRY {
            continue;
        }
        if let Some(root) = domain.scope_of(&table.sql_name) {
            let name = table.sql_name.to_ascii_lowercase();
            names.insert(rocky_core::scope_label(&root), name.clone());
            for scope in scopes
                .iter()
                .filter(|scope| scope.table == root.table && **scope != root)
            {
                names.insert(rocky_core::scope_label(scope), name.clone());
            }
        }
    }
    names
}
