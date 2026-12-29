use super::*;
use futures_util::stream::FuturesUnordered;
use rocky_platform::time::{Instant, timeout_at};
use std::collections::BTreeSet;

const LONGEST_RENEWAL: Duration = Duration::from_secs(15);

impl Node {
    pub(crate) fn opens_locked(&self) {
        self.attaches_after_renewal.store(true, Ordering::SeqCst);
    }
    pub(crate) async fn renew_while_opening(
        &self,
        transport: &dyn Transport,
    ) -> Result<(), Failure> {
        if self.sync_mode() == crate::SyncMode::Off {
            return Ok(());
        }
        let deadline = Instant::now() + LONGEST_RENEWAL;
        let saved = self.settings_snapshot().await;
        let admins = self.known_admin_contacts(&saved).await.unwrap_or_default();
        let admin_ids: BTreeSet<_> = admins
            .iter()
            .map(|node| rocky_credentials::PeerId::of(*node))
            .collect();
        let mut contacts = saved.unresolved_contacts();
        contacts.sort_by_key(|(id, _)| !admin_ids.contains(id));
        let mut lookups: FuturesUnordered<_> = contacts
            .into_iter()
            .take(crate::enrollment::MAX_DIALED)
            .map(|(id, _)| saved.resolve_saved_route(transport, id))
            .collect();
        while let Ok(Some(answered)) = timeout_at(deadline, lookups.next()).await {
            let Ok(Some(node)) = answered else {
                continue;
            };
            let may_renew = {
                let mut settings = self.settings.lock().await;
                settings.bind_saved_contact(node);
                admins.contains(&node) || settings.issuers.contains(&node)
            };
            if may_renew && self.renewed_before(deadline, transport, Some(node)).await? {
                return Ok(());
            }
        }
        self.renewed_before(deadline, transport, None).await?;
        Ok(())
    }
    async fn renewed_before(
        &self,
        deadline: Instant,
        transport: &dyn Transport,
        first: Option<PublicKey>,
    ) -> Result<bool, Failure> {
        let renewed = self
            .renew_answered_before(Some(deadline), Some(transport), (false, first, false))
            .await;
        let current = self.settings.require_current().is_ok();
        match renewed {
            Err(left_unfinished) if current => Err(left_unfinished),
            Err(error) => {
                tracing::debug!(%error, "no renewal while opening");
                Ok(false)
            }
            Ok(_) => Ok(current),
        }
    }
}
