use super::{live_links::DialTarget, *};
use futures_util::{FutureExt, stream::FuturesUnordered};
use rocky_platform::time::{Instant, timeout_at};
use std::collections::BTreeSet;

const LONGEST_WAIT: Duration = Duration::from_secs(15);
const TURN_OF_ONE_ADMIN: Duration = Duration::from_secs(5);

impl Node {
    pub(crate) fn opens_locked(&self) {
        self.attaches_after_renewal.store(true, Ordering::SeqCst);
    }
    pub(crate) async fn renew_while_opening(
        &self,
        transport: &dyn Transport,
    ) -> Result<(), Failure> {
        if self.sync_mode() == crate::SyncMode::Off || self.ensure_not_revoked().await.is_err() {
            return Ok(());
        }
        let deadline = Instant::now() + LONGEST_WAIT;
        let saved = self.settings_snapshot().await;
        let admins = self.known_admin_contacts(&saved).await.unwrap_or_default();
        let admin_ids: BTreeSet<_> = admins
            .iter()
            .map(|node| rocky_credentials::PeerId::of(*node))
            .collect();
        let mut contacts = saved.unresolved_contacts();
        contacts.retain(|(id, contact)| DialTarget::Saved(*id, contact).checked(&saved).is_some());
        contacts.sort_by_key(|(id, _)| !admin_ids.contains(id));
        let mut lookups: FuturesUnordered<_> = contacts
            .iter()
            .take(crate::enrollment::MAX_DIALED)
            .map(|(id, contact)| {
                saved
                    .resolve_saved_route(transport, *id)
                    .map(move |answered| (DialTarget::Saved(*id, contact), answered))
            })
            .collect();
        while let Ok(Some((target, answered))) = timeout_at(deadline, lookups.next()).await {
            let Ok(Some(node)) = answered else {
                continue;
            };
            let may_renew = {
                let mut settings = self.settings.lock().await;
                if target.checked(&settings).is_none() {
                    continue;
                }
                settings.bind_saved_contact(node);
                admins.contains(&node) || settings.issuers.contains(&node)
            };
            if !may_renew {
                continue;
            }
            let turn = deadline.min(Instant::now() + TURN_OF_ONE_ADMIN);
            if self.renewed_before(turn, transport, Some(node)).await?
                || self.ensure_not_revoked().await.is_err()
            {
                return Ok(());
            }
        }
        self.renewed_before(deadline, transport, None).await?;
        Ok(())
    }
    pub(crate) async fn meet_while_opening(self: &Arc<Self>, transport: Arc<dyn Transport>) {
        let deadline = Instant::now() + LONGEST_WAIT;
        self.link_without_accepting(transport.clone()).await;
        let pass = self.sync_pass(&*transport, PassKind::Opening);
        match timeout_at(deadline, Box::pin(pass)).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => tracing::debug!(%error, "nobody met before publishing a schema"),
            Err(_) => tracing::debug!("stopped waiting for others before publishing a schema"),
        }
        self.detach().await;
        self.install_saved_keys().await;
        self.try_failed_routes_again();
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
