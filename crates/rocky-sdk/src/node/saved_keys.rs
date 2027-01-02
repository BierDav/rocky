use super::*;
use crate::enrollment::saved_key;

#[cfg(test)]
mod interruption;
#[cfg(test)]
pub(crate) use interruption::{Interrupted, Interruption, Step};

impl Node {
    pub(crate) async fn install_saved_keys(&self) {
        if let Err(error) = self.install_what_was_only_saved().await {
            tracing::warn!(%error, "saved keys wait for the next pass");
        }
    }
    async fn install_what_was_only_saved(&self) -> Result<(), Failure> {
        let mut settings = self.settings.lock().await;
        if settings.logged_out || settings.require_current().is_err() {
            return Ok(());
        }
        if !self.replica.acts_under(&settings.credentials).await {
            self.ensure_not_revoked().await?;
            self.apply(&mut settings, Vec::new()).await?;
        }
        let keys = self.uninstalled_table_keys(&settings).await?;
        if !keys.is_empty() {
            self.ensure_not_revoked().await?;
            self.apply(&mut settings, keys).await?;
        }
        let pending = settings.pending_access();
        if !settings.groups.is_empty()
            && (pending.any() || !self.replica.awaited_keys().await?.is_empty())
        {
            self.install_missing_lists(&settings).await?;
        }
        if pending.any() {
            self.ensure_not_revoked().await?;
            self.align_renewed_access(&mut settings, false, pending.credentials())
                .await?;
            *self.granted.lock().map_err(|_| "scope catalog poisoned")? =
                settings.granted(&self.domain());
            let installed = settings.clone();
            drop(settings);
            self.refresh_importing().await?;
            self.settings.access_applied(&installed);
        }
        Ok(())
    }
    async fn install_missing_lists(&self, settings: &Settings) -> Result<(), Failure> {
        let domain = self.domain();
        let held = self.replica.held_key_epochs().await;
        let mut lists = settings.partitions(&domain)?;
        lists.retain(|list| {
            list.members.iter().any(|member| {
                list.record
                    .epochs
                    .iter()
                    .any(|epoch| !held.contains(&(member.scope, *epoch)))
                    && settings.reads_partition(&domain, member)
            })
        });
        if !lists.is_empty() {
            self.ensure_not_revoked().await?;
            self.hold_keys(settings, &lists).await?;
        }
        Ok(())
    }
    pub(super) async fn align_renewed_access(
        &self,
        settings: &mut SettingsGuard<'_>,
        recovering: bool,
        credentials_changed: bool,
    ) -> Result<(), Failure> {
        let domain = self.domain();
        if let Some(partial) = crate::database::align_role(&self.replica, settings, &domain).await?
        {
            self.activity
                .record(crate::activity::ActivityKind::RoleChanged { partial });
        }
        let readable: std::collections::BTreeSet<_> = self.scopes().into_iter().collect();
        let widened = settings
            .granted(&domain)
            .iter()
            .any(|scope| !readable.contains(scope));
        if recovering {
            crate::enrollment::fault::check(crate::enrollment::fault::Stage::Renewed)?;
        }
        if widened || recovering || credentials_changed {
            let mut draft = (***settings).clone();
            if crate::database::attach(&self.replica, &mut draft, &self.vault, &domain).await? {
                settings.commit(Shared::new(draft), &self.replica).await?;
            }
        }
        Ok(())
    }
    async fn uninstalled_table_keys(
        &self,
        settings: &Settings,
    ) -> Result<Vec<crate::enrollment::NewKey>, Failure> {
        let domain = self.domain();
        let mut saved = Vec::new();
        for (name, scope) in domain.scopes() {
            for epoch in settings.keys.get(name).into_iter().flatten() {
                saved.push((name, scope, *epoch));
            }
        }
        let epochs = saved.iter().map(|(_, scope, epoch)| (*scope, *epoch));
        let uninstalled = self.replica.uninstalled_keys(epochs.collect()).await;
        saved
            .into_iter()
            .filter(|(_, scope, epoch)| uninstalled.contains(&(*scope, *epoch)))
            .map(|(name, _, epoch)| {
                let key = saved_key(&self.vault, name, epoch)?;
                Ok((name.to_owned(), epoch, key))
            })
            .collect()
    }
}
