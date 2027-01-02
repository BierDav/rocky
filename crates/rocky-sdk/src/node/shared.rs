use crate::{
    Failure,
    enrollment::{AUTHORITY_IDENTITY_KEY, LocalAuthority, NewKey, Renewed, Settings, now},
    secrets::Vault,
};
use rocky_core::TypedRows;
use rocky_credentials::{RevocationSet, SignedRevocation};
use rocky_secure::EncryptedReplica;
use std::{
    ops::{Deref, DerefMut},
    sync::{Arc, PoisonError},
};

#[derive(Clone)]
pub struct Shared<T: Clone>(Arc<T>);
impl<T: Clone> Shared<T> {
    pub fn new(value: T) -> Self {
        Self(Arc::new(value))
    }
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl<T: Clone> Deref for Shared<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
impl<T: Clone> DerefMut for Shared<T> {
    fn deref_mut(&mut self) -> &mut T {
        Arc::make_mut(&mut self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PendingAccess {
    None,
    Lists,
    Credentials,
}
impl PendingAccess {
    pub(super) fn any(self) -> bool {
        self != Self::None
    }
    pub(super) fn credentials(self) -> bool {
        self == Self::Credentials
    }
}

struct Published {
    settings: Shared<Settings>,
    authority: LocalAuthority,
    access_pending: PendingAccess,
}
impl Published {
    fn new(settings: &Shared<Settings>) -> Self {
        Self {
            settings: settings.clone(),
            authority: settings.local_authority(),
            access_pending: PendingAccess::None,
        }
    }
}

pub struct SettingsCell {
    current: tokio::sync::Mutex<Shared<Settings>>,
    published: std::sync::RwLock<Published>,
}
impl SettingsCell {
    pub fn new(settings: Settings) -> Self {
        let settings = Shared::new(settings);
        Self {
            published: std::sync::RwLock::new(Published::new(&settings)),
            current: tokio::sync::Mutex::new(settings),
        }
    }
    pub async fn lock(&self) -> SettingsGuard<'_> {
        SettingsGuard {
            held: self.current.lock().await,
            published: &self.published,
        }
    }
    #[cfg(test)]
    pub fn try_lock(&self) -> Result<SettingsGuard<'_>, tokio::sync::TryLockError> {
        Ok(SettingsGuard {
            held: self.current.try_lock()?,
            published: &self.published,
        })
    }
    pub(super) fn access_applied(&self, installed: &Shared<Settings>) {
        let mut current = self
            .published
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if current.settings.credentials == installed.credentials
            && current.settings.groups == installed.groups
        {
            current.access_pending = PendingAccess::None;
        }
    }
    pub fn published(&self) -> Shared<Settings> {
        self.published
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .settings
            .clone()
    }
    pub fn require_current(&self) -> Result<(), Failure> {
        self.published
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .authority
            .require_current()
    }
}

pub struct SettingsGuard<'a> {
    held: tokio::sync::MutexGuard<'a, Shared<Settings>>,
    published: &'a std::sync::RwLock<Published>,
}
impl SettingsGuard<'_> {
    fn publish(&self) {
        let mut current = self
            .published
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let mut next = Published::new(&self.held);
        let credentials_changed = current.settings.credentials != self.held.credentials;
        let groups_changed = current.settings.groups != self.held.groups;
        next.access_pending = match (current.access_pending, credentials_changed, groups_changed) {
            (PendingAccess::Credentials, _, _) | (_, true, _) => PendingAccess::Credentials,
            (PendingAccess::Lists, false, _) | (_, false, true) => PendingAccess::Lists,
            (PendingAccess::None, false, false) => PendingAccess::None,
        };
        *current = next;
    }
    pub(super) fn pending_access(&self) -> PendingAccess {
        self.published
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .access_pending
    }
    async fn relist(&self, replica: &EncryptedReplica<TypedRows>) {
        replica.configure_peers(self.held.kept()).await;
        if let Ok(domain) = self.held.domain() {
            replica
                .set_lists_checkpoints(self.held.lists_checkpoints(domain.scope))
                .await;
        }
    }
    pub async fn save(&mut self, replica: &EncryptedReplica<TypedRows>) -> Result<(), Failure> {
        let bytes = self.held.to_bytes()?;
        replica
            .put_authority_state(AUTHORITY_IDENTITY_KEY, &bytes, now()?)
            .await?;
        self.publish();
        self.relist(replica).await;
        Ok(())
    }
    pub async fn commit(
        &mut self,
        draft: Shared<Settings>,
        replica: &EncryptedReplica<TypedRows>,
    ) -> Result<(), Failure> {
        let bytes = draft.to_bytes()?;
        replica
            .put_authority_state(AUTHORITY_IDENTITY_KEY, &bytes, now()?)
            .await?;
        *self.held = draft;
        self.publish();
        self.relist(replica).await;
        Ok(())
    }
    pub async fn commit_with_revocations(
        &mut self,
        draft: Shared<Settings>,
        replica: &EncryptedReplica<TypedRows>,
        revocations: &RevocationSet,
    ) -> Result<Vec<SignedRevocation>, Failure> {
        let bytes = draft.to_bytes()?;
        let added = replica
            .commit_authority_state(
                &[(AUTHORITY_IDENTITY_KEY, Some(bytes.as_slice()))],
                now()?,
                Some(revocations),
            )
            .await?;
        *self.held = draft;
        self.publish();
        self.relist(replica).await;
        Ok(added)
    }
    pub async fn commit_with_entries(
        &mut self,
        draft: Shared<Settings>,
        replica: &EncryptedReplica<TypedRows>,
        extra: &[(&str, Option<&[u8]>)],
        revocations: Option<&RevocationSet>,
    ) -> Result<Vec<SignedRevocation>, Failure> {
        let bytes = draft.to_bytes()?;
        let mut entries = Vec::with_capacity(extra.len() + 1);
        entries.push((AUTHORITY_IDENTITY_KEY, Some(bytes.as_slice())));
        entries.extend_from_slice(extra);
        let added = replica
            .commit_authority_state(&entries, now()?, revocations)
            .await?;
        *self.held = draft;
        self.publish();
        self.relist(replica).await;
        Ok(added)
    }
    pub async fn commit_and_forget(
        &mut self,
        draft: Shared<Settings>,
        replica: &EncryptedReplica<TypedRows>,
        extra: &[(&str, Option<&[u8]>)],
    ) -> Result<(), Failure> {
        let bytes = draft.to_bytes()?;
        let mut entries = Vec::with_capacity(extra.len() + 1);
        entries.push((AUTHORITY_IDENTITY_KEY, Some(bytes.as_slice())));
        entries.extend_from_slice(extra);
        replica
            .forget_everything_and_record(&entries, now()?)
            .await?;
        *self.held = draft;
        self.publish();
        self.relist(replica).await;
        Ok(())
    }
    pub async fn adopt(
        &mut self,
        replica: &EncryptedReplica<TypedRows>,
        vault: &Vault,
        renewed: &Renewed,
    ) -> Result<(Vec<NewKey>, bool), Failure> {
        let (draft, held, changed) = self.held.adopt_into(vault, renewed)?;
        let released = self.held.released_key_roles(&draft);
        if changed {
            self.commit(Shared::new(draft), replica).await?;
        } else {
            *self.held = Shared::new(draft);
        }
        vault.forget(released)?;
        Ok((held, changed))
    }
}
impl Deref for SettingsGuard<'_> {
    type Target = Shared<Settings>;
    fn deref(&self) -> &Shared<Settings> {
        &self.held
    }
}
impl DerefMut for SettingsGuard<'_> {
    fn deref_mut(&mut self) -> &mut Shared<Settings> {
        &mut self.held
    }
}
