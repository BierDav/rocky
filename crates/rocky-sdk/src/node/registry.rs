use super::*;
use crate::{
    membership::Membership,
    registry::{self, Changes, Registry},
};

impl Node {
    pub(crate) async fn settings_snapshot(&self) -> Shared<Settings> {
        self.settings.lock().await.clone()
    }
    pub(crate) async fn registry(&self, settings: &Settings) -> Result<Registry, Failure> {
        let purged = self.revocation_notice.revoked(settings).await?.is_some();
        if !settings.issuer() || purged {
            return Ok(Registry::default());
        }
        #[cfg(test)]
        if self.registry_awaits_key.load(Ordering::SeqCst) {
            return Err(self.registry_waits_on(
                rocky_core::BlockerKind::PendingFrames {
                    reason: rocky_core::WaitReason::OpeningKey,
                    count: 1,
                },
                rocky_core::ClearsBy::AnyPeer,
                None,
            ));
        }
        Box::pin(registry::read(&self.replica, self.domain().registry())).await
    }
    pub(crate) async fn imported_registry(&self, settings: &Settings) -> Result<Registry, Failure> {
        if let Some(recorded) = self.bootstrap_intent.load_recorded().await?
            && self
                .bootstrap_pending(&recorded.intent)
                .await
                .unwrap_or_default()
                .contains(&self.domain().registry())
        {
            return Err(self.registry_waits_on(
                rocky_core::BlockerKind::BootstrapMarker,
                rocky_core::ClearsBy::Admin,
                Some(recorded.recorded_at_epoch_seconds),
            ));
        }
        self.registry(settings).await
    }
    fn registry_waits_on(
        &self,
        kind: rocky_core::BlockerKind,
        clears_by: rocky_core::ClearsBy,
        since: Option<u64>,
    ) -> Failure {
        Box::new(Error::Sql(rocky_storage::sql::SqlError::Unavailable {
            table: crate::domain::REGISTRY.into(),
            reason: rocky_storage::sql::Unavailable::Incomplete {
                blockers: vec![rocky_core::Blocker {
                    scope: rocky_core::scope_label(&self.domain().registry()),
                    kind,
                    clears_by,
                    since,
                }],
            },
        }))
    }
    pub(crate) async fn readable_registry(
        &self,
        settings: &Settings,
    ) -> Result<Option<Registry>, Failure> {
        match self.registry(settings).await {
            Ok(registry) => Ok(Some(registry)),
            Err(error) if waits_on_blockers(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }
    pub(crate) async fn membership(&self) -> Result<Membership, Failure> {
        let mut known = self.replica.revocations().await;
        let settings = self.settings.lock().await;
        known.merge(
            &settings.revocations,
            settings.publisher,
            self.domain().manifest().app,
            now()?,
        )?;
        if let Some(certificate) = settings.credentials.certificate() {
            known.link(certificate.clone())?;
        }
        Membership::replicated(&known, settings.database_context()?)
    }
    pub(super) async fn known_admin_contacts(
        &self,
        settings: &Settings,
    ) -> Result<std::collections::BTreeSet<PublicKey>, Failure> {
        let graph = self.replica.shared_tip_graph(self.domain().scope).await?;
        let time = now()?;
        let grants = graph.trusted_grants()?;
        let membership =
            Membership::replicated(&settings.revocations, settings.database_context()?)?;
        Ok(membership
            .all()
            .filter(|(identity, device)| {
                !device.line_signer
                    && device.linked <= time
                    && grants.get(identity).is_some_and(|since| *since <= time)
                    && !settings.revocations.revokes_trusted(identity)
            })
            .map(|(_, device)| device.node)
            .collect())
    }

    pub(super) async fn regard_admins_as_issuers(&self) -> Result<(), Failure> {
        let known = self.settings_snapshot().await;
        let every_contact_issues = known.peers.keys().all(|peer| known.issuers.contains(peer));
        if !known.issuer() || every_contact_issues {
            return Ok(());
        }
        let admins = match self.admin_devices(&known).await {
            Ok(admins) => admins.into_iter().collect(),
            Err(error) => {
                tracing::debug!(%error, "keeps the issuers it knows");
                return Ok(());
            }
        };
        let mut settings = self.settings.lock().await;
        let mut draft = (**settings).clone();
        if draft.regard_as_issuers(&admins) {
            settings.commit(Shared::new(draft), &self.replica).await?;
        }
        Ok(())
    }
    pub(super) async fn see(&self, identity: PublicKey, node: PublicKey) -> Result<(), Failure> {
        let time = now()?;
        self.configure(|settings| {
            if let Some(issuing) = settings.authority.as_mut() {
                crate::membership::see(&mut issuing.seen, identity, node, time);
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn commit(&self, mut changes: Changes) -> Result<(), Failure> {
        let registry = self.registry(&*self.settings_snapshot().await).await?;
        let own = self.settings.lock().await.own_record(&registry)?;
        changes.extend(own);
        Box::pin(registry::write(
            &self.replica,
            self.domain().registry(),
            &changes,
        ))
        .await
    }
    pub(crate) async fn record_self(&self) -> Result<(), Failure> {
        if !self.settings.lock().await.issuer() {
            return Ok(());
        }
        self.commit(Changes::default()).await
    }

    pub(super) async fn answer_renewal(&self, request: &[u8]) -> Result<Vec<u8>, Failure> {
        let registry = self.registry(&*self.settings_snapshot().await).await?;
        let settings = self.settings.lock().await.clone();
        let (reply, changes) = settings.renew(&self.vault, request, &registry)?;
        self.commit(changes).await?;
        let renewed = rocky_credentials::RenewRequest::from_bytes(request)?;
        if let Some(identity) = renewed.chain.principal() {
            self.see(identity, renewed.node).await?;
        }
        crate::delivery::fault::pause(
            Settings::node_key(&self.vault)?.public_key(),
            crate::delivery::fault::Stage::Renewing,
        )
        .await;
        let settings = self.settings_snapshot().await;
        let registry = self.registry(&settings).await?;
        if settings.tombstoned(&renewed.node)
            || renewed
                .chain
                .principal()
                .is_some_and(|identity| settings.revoked_identity(&identity, &registry))
        {
            return Err("device was revoked".into());
        }
        Ok(reply)
    }

    pub(super) async fn record_revocation(&self, identity: PublicKey) -> Result<(), Failure> {
        let mut changes = Changes::default();
        changes.revoked(&identity)?;
        self.commit(changes).await
    }

    pub(crate) async fn complete_revocation(&self) -> Result<(), Failure> {
        let pending = self
            .settings
            .lock()
            .await
            .authority
            .as_ref()
            .and_then(|authority| {
                authority
                    .rotation
                    .as_ref()
                    .map(|rotation| rotation.identities.clone())
            });
        let Some(identities) = pending else {
            return Ok(());
        };
        for identity in identities {
            self.record_revocation(identity).await?;
        }
        crate::enrollment::fault::check(crate::enrollment::fault::Stage::Committed)?;
        let registry = self.registry(&*self.settings_snapshot().await).await?;
        let membership = self.membership().await?;
        self.configure(|settings| {
            settings.complete_revocation(&self.vault, &self.domain(), (&registry, &membership))
        })
        .await
    }
}
