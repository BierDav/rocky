use super::*;
use crate::{
    Enrollment, EnrollmentId, Installation,
    enrollment::NodeKeys,
    managed::{Inspection, Resumption},
};
use rocky_credentials::{
    CredentialChain, InstallationAction, InstallationRequest, MembershipLink, PeerId,
    RevocationSet, SignedCapability, SignedRevocation,
};
use serde::{Deserialize, Serialize};

const SLOTS: &str = "installations";
const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    version: u32,
    slots: BTreeMap<EnrollmentId, Slot>,
    #[serde(skip)]
    external: Option<(EnrollmentId, u64)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    person: crate::PersonId,
    access: crate::Access,
    label: Option<String>,
    revision: u64,
    lease_until: Option<u64>,
    current: Option<CredentialChain>,
    administrator: Option<SignedCapability>,
    retirement: Option<SignedRevocation>,
    required: Option<rocky_core::Commitment>,
}

impl Slot {
    fn node(&self) -> Option<PublicKey> {
        self.current
            .as_ref()?
            .certificate()
            .map(|cert| cert.capability.subject)
    }

    fn active(&self, time: u64) -> bool {
        self.lease_until.is_some_and(|end| time < end)
    }

    fn advance(&mut self, revision: u64, time: u64) -> Result<(), Failure> {
        if self.revision != revision {
            return Err(conflict());
        }
        self.lease_until = Some(time.saturating_add(crate::managed::LEASE_SECONDS));
        self.revision = revision
            .checked_add(1)
            .ok_or("installation generation exhausted")?;
        Ok(())
    }
}

fn states_a_sealed_verdict(outcome: crate::TransactionOutcome) -> bool {
    match outcome {
        crate::TransactionOutcome::Unknown => false,
        crate::TransactionOutcome::Applied { sealed }
        | crate::TransactionOutcome::Dropped { sealed, .. } => sealed,
    }
}

fn conflict() -> Failure {
    Box::new(crate::Error::new(
        crate::ErrorKind::Conflict,
        "the installation changed during enrollment",
    ))
}

impl Node {
    pub(super) async fn coordinate_enrollments(
        &self,
        store: Arc<dyn crate::extension::AuthorityStore>,
    ) -> Result<(), Failure> {
        let _redemption = self.begin_redemption().await;
        self.require_admin(&*self.settings_snapshot().await).await?;
        if self.replica.get_authority_state(SLOTS).await?.is_some() {
            return Err(refused("a local enrollment directory is already in use"));
        }
        self.replica
            .put_authority_state("coordinated_enrollment", &[VERSION as u8], now()?)
            .await?;
        self.replica.flush().await?;
        self.enrollment_store
            .set(store)
            .map_err(|_| refused("the enrollment authority is already attached"))
    }

    async fn installations(&self, id: EnrollmentId) -> Result<Directory, Failure> {
        let mut external = None;
        let bytes = if let Some(store) = self.enrollment_store.get() {
            let (revision, bytes) = store.read(id.0).await.map_err(ServiceError::dial_failed)?;
            external = Some((id, revision));
            if revision == 0 && bytes.is_empty() {
                None
            } else {
                let database = self.settings_snapshot().await.database_context()?;
                Some(rocky_credentials::open_record(
                    self.vault.get(crate::groups::NAMING_ROLE)?,
                    database,
                    id.0,
                    revision,
                    &bytes,
                )?)
            }
        } else {
            if self
                .replica
                .get_authority_state("coordinated_enrollment")
                .await?
                .is_some()
            {
                return Err(conflict());
            }
            self.replica
                .get_authority_state(SLOTS)
                .await?
                .map(|(bytes, _)| bytes)
        };
        let Some(bytes) = bytes else {
            return Ok(Directory {
                version: VERSION,
                slots: BTreeMap::new(),
                external,
            });
        };
        let mut directory: Directory = rocky_credentials::decode_bounded(&bytes, 8 * 1024 * 1024)?;
        directory.external = external;
        if directory.version != VERSION
            || external.is_some() && directory.slots.keys().any(|key| *key != id)
        {
            return Err(refused("invalid installation directory"));
        }
        Ok(directory)
    }

    async fn publish_installations(&self, directory: &mut Directory) -> Result<(), Failure> {
        let Some((id, revision)) = directory.external else {
            return Ok(());
        };
        let next = revision
            .checked_add(1)
            .ok_or("installation record exhausted")?;
        let database = self.settings_snapshot().await.database_context()?;
        let value = rocky_credentials::seal_record(
            self.vault.get(crate::groups::NAMING_ROLE)?,
            database,
            id.0,
            next,
            &rocky_credentials::encode(directory)?,
        )?;
        let store = self.enrollment_store.get().ok_or_else(conflict)?;
        if !store
            .replace(id.0, revision, value)
            .await
            .map_err(ServiceError::dial_failed)?
        {
            return Err(conflict());
        }
        directory.external = Some((id, next));
        Ok(())
    }

    async fn save_installations(&self, directory: &mut Directory) -> Result<(), Failure> {
        if directory.external.is_some() {
            return self.publish_installations(directory).await;
        }
        self.replica
            .put_authority_state(SLOTS, &rocky_credentials::encode(directory)?, now()?)
            .await?;
        self.replica.flush().await?;
        Ok(())
    }

    pub(super) async fn enroll(
        &self,
        installation: Installation,
        root: &Root,
    ) -> Result<Enrollment, Failure> {
        let _redemption = self.begin_redemption().await;
        let settings = self.settings_snapshot().await;
        self.require_admin(&settings).await?;
        if self.managed.is_some() && self.enrollment_store.get().is_none() {
            return Err(refused(
                "a managed admin must coordinate enrollments before issuing them",
            ));
        }
        let registry = self.imported_registry(&settings).await?;
        let identity = installation.person.key();
        let administrator = if root.signer().is_some() {
            let signer = crate::enrollment::root_signer(
                root.signer(),
                settings.publisher,
                "authorizing an admin installation",
            )?;
            if settings.revoked_identity(&identity, &registry)
                || settings.revocations.revokes_trusted(&identity)
                || identity == settings.publisher
                || identity == settings.identity
            {
                return Err(refused("this identity cannot become an admin installation"));
            }
            if registry.admitted(&identity) && !registry.admins.contains_key(&identity) {
                return Err(crate::InviteError::AlreadyMember.into());
            }
            let grant = rocky_credentials::Authority::owner(signer).issue_trusted(
                identity,
                self.domain().scope,
                now()?,
            )?;
            Some(grant)
        } else {
            crate::invitation::admissible(&settings, &registry, &identity, &installation.access)?;
            None
        };
        if registry.full_for(&identity) {
            return Err(Box::new(crate::registry::RegistryFull));
        }
        if installation
            .label
            .as_ref()
            .is_some_and(|label| label.len() > crate::registry::MAX_LABEL)
        {
            return Err(crate::InviteError::LabelTooLong {
                limit: crate::registry::MAX_LABEL,
            }
            .into());
        }
        settings
            .domain()?
            .compile(&installation.access, &Default::default())?;
        let contact = Contact::checked(self.own_routes().await)?;
        if contact.routes.is_empty() {
            return Err(crate::InviteError::NetworkRequired.into());
        }
        let own = Settings::node_key(&self.vault)?.public_key();
        let mut issuers = vec![(own, contact)];
        if self.enrollment_store.get().is_some() {
            for admin in self.admin_devices(&settings).await? {
                if issuers.len() == crate::registry::MAX_ADMINS {
                    break;
                }
                if admin == own || settings.tombstoned(&admin) || settings.peer_removed(&admin) {
                    continue;
                }
                if let Some(contact) = settings.peers.get(&admin).filter(|c| !c.routes.is_empty()) {
                    issuers.push((admin, contact.clone()));
                }
            }
        }
        let enrollment = Enrollment::issue(
            settings.database_context()?,
            &settings.schema,
            issuers,
            installation.person,
            self.vault.get(crate::groups::NAMING_ROLE)?,
        )?;
        let mut directory = self.installations(enrollment.id()).await?;
        if directory.slots.len() >= crate::registry::MAX_IDENTITIES {
            return Err(Box::new(crate::registry::RegistryFull));
        }
        directory.slots.insert(
            enrollment.id(),
            Slot {
                person: installation.person,
                access: installation.access,
                label: installation.label,
                revision: 0,
                lease_until: None,
                current: None,
                administrator,
                retirement: None,
                required: None,
            },
        );
        self.save_installations(&mut directory).await?;
        Ok(enrollment)
    }

    async fn revoked_enrollment(
        &self,
        directory: &Directory,
        id: EnrollmentId,
    ) -> Result<bool, Failure> {
        if let Some((_, revision)) = directory.external {
            return Ok(revision != 0);
        }
        Ok(self
            .replica
            .get_authority_state(&format!("revoked_installation/{id}"))
            .await?
            .is_some())
    }

    pub(super) async fn revoke_enrollment(&self, id: EnrollmentId) -> Result<(), Failure> {
        let _redemption = self.begin_redemption().await;
        let settings = self.settings_snapshot().await;
        self.require_admin(&settings).await?;
        let mut directory = self.installations(id).await?;
        if directory.slots.remove(&id).is_none() {
            return if self.revoked_enrollment(&directory, id).await? {
                Ok(())
            } else {
                Err(conflict())
            };
        }
        if directory.external.is_some() {
            return self.publish_installations(&mut directory).await;
        }
        let bytes = rocky_credentials::encode(&directory)?;
        self.replica
            .commit_authority_state(
                &[
                    (SLOTS, Some(&bytes)),
                    (&format!("revoked_installation/{id}"), Some(&[])),
                ],
                now()?,
                None,
            )
            .await?;
        self.replica.flush().await?;
        Ok(())
    }

    pub(super) async fn check_installation_listing(
        &self,
        id: EnrollmentId,
        node: PublicKey,
    ) -> Result<(), Failure> {
        if self
            .installations(id)
            .await?
            .slots
            .get(&id)
            .and_then(Slot::node)
            != Some(node)
        {
            return Err(refused("the installation no longer holds this enrollment"));
        }
        Ok(())
    }

    async fn inspect_slot(&self, slot: &Slot) -> Result<Inspection, Failure> {
        let identity = slot.person.key();
        let mut settings = self.settings.lock().await.clone();
        settings.learn_revocations(&self.replica.revocations().await)?;
        if let Some(certificate) = slot.current.as_ref().and_then(CredentialChain::certificate) {
            settings.revocations.link(certificate.clone())?;
        }
        let membership = settings.revocations.membership()?;
        let mut cut = Vec::new();
        if let Some(node) = slot.node() {
            let graph = self.replica.tip_graph(self.domain().scope).await?;
            let heads = graph.heads(&identity, &node)?;
            if !heads.statements.is_empty() {
                cut.push(heads);
            }
        }
        Ok(Inspection {
            revision: slot.revision,
            current: slot.current.clone(),
            cut,
            sequence: membership.next_sequence(identity)?,
            previous: membership.head(identity).map(|head| head.certificate),
            time: now()?,
        })
    }

    pub(super) async fn answer_installation(
        &self,
        wire: InstallationRequest,
    ) -> Result<IdentityReply, Failure> {
        let signer = Settings::node_key(&self.vault)?;
        let database = self.settings_snapshot().await.database_context()?;
        let identity = wire.proof.request.identity;
        let id = EnrollmentId(wire.installation);
        let root = self
            .vault
            .find(crate::groups::NAMING_ROLE)?
            .ok_or_else(conflict)?;
        wire.verify(
            signer.public_key(),
            identity,
            (now()?, crate::enrollment::SKEW),
            database,
            &InstallationRequest::token(root, database, identity, id.0)?,
        )?;
        let _redemption = self.begin_redemption().await;
        let settings = self.settings_snapshot().await;
        if self.admin_refusal(&settings).await?.is_some() {
            return Err(conflict());
        }
        let mut directory = self.installations(id).await?;
        let Some(slot) = directory.slots.get_mut(&id) else {
            return Err(if self.revoked_enrollment(&directory, id).await? {
                Box::new(crate::Error::removed())
            } else {
                conflict()
            });
        };
        if slot.person.key() != identity {
            return Err(refused("the enrollment belongs to another identity"));
        }
        if let Some(retirement) = &slot.retirement
            && !self.replica.revocations().await.identity_unlinks(
                slot.person.key(),
                *retirement.statement.nodes.first().ok_or_else(conflict)?,
            )
        {
            if !retirement.is_identity_unlink() || retirement.statement.issuer != slot.person.key()
            {
                return Err(refused("incorrect retired device"));
            }
            self.accept_unlink(RevocationSet::try_from(vec![retirement.clone()])?)
                .await?;
        }
        let request = wire.proof.request;
        let device = NodeKeys {
            identity: request.identity,
            node: request.node,
        };
        let registry = self.imported_registry(&settings).await?;
        if settings.revoked_identity(&device.identity, &registry)
            || slot.node().is_some_and(|old| settings.tombstoned(&old))
            || (!matches!(wire.action, InstallationAction::Resume { .. })
                && settings.tombstoned(&device.node))
        {
            return Err(Box::new(crate::Error::removed()));
        }
        let time = now()?;
        let current = slot.node() == Some(device.node);
        if matches!(
            wire.action,
            InstallationAction::Inspect
                | InstallationAction::Replace { .. }
                | InstallationAction::Durable { .. }
        ) && let Some(required) = slot.required
            && !self
                .replica
                .finalized_through(self.domain().scope, required)
                .await?
        {
            self.wake_sync();
            return Err(conflict());
        }
        let payload = match wire.action {
            InstallationAction::Durable {
                revision,
                transaction,
            } => {
                if !current || slot.revision != revision || !slot.active(time) {
                    return Err(conflict());
                }
                let outcome = self.durable_outcome(device.node, transaction).await?;
                let through = self
                    .replica
                    .compaction_status(self.domain().scope)
                    .await?
                    .finalized
                    .ok_or_else(conflict)?;
                if slot.required != Some(through) {
                    slot.required = Some(through);
                    self.save_installations(&mut directory).await?;
                }
                rocky_credentials::encode(&outcome)?
            }
            InstallationAction::Refresh { revision, until } => {
                if !current
                    || slot.revision != revision
                    || slot.lease_until.is_none()
                    || until <= time
                    || until > time.saturating_add(crate::managed::LEASE_SECONDS)
                {
                    return Err(conflict());
                }
                if slot.lease_until.is_none_or(|held| held < until) {
                    slot.lease_until = Some(until);
                    self.save_installations(&mut directory).await?;
                }
                rocky_credentials::encode(&Resumption::Accepted)?
            }
            InstallationAction::Release { revision } => {
                if !current || slot.revision != revision {
                    return Err(conflict());
                }
                slot.lease_until = None;
                self.save_installations(&mut directory).await?;
                rocky_credentials::encode(&Resumption::Accepted)?
            }
            _ if slot.active(time) => return Err(conflict()),
            InstallationAction::Inspect => {
                rocky_credentials::encode(&self.inspect_slot(slot).await?)?
            }
            InstallationAction::Resume { revision } => {
                if current && slot.revision == revision {
                    slot.advance(revision, now()?)?;
                    self.save_installations(&mut directory).await?;
                    rocky_credentials::encode(&Resumption::Accepted)?
                } else {
                    rocky_credentials::encode(&Resumption::Superseded)?
                }
            }
            InstallationAction::Replace {
                revision,
                certificate,
                previous,
            } => {
                let inspection = self.inspect_slot(slot).await?;
                validate_replacement(
                    slot,
                    &inspection,
                    device,
                    &certificate,
                    previous.as_deref(),
                    settings.database_context()?,
                )?;
                slot.advance(revision, now()?)?;
                if let Some(old) = slot.node()
                    && self.current().is_some_and(|link| link.live.contains(old))
                {
                    return Err(conflict());
                }
                if let Some(previous) = previous {
                    slot.lease_until = None;
                    slot.current = None;
                    slot.retirement = Some((*previous).clone());
                    self.retire_installation(&mut directory, *previous, &registry)
                        .await?;
                }
                self.admit_installation(&mut directory, id, device, *certificate)
                    .await?
            }
        };
        Ok(IdentityReply::Enrolled(
            request.answer(&signer, &payload)?.to_bytes()?,
        ))
    }

    async fn durable_outcome(
        &self,
        node: PublicKey,
        transaction: rocky_core::Commitment,
    ) -> Result<crate::TransactionOutcome, Failure> {
        let Some(outcome) = self.replica.writer_outcome(node, transaction).await? else {
            return Err(conflict());
        };
        if !states_a_sealed_verdict(outcome) {
            self.prepare_recovery_base().await?;
        }
        self.replica.flush().await?;
        self.replica
            .writer_outcome(node, transaction)
            .await?
            .filter(|outcome| states_a_sealed_verdict(*outcome))
            .ok_or_else(conflict)
    }

    async fn prepare_recovery_base(&self) -> Result<(), Failure> {
        let scope = self.domain().scope;
        self.seal_written().await?;
        self.replica.finalize_path(scope).await?;
        self.replica.compact(scope, 0).await?;
        self.list_checkpoints(scope).await?;
        let status = self.replica.compaction_status(scope).await?;
        if status.waiting.is_some()
            || status.rebootstrap.is_some()
            || !self.replica.unlisted_checkpoints(scope).await?.is_empty()
            || self.replica.unserved_bases(scope).await?
        {
            return Err(conflict());
        }
        self.replica.flush().await?;
        Ok(())
    }

    async fn retire_installation(
        &self,
        directory: &mut Directory,
        previous: SignedRevocation,
        registry: &crate::registry::Registry,
    ) -> Result<(), Failure> {
        self.prepare_recovery_base().await?;
        self.publish_installations(directory).await?;
        let known = RevocationSet::try_from(vec![previous])?;
        let mut settings = self.settings.lock().await;
        let mut draft = settings.clone();
        draft.learn_revocations(&known)?;
        let rotated = draft.begin_exposure_rotation(registry)?;
        let bytes = rocky_credentials::encode(directory)?;
        let local = [(SLOTS, Some(bytes.as_slice()))];
        let entries = if directory.external.is_none() {
            &local[..]
        } else {
            &[]
        };
        settings
            .commit_with_entries(draft, &self.replica, entries, Some(&known))
            .await?;
        if rotated {
            let keys = settings
                .rotate(&self.vault)?
                .ok_or("missing installation rotation")?;
            settings.save(&self.replica).await?;
            self.apply(&mut settings, keys).await?;
            self.hold_keys(&settings, &settings.partitions(&self.domain())?)
                .await?;
        }
        drop(settings);
        if rotated {
            Box::pin(self.complete_revocation()).await?;
            self.seal_for_members(super::tips::SealMode::AllowEmpty)
                .await?;
            self.prepare_recovery_base().await?;
        }
        self.wake_sync();
        Ok(())
    }

    async fn admit_installation(
        &self,
        directory: &mut Directory,
        id: EnrollmentId,
        device: NodeKeys,
        certificate: SignedCapability,
    ) -> Result<Vec<u8>, Failure> {
        if self
            .replica
            .earlier_epoch_writes(self.domain().scope)
            .await?
            != rocky_secure::EarlierEpochWrites::Covered
        {
            self.prepare_recovery_base().await?;
        }
        let registry = self
            .imported_registry(&*self.settings_snapshot().await)
            .await?;
        let bootstrap = self.enrollment_bootstrap().await?;
        let slot = directory
            .slots
            .get_mut(&id)
            .ok_or_else(crate::Error::removed)?;
        let access = registry
            .get(&device.identity)
            .and_then(crate::registry::IdentityRecord::access)
            .unwrap_or(&slot.access)
            .clone();
        let mut settings = self.settings.lock().await;
        self.require_admin(&settings).await?;
        let mut draft = settings.clone();
        draft.learn_revocations(&self.replica.revocations().await)?;
        if !draft
            .revocations
            .membership()?
            .can_link(device.identity, |node| {
                draft.revocations.identity_unlinks(device.identity, node)
            })
        {
            return Err(Box::new(crate::registry::RegistryFull));
        }
        draft.revocations.link(certificate.clone())?;
        draft.bootstrap = Some(bootstrap);
        let (enrollment, mut changes) = draft.enrollment_for(
            &self.vault,
            device,
            (access, &[], slot.label.clone().map(String::into_bytes)),
            None,
            &registry,
        )?;
        draft.bootstrap = None;
        if let Some(grant) = &slot.administrator {
            let trusted = CredentialChain(vec![grant.clone()]);
            let time = now()?;
            if trusted.trusted_identity(
                draft.publisher,
                self.domain().scope,
                &draft.revocations,
                time,
            )? != device.identity
            {
                return Err(refused("incorrect installation admin grant"));
            }
            if !registry.admins.contains_key(&device.identity) {
                if registry
                    .admin_identities(draft.database_context()?, &draft.revocations, time)?
                    .len()
                    >= crate::registry::MAX_ADMINS
                {
                    return Err(Box::new(crate::registry::RegistryFull));
                }
                changes.admin(
                    &device.identity,
                    &crate::registry::AdminRecord {
                        grant: grant.clone(),
                        granted: time,
                    },
                )?;
            }
        }
        let chain = enrollment.member_chain(certificate);
        chain.verify_node_alias(draft.publisher, PeerId::of(device.node), device.node)?;
        slot.lease_until = Some(now()?.saturating_add(crate::managed::LEASE_SECONDS));
        slot.current = Some(chain);
        let (answer, listed) = enrollment.into_answer_bytes()?;
        let bytes = rocky_credentials::encode(directory)?;
        let known = draft.revocations.clone();
        let local = [(SLOTS, Some(bytes.as_slice()))];
        let entries = if directory.external.is_some() {
            let before = settings.clone();
            drop(settings);
            self.publish_installations(directory).await?;
            settings = self.settings.lock().await;
            if !settings.persisted_eq(&before) {
                return Err(conflict());
            }
            &[][..]
        } else {
            &local[..]
        };
        settings
            .commit_with_entries(draft, &self.replica, entries, Some(&known))
            .await?;
        drop(settings);
        self.commit(changes).await?;
        self.see(device.identity, device.node).await?;
        self.replica.flush().await?;
        self.grant_listed_statements(device.node, device.identity, listed, Some(id));
        Ok(answer)
    }
}

fn validate_replacement(
    slot: &Slot,
    inspection: &Inspection,
    device: NodeKeys,
    certificate: &SignedCapability,
    previous: Option<&SignedRevocation>,
    database: rocky_credentials::DatabaseContext,
) -> Result<(), Failure> {
    let link = MembershipLink::from_certificate(certificate)?;
    let mut verified = RevocationSet::new();
    verified.link(certificate.clone())?;
    if link.identity != device.identity
        || link.node != PeerId::of(device.node)
        || link.database != database
        || link.sequence != inspection.sequence
        || link.previous != inspection.previous
        || certificate.capability.extended()?.line_signer
        || certificate.capability.not_before > inspection.time
        || slot.node() == Some(device.node)
    {
        return Err(conflict());
    }
    match (slot.node(), previous) {
        (None, None) => Ok(()),
        (Some(old), Some(end))
            if end.is_identity_unlink()
                && end.database() == Some(database)
                && end.statement.issuer == device.identity
                && end.statement.nodes == [PeerId::of(old)].into()
                && end.statement.cut == inspection.cut
                && end.statement.time.abs_diff(inspection.time) <= crate::enrollment::SKEW =>
        {
            end.verify_historic(database.publisher, database.scope.app)?;
            Ok(())
        }
        _ => Err(conflict()),
    }
}

impl Node {
    pub(super) async fn await_durable(
        &self,
        token: crate::TransactionToken,
    ) -> Result<crate::TransactionOutcome, Failure> {
        let session = self
            .managed
            .as_ref()
            .ok_or_else(|| refused("durability requires a managed installation"))?;
        let transaction = token.commitment();
        if self
            .replica
            .writer_outcome(Settings::node_key(&self.vault)?.public_key(), transaction)
            .await?
            .is_none()
        {
            return Err(refused("the token names no local replayed transaction"));
        }
        self.replica.flush().await?;
        self.sync_once_for(super::PassKind::Internal).await?;
        let bytes = self
            .installation_call(InstallationAction::Durable {
                revision: session.revision,
                transaction,
            })
            .await?;
        let outcome = rocky_credentials::decode_bounded(&bytes, 128)?;
        if !states_a_sealed_verdict(outcome) {
            return Err(conflict());
        }
        Ok(outcome)
    }

    async fn installation_call(&self, action: InstallationAction) -> Result<Vec<u8>, Failure> {
        let session = self
            .managed
            .as_ref()
            .ok_or_else(|| refused("this database has no managed issuer"))?;
        let identity = self
            .signer
            .as_ref()
            .ok_or_else(|| refused("the installation identity is missing"))?;
        let link = self.current().ok_or(crate::ServiceError::NetworkRequired(
            "contact the installation issuer",
        ))?;
        let settings = self.settings_snapshot().await;
        session
            .call(identity, &self.vault, &settings, &*link.transport, action)
            .await
    }

    pub(crate) async fn refresh_installation(self: Arc<Self>) {
        let Some(session) = self.managed.as_ref() else {
            return;
        };
        loop {
            rocky_platform::time::sleep(Duration::from_secs(crate::managed::LEASE_SECONDS / 3))
                .await;
            if self.sync_mode() == crate::SyncMode::Off || self.current().is_none() {
                continue;
            }
            let Ok(time) = now() else { continue };
            let action = InstallationAction::Refresh {
                revision: session.revision,
                until: time.saturating_add(crate::managed::LEASE_SECONDS),
            };
            let renewal = rocky_platform::time::timeout(
                Duration::from_secs(crate::managed::LEASE_SECONDS / 3),
                self.installation_call(action),
            )
            .await;
            let confirmed = matches!(renewal, Ok(Ok(bytes)) if matches!(rocky_credentials::decode_bounded::<Resumption>(&bytes, 128), Ok(Resumption::Accepted)));
            if session.confirmed.swap(confirmed, Ordering::SeqCst) != confirmed {
                self.observations.touch();
            }
        }
    }

    pub(crate) async fn release_installation(&self) {
        let Some(session) = self.managed.as_ref() else {
            return;
        };
        if self.sync_mode() == crate::SyncMode::Off || self.current().is_none() {
            return;
        }
        let release = self.installation_call(InstallationAction::Release {
            revision: session.revision,
        });
        if !matches!(
            rocky_platform::time::timeout(super::DRAIN, release).await,
            Ok(Ok(_))
        ) {
            tracing::debug!("the installation reservation will expire at the issuer");
        }
    }
}
