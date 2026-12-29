use super::{Enrollment, EnrollmentId, Inspection, Resumption};
use crate::enrollment::Contact;
use crate::{
    Error, ErrorKind, Failure, IdentityProvider, Schema,
    enrollment::{EnrollingIssuer, Intent, Settings, exchange, now},
    peer::{PeerReply, PeerRequest},
    secrets::Vault,
    transport::Transport,
};
use rocky_credentials::{
    IdentityAnswer, IdentityEnrollment, IdentityReply, IdentityRequest, InstallationAction,
    InstallationRequest, PrivateKey, Revocation, RevocationMode, SignedRevocation,
};
use rocky_platform::fs::Owner;
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::{Arc, OnceLock},
};

pub(crate) const SESSION_KEY: &str = "managed_session";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp {
    id: EnrollmentId,
    revision: Option<u64>,
}

pub(crate) struct Session {
    enrollment: Enrollment,
    _owner: Arc<Owner>,
    pub(crate) staging: bool,
    closed: OnceLock<Stamp>,
}

impl Session {
    pub(crate) fn new(enrollment: Enrollment, owner: Arc<Owner>, staging: bool) -> Self {
        Self {
            enrollment,
            _owner: owner,
            staging,
            closed: OnceLock::new(),
        }
    }

    pub(crate) async fn start(
        &self,
        path: &Path,
        file: &rocky_secure::ReplicaFile,
        schema: Option<&Schema>,
        store: &Arc<dyn crate::SecretStore>,
        identity: Arc<dyn IdentityProvider>,
        network: crate::Network,
    ) -> Result<(Settings, (crate::transport::Connected, bool)), Failure> {
        let id = self.enrollment.id();
        let installing = !Settings::exists_in(file)?;
        let held = if installing {
            None
        } else {
            let settings = Settings::load_from(file)?;
            let (bytes, _) = file
                .authority_entry(SESSION_KEY)?
                .ok_or_else(Error::database_exists)?;
            let stamp: Stamp = rocky_credentials::decode_bounded(&bytes, 128)?;
            if stamp.id != id
                || settings.identity != self.enrollment.person().key()
                || settings.database_context()? != self.enrollment.grant.database
            {
                return Err(Box::new(Error::database_exists()));
            }
            if settings.logged_out {
                return Err(Box::new(Error::removed()));
            }
            Some((settings, stamp.revision.ok_or_else(superseded)?))
        };
        let (vault, intent) = match &held {
            Some((settings, _)) => (settings.vault(store), None),
            None => {
                let fresh = Intent::resume(&Intent::path(path), id.0, store, &identity)?;
                (fresh.vault, Some(fresh.intent))
            }
        };
        if vault.find("node")?.is_none() || vault.find("transport")?.is_none() {
            return Err(superseded());
        }
        let node = Settings::node_key(&vault)?;
        let link = network
            .start(
                held.as_ref().is_some_and(|(s, _)| s.issuer()),
                Settings::route_secret(&vault)?,
            )
            .await?;
        let opening = async {
            let transport = &*link.0;
            let request = Client {
                enrollment: &self.enrollment,
                issuers: self
                    .enrollment
                    .issuer_routes(held.as_ref().map(|(settings, _)| settings)),
                identity: &identity,
                node: &node,
                transport,
            };
            let (settings, revision) = match (held, intent) {
                (Some((settings, revision)), None) => {
                    let bytes = request
                        .call(InstallationAction::Resume { revision })
                        .await?;
                    match rocky_credentials::decode_bounded::<Resumption>(&bytes, 128)? {
                        Resumption::Accepted => (settings, revision),
                        Resumption::Superseded => return Err(superseded()),
                    }
                }
                (None, Some(intent)) => {
                    let (settings, revision) = request
                        .replace(path, schema, &vault, intent.installation)
                        .await?;
                    (settings, revision)
                }
                _ => return Err("inconsistent managed startup".into()),
            };
            let stamp = Stamp { id, revision: None };
            rocky_secure::write_authority_entry(
                path,
                SESSION_KEY,
                &rocky_credentials::encode(&stamp)?,
                now()?,
            )
            .await?;
            if installing {
                settings.save(path).await?;
                Intent::finish(path)?;
            }
            self.closed
                .set(Stamp {
                    id,
                    revision: Some(
                        revision
                            .checked_add(1)
                            .ok_or("installation generation exhausted")?,
                    ),
                })
                .map_err(|_| "managed open repeated")?;
            Ok(settings)
        }
        .await;
        match opening {
            Ok(settings) => Ok((settings, link)),
            Err(error) => {
                if link.1 {
                    link.0.close().await;
                }
                Err(error)
            }
        }
    }

    pub(crate) fn active(&self) -> Result<Active, Failure> {
        Ok(Active {
            enrollment: self.enrollment.clone(),
            confirmed: std::sync::atomic::AtomicBool::new(true),
            revision: self
                .closed
                .get()
                .and_then(|stamp| stamp.revision)
                .ok_or("no installation revision")?,
        })
    }

    pub(crate) async fn finish(
        &self,
        replica: &rocky_secure::EncryptedReplica<rocky_core::TypedRows>,
    ) -> Result<(), Failure> {
        let stamp = self.closed.get().ok_or("no managed session")?;
        replica
            .put_authority_state(SESSION_KEY, &rocky_credentials::encode(stamp)?, now()?)
            .await?;
        replica.flush().await?;
        Ok(())
    }
}

fn superseded() -> Failure {
    Box::new(Error::new(
        ErrorKind::StoreSuperseded,
        "the installation needs a fresh author",
    ))
}

pub(crate) struct Active {
    enrollment: Enrollment,
    pub(crate) confirmed: std::sync::atomic::AtomicBool,
    pub(crate) revision: u64,
}

impl Active {
    pub(crate) fn issuers(&self) -> Vec<crate::PublicKey> {
        self.enrollment
            .grant
            .issuers
            .iter()
            .map(|(node, _)| *node)
            .collect()
    }

    pub(crate) async fn call(
        &self,
        identity: &Arc<dyn IdentityProvider>,
        vault: &Vault,
        settings: &Settings,
        transport: &dyn Transport,
        action: InstallationAction,
    ) -> Result<Vec<u8>, Failure> {
        let node = Settings::node_key(vault)?;
        Client {
            enrollment: &self.enrollment,
            issuers: self.enrollment.issuer_routes(Some(settings)),
            identity,
            node: &node,
            transport,
        }
        .call(action)
        .await
    }
}

impl Enrollment {
    fn issuer_routes(&self, settings: Option<&Settings>) -> Vec<(crate::PublicKey, Contact)> {
        let mut issuers = Vec::new();
        for (issuer, pinned) in &self.grant.issuers {
            if let Some(settings) = settings {
                if settings.tombstoned(issuer) || settings.peer_removed(issuer) {
                    continue;
                }
                let saved = settings.peers.get(issuer).or_else(|| {
                    settings
                        .contact_refs
                        .get(&rocky_credentials::PeerId::of(*issuer))
                        .map(|entry| &entry.contact)
                });
                if let Some(saved) = saved.filter(|contact| *contact != pinned) {
                    issuers.push((*issuer, saved.clone()));
                }
            }
            issuers.push((*issuer, pinned.clone()));
        }
        issuers
    }
}

struct Client<'a> {
    issuers: Vec<(crate::PublicKey, Contact)>,
    enrollment: &'a Enrollment,
    identity: &'a Arc<dyn IdentityProvider>,
    node: &'a PrivateKey,
    transport: &'a dyn Transport,
}

impl Client<'_> {
    async fn call(&self, action: InstallationAction) -> Result<Vec<u8>, Failure> {
        self.exchange(action).await.map(|response| response.0)
    }

    async fn exchange(
        &self,
        action: InstallationAction,
    ) -> Result<(Vec<u8>, crate::PublicKey, &crate::enrollment::Contact), Failure> {
        let mut last = None;
        for (issuer, contact) in &self.issuers {
            let addresses = contact.addresses(self.transport);
            if addresses.is_empty() {
                continue;
            }
            match self.attempt(*issuer, &addresses, action.clone()).await {
                Ok(data) => return Ok((data, *issuer, contact)),
                Err(error)
                    if error.is::<crate::ServiceError>()
                        || error
                            .downcast_ref::<crate::peer::PeerError>()
                            .is_some_and(|peer| peer.retryable) =>
                {
                    last = Some(error)
                }
                Err(error) => return Err(error),
            }
        }
        Err(last.unwrap_or_else(|| {
            crate::ServiceError::no_route("the installation issuer", self.transport).into()
        }))
    }

    async fn attempt(
        &self,
        issuer: crate::PublicKey,
        addresses: &[String],
        action: InstallationAction,
    ) -> Result<Vec<u8>, Failure> {
        let grant = &self.enrollment.grant;
        let (request, secret) =
            IdentityRequest::sign(&**self.identity, self.node, issuer, now()?, grant.database)?;
        let proof = InstallationRequest::sign(
            request.clone(),
            self.enrollment.id().0,
            action,
            &grant.secret,
            self.node,
        )?;
        let reply = exchange(
            self.transport,
            addresses,
            grant.database.scope,
            &PeerRequest::Identity(Box::new(IdentityEnrollment::Installation(Box::new(proof)))),
        )
        .await?;
        let PeerReply::Identity(IdentityReply::Enrolled(sealed)) = reply else {
            return Err("invalid installation response".into());
        };
        Ok(IdentityAnswer::from_bytes(&sealed)?.open(&request, &secret)?)
    }

    async fn replace(
        &self,
        path: &Path,
        schema: Option<&Schema>,
        vault: &Vault,
        installation: String,
    ) -> Result<(Settings, u64), Failure> {
        let grant = &self.enrollment.grant;
        let bytes = self.call(InstallationAction::Inspect).await?;
        let inspection: Inspection =
            rocky_credentials::decode_bounded(&bytes, rocky_credentials::MAX_PEER_RPC_MESSAGE)?;
        let previous = if let Some(chain) = inspection.current {
            let old = chain
                .certificate()
                .ok_or("missing installation certificate")?
                .capability
                .subject;
            if old == self.node.public_key() {
                return Err(superseded());
            }
            let statement = Revocation {
                app: grant.database.scope.app,
                issuer: grant.person.key(),
                time: inspection.time,
                mode: RevocationMode::Lost,
                identities: Default::default(),
                nodes: [rocky_credentials::PeerId::of(old)].into(),
                capabilities: Default::default(),
                cut: inspection.cut,
            };
            Some(SignedRevocation::sign_in(
                statement,
                &**self.identity,
                &chain,
                grant.database,
            )?)
        } else {
            None
        };
        let action = InstallationAction::replace(
            inspection.revision,
            &**self.identity,
            self.node,
            grant.database,
            inspection.time,
            (inspection.sequence, inspection.previous),
            previous,
        )?;
        let (bytes, issuer, contact) = self.exchange(action).await?;
        let response: crate::enrollment::Enrollment = serde_json::from_slice(&bytes)?;
        if response.issuer() != issuer {
            return Err("unexpected installation issuer".into());
        }
        if let Some(refusal) = response.refused_by(schema) {
            return Err(refusal);
        }
        let response = response
            .fetched(&crate::tip_schemas::PageSource {
                path,
                transport: self.transport,
                addresses: &contact.addresses(self.transport),
                database: grant.database.scope,
                node: self.node,
            })
            .await?;
        let settings = Settings::install_enrollment(
            schema,
            (installation, vault),
            EnrollingIssuer {
                publisher: grant.database.publisher,
                database: grant.database,
                routes: contact.routes.clone(),
            },
            response,
            self.identity.clone(),
        )?;
        Ok((settings, inspection.revision))
    }
}
