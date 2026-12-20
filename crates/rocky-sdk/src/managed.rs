use crate::{
    Access, Configuration, Database, Error, ErrorKind, Failure, PersonId, PublicKey, Schema,
    enrollment::{Contact, context},
    request::Request,
};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use rocky_core::Commitment;
use rocky_credentials::{CredentialChain, Cut, DatabaseContext};
use rocky_platform::fs;
use serde::{Deserialize, Serialize};
use std::{fmt, path::Path, str::FromStr, sync::Arc};

mod session;
pub(crate) use session::{Active, SESSION_KEY, Session};
pub(crate) const LEASE_SECONDS: u64 = 120;

const FORMAT: u32 = 1;
const PREFIX: &str = "rocky://enrollment/";
const MAX_BYTES: usize = 8192;
const SELECTOR: &str = "rocky.managed";

/// A logical installation belonging to one person. Replacing its replica preserves the person's access.
pub struct Installation {
    pub(crate) person: PersonId,
    pub(crate) access: Access,
    pub(crate) label: Option<String>,
    root: Option<Arc<dyn crate::IdentityProvider>>,
}

impl fmt::Debug for Installation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Installation")
            .field("person", &self.person)
            .field("access", &self.access)
            .field("label", &self.label)
            .field("admin", &self.root.is_some())
            .finish()
    }
}

impl Installation {
    /// Requests the initial access for this person. Later changes to their access take precedence.
    pub fn new(person: PersonId, access: Access) -> Self {
        Self {
            person,
            access,
            label: None,
            root: None,
        }
    }

    /// Authorizes the person as an admin at enrollment. Only the issuer needs the root signer, once.
    pub fn admin(person: PersonId, root: Arc<dyn crate::IdentityProvider>) -> Self {
        Self {
            person,
            access: Access::Full,
            label: None,
            root: Some(root),
        }
    }

    /// Sets a display name of up to 256 bytes. It never grants rights.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }
}

/// A non-secret reference to a standing enrollment, retained across replica replacements.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EnrollmentId(#[serde(with = "rocky_core::byte_arrays::one")] pub(crate) Commitment);

impl fmt::Display for EnrollmentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&HEXLOWER.encode(&self.0))
    }
}
impl fmt::Debug for EnrollmentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnrollmentId({self})")
    }
}
impl FromStr for EnrollmentId {
    type Err = crate::JoinError;
    fn from_str(hex: &str) -> Result<Self, Self::Err> {
        crate::enrollment::hex32(hex)
            .map(Self)
            .map_err(|_| crate::JoinError::Invalid)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Grant {
    format: u32,
    id: EnrollmentId,
    pub(crate) database: DatabaseContext,
    pub(crate) issuers: Vec<(PublicKey, Contact)>,
    pub(crate) person: PersonId,
    #[serde(with = "rocky_core::byte_arrays::one")]
    application: Commitment,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub(crate) secret: Commitment,
}

/// A reusable authorization for one installation. Store its printed form securely outside the replica.
#[derive(Clone)]
pub struct Enrollment {
    pub(crate) grant: Arc<Grant>,
    encoded: Arc<str>,
}

impl Enrollment {
    pub(crate) fn issue(
        database: DatabaseContext,
        schema: &Schema,
        issuers: Vec<(PublicKey, Contact)>,
        person: PersonId,
        root: Commitment,
    ) -> Result<Self, Failure> {
        let id = EnrollmentId(rocky_platform::entropy::random());
        let mut grant = Grant {
            format: FORMAT,
            id,
            database,
            issuers,
            person,
            application: context(schema, database),
            secret: rocky_credentials::InstallationRequest::token(
                root,
                database,
                person.key(),
                id.0,
            )?,
        };
        while rocky_credentials::encode(&grant)?.len() > MAX_BYTES {
            if grant.issuers.len() <= 1 {
                return Err(Box::new(Error::new(
                    ErrorKind::Rejected,
                    "the issuing device's routes exceed the enrollment size limit",
                )));
            }
            grant.issuers.pop();
        }
        Self::encode(grant)
    }

    fn encode(grant: Grant) -> Result<Self, Failure> {
        let bytes = rocky_credentials::encode(&grant)?;
        if grant.format != FORMAT
            || bytes.len() > MAX_BYTES
            || grant.issuers.is_empty()
            || grant.issuers.len() > crate::registry::MAX_ADMINS
            || grant.issuers.iter().any(|(_, contact)| {
                contact.routes.is_empty()
                    || Contact::checked(contact.routes.clone()).ok().as_ref() != Some(contact)
            })
        {
            return Err(crate::JoinError::Invalid.into());
        }
        Ok(Self {
            grant: Arc::new(grant),
            encoded: BASE64URL_NOPAD.encode(&bytes).into(),
        })
    }

    /// The reference an issuer can retain to revoke this enrollment without keeping its printed secret.
    pub fn id(&self) -> EnrollmentId {
        self.grant.id
    }

    /// The person whose signature is required on every open.
    pub fn person(&self) -> PersonId {
        self.grant.person
    }
}

impl fmt::Debug for Enrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Enrollment")
            .field("id", &self.id())
            .field("person", &self.person())
            .finish_non_exhaustive()
    }
}
impl fmt::Display for Enrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", self.encoded)
    }
}
impl FromStr for Enrollment {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let parse = || -> Result<Self, Failure> {
            let code = text
                .trim()
                .strip_prefix(PREFIX)
                .filter(|s| s.len() <= BASE64URL_NOPAD.encode_len(MAX_BYTES))
                .ok_or(crate::JoinError::Invalid)?;
            let bytes = BASE64URL_NOPAD.decode(code.as_bytes())?;
            Self::encode(rocky_credentials::decode_bounded(&bytes, MAX_BYTES)?)
        };
        parse().map_err(|_| crate::JoinError::Invalid.into())
    }
}

impl Database {
    /// Syncs a managed write and obtains the issuing admin's flushed, sealed outcome. Retry the same token after a conflict or a lost response.
    pub async fn await_durable(
        &self,
        token: crate::TransactionToken,
    ) -> Result<crate::TransactionOutcome, Error> {
        self.send(|reply| Request::Durable(token, reply)).await
    }

    /// The replica set aside by this open, if any. It may contain local changes that never synced.
    pub fn previous_replica(&self) -> Option<&Path> {
        self.previous_replica.as_deref()
    }

    /// Authorizes an installation, including extra admin contacts as space permits. Managed admins require a shared authority.
    pub async fn enroll(&self, mut installation: Installation) -> Result<Enrollment, Error> {
        self.send_rooted(installation.root.take(), |root, reply| {
            Request::Enroll(Box::new(installation), root, reply)
        })
        .await
    }

    /// Ends future managed starts and renewals at the issuing authority. Unlink the current device as well to end its credentials.
    pub async fn revoke_enrollment(&self, id: EnrollmentId) -> Result<(), Error> {
        self.send(|reply| Request::RevokeEnrollment(id, reply))
            .await
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inspection {
    pub(crate) revision: u64,
    pub(crate) current: Option<CredentialChain>,
    pub(crate) cut: Vec<Cut>,
    pub(crate) sequence: u64,
    pub(crate) previous: Option<Commitment>,
    pub(crate) time: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Resumption {
    Accepted,
    Superseded,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    format: u32,
    id: EnrollmentId,
    current: Option<[u8; 16]>,
    staging: Option<[u8; 16]>,
}

pub(crate) fn selected(directory: &Path) -> bool {
    fs::exists(directory.join(SELECTOR))
}

fn read_selection(directory: &Path, id: EnrollmentId) -> Result<Option<Selection>, Failure> {
    let bytes = match fs::read(directory.join(SELECTOR)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let selection: Selection = rocky_credentials::decode_bounded(&bytes, 256)?;
    if selection.format != FORMAT
        || selection.id != id
        || selection.current.is_none() && selection.staging.is_none()
    {
        return Err(Box::new(Error::database_exists()));
    }
    Ok(Some(selection))
}

impl Configuration {
    /// Opens a managed installation, contacting its issuer before authoring. A replacement keeps the old replica on disk.
    pub async fn open_managed(&self, enrollment: &Enrollment) -> Result<Database, Error> {
        self.open_installation(enrollment)
            .await
            .map_err(Error::failed)
    }

    async fn open_installation(&self, enrollment: &Enrollment) -> Result<Database, Failure> {
        let identity = self.identity.as_ref().ok_or_else(|| {
            Error::refused(crate::Right::Sign, crate::DenyReason::IdentityRequired)
        })?;
        if identity.public_key()? != enrollment.person().key() {
            return Err(crate::JoinError::OtherIdentity.into());
        }
        if self.schema.as_ref().is_some_and(|schema| {
            context(schema, enrollment.grant.database) != enrollment.grant.application
        }) {
            return Err(crate::JoinError::OtherApplication.into());
        }
        if self.network.is_none() {
            return Err(crate::ServiceError::NetworkRequired("open a managed installation").into());
        }
        if self.sync == crate::SyncMode::Off {
            return Err(crate::ServiceError::SyncOff.into());
        }
        let root = &self.directory;
        let replica = root.join(crate::enrollment::REPLICA_FILE);
        fs::prepare(&replica).await?;
        fs::create_private_dir_all(root)?;
        let owner = Arc::new(
            fs::Owner::acquire(&root.join(crate::database::SDK_LOCK))
                .await
                .map_err(|error| Error::new(ErrorKind::Busy, error.to_string()))?,
        );
        if fs::exists(&replica) || fs::exists(crate::enrollment::Intent::path(&replica)) {
            return Err(Box::new(Error::database_exists()));
        }
        let id = enrollment.id();
        let mut selection = read_selection(root, id)?.unwrap_or(Selection {
            format: FORMAT,
            id,
            current: None,
            staging: None,
        });
        let mut replace = false;
        loop {
            let existing = selection.staging.or(selection.current).filter(|_| !replace);
            let name = existing.unwrap_or_else(rocky_platform::entropy::random);
            let mut config = self.clone();
            config.directory = root.join(format!("replica-{}", HEXLOWER.encode(&name)));
            if existing.is_none() {
                selection.staging = Some(name);
                selection.save(root)?;
            }
            let session = Session::new(
                enrollment.clone(),
                owner.clone(),
                selection.staging.is_some(),
            );
            let install = crate::database::Install::Managed(Box::new(session));
            let mut db = match Database::launch(&config, install, None).await {
                Ok(db) => db,
                Err(error)
                    if !replace
                        && existing.is_some()
                        && matches!(
                            error.kind(),
                            ErrorKind::NoDatabase
                                | ErrorKind::StoreSuperseded
                                | ErrorKind::ReplicaDiverged
                                | ErrorKind::UnsupportedGeneration
                                | ErrorKind::JoinUnfinished
                        ) =>
                {
                    if selection.staging.is_some() {
                        tracing::warn!(directory = %config.directory.display(), %error,
                            "retaining superseded staging directory and its keys for recovery");
                    }
                    replace = true;
                    continue;
                }
                Err(error) => return Err(Box::new(error)),
            };
            if selection.staging.is_some() {
                db.previous_replica = selection
                    .current
                    .map(|old| root.join(format!("replica-{}", HEXLOWER.encode(&old))));
                if let Err(error) = selection.promote(root, &config.directory, &db).await {
                    db.close().await?;
                    return Err(error);
                }
            }
            return Ok(db);
        }
    }
}

impl Selection {
    fn save(&self, root: &Path) -> Result<(), Failure> {
        fs::write_private(root.join(SELECTOR), &rocky_credentials::encode(self)?)?;
        Ok(())
    }

    async fn promote(
        &mut self,
        root: &Path,
        directory: &Path,
        db: &Database,
    ) -> Result<(), Failure> {
        db.send(Request::FirstPull).await?;
        let mut status = db.status().await?;
        if status.bootstrapping() {
            db.sync_now().await?;
            status = db.status().await?;
        }
        let incomplete = status
            .blockers()
            .into_iter()
            .filter(|blocker| {
                !matches!(blocker.kind, crate::BlockerKind::PartitionNotGranted { .. })
            })
            .collect();
        if let Some(blockers) = crate::Blockers::of(incomplete) {
            return Err(Box::new(Error::new(
                ErrorKind::Blocked {
                    table: None,
                    blockers,
                },
                "the replacement replica still has unresolved blockers",
            )));
        }
        if status.bootstrapping() {
            return Err(Box::new(Error::new(
                ErrorKind::Conflict,
                "the initial pull has not completed",
            )));
        }
        db.flush().await?;
        fs::sync_dir(directory)?;
        crate::database::fault::check(root, crate::database::fault::Stage::InstallationReady)?;
        self.current = self.staging.take();
        self.save(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn long_admin_routes_never_crowd_the_issuing_device_out_of_the_grant() -> Result<(), Failure> {
        let schema = Schema::builder("budget", 1)
            .table(
                crate::Table::replayed("items")
                    .column(crate::Column::new("key", crate::Affinity::Text).required())
                    .primary_key(["key"]),
            )
            .build()?;
        let key = |n| rocky_credentials::PrivateKey::from_bytes(&[n; 32]).public_key();
        let database = DatabaseContext {
            publisher: key(1),
            scope: rocky_core::Scope {
                mesh: rocky_core::MeshId([1; 16]),
                app: rocky_core::AppId([2; 16]),
                domain: rocky_core::DomainId([3; 16]),
            },
        };
        let contact = Contact::checked(vec![format!("tcp://{}", "a".repeat(2000)).parse()?])?;
        let issuers = (2..10).map(|n| (key(n), contact.clone())).collect();
        let grant = Enrollment::issue(database, &schema, issuers, key(10).into(), [1; 32])?;
        let parsed = grant.to_string().parse::<Enrollment>()?;
        assert_eq!(parsed.grant.issuers[0].0, key(2));
        assert!((2..8).contains(&parsed.grant.issuers.len()));
        Ok(())
    }
}
