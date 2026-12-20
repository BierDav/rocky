use crate::{Database, request::Request, transport::Scope};
use rocky_credentials::{CredentialChain, PublicKey, RevocationSet, Signature};

/// This device's credentials, for add-on services such as rocky-coordinator to verify.
#[derive(Clone, Debug)]
pub struct DeviceCredential {
    /// The database.
    pub scope: Scope,
    /// The application name.
    pub application: String,
    /// The owner's root key.
    pub publisher: PublicKey,
    /// The person key.
    pub identity: PublicKey,
    /// The device key.
    pub node: PublicKey,
    /// The chain that proves the device's membership.
    pub chain: CredentialChain,
    /// The revocations this device holds.
    pub revocations: RevocationSet,
}

/// The database's identity, the same on every device.
pub fn scope(database: &Database) -> Scope {
    database.scope
}
/// This device's credentials.
pub async fn device_credential(database: &Database) -> Result<DeviceCredential, crate::Error> {
    database.send(Request::DeviceCredential).await
}
/// Signs `message` with the device key under an add-on's `label`, which keeps the signature from
/// being valid for Rocky itself.
pub async fn sign(
    database: &Database,
    label: &str,
    message: &[u8],
) -> Result<Signature, crate::Error> {
    let signing = rocky_credentials::extension_message(label, message)
        .map_err(|error| crate::Error::failed(error.into()))?;
    database
        .send(|reply| Request::SignExtension(signing, reply))
        .await
}

/// A call to an external metadata authority. Failure never falls back to local authority.
pub type AuthorityCall<'a, T> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<T, Box<dyn std::error::Error + Send + Sync>>>
            + Send
            + 'a,
    >,
>;

/// A linearizable metadata store for one database, shared by its enrollment issuers. Records are encrypted by Rocky.
pub trait AuthorityStore: Send + Sync {
    /// Reads the latest revision and sealed bytes. A missing key returns revision zero and empty bytes.
    fn read(&self, key: [u8; 32]) -> AuthorityCall<'_, (u64, Vec<u8>)>;

    /// Advances exactly one revision if expected is current. Conflicting writes return false.
    fn replace(&self, key: [u8; 32], expected: u64, value: Vec<u8>) -> AuthorityCall<'_, bool>;
}

/// Installs an enrollment authority on this admin handle. Configure it before issuing the first enrollment.
pub async fn coordinate_enrollments(
    database: &Database,
    store: std::sync::Arc<dyn AuthorityStore>,
) -> Result<(), crate::Error> {
    database
        .send(|reply| Request::CoordinateEnrollments(store, reply))
        .await
}
