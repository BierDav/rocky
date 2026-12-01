use crate::{Database, request::Request};
pub use rocky_secure::RetentionLimits;

impl Database {
    /// The history this device retains before it refuses writes and incoming changes; applies
    /// until the database closes.
    pub async fn retention_limits(&self) -> Result<RetentionLimits, crate::Error> {
        self.send(|reply| Request::RetentionLimits(None, reply))
            .await
    }
    /// Changes the retained-history limits until the database closes, so an application can raise
    /// the default cap.
    pub async fn set_retention_limits(
        &self,
        limits: RetentionLimits,
    ) -> Result<RetentionLimits, crate::Error> {
        self.send(|reply| Request::RetentionLimits(Some(limits), reply))
            .await
    }
}
