use super::*;

pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE secure_applied_before(hash BLOB PRIMARY KEY) WITHOUT ROWID",
    "CREATE TRIGGER secure_applied_before_waits AFTER UPDATE OF status ON secure_operations WHEN OLD.status='applied' AND NEW.status='pending' BEGIN INSERT OR IGNORE INTO secure_applied_before VALUES(NEW.hash); END",
    "CREATE TRIGGER secure_applied_before_settles AFTER UPDATE OF status ON secure_operations WHEN OLD.status='pending' AND NEW.status<>'pending' BEGIN DELETE FROM secure_applied_before WHERE hash=NEW.hash; END",
    "CREATE TRIGGER secure_applied_before_deletes AFTER DELETE ON secure_operations BEGIN DELETE FROM secure_applied_before WHERE hash=OLD.hash; END",
];

impl<A: RowApplication> Inner<A> {
    async fn applied_before(&self, hash: Hash) -> Result<bool, Error> {
        Ok(!collect_rows(
            self.conn
                .query(
                    "SELECT 1 FROM secure_applied_before WHERE hash=?",
                    [hash.as_bytes().to_vec()],
                )
                .await?,
        )
        .await?
        .is_empty())
    }
    pub(super) async fn revoked_before_it_applied(
        &self,
        frame: &EncryptedFrame,
    ) -> Result<bool, Error> {
        let revoked = self
            .config
            .revocations
            .revoking(frame.chain()?.credentials())
            .map_err(credential)?
            .is_some();
        Ok(revoked && !self.applied_before(frame.operation_ref()?.hash).await?)
    }
    pub(super) async fn applying_authority(
        &self,
        frame: &EncryptedFrame,
        time: u64,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        match self.verify_frame(frame, time) {
            Err(Error::Rejected(_) | Error::Protocol(_))
                if self.frame_reach(frame)? != tips::FrameReach::Unfollowed
                    && self.applied_before(frame.operation_ref()?.hash).await? =>
            {
                self.historical_frame_authority(frame)
            }
            verified => verified,
        }
    }
}
