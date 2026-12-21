use super::*;
use crate::wire::Chain;

pub(super) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS secure_chains(digest BLOB PRIMARY KEY,chain BLOB NOT NULL) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS secure_operations_chain ON secure_operations(chain)",
];

impl<A: RowApplication> Inner<A> {
    pub(super) async fn keep_chain(&self, chain: &Chain) -> Result<(), Error> {
        let digest = chain.digest();
        if self
            .chains
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&digest)
        {
            return Ok(());
        }
        identity::check_node_chain(chain.credentials())?;
        if !self.chain_kept(digest).await? {
            self.conn
                .execute(
                    "INSERT INTO secure_chains VALUES(?,?)",
                    [digest.to_vec(), encode(chain.credentials())?],
                )
                .await?;
        }
        let mut cached = self
            .chains
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cached.len() >= CACHED_CHAINS {
            cached.clear();
        }
        cached.insert(digest, chain.clone());
        Ok(())
    }
    pub(super) async fn chain_kept(&self, digest: Commitment) -> Result<bool, Error> {
        let mut kept = self
            .conn
            .query(
                "SELECT 1 FROM secure_chains WHERE digest=?",
                [digest.to_vec()],
            )
            .await?;
        Ok(kept.next().await?.is_some())
    }
    pub(super) async fn stored_chain(&self, digest: Commitment) -> Result<Chain, Error> {
        self.find_chain(digest)
            .await?
            .ok_or_else(|| Error::Corrupt("a stored credential chain is missing".into()))
    }
    pub(super) async fn find_chain(&self, digest: Commitment) -> Result<Option<Chain>, Error> {
        let cached = || {
            self.chains
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some(chain) = cached().get(&digest) {
            return Ok(Some(chain.clone()));
        }
        let mut stored = self
            .conn
            .query(
                "SELECT chain FROM secure_chains WHERE digest=?",
                [digest.to_vec()],
            )
            .await?;
        let Some(row) = stored.next().await? else {
            return Ok(None);
        };
        let chain = Chain::from_bytes(&row.get::<Vec<u8>>(0)?)?;
        if chain.digest() != digest {
            return Err(Error::Corrupt("stored credential chain digest".into()));
        }
        let mut cached = cached();
        if cached.len() >= CACHED_CHAINS {
            cached.clear();
        }
        cached.insert(digest, chain.clone());
        Ok(Some(chain))
    }
    pub(super) async fn chained_frame(
        &self,
        header: Vec<u8>,
        body: Vec<u8>,
    ) -> Result<EncryptedFrame, Error> {
        let frame = EncryptedFrame::bare(header, body);
        let chain = self.stored_chain(frame.chain_digest()?).await?;
        Ok(frame.with_chain(chain))
    }
    pub(crate) async fn stored_frame(
        &self,
        header: Vec<u8>,
        body: Vec<u8>,
    ) -> Result<EncryptedFrame, Error> {
        let mut frame = self.chained_frame(header, body).await?;
        frame.migration = self.migration_membership(frame.id()?).await?;
        Ok(frame)
    }
    pub(super) async fn sweep_chains(&self) -> Result<(), Error> {
        let registered: Vec<Vec<u8>> = self
            .node_author
            .iter()
            .map(|author| author.chain.digest().to_vec())
            .collect();
        let unnamed = collect_rows(
            self.conn
                .query(
                    "SELECT digest FROM secure_chains c WHERE NOT EXISTS(SELECT 1 FROM secure_operations o WHERE o.chain=c.digest)",
                    (),
                )
                .await?,
        )
        .await?;
        let mut unused = BTreeSet::new();
        for record in unnamed {
            let [SqlValue::Blob(digest)] = record.as_slice() else {
                return Err(Error::Corrupt("stored credential chain".into()));
            };
            if registered.contains(digest) {
                continue;
            }
            unused.insert(digest.clone());
        }
        if !unused.is_empty() {
            let mut placed = self
                .conn
                .query("SELECT header FROM secure_placements", ())
                .await?;
            while let Some(row) = placed.next().await? {
                let header: p2panda_core::Header<Extensions> = decode(&row.get::<Vec<u8>>(0)?)?;
                unused.remove(header.extensions.chain.as_slice());
                if unused.is_empty() {
                    return Ok(());
                }
            }
        }
        if !unused.is_empty() {
            for digest in unused {
                self.conn
                    .execute("DELETE FROM secure_chains WHERE digest=?", [digest])
                    .await?;
            }
            self.chains
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        Ok(())
    }
}
impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn held_chains(&self) -> Result<Vec<CredentialChain>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        rows(&inner.conn, "SELECT chain FROM secure_chains")
            .await?
            .into_iter()
            .map(|record| match record.as_slice() {
                [SqlValue::Blob(bytes)] => Ok(Chain::from_bytes(bytes)?.credentials().clone()),
                _ => Err(Error::Corrupt("stored credential chain".into())),
            })
            .collect()
    }
}
#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn sweep_chains_for_test(&self) {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .sweep_chains()
            .await
            .unwrap();
    }
    pub(crate) async fn chain_census(&self) -> (BTreeSet<Commitment>, usize) {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let stored = rows(&inner.conn, "SELECT digest FROM secure_chains")
            .await
            .unwrap()
            .into_iter()
            .map(|record| match record.as_slice() {
                [SqlValue::Blob(digest)] => digest.as_slice().try_into().unwrap(),
                _ => panic!("stored chain"),
            })
            .collect();
        let unchained = rows(
            &inner.conn,
            "SELECT hash FROM secure_operations o WHERE NOT EXISTS(SELECT 1 FROM secure_chains c WHERE c.digest=o.chain)",
        )
        .await
        .unwrap()
        .len();
        (stored, unchained)
    }
}
const CACHED_CHAINS: usize = 64;
