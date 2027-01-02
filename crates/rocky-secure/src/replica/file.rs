use super::*;

pub struct ReplicaFile {
    path: PathBuf,
    reader: std::sync::OnceLock<Reader>,
}

struct Reader {
    conn: ScopedConnection,
    opening: tokio::sync::Mutex<tips::OpeningTips>,
    format_checked: bool,
    opened: Option<rocky_platform::fs::FileIdentity>,
}

impl ReplicaFile {
    pub async fn check(path: &Path) -> Result<Self, Error> {
        let file = Self::unchecked(path);
        if let Some(mut reader) = file.open_reader()? {
            check_replica_format_of(&reader.conn).await?;
            reader.format_checked = true;
            let _ = file.reader.set(reader);
        }
        Ok(file)
    }
    pub(super) fn unchecked(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            reader: std::sync::OnceLock::new(),
        }
    }
    pub fn authority_entry(&self, key: &str) -> Result<Option<(Vec<u8>, u64)>, Error> {
        match self.reader()? {
            Some(reader) => authority::read_entry_now(reader.conn.connection(), key),
            None => Ok(None),
        }
    }
    pub async fn committed_schema_record(
        &self,
        scope: rocky_core::Scope,
        pending: Commitment,
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some(reader) = self.reader()? else {
            return Ok(None);
        };
        if !reader.format_checked {
            check_replica_format_of(&reader.conn).await?;
        }
        schemas::committed_schema_record(&reader.conn, scope, pending).await
    }
    pub async fn installed_tip_schema(
        &self,
        scope: rocky_core::Scope,
        publisher: PublicKey,
        device: PublicKey,
        from: Option<TipId>,
    ) -> Result<Option<InstalledTipSchema>, Error> {
        let Some(reader) = self.reader()? else {
            return Ok(None);
        };
        if !reader.format_checked {
            check_replica_format_of(&reader.conn).await?;
        }
        let mut opening = reader.opening.lock().await;
        schemas::installed_tip_schema_of(&reader.conn, &mut opening, scope, publisher, device, from)
            .await
    }
    pub(super) fn connection(&self) -> Result<Option<&crate::sqlite::Connection>, Error> {
        Ok(self.reader()?.map(|reader| reader.conn.connection()))
    }
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
    pub(super) fn hand_over(self, owner: &ScopedConnection) -> Result<tips::OpeningTips, Error> {
        let Some(reader) = self.reader.into_inner() else {
            return Ok(tips::OpeningTips::default());
        };
        let mut opening = reader.opening.into_inner();
        let same_file = reader.opened.is_some()
            && rocky_platform::fs::identity(&self.path).ok() == reader.opened;
        opening.hand_over(same_file.then_some(&reader.conn), owner)?;
        Ok(opening)
    }
    fn reader(&self) -> Result<Option<&Reader>, Error> {
        if let Some(reader) = self.reader.get() {
            return Ok(Some(reader));
        }
        Ok(self
            .open_reader()?
            .map(|reader| self.reader.get_or_init(|| reader)))
    }
    fn open_reader(&self) -> Result<Option<Reader>, Error> {
        if !rocky_platform::fs::len(&self.path).is_ok_and(|len| len > 0) {
            return Ok(None);
        }
        let before = rocky_platform::fs::identity(&self.path).ok();
        let conn = ScopedConnection::new(
            crate::sqlite::Connection::open_read_only(&self.path)?,
            None,
            SCHEMA,
        );
        let after = rocky_platform::fs::identity(&self.path).ok();
        Ok(Some(Reader {
            conn,
            opened: before.filter(|_| before == after),
            opening: Default::default(),
            format_checked: false,
        }))
    }
}
