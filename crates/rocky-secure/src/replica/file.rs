use super::*;

pub struct ReplicaFile {
    path: PathBuf,
    reader: std::sync::OnceLock<Reader>,
}

struct Reader {
    conn: ScopedConnection,
    opening: tokio::sync::Mutex<tips::OpeningTips>,
    format_checked: bool,
    found_sidecars: bool,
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
    pub(super) fn hand_over(
        mut self,
        owner: &ScopedConnection,
    ) -> Result<tips::OpeningTips, Error> {
        let Some(reader) = self.reader.get_mut() else {
            return Ok(tips::OpeningTips::default());
        };
        let mut opening = std::mem::take(reader.opening.get_mut());
        opening.hand_over(&reader.conn, owner)?;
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
        let [wal, shm] = self.sidecars();
        let found_sidecars = rocky_platform::fs::exists(&wal) || rocky_platform::fs::exists(&shm);
        Ok(Some(Reader {
            conn: ScopedConnection::new(
                crate::sqlite::Connection::open_read_only(&self.path)?,
                None,
                SCHEMA,
            ),
            opening: Default::default(),
            format_checked: false,
            found_sidecars,
        }))
    }
    fn sidecars(&self) -> [PathBuf; 2] {
        ["-wal", "-shm"].map(|suffix| {
            let mut path = self.path.as_os_str().to_os_string();
            path.push(suffix);
            PathBuf::from(path)
        })
    }
}

impl Drop for ReplicaFile {
    fn drop(&mut self) {
        let Some(reader) = self.reader.take() else {
            return;
        };
        let created_sidecars = !reader.found_sidecars;
        drop(reader);
        let [wal, shm] = self.sidecars();
        if created_sidecars && rocky_platform::fs::len(&wal).is_ok_and(|len| len == 0) {
            let _ = rocky_platform::fs::remove_file(&wal);
            let _ = rocky_platform::fs::remove_file(&shm);
        }
    }
}
