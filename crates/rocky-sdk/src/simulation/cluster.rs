use crate::SqlValue;
use crate::{
    Configuration, Database, Failure, Network, SecretStore, database::Install, node::Node,
    transport::memory::Hub,
};
use rocky_credentials::testing::MemoryKeys;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Weak},
};

fn text(value: &str) -> SqlValue {
    SqlValue::Text(value.into())
}

pub(super) const SCHEMA: &str = r#"{"application":"simulation","version":1,"format":10,"tables":[{"name":"items","class":"replayed","columns":[{"name":"key","type":"text","not_null":true},{"name":"title","type":"text","not_null":true}],"primary_key":["key"]},{"name":"parts","class":"replayed","columns":[{"name":"list","type":"text","not_null":true},{"name":"key","type":"text","not_null":true}],"primary_key":["list","key"],"partition_by":["list"],"partition_group":"list"}]}"#;

pub(super) struct Running {
    pub(super) database: Database,
    pub(super) node: Weak<Node>,
}
pub(super) struct Member {
    pub(super) name: String,
    pub(super) directory: PathBuf,
    keys: Arc<MemoryKeys>,
    pub(super) running: Option<Running>,
    pub(super) node_key: Option<String>,
    pub(super) revoked: bool,
    schema: &'static str,
    pub(super) ahead: Arc<std::sync::atomic::AtomicU64>,
    pub(super) root: Option<Arc<crate::RootKey>>,
    identity: Option<Arc<dyn crate::IdentityProvider>>,
    pub(super) admin_stale_after: Option<std::time::Duration>,
}

impl Member {
    pub(super) fn new(root: &Path, name: &str, schema: &'static str) -> Self {
        Self {
            schema,
            name: name.into(),
            directory: root.join(name),
            keys: Arc::default(),
            running: None,
            node_key: None,
            revoked: false,
            ahead: Arc::default(),
            root: None,
            identity: None,
            admin_stale_after: None,
        }
    }
    pub(super) fn declares(&mut self, schema: &'static str) {
        self.schema = schema;
    }
    pub(super) fn copy_closed(&self, root: &Path) -> Result<Self, Failure> {
        use rocky_credentials::KeyProvider;
        assert!(self.running.is_none());
        let mut copy = Self::new(root, &self.name, self.schema);
        std::fs::create_dir(&copy.directory)?;
        let file = crate::enrollment::REPLICA_FILE;
        for name in [file.to_owned(), format!("{file}-wal")] {
            let from = self.directory.join(&name);
            if from.exists() {
                std::fs::copy(from, copy.directory.join(name))?;
            }
        }
        for (name, secret) in self.keys.secrets() {
            copy.keys.store(&name, &secret)?;
        }
        copy.identity = self.identity.clone();
        Ok(copy)
    }
    pub(super) fn secrets(&self) -> Vec<(String, Vec<u8>)> {
        self.keys.secrets().into_iter().collect()
    }
    pub(super) fn keep_secrets(&self, secrets: &[(String, Vec<u8>)]) -> Result<(), Failure> {
        use rocky_credentials::KeyProvider;
        for (name, secret) in secrets {
            self.keys.store(name, secret)?;
        }
        Ok(())
    }
    pub(super) fn forget_proven_history(&self) -> Result<usize, Failure> {
        assert!(self.running.is_none());
        let file = self.directory.join(crate::enrollment::REPLICA_FILE);
        Ok(rusqlite::Connection::open(file)?.execute(
            "DELETE FROM secure_authority_state WHERE key LIKE 'proven-history/%'",
            [],
        )?)
    }
    pub(super) async fn start(&mut self, hub: &Arc<Hub>, install: Install) -> Result<(), Failure> {
        self.start_with(Some(Network::Owned(hub.connector(&self.name))), install)
            .await
    }
    pub(super) async fn open_offline(&mut self) -> Result<(), Failure> {
        self.start_with(None, Install::Installed).await
    }
    async fn start_with(
        &mut self,
        network: Option<Network>,
        install: Install,
    ) -> Result<(), Failure> {
        let secrets: Arc<dyn SecretStore> = self.keys.clone();
        let schema = crate::Schema::parse(self.schema)?;
        let mut configuration = Configuration::new(&self.directory, &schema)?
            .secrets(secrets)
            .sync(crate::SyncMode::Manual);
        if let Some(network) = network {
            configuration = configuration.network(network);
        }
        if let Some(identity) = &self.identity {
            configuration = configuration.identity(identity.clone());
        }
        if let Some(after) = self.admin_stale_after {
            configuration = configuration.admin_stale_after(after)?;
        }
        let hosted = Database::host(&configuration, install, self.ahead.clone()).await?;
        self.running = Some(Running {
            database: hosted.database,
            node: hosted.node,
        });
        if self.node_key.is_none() {
            self.node_key = Some(self.database()?.me().await?.device.key().to_hex());
        }
        Ok(())
    }
    pub(super) async fn create(&mut self, hub: &Arc<Hub>) -> Result<(), Failure> {
        let root = Arc::new(crate::RootKey::generate());
        let owner: Arc<dyn crate::IdentityProvider> = Arc::new(root.identity());
        self.root = Some(root.clone());
        self.identity = Some(owner.clone());
        self.start(hub, Install::create(root, owner)).await
    }
    pub(super) async fn join(
        &mut self,
        hub: &Arc<Hub>,
        code: &crate::InvitationCode,
    ) -> Result<(), Failure> {
        if self.identity.is_none() {
            self.identity = Some(Arc::new(crate::IdentityKey::generate()));
        }
        self.start(hub, Install::Invited { code: code.clone() })
            .await
    }
    pub(super) async fn link(&mut self, hub: &Arc<Hub>, sibling: &Self) -> Result<(), Failure> {
        self.identity = sibling.identity.clone();
        let contact = sibling.contact().await?;
        let request = Install::Identity {
            contact: contact.clone(),
            confirmed: None,
        };
        let awaiting = self
            .start(hub, request)
            .await
            .err()
            .ok_or("linked without an approval")?
            .downcast::<crate::self_enrollment::AwaitingLink>()?;
        sibling
            .database()?
            .approve_link(crate::DeviceId::new(awaiting.node), &awaiting.code)
            .await?;
        let confirmed = Install::Identity {
            contact,
            confirmed: Some(Arc::new(*awaiting)),
        };
        self.start(hub, confirmed).await
    }
    pub(super) async fn open(&mut self, hub: &Arc<Hub>) -> Result<(), Failure> {
        self.start(hub, Install::Installed).await
    }
    pub(super) async fn close(&mut self) -> Result<(), Failure> {
        if let Some(running) = self.running.take() {
            running.database.close().await?;
        }
        Ok(())
    }
    pub(super) async fn crash(&mut self) {
        if let Some(running) = self.running.take() {
            running.database.crash().await;
        }
    }
    pub(super) fn database(&self) -> Result<&Database, Failure> {
        Ok(&self
            .running
            .as_ref()
            .ok_or("the node is not running")?
            .database)
    }
    pub(super) async fn sync(&self) -> Result<Reconciled, crate::Error> {
        let report = self
            .database()
            .map_err(crate::Error::failed)?
            .sync_now()
            .await;
        match report {
            Ok(report) => Ok(Reconciled {
                peers: report.reconciled(),
                of: report.peers.len(),
            }),
            Err(error) => match error.kind() {
                crate::ErrorKind::Service(crate::ServiceError::NoPeerReached(report)) => {
                    Ok(Reconciled {
                        peers: 0,
                        of: report.peers.len(),
                    })
                }
                _ => Err(error),
            },
        }
    }
    pub(super) async fn write(&self, key: &str, handle: u64) -> Result<(), Failure> {
        let rows = ["a", "b"].map(|half| vec![text(&format!("{key}-{half}")), text(key)]);
        self.insert("items", "key, title", &rows, handle, 0).await
    }
    pub(super) async fn write_part(
        &self,
        list: &str,
        key: &str,
        handle: u64,
    ) -> Result<(), Failure> {
        self.insert(
            "parts",
            "list, key",
            &[vec![text(list), text(key)]],
            handle,
            1,
        )
        .await
    }
    async fn insert(
        &self,
        table: &str,
        columns: &str,
        rows: &[Vec<SqlValue>],
        _handle: u64,
        _kind: u8,
    ) -> Result<(), Failure> {
        self.database()?
            .write(async |tx| {
                for values in rows {
                    let places = vec!["?"; values.len()].join(", ");
                    tx.execute(
                        &format!("INSERT INTO {table}({columns}) VALUES({places})"),
                        values.clone(),
                    )
                    .await?;
                }
                Ok(())
            })
            .await
    }
    pub(super) async fn keys(&self) -> Result<Vec<String>, Failure> {
        let rows = self
            .database()?
            .query("SELECT key FROM items ORDER BY key", Vec::new())
            .await?
            .collect()
            .await?;
        let mut keys = Vec::with_capacity(rows.len());
        for row in rows {
            keys.push(row.get_at(0)?);
        }
        Ok(keys)
    }
    pub(super) async fn contact(&self) -> Result<String, Failure> {
        Ok(self.database()?.contact().await?.uri)
    }
}

pub(super) struct Reconciled {
    pub(super) peers: usize,
    pub(super) of: usize,
}
