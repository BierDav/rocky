use super::*;
use crate::network::link::testing;

struct Wide {
    typed: Typed,
    scopes: Vec<(String, ResourceScope)>,
}

impl Wide {
    fn new(tables: usize) -> Self {
        let publisher = PrivateKey::new();
        let items = || {
            vec![
                column("key", Affinity::Text, true),
                column("title", Affinity::Text, true),
                column("done", Affinity::Integer, true),
            ]
        };
        let mut logical = vec![
            table("items", ITEMS, items()),
            table(
                "salaries",
                SALARIES,
                vec![
                    column("key", Affinity::Text, true),
                    column("amount", Affinity::Integer, true),
                ],
            ),
        ];
        for index in 2..tables {
            let name = format!("t{index}");
            logical.push(table(&name, &ITEMS.replace("items", &name), items()));
        }
        logical.sort_by(|left, right| left.sql_name.cmp(&right.sql_name));
        let schema = LogicalSchema {
            format: LOGICAL_SCHEMA_FORMAT,
            publisher: *publisher.public_key().as_bytes(),
            application: "secure-sql".into(),
            source: SchemaSource {
                kind: "test".into(),
                version: 1,
                identity: "secure-sql".into(),
            },
            tables: logical,
            views: Vec::new(),
            assertions: Vec::new(),
            restrictions: Vec::new(),
            roles: Vec::new(),
        };
        let typed = Typed::with_schema(publisher, schema);
        let scopes = typed
            .schema
            .tables
            .iter()
            .map(|table| {
                (
                    table.sql_name.clone(),
                    ResourceScope {
                        domain: typed.domain,
                        encryption: rocky_core::commitment(
                            "secure-sql.readers",
                            table.sql_name.as_bytes(),
                        ),
                        table: typed.schema.table_id(table),
                    },
                )
            })
            .collect();
        Self { typed, scopes }
    }
    fn grants(&self) -> Vec<ResourceGrant> {
        self.scopes
            .iter()
            .map(|(name, scope)| self.typed.writer(*scope, name))
            .collect()
    }
    async fn open(
        &self,
        path: &std::path::Path,
        node: &PrivateKey,
    ) -> (EncryptedReplica<TypedRows>, CredentialChain) {
        let credentials = self.typed.credentials(node, self.grants());
        let config = SecureConfig {
            publisher: self.typed.publisher.public_key(),
            manifest: self.typed.manifest.clone(),
            revocations: self.typed.policy.clone(),
            node: node.clone(),
            credentials: credentials.clone(),
            keys: self
                .scopes
                .iter()
                .enumerate()
                .map(|(index, (_, scope))| KeyMaterial::new(*scope, 1, [index as u8 + 1; 32]))
                .collect(),
        };
        let replica = EncryptedReplica::open(path, self.typed.app(), config)
            .await
            .unwrap();
        replica
            .install_tables(
                self.typed.schema.clone(),
                self.typed.domain,
                self.scopes
                    .iter()
                    .map(|(name, scope)| (name.clone(), scope.encryption))
                    .collect(),
            )
            .await
            .unwrap();
        (replica, credentials)
    }
}

async fn admission_acquisitions(tables: usize) -> (usize, usize) {
    let wide = Wide::new(tables);
    let dir = Scratch::new().await;
    let (dialer, acceptor) = (PrivateKey::new(), PrivateKey::new());
    let (dialing, dialer_chain) = wide.open(&dir.path().join("dialer.db"), &dialer).await;
    let (accepting, acceptor_chain) = wide.open(&dir.path().join("acceptor.db"), &acceptor).await;
    let measured = [dialing.lock_measurements(), accepting.lock_measurements()];
    for measurements in &measured {
        measurements.start();
    }
    let (near, far) = tokio::io::duplex(MAX_SECURE_FRAME * 2);
    let (dialed, accepted) = testing::links(
        near,
        far,
        (&dialing, dialer, dialer_chain),
        (&accepting, acceptor, acceptor_chain),
    )
    .await;
    let [dialer_count, acceptor_count] = measured.map(|measurements| {
        measurements
            .stop()
            .holders
            .values()
            .map(|holder| holder.wait_us.len())
            .sum::<usize>()
    });
    let (dialed, accepted) = (dialed.unwrap(), accepted.unwrap());
    assert_eq!(dialed.held.len(), tables, "every granted scope is linked");
    assert_eq!(accepted.held.len(), tables, "every granted scope is linked");
    (dialer_count, acceptor_count)
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(flavor = "current_thread")]
async fn link_admission_takes_the_replica_lock_independently_of_the_scope_count() {
    let few = admission_acquisitions(4).await;
    let many = admission_acquisitions(48).await;
    eprintln!(
        "replica lock acquisitions per admission (dialer, acceptor): 4 scopes {few:?}, 48 scopes {many:?}"
    );
    assert_eq!(
        few, many,
        "admitting a link batches its per-scope reads under the replica lock"
    );
}
