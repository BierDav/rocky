use super::*;
use crate::sql::{SqlError, SqlOptions};
use rocky_core::replay::{DropReason, IntentStatement, TransactionOutcome};
use rocky_core::{
    DomainId, LogicalSchema, PartitionSelection, PartitionSelector, PartitionTuple, PartitionValue,
    SchemaDefinition, Scope, SqlValue, TypedRows,
};
use rocky_credentials::{Authority, PartitionGrant};
use std::collections::BTreeMap;
use std::path::Path;

mod clock;
#[cfg(not(target_family = "wasm"))]
mod convergence;
mod cycles;
mod import_order;
mod late_bases;
mod late_keys;
mod late_scopes;
mod orphans;
mod records;
mod restrictions;
mod snapshots;
#[cfg(not(target_family = "wasm"))]
mod unheld_child;
mod waiting_writes;

fn definition() -> serde_json::Value {
    serde_json::json!({
        "format": 10,
        "application": "replayed-constraints",
        "tables": [
            {"name": "teams", "class": "replayed",
             "columns": [{"name": "name", "type": "text", "not_null": true},
                         {"name": "cap", "type": "integer", "not_null": true}],
             "checks": ["cap BETWEEN 1 AND 3"],
             "primary_key": ["id"]},
            {"name": "members", "class": "replayed",
             "columns": [{"name": "team", "type": "blob", "not_null": true},
                         {"name": "email", "type": "text", "not_null": true},
                         {"name": "role", "type": "text"}],
             "checks": ["role IS NULL OR role IN ('lead', 'member')"],
             "primary_key": ["id"],
             "indexes": [{"name": "members_email", "unique": true,
                          "columns": [{"name": "email", "descending": false}]}],
             "foreign_keys": [{"columns": ["team"], "table": "teams", "on_delete": "cascade"}]},
            {"name": "orders", "class": "replayed",
             "columns": [{"name": "total", "type": "integer", "not_null": true}],
             "primary_key": ["id"]},
            {"name": "lines", "class": "replayed",
             "columns": [{"name": "parent", "type": "blob", "not_null": true},
                         {"name": "amount", "type": "integer", "not_null": true}],
             "checks": ["amount > 0"],
             "primary_key": ["id"],
             "foreign_keys": [{"columns": ["parent"], "table": "orders",
                               "on_delete": "cascade", "deferred": true}]},
            {"name": "ranges", "class": "replayed",
             "columns": [{"name": "lo", "type": "integer", "not_null": true},
                         {"name": "hi", "type": "integer", "not_null": true},
                         {"name": "width", "type": "integer"}],
             "checks": ["lo <= hi", "width > 0"],
             "primary_key": ["id"]}
        ],
        "assertions": [
            {"name": "team_cap",
             "select_sql": "SELECT t.id FROM teams t JOIN members m ON m.team = t.id GROUP BY t.id HAVING COUNT(*) > MIN(t.cap)"},
            {"name": "order_total",
             "select_sql": "SELECT o.id FROM orders o WHERE o.total <> (SELECT COALESCE(SUM(l.amount), 0) FROM lines l WHERE l.parent = o.id)"}
        ]
    })
}

fn replayed(name: &str, columns: serde_json::Value, rest: serde_json::Value) -> serde_json::Value {
    let mut table = serde_json::json!({
        "name": name, "class": "replayed", "columns": columns, "primary_key": ["id"],
    });
    table
        .as_object_mut()
        .unwrap()
        .extend(rest.as_object().unwrap().clone());
    table
}

fn graph() -> Constrained {
    let tenant = serde_json::json!({"name": "tenant", "type": "integer", "not_null": true});
    let partitioned = |extra: serde_json::Value| {
        let mut rest = serde_json::json!({
            "primary_key": ["tenant", "id"], "partition_by": ["tenant"], "partition_group": "tenants",
        });
        rest.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        rest
    };
    let definition = serde_json::json!({
        "format": 10,
        "application": "replayed-graph",
        "tables": [
            replayed("teams", serde_json::json!([tenant, {"name": "name", "type": "text", "not_null": true}]), partitioned(serde_json::json!({}))),
            replayed(
                "people",
                serde_json::json!([tenant, {"name": "nickname", "type": "text", "not_null": true}]),
                partitioned(serde_json::json!({"indexes": [
                    {"name": "unique_nickname", "unique": true,
                     "columns": [{"name": "tenant", "descending": false}],
                     "expressions": ["lower(nickname)"]}
                ]})),
            ),
            replayed("notes", serde_json::json!([tenant, {"name": "message", "type": "text", "not_null": true}]), partitioned(serde_json::json!({}))),
            replayed(
                "memberships",
                serde_json::json!([
                    tenant,
                    {"name": "team", "type": "blob", "not_null": true},
                    {"name": "person", "type": "blob", "not_null": true},
                    {"name": "role", "type": "text", "not_null": true},
                    {"name": "active", "type": "integer", "not_null": true},
                    {"name": "seats", "type": "integer", "not_null": true}
                ]),
                partitioned(serde_json::json!({
                    "checks": [
                        "role IN ('owner', 'member')",
                        "active IN (0, 1)",
                        "seats BETWEEN 1 AND 10",
                        "CASE WHEN role = 'owner' THEN active = 1 AND seats <= 2 ELSE 1 END"
                    ],
                    "indexes": [{"name": "one_membership", "unique": true, "columns": [
                        {"name": "tenant", "descending": false},
                        {"name": "team", "descending": false},
                        {"name": "person", "descending": false}
                    ]}, {"name": "one_active_owner", "unique": true, "columns": [
                        {"name": "tenant", "descending": false},
                        {"name": "team", "descending": false}
                    ], "where": "role = 'owner' AND active = 1"}],
                    "foreign_keys": [
                        {"columns": ["tenant", "team"], "table": "teams", "on_delete": "cascade", "deferred": true},
                        {"columns": ["tenant", "person"], "table": "people", "on_delete": "cascade", "deferred": true}
                    ]
                })),
            ),
        ],
    });
    Constrained::build(definition, Some(1), |_| {})
}

struct Constrained {
    publisher: PrivateKey,
    schema: LogicalSchema,
    manifest: SignedManifest,
    domain: Scope,
    tenant: Option<i64>,
    extra_tenants: Vec<i64>,
}

impl Constrained {
    fn new() -> Self {
        Self::with(definition(), |_| {})
    }
    fn with(json: serde_json::Value, edit: impl FnOnce(&mut LogicalSchema)) -> Self {
        Self::build(json, None, edit)
    }
    fn build(
        mut json: serde_json::Value,
        tenant: Option<i64>,
        edit: impl FnOnce(&mut LogicalSchema),
    ) -> Self {
        let publisher = PrivateKey::new();
        json["publisher"] = publisher
            .public_key()
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .into();
        let mut schema = SchemaDefinition::parse(&serde_json::to_vec(&json).unwrap())
            .unwrap()
            .build()
            .unwrap();
        edit(&mut schema);
        schema.supported_on(rocky_core::Profile::Secure).unwrap();
        let manifest = schema.manifest(&[DomainId([1; 16])]);
        Self {
            manifest: SignedManifest::sign(&manifest, &publisher).unwrap(),
            domain: Scope {
                mesh: MeshId([1; 16]),
                app: schema.app_id(),
                domain: DomainId([1; 16]),
            },
            schema,
            publisher,
            tenant,
            extra_tenants: Vec::new(),
        }
    }
    fn app(&self) -> TypedRows {
        TypedRows::new(self.schema.clone(), vec![self.domain.domain]).unwrap()
    }
    fn names(&self) -> Vec<&str> {
        self.schema
            .tables
            .iter()
            .map(|table| table.sql_name.as_str())
            .collect()
    }
    fn tenant_of(&self, name: &str, tenant: i64) -> (Commitment, PartitionValue) {
        let table = self.schema.table(name).unwrap();
        (
            self.schema.field_id(table, table.column("tenant").unwrap()),
            PartitionValue::new(
                rocky_core::KeyColumn {
                    affinity: rocky_core::Affinity::Integer,
                    collation: rocky_core::Collation::Binary,
                },
                SqlValue::Integer(tenant),
            )
            .unwrap(),
        )
    }
    fn tuple(&self, name: &str, tenant: i64) -> PartitionTuple {
        PartitionTuple::new([self.tenant_of(name, tenant)]).unwrap()
    }
    fn partition_name(tenant: i64) -> rocky_core::PartitionName {
        [0x5a_u8.wrapping_add((tenant - 1) as u8); 32]
    }
    fn partition(&self, name: &str, tenant: i64) -> ResourceScope {
        let table = self.schema.table_id(self.schema.table(name).unwrap());
        self.tuple(name, tenant)
            .scope(self.domain, table, &Self::partition_name(tenant))
            .unwrap()
    }
    fn for_tenant(&self, tenant: i64) -> Self {
        Self {
            publisher: self.publisher.clone(),
            schema: self.schema.clone(),
            manifest: self.manifest.clone(),
            domain: self.domain,
            tenant: Some(tenant),
            extra_tenants: Vec::new(),
        }
    }
    fn with_extra_tenant(&self, tenant: i64) -> Self {
        let mut extra_tenants = self.extra_tenants.clone();
        extra_tenants.push(tenant);
        Self {
            publisher: self.publisher.clone(),
            schema: self.schema.clone(),
            manifest: self.manifest.clone(),
            domain: self.domain,
            tenant: self.tenant,
            extra_tenants,
        }
    }
    fn all_tenants(&self) -> Vec<i64> {
        self.tenant
            .into_iter()
            .chain(self.extra_tenants.iter().copied())
            .collect()
    }
    fn scope(&self, name: &str) -> ResourceScope {
        if let Some(tenant) = self.tenant {
            return self.partition(name, tenant);
        }
        ResourceScope {
            domain: self.domain,
            encryption: rocky_core::commitment("replayed-constraints.readers", name.as_bytes()),
            table: self.schema.table_id(self.schema.table(name).unwrap()),
        }
    }
    fn key(&self, scope: ResourceScope) -> [u8; 32] {
        for tenant in self.all_tenants() {
            if let Some(index) = self
                .names()
                .iter()
                .position(|name| self.partition(name, tenant) == scope)
            {
                return [40 + index as u8 + (tenant as u8) * 16; 32];
            }
        }
        let index = self
            .names()
            .iter()
            .position(|name| self.scope(name) == scope)
            .unwrap();
        [40 + index as u8; 32]
    }
    fn grants(&self) -> Vec<ResourceGrant> {
        self.names()
            .into_iter()
            .map(|name| {
                let table = self.schema.table(name).unwrap();
                let fields: Vec<_> = table
                    .columns
                    .iter()
                    .map(|column| self.schema.field_id(table, column))
                    .collect();
                grant(
                    self.scope(name),
                    &[
                        Right::Read,
                        Right::Insert,
                        Right::Update,
                        Right::Delete,
                        Right::Custody,
                    ],
                    &fields,
                )
            })
            .collect()
    }
    fn partition_grants(&self, tenants: &[i64]) -> Vec<PartitionGrant> {
        self.names()
            .into_iter()
            .map(|name| {
                let table = self.schema.table(name).unwrap();
                let (column, _) = self.tenant_of(name, tenants[0]);
                let values: BTreeSet<_> = tenants
                    .iter()
                    .map(|tenant| self.tenant_of(name, *tenant).1)
                    .collect();
                PartitionGrant {
                    domain: self.domain,
                    table: self.schema.table_id(table),
                    selector: PartitionSelector(
                        [(column, PartitionSelection::Only(values))].into(),
                    ),
                    rows: RowSelection::All,
                    rights: [
                        Right::Read,
                        Right::Insert,
                        Right::Update,
                        Right::Delete,
                        Right::Custody,
                    ]
                    .into_iter()
                    .collect(),
                    fields: table
                        .columns
                        .iter()
                        .map(|column| self.schema.field_id(table, column))
                        .collect(),
                }
            })
            .collect()
    }
    fn credentials(&self, node: &PrivateKey) -> CredentialChain {
        let user = crate::tests::identity_of(node);
        if self.tenant.is_some() {
            let tenants = self.all_tenants();
            let partitions = self.partition_grants(&tenants);
            let root = Authority::owner(&self.publisher)
                .issue_person(
                    user.public_key(),
                    rocky_credentials::Granted {
                        grants: vec![],
                        partitions,
                        ..Default::default()
                    },
                    rocky_credentials::Validity {
                        issued_at: now().unwrap(),
                        lifetime: std::time::Duration::from_secs(3600),
                        clock_skew: std::time::Duration::from_secs(5),
                    },
                )
                .unwrap();
            return CredentialChain(vec![root]).complete(&user, node).unwrap();
        }
        let capability = |subject, kind, delegations| Capability {
            subject,
            kind,
            grants: if kind == PrincipalKind::Node {
                Vec::new()
            } else {
                self.grants()
            },
            not_before: lifetime().0,
            expires: if kind == PrincipalKind::Node {
                rocky_credentials::NEVER
            } else {
                lifetime().1
            },
            delegations,
            extension: rocky_credentials::Extension::new(rocky_credentials::Extended {
                node: (kind == PrincipalKind::Node).then(|| rocky_credentials::PeerId::of(subject)),
                database: Some(rocky_credentials::DatabaseContext {
                    publisher: self.publisher.public_key(),
                    scope: self.domain,
                }),
                sequence: (kind == PrincipalKind::Node).then_some(0),
                ..Default::default()
            })
            .unwrap(),
        };
        CredentialChain(vec![
            SignedCapability::sign(
                capability(user.public_key(), PrincipalKind::User, 1),
                &self.publisher,
            )
            .unwrap(),
            SignedCapability::sign(
                crate::tests::proven(
                    capability(node.public_key(), PrincipalKind::Node, 0),
                    node,
                    &user,
                ),
                &user,
            )
            .unwrap(),
        ])
    }
    async fn open(&self, path: &Path) -> Device {
        self.open_holding(path, &self.enroll(), &self.names()).await
    }
    fn enroll(&self) -> Enrolled {
        let node = PrivateKey::new();
        let credentials = self.credentials(&node);
        Enrolled { node, credentials }
    }
    async fn open_holding(&self, path: &Path, enrolled: &Enrolled, keyed: &[&str]) -> Device {
        self.open_registering(path, enrolled, keyed, &self.names())
            .await
    }
    async fn open_registering(
        &self,
        path: &Path,
        enrolled: &Enrolled,
        keyed: &[&str],
        registered: &[&str],
    ) -> Device {
        let Enrolled { node, credentials } = enrolled.clone();
        let replica = EncryptedReplica::open(
            path,
            self.app(),
            SecureConfig {
                publisher: self.publisher.public_key(),
                manifest: self.manifest.clone(),
                revocations: RevocationSet::new(),
                node: node.clone(),
                credentials,
                keys: if self.tenant.is_some() {
                    Vec::new()
                } else {
                    keyed
                        .iter()
                        .map(|name| {
                            KeyMaterial::new(self.scope(name), 1, self.key(self.scope(name)))
                        })
                        .collect()
                },
            },
        )
        .await
        .unwrap();
        replica
            .install_tables(
                self.schema.clone(),
                self.domain,
                self.names()
                    .into_iter()
                    .map(|name| (name.to_string(), self.scope(name).encryption))
                    .collect(),
            )
            .await
            .unwrap();
        for tenant in self.all_tenants() {
            for name in registered.iter().copied() {
                let scope = self.partition(name, tenant);
                replica
                    .register_partition(
                        scope,
                        self.tuple(name, tenant),
                        Self::partition_name(tenant),
                    )
                    .await
                    .unwrap();
                if keyed.contains(&name) {
                    replica
                        .install_key(KeyMaterial::new(scope, 1, self.key(scope)))
                        .await
                        .unwrap();
                }
            }
        }
        Device {
            replica,
            node,
            seen: BTreeSet::new(),
        }
    }
    fn payload(&self, frame: &EncryptedFrame) -> crate::wire::RowPayload {
        let plaintext = crate::wire::Opened::open(
            &self.key(frame.scope().unwrap()),
            &frame.operation_ref().unwrap().header.extensions,
            frame.body_bytes(),
        )
        .unwrap()
        .payload;
        crate::wire::RowPayload::decode_test(&plaintext, frame, &self.app()).unwrap()
    }
    fn transaction(&self, frames: &[EncryptedFrame]) -> Commitment {
        self.payload(&frames[0]).membership().unwrap().transaction
    }
}

#[derive(Clone)]
struct Enrolled {
    node: PrivateKey,
    credentials: CredentialChain,
}

struct Device {
    replica: EncryptedReplica<TypedRows>,
    node: PrivateKey,
    seen: BTreeSet<p2panda_core::Hash>,
}

impl Device {
    async fn session(&self, c: &Constrained) -> crate::SecureSql<TypedRows> {
        self.session_over(c, &c.names()).await
    }
    async fn session_over(&self, c: &Constrained, tables: &[&str]) -> crate::SecureSql<TypedRows> {
        self.replica
            .session(tables.iter().map(|name| c.scope(name)).collect())
            .await
            .unwrap()
            .sql(SqlOptions::default())
            .await
            .unwrap()
    }
    async fn commit(&self, c: &Constrained, statements: &[&str]) -> Result<Vec<Id>, Error> {
        self.commit_over(c, &c.names(), statements).await
    }
    async fn commit_over(
        &self,
        c: &Constrained,
        tables: &[&str],
        statements: &[&str],
    ) -> Result<Vec<Id>, Error> {
        let session = self.session_over(c, tables).await;
        let next_id = async |table: &str| match c.tenant {
            Some(tenant) => {
                session
                    .next_id_partition(table, &[SqlValue::Integer(tenant)])
                    .await
            }
            None => session.next_id(table).await,
        };
        session.run("BEGIN", vec![]).await?;
        let (mut ids, mut reserved) = (Vec::new(), BTreeMap::new());
        for statement in statements {
            let mut sql = statement.to_string();
            while let Some(start) = sql.find("#next(") {
                let end = start + sql[start..].find(')').unwrap();
                let table = sql[start + 6..end].to_string();
                let id = Id(next_id(&table).await?);
                reserved.insert(table, id);
                sql.replace_range(start..=end, &id.to_string());
            }
            if sql.contains("#id") {
                let table = sql
                    .trim_start_matches("INSERT INTO ")
                    .split(['(', ' '])
                    .next()
                    .unwrap()
                    .to_string();
                let id = match reserved.remove(&table) {
                    Some(id) => id,
                    None => Id(next_id(&table).await?),
                };
                sql = sql.replace("#id", &id.to_string());
                ids.push(id);
            }
            if let Err(error) = session.run(&sql, vec![]).await {
                let _ = session.run("ROLLBACK", vec![]).await;
                return Err(error);
            }
        }
        session.run("COMMIT", vec![]).await?;
        Ok(ids)
    }
    async fn fresh(&mut self) -> Vec<EncryptedFrame> {
        let author = self
            .node
            .public_key()
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let frames = stored_frames(
            &self.replica,
            &format!(
                "SELECT header,body FROM secure_operations WHERE author=x'{author}' ORDER BY sequence"
            ),
        )
        .await;
        frames
            .into_iter()
            .filter(|frame| self.seen.insert(frame.operation_ref().unwrap().hash))
            .collect()
    }
    async fn receive(&self, frames: &[EncryptedFrame]) {
        for status in self.replica.receive_all(frames.to_vec()).await {
            assert_ne!(status.unwrap(), ReceiveStatus::Rejected);
        }
    }
    async fn rows(&self, c: &Constrained) -> BTreeMap<String, Vec<Vec<SqlValue>>> {
        let session = self.session(c).await;
        let filter = c
            .tenant
            .map_or(String::new(), |tenant| format!("WHERE tenant={tenant}"));
        let mut tables = BTreeMap::new();
        for name in c.names() {
            tables.insert(
                name.to_string(),
                session
                    .run(
                        &format!("SELECT * FROM {name} {filter} ORDER BY id"),
                        vec![],
                    )
                    .await
                    .unwrap()
                    .rows,
            );
        }
        tables
    }
    async fn state(&self, c: &Constrained, expected: &Canonical) -> Canonical {
        let mut outcomes = BTreeMap::new();
        for transaction in expected.outcomes.keys() {
            outcomes.insert(
                *transaction,
                self.replica
                    .transaction_outcome(*transaction)
                    .await
                    .unwrap()
                    .expect("every transaction replayed"),
            );
        }
        Canonical {
            rows: self.rows(c).await,
            outcomes,
        }
    }
}

#[derive(Debug, PartialEq)]
struct Canonical {
    rows: BTreeMap<String, Vec<Vec<SqlValue>>>,
    outcomes: BTreeMap<Commitment, TransactionOutcome>,
}

impl Canonical {
    fn dropped(&self) -> usize {
        self.outcomes
            .values()
            .filter(|outcome| !matches!(outcome, TransactionOutcome::Applied { .. }))
            .count()
    }
}

fn sql_value(value: &SqlValue) -> rusqlite::types::Value {
    use rusqlite::types::Value;
    match value {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(value) => Value::Integer(*value),
        SqlValue::Text(value) => Value::Text(value.clone()),
        SqlValue::Blob(value) => Value::Blob(value.clone()),
        SqlValue::Real(value) => Value::Real(value.get()),
    }
}

fn canonical(c: &Constrained, frames: &[EncryptedFrame]) -> Canonical {
    let mut members = Vec::new();
    for frame in frames {
        let payload = c.payload(frame);
        let Some(intent) = payload.intent() else {
            continue;
        };
        let membership = payload.membership().unwrap();
        let header = &frame.operation_ref().unwrap().header;
        members.push((
            (
                header.timestamp,
                header.extensions.author(&header.public_key).unwrap(),
                header.extensions.author_sequence,
            ),
            membership.transaction,
            membership.members.len(),
            intent.statements.clone(),
        ));
    }
    members.sort_by_key(|member| member.0);
    let mut order: Vec<Commitment> = Vec::new();
    for (_, transaction, ..) in &members {
        if !order.contains(transaction) {
            order.push(*transaction);
        }
    }
    let db = rusqlite::Connection::open_in_memory().unwrap();
    rocky_storage::exact::register(&db).unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    for table in &c.schema.tables {
        db.execute_batch(&table.create_sql).unwrap();
        for index in &table.indexes {
            db.execute_batch(&index.create_sql).unwrap();
        }
    }
    for trigger in reference_restrictions(&c.schema) {
        db.execute_batch(&trigger).unwrap();
    }
    db.execute_batch("BEGIN").unwrap();
    let mut outcomes = BTreeMap::new();
    for transaction in order {
        let held: Vec<&Vec<IntentStatement>> = members
            .iter()
            .filter(|member| member.1 == transaction)
            .map(|member| &member.3)
            .collect();
        let several = members
            .iter()
            .find(|member| member.1 == transaction)
            .unwrap()
            .2
            > 1;
        db.execute_batch("SAVEPOINT t").unwrap();
        if several {
            db.execute_batch("PRAGMA defer_foreign_keys=ON").unwrap();
        }
        let mut reason = DropReason::Constraint;
        let failed = held.iter().copied().flatten().any(|statement| {
            let params: Vec<_> = statement.params.iter().map(sql_value).collect();
            match db.execute(&statement.sql, rusqlite::params_from_iter(params)) {
                Ok(_) => false,
                Err(error) => {
                    if error.to_string().starts_with("restriction ") {
                        reason = DropReason::Restricted;
                    }
                    true
                }
            }
        }) || db
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query([])
            .unwrap()
            .next()
            .unwrap()
            .is_some()
            || c.schema.assertions.iter().any(|assertion| {
                db.prepare(assertion.select_sql())
                    .unwrap()
                    .query([])
                    .unwrap()
                    .next()
                    .unwrap()
                    .is_some()
            });
        if failed {
            db.execute_batch("ROLLBACK TO t").unwrap();
        }
        db.execute_batch("PRAGMA defer_foreign_keys=OFF; RELEASE t")
            .unwrap();
        outcomes.insert(
            transaction,
            if failed {
                TransactionOutcome::Dropped {
                    reason,
                    sealed: false,
                }
            } else {
                TransactionOutcome::Applied { sealed: false }
            },
        );
    }
    let mut rows = BTreeMap::new();
    for name in c.names() {
        let mut statement = db
            .prepare(&format!("SELECT * FROM {name} ORDER BY id"))
            .unwrap();
        let width = statement.column_count();
        rows.insert(
            name.to_string(),
            statement
                .query_map([], |row| {
                    (0..width)
                        .map(|index| {
                            Ok(match row.get::<_, rusqlite::types::Value>(index)? {
                                rusqlite::types::Value::Null => SqlValue::Null,
                                rusqlite::types::Value::Integer(value) => SqlValue::Integer(value),
                                rusqlite::types::Value::Text(value) => SqlValue::Text(value),
                                rusqlite::types::Value::Blob(value) => SqlValue::Blob(value),
                                rusqlite::types::Value::Real(value) => {
                                    SqlValue::real(value).unwrap()
                                }
                            })
                        })
                        .collect()
                })
                .unwrap()
                .map(Result::unwrap)
                .collect(),
        );
    }
    Canonical { rows, outcomes }
}

fn reference_restrictions(schema: &LogicalSchema) -> Vec<String> {
    let mut triggers = Vec::new();
    for restriction in &schema.restrictions {
        let table = schema.table(&restriction.table).unwrap();
        let when = restriction
            .bind_when(table, |column| format!("OLD.\"{}\"", column.sql_name))
            .unwrap();
        let raise = format!("SELECT RAISE(ABORT, 'restriction {}')", restriction.name);
        if restriction.refuse_update {
            let changed: Vec<String> = table
                .columns
                .iter()
                .filter(|column| column.class == rocky_core::ColumnClass::Replicated)
                .map(|column| format!("OLD.\"{0}\" IS NOT NEW.\"{0}\"", column.sql_name))
                .collect();
            triggers.push(format!(
                "CREATE TRIGGER \"{}_update\" BEFORE UPDATE ON \"{}\" WHEN ({when}) AND ({}) BEGIN {raise}; END",
                restriction.name,
                table.sql_name,
                changed.join(" OR ")
            ));
        }
        if restriction.refuse_delete {
            triggers.push(format!(
                "CREATE TRIGGER \"{}_delete\" BEFORE DELETE ON \"{}\" WHEN ({when}) BEGIN {raise}; END",
                restriction.name, table.sql_name
            ));
        }
    }
    triggers
}

fn restamped(frame: &EncryptedFrame, node: &PrivateKey, clock: u64) -> EncryptedFrame {
    let mut header = frame.operation_ref().unwrap().header.clone();
    header.timestamp = clock;
    header.sign(node);
    frame.with_header(header.to_bytes())
}

fn latest_first(frames: &[EncryptedFrame]) -> Vec<EncryptedFrame> {
    let mut frames = frames.to_vec();
    frames.sort_by_key(|frame| {
        let header = &frame.operation_ref().unwrap().header;
        std::cmp::Reverse((
            header.timestamp,
            header.extensions.author(&header.public_key),
            header.extensions.author_sequence,
        ))
    });
    frames
}

fn constraint_error(error: Error) -> String {
    match error {
        Error::Sql(SqlError::Statement { code, message }) if code & 0xff == 19 => message,
        other => panic!("not a constraint error: {other:?}"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Id(rocky_core::RowIdentity);
impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "X'{}'", self.0)
    }
}
impl From<Id> for SqlValue {
    fn from(id: Id) -> Self {
        id.0.sql()
    }
}
async fn devices(
    c: &Constrained,
    root: &Path,
    count: usize,
    setup: &[&str],
) -> (Vec<Device>, Vec<Id>, Vec<EncryptedFrame>) {
    let mut devices = Vec::new();
    for index in 0..count {
        devices.push(c.open(&root.join(format!("d{index}.db"))).await);
    }
    let ids = if setup.is_empty() {
        Vec::new()
    } else {
        devices[0].commit(c, setup).await.unwrap()
    };
    let frames = devices[0].fresh().await;
    for device in &devices[1..] {
        device.receive(&frames).await;
    }
    (devices, ids, frames)
}

async fn exchange(
    c: &Constrained,
    devices: &mut [Device],
    receiver: &Device,
    history: &mut Vec<EncryptedFrame>,
) -> Canonical {
    loop {
        let mut fresh = Vec::new();
        for device in devices.iter_mut() {
            device.receive(history).await;
            let commits_and_records_rewinds_publish = device.fresh().await;
            fresh.extend(commits_and_records_rewinds_publish);
        }
        if fresh.is_empty() {
            break;
        }
        history.extend(fresh);
    }
    receiver.receive(&latest_first(history)).await;
    let expected = canonical(c, history);
    for (index, device) in devices.iter().chain([receiver]).enumerate() {
        assert_eq!(device.state(c, &expected).await, expected, "device {index}");
    }
    expected
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn unique_and_check_violations_drop_the_later_transaction_everywhere() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let (mut devices, ids, mut history) = devices(
        &c,
        root.path(),
        3,
        &["INSERT INTO teams(name,cap,id) VALUES('red',2,#id)"],
    )
    .await;
    let receiver = devices.pop().unwrap();
    let red = ids[0];
    for device in &devices {
        device
            .commit(
                &c,
                &[&format!(
                    "INSERT INTO members(team,email,id) VALUES({red},'x@example',#id)"
                )],
            )
            .await
            .unwrap();
        device
            .commit(&c, &[&format!("UPDATE teams SET cap=cap+1 WHERE id={red}")])
            .await
            .unwrap();
    }
    let expected = exchange(&c, &mut devices, &receiver, &mut history).await;
    assert_eq!(
        expected.dropped(),
        2,
        "each author's insert and raise held locally, but not after the other's"
    );
    let mut violations = Vec::new();
    for (transaction, outcome) in &expected.outcomes {
        if !matches!(outcome, TransactionOutcome::Applied { .. }) {
            violations.push(
                receiver
                    .replica
                    .transaction_violation(*transaction)
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
    }
    violations.sort();
    assert!(
        violations[0].starts_with("CHECK constraint failed"),
        "{violations:?}"
    );
    assert!(
        violations[1].starts_with("UNIQUE constraint failed: members.email"),
        "{violations:?}"
    );
    assert!(
        constraint_error(
            devices[0]
                .commit(&c, &[&format!("UPDATE teams SET cap=9 WHERE id={red}")])
                .await
                .unwrap_err()
        )
        .starts_with("CHECK constraint failed"),
        "a local violation is the statement's error"
    );
    assert!(devices[0].fresh().await.is_empty());
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_rewound_parent_update_is_restored_in_place_without_running_its_delete_actions() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let (mut devices, ids, mut history) = devices(
        &c,
        root.path(),
        3,
        &["INSERT INTO teams(name,cap,id) VALUES('red',3,#id)"],
    )
    .await;
    let red = ids[0];
    devices[0]
        .commit(
            &c,
            &[&format!(
                "INSERT INTO members(team,email,id) VALUES({red},'m@example',#id)"
            )],
        )
        .await
        .unwrap();
    history.extend(devices[0].fresh().await);
    for device in &devices {
        device.receive(&history).await;
    }
    let receiver = devices.pop().unwrap();
    devices[0]
        .commit(&c, &["INSERT INTO teams(name,cap,id) VALUES('blue',1,#id)"])
        .await
        .unwrap();
    devices[1]
        .commit(&c, &[&format!("UPDATE teams SET cap=2 WHERE id={red}")])
        .await
        .unwrap();
    let expected = exchange(&c, &mut devices, &receiver, &mut history).await;
    assert_eq!(expected.dropped(), 0, "{expected:?}");
    assert_eq!(
        expected.rows["members"].len(),
        1,
        "undoing the later update of red, to replay the earlier insert of blue first, keeps red's member"
    );
}

const INSERT_RANGE_PASSING_ITS_CHECK_WITH_NULL: &str =
    "INSERT INTO ranges(lo,hi,width,id) VALUES(1,2,NULL,#id)";

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn checks_pass_null_and_hold_after_every_statement() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let (mut devices, ids, mut history) = devices(
        &c,
        root.path(),
        2,
        &[INSERT_RANGE_PASSING_ITS_CHECK_WITH_NULL],
    )
    .await;
    let receiver = devices.pop().unwrap();
    let range = ids[0];
    let error = devices[0]
        .commit(
            &c,
            &[
                &format!("UPDATE ranges SET lo=5 WHERE id={range}"),
                &format!("UPDATE ranges SET hi=6 WHERE id={range}"),
            ],
        )
        .await
        .unwrap_err();
    assert!(
        constraint_error(error).starts_with("CHECK constraint failed"),
        "an invalid intermediate row is refused although the final state would be valid"
    );
    devices[0]
        .commit(
            &c,
            &[&format!("UPDATE ranges SET lo=5, hi=6 WHERE id={range}")],
        )
        .await
        .unwrap();
    let expected = exchange(&c, &mut devices, &receiver, &mut history).await;
    assert_eq!(expected.dropped(), 0);
    assert_eq!(
        expected.rows["ranges"],
        vec![vec![
            SqlValue::Integer(5),
            SqlValue::Integer(6),
            SqlValue::Null,
            SqlValue::from(range),
        ]]
    );
}

const INSERT_LINE_BEFORE_ITS_ORDER_UNDER_A_DEFERRED_KEY: &str =
    "INSERT INTO lines(parent,amount,id) VALUES(#next(orders),5,#id)";

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn foreign_keys_drop_orphans_and_cascades_rewind_with_their_transaction() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let (mut devices, ids, mut history) = devices(
        &c,
        root.path(),
        3,
        &[
            "INSERT INTO teams(name,cap,id) VALUES('red',2,#id)",
            "INSERT INTO teams(name,cap,id) VALUES('blue',2,#id)",
            "INSERT INTO teams(name,cap,id) VALUES('green',2,#id)",
            INSERT_LINE_BEFORE_ITS_ORDER_UNDER_A_DEFERRED_KEY,
            "INSERT INTO orders(total,id) VALUES(5,#id)",
        ],
    )
    .await;
    let receiver = devices.pop().unwrap();
    let (red, blue, green, order) = (ids[0], ids[1], ids[2], ids[4]);
    devices[0]
        .commit(
            &c,
            &[
                &format!("INSERT INTO members(team,email,id) VALUES({blue},'b@example',#id)"),
                &format!("INSERT INTO members(team,email,id) VALUES({green},'g@example',#id)"),
            ],
        )
        .await
        .unwrap();
    history.extend(devices[0].fresh().await);
    devices[1].receive(&history).await;
    assert!(
        constraint_error(
            devices[0]
                .commit(
                    &c,
                    &["INSERT INTO members(team,email,id) VALUES(12345,'n@example',#id)"]
                )
                .await
                .unwrap_err()
        )
        .starts_with("FOREIGN KEY constraint failed"),
        "an immediate key refuses the statement"
    );
    assert_eq!(
        constraint_error(
            devices[0]
                .commit(
                    &c,
                    &["INSERT INTO lines(parent,amount,id) VALUES(X'01010101010101010101010101010101010101010101010101010101010101010101010101010101',1,#id)"]
                )
                .await
                .unwrap_err()
        ),
        "FOREIGN KEY constraint failed: lines",
        "a dangling deferred key refuses the commit"
    );
    devices[0]
        .commit(&c, &[&format!("DELETE FROM teams WHERE id={blue}")])
        .await
        .unwrap();
    devices[0]
        .commit(&c, &[&format!("DELETE FROM orders WHERE id={order}")])
        .await
        .unwrap();
    devices[1]
        .commit(
            &c,
            &[&format!(
                "INSERT INTO members(team,email,id) VALUES({blue},'late@example',#id)"
            )],
        )
        .await
        .unwrap();
    devices[1]
        .commit(
            &c,
            &[
                &format!("INSERT INTO lines(parent,amount,id) VALUES({order},2,#id)"),
                &format!("UPDATE orders SET total=total+2 WHERE id={order}"),
            ],
        )
        .await
        .unwrap();
    devices[1]
        .commit(&c, &[&format!("UPDATE teams SET cap=cap+1 WHERE id={red}")])
        .await
        .unwrap();
    devices[0]
        .commit(
            &c,
            &[
                &format!("DELETE FROM teams WHERE id={green}"),
                &format!("UPDATE teams SET cap=cap+1 WHERE id={red}"),
            ],
        )
        .await
        .unwrap();
    let expected = exchange(&c, &mut devices, &receiver, &mut history).await;
    let ids_of = |table: &str| -> Vec<SqlValue> {
        expected.rows[table]
            .iter()
            .map(|row| row[row.len() - 1].clone())
            .collect()
    };
    assert_eq!(
        ids_of("teams"),
        [red, green].map(SqlValue::from),
        "a cascade rolls back with its transaction: raising red beyond its cap drops the delete of green beside it"
    );
    assert_eq!(
        expected.rows["members"].len(),
        1,
        "a member added to deleted blue by an author who had not seen the delete drops"
    );
    assert!(
        expected.rows["lines"].is_empty() && expected.rows["orders"].is_empty(),
        "a line added to a deleted order drops, whatever order replicas see"
    );
    assert_eq!(expected.dropped(), 3, "{expected:?}");
    let error = devices[0]
        .commit(
            &c,
            &[
                &format!("INSERT INTO members(team,email,id) VALUES({red},'o@example',#id)"),
                &format!("DELETE FROM teams WHERE id={red}"),
            ],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Rejected(_)),
        "a transaction whose delete action reaches another of its members could replay in another order, so it is refused: {error:?}"
    );
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn a_child_replays_after_a_parent_stamped_ahead_of_its_wall_clock() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let (mut devices, ids, mut history) = devices(
        &c,
        root.path(),
        3,
        &["INSERT INTO teams(name,cap,id) VALUES('red',1,#id)"],
    )
    .await;
    let receiver = devices.pop().unwrap();
    let red = ids[0];
    crate::CLOCK_SKEW.with(|skew| skew.set(60));
    let ahead = devices[0]
        .commit(&c, &[&format!("UPDATE teams SET cap=2 WHERE id={red}")])
        .await;
    crate::CLOCK_SKEW.with(|skew| skew.set(0));
    ahead.unwrap();
    history.extend(devices[0].fresh().await);
    devices[1].receive(&history).await;
    devices[1]
        .commit(
            &c,
            &[&format!(
                "INSERT INTO members(team,email,id) VALUES({red},'m@example',#id)"
            )],
        )
        .await
        .unwrap();
    let clock = |frame: &EncryptedFrame| frame.operation_ref().unwrap().header.timestamp;
    let team = history.iter().map(clock).max().unwrap();
    let member = devices[1].fresh().await;
    assert!(team > crate::micros().unwrap(), "the team is stamped ahead");
    assert!(member.iter().all(|frame| clock(frame) > team));
    history.extend(member);
    let expected = exchange(&c, &mut devices, &receiver, &mut history).await;
    assert_eq!(expected.dropped(), 0, "{expected:?}");
    assert_eq!(expected.rows["members"].len(), 1);
    for device in devices.iter().chain([&receiver]) {
        device
            .replica
            .rebuild_projection(c.scope("members"))
            .await
            .unwrap();
        assert_eq!(device.state(&c, &expected).await, expected);
    }
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn assertions_refuse_local_commits_and_drop_replays_until_a_rewind_releases_them() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let (mut devices, ids, mut history) = devices(
        &c,
        root.path(),
        3,
        &[
            "INSERT INTO teams(name,cap,id) VALUES('red',1,#id)",
            "INSERT INTO lines(parent,amount,id) VALUES(#next(orders),10,#id)",
            "INSERT INTO orders(total,id) VALUES(10,#id)",
        ],
    )
    .await;
    let receiver = devices.pop().unwrap();
    let (red, line, order) = (ids[0], ids[1], ids[2]);
    for statements in [
        vec![format!(
            "INSERT INTO lines(parent,amount,id) VALUES({order},1,#id)"
        )],
        vec![format!("UPDATE lines SET amount=9 WHERE id={line}")],
        vec![format!("DELETE FROM lines WHERE id={line}")],
    ] {
        let statements: Vec<&str> = statements.iter().map(String::as_str).collect();
        assert_eq!(
            constraint_error(devices[0].commit(&c, &statements).await.unwrap_err()),
            "assertion order_total failed",
            "an insert, an update and a delete can each break the header total: {statements:?}"
        );
    }
    assert!(devices[0].fresh().await.is_empty());
    devices[0]
        .commit(
            &c,
            &[
                &format!("UPDATE lines SET amount=9 WHERE id={line}"),
                &format!("UPDATE orders SET total=9 WHERE id={order}"),
            ],
        )
        .await
        .unwrap();
    devices[0]
        .commit(
            &c,
            &[&format!(
                "INSERT INTO members(team,email,id) VALUES({red},'one@example',#id)"
            )],
        )
        .await
        .unwrap();
    let added = devices[0].fresh().await;
    devices[0]
        .commit(&c, &["DELETE FROM members WHERE email='one@example'"])
        .await
        .unwrap();
    let removed = devices[0].fresh().await;
    devices[1]
        .commit(
            &c,
            &[&format!(
                "INSERT INTO members(team,email,id) VALUES({red},'two@example',#id)"
            )],
        )
        .await
        .unwrap();
    let second = devices[1].fresh().await;
    let stamp = |frames: &[EncryptedFrame]| frames[0].operation_ref().unwrap().header.timestamp;
    assert!(stamp(&added) < stamp(&removed) && stamp(&removed) < stamp(&second));
    let late = c.transaction(&second);
    receiver.receive(&added).await;
    receiver.receive(&second).await;
    assert_eq!(
        receiver.replica.transaction_outcome(late).await.unwrap(),
        Some(TransactionOutcome::Dropped {
            reason: DropReason::Constraint,
            sealed: false,
        }),
        "received in arrival order, the second author's member waits on the cap"
    );
    assert_eq!(
        receiver
            .replica
            .transaction_violation(late)
            .await
            .unwrap()
            .as_deref(),
        Some("assertion team_cap failed")
    );
    let before = crate::sqlite::statements();
    receiver.receive(&removed).await;
    let rewind = crate::sqlite::statements() - before;
    assert_eq!(
        receiver.replica.transaction_outcome(late).await.unwrap(),
        Some(TransactionOutcome::Applied { sealed: false }),
        "the removal ordered before it arrives and the rewind places the member after"
    );
    assert_eq!(
        receiver.replica.transaction_violation(late).await.unwrap(),
        None
    );
    println!("P5 assertion rewind_receive_statements={rewind}");
    history.extend(added);
    history.extend(removed);
    history.extend(second);
    let expected = exchange(&c, &mut devices, &receiver, &mut history).await;
    assert_eq!(expected.dropped(), 0);
    assert_eq!(expected.rows["members"].len(), 1);
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn statements_per_assertion_are_recorded() {
    let c = Constrained::new();
    let root = rocky_platform::fs::Scratch::new().await;
    let (mut devices, ids, _) = devices(
        &c,
        root.path(),
        2,
        &[
            "INSERT INTO teams(name,cap,id) VALUES('red',3,#id)",
            "INSERT INTO orders(total,id) VALUES(0,#id)",
        ],
    )
    .await;
    let (red, order) = (ids[0], ids[1]);
    let mut counts = Vec::new();
    for (label, statements) in [
        (
            "no_assertion_or_deferred_key",
            vec!["INSERT INTO ranges(lo,hi,width,id) VALUES(1,2,3,#id)".to_string()],
        ),
        (
            "team_cap_assertion",
            vec![format!(
                "INSERT INTO members(team,email,id) VALUES({red},'s@example',#id)"
            )],
        ),
        (
            "deferred_key_and_order_total_assertion",
            vec![
                format!("INSERT INTO lines(parent,amount,id) VALUES({order},4,#id)"),
                format!("UPDATE orders SET total=4 WHERE id={order}"),
            ],
        ),
    ] {
        let statements: Vec<&str> = statements.iter().map(String::as_str).collect();
        devices[0].commit(&c, &statements).await.unwrap();
        let frames = devices[0].fresh().await;
        let before = crate::sqlite::statements();
        devices[1].receive(&frames).await;
        counts.push((label, crate::sqlite::statements() - before));
    }
    println!("P5 receive_statements {counts:?}");
    let inner = devices[1]
        .replica
        .inner
        .lock(crate::replica::Class::Background)
        .await;
    let sizes = crate::storage::rows(
        &inner.conn,
        "SELECT (SELECT COUNT(*) FROM secure_rows), MAX(length(undo)) FROM secure_replayed",
    )
    .await
    .unwrap();
    println!("P5 replayed_row_records/max_undo_bytes {sizes:?}");
    assert_eq!(
        sizes[0][0],
        SqlValue::Integer(0),
        "replayed rows keep no record: an unsealed member's undo is all they store beside the table"
    );
}
