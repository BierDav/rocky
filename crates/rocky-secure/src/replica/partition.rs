use super::*;
use rocky_core::{PartitionName, PartitionSelection, PartitionTuple};

pub(super) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS secure_partitions(scope BLOB PRIMARY KEY,tuple BLOB NOT NULL,name BLOB NOT NULL) WITHOUT ROWID",
];

pub(crate) type PartitionOffer = (ResourceScope, PartitionTuple, PartitionName);

pub(super) const UNREGISTERED_PARTITION: &str = "the partition is not registered here";
const MAX_PARTITIONS: usize = 4096;
fn partitions_full() -> Error {
    Error::Quota {
        resource: "partitions",
        limit: MAX_PARTITIONS,
    }
}
pub(super) fn registered_scope(
    partitions: &BTreeMap<ResourceScope, PartitionTuple>,
    domain: rocky_core::Scope,
    table: Commitment,
    tuple: &PartitionTuple,
) -> Option<ResourceScope> {
    partitions
        .iter()
        .find(|(scope, known)| scope.domain == domain && scope.table == table && *known == tuple)
        .map(|(scope, _)| *scope)
}

pub fn created_name(naming: &[u8; 32], address: &Commitment) -> PartitionName {
    rocky_core::keyed_commitment(naming, "rocky.partition-name.v1", address)
}

impl<A: RowApplication> Inner<A> {
    pub(super) fn group_member(
        &self,
        member: ResourceScope,
        table: Commitment,
    ) -> Option<ResourceScope> {
        let name = self.partition_names.get(&member)?;
        self.partition_names
            .iter()
            .find(|(scope, known)| {
                scope.domain == member.domain && scope.table == table && *known == name
            })
            .map(|(scope, _)| *scope)
    }
    pub(super) fn resolve_chain_at(
        &self,
        chain: &CredentialChain,
        key: PublicKey,
        policy: &RevocationSet,
        time: u64,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        let (mut grants, selectors) = self
            .verified_chain(chain, policy, time)?
            .selectors(key, policy, time)
            .map_err(credential)?;
        for (scope, tuple) in &self.partitions {
            for selector in &selectors {
                if let Some(grant) = selector.resolve(*scope, tuple).map_err(credential)? {
                    grants.push(grant);
                }
            }
        }
        Ok(grants)
    }
    pub(super) fn resolve_chain_scopes_at(
        &self,
        chain: &CredentialChain,
        key: PublicKey,
        policy: &RevocationSet,
        time: u64,
        scopes: &[ResourceScope],
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        let (mut grants, selectors) = self
            .verified_chain(chain, policy, time)?
            .selectors(key, policy, time)
            .map_err(credential)?;
        grants.retain(|grant| scopes.contains(&grant.scope));
        for scope in scopes {
            if let Some(tuple) = self.partitions.get(scope) {
                for selector in &selectors {
                    if let Some(grant) = selector.resolve(*scope, tuple).map_err(credential)? {
                        grants.push(grant);
                    }
                }
            }
        }
        Ok(grants)
    }
    pub(super) fn resolve_chain(
        &self,
        chain: &CredentialChain,
        key: PublicKey,
        policy: &RevocationSet,
        time: u64,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        self.resolve_chain_at(chain, key, policy, time)
    }
    pub(super) fn authenticated_partition(
        &self,
        scope: ResourceScope,
    ) -> Result<Option<&PartitionTuple>, Error> {
        match self.partitions.get(&scope) {
            Some(tuple) => Ok(Some(tuple)),
            None if self.partitioned(scope) => Err(denied(UNREGISTERED_PARTITION)),
            None => Ok(None),
        }
    }
    pub(crate) fn partition_templates(&self) -> impl Iterator<Item = ResourceScope> + '_ {
        self.workspace.typed.iter().flat_map(|typed| {
            typed
                .declarations
                .iter()
                .filter(move |table| typed.partitioned(table))
                .map(|table| table.scope)
        })
    }

    pub(super) fn partitioned(&self, scope: ResourceScope) -> bool {
        self.workspace.typed.as_ref().is_some_and(|typed| {
            typed.rows.table(&scope.table).is_some_and(|table| {
                typed
                    .rows
                    .schema()
                    .table(&table.sql_name)
                    .is_some_and(|logical| !logical.partition_by.is_empty())
            })
        })
    }
    pub(super) fn check_tuple(
        &self,
        scope: ResourceScope,
        tuple: &PartitionTuple,
        name: &PartitionName,
    ) -> Result<(), Error> {
        if tuple
            .scope(scope.domain, scope.table, name)
            .map_err(|error| denied(&error.to_string()))?
            != scope
            || !self.tables.contains(&scope.table)
            || !self.domains.contains(&scope.domain.domain)
            || scope.domain.app != self.definition.app
        {
            return Err(denied("invalid partition address"));
        }
        if let Some(typed) = &self.workspace.typed {
            let table = typed
                .rows
                .table(&scope.table)
                .ok_or_else(|| denied("unknown partition table"))?;
            let logical = typed
                .rows
                .schema()
                .table(&table.sql_name)
                .ok_or_else(|| denied("unknown partition table"))?;
            let columns: BTreeSet<_> = logical
                .partition_by
                .iter()
                .filter_map(|name| logical.column(name))
                .map(|column| typed.rows.schema().field_id(logical, column))
                .collect();
            if columns.is_empty() || columns != tuple.values().keys().copied().collect() {
                return Err(denied("partition tuple differs from the schema"));
            }
            for name in &logical.partition_by {
                let column = logical
                    .column(name)
                    .ok_or_else(|| denied("unknown partition column"))?;
                let value = tuple
                    .values()
                    .get(&typed.rows.schema().field_id(logical, column))
                    .ok_or_else(|| denied("missing partition value"))?;
                let stored = rocky_core::PartitionValue::new(
                    rocky_core::KeyColumn {
                        affinity: column.affinity,
                        collation: column.collation,
                    },
                    value.value().map_err(|error| denied(&error.to_string()))?,
                )
                .map_err(|error| denied(&error.to_string()))?;
                if &stored != value {
                    return Err(denied("partition value is not canonical for the schema"));
                }
            }
        }
        Ok(())
    }
    fn check_retained_tuple(
        &self,
        scope: ResourceScope,
        tuple: &PartitionTuple,
        name: &PartitionName,
    ) -> Result<(), Error> {
        if self.tables.contains(&scope.table) {
            return self.check_tuple(scope, tuple, name);
        }
        if tuple
            .scope(scope.domain, scope.table, name)
            .map_err(|error| denied(&error.to_string()))?
            != scope
            || !self.domains.contains(&scope.domain.domain)
            || scope.domain.app != self.definition.app
        {
            return Err(denied("invalid retained partition address"));
        }
        Ok(())
    }
    pub(super) async fn load_partitions(&mut self) -> Result<(), Error> {
        for row in rows(&self.conn, "SELECT scope,tuple,name FROM secure_partitions").await? {
            let [
                SqlValue::Blob(scope),
                SqlValue::Blob(tuple),
                SqlValue::Blob(name),
            ] = row.as_slice()
            else {
                return Err(Error::Corrupt("partition address".into()));
            };
            let scope = decode(scope)?;
            let tuple = decode(tuple)?;
            let name: PartitionName = name
                .as_slice()
                .try_into()
                .map_err(|_| Error::Corrupt("partition name".into()))?;
            self.check_retained_tuple(scope, &tuple, &name)
                .map_err(|_| Error::Corrupt("partition address".into()))?;
            self.partitions.insert(scope, tuple);
            self.partition_names.insert(scope, name);
        }
        Ok(())
    }
    pub(super) fn partition_offer(&self, scope: ResourceScope) -> Option<PartitionOffer> {
        Some((
            scope,
            self.partitions.get(&scope)?.clone(),
            *self.partition_names.get(&scope)?,
        ))
    }
    async fn store_partitions(&self, accepted: &[PartitionOffer]) -> Result<(), Error> {
        for (scope, tuple, name) in accepted {
            self.conn
                .execute(
                    "INSERT INTO secure_partitions VALUES(?,?,?)",
                    [encode(scope)?, encode(tuple)?, name.to_vec()],
                )
                .await?;
        }
        Ok(())
    }
    fn remember_partitions(&mut self, accepted: Vec<PartitionOffer>) {
        for (scope, tuple, name) in accepted {
            self.partitions.insert(scope, tuple);
            self.partition_names.insert(scope, name);
        }
        self.bump_authority();
    }
}
impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn registered_partition(
        &self,
        domain: rocky_core::Scope,
        table: Commitment,
        tuple: &PartitionTuple,
    ) -> Result<Option<(ResourceScope, PartitionName)>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut found = None;
        for (scope, held) in &inner.partitions {
            if scope.domain == domain && scope.table == table && held == tuple {
                let name = inner
                    .partition_names
                    .get(scope)
                    .copied()
                    .ok_or_else(|| Error::Corrupt("registered partition name".into()))?;
                if found.is_some_and(|(_, previous)| previous != name) {
                    return Err(denied("conflicting registered partition names"));
                }
                found = Some((*scope, name));
            }
        }
        Ok(found)
    }
    pub async fn next_partition_identity(
        &self,
        name: &str,
        naming: &[u8; 32],
    ) -> Result<rocky_core::RowIdentity, Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let typed = inner
            .workspace
            .typed
            .as_ref()
            .ok_or_else(|| denied("no typed tables"))?;
        let table = typed.by_name(name).ok_or_else(|| denied("unknown table"))?;
        let logical = typed
            .rows
            .schema()
            .table(name)
            .filter(|table| table.partition_by == ["id"])
            .ok_or_else(|| denied("table must be partitioned by its own id"))?;
        let author = inner.signing_author().await?;
        let identity = rocky_core::RowIdentity::next(
            author.writer,
            inner.highest_identity(table.scope, author.writer).await?,
        )
        .map_err(|error| denied(&error.to_string()))?;
        let mut values = vec![SqlValue::Null; logical.columns.len()];
        let position = logical
            .columns
            .iter()
            .position(|column| column.sql_name.eq_ignore_ascii_case("id"))
            .ok_or_else(|| denied("missing id column"))?;
        values[position] = identity.sql();
        let tuple = typed
            .rows
            .partition(&table.table, &values)
            .map_err(|error| denied(&error))?
            .ok_or_else(|| denied("missing partition tuple"))?;
        let address = typed
            .rows
            .schema()
            .group_address(typed.domain, name, &[identity.sql()])
            .map_err(|error| denied(&error.to_string()))?;
        let naming = created_name(naming, &address.commitment);
        let scope = tuple
            .scope(typed.domain, table.table.id, &naming)
            .map_err(|error| denied(&error.to_string()))?;
        let grants = author
            .credentials
            .verified(
                inner.config.publisher,
                &inner.config.revocations,
                now()?,
                inner.whole_tables(),
            )
            .map_err(credential)?
            .partition_author(
                author.key.public_key(),
                scope,
                &tuple,
                &inner.config.revocations,
                now()?,
            )
            .map_err(credential)?;
        if !grants
            .iter()
            .any(|grant| grant.rights.contains(&Right::Insert))
        {
            return Err(denied("own-id partition requires an insert grant"));
        }
        if inner.graphs.contains_key(&scope.domain) {
            let frontier =
                Inner::<A>::encode_seal_anchor(&inner.seal_frontier(scope.domain, false).await?)?;
            let logical = typed.rows.schema();
            let group = logical
                .partition_groups()
                .map_err(|error| denied(&error.to_string()))?
                .into_iter()
                .find(|group| group.name == address.group)
                .ok_or_else(|| denied("unknown partition group"))?;
            let mut empty = BTreeSet::from([name]);
            loop {
                let before = empty.len();
                for table in &group.tables {
                    if table.foreign_keys.iter().any(|key| {
                        empty.contains(key.table.as_str())
                            && logical.table(&key.table).is_some_and(|parent| {
                                key.columns.iter().zip(&key.references).any(
                                    |(child, referenced)| {
                                        table.partition_by.first() == Some(child)
                                            && parent.partition_by.first() == Some(referenced)
                                    },
                                )
                            })
                    }) {
                        empty.insert(table.sql_name.as_str());
                    }
                }
                if before == empty.len() {
                    break;
                }
            }
            let scopes = group
                .tables
                .iter()
                .filter(|table| empty.contains(table.sql_name.as_str()))
                .map(|table| {
                    let tuple = PartitionTuple::new(
                        table
                            .partition_by
                            .iter()
                            .zip(&address.values)
                            .map(|(name, value)| {
                                let column = table
                                    .column(name)
                                    .ok_or_else(|| denied("unknown partition column"))?;
                                Ok((logical.field_id(table, column), value.clone()))
                            })
                            .collect::<Result<Vec<_>, Error>>()?,
                    )
                    .map_err(|error| denied(&error.to_string()))?;
                    tuple
                        .scope(typed.domain, logical.table_id(table), &naming)
                        .map_err(|error| denied(&error.to_string()))
                })
                .collect::<Result<Vec<_>, Error>>()?;
            transaction!(inner, |inner| {
                for scope in scopes.iter().copied() {
                    let first_preparation = inner.find_scope_id(scope).await?.is_none();
                    if first_preparation {
                        let id = inner.scope_id(scope).await?;
                        inner
                            .conn
                            .execute(
                                "INSERT INTO secure_seal_anchors VALUES(?,?)",
                                bindings(vec![
                                    SqlValue::Integer(id),
                                    SqlValue::Blob(frontier.clone()),
                                ]),
                            )
                            .await?;
                    }
                }
                inner
                    .require_domain_ready(scope.domain, scopes.iter().copied())
                    .await?;
                let mut blocked = Vec::new();
                for scope in &scopes {
                    blocked.extend(inner.scope_blockers(*scope).await?);
                }
                blockers::refuse(blocked)
            })?;
            inner = flush_guard(inner, &self.inner).await?;
            inner.publish_revision().await?;
        }
        Ok(identity)
    }
    pub async fn register_partition(
        &self,
        scope: ResourceScope,
        tuple: PartitionTuple,
        name: PartitionName,
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        inner.check_tuple(scope, &tuple, &name)?;
        if inner
            .partition_names
            .get(&scope)
            .is_some_and(|known| *known != name)
        {
            return Err(denied("the partition is registered under another name"));
        }
        inner
            .config
            .credentials
            .verified(
                inner.config.publisher,
                &inner.config.revocations,
                now()?,
                inner.whole_tables(),
            )
            .map_err(credential)?
            .partition(
                inner.config.node.public_key(),
                scope,
                &tuple,
                &inner.config.revocations,
                now()?,
            )
            .map_err(credential)?;
        if inner.partitions.get(&scope) == Some(&tuple) {
            return Ok(());
        }
        if inner.partitions.len() >= MAX_PARTITIONS {
            return Err(partitions_full());
        }
        let accepted = vec![(scope, tuple, name)];
        transaction!(inner, |inner| inner.store_partitions(&accepted).await)?;
        inner.remember_partitions(accepted);
        Ok(())
    }
    pub async fn table_complete(&self, table: Commitment) -> Result<bool, Error> {
        self.inner
            .lock(crate::replica::Class::Background)
            .await
            .table_complete(table)
            .await
    }
}
impl<A: RowApplication> Inner<A> {
    pub(super) async fn table_complete(&self, table: Commitment) -> Result<bool, Error> {
        let Some(typed) = &self.workspace.typed else {
            return Ok(false);
        };
        let readiness = self.readiness(typed.domain).await?;
        self.table_complete_in(typed, &readiness, table).await
    }
    async fn table_complete_in(
        &self,
        typed: &typed::Typed,
        readiness: &blockers::DomainReadiness,
        table: Commitment,
    ) -> Result<bool, Error> {
        let selectors = self.local_selectors(now()?)?;
        let Some(projected) = typed
            .tables
            .iter()
            .find(|projected| projected.table.id == table)
        else {
            return Ok(false);
        };
        let Some(logical) = typed.rows.schema().table(&projected.table.sql_name) else {
            return Ok(false);
        };
        let columns: BTreeSet<_> = logical
            .partition_by
            .iter()
            .filter_map(|name| logical.column(name))
            .map(|column| typed.rows.schema().field_id(logical, column))
            .collect();
        let covers = selectors.iter().any(|grant| {
            grant.domain == typed.domain
                && !columns.is_empty()
                && grant.selector.0.keys().copied().collect::<BTreeSet<_>>() == columns
                && grant.table == table
                && grant.rows == RowSelection::All
                && grant.rights.contains(&Right::Read)
                && grant
                    .selector
                    .0
                    .values()
                    .all(|selection| matches!(selection, PartitionSelection::Any))
        });
        if !covers || self.role().await?.role != ReplicaRole::Full {
            return Ok(false);
        }
        for scope in self.partitions.keys().filter(|scope| scope.table == table) {
            if !self.holds(*scope).await?
                || !self.can_read_key(*scope, &self.local_grants(now()?)?)
                || !self.config.keys.iter().any(|key| key.scope == *scope)
                || self.partition_waits(readiness, *scope).await?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
impl<A: RowApplication> Inner<A> {
    async fn partition_waits(
        &self,
        readiness: &blockers::DomainReadiness,
        scope: ResourceScope,
    ) -> Result<bool, Error> {
        Ok(self.pending_leaves_incomplete(scope).await?
            || self.restoring(scope).await?
            || !self.readable_in(readiness, scope).await?.is_empty())
    }
    pub(super) async fn partition_rules(
        &self,
        referenced: Option<&BTreeSet<String>>,
        status: &SessionStatus,
    ) -> Result<BTreeMap<String, rocky_storage::partition_sql::TablePartitions>, Error> {
        let Some(typed) = &self.workspace.typed else {
            return Ok(BTreeMap::new());
        };
        let mut rules = BTreeMap::new();
        let mut domain_readiness = None;
        for projected in &typed.tables {
            if referenced.is_some_and(|names| {
                !names.contains(&projected.table.sql_name.to_ascii_lowercase())
            }) {
                continue;
            }
            let logical = typed
                .rows
                .schema()
                .table(&projected.table.sql_name)
                .ok_or_else(|| denied("unknown table"))?;
            if logical.partition_by.is_empty() {
                continue;
            }
            let readiness = match &domain_readiness {
                Some(readiness) => Arc::clone(readiness),
                None => domain_readiness
                    .insert(self.readiness(typed.domain).await?)
                    .clone(),
            };
            let mut held = Vec::new();
            let mut waiting = Vec::new();
            let mut complete = self
                .table_complete_in(typed, &readiness, projected.table.id)
                .await?;
            for (scope, tuple) in self.partitions.iter().filter(|(scope, _)| {
                scope.table == projected.table.id && scope.domain == typed.domain
            }) {
                if !status.readable.contains(scope) || !self.holds(*scope).await? {
                    complete = false;
                    continue;
                }
                let values = partition_values(typed.rows.schema(), logical, tuple)?;
                if self.partition_waits(&readiness, *scope).await? {
                    complete = false;
                    waiting.push(values);
                } else {
                    held.push(values);
                }
            }
            rules.insert(
                logical.sql_name.to_ascii_lowercase(),
                rocky_storage::partition_sql::TablePartitions {
                    columns: partition_columns(logical)?,
                    complete,
                    held,
                    waiting,
                },
            );
        }
        Ok(rules)
    }
    pub(super) async fn partition_statement(
        &self,
        sql: &str,
        params: &[SqlValue],
        status: &SessionStatus,
    ) -> Result<rocky_storage::partition_sql::Checked, Error> {
        let unchanged = || rocky_storage::partition_sql::Checked {
            sql: sql.into(),
            params: params.to_vec(),
        };
        let Some(typed) = &self.workspace.typed else {
            return Ok(unchanged());
        };
        let schema = typed.rows.schema();
        if schema.views.is_empty()
            && schema
                .tables
                .iter()
                .all(|table| table.partition_by.is_empty())
        {
            return Ok(unchanged());
        }
        let refused = |error: rocky_storage::partition_sql::Refusal| Error::Sql(error.into());
        let prepared =
            rocky_storage::partition_sql::prepare(sql, &schema.views).map_err(refused)?;
        let rules = self
            .partition_rules(Some(prepared.tables()), status)
            .await?;
        if rules.is_empty() && schema.views.is_empty() {
            return Ok(unchanged());
        }
        match prepared.check(params, &rules) {
            Err(rocky_storage::partition_sql::Refusal::Unavailable {
                table,
                reason: crate::sql::Unavailable::Incomplete { .. },
            }) => Err(self.incomplete(typed, table).await),
            checked => checked.map_err(refused),
        }
    }
    pub(super) async fn incomplete(&self, typed: &typed::Typed, table: String) -> Error {
        let blockers = match self.table_blockers(typed, &table).await {
            Ok(blockers) => blockers,
            Err(error) => return error,
        };
        let reason = if blockers.is_empty() {
            crate::sql::Unavailable::NotHeld
        } else {
            crate::sql::Unavailable::Incomplete { blockers }
        };
        Error::Sql(crate::sql::SqlError::Unavailable { table, reason })
    }
    async fn table_blockers(
        &self,
        typed: &typed::Typed,
        table: &str,
    ) -> Result<Vec<rocky_core::Blocker>, Error> {
        let Some(projected) = typed.by_name(table) else {
            return Ok(Vec::new());
        };
        let scopes: Vec<ResourceScope> = std::iter::once(projected.scope)
            .chain(
                self.partitions
                    .keys()
                    .filter(|scope| {
                        scope.table == projected.table.id && scope.domain == typed.domain
                    })
                    .copied(),
            )
            .collect();
        let readiness = self.readiness(typed.domain).await?;
        self.incomplete_blockers(&readiness, &scopes).await
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn frontier_batches(
        &self,
        scopes: &[ResourceScope],
        limit: usize,
    ) -> Result<Vec<Vec<ResourceScope>>, Error> {
        if limit == 0 {
            return Err(denied("a frontier page must hold a scope"));
        }
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let groups = inner.frontier_groups(scopes)?;
        let mut batches = Vec::new();
        let mut batch = Vec::new();
        for group in groups.into_values() {
            if group.len() > limit {
                if !batch.is_empty() {
                    batches.push(std::mem::take(&mut batch));
                }
                batches.extend(group.chunks(limit).map(<[ResourceScope]>::to_vec));
                continue;
            }
            if batch.len() + group.len() > limit {
                batches.push(std::mem::take(&mut batch));
            }
            batch.extend(group);
        }
        if !batch.is_empty() {
            batches.push(batch);
        }
        Ok(batches)
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub async fn expand_repair_scopes(
        &self,
        requested: &[ResourceScope],
        eligible: &[ResourceScope],
    ) -> Result<Vec<ResourceScope>, Error> {
        let inner = self.inner.lock(Class::Background).await;
        Ok(inner
            .frontier_groups(eligible)?
            .into_values()
            .filter(|group| group.iter().any(|scope| requested.contains(scope)))
            .flatten()
            .collect())
    }
}
impl<A: RowApplication> Inner<A> {
    fn frontier_groups(
        &self,
        scopes: &[ResourceScope],
    ) -> Result<BTreeMap<(rocky_core::Scope, Commitment), Vec<ResourceScope>>, Error> {
        let mut groups = BTreeMap::<(rocky_core::Scope, Commitment), Vec<ResourceScope>>::new();
        for scope in scopes {
            let address = if let (Some(typed), Some(tuple)) =
                (&self.workspace.typed, self.partitions.get(scope))
            {
                let table = typed
                    .rows
                    .table(&scope.table)
                    .ok_or_else(|| denied("unknown partition table"))?;
                let schema = typed.rows.schema();
                let logical = schema
                    .table(&table.sql_name)
                    .ok_or_else(|| denied("unknown partition table"))?;
                let values = logical
                    .partition_by
                    .iter()
                    .map(|name| {
                        let column = logical
                            .column(name)
                            .ok_or_else(|| denied("unknown partition column"))?;
                        tuple
                            .values()
                            .get(&schema.field_id(logical, column))
                            .ok_or_else(|| denied("missing partition value"))?
                            .value()
                            .map_err(|error| denied(&error.to_string()))
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                schema
                    .group_address(scope.domain, &table.sql_name, &values)
                    .map_err(|error| denied(&error.to_string()))?
                    .commitment
            } else {
                rocky_core::commitment("rocky.frontier-single-scope", &encode(scope)?)
            };
            groups
                .entry((scope.domain, address))
                .or_default()
                .push(*scope);
        }
        Ok(groups)
    }
}

fn custody_only(grants: &[rocky_core::ResourceGrant]) -> bool {
    grants
        .iter()
        .any(|grant| grant.rights.contains(&Right::Custody))
        && !grants
            .iter()
            .any(|grant| grant.rights.contains(&Right::Read))
}

impl<A: RowApplication> Inner<A> {
    pub(super) fn partition_grants(
        &self,
        chain: &CredentialChain,
        key: PublicKey,
        scope: ResourceScope,
        tuple: &PartitionTuple,
    ) -> Result<Vec<rocky_core::ResourceGrant>, Error> {
        chain
            .verified(
                self.config.publisher,
                &self.config.revocations,
                now()?,
                self.whole_tables(),
            )
            .map_err(credential)?
            .partition(key, scope, tuple, &self.config.revocations, now()?)
            .map_err(credential)
    }
}

impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn custody_offers(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        scopes: &[ResourceScope],
    ) -> Result<Vec<PartitionOffer>, Error> {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let Ok((_, selectors)) = credentials
            .verified(
                inner.config.publisher,
                &inner.config.revocations,
                now()?,
                inner.whole_tables(),
            )
            .map_err(credential)?
            .selectors(peer, &inner.config.revocations, now()?)
        else {
            return Ok(Vec::new());
        };
        if !selectors
            .iter()
            .any(|selector| selector.rights.contains(&Right::Custody))
        {
            return Ok(Vec::new());
        }
        let mut offers = Vec::new();
        for scope in scopes {
            let Some(tuple) = inner.partitions.get(scope) else {
                continue;
            };
            let mut grants = Vec::new();
            for selector in &selectors {
                if let Ok(Some(grant)) = selector.resolve(*scope, tuple) {
                    grants.push(grant);
                }
            }
            if custody_only(&grants)
                && let Some(offer) = inner.partition_offer(*scope)
            {
                offers.push(offer);
            }
        }
        Ok(offers)
    }
    pub(crate) async fn accept_link_custody_offers(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        scopes: &[ResourceScope],
        offers: &[PartitionOffer],
    ) -> Result<(), Error> {
        let offered = {
            let inner = self.inner.lock(crate::replica::Class::Background).await;
            let own = inner.config.node.public_key();
            let mut offered = Vec::new();
            for (scope, tuple, name) in offers {
                inner.check_tuple(*scope, tuple, name)?;
                let held = inner.partition_grants(&inner.config.credentials, own, *scope, tuple)?;
                if inner.partitions.contains_key(scope) || custody_only(&held) {
                    offered.push((*scope, tuple.clone(), *name));
                }
            }
            offered
        };
        self.accept_custody_offers(peer, credentials, scopes, &offered)
            .await
    }
    pub(crate) async fn accept_custody_offers(
        &self,
        peer: PublicKey,
        credentials: &CredentialChain,
        scopes: &[ResourceScope],
        offers: &[PartitionOffer],
    ) -> Result<(), Error> {
        if offers.len() > scopes.len() {
            return Err(denied("partition offers outside the frontier batch"));
        }
        let mut inner = self.inner.lock(crate::replica::Class::Background).await;
        let mut accepted = Vec::new();
        for (scope, tuple, name) in offers {
            if !scopes.contains(scope) {
                return Err(denied("partition offers outside the frontier batch"));
            }
            inner.check_tuple(*scope, tuple, name)?;
            let sender = inner.partition_grants(credentials, peer, *scope, tuple)?;
            if !sender.iter().any(|grant| {
                grant.rows == RowSelection::All
                    && (grant.rights.contains(&Right::Read)
                        || grant.rights.contains(&Right::Custody))
            }) {
                return Err(denied(
                    "partition offer from a peer without read or custody",
                ));
            }
            if inner.partitions.contains_key(scope) {
                continue;
            }
            let own = inner.config.node.public_key();
            let held = inner.partition_grants(&inner.config.credentials, own, *scope, tuple)?;
            if !custody_only(&held) {
                return Err(denied(
                    "only a keyless custody node registers offered partitions",
                ));
            }
            accepted.push((*scope, tuple.clone(), *name));
        }
        if accepted.is_empty() {
            return Ok(());
        }
        if inner.partitions.len() + accepted.len() > MAX_PARTITIONS {
            return Err(partitions_full());
        }
        transaction!(inner, |inner| inner.store_partitions(&accepted).await)?;
        inner.remember_partitions(accepted);
        Ok(())
    }
}

pub(super) fn partition_values(
    schema: &rocky_core::LogicalSchema,
    logical: &rocky_core::LogicalTable,
    tuple: &rocky_core::PartitionTuple,
) -> Result<Vec<SqlValue>, Error> {
    logical
        .partition_by
        .iter()
        .map(|name| {
            let column = logical
                .column(name)
                .ok_or_else(|| denied("unknown partition column"))?;
            tuple
                .values()
                .get(&schema.field_id(logical, column))
                .ok_or_else(|| denied("missing partition column"))?
                .value()
                .map_err(|error| denied(&error.to_string()))
        })
        .collect()
}

pub(super) fn partition_columns(
    logical: &rocky_core::LogicalTable,
) -> Result<Vec<rocky_storage::partition_sql::PartitionColumn>, Error> {
    logical
        .partition_by
        .iter()
        .map(|name| {
            let column = logical
                .column(name)
                .ok_or_else(|| denied("unknown partition column"))?;
            Ok(rocky_storage::partition_sql::PartitionColumn {
                name: name.clone(),
                key: rocky_core::KeyColumn {
                    affinity: column.affinity,
                    collation: column.collation,
                },
            })
        })
        .collect()
}
