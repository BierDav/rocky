use crate::{Failure, domain::Domain, enrollment::Settings, schema::Schema};
use rocky_core::{Commitment, TipId};
use serde::{Deserialize, Serialize};

const FORMAT: u32 = 2;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub format: u32,
    pub generation: u32,
    pub engine: rocky_core::EngineIdentity,
    pub schema: Schema,
}
impl<'de> Deserialize<'de> for Record {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            format: u32,
            generation: u32,
            engine: rocky_core::EngineIdentity,
            schema: serde_json::Value,
        }
        let raw = Raw::deserialize(deserializer)?;
        use serde::de::Error;
        if raw.format != FORMAT || raw.generation == 0 {
            return Err(D::Error::custom("unsupported tip schema record"));
        }
        if raw.schema.get("migrations").is_some() {
            return Err(D::Error::custom(
                "a tip schema record cannot contain migrations",
            ));
        }
        let schema = Schema::parse(&raw.schema.to_string()).map_err(D::Error::custom)?;
        Ok(Self {
            format: raw.format,
            generation: raw.generation,
            engine: raw.engine,
            schema,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub tip: TipId,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub manifest: Commitment,
}
impl Record {
    pub fn new(schema: &Schema, generation: u32, engine: rocky_core::EngineIdentity) -> Self {
        let mut schema = schema.clone();
        schema.migrations.clear();
        Self {
            format: FORMAT,
            generation,
            engine,
            schema,
        }
    }
    pub fn bytes(&self) -> Result<Vec<u8>, Failure> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > rocky_core::MAX_DEFINITION_BYTES {
            return Err("tip schema quota".into());
        }
        Ok(bytes)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self, Failure> {
        if bytes.len() > rocky_core::MAX_DEFINITION_BYTES {
            return Err("tip schema quota".into());
        }
        let value: serde_json::Value = serde_json::from_slice(bytes)?;
        if value["format"].as_u64() != Some(u64::from(FORMAT)) {
            return Err("unsupported tip schema record format".into());
        }
        if value["schema"].get("migrations").is_some() {
            return Err("a tip schema record cannot contain migrations".into());
        }
        let record: Self = serde_json::from_value(value)?;
        Schema::parse(&serde_json::to_string(&record.schema)?)?;
        if record.generation == 0 {
            return Err("invalid tip schema generation".into());
        }
        Ok(record)
    }
    pub fn domain(
        &self,
        settings: &Settings,
        expected: Commitment,
    ) -> Result<std::sync::Arc<Domain>, Failure> {
        if self.schema.application != settings.schema.application {
            return Err("tip schema is another application".into());
        }
        let domain = Domain::at(
            &self.schema,
            *settings.publisher.as_bytes(),
            settings.mesh,
            settings.domain,
            self.generation,
            self.engine,
        )?;
        if domain.manifest().hash() != expected {
            return Err("tip schema commitment mismatch".into());
        }
        Ok(domain)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bootstrap {
    pub graph: rocky_credentials::TipGraph,
    pub followed: Option<String>,
}
const ENROLLMENT_ENVELOPE_BYTES: usize = 64 * 1024;

#[cfg(test)]
pub(crate) static ENROLLMENT_LIMITS: std::sync::Mutex<
    std::collections::BTreeMap<rocky_core::Scope, usize>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(test)]
pub(crate) fn enrollment_limit(scope: rocky_core::Scope) -> usize {
    ENROLLMENT_LIMITS
        .lock()
        .unwrap()
        .get(&scope)
        .copied()
        .unwrap_or(rocky_credentials::MAX_PEER_RPC_MESSAGE)
}

pub(crate) type ListedStatements = Option<Vec<Commitment>>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inventory {
    count: u64,
    #[serde(with = "rocky_core::byte_arrays::one")]
    digest: Commitment,
}

impl Inventory {
    pub(crate) fn digest(ids: &[Commitment]) -> Commitment {
        rocky_core::commitment("rocky.enrollment-tip-ids.v1", ids.as_flattened())
    }

    async fn fetch(self, source: &PageSource<'_>) -> Result<Vec<Commitment>, Failure> {
        let mut ids = Vec::new();
        let count = usize::try_from(self.count)?;
        while ids.len() < count {
            let request = rocky_credentials::TipInventoryRequest::sign(
                source.database,
                self.digest,
                ids.len() as u64,
                source.node,
            )?;
            let reply = crate::enrollment::exchange(
                source.transport,
                source.addresses,
                source.database,
                &crate::peer::PeerRequest::TipInventory(Box::new(request)),
            )
            .await?;
            let crate::peer::PeerReply::TipInventory(page) = reply else {
                return Err("tip inventory reply kind".into());
            };
            let expected = (count - ids.len()).min(rocky_credentials::TIP_INVENTORY_PAGE);
            if page.items().len() != expected {
                return Err("incomplete tip inventory page".into());
            }
            for item in page.items() {
                let id = item.into_array();
                if ids.last().is_some_and(|last| *last >= id) {
                    return Err("unordered tip inventory".into());
                }
                ids.push(id);
            }
        }
        if Self::digest(&ids) != self.digest {
            return Err("tip inventory differs from the enrollment".into());
        }
        Ok(ids)
    }
}

pub(crate) fn enrollment_bytes<T: Serialize>(
    enrollment: &mut T,
    carried: impl Fn(&mut T) -> (&mut Bootstrap, &mut Option<Inventory>),
) -> Result<(Vec<u8>, ListedStatements), Failure> {
    let graph = &carried(enrollment).0.graph;
    let count = graph.seals().len()
        + graph.openings().len()
        + graph.moves().len()
        + graph.checkpoints().len();
    #[cfg(test)]
    let limit = enrollment_limit(graph.scope);
    #[cfg(not(test))]
    let limit = rocky_credentials::MAX_PEER_RPC_MESSAGE;
    if count <= rocky_credentials::TIP_STATEMENT_PAGE {
        let bytes = serde_json::to_vec(enrollment)?;
        if bytes.len() + ENROLLMENT_ENVELOPE_BYTES <= limit {
            return Ok((bytes, None));
        }
    }
    let (bootstrap, listed) = carried(enrollment);
    let mut ids = statement_ids(&bootstrap.graph)?;
    ids.sort_unstable();
    bootstrap.graph =
        rocky_credentials::TipGraph::new(bootstrap.graph.scope, bootstrap.graph.genesis_schema);
    *listed = Some(Inventory {
        count: ids.len() as u64,
        digest: Inventory::digest(&ids),
    });
    Ok((serde_json::to_vec(enrollment)?, Some(ids)))
}

pub(crate) fn statement_ids(
    graph: &rocky_credentials::TipGraph,
) -> Result<Vec<Commitment>, Failure> {
    let mut ids = Vec::new();
    for seal in graph.seals() {
        ids.push(seal.id()?);
    }
    for opening in graph.openings() {
        ids.push(opening.id()?);
    }
    for movement in graph.moves() {
        ids.push(movement.id()?);
    }
    for checkpoint in graph.checkpoints() {
        ids.push(checkpoint.id()?);
    }
    Ok(ids)
}

fn statement_free(graph: &rocky_credentials::TipGraph) -> bool {
    graph.seals().is_empty()
        && graph.openings().is_empty()
        && graph.moves().is_empty()
        && graph.checkpoints().is_empty()
}

pub(crate) struct PageSource<'a> {
    pub transport: &'a dyn crate::transport::Transport,
    pub addresses: &'a [String],
    pub database: rocky_core::Scope,
    pub node: &'a rocky_credentials::PrivateKey,
}

impl Bootstrap {
    pub(crate) async fn fetched(
        mut self,
        listed: Option<Inventory>,
        source: &PageSource<'_>,
    ) -> Result<Self, Failure> {
        let Some(listed) = listed else {
            return Ok(self);
        };
        if !statement_free(&self.graph) {
            return Err("a bootstrap that lists its tip statements carries none inline".into());
        }
        let listed = listed.fetch(source).await?;
        for ids in listed.chunks(rocky_credentials::TIP_STATEMENT_PAGE) {
            let request =
                rocky_credentials::TipStatementsRequest::sign(source.database, ids, source.node)?;
            let reply = crate::enrollment::exchange(
                source.transport,
                source.addresses,
                source.database,
                &crate::peer::PeerRequest::TipStatements(Box::new(request)),
            )
            .await?;
            let crate::peer::PeerReply::TipStatements(page) = reply else {
                return Err("tip statement reply kind".into());
            };
            let mut wanted: std::collections::BTreeSet<Commitment> = ids.iter().copied().collect();
            for bytes in page.items() {
                let statement: rocky_secure::TipStatement = rocky_credentials::decode_bounded(
                    bytes,
                    rocky_credentials::MAX_PEER_RPC_MESSAGE,
                )?;
                if !wanted.remove(&statement.id()?) {
                    return Err(
                        "a tip statement page carries a statement it was not asked for".into(),
                    );
                }
                if statement.scope() != self.graph.scope {
                    return Err("a listed tip statement names another domain".into());
                }
                statement.append(&mut self.graph);
            }
            if !wanted.is_empty() {
                return Err("the answering node withheld listed tip statements".into());
            }
        }
        Ok(self)
    }
    pub fn verify(&self, settings: &Settings) -> Result<(), Failure> {
        let genesis = settings.manifest()?;
        let root = genesis.verify_historic(settings.publisher)?;
        if !genesis.endorsement().chain.0.is_empty()
            || self.graph.genesis_schema != root.hash()
            || self.graph.scope != settings.domain()?.scope
        {
            return Err("enrollment graph differs from the domain root".into());
        }
        for position in self.graph.seal_verification_order()? {
            let seal = self
                .graph
                .seals()
                .get(position)
                .ok_or("invalid enrollment seal order")?;
            seal.verify_historic(settings.publisher, &self.graph)?;
        }
        for opening in self.graph.openings() {
            opening.verify_historic(settings.publisher, &self.graph)?;
        }
        for movement in self.graph.moves() {
            movement.verify_historic(settings.publisher, &self.graph)?;
        }
        for checkpoint in self.graph.checkpoints() {
            checkpoint.verify_historic(settings.publisher, &self.graph)?;
        }
        let mut graph = self.graph.clone();
        graph.exclude_revoked(&settings.revocations)?;
        let tip = match &self.followed {
            Some(name) => graph
                .bookmark(name)?
                .ok_or("enrollment bookmark does not resolve")?,
            None => graph.genesis(),
        };
        if graph.schema(tip)? != settings.domain()?.manifest().hash() {
            return Err("enrollment record differs from its followed tip".into());
        }
        Ok(())
    }
}
impl Settings {
    pub(crate) fn verify_schema(&self) -> Result<(), Failure> {
        let root = self.manifest()?.verify_historic(self.publisher)?;
        let domain = self.domain()?;
        if root.app != domain.manifest().app || self.generation == 0 {
            return Err("invalid installed schema context".into());
        }
        if let Some(bootstrap) = &self.bootstrap {
            bootstrap.verify(self)?;
        }
        Ok(())
    }
    pub(crate) fn schema_bootstrap(&self) -> Result<Bootstrap, Failure> {
        match &self.bootstrap {
            Some(bootstrap) => Ok(bootstrap.clone()),
            None if self.manifest()?.verify_historic(self.publisher)?.hash()
                == self.domain()?.manifest().hash() =>
            {
                Ok(Bootstrap {
                    graph: rocky_credentials::TipGraph::new(
                        self.domain()?.scope,
                        self.domain()?.manifest().hash(),
                    ),
                    followed: None,
                })
            }
            None => Err("enrollment needs the current tip graph".into()),
        }
    }
}
