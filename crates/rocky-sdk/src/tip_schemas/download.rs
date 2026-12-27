use super::{Inventory, PageSource};
use crate::{
    Failure,
    enrollment::exchange,
    peer::{PeerReply, PeerRequest},
};
use data_encoding::HEXLOWER;
use futures_util::{StreamExt, stream};
use rocky_core::Commitment;
use rocky_credentials::{
    MAX_PEER_RPC_MESSAGE, StatementPage, TIP_INVENTORY_PAGE, TIP_STATEMENT_PAGE, TipGraph,
    TipInventoryPage, TipInventoryRequest, TipStatementsRequest, decode_bounded, encode,
};
use rocky_platform::fs;
use rocky_secure::TipStatement;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

const IN_FLIGHT: usize = 4;
type Statements = StatementPage<serde_bytes::ByteBuf>;

fn directory(path: &Path) -> PathBuf {
    path.with_file_name("identity.join.v1")
}

pub(crate) fn discard_download(path: &Path) -> Result<(), Failure> {
    let directory = directory(path);
    if fs::exists(&directory) {
        for entry in fs::read_dir(&directory)? {
            if let Some(stem) = entry.file_stem().and_then(|s| s.to_str())
                && stem
                    .split('-')
                    .next()
                    .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
                && matches!(
                    entry.extension().and_then(|s| s.to_str()),
                    Some("ids" | "statements" | "tmp")
                )
            {
                fs::remove_file(entry)?;
            }
        }
        fs::remove_dir_if_empty(directory)?;
    }
    Ok(())
}

fn read<T: serde::Serialize + serde::de::DeserializeOwned>(
    path: &Path,
) -> Result<Option<T>, Failure> {
    match fs::len(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(size) if size > MAX_PEER_RPC_MESSAGE as u64 => return Ok(None),
        Ok(_) => {}
    }
    Ok(decode_bounded(&fs::read(path)?, MAX_PEER_RPC_MESSAGE).ok())
}

impl Inventory {
    async fn fetch(
        self,
        source: &PageSource<'_>,
        directory: &Path,
    ) -> Result<Vec<Commitment>, Failure> {
        let count = usize::try_from(self.count)?;
        let mut ids = Vec::new();
        let name = HEXLOWER.encode(&self.digest);
        for offset in (0..count).step_by(TIP_INVENTORY_PAGE) {
            let path = directory.join(format!("{name}-{offset}.ids"));
            let expected = (count - offset).min(TIP_INVENTORY_PAGE);
            let cached: Option<TipInventoryPage> = read(&path)?;
            let page = match cached {
                Some(page) if page.items().len() == expected => page,
                _ => {
                    let request = TipInventoryRequest::sign(
                        source.database,
                        self.digest,
                        offset as u64,
                        source.node,
                    )?;
                    let reply = exchange(
                        source.transport,
                        source.addresses,
                        source.database,
                        &PeerRequest::TipInventory(Box::new(request)),
                    )
                    .await?;
                    let PeerReply::TipInventory(page) = reply else {
                        return Err("tip inventory reply kind".into());
                    };
                    if page.items().len() != expected {
                        return Err("incomplete tip inventory page".into());
                    }
                    fs::write_private(&path, &encode(&page)?)?;
                    page
                }
            };
            ids.extend(page.items().iter().map(|id| id.into_array()));
        }
        if ids.windows(2).any(|pair| pair[0] >= pair[1]) || Self::digest(&ids) != self.digest {
            for offset in (0..count).step_by(TIP_INVENTORY_PAGE) {
                fs::remove_file(directory.join(format!("{name}-{offset}.ids")))?;
            }
            return Err("tip inventory differs from the enrollment".into());
        }
        Ok(ids)
    }
}

fn decode_page(page: &Statements) -> Result<Vec<TipStatement>, Failure> {
    page.items()
        .iter()
        .map(|bytes| Ok(decode_bounded(bytes, MAX_PEER_RPC_MESSAGE)?))
        .collect()
}

fn restore(
    directory: &Path,
    wanted: &mut BTreeSet<Commitment>,
    graph: &mut TipGraph,
) -> Result<(), Failure> {
    for path in fs::read_dir(directory)? {
        if path
            .extension()
            .is_none_or(|extension| extension != "statements")
        {
            continue;
        }
        let Some(page) = read::<Statements>(&path)? else {
            continue;
        };
        let Ok(statements) = decode_page(&page) else {
            continue;
        };
        for statement in statements {
            if statement.scope() == graph.scope
                && let Ok(id) = statement.id()
                && wanted.remove(&id)
            {
                statement.append(graph);
            }
        }
    }
    Ok(())
}

async fn fetch_page(
    source: &PageSource<'_>,
    directory: &Path,
    ids: &[Commitment],
) -> Result<Vec<TipStatement>, Failure> {
    let request = TipStatementsRequest::sign(source.database, ids, source.node)?;
    let reply = exchange(
        source.transport,
        source.addresses,
        source.database,
        &PeerRequest::TipStatements(Box::new(request)),
    )
    .await?;
    let PeerReply::TipStatements(page) = reply else {
        return Err("tip statement reply kind".into());
    };
    let statements = decode_page(&page)?;
    let mut wanted: BTreeSet<_> = ids.iter().copied().collect();
    for statement in &statements {
        if !wanted.remove(&statement.id()?) {
            return Err("a tip statement page carries a statement it was not asked for".into());
        }
        if statement.scope() != source.database {
            return Err("a listed tip statement names another domain".into());
        }
    }
    if !wanted.is_empty() {
        return Err("the answering node withheld listed tip statements".into());
    }
    let name = HEXLOWER.encode(&Inventory::digest(ids));
    fs::write_private(
        directory.join(format!("{name}.statements")),
        &encode(&page)?,
    )?;
    Ok(statements)
}

pub(super) async fn resume(
    source: &PageSource<'_>,
    inventory: Inventory,
    graph: &mut TipGraph,
) -> Result<(), Failure> {
    let directory = directory(source.path);
    fs::create_private_dir_all(&directory)?;
    let ids = inventory.fetch(source, &directory).await?;
    let mut wanted = ids.into_iter().collect::<BTreeSet<_>>();
    restore(&directory, &mut wanted, graph)?;
    let missing: Vec<_> = wanted.into_iter().collect();
    let mut pages = stream::iter(missing.chunks(TIP_STATEMENT_PAGE))
        .map(|ids| fetch_page(source, &directory, ids))
        .buffered(IN_FLIGHT);
    while let Some(page) = pages.next().await {
        for statement in page? {
            statement.append(graph);
        }
    }
    Ok(())
}
