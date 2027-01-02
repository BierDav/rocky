use super::*;
use crate::replica::tips::{Dependency, TipRecord};
use std::collections::{BTreeMap, BTreeSet};

type Ids = BTreeSet<Commitment>;

#[derive(Default)]
pub(super) struct Difference {
    pub(super) wanted: Ids,
    pub(super) sending: Ids,
    pub(super) more: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::network) enum End {
    Page,
    Session,
    History,
}

struct Batch {
    statements: Vec<TipStatement>,
    end: End,
}

fn in_dependency_order<'a>(
    records: impl Iterator<Item = (&'a rocky_credentials::TipGraph, TipRecord<'a>)>,
    held: &[Commitment],
    sending: Option<&Ids>,
) -> Result<Vec<(Commitment, TipRecord<'a>)>, Error> {
    let count = sending.map_or(held.len(), Ids::len);
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut statements = BTreeMap::new();
    for (graph, record) in records {
        #[cfg(test)]
        crate::replica::tips::ORDER_VISITS.update(|count| count + 1);
        let id = record.id()?;
        if sending.map_or_else(|| held.binary_search(&id).is_ok(), |ids| ids.contains(&id)) {
            statements.insert(id, (graph, record));
        }
    }
    if statements.len() != count {
        return Err(Error::Conflict);
    }
    let unplaceable = || Error::Corrupt("tip history has missing or cyclic dependencies".into());
    let shared = |id: &Commitment| !statements.contains_key(id) && held.binary_search(id).is_ok();
    let mut waiting = BTreeMap::<Dependency, Vec<Commitment>>::new();
    let mut missing = BTreeMap::<Commitment, usize>::new();
    let mut ready = Vec::new();
    for (id, (graph, statement)) in &statements {
        let mut open = 0;
        for dependency in statement.dependencies(graph)? {
            let (already_shared, sent_along) = match dependency {
                Dependency::Statement(id) => (shared(&id), statements.contains_key(&id)),
                Dependency::Seal(_, tip) => {
                    let seals = graph.seals_of(tip).map_err(credential)?;
                    (
                        seals.iter().any(shared),
                        seals.iter().any(|id| statements.contains_key(id)),
                    )
                }
            };
            if already_shared {
                continue;
            }
            if !sent_along {
                return Err(unplaceable());
            }
            open += 1;
            waiting.entry(dependency).or_default().push(*id);
        }
        if open == 0 {
            ready.push(*id);
        } else {
            missing.insert(*id, open);
        }
    }
    let mut next = 0;
    while let Some(id) = ready.get(next).copied() {
        next += 1;
        let mut release = |dependency| {
            for child in waiting.remove(&dependency).into_iter().flatten() {
                if let Some(open) = missing.get_mut(&child) {
                    *open -= 1;
                    if *open == 0 {
                        ready.push(child);
                    }
                }
            }
        };
        release(Dependency::Statement(id));
        if let Some((_, TipRecord::Seal(seal))) = statements.get(&id) {
            release(Dependency::Seal(seal.statement.scope, seal.statement.tip));
        }
    }
    if ready.len() != statements.len() {
        return Err(unplaceable());
    }
    ready
        .into_iter()
        .map(|id| {
            statements
                .get(&id)
                .map(|(_, record)| (id, *record))
                .ok_or_else(unplaceable)
        })
        .collect()
}

impl NativeSession {
    pub(super) async fn exchange_history<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        initiator: bool,
        held: &[Commitment],
        difference: Option<Difference>,
    ) -> Result<(), Error> {
        let sending = difference.as_ref().map(|diff| &diff.sending);
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        let page = if let Some(ids) = sending.filter(|ids| ids.len() <= PAGE) {
            let ids: Vec<_> = ids.iter().copied().collect();
            Some(inner.listed_tip_page(&ids).await?)
        } else {
            None
        };
        let graphs = inner.graphs.clone();
        drop(inner);
        let selected = match page {
            Some(page) => Some(replica.genuine_statements(page).await?),
            None => None,
        };
        let mut ordered = if let Some(selected) = &selected {
            let records = selected.iter().filter_map(|statement| {
                let graph = graphs.get(&statement.scope())?;
                Some((graph.as_ref(), statement.record()))
            });
            in_dependency_order(records, held, sending)?
        } else {
            let records = graphs.values().flat_map(|graph| {
                TipRecord::all(graph).map(move |record| (graph.as_ref(), record))
            });
            in_dependency_order(records, held, sending)?
        };
        let mut difference = match difference {
            Some(difference) => difference,
            None => {
                let ids: Vec<_> = ordered.iter().map(|(id, _)| *id).collect();
                let difference = self.ordered_difference(initiator, held, &ids).await?;
                ordered.retain(|(id, _)| difference.sending.contains(id));
                difference
            }
        };
        if ordered.len() != difference.sending.len() {
            return Err(Error::Conflict);
        }
        let reserve = (self.remaining / 4).min(4 * MAX_SECURE_FRAME);
        let budget = self.remaining.saturating_sub(reserve);
        let allowance = if difference.wanted.is_empty() {
            budget
        } else {
            budget / 2
        };
        let batch = Batch::within(&ordered, allowance)?;
        drop(ordered);
        drop(selected);
        drop(graphs);
        let outgoing = batch.statements.len();
        let first_sent = batch.statements.first().map(TipStatement::id).transpose()?;
        let complete = batch.end == End::History && !difference.more;
        let (end, new_ids) = if initiator {
            replica
                .tip_graph_allowed(&self.presented, &self.credentials)
                .await?;
            self.send_history(batch).await?;
            self.receive_history(replica, held, &mut difference.wanted)
                .await?
        } else {
            let incoming = self
                .receive_history(replica, held, &mut difference.wanted)
                .await?;
            replica
                .tip_graph_allowed(&self.presented, &self.credentials)
                .await?;
            self.send_history(batch).await?;
            incoming
        };
        replica
            .tip_graph_allowed(&self.presented, &self.credentials)
            .await?;
        if complete && end == End::History {
            return Ok(());
        }
        let stored = replica.held_tip_count(&new_ids).await?;
        let TipMessage::Progress(remote) = self
            .swap_tips(initiator, TipMessage::Progress(stored))
            .await?
        else {
            return Err(denied("expected history progress"));
        };
        if remote > outgoing || (stored == 0 && remote == 0) {
            return Err(denied("no tip history progress"));
        }
        Err(Error::Application(Box::new(link::HistoryAdvanced {
            received: stored,
            first_sent,
        })))
    }
    async fn send_history(&mut self, batch: Batch) -> Result<(), Error> {
        let mut pages = batch.statements.into_iter();
        loop {
            let count = page_len(pages.as_slice(), PAGE)?;
            let statements = pages.by_ref().take(count).collect();
            let end = if pages.len() == 0 {
                batch.end
            } else {
                End::Page
            };
            self.send(TipMessage::History { statements, end }).await?;
            if end != End::Page {
                return self.flush().await;
            }
        }
    }

    async fn receive_history<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        held: &[Commitment],
        wanted: &mut Ids,
    ) -> Result<(End, Vec<Commitment>), Error> {
        const STATEMENTS_PER_COMMIT: usize = 2_000;
        const BYTES_PER_COMMIT: usize = 512 * 1024;
        let mut learned = Vec::new();
        let mut new_ids = Vec::new();
        let mut start = self.remaining;
        loop {
            let TipMessage::History { statements, end } = self.reply::<TipMessage>().await? else {
                return Err(denied("unexpected history page"));
            };
            if statements.len() > PAGE || (end == End::Page && statements.is_empty()) {
                return Err(denied("history outside window"));
            }
            for statement in statements {
                let id = statement.id()?;
                if !wanted.remove(&id) {
                    return Err(denied("history outside request"));
                }
                if held.binary_search(&id).is_err() {
                    new_ids.push(id);
                }
                learned.push(statement);
            }
            if end != End::Page && (end == End::History) != wanted.is_empty() {
                return Err(denied("incorrect history end"));
            }
            if end == End::Page
                && learned.len() + PAGE <= STATEMENTS_PER_COMMIT
                && start - self.remaining + MAX_SECURE_FRAME <= BYTES_PER_COMMIT
            {
                continue;
            }
            if !learned.is_empty() {
                replica
                    .receive_tips(&learned, Some((&self.presented, &self.credentials)))
                    .await?;
            }
            if end != End::Page {
                return Ok((end, new_ids));
            }
            learned.clear();
            start = self.remaining;
            rocky_platform::task::yield_now().await;
        }
    }
}

impl Batch {
    fn within(ordered: &[(Commitment, TipRecord<'_>)], mut budget: usize) -> Result<Self, Error> {
        let mut statements = Vec::new();
        for (_, record) in ordered {
            let statement = record.statement();
            const SIGNED_FRAME_OVERHEAD: usize = 512;
            let Some(left) = budget.checked_sub(encode(&statement)?.len() + SIGNED_FRAME_OVERHEAD)
            else {
                break;
            };
            budget = left;
            statements.push(statement);
        }
        let end = if statements.len() == ordered.len() {
            End::History
        } else {
            End::Session
        };
        Ok(Self { statements, end })
    }
}

pub(super) const INVENTORY_PAGE: usize = 4096;
const INVENTORY_BYTES_PER_ID: usize = 384;
impl NativeSession {
    fn inventory_limit(&self) -> usize {
        (self.remaining / INVENTORY_BYTES_PER_ID).min(INVENTORY_PAGE)
    }

    async fn shared_prefix(
        &mut self,
        initiator: bool,
        ids: &[Commitment],
        count: usize,
    ) -> Result<usize, Error> {
        let mut start = 0;
        let mut end = ids.len().min(count);
        let mut at = end;
        while start < end {
            let digest = ids_digest(&ids[start..at])?;
            let TipMessage::Digest(theirs) = self
                .swap_tips(initiator, TipMessage::Digest(digest))
                .await?
            else {
                return Err(denied("expected history prefix digest"));
            };
            if theirs == digest {
                start = at;
            } else {
                end = at - 1;
            }
            if end - start <= self.inventory_limit() / 2 {
                break;
            }
            at = start + (end - start).div_ceil(2);
        }
        Ok(start)
    }

    async fn ordered_difference(
        &mut self,
        initiator: bool,
        held: &[Commitment],
        ordered: &[Commitment],
    ) -> Result<Difference, Error> {
        let mut ids = ordered;
        let TipMessage::HistoryCount(mut count) = self
            .swap_tips(initiator, TipMessage::HistoryCount(ids.len()))
            .await?
        else {
            return Err(denied("expected ordered history summary"));
        };
        loop {
            let shared = self.shared_prefix(initiator, ids, count).await?;
            ids = &ids[shared..];
            count -= shared;
            if ids.is_empty() && count == 0 {
                return Ok(Difference::default());
            }
            let limit = self.inventory_limit();
            if limit == 0 {
                return Err(denied(BUDGET_EXHAUSTED));
            }
            let offered = &ids[..ids.len().min(limit)];
            let TipMessage::Identifiers(remote) = self
                .swap_tips(initiator, TipMessage::Identifiers(offered.to_vec()))
                .await?
            else {
                return Err(denied("expected ordered history identifiers"));
            };
            if remote.len() != limit.min(count)
                || remote.iter().collect::<BTreeSet<_>>().len() != remote.len()
            {
                return Err(denied("invalid ordered history identifiers"));
            }
            let wanted: Ids = remote
                .iter()
                .filter(|id| held.binary_search(id).is_err())
                .copied()
                .collect();
            let TipMessage::Fetch { ids: requested } = self
                .swap_tips(
                    initiator,
                    TipMessage::Fetch {
                        ids: wanted.iter().copied().collect(),
                    },
                )
                .await?
            else {
                return Err(denied("expected ordered history request"));
            };
            let positions: BTreeMap<_, _> =
                offered.iter().enumerate().map(|(i, id)| (*id, i)).collect();
            if requested.windows(2).any(|p| p[0] >= p[1])
                || requested.iter().any(|id| !positions.contains_key(id))
            {
                return Err(denied("history request outside offer"));
            }
            let more = offered.len() < ids.len() || remote.len() < count;
            if !wanted.is_empty() || !requested.is_empty() || !more {
                return Ok(Difference {
                    wanted,
                    sending: requested.into_iter().collect(),
                    more,
                });
            }
            let (ours, theirs) = remote
                .iter()
                .enumerate()
                .filter_map(|(j, id)| positions.get(id).map(|&i| (i, j, id)))
                .max_by_key(|&(i, j, id)| (i.min(j), id))
                .map_or((offered.len(), remote.len()), |(i, j, _)| (i + 1, j + 1));
            ids = &ids[ours..];
            count -= theirs;
        }
    }
}

#[cfg(test)]
mod tests;
