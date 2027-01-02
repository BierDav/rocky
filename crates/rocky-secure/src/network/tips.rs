use super::*;
use crate::TipStatement;

const PAGE: usize = 32;
mod diff;
mod history;
pub(super) use crate::replica::tips::GraphSnapshot;
use crate::replica::tips::ids_digest;
use diff::range_ids;

#[derive(Serialize, Deserialize)]
pub(super) enum TipMessage {
    Digest(#[serde(with = "rocky_core::byte_arrays::one")] Commitment),
    Statements {
        statements: Vec<TipStatement>,
        last: bool,
    },
    Followed(rocky_core::TipId),
    Range {
        #[serde(with = "rocky_core::byte_arrays::one")]
        prefix: Commitment,
        depth: u16,
    },
    Summary {
        #[serde(with = "rocky_core::byte_arrays::one")]
        digest: Commitment,
        count: usize,
    },
    Summaries(Vec<diff::Summary>),
    HistoryCount(usize),
    Ids {
        #[serde(with = "rocky_core::byte_arrays::one")]
        prefix: Commitment,
        depth: u16,
    },
    Identifiers(#[serde(with = "rocky_core::byte_arrays::each")] Vec<Commitment>),
    Fetch {
        #[serde(with = "rocky_core::byte_arrays::each")]
        ids: Vec<Commitment>,
    },
    Push {
        statements: Vec<TipStatement>,
        last: bool,
    },
    Stored,
    History {
        statements: Vec<TipStatement>,
        end: history::End,
    },
    Progress(usize),
}

fn tips_differed(error: &Error) -> bool {
    match error {
        Error::Application(cause) => {
            cause.downcast_ref::<RequestRefusal>() == Some(&RequestRefusal::WrongTip)
        }
        Error::Rejected(reason) => reason == crate::replica::tips::PEER_ON_ANOTHER_TIP,
        _ => false,
    }
}

impl NativeSession {
    pub async fn follows_same_tip<A: RowApplication>(&self, replica: &EncryptedReplica<A>) -> bool {
        let inner = replica.inner.lock(crate::replica::Class::Background).await;
        inner.peer_tip(self.peer) == Some(inner.workspace.tip)
    }

    pub(super) async fn meet_on_one_tip<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(), Error> {
        if self.follows_same_tip(replica).await {
            return Ok(());
        }
        self.sync_tip_graph(replica).await
    }

    pub(super) async fn meet_again_after<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        error: Error,
    ) -> Result<(), Error> {
        if !tips_differed(&error) {
            return Err(error);
        }
        while self.oldest_request().is_some() {
            match self.answered().await {
                Err(refused) if tips_differed(&refused) => {}
                Err(failed) => return Err(failed),
                Ok(_) => return Err(error),
            }
        }
        self.sync_tip_graph(replica).await
    }

    pub async fn sync_tip_graph<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(), Error> {
        let result = self.refresh_tips(replica).await;
        self.finish_tip_request(result)?;
        if replica.may_lack_members_of(self.peer).await? {
            self.refresh_revocations(replica).await?;
        }
        Ok(())
    }

    pub(super) fn finish_tip_request(&self, result: Result<(), Error>) -> Result<(), Error> {
        if let Err(Error::Rejected(reason)) = &result
            && reason == BUDGET_EXHAUSTED
            && let SessionIo::Channel(channel) = &self.stream
        {
            channel.require_readmission();
            return Err(link::ended(link::LinkEnded::Link));
        }
        result
    }

    async fn refresh_tips<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<(), Error> {
        let graph = diff::snapshot(replica, &self.presented, &self.credentials).await?;
        self.reconcile_graph(replica, None, &graph).await?;
        let ours = replica
            .allowed_followed_tip(&self.presented, &self.credentials)
            .await?;
        self.send(TipMessage::Followed(ours)).await?;
        let TipMessage::Followed(tip) = self.reply::<TipMessage>().await? else {
            return Err(denied("unexpected followed tip response"));
        };
        replica
            .admit_followed_tip(self.peer, &self.presented, &self.credentials, tip)
            .await
            .map(|_| ())
    }

    pub(super) async fn answer_tips<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        message: TipMessage,
    ) -> Result<(), Error> {
        match message {
            TipMessage::Range { prefix, depth } => {
                if depth == 0 {
                    self.tip_graph = None;
                }
                let graph = self.served_graph(replica).await?;
                let ids = range_ids(&graph.ids, prefix, depth)?;
                self.send(TipMessage::Summary {
                    digest: if depth == 0 {
                        graph.digest
                    } else {
                        ids_digest(ids)?
                    },
                    count: ids.len(),
                })
                .await
            }
            TipMessage::Ids { prefix, depth } => {
                let graph = self.served_graph(replica).await?;
                let ids = range_ids(&graph.ids, prefix, depth)?;
                if ids.len() > PAGE {
                    return Err(denied("tip identifiers quota"));
                }
                self.send(TipMessage::Identifiers(ids.to_vec())).await
            }
            TipMessage::Fetch { ids } => {
                if ids.len() > PAGE || ids.windows(2).any(|p| p[0] >= p[1]) {
                    return Err(denied("tip fetch quota or order"));
                }
                let graph = self.served_graph(replica).await?;
                let held: Vec<_> = ids
                    .into_iter()
                    .filter(|id| graph.ids.binary_search(id).is_ok())
                    .collect();
                let statements = replica.listed_tip_statements(&held).await?;
                let mut pages = statement_pages(statements)?;
                if pages.is_empty() {
                    pages.push(Vec::new());
                }
                let count = pages.len();
                for (i, statements) in pages.into_iter().enumerate() {
                    self.send(TipMessage::Statements {
                        statements,
                        last: i + 1 == count,
                    })
                    .await?;
                }
                Ok(())
            }
            TipMessage::Push { statements, last } => {
                let previous = self.tip_incoming.last().map(TipStatement::id).transpose()?;
                ordered_page(&statements, previous)?;
                if !last && statements.is_empty() {
                    return Err(denied("incomplete tip graph push page"));
                }
                self.tip_incoming.extend(statements);
                if last {
                    let statements = std::mem::take(&mut self.tip_incoming);
                    replica
                        .receive_tips(&statements, Some((&self.presented, &self.credentials)))
                        .await?;
                    self.tip_graph = None;
                }
                self.send(TipMessage::Stored).await
            }
            TipMessage::Followed(tip) => {
                self.tip_graph = None;
                if !self.tip_incoming.is_empty() {
                    return Err(denied("tip graph push is incomplete"));
                }
                let ours = replica
                    .admit_followed_tip(self.peer, &self.presented, &self.credentials, tip)
                    .await?;
                self.send(TipMessage::Followed(ours)).await
            }
            _ => Err(denied("unexpected tip graph request")),
        }
    }

    pub(super) async fn exchange_tips<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        initiator: bool,
    ) -> Result<(), Error> {
        let graph = diff::snapshot(replica, &self.presented, &self.credentials).await?;
        let digest = graph.digest;
        let TipMessage::Digest(theirs) = self
            .swap_tips(initiator, TipMessage::Digest(digest))
            .await?
        else {
            return Err(denied("unexpected tip graph digest"));
        };
        if theirs != digest {
            self.reconcile_graph(replica, Some(initiator), &graph)
                .await?;
        }
        let tip = self.swap_followed(replica, initiator).await?;
        replica
            .admit_followed_tip(self.peer, &self.presented, &self.credentials, tip)
            .await
            .map(|_| ())
    }

    pub(super) async fn graph_snapshot<A: RowApplication>(
        &self,
        replica: &EncryptedReplica<A>,
    ) -> Result<GraphSnapshot, Error> {
        diff::snapshot(replica, &self.presented, &self.credentials).await
    }

    pub(super) async fn swap_followed<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        initiator: bool,
    ) -> Result<rocky_core::TipId, Error> {
        let reply = if initiator {
            let ours = replica
                .allowed_followed_tip(&self.presented, &self.credentials)
                .await?;
            self.send(TipMessage::Followed(ours)).await?;
            self.reply::<TipMessage>().await?
        } else {
            let theirs = self.reply::<TipMessage>().await?;
            let ours = replica
                .allowed_followed_tip(&self.presented, &self.credentials)
                .await?;
            self.send(TipMessage::Followed(ours)).await?;
            theirs
        };
        let TipMessage::Followed(tip) = reply else {
            return Err(denied("unexpected followed tip"));
        };
        Ok(tip)
    }

    async fn served_graph<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<GraphSnapshot, Error> {
        if let Some(graph) = self.tip_graph.clone() {
            if let Err(refused) = replica
                .tip_graph_allowed(&self.presented, &self.credentials)
                .await
            {
                self.tip_graph = None;
                return Err(refused);
            }
            return Ok(graph);
        }
        let graph = diff::snapshot(replica, &self.presented, &self.credentials).await?;
        self.tip_graph = Some(graph.clone());
        Ok(graph)
    }

    async fn swap_tips(
        &mut self,
        initiator: bool,
        message: TipMessage,
    ) -> Result<TipMessage, Error> {
        if initiator {
            self.send(message).await?;
            self.reply::<TipMessage>().await
        } else {
            let reply = self.reply::<TipMessage>().await?;
            self.send(message).await?;
            Ok(reply)
        }
    }
}

fn ordered_page(
    statements: &[TipStatement],
    after: Option<Commitment>,
) -> Result<Option<Commitment>, Error> {
    if statements.len() > PAGE {
        return Err(denied("tip graph page quota"));
    }
    let mut previous = after;
    for statement in statements {
        let id = statement.id()?;
        if previous.is_some_and(|known| id <= known) {
            return Err(denied("tip graph statements are not ordered"));
        }
        previous = Some(id);
    }
    Ok(previous)
}

pub(super) fn statement_pages(
    statements: Vec<TipStatement>,
) -> Result<Vec<Vec<TipStatement>>, Error> {
    let mut pages = Vec::new();
    let mut remaining = statements.as_slice();
    while !remaining.is_empty() {
        let count = page_len(remaining, PAGE)?;
        pages.push(remaining[..count].to_vec());
        remaining = &remaining[count..];
    }
    Ok(pages)
}
