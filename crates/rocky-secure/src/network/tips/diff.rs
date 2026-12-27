use super::*;

impl NativeSession {
    pub(in crate::network) async fn reconcile_graph<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        handshake: Option<bool>,
        snapshot: &GraphSnapshot,
    ) -> Result<(), Error> {
        let mut learned = Vec::new();
        let mut difference = history::Difference::default();
        let mut pushed = false;
        let discovery_floor = self.remaining * 3 / 4;
        replica
            .tip_graph_allowed(&self.presented, &self.credentials)
            .await?;
        let mut ranges = vec![([0; 32], 0u16, snapshot.as_ref())];
        while let Some((prefix, depth, ids)) = ranges.pop() {
            let digest = ids_digest(ids)?;
            let response = match handshake {
                Some(initiator) => {
                    self.swap_tips(
                        initiator,
                        TipMessage::Summary {
                            digest,
                            count: ids.len(),
                            ordered: false,
                        },
                    )
                    .await?
                }
                None => {
                    self.send(TipMessage::Range { prefix, depth }).await?;
                    self.reply::<TipMessage>().await?
                }
            };
            let TipMessage::Summary {
                digest: theirs,
                count,
                ordered: peer_ordered,
            } = response
            else {
                return Err(denied("unexpected tip range digest"));
            };
            if digest == theirs {
                if ids.len() != count {
                    return Err(denied("tip range count mismatch"));
                }
                continue;
            }
            if let Some(initiator) = handshake
                && (peer_ordered
                    || self.remaining < discovery_floor
                    || ids.len().abs_diff(count)
                        > (self.remaining / 128).min(history::INVENTORY_PAGE))
            {
                return self
                    .exchange_history(replica, initiator, snapshot, None)
                    .await;
            }
            if ids.len().max(count) > PAGE {
                if depth >= 256 {
                    return Err(denied("tip range count mismatch"));
                }
                let mut upper = prefix;
                upper[usize::from(depth / 8)] |= 128 >> (depth % 8);
                let split = ids.partition_point(|id| id < &upper);
                ranges.push((upper, depth + 1, &ids[split..]));
                ranges.push((prefix, depth + 1, &ids[..split]));
                continue;
            }
            let response = match handshake {
                Some(initiator) => {
                    self.swap_tips(initiator, TipMessage::Identifiers(ids.to_vec()))
                        .await?
                }
                None => {
                    self.send(TipMessage::Ids { prefix, depth }).await?;
                    self.reply::<TipMessage>().await?
                }
            };
            let TipMessage::Identifiers(remote) = response else {
                return Err(denied("unexpected tip identifiers"));
            };
            if remote.len() != count
                || remote.windows(2).any(|p| p[0] >= p[1])
                || remote.iter().any(|id| !in_range(id, &prefix, depth))
                || ids_digest(&remote)? != theirs
            {
                return Err(denied("tip identifiers outside range"));
            }
            let wanted: Vec<_> = remote
                .iter()
                .filter(|id| !ids.contains(id))
                .copied()
                .collect();
            let outgoing = ids.iter().filter(|id| !remote.contains(id)).copied();
            if handshake.is_some() {
                difference.wanted.extend(wanted);
                difference.sending.extend(outgoing);
                continue;
            }
            let outgoing = replica
                .listed_tip_statements(&outgoing.collect::<Vec<_>>())
                .await?;
            if !wanted.is_empty() {
                self.send(TipMessage::Fetch {
                    ids: wanted.clone(),
                })
                .await?;
                let mut incoming = Vec::new();
                loop {
                    let TipMessage::Statements { statements, last } =
                        self.reply::<TipMessage>().await?
                    else {
                        return Err(denied("unexpected tip difference"));
                    };
                    ordered_page(
                        &statements,
                        incoming.last().map(TipStatement::id).transpose()?,
                    )?;
                    if !last && statements.is_empty() {
                        return Err(denied("empty tip difference"));
                    }
                    incoming.extend(statements);
                    if incoming.len() > PAGE {
                        return Err(denied("tip difference quota"));
                    }
                    if last {
                        break;
                    }
                }
                verify_missing(&incoming, &wanted)?;
                learned.extend(incoming);
            }
            for statements in statement_pages(outgoing)? {
                pushed = true;
                self.send(TipMessage::Push {
                    statements,
                    last: false,
                })
                .await?;
                if !matches!(self.reply::<TipMessage>().await?, TipMessage::Stored) {
                    return Err(denied("unexpected tip acknowledgment"));
                }
            }
        }
        if let Some(initiator) = handshake {
            return self
                .exchange_history(replica, initiator, snapshot, Some(difference))
                .await;
        }
        if pushed {
            self.send(TipMessage::Push {
                statements: Vec::new(),
                last: true,
            })
            .await?;
            if !matches!(self.reply::<TipMessage>().await?, TipMessage::Stored) {
                return Err(denied("unexpected tip acknowledgment"));
            }
        }
        replica
            .receive_tips(&learned, Some((&self.presented, &self.credentials)))
            .await?;
        Ok(())
    }
}

pub(in crate::network) type GraphSnapshot = std::sync::Arc<[Commitment]>;

pub(super) async fn snapshot<A: RowApplication>(
    replica: &EncryptedReplica<A>,
    presented: &CredentialChain,
    peer: &CredentialChain,
) -> Result<GraphSnapshot, Error> {
    Ok(replica.listed_tip_ids(presented, peer).await?.into())
}

fn in_range(id: &Commitment, prefix: &Commitment, depth: u16) -> bool {
    let bytes = usize::from(depth / 8);
    id[..bytes] == prefix[..bytes]
        && (depth.is_multiple_of(8) || ((id[bytes] ^ prefix[bytes]) >> (8 - depth % 8)) == 0)
}
pub(super) fn range_ids(
    graph: &[Commitment],
    prefix: Commitment,
    depth: u16,
) -> Result<&[Commitment], Error> {
    if depth > 256 {
        return Err(denied("tip range depth"));
    }
    let start = graph.partition_point(|id| id < &prefix && !in_range(id, &prefix, depth));
    let suffix = &graph[start..];
    let count = suffix.partition_point(|id| in_range(id, &prefix, depth));
    Ok(&suffix[..count])
}
pub(super) fn ids_digest(ids: &[Commitment]) -> Result<Commitment, Error> {
    Ok(rocky_core::commitment("rocky.tip-graph.v1", &encode(&ids)?))
}
fn verify_missing(statements: &[TipStatement], wanted: &[Commitment]) -> Result<(), Error> {
    let received = statements
        .iter()
        .map(TipStatement::id)
        .collect::<Result<Vec<_>, _>>()?;
    if received != wanted {
        return Err(denied("tip difference outside request"));
    }
    Ok(())
}

#[cfg(test)]
#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn range_summaries_borrow_the_matching_prefix_of_the_snapshot() {
    let ids: Vec<_> = (0..=255).map(|byte| [byte; 32]).collect();
    for depth in 0..=256 {
        let prefix = [0x73; 32];
        let range = range_ids(&ids, prefix, depth).unwrap();
        let start = ids
            .iter()
            .position(|id| in_range(id, &prefix, depth))
            .unwrap();
        let count = ids.iter().filter(|id| in_range(id, &prefix, depth)).count();
        assert_eq!(range, &ids[start..start + count]);
        assert_eq!(range.as_ptr(), ids[start..].as_ptr());
    }
}
