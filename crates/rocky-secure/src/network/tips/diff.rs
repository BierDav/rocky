use super::*;

const ADMISSION_LEVELS: u16 = 6;
const CHILDREN: usize = 16;
const ADMISSION_RANGES: usize = 64 * CHILDREN;
const ADMISSION_IDS: usize = 32 * history::INVENTORY_PAGE;

#[derive(Clone, Serialize, Deserialize)]
pub(in crate::network) struct Summary {
    #[serde(with = "rocky_core::byte_arrays::one")]
    digest: Commitment,
    count: usize,
}

struct Range<'a> {
    prefix: Commitment,
    depth: u16,
    ids: &'a [Commitment],
}

impl<'a> Range<'a> {
    fn summary(&self) -> Result<Summary, Error> {
        Ok(Summary {
            digest: ids_digest(self.ids)?,
            count: self.ids.len(),
        })
    }

    fn children(&self) -> Result<Vec<Range<'a>>, Error> {
        let mut children = Vec::with_capacity(CHILDREN);
        let depth = self.depth + 4;
        for nibble in 0..16 {
            let mut prefix = self.prefix;
            prefix[usize::from(self.depth / 8)] |= nibble << (4 - self.depth % 8);
            children.push(Range {
                prefix,
                depth,
                ids: range_ids(self.ids, prefix, depth)?,
            });
        }
        Ok(children)
    }

    fn validate(&self, remote: &[Commitment], summary: &Summary) -> Result<(), Error> {
        if remote.len() != summary.count
            || remote.windows(2).any(|p| p[0] >= p[1])
            || remote
                .iter()
                .any(|id| !in_range(id, &self.prefix, self.depth))
            || ids_digest(remote)? != summary.digest
        {
            return Err(denied("tip identifiers outside range"));
        }
        Ok(())
    }
}

impl NativeSession {
    async fn admission_difference(
        &mut self,
        initiator: bool,
        snapshot: &GraphSnapshot,
    ) -> Result<Option<history::Difference>, Error> {
        let floor = self.remaining * 3 / 4;
        let mut ranges = vec![Range {
            prefix: [0; 32],
            depth: 0,
            ids: snapshot,
        }];
        let mut leaves = Vec::new();
        let mut ids = 0;
        for _ in 0..ADMISSION_LEVELS {
            let budget = self.remaining.saturating_sub(floor);
            if ranges.len() > ADMISSION_RANGES || ranges.len() * 512 > budget {
                return Ok(None);
            }
            let summaries = ranges
                .iter()
                .map(Range::summary)
                .collect::<Result<Vec<_>, _>>()?;
            let TipMessage::Summaries(remote) = self
                .swap_tips(initiator, TipMessage::Summaries(summaries.clone()))
                .await?
            else {
                return Err(denied("expected tip range summaries"));
            };
            if remote.len() != ranges.len() {
                return Err(denied("tip range summary count mismatch"));
            }
            let mut next = Vec::new();
            for ((range, local), summary) in ranges.into_iter().zip(summaries).zip(remote) {
                let count = local.count;
                if local.digest == summary.digest {
                    if count != summary.count {
                        return Err(denied("tip range count mismatch"));
                    }
                    continue;
                }
                let larger = count.max(summary.count);
                let gap = count.abs_diff(summary.count);
                if gap > ADMISSION_IDS.min(budget / 128) {
                    return Ok(None);
                }
                let splits = next.len() + CHILDREN <= ADMISSION_RANGES;
                if larger <= PAGE || (larger <= history::INVENTORY_PAGE && (gap > PAGE || !splits))
                {
                    ids += larger;
                    leaves.push((range, summary));
                    if leaves.len() > ADMISSION_RANGES || ids > ADMISSION_IDS {
                        return Ok(None);
                    }
                } else {
                    if !splits {
                        return Ok(None);
                    }
                    next.extend(range.children()?);
                }
            }
            if next.is_empty() {
                if ids * 80 + leaves.len() * 512 > self.remaining.saturating_sub(floor) {
                    return Ok(None);
                }
                return self.exchange_leaves(initiator, &leaves).await.map(Some);
            }
            ranges = next;
        }
        Ok(None)
    }

    async fn exchange_leaves(
        &mut self,
        initiator: bool,
        leaves: &[(Range<'_>, Summary)],
    ) -> Result<history::Difference, Error> {
        let mut difference = history::Difference::default();
        for sending in [initiator, !initiator] {
            for (range, summary) in leaves {
                let ids = range.ids;
                if sending {
                    self.send(TipMessage::Identifiers(ids.to_vec())).await?;
                    continue;
                }
                let TipMessage::Identifiers(remote) = self.reply::<TipMessage>().await? else {
                    return Err(denied("unexpected tip identifiers"));
                };
                range.validate(&remote, summary)?;
                difference.wanted.extend(
                    remote
                        .iter()
                        .filter(|id| ids.binary_search(id).is_err())
                        .copied(),
                );
                difference.sending.extend(
                    ids.iter()
                        .filter(|id| remote.binary_search(id).is_err())
                        .copied(),
                );
            }
        }
        Ok(difference)
    }

    pub(in crate::network) async fn reconcile_graph<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        handshake: Option<bool>,
        snapshot: &GraphSnapshot,
    ) -> Result<(), Error> {
        replica
            .tip_graph_allowed(&self.presented, &self.credentials)
            .await?;
        if let Some(initiator) = handshake {
            let difference = self.admission_difference(initiator, snapshot).await?;
            return self
                .exchange_history(replica, initiator, snapshot, difference)
                .await;
        }
        let mut learned = Vec::new();
        let mut pushed = false;
        let mut ranges = vec![([0; 32], 0u16, snapshot.as_ref())];
        while let Some((prefix, depth, ids)) = ranges.pop() {
            let digest = ids_digest(ids)?;
            self.send(TipMessage::Range { prefix, depth }).await?;
            let TipMessage::Summary {
                digest: theirs,
                count,
            } = self.reply::<TipMessage>().await?
            else {
                return Err(denied("unexpected tip range digest"));
            };
            if digest == theirs {
                if ids.len() != count {
                    return Err(denied("tip range count mismatch"));
                }
                continue;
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
            self.send(TipMessage::Ids { prefix, depth }).await?;
            let TipMessage::Identifiers(remote) = self.reply::<TipMessage>().await? else {
                return Err(denied("unexpected tip identifiers"));
            };
            Range { prefix, depth, ids }.validate(
                &remote,
                &Summary {
                    digest: theirs,
                    count,
                },
            )?;
            let wanted: Vec<_> = remote
                .iter()
                .filter(|id| !ids.contains(id))
                .copied()
                .collect();
            let outgoing = ids.iter().filter(|id| !remote.contains(id)).copied();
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
