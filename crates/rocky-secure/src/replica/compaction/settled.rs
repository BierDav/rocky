use super::*;

pub(super) struct SettledRun {
    first: Finalized,
    starts_at: usize,
    ends_at: usize,
}

impl<A: RowApplication> Inner<A> {
    async fn settled_end(
        &self,
        domain: Scope,
        order: &'static str,
    ) -> Result<Option<Finalized>, Error> {
        let mut found = self
            .read_finalized(order, vec![SqlValue::Blob(encode(&domain)?)])
            .await?;
        #[cfg(any(test, feature = "test-support"))]
        crate::HistoryCost::count(|cost| cost.settled_visits += found.len());
        Ok(found.pop())
    }
    pub(super) async fn oldest_finalized(&self, domain: Scope) -> Result<Option<Finalized>, Error> {
        self.settled_end(domain, "ORDER BY depth LIMIT 1").await
    }
    pub(super) async fn newest_finalized(&self, domain: Scope) -> Result<Option<Finalized>, Error> {
        self.settled_end(domain, "ORDER BY depth DESC LIMIT 1")
            .await
    }
    async fn settled_run(&self, domain: Scope) -> Result<Option<SettledRun>, Error> {
        let (Some(first), Some(last)) = (
            self.oldest_finalized(domain).await?,
            self.newest_finalized(domain).await?,
        ) else {
            return Ok(None);
        };
        let (Some(starts_at), Some(ends_at)) = (
            self.path_index(domain, first.seal)?,
            self.path_index(domain, last.seal)?,
        ) else {
            return Ok(None);
        };
        let unbroken = usize::try_from(last.depth - first.depth)
            .is_ok_and(|span| starts_at.checked_add(span) == Some(ends_at));
        Ok(unbroken.then_some(SettledRun {
            first,
            starts_at,
            ends_at,
        }))
    }
    pub(super) async fn finalized(&self, domain: Scope) -> Result<Vec<Finalized>, Error> {
        let settled = self.all_finalized(domain).await?;
        #[cfg(any(test, feature = "test-support"))]
        crate::HistoryCost::count(|cost| cost.settled_visits += settled.len());
        Ok(settled)
    }
    async fn all_finalized(&self, domain: Scope) -> Result<Vec<Finalized>, Error> {
        self.read_finalized("ORDER BY depth", vec![SqlValue::Blob(encode(&domain)?)])
            .await
    }
    async fn read_finalized(
        &self,
        selection: &'static str,
        params: Vec<SqlValue>,
    ) -> Result<Vec<Finalized>, Error> {
        let records = collect_rows(
            self.conn
                .query(
                    format!(
                        "SELECT depth,seal,compacted FROM secure_finalized WHERE domain=? {selection}"
                    ),
                    bindings(params),
                )
                .await?,
        )
        .await?;
        records
            .into_iter()
            .map(|record| match record.as_slice() {
                [
                    SqlValue::Integer(depth),
                    SqlValue::Blob(seal),
                    SqlValue::Integer(compacted),
                ] => Ok(Finalized {
                    depth: *depth,
                    seal: checkpoint::row_of(seal)?,
                    compacted: *compacted != 0,
                }),
                _ => Err(Error::Corrupt("finalized seal".into())),
            })
            .collect()
    }
    pub(super) async fn next_unsettled(&self, domain: Scope) -> Result<Option<usize>, Error> {
        let next = match self.settled_run(domain).await? {
            Some(run) => Some(run.ends_at + 1),
            None => self.after_all(domain, &self.finalized(domain).await?)?,
        };
        #[cfg(test)]
        if next != self.after_all(domain, &self.all_finalized(domain).await?)? {
            return Err(Error::Corrupt(
                "the next unsettled seal differs from the settled rows".into(),
            ));
        }
        Ok(next)
    }
    fn after_all(&self, domain: Scope, settled: &[Finalized]) -> Result<Option<usize>, Error> {
        Ok(match settled.first() {
            Some(first) => self
                .path_index(domain, first.seal)?
                .map(|start| start + settled.len()),
            None => Some(0),
        })
    }
    pub(in crate::replica) async fn finalized_depth(
        &self,
        domain: Scope,
        seal: Commitment,
    ) -> Result<Option<i64>, Error> {
        let depth = match self.depth_on_the_run(domain, seal).await? {
            Some(known) => known,
            None => depth_among(&self.finalized(domain).await?, seal),
        };
        #[cfg(test)]
        if depth != depth_among(&self.all_finalized(domain).await?, seal) {
            return Err(Error::Corrupt(
                "a settled depth differs from the settled rows".into(),
            ));
        }
        Ok(depth)
    }
    pub(in crate::replica) async fn settled_without_a_base(
        &self,
        domain: Scope,
        seal: Commitment,
        through: i64,
    ) -> Result<bool, Error> {
        let Some(depth) = self
            .finalized_depth(domain, seal)
            .await?
            .filter(|depth| *depth <= through)
        else {
            return Ok(false);
        };
        Ok(self
            .settled_at(domain, depth)
            .await?
            .is_some_and(|known| known.seal == seal && !known.compacted))
    }
    async fn settled_at(&self, domain: Scope, depth: i64) -> Result<Option<Finalized>, Error> {
        let mut stored = self
            .read_finalized(
                "AND depth=?",
                vec![SqlValue::Blob(encode(&domain)?), SqlValue::Integer(depth)],
            )
            .await?;
        #[cfg(any(test, feature = "test-support"))]
        crate::HistoryCost::count(|cost| cost.settled_visits += stored.len());
        Ok(stored.pop())
    }
    async fn depth_on_the_run(
        &self,
        domain: Scope,
        seal: Commitment,
    ) -> Result<Option<Option<i64>>, Error> {
        let (Some(run), Some(at)) = (
            self.settled_run(domain).await?,
            self.path_index(domain, seal)?,
        ) else {
            return Ok(None);
        };
        if at < run.starts_at || at > run.ends_at {
            return Ok(Some(None));
        }
        let depth = run.first.depth + behind(at, run.starts_at)?;
        Ok(self
            .settled_at(domain, depth)
            .await?
            .is_some_and(|known| known.seal == seal)
            .then_some(Some(depth)))
    }
    pub(super) async fn known_seal_depth(
        &self,
        domain: Scope,
        seal: Commitment,
    ) -> Result<Option<i64>, Error> {
        if let Some(depth) = self.finalized_depth(domain, seal).await? {
            return Ok(Some(depth));
        }
        let Some(oldest) = self.oldest_finalized(domain).await? else {
            return Ok(None);
        };
        Ok(
            match (
                self.path_index(domain, oldest.seal)?,
                self.path_index(domain, seal)?,
            ) {
                (Some(start), Some(at)) if at < start => {
                    Some(oldest.depth - behind(start, at)?).filter(|depth| *depth >= 1)
                }
                _ => None,
            },
        )
    }
    pub(super) async fn seal_depth(&self, domain: Scope, seal: &SignedSeal) -> Result<i64, Error> {
        let id = seal.id().map_err(credential)?;
        if let Some(depth) = self.known_seal_depth(domain, id).await? {
            return Ok(depth);
        }
        Ok(self
            .newest_finalized(domain)
            .await?
            .map_or(1, |newest| newest.depth + 1))
    }
    pub(super) async fn settled_seals_after(
        &self,
        domain: Scope,
        covered: i64,
    ) -> Result<Vec<(i64, Commitment)>, Error> {
        let mut seals = Vec::new();
        if let Some(oldest) = self.oldest_finalized(domain).await?
            && let Some(at) = self.path_index(domain, oldest.seal)?
        {
            for (index, seal) in self.path_ids(domain)?[..at].iter().enumerate().rev() {
                let depth = oldest.depth - behind(at, index)?;
                if depth < 1 || depth <= covered {
                    break;
                }
                seals.push((depth, *seal));
            }
            #[cfg(any(test, feature = "test-support"))]
            crate::HistoryCost::count(|cost| cost.path_visits += seals.len());
            seals.reverse();
        }
        let stored = self
            .read_finalized(
                "AND depth>? ORDER BY depth",
                vec![SqlValue::Blob(encode(&domain)?), SqlValue::Integer(covered)],
            )
            .await?;
        #[cfg(any(test, feature = "test-support"))]
        crate::HistoryCost::count(|cost| cost.settled_visits += stored.len());
        seals.extend(stored.iter().map(|known| (known.depth, known.seal)));
        #[cfg(test)]
        self.finalized_expansions
            .fetch_add(seals.len() as u64, Ordering::Relaxed);
        Ok(seals)
    }
}

fn depth_among(settled: &[Finalized], seal: Commitment) -> Option<i64> {
    settled
        .iter()
        .find(|known| known.seal == seal)
        .map(|known| known.depth)
}

fn behind(later: usize, earlier: usize) -> Result<i64, Error> {
    later
        .checked_sub(earlier)
        .and_then(|distance| i64::try_from(distance).ok())
        .ok_or_else(|| Error::Corrupt("seal path depth".into()))
}
