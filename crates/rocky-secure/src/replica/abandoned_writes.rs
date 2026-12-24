use super::positions::Runs;
use super::*;
use crate::wire::{Chain, RevokedHead};
use rocky_core::Scope;
use rocky_credentials::{AuthorMark, TipGraph};

#[derive(Default)]
struct SeenChain {
    unsealed: BTreeSet<u64>,
    hidden: BTreeSet<u64>,
}

impl SeenChain {
    fn left_out(&self, covered: Option<u64>) -> impl Iterator<Item = u64> {
        let after_the_cover = covered.map_or(0, |covered| covered.saturating_add(1));
        self.unsealed
            .range(after_the_cover..)
            .chain(&self.hidden)
            .copied()
    }
}

pub(super) struct SeenAuthors {
    sealed: BTreeMap<WriterId, u64>,
    pub(super) marks: BTreeMap<WriterId, u64>,
    chains: BTreeMap<(WriterId, Commitment), SeenChain>,
}

impl SeenAuthors {
    pub(super) fn after(sealed: &BTreeMap<WriterId, u64>) -> Self {
        Self {
            sealed: sealed.clone(),
            marks: sealed.clone(),
            chains: BTreeMap::new(),
        }
    }
    pub(super) fn add(&mut self, author: WriterId, header: &Extensions, visible: bool) {
        let sequence = header.author_sequence;
        let chain = self.chains.entry((author, header.chain)).or_default();
        if !visible {
            chain.hidden.insert(sequence);
            return;
        }
        if self.sealed.get(&author) < Some(&sequence) {
            chain.unsealed.insert(sequence);
        }
        let mark = self.marks.entry(author).or_default();
        *mark = (*mark).max(sequence);
    }
}

#[derive(Default)]
struct KnownOfAuthor {
    chains: Vec<Chain>,
    names_an_unknown_chain: bool,
    sequences: Runs,
    first_valid_left_out: Option<u64>,
}

impl<A: RowApplication> Inner<A> {
    pub(super) async fn abandoned_writes(
        &self,
        graph: &TipGraph,
        domain: Scope,
        seen: &SeenAuthors,
        covered: &BTreeMap<WriterId, u64>,
    ) -> Result<BTreeMap<WriterId, u64>, Error> {
        if !self.config.revocations.has_revocations() {
            return Ok(BTreeMap::new());
        }
        let mut heads = BTreeMap::<WriterId, Vec<(headers::ScannedHeader, Chain)>>::new();
        for head in self.kept_revoked_heads().await? {
            let header = headers::ScannedHeader::new(head.verify()?);
            let author = header.author.ok_or_else(|| denied("node author missing"))?;
            if header.scope.domain == domain {
                let kept = heads.entry(author).or_default();
                kept.push((header, head.chain().clone()));
            }
        }
        let mut revoked = BTreeMap::<WriterId, BTreeSet<u64>>::new();
        for ((author, chain), seen) in &seen.chains {
            let mut left_out = seen.left_out(covered.get(author).copied()).peekable();
            if left_out.peek().is_some()
                && let Some(chain) = self.find_chain(*chain).await?
                && self.chain_revoked_for_good(&chain)?
            {
                revoked.entry(*author).or_default().extend(left_out);
            }
        }
        for (author, kept) in &heads {
            for (header, chain) in kept {
                let sequence = header.author_sequence;
                if (covered.get(author) < Some(&sequence) || !self.visible_header(graph, header)?)
                    && self.chain_revoked_for_good(chain)?
                {
                    revoked.entry(*author).or_default().insert(sequence);
                }
            }
        }
        if let Some(parent) = graph.parent_seal(self.workspace.tip).map_err(credential)? {
            for named in graph.abandoned_writes(parent).map_err(credential)?.iter() {
                let AuthorMark { author, sequence } = named;
                if let Some(revoked) = revoked.get_mut(author) {
                    revoked.retain(|left_out| left_out > sequence);
                }
            }
        }
        let mut abandoned = BTreeMap::new();
        for (author, revoked) in revoked {
            if revoked.is_empty() {
                continue;
            }
            let covered = covered.get(&author).copied();
            let heads = heads.remove(&author).unwrap_or_default();
            let known = self
                .known_of_author((graph, domain), author, seen, (covered, heads))
                .await?;
            let first_kept = self.first_write_that_may_be_valid(author, covered, &known)?;
            if let Some(last) = revoked.range(..first_kept).next_back() {
                abandoned.insert(author, *last);
            }
        }
        Ok(abandoned)
    }

    async fn known_of_author(
        &self,
        (graph, domain): (&TipGraph, Scope),
        author: WriterId,
        seen: &SeenAuthors,
        (covered, heads): (Option<u64>, Vec<(headers::ScannedHeader, Chain)>),
    ) -> Result<KnownOfAuthor, Error> {
        let mut known = KnownOfAuthor::default();
        for ((_, digest), seen) in seen
            .chains
            .range((author, [u8::MIN; 32])..=(author, [u8::MAX; 32]))
        {
            for sequence in seen.unsealed.iter().chain(&seen.hidden) {
                known.sequences.insert(*sequence, *sequence);
            }
            let first_left_out = seen.left_out(covered).min();
            let chain = self.find_chain(*digest).await?;
            self.note_chain(&mut known, chain, first_left_out)?;
        }
        for (header, chain) in heads {
            let sequence = header.author_sequence;
            known.sequences.insert(sequence, sequence);
            let left_out = covered < Some(sequence) || !self.visible_header(graph, &header)?;
            self.note_chain(&mut known, Some(chain), left_out.then_some(sequence))?;
        }
        for row in collect_rows(
            self.conn
                .query(
                    "SELECT header FROM secure_placements WHERE domain=? AND author=?",
                    bindings(vec![
                        SqlValue::Blob(encode(&domain)?),
                        crate::writer::writer_value(author),
                    ]),
                )
                .await?,
        )
        .await?
        {
            let [SqlValue::Blob(header)] = row.as_slice() else {
                return Err(Error::Corrupt("placed header".into()));
            };
            let header = headers::ScannedHeader::new(decode(header)?);
            let sequence = header.author_sequence;
            known.sequences.insert(sequence, sequence);
            let left_out = covered < Some(sequence) || !self.visible_header(graph, &header)?;
            let chain = self.find_chain(header.chain).await?;
            self.note_chain(&mut known, chain, left_out.then_some(sequence))?;
        }
        Ok(known)
    }

    fn revoked_header(&self, refused: &EncryptedFrame) -> Option<(WriterId, RevokedHead)> {
        let chain = refused.chain().ok()?;
        if !self.chain_revoked_for_good(chain).ok()? {
            return None;
        }
        self.historical_frame_authority(refused).ok()?;
        let header = &refused.operation_ref().ok()?.header;
        let author = header.extensions.author(&header.public_key)?;
        let head = RevokedHead::new(refused.header_bytes().to_vec(), chain.clone());
        Some((author, head))
    }

    pub(super) async fn keep_header_that_closes_a_gap(
        &self,
        refused: &EncryptedFrame,
    ) -> Result<(), Error> {
        let Some((author, head)) = self.revoked_header(refused) else {
            return Ok(());
        };
        let Ok(header) = head.verify() else {
            return Ok(());
        };
        let hash = header.hash();
        if self.kept_revoked_head(hash).await?.is_some() {
            return Ok(());
        }
        let Extensions {
            scope,
            author_sequence,
            ..
        } = header.extensions;
        let mut a_later_write_is_held = false;
        for range in self.position_ranges(scope.domain).await?.iter() {
            if range.author() != author {
                continue;
            }
            let sequences = range.sequences();
            if sequences.contains(&author_sequence) {
                return Ok(());
            }
            a_later_write_is_held |= *sequences.start() > author_sequence;
        }
        if !a_later_write_is_held {
            return Ok(());
        }
        for kept in self.kept_revoked_heads().await? {
            let kept = headers::ScannedHeader::new(kept.verify()?);
            if kept.author == Some(author) && kept.author_sequence == author_sequence {
                return Ok(());
            }
        }
        self.keep_revoked_head(hash, scope, &head).await
    }

    fn note_chain(
        &self,
        known: &mut KnownOfAuthor,
        chain: Option<Chain>,
        first_left_out: Option<u64>,
    ) -> Result<(), Error> {
        let revoked = match chain {
            Some(chain) => {
                let revoked = self.chain_revoked_for_good(&chain)?;
                known.chains.push(chain);
                revoked
            }
            None => {
                known.names_an_unknown_chain = true;
                false
            }
        };
        if let Some(sequence) = first_left_out.filter(|_| !revoked) {
            let first = known.first_valid_left_out.get_or_insert(sequence);
            *first = sequence.min(*first);
        }
        Ok(())
    }

    fn first_write_that_may_be_valid(
        &self,
        author: WriterId,
        covered: Option<u64>,
        known: &KnownOfAuthor,
    ) -> Result<u64, Error> {
        let first_valid = known.first_valid_left_out.unwrap_or(u64::MAX);
        let chains = known.chains.iter().map(Chain::credentials);
        let gone = !known.names_an_unknown_chain
            && self
                .config
                .revocations
                .ends_every_holder(crate::writer::writer_key(author)?, chains)
                .map_err(credential)?;
        if gone {
            return Ok(first_valid);
        }
        let first_unsealed = covered.map_or(0, |covered| covered.saturating_add(1));
        Ok(first_valid.min(known.sequences.through(first_unsealed)))
    }
}
