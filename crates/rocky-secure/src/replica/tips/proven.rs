use super::*;
use rocky_credentials::{
    BookmarkMoveStatement, CheckpointRecordStatement, Packed, SealStatement, Signatory, Signature,
    TipOpeningStatement,
};

pub(crate) const STATEMENTS_PER_BLOCK: usize = 64;
pub(crate) const CHECKED_AGAIN_PER_OPENING: usize = 64;
const FULL_BLOCK: usize = 64 * 1024;
const LARGEST_BLOCK: usize = FULL_BLOCK + 2 * MAX_TIP_STATEMENT_BYTES;
const LABEL: &str = "rocky.proven-history.v1";
const FIRST_KEY: &str = "proven-history/";
const PAST_LAST_KEY: &str = "proven-history0";
const TURN_KEY: &str = "proven-history-turn";

#[cfg(test)]
thread_local! {
    pub(crate) static RULES: std::cell::Cell<u32> =
        const { std::cell::Cell::new(rocky_credentials::HISTORY_RULES) };
}

fn rules() -> u32 {
    #[cfg(test)]
    return RULES.get();
    #[cfg(not(test))]
    rocky_credentials::HISTORY_RULES
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HistoryProver {
    pub(crate) device: PublicKey,
    pub(crate) publisher: PublicKey,
    pub(crate) database: Scope,
    #[serde(with = "rocky_core::byte_arrays::one")]
    pub(crate) genesis: Commitment,
}

#[derive(Serialize, Deserialize)]
struct Block {
    rules: u32,
    prover: HistoryProver,
    number: u64,
    #[serde(with = "rocky_core::byte_arrays::one")]
    previous: Option<Commitment>,
    signatories: Vec<Signatory>,
    statements: Vec<PackedTip>,
}

#[derive(Serialize, Deserialize)]
enum PackedTip {
    Seal(Packed<SealStatement>),
    Opening(Packed<TipOpeningStatement>),
    Bookmark(Packed<BookmarkMoveStatement>),
    Checkpoint(Box<Packed<CheckpointRecordStatement>>),
}

impl PackedTip {
    fn of(statement: &TipStatement, signatories: &mut Vec<Signatory>) -> Result<Self, Error> {
        match statement {
            TipStatement::Seal(s) => s.pack(signatories).map(Self::Seal),
            TipStatement::Opening(s) => s.pack(signatories).map(Self::Opening),
            TipStatement::Bookmark(s) => s.pack(signatories).map(Self::Bookmark),
            TipStatement::Checkpoint(s) => s
                .pack(signatories)
                .map(|record| Self::Checkpoint(Box::new(record))),
        }
        .map_err(credential)
    }

    fn open(self, signatories: &[Signatory]) -> Result<TipStatement, Error> {
        match self {
            Self::Seal(s) => SignedSeal::unpack(s, signatories).map(TipStatement::Seal),
            Self::Opening(s) => SignedTipOpening::unpack(s, signatories).map(TipStatement::Opening),
            Self::Bookmark(s) => {
                SignedBookmarkMove::unpack(s, signatories).map(TipStatement::Bookmark)
            }
            Self::Checkpoint(s) => SignedCheckpointRecord::unpack(*s, signatories)
                .map(|record| TipStatement::Checkpoint(Box::new(record))),
        }
        .map_err(credential)
    }
}

#[derive(Serialize, Deserialize)]
struct SignedBlock {
    #[serde(with = "serde_bytes")]
    block: Vec<u8>,
    signature: Signature,
}

fn key(number: u64) -> String {
    format!("{FIRST_KEY}{number:016x}")
}

fn signing_bytes(block: &[u8]) -> Result<Vec<u8>, Error> {
    encode(&(LABEL, serde_bytes::Bytes::new(block)))
}

fn hash(stored: &[u8]) -> Commitment {
    rocky_core::commitment(LABEL, stored)
}

impl Block {
    fn first(prover: HistoryProver) -> Self {
        Self {
            rules: rules(),
            prover,
            number: 0,
            previous: None,
            signatories: Vec::new(),
            statements: Vec::new(),
        }
    }

    fn extended_by<'a>(
        mut self,
        verified: impl IntoIterator<Item = &'a TipStatement>,
        device: &PrivateKey,
    ) -> Result<Vec<(String, Vec<u8>)>, Error> {
        let mut changed = Vec::new();
        let mut bytes = encode(&self)?.len();
        for statement in verified {
            if self.is_full(bytes) {
                let stored = self.store(device, &mut changed)?;
                self = self.next(stored);
                bytes = 0;
            }
            let known = self.signatories.len();
            let packed = PackedTip::of(statement, &mut self.signatories)?;
            bytes += encode(&packed)?.len();
            if let Some(added) = self.signatories.get(known) {
                bytes += encode(added)?.len();
            }
            self.statements.push(packed);
        }
        self.store(device, &mut changed)?;
        Ok(changed)
    }

    fn is_full(&self, bytes: usize) -> bool {
        self.statements.len() >= STATEMENTS_PER_BLOCK
            || (bytes >= FULL_BLOCK && !self.statements.is_empty())
    }

    fn store(
        &self,
        device: &PrivateKey,
        changed: &mut Vec<(String, Vec<u8>)>,
    ) -> Result<Commitment, Error> {
        let stored = self.sign(device)?;
        let hash = hash(&stored);
        changed.push((key(self.number), stored));
        Ok(hash)
    }

    fn sign(&self, device: &PrivateKey) -> Result<Vec<u8>, Error> {
        let block = encode(self)?;
        let signature = device.sign(&signing_bytes(&block)?);
        encode(&SignedBlock { block, signature })
    }

    fn follows(&self, number: u64, previous: Option<Commitment>, prover: &HistoryProver) -> bool {
        self.rules == rules() && self.continues(number, previous, prover)
    }

    fn continues(&self, number: u64, previous: Option<Commitment>, prover: &HistoryProver) -> bool {
        self.prover == *prover
            && self.number == number
            && self.previous == previous
            && (1..=STATEMENTS_PER_BLOCK).contains(&self.statements.len())
    }

    fn next(self, previous: Commitment) -> Self {
        Self {
            number: self.number + 1,
            previous: Some(previous),
            signatories: Vec::new(),
            statements: Vec::new(),
            ..self
        }
    }
}

impl SignedBlock {
    fn read(stored: &[u8]) -> Option<(Self, Block)> {
        let signed: Self = p2panda_core::cbor::decode_cbor(stored).ok()?;
        let block = p2panda_core::cbor::decode_cbor(signed.block.as_slice()).ok()?;
        Some((signed, block))
    }

    fn signed_by(&self, prover: &HistoryProver) -> Result<bool, Error> {
        #[cfg(any(test, feature = "test-support"))]
        HistoryCost::count(|c| c.block_signatures += 1);
        Ok(prover
            .device
            .verify(&signing_bytes(&self.block)?, &self.signature))
    }
}

pub(super) struct ProvenHistory {
    prover: HistoryProver,
    ids: Vec<Commitment>,
    statements: Vec<Option<TipStatement>>,
    set_aside: Vec<(Commitment, TipStatement)>,
    intact: bool,
    turn: usize,
}

impl ProvenHistory {
    fn nothing(prover: HistoryProver, intact: bool) -> Self {
        Self {
            prover,
            ids: Vec::new(),
            statements: Vec::new(),
            set_aside: Vec::new(),
            intact,
            turn: 0,
        }
    }

    fn only_copies(prover: HistoryProver, set_aside: Vec<(Commitment, TipStatement)>) -> Self {
        Self {
            set_aside,
            ..Self::nothing(prover, false)
        }
    }

    pub(super) fn read(conn: &ScopedConnection, prover: HistoryProver) -> Result<Self, Error> {
        let mut statements = Vec::new();
        let mut previous = None;
        let mut last = None;
        let mut number = 0;
        let mut intact = true;
        let mut same_rules = true;
        conn.connection().scan(
            &conn.sql(
                "SELECT key,CASE WHEN typeof(value)='blob' AND length(value)<=? THEN value END
                 FROM secure_authority_state WHERE key>=? AND key<? ORDER BY key",
            ),
            vec![
                sqlite::Value::Integer(LARGEST_BLOCK as i64),
                sqlite::Value::Text(FIRST_KEY.into()),
                sqlite::Value::Text(PAST_LAST_KEY.into()),
            ],
            |row| {
                let block = match row {
                    [sqlite::Value::Text(stored_key), sqlite::Value::Blob(stored)]
                        if intact && *stored_key == key(number) =>
                    {
                        #[cfg(any(test, feature = "test-support"))]
                        HistoryCost::count(|c| {
                            c.blocks_read += 1;
                            c.block_bytes += stored.len();
                        });
                        SignedBlock::read(stored)
                            .filter(|(_, block)| block.continues(number, previous, &prover))
                            .map(|(signed, block)| (signed, block, hash(stored)))
                    }
                    _ => None,
                };
                match block {
                    Some((signed, block, hash)) => {
                        same_rules &= block.rules == rules();
                        statements.push((block.signatories, block.statements));
                        previous = Some(hash);
                        last = Some(signed);
                        number += 1;
                    }
                    None => intact = false,
                }
                Ok(())
            },
        )?;
        let Some(last) = last.filter(|_| intact) else {
            return Ok(Self::nothing(prover, intact));
        };
        if !last.signed_by(&prover)? {
            return Ok(Self::nothing(prover, false));
        }
        let Ok(mut statements) = unpacked(statements) else {
            return Ok(Self::nothing(prover, false));
        };
        statements.sort_unstable_by_key(|(id, _)| *id);
        if statements.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Ok(Self::nothing(prover, false));
        }
        if !same_rules {
            return Ok(Self::only_copies(prover, statements));
        }
        let (ids, statements): (Vec<_>, Vec<_>) = statements
            .into_iter()
            .map(|(id, statement)| (id, Some(statement)))
            .unzip();
        let turn = match authority::read_entry_now(conn.connection(), TURN_KEY) {
            Ok(Some((bytes, _))) => ids.partition_point(|id| id.as_slice() <= bytes.as_slice()),
            _ => 0,
        };
        Ok(Self {
            prover,
            turn: turn % ids.len(),
            ids,
            statements,
            set_aside: Vec::new(),
            intact,
        })
    }

    pub(super) fn prover(&self) -> &HistoryProver {
        &self.prover
    }

    pub(super) fn covered_by(self, public: &[Commitment]) -> Self {
        let mut public = public.iter();
        if self.ids.iter().all(|id| public.any(|held| held == id)) {
            return self;
        }
        let copies = self
            .ids
            .into_iter()
            .zip(self.statements)
            .filter_map(|(id, statement)| Some((id, statement?)))
            .collect();
        Self::only_copies(self.prover, copies)
    }

    pub(super) fn genuine_copy(&self, id: Commitment) -> Option<TipStatement> {
        let held = match self.ids.binary_search(&id) {
            Ok(position) => self.statements.get(position)?.as_ref(),
            Err(_) => self
                .set_aside
                .binary_search_by_key(&id, |(held, _)| *held)
                .ok()
                .and_then(|position| self.set_aside.get(position))
                .map(|(_, statement)| statement),
        };
        genuine(id, &encode(held?).ok()?)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub(super) fn take_spared(&mut self, id: Commitment) -> Option<TipStatement> {
        let position = self
            .ids
            .binary_search(&id)
            .ok()
            .filter(|_| self.spares(id))?;
        self.statements.get_mut(position)?.take()
    }

    pub(super) fn forget_statements(&mut self) {
        self.statements = Vec::new();
        self.set_aside = Vec::new();
    }

    pub(super) fn contains(&self, id: Commitment) -> bool {
        self.ids.binary_search(&id).is_ok()
    }

    pub(super) fn spares(&self, id: Commitment) -> bool {
        self.ids.binary_search(&id).is_ok_and(|position| {
            let after_turn = (position + self.ids.len() - self.turn) % self.ids.len();
            after_turn >= CHECKED_AGAIN_PER_OPENING
        })
    }

    fn last_checked_again(&self) -> Option<Commitment> {
        let checked = self.ids.len().min(CHECKED_AGAIN_PER_OPENING);
        let last = (self.turn + checked.checked_sub(1)?) % self.ids.len();
        self.ids.get(last).copied()
    }
}

fn unpacked(
    blocks: Vec<(Vec<Signatory>, Vec<PackedTip>)>,
) -> Result<Vec<(Commitment, TipStatement)>, Error> {
    let mut statements = Vec::new();
    for (signatories, packed) in blocks {
        for statement in packed {
            let statement = statement.open(&signatories)?;
            statements.push((statement.record().id()?, statement));
        }
    }
    Ok(statements)
}

impl<A: RowApplication> Inner<A> {
    pub(super) fn history_prover(&self) -> Result<HistoryProver, Error> {
        Ok(HistoryProver {
            device: self.config.node.public_key(),
            publisher: self.config.publisher,
            database: self
                .config
                .credentials
                .database_context(self.config.publisher)
                .map_err(credential)?
                .scope,
            genesis: self
                .config
                .manifest
                .verify_historic(self.config.publisher)
                .map_err(credential)?
                .hash(),
        })
    }

    pub(super) async fn record_opened_history(
        &self,
        proven: &ProvenHistory,
        unproven: Vec<&TipStatement>,
    ) -> Result<(), Error> {
        if !proven.intact {
            self.conn
                .execute(
                    "DELETE FROM secure_authority_state WHERE key>=? AND key<?",
                    [FIRST_KEY, PAST_LAST_KEY],
                )
                .await?;
        }
        self.record_verified_history(unproven).await?;
        if let Some(turn) = proven.last_checked_again() {
            authority::apply_entries(&self.conn, &[(TURN_KEY, Some(&turn))], 0).await?;
        }
        Ok(())
    }

    pub(in crate::replica) async fn record_verified_history(
        &self,
        verified: Vec<&TipStatement>,
    ) -> Result<(), Error> {
        if verified.is_empty() {
            return Ok(());
        }
        let prover = self.history_prover()?;
        let stored = collect_rows(
            self.conn
                .query(
                    "SELECT value FROM secure_authority_state WHERE key>=? AND key<? ORDER BY key DESC LIMIT 1",
                    [FIRST_KEY, PAST_LAST_KEY],
                )
                .await?,
        )
        .await?;
        let open = match stored.first().map(Vec::as_slice) {
            None => Block::first(prover),
            Some([SqlValue::Blob(bytes)]) => match SignedBlock::read(bytes) {
                Some((signed, block))
                    if block.follows(block.number, block.previous, &prover)
                        && signed.signed_by(&prover)? =>
                {
                    if block.is_full(signed.block.len()) {
                        block.next(hash(bytes))
                    } else {
                        block
                    }
                }
                _ => return Ok(()),
            },
            Some(_) => return Ok(()),
        };
        let changed = open.extended_by(verified, &self.config.node)?;
        let entries: Vec<_> = changed
            .iter()
            .map(|(key, stored)| (key.as_str(), Some(stored.as_slice())))
            .collect();
        authority::apply_entries(&self.conn, &entries, 0).await?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn blocks_signed_by(
    signer: &PrivateKey,
    prover: HistoryProver,
    statements: &[TipStatement],
) -> Vec<(String, Vec<u8>)> {
    Block::first(prover)
        .extended_by(statements, signer)
        .unwrap()
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn proven_statements(&self) -> usize {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let prover = inner.history_prover().unwrap();
        ProvenHistory::read(&inner.conn, prover).unwrap().ids.len()
    }
}
