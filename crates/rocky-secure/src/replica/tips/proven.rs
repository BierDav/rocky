use super::*;
use rocky_credentials::Signature;

const IDS_PER_BLOCK: usize = 256;
pub(crate) const CHECKED_AGAIN_PER_OPENING: usize = 64;
const LARGEST_BLOCK: usize = 16 * 1024;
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
    #[serde(with = "rocky_core::byte_arrays::each")]
    ids: Vec<Commitment>,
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
            ids: Vec::new(),
        }
    }

    fn extended_by(
        mut self,
        verified: Vec<Commitment>,
        device: &PrivateKey,
    ) -> Result<Vec<(String, Vec<u8>)>, Error> {
        let mut changed = Vec::new();
        let mut verified = verified.into_iter().peekable();
        while verified.peek().is_some() {
            let room = IDS_PER_BLOCK - self.ids.len();
            self.ids.extend(verified.by_ref().take(room));
            let stored = self.sign(device)?;
            let hash = hash(&stored);
            changed.push((key(self.number), stored));
            self = self.next(hash);
        }
        Ok(changed)
    }

    fn sign(&self, device: &PrivateKey) -> Result<Vec<u8>, Error> {
        let block = encode(self)?;
        let signature = device.sign(&signing_bytes(&block)?);
        encode(&SignedBlock { block, signature })
    }

    fn follows(&self, number: u64, previous: Option<Commitment>, prover: &HistoryProver) -> bool {
        self.rules == rules()
            && self.prover == *prover
            && self.number == number
            && self.previous == previous
            && (1..=IDS_PER_BLOCK).contains(&self.ids.len())
    }

    fn next(self, previous: Commitment) -> Self {
        Self {
            number: self.number + 1,
            previous: Some(previous),
            ids: Vec::new(),
            ..self
        }
    }
}

impl SignedBlock {
    fn read(stored: &[u8]) -> Option<(Self, Block)> {
        let signed: Self = decode_bounded(stored, LARGEST_BLOCK).ok()?;
        let block = decode_bounded(&signed.block, LARGEST_BLOCK).ok()?;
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
    intact: bool,
    turn: usize,
}

impl ProvenHistory {
    pub(super) fn read(conn: &ScopedConnection, prover: HistoryProver) -> Result<Self, Error> {
        let unproven = |intact| Self {
            prover,
            ids: Vec::new(),
            intact,
            turn: 0,
        };
        let mut ids = Vec::new();
        let mut previous = None;
        let mut last = None;
        let mut number = 0;
        let mut intact = true;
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
                            .filter(|(_, block)| block.follows(number, previous, &prover))
                            .map(|(signed, block)| (signed, block, hash(stored)))
                    }
                    _ => None,
                };
                match block {
                    Some((signed, block, hash)) => {
                        ids.extend(block.ids);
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
            return Ok(unproven(intact));
        };
        ids.sort_unstable();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) || !last.signed_by(&prover)? {
            return Ok(unproven(false));
        }
        let turn = match authority::read_entry_now(conn.connection(), TURN_KEY) {
            Ok(Some((bytes, _))) => ids.partition_point(|id| id.as_slice() <= bytes.as_slice()),
            _ => 0,
        };
        Ok(Self {
            prover,
            turn: turn % ids.len(),
            ids,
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
        Self {
            prover: self.prover,
            ids: Vec::new(),
            intact: false,
            turn: 0,
        }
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
        unproven: Vec<Commitment>,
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
        verified: Vec<Commitment>,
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
                    if block.ids.len() < IDS_PER_BLOCK {
                        block
                    } else {
                        block.next(hash(bytes))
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
    ids: Vec<Commitment>,
) -> Vec<(String, Vec<u8>)> {
    Block::first(prover).extended_by(ids, signer).unwrap()
}

#[cfg(test)]
impl<A: RowApplication> EncryptedReplica<A> {
    pub(crate) async fn proven_statements(&self) -> usize {
        let inner = self.inner.lock(crate::replica::Class::Background).await;
        let prover = inner.history_prover().unwrap();
        ProvenHistory::read(&inner.conn, prover).unwrap().ids.len()
    }
}
