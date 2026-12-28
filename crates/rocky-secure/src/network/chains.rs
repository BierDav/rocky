use super::*;
use crate::wire::Chain;
use std::collections::{BTreeMap, BTreeSet};

const CARRIED_BYTES: usize = MAX_SECURE_FRAME / 2;

#[derive(Serialize, Deserialize)]
pub(super) enum ChainMessage {
    Carry { chains: Vec<Chain> },
}

#[derive(Default)]
pub(super) struct ChainTable {
    sent: BTreeSet<Commitment>,
    sent_bytes: usize,
    received_bytes: usize,
    pub(super) received: BTreeMap<Commitment, Chain>,
    #[cfg(test)]
    pub(super) withhold: bool,
}

impl ChainTable {
    pub(super) fn start_row_send(&mut self) {
        if self.sent_bytes > MAX_SECURE_FRAME {
            self.forget_sent();
        }
    }

    pub(super) fn forget_sent(&mut self) {
        self.sent.clear();
        self.sent_bytes = 0;
    }

    pub(super) fn start_row_receive(&mut self) {
        if self.received_bytes > MAX_SECURE_FRAME {
            self.forget_received();
        }
    }

    pub(super) fn forget_received(&mut self) {
        self.received.clear();
        self.received_bytes = 0;
    }
}

impl NativeSession {
    pub(super) async fn carry_chains(
        &mut self,
        frames: &mut [EncryptedFrame],
    ) -> Result<(), Error> {
        for message in self.frame_chains(frames)? {
            self.send(message).await?;
        }
        Ok(())
    }
    pub(super) fn frame_chains(
        &mut self,
        frames: &mut [EncryptedFrame],
    ) -> Result<Vec<ChainMessage>, Error> {
        let mut chains = Vec::new();
        for frame in frames {
            frame.chain()?;
            if let Some(chain) = frame.take_chain() {
                chains.push(chain);
            }
        }
        Ok(self.chain_batches(chains))
    }
    pub(super) async fn carry_credentials(&mut self, chains: Vec<Chain>) -> Result<(), Error> {
        for message in self.chain_batches(chains) {
            self.send(message).await?;
        }
        Ok(())
    }
    fn chain_batches(&mut self, chains: Vec<Chain>) -> Vec<ChainMessage> {
        let mut messages = Vec::new();
        let mut batch = Vec::new();
        let mut bytes = 0;
        for chain in chains {
            if !self.chains.sent.insert(chain.digest()) {
                continue;
            }
            #[cfg(test)]
            if self.chains.withhold {
                continue;
            }
            let size = chain.encoded_bytes;
            self.chains.sent_bytes += size;
            if !batch.is_empty() && bytes + size > CARRIED_BYTES {
                messages.push(ChainMessage::Carry {
                    chains: std::mem::take(&mut batch),
                });
                bytes = 0;
            }
            bytes += size;
            batch.push(chain);
        }
        if !batch.is_empty() {
            messages.push(ChainMessage::Carry { chains: batch });
        }
        messages
    }
    pub(super) fn learn_chains(&mut self, message: ChainMessage) {
        let ChainMessage::Carry { chains } = message;
        for chain in chains {
            let bytes = chain.encoded_bytes;
            if self.chains.received.insert(chain.digest(), chain).is_none() {
                self.chains.received_bytes += bytes;
            }
        }
    }
    pub(super) fn complete_frames(
        &self,
        frames: Vec<EncryptedFrame>,
    ) -> Result<(Vec<EncryptedFrame>, usize), Error> {
        let mut complete = Vec::with_capacity(frames.len());
        let mut incomplete = 0;
        for mut frame in frames {
            frame.take_chain();
            match self.chains.received.get(&frame.chain_digest()?) {
                Some(chain) => complete.push(frame.with_chain(chain.clone())),
                None => incomplete += 1,
            }
        }
        Ok((complete, incomplete))
    }
    pub fn carried_chain_bytes(&self) -> usize {
        self.chains.received_bytes
    }
    #[cfg(test)]
    pub(crate) fn withhold_chains(&mut self) {
        self.chains.withhold = true;
    }
}
