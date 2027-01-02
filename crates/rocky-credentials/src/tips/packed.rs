use super::{ChainLink, Commitment, CredentialChain, Endorsement, Error, denied};
use crate::{Certificate, Signature};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signatory {
    chain: CredentialChain,
    certificate: Option<Certificate>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packed<T> {
    #[serde(with = "rocky_core::byte_arrays::one")]
    id: Commitment,
    statement: T,
    link: Option<ChainLink>,
    signatory: u32,
    signature: Signature,
}

impl<T> Packed<T> {
    pub(crate) fn of(
        id: Commitment,
        statement: T,
        link: Option<ChainLink>,
        endorsement: &Endorsement,
        signatories: &mut Vec<Signatory>,
    ) -> Result<Self, Error> {
        let attestation = endorsement.attestation();
        let known = signatories.iter().position(|known| {
            known.chain == endorsement.chain
                && known.certificate.as_ref() == attestation.certificate()
        });
        let signatory = known.unwrap_or_else(|| {
            signatories.push(Signatory {
                chain: endorsement.chain.clone(),
                certificate: attestation.certificate().cloned(),
            });
            signatories.len() - 1
        });
        Ok(Self {
            id,
            statement,
            link,
            signatory: u32::try_from(signatory).map_err(|_| denied("too many signatories"))?,
            signature: attestation.signature(),
        })
    }

    pub(crate) fn open(
        self,
        signatories: &[Signatory],
    ) -> Result<(Commitment, T, Option<ChainLink>, Endorsement), Error> {
        let signatory = usize::try_from(self.signatory)
            .ok()
            .and_then(|at| signatories.get(at))
            .ok_or_else(|| denied("unknown signatory"))?;
        let endorsement = Endorsement::attested_by(
            signatory.chain.clone(),
            signatory.certificate.clone(),
            self.signature,
        );
        Ok((self.id, self.statement, self.link, endorsement))
    }
}
