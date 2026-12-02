use crate::{PrivateKey, PublicKey, Signature};
use p2panda_core::IdentityError;
use serde::{Deserialize, Deserializer, de::Error as _};
use std::{
    borrow::Borrow,
    collections::HashMap,
    hash::Hash,
    sync::{Mutex, PoisonError},
};

pub(crate) struct Memo<K, V> {
    entries: Mutex<Option<HashMap<K, V>>>,
    capacity: usize,
}
impl<K: Eq + Hash, V: Clone> Memo<K, V> {
    pub(crate) const fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(None),
            capacity,
        }
    }
    pub(crate) fn get_or_try<Q, E>(
        &self,
        key: &Q,
        compute: impl FnOnce() -> Result<V, E>,
    ) -> Result<V, E>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ToOwned<Owned = K> + ?Sized,
    {
        if let Some(value) = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|entries| entries.get(key))
        {
            return Ok(value.clone());
        }
        let value = compute()?;
        self.insert(key, value.clone());
        Ok(value)
    }
    fn insert<Q>(&self, key: &Q, value: V)
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ToOwned<Owned = K> + ?Sized,
    {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entries = entries.get_or_insert_with(HashMap::new);
        if entries.len() >= self.capacity && !entries.contains_key(key) {
            entries.clear();
        }
        entries.insert(key.to_owned(), value);
    }
}

const MEMOIZED_PUBLIC_KEYS: usize = 4096;
static PUBLIC_KEYS: Memo<[u8; 32], PublicKey> = Memo::new(MEMOIZED_PUBLIC_KEYS);

pub fn public_key(bytes: &[u8; 32]) -> Result<PublicKey, IdentityError> {
    PUBLIC_KEYS.get_or_try(bytes, || PublicKey::from_bytes(bytes))
}
pub fn public_key_from_slice(bytes: &[u8]) -> Result<PublicKey, IdentityError> {
    match <&[u8; 32]>::try_from(bytes) {
        Ok(bytes) => public_key(bytes),
        Err(_) => PublicKey::try_from(bytes),
    }
}

const MEMOIZED_SIGNATURES: usize = 1024;
const MAX_MEMOIZED_MESSAGE: usize = 1024;
type SignedMessage = ([u8; 32], [u8; 64], Vec<u8>);
static VERIFIED_SIGNATURES: Memo<SignedMessage, ()> = Memo::new(MEMOIZED_SIGNATURES);

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    pub(crate) static SIGNATURE_VERIFICATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn verify_uncached(key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    SIGNATURE_VERIFICATIONS.with(|count| count.set(count.get() + 1));
    key.verify(message, signature)
}
pub fn verify_signature(key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
    if message.len() > MAX_MEMOIZED_MESSAGE {
        return verify_uncached(key, message, signature);
    }
    VERIFIED_SIGNATURES
        .get_or_try(
            &(*key.as_bytes(), signature.to_bytes(), message.to_vec()),
            || {
                verify_uncached(key, message, signature)
                    .then_some(())
                    .ok_or(())
            },
        )
        .is_ok()
}
pub fn sign_remembered(key: &PrivateKey, message: &[u8]) -> Signature {
    let signature = key.sign(message);
    if message.len() <= MAX_MEMOIZED_MESSAGE {
        VERIFIED_SIGNATURES.insert(
            &(
                *key.public_key().as_bytes(),
                signature.to_bytes(),
                message.to_vec(),
            ),
            (),
        );
    }
    signature
}

pub mod decoded_public_key {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        key: &PublicKey,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(key, serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PublicKey, D::Error> {
        if deserializer.is_human_readable() {
            return PublicKey::deserialize(deserializer);
        }
        let bytes = serde_bytes::ByteBuf::deserialize(deserializer)?;
        public_key_from_slice(&bytes).map_err(|error| D::Error::custom(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PrivateKey;
    use serde::Serialize;
    use serde_bytes::ByteBuf;
    use std::cell::Cell;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Plain {
        key: PublicKey,
        other: Option<PublicKey>,
    }
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Memoized {
        #[serde(with = "decoded_public_key")]
        key: PublicKey,
        other: Option<PublicKey>,
    }
    #[derive(Serialize)]
    struct Raw {
        key: ByteBuf,
        other: Option<ByteBuf>,
    }
    #[derive(Serialize)]
    struct Listed {
        key: Vec<u8>,
        other: Option<Vec<u8>>,
    }
    #[derive(Serialize)]
    struct WithoutOther {
        key: ByteBuf,
    }

    fn off_curve() -> [u8; 32] {
        (0..=u8::MAX)
            .map(|first| {
                let mut bytes = [0; 32];
                bytes[0] = first;
                bytes
            })
            .find(|bytes| PublicKey::from_bytes(bytes).is_err())
            .expect("some y coordinate has no point")
    }
    fn outcome<T: std::fmt::Debug>(
        result: Result<T, impl std::fmt::Display>,
    ) -> Result<String, String> {
        result
            .map(|value| format!("{value:?}"))
            .map_err(|error| error.to_string())
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_memo_remembers_only_successes_and_stays_within_its_capacity() {
        let memo = Memo::<u8, u8>::new(2);
        let computed = Cell::new(0);
        let compute = |value: u8| {
            computed.set(computed.get() + 1);
            if value == 0 {
                Err("refused")
            } else {
                Ok(value)
            }
        };
        for _ in 0..2 {
            assert_eq!(memo.get_or_try(&0, || compute(0)), Err("refused"));
        }
        assert_eq!(computed.get(), 2, "a refusal is computed again every time");
        assert_eq!(memo.get_or_try(&1, || compute(1)), Ok(1));
        assert_eq!(memo.get_or_try(&1, || compute(1)), Ok(1));
        assert_eq!(computed.get(), 3, "a success is computed once");
        assert_eq!(memo.get_or_try(&2, || compute(2)), Ok(2));
        assert_eq!(memo.get_or_try(&3, || compute(3)), Ok(3));
        assert_eq!(
            memo.entries.lock().unwrap().as_ref().map(HashMap::len),
            Some(1)
        );
        assert_eq!(memo.get_or_try(&1, || compute(1)), Ok(1));
        assert_eq!(computed.get(), 6, "a full memo starts over");
        let raced = Memo::<u8, u8>::new(2);
        computed.set(0);
        assert_eq!(raced.get_or_try(&1, || compute(1)), Ok(1));
        assert_eq!(
            raced.get_or_try(&2, || {
                let first = raced.get_or_try(&2, || compute(2));
                assert_eq!(
                    raced.entries.lock().unwrap().as_ref().map(HashMap::len),
                    Some(2)
                );
                first
            }),
            Ok(2)
        );
        assert_eq!(raced.get_or_try(&1, || compute(1)), Ok(1));
        assert_eq!(
            computed.get(),
            2,
            "a raced insert of a held key into a full memo keeps the other entries"
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_memoized_key_decodes_and_refuses_exactly_like_an_uncached_one() {
        let key = PrivateKey::from_bytes(&[3; 32]).public_key();
        for bytes in [*key.as_bytes(), off_curve()] {
            for _ in 0..2 {
                assert_eq!(
                    outcome(public_key(&bytes)),
                    outcome(PublicKey::from_bytes(&bytes))
                );
            }
        }
        assert!(public_key(&off_curve()).is_err());
        for bytes in [&[1; 31][..], &[1; 33][..], &[][..]] {
            assert_eq!(
                outcome(public_key_from_slice(bytes)),
                outcome(PublicKey::try_from(bytes))
            );
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn memoized_key_fields_accept_and_refuse_the_same_encodings() {
        let key = PrivateKey::from_bytes(&[3; 32]).public_key();
        let other = PrivateKey::from_bytes(&[4; 32]).public_key();
        let raw = |key: &[u8], other: Option<&[u8]>| {
            crate::encode(&Raw {
                key: ByteBuf::from(key),
                other: other.map(ByteBuf::from),
            })
            .unwrap()
        };
        let encodings = [
            raw(key.as_bytes(), Some(other.as_bytes())),
            raw(key.as_bytes(), None),
            raw(&off_curve(), Some(other.as_bytes())),
            raw(key.as_bytes(), Some(&off_curve())),
            raw(&key.as_bytes()[..31], None),
            raw(key.as_bytes(), Some(&[0; 33])),
            crate::encode(&WithoutOther {
                key: ByteBuf::from(key.as_bytes().as_slice()),
            })
            .unwrap(),
            crate::encode(&Listed {
                key: key.as_bytes().to_vec(),
                other: Some(other.as_bytes().to_vec()),
            })
            .unwrap(),
            crate::encode(&Listed {
                key: key.as_bytes()[..31].to_vec(),
                other: None,
            })
            .unwrap(),
            crate::encode(&Listed {
                key: off_curve().to_vec(),
                other: None,
            })
            .unwrap(),
            crate::encode(&(key, Some(other))).unwrap(),
            crate::encode(&key).unwrap(),
        ];
        for bytes in &encodings {
            for _ in 0..2 {
                let plain = p2panda_core::cbor::decode_cbor::<Plain, _>(bytes.as_slice());
                let memoized = p2panda_core::cbor::decode_cbor::<Memoized, _>(bytes.as_slice());
                assert_eq!(
                    outcome(plain.as_ref().map(|plain| (plain.key, plain.other))),
                    outcome(
                        memoized
                            .as_ref()
                            .map(|memoized| (memoized.key, memoized.other))
                    ),
                    "{bytes:?}"
                );
                if let Ok(memoized) = memoized {
                    assert_eq!(
                        crate::encode(&memoized).unwrap(),
                        crate::encode(&plain.unwrap()).unwrap()
                    );
                }
            }
        }
        let text = serde_json::to_string(&Plain {
            key,
            other: Some(other),
        })
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Memoized>(&text).unwrap(),
            Memoized {
                key,
                other: Some(other)
            }
        );
        assert_eq!(
            serde_json::to_string(&Memoized { key, other: None }).unwrap(),
            serde_json::to_string(&Plain { key, other: None }).unwrap()
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_signature_signed_here_verifies_without_checking_it_again_and_nothing_else_does() {
        let signer = PrivateKey::from_bytes(&[8; 32]);
        let key = signer.public_key();
        let checks = || SIGNATURE_VERIFICATIONS.with(std::cell::Cell::get);
        let message = b"rocky.signed-here";
        let signature = sign_remembered(&signer, message);
        assert_eq!(
            signature,
            signer.sign(message),
            "signing stays deterministic"
        );
        let before = checks();
        assert!(verify_signature(&key, message, &signature));
        assert_eq!(
            checks(),
            before,
            "a signature signed here is remembered as verified"
        );
        let mut forged = signature.to_bytes();
        forged[0] ^= 1;
        let forged = Signature::from_bytes(&forged);
        let stranger = PrivateKey::from_bytes(&[9; 32]).public_key();
        assert!(!verify_signature(&key, message, &forged));
        assert!(!verify_signature(
            &key,
            b"rocky.signed-elsewhere",
            &signature
        ));
        assert!(!verify_signature(&stranger, message, &signature));
        assert_eq!(checks(), before + 3, "anything else is still checked");
        let long = vec![7; MAX_MEMOIZED_MESSAGE + 1];
        let signature = sign_remembered(&signer, &long);
        let before = checks();
        assert!(verify_signature(&key, &long, &signature));
        assert_eq!(checks(), before + 1, "an unmemoized message is checked");
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_memoized_signature_check_refuses_whatever_an_uncached_one_refuses() {
        let signer = PrivateKey::from_bytes(&[5; 32]);
        let key = signer.public_key();
        let stranger = PrivateKey::from_bytes(&[6; 32]).public_key();
        let long = vec![7; MAX_MEMOIZED_MESSAGE + 1];
        for message in [&b"rocky.memo"[..], &long[..]] {
            let signature = signer.sign(message);
            let mut forged = signature.to_bytes();
            forged[0] ^= 1;
            let forged = Signature::from_bytes(&forged);
            for _ in 0..2 {
                assert!(verify_signature(&key, message, &signature));
                assert!(!verify_signature(&key, b"rocky.other", &signature));
                assert!(!verify_signature(&stranger, message, &signature));
                assert!(!verify_signature(&key, message, &forged));
            }
        }
    }
}
