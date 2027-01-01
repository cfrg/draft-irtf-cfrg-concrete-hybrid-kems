//! Test vector data structures for serialization

use crate::error::Error;
use crate::group::{NominalGroup, P256};
use crate::hybrid::HybridKem;
use crate::kem::{EncapsDerand, MlKem768, SeedSize};
use crate::prg::{Prg, Shake256};
use crate::MlKem768P256;
use hex_literal::hex;
use serde::{Deserialize, Serialize};

/// The order of the P-256 group, as a big-endian integer
const P256_ORDER: [u8; 32] =
    hex!("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

/// The smallest seed (as a big-endian integer) for which MLKEM768-P256 key generation rejects
/// its first candidate scalar.  This was found by exhaustive search; about one seed in 2^32 has
/// this property.
const P256_KEYGEN_REJECTION_SEED: [u8; 32] =
    hex!("00000000000000000000000000000000000000000000000000000001e3659557");

/// An enumeration of the ways test vector validation can fail
#[derive(Debug)]
pub enum VerifyError {
    Kem(Error),
    EncapsulationKey(Vec<u8>, Vec<u8>),
    DecapsulationKey(Vec<u8>, Vec<u8>),
    Ciphertext(Vec<u8>, Vec<u8>),
    SharedSecretEncaps(Vec<u8>, Vec<u8>),
    SharedSecretDecaps(Vec<u8>, Vec<u8>),
}

impl From<Error> for VerifyError {
    fn from(err: Error) -> Self {
        VerifyError::Kem(err)
    }
}

/// Test vector for a hybrid KEM instance
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridKemTestVector {
    #[serde(with = "hex::serde")]
    pub seed: Vec<u8>,

    #[serde(with = "hex::serde")]
    pub randomness: Vec<u8>,

    #[serde(with = "hex::serde")]
    pub encapsulation_key: Vec<u8>,

    #[serde(with = "hex::serde")]
    pub decapsulation_key: Vec<u8>,

    #[serde(with = "hex::serde")]
    pub decapsulation_key_pq: Vec<u8>,

    #[serde(with = "hex::serde")]
    pub decapsulation_key_t: Vec<u8>,

    #[serde(with = "hex::serde")]
    pub ciphertext: Vec<u8>,

    #[serde(with = "hex::serde")]
    pub shared_secret: Vec<u8>,
}

/// The operation that a pseudorandom test input is used for
pub(crate) enum Purpose {
    Generate,
    Encaps,
}

impl AsRef<str> for Purpose {
    fn as_ref(&self) -> &str {
        match self {
            Purpose::Generate => "Generate",
            Purpose::Encaps => "Encaps",
        }
    }
}

/// Generate non-repeating pseudorandom inputs, so that reading the wrong bytes, or reading the
/// right bytes in the wrong order, changes the result of the operation.
pub(crate) fn random(purpose: Purpose, index: u8, size: usize) -> Vec<u8> {
    let mut randomness = vec![0; size];
    let input = [b"Hybrid KEM Test", purpose.as_ref().as_bytes(), &[index]].concat();
    Shake256::generate(&input, &mut randomness);
    randomness
}

impl HybridKemTestVector {
    pub fn generate<K: HybridKem>(index: u8) -> Self {
        let seed = random(Purpose::Generate, index, K::SEED_SIZE);
        let randomness = random(Purpose::Encaps, index, K::RANDOMNESS_SIZE);
        Self::generate_from::<K>(seed, randomness)
    }

    /// An MLKEM768-P256 vector where key generation rejects the first candidate for the
    /// traditional decapsulation key.
    pub fn generate_p256_keygen_rejection(index: u8) -> Self {
        let randomness = random(Purpose::Encaps, index, MlKem768P256::RANDOMNESS_SIZE);
        Self::generate_from::<MlKem768P256>(P256_KEYGEN_REJECTION_SEED.to_vec(), randomness)
    }

    /// An MLKEM768-P256 vector where encapsulation rejects the first two candidates for the
    /// ephemeral scalar, one because it is zero and one because it is equal to the group order.
    pub fn generate_p256_encaps_rejection(index: u8) -> Self {
        let mut randomness = random(Purpose::Encaps, index, MlKem768P256::RANDOMNESS_SIZE);

        let seed_t = &mut randomness[MlKem768::RANDOMNESS_SIZE..];
        let (candidate_0, rest) = seed_t.split_at_mut(P256::SCALAR_SIZE);
        let (candidate_1, _) = rest.split_at_mut(P256::SCALAR_SIZE);
        candidate_0.fill(0);
        candidate_1.copy_from_slice(&P256_ORDER);

        let seed = random(Purpose::Generate, index, MlKem768P256::SEED_SIZE);
        Self::generate_from::<MlKem768P256>(seed, randomness)
    }

    fn generate_from<K: HybridKem>(seed: Vec<u8>, randomness: Vec<u8>) -> Self {
        let (dk, ek, info) = K::derive_key_pair(&seed).expect("Key generation failed");
        let (ss, ct) = K::encaps_derand(&ek, &randomness).expect("Encapsulation failed");

        HybridKemTestVector {
            seed,
            randomness,
            encapsulation_key: ek,
            decapsulation_key: dk,
            decapsulation_key_pq: info.dk_pq,
            decapsulation_key_t: info.dk_t,
            ciphertext: ct,
            shared_secret: ss,
        }
    }

    pub fn verify<K: HybridKem>(&self) -> Result<(), VerifyError> {
        // Verify deterministic key generation
        let (dk, ek, _) = K::derive_key_pair(&self.seed)?;

        if dk != self.decapsulation_key {
            return Err(VerifyError::DecapsulationKey(
                dk,
                self.decapsulation_key.clone(),
            ));
        }

        if ek != self.encapsulation_key {
            return Err(VerifyError::EncapsulationKey(
                ek,
                self.encapsulation_key.clone(),
            ));
        }

        // Verify deterministic encapsulation
        let (ss, ct) = K::encaps_derand(&ek, &self.randomness)?;

        if ct != self.ciphertext {
            return Err(VerifyError::Ciphertext(ct, self.ciphertext.clone()));
        }

        if ss != self.shared_secret {
            return Err(VerifyError::SharedSecretEncaps(
                ss,
                self.shared_secret.clone(),
            ));
        }

        // Verify decapsulation consistency
        let ss = K::decaps(&dk, &ct)?;

        if ss != self.shared_secret {
            return Err(VerifyError::SharedSecretDecaps(
                ss,
                self.shared_secret.clone(),
            ));
        }

        Ok(())
    }
}

/// Complete test vector collection for all hybrid KEM instances
#[derive(Debug, Serialize, Deserialize)]
pub struct TestVectors {
    pub mlkem768_p256: Vec<HybridKemTestVector>,
    pub mlkem768_x25519: Vec<HybridKemTestVector>,
    pub mlkem1024_p384: Vec<HybridKemTestVector>,
    pub mlkem1024_p521: Vec<HybridKemTestVector>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MlKem1024P384, MlKem1024P521, MlKem768X25519};

    #[test]
    fn round_trip() {
        // Generate test vectors for all KEMs
        let test_vectors = TestVectors {
            mlkem768_p256: (0..2)
                .map(|i| HybridKemTestVector::generate::<MlKem768P256>(i))
                .collect(),
            mlkem768_x25519: (0..2)
                .map(|i| HybridKemTestVector::generate::<MlKem768X25519>(i))
                .collect(),
            mlkem1024_p384: (0..2)
                .map(|i| HybridKemTestVector::generate::<MlKem1024P384>(i))
                .collect(),
            mlkem1024_p521: (0..2)
                .map(|i| HybridKemTestVector::generate::<MlKem1024P521>(i))
                .collect(),
        };

        // JSON serialize / deserialize round trip
        let serialized = serde_json::to_string_pretty(&test_vectors).unwrap();
        let deserialized: TestVectors = serde_json::from_str(&serialized).unwrap();

        // Verify all test vectors
        for (i, vector) in deserialized.mlkem768_p256.iter().enumerate() {
            vector
                .verify::<MlKem768P256>()
                .expect(&format!("MlKem768P256 {} failed", i));
        }

        for (i, vector) in deserialized.mlkem768_x25519.iter().enumerate() {
            vector
                .verify::<MlKem768X25519>()
                .expect(&format!("MlKem768X25519 {} failed", i));
        }

        for (i, vector) in deserialized.mlkem1024_p384.iter().enumerate() {
            vector
                .verify::<MlKem1024P384>()
                .expect(&format!("MlKem1024P384 {} failed", i));
        }

        for (i, vector) in deserialized.mlkem1024_p521.iter().enumerate() {
            vector
                .verify::<MlKem1024P521>()
                .expect(&format!("MlKem1024P521 {} failed", i));
        }
    }

    #[test]
    fn p256_keygen_rejection() {
        let vector = HybridKemTestVector::generate_p256_keygen_rejection(0);
        vector.verify::<MlKem768P256>().unwrap();

        // The first candidate is out of range, and the second candidate is the one that is used
        let mut expanded = vec![0; MlKem768::SEED_SIZE + P256::SEED_SIZE];
        Shake256::generate(&vector.seed, &mut expanded);
        let seed_t = &expanded[MlKem768::SEED_SIZE..];
        assert!(seed_t[..32] >= P256_ORDER[..]);
        assert_eq!(vector.decapsulation_key_t, seed_t[32..64]);
    }

    #[test]
    fn p256_encaps_rejection() {
        let vector = HybridKemTestVector::generate_p256_encaps_rejection(0);
        vector.verify::<MlKem768P256>().unwrap();

        // The third candidate is the one that is used
        let seed_t = &vector.randomness[MlKem768::RANDOMNESS_SIZE..];
        let scalar = seed_t[64..96].to_vec();
        let ct_t = P256::exp(&P256::generator(), &scalar).unwrap();
        assert!(vector.ciphertext.ends_with(&ct_t));
    }

    #[test]
    fn encapsulation_key_mismatch() {
        // A vector with a corrupted encapsulation key fails with the matching error
        let mut vector = HybridKemTestVector::generate::<MlKem768X25519>(0);
        vector.encapsulation_key[0] ^= 0x01;

        assert!(matches!(
            vector.verify::<MlKem768X25519>(),
            Err(VerifyError::EncapsulationKey(_, _))
        ));
    }
}
