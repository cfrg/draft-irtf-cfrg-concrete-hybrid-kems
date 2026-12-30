use crate::error::Error;
use hybrid_array::typenum::Unsigned;
use ml_kem::{
    EncapsulateDeterministic, EncodedSizeUser, KemCore,
    kem::{Decapsulate, Encapsulate},
};
use rand::{CryptoRng, Rng};

pub type Seed = Vec<u8>;
pub type EncapsulationKey = Vec<u8>;
pub type DecapsulationKey = Vec<u8>;
pub type Ciphertext = Vec<u8>;
pub type SharedSecret = Vec<u8>;

pub trait SeedSize {
    const SEED_SIZE: usize;
}

pub trait SharedSecretSize {
    const SHARED_SECRET_SIZE: usize;
}

pub trait Kem: SeedSize + SharedSecretSize {
    const ENCAPSULATION_KEY_SIZE: usize;
    const DECAPSULATION_KEY_SIZE: usize;
    const CIPHERTEXT_SIZE: usize;

    // Additional information about derived keys (e.g., subkeys)
    type KeyInfo;

    fn derive_key_pair(
        seed: &[u8],
    ) -> Result<(DecapsulationKey, EncapsulationKey, Self::KeyInfo), Error>;
    fn encaps(
        ek: &EncapsulationKey,
        rng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret, Ciphertext), Error>;
    fn decaps(dk: &DecapsulationKey, ct: &Ciphertext) -> Result<SharedSecret, Error>;

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
    ) -> Result<(DecapsulationKey, EncapsulationKey, Self::KeyInfo), Error> {
        let mut seed = vec![0; Self::SEED_SIZE];
        rng.fill(seed.as_mut_slice());
        Self::derive_key_pair(&seed)
    }
}

pub trait EncapsDerand: Kem {
    const RANDOMNESS_SIZE: usize;

    fn encaps_derand(
        ek: &EncapsulationKey,
        randomness: &[u8],
    ) -> Result<(SharedSecret, Ciphertext), Error>;
}

/// Marker trait for traditional KEMs
pub trait TKem: Kem {}

/// Marker trait for post-quantum KEMs
pub trait PqKem: Kem {}

macro_rules! define_ml_kem {
    ($mlkem:ident, $params:ty) => {
        pub struct $mlkem;

        impl $mlkem {
            // The encapsulation key check in Section 7.2 of FIPS 203.  Decoding reduces
            // coefficients modulo q, so a key with an out-of-range coefficient does not
            // re-encode to the same value.
            fn check_encapsulation_key(
                ek: &EncapsulationKey,
            ) -> Result<ml_kem::kem::EncapsulationKey<$params>, Error> {
                let encoded = ek.as_slice().try_into().map_err(|_| Error::InvalidLength)?;
                let ek_inner = ml_kem::kem::EncapsulationKey::<$params>::from_bytes(encoded);
                if ek_inner.as_bytes().as_slice() != ek.as_slice() {
                    return Err(Error::InvalidEncapsulationKey);
                }
                Ok(ek_inner)
            }
        }

        // Implementation of the bis traits
        impl SeedSize for $mlkem {
            const SEED_SIZE: usize = 64;
        }

        impl SharedSecretSize for $mlkem {
            const SHARED_SECRET_SIZE: usize = 32;
        }

        impl Kem for $mlkem {
            const ENCAPSULATION_KEY_SIZE: usize =
                <<ml_kem::$mlkem as KemCore>::EncapsulationKey as EncodedSizeUser>::EncodedSize::USIZE;
            const DECAPSULATION_KEY_SIZE: usize = 64;
            const CIPHERTEXT_SIZE: usize = <ml_kem::$mlkem as KemCore>::CiphertextSize::USIZE;

            type KeyInfo = ();

            fn derive_key_pair(
                seed: &[u8],
            ) -> Result<(DecapsulationKey, EncapsulationKey, Self::KeyInfo), Error> {
                use ml_kem::$mlkem;

                assert_eq!(seed.len(), Self::SEED_SIZE);
                let (_dk_inner, ek_inner) = $mlkem::from_seed(seed.try_into().unwrap());

                let ek = ek_inner.as_bytes().as_slice().to_vec();
                Ok((seed.to_vec(), ek, ()))
            }

            fn encaps(
                ek: &EncapsulationKey,
                rng: &mut impl rand::CryptoRng,
            ) -> Result<(SharedSecret, Ciphertext), Error> {
                let ek_inner = $mlkem::check_encapsulation_key(ek)?;
                let (ct_inner, ss_inner) = ek_inner
                    .encapsulate(rng)
                    .expect("Encapsulation failed");

                let ss = ss_inner.as_slice().to_vec();
                let ct = ct_inner.as_slice().to_vec();

                Ok((ss, ct))
            }

            fn decaps(
                dk: &DecapsulationKey,
                ct: &Ciphertext,
            ) -> Result<SharedSecret, Error> {
                use ml_kem::$mlkem;

                assert_eq!(dk.len(), Self::DECAPSULATION_KEY_SIZE);
                if ct.len() != Self::CIPHERTEXT_SIZE {
                    return Err(Error::InvalidLength);
                }
                let (dk_inner, _ek_inner) = $mlkem::from_seed(dk.as_slice().try_into().unwrap());

                let ct_inner = ml_kem::Ciphertext::<$mlkem>::try_from(ct.as_slice()).expect("Invalid CT");
                let ss_inner = dk_inner
                    .decapsulate(&ct_inner)
                    .expect("Decapsulation failed");

                Ok(ss_inner.as_slice().to_vec())
            }
        }

        impl PqKem for $mlkem {}

        impl EncapsDerand for $mlkem {
            const RANDOMNESS_SIZE: usize = 32;

            fn encaps_derand(
                ek: &EncapsulationKey,
                randomness: &[u8],
            ) -> Result<(SharedSecret, Ciphertext), Error> {
                assert_eq!(randomness.len(), Self::RANDOMNESS_SIZE);

                let m = ml_kem::B32::try_from(randomness).expect("Invalid randomness length");

                let ek_inner = $mlkem::check_encapsulation_key(ek)?;
                let (ct_inner, ss_inner) = ek_inner
                    .encapsulate_deterministic(&m)
                    .expect("Deterministic encapsulation failed");

                let ct = ct_inner.as_slice().to_vec();
                let ss = ss_inner.as_slice().to_vec();

                Ok((ss, ct))
            }
        }
    }
}

define_ml_kem! { MlKem512, ml_kem::MlKem512Params }
define_ml_kem! { MlKem768, ml_kem::MlKem768Params }
define_ml_kem! { MlKem1024, ml_kem::MlKem1024Params }

#[cfg(test)]
pub mod test {
    use super::*;

    fn test_deterministic_derivation<K: Kem>() {
        // Create test seed
        let seed: Vec<u8> = (0..K::SEED_SIZE)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(13))
            .collect();

        // Test deterministic key derivation
        let (dk1, ek1, _) = K::derive_key_pair(&seed).unwrap();
        let (dk2, ek2, _) = K::derive_key_pair(&seed).unwrap();

        assert_eq!(
            ek1, ek2,
            "Deterministic key derivation should produce same encapsulation key"
        );
        assert_eq!(
            dk1, dk2,
            "Deterministic key derivation should produce same decapsulation key"
        );

        // Test key sizes
        assert_eq!(
            dk1.len(),
            K::DECAPSULATION_KEY_SIZE,
            "Decapsulation key size mismatch"
        );
        assert_eq!(
            ek1.len(),
            K::ENCAPSULATION_KEY_SIZE,
            "Encapsulation key size mismatch"
        );
    }

    fn test_roundtrip<K: Kem>() {
        use rand::Rng;
        let mut rng = rand::rng();

        // Generate key pair
        let mut seed = vec![0u8; K::SEED_SIZE];
        rng.fill(seed.as_mut_slice());
        let (dk, ek, _) = K::derive_key_pair(&seed).unwrap();

        // Test encapsulation
        let (ss1, ct) = K::encaps(&ek, &mut rng).unwrap();

        // Test sizes
        assert_eq!(ct.len(), K::CIPHERTEXT_SIZE, "Ciphertext size mismatch");
        assert_eq!(
            ss1.len(),
            K::SHARED_SECRET_SIZE,
            "Shared secret size mismatch"
        );

        // Test decapsulation
        let ss2 = K::decaps(&dk, &ct).unwrap();

        assert_eq!(
            ss1, ss2,
            "Encapsulation and decapsulation should produce same shared secret"
        );

        // Test that different encapsulations produce different ciphertexts (with very high probability)
        let (_ss3, ct3) = K::encaps(&ek, &mut rng).unwrap();
        let (_ss4, ct4) = K::encaps(&ek, &mut rng).unwrap();

        // With proper randomness, ciphertexts should be different
        assert_ne!(
            ct3, ct4,
            "Different encapsulations should produce different ciphertexts"
        );
    }

    pub fn test_deterministic_encaps<K: Kem + EncapsDerand>() {
        // Generate key pair
        let seed = vec![1u8; K::SEED_SIZE];
        let (dk, ek, _) = K::derive_key_pair(&seed).unwrap();

        // Create deterministic randomness
        let randomness = vec![42u8; K::RANDOMNESS_SIZE];

        // Test deterministic encapsulation
        let (ss1, ct1) = K::encaps_derand(&ek, &randomness).unwrap();
        let (ss2, ct2) = K::encaps_derand(&ek, &randomness).unwrap();

        assert_eq!(
            ct1, ct2,
            "Deterministic encapsulation should produce same ciphertext"
        );
        assert_eq!(
            ss1, ss2,
            "Deterministic encapsulation should produce same shared secret"
        );

        // Test sizes
        assert_eq!(ct1.len(), K::CIPHERTEXT_SIZE, "Ciphertext size mismatch");
        assert_eq!(
            ss1.len(),
            K::SHARED_SECRET_SIZE,
            "Shared secret size mismatch"
        );

        // Test that it decapsulates correctly
        let ss3 = K::decaps(&dk, &ct1).unwrap();

        assert_eq!(
            ss1, ss3,
            "Deterministic encapsulation should be compatible with decapsulation"
        );

        // Test that different randomness produces different outputs
        let randomness2 = vec![43u8; K::RANDOMNESS_SIZE];
        let (ss4, ct4) = K::encaps_derand(&ek, &randomness2).unwrap();

        assert_ne!(
            ct1, ct4,
            "Different randomness should produce different ciphertext"
        );
        assert_ne!(
            ss1, ss4,
            "Different randomness should produce different shared secret"
        );
    }

    pub fn test_all<K: Kem + EncapsDerand>() {
        test_deterministic_derivation::<K>();
        test_roundtrip::<K>();
        test_deterministic_encaps::<K>();
    }

    fn test_invalid_encapsulation_key<K: Kem + EncapsDerand>() {
        let (_dk, ek, _) = K::derive_key_pair(&vec![0; K::SEED_SIZE]).unwrap();
        let randomness = vec![0; K::RANDOMNESS_SIZE];

        // Set the first coefficient to 0xfff, which is greater than q
        let mut bad = ek.clone();
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert_eq!(
            K::encaps_derand(&bad, &randomness),
            Err(Error::InvalidEncapsulationKey)
        );
        assert_eq!(
            K::encaps(&bad, &mut rand::rng()),
            Err(Error::InvalidEncapsulationKey)
        );

        let short = ek[1..].to_vec();
        assert_eq!(
            K::encaps_derand(&short, &randomness),
            Err(Error::InvalidLength)
        );
    }

    #[test]
    fn invalid_encapsulation_key() {
        test_invalid_encapsulation_key::<MlKem512>();
        test_invalid_encapsulation_key::<MlKem768>();
        test_invalid_encapsulation_key::<MlKem1024>();
    }

    #[test]
    fn mlkem512() {
        test_all::<MlKem512>();
    }

    #[test]
    fn mlkem768() {
        test_all::<MlKem768>();
    }

    #[test]
    fn mlkem1024() {
        test_all::<MlKem1024>();
    }
}
