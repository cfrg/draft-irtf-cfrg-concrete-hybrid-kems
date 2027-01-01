//! Concrete Hybrid KEM Reference Implementation
//!
//! This crate provides reference implementations of concrete hybrid Key Encapsulation
//! Mechanisms (KEMs) as described in draft-irtf-cfrg-concrete-hybrid-kems.

/// Errors
pub mod error;

/// Nominal groups
pub mod group;

/// KEMs
pub mod kem;

/// KDFs
pub mod kdf;

/// PRGs
pub mod prg;

/// Definition of test vector formats, generation, and validation
pub mod test_vectors;

/// Test vectors for inputs that must be rejected
pub mod negative_vectors;

/// The hybrid KEM frameworks
pub mod hybrid;

// MLKEM768-P256
pub struct MlKem768P256Constants;

impl kem::SeedSize for MlKem768P256Constants {
    const SEED_SIZE: usize = 32;
}

impl kem::SharedSecretSize for MlKem768P256Constants {
    const SHARED_SECRET_SIZE: usize = 32;
}

impl hybrid::HybridKemConstants for MlKem768P256Constants {
    const LABEL: &'static [u8] = b"MLKEM768-P256";
}

pub type MlKem768P256 =
    hybrid::GC<kem::MlKem768, group::P256, prg::Shake256, kdf::Sha3_256, MlKem768P256Constants>;

// MLKEM768-X25519
pub struct MlKem768X25519Constants;

impl kem::SeedSize for MlKem768X25519Constants {
    const SEED_SIZE: usize = 32;
}

impl kem::SharedSecretSize for MlKem768X25519Constants {
    const SHARED_SECRET_SIZE: usize = 32;
}

impl hybrid::HybridKemConstants for MlKem768X25519Constants {
    const LABEL: &'static [u8] = br"\.//^\";
}

pub type MlKem768X25519 =
    hybrid::GC<kem::MlKem768, group::X25519, prg::Shake256, kdf::Sha3_256, MlKem768X25519Constants>;

// MLKEM1024-P384
pub struct MlKem1024P384Constants;

impl kem::SeedSize for MlKem1024P384Constants {
    const SEED_SIZE: usize = 32;
}

impl kem::SharedSecretSize for MlKem1024P384Constants {
    const SHARED_SECRET_SIZE: usize = 32;
}

impl hybrid::HybridKemConstants for MlKem1024P384Constants {
    const LABEL: &'static [u8] = b"MLKEM1024-P384";
}

pub type MlKem1024P384 =
    hybrid::GC<kem::MlKem1024, group::P384, prg::Shake256, kdf::Sha3_256, MlKem1024P384Constants>;

// MLKEM1024-P521
pub struct MlKem1024P521Constants;

impl kem::SeedSize for MlKem1024P521Constants {
    const SEED_SIZE: usize = 32;
}

impl kem::SharedSecretSize for MlKem1024P521Constants {
    const SHARED_SECRET_SIZE: usize = 32;
}

impl hybrid::HybridKemConstants for MlKem1024P521Constants {
    const LABEL: &'static [u8] = b"MLKEM1024-P521";
}

pub type MlKem1024P521 =
    hybrid::GC<kem::MlKem1024, group::P521, prg::Shake256, kdf::Sha3_256, MlKem1024P521Constants>;

#[cfg(test)]
mod test {
    use super::*;
    use hex_literal::hex;
    use kem::test::test_all;

    // Verify that the labels as done with b"" above produce the right hex values
    #[test]
    fn hybrid_labels() {
        use hybrid::HybridKemConstants;

        assert_eq!(
            MlKem768P256Constants::LABEL,
            &hex!("4d4c4b454d3736382d50323536")
        );
        assert_eq!(MlKem768X25519Constants::LABEL, &hex!("5C2E2F2F5E5C"));
        assert_eq!(
            MlKem1024P384Constants::LABEL,
            &hex!("4d4c4b454d313032342d50333834")
        );
        assert_eq!(
            MlKem1024P521Constants::LABEL,
            &hex!("4d4c4b454d313032342d50353231")
        );
    }

    #[test]
    fn mlkem768_p256() {
        test_all::<MlKem768P256>();
    }

    #[test]
    fn mlkem768_x25519() {
        test_all::<MlKem768X25519>();
    }

    #[test]
    fn mlkem1024_p384() {
        test_all::<MlKem1024P384>();
    }

    #[test]
    fn mlkem1024_p521() {
        test_all::<MlKem1024P521>();
    }

    #[test]
    fn xwing_compat() {
        use crate::test_vectors::HybridKemTestVector;
        use x_wing::{Ciphertext, Decapsulate, DecapsulationKey};

        fn array_from<const N: usize>(slice: &[u8]) -> [u8; N] {
            slice
                .try_into()
                .expect(&format!("{} != {}", N, slice.len()))
        }

        const NUM_VECTORS: u8 = 5;

        for i in 0..NUM_VECTORS {
            // Generate test vector using the library
            let vector = HybridKemTestVector::generate::<MlKem768X25519>(i);

            // Construct keys and ciphertext from bytes
            let dk = DecapsulationKey::from(array_from(&vector.decapsulation_key));
            let ct = Ciphertext::from(&array_from(&vector.ciphertext));

            // Verify that the encapsulation key produced by `dk` is correct
            let ek_bytes = dk.encapsulation_key().to_bytes().to_vec();
            assert_eq!(
                ek_bytes, vector.encapsulation_key,
                "Encapsulation key mismatch for test vector {}",
                i
            );

            // Verify decapsulation produces the expected shared secret
            let ss = dk.decapsulate(&ct).expect("Decapsulation failed");
            let ss_bytes: &[u8] = ss.as_ref();

            assert_eq!(
                ss_bytes,
                vector.shared_secret.as_slice(),
                "Shared secret mismatch for test vector {}",
                i
            );
        }
    }

    // Every low-order X25519 input is rejected by both encapsulation and decapsulation
    #[test]
    fn mlkem768_x25519_all_zero_rejected() {
        use error::Error;
        use group::test::X25519_LOW_ORDER;
        use kem::{EncapsDerand, Kem, MlKem768};

        let randomness = vec![1; MlKem768X25519::RANDOMNESS_SIZE];
        let (dk, ek, _) = MlKem768X25519::derive_key_pair(&[0; 32]).unwrap();
        let (_ss, ct) = MlKem768X25519::encaps_derand(&ek, &randomness).unwrap();

        for point in X25519_LOW_ORDER {
            for top_bit in [0x00, 0x80] {
                let mut point = point;
                point[31] |= top_bit;

                let mut bad_ek = ek.clone();
                bad_ek[MlKem768::ENCAPSULATION_KEY_SIZE..].copy_from_slice(&point);
                let result = MlKem768X25519::encaps_derand(&bad_ek, &randomness);
                assert_eq!(result, Err(Error::AllZeroSharedSecret));
                let result = MlKem768X25519::encaps(&bad_ek, &mut rand::rng());
                assert_eq!(result, Err(Error::AllZeroSharedSecret));

                let mut bad_ct = ct.clone();
                bad_ct[MlKem768::CIPHERTEXT_SIZE..].copy_from_slice(&point);
                let result = MlKem768X25519::decaps(&dk, &bad_ct);
                assert_eq!(result, Err(Error::AllZeroSharedSecret));
            }
        }
    }

    // Invalid NIST curve points are rejected by both encapsulation and decapsulation
    fn test_invalid_point<K: kem::Kem + kem::EncapsDerand>() {
        let randomness = vec![1; K::RANDOMNESS_SIZE];
        let (dk, ek, _) = K::derive_key_pair(&vec![0; K::SEED_SIZE]).unwrap();
        let (_ss, ct) = K::encaps_derand(&ek, &randomness).unwrap();

        let mut bad_ek = ek.clone();
        *bad_ek.last_mut().unwrap() ^= 1;
        let result = K::encaps_derand(&bad_ek, &randomness);
        assert_eq!(result, Err(error::Error::InvalidElement));

        let mut bad_ct = ct.clone();
        *bad_ct.last_mut().unwrap() ^= 1;
        assert_eq!(K::decaps(&dk, &bad_ct), Err(error::Error::InvalidElement));

        // Truncated inputs
        let result = K::encaps_derand(&ek[1..].to_vec(), &randomness);
        assert_eq!(result, Err(error::Error::InvalidLength));
        let result = K::decaps(&dk, &ct[1..].to_vec());
        assert_eq!(result, Err(error::Error::InvalidLength));
    }

    #[test]
    fn invalid_points_rejected() {
        test_invalid_point::<MlKem768P256>();
        test_invalid_point::<MlKem1024P384>();
        test_invalid_point::<MlKem1024P521>();
    }
}
