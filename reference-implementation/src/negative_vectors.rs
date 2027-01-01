//! Test vectors for inputs that must be rejected

use crate::error::Error;
use crate::group::{NominalGroup, P256, P384, P521, X25519};
use crate::hybrid::HybridKem;
use crate::kem::{EncapsDerand, MlKem768, MlKem1024, PqKem};
use crate::test_vectors::{Purpose, random};
use crate::{MlKem768P256, MlKem768X25519, MlKem1024P384, MlKem1024P521};
use hex_literal::hex;
use serde::{Deserialize, Serialize};

/// The input to an operation that must fail
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum Input {
    Encaps {
        #[serde(with = "hex::serde")]
        encapsulation_key: Vec<u8>,

        #[serde(with = "hex::serde")]
        randomness: Vec<u8>,
    },

    Decaps {
        #[serde(with = "hex::serde")]
        decapsulation_key: Vec<u8>,

        #[serde(with = "hex::serde")]
        ciphertext: Vec<u8>,
    },
}

/// Test vector for an operation that must fail
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NegativeTestVector {
    pub description: String,

    #[serde(flatten)]
    pub input: Input,
}

impl NegativeTestVector {
    fn new<K: HybridKem>(description: &str, input: Input, expected: Error) -> Self {
        let vector = Self {
            description: description.to_string(),
            input,
        };

        // Make sure that the operation fails for the reason we intended
        assert_eq!(vector.run::<K>(), Err(expected), "{}", description);
        vector
    }

    /// Perform the operation.  The vector passes if this returns an error.
    pub fn run<K: HybridKem>(&self) -> Result<(), Error> {
        match &self.input {
            Input::Encaps {
                encapsulation_key,
                randomness,
            } => K::encaps_derand(encapsulation_key, randomness).map(|_| ()),
            Input::Decaps {
                decapsulation_key,
                ciphertext,
            } => K::decaps(decapsulation_key, ciphertext).map(|_| ()),
        }
    }
}

/// Complete collection of negative test vectors for all hybrid KEM instances
#[derive(Debug, Serialize, Deserialize)]
pub struct NegativeTestVectors {
    pub mlkem768_p256: Vec<NegativeTestVector>,
    pub mlkem768_x25519: Vec<NegativeTestVector>,
    pub mlkem1024_p384: Vec<NegativeTestVector>,
    pub mlkem1024_p521: Vec<NegativeTestVector>,
}

/// Generates negative vectors by replacing parts of the inputs to otherwise valid operations
struct Generator<K, PQ, T> {
    dk: Vec<u8>,
    ek: Vec<u8>,
    randomness: Vec<u8>,
    ct: Vec<u8>,
    _phantom: core::marker::PhantomData<(K, PQ, T)>,
}

impl<K: HybridKem, PQ: PqKem + EncapsDerand, T: NominalGroup> Generator<K, PQ, T> {
    fn new() -> Self {
        let seed = random(Purpose::Generate, 0, K::SEED_SIZE);
        let randomness = random(Purpose::Encaps, 0, K::RANDOMNESS_SIZE);
        let (dk, ek, _) = K::derive_key_pair(&seed).unwrap();
        let (_ss, ct) = K::encaps_derand(&ek, &randomness).unwrap();
        Self {
            dk,
            ek,
            randomness,
            ct,
            _phantom: Default::default(),
        }
    }

    fn encaps(&self, description: &str, ek_t: &[u8], expected: Error) -> NegativeTestVector {
        let input = Input::Encaps {
            encapsulation_key: [&self.ek[..PQ::ENCAPSULATION_KEY_SIZE], ek_t].concat(),
            randomness: self.randomness.clone(),
        };
        NegativeTestVector::new::<K>(description, input, expected)
    }

    fn encaps_randomness(&self, description: &str, randomness_t: &[u8]) -> NegativeTestVector {
        let input = Input::Encaps {
            encapsulation_key: self.ek.clone(),
            randomness: [&self.randomness[..PQ::RANDOMNESS_SIZE], randomness_t].concat(),
        };
        NegativeTestVector::new::<K>(description, input, Error::RandomScalarFailure)
    }

    fn decaps(&self, description: &str, ct_t: &[u8], expected: Error) -> NegativeTestVector {
        let input = Input::Decaps {
            decapsulation_key: self.dk.clone(),
            ciphertext: [&self.ct[..PQ::CIPHERTEXT_SIZE], ct_t].concat(),
        };
        NegativeTestVector::new::<K>(description, input, expected)
    }

    /// `unreduced` is an encoding of a valid point, except that p has been added to X
    fn nist_curve_vectors(&self, unreduced: &[u8]) -> Vec<NegativeTestVector> {
        // The only valid values of Y for a given X are Y and p - Y, so changing the low bit of Y
        // results in a point that is not on the curve
        let mut ek_off_curve = self.ek[PQ::ENCAPSULATION_KEY_SIZE..].to_vec();
        *ek_off_curve.last_mut().unwrap() ^= 1;

        let ct_t = self.ct[PQ::CIPHERTEXT_SIZE..].to_vec();

        let mut ct_off_curve = ct_t.clone();
        *ct_off_curve.last_mut().unwrap() ^= 1;

        let mut ct_bad_prefix = ct_t.clone();
        ct_bad_prefix[0] = 0x02;

        let ct_zero = vec![0; T::ELEMENT_SIZE];

        let err = Error::InvalidElement;
        vec![
            self.encaps("ek_T is not on the curve", &ek_off_curve, err),
            self.decaps("ct_T is not on the curve", &ct_off_curve, err),
            self.decaps("ct_T has X coordinate >= p", unreduced, err),
            self.decaps("ct_T has first byte 0x02", &ct_bad_prefix, err),
            self.decaps("ct_T is all zero", &ct_zero, err),
        ]
    }
}

// The points with X = 0, encoded with X = p.  An implementation that reduces X modulo p instead
// of rejecting it would accept these.
const P256_UNREDUCED: [u8; 65] = hex!(
    "04"
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
    "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4"
);
const P384_UNREDUCED: [u8; 97] = hex!(
    "04"
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
    "ffffffff0000000000000000ffffffff"
    "3cf99ef04f51a5ea630ba3f9f960dd593a14c9be39fd2bd215d3b4b08aaaf86b"
    "bf927f2c46e52ab06fb742b8850e521e"
);
const P521_UNREDUCED: [u8; 133] = hex!(
    "04"
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "00d20ec9fea6b577c10d26ca1bb446f40b299e648b1ad508aad068896fee3f8e61"
    "4bc63054d5772bf01a65d412e0bcaa8e965d2f5d332d7f39f846d440ae001f4f87"
);

const P256_ORDER: [u8; 32] =
    hex!("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
const P384_ORDER: [u8; 48] = hex!(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973"
);
const P521_ORDER: [u8; 66] = hex!(
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
);

// The encodings of points of small order on Curve25519 and its twist, with the most significant
// bit of the last byte clear.  X25519 ignores this bit, so there is another encoding of each
// point with the bit set.
const X25519_SMALL_ORDER: [(&str, [u8; 32]); 7] = [
    (
        "u = 0",
        hex!("0000000000000000000000000000000000000000000000000000000000000000"),
    ),
    (
        "u = 1",
        hex!("0100000000000000000000000000000000000000000000000000000000000000"),
    ),
    (
        "u of order 8 (first value)",
        hex!("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    ),
    (
        "u of order 8 (second value)",
        hex!("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    ),
    (
        "u = p - 1",
        hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ),
    (
        "u = p",
        hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ),
    (
        "u = p + 1",
        hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ),
];

impl NegativeTestVectors {
    pub fn generate() -> Self {
        let p256 = Generator::<MlKem768P256, MlKem768, P256>::new();
        let mut mlkem768_p256 = p256.nist_curve_vectors(&P256_UNREDUCED);
        mlkem768_p256.push(p256.encaps_randomness(
            "all four candidate scalars are rejected",
            &[[0x00; 32], P256_ORDER, [0xff; 32], P256_ORDER].concat(),
        ));

        let p384 = Generator::<MlKem1024P384, MlKem1024, P384>::new();
        let mut mlkem1024_p384 = p384.nist_curve_vectors(&P384_UNREDUCED);
        mlkem1024_p384.push(p384.encaps_randomness(
            "the only candidate scalar is equal to the group order",
            &P384_ORDER,
        ));
        mlkem1024_p384
            .push(p384.encaps_randomness("the only candidate scalar is zero", &[0x00; 48]));

        let p521 = Generator::<MlKem1024P521, MlKem1024, P521>::new();
        let mut mlkem1024_p521 = p521.nist_curve_vectors(&P521_UNREDUCED);
        mlkem1024_p521.push(p521.encaps_randomness(
            "the only candidate scalar is equal to the group order",
            &P521_ORDER,
        ));
        mlkem1024_p521
            .push(p521.encaps_randomness("the only candidate scalar is zero", &[0x00; 66]));
        let mut masked_to_order = P521_ORDER;
        masked_to_order[0] = 0xff;
        mlkem1024_p521.push(p521.encaps_randomness(
            "the only candidate scalar is equal to the group order after masking",
            &masked_to_order,
        ));

        let x25519 = Generator::<MlKem768X25519, MlKem768, X25519>::new();
        let err = Error::AllZeroSharedSecret;
        let mut mlkem768_x25519 = vec![x25519.encaps(
            "ek_T has u of order 8 (first value)",
            &X25519_SMALL_ORDER[2].1,
            err,
        )];
        for (name, point) in X25519_SMALL_ORDER {
            mlkem768_x25519.push(x25519.decaps(&format!("ct_T has {}", name), &point, err));
        }
        for (name, mut point) in X25519_SMALL_ORDER {
            point[31] |= 0x80;
            let description = format!("ct_T has {}, top bit set", name);
            mlkem768_x25519.push(x25519.decaps(&description, &point, err));
        }

        Self {
            mlkem768_p256,
            mlkem768_x25519,
            mlkem1024_p384,
            mlkem1024_p521,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn round_trip() {
        // Generation verifies that each vector fails with the expected error
        let vectors = NegativeTestVectors::generate();
        let serialized = serde_json::to_string(&vectors).unwrap();
        let vectors: NegativeTestVectors = serde_json::from_str(&serialized).unwrap();

        for vector in vectors.mlkem768_p256 {
            assert!(vector.run::<MlKem768P256>().is_err());
        }
        for vector in vectors.mlkem768_x25519 {
            assert!(vector.run::<MlKem768X25519>().is_err());
        }
        for vector in vectors.mlkem1024_p384 {
            assert!(vector.run::<MlKem1024P384>().is_err());
        }
        for vector in vectors.mlkem1024_p521 {
            assert!(vector.run::<MlKem1024P521>().is_err());
        }
    }
}
