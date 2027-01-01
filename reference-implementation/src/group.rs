use crate::error::Error;
use crate::kem::{Seed, SeedSize, SharedSecret, SharedSecretSize};
use elliptic_curve::Curve;
use hex_literal::hex;
use hybrid_array::typenum::Unsigned;
use x25519_dalek::{PublicKey, StaticSecret};

pub type Scalar = Vec<u8>;
pub type Element = Vec<u8>;

pub trait NominalGroup: SeedSize + SharedSecretSize {
    const SCALAR_SIZE: usize;
    const ELEMENT_SIZE: usize;

    fn generator() -> Element;
    fn random_scalar(seed: &Seed) -> Result<Scalar, Error>;
    fn exp(element: &Element, scalar: &Scalar) -> Result<Element, Error>;
    fn element_to_shared_secret(element: &Element) -> Result<SharedSecret, Error>;
}

pub struct X25519;

// Implementation of the bis traits
impl SeedSize for X25519 {
    const SEED_SIZE: usize = 32;
}

impl SharedSecretSize for X25519 {
    const SHARED_SECRET_SIZE: usize = 32;
}

impl NominalGroup for X25519 {
    const SCALAR_SIZE: usize = 32;
    const ELEMENT_SIZE: usize = 32;

    fn generator() -> Element {
        // X25519 generator is 9
        hex!("0900000000000000000000000000000000000000000000000000000000000000").to_vec()
    }

    fn random_scalar(seed: &Seed) -> Result<Scalar, Error> {
        assert_eq!(seed.len(), Self::SEED_SIZE);
        Ok(seed.to_vec())
    }

    fn exp(element: &Element, scalar: &Scalar) -> Result<Element, Error> {
        if element.len() != Self::ELEMENT_SIZE {
            return Err(Error::InvalidElement);
        }
        assert_eq!(scalar.len(), Self::SCALAR_SIZE);

        let mut element_bytes = [0u8; 32];
        element_bytes.copy_from_slice(element);
        let public = PublicKey::from(element_bytes);

        let mut scalar_bytes = [0u8; 32];
        scalar_bytes.copy_from_slice(scalar);
        let secret = StaticSecret::from(scalar_bytes);

        // Compute the Diffie-Hellman operation
        let shared_secret = secret.diffie_hellman(&public);
        Ok(shared_secret.as_bytes().to_vec())
    }

    fn element_to_shared_secret(element: &Element) -> Result<SharedSecret, Error> {
        if element.len() != Self::ELEMENT_SIZE {
            return Err(Error::InvalidElement);
        }

        // Reject the all-zero value.  Every byte is examined, so that the time taken does not
        // depend on where the first non-zero byte is.
        if element.iter().fold(0, |acc, x| acc | x) == 0 {
            return Err(Error::AllZeroSharedSecret);
        }

        Ok(element.clone())
    }
}

macro_rules! define_nist_group {
    ($group:ident, $mod:ident, $nseed:literal, $curve:ident, $mask:literal) => {
        pub struct $group;

        impl SeedSize for $group {
            const SEED_SIZE: usize = $nseed;
        }

        impl SharedSecretSize for $group {
            const SHARED_SECRET_SIZE: usize = Self::SCALAR_SIZE;
        }

        impl NominalGroup for $group {
            const SCALAR_SIZE: usize = <$mod::$curve as Curve>::FieldBytesSize::USIZE;
            const ELEMENT_SIZE: usize = 1 + 2 * Self::SCALAR_SIZE;

            fn generator() -> Element {
                use $mod::{
                    AffinePoint, ProjectivePoint, elliptic_curve::Group,
                    elliptic_curve::sec1::ToEncodedPoint,
                };

                let gen_aff: AffinePoint = ProjectivePoint::generator().into();
                gen_aff.to_encoded_point(false).as_bytes().to_vec()
            }

            fn random_scalar(seed: &Seed) -> Result<Scalar, Error> {
                #[allow(unused_imports)] // Field is actually used
                use $mod::{
                    NonZeroScalar,
                    elliptic_curve::ff::{Field, PrimeField},
                };
                assert_eq!(seed.len(), Self::SEED_SIZE);

                let mut end = 0;
                loop {
                    let start = end;
                    end = end + Self::SCALAR_SIZE;

                    if end > seed.len() {
                        return Err(Error::RandomScalarFailure);
                    }

                    let scalar_bytes = &seed[start..end];
                    let mut scalar_repr = <$mod::Scalar as PrimeField>::Repr::default();
                    scalar_repr.copy_from_slice(scalar_bytes);
                    scalar_repr[0] &= $mask;

                    let Some(scalar) = $mod::Scalar::from_repr(scalar_repr).into_option() else {
                        continue;
                    };

                    if scalar.is_zero().into() {
                        continue;
                    }

                    return Ok(NonZeroScalar::new(scalar)
                        .expect("Scalar is guaranteed non-zero by previous check")
                        .to_bytes()
                        .to_vec());
                }
            }

            fn exp(element: &Element, scalar: &Scalar) -> Result<Element, Error> {
                use $mod::{
                    AffinePoint, EncodedPoint, ProjectivePoint, Scalar,
                    elliptic_curve::ops::Reduce,
                    elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint},
                };

                if element.len() != Self::ELEMENT_SIZE {
                    return Err(Error::InvalidElement);
                }
                assert_eq!(scalar.len(), Self::SCALAR_SIZE);

                // Only accept the uncompressed encoding of a point that is on the curve
                let encoded_point =
                    EncodedPoint::from_bytes(element).map_err(|_| Error::InvalidElement)?;
                let point = AffinePoint::from_encoded_point(&encoded_point)
                    .into_option()
                    .ok_or(Error::InvalidElement)?;
                let scalar_value = Scalar::reduce_bytes(scalar.as_slice().try_into().unwrap());

                // Convert to projective and back for scalar multiplication
                let proj_point = ProjectivePoint::from(point);
                let result_proj = proj_point * scalar_value;
                let result_aff: AffinePoint = result_proj.into();

                // Encode in uncompressed form
                Ok(result_aff.to_encoded_point(false).as_bytes().to_vec())
            }

            fn element_to_shared_secret(element: &Element) -> Result<SharedSecret, Error> {
                use $mod::EncodedPoint;

                if element.len() != Self::ELEMENT_SIZE {
                    return Err(Error::InvalidElement);
                }
                let encoded =
                    EncodedPoint::from_bytes(element).map_err(|_| Error::InvalidElement)?;
                let x_bytes = encoded.x().ok_or(Error::InvalidElement)?;
                Ok(x_bytes.to_vec())
            }
        }
    };
}

// The last argument is the RandomScalar bitmask applied to the first byte of each candidate
define_nist_group! { P256, p256, 128, NistP256, 0xff }
define_nist_group! { P384, p384, 48, NistP384, 0xff }
define_nist_group! { P521, p521, 66, NistP521, 0x01 }

#[cfg(test)]
pub mod test {
    use super::*;

    pub fn test_basic_ops<G: NominalGroup>() {
        // Test generator
        let generator = G::generator();
        assert_eq!(generator.len(), G::ELEMENT_SIZE, "Generator size mismatch");

        // Test scalar generation
        let seed: Vec<u8> = (0..G::SEED_SIZE)
            .map(|i| (i as u8).wrapping_mul(41).wrapping_add(29))
            .collect();

        let scalar = G::random_scalar(&seed).unwrap();
        assert_eq!(scalar.len(), G::SCALAR_SIZE, "Scalar size mismatch");

        // Test exponentiation
        let element = G::exp(&generator, &scalar).unwrap();
        assert_eq!(element.len(), G::ELEMENT_SIZE, "Element size mismatch");

        // Test shared secret extraction
        let shared_secret = G::element_to_shared_secret(&element).unwrap();
        assert_eq!(
            shared_secret.len(),
            G::SHARED_SECRET_SIZE,
            "Shared secret size mismatch"
        );
    }

    pub fn test_diffie_hellman<G: NominalGroup>() {
        let generator = G::generator();

        // Generate two scalars
        let seed_a = vec![1u8; G::SEED_SIZE];
        let seed_b = vec![2u8; G::SEED_SIZE];

        let scalar_a = G::random_scalar(&seed_a).unwrap();
        let scalar_b = G::random_scalar(&seed_b).unwrap();

        // Compute public keys
        let public_a = G::exp(&generator, &scalar_a).unwrap();
        let public_b = G::exp(&generator, &scalar_b).unwrap();

        // Compute shared secrets (should be equal due to DH property)
        let shared_ab = G::exp(&public_b, &scalar_a).unwrap();
        let shared_ba = G::exp(&public_a, &scalar_b).unwrap();

        let secret_ab = G::element_to_shared_secret(&shared_ab).unwrap();
        let secret_ba = G::element_to_shared_secret(&shared_ba).unwrap();

        assert_eq!(
            secret_ab, secret_ba,
            "Diffie-Hellman shared secrets should be equal"
        );

        // Test deterministic scalar generation
        let scalar_a2 = G::random_scalar(&seed_a).unwrap();

        assert_eq!(
            scalar_a, scalar_a2,
            "Scalar generation should be deterministic"
        );
    }

    pub fn test_determinism<G: NominalGroup + SeedSize>() {
        // Test generator determinism
        let gen1 = G::generator();
        let gen2 = G::generator();
        assert_eq!(gen1, gen2, "Generator should be deterministic");

        // Test scalar generation determinism
        let seed = vec![42u8; G::SEED_SIZE];
        let scalar1 = G::random_scalar(&seed).unwrap();
        let scalar2 = G::random_scalar(&seed).unwrap();
        assert_eq!(
            scalar1, scalar2,
            "Scalar generation should be deterministic"
        );

        // Test exponentiation determinism
        let elem1 = G::exp(&gen1, &scalar1).unwrap();
        let elem2 = G::exp(&gen2, &scalar2).unwrap();
        assert_eq!(elem1, elem2, "Exponentiation should be deterministic");
    }

    fn test_all<G: NominalGroup>() {
        test_basic_ops::<G>();
        test_diffie_hellman::<G>();
        test_determinism::<G>();
    }

    #[test]
    fn p256() {
        test_all::<P256>();
    }

    #[test]
    fn p384() {
        test_all::<P384>();
    }

    #[test]
    fn p521() {
        test_all::<P521>();
    }

    #[test]
    fn x25519() {
        test_all::<X25519>();
    }

    // Group orders, as big-endian integers
    const P256_ORDER: [u8; 32] =
        hex!("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    const P384_ORDER: [u8; 48] = hex!(
        "ffffffffffffffffffffffffffffffffffffffffffffffff"
        "c7634d81f4372ddf581a0db248b0a77aecec196accc52973"
    );
    const P521_ORDER: [u8; 66] = hex!(
        "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
    );

    fn minus_one(order: &[u8]) -> Vec<u8> {
        let mut out = order.to_vec();
        *out.last_mut().unwrap() -= 1; // All of the orders are odd, so there is no borrowing
        out
    }

    #[test]
    fn p256_random_scalar_rejection() {
        // The largest valid scalar is accepted as the first candidate
        let good = minus_one(&P256_ORDER);
        let seed = [good.as_slice(), &[0x01; 96]].concat();
        assert_eq!(P256::random_scalar(&seed), Ok(good.to_vec()));

        // Zero, the order, and the maximum value are rejected, in any position.  The last
        // candidate is still usable.
        let good = [0x42; 32];
        let bad = [[0x00; 32], P256_ORDER, [0xff; 32]];
        for n_bad in 1..=3 {
            let mut seed = bad[..n_bad].concat();
            seed.extend_from_slice(&good);
            seed.resize(P256::SEED_SIZE, 0x01);
            assert_eq!(P256::random_scalar(&seed), Ok(good.to_vec()));
        }
    }

    #[test]
    fn p256_random_scalar_exhaustion() {
        let seed = [[0x00; 32], P256_ORDER, [0xff; 32], P256_ORDER].concat();
        assert_eq!(P256::random_scalar(&seed), Err(Error::RandomScalarFailure));
    }

    #[test]
    fn p384_random_scalar_max() {
        let good = minus_one(&P384_ORDER);
        assert_eq!(P384::random_scalar(&good), Ok(good.to_vec()));
    }

    // P-384 has a single candidate, so a single rejection exhausts the seed
    #[test]
    fn p384_random_scalar_exhaustion_zero() {
        assert_eq!(
            P384::random_scalar(&vec![0x00; P384::SEED_SIZE]),
            Err(Error::RandomScalarFailure)
        );
    }

    #[test]
    fn p384_random_scalar_exhaustion_order() {
        assert_eq!(
            P384::random_scalar(&P384_ORDER.to_vec()),
            Err(Error::RandomScalarFailure)
        );
    }

    #[test]
    fn p521_random_scalar_mask() {
        // Only the low bit of the first byte of the seed is used
        let seed = vec![0xa5u8; P521::SEED_SIZE];
        let mut masked_seed = seed.clone();
        masked_seed[0] &= 0x01;

        let scalar = P521::random_scalar(&seed).unwrap();
        assert_eq!(P521::random_scalar(&masked_seed), Ok(scalar.clone()));
        assert_eq!(scalar[0], 0x01);
        assert_eq!(&scalar[1..], &seed[1..]);
    }

    #[test]
    fn p521_random_scalar_max() {
        // After masking, the seed is the largest valid scalar
        let good = minus_one(&P521_ORDER);
        let mut seed = good.clone();
        seed[0] = 0xff;
        assert_eq!(P521::random_scalar(&seed), Ok(good));
    }

    // P-521 has a single candidate, so a single rejection exhausts the seed
    #[test]
    fn p521_random_scalar_exhaustion_max() {
        // After masking, an all-0xff seed is 2^521 - 1, which exceeds the order
        assert_eq!(
            P521::random_scalar(&vec![0xff; P521::SEED_SIZE]),
            Err(Error::RandomScalarFailure)
        );
    }

    #[test]
    fn p521_random_scalar_exhaustion_zero() {
        assert_eq!(
            P521::random_scalar(&vec![0x00; P521::SEED_SIZE]),
            Err(Error::RandomScalarFailure)
        );
    }

    #[test]
    fn p521_random_scalar_exhaustion_order() {
        assert_eq!(
            P521::random_scalar(&P521_ORDER.to_vec()),
            Err(Error::RandomScalarFailure)
        );

        // After masking, the seed is equal to the order
        let mut seed = P521_ORDER.to_vec();
        seed[0] = 0xff;
        assert_eq!(P521::random_scalar(&seed), Err(Error::RandomScalarFailure));
    }

    // Encodings of the points of small order on Curve25519 and its twist: 0, 1, the two
    // u-coordinates of order 8, p-1, p, and p+1.  X25519 ignores the top bit of the last byte.
    pub const X25519_LOW_ORDER: [[u8; 32]; 7] = [
        hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        hex!("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex!("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ];

    #[test]
    fn x25519_all_zero_rejected() {
        let scalar = X25519::random_scalar(&vec![0x42; 32]).unwrap();
        for point in X25519_LOW_ORDER {
            for top_bit in [0x00, 0x80] {
                let mut point = point.to_vec();
                point[31] |= top_bit;

                // Exp succeeds, and ElementToSharedSecret detects the error
                let element = X25519::exp(&point, &scalar).unwrap();
                assert_eq!(element, vec![0; 32]);
                assert_eq!(
                    X25519::element_to_shared_secret(&element),
                    Err(Error::AllZeroSharedSecret)
                );
            }
        }
    }

    #[test]
    fn x25519_nonzero_accepted() {
        // Only the all-zero value is rejected
        for i in 0..32 {
            let mut element = vec![0; 32];
            element[i] = 1;
            assert_eq!(X25519::element_to_shared_secret(&element), Ok(element));
        }
    }

    #[test]
    fn x25519_all_zero_scalar() {
        // An all-zero scalar is clamped to a non-zero value, so it is not an error
        let element = X25519::exp(&X25519::generator(), &vec![0; 32]).unwrap();
        assert!(X25519::element_to_shared_secret(&element).is_ok());
    }

    fn test_invalid_elements<G: NominalGroup>() {
        let scalar = G::random_scalar(&vec![0x42; G::SEED_SIZE]).unwrap();
        let good = G::exp(&G::generator(), &scalar).unwrap();

        let mut off_curve = good.clone();
        *off_curve.last_mut().unwrap() ^= 1;

        let mut bad_prefix = good.clone();
        bad_prefix[0] = 0x02;

        let mut x_too_large = good.clone();
        x_too_large[1..1 + G::SCALAR_SIZE].fill(0xff);

        let all_zero = vec![0; G::ELEMENT_SIZE];
        let compressed = good[..1 + G::SCALAR_SIZE].to_vec();
        let infinity = vec![0];

        for bad in [
            off_curve,
            bad_prefix,
            x_too_large,
            all_zero,
            compressed,
            infinity,
        ] {
            assert_eq!(G::exp(&bad, &scalar), Err(Error::InvalidElement));
        }
    }

    #[test]
    fn p256_invalid_elements() {
        test_invalid_elements::<P256>();
    }

    #[test]
    fn p384_invalid_elements() {
        test_invalid_elements::<P384>();
    }

    #[test]
    fn p521_invalid_elements() {
        test_invalid_elements::<P521>();
    }
}
