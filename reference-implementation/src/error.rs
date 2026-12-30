/// The ways that KEM and group operations can fail
///
/// The variants are distinguished here for the sake of testing.  Production implementations
/// SHOULD NOT reveal which step of decapsulation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// An encapsulation key or ciphertext has the wrong length
    InvalidLength,

    /// A KEM encapsulation key is malformed
    InvalidEncapsulationKey,

    /// A byte string does not encode a valid group element
    InvalidElement,

    /// The output of X25519 is the all-zero value
    AllZeroSharedSecret,

    /// RandomScalar ran out of candidate scalars
    RandomScalarFailure,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for Error {}
