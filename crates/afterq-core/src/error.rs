//! The single error type.

use core::fmt;

/// The error type for every AfterQ operation.
///
/// Each variant except [`Error::Crypto`] answers a question about **public** input only:
/// whether an algorithm is known, whether this build implements it, whether a length or a
/// public key is well formed, whether policy allows it. Anything that depends on secret
/// data or on the outcome of a decryption or verification is reported as
/// [`Error::Crypto`], which carries no detail, so that error values cannot act as an
/// oracle (DESIGN.md › Opening).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The algorithm identifier is not in the registry: the format is not recognized.
    UnknownAlgorithm,
    /// The algorithm is in the registry, but the backend compiled into this build does
    /// not implement it, or does not offer the requested capability (for example
    /// importing a key encoding it cannot handle). Never answered by falling back to
    /// another library.
    Unsupported,
    /// A length that depends only on public input is wrong: a key, nonce, tag, ciphertext,
    /// seed or output buffer, or a requested output that is too long.
    InvalidLength,
    /// A public key failed validation when it was parsed (for ML-KEM, the FIPS 203
    /// encapsulation-key check).
    InvalidPublicKey,
    /// The operation is refused by policy, such as an algorithm's status.
    Policy,
    /// The randomness source failed.
    Rng,
    /// A cryptographic operation that involves secret data failed: authentication,
    /// decryption, verification or a secret-key check. Deliberately carries no detail.
    Crypto,
}

/// `Result` with [`Error`] as the default error type.
pub type Result<T, E = Error> = core::result::Result<T, E>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::UnknownAlgorithm => "unknown algorithm identifier",
            Error::Unsupported => "algorithm or capability not supported by this backend",
            Error::InvalidLength => "invalid length",
            Error::InvalidPublicKey => "invalid public key",
            Error::Policy => "refused by policy",
            Error::Rng => "randomness source failed",
            Error::Crypto => "cryptographic operation failed",
        })
    }
}

impl core::error::Error for Error {}

/// Returns `Ok(())` if `actual == expected`, otherwise [`Error::InvalidLength`].
/// A helper for backends, which check every length against the registry.
#[inline]
pub fn check_len(actual: usize, expected: usize) -> Result<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(Error::InvalidLength)
    }
}
