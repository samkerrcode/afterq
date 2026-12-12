//! The single error type.

use core::fmt;

/// The error type for every AfterQ operation.
///
/// Each variant except [`Error::Crypto`] answers a question about **public** input only:
/// whether the format and its identifiers are recognized, whether this build implements
/// them, whether policy allows them, whether a length, a public key or a header is well
/// formed, whether a header names the caller's key at all. Anything that depends on secret
/// data or on the outcome of a decryption or verification is reported as
/// [`Error::Crypto`], which carries no detail, so that error values cannot act as an
/// oracle (DESIGN.md › Opening; the order of checks is in docs/SPEC.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The format is not recognized: an algorithm or payload-profile identifier that is not
    /// in the registry, or a format feature this version does not know (another format
    /// version, a reserved flag bit, an unknown critical extension, a trailer type).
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
    /// The input is not well formed: an envelope, key record or armored text that breaks one
    /// of the numbered structural rules in docs/SPEC.md (a length, count, range, ordering or
    /// encoding rule). Checked on public bytes before any secret operation.
    Malformed,
    /// No recipient stanza in the header names the caller's key (its key ID and KEM). The
    /// key ID is public, so this says nothing secret; once an unwrap has been attempted,
    /// every failure is [`Error::Crypto`].
    NoRecipient,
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
            Error::Malformed => "malformed input",
            Error::NoRecipient => "no recipient stanza for this key",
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
