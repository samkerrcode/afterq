//! Types that hold secrets.
//!
//! Every type here is zeroized when dropped, prints as `[REDACTED]` in `Debug` output,
//! compares in constant time, and implements neither `Clone` nor `Display`. Reading the
//! bytes takes an explicit call to `expose_secret`.

use core::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result};

/// A KEM shared secret of up to [`SharedSecret::CAPACITY`] bytes, held without an
/// allocator. The length comes from the registry entry of the KEM that produced it.
pub struct SharedSecret {
    bytes: [u8; Self::CAPACITY],
    len: usize,
}

impl SharedSecret {
    /// The largest shared secret this type holds. Every registered KEM must fit
    /// (checked by a registry test).
    pub const CAPACITY: usize = 64;

    /// Copies a shared secret. Fails with [`Error::InvalidLength`] if it is longer than
    /// [`Self::CAPACITY`]. The caller remains responsible for zeroizing `bytes`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > Self::CAPACITY {
            return Err(Error::InvalidLength);
        }
        let mut out = Self {
            bytes: [0; Self::CAPACITY],
            len: bytes.len(),
        };
        out.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(out)
    }

    /// The secret bytes.
    pub fn expose_secret(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

impl ZeroizeOnDrop for SharedSecret {}

impl ConstantTimeEq for SharedSecret {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        // Lengths are public (they come from the registry); only the contents are compared
        // in constant time.
        self.expose_secret().ct_eq(other.expose_secret())
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SharedSecret {}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SharedSecret([REDACTED; {} bytes])", self.len)
    }
}

/// A heap-allocated secret byte string, such as an exported decapsulation key (a seed or
/// an expanded key).
#[cfg(feature = "alloc")]
pub struct SecretVec(alloc::vec::Vec<u8>);

#[cfg(feature = "alloc")]
impl SecretVec {
    /// Takes ownership of `bytes`; they are zeroized when the `SecretVec` is dropped.
    pub fn new(bytes: alloc::vec::Vec<u8>) -> Self {
        Self(bytes)
    }

    /// A zero-filled secret of `len` bytes, to be filled in place.
    pub fn zeroed(len: usize) -> Self {
        Self(alloc::vec![0; len])
    }

    /// The secret bytes.
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    /// The secret bytes, mutably, for filling in place.
    pub fn expose_secret_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(feature = "alloc")]
impl Drop for SecretVec {
    fn drop(&mut self) {
        // The contents and the spare capacity, each as one slice: one vectorized fill
        // behind an optimization barrier. `Vec::zeroize` wipes the contents one volatile
        // byte at a time, which is slow for large secrets such as a decrypted file.
        self.0.as_mut_slice().zeroize();
        self.0.spare_capacity_mut().zeroize();
        self.0.clear();
    }
}

#[cfg(feature = "alloc")]
impl ZeroizeOnDrop for SecretVec {}

#[cfg(feature = "alloc")]
impl ConstantTimeEq for SecretVec {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }
}

#[cfg(feature = "alloc")]
impl PartialEq for SecretVec {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

#[cfg(feature = "alloc")]
impl Eq for SecretVec {}

#[cfg(feature = "alloc")]
impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretVec([REDACTED; {} bytes])", self.0.len())
    }
}

/// Compares two byte strings in constant time with respect to their contents. Lengths are
/// treated as public: strings of different lengths compare unequal immediately.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn shared_secret_is_redacted_and_compares_by_value() {
        let a = SharedSecret::from_slice(&[0xAB; 32]).unwrap();
        let b = SharedSecret::from_slice(&[0xAB; 32]).unwrap();
        let c = SharedSecret::from_slice(&[0xAC; 32]).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        let shown = format!("{a:?}");
        assert_eq!(shown, "SharedSecret([REDACTED; 32 bytes])");
        assert!(!shown.to_lowercase().contains("ab"));
        assert_eq!(a.expose_secret(), &[0xAB; 32]);
    }

    #[test]
    fn shared_secret_capacity() {
        assert!(SharedSecret::from_slice(&[0; SharedSecret::CAPACITY]).is_ok());
        assert_eq!(
            SharedSecret::from_slice(&[0; SharedSecret::CAPACITY + 1]).unwrap_err(),
            Error::InvalidLength
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn secret_vec_is_redacted() {
        let s = SecretVec::new(std::vec![7; 64]);
        assert_eq!(format!("{s:?}"), "SecretVec([REDACTED; 64 bytes])");
        assert_eq!(s, SecretVec::new(std::vec![7; 64]));
        assert_ne!(s, SecretVec::new(std::vec![7; 63]));
    }
}
