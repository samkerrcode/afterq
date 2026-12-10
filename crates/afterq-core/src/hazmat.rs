//! Deterministic operations, for known-answer tests and golden vectors **only**.
//!
//! Deterministic encapsulation with injected randomness is an optional backend capability,
//! not part of the required trait surface (decision D0.6): some backends cannot offer it
//! (`aws-lc-rs` encapsulates only with its own RNG), and in a FIPS build injecting
//! randomness would leave approved mode. Backends that cannot offer it are checked by
//! opening committed vectors instead ("open-only" in the Phase 3 conformance matrix).
//!
//! Reusing or biasing the randomness passed here destroys security. The public `afterq`
//! crate never exposes this module or any type that implements [`DerandBackend`].

use crate::traits::Kem;
use crate::{Result, SharedSecret};

/// A typed KEM that can encapsulate with caller-supplied randomness.
pub trait KemDerand: Kem {
    /// Encapsulates using `randomness` (exactly the registry's
    /// `encapsulation_randomness_len` bytes) instead of the backend's RNG.
    fn encapsulate_derand(
        key: &Self::EncapsulationKey,
        randomness: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<SharedSecret>;
}

#[cfg(feature = "alloc")]
pub use self::dynamic::{DerandBackend, DynKemDerand};

#[cfg(feature = "alloc")]
mod dynamic {
    use alloc::{vec, vec::Vec};

    use super::KemDerand;
    use crate::backend::Backend;
    use crate::dynamic::KemAdapter;
    use crate::error::check_len;
    use crate::registry::{KemId, KemInfo};
    use crate::{Result, SharedSecret};

    /// Object-safe deterministic encapsulation.
    pub trait DynKemDerand: Send + Sync {
        /// The registry entry.
        fn info(&self) -> &'static KemInfo;
        /// Parses `encapsulation_key` and encapsulates with `randomness`; returns the
        /// ciphertext and shared secret.
        fn encapsulate_derand(
            &self,
            encapsulation_key: &[u8],
            randomness: &[u8],
        ) -> Result<(Vec<u8>, SharedSecret)>;
    }

    impl<K: KemDerand> DynKemDerand for KemAdapter<K> {
        fn info(&self) -> &'static KemInfo {
            K::INFO
        }

        fn encapsulate_derand(
            &self,
            encapsulation_key: &[u8],
            randomness: &[u8],
        ) -> Result<(Vec<u8>, SharedSecret)> {
            check_len(encapsulation_key.len(), K::INFO.encapsulation_key_len)?;
            check_len(randomness.len(), K::INFO.encapsulation_randomness_len)?;
            let key = K::parse_encapsulation_key(encapsulation_key)?;
            let mut ciphertext = vec![0; K::INFO.ciphertext_len];
            let shared = K::encapsulate_derand(&key, randomness, &mut ciphertext)?;
            Ok((ciphertext, shared))
        }
    }

    /// A backend that offers deterministic operations. Reached only through the
    /// backend crate's concrete type, never through `afterq`.
    pub trait DerandBackend: Backend {
        /// Deterministic encapsulation for `id`, or [`Error::Unsupported`](crate::Error)
        /// if this backend cannot offer it for that KEM.
        fn kem_derand(&self, id: KemId) -> Result<&dyn DynKemDerand>;
    }
}
