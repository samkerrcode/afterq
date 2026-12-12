//! Recipient keys: a KEM key pair whose public half others seal to.
//!
//! Keys are generated from the backend's RNG or imported from their seed (the encoding
//! AfterQ stores, decision D0.6); seed sizes come from the registry. Public keys are
//! validated when they are parsed (for ML-KEM, the FIPS 203 encapsulation-key check), not
//! when they are first used. A standalone key's `key_id` is the first 16 bytes of
//! `SHA-256(kem wire ID ‖ public key)` (SPEC.md › Recipient keys); key file formats are
//! decision D2.2 (Phase 2).

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::fmt;

use afterq_core::backend::Backend;
use afterq_core::dynamic::{DynDecapsulationKey, DynEncapsulationKey};
use afterq_core::secret::SecretVec;
use afterq_core::{Error, KemId, KeyEncoding, Result, Suite};

use crate::format::{KEY_ID_HASH, KEY_ID_LEN};

/// Computes a standalone `key_id`: `SHA-256(u16_be(kem) ‖ public_key)[..16]`.
pub(crate) fn standalone_key_id(
    backend: &dyn Backend,
    kem: KemId,
    public_key: &[u8],
) -> Result<[u8; KEY_ID_LEN]> {
    let hash = backend.hash(KEY_ID_HASH)?;
    let mut digest = vec![0; hash.info().output_len];
    hash.digest(&[&kem.to_u16().to_be_bytes(), public_key], &mut digest)?;
    let mut key_id = [0; KEY_ID_LEN];
    key_id.copy_from_slice(digest.get(..KEY_ID_LEN).ok_or(Error::InvalidLength)?);
    Ok(key_id)
}

fn hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

/// A recipient's public key: what a sender seals to.
#[derive(Clone)]
pub struct PublicKey {
    kem: KemId,
    bytes: Vec<u8>,
    key_id: [u8; KEY_ID_LEN],
    handle: Arc<dyn DynEncapsulationKey>,
}

impl PublicKey {
    /// Parses and validates an encoded public key for `kem`. Fails with
    /// [`Error::UnknownAlgorithm`] or [`Error::Unsupported`] for a KEM that is not
    /// registered or not in this build, with [`Error::InvalidLength`] or
    /// [`Error::InvalidPublicKey`] for bad bytes.
    pub fn from_bytes(kem: KemId, bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_with(crate::backend(), kem, bytes)
    }

    pub(crate) fn from_bytes_with(backend: &dyn Backend, kem: KemId, bytes: &[u8]) -> Result<Self> {
        let handle = backend.kem(kem)?.parse_encapsulation_key(bytes)?;
        Ok(Self {
            kem,
            bytes: bytes.to_vec(),
            key_id: standalone_key_id(backend, kem, bytes)?,
            handle: Arc::from(handle),
        })
    }

    /// The KEM this key belongs to.
    pub fn kem(&self) -> KemId {
        self.kem
    }

    /// The encoded public key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The key ID written into stanzas sealed to this key. It is visible in clear, so
    /// files sealed to the same key are linkable (recipient anonymity is a non-goal).
    pub fn key_id(&self) -> &[u8; KEY_ID_LEN] {
        &self.key_id
    }

    pub(crate) fn handle(&self) -> &dyn DynEncapsulationKey {
        &*self.handle
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.kem == other.kem && self.bytes == other.bytes
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({}, key_id ", self.kem)?;
        hex(&self.key_id, f)?;
        f.write_str(")")
    }
}

/// A recipient's secret key. Zeroized when dropped; `Debug` shows only the KEM and key ID.
pub struct SecretKey {
    handle: Box<dyn DynDecapsulationKey>,
    public: PublicKey,
}

impl SecretKey {
    /// Generates a key pair for `kem` with the backend's RNG.
    pub fn generate(kem: KemId) -> Result<Self> {
        let backend = crate::backend();
        Self::from_handle(backend, backend.kem(kem)?.generate()?)
    }

    /// Generates a key pair for the suite's default recipient KEM.
    pub fn generate_for(suite: Suite) -> Result<Self> {
        Self::generate(suite.spec().kem)
    }

    /// Imports a key from its seed (64 bytes for ML-KEM, 32 for X-Wing; sizes from the
    /// registry).
    pub fn from_seed(kem: KemId, seed: &[u8]) -> Result<Self> {
        let backend = crate::backend();
        Self::from_handle(
            backend,
            backend
                .kem(kem)?
                .import_decapsulation_key(KeyEncoding::Seed, seed)?,
        )
    }

    fn from_handle(backend: &dyn Backend, handle: Box<dyn DynDecapsulationKey>) -> Result<Self> {
        let kem = handle.info().id;
        let encapsulation_key = handle.encapsulation_key()?;
        let bytes = encapsulation_key.to_bytes()?;
        let public = PublicKey {
            kem,
            key_id: standalone_key_id(backend, kem, &bytes)?,
            bytes,
            handle: Arc::from(encapsulation_key),
        };
        Ok(Self { handle, public })
    }

    /// The seed, for storage. Handle it as a secret.
    pub fn to_seed(&self) -> Result<SecretVec> {
        self.handle.export(KeyEncoding::Seed)
    }

    /// The matching public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The KEM this key belongs to.
    pub fn kem(&self) -> KemId {
        self.public.kem
    }

    /// The key ID of the matching public key.
    pub fn key_id(&self) -> &[u8; KEY_ID_LEN] {
        &self.public.key_id
    }

    pub(crate) fn handle(&self) -> &dyn DynDecapsulationKey {
        &*self.handle
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey({}, key_id ", self.public.kem)?;
        hex(&self.public.key_id, f)?;
        f.write_str(", [REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn seed_round_trip_and_key_id() {
        for kem in [KemId::X_WING, KemId::ML_KEM_768, KemId::ML_KEM_1024] {
            let sk = SecretKey::generate(kem).unwrap();
            let seed = sk.to_seed().unwrap();
            assert_eq!(Some(seed.len()), kem.expect_info().seed_len);
            let again = SecretKey::from_seed(kem, seed.expose_secret()).unwrap();
            assert_eq!(again.public_key(), sk.public_key());
            assert_eq!(again.key_id(), sk.key_id());
            let pk = PublicKey::from_bytes(kem, sk.public_key().as_bytes()).unwrap();
            assert_eq!(pk.key_id(), sk.key_id());
            // The key ID depends on the algorithm ID as well as the key bytes.
            let manual =
                standalone_key_id(crate::backend(), KemId::from_u16(0x0001), pk.as_bytes())
                    .unwrap();
            assert_ne!(&manual, pk.key_id());
        }
    }

    #[test]
    fn debug_is_redacted() {
        let sk = SecretKey::from_seed(KemId::X_WING, &[0x5A; 32]).unwrap();
        let shown = format!("{sk:?}");
        assert!(shown.starts_with("SecretKey(X-Wing, key_id "), "{shown}");
        assert!(shown.ends_with("[REDACTED])"));
        assert!(!shown.contains("5a5a5a5a"));
    }

    #[test]
    fn bad_public_keys_are_rejected_at_parse_time() {
        let sk = SecretKey::generate(KemId::ML_KEM_768).unwrap();
        let mut bytes = sk.public_key().as_bytes().to_vec();
        assert_eq!(
            PublicKey::from_bytes(KemId::ML_KEM_768, &bytes[1..]).unwrap_err(),
            Error::InvalidLength
        );
        // A coefficient of 0xFFF (≥ q) fails the FIPS 203 modulus check.
        bytes[0] = 0xFF;
        bytes[1] |= 0x0F;
        assert_eq!(
            PublicKey::from_bytes(KemId::ML_KEM_768, &bytes).unwrap_err(),
            Error::InvalidPublicKey
        );
        assert_eq!(
            PublicKey::from_bytes(KemId::from_u16(0x1A1A), &bytes).unwrap_err(),
            Error::UnknownAlgorithm
        );
    }
}
