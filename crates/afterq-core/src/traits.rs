//! Typed L0 traits, with compile-time sizes taken from the registry.
//!
//! These traits need no allocator. Every output goes into a caller-provided buffer whose
//! length must equal the length in the algorithm's registry entry, otherwise the call
//! fails with [`Error::InvalidLength`]. Sizes are associated
//! constants read from the registry at compile time, so a typed implementation for an
//! unregistered identifier does not compile.
//!
//! Methods are associated functions: algorithm types carry no state, and randomness comes
//! from the backend's own generator (DESIGN.md › Randomness belongs to the backend). Key
//! types hold whatever precomputation the backend wants (an expanded ML-KEM key, an AES
//! key schedule) and must zeroize secret material when dropped.
//!
//! [`dynamic`](crate::dynamic) has object-safe versions and adapters from these traits.

use zeroize::ZeroizeOnDrop;

use crate::registry::{
    AeadId, AeadInfo, HashId, HashInfo, KdfId, KdfInfo, KemId, KemInfo, MacId, MacInfo, SigId,
    SigInfo,
};
use crate::{Error, Result, SharedSecret};

/// How a secret key is encoded for storage or import (open question 15 in DESIGN.md).
///
/// Every stored key records its encoding next to its algorithm ID. Which encoding a
/// keyring stores for each backend is decision D3.1 (Phase 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyEncoding {
    /// The seed the key is generated from (64 bytes for ML-KEM, 32 for X-Wing). Preferred.
    Seed,
    /// The algorithm's expanded private-key encoding (for ML-KEM, the FIPS 203
    /// decapsulation key). For backends that cannot import seeds, and for KATs.
    Expanded,
}

/// The backend's random number generator.
///
/// The backend owns it: on hosted targets it is the operating system's generator (or a
/// validated module's DRBG); on targets without one the embedder supplies the entropy
/// source to the backend. Callers above L0 use it for DEKs and nonces.
pub trait Rng: Send + Sync {
    /// Fills `dest` with random bytes, or fails with [`Error::Rng`].
    fn fill(&self, dest: &mut [u8]) -> Result<()>;
}

/// A key-encapsulation mechanism.
pub trait Kem: 'static {
    /// The registry identifier.
    const ID: KemId;
    /// The registry entry; sizes come from here.
    const INFO: &'static KemInfo = Self::ID.expect_info();

    /// A parsed and validated encapsulation (public) key.
    type EncapsulationKey: Clone + Send + Sync + 'static;
    /// A decapsulation (private) key, expanded and ready to use. Zeroized on drop.
    type DecapsulationKey: ZeroizeOnDrop + Send + Sync + 'static;

    /// Generates a key pair with the backend's RNG.
    fn generate() -> Result<Self::DecapsulationKey>;

    /// Imports a decapsulation key from the given encoding. Fails with
    /// [`Error::Unsupported`] if the backend cannot import that encoding, with
    /// [`Error::InvalidLength`] if the length is wrong, and with [`Error::Crypto`] if the
    /// key fails a consistency check.
    fn import_decapsulation_key(
        encoding: KeyEncoding,
        bytes: &[u8],
    ) -> Result<Self::DecapsulationKey>;

    /// Writes the decapsulation key in the given encoding to `out`. Fails with
    /// [`Error::Unsupported`] if the key cannot be exported in that encoding (for
    /// example a seed for a key imported in expanded form).
    fn export_decapsulation_key(
        key: &Self::DecapsulationKey,
        encoding: KeyEncoding,
        out: &mut [u8],
    ) -> Result<()>;

    /// The encapsulation key that belongs to a decapsulation key.
    fn encapsulation_key(key: &Self::DecapsulationKey) -> Result<Self::EncapsulationKey>;

    /// Parses and validates an encapsulation key. Validation happens here, at parse time,
    /// not at first use: for ML-KEM this is the FIPS 203 encapsulation-key check.
    /// Fails with [`Error::InvalidLength`] or [`Error::InvalidPublicKey`].
    fn parse_encapsulation_key(bytes: &[u8]) -> Result<Self::EncapsulationKey>;

    /// Writes the encoded encapsulation key to `out`.
    fn write_encapsulation_key(key: &Self::EncapsulationKey, out: &mut [u8]) -> Result<()>;

    /// Encapsulates to `key` with the backend's RNG, writing the ciphertext to
    /// `ciphertext` and returning the shared secret.
    fn encapsulate(key: &Self::EncapsulationKey, ciphertext: &mut [u8]) -> Result<SharedSecret>;

    /// Decapsulates `ciphertext`. A wrong-length ciphertext fails with
    /// [`Error::InvalidLength`]. For KEMs with implicit rejection (ML-KEM), a well-formed
    /// but tampered ciphertext is **not** an error: it yields the implicit-rejection secret.
    fn decapsulate(key: &Self::DecapsulationKey, ciphertext: &[u8]) -> Result<SharedSecret>;
}

/// An AEAD, used in place with a detached tag.
pub trait Aead: 'static {
    /// The registry identifier.
    const ID: AeadId;
    /// The registry entry; sizes come from here.
    const INFO: &'static AeadInfo = Self::ID.expect_info();

    /// An initialised key (with any key schedule the backend precomputes). Zeroized on drop.
    type Key: ZeroizeOnDrop + Send + Sync + 'static;

    /// Initialises a key. Fails with [`Error::InvalidLength`] if `key` has the wrong length.
    fn new_key(key: &[u8]) -> Result<Self::Key>;

    /// Encrypts `in_out` in place and writes the tag to `tag`.
    fn seal_in_place(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8],
    ) -> Result<()>;

    /// Verifies `tag` and decrypts `in_out` in place.
    ///
    /// On failure the call returns [`Error::Crypto`] and **`in_out` is overwritten with
    /// zeros**, so no unauthenticated plaintext is ever left in the caller's buffer,
    /// whatever the backend does internally. Wrong nonce or tag lengths fail with
    /// [`Error::InvalidLength`] before anything is touched.
    fn open_in_place(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8],
    ) -> Result<()>;
}

/// A key-derivation function: two-stage (extract and expand, as HKDF) or one-stage (as
/// the SHAKE-based KDFs of the HPKE revisions). The registry's
/// [`KdfShape`](crate::registry::KdfShape) says which methods an algorithm implements;
/// the others fail with [`Error::Unsupported`].
///
/// Inputs are given as lists of parts that are processed as their concatenation, so
/// labelled constructions need no allocation.
pub trait Kdf: 'static {
    /// The registry identifier.
    const ID: KdfId;
    /// The registry entry.
    const INFO: &'static KdfInfo = Self::ID.expect_info();

    /// Two-stage extract: writes the pseudorandom key derived from `salt` and the
    /// concatenation of `ikm` to `prk`, whose length must equal the registry's `prk_len`.
    fn extract(salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<()> {
        let _ = (salt, ikm, prk);
        Err(Error::Unsupported)
    }

    /// Two-stage expand: fills `okm` from `prk` and the concatenation of `info`. Fails
    /// with [`Error::InvalidLength`] if `prk` has the wrong length or `okm` is longer
    /// than the registry's `max_output_len`.
    fn expand(prk: &[u8], info: &[&[u8]], okm: &mut [u8]) -> Result<()> {
        let _ = (prk, info, okm);
        Err(Error::Unsupported)
    }

    /// One-stage derive: fills `okm` from the concatenation of `ikm`.
    fn derive(ikm: &[&[u8]], okm: &mut [u8]) -> Result<()> {
        let _ = (ikm, okm);
        Err(Error::Unsupported)
    }
}

/// A message-authentication code with full-length tags.
pub trait Mac: 'static {
    /// The registry identifier.
    const ID: MacId;
    /// The registry entry.
    const INFO: &'static MacInfo = Self::ID.expect_info();

    /// Computes the tag over the concatenation of `message` into `tag`.
    fn compute(key: &[u8], message: &[&[u8]], tag: &mut [u8]) -> Result<()>;

    /// Verifies `tag` in constant time. A mismatch fails with [`Error::Crypto`]; a tag of
    /// the wrong length fails with [`Error::InvalidLength`].
    fn verify(key: &[u8], message: &[&[u8]], tag: &[u8]) -> Result<()>;
}

/// A hash function, one-shot or incremental.
pub trait Hash: 'static {
    /// The registry identifier.
    const ID: HashId;
    /// The registry entry.
    const INFO: &'static HashInfo = Self::ID.expect_info();

    /// Incremental hashing state.
    type State: Clone + Send + Sync + 'static;

    /// A fresh state.
    fn init() -> Self::State;

    /// Absorbs `data`.
    fn update(state: &mut Self::State, data: &[u8]);

    /// Writes the digest to `out`, whose length must equal the registry's `output_len`.
    fn finalize(state: Self::State, out: &mut [u8]) -> Result<()>;

    /// Hashes the concatenation of `message` in one call.
    fn digest(message: &[&[u8]], out: &mut [u8]) -> Result<()> {
        crate::error::check_len(out.len(), Self::INFO.output_len)?;
        let mut state = Self::init();
        for part in message {
            Self::update(&mut state, part);
        }
        Self::finalize(state, out)
    }
}

/// A signature algorithm. The trait exists so the shape is fixed early; no algorithm is
/// registered until Phase 4 (ML-DSA, then SLH-DSA).
pub trait Sig: 'static {
    /// The registry identifier.
    const ID: SigId;
    /// The registry entry.
    const INFO: &'static SigInfo = Self::ID.expect_info();

    /// A signing (private) key. Zeroized on drop.
    type SigningKey: ZeroizeOnDrop + Send + Sync + 'static;
    /// A parsed and validated verifying (public) key.
    type VerifyingKey: Clone + Send + Sync + 'static;

    /// Generates a signing key with the backend's RNG.
    fn generate() -> Result<Self::SigningKey>;

    /// Imports a signing key from the given encoding.
    fn import_signing_key(encoding: KeyEncoding, bytes: &[u8]) -> Result<Self::SigningKey>;

    /// The verifying key that belongs to a signing key.
    fn verifying_key(key: &Self::SigningKey) -> Result<Self::VerifyingKey>;

    /// Parses and validates a verifying key.
    fn parse_verifying_key(bytes: &[u8]) -> Result<Self::VerifyingKey>;

    /// Writes the encoded verifying key to `out`.
    fn write_verifying_key(key: &Self::VerifyingKey, out: &mut [u8]) -> Result<()>;

    /// Signs `message` with the given context string, writing the signature to `out`
    /// and returning its length (at most the registry's `max_signature_len`).
    fn sign(
        key: &Self::SigningKey,
        message: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<usize>;

    /// Verifies a signature. Failure is [`Error::Crypto`].
    fn verify(
        key: &Self::VerifyingKey,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<()>;
}
