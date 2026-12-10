//! Object-safe (`dyn`) versions of the L0 traits, with runtime sizes.
//!
//! A reader picks algorithms from identifiers in header bytes, so it needs one interface
//! for every algorithm of a kind. These traits provide it; the `*Adapter` types turn any
//! typed implementation from [`traits`](crate::traits) into one. Backends whose native API
//! has runtime sizes may implement these traits directly instead.
//!
//! The adapters check every length against the registry before calling the typed
//! implementation, and enforce the AEAD rule that a failed open leaves only zeros in the
//! caller's buffer.

use alloc::{boxed::Box, vec, vec::Vec};
use core::marker::PhantomData;

use zeroize::Zeroize;

use crate::error::check_len;
use crate::registry::{AeadInfo, HashInfo, KdfInfo, KemInfo, MacInfo, SigInfo};
use crate::traits::{Aead, Hash, Kdf, Kem, KeyEncoding, Mac, Sig};
use crate::{Error, Result, SecretVec, SharedSecret};

// --- KEM -------------------------------------------------------------------------------

/// A KEM chosen at run time.
pub trait DynKem: Send + Sync {
    /// The registry entry.
    fn info(&self) -> &'static KemInfo;
    /// Generates a key pair with the backend's RNG.
    fn generate(&self) -> Result<Box<dyn DynDecapsulationKey>>;
    /// Imports a decapsulation key (see [`Kem::import_decapsulation_key`]).
    fn import_decapsulation_key(
        &self,
        encoding: KeyEncoding,
        bytes: &[u8],
    ) -> Result<Box<dyn DynDecapsulationKey>>;
    /// Parses and validates an encapsulation key (see [`Kem::parse_encapsulation_key`]).
    fn parse_encapsulation_key(&self, bytes: &[u8]) -> Result<Box<dyn DynEncapsulationKey>>;
}

/// A validated encapsulation (public) key.
pub trait DynEncapsulationKey: Send + Sync {
    /// The registry entry of the key's algorithm.
    fn info(&self) -> &'static KemInfo;
    /// The encoded key.
    fn to_bytes(&self) -> Result<Vec<u8>>;
    /// Encapsulates with the backend's RNG; returns the ciphertext and shared secret.
    fn encapsulate(&self) -> Result<(Vec<u8>, SharedSecret)>;
}

/// A decapsulation (private) key.
pub trait DynDecapsulationKey: Send + Sync {
    /// The registry entry of the key's algorithm.
    fn info(&self) -> &'static KemInfo;
    /// The matching encapsulation key.
    fn encapsulation_key(&self) -> Result<Box<dyn DynEncapsulationKey>>;
    /// Exports the key in the given encoding.
    fn export(&self, encoding: KeyEncoding) -> Result<SecretVec>;
    /// Decapsulates a ciphertext (see [`Kem::decapsulate`]).
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret>;
}

/// Adapts a typed [`Kem`] to [`DynKem`].
pub struct KemAdapter<K>(PhantomData<fn() -> K>);

impl<K> KemAdapter<K> {
    /// The adapter for `K`. It holds no state, so it can live in a `static`.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<K> Default for KemAdapter<K> {
    fn default() -> Self {
        Self::new()
    }
}

struct EncapsulationKeyHandle<K: Kem>(K::EncapsulationKey);
struct DecapsulationKeyHandle<K: Kem>(K::DecapsulationKey);

impl<K: Kem> DynKem for KemAdapter<K> {
    fn info(&self) -> &'static KemInfo {
        K::INFO
    }

    fn generate(&self) -> Result<Box<dyn DynDecapsulationKey>> {
        Ok(Box::new(DecapsulationKeyHandle::<K>(K::generate()?)))
    }

    fn import_decapsulation_key(
        &self,
        encoding: KeyEncoding,
        bytes: &[u8],
    ) -> Result<Box<dyn DynDecapsulationKey>> {
        let expected = K::INFO
            .decapsulation_key_len(encoding)
            .ok_or(Error::Unsupported)?;
        check_len(bytes.len(), expected)?;
        Ok(Box::new(DecapsulationKeyHandle::<K>(
            K::import_decapsulation_key(encoding, bytes)?,
        )))
    }

    fn parse_encapsulation_key(&self, bytes: &[u8]) -> Result<Box<dyn DynEncapsulationKey>> {
        check_len(bytes.len(), K::INFO.encapsulation_key_len)?;
        Ok(Box::new(EncapsulationKeyHandle::<K>(
            K::parse_encapsulation_key(bytes)?,
        )))
    }
}

impl<K: Kem> DynEncapsulationKey for EncapsulationKeyHandle<K> {
    fn info(&self) -> &'static KemInfo {
        K::INFO
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = vec![0; K::INFO.encapsulation_key_len];
        K::write_encapsulation_key(&self.0, &mut out)?;
        Ok(out)
    }

    fn encapsulate(&self) -> Result<(Vec<u8>, SharedSecret)> {
        let mut ciphertext = vec![0; K::INFO.ciphertext_len];
        let shared = K::encapsulate(&self.0, &mut ciphertext)?;
        Ok((ciphertext, shared))
    }
}

impl<K: Kem> DynDecapsulationKey for DecapsulationKeyHandle<K> {
    fn info(&self) -> &'static KemInfo {
        K::INFO
    }

    fn encapsulation_key(&self) -> Result<Box<dyn DynEncapsulationKey>> {
        Ok(Box::new(EncapsulationKeyHandle::<K>(K::encapsulation_key(
            &self.0,
        )?)))
    }

    fn export(&self, encoding: KeyEncoding) -> Result<SecretVec> {
        let len = K::INFO
            .decapsulation_key_len(encoding)
            .ok_or(Error::Unsupported)?;
        let mut out = SecretVec::zeroed(len);
        K::export_decapsulation_key(&self.0, encoding, out.expose_secret_mut())?;
        Ok(out)
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret> {
        check_len(ciphertext.len(), K::INFO.ciphertext_len)?;
        K::decapsulate(&self.0, ciphertext)
    }
}

// --- AEAD ------------------------------------------------------------------------------

/// An AEAD chosen at run time.
pub trait DynAead: Send + Sync {
    /// The registry entry.
    fn info(&self) -> &'static AeadInfo;
    /// Initialises a key.
    fn new_key(&self, key: &[u8]) -> Result<Box<dyn DynAeadKey>>;
}

/// An initialised AEAD key. Seal and open work in place with a detached tag.
pub trait DynAeadKey: Send + Sync {
    /// The registry entry of the key's algorithm.
    fn info(&self) -> &'static AeadInfo;
    /// Encrypts `in_out` in place and writes the tag (see [`Aead::seal_in_place`]).
    fn seal_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8],
    ) -> Result<()>;
    /// Verifies and decrypts in place; on failure `in_out` holds only zeros
    /// (see [`Aead::open_in_place`]).
    fn open_in_place(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Result<()>;
}

/// Adapts a typed [`Aead`] to [`DynAead`].
pub struct AeadAdapter<A>(PhantomData<fn() -> A>);

impl<A> AeadAdapter<A> {
    /// The adapter for `A`.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<A> Default for AeadAdapter<A> {
    fn default() -> Self {
        Self::new()
    }
}

struct AeadKeyHandle<A: Aead>(A::Key);

impl<A: Aead> DynAead for AeadAdapter<A> {
    fn info(&self) -> &'static AeadInfo {
        A::INFO
    }

    fn new_key(&self, key: &[u8]) -> Result<Box<dyn DynAeadKey>> {
        check_len(key.len(), A::INFO.key_len)?;
        Ok(Box::new(AeadKeyHandle::<A>(A::new_key(key)?)))
    }
}

impl<A: Aead> DynAeadKey for AeadKeyHandle<A> {
    fn info(&self) -> &'static AeadInfo {
        A::INFO
    }

    fn seal_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8],
    ) -> Result<()> {
        check_len(nonce.len(), A::INFO.nonce_len)?;
        check_len(tag.len(), A::INFO.tag_len)?;
        A::seal_in_place(&self.0, nonce, aad, in_out, tag)
    }

    fn open_in_place(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Result<()> {
        check_len(nonce.len(), A::INFO.nonce_len)?;
        check_len(tag.len(), A::INFO.tag_len)?;
        let result = A::open_in_place(&self.0, nonce, aad, in_out, tag);
        if result.is_err() {
            // Enforce the contract even if a backend forgot to.
            in_out.zeroize();
        }
        result
    }
}

// --- KDF -------------------------------------------------------------------------------

/// A key-derivation function chosen at run time (see [`Kdf`]).
pub trait DynKdf: Send + Sync {
    /// The registry entry.
    fn info(&self) -> &'static KdfInfo;
    /// Two-stage extract.
    fn extract(&self, salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<()>;
    /// Two-stage expand.
    fn expand(&self, prk: &[u8], info: &[&[u8]], okm: &mut [u8]) -> Result<()>;
    /// One-stage derive.
    fn derive(&self, ikm: &[&[u8]], okm: &mut [u8]) -> Result<()>;
}

/// Adapts a typed [`Kdf`] to [`DynKdf`].
pub struct KdfAdapter<F>(PhantomData<fn() -> F>);

impl<F> KdfAdapter<F> {
    /// The adapter for `F`.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<F> Default for KdfAdapter<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: Kdf> DynKdf for KdfAdapter<F> {
    fn info(&self) -> &'static KdfInfo {
        F::INFO
    }

    fn extract(&self, salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<()> {
        F::extract(salt, ikm, prk)
    }

    fn expand(&self, prk: &[u8], info: &[&[u8]], okm: &mut [u8]) -> Result<()> {
        if okm.len() > F::INFO.max_output_len {
            return Err(Error::InvalidLength);
        }
        F::expand(prk, info, okm)
    }

    fn derive(&self, ikm: &[&[u8]], okm: &mut [u8]) -> Result<()> {
        if okm.len() > F::INFO.max_output_len {
            return Err(Error::InvalidLength);
        }
        F::derive(ikm, okm)
    }
}

// --- MAC -------------------------------------------------------------------------------

/// A MAC chosen at run time (see [`Mac`]).
pub trait DynMac: Send + Sync {
    /// The registry entry.
    fn info(&self) -> &'static MacInfo;
    /// Computes a full-length tag.
    fn compute(&self, key: &[u8], message: &[&[u8]], tag: &mut [u8]) -> Result<()>;
    /// Verifies a full-length tag in constant time.
    fn verify(&self, key: &[u8], message: &[&[u8]], tag: &[u8]) -> Result<()>;
}

/// Adapts a typed [`Mac`] to [`DynMac`].
pub struct MacAdapter<M>(PhantomData<fn() -> M>);

impl<M> MacAdapter<M> {
    /// The adapter for `M`.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<M> Default for MacAdapter<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M: Mac> DynMac for MacAdapter<M> {
    fn info(&self) -> &'static MacInfo {
        M::INFO
    }

    fn compute(&self, key: &[u8], message: &[&[u8]], tag: &mut [u8]) -> Result<()> {
        check_len(tag.len(), M::INFO.tag_len)?;
        M::compute(key, message, tag)
    }

    fn verify(&self, key: &[u8], message: &[&[u8]], tag: &[u8]) -> Result<()> {
        check_len(tag.len(), M::INFO.tag_len)?;
        M::verify(key, message, tag)
    }
}

// --- Hash ------------------------------------------------------------------------------

/// A hash function chosen at run time (see [`Hash`]).
pub trait DynHash: Send + Sync {
    /// The registry entry.
    fn info(&self) -> &'static HashInfo;
    /// Hashes the concatenation of `message`.
    fn digest(&self, message: &[&[u8]], out: &mut [u8]) -> Result<()>;
    /// A fresh incremental state.
    fn init(&self) -> Box<dyn DynHashState>;
}

/// Incremental hashing state.
pub trait DynHashState: Send + Sync {
    /// Absorbs `data`.
    fn update(&mut self, data: &[u8]);
    /// Writes the digest to `out`.
    fn finalize(self: Box<Self>, out: &mut [u8]) -> Result<()>;
}

/// Adapts a typed [`Hash`] to [`DynHash`].
pub struct HashAdapter<H>(PhantomData<fn() -> H>);

impl<H> HashAdapter<H> {
    /// The adapter for `H`.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<H> Default for HashAdapter<H> {
    fn default() -> Self {
        Self::new()
    }
}

struct HashStateHandle<H: Hash>(H::State);

impl<H: Hash> DynHash for HashAdapter<H> {
    fn info(&self) -> &'static HashInfo {
        H::INFO
    }

    fn digest(&self, message: &[&[u8]], out: &mut [u8]) -> Result<()> {
        check_len(out.len(), H::INFO.output_len)?;
        H::digest(message, out)
    }

    fn init(&self) -> Box<dyn DynHashState> {
        Box::new(HashStateHandle::<H>(H::init()))
    }
}

impl<H: Hash> DynHashState for HashStateHandle<H> {
    fn update(&mut self, data: &[u8]) {
        H::update(&mut self.0, data);
    }

    fn finalize(self: Box<Self>, out: &mut [u8]) -> Result<()> {
        check_len(out.len(), H::INFO.output_len)?;
        H::finalize(self.0, out)
    }
}

// --- Signatures ------------------------------------------------------------------------

/// A signature algorithm chosen at run time (see [`Sig`]).
pub trait DynSig: Send + Sync {
    /// The registry entry.
    fn info(&self) -> &'static SigInfo;
    /// Generates a signing key with the backend's RNG.
    fn generate(&self) -> Result<Box<dyn DynSigningKey>>;
    /// Imports a signing key.
    fn import_signing_key(
        &self,
        encoding: KeyEncoding,
        bytes: &[u8],
    ) -> Result<Box<dyn DynSigningKey>>;
    /// Parses and validates a verifying key.
    fn parse_verifying_key(&self, bytes: &[u8]) -> Result<Box<dyn DynVerifyingKey>>;
}

/// A signing (private) key.
pub trait DynSigningKey: Send + Sync {
    /// The registry entry of the key's algorithm.
    fn info(&self) -> &'static SigInfo;
    /// The matching verifying key.
    fn verifying_key(&self) -> Result<Box<dyn DynVerifyingKey>>;
    /// Signs `message` under `context`.
    fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>>;
}

/// A verifying (public) key.
pub trait DynVerifyingKey: Send + Sync {
    /// The registry entry of the key's algorithm.
    fn info(&self) -> &'static SigInfo;
    /// The encoded key.
    fn to_bytes(&self) -> Result<Vec<u8>>;
    /// Verifies a signature over `message` under `context`.
    fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<()>;
}

/// Adapts a typed [`Sig`] to [`DynSig`].
pub struct SigAdapter<S>(PhantomData<fn() -> S>);

impl<S> SigAdapter<S> {
    /// The adapter for `S`.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<S> Default for SigAdapter<S> {
    fn default() -> Self {
        Self::new()
    }
}

struct SigningKeyHandle<S: Sig>(S::SigningKey);
struct VerifyingKeyHandle<S: Sig>(S::VerifyingKey);

impl<S: Sig> DynSig for SigAdapter<S> {
    fn info(&self) -> &'static SigInfo {
        S::INFO
    }

    fn generate(&self) -> Result<Box<dyn DynSigningKey>> {
        Ok(Box::new(SigningKeyHandle::<S>(S::generate()?)))
    }

    fn import_signing_key(
        &self,
        encoding: KeyEncoding,
        bytes: &[u8],
    ) -> Result<Box<dyn DynSigningKey>> {
        Ok(Box::new(SigningKeyHandle::<S>(S::import_signing_key(
            encoding, bytes,
        )?)))
    }

    fn parse_verifying_key(&self, bytes: &[u8]) -> Result<Box<dyn DynVerifyingKey>> {
        check_len(bytes.len(), S::INFO.verifying_key_len)?;
        Ok(Box::new(VerifyingKeyHandle::<S>(S::parse_verifying_key(
            bytes,
        )?)))
    }
}

impl<S: Sig> DynSigningKey for SigningKeyHandle<S> {
    fn info(&self) -> &'static SigInfo {
        S::INFO
    }

    fn verifying_key(&self) -> Result<Box<dyn DynVerifyingKey>> {
        Ok(Box::new(VerifyingKeyHandle::<S>(S::verifying_key(
            &self.0,
        )?)))
    }

    fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0; S::INFO.max_signature_len];
        let len = S::sign(&self.0, message, context, &mut out)?;
        if len > out.len() {
            return Err(Error::InvalidLength);
        }
        out.truncate(len);
        Ok(out)
    }
}

impl<S: Sig> DynVerifyingKey for VerifyingKeyHandle<S> {
    fn info(&self) -> &'static SigInfo {
        S::INFO
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = vec![0; S::INFO.verifying_key_len];
        S::write_verifying_key(&self.0, &mut out)?;
        Ok(out)
    }

    fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<()> {
        if signature.len() > S::INFO.max_signature_len {
            return Err(Error::InvalidLength);
        }
        S::verify(&self.0, message, context, signature)
    }
}
