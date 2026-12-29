//! Recipient keys: a KEM key pair whose public half others seal to.
//!
//! Keys are generated from the backend's RNG or imported from their seed (the encoding
//! AfterQ stores, decision D0.6); seed sizes come from the registry. Public keys are
//! validated when they are parsed (for ML-KEM, the FIPS 203 encapsulation-key check), not
//! when they are first used.
//!
//! A key's **fingerprint** is `SHA-256(u16(key family) ‖ public key)` and its standalone
//! `key_id` the first 16 bytes of it (SPEC.md › Recipient keys). The key family is the KEM's
//! wire ID for every KEM registered so far, and survives a draft-to-final codepoint change
//! (decision D2.2). Keys are stored and exchanged as records (`PQP1`, `PQS1`), usually in
//! [armor](crate::armor) (SPEC.md › Key records).

use alloc::collections::BTreeMap;
use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use core::fmt;

use afterq_core::backend::Backend;
use afterq_core::dynamic::{DynDecapsulationKey, DynEncapsulationKey};
use afterq_core::secret::SecretVec;
use afterq_core::{Error, KemId, KeyEncoding, Result, Suite};

use crate::armor::{self, Label};
use crate::format::{
    KEY_ENCODING_EXPANDED, KEY_ENCODING_SEED, KEY_ID_HASH, KEY_ID_LEN, MAX_KEY_ARMOR_LEN,
    PUBLIC_KEY_MAGIC, SECRET_KEY_MAGIC,
};

/// Length of a key fingerprint: a full SHA-256 output.
pub const FINGERPRINT_LEN: usize = 32;

/// A key's fingerprint: `SHA-256(u16(key family) ‖ public key)` (SPEC.md › Recipient keys).
/// Its first 16 bytes are the standalone `key_id` written into stanzas. Shown as 64
/// lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; FINGERPRINT_LEN]);

impl Fingerprint {
    /// The fingerprint bytes.
    pub fn as_bytes(&self) -> &[u8; FINGERPRINT_LEN] {
        &self.0
    }

    /// The standalone `key_id`: the first 16 bytes.
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        let mut id = [0; KEY_ID_LEN];
        id.copy_from_slice(&self.0[..KEY_ID_LEN]);
        id
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(&self.0, f)
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

/// Computes a fingerprint: `SHA-256(u16_be(key family of kem) ‖ public_key)`.
pub(crate) fn fingerprint(
    backend: &dyn Backend,
    kem: KemId,
    public_key: &[u8],
) -> Result<Fingerprint> {
    let family = kem.info().ok_or(Error::UnknownAlgorithm)?.key_family;
    let hash = backend.hash(KEY_ID_HASH)?;
    let mut digest = vec![0; hash.info().output_len];
    hash.digest(&[&family.to_be_bytes(), public_key], &mut digest)?;
    let bytes = digest
        .get(..FINGERPRINT_LEN)
        .and_then(|d| d.try_into().ok())
        .ok_or(Error::InvalidLength)?;
    Ok(Fingerprint(bytes))
}

fn hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

/// Splits a record into its fields after the magic (K1): `Malformed` if it is too short or
/// has another magic, `UnknownAlgorithm` if the magic names another version of this record.
fn record_body<'a>(record: &'a [u8], magic: &[u8; 4], fixed: usize) -> Result<&'a [u8]> {
    if record.len() < 4 + fixed {
        return Err(Error::Malformed);
    }
    if record[..4] != magic[..] {
        return Err(if record[..3] == magic[..3] {
            Error::UnknownAlgorithm
        } else {
            Error::Malformed
        });
    }
    Ok(&record[4..])
}

/// K2: the KEM is registered.
fn record_kem(body: &[u8]) -> Result<(KemId, &'static afterq_core::registry::KemInfo)> {
    let kem = KemId::from_u16(u16::from_be_bytes([body[0], body[1]]));
    Ok((kem, kem.info().ok_or(Error::UnknownAlgorithm)?))
}

fn armor_text(text: &[u8]) -> Result<&[u8]> {
    if text.len() > MAX_KEY_ARMOR_LEN {
        return Err(Error::Malformed);
    }
    Ok(text)
}

/// A recipient's public key: what a sender seals to.
#[derive(Clone)]
pub struct PublicKey {
    kem: KemId,
    bytes: Vec<u8>,
    fingerprint: Fingerprint,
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
        let fingerprint = fingerprint(backend, kem, bytes)?;
        Ok(Self {
            kem,
            bytes: bytes.to_vec(),
            key_id: fingerprint.key_id(),
            fingerprint,
            handle: Arc::from(handle),
        })
    }

    /// Parses a public key record, `"PQP1" ‖ kem_id ‖ public key` (SPEC.md › Key records).
    /// Fails with [`Error::Malformed`] for a record of another kind or length,
    /// [`Error::UnknownAlgorithm`] for an unregistered KEM or another record version,
    /// [`Error::Unsupported`] for a KEM this build lacks, and [`Error::InvalidPublicKey`]
    /// for a key that fails validation.
    pub fn from_record(record: &[u8]) -> Result<Self> {
        let body = record_body(record, &PUBLIC_KEY_MAGIC, 2)?;
        let (kem, info) = record_kem(body)?;
        let key = &body[2..];
        if key.len() != info.encapsulation_key_len {
            return Err(Error::Malformed);
        }
        Self::from_bytes(kem, key)
    }

    /// The public key record.
    pub fn to_record(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + self.bytes.len());
        out.extend_from_slice(&PUBLIC_KEY_MAGIC);
        out.extend_from_slice(&self.kem.to_u16().to_be_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Parses an armored public key (`AFTERQ PUBLIC KEY`). The text must be exactly the
    /// canonical armor ([`crate::armor`]), at most
    /// [`MAX_KEY_ARMOR_LEN`](crate::format::MAX_KEY_ARMOR_LEN) bytes.
    pub fn from_armor(text: impl AsRef<[u8]>) -> Result<Self> {
        Self::from_record(&armor::decode(
            Label::PublicKey,
            armor_text(text.as_ref())?,
        )?)
    }

    /// The armored public key record, ready to publish.
    pub fn to_armor(&self) -> String {
        armor::encode(Label::PublicKey, &self.to_record()).expect("a record is never empty")
    }

    /// The KEM this key belongs to.
    pub fn kem(&self) -> KemId {
        self.kem
    }

    /// The encoded public key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The key's fingerprint. Compare all of it when checking a key out of band.
    pub fn fingerprint(&self) -> &Fingerprint {
        &self.fingerprint
    }

    /// The key ID written into stanzas sealed to this key: the first 16 bytes of the
    /// fingerprint. It is visible in clear, so files sealed to the same key are linkable
    /// (recipient anonymity is a non-goal).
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
    encoding: KeyEncoding,
    public: PublicKey,
}

impl SecretKey {
    /// Generates a key pair for `kem` with the backend's RNG.
    pub fn generate(kem: KemId) -> Result<Self> {
        let backend = crate::backend();
        Self::from_handle(backend, backend.kem(kem)?.generate()?, KeyEncoding::Seed)
    }

    /// Generates a key pair for the suite's default recipient KEM.
    pub fn generate_for(suite: Suite) -> Result<Self> {
        Self::generate(suite.spec().kem)
    }

    /// Imports a key from its seed (64 bytes for ML-KEM, 32 for X-Wing; sizes from the
    /// registry).
    pub fn from_seed(kem: KemId, seed: &[u8]) -> Result<Self> {
        Self::import(kem, KeyEncoding::Seed, seed)
    }

    fn import(kem: KemId, encoding: KeyEncoding, bytes: &[u8]) -> Result<Self> {
        let backend = crate::backend();
        let handle = backend
            .kem(kem)?
            .import_decapsulation_key(encoding, bytes)?;
        Self::from_handle(backend, handle, encoding)
    }

    fn from_handle(
        backend: &dyn Backend,
        handle: Box<dyn DynDecapsulationKey>,
        encoding: KeyEncoding,
    ) -> Result<Self> {
        let kem = handle.info().id;
        let encapsulation_key = handle.encapsulation_key()?;
        let bytes = encapsulation_key.to_bytes()?;
        let fingerprint = fingerprint(backend, kem, &bytes)?;
        let public = PublicKey {
            kem,
            key_id: fingerprint.key_id(),
            fingerprint,
            bytes,
            handle: Arc::from(encapsulation_key),
        };
        Ok(Self {
            handle,
            encoding,
            public,
        })
    }

    /// Parses a secret key record, `"PQS1" ‖ kem_id ‖ encoding ‖ key` (SPEC.md › Key
    /// records). Errors as for [`PublicKey::from_record`]; an encoding the registry does not
    /// define for the KEM is [`Error::UnknownAlgorithm`], one this build cannot import
    /// [`Error::Unsupported`].
    pub fn from_record(record: &[u8]) -> Result<Self> {
        let body = record_body(record, &SECRET_KEY_MAGIC, 3)?;
        let (kem, info) = record_kem(body)?;
        let encoding = match body[2] {
            KEY_ENCODING_SEED => KeyEncoding::Seed,
            KEY_ENCODING_EXPANDED => KeyEncoding::Expanded,
            _ => return Err(Error::UnknownAlgorithm),
        };
        let expected = info
            .decapsulation_key_len(encoding)
            .ok_or(Error::UnknownAlgorithm)?;
        let key = &body[3..];
        if key.len() != expected {
            return Err(Error::Malformed);
        }
        Self::import(kem, encoding, key)
    }

    /// The secret key record, in the encoding the key was created or imported with (a seed
    /// unless it was imported expanded). Handle it as a secret.
    pub fn to_record(&self) -> Result<SecretVec> {
        let key = self.handle.export(self.encoding)?;
        let tag = match self.encoding {
            KeyEncoding::Seed => KEY_ENCODING_SEED,
            KeyEncoding::Expanded => KEY_ENCODING_EXPANDED,
            _ => return Err(Error::Unsupported),
        };
        let mut out = SecretVec::zeroed(7 + key.len());
        let buf = out.expose_secret_mut();
        buf[..4].copy_from_slice(&SECRET_KEY_MAGIC);
        buf[4..6].copy_from_slice(&self.kem().to_u16().to_be_bytes());
        buf[6] = tag;
        buf[7..].copy_from_slice(key.expose_secret());
        Ok(out)
    }

    /// Parses an armored secret key (`AFTERQ SECRET KEY`), strictly, as
    /// [`PublicKey::from_armor`] does.
    pub fn from_armor(text: impl AsRef<[u8]>) -> Result<Self> {
        let record = SecretVec::new(armor::decode(Label::SecretKey, armor_text(text.as_ref())?)?);
        Self::from_record(record.expose_secret())
    }

    /// The armored secret key record, as UTF-8 text. Handle it as a secret: store it with
    /// owner-only permissions.
    pub fn to_armor(&self) -> Result<SecretVec> {
        let record = self.to_record()?;
        let text = armor::encode(Label::SecretKey, record.expose_secret())?;
        Ok(SecretVec::new(text.into_bytes()))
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

    /// The fingerprint of the matching public key.
    pub fn fingerprint(&self) -> &Fingerprint {
        &self.public.fingerprint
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

/// The lookup behind [`Keys`], closed to other crates (decision R3, DESIGN.md › Public API
/// surface).
///
/// Being in a private module is not enough: another crate can't name [`Lookup`](sealed::Lookup),
/// but it can still call the methods of a supertrait through `K: Keys` or `&dyn Keys`. So
/// `find` also takes a [`Token`](sealed::Token), which only this file can construct.
///
/// Both ways of naming a key source compile:
///
/// ```
/// use afterq::{KemId, Keys};
/// fn generic<K: Keys>(keys: &K, id: &[u8; 16]) { let _ = (keys, KemId::X_WING, id); }
/// fn object(keys: &dyn Keys, id: &[u8; 16]) { let _ = (keys, KemId::X_WING, id); }
/// ```
///
/// Neither can look a key up, with or without a stand-in for the token:
///
/// ```compile_fail
/// use afterq::{KemId, Keys};
/// fn generic<K: Keys>(keys: &K, id: &[u8; 16]) { let _ = keys.find(KemId::X_WING, id); }
/// ```
///
/// ```compile_fail
/// use afterq::{KemId, Keys};
/// fn object(keys: &dyn Keys, id: &[u8; 16]) { let _ = keys.find(KemId::X_WING, id); }
/// ```
///
/// ```compile_fail
/// use afterq::{KemId, Keys};
/// fn generic<K: Keys>(keys: &K, id: &[u8; 16]) {
///     let _ = keys.find(KemId::X_WING, id, Default::default());
/// }
/// ```
///
/// ```compile_fail
/// use afterq::{KemId, Keys};
/// fn object(keys: &dyn Keys, id: &[u8; 16]) {
///     let _ = keys.find(KemId::X_WING, id, Default::default());
/// }
/// ```
mod sealed {
    use super::{KEY_ID_LEN, KemId, SecretKey};

    pub trait Lookup {
        /// The key with this KEM and `key_id`, if there is one. At most one key answers for a
        /// given pair, so a stanza has at most one candidate key in layer 1.
        fn find(&self, kem: KemId, key_id: &[u8; KEY_ID_LEN], _: Token) -> Option<&SecretKey>;
    }

    /// Shows that a call to [`Lookup::find`] comes from this crate. It must never get a public
    /// constructor or a `Default`.
    pub struct Token(pub(super) ());
}

/// The secret keys [`open`](crate::open) and the [`Opener`](crate::Opener) may use: one
/// [`SecretKey`], or a [`KeySet`]. Keys are found by an indexed lookup on the stanza's KEM
/// and `key_id`, never by trying every key (DESIGN.md › Opening).
///
/// This is an argument type, not an extension point: other crates can pass a `&dyn Keys` or
/// use it as a bound, but can neither implement it nor look keys up through it.
///
/// It requires [`Sync`] so that an [`Opener`](crate::Opener), which borrows its keys, is
/// [`Send`]: a stream can be opened partly on one thread and partly on another.
pub trait Keys: sealed::Lookup + Sync {}

impl Keys for SecretKey {}

impl sealed::Lookup for SecretKey {
    fn find(&self, kem: KemId, key_id: &[u8; KEY_ID_LEN], _: sealed::Token) -> Option<&SecretKey> {
        (self.kem() == kem && self.key_id() == key_id).then_some(self)
    }
}

/// The key in `keys` with this KEM and `key_id`, if there is one.
pub(crate) fn find_key<'k>(
    keys: &'k dyn Keys,
    kem: KemId,
    key_id: &[u8; KEY_ID_LEN],
) -> Option<&'k SecretKey> {
    keys.find(kem, key_id, sealed::Token(()))
}

/// Several secret keys, indexed by KEM and `key_id`, for opening objects sealed to any of
/// them (for example the `afterq open -k a.key -k b.key` of the command-line tool).
#[derive(Default)]
pub struct KeySet {
    keys: Vec<SecretKey>,
    index: BTreeMap<(u16, [u8; KEY_ID_LEN]), usize>,
}

impl KeySet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a key. Returns `false`, and drops `key`, if the set already holds a key with the
    /// same KEM and `key_id`.
    pub fn insert(&mut self, key: SecretKey) -> bool {
        let slot = (key.kem().to_u16(), *key.key_id());
        if self.index.contains_key(&slot) {
            return false;
        }
        self.index.insert(slot, self.keys.len());
        self.keys.push(key);
        true
    }

    /// The number of keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The keys, in the order they were added.
    pub fn iter(&self) -> impl Iterator<Item = &SecretKey> {
        self.keys.iter()
    }
}

impl Keys for KeySet {}

impl sealed::Lookup for KeySet {
    fn find(&self, kem: KemId, key_id: &[u8; KEY_ID_LEN], _: sealed::Token) -> Option<&SecretKey> {
        self.index
            .get(&(kem.to_u16(), *key_id))
            .map(|&i| &self.keys[i])
    }
}

impl FromIterator<SecretKey> for KeySet {
    fn from_iter<I: IntoIterator<Item = SecretKey>>(iter: I) -> Self {
        let mut set = Self::new();
        for key in iter {
            set.insert(key);
        }
        set
    }
}

impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(&self.keys).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    const KEMS: [KemId; 3] = [KemId::X_WING, KemId::ML_KEM_768, KemId::ML_KEM_1024];

    #[test]
    fn seed_round_trip_and_key_id() {
        for kem in KEMS {
            let sk = SecretKey::generate(kem).unwrap();
            let seed = sk.to_seed().unwrap();
            assert_eq!(Some(seed.len()), kem.expect_info().seed_len);
            let again = SecretKey::from_seed(kem, seed.expose_secret()).unwrap();
            assert_eq!(again.public_key(), sk.public_key());
            assert_eq!(again.key_id(), sk.key_id());
            let pk = PublicKey::from_bytes(kem, sk.public_key().as_bytes()).unwrap();
            assert_eq!(pk.key_id(), sk.key_id());
            assert_eq!(pk.fingerprint(), sk.fingerprint());
            assert_eq!(&pk.fingerprint().key_id(), pk.key_id());
        }
    }

    /// D2.2: the fingerprint hashes the key family, which is the wire ID for every KEM
    /// registered so far, so `key_id` is still `SHA-256(u16(wire ID) ‖ pk)[..16]`.
    #[test]
    fn fingerprint_is_sha256_of_family_and_key() {
        let backend = crate::backend();
        let sk = SecretKey::from_seed(KemId::X_WING, &[0x5A; 32]).unwrap();
        let pk = sk.public_key();
        let mut digest = [0; 32];
        backend
            .hash(KEY_ID_HASH)
            .unwrap()
            .digest(&[&0xFE7Au16.to_be_bytes(), pk.as_bytes()], &mut digest)
            .unwrap();
        assert_eq!(pk.fingerprint().as_bytes(), &digest);
        assert_eq!(pk.key_id(), &digest[..16]);
        assert_eq!(format!("{}", pk.fingerprint()).len(), 64);
        // The fingerprint depends on the algorithm as well as the key bytes.
        assert_eq!(
            fingerprint(backend, KemId::from_u16(0x0A0A), pk.as_bytes()).unwrap_err(),
            Error::UnknownAlgorithm
        );
    }

    #[test]
    fn debug_is_redacted() {
        let sk = SecretKey::from_seed(KemId::X_WING, &[0x5A; 32]).unwrap();
        let shown = format!("{sk:?}");
        assert!(shown.starts_with("SecretKey(X-Wing, key_id "), "{shown}");
        assert!(shown.ends_with("[REDACTED])"));
        assert!(!shown.contains("5a5a5a5a"));
        let set: KeySet = [sk].into_iter().collect();
        assert!(!format!("{set:?}").contains("5a5a5a5a"));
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
        // The same check applies to records.
        let mut record = sk.public_key().to_record();
        record[6] = 0xFF;
        record[7] |= 0x0F;
        assert_eq!(
            PublicKey::from_record(&record).unwrap_err(),
            Error::InvalidPublicKey
        );
    }

    #[test]
    fn records_and_armor_round_trip() {
        for kem in KEMS {
            let sk = SecretKey::generate(kem).unwrap();
            let pk = sk.public_key();
            let record = pk.to_record();
            assert_eq!(&record[..4], b"PQP1");
            assert_eq!(record.len(), 6 + kem.expect_info().encapsulation_key_len);
            assert_eq!(&PublicKey::from_record(&record).unwrap(), pk);
            let text = pk.to_armor();
            assert!(text.starts_with("-----BEGIN AFTERQ PUBLIC KEY-----\n"));
            assert_eq!(&PublicKey::from_armor(&text).unwrap(), pk);

            let secret = sk.to_record().unwrap();
            assert_eq!(&secret.expose_secret()[..4], b"PQS1");
            assert_eq!(secret.expose_secret()[6], KEY_ENCODING_SEED);
            let back = SecretKey::from_record(secret.expose_secret()).unwrap();
            assert_eq!(back.public_key(), pk);
            let armored = sk.to_armor().unwrap();
            let back = SecretKey::from_armor(armored.expose_secret()).unwrap();
            assert_eq!(back.public_key(), pk);
            // A secret key is not a public key, and the other way round.
            assert_eq!(
                PublicKey::from_armor(armored.expose_secret()).unwrap_err(),
                Error::Malformed
            );
            assert_eq!(SecretKey::from_armor(&text).unwrap_err(), Error::Malformed);
        }
    }

    #[test]
    fn record_rules() {
        let sk = SecretKey::from_seed(KemId::ML_KEM_768, &[7; 64]).unwrap();
        let public = sk.public_key().to_record();
        let secret = sk.to_record().unwrap().expose_secret().to_vec();
        let changed = |r: &[u8], f: &dyn Fn(&mut Vec<u8>)| {
            let mut r = r.to_vec();
            f(&mut r);
            r
        };
        // K1: short, another kind, another version.
        assert_eq!(
            PublicKey::from_record(b"PQP1\xfe").unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            PublicKey::from_record(&secret).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            SecretKey::from_record(&public).unwrap_err(),
            Error::Malformed
        );
        let v2 = changed(&public, &|r| r[3] = b'2');
        assert_eq!(
            PublicKey::from_record(&v2).unwrap_err(),
            Error::UnknownAlgorithm
        );
        // K2: an unregistered KEM or key encoding.
        let grease = changed(&public, &|r| r[4..6].copy_from_slice(&[0x0A, 0x0A]));
        assert_eq!(
            PublicKey::from_record(&grease).unwrap_err(),
            Error::UnknownAlgorithm
        );
        let enc = changed(&secret, &|r| r[6] = 9);
        assert_eq!(
            SecretKey::from_record(&enc).unwrap_err(),
            Error::UnknownAlgorithm
        );
        // X-Wing has no expanded encoding.
        let xw = SecretKey::from_seed(KemId::X_WING, &[1; 32]).unwrap();
        let xw_expanded = changed(xw.to_record().unwrap().expose_secret(), &|r| {
            r[6] = KEY_ENCODING_EXPANDED;
        });
        assert_eq!(
            SecretKey::from_record(&xw_expanded).unwrap_err(),
            Error::UnknownAlgorithm
        );
        // K3: the key length must be the registry's.
        for record in [
            changed(&public, &|r| r.push(0)),
            public[..public.len() - 1].to_vec(),
        ] {
            assert_eq!(
                PublicKey::from_record(&record).unwrap_err(),
                Error::Malformed
            );
        }
        let long = changed(&secret, &|r| r.push(0));
        assert_eq!(SecretKey::from_record(&long).unwrap_err(), Error::Malformed);
        // Armor longer than the limit is refused before decoding.
        let huge = vec![b'A'; MAX_KEY_ARMOR_LEN + 1];
        assert_eq!(PublicKey::from_armor(&huge).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn key_sets_find_by_kem_and_key_id() {
        let a = SecretKey::generate(KemId::X_WING).unwrap();
        let b = SecretKey::generate(KemId::ML_KEM_1024).unwrap();
        let (a_id, b_id) = (*a.key_id(), *b.key_id());
        let a_again =
            SecretKey::from_seed(KemId::X_WING, a.to_seed().unwrap().expose_secret()).unwrap();
        let mut set = KeySet::new();
        assert!(set.insert(a));
        assert!(set.insert(b));
        assert!(!set.insert(a_again), "a duplicate is refused");
        assert_eq!(set.len(), 2);
        assert!(find_key(&set, KemId::X_WING, &a_id).is_some());
        assert!(find_key(&set, KemId::ML_KEM_1024, &b_id).is_some());
        // The KEM is part of the lookup.
        assert!(find_key(&set, KemId::ML_KEM_768, &a_id).is_none());
        assert!(find_key(&set, KemId::X_WING, &b_id).is_none());
    }
}
