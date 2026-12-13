//! HPKE base mode ([RFC 9180]) over the L0 traits.
//!
//! > **Low level, not covered by any stability promise.** Use [`seal`](crate::seal) and
//! > [`open`](crate::open). This module is public so that the known-answer harness can run
//! > the published HPKE vectors against the exact code the envelope uses.
//! >
//! > The raw key schedule (`key_schedule`, from a shared secret) and the getters for its
//! > key, base nonce and exporter secret exist only with the `test-support` feature, which
//! > the known-answer harness enables. Never enable it in an application. They are hidden
//! > from these docs and outside semver: any release may change or remove them.
//!
//! Implemented once, here, from the RFC: the labelled KDF functions (§4), the base-mode key
//! schedule (§5.1), the encryption context with its sequence number (§5.2), the secret
//! export (§5.3) and the single-shot API (§6.1). The KEM, KDF and AEAD are chosen by
//! registry identifier at run time and reached only through the backend's `dyn` traits;
//! nothing here imports a cryptography library or hard-codes an algorithm. HPKE always uses
//! the **HPKE codepoint** recorded in the registry, which for a draft algorithm differs from
//! its private-use wire ID (DESIGN.md › Draft tracking).
//!
//! Only the base mode and two-stage (HKDF-style) KDFs are implemented. The PQ KEMs come from
//! draft-ietf-hpke-pq-05, which is written against the HPKE revision
//! (draft-ietf-hpke-hpke); for two-stage KDFs its key schedule is the RFC 9180 one, which
//! the draft's published vectors confirm (`cargo xtask kat`). One-stage KDFs (the SHAKE
//! KDFs of those drafts) use a different key schedule and fail with
//! [`Error::Unsupported`] until it is added.
//!
//! Deterministic encapsulation is not available here. The known-answer harness obtains
//! `(enc, shared_secret)` from `afterq_core::hazmat` itself and passes the shared secret to
//! `key_schedule` (feature `test-support`).
//!
//! [RFC 9180]: https://www.rfc-editor.org/rfc/rfc9180

use alloc::{boxed::Box, vec, vec::Vec};
use core::fmt;

use afterq_core::backend::Backend;
use afterq_core::dynamic::{DynAeadKey, DynDecapsulationKey, DynEncapsulationKey, DynKdf};
use afterq_core::registry::{AeadInfo, KdfShape};
use afterq_core::secret::SecretVec;
use afterq_core::{AeadId, Error, KdfId, KemId, Result, SharedSecret};

/// The version label of RFC 9180 §4.
const VERSION_LABEL: &[u8] = b"HPKE-v1";
/// `mode_base` (RFC 9180 §5).
const MODE_BASE: u8 = 0x00;

/// The algorithms of one HPKE use, as registry (wire) identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Suite {
    /// The KEM.
    pub kem: KemId,
    /// The KDF (two-stage).
    pub kdf: KdfId,
    /// The AEAD.
    pub aead: AeadId,
}

/// The HPKE codepoint of a registered KEM, or [`Error::UnknownAlgorithm`].
pub fn kem_hpke_id(kem: KemId) -> Result<u16> {
    kem.info()
        .and_then(|info| info.hpke_id)
        .ok_or(Error::UnknownAlgorithm)
}

/// `suite_id = "HPKE" ‖ I2OSP(kem_id, 2) ‖ I2OSP(kdf_id, 2) ‖ I2OSP(aead_id, 2)` (§5.1).
fn suite_id(kem: u16, kdf: u16, aead: u16) -> [u8; 10] {
    let mut out = [0; 10];
    out[..4].copy_from_slice(b"HPKE");
    out[4..6].copy_from_slice(&kem.to_be_bytes());
    out[6..8].copy_from_slice(&kdf.to_be_bytes());
    out[8..].copy_from_slice(&aead.to_be_bytes());
    out
}

/// `LabeledExtract(salt, label, ikm)` (§4).
fn labeled_extract(
    kdf: &dyn DynKdf,
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
    out: &mut [u8],
) -> Result<()> {
    kdf.extract(salt, &[VERSION_LABEL, suite_id, label, ikm], out)
}

/// `LabeledExpand(prk, label, info, L)` (§4), with `L = out.len()`.
fn labeled_expand(
    kdf: &dyn DynKdf,
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let len = u16::try_from(out.len())
        .map_err(|_| Error::InvalidLength)?
        .to_be_bytes();
    kdf.expand(prk, &[&len, VERSION_LABEL, suite_id, label, info], out)
}

/// The output of the base-mode key schedule (§5.1) for one shared secret.
///
/// Turn it into a [`SenderContext`] or a [`ReceiverContext`]; a context is used in one
/// direction only, because both share the key and nonce sequence.
pub struct KeySchedule<'b> {
    kdf: &'b dyn DynKdf,
    /// The longest export: `L` is a `u16` in `LabeledExpand`, and at most the KDF's
    /// maximum output.
    max_export_len: usize,
    aead: &'static AeadInfo,
    aead_key: Box<dyn DynAeadKey>,
    /// A second copy of the AEAD key, kept only for the known-answer getter.
    #[cfg(any(test, feature = "test-support"))]
    key: SecretVec,
    base_nonce: SecretVec,
    exporter_secret: SecretVec,
    suite_id: [u8; 10],
}

impl fmt::Debug for KeySchedule<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySchedule")
            .field("suite_id", &self.suite_id)
            .finish_non_exhaustive()
    }
}

/// Runs the base-mode key schedule of RFC 9180 §5.1 (`psk` and `psk_id` empty) from a
/// shared secret. For known-answer tests only (feature `test-support`); applications use
/// the `Setup` functions, which encapsulate or decapsulate first.
///
/// `kem_hpke_id` is the KEM's HPKE codepoint (it enters `suite_id` only); `kdf` and `aead`
/// are registry identifiers whose HPKE codepoints come from the registry. Fails with
/// [`Error::UnknownAlgorithm`] if either is unregistered or has no HPKE codepoint, with
/// [`Error::Unsupported`] for a one-stage KDF or one the backend does not serve.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn key_schedule<'b>(
    backend: &'b dyn Backend,
    kem_hpke_id: u16,
    kdf: KdfId,
    aead: AeadId,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<KeySchedule<'b>> {
    run_key_schedule(backend, kem_hpke_id, kdf, aead, shared_secret, info)
}

/// The key schedule of RFC 9180 §5.1; see `key_schedule`.
pub(crate) fn run_key_schedule<'b>(
    backend: &'b dyn Backend,
    kem_hpke_id: u16,
    kdf: KdfId,
    aead: AeadId,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<KeySchedule<'b>> {
    let kdf_info = kdf.info().ok_or(Error::UnknownAlgorithm)?;
    let aead_info = aead.info().ok_or(Error::UnknownAlgorithm)?;
    let kdf_hpke = kdf_info.hpke_id.ok_or(Error::UnknownAlgorithm)?;
    let aead_hpke = aead_info.hpke_id.ok_or(Error::UnknownAlgorithm)?;
    let KdfShape::TwoStage { prk_len: nh } = kdf_info.shape else {
        return Err(Error::Unsupported);
    };
    let kdf_impl = backend.kdf(kdf)?;
    let aead_impl = backend.aead(aead)?;
    let suite_id = suite_id(kem_hpke_id, kdf_hpke, aead_hpke);

    // key_schedule_context = mode ‖ psk_id_hash ‖ info_hash
    let mut context = vec![0; 1 + 2 * nh];
    context[0] = MODE_BASE;
    let (psk_id_hash, info_hash) = context[1..].split_at_mut(nh);
    labeled_extract(kdf_impl, &suite_id, b"", b"psk_id_hash", b"", psk_id_hash)?;
    labeled_extract(kdf_impl, &suite_id, b"", b"info_hash", info, info_hash)?;

    // secret = LabeledExtract(shared_secret, "secret", psk)
    let mut secret = SecretVec::zeroed(nh);
    labeled_extract(
        kdf_impl,
        &suite_id,
        shared_secret,
        b"secret",
        b"",
        secret.expose_secret_mut(),
    )?;
    let mut key = SecretVec::zeroed(aead_info.key_len);
    labeled_expand(
        kdf_impl,
        &suite_id,
        secret.expose_secret(),
        b"key",
        &context,
        key.expose_secret_mut(),
    )?;
    let mut base_nonce = SecretVec::zeroed(aead_info.nonce_len);
    labeled_expand(
        kdf_impl,
        &suite_id,
        secret.expose_secret(),
        b"base_nonce",
        &context,
        base_nonce.expose_secret_mut(),
    )?;
    let mut exporter_secret = SecretVec::zeroed(nh);
    labeled_expand(
        kdf_impl,
        &suite_id,
        secret.expose_secret(),
        b"exp",
        &context,
        exporter_secret.expose_secret_mut(),
    )?;
    let aead_key = aead_impl.new_key(key.expose_secret())?;
    Ok(KeySchedule {
        kdf: kdf_impl,
        max_export_len: kdf_info.max_output_len.min(usize::from(u16::MAX)),
        aead: aead_info,
        aead_key,
        #[cfg(any(test, feature = "test-support"))]
        key,
        base_nonce,
        exporter_secret,
        suite_id,
    })
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
impl KeySchedule<'_> {
    /// The AEAD key (known-answer tests only; feature `test-support`).
    pub fn key(&self) -> &SecretVec {
        &self.key
    }

    /// The base nonce (known-answer tests only; feature `test-support`).
    pub fn base_nonce(&self) -> &[u8] {
        self.base_nonce.expose_secret()
    }

    /// The exporter secret (known-answer tests only; feature `test-support`).
    pub fn exporter_secret(&self) -> &SecretVec {
        &self.exporter_secret
    }
}

impl<'b> KeySchedule<'b> {
    /// The sender's context.
    pub fn into_sender(self) -> SenderContext<'b> {
        SenderContext(Context::new(self))
    }

    /// The recipient's context.
    pub fn into_receiver(self) -> ReceiverContext<'b> {
        ReceiverContext(Context::new(self))
    }
}

/// The state both context roles share (§5.2).
struct Context<'b> {
    schedule: KeySchedule<'b>,
    seq: u64,
}

impl<'b> Context<'b> {
    fn new(schedule: KeySchedule<'b>) -> Self {
        Self { schedule, seq: 0 }
    }

    /// `ComputeNonce(seq)`: the base nonce XOR the big-endian sequence number.
    fn nonce(&self) -> SecretVec {
        let mut nonce = SecretVec::new(self.schedule.base_nonce.expose_secret().to_vec());
        let seq = self.seq.to_be_bytes();
        let bytes = nonce.expose_secret_mut();
        let offset = bytes.len() - seq.len();
        for (n, s) in bytes[offset..].iter_mut().zip(seq) {
            *n ^= s;
        }
        nonce
    }

    /// `IncrementSeq`: fails once the sequence number would wrap (`MessageLimitReachedError`).
    fn increment(&mut self) -> Result<()> {
        self.seq = self.seq.checked_add(1).ok_or(Error::Policy)?;
        Ok(())
    }

    fn check_seq(&self) -> Result<()> {
        // The nonce is at least 8 bytes, so the limit is the u64 maximum.
        if self.seq == u64::MAX {
            return Err(Error::Policy);
        }
        Ok(())
    }

    fn export(&self, exporter_context: &[u8], len: usize) -> Result<SecretVec> {
        let s = &self.schedule;
        // Checked before allocating: `len` is the caller's argument.
        if len > s.max_export_len {
            return Err(Error::InvalidLength);
        }
        let mut out = SecretVec::zeroed(len);
        labeled_expand(
            s.kdf,
            &s.suite_id,
            s.exporter_secret.expose_secret(),
            b"sec",
            exporter_context,
            out.expose_secret_mut(),
        )?;
        Ok(out)
    }
}

/// A sender's encryption context: seals messages in sequence (§5.2).
pub struct SenderContext<'b>(Context<'b>);

impl SenderContext<'_> {
    /// `ContextS.Seal(aad, pt)`: the ciphertext with its tag appended.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        self.0.check_seq()?;
        let tag_len = self.0.schedule.aead.tag_len;
        let mut out = vec![0; plaintext.len() + tag_len];
        let (body, tag) = out.split_at_mut(plaintext.len());
        body.copy_from_slice(plaintext);
        let nonce = self.0.nonce();
        self.0
            .schedule
            .aead_key
            .seal_in_place(nonce.expose_secret(), aad, body, tag)?;
        self.0.increment()?;
        Ok(out)
    }

    /// `Context.Export(exporter_context, L)` (§5.3). `len` above the KDF's maximum output
    /// (or 65535) is [`Error::InvalidLength`], before anything is allocated.
    pub fn export(&self, exporter_context: &[u8], len: usize) -> Result<SecretVec> {
        self.0.export(exporter_context, len)
    }
}

/// A recipient's encryption context: opens messages in sequence (§5.2).
pub struct ReceiverContext<'b>(Context<'b>);

impl ReceiverContext<'_> {
    /// `ContextR.Open(aad, ct)`. A failure is [`Error::Crypto`] and does not advance the
    /// sequence number; a ciphertext shorter than the tag is [`Error::InvalidLength`].
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.0.check_seq()?;
        let tag_len = self.0.schedule.aead.tag_len;
        let body_len = ciphertext
            .len()
            .checked_sub(tag_len)
            .ok_or(Error::InvalidLength)?;
        let (body, tag) = ciphertext.split_at(body_len);
        let mut out = body.to_vec();
        let nonce = self.0.nonce();
        self.0
            .schedule
            .aead_key
            .open_in_place(nonce.expose_secret(), aad, &mut out, tag)?;
        self.0.increment()?;
        Ok(out)
    }

    /// `Context.Export(exporter_context, L)` (§5.3). `len` above the KDF's maximum output
    /// (or 65535) is [`Error::InvalidLength`], before anything is allocated.
    pub fn export(&self, exporter_context: &[u8], len: usize) -> Result<SecretVec> {
        self.0.export(exporter_context, len)
    }
}

/// The sender side of the key schedule for an encapsulation that has already happened.
pub(crate) fn setup_sender_with<'b>(
    backend: &'b dyn Backend,
    suite: Suite,
    shared_secret: &SharedSecret,
    info: &[u8],
) -> Result<SenderContext<'b>> {
    run_key_schedule(
        backend,
        kem_hpke_id(suite.kem)?,
        suite.kdf,
        suite.aead,
        shared_secret.expose_secret(),
        info,
    )
    .map(KeySchedule::into_sender)
}

/// `SetupBaseS(pkR, info)` (§5.1.1): encapsulates to `recipient` with the backend's RNG.
/// Returns `enc` and the sender context.
pub fn setup_base_sender<'b>(
    backend: &'b dyn Backend,
    suite: Suite,
    recipient: &dyn DynEncapsulationKey,
    info: &[u8],
) -> Result<(Vec<u8>, SenderContext<'b>)> {
    if recipient.info().id != suite.kem {
        return Err(Error::InvalidPublicKey);
    }
    let (enc, shared_secret) = recipient.encapsulate()?;
    let context = setup_sender_with(backend, suite, &shared_secret, info)?;
    Ok((enc, context))
}

/// `SetupBaseR(enc, skR, info)` (§5.1.1).
pub fn setup_base_receiver<'b>(
    backend: &'b dyn Backend,
    suite: Suite,
    key: &dyn DynDecapsulationKey,
    enc: &[u8],
    info: &[u8],
) -> Result<ReceiverContext<'b>> {
    if key.info().id != suite.kem {
        return Err(Error::InvalidPublicKey);
    }
    if enc.len() != key.info().ciphertext_len {
        return Err(Error::InvalidLength);
    }
    let shared_secret = key.decapsulate(enc)?;
    run_key_schedule(
        backend,
        kem_hpke_id(suite.kem)?,
        suite.kdf,
        suite.aead,
        shared_secret.expose_secret(),
        info,
    )
    .map(KeySchedule::into_receiver)
}

/// `Seal<MODE_BASE>(pkR, info, aad, pt)` (§6.1): returns `(enc, ct)`.
pub fn seal_base(
    backend: &dyn Backend,
    suite: Suite,
    recipient: &dyn DynEncapsulationKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (enc, mut context) = setup_base_sender(backend, suite, recipient, info)?;
    Ok((enc, context.seal(aad, plaintext)?))
}

/// `Open<MODE_BASE>(enc, skR, info, aad, ct)` (§6.1).
pub fn open_base(
    backend: &dyn Backend,
    suite: Suite,
    key: &dyn DynDecapsulationKey,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    setup_base_receiver(backend, suite, key, enc, info)?.open(aad, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend;

    const SUITE: Suite = Suite {
        kem: KemId::X_WING,
        kdf: KdfId::HKDF_SHA256,
        aead: AeadId::AES_256_GCM,
    };

    #[test]
    fn single_shot_round_trip_and_tamper() {
        let b = backend();
        let sk = b.kem(KemId::X_WING).unwrap().generate().unwrap();
        let pk = sk.encapsulation_key().unwrap();
        let (enc, ct) = seal_base(b, SUITE, &*pk, b"info", b"aad", b"hello").unwrap();
        assert_eq!(ct.len(), 5 + 16);
        let pt = open_base(b, SUITE, &*sk, &enc, b"info", b"aad", &ct).unwrap();
        assert_eq!(pt, b"hello");
        for (info, aad) in [(&b"inf0"[..], &b"aad"[..]), (b"info", b"aaD")] {
            assert_eq!(
                open_base(b, SUITE, &*sk, &enc, info, aad, &ct).unwrap_err(),
                Error::Crypto
            );
        }
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_eq!(
            open_base(b, SUITE, &*sk, &enc, b"info", b"aad", &bad).unwrap_err(),
            Error::Crypto
        );
        assert_eq!(
            open_base(b, SUITE, &*sk, &enc[1..], b"info", b"aad", &ct).unwrap_err(),
            Error::InvalidLength
        );
    }

    #[test]
    fn contexts_sequence_and_export() {
        let b = backend();
        let ss = [7u8; 32];
        let mut s = run_key_schedule(
            b,
            0x647A,
            KdfId::HKDF_SHA256,
            AeadId::CHACHA20_POLY1305,
            &ss,
            b"i",
        )
        .unwrap()
        .into_sender();
        let mut r = run_key_schedule(
            b,
            0x647A,
            KdfId::HKDF_SHA256,
            AeadId::CHACHA20_POLY1305,
            &ss,
            b"i",
        )
        .unwrap()
        .into_receiver();
        let c0 = s.seal(b"a", b"m0").unwrap();
        let c1 = s.seal(b"a", b"m1").unwrap();
        assert_ne!(c0[..2], c1[..2]);
        // Out of order fails and does not advance the sequence.
        assert_eq!(r.open(b"a", &c1).unwrap_err(), Error::Crypto);
        assert_eq!(r.open(b"a", &c0).unwrap(), b"m0");
        assert_eq!(r.open(b"a", &c1).unwrap(), b"m1");
        assert_eq!(s.export(b"x", 42).unwrap(), r.export(b"x", 42).unwrap());
        // Export lengths: HKDF-SHA256 gives at most 255 * 32 bytes; longer requests, and
        // ones a u16 cannot encode, fail before any allocation.
        assert_eq!(s.export(b"x", 255 * 32).unwrap().len(), 255 * 32);
        assert_eq!(
            s.export(b"x", 255 * 32 + 1).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            s.export(b"x", usize::MAX).unwrap_err(),
            Error::InvalidLength
        );
    }

    #[test]
    fn algorithms_without_hpke_codepoints_or_two_stage_kdfs_are_refused() {
        let b = backend();
        assert_eq!(
            run_key_schedule(
                b,
                1,
                KdfId::HKDF_SHA256,
                AeadId::XCHACHA20_POLY1305,
                &[0; 32],
                b""
            )
            .unwrap_err(),
            Error::UnknownAlgorithm
        );
        assert_eq!(
            run_key_schedule(
                b,
                1,
                KdfId::from_u16(0x2A2A),
                AeadId::AES_256_GCM,
                &[0; 32],
                b""
            )
            .unwrap_err(),
            Error::UnknownAlgorithm
        );
        let sk = b.kem(KemId::ML_KEM_768).unwrap().generate().unwrap();
        let pk = sk.encapsulation_key().unwrap();
        assert_eq!(
            seal_base(b, SUITE, &*pk, b"", b"", b"").unwrap_err(),
            Error::InvalidPublicKey
        );
    }
}
