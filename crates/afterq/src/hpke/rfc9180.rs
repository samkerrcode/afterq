//! The base-mode key schedule and encryption contexts of [RFC 9180]: the labelled KDF
//! functions (§4), the key schedule (§5.1), the context with its sequence number (§5.2) and
//! the secret export (§5.3).
//!
//! **This file is compiled twice from one source.** `afterq` compiles it as part of
//! `afterq::hpke`. The unpublished known-answer harness (`afterq-kat`) compiles the same file
//! again, privately, with `#[path]`, so that it can compare the intermediate values of the
//! key schedule with the published vectors without any build of `afterq` exposing them
//! (issue #19; DESIGN.md › Assurance requirements). So that both builds stay one
//! implementation:
//!
//! * the only imports are `alloc`, `core` and `afterq_core`; nothing names the enclosing
//!   crate or module;
//! * nothing is conditional: no `cfg` attribute, `cfg!`, `debug_assert!` or `env!`. An
//!   `afterq-kat` test scans for these. The scan is a string search, not a proof, so keep
//!   the file plain: no macros of its own and no `include!`;
//! * nothing is public that leaks a secret. The derivation step, [`derive_key_schedule`],
//!   is crate-private in both builds; the harness reads its output, `afterq` never exposes
//!   it.
//!
//! Both builds run `clippy -D warnings`, and `afterq-kat` calls only part of this file. An
//! item added here that `afterq-kat` does not use therefore fails as `dead_code` in the
//! harness. Before allowing it in `afterq-kat`'s `mod` declaration, either use the item in
//! the harness (better: test it there) or put it in `hpke.rs` instead. `afterq` itself does
//! not use the secret export, so its `mod` declaration expects `dead_code`; the harness is
//! therefore the build that notices an unused item.
//!
//! [RFC 9180]: https://www.rfc-editor.org/rfc/rfc9180

use alloc::{boxed::Box, vec, vec::Vec};
use core::fmt;

use afterq_core::backend::Backend;
use afterq_core::dynamic::{DynAead, DynAeadKey, DynKdf};
use afterq_core::registry::{AeadInfo, KdfShape};
use afterq_core::secret::SecretVec;
use afterq_core::{AeadId, Error, KdfId, Result};

/// The version label of RFC 9180 §4.
const VERSION_LABEL: &[u8] = b"HPKE-v1";
/// `mode_base` (RFC 9180 §5).
const MODE_BASE: u8 = 0x00;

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

/// The secrets the base-mode key schedule derives (§5.1), before they become a context.
///
/// A short-lived value: [`ScheduleSecrets::into_key_schedule`] turns it into a
/// [`KeySchedule`] and drops the raw AEAD key, which is zeroized like every field here.
/// Nothing outside the crate that compiles this file can obtain one.
pub(crate) struct ScheduleSecrets<'b> {
    /// The AEAD key (`key`).
    pub(crate) key: SecretVec,
    /// The base nonce (`base_nonce`).
    pub(crate) base_nonce: SecretVec,
    /// The exporter secret (`exporter_secret`).
    pub(crate) exporter_secret: SecretVec,
    kdf: &'b dyn DynKdf,
    aead: &'b dyn DynAead,
    aead_info: &'static AeadInfo,
    max_export_len: usize,
    suite_id: [u8; 10],
}

impl fmt::Debug for ScheduleSecrets<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScheduleSecrets")
            .field("suite_id", &self.suite_id)
            .finish_non_exhaustive()
    }
}

/// Derives the secrets of the base-mode key schedule of RFC 9180 §5.1 (`psk` and `psk_id`
/// empty) from a shared secret. Applications never call this: they reach it through the
/// `Setup` functions, which encapsulate or decapsulate first.
///
/// `kem_hpke_id` is the KEM's HPKE codepoint (it enters `suite_id` only); `kdf` and `aead`
/// are registry identifiers whose HPKE codepoints come from the registry. Fails with
/// [`Error::UnknownAlgorithm`] if either is unregistered or has no HPKE codepoint, with
/// [`Error::Unsupported`] for a one-stage KDF or one the backend does not serve.
pub(crate) fn derive_key_schedule<'b>(
    backend: &'b dyn Backend,
    kem_hpke_id: u16,
    kdf: KdfId,
    aead: AeadId,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<ScheduleSecrets<'b>> {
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
    Ok(ScheduleSecrets {
        key,
        base_nonce,
        exporter_secret,
        kdf: kdf_impl,
        aead: aead_impl,
        aead_info,
        max_export_len: kdf_info.max_output_len.min(usize::from(u16::MAX)),
        suite_id,
    })
}

impl<'b> ScheduleSecrets<'b> {
    /// Makes the backend's AEAD key from `key` and keeps what a context needs: the AEAD key
    /// object, the base nonce and the exporter secret. The raw `key` is dropped (and
    /// zeroized) here; no [`KeySchedule`] holds a second copy of it.
    pub(crate) fn into_key_schedule(self) -> Result<KeySchedule<'b>> {
        let aead_key = self.aead.new_key(self.key.expose_secret())?;
        Ok(KeySchedule {
            kdf: self.kdf,
            max_export_len: self.max_export_len,
            aead: self.aead_info,
            aead_key,
            base_nonce: self.base_nonce,
            exporter_secret: self.exporter_secret,
            suite_id: self.suite_id,
        })
    }
}

/// The key schedule of RFC 9180 §5.1, ready to become a context: [`derive_key_schedule`]
/// followed by [`ScheduleSecrets::into_key_schedule`].
pub(crate) fn run_key_schedule<'b>(
    backend: &'b dyn Backend,
    kem_hpke_id: u16,
    kdf: KdfId,
    aead: AeadId,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<KeySchedule<'b>> {
    derive_key_schedule(backend, kem_hpke_id, kdf, aead, shared_secret, info)?.into_key_schedule()
}

/// The output of the base-mode key schedule (§5.1) for one shared secret.
///
/// Turn it into a [`SenderContext`] or a [`ReceiverContext`]; a context is used in one
/// direction only, because both share the key and nonce sequence. It holds the AEAD key only
/// as the backend's key object, and offers no access to the base nonce or the exporter
/// secret.
pub struct KeySchedule<'b> {
    kdf: &'b dyn DynKdf,
    /// The longest export: `L` is a `u16` in `LabeledExpand`, and at most the KDF's
    /// maximum output.
    max_export_len: usize,
    aead: &'static AeadInfo,
    aead_key: Box<dyn DynAeadKey>,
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
