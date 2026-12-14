//! HPKE base mode ([RFC 9180]) over the L0 traits.
//!
//! > **Low level, not covered by any stability promise.** Use [`seal`](crate::seal) and
//! > [`open`](crate::open). Whether this module stays public in 0.2 is an open decision
//! > (R2, issue #25).
//! >
//! > Since 0.1.1 no build of `afterq` exposes the raw key schedule or its intermediate
//! > secrets (the AEAD key, base nonce and exporter secret), and a [`KeySchedule`] keeps no
//! > second copy of the AEAD key. The `test-support` feature, which used to expose them to
//! > the known-answer harness, has no effect and goes away in 0.2.0 (issues #19, #24).
//!
//! Implemented once, from the RFC: the labelled KDF functions (§4), the base-mode key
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
//! **How it is tested.** The key schedule and contexts live in `hpke/rfc9180.rs`. The
//! known-answer harness (`afterq-kat`, unpublished) compiles that same file privately to
//! compare every intermediate value with the published vectors, starting from the vectors'
//! shared secrets. The compiled code is checked directly in two ways. HPKE vectors whose KEM
//! AfterQ serves (today 2, from the HPKE-PQ draft) are also opened through this module's
//! public [`setup_base_receiver`]. The `PQE1` golden vectors open through
//! [`open`](crate::open), which calls [`open_base`]. The RFC 9180 vectors use classical
//! KEMs, so they cannot be opened this way.
//! Deterministic encapsulation is not available here: the harness obtains
//! `(enc, shared_secret)` from `afterq_core::hazmat` itself.
//!
//! [RFC 9180]: https://www.rfc-editor.org/rfc/rfc9180

use alloc::vec::Vec;

use afterq_core::backend::Backend;
use afterq_core::dynamic::{DynDecapsulationKey, DynEncapsulationKey};
use afterq_core::{AeadId, Error, KdfId, KemId, Result, SharedSecret};

// Compiled again, privately, by the known-answer harness: see that file's docs.
mod rfc9180;

#[cfg(test)]
pub(crate) use rfc9180::derive_key_schedule;
use rfc9180::run_key_schedule;
pub use rfc9180::{KeySchedule, ReceiverContext, SenderContext};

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

/// The known-answer internals that the `test-support` feature exposed in 0.1.0 are gone,
/// with or without that feature (issue #19). Each snippet below must fail to compile;
/// `cargo xtask features` also runs them with the feature on.
///
/// The raw key schedule from a shared secret:
///
/// ```compile_fail
/// let _ = afterq::hpke::key_schedule;
/// ```
///
/// ```compile_fail
/// let _ = afterq::hpke::run_key_schedule;
/// ```
///
/// ```compile_fail
/// let _ = afterq::hpke::derive_key_schedule;
/// ```
///
/// The getters for the AEAD key, the base nonce and the exporter secret:
///
/// ```compile_fail
/// fn f(ks: &afterq::hpke::KeySchedule<'_>) { let _ = ks.key(); }
/// ```
///
/// ```compile_fail
/// fn f(ks: &afterq::hpke::KeySchedule<'_>) { let _ = ks.base_nonce(); }
/// ```
///
/// ```compile_fail
/// fn f(ks: &afterq::hpke::KeySchedule<'_>) { let _ = ks.exporter_secret(); }
/// ```
///
/// The same shapes with public items compile, so the snippets above fail for the right
/// reason:
///
/// ```no_run
/// fn f(ks: afterq::hpke::KeySchedule<'_>) -> afterq::hpke::SenderContext<'_> {
///     ks.into_sender()
/// }
/// let _ = afterq::hpke::setup_base_receiver;
/// ```
#[cfg(doctest)]
pub struct RemovedTestSupport;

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
    fn derived_secrets_become_a_working_context() {
        let b = backend();
        let ss = [7u8; 32];
        let secrets = derive_key_schedule(
            b,
            0x647A,
            KdfId::HKDF_SHA256,
            AeadId::CHACHA20_POLY1305,
            &ss,
            b"i",
        )
        .unwrap();
        assert_eq!(secrets.key.len(), 32);
        assert_eq!(secrets.base_nonce.len(), 12);
        assert_eq!(secrets.exporter_secret.len(), 32);
        // Debug shows the suite, never a secret.
        let shown = alloc::format!("{secrets:?}");
        assert!(shown.starts_with("ScheduleSecrets"), "{shown}");
        assert!(
            !shown.contains("key:") && !shown.contains("nonce"),
            "{shown}"
        );
        let mut s = secrets.into_key_schedule().unwrap().into_sender();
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
        let ct = s.seal(b"a", b"m").unwrap();
        assert_eq!(r.open(b"a", &ct).unwrap(), b"m");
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
