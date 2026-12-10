//! # AfterQ
//!
//! Post-quantum envelope encryption with key lifecycle management.
//!
//! > **Experimental, unaudited.** AfterQ is an R&D project in early development and
//! > nothing here has had a security review. Don't use it to protect real data.
//!
//! ## Status: Phase 0
//!
//! This release contains layer 0 only: the algorithm [`registry`], the primitive
//! interfaces in [`primitives`], and the one backend compiled into this build, reached
//! through [`backend()`]. The envelope API (`seal` and `open`) arrives in Phase 1. See
//! `ROADMAP.md`.
//!
//! ```
//! use afterq::KemId;
//!
//! // Pick a KEM from its wire identifier, as a reader of a header would.
//! let kem = afterq::backend().kem(KemId::X_WING)?;
//! let recipient = kem.generate()?;
//! let (ciphertext, sender_secret) = recipient.encapsulation_key()?.encapsulate()?;
//! let recipient_secret = recipient.decapsulate(&ciphertext)?;
//! assert_eq!(sender_secret, recipient_secret); // constant-time comparison
//! # Ok::<(), afterq::Error>(())
//! ```
//!
//! ## Backends
//!
//! Exactly one backend feature is enabled per build: `rustcrypto` (the default) today,
//! `libcrux` and `aws-lc-rs` from Phase 3. Any other combination is a compile error, so a
//! build never silently uses a different library. [`backend_info()`] reports which
//! libraries and versions a build actually contains.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(not(any(feature = "rustcrypto", feature = "libcrux", feature = "aws-lc-rs")))]
compile_error!(
    "afterq: enable exactly one backend feature: `rustcrypto` (the default), `libcrux` or \
     `aws-lc-rs`."
);

#[cfg(any(
    all(feature = "rustcrypto", feature = "libcrux"),
    all(feature = "rustcrypto", feature = "aws-lc-rs"),
    all(feature = "libcrux", feature = "aws-lc-rs"),
))]
compile_error!(
    "afterq: more than one backend feature is enabled. Exactly one is allowed, so that a build \
     never falls back to another library. To select `libcrux` or `aws-lc-rs`, set \
     `default-features = false`."
);

#[cfg(feature = "libcrux")]
compile_error!("afterq: the `libcrux` backend is planned for Phase 3 and does not exist yet.");

#[cfg(feature = "aws-lc-rs")]
compile_error!("afterq: the `aws-lc-rs` backend is planned for Phase 3 and does not exist yet.");

pub use afterq_core::{
    AeadId, Backend, BackendInfo, Class, Error, HashId, KdfId, KemId, KeyEncoding, MacId,
    ProfileId, Result, SecretVec, SharedSecret, SigId, Status, Suite, registry,
};

/// Constant-time helpers for secret values.
pub mod secret {
    pub use afterq_core::secret::{SecretVec, SharedSecret, ct_eq};
}

/// Layer-0 primitive interfaces, as served by [`backend()`](crate::backend).
///
/// These are the object-safe traits; deterministic operations are deliberately not
/// reachable from this crate.
pub mod primitives {
    pub use afterq_core::backend::{Component, ValidatedModule};
    pub use afterq_core::dynamic::{
        DynAead, DynAeadKey, DynDecapsulationKey, DynEncapsulationKey, DynHash, DynHashState,
        DynKdf, DynKem, DynMac, DynSig, DynSigningKey, DynVerifyingKey,
    };
    pub use afterq_core::traits::Rng;
}

/// The backend compiled into this build.
#[cfg(all(
    feature = "rustcrypto",
    not(any(feature = "libcrux", feature = "aws-lc-rs"))
))]
pub fn backend() -> &'static dyn Backend {
    afterq_backend_rustcrypto::backend()
}

/// Facts about the backend compiled into this build: its name, the libraries and exact
/// versions it is built from, any validated module, and the algorithms it serves.
#[cfg(all(
    feature = "rustcrypto",
    not(any(feature = "libcrux", feature = "aws-lc-rs"))
))]
pub fn backend_info() -> &'static BackendInfo {
    backend().info()
}
