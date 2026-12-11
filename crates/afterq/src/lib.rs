//! # AfterQ
//!
//! Post-quantum envelope encryption with key lifecycle management.
//!
//! > **Experimental, unaudited.** AfterQ is an R&D project in early development and
//! > nothing here has had a security review. Don't use it to protect real data. The wire
//! > format (`PQE1`, `docs/SPEC.md`) is provisional until its transcript has been reviewed
//! > independently (decisions D1.3–D1.5).
//!
//! ## Status: Phase 1
//!
//! One-shot envelope encryption to one recipient: [`seal`] and [`open`], in attached and
//! [detached](seal_detached) form, bound to a caller-supplied context. Streaming, several
//! recipients and the CLI arrive in Phase 2; the keyring in Phase 4. See `ROADMAP.md`.
//!
//! ```
//! use afterq::{OpenPolicy, SecretKey, Suite};
//!
//! // The recipient generates a key pair and publishes the public half.
//! let recipient = SecretKey::generate_for(Suite::Default)?;
//!
//! // A sender seals to it. The context names the object; it is not stored in the file.
//! let envelope = afterq::seal(Suite::Default, &[recipient.public_key()], b"backups/2026-12", b"data")?;
//!
//! // The recipient opens with the same context.
//! let plaintext = afterq::open(&recipient, b"backups/2026-12", &OpenPolicy::default(), &envelope)?;
//! assert_eq!(plaintext, b"data");
//! # Ok::<(), afterq::Error>(())
//! ```
//!
//! What a sealed object is, byte for byte, is in `docs/SPEC.md`; [`format::Header`] parses
//! one for inspection. The lower layers stay reachable: the algorithm [`registry`], the
//! primitive interfaces in [`primitives`] and the backend compiled into this build,
//! through [`backend()`].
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

extern crate alloc;
#[cfg(test)]
extern crate std;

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

mod envelope;
pub mod format;
pub mod hpke;
mod keys;
mod schedule;
mod stream;

// Golden vectors need deterministic encapsulation, which only this backend offers today.
#[cfg(all(test, feature = "rustcrypto"))]
mod golden;

pub use afterq_core::{
    AeadId, Backend, BackendInfo, Class, Error, ExtensionType, HashId, KdfId, KemId, KeyEncoding,
    MacId, ProfileId, Result, SecretVec, SharedSecret, SigId, StanzaType, Status, Suite, registry,
};
pub use envelope::{Detached, OpenPolicy, open, open_detached, seal, seal_detached};
pub use format::MAX_CONTEXT_LEN;
pub use keys::{PublicKey, SecretKey};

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
