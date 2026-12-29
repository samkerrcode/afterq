//! # AfterQ
//!
//! Post-quantum envelope encryption for files and messages.
//!
//! > **Experimental, unaudited.** AfterQ is an R&D project in early development and has
//! > not undergone an independent expert security review or audit. Don't use it to protect
//! > real data. The wire format (`PQE1`, `docs/SPEC.md`) has fixed bytes since 0.1.0, but
//! > its cryptographic assurance is provisional until its transcript has been reviewed
//! > independently (decisions D1.3–D1.5, D2.5): a fix would come as a new format (`PQE2`),
//! > and a later 0.x release may not open files written by this one.
//!
//! ## Status: Phase 2
//!
//! Envelope encryption to 1–256 recipients, bound to a caller-supplied context: one-shot
//! [`seal`] and [`open`] in attached and [detached](seal_detached) form, the streaming
//! [`Sealer`] and [`Opener`] for large data in constant memory (up to each payload
//! profile's per-object limit, `docs/SPEC.md` § 9), key records and
//! [armor] with fingerprints, and an algorithm-status policy on both sides. The
//! optional `std` feature adds `afterq::io` adapters for readers, writers and files. The keyring
//! arrives in Phase 4. See `ROADMAP.md`.
//!
//! Every suite is `Experimental` today (every post-quantum KEM is still a draft or newly
//! standardized), so sealing needs an explicit opt-in: [`SealPolicy::allow_experimental`].
//!
//! ```
//! use afterq::{OpenPolicy, SealPolicy, SecretKey, Suite};
//!
//! // The recipient generates a key pair and publishes the public half.
//! let recipient = SecretKey::generate_for(Suite::Default)?;
//!
//! // A sender seals to it. The context names the object; it is not stored in the file.
//! let envelope = afterq::seal(
//!     Suite::Default,
//!     &[recipient.public_key()],
//!     b"backups/2026-12",
//!     &SealPolicy::allow_experimental(),
//!     b"data",
//! )?;
//!
//! // The recipient opens with the same context.
//! let plaintext = afterq::open(&recipient, b"backups/2026-12", &OpenPolicy::default(), &envelope)?;
//! assert_eq!(plaintext, b"data");
//! # Ok::<(), afterq::Error>(())
//! ```
//!
//! Plaintext from the streaming [`Opener`] is **provisional until [`Opener::finish`]
//! returns `Ok`**; one-shot [`open`] and `io::open_to_path` release only verified output
//! (decision D2.3).
//!
//! What a sealed object is, byte for byte, is in `docs/SPEC.md`.
//!
//! ## Where to start
//!
//! | To | Use |
//! |---|---|
//! | Generate a recipient key | [`SecretKey::generate_for`] |
//! | Encrypt and decrypt data that fits in memory | [`seal`] and [`open`] |
//! | Encrypt and decrypt large data | [`Sealer`] and [`Opener`], or `afterq::io` for readers, writers and files |
//! | Open with any of several keys | [`KeySet`] |
//! | Read or write keys as text | [`PublicKey::to_armor`], [`SecretKey::to_armor`] and their `from_armor` |
//! | See what is in an envelope, without authenticating it | [`format::Header::parse`] |
//! | Check which backend a build contains | [`backend_info()`] |
//!
//! ## Public API
//!
//! Semver covers what this crate exports: before 1.0, only a minor release (0.2 to 0.3) may
//! break a caller. There are two kinds of item:
//!
//! * **The application API**: sealing and opening, keys, policies, suites, errors, [armor] and
//!   `afterq::io`.
//! * **Inspection and advanced integration**: [`format`](mod@format) and [`registry`], with the
//!   identifier types, describe what is in an envelope, as `afterq inspect` does. [`VERSION`]
//!   and [`backend_info()`] say what a build contains. These follow the wire format and the set
//!   of algorithms, so they grow more often: match their enums with a wildcard arm.
//!
//! The primitives and the backend interface are not exported. The crates this one is built from
//! (`afterq-core`, `afterq-backend-rustcrypto`) are internal and promise no stability of their
//! own.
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
#[cfg(any(test, feature = "std"))]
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

pub mod armor;
mod envelope;
pub mod format;
mod hpke;
#[cfg(feature = "std")]
pub mod io;
mod keys;
#[cfg(test)]
mod repository;
mod schedule;
mod stream;
mod streaming;

// Golden vectors need deterministic encapsulation, which only this backend offers today.
#[cfg(all(test, feature = "rustcrypto"))]
mod golden;

// Every `afterq-core` item exported here is part of this crate's public API, with its public
// methods and fields (DESIGN.md › Public API surface).
pub use afterq_core::backend::{BackendInfo, Component, ValidatedModule};
pub use afterq_core::registry;
pub use afterq_core::{
    AeadId, Class, Error, ExtensionType, HashId, KdfId, KemId, KeyEncoding, MacId, ProfileId,
    Result, SecretVec, SigId, StanzaType, Status, Suite,
};
pub use envelope::{Detached, OpenPolicy, SealPolicy, open, open_detached, seal, seal_detached};
pub use format::{MAX_CONTEXT_LEN, MAX_RECIPIENTS};
pub use keys::{FINGERPRINT_LEN, Fingerprint, KeySet, Keys, PublicKey, SecretKey};
pub use streaming::{Opener, Sealer};

/// The version of this crate, such as `0.2.0`: what a language binding or a diagnostic reports
/// as the AfterQ it was built with. `CARGO_PKG_VERSION` in another crate is that crate's own.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The backend compiled into this build.
#[cfg(all(
    feature = "rustcrypto",
    not(any(feature = "libcrux", feature = "aws-lc-rs"))
))]
pub(crate) fn backend() -> &'static dyn afterq_core::Backend {
    afterq_backend_rustcrypto::backend()
}

/// Facts about the backend compiled into this build: its name, the libraries and exact
/// versions it is built from, any validated module, and the algorithms it serves.
///
/// For checking at run time which backend a build got, and for diagnostics:
///
/// ```
/// let info = afterq::backend_info();
/// println!("afterq {} on {}", afterq::VERSION, info.name);
/// for library in info.components {
///     println!("  {} {}", library.name, library.version);
/// }
/// ```
///
/// The function and the types it returns are stable under semver. The values are not: a
/// library's version can change in a patch release, and fields may be added in any release.
#[cfg(all(
    feature = "rustcrypto",
    not(any(feature = "libcrux", feature = "aws-lc-rs"))
))]
pub fn backend_info() -> &'static BackendInfo {
    backend().info()
}
