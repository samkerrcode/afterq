//! The `rustcrypto` backend for AfterQ: the L0 traits implemented with the pure-Rust
//! RustCrypto crates.
//!
//! > **Experimental, unaudited.** It has not undergone an independent expert security
//! > review or audit. Don't use it to protect real data. The `PQE1` wire format's bytes are
//! > fixed since 0.1.0, but its cryptographic assurance is provisional: a later 0.x release
//! > may replace it with a new format version and stop opening it.
//! >
//! > **Internal crate.** Published only because `afterq` depends on it (feature
//! > `rustcrypto`, the default); it has no stable API of its own. Depend on `afterq` instead.
//!
//! This is the only kind of crate in AfterQ that imports cryptography libraries. It
//! implements the typed traits of [`afterq_core::traits`] for each algorithm it serves,
//! and (with the `alloc` feature) the [`Backend`](afterq_core::Backend) trait over them.
//!
//! Pure Rust, `no_std`, and builds for WASM. Randomness comes from `getrandom`; on
//! targets without an operating system, supply an entropy source through a `getrandom`
//! custom backend. Crate versions are pinned exactly; `docs/STANDARDS.md` records why.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod aead;
mod hash;
mod kdf;
mod kem;
mod mac;
mod rng;

pub use aead::{Aes256Gcm, ChaCha20Poly1305, XChaCha20Poly1305};
pub use hash::{Sha256, Sha384};
pub use kdf::{HkdfSha256, HkdfSha384};
pub use kem::{MlKem768, MlKem1024, XWing};
pub use mac::{HmacSha256, HmacSha384};
pub use rng::SystemRng;

#[cfg(feature = "alloc")]
mod backend;
#[cfg(feature = "alloc")]
pub use backend::{BACKEND, INFO, RustCryptoBackend, backend};
