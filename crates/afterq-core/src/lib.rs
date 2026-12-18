//! Layer 0 of AfterQ: the primitive traits, the algorithm registry, secret types and the
//! error type.
//!
//! > **Experimental, unaudited.** It has not undergone an independent expert security
//! > review or audit. Don't use it to protect real data. The `PQE1` wire format's bytes are
//! > fixed since 0.1.0, but its cryptographic assurance is provisional: a later 0.x release
//! > may replace it with a new format version and stop opening it.
//! >
//! > **Internal crate.** Published only because `afterq` depends on it. Depend on `afterq`
//! > instead: the items applications need are re-exported there and covered by `afterq`'s
//! > semver rules. Items reached only through this crate have no stability promise.
//!
//! This crate contains no cryptography. Backend crates (one per build, chosen by a
//! feature of the `afterq` crate) implement the traits defined here, and the upper
//! layers reach algorithms only through these traits and the [`registry`].
//!
//! # Two forms of every trait
//!
//! * The **typed** traits in [`traits`] have compile-time sizes taken from the registry.
//!   They need no allocator, so they also serve `no_std` targets and fast paths.
//! * The **object-safe** traits in [`dynamic`] (feature `alloc`) have runtime sizes, so a
//!   reader can choose algorithms from identifiers it finds in header bytes. Adapters in
//!   that module turn any typed implementation into a `dyn` one.
//!
//! A backend exposes everything it serves through the [`Backend`] trait. Deterministic
//! operations, which exist only for known-answer tests and golden vectors, are a separate
//! optional capability in [`hazmat`]; the public `afterq` crate does not expose them.
//!
//! # Randomness
//!
//! Randomness belongs to the backend: trait methods that need it take no RNG argument.
//! On targets without an operating system the embedder supplies the entropy source to
//! the backend (for the `rustcrypto` backend, through a `getrandom` custom backend).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(test)]
extern crate std;

mod error;
pub mod registry;
pub mod secret;
pub mod traits;

#[cfg(feature = "alloc")]
pub mod backend;
#[cfg(feature = "alloc")]
pub mod dynamic;
pub mod hazmat;

pub use error::{Error, Result, check_len};
pub use registry::{
    AeadId, Class, ExtensionType, HashId, KdfId, KemId, MacId, ProfileId, SigId, StanzaType,
    Status, Suite,
};
#[cfg(feature = "alloc")]
pub use secret::SecretVec;
pub use secret::SharedSecret;
pub use traits::KeyEncoding;

#[cfg(feature = "alloc")]
pub use backend::{Backend, BackendInfo};
