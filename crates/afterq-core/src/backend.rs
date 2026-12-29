//! The interface a backend presents, and the facts it reports about itself.
//!
//! `afterq` exports [`BackendInfo`], [`Component`] and [`ValidatedModule`], but not this
//! module. They are `#[non_exhaustive]`, so a backend crate builds them with the free `const`
//! functions here ([`backend_info`], [`component`], [`validated_module`]). As methods on the
//! types, those would become part of `afterq`'s public API through the re-export (DESIGN.md ›
//! Public API surface).

use core::fmt;

use crate::dynamic::{DynAead, DynHash, DynKdf, DynKem, DynMac, DynSig};
use crate::registry::{AeadId, HashId, KdfId, KemId, MacId, SigId};
use crate::traits::Rng;
use crate::{Error, Result};

/// Everything one backend serves. Exactly one backend is compiled into a build; asking it
/// for an algorithm it lacks fails, and never falls back to another library.
///
/// Every lookup fails with [`Error::UnknownAlgorithm`] if the identifier is not in the
/// registry (the format is not recognized) and with [`Error::Unsupported`] if it is
/// registered but this backend does not implement it (the backend is not able). These are
/// two of the three separate questions a reader answers (DESIGN.md › Opening); the third,
/// policy, belongs to the layers above.
pub trait Backend: Send + Sync + 'static {
    /// Facts about this backend.
    fn info(&self) -> &'static BackendInfo;
    /// The backend's random number generator.
    fn rng(&self) -> &dyn Rng;
    /// A KEM.
    fn kem(&self, id: KemId) -> Result<&dyn DynKem>;
    /// An AEAD.
    fn aead(&self, id: AeadId) -> Result<&dyn DynAead>;
    /// A KDF.
    fn kdf(&self, id: KdfId) -> Result<&dyn DynKdf>;
    /// A MAC.
    fn mac(&self, id: MacId) -> Result<&dyn DynMac>;
    /// A hash function.
    fn hash(&self, id: HashId) -> Result<&dyn DynHash>;
    /// A signature algorithm.
    fn sig(&self, id: SigId) -> Result<&dyn DynSig>;
}

/// The error a backend returns for an identifier it does not serve:
/// [`Error::UnknownAlgorithm`] if the identifier is not registered, otherwise
/// [`Error::Unsupported`].
pub const fn not_served(registered: bool) -> Error {
    if registered {
        Error::Unsupported
    } else {
        Error::UnknownAlgorithm
    }
}

/// A library a backend is built from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Component {
    /// Crate or library name.
    pub name: &'static str,
    /// Exact version.
    pub version: &'static str,
    /// What the backend uses it for.
    pub provides: &'static str,
}

/// A validated cryptographic module a backend is built against, such as the AWS-LC FIPS
/// module. Its presence says which module was compiled in; it is not a statement that a
/// deployment or an operation is FIPS-approved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidatedModule {
    /// Module name.
    pub name: &'static str,
    /// Module version.
    pub version: &'static str,
    /// Build configuration the validation refers to.
    pub configuration: &'static str,
}

/// Facts a backend reports about itself, so an embedder can assert at run time which
/// backend it actually got (decision D0.8). It reports facts and makes no compliance
/// claim: there is deliberately no `fips: bool`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BackendInfo {
    /// The backend feature name, such as `rustcrypto`.
    pub name: &'static str,
    /// One-line description.
    pub summary: &'static str,
    /// Libraries and exact versions the backend is built from.
    pub components: &'static [Component],
    /// The validated module compiled in, if any.
    pub module: Option<ValidatedModule>,
    /// Build configuration (target, `std` or `no_std`, notable options).
    pub build: &'static str,
    /// Where randomness comes from.
    pub rng: &'static str,
    /// KEMs served.
    pub kems: &'static [KemId],
    /// AEADs served.
    pub aeads: &'static [AeadId],
    /// KDFs served.
    pub kdfs: &'static [KdfId],
    /// MACs served.
    pub macs: &'static [MacId],
    /// Hash functions served.
    pub hashes: &'static [HashId],
    /// Signature algorithms served.
    pub sigs: &'static [SigId],
    /// KEMs whose deterministic encapsulation is available for known-answer tests.
    pub deterministic_kems: &'static [KemId],
}

/// Builds a [`Component`], for a backend crate's metadata.
pub const fn component(
    name: &'static str,
    version: &'static str,
    provides: &'static str,
) -> Component {
    Component {
        name,
        version,
        provides,
    }
}

/// Builds a [`ValidatedModule`], for a backend crate's metadata.
pub const fn validated_module(
    name: &'static str,
    version: &'static str,
    configuration: &'static str,
) -> ValidatedModule {
    ValidatedModule {
        name,
        version,
        configuration,
    }
}

/// The fields of [`BackendInfo`], which documents them, for [`backend_info`].
///
/// Deliberately exhaustive: a backend writes it as a literal, so a new field fails to compile
/// in every backend until that backend states a value for it.
#[derive(Clone, Copy, Debug)]
#[allow(missing_docs)]
pub struct BackendFacts {
    pub name: &'static str,
    pub summary: &'static str,
    pub components: &'static [Component],
    pub module: Option<ValidatedModule>,
    pub build: &'static str,
    pub rng: &'static str,
    pub kems: &'static [KemId],
    pub aeads: &'static [AeadId],
    pub kdfs: &'static [KdfId],
    pub macs: &'static [MacId],
    pub hashes: &'static [HashId],
    pub sigs: &'static [SigId],
    pub deterministic_kems: &'static [KemId],
}

/// Builds a [`BackendInfo`], for a backend crate's metadata. Works in a `static`.
pub const fn backend_info(facts: BackendFacts) -> BackendInfo {
    let BackendFacts {
        name,
        summary,
        components,
        module,
        build,
        rng,
        kems,
        aeads,
        kdfs,
        macs,
        hashes,
        sigs,
        deterministic_kems,
    } = facts;
    BackendInfo {
        name,
        summary,
        components,
        module,
        build,
        rng,
        kems,
        aeads,
        kdfs,
        macs,
        hashes,
        sigs,
        deterministic_kems,
    }
}

impl fmt::Display for BackendInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn list<T: fmt::Display>(
            f: &mut fmt::Formatter<'_>,
            label: &str,
            items: &[T],
        ) -> fmt::Result {
            write!(f, "  {label:<10}")?;
            if items.is_empty() {
                f.write_str(" (none)")?;
            }
            for (i, item) in items.iter().enumerate() {
                write!(f, "{}{item}", if i == 0 { " " } else { ", " })?;
            }
            writeln!(f)
        }
        writeln!(f, "backend {}: {}", self.name, self.summary)?;
        for c in self.components {
            writeln!(
                f,
                "  {:<10} {} {} ({})",
                "library", c.name, c.version, c.provides
            )?;
        }
        match &self.module {
            Some(m) => writeln!(
                f,
                "  {:<10} {} {} ({})",
                "module", m.name, m.version, m.configuration
            )?,
            None => writeln!(f, "  {:<10} none (no validated module)", "module")?,
        }
        writeln!(f, "  {:<10} {}", "build", self.build)?;
        writeln!(f, "  {:<10} {}", "rng", self.rng)?;
        list(f, "KEM", self.kems)?;
        list(f, "AEAD", self.aeads)?;
        list(f, "KDF", self.kdfs)?;
        list(f, "MAC", self.macs)?;
        list(f, "hash", self.hashes)?;
        list(f, "signature", self.sigs)
    }
}
