//! Known-answer tests (KATs) for AfterQ backends.
//!
//! The harness is driven by registry identifiers, not by backend types: a manifest
//! (`tests/vectors/manifest.json`) maps each vector file and the algorithm names inside it
//! to registry IDs, and the harness asks the backend under test for those IDs through the
//! same `Backend` interface that AfterQ itself uses. Adding a backend therefore needs no
//! change here beyond its feature; adding an algorithm needs vectors and a manifest entry.
//!
//! Every vector file is checked against the SHA-256 digest recorded in the manifest before
//! it is used, and the manifest records where each file came from (URL, commit, date).
//!
//! Vector groups whose parameters are not in the registry (ML-KEM-512, AES-128, SHA-1, …)
//! are skipped and reported as skipped, with the reason. An algorithm the manifest maps
//! but the backend does not list in its `BackendInfo` is skipped as "not served"; one the
//! backend lists but then refuses is a failure.

#![forbid(unsafe_code)]

// The shared HPKE source below uses `alloc` paths, as it must in `no_std` `afterq`.
extern crate alloc;

pub mod fuzz;
pub mod hex;
pub mod json;
pub mod negative;
pub mod rsp;

mod hpke;
/// `afterq`'s HPKE key schedule and contexts, compiled again from the same source file so
/// that the HPKE and `PQE1` runners can check the key schedule's intermediate values (the
/// AEAD key, base nonce and exporter secret) from a vector's shared secret. No build of the
/// published `afterq` exposes these (issue #19; DESIGN.md › Assurance requirements). The
/// copy is private to this crate. The code that `afterq` itself compiles is checked by its
/// own unit tests, which open the vectors whose KEM the backend serves (not the RFC 9180
/// classical-KEM ones); `cargo xtask kat` runs those too.
#[path = "../../afterq/src/hpke/rfc9180.rs"]
mod hpke_rfc9180;
mod manifest;
mod pqe1;
mod runners;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use afterq_core::hazmat::DerandBackend;

pub use manifest::{Entry, Manifest, Source, Target};

/// At most this many failure messages are kept per file.
const MAX_FAILURE_MESSAGES: usize = 20;

/// The reason recorded when the backend under test does not list an algorithm.
pub const NOT_SERVED: &str = "not served by this backend";

/// The directory holding the committed vectors and `manifest.json`.
pub fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors")
}

/// The backend selected by this crate's features.
#[cfg(feature = "rustcrypto")]
pub fn backend_under_test() -> &'static dyn DerandBackend {
    afterq_backend_rustcrypto::backend()
}

/// Pass, fail and skip counts for one group of checks, with messages.
#[derive(Debug, Default, Clone)]
pub struct Tally {
    /// Checks that passed.
    pub passed: usize,
    /// Checks that failed.
    pub failed: usize,
    /// Vectors that were not run.
    pub skipped: usize,
    /// The first failure messages.
    pub failures: Vec<String>,
    /// Skip counts by reason.
    pub skips: BTreeMap<String, usize>,
}

impl Tally {
    /// Records the outcome of one check.
    pub fn check(&mut self, label: impl fmt::Display, outcome: Result<(), String>) {
        match outcome {
            Ok(()) => self.passed += 1,
            Err(message) => {
                self.failed += 1;
                if self.failures.len() < MAX_FAILURE_MESSAGES {
                    self.failures.push(format!("{label}: {message}"));
                }
            }
        }
    }

    /// Records `count` vectors that were not run, and why.
    pub fn skip(&mut self, reason: impl Into<String>, count: usize) {
        if count > 0 {
            self.skipped += count;
            *self.skips.entry(reason.into()).or_default() += count;
        }
    }

    /// Records a problem with the file itself (bad digest, unparsable).
    pub fn file_error(&mut self, message: impl Into<String>) {
        self.failed += 1;
        self.failures.push(message.into());
    }
}

/// The result for one vector file, or for the built-in negative tests.
#[derive(Debug, Clone)]
pub struct FileReport {
    /// Short name of the source (`wycheproof`, `nist-acvp`, …).
    pub source: String,
    /// Path relative to the vectors directory.
    pub file: String,
    /// The registry algorithms the file was run against.
    pub algorithms: Vec<String>,
    /// Outcome counts.
    pub tally: Tally,
}

/// The results of a complete run.
#[derive(Debug, Clone)]
pub struct Report {
    /// The backend's name.
    pub backend: &'static str,
    /// One entry per vector file, then the negative tests.
    pub files: Vec<FileReport>,
}

impl Report {
    /// Total passed checks.
    pub fn passed(&self) -> usize {
        self.files.iter().map(|f| f.tally.passed).sum()
    }

    /// Total failed checks.
    pub fn failed(&self) -> usize {
        self.files.iter().map(|f| f.tally.failed).sum()
    }

    /// Total skipped vectors.
    pub fn skipped(&self) -> usize {
        self.files.iter().map(|f| f.tally.skipped).sum()
    }

    /// Writes the summary table and, if `verbose`, every skip reason; failures always.
    pub fn write(&self, out: &mut impl fmt::Write, verbose: bool) -> fmt::Result {
        writeln!(
            out,
            "{:<11} {:<64} {:>6} {:>5} {:>5}",
            "source", "file", "pass", "fail", "skip"
        )?;
        for f in &self.files {
            writeln!(
                out,
                "{:<11} {:<64} {:>6} {:>5} {:>5}",
                f.source, f.file, f.tally.passed, f.tally.failed, f.tally.skipped
            )?;
            if verbose {
                writeln!(out, "{:<11}   algorithms: {}", "", f.algorithms.join(", "))?;
                for (reason, count) in &f.tally.skips {
                    writeln!(out, "{:<11}   skipped {count}: {reason}", "")?;
                }
            }
            for failure in &f.tally.failures {
                writeln!(out, "{:<11}   FAIL {failure}", "")?;
            }
        }
        writeln!(
            out,
            "{:<11} {:<64} {:>6} {:>5} {:>5}",
            "total",
            "",
            self.passed(),
            self.failed(),
            self.skipped()
        )
    }
}

/// Runs every file in the manifest, then the negative tests, against `backend`.
pub fn run(backend: &dyn DerandBackend, dir: &Path) -> Result<Report, String> {
    let manifest = Manifest::load(dir)?;
    let mut files = Vec::new();
    for entry in &manifest.files {
        files.push(runners::run_entry(backend, &manifest, entry, dir));
    }
    files.push(FileReport {
        source: "afterq".into(),
        file: "negative tests (built in)".into(),
        algorithms: vec!["every algorithm the backend serves".into()],
        tally: negative::run(backend),
    });
    Ok(Report {
        backend: backend.info().name,
        files,
    })
}
