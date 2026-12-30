//! `Suite`, `PublicKey`, `SecretKey` and `Fingerprint`. All are immutable (`frozen`).

use std::hash::{DefaultHasher, Hash, Hasher};

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};

use crate::errors::from_afterq;

/// A combination of algorithms to seal with. Every suite is experimental today.
#[pyclass(module = "afterq", frozen, eq, hash, from_py_object)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    /// AES-256-GCM, for X-Wing keys (ML-KEM-768 with X25519).
    #[pyo3(name = "DEFAULT")]
    Default,
    /// XChaCha20-Poly1305, for X-Wing keys. For machines without AES instructions.
    #[pyo3(name = "DEFAULT_XCHACHA")]
    DefaultXChaCha,
    /// AES-256-GCM with SHA-384, for ML-KEM-1024 keys only.
    #[pyo3(name = "CNSA2")]
    Cnsa2,
    /// ChaCha20-Poly1305, for ML-KEM-768 keys.
    #[pyo3(name = "EMBEDDED")]
    Embedded,
}

// A suite that a later `afterq` adds must be added here too.
const _: () = assert!(afterq::Suite::ALL.len() == 4);

impl From<Suite> for afterq::Suite {
    fn from(suite: Suite) -> Self {
        match suite {
            Suite::Default => Self::Default,
            Suite::DefaultXChaCha => Self::DefaultXChaCha,
            Suite::Cnsa2 => Self::Cnsa2,
            Suite::Embedded => Self::Embedded,
        }
    }
}

/// Armored text, as `bytes` or `str`.
#[derive(FromPyObject)]
pub enum Armor<'py> {
    Bytes(Bound<'py, PyBytes>),
    Text(Bound<'py, PyString>),
}

impl Armor<'_> {
    /// Calls `parse` with the text's bytes.
    fn parse<T>(&self, parse: impl FnOnce(&[u8]) -> afterq::Result<T>) -> PyResult<T> {
        let result = match self {
            Self::Bytes(b) => parse(b.as_bytes()),
            Self::Text(s) => parse(s.to_cow()?.as_bytes()),
        };
        result.map_err(from_afterq)
    }
}

/// `object.__reduce_ex__` would make an empty object of these types with an old protocol.
fn not_picklable(type_name: &str) -> PyErr {
    PyTypeError::new_err(format!("cannot pickle or copy '{type_name}' object"))
}

/// A key's fingerprint, for checking a public key through another channel. str() gives 64
/// hex digits: compare all of them.
#[pyclass(module = "afterq", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub struct Fingerprint(afterq::Fingerprint);

#[pymethods]
impl Fingerprint {
    fn __str__(&self) -> String {
        self.0.to_string()
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.0)
    }

    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.as_bytes())
    }

    fn __reduce_ex__(&self, _protocol: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(not_picklable("Fingerprint"))
    }
}

/// A public key: what a sender seals to.
#[pyclass(module = "afterq", frozen, eq)]
#[derive(PartialEq, Eq)]
pub struct PublicKey(pub afterq::PublicKey);

#[pymethods]
impl PublicKey {
    /// Reads an armored public key, exactly as to_armor() or `afterq keygen` wrote it.
    #[staticmethod]
    fn from_armor(text: Armor<'_>) -> PyResult<Self> {
        text.parse(|t| afterq::PublicKey::from_armor(t)).map(Self)
    }

    /// The key as armored text, to give to senders. It is bytes so that writing it to a file
    /// keeps its line endings, which from_armor() and the afterq command check.
    fn to_armor<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.to_armor().as_bytes())
    }

    /// The key's fingerprint.
    #[getter]
    fn fingerprint(&self) -> Fingerprint {
        Fingerprint(*self.0.fingerprint())
    }

    fn __hash__(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.0.fingerprint().hash(&mut hasher);
        hasher.finish()
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.0)
    }

    fn __reduce_ex__(&self, _protocol: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(not_picklable("PublicKey"))
    }
}

/// A secret key: what its owner opens with. The key stays in Rust memory and is wiped when
/// the object is freed; repr() does not show it, and it cannot be pickled or copied.
#[pyclass(module = "afterq", frozen)]
pub struct SecretKey(pub afterq::SecretKey);

#[pymethods]
impl SecretKey {
    /// Generates a key pair of the kind that `suite` seals to.
    #[staticmethod]
    #[pyo3(signature = (suite = Suite::Default), text_signature = "(suite=Suite.DEFAULT)")]
    fn generate(py: Python<'_>, suite: Suite) -> PyResult<Self> {
        py.detach(|| afterq::SecretKey::generate_for(suite.into()))
            .map(Self)
            .map_err(from_afterq)
    }

    /// Reads an armored secret key, exactly as to_armor() or `afterq keygen` wrote it.
    #[staticmethod]
    fn from_armor(text: Armor<'_>) -> PyResult<Self> {
        text.parse(|t| afterq::SecretKey::from_armor(t)).map(Self)
    }

    /// The secret key as armored text, NOT encrypted. Store it so that only its owner can read
    /// it. The returned bytes object cannot be wiped from memory.
    fn to_armor<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let armor = self.0.to_armor().map_err(from_afterq)?;
        Ok(PyBytes::new(py, armor.expose_secret()))
    }

    /// The matching public key.
    #[getter]
    fn public_key(&self) -> PublicKey {
        PublicKey(self.0.public_key().clone())
    }

    /// The fingerprint of the matching public key.
    #[getter]
    fn fingerprint(&self) -> Fingerprint {
        Fingerprint(*self.0.fingerprint())
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.0)
    }

    fn __reduce_ex__(&self, _protocol: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(not_picklable("SecretKey"))
    }
}
