//! The compiled half of the Python package `afterq`: a thin adapter over the public API of the
//! `afterq` crate (docs/DESIGN.md › Python; decisions D7.1-Py and D7.2-Py).
//!
//! It adds no cryptography and makes no policy decisions. What it does add is what the Python
//! side needs: argument types that refuse look-alikes (`args`), one exception per Rust error
//! (`errors`), and files with the rules of DESIGN.md (`files`). Every call that does real work
//! releases Python's interpreter lock.

#![forbid(unsafe_code)]

mod args;
mod errors;
mod files;
mod keys;
mod message;

use pyo3::prelude::*;

/// The compiled part of `afterq`. Private: import `afterq` instead.
#[pymodule]
mod _native {
    use super::{PyModule, PyResult, errors};
    use pyo3::prelude::*;
    use pyo3::types::PyTuple;

    #[pymodule_export]
    use super::files::{open_file, seal_file};
    #[pymodule_export]
    use super::keys::{Fingerprint, PublicKey, SecretKey, Suite};
    #[pymodule_export]
    use super::message::{open, seal};

    #[pymodule_init]
    fn init(m: &Bound<'_, PyModule>) -> PyResult<()> {
        errors::add_to(m)?;
        m.add("__version__", env!("CARGO_PKG_VERSION"))?;
        m.add("rust_version", afterq::VERSION)?;
        // The magic is ASCII and names the format version.
        let format = String::from_utf8_lossy(&afterq::format::MAGIC);
        m.add("supported_formats", PyTuple::new(m.py(), [format])?)
    }
}
