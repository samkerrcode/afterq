//! Exceptions: one class for each `afterq::Error` variant, under `AfterQError`.

use std::io;
use std::path::Path;

use afterq::Error;
use pyo3::exceptions::{PyException, PyFileExistsError, PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::{PyTypeInfo, create_exception};

create_exception!(
    afterq,
    AfterQError,
    PyException,
    "Base class of every error that AfterQ itself reports."
);

/// Defines the subclasses, the conversion from `afterq::Error` and the module entries from one
/// list, so that none can be left out of the others.
macro_rules! exceptions {
    ($($variant:ident => $class:ident: $doc:literal;)*) => {
        $(create_exception!(afterq, $class, AfterQError, $doc);)*

        /// The exception for `e`, with `message` as its text.
        fn with_message(e: Error, message: String) -> PyErr {
            match e {
                $(Error::$variant => $class::new_err(message),)*
                // `Error` is non-exhaustive: a variant this version does not know.
                _ => AfterQError::new_err(message),
            }
        }

        pub fn add_to(m: &Bound<'_, PyModule>) -> PyResult<()> {
            let py = m.py();
            m.add("AfterQError", AfterQError::type_object(py))?;
            $(m.add(stringify!($class), $class::type_object(py))?;)*
            Ok(())
        }
    };
}

exceptions! {
    UnknownAlgorithm => UnknownAlgorithmError:
        "The input names a format version, a format feature or an algorithm that this version \
         does not know.";
    Unsupported => UnsupportedError:
        "The algorithm is known, but this build does not provide it.";
    InvalidLength => InvalidLengthError:
        "A length is out of range: a context longer than 4096 bytes, no recipients, or more \
         than 256.";
    InvalidPublicKey => InvalidPublicKeyError:
        "A public key failed validation.";
    Policy => PolicyError:
        "Refused by policy: sealing without allow_experimental=True, or to a key that the suite \
         does not seal to.";
    Rng => RngError:
        "The system's source of randomness failed.";
    Malformed => MalformedError:
        "The input is not a well-formed envelope or key.";
    NoRecipient => NoRecipientError:
        "The envelope is not addressed to any of the given keys.";
    Crypto => CryptoError:
        "Decryption or verification failed: a wrong key or context, or data that was changed or \
         truncated. Which of them is deliberately not said.";
}

/// The exception for an AfterQ error. Its text is the Rust error's and says no more: why a
/// decryption failed must not be visible (DESIGN.md › Python).
pub fn from_afterq(e: Error) -> PyErr {
    with_message(e, e.to_string())
}

/// As [`from_afterq`], for sealing: a refusal by policy also says if the opt-in was missing.
/// That depends on the caller's own argument only.
pub fn from_sealing(e: Error, allow_experimental: bool) -> PyErr {
    if e == Error::Policy && !allow_experimental {
        return with_message(e, format!("{e} (allow_experimental is False)"));
    }
    from_afterq(e)
}

/// The Python exception for an error of the file functions: the exception that was raised
/// inside the call (`KeyboardInterrupt`), AfterQ's own error, or an `OSError` about `path` with
/// its `errno`, `strerror` and `filename`, which Python turns into `FileNotFoundError` and so on.
pub fn from_io(e: io::Error, path: &Path, allow_experimental: bool) -> PyErr {
    if e.get_ref().is_some_and(|inner| inner.is::<PyErr>()) {
        return e.into();
    }
    if let Some(inner) = afterq::io::afterq_error(&e) {
        return from_sealing(inner, allow_experimental);
    }
    let text = e.to_string();
    let filename = path.as_os_str().to_owned();
    if let Some(code) = e.raw_os_error() {
        let suffix = format!(" (os error {code})");
        let text = text.strip_suffix(&suffix).unwrap_or(&text).to_owned();
        // On Windows the code is a Windows error, which Python translates to an `errno`.
        return if cfg!(windows) {
            PyOSError::new_err((0, text, filename, code))
        } else {
            PyOSError::new_err((code, text, filename))
        };
    }
    match e.kind() {
        // From AfterQ, not the system, so it has no code. EEXIST is 17 on every platform.
        io::ErrorKind::AlreadyExists => PyFileExistsError::new_err((17, text, filename)),
        // A path no file can have, such as one with a NUL or without a file name.
        io::ErrorKind::InvalidInput => PyValueError::new_err(text),
        _ => e.into(),
    }
}
