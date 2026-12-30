//! `seal` and `open`, for data that fits in memory.

use afterq::{OpenPolicy, SealPolicy, SecretVec};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::args::{Context, Flag, OneOrMore, with_keys};
use crate::errors::{from_afterq, from_sealing};
use crate::keys::{PublicKey, SecretKey, Suite};

/// The policy for sealing: the library's default unless the caller opted in on this call.
pub fn seal_policy(allow_experimental: Flag) -> SealPolicy {
    if allow_experimental.0 {
        SealPolicy::allow_experimental()
    } else {
        SealPolicy::default()
    }
}

/// Copies `data` into a new `bytes` object; `MemoryError` if there is no room for it.
fn to_bytes<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    PyBytes::new_with(py, data.len(), |out| {
        out.copy_from_slice(data);
        Ok(())
    })
}

/// Encrypts data to one or more public keys and returns the envelope.
///
/// context names what is being sealed, such as b"invoices/42". It is not stored in the
/// envelope, and open() needs the same bytes.
///
/// Every suite is experimental today, so this raises PolicyError unless
/// allow_experimental=True.
#[pyfunction]
#[pyo3(
    signature = (data, recipients, *, context = Context::default(), suite = Suite::Default,
                 allow_experimental = Flag(false)),
    text_signature = "(data, recipients, *, context=b'', suite=Suite.DEFAULT, \
                      allow_experimental=False)"
)]
pub fn seal<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyBytes>,
    recipients: OneOrMore<PublicKey>,
    context: Context<'py>,
    suite: Suite,
    allow_experimental: Flag,
) -> PyResult<Bound<'py, PyBytes>> {
    let recipients: Vec<_> = recipients.get().into_iter().map(|key| &key.0).collect();
    let (data, context) = (data.as_bytes(), context.as_bytes());
    let policy = seal_policy(allow_experimental);
    let envelope = py
        .detach(|| afterq::seal(suite.into(), &recipients, context, &policy, data))
        .map_err(|e| from_sealing(e, allow_experimental.0))?;
    to_bytes(py, &envelope)
}

/// Decrypts an envelope with one or more secret keys and returns the data, after all of it has
/// been verified.
///
/// Raises CryptoError for a wrong context and for an envelope that was changed or truncated,
/// and NoRecipientError if it is not addressed to any of the keys.
#[pyfunction]
#[pyo3(
    signature = (data, keys, *, context = Context::default()),
    text_signature = "(data, keys, *, context=b'')"
)]
pub fn open<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyBytes>,
    keys: OneOrMore<SecretKey>,
    context: Context<'py>,
) -> PyResult<Bound<'py, PyBytes>> {
    let keys = keys.get();
    let (data, context) = (data.as_bytes(), context.as_bytes());
    let plaintext = py
        .detach(|| {
            let open =
                |keys: &dyn afterq::Keys| afterq::open(keys, context, &OpenPolicy::default(), data);
            with_keys(&keys, open, |e| e).map(SecretVec::new)
        })
        .map_err(from_afterq)?;
    // Rust's copy is wiped when `plaintext` is dropped. Python's can't be.
    to_bytes(py, plaintext.expose_secret())
}
