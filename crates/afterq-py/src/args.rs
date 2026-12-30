//! Argument types that accept exactly what DESIGN.md › Python says and nothing similar.

use afterq::KeySet;
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::pyclass::boolean_struct::True;
use pyo3::types::{PyBool, PyBytes};
use pyo3::{Borrowed, PyClass};

use crate::keys::SecretKey;

/// A keyword that only a real `bool` can turn on: `"false"` and `1` are a `TypeError`, not
/// consent.
#[derive(Clone, Copy)]
pub struct Flag(pub bool);

impl<'py> FromPyObject<'_, 'py> for Flag {
    type Error = PyErr;

    fn extract(obj: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        Ok(Self(obj.cast::<PyBool>()?.is_true()))
    }
}

/// The context: `bytes`, by default empty. `None` is a `TypeError`: a missing value must not
/// silently become the empty context.
#[derive(Default)]
pub struct Context<'py>(Option<Bound<'py, PyBytes>>);

impl Context<'_> {
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], |b| b.as_bytes())
    }
}

impl<'py> FromPyObject<'_, 'py> for Context<'py> {
    type Error = PyErr;

    fn extract(obj: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        Ok(Self(Some(obj.cast::<PyBytes>()?.to_owned())))
    }
}

/// One key, or an iterable of keys.
pub struct OneOrMore<T>(Vec<Py<T>>);

impl<T: PyClass<Frozen = True> + Sync> OneOrMore<T> {
    pub fn get(&self) -> Vec<&T> {
        self.0.iter().map(Py::get).collect()
    }
}

impl<'py, T: PyClass> FromPyObject<'_, 'py> for OneOrMore<T> {
    type Error = PyErr;

    fn extract(obj: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        if let Ok(one) = obj.cast::<T>() {
            return Ok(Self(vec![one.to_owned().unbind()]));
        }
        let name = T::type_object(obj.py()).name()?.to_string();
        let wrong = |found: &Bound<'py, PyAny>| {
            let found = found
                .get_type()
                .name()
                .map_or_else(|_| "?".into(), |n| n.to_string());
            PyTypeError::new_err(format!(
                "expected a {name} or an iterable of {name}, found {found}"
            ))
        };
        let mut keys = Vec::new();
        for item in obj.try_iter().map_err(|_| wrong(&obj))? {
            let item = item?;
            keys.push(item.cast::<T>().map_err(|_| wrong(&item))?.clone().unbind());
        }
        Ok(Self(keys))
    }
}

/// Calls `f` with `keys` as one key source. One key is borrowed. Several need a [`KeySet`],
/// which owns its keys, so each is copied through its record; the copies are wiped afterwards.
pub fn with_keys<R, E>(
    keys: &[&SecretKey],
    f: impl FnOnce(&dyn afterq::Keys) -> Result<R, E>,
    error: impl FnOnce(afterq::Error) -> E,
) -> Result<R, E> {
    if let [key] = keys {
        return f(&key.0);
    }
    let copies = keys
        .iter()
        .map(|key| afterq::SecretKey::from_record(key.0.to_record()?.expose_secret()))
        .collect::<afterq::Result<KeySet>>();
    match copies {
        Ok(set) => f(&set),
        Err(e) => Err(error(e)),
    }
}
