//! Randomness from the operating system through `getrandom`.

use afterq_core::traits::Rng;
use afterq_core::{Error, Result};

/// The backend's random number generator: `getrandom`, which uses the operating system's
/// generator. On targets without one, the embedder configures a `getrandom` custom
/// backend, which is how the caller supplies entropy on `no_std`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRng;

impl Rng for SystemRng {
    fn fill(&self, dest: &mut [u8]) -> Result<()> {
        fill(dest)
    }
}

/// Fills `dest` from the backend's generator.
pub(crate) fn fill(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|_| Error::Rng)
}
