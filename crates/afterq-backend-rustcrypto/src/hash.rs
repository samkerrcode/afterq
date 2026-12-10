//! SHA-256 and SHA-384 (FIPS 180-4), from the `sha2` crate.

use afterq_core::traits::Hash;
use afterq_core::{HashId, Result, check_len};
use sha2::Digest;

macro_rules! sha2 {
    ($Name:ident, $id:expr, $Inner:ty, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $Name;

        impl Hash for $Name {
            const ID: HashId = $id;
            type State = $Inner;

            fn init() -> Self::State {
                <$Inner>::new()
            }

            fn update(state: &mut Self::State, data: &[u8]) {
                Digest::update(state, data);
            }

            fn finalize(state: Self::State, out: &mut [u8]) -> Result<()> {
                check_len(out.len(), Self::INFO.output_len)?;
                out.copy_from_slice(state.finalize().as_slice());
                Ok(())
            }
        }
    };
}

sha2!(
    Sha256,
    HashId::SHA_256,
    sha2::Sha256,
    "SHA-256, from the `sha2` crate."
);
sha2!(
    Sha384,
    HashId::SHA_384,
    sha2::Sha384,
    "SHA-384, from the `sha2` crate."
);
