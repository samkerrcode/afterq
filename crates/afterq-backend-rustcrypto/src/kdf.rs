//! HKDF-SHA256 and HKDF-SHA384 (RFC 5869), from the `hkdf` crate.

use afterq_core::registry::{KdfInfo, KdfShape};
use afterq_core::traits::Kdf;
use afterq_core::{Error, KdfId, Result, check_len};
use zeroize::Zeroize;

/// The pseudorandom-key length of a two-stage KDF.
const fn prk_len(info: &KdfInfo) -> usize {
    match info.shape {
        KdfShape::TwoStage { prk_len } => prk_len,
        KdfShape::OneStage => panic!("HKDF is a two-stage KDF"),
    }
}

macro_rules! hkdf {
    ($Name:ident, $id:expr, $Hash:ty, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $Name;

        impl Kdf for $Name {
            const ID: KdfId = $id;

            fn extract(salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<()> {
                check_len(prk.len(), prk_len(Self::INFO))?;
                // An empty salt is the same as HashLen zero bytes (RFC 5869 §2.2).
                let mut extract = hkdf::HkdfExtract::<$Hash>::new(Some(salt));
                for part in ikm {
                    extract.input_ikm(part);
                }
                let (mut output, _) = extract.finalize();
                prk.copy_from_slice(output.as_slice());
                output.as_mut_slice().zeroize();
                Ok(())
            }

            fn expand(prk: &[u8], info: &[&[u8]], okm: &mut [u8]) -> Result<()> {
                // RFC 5869 allows a longer PRK; AfterQ always uses exactly HashLen bytes.
                check_len(prk.len(), prk_len(Self::INFO))?;
                if okm.len() > Self::INFO.max_output_len {
                    return Err(Error::InvalidLength);
                }
                let hkdf = hkdf::Hkdf::<$Hash>::from_prk(prk).map_err(|_| Error::InvalidLength)?;
                hkdf.expand_multi_info(info, okm)
                    .map_err(|_| Error::InvalidLength)
            }
        }
    };
}

hkdf!(
    HkdfSha256,
    KdfId::HKDF_SHA256,
    sha2::Sha256,
    "HKDF-SHA256, from the `hkdf` crate."
);
hkdf!(
    HkdfSha384,
    KdfId::HKDF_SHA384,
    sha2::Sha384,
    "HKDF-SHA384, from the `hkdf` crate."
);
