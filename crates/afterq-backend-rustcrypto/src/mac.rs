//! HMAC-SHA256 and HMAC-SHA384 (RFC 2104), from the `hmac` crate.

use afterq_core::traits::Mac;
use afterq_core::{Error, MacId, Result, check_len};
use hmac::{KeyInit, Mac as _};

macro_rules! hmac {
    ($Name:ident, $id:expr, $Hash:ty, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $Name;

        impl $Name {
            fn keyed(key: &[u8], message: &[&[u8]]) -> Result<hmac::Hmac<$Hash>> {
                // HMAC accepts keys of any length; this cannot fail.
                let mut mac = <hmac::Hmac<$Hash> as KeyInit>::new_from_slice(key)
                    .map_err(|_| Error::InvalidLength)?;
                for part in message {
                    mac.update(part);
                }
                Ok(mac)
            }
        }

        impl Mac for $Name {
            const ID: MacId = $id;

            fn compute(key: &[u8], message: &[&[u8]], tag: &mut [u8]) -> Result<()> {
                check_len(tag.len(), Self::INFO.tag_len)?;
                let computed = Self::keyed(key, message)?.finalize().into_bytes();
                tag.copy_from_slice(computed.as_slice());
                Ok(())
            }

            fn verify(key: &[u8], message: &[&[u8]], tag: &[u8]) -> Result<()> {
                check_len(tag.len(), Self::INFO.tag_len)?;
                // `verify_slice` compares in constant time.
                Self::keyed(key, message)?
                    .verify_slice(tag)
                    .map_err(|_| Error::Crypto)
            }
        }
    };
}

hmac!(
    HmacSha256,
    MacId::HMAC_SHA256,
    sha2::Sha256,
    "HMAC-SHA256, from the `hmac` crate."
);
hmac!(
    HmacSha384,
    MacId::HMAC_SHA384,
    sha2::Sha384,
    "HMAC-SHA384, from the `hmac` crate."
);
