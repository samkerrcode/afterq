//! AES-256-GCM (`aes-gcm`), ChaCha20-Poly1305 and XChaCha20-Poly1305 (`chacha20poly1305`).
//!
//! Both crates verify the tag before decrypting; the trait contract (zeros in the buffer
//! after a failed open) is enforced here as well, independently of that.

use aes_gcm::aead::{AeadCore, AeadInOut, KeyInit, Nonce, Tag};
use afterq_core::traits::Aead;
use afterq_core::{AeadId, Error, Result, check_len};
use zeroize::Zeroize;

macro_rules! aead {
    ($Name:ident, $id:expr, $Cipher:ty, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $Name;

        impl Aead for $Name {
            const ID: AeadId = $id;
            type Key = $Cipher;

            fn new_key(key: &[u8]) -> Result<Self::Key> {
                check_len(key.len(), Self::INFO.key_len)?;
                <$Cipher as KeyInit>::new_from_slice(key).map_err(|_| Error::InvalidLength)
            }

            fn seal_in_place(
                key: &Self::Key,
                nonce: &[u8],
                aad: &[u8],
                in_out: &mut [u8],
                tag: &mut [u8],
            ) -> Result<()> {
                let nonce = nonce_ref::<$Cipher>(nonce)?;
                check_len(tag.len(), Self::INFO.tag_len)?;
                // The only failure is a plaintext or AAD beyond the algorithm's limits.
                let computed = key
                    .encrypt_inout_detached(nonce, aad, in_out.into())
                    .map_err(|_| Error::InvalidLength)?;
                tag.copy_from_slice(computed.as_slice());
                Ok(())
            }

            fn open_in_place(
                key: &Self::Key,
                nonce: &[u8],
                aad: &[u8],
                in_out: &mut [u8],
                tag: &[u8],
            ) -> Result<()> {
                let nonce = nonce_ref::<$Cipher>(nonce)?;
                let tag = <&Tag<$Cipher>>::try_from(tag).map_err(|_| Error::InvalidLength)?;
                match key.decrypt_inout_detached(nonce, aad, in_out.into(), tag) {
                    Ok(()) => Ok(()),
                    Err(_) => {
                        in_out.zeroize();
                        Err(Error::Crypto)
                    }
                }
            }
        }
    };
}

fn nonce_ref<C: AeadCore>(nonce: &[u8]) -> Result<&Nonce<C>> {
    <&Nonce<C>>::try_from(nonce).map_err(|_| Error::InvalidLength)
}

aead!(
    Aes256Gcm,
    AeadId::AES_256_GCM,
    aes_gcm::Aes256Gcm,
    "AES-256-GCM with a 96-bit nonce and 128-bit tag, from the `aes-gcm` crate."
);
aead!(
    ChaCha20Poly1305,
    AeadId::CHACHA20_POLY1305,
    chacha20poly1305::ChaCha20Poly1305,
    "ChaCha20-Poly1305 (RFC 8439), from the `chacha20poly1305` crate."
);
aead!(
    XChaCha20Poly1305,
    AeadId::XCHACHA20_POLY1305,
    chacha20poly1305::XChaCha20Poly1305,
    "XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha), from the `chacha20poly1305` crate."
);
