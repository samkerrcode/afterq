//! The envelope key schedule and `header_mac`, exactly as SPEC.md › Transcript writes them.
//!
//! ```text
//! prk          = KDF.Extract(salt = payload_nonce, ikm = DEK)
//! info(label)  = u8(len(label)) ‖ label ‖ fixed_header ‖ u16(len(context)) ‖ context
//! payload_key  = KDF.Expand(prk, info("PQE1 payload key"),    Nk)       Nk = AEAD key length
//! nonce_prefix = KDF.Expand(prk, info("PQE1 nonce prefix"),   Nn - 5)   Nn = AEAD nonce length
//! mac_key      = KDF.Expand(prk, info("PQE1 header mac key"), Nm)       Nm = MAC key length
//! header_mac   = MAC(mac_key, every header byte before header_mac)
//! ```
//!
//! The HPKE wrap of the DEK uses `info = u8(13) ‖ "PQE1 dek wrap" ‖ fixed_header` and
//! `aad = kem_id ‖ kdf_id ‖ aead_id ‖ key_id` (the stanza's metadata). The caller context
//! is not an HPKE input: it is checked at `header_mac`.

use alloc::vec::Vec;

use afterq_core::backend::Backend;
use afterq_core::registry::{KdfShape, PayloadProfile};
use afterq_core::secret::SecretVec;
use afterq_core::{Error, Result};

use crate::format::{FIXED_HEADER_LEN, MAX_CONTEXT_LEN, NONCE_SUFFIX_LEN};

/// Label of the payload key.
pub(crate) const LABEL_PAYLOAD_KEY: &[u8] = b"PQE1 payload key";
/// Label of the chunk-nonce prefix.
pub(crate) const LABEL_NONCE_PREFIX: &[u8] = b"PQE1 nonce prefix";
/// Label of the `header_mac` key.
pub(crate) const LABEL_HEADER_MAC_KEY: &[u8] = b"PQE1 header mac key";
/// Label of the HPKE `info` for the DEK wrap.
pub(crate) const LABEL_DEK_WRAP: &[u8] = b"PQE1 dek wrap";

/// The subkeys of one object. Zeroized when dropped.
pub(crate) struct Subkeys {
    pub(crate) payload_key: SecretVec,
    pub(crate) nonce_prefix: SecretVec,
    pub(crate) mac_key: SecretVec,
}

/// `u8(len(label)) ‖ label`: every label is shorter than 256 bytes.
fn label_prefix(label: &[u8]) -> [u8; 1] {
    [u8::try_from(label.len()).expect("labels are short constants")]
}

/// Derives the subkeys from the DEK, the fixed header and the caller context.
pub(crate) fn derive(
    backend: &dyn Backend,
    profile: &PayloadProfile,
    dek: &[u8],
    fixed: &[u8; FIXED_HEADER_LEN],
    context: &[u8],
) -> Result<Subkeys> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidLength);
    }
    let kdf_info = profile.kdf.info().ok_or(Error::UnknownAlgorithm)?;
    let aead_info = profile.aead.info().ok_or(Error::UnknownAlgorithm)?;
    let mac_info = profile.mac.info().ok_or(Error::UnknownAlgorithm)?;
    // SPEC.md v0 defines the schedule for two-stage KDFs. A profile with a one-stage KDF
    // needs its own schedule in the spec first.
    let KdfShape::TwoStage { prk_len } = kdf_info.shape else {
        return Err(Error::Unsupported);
    };
    let prefix_len = aead_info
        .nonce_len
        .checked_sub(NONCE_SUFFIX_LEN)
        .filter(|&n| n > 0)
        .ok_or(Error::Unsupported)?;
    let kdf = backend.kdf(profile.kdf)?;
    let salt = &fixed[8..FIXED_HEADER_LEN];
    let mut prk = SecretVec::zeroed(prk_len);
    kdf.extract(salt, &[dek], prk.expose_secret_mut())?;
    let context_len = u16::try_from(context.len())
        .map_err(|_| Error::InvalidLength)?
        .to_be_bytes();
    let expand = |label: &[u8], len: usize| -> Result<SecretVec> {
        let mut out = SecretVec::zeroed(len);
        kdf.expand(
            prk.expose_secret(),
            &[&label_prefix(label), label, fixed, &context_len, context],
            out.expose_secret_mut(),
        )?;
        Ok(out)
    };
    Ok(Subkeys {
        payload_key: expand(LABEL_PAYLOAD_KEY, aead_info.key_len)?,
        nonce_prefix: expand(LABEL_NONCE_PREFIX, prefix_len)?,
        mac_key: expand(LABEL_HEADER_MAC_KEY, mac_info.key_len)?,
    })
}

/// Computes `header_mac` over `mac_input` into `tag`.
pub(crate) fn compute_header_mac(
    backend: &dyn Backend,
    profile: &PayloadProfile,
    mac_key: &[u8],
    mac_input: &[u8],
    tag: &mut [u8],
) -> Result<()> {
    backend
        .mac(profile.mac)?
        .compute(mac_key, &[mac_input], tag)
}

/// Verifies `header_mac` in constant time. A mismatch is [`Error::Crypto`].
pub(crate) fn verify_header_mac(
    backend: &dyn Backend,
    profile: &PayloadProfile,
    mac_key: &[u8],
    mac_input: &[u8],
    tag: &[u8],
) -> Result<()> {
    backend
        .mac(profile.mac)?
        .verify(mac_key, &[mac_input], tag)
        .map_err(|_| Error::Crypto)
}

/// The HPKE `info` of the DEK wrap: `u8(13) ‖ "PQE1 dek wrap" ‖ fixed_header`.
pub(crate) fn dek_wrap_info(fixed: &[u8; FIXED_HEADER_LEN]) -> Vec<u8> {
    let mut info = Vec::with_capacity(1 + LABEL_DEK_WRAP.len() + FIXED_HEADER_LEN);
    info.extend_from_slice(&label_prefix(LABEL_DEK_WRAP));
    info.extend_from_slice(LABEL_DEK_WRAP);
    info.extend_from_slice(fixed);
    info
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend;
    use afterq_core::ProfileId;

    fn subkeys(dek: &[u8], fixed: &[u8; 32], context: &[u8]) -> Subkeys {
        let profile = ProfileId::AES256GCM_SHA256.expect_info();
        derive(backend(), profile, dek, fixed, context).unwrap()
    }

    #[test]
    fn every_input_changes_every_subkey() {
        let fixed = [3u8; 32];
        let base = subkeys(&[1; 32], &fixed, b"ctx");
        assert_eq!(base.payload_key.len(), 32);
        assert_eq!(base.nonce_prefix.len(), 7);
        assert_eq!(base.mac_key.len(), 32);
        let mut other_fixed = fixed;
        other_fixed[6] ^= 1; // chunk_log2
        let mut other_nonce = fixed;
        other_nonce[31] ^= 1; // payload nonce (salt and info)
        for other in [
            subkeys(&[2; 32], &fixed, b"ctx"),
            subkeys(&[1; 32], &other_fixed, b"ctx"),
            subkeys(&[1; 32], &other_nonce, b"ctx"),
            subkeys(&[1; 32], &fixed, b"ctX"),
            subkeys(&[1; 32], &fixed, b""),
        ] {
            assert_ne!(base.payload_key, other.payload_key);
            assert_ne!(base.nonce_prefix, other.nonce_prefix);
            assert_ne!(base.mac_key, other.mac_key);
        }
        // The three labels give three different keys.
        assert_ne!(
            base.payload_key.expose_secret(),
            base.mac_key.expose_secret()
        );
    }

    #[test]
    fn context_length_is_bounded() {
        let profile = ProfileId::AES256GCM_SHA256.expect_info();
        let long = alloc::vec![0; MAX_CONTEXT_LEN + 1];
        assert!(
            derive(
                backend(),
                profile,
                &[0; 32],
                &[0; 32],
                &long[..MAX_CONTEXT_LEN]
            )
            .is_ok()
        );
        assert_eq!(
            derive(backend(), profile, &[0; 32], &[0; 32], &long).err(),
            Some(Error::InvalidLength)
        );
    }

    #[test]
    fn nonce_prefix_follows_the_aead() {
        let profile = ProfileId::XCHACHA20_SHA256.expect_info();
        let keys = derive(backend(), profile, &[0; 32], &[0; 32], b"").unwrap();
        assert_eq!(keys.nonce_prefix.len(), 19);
        let profile = ProfileId::AES256GCM_SHA384.expect_info();
        let keys = derive(backend(), profile, &[0; 32], &[0; 32], b"").unwrap();
        assert_eq!(keys.mac_key.len(), 48);
    }
}
