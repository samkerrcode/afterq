//! The typed (compile-time) interface, used directly without the `dyn` adapters. This is
//! the path `no_std` users without an allocator take.

use afterq_backend_rustcrypto::{
    Aes256Gcm, ChaCha20Poly1305, HkdfSha256, HmacSha384, MlKem768, MlKem1024, Sha384, XWing,
};
use afterq_core::traits::{Aead, Hash, Kdf, Kem, KeyEncoding, Mac};
use afterq_core::{Error, SharedSecret};

fn kem_round_trip<K: Kem>() {
    let info = K::INFO;
    let dk = K::generate().unwrap();
    let ek = K::encapsulation_key(&dk).unwrap();

    let mut ek_bytes = vec![0; info.encapsulation_key_len];
    K::write_encapsulation_key(&ek, &mut ek_bytes).unwrap();
    let parsed = K::parse_encapsulation_key(&ek_bytes).unwrap();

    let mut ct = vec![0; info.ciphertext_len];
    let sender: SharedSecret = K::encapsulate(&parsed, &mut ct).unwrap();
    let recipient = K::decapsulate(&dk, &ct).unwrap();
    assert_eq!(sender, recipient);
    assert_eq!(sender.len(), info.shared_secret_len);

    let mut seed = vec![0; info.seed_len.unwrap()];
    K::export_decapsulation_key(&dk, KeyEncoding::Seed, &mut seed).unwrap();
    let restored = K::import_decapsulation_key(KeyEncoding::Seed, &seed).unwrap();
    assert_eq!(K::decapsulate(&restored, &ct).unwrap(), sender);

    // Output buffers of the wrong size are rejected, not truncated or padded.
    let mut short = vec![0; info.ciphertext_len - 1];
    assert_eq!(
        K::encapsulate(&parsed, &mut short).unwrap_err(),
        Error::InvalidLength
    );
}

#[test]
fn kems() {
    kem_round_trip::<MlKem768>();
    kem_round_trip::<MlKem1024>();
    kem_round_trip::<XWing>();
}

#[test]
fn ml_kem_expanded_keys_round_trip_and_lose_the_seed() {
    let info = MlKem768::INFO;
    let dk = MlKem768::generate().unwrap();
    let mut expanded = vec![0; info.expanded_decapsulation_key_len.unwrap()];
    MlKem768::export_decapsulation_key(&dk, KeyEncoding::Expanded, &mut expanded).unwrap();
    let imported = MlKem768::import_decapsulation_key(KeyEncoding::Expanded, &expanded).unwrap();
    let mut seed = vec![0; 64];
    assert_eq!(
        MlKem768::export_decapsulation_key(&imported, KeyEncoding::Seed, &mut seed).unwrap_err(),
        Error::Unsupported
    );
    // The FIPS 203 §7.3 hash check: corrupt H(ek) inside the expanded key.
    let h_offset = expanded.len() - 64;
    expanded[h_offset] ^= 1;
    assert!(MlKem768::import_decapsulation_key(KeyEncoding::Expanded, &expanded).is_err());
}

fn aead_round_trip<A: Aead>() {
    let info = A::INFO;
    let key = A::new_key(&vec![0x42; info.key_len]).unwrap();
    let nonce = vec![0; info.nonce_len];
    let mut buffer = *b"in place, detached tag";
    let mut tag = vec![0; info.tag_len];
    A::seal_in_place(&key, &nonce, b"aad", &mut buffer, &mut tag).unwrap();
    assert_ne!(&buffer, b"in place, detached tag");
    let mut opened = buffer;
    A::open_in_place(&key, &nonce, b"aad", &mut opened, &tag).unwrap();
    assert_eq!(&opened, b"in place, detached tag");
    tag[0] ^= 1;
    let mut failed = buffer;
    assert_eq!(
        A::open_in_place(&key, &nonce, b"aad", &mut failed, &tag).unwrap_err(),
        Error::Crypto
    );
    assert_eq!(failed, [0; 22]);
}

#[test]
fn aeads() {
    aead_round_trip::<Aes256Gcm>();
    aead_round_trip::<ChaCha20Poly1305>();
}

#[test]
fn kdf_mac_hash() {
    // RFC 5869 test case 3 (empty salt and info).
    let mut prk = [0; 32];
    HkdfSha256::extract(&[], &[&[0x0b; 22]], &mut prk).unwrap();
    let mut okm = [0; 42];
    HkdfSha256::expand(&prk, &[], &mut okm).unwrap();
    assert_eq!(okm[..4], [0x8d, 0xa4, 0xe7, 0x75]);
    assert_eq!(
        HkdfSha256::derive(&[b"ikm"], &mut okm).unwrap_err(),
        Error::Unsupported
    );

    let mut tag = [0; 48];
    HmacSha384::compute(b"key", &[b"message"], &mut tag).unwrap();
    HmacSha384::verify(b"key", &[b"mess", b"age"], &tag).unwrap();

    // FIPS 180-4 example: SHA-384("abc").
    let mut digest = [0; 48];
    Sha384::digest(&[b"a", b"bc"], &mut digest).unwrap();
    assert_eq!(digest[..4], [0xcb, 0x00, 0x75, 0x3f]);
}
