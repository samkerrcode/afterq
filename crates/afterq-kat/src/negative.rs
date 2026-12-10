//! Negative and property tests that need no vector file: tampering, wrong lengths, unknown
//! identifiers, buffer wiping and redaction. They run against every algorithm the backend
//! lists in its `BackendInfo`, through the same `Backend` interface as the KATs.

use afterq_core::backend::Backend;
use afterq_core::dynamic::{DynAead, DynHash, DynKdf, DynKem, DynMac};
use afterq_core::hazmat::DerandBackend;
use afterq_core::registry::{KdfShape, ranges};
use afterq_core::{AeadId, Error, HashId, KdfId, KemId, KeyEncoding, MacId, SigId};

use crate::{Tally, hex};

type Check = Result<(), String>;

fn expect_err<T>(what: &str, outcome: Result<T, Error>, want: Error) -> Check {
    match outcome {
        Err(e) if e == want => Ok(()),
        Err(e) => Err(format!("{what}: expected {want:?}, got {e:?}")),
        Ok(_) => Err(format!("{what}: expected {want:?}, got Ok")),
    }
}

fn fail(what: &str) -> impl Fn(Error) -> String + '_ {
    move |e| format!("{what} failed: {e}")
}

/// Runs every negative test against `backend`.
pub fn run(backend: &dyn DerandBackend) -> Tally {
    let mut tally = Tally::default();
    let info = backend.info();
    for &id in info.kems {
        match backend.kem(id) {
            Ok(kem) => kem_checks(backend, kem, &mut tally),
            Err(e) => tally.check(format!("{id}"), Err(format!("listed but refused: {e}"))),
        }
    }
    for &id in info.aeads {
        match backend.aead(id) {
            Ok(aead) => aead_checks(aead, &mut tally),
            Err(e) => tally.check(format!("{id}"), Err(format!("listed but refused: {e}"))),
        }
    }
    for &id in info.kdfs {
        match backend.kdf(id) {
            Ok(kdf) => kdf_checks(kdf, &mut tally),
            Err(e) => tally.check(format!("{id}"), Err(format!("listed but refused: {e}"))),
        }
    }
    for &id in info.macs {
        match backend.mac(id) {
            Ok(mac) => mac_checks(mac, &mut tally),
            Err(e) => tally.check(format!("{id}"), Err(format!("listed but refused: {e}"))),
        }
    }
    for &id in info.hashes {
        match backend.hash(id) {
            Ok(hash) => hash_checks(hash, &mut tally),
            Err(e) => tally.check(format!("{id}"), Err(format!("listed but refused: {e}"))),
        }
    }
    dispatch_checks(backend, &mut tally);
    tally
}

/// Runs a group of checks written as a closure, so they can use `?`.
fn attempt(checks: impl FnOnce() -> Check) -> Check {
    checks()
}

fn flip(bytes: &[u8], index: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[index] ^= 0x01;
    out
}

fn kem_checks(backend: &dyn DerandBackend, kem: &dyn DynKem, tally: &mut Tally) {
    let info = kem.info();
    let name = info.name;
    let Ok(dk) = kem.generate() else {
        tally.check(
            format!("{name} generate"),
            Err("key generation failed".into()),
        );
        return;
    };
    let ek = match dk.encapsulation_key() {
        Ok(ek) => ek,
        Err(e) => return tally.check(format!("{name} encapsulation key"), Err(e.to_string())),
    };
    let encapsulated = ek.encapsulate();
    let Ok((ct, ss)) = encapsulated else {
        tally.check(
            format!("{name} encapsulate"),
            Err("encapsulation failed".into()),
        );
        return;
    };

    tally.check(
        format!("{name} round trip and sizes"),
        attempt(|| {
            let ek_bytes = ek.to_bytes().map_err(fail("ek bytes"))?;
            if ek_bytes.len() != info.encapsulation_key_len || ct.len() != info.ciphertext_len {
                return Err("sizes differ from the registry".into());
            }
            if ss.len() != info.shared_secret_len {
                return Err("shared secret size differs from the registry".into());
            }
            let ss2 = dk.decapsulate(&ct).map_err(fail("decapsulate"))?;
            if ss2 != ss {
                Err("decapsulated secret differs".into())
            } else {
                Ok(())
            }
        }),
    );

    tally.check(
        format!("{name} two encapsulations differ"),
        attempt(|| {
            let (ct2, ss2) = ek.encapsulate().map_err(fail("encapsulate"))?;
            if ct2 == ct || ss2 == ss {
                Err("randomness repeated".into())
            } else {
                Ok(())
            }
        }),
    );

    // Implicit rejection: a tampered ciphertext decapsulates without error to a different,
    // deterministic secret. Errors must not reveal that the ciphertext was modified.
    for (where_, index) in [("first", 0), ("last", ct.len() - 1)] {
        tally.check(
            format!("{name} tampered ciphertext ({where_} byte): implicit rejection"),
            attempt(|| {
                let bad = flip(&ct, index);
                let a = dk.decapsulate(&bad).map_err(fail("decapsulate tampered"))?;
                let b = dk.decapsulate(&bad).map_err(fail("decapsulate tampered"))?;
                if a == ss {
                    return Err("tampered ciphertext gave the original secret".into());
                }
                if a != b {
                    Err("implicit rejection is not deterministic".into())
                } else {
                    Ok(())
                }
            }),
        );
    }

    tally.check(
        format!("{name} wrong-length ciphertexts"),
        attempt(|| {
            expect_err(
                "short ciphertext",
                dk.decapsulate(&ct[..ct.len() - 1]),
                Error::InvalidLength,
            )?;
            let mut long = ct.clone();
            long.push(0);
            expect_err(
                "long ciphertext",
                dk.decapsulate(&long),
                Error::InvalidLength,
            )?;
            expect_err(
                "empty ciphertext",
                dk.decapsulate(&[]),
                Error::InvalidLength,
            )
        }),
    );

    tally.check(
        format!("{name} wrong-length encapsulation keys"),
        attempt(|| {
            let ek_bytes = ek.to_bytes().map_err(fail("ek bytes"))?;
            expect_err(
                "short key",
                kem.parse_encapsulation_key(&ek_bytes[1..]),
                Error::InvalidLength,
            )?;
            let mut long = ek_bytes;
            long.push(0);
            expect_err(
                "long key",
                kem.parse_encapsulation_key(&long),
                Error::InvalidLength,
            )
        }),
    );

    // ML-KEM encapsulation keys (alone, or as the first part of an X-Wing key) must pass the
    // FIPS 203 §7.2 modulus check: set the first 12-bit coefficient to 4095 >= q = 3329.
    if [KemId::ML_KEM_768, KemId::ML_KEM_1024, KemId::X_WING].contains(&info.id) {
        tally.check(
            format!("{name} encapsulation key with a coefficient >= q"),
            attempt(|| {
                let mut bad = ek.to_bytes().map_err(fail("ek bytes"))?;
                bad[0] = 0xFF;
                bad[1] |= 0x0F;
                expect_err(
                    "unreduced key",
                    kem.parse_encapsulation_key(&bad),
                    Error::InvalidPublicKey,
                )
            }),
        );
    }

    tally.check(
        format!("{name} seed export and re-import"),
        attempt(|| {
            let seed = dk.export(KeyEncoding::Seed).map_err(fail("seed export"))?;
            if Some(seed.len()) != info.seed_len {
                return Err("seed length differs from the registry".into());
            }
            let again = kem
                .import_decapsulation_key(KeyEncoding::Seed, seed.expose_secret())
                .map_err(fail("seed import"))?;
            let ss2 = again.decapsulate(&ct).map_err(fail("decapsulate"))?;
            if ss2 != ss {
                return Err("re-imported key decapsulates differently".into());
            }
            let short = &seed.expose_secret()[1..];
            expect_err(
                "short seed",
                kem.import_decapsulation_key(KeyEncoding::Seed, short),
                Error::InvalidLength,
            )
        }),
    );

    tally.check(
        format!("{name} expanded key support matches the registry"),
        attempt(|| {
            let exported = dk.export(KeyEncoding::Expanded);
            match (info.expanded_decapsulation_key_len, exported) {
                (Some(len), Ok(bytes)) if bytes.len() == len => {
                    let again = kem
                        .import_decapsulation_key(KeyEncoding::Expanded, bytes.expose_secret())
                        .map_err(fail("expanded import"))?;
                    let ss2 = again.decapsulate(&ct).map_err(fail("decapsulate"))?;
                    if ss2 != ss {
                        Err("expanded re-import decapsulates differently".into())
                    } else {
                        Ok(())
                    }
                }
                (None, Err(Error::Unsupported)) => Ok(()),
                (want, got) => Err(format!(
                    "registry says {want:?}, backend gave {:?}",
                    got.map(|b| b.len())
                )),
            }
        }),
    );

    tally.check(
        format!("{name} secrets are redacted in Debug output"),
        attempt(|| {
            let secret_hex = hex::encode(ss.expose_secret());
            let debug = format!("{ss:?}");
            let seed = dk.export(KeyEncoding::Seed).map_err(fail("seed export"))?;
            let seed_debug = format!("{seed:?}");
            if debug.contains(&secret_hex) || !debug.contains("REDACTED") {
                return Err(format!("SharedSecret Debug leaks: {debug}"));
            }
            if seed_debug.contains(&hex::encode(seed.expose_secret()))
                || !seed_debug.contains("REDACTED")
            {
                return Err(format!("SecretVec Debug leaks: {seed_debug}"));
            }
            Ok(())
        }),
    );

    if backend.info().deterministic_kems.contains(&info.id) {
        tally.check(
            format!("{name} deterministic encapsulation is deterministic"),
            attempt(|| {
                let derand = backend.kem_derand(info.id).map_err(fail("kem_derand"))?;
                let ek_bytes = ek.to_bytes().map_err(fail("ek bytes"))?;
                let r = vec![0x5A; info.encapsulation_randomness_len];
                let (c1, s1) = derand
                    .encapsulate_derand(&ek_bytes, &r)
                    .map_err(fail("derand"))?;
                let (c2, s2) = derand
                    .encapsulate_derand(&ek_bytes, &r)
                    .map_err(fail("derand"))?;
                if c1 != c2 || s1 != s2 {
                    return Err("same randomness gave different results".into());
                }
                let s3 = dk.decapsulate(&c1).map_err(fail("decapsulate"))?;
                if s3 != s1 {
                    return Err("derand ciphertext does not decapsulate".into());
                }
                expect_err(
                    "short randomness",
                    derand.encapsulate_derand(&ek_bytes, &r[1..]),
                    Error::InvalidLength,
                )
            }),
        );
    }
}

fn aead_checks(aead: &dyn DynAead, tally: &mut Tally) {
    let info = aead.info();
    let name = info.name;
    let key_bytes: Vec<u8> = (0..info.key_len).map(|i| i.to_le_bytes()[0]).collect();
    let key = match aead.new_key(&key_bytes) {
        Ok(key) => key,
        Err(e) => return tally.check(format!("{name} key"), Err(e.to_string())),
    };
    let nonce = vec![0x24; info.nonce_len];
    let aad = b"header";
    let msg = b"post-quantum envelope".to_vec();
    let mut ct = msg.clone();
    let mut tag = vec![0; info.tag_len];
    if let Err(e) = key.seal_in_place(&nonce, aad, &mut ct, &mut tag) {
        return tally.check(format!("{name} seal"), Err(e.to_string()));
    }

    tally.check(
        format!("{name} round trip"),
        attempt(|| {
            let mut buffer = ct.clone();
            key.open_in_place(&nonce, aad, &mut buffer, &tag)
                .map_err(fail("open"))?;
            if buffer != msg {
                Err("plaintext differs".into())
            } else {
                Ok(())
            }
        }),
    );

    // (what, nonce, ciphertext, AAD, tag)
    #[allow(clippy::type_complexity)]
    let tampered: [(&str, Vec<u8>, Vec<u8>, &[u8], Vec<u8>); 4] = [
        (
            "tag bit flipped",
            nonce.clone(),
            ct.clone(),
            aad,
            flip(&tag, 0),
        ),
        (
            "ciphertext bit flipped",
            nonce.clone(),
            flip(&ct, ct.len() - 1),
            aad,
            tag.clone(),
        ),
        (
            "different AAD",
            nonce.clone(),
            ct.clone(),
            b"headeR",
            tag.clone(),
        ),
        (
            "different nonce",
            flip(&nonce, 0),
            ct.clone(),
            aad,
            tag.clone(),
        ),
    ];
    for (what, nonce, mut buffer, aad, tag) in tampered {
        tally.check(
            format!("{name} {what}: rejected and buffer wiped"),
            attempt(|| {
                expect_err(
                    what,
                    key.open_in_place(&nonce, aad, &mut buffer, &tag),
                    Error::Crypto,
                )?;
                if buffer.iter().any(|&b| b != 0) {
                    Err("buffer not zeroed".into())
                } else {
                    Ok(())
                }
            }),
        );
    }

    tally.check(
        format!("{name} wrong lengths"),
        attempt(|| {
            expect_err(
                "short key",
                aead.new_key(&key_bytes[1..]),
                Error::InvalidLength,
            )?;
            let mut buffer = msg.clone();
            let mut t = vec![0; info.tag_len];
            expect_err(
                "short nonce",
                key.seal_in_place(&nonce[1..], aad, &mut buffer, &mut t),
                Error::InvalidLength,
            )?;
            let mut long_tag = vec![0; info.tag_len + 1];
            expect_err(
                "long tag buffer",
                key.seal_in_place(&nonce, aad, &mut buffer, &mut long_tag),
                Error::InvalidLength,
            )?;
            let mut buffer = ct.clone();
            expect_err(
                "short tag",
                key.open_in_place(&nonce, aad, &mut buffer, &tag[1..]),
                Error::InvalidLength,
            )
        }),
    );
}

fn kdf_checks(kdf: &dyn DynKdf, tally: &mut Tally) {
    let info = kdf.info();
    let name = info.name;
    tally.check(
        format!("{name} length limits"),
        attempt(|| {
            let KdfShape::TwoStage { prk_len } = info.shape else {
                return Ok(());
            };
            let mut prk = vec![0; prk_len];
            kdf.extract(b"salt", &[b"input", b" key material"], &mut prk)
                .map_err(fail("extract"))?;
            let mut whole = vec![0; prk_len];
            kdf.extract(b"salt", &[b"input key material"], &mut whole)
                .map_err(fail("extract"))?;
            if prk != whole {
                return Err("multi-part input differs from the concatenation".into());
            }
            let mut short_prk = vec![0; prk_len - 1];
            expect_err(
                "short PRK buffer",
                kdf.extract(b"", &[b"x"], &mut short_prk),
                Error::InvalidLength,
            )?;
            expect_err(
                "short PRK",
                kdf.expand(&prk[1..], &[], &mut [0; 16]),
                Error::InvalidLength,
            )?;
            let mut max = vec![0; info.max_output_len];
            kdf.expand(&prk, &[b"info"], &mut max)
                .map_err(fail("expand to the maximum"))?;
            let mut too_long = vec![0; info.max_output_len + 1];
            expect_err(
                "output beyond the maximum",
                kdf.expand(&prk, &[b"info"], &mut too_long),
                Error::InvalidLength,
            )
        }),
    );
}

fn mac_checks(mac: &dyn DynMac, tally: &mut Tally) {
    let info = mac.info();
    let name = info.name;
    tally.check(
        format!("{name} verification"),
        attempt(|| {
            let key = vec![0x0B; info.key_len];
            let mut tag = vec![0; info.tag_len];
            mac.compute(&key, &[b"message"], &mut tag)
                .map_err(fail("compute"))?;
            mac.verify(&key, &[b"mess", b"age"], &tag)
                .map_err(fail("multi-part verify"))?;
            expect_err(
                "flipped tag",
                mac.verify(&key, &[b"message"], &flip(&tag, 0)),
                Error::Crypto,
            )?;
            expect_err(
                "other message",
                mac.verify(&key, &[b"messagE"], &tag),
                Error::Crypto,
            )?;
            expect_err(
                "truncated tag",
                mac.verify(&key, &[b"message"], &tag[1..]),
                Error::InvalidLength,
            )?;
            expect_err(
                "short output",
                mac.compute(&key, &[b"message"], &mut tag[1..]),
                Error::InvalidLength,
            )
        }),
    );
}

fn hash_checks(hash: &dyn DynHash, tally: &mut Tally) {
    let info = hash.info();
    tally.check(
        format!("{} output length", info.name),
        attempt(|| {
            let mut short = vec![0; info.output_len - 1];
            expect_err(
                "short output",
                hash.digest(&[b"abc"], &mut short),
                Error::InvalidLength,
            )
        }),
    );
}

/// Identifier dispatch: GREASE and unregistered identifiers are `UnknownAlgorithm` for every
/// kind; nothing panics.
fn dispatch_checks(backend: &dyn DerandBackend, tally: &mut Tally) {
    let backend: &dyn Backend = backend;
    tally.check(
        "GREASE identifiers are unknown algorithms",
        attempt(|| {
            for raw in ranges::GREASE {
                expect_err(
                    "KEM",
                    backend.kem(KemId::from_u16(raw)).map(|_| ()),
                    Error::UnknownAlgorithm,
                )?;
                expect_err(
                    "AEAD",
                    backend.aead(AeadId::from_u16(raw)).map(|_| ()),
                    Error::UnknownAlgorithm,
                )?;
                expect_err(
                    "KDF",
                    backend.kdf(KdfId::from_u16(raw)).map(|_| ()),
                    Error::UnknownAlgorithm,
                )?;
                expect_err(
                    "MAC",
                    backend.mac(MacId::from_u16(raw)).map(|_| ()),
                    Error::UnknownAlgorithm,
                )?;
                expect_err(
                    "hash",
                    backend.hash(HashId::from_u16(raw)).map(|_| ()),
                    Error::UnknownAlgorithm,
                )?;
                expect_err(
                    "signature",
                    backend.sig(SigId::from_u16(raw)).map(|_| ()),
                    Error::UnknownAlgorithm,
                )?;
            }
            Ok(())
        }),
    );
    tally.check(
        "reserved and unassigned identifiers are unknown algorithms",
        attempt(|| {
            for raw in [0x0000, 0x0042, 0xFE00, 0xFEFF, 0xFFFF] {
                expect_err(
                    "KEM",
                    backend.kem(KemId::from_u16(raw)).map(|_| ()),
                    Error::UnknownAlgorithm,
                )?;
                expect_err(
                    "signature",
                    backend.sig(SigId::from_u16(raw)).map(|_| ()),
                    Error::UnknownAlgorithm,
                )?;
            }
            Ok(())
        }),
    );
    tally.check(
        "every registered algorithm is either served or Unsupported",
        attempt(|| {
            for info in KemId::registered() {
                match backend.kem(info.id) {
                    Ok(_) | Err(Error::Unsupported) => {}
                    Err(e) => return Err(format!("{}: {e:?}", info.name)),
                }
                let listed = backend.info().kems.contains(&info.id);
                if listed != backend.kem(info.id).is_ok() {
                    return Err(format!("{}: BackendInfo disagrees with kem()", info.name));
                }
            }
            Ok(())
        }),
    );
}
