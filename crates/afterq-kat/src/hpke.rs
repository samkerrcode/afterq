//! HPKE vectors in the JSON layout of RFC 9180 Appendix A, as used by the RFC's own vectors
//! and by draft-ietf-hpke-pq. Schema `hpke`.
//!
//! For each base-mode vector:
//!
//! * **KEM**, when the manifest maps `kem_id=<n>` to a registry KEM: the registry's HPKE
//!   codepoint is `n`; the seed `skRm` imports and gives `pkRm`; decapsulating `enc` gives
//!   `shared_secret`; deterministic encapsulation with `ikmE` gives `enc` and
//!   `shared_secret` (backends that offer it).
//! * **Key schedule, encryptions and exports**, when the manifest maps `kdf_id=<n>` and
//!   `aead_id=<n>`: `afterq`'s HPKE source, compiled privately here (`crate::hpke_rfc9180`),
//!   derives `key`, `base_nonce` and `exporter_secret` from the vector's `shared_secret` and
//!   `info`, then seals and opens every encryption in sequence and checks every export. This
//!   needs no KEM, so RFC 9180's classical-KEM vectors test the key schedule without a
//!   classical KEM in AfterQ (ROADMAP Phase 1, task 9).
//! * **The published API**, when the KEM and the suite are both mapped and served: the
//!   compiled `afterq::hpke::setup_base_receiver` decapsulates `enc` with the imported key,
//!   opens every encryption in sequence and checks every export. This is the code the
//!   envelope runs, so a difference between it and the private copy above cannot pass.
//!
//! `DeriveKeyPair` from `ikmR` is not checked: AfterQ imports keys from seeds and never
//! derives them from input keying material.

use afterq::hpke;
use afterq_core::Backend;
use afterq_core::dynamic::DynKem;
use afterq_core::hazmat::DerandBackend;
use afterq_core::{AeadId, KdfId, KeyEncoding};

use crate::hpke_rfc9180::{derive_key_schedule, run_key_schedule};
use crate::json::Json;
use crate::manifest::{Entry, Target};
use crate::runners::{Check, eq, kem, kem_derand, kem_target, op};
use crate::{NOT_SERVED, Tally};

pub(crate) fn run(b: &dyn DerandBackend, entry: &Entry, json: &Json, tally: &mut Tally) -> Check {
    let vectors = json.as_array().ok_or("expected an array of vectors")?;
    for (i, v) in vectors.iter().enumerate() {
        let (kem_id, kdf_id, aead_id) = (
            v.u64_field("kem_id")?,
            v.u64_field("kdf_id")?,
            v.u64_field("aead_id")?,
        );
        let label = format!("vector {i} (kem 0x{kem_id:04X}, kdf {kdf_id}, aead {aead_id})");
        if v.u64_field("mode")? != 0 {
            tally.skip("not base mode: AfterQ uses HPKE base mode only", 1);
            continue;
        }
        let kem = kem_target(entry, &format!("kem_id={kem_id}"))?;
        let suite = match (
            entry.target(&format!("kdf_id={kdf_id}")),
            entry.target(&format!("aead_id={aead_id}")),
        ) {
            (Some(Target::Kdf(kdf)), Some(Target::Aead(aead))) => Some((kdf, aead)),
            (None, _) | (_, None) => None,
            other => {
                return Err(format!(
                    "manifest maps kdf_id or aead_id wrongly: {other:?}"
                ));
            }
        };
        if kem.is_none() && suite.is_none() {
            tally.skip(
                "KEM, and KDF or AEAD, not in the registry (ML-KEM-512, SHAKE KDFs, AES-128-GCM, \
                 other hybrids)",
                1,
            );
            continue;
        }
        let mut served_kem = None;
        match kem {
            Some(id) => match self::kem(b, id)? {
                Some(k) => {
                    let derand = kem_derand(b, id)?;
                    tally.check(format!("{label} KEM"), kem_checks(k, derand, kem_id, v));
                    served_kem = Some((id, k));
                }
                None => tally.skip(format!("{id}: {NOT_SERVED}"), 1),
            },
            None => tally.skip(
                "KEM not in the registry (classical or hybrid): key schedule, encryptions \
                 and exports checked from shared_secret",
                1,
            ),
        }
        match suite {
            Some((kdf, aead)) => {
                if !b.info().kdfs.contains(&kdf) || !b.info().aeads.contains(&aead) {
                    tally.skip(format!("{kdf} or {aead}: {NOT_SERVED}"), 1);
                    continue;
                }
                let kem_id = u16::try_from(kem_id).map_err(|_| "kem_id out of range")?;
                tally.check(
                    format!("{label} key schedule, encryptions, exports"),
                    schedule_checks(b, kem_id, kdf, aead, v),
                );
                if let Some((kem, k)) = served_kem {
                    tally.check(
                        format!("{label} afterq::hpke receiver (published API)"),
                        published_api_checks(b, k, hpke::Suite { kem, kdf, aead }, v),
                    );
                }
            }
            None => tally.skip(
                "KDF or AEAD not in the registry (SHAKE KDFs, AES-128-GCM): KEM checks only",
                1,
            ),
        }
    }
    Ok(())
}

fn kem_checks(
    kem: &dyn DynKem,
    derand: Option<&dyn afterq_core::hazmat::DynKemDerand>,
    hpke_id: u64,
    v: &Json,
) -> Check {
    let info = kem.info();
    if info.hpke_id.map(u64::from) != Some(hpke_id) {
        return Err(format!(
            "registry HPKE codepoint of {} is {:?}, the vector says 0x{hpke_id:04X}",
            info.name, info.hpke_id
        ));
    }
    let dk = kem
        .import_decapsulation_key(KeyEncoding::Seed, &v.hex_field("skRm")?)
        .map_err(op("seed import"))?;
    let pk = dk
        .encapsulation_key()
        .and_then(|ek| ek.to_bytes())
        .map_err(op("pk"))?;
    eq("pkRm", &pk, &v.hex_field("pkRm")?)?;
    let shared_secret = v.hex_field("shared_secret")?;
    let enc = v.hex_field("enc")?;
    let ss = dk.decapsulate(&enc).map_err(op("decapsulation"))?;
    eq(
        "decapsulated shared_secret",
        ss.expose_secret(),
        &shared_secret,
    )?;
    if let Some(derand) = derand {
        let (got_enc, got_ss) = derand
            .encapsulate_derand(&pk, &v.hex_field("ikmE")?)
            .map_err(op("deterministic encapsulation"))?;
        eq("enc", &got_enc, &enc)?;
        eq(
            "encapsulated shared_secret",
            got_ss.expose_secret(),
            &shared_secret,
        )?;
    }
    Ok(())
}

fn schedule_checks(
    b: &dyn DerandBackend,
    kem_id: u16,
    kdf: KdfId,
    aead: AeadId,
    v: &Json,
) -> Check {
    let backend: &dyn Backend = b;
    let shared_secret = v.hex_field("shared_secret")?;
    let info = v.hex_field("info")?;
    // The intermediate values exist only between derivation and context construction.
    let secrets = derive_key_schedule(backend, kem_id, kdf, aead, &shared_secret, &info)
        .map_err(op("key schedule"))?;
    eq("key", secrets.key.expose_secret(), &v.hex_field("key")?)?;
    eq(
        "base_nonce",
        secrets.base_nonce.expose_secret(),
        &v.hex_field("base_nonce")?,
    )?;
    eq(
        "exporter_secret",
        secrets.exporter_secret.expose_secret(),
        &v.hex_field("exporter_secret")?,
    )?;
    let mut sender = secrets
        .into_key_schedule()
        .map_err(op("AEAD key"))?
        .into_sender();
    // A second, independent schedule: sender and receiver contexts are one-directional.
    let mut receiver = run_key_schedule(backend, kem_id, kdf, aead, &shared_secret, &info)
        .map_err(op("key schedule"))?
        .into_receiver();
    for (seq, e) in v.array_field("encryptions")?.iter().enumerate() {
        let (aad, pt, ct) = (e.hex_field("aad")?, e.hex_field("pt")?, e.hex_field("ct")?);
        let sealed = sender.seal(&aad, &pt).map_err(op("seal"))?;
        eq(&format!("ct of encryption {seq}"), &sealed, &ct)?;
        let opened = receiver.open(&aad, &ct).map_err(op("open"))?;
        eq(&format!("pt of encryption {seq}"), &opened, &pt)?;
    }
    for (i, x) in v.array_field("exports")?.iter().enumerate() {
        let len = usize::try_from(x.u64_field("L")?).map_err(|_| "L out of range")?;
        let want = x.hex_field("exported_value")?;
        let context = x.hex_field("exporter_context")?;
        let got = sender.export(&context, len).map_err(op("export"))?;
        eq(&format!("export {i} (sender)"), got.expose_secret(), &want)?;
        let got = receiver.export(&context, len).map_err(op("export"))?;
        eq(
            &format!("export {i} (receiver)"),
            got.expose_secret(),
            &want,
        )?;
    }
    Ok(())
}

/// Opens the vector through the compiled, public `afterq::hpke`: decapsulation with the
/// imported key, then the key schedule and receiver context the envelope uses.
fn published_api_checks(
    b: &dyn DerandBackend,
    kem: &dyn DynKem,
    suite: hpke::Suite,
    v: &Json,
) -> Check {
    let backend: &dyn Backend = b;
    let dk = kem
        .import_decapsulation_key(KeyEncoding::Seed, &v.hex_field("skRm")?)
        .map_err(op("seed import"))?;
    let mut receiver = hpke::setup_base_receiver(
        backend,
        suite,
        &*dk,
        &v.hex_field("enc")?,
        &v.hex_field("info")?,
    )
    .map_err(op("setup_base_receiver"))?;
    for (seq, e) in v.array_field("encryptions")?.iter().enumerate() {
        let opened = receiver
            .open(&e.hex_field("aad")?, &e.hex_field("ct")?)
            .map_err(op("open"))?;
        eq(
            &format!("pt of encryption {seq}"),
            &opened,
            &e.hex_field("pt")?,
        )?;
    }
    for (i, x) in v.array_field("exports")?.iter().enumerate() {
        let len = usize::try_from(x.u64_field("L")?).map_err(|_| "L out of range")?;
        let got = receiver
            .export(&x.hex_field("exporter_context")?, len)
            .map_err(op("export"))?;
        eq(
            &format!("export {i}"),
            got.expose_secret(),
            &x.hex_field("exported_value")?,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::{backend_under_test, vectors_dir};

    /// The source that `afterq` and this harness both compile (`crate::hpke_rfc9180`).
    const SHARED_SOURCE: &str = include_str!("../../afterq/src/hpke/rfc9180.rs");

    /// Both builds of the shared HPKE source must be one implementation. This catches the
    /// usual ways for the harness's copy to differ from `afterq`'s (conditional compilation,
    /// build-dependent macros, paths that resolve in whichever crate includes the file). It is
    /// a string search, not a proof. The compiled `afterq` is also checked directly
    /// (`published_api_checks`, and the `PQE1` vectors through `afterq::open`).
    #[test]
    fn shared_hpke_source_has_no_build_switches() {
        for forbidden in [
            "#[cfg",
            "#![cfg",
            "cfg!(",
            "debug_assert!(",
            "debug_assert_",
            "env!(",
            "include!(",
            "include_bytes!(",
            "include_str!(",
            "macro_rules!",
            "crate::",
            "super::",
            "self::",
        ] {
            assert!(
                !SHARED_SOURCE.contains(forbidden),
                "crates/afterq/src/hpke/rfc9180.rs must not contain `{forbidden}`"
            );
        }
    }

    /// No code in `afterq` may depend on the inert `test-support` feature (issue #19).
    #[test]
    fn afterq_source_ignores_the_test_support_feature() {
        fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    rust_files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../afterq");
        let mut files = Vec::new();
        rust_files(&crate_dir.join("src"), &mut files);
        rust_files(&crate_dir.join("benches"), &mut files);
        assert!(files.len() > 5, "found too few files: {files:?}");
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            assert!(
                !compact.contains("feature=\"test-support\""),
                "{} depends on the test-support feature",
                file.display()
            );
        }
    }

    /// The first RFC 9180 vector: DHKEM(X25519), HKDF-SHA256, AES-256-GCM.
    fn rfc9180_vector() -> Json {
        let text = std::fs::read_to_string(vectors_dir().join("rfc9180/base-mode-subset.json"))
            .expect("the RFC 9180 vectors are in the repository");
        let json = Json::parse(&text).unwrap();
        let vector = json.as_array().unwrap()[0].clone();
        assert_eq!(
            (
                vector.u64_field("kem_id").unwrap(),
                vector.u64_field("kdf_id").unwrap(),
                vector.u64_field("aead_id").unwrap()
            ),
            (0x20, 1, 2)
        );
        vector
    }

    /// `json` with the hex string at `path` (object keys and array indices) changed in its
    /// last digit.
    fn corrupt(json: &Json, path: &[&str]) -> Json {
        let mut out = json.clone();
        let mut at = &mut out;
        for step in path {
            at = match at {
                Json::Object(fields) => &mut fields.iter_mut().find(|(k, _)| k == step).unwrap().1,
                Json::Array(items) => &mut items[step.parse::<usize>().unwrap()],
                other => panic!("cannot descend into {other:?}"),
            };
        }
        let Json::String(hex) = at else {
            panic!("not a string")
        };
        let last = hex.pop().unwrap();
        hex.push(if last == '0' { '1' } else { '0' });
        out
    }

    fn check(v: &Json) -> Check {
        schedule_checks(
            backend_under_test(),
            0x20,
            KdfId::HKDF_SHA256,
            AeadId::AES_256_GCM,
            v,
        )
    }

    /// The runner must catch a wrong expected value at every stage it compares, so a
    /// refactoring that drops a comparison fails here.
    #[test]
    fn schedule_checks_detect_every_wrong_expected_value() {
        let v = rfc9180_vector();
        check(&v).unwrap();
        for (path, what) in [
            (&["key"][..], "key"),
            (&["base_nonce"], "base_nonce"),
            (&["exporter_secret"], "exporter_secret"),
            (&["encryptions", "0", "ct"], "ct of encryption 0"),
            (&["encryptions", "1", "ct"], "ct of encryption 1"),
            (&["exports", "0", "exported_value"], "export 0 (sender)"),
            (&["exports", "2", "exported_value"], "export 2 (sender)"),
        ] {
            let err = check(&corrupt(&v, path)).expect_err(what);
            assert!(err.starts_with(what), "{what}: {err}");
        }
        // A wrong shared secret changes everything, starting with the key.
        let err = check(&corrupt(&v, &["shared_secret"])).unwrap_err();
        assert!(err.starts_with("key"), "{err}");
    }

    /// The published-API check opens through the compiled `afterq::hpke` and must catch a
    /// wrong ciphertext, plaintext or export.
    #[test]
    fn published_api_checks_detect_wrong_values() {
        let text = std::fs::read_to_string(vectors_dir().join("hpke-pq/test-vectors.json"))
            .expect("the HPKE-PQ vectors are in the repository");
        let json = Json::parse(&text).unwrap();
        // X-Wing, HKDF-SHA256, ChaCha20-Poly1305.
        let v = json
            .as_array()
            .unwrap()
            .iter()
            .find(|v| {
                (
                    v.u64_field("kem_id").unwrap(),
                    v.u64_field("kdf_id").unwrap(),
                    v.u64_field("aead_id").unwrap(),
                ) == (0x647A, 1, 3)
            })
            .unwrap();
        let b = backend_under_test();
        let x_wing = kem(b, afterq_core::KemId::X_WING).unwrap().unwrap();
        let suite = hpke::Suite {
            kem: afterq_core::KemId::X_WING,
            kdf: KdfId::HKDF_SHA256,
            aead: AeadId::CHACHA20_POLY1305,
        };
        published_api_checks(b, x_wing, suite, v).unwrap();
        for (path, what) in [
            (&["encryptions", "3", "ct"][..], "open"),
            (&["encryptions", "0", "pt"], "pt of encryption 0"),
            (&["exports", "1", "exported_value"], "export 1"),
            (&["enc"], "open"),
        ] {
            let err = published_api_checks(b, x_wing, suite, &corrupt(v, path)).expect_err(what);
            assert!(err.starts_with(what), "{what}: {err}");
        }
    }
}
