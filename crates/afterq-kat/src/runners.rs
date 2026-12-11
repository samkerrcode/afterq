//! One runner per vector-file schema. Each reads the file's own field names and reaches the
//! backend only through registry identifiers.

use std::path::Path;

use afterq_core::dynamic::{DynAead, DynHash, DynKdf, DynKem, DynMac};
use afterq_core::hazmat::{DerandBackend, DynKemDerand};
use afterq_core::registry::KdfShape;
use afterq_core::{AeadId, Error, HashId, KdfId, KemId, KeyEncoding, MacId};

use crate::json::Json;
use crate::manifest::{Entry, Manifest, Target};
use crate::{FileReport, NOT_SERVED, Tally, hex, rsp};

pub(crate) type Check = Result<(), String>;

pub(crate) fn run_entry(
    backend: &dyn DerandBackend,
    _manifest: &Manifest,
    entry: &Entry,
    dir: &Path,
) -> FileReport {
    let mut tally = Tally::default();
    let mut algorithms: Vec<String> = Vec::new();
    for (_, target) in &entry.map {
        let name = target.name().to_owned();
        if !algorithms.contains(&name) {
            algorithms.push(name);
        }
    }
    let outcome = load(backend, entry, dir).and_then(|text| {
        let b = backend;
        match entry.schema.as_str() {
            "acvp-mlkem-keygen" => acvp_mlkem_keygen(b, entry, &Json::parse(&text)?, &mut tally),
            "acvp-mlkem-encapdecap" => {
                acvp_mlkem_encapdecap(b, entry, &Json::parse(&text)?, &mut tally)
            }
            "wycheproof-mlkem" => wycheproof_mlkem(b, entry, &Json::parse(&text)?, &mut tally),
            "wycheproof-mlkem-encaps" => {
                wycheproof_mlkem_encaps(b, entry, &Json::parse(&text)?, &mut tally)
            }
            "wycheproof-mlkem-semi-expanded" => {
                wycheproof_mlkem_semi_expanded(b, entry, &Json::parse(&text)?, &mut tally)
            }
            "xwing-draft" => xwing_draft(b, entry, &Json::parse(&text)?, &mut tally),
            "wycheproof-aead" => wycheproof_aead(b, entry, &Json::parse(&text)?, &mut tally),
            "wycheproof-mac" => wycheproof_mac(b, entry, &Json::parse(&text)?, &mut tally),
            "wycheproof-hkdf" => wycheproof_hkdf(b, entry, &Json::parse(&text)?, &mut tally),
            "cavp-sha" => cavp_sha(b, entry, &rsp::parse(&text)?, &mut tally),
            "cavp-sha-monte" => cavp_sha_monte(b, entry, &rsp::parse(&text)?, &mut tally),
            "rfc5869" => rfc5869(b, entry, &rsp::parse(&text)?, &mut tally),
            "rfc4231" => rfc4231(b, entry, &rsp::parse(&text)?, &mut tally),
            "hpke" => crate::hpke::run(b, entry, &Json::parse(&text)?, &mut tally),
            "pqe1" => crate::pqe1::run(b, &Json::parse(&text)?, &mut tally),
            other => Err(format!("unknown schema `{other}`")),
        }
    });
    if let Err(message) = outcome {
        tally.file_error(message);
    }
    FileReport {
        source: entry.source.clone(),
        file: entry.path.clone(),
        algorithms,
        tally,
    }
}

/// Reads a vector file and checks its SHA-256 against the manifest. The digest is computed
/// with the backend under test; its SHA-256 is itself checked by the CAVP vectors in the
/// same run, so a broken hash shows up as failures either way.
fn load(backend: &dyn DerandBackend, entry: &Entry, dir: &Path) -> Result<String, String> {
    let path = dir.join(&entry.path);
    let bytes = std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let sha256 = backend
        .hash(HashId::SHA_256)
        .map_err(|e| format!("SHA-256 unavailable: {e}"))?;
    let mut digest = vec![0; sha256.info().output_len];
    sha256
        .digest(&[&bytes], &mut digest)
        .map_err(|e| e.to_string())?;
    if hex::encode(&digest) != entry.sha256.to_ascii_lowercase() {
        return Err(format!(
            "SHA-256 mismatch: file has {}, manifest records {}",
            hex::encode(&digest),
            entry.sha256
        ));
    }
    String::from_utf8(bytes).map_err(|_| "file is not UTF-8".to_owned())
}

// ---- helpers ---------------------------------------------------------------------------

pub(crate) fn eq(what: &str, got: &[u8], want: &[u8]) -> Check {
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "{what} mismatch: got {}, want {}",
            brief_hex(got),
            brief_hex(want)
        ))
    }
}

fn brief_hex(bytes: &[u8]) -> String {
    if bytes.len() <= 16 {
        hex::encode(bytes)
    } else {
        format!("{}… ({} bytes)", hex::encode(&bytes[..16]), bytes.len())
    }
}

pub(crate) fn op(what: &'static str) -> impl Fn(Error) -> String {
    move |e| format!("{what} failed: {e}")
}

/// Applies Wycheproof `result` semantics: a valid vector must succeed and pass `check`; an
/// invalid one must fail somewhere.
fn expect<T>(valid: bool, outcome: Result<T, Error>, check: impl FnOnce(T) -> Check) -> Check {
    match (valid, outcome) {
        (true, Ok(value)) => check(value),
        (true, Err(e)) => Err(format!("rejected a valid vector: {e}")),
        (false, Ok(_)) => Err("accepted an invalid vector".into()),
        (false, Err(_)) => Ok(()),
    }
}

/// Reads a Wycheproof `result`: `Some(true)` valid, `Some(false)` invalid, `None` for
/// `acceptable` (implementation-defined), which is skipped.
fn wycheproof_result(test: &Json) -> Result<Option<bool>, String> {
    match test.str_field("result")? {
        "valid" => Ok(Some(true)),
        "invalid" => Ok(Some(false)),
        "acceptable" => Ok(None),
        other => Err(format!("unknown result `{other}`")),
    }
}

fn test_label(prefix: &str, test: &Json) -> String {
    match test.get("tcId").and_then(Json::as_u64) {
        Some(id) => format!("{prefix} tcId {id}"),
        None => prefix.to_owned(),
    }
}

pub(crate) fn kem_target(entry: &Entry, name: &str) -> Result<Option<KemId>, String> {
    match entry.target(name) {
        None => Ok(None),
        Some(Target::Kem(id)) => Ok(Some(id)),
        Some(other) => Err(format!("manifest maps `{name}` to a non-KEM: {other:?}")),
    }
}

pub(crate) fn kem(b: &dyn DerandBackend, id: KemId) -> Result<Option<&dyn DynKem>, String> {
    if !b.info().kems.contains(&id) {
        return Ok(None);
    }
    b.kem(id)
        .map(Some)
        .map_err(|e| format!("backend lists {id} but refused it: {e}"))
}

pub(crate) fn kem_derand(
    b: &dyn DerandBackend,
    id: KemId,
) -> Result<Option<&dyn DynKemDerand>, String> {
    if !b.info().deterministic_kems.contains(&id) {
        return Ok(None);
    }
    b.kem_derand(id)
        .map(Some)
        .map_err(|e| format!("backend lists {id} as deterministic but refused it: {e}"))
}

fn aead(b: &dyn DerandBackend, id: AeadId) -> Result<Option<&dyn DynAead>, String> {
    if !b.info().aeads.contains(&id) {
        return Ok(None);
    }
    b.aead(id)
        .map(Some)
        .map_err(|e| format!("backend lists {id} but refused it: {e}"))
}

fn kdf(b: &dyn DerandBackend, id: KdfId) -> Result<Option<&dyn DynKdf>, String> {
    if !b.info().kdfs.contains(&id) {
        return Ok(None);
    }
    b.kdf(id)
        .map(Some)
        .map_err(|e| format!("backend lists {id} but refused it: {e}"))
}

fn mac(b: &dyn DerandBackend, id: MacId) -> Result<Option<&dyn DynMac>, String> {
    if !b.info().macs.contains(&id) {
        return Ok(None);
    }
    b.mac(id)
        .map(Some)
        .map_err(|e| format!("backend lists {id} but refused it: {e}"))
}

fn hash(b: &dyn DerandBackend, id: HashId) -> Result<Option<&dyn DynHash>, String> {
    if !b.info().hashes.contains(&id) {
        return Ok(None);
    }
    b.hash(id)
        .map(Some)
        .map_err(|e| format!("backend lists {id} but refused it: {e}"))
}

/// Runs `per_group` for each test group whose `parameterSet` the manifest maps to a KEM the
/// backend serves; other groups are skipped with the reason.
fn kem_groups<'j>(
    b: &dyn DerandBackend,
    entry: &Entry,
    json: &'j Json,
    tally: &mut Tally,
    mut per_group: impl FnMut(KemId, &dyn DynKem, &str, &'j Json, &mut Tally) -> Result<(), String>,
) -> Result<(), String> {
    for group in json.array_field("testGroups")? {
        let tests = group.array_field("tests")?.len();
        let set = group.str_field("parameterSet")?;
        let Some(id) = kem_target(entry, set)? else {
            tally.skip(format!("{set}: not in the registry"), tests);
            continue;
        };
        let Some(kem) = kem(b, id)? else {
            tally.skip(format!("{set}: {NOT_SERVED}"), tests);
            continue;
        };
        per_group(id, kem, set, group, tally)?;
    }
    Ok(())
}

fn single_algorithm(entry: &Entry, json: &Json) -> Result<Target, String> {
    let (name, target) = entry.single()?;
    let algorithm = json.str_field("algorithm")?;
    if algorithm != name {
        return Err(format!(
            "file holds `{algorithm}` but the manifest maps `{name}`"
        ));
    }
    Ok(target)
}

// ---- ML-KEM: NIST ACVP ----------------------------------------------------------------

/// ACVP ML-KEM keyGen: `KeyGen_internal(d, z)` gives `ek` and the expanded `dk`.
fn acvp_mlkem_keygen(
    b: &dyn DerandBackend,
    entry: &Entry,
    json: &Json,
    tally: &mut Tally,
) -> Check {
    kem_groups(b, entry, json, tally, |_, kem, set, group, tally| {
        for t in group.array_field("tests")? {
            let check = || -> Check {
                let mut seed = t.hex_field("d")?;
                seed.extend(t.hex_field("z")?);
                let dk = kem
                    .import_decapsulation_key(KeyEncoding::Seed, &seed)
                    .map_err(op("seed import"))?;
                let ek = dk
                    .encapsulation_key()
                    .and_then(|ek| ek.to_bytes())
                    .map_err(op("ek"))?;
                eq("ek", &ek, &t.hex_field("ek")?)?;
                let expanded = dk
                    .export(KeyEncoding::Expanded)
                    .map_err(op("expanded export"))?;
                eq("dk", expanded.expose_secret(), &t.hex_field("dk")?)?;
                let exported = dk.export(KeyEncoding::Seed).map_err(op("seed export"))?;
                eq("seed", exported.expose_secret(), &seed)
            };
            tally.check(test_label(set, t), check());
        }
        Ok(())
    })
}

/// ACVP ML-KEM encapDecap: encapsulation (AFT), decapsulation (VAL), and the FIPS 203 §7.2
/// and §7.3 key checks.
fn acvp_mlkem_encapdecap(
    b: &dyn DerandBackend,
    entry: &Entry,
    json: &Json,
    tally: &mut Tally,
) -> Check {
    kem_groups(b, entry, json, tally, |id, kem, set, group, tally| {
        let function = group.str_field("function")?;
        let tests = group.array_field("tests")?;
        let label = format!("{set} {function}");
        match function {
            "encapsulation" => {
                let Some(derand) = kem_derand(b, id)? else {
                    tally.skip(
                        format!("{set}: deterministic encapsulation not offered"),
                        tests.len(),
                    );
                    return Ok(());
                };
                for t in tests {
                    let check = || -> Check {
                        let (c, k) = derand
                            .encapsulate_derand(&t.hex_field("ek")?, &t.hex_field("m")?)
                            .map_err(op("encapsulation"))?;
                        eq("c", &c, &t.hex_field("c")?)?;
                        eq("k", k.expose_secret(), &t.hex_field("k")?)?;
                        let dk = kem
                            .import_decapsulation_key(KeyEncoding::Expanded, &t.hex_field("dk")?)
                            .map_err(op("expanded import"))?;
                        let k2 = dk.decapsulate(&c).map_err(op("decapsulation"))?;
                        eq("decapsulated k", k2.expose_secret(), &t.hex_field("k")?)
                    };
                    tally.check(test_label(&label, t), check());
                }
            }
            "decapsulation" => {
                for t in tests {
                    // Valid and modified ciphertexts both decapsulate; a modified one gives
                    // the implicit-rejection key, which the vector records as `k`.
                    let check = || -> Check {
                        let dk = kem
                            .import_decapsulation_key(KeyEncoding::Expanded, &t.hex_field("dk")?)
                            .map_err(op("expanded import"))?;
                        let k = dk
                            .decapsulate(&t.hex_field("c")?)
                            .map_err(op("decapsulation"))?;
                        eq("k", k.expose_secret(), &t.hex_field("k")?)
                    };
                    tally.check(test_label(&label, t), check());
                }
            }
            "decapsulationKeyCheck" => {
                for t in tests {
                    let check = || -> Check {
                        let outcome = kem
                            .import_decapsulation_key(KeyEncoding::Expanded, &t.hex_field("dk")?);
                        expect(t.bool_field("testPassed")?, outcome, |_| Ok(()))
                    };
                    tally.check(test_label(&label, t), check());
                }
            }
            "encapsulationKeyCheck" => {
                for t in tests {
                    let check = || -> Check {
                        let outcome = kem.parse_encapsulation_key(&t.hex_field("ek")?);
                        if let Err(e) = &outcome
                            && *e != Error::InvalidPublicKey
                        {
                            return Err(format!("expected InvalidPublicKey, got {e}"));
                        }
                        expect(t.bool_field("testPassed")?, outcome, |_| Ok(()))
                    };
                    tally.check(test_label(&label, t), check());
                }
            }
            other => tally.skip(format!("function `{other}` has no runner"), tests.len()),
        }
        Ok(())
    })
}

// ---- ML-KEM: Wycheproof ---------------------------------------------------------------

/// Wycheproof `mlkem_*_test`: key generation from a 64-byte seed, then decapsulation.
fn wycheproof_mlkem(b: &dyn DerandBackend, entry: &Entry, json: &Json, tally: &mut Tally) -> Check {
    kem_groups(b, entry, json, tally, |_, kem, set, group, tally| {
        for t in group.array_field("tests")? {
            let Some(valid) = wycheproof_result(t)? else {
                tally.skip("acceptable (implementation-defined) result", 1);
                continue;
            };
            let check = || -> Check {
                let (seed, c) = (t.hex_field("seed")?, t.hex_field("c")?);
                let outcome = kem
                    .import_decapsulation_key(KeyEncoding::Seed, &seed)
                    .and_then(|dk| {
                        let ek = dk.encapsulation_key()?.to_bytes()?;
                        Ok((ek, dk.decapsulate(&c)?))
                    });
                expect(valid, outcome, |(ek, k)| {
                    eq("ek", &ek, &t.hex_field("ek")?)?;
                    eq("K", k.expose_secret(), &t.hex_field("K")?)
                })
            };
            tally.check(test_label(set, t), check());
        }
        Ok(())
    })
}

/// Wycheproof `mlkem_*_encaps_test`: deterministic encapsulation, including encapsulation
/// keys that fail the FIPS 203 §7.2 modulus check.
fn wycheproof_mlkem_encaps(
    b: &dyn DerandBackend,
    entry: &Entry,
    json: &Json,
    tally: &mut Tally,
) -> Check {
    kem_groups(b, entry, json, tally, |id, _, set, group, tally| {
        let tests = group.array_field("tests")?;
        let Some(derand) = kem_derand(b, id)? else {
            tally.skip(
                format!("{set}: deterministic encapsulation not offered"),
                tests.len(),
            );
            return Ok(());
        };
        for t in tests {
            let Some(valid) = wycheproof_result(t)? else {
                tally.skip("acceptable (implementation-defined) result", 1);
                continue;
            };
            let check = || -> Check {
                let outcome = derand.encapsulate_derand(&t.hex_field("ek")?, &t.hex_field("m")?);
                expect(valid, outcome, |(c, k)| {
                    eq("c", &c, &t.hex_field("c")?)?;
                    eq("K", k.expose_secret(), &t.hex_field("K")?)
                })
            };
            tally.check(test_label(set, t), check());
        }
        Ok(())
    })
}

/// Wycheproof `mlkem_*_semi_expanded_decaps_test`: decapsulation with FIPS 203 expanded
/// keys, including the §7.3 hash check and wrong lengths.
fn wycheproof_mlkem_semi_expanded(
    b: &dyn DerandBackend,
    entry: &Entry,
    json: &Json,
    tally: &mut Tally,
) -> Check {
    kem_groups(b, entry, json, tally, |_, kem, set, group, tally| {
        for t in group.array_field("tests")? {
            let Some(valid) = wycheproof_result(t)? else {
                tally.skip("acceptable (implementation-defined) result", 1);
                continue;
            };
            let check = || -> Check {
                let (dk, c) = (t.hex_field("dk")?, t.hex_field("c")?);
                let outcome = kem
                    .import_decapsulation_key(KeyEncoding::Expanded, &dk)
                    .and_then(|dk| {
                        let ek = dk.encapsulation_key()?.to_bytes()?;
                        Ok((ek, dk.decapsulate(&c)?))
                    });
                expect(valid, outcome, |(ek, k)| {
                    eq("ek", &ek, &t.hex_field("ek")?)?;
                    eq("K", k.expose_secret(), &t.hex_field("K")?)
                })
            };
            tally.check(test_label(set, t), check());
        }
        Ok(())
    })
}

// ---- X-Wing ---------------------------------------------------------------------------

/// The test vectors of draft-connolly-cfrg-xwing-kem (Appendix C), as extracted to JSON.
fn xwing_draft(b: &dyn DerandBackend, entry: &Entry, json: &Json, tally: &mut Tally) -> Check {
    let (name, target) = entry.single()?;
    let Target::Kem(id) = target else {
        return Err(format!("manifest maps `{name}` to a non-KEM"));
    };
    let vectors = json.as_array().ok_or("expected an array of vectors")?;
    let Some(kem) = kem(b, id)? else {
        tally.skip(format!("{name}: {NOT_SERVED}"), vectors.len());
        return Ok(());
    };
    let derand = kem_derand(b, id)?;
    for (i, v) in vectors.iter().enumerate() {
        let check = || -> Check {
            let seed = v.hex_field("seed")?;
            let dk = kem
                .import_decapsulation_key(KeyEncoding::Seed, &seed)
                .map_err(op("seed import"))?;
            let sk = dk.export(KeyEncoding::Seed).map_err(op("seed export"))?;
            eq("sk", sk.expose_secret(), &v.hex_field("sk")?)?;
            let pk = dk
                .encapsulation_key()
                .and_then(|ek| ek.to_bytes())
                .map_err(op("pk"))?;
            eq("pk", &pk, &v.hex_field("pk")?)?;
            if let Some(derand) = derand {
                let (ct, ss) = derand
                    .encapsulate_derand(&pk, &v.hex_field("eseed")?)
                    .map_err(op("encapsulation"))?;
                eq("ct", &ct, &v.hex_field("ct")?)?;
                eq("ss", ss.expose_secret(), &v.hex_field("ss")?)?;
            }
            let ss = dk
                .decapsulate(&v.hex_field("ct")?)
                .map_err(op("decapsulation"))?;
            eq("decapsulated ss", ss.expose_secret(), &v.hex_field("ss")?)
        };
        tally.check(format!("{name} vector {i}"), check());
    }
    Ok(())
}

// ---- AEAD, MAC, KDF: Wycheproof -------------------------------------------------------

/// Wycheproof `aead_test_schema_v1`. Groups whose key or tag size differs from the
/// registry entry are skipped. Vectors with any other nonce length are run as negative
/// tests: the registry entry fixes the nonce length, so they must be rejected with
/// `InvalidLength`.
fn wycheproof_aead(b: &dyn DerandBackend, entry: &Entry, json: &Json, tally: &mut Tally) -> Check {
    let Target::Aead(id) = single_algorithm(entry, json)? else {
        return Err("manifest maps the algorithm to a non-AEAD".into());
    };
    let Some(aead) = aead(b, id)? else {
        tally.skip(format!("{id}: {NOT_SERVED}"), count_tests(json)?);
        return Ok(());
    };
    let info = aead.info();
    for group in json.array_field("testGroups")? {
        let tests = group.array_field("tests")?;
        let (key_bits, iv_bits, tag_bits) = (
            group.u64_field("keySize")?,
            group.u64_field("ivSize")?,
            group.u64_field("tagSize")?,
        );
        if key_bits != bits(info.key_len) || tag_bits != bits(info.tag_len) {
            tally.skip(
                format!("{key_bits}-bit key, {tag_bits}-bit tag: not this registry entry"),
                tests.len(),
            );
            continue;
        }
        let nonce_in_registry = iv_bits == bits(info.nonce_len);
        for t in tests {
            let Some(valid) = wycheproof_result(t)? else {
                tally.skip("acceptable (implementation-defined) result", 1);
                continue;
            };
            let check = || -> Check {
                let key = aead.new_key(&t.hex_field("key")?).map_err(op("key"))?;
                let (iv, aad, msg) = (t.hex_field("iv")?, t.hex_field("aad")?, t.hex_field("msg")?);
                let (ct, tag) = (t.hex_field("ct")?, t.hex_field("tag")?);
                if !nonce_in_registry {
                    let mut buffer = msg;
                    let mut out_tag = vec![0; info.tag_len];
                    let sealed = key.seal_in_place(&iv, &aad, &mut buffer, &mut out_tag);
                    let mut buffer = ct;
                    let opened = key.open_in_place(&iv, &aad, &mut buffer, &tag);
                    return match (sealed, opened) {
                        (Err(Error::InvalidLength), Err(Error::InvalidLength)) => Ok(()),
                        other => Err(format!("{iv_bits}-bit nonce not rejected: {other:?}")),
                    };
                }
                if valid {
                    let mut buffer = msg.clone();
                    let mut out_tag = vec![0; info.tag_len];
                    key.seal_in_place(&iv, &aad, &mut buffer, &mut out_tag)
                        .map_err(op("seal"))?;
                    eq("ct", &buffer, &ct)?;
                    eq("tag", &out_tag, &tag)?;
                    let mut buffer = ct;
                    key.open_in_place(&iv, &aad, &mut buffer, &tag)
                        .map_err(op("open"))?;
                    eq("msg", &buffer, &msg)
                } else {
                    let mut buffer = ct;
                    match key.open_in_place(&iv, &aad, &mut buffer, &tag) {
                        Ok(()) => Err("opened an invalid vector".into()),
                        Err(Error::Crypto) if buffer.iter().any(|&b| b != 0) => {
                            Err("buffer not zeroed after a failed open".into())
                        }
                        Err(_) => Ok(()),
                    }
                }
            };
            let label = if nonce_in_registry {
                test_label(info.name, t)
            } else {
                test_label(
                    &format!("{} ({iv_bits}-bit nonce, must be rejected)", info.name),
                    t,
                )
            };
            tally.check(label, check());
        }
    }
    Ok(())
}

/// Wycheproof `mac_test_schema_v1`. Groups with the registry tag length are run in full;
/// groups with truncated tags check that the full tag starts with (valid) or does not start
/// with (invalid) the given tag, since AfterQ itself never truncates.
fn wycheproof_mac(b: &dyn DerandBackend, entry: &Entry, json: &Json, tally: &mut Tally) -> Check {
    let Target::Mac(id) = single_algorithm(entry, json)? else {
        return Err("manifest maps the algorithm to a non-MAC".into());
    };
    let Some(mac) = mac(b, id)? else {
        tally.skip(format!("{id}: {NOT_SERVED}"), count_tests(json)?);
        return Ok(());
    };
    let info = mac.info();
    for group in json.array_field("testGroups")? {
        let tests = group.array_field("tests")?;
        let tag_bits = group.u64_field("tagSize")?;
        if tag_bits % 8 != 0 || tag_bits > bits(info.tag_len) {
            tally.skip(
                format!("{tag_bits}-bit tag: not this registry entry"),
                tests.len(),
            );
            continue;
        }
        let truncated = tag_bits < bits(info.tag_len);
        for t in tests {
            let Some(valid) = wycheproof_result(t)? else {
                tally.skip("acceptable (implementation-defined) result", 1);
                continue;
            };
            let check = || -> Check {
                let (key, msg, tag) = (
                    t.hex_field("key")?,
                    t.hex_field("msg")?,
                    t.hex_field("tag")?,
                );
                let mut computed = vec![0; info.tag_len];
                mac.compute(&key, &[&msg], &mut computed)
                    .map_err(op("compute"))?;
                if truncated {
                    let matches = computed.starts_with(&tag);
                    return if matches == valid {
                        Ok(())
                    } else {
                        Err("truncated tag comparison".into())
                    };
                }
                let verified = mac.verify(&key, &[&msg], &tag);
                if valid {
                    eq("tag", &computed, &tag)?;
                    verified.map_err(op("verify"))
                } else {
                    match verified {
                        Ok(()) => Err("verified an invalid tag".into()),
                        Err(_) => Ok(()),
                    }
                }
            };
            let label = if truncated {
                test_label(&format!("{} (truncated to {tag_bits} bits)", info.name), t)
            } else {
                test_label(info.name, t)
            };
            tally.check(label, check());
        }
    }
    Ok(())
}

/// Wycheproof `hkdf_test_schema_v1`: Extract then Expand; invalid vectors ask for more
/// output than HKDF allows.
fn wycheproof_hkdf(b: &dyn DerandBackend, entry: &Entry, json: &Json, tally: &mut Tally) -> Check {
    let Target::Kdf(id) = single_algorithm(entry, json)? else {
        return Err("manifest maps the algorithm to a non-KDF".into());
    };
    let Some(kdf) = kdf(b, id)? else {
        tally.skip(format!("{id}: {NOT_SERVED}"), count_tests(json)?);
        return Ok(());
    };
    let info = kdf.info();
    let KdfShape::TwoStage { prk_len } = info.shape else {
        return Err(format!("{} is not a two-stage KDF", info.name));
    };
    for group in json.array_field("testGroups")? {
        for t in group.array_field("tests")? {
            let Some(valid) = wycheproof_result(t)? else {
                tally.skip("acceptable (implementation-defined) result", 1);
                continue;
            };
            let check = || -> Check {
                let mut prk = vec![0; prk_len];
                kdf.extract(&t.hex_field("salt")?, &[&t.hex_field("ikm")?], &mut prk)
                    .map_err(op("extract"))?;
                let size = usize::try_from(t.u64_field("size")?).map_err(|e| e.to_string())?;
                let mut okm = vec![0; size];
                let outcome = kdf.expand(&prk, &[&t.hex_field("info")?], &mut okm);
                if let Err(e) = &outcome
                    && *e != Error::InvalidLength
                {
                    return Err(format!("expected InvalidLength, got {e}"));
                }
                expect(valid, outcome, |()| eq("okm", &okm, &t.hex_field("okm")?))
            };
            tally.check(test_label(info.name, t), check());
        }
    }
    Ok(())
}

fn bits(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX).saturating_mul(8)
}

fn count_tests(json: &Json) -> Result<usize, String> {
    let mut n = 0;
    for group in json.array_field("testGroups")? {
        n += group.array_field("tests")?.len();
    }
    Ok(n)
}

// ---- SHA-2: NIST CAVP -----------------------------------------------------------------

fn hash_target<'b>(
    b: &'b dyn DerandBackend,
    entry: &Entry,
) -> Result<(String, Option<&'b dyn DynHash>), String> {
    let (name, target) = entry.single()?;
    let Target::Hash(id) = target else {
        return Err(format!("manifest maps `{name}` to a non-hash"));
    };
    Ok((name.to_owned(), hash(b, id)?))
}

fn check_digest_header(record: &rsp::Record, hash: &dyn DynHash) -> Check {
    let declared = record.header("L").ok_or("missing [L = ...] header")?;
    if declared != hash.info().output_len.to_string() {
        return Err(format!(
            "file declares L = {declared}, registry has {}",
            hash.info().output_len
        ));
    }
    Ok(())
}

/// CAVP SHAVS short-message vectors (byte-oriented). Each message is hashed both in one
/// call and incrementally in two parts.
fn cavp_sha(
    b: &dyn DerandBackend,
    entry: &Entry,
    records: &[rsp::Record],
    tally: &mut Tally,
) -> Check {
    let (name, hash) = hash_target(b, entry)?;
    let Some(hash) = hash else {
        tally.skip(format!("{name}: {NOT_SERVED}"), records.len());
        return Ok(());
    };
    for record in records {
        let check = || -> Check {
            check_digest_header(record, hash)?;
            let len_bits: usize = record.field("Len")?.parse().map_err(|_| "bad Len")?;
            // `Len = 0` is written with `Msg = 00`.
            let msg = if len_bits == 0 {
                Vec::new()
            } else {
                record.hex("Msg")?
            };
            if msg.len() * 8 != len_bits {
                return Err("Len does not match Msg".into());
            }
            let want = record.hex("MD")?;
            let mut out = vec![0; hash.info().output_len];
            hash.digest(&[&msg], &mut out).map_err(op("digest"))?;
            eq("MD", &out, &want)?;
            let (first, second) = msg.split_at(msg.len() / 2);
            let mut state = hash.init();
            state.update(first);
            state.update(second);
            state.finalize(&mut out).map_err(op("finalize"))?;
            eq("incremental MD", &out, &want)
        };
        tally.check(
            format!("{name} Len {}", record.get("Len").unwrap_or("?")),
            check(),
        );
    }
    Ok(())
}

/// CAVP SHAVS Monte Carlo test (SHAVS §6.4): 100 checkpoints of 1000 chained hashes,
/// each over the concatenation of the three previous digests.
fn cavp_sha_monte(
    b: &dyn DerandBackend,
    entry: &Entry,
    records: &[rsp::Record],
    tally: &mut Tally,
) -> Check {
    let (name, hash) = hash_target(b, entry)?;
    let checkpoints = records.iter().filter(|r| r.get("COUNT").is_some()).count();
    let Some(hash) = hash else {
        tally.skip(format!("{name}: {NOT_SERVED}"), checkpoints);
        return Ok(());
    };
    let seed_record = records
        .iter()
        .find(|r| r.get("Seed").is_some())
        .ok_or("missing Seed")?;
    check_digest_header(seed_record, hash)?;
    let mut seed = seed_record.hex("Seed")?;
    let len = hash.info().output_len;
    for record in records.iter().filter(|r| r.get("COUNT").is_some()) {
        let mut md = [seed.clone(), seed.clone(), seed.clone()];
        for _ in 3..1003 {
            let mut state = hash.init();
            for part in &md {
                state.update(part);
            }
            let mut next = vec![0; len];
            state.finalize(&mut next).map_err(op("finalize"))?;
            md = [std::mem::take(&mut md[1]), std::mem::take(&mut md[2]), next];
        }
        seed = std::mem::take(&mut md[2]);
        let check = record.hex("MD").and_then(|want| eq("MD", &seed, &want));
        tally.check(
            format!("{name} Monte COUNT {}", record.get("COUNT").unwrap_or("?")),
            check,
        );
    }
    Ok(())
}

// ---- RFC test cases -------------------------------------------------------------------

/// RFC 5869 Appendix A. Cases whose hash is not in the registry (SHA-1) are skipped.
fn rfc5869(
    b: &dyn DerandBackend,
    entry: &Entry,
    records: &[rsp::Record],
    tally: &mut Tally,
) -> Check {
    for record in records {
        let hash_name = record.field("Hash")?;
        let case = record.get("Case").unwrap_or("?");
        let id = match entry.target(hash_name) {
            None => {
                tally.skip(format!("{hash_name}: not in the registry"), 1);
                continue;
            }
            Some(Target::Kdf(id)) => id,
            Some(other) => {
                return Err(format!(
                    "manifest maps `{hash_name}` to a non-KDF: {other:?}"
                ));
            }
        };
        let Some(kdf) = kdf(b, id)? else {
            tally.skip(format!("{id}: {NOT_SERVED}"), 1);
            continue;
        };
        let check = || -> Check {
            let want_prk = record.hex("PRK")?;
            let mut prk = vec![0; want_prk.len()];
            kdf.extract(&record.hex("salt")?, &[&record.hex("IKM")?], &mut prk)
                .map_err(op("extract"))?;
            eq("PRK", &prk, &want_prk)?;
            let len: usize = record.field("L")?.parse().map_err(|_| "bad L")?;
            let mut okm = vec![0; len];
            kdf.expand(&prk, &[&record.hex("info")?], &mut okm)
                .map_err(op("expand"))?;
            eq("OKM", &okm, &record.hex("OKM")?)
        };
        tally.check(
            format!("RFC 5869 case {case} ({})", kdf.info().name),
            check(),
        );
    }
    Ok(())
}

/// RFC 4231 §4. Each case lists HMAC outputs for four hashes; those not in the registry
/// (SHA-224, SHA-512) are skipped. Case 5 is truncated to 128 bits and compared as a prefix.
fn rfc4231(
    b: &dyn DerandBackend,
    entry: &Entry,
    records: &[rsp::Record],
    tally: &mut Tally,
) -> Check {
    for record in records {
        let case = record.get("Case").unwrap_or("?");
        for (field, value) in record.fields.iter().filter(|(k, _)| k.starts_with("HMAC-")) {
            let id = match entry.target(field) {
                None => {
                    tally.skip(format!("{field}: not in the registry"), 1);
                    continue;
                }
                Some(Target::Mac(id)) => id,
                Some(other) => {
                    return Err(format!("manifest maps `{field}` to a non-MAC: {other:?}"));
                }
            };
            let Some(mac) = mac(b, id)? else {
                tally.skip(format!("{id}: {NOT_SERVED}"), 1);
                continue;
            };
            let check = || -> Check {
                let (key, data, want) =
                    (record.hex("Key")?, record.hex("Data")?, hex::decode(value)?);
                let mut tag = vec![0; mac.info().tag_len];
                mac.compute(&key, &[&data], &mut tag)
                    .map_err(op("compute"))?;
                match record.get("Truncate") {
                    Some(t) => {
                        let bits: usize = t.parse().map_err(|_| "bad Truncate")?;
                        eq("truncated tag", &tag[..bits / 8], &want)
                    }
                    None => {
                        eq("tag", &tag, &want)?;
                        mac.verify(&key, &[&data], &want).map_err(op("verify"))
                    }
                }
            };
            tally.check(format!("RFC 4231 case {case} ({field})"), check());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The harness must notice wrong answers: corrupt one expected value of a valid vector
    //! in a real file and check that exactly that vector fails.

    use super::*;
    use crate::manifest::Manifest;

    fn corrupted(path: &str, field: &str) -> (Entry, Json) {
        let dir = crate::vectors_dir();
        let manifest = Manifest::load(&dir).unwrap();
        let entry = manifest
            .files
            .iter()
            .find(|e| e.path == path)
            .unwrap()
            .clone();
        let text = std::fs::read_to_string(dir.join(path)).unwrap();
        let mut json = Json::parse(&text).unwrap();
        let first_test = match &mut json {
            Json::Object(members) => {
                let groups = members.iter_mut().find(|(k, _)| k == "testGroups").unwrap();
                let Json::Array(groups) = &mut groups.1 else {
                    panic!()
                };
                // The first valid vector in any group.
                groups
                    .iter_mut()
                    .flat_map(|group| match group {
                        Json::Object(g) => match g.iter_mut().find(|(k, _)| k == "tests") {
                            Some((_, Json::Array(tests))) => tests.iter_mut(),
                            _ => panic!(),
                        },
                        _ => panic!(),
                    })
                    .find(|t| t.get("result").and_then(Json::as_str) == Some("valid"))
                    .unwrap()
            }
            Json::Array(vectors) => &mut vectors[0],
            _ => panic!(),
        };
        let Json::Object(test) = first_test else {
            panic!()
        };
        let value = test.iter_mut().find(|(k, _)| k == field).unwrap();
        let Json::String(hex) = &mut value.1 else {
            panic!()
        };
        // Flip the last hex digit.
        let last = hex.pop().unwrap();
        hex.push(if last == '0' { '1' } else { '0' });
        (entry, json)
    }

    fn backend() -> &'static dyn DerandBackend {
        crate::backend_under_test()
    }

    #[test]
    fn detects_a_wrong_aead_tag() {
        let (entry, json) = corrupted(
            "wycheproof/testvectors_v1/chacha20_poly1305_test.json",
            "tag",
        );
        let mut tally = Tally::default();
        wycheproof_aead(backend(), &entry, &json, &mut tally).unwrap();
        assert_eq!(tally.failed, 1, "{:?}", tally.failures);
    }

    #[test]
    fn detects_a_wrong_ml_kem_shared_secret() {
        let (entry, json) = corrupted("wycheproof/testvectors_v1/mlkem_768_encaps_test.json", "K");
        let mut tally = Tally::default();
        wycheproof_mlkem_encaps(backend(), &entry, &json, &mut tally).unwrap();
        assert_eq!(tally.failed, 1, "{:?}", tally.failures);
    }

    #[test]
    fn detects_a_wrong_x_wing_ciphertext() {
        let (entry, json) = corrupted("xwing/draft-connolly-cfrg-xwing-kem-11.json", "ct");
        let mut tally = Tally::default();
        xwing_draft(backend(), &entry, &json, &mut tally).unwrap();
        assert_eq!(tally.failed, 1, "{:?}", tally.failures);
    }

    #[test]
    fn detects_a_wrong_hkdf_output() {
        let (entry, json) = corrupted("wycheproof/testvectors_v1/hkdf_sha256_test.json", "okm");
        let mut tally = Tally::default();
        wycheproof_hkdf(backend(), &entry, &json, &mut tally).unwrap();
        assert_eq!(tally.failed, 1, "{:?}", tally.failures);
    }

    #[test]
    fn detects_a_changed_vector_file() {
        let dir = crate::vectors_dir();
        let manifest = Manifest::load(&dir).unwrap();
        let mut entry = manifest.files[0].clone();
        entry.sha256 = "00".repeat(32);
        assert!(
            load(backend(), &entry, &dir)
                .unwrap_err()
                .contains("SHA-256 mismatch")
        );
    }
}
