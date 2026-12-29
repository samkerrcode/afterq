//! AfterQ's own `PQE1` golden vectors (`tests/vectors/pqe1/vectors.json`, schema `pqe1`).
//!
//! Two kinds of check:
//!
//! * **Keys.** Each recipient key is imported from its seed and must give the recorded
//!   public key, fingerprint and `key_id`; its armored public and secret key records must
//!   be exactly the recorded text and parse back to the same key. Each `key_rejects` entry
//!   must be refused with the named error.
//! * **Open.** Each vector is opened with `afterq::open` or
//!   `afterq::open_detached`, the named key, context and policy; a positive vector must give
//!   the plaintext, a must-reject vector the named error.
//! * **Transcript.** For positive vectors that record their seal inputs, the harness
//!   re-derives the transcript of SPEC.md › Transcript from those inputs with the backend's
//!   primitives only (HKDF, HMAC, the AEAD, and `afterq`'s HPKE key schedule for the DEK
//!   wrap, compiled privately here as `crate::hpke_rfc9180`), without the envelope code: the subkeys, `header_mac`, the unwrapped DEK and every chunk. It is
//!   a second implementation of the transcript, written from the spec text, so the two can
//!   only agree if both follow it.

use afterq::format::Header;
use afterq::{OpenPolicy, PublicKey, SecretKey, Status, Suite};
use afterq_core::Backend;
use afterq_core::hazmat::DerandBackend;
use afterq_core::registry::KdfShape;
use afterq_core::{Error, KemId};

use crate::Tally;
use crate::hpke_rfc9180::run_key_schedule;
use crate::json::Json;
use crate::runners::{Check, eq, op};

const LABEL_PAYLOAD_KEY: &[u8] = b"PQE1 payload key";
const LABEL_NONCE_PREFIX: &[u8] = b"PQE1 nonce prefix";
const LABEL_HEADER_MAC_KEY: &[u8] = b"PQE1 header mac key";
const LABEL_DEK_WRAP: &[u8] = b"PQE1 dek wrap";

pub(crate) fn run(b: &dyn DerandBackend, json: &Json, tally: &mut Tally) -> Check {
    if json.str_field("format")? != "PQE1" {
        return Err("not a PQE1 vector file".into());
    }
    let mut keys = Vec::new();
    for k in json.array_field("keys")? {
        let name = k.str_field("name")?.to_owned();
        let outcome = import_key(k);
        match outcome {
            Ok(key) => {
                tally.check(format!("key {name}"), Ok(()));
                keys.push((name, key));
            }
            Err(e) => tally.check(format!("key {name}"), Err(e)),
        }
    }
    for r in json.array_field("key_rejects")? {
        tally.check(
            format!("key reject {}", r.str_field("name")?),
            key_reject(r),
        );
    }
    for v in json.array_field("vectors")? {
        let name = v.str_field("name")?;
        tally.check(name, open_vector(&keys, v));
        if v.get("seal").is_some() {
            tally.check(format!("{name} transcript"), transcript(b, v));
        }
    }
    Ok(())
}

fn parse_kem(text: &str) -> Result<KemId, String> {
    let digits = text.strip_prefix("0x").ok_or("kem is 0x-prefixed hex")?;
    u16::from_str_radix(digits, 16)
        .map(KemId::from_u16)
        .map_err(|_| format!("bad kem {text:?}"))
}

fn import_key(k: &Json) -> Result<SecretKey, String> {
    let key = SecretKey::from_seed(parse_kem(k.str_field("kem")?)?, &k.hex_field("seed")?)
        .map_err(op("seed import"))?;
    eq(
        "public_key",
        key.public_key().as_bytes(),
        &k.hex_field("public_key")?,
    )?;
    eq(
        "fingerprint",
        key.fingerprint().as_bytes(),
        &k.hex_field("fingerprint")?,
    )?;
    eq("key_id", key.key_id(), &k.hex_field("key_id")?)?;
    let public_armor = armor_text(k, "public_key_armor")?;
    eq(
        "public_key_armor",
        key.public_key().to_armor().as_bytes(),
        public_armor.as_bytes(),
    )?;
    let public = PublicKey::from_armor(&public_armor).map_err(op("public armor"))?;
    eq(
        "armored public key",
        public.as_bytes(),
        key.public_key().as_bytes(),
    )?;
    let secret_armor = armor_text(k, "secret_key_armor")?;
    let exported = key.to_armor().map_err(op("secret armor export"))?;
    eq(
        "secret_key_armor",
        exported.expose_secret(),
        secret_armor.as_bytes(),
    )?;
    let secret = SecretKey::from_armor(&secret_armor).map_err(op("secret armor"))?;
    eq(
        "armored secret key",
        secret.public_key().as_bytes(),
        key.public_key().as_bytes(),
    )?;
    Ok(key)
}

/// The armored text whose lines a key entry lists, each line ending in LF.
fn armor_text(k: &Json, field: &str) -> Result<String, String> {
    let mut text = String::new();
    for line in k.array_field(field)? {
        text.push_str(
            line.as_str()
                .ok_or_else(|| format!("{field} holds a non-string"))?,
        );
        text.push('\n');
    }
    Ok(text)
}

fn key_reject(r: &Json) -> Check {
    let input = r.hex_field("input")?;
    let outcome = match (r.str_field("kind")?, r.str_field("form")?) {
        ("public", "record") => PublicKey::from_record(&input).map(drop),
        ("secret", "record") => SecretKey::from_record(&input).map(drop),
        ("public", "armor") => PublicKey::from_armor(&input).map(drop),
        ("secret", "armor") => SecretKey::from_armor(&input).map(drop),
        (kind, form) => return Err(format!("unknown key reject {kind}/{form}")),
    };
    match (r.str_field("expected")?, outcome) {
        (want, Ok(())) => Err(format!("expected {want}, but it was accepted")),
        (want, Err(e)) if format!("{e:?}") == want => Ok(()),
        (want, Err(e)) => Err(format!("expected {want}, got {e:?}")),
    }
}

pub(crate) fn parse_suite(name: &str) -> Result<Suite, String> {
    Suite::ALL
        .iter()
        .copied()
        .find(|s| s.name() == name)
        .ok_or_else(|| format!("unknown suite {name:?}"))
}

fn parse_status(name: &str) -> Result<Status, String> {
    [
        Status::Recommended,
        Status::Experimental,
        Status::Deprecated,
        Status::Forbidden,
    ]
    .into_iter()
    .find(|s| s.name() == name)
    .ok_or_else(|| format!("unknown status {name:?}"))
}

fn open_vector(keys: &[(String, SecretKey)], v: &Json) -> Check {
    let key_name = v.str_field("key")?;
    let key = &keys
        .iter()
        .find(|(n, _)| n == key_name)
        .ok_or_else(|| format!("no key named {key_name:?}"))?
        .1;
    let p = v.field("policy")?;
    let budget = usize::try_from(p.u64_field("max_unwrap_attempts")?).map_err(|e| e.to_string())?;
    let mut policy = OpenPolicy::default()
        .with_minimum_status(parse_status(p.str_field("minimum_status")?)?)
        .with_max_unwrap_attempts(budget);
    if let Some(suite) = p.get("required_suite") {
        let name = suite.as_str().ok_or("required_suite is a string")?;
        policy = policy.with_required_suite(parse_suite(name)?);
    }
    let context = v.hex_field("context")?;
    let outcome = match v.str_field("placement")? {
        "attached" => afterq::open(key, &context, &policy, &v.hex_field("envelope")?),
        "detached" => afterq::open_detached(
            key,
            &context,
            &policy,
            &v.hex_field("header")?,
            &v.hex_field("payload")?,
        ),
        other => return Err(format!("unknown placement {other:?}")),
    };
    match (v.str_field("expected")?, outcome) {
        ("ok", Ok(plaintext)) => eq("plaintext", &plaintext, &v.hex_field("plaintext")?),
        ("ok", Err(e)) => Err(format!("expected it to open, got {e:?}")),
        (want, Ok(_)) => Err(format!("expected {want}, but it opened")),
        (want, Err(e)) if format!("{e:?}") == want => Ok(()),
        (want, Err(e)) => Err(format!("expected {want}, got {e:?}")),
    }
}

/// `u8(len(label)) ‖ label ‖ fixed_header ‖ u16(len(context)) ‖ context`.
fn info(label: &[u8], fixed: &[u8], context: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = vec![u8::try_from(label.len()).map_err(|e| e.to_string())?];
    out.extend_from_slice(label);
    out.extend_from_slice(fixed);
    let len = u16::try_from(context.len()).map_err(|e| e.to_string())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(context);
    Ok(out)
}

fn transcript(b: &dyn DerandBackend, v: &Json) -> Check {
    let backend: &dyn Backend = b;
    let seal = v.field("seal")?;
    let suite_name = seal.str_field("suite")?;
    let suite = Suite::ALL
        .iter()
        .copied()
        .find(|s| s.name() == suite_name)
        .ok_or_else(|| format!("unknown suite {suite_name:?}"))?;
    let profile = suite.spec().profile.expect_info();
    let (aead_info, mac_info) = (profile.aead.expect_info(), profile.mac.expect_info());
    let KdfShape::TwoStage { prk_len } = profile.kdf.expect_info().shape else {
        return Err("profile KDF is not two-stage".into());
    };
    let (header_bytes, payload) = match v.str_field("placement")? {
        "attached" => {
            let envelope = v.hex_field("envelope")?;
            let (h, _) = Header::parse(&envelope).map_err(op("header parse"))?;
            let len = h.len();
            (envelope[..len].to_vec(), envelope[len..].to_vec())
        }
        _ => (v.hex_field("header")?, v.hex_field("payload")?),
    };
    let header = Header::parse_detached(&header_bytes).map_err(op("header parse"))?;
    let fixed = &header_bytes[..32];
    let context = v.hex_field("context")?;
    let dek = seal.hex_field("dek")?;
    let payload_nonce = seal.hex_field("payload_nonce")?;
    eq(
        "payload_nonce in the fixed header",
        &fixed[8..32],
        &payload_nonce,
    )?;
    if usize::from(fixed[6]) != usize::try_from(seal.u64_field("chunk_log2")?).unwrap_or(0) {
        return Err("chunk_log2 differs from the fixed header".into());
    }

    // Subkeys: HKDF-Extract(salt = payload_nonce, ikm = DEK), then Expand per label.
    let kdf = b.kdf(profile.kdf).map_err(op("kdf"))?;
    let mut prk = vec![0; prk_len];
    kdf.extract(&payload_nonce, &[&dek], &mut prk)
        .map_err(op("extract"))?;
    eq("prk", &prk, &seal.hex_field("prk")?)?;
    let expand = |label: &[u8], len: usize| -> Result<Vec<u8>, String> {
        let mut out = vec![0; len];
        kdf.expand(&prk, &[&info(label, fixed, &context)?], &mut out)
            .map_err(op("expand"))?;
        Ok(out)
    };
    let payload_key = expand(LABEL_PAYLOAD_KEY, aead_info.key_len)?;
    eq("payload_key", &payload_key, &seal.hex_field("payload_key")?)?;
    let nonce_prefix = expand(LABEL_NONCE_PREFIX, aead_info.nonce_len - 5)?;
    eq(
        "nonce_prefix",
        &nonce_prefix,
        &seal.hex_field("nonce_prefix")?,
    )?;
    let mac_key = expand(LABEL_HEADER_MAC_KEY, mac_info.key_len)?;
    eq("mac_key", &mac_key, &seal.hex_field("mac_key")?)?;

    // header_mac over every header byte before it.
    let split = header_bytes.len() - mac_info.tag_len;
    let mut tag = vec![0; mac_info.tag_len];
    b.mac(profile.mac)
        .map_err(op("mac"))?
        .compute(&mac_key, &[&header_bytes[..split]], &mut tag)
        .map_err(op("mac"))?;
    eq("header_mac", &tag, &header_bytes[split..])?;
    // header_mac as a decoy DEK would give it: the same derivation from another DEK.
    let tag_under = |other_dek: &[u8]| -> Result<Vec<u8>, String> {
        let mut prk = vec![0; prk_len];
        kdf.extract(&payload_nonce, &[other_dek], &mut prk)
            .map_err(op("extract"))?;
        let mut mac_key = vec![0; mac_info.key_len];
        kdf.expand(
            &prk,
            &[&info(LABEL_HEADER_MAC_KEY, fixed, &context)?],
            &mut mac_key,
        )
        .map_err(op("expand"))?;
        let mut tag = vec![0; mac_info.tag_len];
        b.mac(profile.mac)
            .map_err(op("mac"))?
            .compute(&mac_key, &[&header_bytes[..split]], &mut tag)
            .map_err(op("mac"))?;
        Ok(tag)
    };

    // The DEK wrap: HPKE base mode, info = u8(13) ‖ "PQE1 dek wrap" ‖ fixed header,
    // aad = kem_id ‖ kdf_id ‖ aead_id ‖ key_id.
    let mut wrap_info = vec![u8::try_from(LABEL_DEK_WRAP.len()).map_err(|e| e.to_string())?];
    wrap_info.extend_from_slice(LABEL_DEK_WRAP);
    wrap_info.extend_from_slice(fixed);
    // The recorded encapsulations are in the order of the HPKE stanzas.
    let stanzas: Vec<_> = header.stanzas().iter().filter_map(|s| s.hpke).collect();
    let encapsulations = seal.array_field("encapsulations")?;
    if stanzas.len() != encapsulations.len() {
        return Err("one encapsulation is recorded per HPKE stanza".into());
    }
    for (stanza, e) in stanzas.iter().zip(encapsulations) {
        eq("stanza key_id", &stanza.key_id, &e.hex_field("key_id")?)?;
        let mut aad = Vec::new();
        for id in [
            stanza.kem.to_u16(),
            stanza.kdf.to_u16(),
            stanza.aead.to_u16(),
        ] {
            aad.extend_from_slice(&id.to_be_bytes());
        }
        aad.extend_from_slice(&stanza.key_id);
        eq("stanza metadata", stanza.metadata, &aad)?;
        let kem_hpke = stanza
            .kem
            .expect_info()
            .hpke_id
            .ok_or("KEM has no HPKE codepoint")?;
        let ks = run_key_schedule(
            backend,
            kem_hpke,
            stanza.kdf,
            stanza.aead,
            &e.hex_field("shared_secret")?,
            &wrap_info,
        )
        .map_err(op("hpke key schedule"))?;
        let unwrapped = ks.into_receiver().open(&aad, stanza.wrapped_dek);
        let decoy = match e.get("decoy_dek") {
            Some(_) => Some(e.hex_field("decoy_dek")?),
            None => None,
        };
        match (e.bool_field("stanza_tampered")?, decoy, unwrapped) {
            (false, None, Ok(unwrapped)) => eq("unwrapped dek", &unwrapped, &dek)?,
            // A decoy stanza unwraps to its own DEK, and header_mac must then fail.
            (false, Some(decoy), Ok(unwrapped)) => {
                eq("unwrapped decoy dek", &unwrapped, &decoy)?;
                if decoy == dek || tag_under(&decoy)? == header_bytes[split..] {
                    return Err("header_mac verifies under the decoy dek".into());
                }
            }
            (false, _, Err(e)) => return Err(format!("dek unwrap failed: {e}")),
            (true, _, Ok(_)) => return Err("a tampered stanza unwrapped".into()),
            (true, _, Err(_)) => {}
        }
    }

    // STREAM: chunk i under nonce_prefix ‖ u32_be(i) ‖ last, AAD = fixed header.
    let key = b
        .aead(profile.aead)
        .map_err(op("aead"))?
        .new_key(&payload_key)
        .map_err(op("aead key"))?;
    let tag_len = aead_info.tag_len;
    let full = (1usize << fixed[6]) + tag_len;
    let chunks = if payload.len() <= full {
        1
    } else {
        payload.len().div_ceil(full)
    };
    let mut plaintext = Vec::new();
    for (i, chunk) in payload.chunks(full).enumerate() {
        let last = i + 1 == chunks;
        let mut nonce = nonce_prefix.clone();
        nonce.extend_from_slice(&u32::try_from(i).map_err(|e| e.to_string())?.to_be_bytes());
        nonce.push(u8::from(last));
        let (body, tag) = chunk.split_at(chunk.len() - tag_len);
        let mut body = body.to_vec();
        key.open_in_place(&nonce, fixed, &mut body, tag)
            .map_err(|e: Error| format!("chunk {i}: {e}"))?;
        plaintext.extend_from_slice(&body);
    }
    eq("plaintext", &plaintext, &v.hex_field("plaintext")?)
}
