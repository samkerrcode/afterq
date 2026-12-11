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
//!   `aead_id=<n>`: `afterq::hpke` derives `key`, `base_nonce` and `exporter_secret` from
//!   the vector's `shared_secret` and `info`, then seals and opens every encryption in
//!   sequence and checks every export. This needs no KEM, so RFC 9180's classical-KEM
//!   vectors test the key schedule without a classical KEM in AfterQ (ROADMAP Phase 1,
//!   task 9).
//!
//! `DeriveKeyPair` from `ikmR` is not checked: AfterQ imports keys from seeds and never
//! derives them from input keying material.

use afterq::hpke;
use afterq_core::Backend;
use afterq_core::hazmat::DerandBackend;
use afterq_core::{AeadId, KdfId, KeyEncoding};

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
        match kem {
            Some(id) => match self::kem(b, id)? {
                Some(k) => {
                    let derand = kem_derand(b, id)?;
                    tally.check(format!("{label} KEM"), kem_checks(k, derand, kem_id, v));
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
    kem: &dyn afterq_core::dynamic::DynKem,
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
    let ks = hpke::key_schedule(
        backend,
        kem_id,
        kdf,
        aead,
        &v.hex_field("shared_secret")?,
        &v.hex_field("info")?,
    )
    .map_err(op("key schedule"))?;
    eq("key", ks.key().expose_secret(), &v.hex_field("key")?)?;
    eq("base_nonce", ks.base_nonce(), &v.hex_field("base_nonce")?)?;
    eq(
        "exporter_secret",
        ks.exporter_secret().expose_secret(),
        &v.hex_field("exporter_secret")?,
    )?;
    let receiver_ks = hpke::key_schedule(
        backend,
        kem_id,
        kdf,
        aead,
        &v.hex_field("shared_secret")?,
        &v.hex_field("info")?,
    )
    .map_err(op("key schedule"))?;
    let mut sender = ks.into_sender();
    let mut receiver = receiver_ks.into_receiver();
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
