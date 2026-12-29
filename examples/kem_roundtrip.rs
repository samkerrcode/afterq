//! Phase 0 demo: a KEM round trip for every post-quantum KEM in the registry, through the
//! `rustcrypto` backend.
//!
//! This demo is about layer 0, which `afterq` does not export: it uses the internal crates
//! `afterq-core` and `afterq-backend-rustcrypto`, which promise no stability. An application
//! seals and opens instead (`hello_seal.rs`).
//!
//! The KEMs are chosen by their 16-bit wire identifiers, the way a header parser will choose
//! them in Phase 1, and include a GREASE identifier that must be refused. For each KEM the
//! demo generates a key pair, sends the encapsulation key as bytes, encapsulates,
//! decapsulates, re-imports the private key from its seed, and shows implicit rejection of
//! a tampered ciphertext. It exits with status 1 if any check fails.
//!
//! ```text
//! cargo run --release --example kem_roundtrip
//! ```
//!
//! > Experimental, unaudited. Don't use AfterQ to protect real data.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use afterq_core::dynamic::DynKem;
use afterq_core::{Backend, Error, KemId, KeyEncoding};

/// Wire identifiers to try: ML-KEM-768, ML-KEM-1024, X-Wing, and a GREASE value.
const WIRE_IDS: [u16; 4] = [0xFE41, 0xFE42, 0xFE7A, 0x1A1A];

/// Timing samples per operation.
const SAMPLES: usize = 51;

fn main() -> ExitCode {
    println!("AfterQ Phase 0 demo: KEM round trip (experimental, unaudited)\n");
    let backend = afterq_backend_rustcrypto::backend();
    println!("{}", backend.info());
    if cfg!(debug_assertions) {
        println!("note: debug build; run with --release for representative timings\n");
    }

    let mut failures = 0;
    for raw in WIRE_IDS {
        let id = KemId::from_u16(raw);
        let outcome = match backend.kem(id) {
            Ok(kem) => round_trip(kem),
            Err(Error::UnknownAlgorithm) if id.is_grease() => {
                println!("{id}\n  refused as expected: {}\n", Error::UnknownAlgorithm);
                Ok(())
            }
            Err(e) => Err(format!("{id}: {e}")),
        };
        if let Err(message) = outcome {
            println!("  FAIL: {message}\n");
            failures += 1;
        }
    }

    if failures == 0 {
        println!("All checks passed.");
        ExitCode::SUCCESS
    } else {
        println!("{failures} KEM(s) failed.");
        ExitCode::FAILURE
    }
}

fn round_trip(kem: &dyn DynKem) -> Result<(), String> {
    let info = kem.info();
    let hpke = info
        .hpke_id
        .map_or("none".to_owned(), |h| format!("0x{h:04X}"));
    println!(
        "{} (wire 0x{:04X}, HPKE {hpke}): {}, {}",
        info.name,
        info.id.to_u16(),
        info.class.name(),
        info.status
    );
    println!(
        "  sizes         encapsulation key {} B, ciphertext {} B, shared secret {} B, seed {} B",
        info.encapsulation_key_len,
        info.ciphertext_len,
        info.shared_secret_len,
        info.seed_len.unwrap_or(0)
    );

    // Recipient: generate a key pair and publish the encapsulation key as bytes.
    let keygen = median(|| kem.generate().map(drop));
    let recipient = kem.generate().map_err(|e| format!("generate: {e}"))?;
    let published = recipient
        .encapsulation_key()
        .and_then(|ek| ek.to_bytes())
        .map_err(|e| format!("encapsulation key: {e}"))?;

    // Sender: parse (and validate) the bytes, then encapsulate.
    let sender_view = kem
        .parse_encapsulation_key(&published)
        .map_err(|e| format!("parse: {e}"))?;
    let encapsulate = median(|| sender_view.encapsulate().map(drop));
    let (ciphertext, sender_secret) = sender_view
        .encapsulate()
        .map_err(|e| format!("encapsulate: {e}"))?;

    // Recipient: decapsulate.
    let decapsulate = median(|| recipient.decapsulate(&ciphertext).map(drop));
    let recipient_secret = recipient
        .decapsulate(&ciphertext)
        .map_err(|e| format!("decapsulate: {e}"))?;
    println!("  keygen        {}", micros(keygen?));
    println!("  encapsulate   {}", micros(encapsulate?));
    println!("  decapsulate   {}", micros(decapsulate?));

    // `==` on SharedSecret is a constant-time comparison.
    if sender_secret != recipient_secret {
        return Err("sender and recipient derived different secrets".into());
    }
    println!("  round trip    ok: both sides hold the same secret, {recipient_secret:?}");

    // The private key travels as its seed; re-importing it gives the same key.
    let seed = recipient
        .export(KeyEncoding::Seed)
        .map_err(|e| format!("seed export: {e}"))?;
    let restored = kem
        .import_decapsulation_key(KeyEncoding::Seed, seed.expose_secret())
        .map_err(|e| format!("seed import: {e}"))?;
    if restored
        .decapsulate(&ciphertext)
        .map_err(|e| format!("decapsulate: {e}"))?
        != sender_secret
    {
        return Err("key restored from its seed decapsulates differently".into());
    }
    println!(
        "  seed export   ok: {}-byte seed restores the key, {seed:?}",
        seed.len()
    );

    // A tampered ciphertext is not an error: decapsulation returns an unrelated secret, so an
    // attacker learns nothing from error behaviour (implicit rejection).
    let mut tampered = ciphertext;
    tampered[0] ^= 0x01;
    let rejected = recipient
        .decapsulate(&tampered)
        .map_err(|e| format!("tampered: {e}"))?;
    if rejected == sender_secret {
        return Err("tampered ciphertext produced the original secret".into());
    }
    println!("  tampered ct   ok: no error, and a different secret (implicit rejection)\n");
    Ok(())
}

/// Median wall-clock time of `SAMPLES` runs of `f`.
fn median(mut f: impl FnMut() -> afterq_core::Result<()>) -> Result<Duration, String> {
    let mut times = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        f().map_err(|e| e.to_string())?;
        times.push(start.elapsed());
    }
    times.sort();
    Ok(times[SAMPLES / 2])
}

fn micros(d: Duration) -> String {
    format!("{:>8.1} µs (median of {SAMPLES})", d.as_secs_f64() * 1e6)
}
