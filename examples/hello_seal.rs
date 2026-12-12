//! Phase 1 demo: seal a message to one recipient and open it, bound to a context.
//!
//! The demo generates an X-Wing key pair, seals a message with the `Default` suite and a
//! context naming the object, opens it, shows that opening with another context fails
//! before any plaintext is released, and prints what the envelope's bytes are spent on.
//! It exits with status 1 if any check fails.
//!
//! ```text
//! cargo run --release --example hello_seal
//! ```
//!
//! > Experimental, unaudited. Don't use AfterQ to protect real data. The `PQE1` format is
//! > provisional until its transcript has been reviewed (ROADMAP gate G1).

use std::process::ExitCode;

use afterq::format::{FIXED_HEADER_LEN, Header};
use afterq::{Error, OpenPolicy, SealPolicy, SecretKey, Suite};

const MESSAGE: &[u8] = b"Meet at the usual place at nine.";
const CONTEXT: &[u8] = b"tenant-7/messages/2026-12-11/42";
const OTHER_CONTEXT: &[u8] = b"tenant-7/messages/2026-12-11/43";

fn main() -> ExitCode {
    println!("AfterQ Phase 1 demo: hello, seal (experimental, unaudited)\n");
    match demo() {
        Ok(()) => {
            println!("\nPASS");
            ExitCode::SUCCESS
        }
        Err(message) => {
            println!("\nFAIL: {message}");
            ExitCode::FAILURE
        }
    }
}

fn demo() -> Result<(), String> {
    let suite = Suite::Default;
    let spec = suite.spec();
    let recipient = SecretKey::generate_for(suite).map_err(|e| format!("key generation: {e}"))?;
    println!("recipient key   {:?}", recipient);
    println!(
        "suite           {suite}: profile {}, recipient KEM {}, DEK wrap {} + {}",
        spec.profile.expect_info().name,
        spec.kem.expect_info().name,
        spec.hpke_kdf.expect_info().name,
        spec.hpke_aead.expect_info().name,
    );
    println!("context         {:?}", String::from_utf8_lossy(CONTEXT));
    println!("message         {:?}\n", String::from_utf8_lossy(MESSAGE));

    // Every suite is Experimental today, so sealing needs the explicit opt-in (D2.1).
    let allow = SealPolicy::allow_experimental();
    check(
        "the default seal policy refuses an Experimental suite (Error::Policy)",
        afterq::seal(
            suite,
            &[recipient.public_key()],
            CONTEXT,
            &SealPolicy::default(),
            MESSAGE,
        ) == Err(Error::Policy),
    )?;

    let envelope = afterq::seal(suite, &[recipient.public_key()], CONTEXT, &allow, MESSAGE)
        .map_err(|e| format!("seal: {e}"))?;
    let policy = OpenPolicy::default();

    let opened =
        afterq::open(&recipient, CONTEXT, &policy, &envelope).map_err(|e| format!("open: {e}"))?;
    check("opens with the same context", opened == MESSAGE)?;

    let wrong = afterq::open(&recipient, OTHER_CONTEXT, &policy, &envelope);
    check(
        "another context fails, with no plaintext (Error::Crypto)",
        wrong == Err(Error::Crypto),
    )?;

    let mut tampered = envelope.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    check(
        "a flipped payload bit fails",
        afterq::open(&recipient, CONTEXT, &policy, &tampered) == Err(Error::Crypto),
    )?;

    let other = SecretKey::generate_for(suite).map_err(|e| format!("key generation: {e}"))?;
    check(
        "another key finds no stanza (Error::NoRecipient)",
        afterq::open(&other, CONTEXT, &policy, &envelope) == Err(Error::NoRecipient),
    )?;

    let detached =
        afterq::seal_detached(suite, &[recipient.public_key()], CONTEXT, &allow, MESSAGE)
            .map_err(|e| format!("seal_detached: {e}"))?;
    let opened = afterq::open_detached(
        &recipient,
        CONTEXT,
        &policy,
        &detached.header,
        &detached.payload,
    )
    .map_err(|e| format!("open_detached: {e}"))?;
    check("the detached form opens too", opened == MESSAGE)?;

    breakdown(&envelope)
}

fn check(what: &str, ok: bool) -> Result<(), String> {
    println!("[{}] {what}", if ok { " ok " } else { "FAIL" });
    if ok { Ok(()) } else { Err(what.to_owned()) }
}

/// Prints where the envelope's bytes go (SPEC.md › Header layout).
fn breakdown(envelope: &[u8]) -> Result<(), String> {
    let (header, payload) = Header::parse(envelope).map_err(|e| format!("parse: {e}"))?;
    let stanza = header.stanzas()[0];
    let hpke = stanza.hpke.ok_or("not an HPKE stanza")?;
    let tag_len = header.profile().aead.expect_info().tag_len;
    let rows = [
        (
            "fixed header (magic, profile, chunk size, flags, nonce)",
            FIXED_HEADER_LEN,
        ),
        ("header_len", 4),
        ("stanza count", 2),
        ("HPKE stanza: type and length", 6),
        ("  algorithm IDs and key_id", 6 + hpke.key_id.len()),
        ("  KEM ciphertext (enc) with its length", 2 + hpke.enc.len()),
        ("  wrapped DEK with its length", 2 + hpke.wrapped_dek.len()),
        ("extension count (no extensions)", 2),
        ("header_mac", header.mac().len()),
        ("payload: the message", payload.len() - tag_len),
        ("payload: one chunk tag", tag_len),
    ];
    println!("\nwhere the {} bytes go:", envelope.len());
    let mut total = 0;
    for (what, bytes) in rows {
        println!("  {bytes:>6}  {what}");
        total += bytes;
    }
    println!(
        "  {total:>6}  total: a {}-byte header and a {}-byte payload",
        header.len(),
        payload.len()
    );
    check("the breakdown adds up", total == envelope.len())
}
