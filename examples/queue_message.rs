//! Phase 2 demo (U11, message queues): small events sealed to a local directory queue.
//!
//! A producer seals 256-byte events and drops each into a directory as `<message-id>.pqe`.
//! The context binds every envelope to its tenant, queue and message ID, encoded without
//! ambiguity (each field with a 2-byte length prefix), so an envelope moved to another
//! message ID, queue or tenant fails to open. A consumer opens each file, drops a
//! redelivered message by its ID, and the demo ends with a table of envelope sizes and
//! one-shot latency at 1 and 4 recipients.
//!
//! ```text
//! cargo run --release --example queue_message
//! ```
//!
//! It exits with status 1 if any check fails.
//!
//! > Experimental, unaudited. Don't use AfterQ to protect real data. AfterQ gives no
//! > freshness: replay protection (here, dropping duplicate message IDs) is the
//! > application's job.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use afterq::{Error, KeySet, OpenPolicy, PublicKey, SealPolicy, SecretKey, Suite};
use afterq_examples::TempDir;

const TENANT: &[u8] = b"tenant-7";
const QUEUE: &[u8] = b"orders";
const EVENT_LEN: usize = 256;

fn main() -> ExitCode {
    println!("AfterQ Phase 2 demo: queue message (experimental, unaudited)\n");
    // A fresh private directory, removed (with everything in it) when `dir` is dropped.
    let result = TempDir::new("afterq-queue")
        .map_err(|e| e.to_string())
        .and_then(|dir| demo(dir.path()));
    match result {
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

/// The context: every field with a 2-byte big-endian length prefix, so that no two field
/// lists encode to the same bytes ("ab" + "c" differs from "a" + "bc"). The context's own
/// length prefix in the key schedule cannot repair an ambiguous concatenation.
fn context(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        let len = u16::try_from(field.len()).expect("short fields");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn message_context(id: &str) -> Vec<u8> {
    context(&[TENANT, QUEUE, id.as_bytes()])
}

fn event(i: usize) -> Vec<u8> {
    let mut e = format!(
        "{{\"type\":\"order.created\",\"order\":{},\"amount_cents\":{},\"note\":\"",
        1000 + i,
        4200 + i * 17
    )
    .into_bytes();
    e.resize(EVENT_LEN - 2, b'.');
    e.extend_from_slice(b"\"}");
    e
}

fn check(what: &str, ok: bool) -> Result<(), String> {
    println!("  [{}] {what}", if ok { "ok" } else { "FAIL" });
    if ok { Ok(()) } else { Err(what.into()) }
}

fn demo(dir: &Path) -> Result<(), String> {
    let allow = SealPolicy::allow_experimental();
    let policy = OpenPolicy::default();
    let consumer = SecretKey::generate_for(Suite::Default).map_err(|e| e.to_string())?;
    let audit = SecretKey::generate_for(Suite::Default).map_err(|e| e.to_string())?;
    let recipients = [consumer.public_key(), audit.public_key()];

    // Producer: three events, each under its own message ID.
    println!("producer: sealing 3 events of {EVENT_LEN} bytes to 2 recipients");
    let ids = ["msg-0001", "msg-0002", "msg-0003"];
    for (i, id) in ids.iter().enumerate() {
        let env = afterq::seal(
            Suite::Default,
            &recipients,
            &message_context(id),
            &allow,
            &event(i),
        )
        .map_err(|e| e.to_string())?;
        fs::write(dir.join(format!("{id}.pqe")), env).map_err(|e| e.to_string())?;
    }
    // The queue redelivers msg-0002, and someone renames msg-0003 to a fresh ID.
    fs::copy(
        dir.join("msg-0002.pqe"),
        dir.join("msg-0002.redelivered.pqe"),
    )
    .map_err(|e| e.to_string())?;
    fs::rename(dir.join("msg-0003.pqe"), dir.join("msg-0099.pqe")).map_err(|e| e.to_string())?;

    // Consumer: open everything in the directory, in name order.
    println!("consumer: reading the queue directory");
    let keys: KeySet = [consumer].into_iter().collect();
    let mut seen = BTreeSet::new();
    let mut delivered = Vec::new();
    let mut names: Vec<String> = fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect();
    names.sort();
    let mut refused = Vec::new();
    for name in &names {
        let id = name.split('.').next().unwrap_or_default().to_owned();
        let env = fs::read(dir.join(name)).map_err(|e| e.to_string())?;
        match afterq::open(&keys, &message_context(&id), &policy, &env) {
            Ok(plaintext) if seen.insert(id.clone()) => {
                println!("  {name}: delivered {} bytes", plaintext.len());
                delivered.push((id, plaintext));
            }
            Ok(_) => println!("  {name}: duplicate of {id}, dropped"),
            Err(e) => {
                println!("  {name}: refused ({e})");
                refused.push((id, e));
            }
        }
    }
    println!();
    check(
        "msg-0001 and msg-0002 delivered once each, with their events",
        delivered.len() == 2
            && delivered[0] == ("msg-0001".into(), event(0))
            && delivered[1] == ("msg-0002".into(), event(1)),
    )?;
    check(
        "an envelope moved to another message ID fails (Error::Crypto)",
        refused == [("msg-0099".to_owned(), Error::Crypto)],
    )?;
    let other_queue = context(&[TENANT, b"refunds", b"msg-0001"]);
    let env = fs::read(dir.join("msg-0001.pqe")).map_err(|e| e.to_string())?;
    check(
        "the same envelope under another queue fails (Error::Crypto)",
        afterq::open(&keys, &other_queue, &policy, &env) == Err(Error::Crypto),
    )?;
    check(
        "length prefixes keep field boundaries: (\"ab\", \"c\") and (\"a\", \"bc\") differ",
        context(&[b"ab", b"c"]) != context(&[b"a", b"bc"]),
    )?;
    check(
        "the audit key opens the same envelope",
        afterq::open(&audit, &message_context("msg-0001"), &policy, &env) == Ok(event(0)),
    )?;

    table(&allow, &policy)
}

fn median(mut f: impl FnMut() -> Result<(), String>) -> Result<Duration, String> {
    let mut samples = Vec::new();
    for _ in 0..101 {
        let start = Instant::now();
        f()?;
        samples.push(start.elapsed());
    }
    samples.sort();
    Ok(samples[samples.len() / 2])
}

fn table(allow: &SealPolicy, policy: &OpenPolicy) -> Result<(), String> {
    println!(
        "\nOne-shot seal and open of a {EVENT_LEN}-byte event (median of 101, this machine):\n"
    );
    println!("| Suite | Recipients | Envelope bytes | Overhead | Seal | Open |");
    println!("|---|--:|--:|--:|--:|--:|");
    let ctx = message_context("msg-bench");
    let pt = event(0);
    for suite in [Suite::Default, Suite::Embedded] {
        let keys: Vec<SecretKey> = (0..4)
            .map(|_| SecretKey::generate_for(suite))
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
        for n in [1usize, 4] {
            let recipients: Vec<&PublicKey> = keys[..n].iter().map(SecretKey::public_key).collect();
            let env =
                afterq::seal(suite, &recipients, &ctx, allow, &pt).map_err(|e| e.to_string())?;
            let seal = median(|| {
                afterq::seal(suite, &recipients, &ctx, allow, &pt)
                    .map(drop)
                    .map_err(|e| e.to_string())
            })?;
            let open = median(|| {
                afterq::open(&keys[n - 1], &ctx, policy, &env)
                    .map(drop)
                    .map_err(|e| e.to_string())
            })?;
            println!(
                "| {suite} | {n} | {} | {} | {:.0} µs | {:.0} µs |",
                env.len(),
                env.len() - EVENT_LEN,
                seal.as_secs_f64() * 1e6,
                open.as_secs_f64() * 1e6
            );
        }
    }
    let ct = |suite: Suite| suite.spec().kem.expect_info().ciphertext_len;
    println!(
        "\nThe overhead is mostly KEM ciphertexts, one per recipient: {} bytes for Default's \
         X-Wing, {} for Embedded's ML-KEM-768.",
        ct(Suite::Default),
        ct(Suite::Embedded)
    );
    Ok(())
}
