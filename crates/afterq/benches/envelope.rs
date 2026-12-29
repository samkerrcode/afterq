//! Envelope benchmarks (ROADMAP Phase 2): one-shot `seal` and `open` of a 256-byte message
//! at 1 and 4 recipients (the U11 small-message table), header parsing, and bulk streaming
//! throughput through `Sealer` and `Opener`.
//!
//! `cargo bench -p afterq --bench envelope`; `cargo xtask bench` writes the output into
//! `docs/benchmarks.md`. Std only, `harness = false`, like `primitives.rs`.

use std::hint::black_box;
use std::time::{Duration, Instant};

use afterq::format::Header;
use afterq::{OpenPolicy, Opener, PublicKey, SealPolicy, Sealer, SecretKey, Suite};

const BATCHES: usize = 15;
const MIN_BATCH: Duration = Duration::from_millis(4);
const SMALL: usize = 256;
const BULK: usize = 64 << 20;
const BULK_RUNS: usize = 5;

fn measure(mut f: impl FnMut()) -> Duration {
    let mut per_batch = 1u32;
    loop {
        let start = Instant::now();
        for _ in 0..per_batch {
            f();
        }
        if start.elapsed() >= MIN_BATCH || per_batch >= 1 << 20 {
            break;
        }
        per_batch *= 2;
    }
    let mut samples: Vec<Duration> = (0..BATCHES)
        .map(|_| {
            let start = Instant::now();
            for _ in 0..per_batch {
                f();
            }
            start.elapsed() / per_batch
        })
        .collect();
    samples.sort();
    samples[BATCHES / 2]
}

fn us(d: Duration) -> String {
    format!("{:.1}", d.as_secs_f64() * 1e6)
}

/// Recipient keys for a suite: its own KEM, four times.
fn keys(suite: Suite) -> Vec<SecretKey> {
    (0..4)
        .map(|_| SecretKey::generate_for(suite).unwrap())
        .collect()
}

fn main() {
    let allow = SealPolicy::allow_experimental();
    let policy = OpenPolicy::default();
    println!("### Small messages ({SMALL}-byte plaintext, one-shot)\n");
    println!(
        "Opening tries the stanza addressed to the key, found by key ID; with 4 recipients \
         the key is the last one.\n"
    );
    println!(
        "| Suite | Recipients | Envelope bytes | Overhead bytes | Seal (µs) | Open (µs) | Header parse (µs) |"
    );
    println!("|---|--:|--:|--:|--:|--:|--:|");
    let pt = vec![7u8; SMALL];
    for &suite in Suite::ALL {
        let keys = keys(suite);
        for n in [1usize, 4] {
            let recipients: Vec<&PublicKey> = keys[..n].iter().map(SecretKey::public_key).collect();
            let opener = &keys[n - 1];
            let env = afterq::seal(suite, &recipients, b"bench", &allow, &pt).unwrap();
            let seal = measure(|| {
                black_box(
                    afterq::seal(suite, &recipients, b"bench", &allow, black_box(&pt)).unwrap(),
                );
            });
            let open = measure(|| {
                black_box(afterq::open(opener, b"bench", &policy, black_box(&env)).unwrap());
            });
            let parse = measure(|| {
                black_box(Header::parse(black_box(&env)).unwrap());
            });
            println!(
                "| {suite} | {n} | {} | {} | {} | {} | {} |",
                env.len(),
                env.len() - SMALL,
                us(seal),
                us(open),
                us(parse)
            );
        }
    }

    println!(
        "\n### Bulk ({} MiB, streaming, 64 KiB chunks)\n",
        BULK >> 20
    );
    println!(
        "Fed in 64 KiB pieces, as `io::copy` from a file does; the output buffer is drained \
         after each piece, as a writer would, so the figures are the streaming code's and \
         not the cost of filling a fresh 64 MiB buffer. Median of {BULK_RUNS} runs.\n"
    );
    println!("| Suite | Seal (MiB/s) | Open (MiB/s) |");
    println!("|---|--:|--:|");
    let data = vec![0x5Au8; BULK];
    for &suite in Suite::ALL {
        let key = SecretKey::generate_for(suite).unwrap();
        // The object to open, sealed untimed.
        let mut env = Vec::with_capacity(BULK + (1 << 20));
        let mut sealer = Sealer::new(suite, &[key.public_key()], b"bulk", &allow).unwrap();
        for piece in data.chunks(1 << 16) {
            sealer.update(piece, &mut env).unwrap();
        }
        sealer.finish(&mut env).unwrap();
        let mut out = Vec::with_capacity(1 << 20);
        let mut seal = Vec::new();
        let mut open = Vec::new();
        for _ in 0..BULK_RUNS {
            let start = Instant::now();
            let mut sealer = Sealer::new(suite, &[key.public_key()], b"bulk", &allow).unwrap();
            let mut total = 0;
            for piece in data.chunks(1 << 16) {
                sealer.update(piece, &mut out).unwrap();
                total += out.len();
                black_box(&out);
                out.clear();
            }
            sealer.finish(&mut out).unwrap();
            total += out.len();
            out.clear();
            seal.push(start.elapsed());
            assert_eq!(total, env.len());

            let start = Instant::now();
            let mut opener = Opener::new(&key, b"bulk", &policy).unwrap();
            let mut total = 0;
            for piece in env.chunks(1 << 16) {
                opener.update(piece, &mut out).unwrap();
                total += out.len();
                black_box(&out);
                out.clear();
            }
            opener.finish(&mut out).unwrap();
            total += out.len();
            out.clear();
            open.push(start.elapsed());
            assert_eq!(total, BULK);
        }
        let rate = |mut times: Vec<Duration>| {
            times.sort();
            format!(
                "{:.0}",
                (BULK >> 20) as f64 / times[times.len() / 2].as_secs_f64()
            )
        };
        println!("| {suite} | {} | {} |", rate(seal), rate(open));
    }
}
