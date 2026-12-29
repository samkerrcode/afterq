//! Phase 0 primitive benchmarks, through the same `Backend` interface the library uses. The
//! interface is internal, so this reaches it through the L0 crates, not through `afterq`.
//!
//! A plain `harness = false` benchmark with no dependencies: each operation is run in
//! batches sized to take at least a few milliseconds, and the median time per operation of
//! the batches is reported. Good enough to compare algorithms and backends on one machine;
//! not a substitute for a statistical benchmarking tool.
//!
//! ```text
//! cargo bench -p afterq --bench primitives            # table on stdout
//! cargo xtask bench                                   # also writes docs/benchmarks.md
//! ```

use std::hint::black_box;
use std::time::{Duration, Instant};

use afterq_core::backend::Backend;
use afterq_core::registry::KdfShape;
use afterq_core::{AeadId, HashId, KdfId, KemId, MacId};

const BATCHES: usize = 15;
const MIN_BATCH: Duration = Duration::from_millis(4);

/// Median time per call of `f`.
fn measure(mut f: impl FnMut()) -> Duration {
    // Warm up and find a batch size that takes at least MIN_BATCH.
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

struct Row {
    algorithm: String,
    operation: String,
    time: Duration,
    bytes: Option<usize>,
}

impl Row {
    fn markdown(&self) -> String {
        let micros = self.time.as_secs_f64() * 1e6;
        let throughput = match self.bytes {
            Some(n) => format!(
                "{:.0} MiB/s",
                n as f64 / self.time.as_secs_f64() / (1024.0 * 1024.0)
            ),
            None => String::new(),
        };
        format!(
            "| {} | {} | {micros:.2} | {throughput} |",
            self.algorithm, self.operation
        )
    }
}

fn main() {
    // `cargo bench` passes `--bench`; other arguments are ignored.
    let backend = afterq_backend_rustcrypto::backend();
    let mut rows = Vec::new();

    for &id in [KemId::ML_KEM_768, KemId::ML_KEM_1024, KemId::X_WING].iter() {
        let Ok(kem) = backend.kem(id) else { continue };
        let name = kem.info().name.to_owned();
        let dk = kem.generate().expect("generate");
        let ek = dk.encapsulation_key().expect("ek");
        let ek_bytes = ek.to_bytes().expect("ek bytes");
        let (ct, _) = ek.encapsulate().expect("encapsulate");
        let row = |op: &str, time| Row {
            algorithm: name.clone(),
            operation: op.into(),
            time,
            bytes: None,
        };
        rows.push(row(
            "generate",
            measure(|| drop(black_box(kem.generate().unwrap()))),
        ));
        rows.push(row(
            "parse encapsulation key",
            measure(|| {
                drop(black_box(
                    kem.parse_encapsulation_key(black_box(&ek_bytes)).unwrap(),
                ));
            }),
        ));
        rows.push(row(
            "encapsulate",
            measure(|| drop(black_box(ek.encapsulate().unwrap()))),
        ));
        rows.push(row(
            "decapsulate",
            measure(|| drop(black_box(dk.decapsulate(black_box(&ct)).unwrap()))),
        ));
    }

    for &id in [
        AeadId::AES_256_GCM,
        AeadId::CHACHA20_POLY1305,
        AeadId::XCHACHA20_POLY1305,
    ]
    .iter()
    {
        let Ok(aead) = backend.aead(id) else { continue };
        let info = aead.info();
        let key = aead.new_key(&vec![7; info.key_len]).expect("key");
        let nonce = vec![1; info.nonce_len];
        for size in [1024, 64 * 1024] {
            let mut buffer = vec![0u8; size];
            let mut tag = vec![0; info.tag_len];
            let seal = measure(|| {
                key.seal_in_place(&nonce, b"aad", black_box(&mut buffer), &mut tag)
                    .unwrap();
            });
            rows.push(Row {
                algorithm: info.name.into(),
                operation: format!("seal {} KiB", size / 1024),
                time: seal,
                bytes: Some(size),
            });
            // Open needs a valid ciphertext each time: seal once, then restore the buffer.
            let mut sealed = vec![0u8; size];
            key.seal_in_place(&nonce, b"aad", &mut sealed, &mut tag)
                .unwrap();
            let mut work = sealed.clone();
            let open = measure(|| {
                work.copy_from_slice(&sealed);
                key.open_in_place(&nonce, b"aad", black_box(&mut work), &tag)
                    .unwrap();
            });
            rows.push(Row {
                algorithm: info.name.into(),
                operation: format!("open {} KiB", size / 1024),
                time: open,
                bytes: Some(size),
            });
        }
    }

    for &id in [KdfId::HKDF_SHA256, KdfId::HKDF_SHA384].iter() {
        let Ok(kdf) = backend.kdf(id) else { continue };
        let name = kdf.info().name;
        let mut prk = [0u8; 64];
        let prk_len = match kdf.info().shape {
            KdfShape::TwoStage { prk_len } => prk_len,
            _ => continue,
        };
        let time = measure(|| {
            kdf.extract(b"salt", &[&[3u8; 32]], &mut prk[..prk_len])
                .unwrap();
            let mut okm = [0u8; 32];
            kdf.expand(&prk[..prk_len], &[b"info"], &mut okm).unwrap();
            black_box(okm);
        });
        rows.push(Row {
            algorithm: name.into(),
            operation: "extract + expand 32 B".into(),
            time,
            bytes: None,
        });
    }

    for &id in [MacId::HMAC_SHA256, MacId::HMAC_SHA384].iter() {
        let Ok(mac) = backend.mac(id) else { continue };
        let info = mac.info();
        let key = vec![9; info.key_len];
        let msg = vec![0u8; 1024];
        let mut tag = vec![0; info.tag_len];
        let time = measure(|| mac.compute(&key, &[black_box(&msg)], &mut tag).unwrap());
        rows.push(Row {
            algorithm: info.name.into(),
            operation: "compute 1 KiB".into(),
            time,
            bytes: Some(1024),
        });
    }

    for &id in [HashId::SHA_256, HashId::SHA_384].iter() {
        let Ok(hash) = backend.hash(id) else { continue };
        let info = hash.info();
        let msg = vec![0u8; 64 * 1024];
        let mut out = vec![0; info.output_len];
        let time = measure(|| hash.digest(&[black_box(&msg)], &mut out).unwrap());
        rows.push(Row {
            algorithm: info.name.into(),
            operation: "digest 64 KiB".into(),
            time,
            bytes: Some(msg.len()),
        });
    }

    println!(
        "Backend: `{}`; median of {BATCHES} batches.\n",
        backend.info().name
    );
    println!("| Algorithm | Operation | Time (µs) | Throughput |");
    println!("|---|---|--:|--:|");
    for row in &rows {
        println!("{}", row.markdown());
    }
}
