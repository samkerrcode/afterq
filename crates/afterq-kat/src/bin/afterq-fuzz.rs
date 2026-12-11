//! `afterq-fuzz`: runs the std-only mutation fuzzer on the `PQE1` header parser and `open`.
//!
//! Usage: `cargo xtask fuzz [--seconds N] [--seed S]`, or
//! `cargo run --release -p afterq-kat --bin afterq-fuzz -- [--seconds N] [--seed S]`.
//! Exits with status 1 and writes the input to `target/fuzz-findings/` if a target panics
//! or `open` accepts a changed object.

use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use afterq_kat::fuzz::{Config, Corpus, run};

fn main() -> ExitCode {
    let mut seconds = 60u64;
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_secs());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = args.next().and_then(|v| v.parse::<u64>().ok());
        match (arg.as_str(), value) {
            ("--seconds", Some(v)) => seconds = v,
            ("--seed", Some(v)) => seed = v,
            _ => {
                eprintln!("usage: afterq-fuzz [--seconds N] [--seed S]");
                return ExitCode::FAILURE;
            }
        }
    }
    let corpus = match Corpus::load(&afterq_kat::vectors_dir()) {
        Ok(corpus) => corpus,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "AfterQ fuzzer: {} seeds, {} keys, seed {seed}, {seconds} s (mutation-based, not \
         coverage-guided)",
        corpus.seeds.len(),
        corpus.keys.len()
    );
    let config = Config {
        seed,
        iterations: None,
        duration: Some(Duration::from_secs(seconds)),
        max_len: 1 << 17,
    };
    match run(&corpus, &config) {
        Ok(stats) => {
            println!(
                "{} inputs, {} accepted by the header parser; open results:",
                stats.iterations, stats.parsed
            );
            for (outcome, count) in &stats.outcomes {
                println!("  {count:>9}  {outcome}");
            }
            println!("PASS: no panic, no forgery");
            ExitCode::SUCCESS
        }
        Err(finding) => {
            let report = finding.report(&corpus);
            eprint!("FAIL: {report}");
            let dir = afterq_kat::vectors_dir().join("../../target/fuzz-findings");
            let path = dir.join(format!("finding-{seed}.txt"));
            if std::fs::create_dir_all(&dir)
                .and_then(|()| std::fs::write(&path, &report))
                .is_ok()
            {
                eprintln!("written to {}", path.display());
            }
            ExitCode::FAILURE
        }
    }
}
