//! `afterq-kat`: runs the known-answer and negative tests against the selected backend and
//! prints a report. Exits with status 1 if anything fails.
//!
//! Usage: `cargo xtask kat [--verbose]`, or `cargo run -p afterq-kat -- [--verbose]`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let verbose = std::env::args()
        .skip(1)
        .any(|a| a == "--verbose" || a == "-v");
    let backend = afterq_kat::backend_under_test();
    println!("AfterQ known-answer tests");
    println!("{}", backend.info());
    let report = match afterq_kat::run(backend, &afterq_kat::vectors_dir()) {
        Ok(report) => report,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut text = String::new();
    report
        .write(&mut text, verbose)
        .expect("writing to a String cannot fail");
    print!("{text}");
    if report.failed() == 0 {
        println!(
            "\nPASS: {} checks passed, {} vectors skipped (parameters not in the registry).",
            report.passed(),
            report.skipped()
        );
        if !verbose {
            println!("Run with --verbose for skip reasons.");
        }
        ExitCode::SUCCESS
    } else {
        println!("\nFAIL: {} checks failed.", report.failed());
        ExitCode::FAILURE
    }
}
