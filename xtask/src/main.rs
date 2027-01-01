//! Repository tasks: `cargo xtask <task>`. Standard library only.
//!
//! | Task | What it does |
//! |---|---|
//! | `kat [--verbose]` | Known-answer and negative tests with a report, then `afterq`'s own tests that open the HPKE vectors with its compiled receiver |
//! | `vectors [--check]` | Regenerates the `PQE1` golden vectors and the SPEC.md hexdump; `--check` fails if they are out of date |
//! | `artifacts [--tags]` | Checks every released golden vector entry against `compat/released-artifacts.txt`, independently of the generator; `--tags` also checks that file against the release tags (`artifacts.rs`) |
//! | `api` | Compares the public API with the last release (`cargo-semver-checks`, pinned) and fails on every finding not listed in `compat/api-findings.json` (`api.rs`) |
//! | `fuzz [--seconds N] [--seed S]` | Runs the mutation fuzzer on the header parser, `open`, the streaming `Opener`, key records and armor (default 60 s) |
//! | `examples` | Runs every demo (release build): the example programs, then the shell demos in `demos/` where `bash` is available |
//! | `bench` | Runs the primitive and envelope benchmarks and writes `docs/benchmarks.md` |
//! | `features` | Checks the backend-selection rule (no backend, or two, must not build) |
//! | `targets` | Builds for `thumbv7em-none-eabihf` (`no_std`) and `wasm32-unknown-unknown` |
//! | `python` | Builds the Python package (`crates/afterq-py`) and checks the installed wheel: tests, type hints and the notebook, after the package's metadata, lints and dependency policy (`python.rs`) |
//! | `ci [--strict]` | Everything CI runs, in order. Targets, toolchains and tools that are not installed are skipped with a notice, or fail with `--strict` |
//! | `release prepare X.Y.Z [--dry-run] [--date YYYY-MM-DD]` | Writes the release metadata of a release PR: versions, `=` pins, `Cargo.lock`, the CHANGELOG section and links, the README's demo download (`release.rs`) |
//! | `release check X.Y.Z` | Release preflight: versions, pins, lockfile, CHANGELOG, README, then a locked publish dry run and the packaged README and license files |

mod api;
mod artifacts;
mod history;
mod json;
mod python;
mod release;
mod sha256;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const MSRV: &str = "1.88.0";
const NO_STD_TARGET: &str = "thumbv7em-none-eabihf";
const WASM_TARGET: &str = "wasm32-unknown-unknown";
/// The 32-bit target whose tests run, not only build. Also the `test-32bit` job in ci.yml.
const TEST_32BIT_TARGET: &str = "i686-unknown-linux-gnu";
/// `getrandom` needs an entropy source on targets without an operating system. Building a
/// library does not link, so selecting the custom backend is enough to prove it compiles.
const CUSTOM_RNG_FLAGS: &str = "--cfg getrandom_backend=\"custom\"";
const DEMOS: &[&str] = &[
    "kem_roundtrip",
    "hello_seal",
    "archive_stream",
    "queue_message",
];
/// The shell demos (`demos/*.sh`), run with the release `afterq` binary.
const SHELL_DEMOS: &[&str] = &["multi-recipient", "tamper", "archive"];
/// How long `ci` fuzzes. The CI workflow runs a longer job of its own.
const CI_FUZZ_SECONDS: &str = "20";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().any(|a| a == name);
    let value = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .map(String::as_str)
    };
    let result = match args.first().map(String::as_str) {
        Some("kat") => kat(flag("--verbose")),
        Some("vectors") => vectors(flag("--check")),
        Some("artifacts") => artifacts::main(&args[1..]),
        Some("api") => api::check(),
        Some("fuzz") => fuzz(value("--seconds").unwrap_or("60"), value("--seed")),
        Some("examples") => examples(),
        Some("bench") => bench(),
        Some("features") => features(),
        Some("targets") => targets(true).map(drop),
        Some("python") => python::check(),
        Some("ci") => ci(flag("--strict")),
        Some("release") => release::main(&args[1..]),
        _ => {
            eprintln!(
                "usage: cargo xtask <kat [--verbose] | vectors [--check] | artifacts [--tags] | api \
                 | fuzz [--seconds N] [--seed S] | examples | bench | features | targets | python \
                 | ci [--strict] \
                 | release <prepare X.Y.Z [--dry-run] [--date YYYY-MM-DD] | check X.Y.Z>>"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            ExitCode::FAILURE
        }
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask is in the workspace")
        .to_owned()
}

fn cargo() -> Command {
    let mut command = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    command.current_dir(root());
    command
}

fn run(description: &str, command: &mut Command) -> Result<(), String> {
    println!("\n==> {description}");
    let status = command
        .status()
        .map_err(|e| format!("{description}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{description}: failed ({status})"))
    }
}

fn kat(verbose: bool) -> Result<(), String> {
    let mut command = cargo();
    command.args(["run", "--quiet", "--package", "afterq-kat", "--"]);
    if verbose {
        command.arg("--verbose");
    }
    run("known-answer tests", &mut command)?;
    hpke_receiver_tests(verbose)
}

/// The unit tests of `crates/afterq/src/hpke/vectors.rs`. The harness has its own build of the
/// HPKE source and cannot reach the one that `afterq` compiles, which is crate-private.
const HPKE_RECEIVER_TESTS: [&str; 2] = [
    "hpke::vectors::every_served_vector_opens",
    "hpke::vectors::wrong_values_are_detected",
];

/// Runs [`HPKE_RECEIVER_TESTS`]. `cargo test` passes when a name matches no test, so each one
/// must be reported as passed. The tests skip themselves outside the repository, so that the
/// published package can be tested; `AFTERQ_REQUIRE_VECTORS` makes that a failure here.
fn hpke_receiver_tests(verbose: bool) -> Result<(), String> {
    let description = "HPKE vectors through afterq's compiled receiver";
    println!("\n==> {description}");
    let mut command = cargo();
    command
        .args(["test", "--quiet", "--package", "afterq", "--lib", "--"])
        .args(["--exact", "--format=pretty", "--color=never"])
        .args(HPKE_RECEIVER_TESTS)
        .env("AFTERQ_REQUIRE_VECTORS", "1");
    if verbose {
        command.arg("--show-output");
    }
    let output = command
        .output()
        .map_err(|e| format!("{description}: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    print!("{stdout}");
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        return Err(format!("{description}: failed ({})", output.status));
    }
    for test in HPKE_RECEIVER_TESTS {
        let passed = format!("test {test} ... ok");
        if !stdout.lines().any(|line| line == passed) {
            return Err(format!("{description}: no passing result for {test}"));
        }
    }
    println!("PASS: {description}");
    Ok(())
}

/// Golden vectors are generated by a test in `crates/afterq/src/golden.rs`, because sealing
/// deterministically needs crate-internal code that the public API must not expose.
fn vectors(check: bool) -> Result<(), String> {
    if check {
        return run(
            "golden vectors are current",
            cargo().args([
                "test",
                "--quiet",
                "--package",
                "afterq",
                "--lib",
                "golden::golden_files_are_current",
                "--",
                "--exact",
            ]),
        );
    }
    run(
        "write golden vectors (tests/vectors/pqe1/, docs/SPEC.md)",
        cargo()
            .args([
                "test",
                "--quiet",
                "--package",
                "afterq",
                "--lib",
                "golden::write_golden_files",
                "--",
                "--exact",
                "--ignored",
            ])
            .env("AFTERQ_GOLDEN", "write"),
    )?;
    // The manifest pins every vector file by SHA-256.
    let manifest = Command::new("python3")
        .current_dir(root())
        .args([
            "-I",
            "tests/vectors/tools/make_manifest.py",
            "tests/vectors",
        ])
        .status();
    match manifest {
        Ok(status) if status.success() => {
            println!("\nRegenerated; review the diff of tests/vectors/ and docs/SPEC.md.");
            Ok(())
        }
        _ => Err("could not regenerate the manifest; run \
             `python3 -I tests/vectors/tools/make_manifest.py tests/vectors`"
            .into()),
    }
}

fn fuzz(seconds: &str, seed: Option<&str>) -> Result<(), String> {
    let mut command = cargo();
    command.args([
        "run",
        "--quiet",
        "--release",
        "--package",
        "afterq-kat",
        "--bin",
        "afterq-fuzz",
        "--",
        "--seconds",
        seconds,
    ]);
    if let Some(seed) = seed {
        command.args(["--seed", seed]);
    }
    run(
        "fuzz the parsers, open and the streaming opener",
        &mut command,
    )
}

fn examples() -> Result<(), String> {
    for demo in DEMOS {
        run(
            &format!("demo {demo}"),
            cargo().args([
                "run",
                "--quiet",
                "--release",
                "--package",
                "afterq-examples",
                "--example",
                demo,
            ]),
        )?;
    }
    let has_bash = !cfg!(windows)
        && Command::new("bash")
            .args(["-c", "true"])
            .status()
            .is_ok_and(|s| s.success());
    if !has_bash {
        println!(
            "
==> shell demos skipped: no bash"
        );
        return Ok(());
    }
    run(
        "build the afterq CLI",
        cargo().args(["build", "--quiet", "--release", "--package", "afterq-cli"]),
    )?;
    let binary = root().join("target/release/afterq");
    for demo in SHELL_DEMOS {
        run(
            &format!("demo demos/{demo}.sh"),
            Command::new("bash")
                .current_dir(root())
                .arg(format!("demos/{demo}.sh"))
                .env("AFTERQ", &binary),
        )?;
    }
    Ok(())
}

fn capture(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// The output of a git command in the repository, or `None` if it fails or git is missing.
fn git_bytes(args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("git")
        .current_dir(root())
        .args(args)
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

fn git(args: &[&str]) -> Option<String> {
    git_bytes(args).map(|out| String::from_utf8_lossy(&out).trim().to_owned())
}

fn bench_output(name: &str) -> Result<String, String> {
    println!("==> benchmark {name} (release build)");
    let output = cargo()
        .args(["bench", "--quiet", "--package", "afterq", "--bench", name])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("benchmark {name} failed"));
    }
    let table = String::from_utf8_lossy(&output.stdout).into_owned();
    print!("{table}");
    Ok(table)
}

fn bench() -> Result<(), String> {
    let primitives = bench_output("primitives")?;
    let envelope = bench_output("envelope")?;
    let cpu = capture("sysctl", &["-n", "machdep.cpu.brand_string"])
        .or_else(|| {
            let info = std::fs::read_to_string("/proc/cpuinfo").ok()?;
            let line = info.lines().find(|l| l.starts_with("model name"))?;
            Some(line.split_once(':')?.1.trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".into());
    let rustc = capture("rustc", &["-V"]).unwrap_or_else(|| "unknown".into());
    let os = capture("uname", &["-srm"]).unwrap_or_else(|| std::env::consts::OS.into());
    let date = capture("date", &["-u", "+%Y-%m-%d"]).unwrap_or_else(|| "unknown".into());
    let doc = format!(
        "# Benchmarks\n\n\
         Generated by `cargo xtask bench` from `crates/afterq/benches/primitives.rs` and \
         `crates/afterq/benches/envelope.rs`. Numbers are for comparing algorithms, suites and \
         backends on one machine; they are not a performance claim. Each figure is the median \
         time per operation over batches that each run for at least a few milliseconds, through \
         the run-time (`dyn`) interface. The AEAD `open` figures include copying the ciphertext \
         back into the buffer before each call.\n\n\
         - Date: {date}\n- CPU: {cpu}\n- OS: {os}\n- Compiler: {rustc}, release profile\n\n\
         ## Primitives\n\n{primitives}\n## Envelopes\n\n{envelope}"
    );
    let path = root().join("docs/benchmarks.md");
    std::fs::write(&path, doc).map_err(|e| format!("{}: {e}", path.display()))?;
    println!("\nwrote {}", path.display());
    Ok(())
}

/// Whether `rustup` has `target` installed for the active toolchain.
fn has_target(target: &str) -> bool {
    capture("rustup", &["target", "list", "--installed"])
        .is_some_and(|list| list.lines().any(|l| l.trim() == target))
}

fn has_toolchain(version: &str) -> bool {
    capture("rustup", &["toolchain", "list"])
        .is_some_and(|list| list.lines().any(|l| l.starts_with(version)))
}

fn has_cargo_subcommand(name: &str) -> bool {
    Command::new("cargo")
        .args([name, "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// A build that must fail, with `expected` in its output: the backend-selection rule.
fn must_fail(description: &str, args: &[&str], expected: &str) -> Result<(), String> {
    println!("\n==> {description} (must fail)");
    let output = cargo().args(args).output().map_err(|e| e.to_string())?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() {
        return Err(format!("{description}: built, but must not"));
    }
    if !stderr.contains(expected) {
        return Err(format!(
            "{description}: failed for another reason:\n{stderr}"
        ));
    }
    println!("failed as required: {expected}");
    Ok(())
}

/// The backend-selection rule (decision D0.2): builds with no backend or with two backends
/// must fail with the intended message.
fn features() -> Result<(), String> {
    must_fail(
        "afterq with no backend",
        &["check", "--package", "afterq", "--no-default-features"],
        "enable exactly one backend feature",
    )?;
    must_fail(
        "afterq with two backends",
        &["check", "--package", "afterq", "--features", "libcrux"],
        "more than one backend feature",
    )
}

/// Runs the workspace's tests as 32-bit code. Only x86-64 Linux can: elsewhere this prints a
/// notice, and CI covers it. Returns the target if it could run here but is not installed.
fn tests_32bit() -> Result<Option<String>, String> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        println!("\n==> 32-bit tests skipped: they need x86-64 Linux (CI runs them)");
        return Ok(None);
    }
    if !has_target(TEST_32BIT_TARGET) {
        return Ok(Some(format!("target {TEST_32BIT_TARGET}")));
    }
    run(
        "tests on a 32-bit target (linking needs a 32-bit C library: gcc-multilib on Debian and Ubuntu)",
        cargo().args([
            "test",
            "--workspace",
            "--locked",
            "--target",
            TEST_32BIT_TARGET,
        ]),
    )?;
    Ok(None)
}

/// Builds for a bare-metal target and for WASM. Returns the targets that are not installed.
fn targets(strict: bool) -> Result<Vec<String>, String> {
    let mut missing = Vec::new();
    if has_target(NO_STD_TARGET) {
        // Separate builds, so that feature unification cannot hide an `alloc` dependency.
        let builds: [(&str, &[&str]); 3] = [
            (
                "no_std: afterq-core without alloc",
                &["--package", "afterq-core", "--no-default-features"],
            ),
            (
                "no_std: afterq-backend-rustcrypto without alloc",
                &[
                    "--package",
                    "afterq-backend-rustcrypto",
                    "--no-default-features",
                ],
            ),
            ("no_std: afterq with alloc", &["--package", "afterq"]),
        ];
        for (description, args) in builds {
            run(
                description,
                cargo()
                    .args(["build", "--locked", "--target", NO_STD_TARGET])
                    .args(args)
                    .env("RUSTFLAGS", CUSTOM_RNG_FLAGS),
            )?;
        }
    } else {
        missing.push(format!("target {NO_STD_TARGET}"));
    }
    if has_target(WASM_TARGET) {
        run(
            "WASM build",
            cargo()
                .args([
                    "build",
                    "--locked",
                    "--target",
                    WASM_TARGET,
                    "--package",
                    "afterq",
                ])
                .env("RUSTFLAGS", CUSTOM_RNG_FLAGS),
        )?;
    } else {
        missing.push(format!("target {WASM_TARGET}"));
    }
    if strict && !missing.is_empty() {
        return Err(format!("not installed: {}", missing.join(", ")));
    }
    Ok(missing)
}

fn ci(strict: bool) -> Result<(), String> {
    run("format", cargo().args(["fmt", "--all", "--check"]))?;
    run(
        "clippy",
        cargo().args([
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ]),
    )?;
    run("tests", cargo().args(["test", "--workspace", "--locked"]))?;
    run(
        "documentation",
        cargo()
            .args(["doc", "--workspace", "--no-deps", "--locked"])
            .env("RUSTDOCFLAGS", "-D warnings"),
    )?;
    vectors(true)?;
    // Without the tags there is nothing to compare with; any other problem fails the check.
    let release_tags = !matches!(history::load(), Err(history::Error::Incomplete(_)));
    artifacts::check(release_tags)?;
    kat(false)?;
    fuzz(CI_FUZZ_SECONDS, None)?;
    examples()?;
    features()?;

    let mut skipped = targets(strict)?;
    skipped.extend(tests_32bit()?);
    if !release_tags {
        skipped.push("checks against the release tags (git fetch --tags)".into());
    }
    if has_toolchain(MSRV) {
        // The same two commands as CI's `msrv` job: `cargo test` doesn't build the benches,
        // and `--all-targets` skips doctests.
        let toolchain = format!("+{MSRV}");
        run(
            &format!("tests on the minimum supported Rust version {MSRV}"),
            // Through the rustup proxy: only it understands `+toolchain`.
            Command::new("cargo").current_dir(root()).args([
                &toolchain,
                "test",
                "--workspace",
                "--locked",
            ]),
        )?;
        run(
            &format!("every target builds on the minimum supported Rust version {MSRV}"),
            Command::new("cargo").current_dir(root()).args([
                &toolchain,
                "check",
                "--workspace",
                "--all-targets",
                "--locked",
            ]),
        )?;
    } else {
        skipped.push(format!("toolchain {MSRV}"));
    }
    if has_cargo_subcommand("deny") {
        run(
            "dependency policy (cargo-deny)",
            cargo().args(["deny", "check"]),
        )?;
    } else {
        skipped.push("cargo-deny".into());
    }
    if python::interpreter().is_some() {
        python::check()?;
    } else {
        skipped.push("Python 3.11 or later, for the Python package".into());
    }
    if !api::installed() {
        skipped.push(format!("cargo-semver-checks {}", api::TOOL_VERSION));
    } else if release_tags {
        api::check()?;
    }

    if skipped.is_empty() {
        println!("\nci: all steps passed");
        Ok(())
    } else if strict {
        Err(format!("not installed (--strict): {}", skipped.join(", ")))
    } else {
        println!(
            "\nci: passed, but these steps were skipped (not installed): {}",
            skipped.join(", ")
        );
        Ok(())
    }
}
