# AGENTS.md

This file provides guidance to AI agents when working with code in this repository.

AfterQ (crate and CLI: `afterq`) is an open-source Rust library (plus CLI and adapters) for post-quantum envelope encryption with key lifecycle management. It is an R&D project that is also meant to be embedded in other projects.

## Where things are written down

This file does **not** repeat plans or design. Read the source document instead, and update *that* document when something changes, never this file:

| Question | Source of truth |
|---|---|
| What to work on next, phase status, task checklists, demos, use cases | [ROADMAP.md](ROADMAP.md) |
| Architecture, layers, suites, lifecycle, crypto agility, open design questions | [docs/DESIGN.md](docs/DESIGN.md) |
| Exact wire format (once it exists, from Phase 1) | `docs/SPEC.md`, authoritative over DESIGN.md for bytes |
| External standards and drafts, versions and codepoints in use | `docs/STANDARDS.md` (from Phase 0) |
| Which decisions are open, their proposed answers, and when each must be made | "Decisions by phase" in [ROADMAP.md](ROADMAP.md) |

## How to work in this repo

- **Find the current task:** the earliest phase in ROADMAP.md that has unticked boxes, ignoring boxes marked **non-blocking** (expert sign-offs tracked as `expert-review` issues). Tick boxes as tasks are finished. Don't start later-phase work unless asked.
- **Decisions come before the code that depends on them.** Check the phase's decisions and gate in ROADMAP.md first. If a decision is unrecorded, record the proposed answer (or ask, for ones marked Review) before writing that code. Don't decide a later phase's question early.
- **Design changes:** edit DESIGN.md (or SPEC.md, once it exists), and the roadmap if the plan changes. If code and docs disagree, raise it; don't silently pick one.
- **Adding or changing an algorithm:** follow the "Algorithm track" checklist in ROADMAP.md.
- **Every phase ends with a runnable demo.** Examples and demos must run from a clean clone with no cloud accounts or secrets. Docker emulators are fine.
- When build or test tooling is added, put the commands in the **Commands** section below. That section is the one place where this file holds facts directly.

## Rules that always hold

These are invariants, not plans. The rationale is in DESIGN.md.

- **Don't invent cryptography.** Use standard constructions (HPKE, X-Wing, COSE, STREAM, HKDF) and cite the source in code comments and in `docs/STANDARDS.md`.
- **Layering:** only L0 backend crates import crypto libraries. L1 (envelope) must never depend on L2 (keyring).
- **Exactly one backend feature per build.** Never fall back to another library. An algorithm the compiled backend lacks gives an "unsupported" error.
- **Algorithms are registry data.** Never hard-code an algorithm choice or size outside the registry and backends. A new algorithm must not require a change to the wire-format parser.
- **The wire format changes only through the spec:** update SPEC.md, regenerate golden vectors with `cargo xtask vectors`, and never edit or delete committed golden vectors for a format version that has shipped.
- **Hostile input:** parsers check every length against a limit before allocating, and reject anything the spec doesn't define. `open` verifies `header_mac` before it releases any plaintext.
- **A rewriter authenticates the complete input header before it publishes a replacement.** Unwrapping the DEK is not enough.
- **Rewrap is not revocation.** It keeps the DEK. Never describe or use rewrap as the response to a compromised key or a broken KEM; that is re-seal.
- **Secrets:** use zeroizing types, redacted `Debug`, constant-time comparisons. Errors are opaque and must not reveal why decryption failed. `afterq-core` is `#![forbid(unsafe_code)]`. A published crate never exposes intermediate secrets for tests, whether through a feature, a `--cfg` or a public item. Tests that need them run in `cfg(test)` or in an unpublished crate (DESIGN.md › Assurance requirements).
- **Test vectors record where they came from** (URL plus commit or date).
- Releases stay `0.x` and are marked "experimental, unaudited" until an external audit.

## Commands

The toolchain is pinned in `rust-toolchain.toml` (1.100.0); the MSRV is 1.88.

```sh
cargo build --workspace                       # default backend: rustcrypto
cargo test --workspace                        # unit, integration, doc and KAT tests
cargo test -p afterq-core registry::tests::grease_values   # one test: -p <crate> <path filter>
cargo test -p afterq-kat --test kat           # one integration-test file
cargo test --workspace --target i686-unknown-linux-gnu     # as 32-bit code: x86-64 Linux with gcc-multilib
cargo fmt --all                               # CI runs `cargo fmt --all --check`
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check                              # advisories, licenses, sources (deny.toml)
```

`cargo xtask` (std-only, in `xtask/`):

| Command | Does |
|---|---|
| `cargo xtask kat [--verbose]` | KAT and negative-test report from `tests/vectors/manifest.json`, then the `afterq` unit tests that open the HPKE-PQ vectors with its compiled receiver (`crates/afterq/src/hpke/vectors.rs`); exit 1 on failure |
| `cargo xtask vectors [--check]` | Regenerates the `PQE1` golden vectors (`tests/vectors/pqe1/`), the hexdump block in `docs/SPEC.md` and the manifest; `--check` fails if they are out of date (`cargo test` checks too) |
| `cargo xtask artifacts [--tags]` | Checks every released entry of the golden vectors against `compat/released-artifacts.txt`, independently of the generator (`cargo test` does too); `--tags`, as in CI, also checks that file against the release tags (`git fetch --tags` first; needs a full clone). Never edit that file: `release prepare` adds to it |
| `cargo xtask api` | Compares the public API with the last release and fails on every finding not listed in `compat/api-findings.json`; prints the record to add. Needs `cargo install cargo-semver-checks --version 0.52.0 --locked` and the release tags. Rules: docs/RELEASING.md › Compatibility checks in CI |
| `cargo xtask fuzz [--seconds N] [--seed S]` | Std-only mutation fuzzer on the header parser and `open` (default 60 s); findings go to `target/fuzz-findings/` |
| `cargo xtask examples` | Runs every example in release mode, then the shell demos in `demos/` with the release CLI (skipped without bash) |
| `cargo xtask bench` | Runs `crates/afterq/benches/primitives.rs` and `envelope.rs`, rewrites `docs/benchmarks.md` |
| `cargo xtask features` | Checks that no backend, or two backends, fails to build |
| `cargo xtask targets` | `no_std` build for `thumbv7em-none-eabihf`, WASM build for `wasm32-unknown-unknown` |
| `cargo xtask python` | Builds the Python package (`crates/afterq-py`) and checks the installed wheel: its metadata, licenses, format, clippy and cargo-deny, then the tests, the notebook and the type hints. Needs Python 3.11 or later (`AFTERQ_PYTHON` selects one) and, for the pinned maturin and mypy, network access |
| `cargo xtask ci [--strict]` | Everything CI runs; missing targets/toolchains/tools are skipped unless `--strict`. The 32-bit tests (`i686-unknown-linux-gnu`) run only on x86-64 Linux; on other hosts they are skipped with a notice, even with `--strict` |
| `cargo --locked xtask release prepare X.Y.Z [--dry-run] [--date YYYY-MM-DD]` | Writes a release PR's metadata and nothing else: workspace version and `=` pins (`Cargo.toml`), the workspace entries of `Cargo.lock` (checked byte for byte), the `[Unreleased]` notes moved to `[X.Y.Z]` with its links (`CHANGELOG.md`), the README's demo download, the records of newly shipped golden vectors (`compat/released-artifacts.txt`). Refuses a version that is not the next patch, minor or major, and a patch with a `**Breaking:**` entry (or a near-miss spelling); `--dry-run` writes nothing; running it again changes nothing. It transforms; `release check` validates |
| `cargo --locked xtask release check X.Y.Z` | Release preflight (CI runs it on `release/X.Y.Z` PRs, the release workflow on the tag): nothing uncommitted or untracked, versions, pins, lockfile, CHANGELOG section and links, README, released golden vectors, then a locked publish dry run of the four crates, whose packaged files must all be the commit's. Commit before running it. `--locked` stops cargo from refreshing a stale `Cargo.lock` before it is checked |

Backends: `afterq` has exactly one backend feature. `rustcrypto` is the default; select another with `--no-default-features --features <name>`. `libcrux` and `aws-lc-rs` exist but deliberately fail to build until Phase 3. Never use `--all-features`. `afterq-kat` compiles `crates/afterq/src/hpke/rfc9180.rs` privately (`#[path]`) to check HPKE intermediate values, so that file must stay free of `cfg` and of `crate::`/`super::` paths (`cargo test -p afterq-kat --lib hpke` checks this). `afterq`'s `std` feature is not a backend either: it adds `afterq::io` (readers, writers, verified file output) and is off by default so the crate stays `no_std`; `afterq-cli` and the examples enable it, so workspace builds see it through feature unification (`cargo test -p afterq --features std` tests it alone).

Python package: `crates/afterq-py` is a Cargo workspace of its own with its own `Cargo.lock`, so `--workspace` commands at the root don't reach it; give `--manifest-path crates/afterq-py/Cargo.toml`, and for `cargo clippy` also `PYO3_NO_PYTHON=1 PYO3_BUILD_EXTENSION_MODULE=1`. It wraps the `afterq` published on crates.io, not the sources here. One test, after `cargo xtask python`: `crates/afterq-py/target/xtask/test/bin/python -I -B -m unittest discover -s crates/afterq-py/tests -k <name>`. Its scripts: `tools/release_check.py [X.Y.Z]` (metadata), `tools/third_party_licenses.py` (regenerates `LICENSE-THIRD-PARTY.txt`), `benches/bench.py` (prints `docs/benchmarks-python.md`).

CLI: `cargo run --release -p afterq-cli -- <keygen|seal|open|inspect|leftovers> ...` (`--help` lists the options), or `cargo install --path crates/afterq-cli`. Its tests: `cargo test -p afterq-cli`.

Demos (each phase's are described in `docs/demos/phase-N.md`): `cargo run --release --example <kem_roundtrip|hello_seal|archive_stream|queue_message>` (`archive_stream -- --mib N` sets the size, default 256), and `bash demos/<multi-recipient|tamper|archive>.sh` (bash 3.2+; set `AFTERQ` to a built binary or they build it; `SIZE_MIB=4096 demos/archive.sh` for the 4 GiB run). The Python notebook is `examples/python/demo.ipynb`; `examples/python/run_notebook.py` runs it without Jupyter. `just demo-<name>` aliases exist for each (`just --list`; `just` is optional). `docs/demos/*.tape` render with VHS (`vhs docs/demos/<name>.tape`), which is not a project dependency.

Test vectors: never edit vector files in `tests/vectors/` (its `README.md` is documentation); `pqe1/` is only ever regenerated with `cargo xtask vectors`. After adding a third-party file, regenerate the manifest with `python3 -I tests/vectors/tools/make_manifest.py tests/vectors` (see `tests/vectors/README.md`).
