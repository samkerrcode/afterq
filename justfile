# Short aliases for the common tasks. `just` is optional: every recipe is one cargo command,
# shown here, that works without it. `just --list` prints the recipes.

default:
    @just --list

# Build every crate with the default backend (rustcrypto).
build:
    cargo build --workspace

# Unit, integration and known-answer tests.
test:
    cargo test --workspace

# Known-answer test report, with skip reasons.
kat:
    cargo xtask kat --verbose

# Phase 0 demo: KEM round trips for ML-KEM-768, ML-KEM-1024 and X-Wing.
demo-kem-roundtrip:
    cargo run --release --example kem_roundtrip

# Every demo.
demos:
    cargo xtask examples

# Benchmarks; rewrites docs/benchmarks.md.
bench:
    cargo xtask bench

# Format the code.
fmt:
    cargo fmt --all

# Lints, with warnings as errors.
lint:
    cargo clippy --workspace --all-targets -- -D warnings

# Everything CI checks, locally.
ci:
    cargo xtask ci
