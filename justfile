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

# Phase 1 demo: seal a message with a context, open it, and see where the bytes go.
demo-hello-seal:
    cargo run --release --example hello_seal

# Phase 2 demo, U1: a 256 MiB archive through the library in constant memory.
demo-archive-stream:
    cargo run --release --example archive_stream

# Phase 2 demo, U11: small events through a local directory queue.
demo-queue-message:
    cargo run --release --example queue_message

# Phase 2 demo, U1 with the CLI (SIZE_MIB=4096 for the 4 GiB run).
demo-archive:
    bash demos/archive.sh

# Phase 2 demo, U2: one file, three recipients, three KEMs.
demo-multi-recipient:
    bash demos/multi-recipient.sh

# Phase 2 demo, U3: every kind of tampering is detected.
demo-tamper:
    bash demos/tamper.sh

# Phase 7A demo: the Python notebook, in the environment that `just python` made.
demo-python:
    crates/afterq-py/target/xtask/test/bin/python -I examples/python/run_notebook.py examples/python/demo.ipynb

# Build the Python package and check the installed wheel, notebook included.
python:
    cargo xtask python

# The afterq CLI, built in release mode: just afterq keygen -o my.key
afterq *ARGS:
    cargo run --quiet --release -p afterq-cli -- {{ARGS}}

# Every demo.
demos:
    cargo xtask examples

# Regenerate the PQE1 golden vectors and the SPEC.md hexdump (review the diff).
vectors:
    cargo xtask vectors

# Fuzz the header parser and open for a minute.
fuzz:
    cargo xtask fuzz --seconds 60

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
