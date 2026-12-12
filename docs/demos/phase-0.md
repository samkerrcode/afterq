# Phase 0 demo: KEM round trip

> Experimental, unaudited. Don't use AfterQ to protect real data.

**What it shows.** The algorithm registry and the pure-Rust backend: a key-encapsulation round
trip for every post-quantum KEM in the registry (ML-KEM-768, ML-KEM-1024, X-Wing), chosen by
their 16-bit wire IDs; seed export and re-import; implicit rejection of a tampered ciphertext;
and a GREASE identifier that must be refused. Phase 0 built the primitive traits, the
registry, the `rustcrypto` backend and the known-answer tests ([ROADMAP.md › Phase 0](../../ROADMAP.md)).

## Run it

From a clean clone, with Rust installed (`rustup` fetches the pinned toolchain):

```sh
cargo run --release --example kem_roundtrip   # or: just demo-kem-roundtrip
cargo xtask kat --verbose                     # every known-answer and negative test
cargo xtask bench                             # rewrites docs/benchmarks.md
```

The demo exits with status 1 if any check fails.

## What you see

An excerpt (timings are from the machine in [docs/benchmarks.md](../benchmarks.md)):

```text
AfterQ Phase 0 demo: KEM round trip (experimental, unaudited)

backend rustcrypto: pure-Rust RustCrypto crates
  library    ml-kem 0.3.7 (ML-KEM-768, ML-KEM-1024)
  library    x-wing 0.1.1 (X-Wing (revision-11 vectors))
  ...
ML-KEM-768 (wire 0xFE41, HPKE 0x0041): post-quantum, Experimental
  sizes         encapsulation key 1184 B, ciphertext 1088 B, shared secret 32 B, seed 64 B
  keygen            39.1 µs (median of 51)
  encapsulate       14.3 µs (median of 51)
  decapsulate       22.2 µs (median of 51)
  round trip    ok: both sides hold the same secret, SharedSecret([REDACTED; 32 bytes])
  seed export   ok: 64-byte seed restores the key, SecretVec([REDACTED; 64 bytes])
  tampered ct   ok: no error, and a different secret (implicit rejection)
...
PASS
```

Source: [examples/kem_roundtrip.rs](../../examples/kem_roundtrip.rs).
