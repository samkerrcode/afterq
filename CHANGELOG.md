# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) with `0.x` releases.
Everything here is **experimental and unaudited**.

## [Unreleased]

### Added

- Phase 0: Cargo workspace with `afterq-core` (L0 traits, algorithm registry, secret
  types, opaque error; `no_std`), `afterq-backend-rustcrypto` (the first backend), `afterq`
  (public crate; backend selection), `afterq-kat` (known-answer test harness) and `xtask`.
- Algorithm registry with wire IDs, HPKE IDs, private-use and GREASE ranges, payload
  profiles and suites. All identifiers are provisional until Phase 1.
- RustCrypto backend: ML-KEM-768, ML-KEM-1024, X-Wing, AES-256-GCM, ChaCha20-Poly1305,
  XChaCha20-Poly1305, HKDF-SHA256/384, HMAC-SHA256/384, SHA-256/384.
- Known-answer tests from NIST ACVP and CAVP, Wycheproof, the X-Wing draft and RFCs 5869
  and 4231, with provenance and SHA-256 digests in `tests/vectors/manifest.json`; negative
  tests; `cargo xtask kat`.
- Demo `examples/kem_roundtrip.rs` and the first benchmark table, `docs/benchmarks.md`.
