# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) with `0.x` releases.
Everything here is **experimental and unaudited**.

## [Unreleased]

### Added

- Phase 1 (provisional: the transcript passed an AI review, gate G1a, and awaits expert
  review, G1b; record in `docs/reviews/g1a.md`):
  `docs/SPEC.md` v0 for the `PQE1` wire format, with numbered must-reject rules R1–R25 and the
  transcript as a review packet; `docs/THREAT_MODEL.md` v0.
- One-shot `afterq::seal`, `seal_detached`, `open` and `open_detached` for one recipient, with
  a caller context and a non-exhaustive `OpenPolicy`; recipient keys (`SecretKey`,
  `PublicKey`) with standalone `key_id`; header inspection in `afterq::format`.
- HPKE base mode (RFC 9180) over the L0 traits in `afterq::hpke`, tested with the
  draft-ietf-hpke-pq-05 vectors and the RFC 9180 vectors.
- Chunked payload (STREAM) with the Tink nonce layout, the final-chunk framing of decision
  D1.5 and per-object AEAD limits.
- Registry: stanza type `0x0001` (HPKE), extension types `0x0001` (padding) and `0x8002`
  (trailer), suite IDs, and per-AEAD usage limits. Errors `Malformed` and `NoRecipient`.
- Golden vectors for `PQE1` (`tests/vectors/pqe1/`, provisional), generated and checked by
  `cargo xtask vectors [--check]`, with an annotated object in SPEC.md; the KAT harness opens
  them and re-derives their transcript independently.
- A std-only mutation fuzzer for the header parser and `open` (`cargo xtask fuzz`), run
  briefly in `cargo xtask ci` and as a time-boxed CI job.
- Demo `examples/hello_seal.rs`.
- Golden vectors from the G1a review: `decoy-dek-first` (a stanza that unwraps a different
  DEK, fails `header_mac`, and the next candidate opens) and the mixed-failure vectors
  `r13-before-later-r12`, `r14-before-later-r13` and `r21-before-r20`.
- `afterq` feature `test-support` (not a backend): HPKE key-schedule internals for the KAT
  harness only.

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

### Changed

- G1a review fixes (no change to the wire bytes). One-shot `open` checks R23 and R25 from the
  payload length before it reserves the plaintext, and reserves fallibly. HPKE `export`
  refuses an over-long length before allocating. `hpke::key_schedule` and the
  `KeySchedule` getters need the `test-support` feature; HPKE nonces are zeroized.
  R18 also refuses, in public, a profile v0 has no key schedule for, and every failure after
  the first unwrap is `Crypto` by construction. `FixedHeader::chunk_size` returns an
  `Option`. SPEC.md states the rule order (one pass over the header; R21 before R20) and makes
  the key-commitment claim computational; THREAT_MODEL.md narrows the timing, identity and
  memory claims.
