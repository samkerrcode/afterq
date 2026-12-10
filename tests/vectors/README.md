# Test vectors

Third-party known-answer test (KAT) vectors, used by `cargo xtask kat` and by
`cargo test` (the `afterq-kat` crate). From Phase 1, AfterQ's own golden vectors for the wire
format will live beside them in `pqe*/`.

**Rules:** files here are never edited by hand. Paths mirror the upstream location, so a file
can be compared with its source directly. `manifest.json` lists every file with its SHA-256,
the URL it was fetched from, the upstream commit or revision, the retrieval date, the format
(`schema`) that selects the runner, and how the algorithm names inside the file map to
registry IDs. The harness refuses any file whose digest does not match.

## Sources

Retrieved 2026-12-10.

| Directory | Source | Revision | Algorithms run | License |
|---|---|---|---|---|
| `nist-acvp/` | [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server), `gen-val/json-files/*/internalProjection.json` | commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01) | ML-KEM-768/1024 keyGen, encapsulation, decapsulation, FIPS 203 §7.2/§7.3 key checks | NIST software notice, see [`nist-acvp/NOTICE.md`](nist-acvp/NOTICE.md) |
| `nist-cavp/shabytetestvectors/` | [NIST CAVP SHA test vectors](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing), `shabytetestvectors.zip` (zip SHA-256 `929ef80b…f4c9b8`) | CAVS 11.1 (2011) | SHA-256, SHA-384: short messages and Monte Carlo | U.S. Government work (NIST) |
| `wycheproof/testvectors_v1/` | [C2SP Wycheproof](https://github.com/C2SP/wycheproof) | commit `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29) | ML-KEM (seed keygen + decaps, encaps incl. modulus overflow, expanded-key decaps), AES-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, HMAC, HKDF | Apache-2.0 ([text](../../LICENSE-APACHE)) |
| `xwing/` | [draft-connolly-cfrg-xwing-kem-11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt), Appendix C, extracted to JSON by `tools/extract_xwing.py` | revision 11 (identical to the vectors of revision 06) | X-Wing keygen, encapsulation, decapsulation | IETF Trust Legal Provisions (code components: Revised BSD) |
| `rfc/` | [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.txt) Appendix A and [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231.txt) §4, transcribed by `tools/extract_rfc.py` | as published | HKDF-SHA256; HMAC-SHA256/384 | IETF Trust / BCP 78 |

The X-Wing and RFC files are mechanical transcriptions of the published text (no values
changed). The extraction scripts are kept in `tools/` so the transcription can be repeated
and checked.

## What is not run, and why

The report (`cargo xtask kat --verbose`) lists every skipped vector with its reason. All
skips are parameters AfterQ's registry does not include: ML-KEM-512, AES-128/192-GCM,
SHA-1 (RFC 5869 cases 4–7), HMAC-SHA-224/512. Vectors with a nonce length other than the
registry's are run, and must be rejected with `InvalidLength`. Wycheproof HMAC vectors with
truncated tags are checked as prefixes of the full tag, because AfterQ never truncates.

Not committed: Wycheproof `mlkem_*_keygen_seed_test.json` (covered by the ACVP keyGen
vectors and by `mlkem_*_test.json`), the CAVP SHA long-message files (1.7 MB; the Monte
Carlo files cover multi-block input), and ML-KEM-512 files.

## Adding or updating a vector file

1. Fetch the file from its upstream source at a specific commit or revision, into the path
   that mirrors the upstream layout. Never edit it.
2. Add the entry (path, URL, schema, name-to-registry map) and, if new, its source to
   `tools/make_manifest.py`, then regenerate:
   `python3 -I tests/vectors/tools/make_manifest.py tests/vectors`.
3. If the format is new, add a runner in `crates/afterq-kat/src/runners.rs`.
4. Update the table above and `docs/STANDARDS.md`.
