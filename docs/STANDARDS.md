# Standards, drafts and versions

Every external document AfterQ depends on, the revision used, the codepoints taken from it,
the crate and exact version that implements it, where its test vectors come from, and when it
was last checked. This is the only copy: the registry's `sources` fields, the code comments
and the known-answer tests point here.

**Rules** ([DESIGN.md › Draft tracking](DESIGN.md#draft-tracking)): drafts get private-use
wire IDs and `Experimental` status; HPKE computations use the IANA codepoint of the pinned
draft; a backend serves a draft algorithm only if the KATs for the pinned revision pass.
Re-check this file at least quarterly and on any trigger in the
[watch list](#watch-list-and-triggers).

Last full check: **2026-12-10** (Phase 0).

## Documents

| Document | Revision used | State on 2026-12-10 | Codepoints taken | Effect in AfterQ |
|---|---|---|---|---|
| [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) ML-KEM | Final (August 2024) | Final | Sizes; seed `d ‖ z` (64 bytes) as the private-key format | ML-KEM-768/1024. The KEM is final, but AfterQ wraps keys with HPKE through the HPKE-PQ *draft*, so the registry entries are `Experimental` with private-use wire IDs until that is final |
| [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/) X-Wing | 11 | Individual draft, Independent Submission stream; not an RFC | HPKE KEM ID `0x647A` (§7); sizes; 32-byte seed | X-Wing, `Experimental`, wire ID `0xFE7A`. Revision 11 does not require rejecting an all-zero X25519 output; AfterQ follows it (watch list) |
| [draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/) PQ KEMs for HPKE | 05 (2026-07-06) | Standards Track draft; expires 2027-01-07 | HPKE KEM IDs `0x0041` ML-KEM-768, `0x0042` ML-KEM-1024 (Table 2), `0x647A` MLKEM768-X25519 (Table 3); one-stage SHAKE KDF IDs `0x0010`–`0x0013` (Table 1, not yet in the registry) | The HPKE IDs in the registry. The `Kdf` trait allows one-stage KDFs |
| [draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/) | 04 | CFRG draft | None directly | Defines MLKEM768-X25519, which HPKE-PQ-05 registers at `0x647A`, and states it "is identical to the X-Wing construction". So `0x647A` remains X-Wing |
| [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) HPKE | Final | RFC | KDF IDs `0x0001` HKDF-SHA256, `0x0002` HKDF-SHA384; AEAD IDs `0x0002` AES-256-GCM, `0x0003` ChaCha20-Poly1305 | Official wire IDs equal these HPKE IDs. HPKE itself arrives in Phase 1 |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) HKDF | Final | RFC | — | HKDF-SHA256/384, two-stage |
| [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) HMAC, [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) vectors | Final | RFC | — | HMAC-SHA256/384. MAC IDs are AfterQ-assigned (no external registry) |
| [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4) SHA-2 | Final | Final | — | SHA-256/384. Hash IDs are AfterQ-assigned |
| [NIST SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D) GCM | Final | Final | — | AES-256-GCM with 96-bit nonces and 128-bit tags only |
| [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) ChaCha20-Poly1305 | Final | RFC | — | ChaCha20-Poly1305, `Recommended` |
| [draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/03/) XChaCha20-Poly1305 | 03 | Expired CFRG draft | None (no HPKE ID) | XChaCha20-Poly1305, `Experimental`, wire ID `0xFE01`. Widely implemented; the status reflects only the expired document |
| [RFC 8701](https://www.rfc-editor.org/rfc/rfc8701) GREASE | Final | RFC | The `0x?A?A` pattern | 16 reserved GREASE values per identifier kind, never assigned |
| FIPS 204 ML-DSA, FIPS 205 SLH-DSA | Final | Final | — | Not used before Phase 4 (signatures). Can be `Recommended` when added |
| FIPS 206 FN-DSA, HQC standard | — | No public draft | — | Watch list only |

## Registry assignments (provisional until Phase 1)

The identifiers below are what `afterq_core::registry` contains in Phase 0. They become fixed
when the first golden vector is committed in Phase 1 (gate G1). `0x0000` is never assigned;
`0xFE00`–`0xFEFF` is private use (drafts, and algorithms with no IANA codepoint).

| Kind | Wire ID | Algorithm | HPKE ID | Status | Source |
|---|---|---|---|---|---|
| KEM | `0xFE41` | ML-KEM-768 | `0x0041` | Experimental | FIPS 203; draft-ietf-hpke-pq-05 |
| KEM | `0xFE42` | ML-KEM-1024 | `0x0042` | Experimental | FIPS 203; draft-ietf-hpke-pq-05 |
| KEM | `0xFE7A` | X-Wing | `0x647A` | Experimental | draft-connolly-cfrg-xwing-kem-11 |
| AEAD | `0x0002` | AES-256-GCM | `0x0002` | Recommended | SP 800-38D; RFC 9180 |
| AEAD | `0x0003` | ChaCha20-Poly1305 | `0x0003` | Recommended | RFC 8439; RFC 9180 |
| AEAD | `0xFE01` | XChaCha20-Poly1305 | none | Experimental | draft-irtf-cfrg-xchacha-03 |
| KDF | `0x0001` | HKDF-SHA256 | `0x0001` | Recommended | RFC 5869; RFC 9180 |
| KDF | `0x0002` | HKDF-SHA384 | `0x0002` | Recommended | RFC 5869; RFC 9180 |
| MAC | `0x0001` | HMAC-SHA256 | — | Recommended | RFC 2104 |
| MAC | `0x0002` | HMAC-SHA384 | — | Recommended | RFC 2104 |
| Hash | `0x0001` | SHA-256 | — | Recommended | FIPS 180-4 |
| Hash | `0x0002` | SHA-384 | — | Recommended | FIPS 180-4 |

Payload profiles `0x0001` `aes256gcm-sha256`, `0x0002` `xchacha20-sha256`, `0x0003`
`aes256gcm-sha384`, `0x0004` `chacha20-sha256`. Suites `Default`, `DefaultXChaCha`, `Cnsa2`
and `Embedded` are all `Experimental` in Phase 0, because every KEM is (decision D2.1 settles
what the default does about that). `Fips` is not in the registry: decision D3.4 proposes
dropping it.

## Crates: the `rustcrypto` backend

Pinned with `=` in the workspace `Cargo.toml` and in the committed `Cargo.lock`. The rule for
choosing a version: read the changelog for security fixes; prefer releases at least a week
old unless the newer one is a security fix. A test (`crates/afterq-backend-rustcrypto/tests/backend_info.rs`)
fails if the versions `backend_info()` reports differ from `Cargo.lock`.

| Crate | Version | Released | Implements | Why this version |
|---|---|---|---|---|
| `ml-kem` | 0.3.7 | 2026-12-08 | ML-KEM-768/1024 | 0.3.7 fixes secret-dependent timing on plain RV32I, and 0.3.5 fixes it in `Compress_d` on Cortex-M3. Both are security fixes, so the one-week rule does not apply |
| `x-wing` | 0.1.1 | 2026-10-01 | X-Wing | The crate says it implements draft 06. The changes from 06 to 11 are editorial, the Appendix C vectors of both revisions are byte-identical, and all three pass (decision D0.5) |
| `aes-gcm` | 0.11.1 | 2026-08-21 | AES-256-GCM | Latest |
| `chacha20poly1305` | 0.11.0 | 2026-06-28 | ChaCha20-Poly1305, XChaCha20-Poly1305 | Latest |
| `hkdf` | 0.13.0 | 2026-03-30 | HKDF | Latest |
| `hmac` | 0.13.0 | 2026-03-29 | HMAC | Latest |
| `sha2` | 0.11.3 | 2026-11-30 | SHA-256, SHA-384 | 0.11.2 was yanked. 0.11.1 and later need Rust 1.88, which sets the MSRV |
| `getrandom` | 0.4.3 | 2026-06-17 | Randomness | 0.4.4 (2026-12-07) is not a security fix and changes the macOS entropy source; it is under a week old. Re-check after 2026-12-14 |
| `zeroize` | 1.9.2 | 2026-11-17 | Wiping secrets | Latest |
| `subtle` | 2.6.1 | — | Constant-time comparison (in `afterq-core`) | Latest |

Notable transitive crates: `aes` 0.9.2 (2026-07-27; 0.9.3 and 0.9.4 need Rust 1.89 and
contain no security fixes, so the MSRV-aware resolver keeps 0.9.2), `x25519-dalek` 3.0.0,
`curve25519-dalek` 5.1.0 (BSD-3-Clause), `sha3` 0.12.0. The full list and licenses are
checked by `cargo deny check` (`deny.toml`).

How the backend uses them: ML-KEM keys are generated from 64-byte seeds and X-Wing keys from
32-byte seeds drawn from `getrandom`; encapsulation draws its randomness from `getrandom` and
calls the crate's deterministic encapsulation, which is exactly the randomized algorithm in
FIPS 203 §7.2 and X-Wing §5.4. ML-KEM expanded keys (FIPS 203 format) are imported through the
crate's deprecated `ExpandedKeyEncoding`, which performs the §7.3 hash check; that path exists
for the ACVP and Wycheproof vectors and for decision D3.1. The other backends are compared in
[backend-api-check.md](backend-api-check.md).

## Test vectors

Details, digests and licenses: [tests/vectors/README.md](../tests/vectors/README.md) and
`tests/vectors/manifest.json`.

| Algorithm | Vectors | Source revision |
|---|---|---|
| ML-KEM-768/1024 | NIST ACVP-Server `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203`; Wycheproof `mlkem_{768,1024}_{test,encaps_test,semi_expanded_decaps_test}` | ACVP-Server `c719d09b` (2026-12-01); Wycheproof `c0cfeee0` (2026-11-29) |
| X-Wing | draft-connolly-cfrg-xwing-kem-11 Appendix C | revision 11 |
| AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305 | Wycheproof `*_test.json` | `c0cfeee0` |
| HKDF-SHA256/384 | Wycheproof; RFC 5869 Appendix A | `c0cfeee0`; RFC |
| HMAC-SHA256/384 | Wycheproof; RFC 4231 §4 | `c0cfeee0`; RFC |
| SHA-256/384 | NIST CAVP `shabytetestvectors` (short message, Monte Carlo) | CAVS 11.1 |

## Watch list and triggers

| Item | Trigger | Action |
|---|---|---|
| X-Wing | RFC published, or the CFRG concrete-hybrid draft becomes the reference | New official wire ID; `0xFE7A` becomes decrypt-only. Check whether the final text requires rejecting an all-zero X25519 output; `x-wing` offers `DecapsulationKeyRejectNonContrib` if so |
| HPKE-PQ | RFC published | Official wire IDs for ML-KEM; reconsider `Experimental` status of ML-KEM entries |
| SHAKE one-stage KDFs | Wanted for a suite | Registry entries `0x0010`–`0x0013` (HPKE-PQ Table 1) |
| `getrandom` 0.4.4 | After 2026-12-14 | Re-read the changelog; bump if nothing argues against it |
| `aes` 0.9.3+ | MSRV raised to 1.89, or a security fix | Bump |
| `ml-kem` expanded-key API | Removal of the deprecated `ExpandedKeyEncoding` | Affects the ACVP decapsulation vectors and decision D3.1 |
| `x-wing` crate | A release that names revision 11 or later | Re-run the KATs; update this file |
| RustSec advisories | Any, for any dependency | `cargo deny check` fails CI |
| FIPS 203/204 errata or revisions; FN-DSA; HQC; LAMPS composite signatures; COSE PQ drafts | Publication | Per the algorithm track in the roadmap |
