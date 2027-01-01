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

Last full check: **2026-12-29**, before 0.2.0; the one before was 2026-12-10 (Phases 0 and 1).
It covered the revision and state of every draft below (IETF Datatracker), NIST's page and list
of potential updates for FIPS 203, the latest version of every crate below (crates.io index, with
the changelogs of those that have a newer one), `cargo deny check`, and whether the upstream
files of the ML-KEM, HPKE-PQ and Wycheproof vectors changed since the pinned commits (they did
not). **Result:** no revision, codepoint, pin or vector changes for 0.2.0. Newer crate versions
that are not taken yet are in the [watch list](#watch-list-and-triggers).

Partial check: **2026-12-31**, before 0.2.1. It covered the revisions of the X-Wing, HPKE, HPKE-PQ,
concrete-hybrid, AEAD-limits, XChaCha and COSE drafts below, the newest versions of the crates in the
watch list and its `getrandom` fix, and `cargo deny check advisories`. **Result:** no trigger is due,
and nothing changes for 0.2.1.

## Documents

| Document | Revision used | State on 2026-12-29 | Codepoints taken | Effect in AfterQ |
|---|---|---|---|---|
| [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) ML-KEM | Final (August 2024) | Final. NIST lists two [potential corrections](https://csrc.nist.gov/pubs/fips/203/final), both editorial (a comment in Algorithm 15, a sentence in Appendix A) | Sizes; seed `d ‖ z` (64 bytes) as the private-key format | ML-KEM-768/1024. The KEM is final, but AfterQ wraps keys with HPKE through the HPKE-PQ *draft*, so the registry entries are `Experimental` with private-use wire IDs until that is final |
| [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/) X-Wing | 11 | Individual draft, Independent Submission stream; not an RFC; expires 2027-03-27 | HPKE KEM ID `0x647A` (§7); sizes; 32-byte seed | X-Wing, `Experimental`, wire ID `0xFE7A`. Revision 11 does not require rejecting an all-zero X25519 output; AfterQ follows it (watch list) |
| [draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/) PQ KEMs for HPKE | 05 (2026-07-06) | Standards Track draft, still the latest revision; expires 2027-01-07, so a revision 06 may follow soon | HPKE KEM IDs `0x0041` ML-KEM-768, `0x0042` ML-KEM-1024 (Table 2), `0x647A` MLKEM768-X25519 (Table 3); one-stage SHAKE KDF IDs `0x0010`–`0x0013` (Table 1, not yet in the registry) | The HPKE IDs in the registry. The `Kdf` trait allows one-stage KDFs |
| [draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/) | 04 | CFRG draft; expires 2027-01-07 | None directly | Defines MLKEM768-X25519, which HPKE-PQ-05 registers at `0x647A`, and states it "is identical to the X-Wing construction". So `0x647A` remains X-Wing |
| [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) HPKE | Final | RFC | KDF IDs `0x0001` HKDF-SHA256, `0x0002` HKDF-SHA384; AEAD IDs `0x0002` AES-256-GCM, `0x0003` ChaCha20-Poly1305 | Official wire IDs equal these HPKE IDs. Base mode (§5.1 key schedule, §6.1 single-shot API, §5.3 secret export) is implemented once over the L0 traits in `afterq::hpke` and wraps the DEK in every `PQE1` stanza ([SPEC.md § 6.4](SPEC.md#64-dek-wrap-one-per-stanza)). Tested with the RFC's Appendix A vectors (below) |
| [draft-ietf-hpke-hpke-06](https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/06/) HPKE revision | 06 | HPKE working group draft (the RFC 9180 update that HPKE-PQ cites), approved and in the RFC Editor queue | — | None yet. AfterQ follows RFC 9180; the RFC 9180 key schedule reproduces every HPKE-PQ-05 base-mode vector with a two-stage KDF. Watch list |
| STREAM: Hoang, Reyhanitabar, Rogaway, Vizár, *Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance*, CRYPTO 2015 ([ePrint 2015/189](https://eprint.iacr.org/2015/189)) | Published | Paper | — | The chunked payload: nonce = prefix ‖ counter ‖ last flag ([SPEC.md § 4](SPEC.md#4-payload)) |
| [Tink streaming AEAD, AES-GCM-HKDF](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming) | Page as of 2026-12-10 | Specification of a deployed library | — | The nonce layout `noncePrefix ‖ i (4 bytes, big-endian) ‖ b (1 byte, last segment)`, and "only the first segment may be empty" (AfterQ: only an empty payload has an empty chunk). Analysis: Hoang and Shen, *Security of Streaming Encryption in Google's Tink Library*, CCS 2020 ([ePrint 2020/1019](https://eprint.iacr.org/2020/1019)) |
| [draft-irtf-cfrg-aead-limits-13](https://datatracker.ietf.org/doc/draft-irtf-cfrg-aead-limits/13/) | 13 | CFRG draft | — | Per-object AEAD limits ([SPEC.md § 9](SPEC.md#9-limits)): §6.2.1 single-key AES-GCM gives 2^38 bytes per object at a 2^-60 advantage (the TLS 1.3 target, [RFC 8446 §5.5](https://www.rfc-editor.org/rfc/rfc8446#section-5.5)); §6.3.1 gives no confidentiality limit for ChaCha20-Poly1305. The multi-key view (§7) is a reviewer question |
| [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) COSE structures, [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) COSE algorithms | Final | RFC | — | Recorded for the COSE_Encrypt mode (Phase 6); not implemented |
| [draft-ietf-cose-hpke-27](https://datatracker.ietf.org/doc/draft-ietf-cose-hpke/27/) | 27 | COSE working group draft, with the IESG | — | Phase 6: HPKE in COSE_Encrypt. Not implemented |
| [draft-ietf-cose-hpke-pq-pqt-01](https://datatracker.ietf.org/doc/draft-ietf-cose-hpke-pq-pqt/01/) | 01 | COSE working group draft | — | Phase 6: PQ and PQ/T hybrid KEMs for COSE-HPKE. Not implemented |
| [draft-ietf-cose-pqc-kem-01](https://datatracker.ietf.org/doc/draft-ietf-cose-pqc-kem/01/) | 01 | COSE working group draft (replaced draft-ietf-jose-pqc-kem) | — | Phase 6: ML-KEM in COSE and JOSE. Not implemented |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) HKDF | Final | RFC | — | HKDF-SHA256/384, two-stage |
| [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) HMAC, [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) vectors | Final | RFC | — | HMAC-SHA256/384. MAC IDs are AfterQ-assigned (no external registry) |
| [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4) SHA-2 | Final | Final | — | SHA-256/384. Hash IDs are AfterQ-assigned |
| [NIST SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D) GCM | Final | Final | — | AES-256-GCM with 96-bit nonces and 128-bit tags only |
| [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) ChaCha20-Poly1305 | Final | RFC | — | ChaCha20-Poly1305, `Recommended` |
| [draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/03/) XChaCha20-Poly1305 | 03 | Expired CFRG draft | None (no HPKE ID) | XChaCha20-Poly1305, `Experimental`, wire ID `0xFE01`. Widely implemented; the status reflects only the expired document |
| [RFC 8701](https://www.rfc-editor.org/rfc/rfc8701) GREASE | Final | RFC | The `0x?A?A` pattern | 16 reserved GREASE values per identifier kind, never assigned |
| [RFC 7468](https://www.rfc-editor.org/rfc/rfc7468) Textual encodings | Final | RFC | — | Armor for key records and envelopes ([SPEC.md § 5.5](SPEC.md#55-armor)): the strict encoding of §3, narrowed to one form (64-character lines, LF only, no headers or surrounding text). Labels `AFTERQ PUBLIC KEY`, `AFTERQ SECRET KEY`, `AFTERQ ENCRYPTED FILE` are AfterQ's own. The same narrowing age makes for its armor |
| [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) Base64 | Final | RFC | — | §4 standard alphabet with padding inside armor; non-zero pad bits rejected (§3.5 allows that). Tested with the §10 vectors |
| [CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF) (NSA, September 2022) | Advisory as published | — | — | Why `Cnsa2` seals only to ML-KEM-1024 (decision D2.6) and uses SHA-384 and AES-256. AfterQ makes no compliance claim |
| FIPS 204 ML-DSA, FIPS 205 SLH-DSA | Final | Final | — | Not used before Phase 4 (signatures). Can be `Recommended` when added |
| FIPS 206 FN-DSA, HQC standard | — | No public draft | — | Watch list only |

## Registry assignments

The identifiers below are what `afterq_core::registry` contains. Every one of them shipped in
0.1.0, so each is **fixed** for `PQE1` and is never reassigned or reused, like the frozen
`PQE1` golden vectors. The expert review (G1b) is still open: it may add assignments, retire
some or lead to a successor format, but it cannot change what a released ID means (decision
D2.5, as amended for 0.1.0). Draft algorithms keep their private-use IDs until their specifications are final. `0x0000` is
never assigned; `0xFE00`–`0xFEFF` is private use (drafts, and algorithms with no IANA
codepoint); the 16 GREASE values `0x?A?A` of every kind are never assigned.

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
| Stanza type | `0x0001` | HPKE (DEK wrapped with HPKE base mode) | — | — | SPEC.md § 3.3 |
| Extension type | `0x0001` | `padding` (not critical) | — | — | SPEC.md § 3.4 |
| Extension type | `0x8002` | `trailer` (critical; bit 15 is the critical bit) | — | — | SPEC.md § 3.4 |

Payload profiles `0x0001` `aes256gcm-sha256`, `0x0002` `xchacha20-sha256`, `0x0003`
`aes256gcm-sha384`, `0x0004` `chacha20-sha256`. Suites `0x0001` `Default`, `0x0002`
`DefaultXChaCha`, `0x0003` `Cnsa2` and `0x0004` `Embedded` are all `Experimental`, because
every KEM is, so sealing needs an explicit opt-in (decision D2.1); suite IDs are not on the
wire, and key records do not use them either (D2.2). Each KEM's key family (SPEC.md § 5.2)
is its wire ID. `Fips` is not in the registry: decision D3.4 proposes
dropping it. GREASE extension types with bit 15 set are critical, so readers must reject them;
writers use only `0x0A0A`–`0x7A7A` as GREASE extensions.

## Crates: the `rustcrypto` backend

Pinned with `=` in the workspace `Cargo.toml` and in the committed `Cargo.lock`. The rule for
choosing a version: read the changelog for security fixes; prefer releases at least a week
old unless the newer one is a security fix. A test (`crates/afterq-backend-rustcrypto/tests/backend_info.rs`)
fails if the versions `backend_info()` reports differ from `Cargo.lock`.

| Crate | Version | Released | Implements | Why this version |
|---|---|---|---|---|
| `ml-kem` | 0.3.7 | 2026-12-08 | ML-KEM-768/1024 | 0.3.7 fixes secret-dependent timing on plain RV32I, and 0.3.5 fixes it in `Compress_d` on Cortex-M3. Both are security fixes, so the one-week rule does not apply. 0.3.8 (2026-12-12) has none and needs Rust 1.89 ([changelog](https://github.com/RustCrypto/KEMs/blob/master/ml-kem/CHANGELOG.md); watch list) |
| `x-wing` | 0.1.1 | 2026-10-01 | X-Wing | The crate says it implements draft 06. The changes from 06 to 11 are editorial, the Appendix C vectors of both revisions are byte-identical, and all three pass (decision D0.5) |
| `aes-gcm` | 0.11.1 | 2026-08-21 | AES-256-GCM | Latest |
| `chacha20poly1305` | 0.11.0 | 2026-06-28 | ChaCha20-Poly1305, XChaCha20-Poly1305 | Latest |
| `hkdf` | 0.13.0 | 2026-03-30 | HKDF | Latest |
| `hmac` | 0.13.0 | 2026-03-29 | HMAC | Latest |
| `sha2` | 0.11.3 | 2026-11-30 | SHA-256, SHA-384 | 0.11.2 was yanked. 0.11.1 and later need Rust 1.88, which sets the MSRV |
| `getrandom` | 0.4.3 | 2026-06-17 | Randomness | 0.4.4 (2026-12-07) is not a security fix and changes the macOS entropy source. Re-checked 2026-12-31: kept at 0.4.3 until 0.4.5 ([changelog](https://github.com/rust-random/getrandom/blob/master/CHANGELOG.md); watch list) |
| `zeroize` | 1.9.2 | 2026-11-17 | Wiping secrets | Latest |
| `subtle` | 2.6.1 | — | Constant-time comparison (in `afterq-core`) | Latest |

Notable transitive crates: `aes` 0.9.2 (2026-07-27; 0.9.3 and 0.9.4 need Rust 1.89 and
contain no security fixes, so the MSRV-aware resolver keeps 0.9.2;
[changelog](https://github.com/RustCrypto/block-ciphers/blob/master/aes/CHANGELOG.md)), `x25519-dalek` 3.0.0,
`curve25519-dalek` 5.1.0 (BSD-3-Clause), `sha3` 0.12.0. The full list and licenses are
checked by `cargo deny check` (`deny.toml`).

How the backend uses them: ML-KEM keys are generated from 64-byte seeds and X-Wing keys from
32-byte seeds drawn from `getrandom`; encapsulation draws its randomness from `getrandom` and
calls the crate's deterministic encapsulation, which is exactly the randomized algorithm in
FIPS 203 §7.2 and X-Wing §5.4. ML-KEM expanded keys (FIPS 203 format) are imported through the
crate's deprecated `ExpandedKeyEncoding`, which performs the §7.3 hash check; that path exists
for the ACVP and Wycheproof vectors and for decision D3.1. The other backends are compared in
[backend-api-check.md](backend-api-check.md).

## Python package: PyO3 and build tools

The Python package (`crates/afterq-py`, D7.2-Py) has its own lockfile, whose shared crates are at
the versions above. Its additions:

| Item | Version | Released | Used for | Why this version |
|---|---|---|---|---|
| `pyo3` | 0.30.1 | 2026-10-14 | The binding to Python's C API (`abi3-py311`); in every wheel | Latest on 2026-12-28; exact pin |
| `maturin` | 1.16.0 | 2026-10-29 | Builds the wheels and the source distribution | 1.17 was less than a week old. Pinned by hash in `requirements/build.txt`, and exactly in `pyproject.toml` for builds from source |
| `mypy` | 2.5.0 | 2026-12-16 | Checks the type hints in CI; never shipped | Pinned by hash in `requirements/typecheck.txt` |
| `quay.io/pypa/manylinux_2_28_{x86_64,aarch64}` | builds of 2026-12-19 | — | The containers that link the Linux wheels against glibc 2.28 | Pinned by digest in `.github/workflows/python.yml` |

PyO3's `target-lexicon` (Apache-2.0 WITH LLVM-exception) runs only at build time and has the one
license exception in `deny.toml`. How to update these: [RELEASING.md › The Python
package](RELEASING.md#the-python-package).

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
| HPKE with ML-KEM-768, ML-KEM-1024, X-Wing | `hpkewg/hpke-pq` `test-vectors.json`: KEM (seed import, decapsulation, deterministic encapsulation) for all three; key schedule, encryptions and exports where the KDF and AEAD are registered | commit `6433c8fc` (tag `draft-ietf-hpke-pq-05`) |
| HPKE key schedule, encryptions, exports | RFC 9180 Appendix A, base mode with HKDF-SHA256/384 and AES-256-GCM or ChaCha20-Poly1305 (8 vectors, 257 encryptions each), from `cfrg/draft-irtf-cfrg-hpke` `test-vectors.json`. Checked from each vector's `shared_secret`, so no classical KEM is needed (decision in task 9: no test-only DHKEM) | commit `5f503c56` |
| `PQE1` envelope | AfterQ's own golden vectors, `tests/vectors/pqe1/vectors.json`, generated by `cargo xtask vectors`; **frozen** since 0.1.0 (D2.5): new vectors may be added, existing ones never change or disappear | this repository |

## Watch list and triggers

| Item | Trigger | Action |
|---|---|---|
| X-Wing | RFC published, or the CFRG concrete-hybrid draft becomes the reference | New official wire ID; `0xFE7A` becomes decrypt-only. Check whether the final text requires rejecting an all-zero X25519 output; `x-wing` offers `DecapsulationKeyRejectNonContrib` if so |
| HPKE-PQ | New revision | Compare the codepoints, sizes and test vectors with revision 05 before moving to it |
| HPKE-PQ | RFC published | Official wire IDs for ML-KEM; reconsider `Experimental` status of ML-KEM entries |
| SHAKE one-stage KDFs | Wanted for a suite | Registry entries `0x0010`–`0x0013` (HPKE-PQ Table 1). SPEC.md v0 defines the envelope key schedule for two-stage KDFs only, so a one-stage profile needs a spec change |
| HPKE revision (draft-ietf-hpke-hpke) | New revision, or the RFC (in the RFC Editor queue on 2026-12-29) | Check for key-schedule or encoding changes against `afterq::hpke`; re-run both HPKE vector sets |
| draft-irtf-cfrg-aead-limits | New revision or RFC | Re-check the per-object limits in SPEC.md § 9 |
| COSE HPKE and PQ KEM drafts | New revision | Phase 6 only; record the revision here |
| `getrandom` 0.4.5 | Released, or [its macOS fix](https://github.com/rust-random/getrandom/pull/890) closed without merging, or a security advisory for 0.4.3 | Review and update ([#83](https://github.com/samkerrcode/afterq/issues/83)). Skip 0.4.4: it has no security fix, and it moves macOS from `getentropy` to `CCRandomGenerateBytes`, which that fix would undo on Intel Macs. Checked 2026-12-31: the fix is open |
| `ml-kem` 0.3.8, `aes` 0.9.3+ | MSRV raised to 1.89 ([#84](https://github.com/samkerrcode/afterq/issues/84)), or a security fix | Update |
| `ml-kem` expanded-key API | Removal of the deprecated `ExpandedKeyEncoding` | Affects the ACVP decapsulation vectors and decision D3.1 |
| `x-wing` crate | A release that names revision 11 or later | Re-run the KATs; update this file |
| RustSec advisories | Any, for any dependency | `cargo deny check` fails CI |
| FIPS 203/204 errata or revisions; FN-DSA; HQC; LAMPS composite signatures; COSE PQ drafts | Publication | Per the algorithm track in the roadmap |
