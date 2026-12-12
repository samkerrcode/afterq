# Roadmap

This file is the source of truth for **what gets built, in what order, and how far along it is**. The architecture and design rationale are in [docs/DESIGN.md](docs/DESIGN.md). The wire format is in `docs/SPEC.md` once Phase 1 writes it. Tick checkboxes here as tasks finish. A box marked **non-blocking** (an expert sign-off, tracked as an `expert-review` issue) does not hold its phase open. Dates are the maintainer's local date.

## Project framing

- **Open source, R&D first.** The main goal is to learn and experiment. The second goal is a library solid enough to embed in my other projects. Every phase has to produce something usable on its own, so the project is worth having even if it stops partway.
- **Self-contained.** Every test, example and demo runs from a clean clone with `cargo` plus, for a few demos, Docker. No cloud accounts, no hosted services and no secrets. External systems (Vault, KMS, HSM) run as local emulators from `docker-compose.yml`. Test vectors are committed to the repo with a note of where each came from.
- **Demo-driven.** Each phase ends with a demo: a runnable example, a script, or a recorded terminal session/GIF in `docs/demos/`. "Done" means the demo runs in CI, not just that the code compiles.
- **Honest about assurance.** Releases stay at `0.x` and carry an "experimental, unaudited" notice until the external audit in Phase 8. That audit is optional for an R&D project and is the only thing that gates `1.0`.
- **Licence:** `MIT OR Apache-2.0`, as is usual for Rust crates. Embedding it in other projects, open or closed, is then straightforward.
- **Future-proof by construction.** New algorithms and revised drafts arrive as registry entries, backends, stanza types or extensions, never as a redesign ([DESIGN.md › Crypto agility](docs/DESIGN.md#crypto-agility)). The agility machinery is built in Phases 0–1, while it's cheap, not bolted on later.

## Why phases

- **Each layer rests on the one below.** L2's rewrap engine reads and rewrites L1 headers, so the wire format has to be settled and tested before the keyring is built on it.
- **The standards are still drafts.** HPKE-PQ, X-Wing and the COSE PQ-KEM draft can still change codepoints. A thin first slice shows how much churn the project is exposed to.
- **Crypto code needs review a piece at a time.** Each phase ships with its own test vectors.
- **The backend traits are guesses until two backends implement them.** It's cheaper to find that out with one suite than with four.
- **Agility is a format property.** Typed stanzas, extensions and algorithm IDs have to be in the very first golden vectors. Adding them after files exist means a `PQE2`.

## Use cases

These are the reasons the library exists. Each one becomes an example or demo, and each phase lists which ones it unlocks.

| ID | Use case | Needs | Demo asset |
|---|---|---|---|
| **U1** | **Harvest-now-decrypt-later protection for archives.** Encrypt backups and tarballs to a PQ key, age-style. | Ph 1–2 | `afterq seal` / `open` CLI recording, multi-GB constant-memory run |
| **U2** | **Team file sharing.** One file sealed to several recipients, with the PQ-recipient rule enforced. | Ph 2 | `demos/multi-recipient.sh` |
| **U3** | **Tamper evidence.** Show that flipped bytes, truncation and chunk reordering are each detected. | Ph 2 | `demos/tamper.sh`, plus a GIF |
| **U4** | **Multi-tenant SaaS data at rest.** A per-tenant KEK, a per-object DEK, rotation and header-only rewrap over an object store. | Ph 4 | `examples/saas-tenants`: 10k objects in a local directory "bucket", rotation, then a report of bytes read and written |
| **U5** | **Root key in a KMS/HSM.** The same keyring with the root in Vault, a KMS or a PKCS#11 token. | Ph 5 | `just demo-vault`, `just demo-kms`, `just demo-hsm` (Docker emulators) |
| **U6** | **Secrets in git.** Encrypt config files per environment and rotate without re-sharing (a sops-like workflow). | Ph 4, 7 | `examples/git-secrets` |
| **U7** | **Browser-side end-to-end encryption.** Encrypt a file in the browser and decrypt it with the CLI, and the other way round. | Ph 7 | Static page in `web/`, published on GitHub Pages |
| **U8** | **Constrained devices.** A `no_std` device seals telemetry to a server key. | Ph 3 | `examples/embedded` running under QEMU (`thumbv7m`, no hardware needed) |
| **U9** | **Cross-language interop.** COSE_Encrypt messages produced in Rust and opened in Python, and the other way round. | Ph 6–7 | `interop/` test plus a Python notebook |
| **U10** | **Algorithm migration.** Move a tenant from X-Wing to another KEM (e.g. ML-KEM-1024, or HQC once available) by rotating and rewrapping, without touching payloads. Old readers still open files that carry a stanza type they don't know. The demo also shows the limit: rewrap doesn't protect objects whose old headers were already copied, so it ends with a re-seal of one object ([DESIGN.md › L2](docs/DESIGN.md#l2-keyring-and-lifecycle)). | Ph 4, A | `examples/algorithm-migration`: before/after `afterq inspect` output, plus a bytes-rewritten report |
| **U11** | **Store-and-forward application messages.** Seal a small event to one or more known recipient keys, pass it through a queue or database, and open it only for the expected tenant and purpose. Not a chat, TLS or SSH replacement ([DESIGN.md](docs/DESIGN.md#small-messages-and-what-the-envelope-is-not)). | Ph 1–2 | `examples/queue-message`: a 256-byte event through a local directory queue; opening with the wrong context fails; the application drops a duplicate by its message ID; a table of envelope bytes and latency at 1 and 4 recipients |

## Phases

Effort is given in full-time weeks for one engineer who knows Rust and crypto. For part-time R&D, multiply by 2–3. Verification and review set the pace, not writing the code.

| # | Phase | Demo / deliverable | Done when | Effort |
|---|---|---|---|---|
| 0 | Workspace, L0 traits (typed + `dyn`), **algorithm registry**, **one** backend (RustCrypto), KAT harness, repo hygiene, **paper check of the traits against libcrux and aws-lc-rs**, **minimal `docs/STANDARDS.md`** | `cargo xtask kat` report; `examples/kem_roundtrip.rs`; first benchmark table | ML-KEM, X-Wing, AEAD, HKDF and HMAC KATs pass in CI; every pinned standard and crate is in STANDARDS.md | 1–1.5 wk |
| 1 | **`docs/SPEC.md` v0** and **threat model v0** first, then L1 one-shot `seal`/`open` with caller context, HPKE over the L0 traits, `Default` suite, single recipient, native wire format with typed stanzas + extensions, attached and detached headers | `examples/hello_seal.rs`; golden vectors for `PQE1` (positive and must-reject); an annotated hexdump of a header in the spec | [Gate G1](#decisions-by-phase) passed, including independent review of the transcript; round-trips work; HPKE passes published vectors; the header parser is being fuzzed; GREASE tests pass | 3–4 wk |
| 2 | Streaming `Sealer`/`Opener` with a verified-output path, multiple recipients, PQ-recipient rule, `Cnsa2` + `DefaultXChaCha`, algorithm-status policy, work budgets, armor, **minimal CLI** (`keygen`, `seal`, `open`, `inspect`) | U1, U2, U3 and U11 demos; VHS recordings in `docs/demos/`; small-message benchmark table | [Gate G2](#decisions-by-phase) passed; tamper and object-swap tests fail as expected; a 4 GiB file decrypts with flat RSS (checked in CI with a smaller file) | 2–3 wk |
| **MVP** | **`afterq` 0.1 on crates.io: library + CLI** | README quick-start that works, with the scope and non-goals stated | | **~1.5–2 months** |
| 3 | Backends: libcrux, aws-lc-rs, `no_std` (`Embedded`) | Conformance matrix (backend × algorithm × vector, each cell with an expected result) in CI; U8 under QEMU | Every matrix cell gives its expected result: pass, "unsupported", or open-only; CI fails on any unexpected change | 2–4 wk |
| 4 | L2 core: `KeyStore`, `RootWrap` and `Signer` traits with file providers, lifecycle states, rotation (including to a new algorithm), header-only rewrap, re-seal, keyring authority and signed key chain, signed audit log, `afterq keyring …` CLI | U4, U6 and U10 demos; `afterq audit verify`; rotation benchmark report | [Gate G4](#decisions-by-phase) passed; full rotation runs end to end with zero bulk bytes read or rewritten (detached headers); rewrap rejects a tampered header; crash-injection and concurrent-rotation tests pass | 4–6 wk |
| 5 | Stores: Vault, AWS KMS, PKCS#11 (all with local emulators) | U5 via `docker compose up` | Integration tests pass against Vault dev mode, LocalStack KMS and SoftHSM2 | ~1 wk each |
| 6 | COSE_Encrypt mode, sender signatures (ML-DSA + SLH-DSA, in a signed trailer) | U9 (Rust side); COSE golden vectors | An interop test passes against an independent implementation (see Phase 6 notes) | 2–3 wk |
| 7 | Adapters: WASM, Python (PyO3/maturin), C FFI (cbindgen) | U7 web page; Python notebook; `examples/c/` with a Makefile | Each is built and smoke-tested in CI; the Python wheel and npm package are published as 0.x | 1–2 wk each |
| 8 | Hardening: constant-time tests, ACVP vectors, threat model, `SECURITY.md` complete, fuzz corpus in CI | `docs/THREAT_MODEL.md`; fuzzing coverage report | Self-review checklist complete. **1.0 only after an external audit, if one is funded** | Ongoing |
| A | **Algorithm track** (ongoing, runs alongside the phases above once Phase 1 is done): add or upgrade algorithms as standards move | U10 with each new algorithm; updated conformance matrix | Each addition follows the [checklist below](#algorithm-track-adding-or-changing-an-algorithm) | Per algorithm |

GCP KMS and Azure Key Vault are left out of Phase 5. Neither has a good local emulator, so they would break the self-contained rule. They can be added later behind feature flags, without demos and without CI tests.

Total to a feature-complete 0.x: about **6–9 months full-time**.

### Stability promises for embedding

So that other projects can depend on this crate early without it breaking under them:

| From | Stable | May still change |
|---|---|---|
| 0.1 (MVP) | `seal`/`open`/`Sealer`/`Opener` signatures (including the context and open-policy parameters), `Suite` names | Wire format (bumped with the `ver` byte, never silently), error details |
| Phase 4 | `PQE1` structure frozen. New algorithms, stanza types and extensions keep arriving without a version bump; only structural changes mean `PQE2`, and old files stay recognized ([compatibility policy](docs/DESIGN.md#draft-tracking)) | Keyring API, set of registered algorithms |
| Phase 6 | Keyring API and the `KeyStore`, `RootWrap` and `Signer` traits | Adapter APIs; `Experimental` algorithms (may be removed before 1.0) |

Every wire-format version that ships keeps its golden vectors in `tests/vectors/pqe*/` permanently, and CI checks that they still decrypt. Vectors committed during Phases 1–2 are **provisional**: they pin behaviour for development and may be regenerated when a gate decision changes. They become normative when 0.1 ships.

## Repository layout (target)

```
crates/
  afterq-core/             L0 traits, IDs, secret types, error (no_std)
  afterq-backend-rustcrypto/
  afterq-kat/              KAT harness driven by registry IDs (not published)
  afterq-backend-libcrux/  (Ph 3)
  afterq-backend-awslc/    (Ph 3)
  afterq/                  public crate: L1 envelope (+ L2 behind the `keyring` feature)
  afterq-keyring/          L2 (Ph 4), if it outgrows a feature
  afterq-stores/           Vault / KMS / PKCS#11 (Ph 5)
  afterq-cli/              binary `afterq` (Ph 2)
  afterq-ffi/  afterq-wasm/  afterq-py/  (Ph 7)
examples/                  one directory or file per use case (U1–U11); package `afterq-examples`
demos/                     shell scripts + VHS .tape files; output goes to docs/demos/
web/                       static WASM demo page (U7)
interop/                   cross-implementation tests (U9)
fuzz/                      cargo-fuzz targets + seed corpus
tests/vectors/             third-party KATs (with provenance) + our own golden vectors
docs/                      DESIGN.md, SPEC.md, STANDARDS.md, THREAT_MODEL.md, demos/, benchmarks
xtask/                     cargo xtask: kat, examples, bench, features, targets, ci (vectors from Ph 1)
docker-compose.yml         Vault dev, LocalStack, SoftHSM2 (Ph 5)
justfile                   short aliases: `just demo-tamper`, `just demo-vault`, ...
```

## Decisions by phase

Every major decision has a phase, a proposed answer and a place where the result is recorded. The rules:

- A decision is made **before the code that depends on it**, at the start of its phase or at the named gate. Nothing in a later phase blocks an earlier one, so Phase 0 can start now.
- The proposed answer stands unless it is changed. Changing one means editing DESIGN.md (or SPEC.md) and this table in the same commit.
- **Review** means someone other than the author reads the decision before it counts as made. These are the places where the project composes cryptography itself.
- "Q*n*" is an open question in [DESIGN.md](docs/DESIGN.md#open-questions). Tick the box when the decision is recorded.

### Phase 0: decide now, confirm in the task

| | ID | Decision | Proposed answer | Recorded in |
|---|---|---|---|---|
| [x] | D0.1 | First backend | Decided 2026-12-10: RustCrypto, with exact pins chosen after reading each changelog (`ml-kem` 0.3.7 for its timing fixes; `getrandom` held at 0.4.3). Versions and reasons in [STANDARDS.md](docs/STANDARDS.md#crates-the-rustcrypto-backend) | Task 1 |
| [x] | D0.2 | Default backend feature | Decided 2026-12-10: `rustcrypto` is the default; others need `default-features = false`. No backend, or two, is a `compile_error!`; `libcrux` and `aws-lc-rs` exist as features that fail with "planned for Phase 3". `cargo xtask features` checks both failure cases | Task 2 |
| [x] | D0.3 | Crate name | Decided 2026-12-10: brand **AfterQ** ("post-quantum encryption for files and messages"); crate, CLI and package names `afterq` (`afterq-core`, `afterq-cli`, …). Availability on crates.io, PyPI and npm confirmed by a maintainer in Task 3 | Task 3 |
| [x] | D0.4 | Toolchain and MSRV | Decided 2026-12-10: toolchain pinned to 1.100.0; MSRV **1.88** (needed by `sha2` 0.11.1+), checked in CI. The MSRV-aware resolver keeps `aes` at 0.9.2 (0.9.3+ needs 1.89 and has no security fix) | Task 7 |
| [x] | D0.5 | X-Wing revision | Decided 2026-12-10: revision 11. The crate implements draft 06, whose construction and Appendix C vectors are identical to revision 11; all three revision-11 vectors pass. Decapsulation accepts an all-zero X25519 output, as revision 11 specifies; on the watch list in STANDARDS.md | Tasks 1, 1a |
| [x] | D0.6 | L0 trait shape | Decided 2026-12-10, after the [paper check](docs/backend-api-check.md): backend-owned RNG; typed traits with caller-provided output buffers sized from the registry, plus `dyn` traits for run-time choice; deterministic encapsulation only in `afterq_core::hazmat`, not reachable from `afterq`; `Kdf` with extract/expand and a one-stage `derive`; private keys tagged `Seed` or `Expanded` | Tasks 9a–11 |
| [x] | D0.7 | Registry scheme | Decided 2026-12-10: 16-bit IDs per kind; `0x0000` reserved; private use `0xFE00`–`0xFEFF` for drafts and algorithms without IANA codepoints; 16 GREASE values `0x?A?A`; separate HPKE ID; profiles and suites as data. Assignments are provisional until gate G1 ([table](docs/STANDARDS.md#registry-assignments-fixed-for-pqe1-at-gate-g1)) | Task 10b |
| [x] | D0.8 | What `backend_info()` reports | Decided 2026-12-10: backend name, each library with its exact version and what it provides, the validated module (or none), build configuration, RNG source, algorithms served per kind, and which KEMs offer deterministic encapsulation. No FIPS boolean. A test compares the versions with `Cargo.lock` | Task 2 |

### Phase 1: gate G1, before the first golden vector is committed

SPEC.md v0 and the threat model v0 are written first and carry these answers. Code follows.

| | ID | Decision | Proposed answer | Recorded in |
|---|---|---|---|---|
| [x] | D1.1 | Encoding rules (Q8, Q9, Q11, Q12) | Decided 2026-12-11: fixed-width big-endian lengths (`u16` counts, `u32` lengths); stanzas in writer order, extension types strictly increasing (so no duplicates); `magic` is the only version indicator and the `ver` byte is gone | SPEC.md |
| [x] | D1.2 | Work and size limits (Q21) | Decided 2026-12-11: header ≤ 1 MiB; 1–256 stanzas; ≤ 64 extensions; unwrap budget 16 by default; context ≤ 4096 bytes; `chunk_log2` 10–20; 2^32 chunks; AES-256-GCM 2^38 bytes per object, ChaCha20 and XChaCha20 only the counter; trailer ≤ 64 KiB (SPEC.md § 9) | SPEC.md |
| [x] | D1.3 | The frozen transcript and the commitment claim (Q3, Q14, Q20). **Review** | Proposed 2026-12-11 in SPEC.md § 6. Refinement: HPKE `aad` is the 22-byte stanza metadata (algorithm IDs and `key_id`), not `key_id` alone. **G1a passed 2026-12-11** ([record](docs/reviews/g1a.md)): transcript bytes kept; the commitment claim made computational and scoped to readers who pass `header_mac`. Expert sign-off (G1b) below | SPEC.md; claim in DESIGN.md |
| [x] | D1.4 | Caller context (Q18). **Review** | Proposed 2026-12-11 in SPEC.md § 6.2: `u16` length prefix, at most 4096 bytes, not an HPKE input. **G1a passed 2026-12-11**: kept | SPEC.md |
| [x] | D1.5 | Final-chunk framing and the trailer reservation (Q19, and Q13 as far as framing). **Review** | Proposed 2026-12-11: declared trailer length in a critical, MAC-covered extension; byte examples in SPEC.md § 4.2; v0 registers no trailer type. **G1a passed 2026-12-11**: framing kept; the non-seeking reader's buffering is rewritten in Phase 2 | SPEC.md |
| [x] | D1.6 | Rewriter rules for unknown stanzas and extensions (Q22) | Decided 2026-12-11: as proposed (SPEC.md § 10) | SPEC.md |
| [x] | D1.7 | Detached header and the padding extension (Q17, format part) | Decided 2026-12-11: as proposed (SPEC.md § 2, § 3.4) | SPEC.md |
| [x] | D1.8 | Shape of `open`: context and policy parameters, and the three levels of "opened" (Q27) | Decided 2026-12-11: `open(key, context, &OpenPolicy, envelope)`; `OpenPolicy` is non-exhaustive with `minimum_status` and `max_unwrap_attempts`; errors `Malformed`, `UnknownAlgorithm`, `Unsupported`, `Policy`, `NoRecipient` (public) and `Crypto` (opaque) | DESIGN.md |
| [x] | D1.9 | Scope statement, including rollback (Q23, scope part) | Decided 2026-12-11: as proposed (THREAT_MODEL.md) | Threat model v0 |
| [x] | D1.10 | Confirm Q1, Q2, Q4, Q5, Q6 | Decided 2026-12-11: confirmed as proposed (SPEC.md § 12) | SPEC.md |

G1 also needs these tests to exist and fail correctly: two complete objects swapped under one key (context), and the final-chunk byte examples from D1.5. Both exist (2026-12-11). **G1 status: G1a passed 2026-12-11; G1b open (non-blocking).** The AI review's findings and their disposition are in [docs/reviews/g1a.md](docs/reviews/g1a.md). `PQE1` stays provisional until G1b.

G1b, expert sign-off (non-blocking: R&D continues; `PQE1` stays provisional until these are ticked):

- [ ] **non-blocking** D1.3 and D1.4: the transcript, the commitment claim and its assumptions, the context binding ([#3](https://github.com/samkerrcode/afterq/issues/3))
- [ ] **non-blocking** D1.5: the trailer framing ([#4](https://github.com/samkerrcode/afterq/issues/4))
- [ ] **non-blocking** The AES-256-GCM limit in the multi-key setting ([#5](https://github.com/samkerrcode/afterq/issues/5)), the error classes ([#6](https://github.com/samkerrcode/afterq/issues/6)), the threat model ([#7](https://github.com/samkerrcode/afterq/issues/7)), and a second implementation from the spec ([#8](https://github.com/samkerrcode/afterq/issues/8))

**G1 in two stages (decided 2026-12-11 by the maintainer).** A human expert reviewer may not be available for some time, so:

- **G1a, AI review:** an AI reviewer works through the review steps (SPEC.md § 6.8 and the PR checklist), and its findings and their resolution are written down. G1a is enough to close Phase 1 and to continue R&D in later phases.
- **G1b, expert sign-off:** a human expert (credentialed or with a published record in applied cryptography) reviews the same packet and signs off. Each area is a GitHub issue labelled `help wanted` and `expert-review`. Until G1b, `PQE1` stays **provisional**: the golden vectors are marked provisional, the registry assignments are not fixed, the README says the format may change, and no release calls the format stable. A G1b finding that changes the transcript is handled as a spec change: SPEC.md first, then `cargo xtask vectors`.

### Phase 2: gate G2, before 0.1 is published

| | ID | Decision | Proposed answer | Recorded in |
|---|---|---|---|---|
| [ ] | D2.1 | The `Experimental` default. `Default` uses X-Wing, which is still a draft | Keep X-Wing as `Default`; sealing with it needs the explicit opt-in like any `Experimental` algorithm, and the README quick-start shows it. Alternative: make an ML-KEM-768 suite the default until X-Wing is final | DESIGN.md |
| [ ] | D2.2 | Key-file and armor formats | Strict canonical armor; fingerprint over algorithm ID and public key. **First decide** how a fingerprint survives a draft-to-final codepoint change: `key_id` hashes the wire ID, so the same X-Wing or ML-KEM key gets a new `key_id` when its final ID arrives and stops matching old stanzas (G1a finding C) | SPEC.md |
| [ ] | D2.3 | Streaming API: provisional versus verified output | Both exist; the CLI and the documented default use verified output | DESIGN.md |
| [ ] | D2.4 | README scope and non-goals | Text from [DESIGN.md › Security scope](docs/DESIGN.md#security-scope): not a session protocol, no freshness, no recipient anonymity | README.md |
| [ ] | D2.5 | Provisional vectors become normative | Only if D1.3–D1.5 have been reviewed by an expert (G1b). Otherwise 0.1 ships with the format marked unstable | CHANGELOG.md |
| [ ] | D2.6 | Does a suite constrain the recipient's KEM? Today `seal(Suite::Cnsa2, …)` to an X-Wing key succeeds, and `OpenPolicy` cannot require a KEM (G1a finding A) | A suite names the recipient KEMs it allows: `Cnsa2` seals only to ML-KEM-1024 and refuses others with `Policy`; `Default` and `Embedded` accept any PQ or hybrid KEM. `OpenPolicy` gains an optional set of acceptable KEMs and profiles. Alternative: document a suite as a default only | DESIGN.md |

### Phase 3: before the second backend is merged

| | ID | Decision | Proposed answer | Recorded in |
|---|---|---|---|---|
| [ ] | D3.1 | Stored-key encoding per backend (Q15) | Seeds where the backend imports them; a tagged expanded-key encoding where it doesn't | DESIGN.md |
| [ ] | D3.2 | How backends without deterministic encapsulation are checked (Q16) | Open-only on committed vectors, plus cross-backend round-trips | DESIGN.md |
| [ ] | D3.3 | Expected result for every conformance-matrix cell | Pass, "unsupported" or open-only, written down before the tests run | The matrix file in `tests/` |
| [ ] | D3.4 | The `Fips` suite name (Q26) | Drop it; use `Cnsa2` on `aws-lc-rs` plus `backend_info()` | DESIGN.md |
| [ ] | D3.5 | What is claimed for `libcrux` and `aws-lc-rs` | Per algorithm: the implementation, the property proved or the module validated, and its version | STANDARDS.md |

### Phase 4: gate G4, before any keyring API is written

| | ID | Decision | Proposed answer | Recorded in |
|---|---|---|---|---|
| [ ] | D4.1 | Signing authority, trust anchor and recovery (Q24). **Review** | A separate keyring-authority signature key; an offline recovery key in the anchor | DESIGN.md |
| [ ] | D4.2 | Trait split | `KeyStore`, `RootWrap`, `Signer` | DESIGN.md |
| [ ] | D4.3 | Freshness (Q23) | Optional manifest trait backed by the embedder's trusted state; documented as absent without it | DESIGN.md |
| [ ] | D4.4 | Detached-header storage conventions (Q17, storage part) | Sidecar object by default; metadata where the size limit allows | DESIGN.md |
| [ ] | D4.5 | How retirement knows no live object needs a version | A keyring-maintained index, or a full scan completed after demotion | DESIGN.md |
| [ ] | D4.6 | Where the latest audit checkpoint is anchored | Supplied by the caller to `audit verify`; the tool reports when it is missing | DESIGN.md |
| [ ] | D4.7 | Confirm Q7 (objects per KEK version) | As proposed | DESIGN.md |

G4 also needs these tests: rewrap of a header with an altered unrelated stanza or extension fails and publishes nothing; an old header restored after rotation is caught when the manifest is used; a log restored with its old checkpoint is caught when the expected checkpoint is supplied.

### Phases 5–8

| | ID | Phase | Decision | Proposed answer | Recorded in |
|---|---|---|---|---|---|
| [ ] | D5.1 | 5 | Which capability each provider supplies | Per provider: `KeyStore`, `RootWrap`, `Signer`, or none. A classical asymmetric root is refused | DESIGN.md |
| [ ] | D6.1 | 6 | Signature construction (Q13). **Review** | Trailer signature over the fixed header, a DEK commitment and a payload digest | SPEC.md |
| [ ] | D6.2 | 6 | Expected-signer policy | Supplied by the caller in the open policy; an unsigned file fails when a signer is required | DESIGN.md |
| [ ] | D6.3 | 6 | COSE recipients (Q10) | COSE stays a separate encoding of the same model | SPEC.md |
| [ ] | D7.1 | 7 | Adapter surface | Suites, context and policy only; no primitive-level or deterministic operations | DESIGN.md |
| [ ] | D8.1 | 8 | Draft wire IDs at 1.0 (Q25) | Recognized forever; opening moves behind a legacy feature after the migration tools have shipped | DESIGN.md |
| [ ] | D8.2 | 8 | External audit | Required for 1.0, if funded | README.md |

## Standards

The state of every standard, draft, codepoint and crate version the project depends on is kept in [docs/STANDARDS.md](docs/STANDARDS.md), the only copy. It replaced the snapshot that was here (Phase 0 task 1a).

## Algorithm track: adding or changing an algorithm

Use this checklist for every new KEM, KDF, AEAD, signature or combiner, and for every draft-to-final codepoint change. If an addition needs anything beyond these steps, that is a sign the agility design has a gap. Fix the design first.

- [ ] The standard (or draft version) is recorded in `docs/STANDARDS.md` with the date it was checked.
- [ ] A registry entry: ID (official, or private-use if a draft), sizes, PQ/hybrid/classical flag, status, source.
- [ ] Implemented in at least one backend. Other backends return "unsupported" until they catch up.
- [ ] Upstream KATs added to `tests/vectors/` with provenance; the conformance matrix updated.
- [ ] Golden vectors generated for every suite and stanza that use it.
- [ ] No change to the wire-format parser. If one was needed, stop and write a design note first.
- [ ] A U10 migration run (rotate a demo tenant onto the new algorithm and rewrap) passes.
- [ ] For a draft-to-final change: the new ID is added, the old ID is set to decrypt-only, and the old golden vectors still open.
- [ ] CHANGELOG entry.

**Triggers to watch** (checked against `docs/STANDARDS.md` at least quarterly): final RFCs for X-Wing and HPKE-PQ; the HPKE revision that replaces RFC 9180; errata or revisions to FIPS 203/204; security advisories for any backend crate; the HQC FIPS; the FN-DSA FIPS; LAMPS composite signatures; the COSE PQ drafts; any cryptanalysis result that changes the status of an algorithm we ship.

## Phase 0 tasks

**Exit criterion:** ML-KEM, X-Wing, AEAD, HKDF and HMAC KATs pass in CI on one backend, behind the L0 traits and the registry, and `examples/kem_roundtrip.rs` runs.

### A. Decisions

- [x] **1. POC backend: RustCrypto.** Done 2026-12-10: all revision-11 X-Wing vectors pass; pins and reasons in [STANDARDS.md](docs/STANDARDS.md#crates-the-rustcrypto-backend).
  - Pure Rust; builds for `no_std` and WASM.
  - Has `ml-kem`, `aes-gcm`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2` and an `x-wing` crate.
  - The `x-wing` crate says it implements draft 06 and the draft is now at revision 11. Run the revision-11 test vectors against it. If they pass, record that in the registry source field; if not, X-Wing is "unsupported" on this backend until they do.
  - Pin exact versions of the crypto crates in `Cargo.lock` and read their changelogs for security fixes before choosing. Prefer releases at least a week old unless a newer one is a security fix.
- [x] **2. Backend-selection rule.** Done 2026-12-10: `afterq::backend()` and `afterq::backend_info()`; `cargo xtask features` proves the failure cases. Exactly one backend feature is enabled at a time. Any other combination fails the build with `compile_error!`, so `fips` builds can't silently fall back to another library.
  - Decide whether `afterq` has a default backend feature. Proposed: `rustcrypto` is the default, and other backends need `default-features = false`.
  - CI tests each backend on its own and never uses `--all-features`. Set `[package.metadata.docs.rs]` to one backend.
  - Add `backend_info()` (library name and version, module name, version and build configuration, algorithms served) so embedders can assert what they got. It reports facts and makes no compliance claim.
- [x] **1a. Minimal `docs/STANDARDS.md`.** Done 2026-12-10. Move the standards snapshot into it and delete the table here. Record, for everything Phase 0 pins: document and revision, codepoints taken from it, the crate and exact version that implements it, the vector source, and the date checked. The first KATs and the registry's source fields point at this file.
- [x] **3. Crate name.** Done 2026-12-10: the name is **AfterQ** / `afterq`. A maintainer confirmed by hand (not from tooling, so the name is not sent to outside services) that `afterq` is free on crates.io, PyPI and npm and usable as a brand. Still to do at the MVP: reserve the name once there is something worth publishing.

### B. Repository and open-source hygiene

- [x] **4. `git init`, plus `LICENSE-MIT`, `LICENSE-APACHE`, `README.md`** with the "experimental, unaudited" notice, and `CONTRIBUTING.md`. Copyright holder: "The AfterQ Contributors".
- [x] **5. A stub `SECURITY.md`** (how to report a vulnerability privately via GitHub security advisories) and `CHANGELOG.md` (Keep a Changelog format).
- [x] **6. Cargo workspace** following the layout above, starting with `afterq-core`, `afterq-backend-rustcrypto`, `afterq` and `xtask`. Also `afterq-kat` (the KAT harness, reused by every backend) and `afterq-examples` (the demos). All crates are `publish = false` at version 0.0.0 until the MVP.
  - `afterq-core`: `#![no_std]` with `alloc` behind a feature, and `#![forbid(unsafe_code)]`.
- [x] **7. Tooling.** `rust-toolchain.toml` with a pinned toolchain (1.100.0) and an MSRV (1.88, set by `sha2`; see D0.4); `rustfmt` and `clippy` configuration with warnings treated as errors; `cargo-deny` (advisories, licences, sources); a committed `Cargo.lock`; a `justfile`.

### C. L0 traits and shared types

- [x] **8. Secret types.** Implement `Zeroize` and `ZeroizeOnDrop`; redact `Debug` output; use constant-time equality via `subtle`. No `Clone`, `Serialize` or `Display` on secret types unless a caller asks for bytes explicitly. Seed sizes come from the registry (64 bytes for ML-KEM, 32 bytes for X-Wing), never from constants in L1 or L2.
- [x] **9. Error type.** Single and opaque, so that it can't act as an oracle. Usage errors that depend only on public input (unsupported algorithm, malformed public key, policy refusal) may be distinct; anything that depends on secret data or on a decryption result may not.
- [x] **9a. Paper check of the traits against the other two backends.** Done 2026-12-10: [docs/backend-api-check.md](docs/backend-api-check.md). Before writing the traits, read the current `libcrux` and `aws-lc-rs` KEM, AEAD, HKDF and HMAC APIs and write a short note in `docs/` answering: can each one generate a key from a seed, import a stored key, encapsulate with injected randomness, and run on `no_std`? `aws-lc-rs` is known to encapsulate with its own RNG only and to import decapsulation keys from raw key bytes. The traits in tasks 10–11 must be implementable by all three on paper. This costs hours now and saves a trait redesign in Phase 3.
- [x] **10. `Kem` trait.** Key generation from the backend's RNG, and from a seed where the backend supports it; `encap` using the backend's RNG; `decap`; public-key parsing that validates the key; associated size constants. Deterministic `encap` with injected randomness is a separate optional capability (for KATs and golden vectors), not a required method, and is not reachable from the public `afterq` API.
- [x] **10a. Object-safe `dyn` versions of the traits**, with runtime sizes, so the reader can pick algorithms from header bytes. Check it now with two KEMs (ML-KEM-768 and X-Wing) behind one `dyn` interface.
- [x] **10b. Algorithm registry** in `afterq-core`: an ID enum per primitive kind with codepoint, sizes, PQ/hybrid/classical flag, status (`Experimental`/`Recommended`/`Deprecated`/`Forbidden`) and a source reference. Each entry has a wire ID and, where HPKE uses the algorithm, a separate HPKE ID. Payload profiles (KDF, payload AEAD, header MAC) and suites (a profile plus writer defaults) are registry data. Reserve a private-use range and a GREASE range. Implemented as a `u16` newtype per kind rather than an enum, so unknown and GREASE identifiers from a header can be held, compared and skipped (D0.7).
- [x] **11. `Aead`, `Kdf`, `Mac`, `Hash`, `Rng` and `Sig` traits.** `Aead`: in-place seal and open. `Kdf`: two-stage (HKDF extract and expand) and room for one-stage (SHAKE) KDFs. `Mac`: HMAC with constant-time verify. `Hash`: SHA-256/384. `Rng`: the backend's generator, caller-supplied on `no_std`. `Sig`: the trait only for now (ML-DSA comes in Phase 4).

### D. Backend, KATs and first demo

- [x] **12. RustCrypto backend.** ML-KEM-768/1024, X-Wing, AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, HKDF-SHA256/384, HMAC-SHA256/384, SHA-256/384.
- [x] **13. KAT harness** in `tests/vectors/`, driven by registry IDs so new algorithms plug in without changes to the harness. Each file records where it came from (URL and commit or date). Sources: NIST ACVP-Server JSON (ML-KEM), Wycheproof (ML-KEM edge cases, AEADs, HMAC), the X-Wing draft's vectors, RFC 5869 (HKDF) and RFC 4231 (HMAC). The runner is generic over the traits so every Phase 3 backend reuses it. Run it with `cargo xtask kat`. Done 2026-12-10 in `crates/afterq-kat`: 2,851 checks pass; also NIST CAVP SHA-2 vectors; every file is pinned by SHA-256 in `tests/vectors/manifest.json`, and mutation tests prove the harness reports a wrong answer.
- [x] **14. Negative tests.** A tampered ML-KEM ciphertext gives the implicit-rejection key, not an error; an ML-KEM encapsulation key with out-of-range coefficients is rejected at parse time; a bad AEAD tag fails and leaves no plaintext in the caller's buffer; wrong lengths are rejected.
- [x] **15. Demo.** `examples/kem_roundtrip.rs` prints key and ciphertext sizes and timings. `cargo xtask bench` writes `docs/benchmarks.md`. Changed from criterion to a dependency-free `harness = false` benchmark, to keep the dependency tree to the crypto crates; criterion can return if statistical rigour is needed.

### E. CI

- [x] **16. GitHub Actions.** `.github/workflows/ci.yml`; every step also runs locally through `cargo xtask ci`. First green run on GitHub: 2026-12-10.
  - `fmt`, `clippy` and `test` on stable and on the MSRV.
  - `cargo-deny`. Actions are pinned by commit hash and the workflow token is read-only.
  - A `no_std` build (`thumbv7em-none-eabihf`) and a `wasm32` check.
  - Every `examples/` binary runs.
  - Add the real build, test and single-test commands to `AGENTS.md`. (Done.)

### Order

1. Tasks 1–5, with 1a as soon as task 1 has chosen versions. Confirm decisions D0.1–D0.8 as their tasks are done.
2. Task 9a, then tasks 6–7 alongside tasks 8–11 (including 10a–10b).
3. Task 12, then tasks 13–15.
4. Task 16 starts once the skeleton exists and ends up enforcing everything above.

## Phase 1 tasks

**Exit criterion:** [gate G1a](#phase-1-gate-g1-before-the-first-golden-vector-is-committed) passed, with its findings recorded (G1b, the expert review, is non-blocking); one-shot `seal`/`open` round-trips for the `Default` suite, attached and detached; HPKE passes published vectors; the GREASE tests pass; every must-reject vector is refused; the header parser and `open` are being fuzzed; `examples/hello_seal.rs` runs in CI.

Code may be written against the proposed answers once they are recorded in SPEC.md. No golden vector is committed until G1 has passed.

### A. Spec, threat model and decisions (gate G1)

- [x] **1. Extend `docs/STANDARDS.md`.** Add, with the revision and date checked: RFC 9180 (HPKE base mode, key schedule, single-shot API) and where its test vectors come from; the source of the HPKE-PQ vectors for ML-KEM and X-Wing; the STREAM construction (Hoang, Reyhanitabar, Rogaway and Vizár, 2015) and the Tink streaming-AEAD nonce layout the chunk nonce follows; and the COSE documents (RFC 9052, RFC 9053, the COSE-HPKE and PQ-KEM drafts), recorded now for Phase 6 but not implemented. Done 2026-12-11: RFC 9180 and draft-ietf-hpke-hpke-06; both HPKE vector sources; STREAM, with Hoang and Shen's analysis of Tink; the Tink nonce layout; draft-irtf-cfrg-aead-limits-13; the COSE documents (RFC 9052/9053, draft-ietf-cose-hpke-27, draft-ietf-cose-hpke-pq-pqt-01, draft-ietf-cose-pqc-kem-01); watch-list entries.
- [x] **2. Threat model v0** in `docs/THREAT_MODEL.md`: a page on assets, adversaries and non-goals, starting from [DESIGN.md › Security scope](docs/DESIGN.md#security-scope). Records D1.9 (L1 gives identity through the context and no freshness or rollback protection). Written before SPEC.md is finished, because it decides format questions. Done 2026-12-11: [THREAT_MODEL.md](docs/THREAT_MODEL.md) v0, recording D1.9.
- [x] **3. `docs/SPEC.md` v0: structure and encoding.** The byte layout of the fixed header, `header_len`, stanzas, extensions, `header_mac`, payload and the trailer reservation. Records D1.1 (encoding, ordering, duplicates, the single version indicator), D1.2 (every work and size limit, per profile where it varies), D1.6 (rewriter rules for unknown stanzas and extensions), D1.7 (detached and attached placement; the padding extension) and D1.10 (confirming Q1, Q2, Q4, Q5, Q6). Every "must reject" rule is numbered so tests and vectors can cite it. Done 2026-12-11: [SPEC.md](docs/SPEC.md) § 1–5 and § 7–12; rules R1–R25 with their error classes.
- [x] **4. SPEC.md v0: the transcript.** The exact KDF labels and their inputs (fixed header, context with its length prefix), the `header_mac` input (every byte before it, including `header_len`), HPKE `info` and `aad`, and the final-chunk framing with byte examples for an empty, a short-final and an exactly-full payload, each with and without a trailer, for a reader that cannot seek. Records D1.3, D1.4 and D1.5, and the commitment claim in DESIGN.md. Write it so it can be read on its own as the review packet (a few pages). Drafted 2026-12-11: SPEC.md § 6 and § 4.2, with seven questions for the reviewer (§ 6.8). DESIGN.md's commitment claim points there.
- [x] **5a. AI review of the transcript and the Phase 1 code (G1a).** Record the reviewer, the date and the outcome next to D1.3–D1.5, and change SPEC.md and DESIGN.md for any finding. **Done 2026-12-11:** two AI review passes over `1a134ed`; 11 findings, none changing the wire bytes. Fixed: the one-shot `open` preflight, HPKE `export` lengths and the `test-support` feature, the rule order with three mixed-failure vectors, the error boundary after the first unwrap, the commitment, timing and identity wording, a decoy-DEK vector. Deferred to Phase 2: the bounded non-seeking reader, D2.6, the `key_id` question, fuzz and benchmark gaps. Record: [docs/reviews/g1a.md](docs/reviews/g1a.md).
- [ ] **5b. non-blocking. Expert review of the transcript (G1b).** The packet (SPEC.md § 6, § 4.2 and the reviewer questions in § 6.8, with the G1a record) goes to a human expert reviewer. Vectors stay provisional and registry assignments unfixed until this is done. Tracked in the G1b list above.
- [x] **6. Shape of `open` (D1.8)** in DESIGN.md: the context parameter, the non-exhaustive policy struct (with few fields now, room for minimum status, budgets and an expected signer later), the three levels of "opened", and the three public-input error classes (format unknown, backend unable, policy refuses), separate from the single opaque decryption error. Done 2026-12-11: DESIGN.md › Opening. Beyond the three classes, two more public errors: `Malformed` and `NoRecipient` (see the review list below).
- [x] **7. Registry assignments for the format.** Stanza type IDs (HPKE first), extension type IDs (padding first), payload profile IDs and suite IDs, plus GREASE values for stanza and extension types. Update the registry table in STANDARDS.md. The D0.7 assignments become fixed for `PQE1` at G1 (draft algorithms keep their private-use IDs). Done 2026-12-11: stanza type `0x0001` HPKE; extension types `0x0001` padding and `0x8002` trailer; suite IDs `0x0001`–`0x0004` (not on the wire); GREASE for the new kinds; table in STANDARDS.md. Fixed when G1 passes.

### B. HPKE

- [x] **8. HPKE base mode, implemented once over the L0 traits** (RFC 9180 §5.1 and the single-shot API, §6.1). KEM, KDF and AEAD come from registry IDs and the `dyn` traits; nothing is hard-coded. It lives in L1 and imports no crypto library. Deterministic encapsulation for tests goes through `afterq_core::hazmat` only. Done 2026-12-11: `afterq::hpke`, public and low level: key schedule, single-shot and context APIs, secret export.
- [x] **9. HPKE vectors.** Add the HPKE-PQ vectors for ML-KEM-768, ML-KEM-1024 and X-Wing to `tests/vectors/` with provenance, regenerate the manifest, and run them in `cargo xtask kat` on every backend. Decide in this task whether RFC 9180's own vectors are worth a test-only DHKEM(X25519); if so, it stays out of the sealing registry and is not reachable from `afterq`. Done 2026-12-11: the HPKE-PQ-05 vectors (KEM checks for all three KEMs; key schedule, encryptions and exports where the KDF and AEAD are registered) and RFC 9180's vectors (8 base-mode vectors, checked from `shared_secret`). Decided: no test-only DHKEM(X25519), because the RFC vectors need no KEM to test the key schedule.

### C. L1 envelope

- [x] **10. Header parser and serializer.** Strict and allocation-bounded: every length is checked against a SPEC limit before anything is allocated, and anything SPEC.md doesn't define is rejected. Typed stanzas, TLV extensions with a critical bit, the maximum header size. Unknown stanza types and non-critical extensions are kept as opaque bytes and skipped, so a new algorithm or stanza type never changes the parser. No crypto in the parser. Done 2026-12-11: `afterq::format`, rules R1–R16, with a test per rule and for every truncation.
- [x] **11. Key schedule and `header_mac`,** exactly as SPEC.md writes them, with constant-time MAC verification. Subkeys are zeroizing secret types. Done 2026-12-11: `crates/afterq/src/schedule.rs`; subkeys are zeroizing `SecretVec`s; the MAC is verified with the backend's constant-time check.
- [x] **12. Chunked payload (STREAM).** Chunk nonce `prefix ‖ counter ‖ last_flag`, AAD = fixed header, in-place AEAD in one reused chunk buffer; the final-chunk framing from D1.5; the per-profile byte and chunk limits. The counter state can be injected in tests, so the limits are tested without large inputs. A payload smaller than one chunk takes a one-allocation fast path over the same bytes. Done 2026-12-11: `crates/afterq/src/stream.rs`. One-shot sealing and opening work in place in the output buffer, with one allocation of a known size; the non-seeking reader of D1.5 is implemented and tested with trailers, for Phase 2's streaming API. G1a: it reaches the right split but does not keep the `F + T + 1` memory bound, so Phase 2 rewrites it before streaming is built on it; one-shot `open` now checks R25 before it reserves.
- [x] **13. Recipient keys.** Key generation from the backend's RNG and from a seed, public-key parsing with validation (the FIPS 203 encapsulation-key check for ML-KEM), and the standalone `key_id` (first 16 bytes of SHA-256 of `algorithm ID ‖ public key`). Seeds and sizes come from the registry. Done 2026-12-11: `SecretKey` and `PublicKey`.
- [x] **14. One-shot `seal` and `open`.** A suite, one recipient, the caller context and (for `open`) the policy struct, from the first commit. Both attached (`header ‖ payload`) and detached (header and payload as separate byte strings) forms, so Phase 4 needs no format or API change. `open` follows [DESIGN.md › Opening](docs/DESIGN.md#opening) step by step and verifies `header_mac` before it releases any plaintext. The writer emits one stanza; the reader handles any recipient count up to the SPEC limit. `Default` is the suite that must work; other suites stay registry data until Phase 2. Done 2026-12-11: `seal`, `seal_detached`, `open` and `open_detached`. Every suite round-trips, not only `Default`. Sealing with an `Experimental` suite needs no opt-in yet (D2.1).

### D. Tests, golden vectors and fuzzing

- [x] **15. GREASE tests.** An unknown stanza type is skipped, an unknown non-critical extension is skipped, an unknown critical extension is rejected, an unknown suite or profile fails cleanly with the "format unknown" error. Done 2026-12-11: unit tests in the format and envelope modules, and the `grease` golden vector.
- [x] **16. Must-reject tests,** one per numbered SPEC rule, at least: oversized `header_len`, out-of-range `chunk_log2`, a reserved flag bit set, an unknown critical extension, a bad `header_mac`, a truncated payload, swapped chunks, an empty final chunk after a non-empty payload, trailing bytes, a wrong context, and two complete objects swapped under one key. Plus the D1.5 byte examples as positive and negative cases. Done 2026-12-11: a unit test per rule, and a golden vector per rule except R18 `Unsupported`, R20's one-stage-KDF case and R25, which can't be built in this release (SPEC.md § 8). Includes the D1.5 byte examples and two objects swapped under one key.
- [x] **17. `cargo xtask vectors`.** Regenerates `tests/vectors/pqe1/` deterministically from fixed seeds and a fixed RNG through `hazmat`: positive vectors for each suite the backend serves, attached and detached, and a must-reject vector for every rule in task 16. `cargo xtask vectors --check` regenerates and diffs, and runs in `cargo xtask ci` and CI. The manifest records the vectors as **provisional** until 0.1 (D2.5). Std-only, like the rest of xtask. Done 2026-12-11: the generator is a test in `crates/afterq/src/golden.rs`, because deterministic sealing needs crate-internal code; every vector is opened and checked as it is generated, and the KAT harness re-derives each positive vector's transcript independently. The vectors themselves are committed separately, as provisional (see the note under Order).
- [x] **18. Fuzz targets** for the header parser and for `open` on arbitrary bytes, seeded from the golden vectors, with a short time-boxed CI job. Proposed: a `fuzz/` crate with `cargo-fuzz` (needs nightly and `libfuzzer-sys`), kept outside the workspace so it adds nothing to the main lockfile. That is a new dependency, so confirm it before adding. **Done 2026-12-11:** a std-only mutation fuzzer (`cargo xtask fuzz`, `crates/afterq-kat/src/fuzz.rs`), seeded from the golden vectors and from objects sealed at start-up, runs for 20 s in `cargo xtask ci` and as a 120 s CI job; it checks for panics and that `open` accepts only unchanged objects. It is not coverage-guided. Decided: keep the std-only fuzzer for now (no new dependency); coverage-guided fuzzing (`cargo-fuzz`) is reconsidered in Phase 8.

### E. Demo and docs

- [x] **19. `examples/hello_seal.rs`.** Generate a key, seal a message with a context, open it, show that the wrong context fails, and print the envelope's size breakdown (fixed header, stanza, MAC, tag). Runs in `cargo xtask examples`; add a `just` alias. Done 2026-12-11.
- [x] **20. Annotated hexdump** of a `PQE1` header in SPEC.md, generated from a golden vector by `cargo xtask vectors` so it can't drift from the bytes. Done 2026-12-11: SPEC.md § 13, generated from the `default/attached` vector, with the inputs and intermediate values; `cargo test` checks it.
- [x] **21. Housekeeping.** Add the `xtask vectors` and fuzz commands to the Commands section of `AGENTS.md`; update the README's "Try it" section and phase table; add CHANGELOG entries. Done 2026-12-11.

### Order

1. Tasks 1–2, then 3–4. Send task 5 for review the moment task 4 is drafted, and do 6–7 while waiting.
2. Tasks 8–9 (HPKE) can run alongside A: they depend on RFC 9180, not on the transcript decisions.
3. Tasks 10–14 once the decisions they depend on are recorded in SPEC.md, with tests 15–16 written next to the code.
4. Tasks 17 and 20 commit vectors and the hexdump only after G1 has passed (task 5 done). Task 18 can start as soon as task 10 exists.
   **Deviation, 2026-12-11, accepted by the maintainer:** the golden vectors and the generated hexdump were committed before G1, marked **provisional** in the vector file, the manifest and SPEC.md, in a commit of their own that can be dropped. Without it, `cargo test` accepts the absence (the SPEC.md block then holds a placeholder). The reason: the vectors are the most direct way for the reviewer to check the transcript, and the KAT harness already re-derives the transcript from them. If review changes the transcript, `cargo xtask vectors` regenerates them.
5. Tasks 19 and 21 close the phase.

### Review and validation list (Phase 1)

Open items, as of 2026-12-11. Items marked **G1b** need a human expert and have `help wanted` issues; the rest are maintainer decisions or later-phase work.

1. **G1b. Transcript review (task 5b).** ([#3](https://github.com/samkerrcode/afterq/issues/3)) SPEC.md § 6 and § 4.2, with the questions in § 6.8: the commitment argument, binding the context only through the key schedule, the HPKE `aad` refinement, the trailer framing ([#4](https://github.com/samkerrcode/afterq/issues/4)), the AEAD limits in the multi-key setting, cross-object effects of a DEK holder, and the public `NoRecipient` error.
2. **Golden vectors before G1:** kept, provisional (decided 2026-12-11).
3. **`cargo-fuzz`** (task 18): not added for now (decided 2026-12-11); reconsidered in Phase 8.
4. **G1b. Error classes** (D1.8): ([#6](https://github.com/samkerrcode/afterq/issues/6)) `Malformed` and `NoRecipient` were added beyond the three public classes. Check that the public errors are the right granularity, and that errors before the first unwrap depend only on public data. G1a fixed the rule order in SPEC.md § 8 and made every error after the first unwrap `Crypto` by construction.
5. **Sealing with `Experimental` suites** is not gated yet; every suite is `Experimental` because every KEM is. D2.1 decides the opt-in in Phase 2.
6. **Registry assignments** for stanza, extension and suite IDs become fixed when G1b passes (G1a did not fix them).
7. **G1b. AES-256-GCM limit**: ([#5](https://github.com/samkerrcode/afterq/issues/5)) 2^38 bytes per object from the single-key bound (SPEC.md § 9); confirm against the multi-key analysis.
8. **Fuzzing depth**: mutation-based only; findings so far: none. Coverage-guided fuzzing and a committed corpus are Phase 8.
9. **G1b. Threat model v0** ([#7](https://github.com/samkerrcode/afterq/issues/7)) (THREAT_MODEL.md): are the claims and non-goals right for an envelope format?
10. **G1b. A second implementation** ([#8](https://github.com/samkerrcode/afterq/issues/8)) of SPEC.md, written from the spec alone in another language, that opens and refuses the golden vectors as declared. This tests the spec, not only the code.

## Phase notes (beyond Phase 1)

Expand each of these into a task list when its phase starts.

- **Phase 1.** Expanded into [Phase 1 tasks](#phase-1-tasks).
- **Phase 2.** **First tasks, from the G1a review** ([record](docs/reviews/g1a.md)): (1) rewrite the non-seeking reader (`stream::Framer`) to consume input incrementally and hand out frames through a callback or pull interface with bounded lookahead, keeping the wire framing; test the same input fed byte by byte, in irregular pieces and as one slice, checking outputs and peak retained storage; (2) decide D2.6 with the recipient rules; (3) settle the `key_id` draft-to-final question before D2.2 is recorded; (4) add fuzz targets for the new reader, `PublicKey::from_bytes`, and the key-file and armor parsers as they arrive; (5) take a `seal`/`open` benchmark baseline before multi-recipient work changes the header path; (6) examples show an unambiguous encoding of application fields inside the context (for example length-prefixed tenant and object ID), because the context's own length prefix cannot repair an ambiguous concatenation. Then: enforce the work budgets (candidates per hint, unwrap attempts) and look keys up by index. Build the U11 demo and the small-message benchmark (envelope bytes and one-shot latency for 256 bytes at 1 and 4 recipients). Add the algorithm-status policy: sealing with `Experimental` or `Deprecated` needs an explicit opt-in, and `afterq inspect` shows the status of every algorithm in a file. The CLI is the main demo tool and the first thing I'd use day to day (U1). Keep it thin, with all logic in the library. Key files use a simple armored format with a key fingerprint. Secret key files are created with owner-only permissions and are never overwritten without a flag. `open` writes to a temporary file and renames on success, so a truncated or tampered input never leaves partial plaintext at the destination. The streaming API documents that plaintext is provisional until `finish` returns. Record demos with [VHS](https://github.com/charmbracelet/vhs) `.tape` files so they can be regenerated.
- **Phase 3.** The conformance matrix is the deliverable. Each cell (backend, algorithm, vector set) has an expected result written down first: pass, "unsupported", or open-only. Any other difference between backends is a bug in one of them or in the traits. The `aws-lc-rs` FIPS build needs CMake, Go and Clang, so run it in a CI container image. Backends that can't do deterministic encapsulation are checked by opening the committed golden vectors and by cross-backend round-trips (seal on one, open on another), not by byte-identical sealing. Decisions D3.1–D3.5 are made here.
- **Phase 4.** Pass gate G4 before writing keyring code. Implement the [rewrap procedure](docs/DESIGN.md#l2-keyring-and-lifecycle) exactly: verify the complete old header, enforce policy on the whole resulting recipient set, verify the new header, publish conditionally. The rotation tests include two concurrent rotations, a writer still sealing to the old public key, and a restart after a write conflict. The rotation benchmark reports objects per second, header bytes, payload bytes read, root-provider calls, retries and peak memory. Stored keys carry algorithm IDs; rotation may change algorithm; `rewrap` (header only) and `re-seal` (new DEK, full rewrite) are separate commands. The U4 demo stores headers detached from payloads and should print something like `rewrapped 10,000 objects: header bytes rewritten 18 MB, payload bytes read 0`. That number is the headline result of the project, and it is only true for detached headers; the demo should also show the attached case honestly. Also in this phase: the `Compromised` state, which routes to re-seal; atomic per-object rewrap with a crash-injection test; deletion of old headers after a rewrap commits; the hash-chained audit log; and a check that refuses a classical asymmetric root key.
- **Phase 5.** Use `docker-compose.yml` with `vault server -dev`, LocalStack (KMS) and SoftHSM2. Integration tests are behind an `integration` feature and run in a separate CI job. Each provider implements only the capabilities it really has (`KeyStore`, `RootWrap`, `Signer`), and the tests are written per capability.
- **Phase 6.** Signatures record the signature algorithm ID and go in a trailer after the last chunk, covering the fixed header and the payload but not the stanzas, so that they survive rewrap and a recipient can't swap the payload ([DESIGN.md](docs/DESIGN.md#native-wire-format), open question 13). Get this construction reviewed before implementing it; it is the part of the project closest to new cryptography. Whether a signature is required, and from whom, comes from the caller's open policy; test that an unsigned but otherwise valid file fails when a signer is required. Ship ML-DSA plus SLH-DSA to prove that a second signature algorithm needs no format change. Independent PQ COSE implementations are scarce. If none can be used, write a small, separate decoder in Python in `interop/` that uses its own crypto libraries and only the spec, and test against that.
- **Phase 7.** The WASM page in `web/` builds with `wasm-pack` and deploys to GitHub Pages. It is the most shareable demo. Python bindings ship with `examples/python/demo.ipynb`.
- **Phase 8.** Constant-time checks use `dudect-bencher` or valgrind/ctgrind-style taint checks on the secret-dependent paths in our own code. Backends are trusted only to the extent their upstream projects claim.
