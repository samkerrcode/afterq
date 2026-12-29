# Roadmap

This file is the source of truth for **what gets built, in what order, and how far along it is**. The architecture and design rationale are in [docs/DESIGN.md](docs/DESIGN.md). The wire format is in `docs/SPEC.md` once Phase 1 writes it. Tick checkboxes here as tasks finish. A box marked **non-blocking** (an expert sign-off, tracked as an `expert-review` issue) does not hold its phase open. Dates are the maintainer's local date.

## Project framing

- **Open source, R&D first.** The main goal is to learn and experiment. The second goal is a library solid enough to embed in my other projects. Every phase has to produce something usable on its own, so the project is worth having even if it stops partway.
- **Self-contained.** Every test, example and demo runs from a clean clone with `cargo` plus, for a few demos, Docker. No cloud accounts, no hosted services and no secrets. External systems (Vault, KMS, HSM) run as local emulators from `docker-compose.yml`. Test vectors are committed to the repo with a note of where each came from.
- **Demo-driven.** Each phase ends with a demo: a runnable example, a script, or a recorded terminal session/GIF in `docs/demos/`. "Done" means the demo runs in CI, not just that the code compiles.
- **Honest about assurance.** Releases stay at `0.x` and carry an "experimental, unaudited" notice until the external audit in Phase 8. That audit is optional for an R&D project and is the only thing that gates `1.0`.
- **Licence:** `MIT OR Apache-2.0`, as is usual for Rust crates. Embedding it in other projects, open or closed, is then straightforward.
- **Focus on the lifecycle.** What sets the project apart is not the number of algorithms but routine rotation that reads no payload bytes (U4) and explicit migration between algorithm generations (U10), on an envelope that stays readable for years. Out of scope: session protocols, general-purpose primitives, cloud integrations without a local emulator, a complete secrets-management platform, more bindings than can be maintained, and algorithms with no concrete migration or interoperability need ([pre-0.1.1 review](docs/reviews/pre-0.1.1.md)).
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
| **U1** | **Harvest-now-decrypt-later protection for archives.** Encrypt backups and tarballs to a PQ key, age-style. | Ph 1–2 | `demos/archive.sh` and `examples/archive_stream.rs`: a multi-GB constant-memory run; CLI recording |
| **U2** | **Team file sharing.** One file sealed to several recipients, with the PQ-recipient rule enforced. | Ph 2 | `demos/multi-recipient.sh` |
| **U3** | **Tamper evidence.** Show that flipped bytes, truncation and chunk reordering are each detected. | Ph 2 | `demos/tamper.sh`, plus a GIF |
| **U4** | **Multi-tenant SaaS data at rest.** A per-tenant KEK, a per-object DEK, rotation and header-only rewrap over an object store. | Ph 4 | `examples/saas-tenants`: 10k objects in a local directory "bucket", rotation, then a report of bytes read and written |
| **U5** | **Root key in a KMS/HSM.** The same keyring with the root in Vault, a KMS or a PKCS#11 token. | Ph 5 | `just demo-vault`, `just demo-kms`, `just demo-hsm` (Docker emulators) |
| **U6** | **Secrets in git.** Encrypt config files per environment and rotate without re-sharing (a sops-like workflow). | Ph 4, 7 | `examples/git-secrets` |
| **U7** | **Browser-side end-to-end encryption.** Encrypt a file in the browser and decrypt it with the CLI, and the other way round. | Ph 7 | Static page in `web/`, published on GitHub Pages |
| **U8** | **Constrained devices.** A `no_std` device seals telemetry to a server key. | Ph 3 | `examples/embedded` running under QEMU (`thumbv7m`, no hardware needed) |
| **U9** | **Cross-language interop.** COSE_Encrypt messages produced in Rust and opened in Python, and the other way round. | Ph 6–7 | `interop/` test plus a Python notebook |
| **U10** | **Algorithm migration.** Move a tenant from X-Wing to another KEM (e.g. ML-KEM-1024, or HQC once available) by rotating and rewrapping, without touching payloads. Old readers still open files that carry a stanza type they don't know. The demo also shows the limit: rewrap doesn't protect objects whose old headers were already copied, so it ends with a re-seal of one object ([DESIGN.md › L2](docs/DESIGN.md#l2-keyring-and-lifecycle)). | Ph 4, A | `examples/algorithm-migration`: before/after `afterq inspect` output, plus a bytes-rewritten report |
| **U11** | **Store-and-forward application messages.** Seal a small event to one or more known recipient keys, pass it through a queue or database, and open it only for the expected tenant and purpose. Not a chat, TLS or SSH replacement ([DESIGN.md](docs/DESIGN.md#small-messages-and-what-the-envelope-is-not)). | Ph 1–2 | `examples/queue_message.rs`: a 256-byte event through a local directory queue; opening with the wrong context fails; the application drops a duplicate by its message ID; a table of envelope bytes and latency at 1 and 4 recipients |

## Phases

Effort is given in full-time weeks for one engineer who knows Rust and crypto. For part-time R&D, multiply by 2–3. Verification and review set the pace, not writing the code.

| # | Phase | Demo / deliverable | Done when | Effort |
|---|---|---|---|---|
| 0 | Workspace, L0 traits (typed + `dyn`), **algorithm registry**, **one** backend (RustCrypto), KAT harness, repo hygiene, **paper check of the traits against libcrux and aws-lc-rs**, **minimal `docs/STANDARDS.md`** | `cargo xtask kat` report; `examples/kem_roundtrip.rs`; first benchmark table | ML-KEM, X-Wing, AEAD, HKDF and HMAC KATs pass in CI; every pinned standard and crate is in STANDARDS.md | 1–1.5 wk |
| 1 | **`docs/SPEC.md` v0** and **threat model v0** first, then L1 one-shot `seal`/`open` with caller context, HPKE over the L0 traits, `Default` suite, single recipient, native wire format with typed stanzas + extensions, attached and detached headers | `examples/hello_seal.rs`; golden vectors for `PQE1` (positive and must-reject); an annotated hexdump of a header in the spec | [Gate G1](#decisions-by-phase) passed, including independent review of the transcript; round-trips work; HPKE passes published vectors; the header parser is being fuzzed; GREASE tests pass | 3–4 wk |
| 2 | Streaming `Sealer`/`Opener` with a verified-output path, multiple recipients, PQ-recipient rule, `Cnsa2` + `DefaultXChaCha`, algorithm-status policy, work budgets, armor, **minimal CLI** (`keygen`, `seal`, `open`, `inspect`) | U1, U2, U3 and U11 demos; VHS recordings in `docs/demos/`; small-message benchmark table | [Gate G2](#decisions-by-phase) passed; tamper and object-swap tests fail as expected; a 4 GiB file decrypts with flat RSS (checked in CI with a smaller file) | 2–3 wk |
| **MVP** | **`afterq` 0.1 on crates.io: library + CLI** | README quick-start that works, with the scope and non-goals stated | | **~1.5–2 months** |
| 7A | **Python package** (`afterq` on PyPI), brought forward from Phase 7: a small binding over the published Rust `afterq` 0.2.x (D7.1-Py, D7.2-Py; [#58](https://github.com/samkerrcode/afterq/issues/58)) | `examples/python/demo.ipynb`: keys, several recipients, context, files, and a file exchanged with the CLI | `pip install afterq` works on every listed platform; every `PQE1` golden vector the package's API can express gives its expected result, and every other one is listed with a reason; the notebook's code runs in CI | 2–3 wk |
| 3A | **Second backend** (`libcrux`) and the backend capability matrix (D3.1–D3.3; D3.5 for `libcrux`) | Conformance matrix (backend × capability × algorithm × vector, each cell with an expected result) in CI for two backends; cross-backend round trips; key export and import between builds | Every matrix cell gives its expected result: pass, "unsupported", or open-only; CI fails on any unexpected change; key portability between the two backends is stated and tested; the claim for `libcrux` is in STANDARDS.md | 3A–3C together: 2–4 wk |
| 3B | Remaining backend coverage: `aws-lc-rs`, including its FIPS build (D3.4; D3.5 for `aws-lc-rs`) | The matrix for three backends; `backend_info()` per build | As 3A, for every backend; the claim for each backend is in STANDARDS.md | |
| 3C | `Embedded`: `no_std` on a constrained target, with the promise D3.6 sets. Independent of 3B; may overlap Phase 4A's design | U8 under QEMU, with measured memory | U8 runs in CI within the D3.6 targets | |
| 4A | Keyring **foundations**: the L1/L2 contract (D4.8), storage consistency (D4.9), lifecycle states, keyring authority (D4.1), `KeyStore`, `RootWrap` and `Signer` traits, a file provider, a local versioned keyring | Seal and open through key versions in a local keyring | [Gate G4](#decisions-by-phase) passed before any keyring API is written, including the `PQE1` format-readiness check (D4.10); standalone-key callers unaffected | 4A–4E together: 4–6 wk, the first estimate; re-estimate after Phase 3 |
| 4B | **Rotation**: detached-object management, routine rotation (including to a new algorithm), header-only rewrap, re-seal | U4 at small scale, with a report of payload bytes read; a library-level algorithm migration (U10 at small scale) | Routine rotation by rewrap reads and rewrites zero payload bytes (detached headers); re-seal rewrites the whole payload under a new DEK; rewrap rejects a tampered header and publishes nothing (G4's rewrap tests) | |
| 4C | **Consistency**: concurrent operations, crash recovery, retirement evidence (D4.5), freshness (D4.3) | Reproducible crash-injection and concurrent-rotation tests | Every crash point D4.9 names recovers as specified; an old header restored after rotation is caught when the manifest is used; two concurrent rotations, and a writer still sealing to the old key, end in a consistent state | |
| 4D | **Authority and audit**: signed key chain, trust anchor and recovery (D4.1), signed audit log, `afterq audit verify` (D4.6) | Verifiable key history and audit demo | A restored key chain or log is caught when the expected checkpoint is supplied | |
| 4E | **Integration**: the `afterq keyring …` CLI, migration demos, scaling benchmarks | U4 (10,000 objects), U6 and the full U10: through the CLI, with `inspect` output and a migration report; rotation benchmark report | U4, U6 and U10 run in CI | |
| 5 | Stores: Vault, AWS KMS, PKCS#11 (all with local emulators) | U5 via `docker compose up` | Integration tests pass against Vault dev mode, LocalStack KMS and SoftHSM2 | ~1 wk each |
| 6 | COSE_Encrypt mode, sender signatures (ML-DSA + SLH-DSA, in a signed trailer) | U9 (Rust side); COSE golden vectors | An interop test passes against an independent implementation (see Phase 6 notes) | 2–3 wk |
| 7B | Remaining adapters: WASM, C FFI (cbindgen) | U7 web page; `examples/c/` with a Makefile | Each is built and smoke-tested in CI; the npm package is published as 0.x | 1–2 wk each |
| 8 | Hardening: constant-time tests, ACVP vectors, threat model, `SECURITY.md` complete, fuzz corpus in CI. Preparatory work runs throughout, in the assurance track | `docs/THREAT_MODEL.md`; fuzzing coverage report | Self-review checklist complete. **1.0 only after an external audit, if one is funded** | Ongoing |
| S | **Assurance track** (ongoing from Phase 3, alongside the phases): released-artifact and API compatibility, longer fuzzing, per-backend assurance, standards review, independent review | Compatibility checks in CI; each release's plan says where the expert-review issues stand | See [Assurance track](#assurance-track-ongoing) | Ongoing |
| A | **Algorithm track** (ongoing, runs alongside the phases above once Phase 1 is done): add or upgrade algorithms as standards move | A migration run for each new algorithm, by its kind (a library-level U10 run from Phase 4B, the CLI demo from 4E); updated conformance matrix | Each addition follows the [checklist below](#algorithm-track-adding-or-changing-an-algorithm) | Per algorithm |

GCP KMS and Azure Key Vault are left out of Phase 5. Neither has a good local emulator, so they would break the self-contained rule. They can be added later behind feature flags, without demos and without CI tests.

Total to a feature-complete 0.x: about **6–9 months full-time**. Phase 4 is the least certain part of that and is re-estimated when Phase 3 ends.

**Phases 3 and 4 are split** (decided 2026-12-17, [pre-0.1.1 review](docs/reviews/pre-0.1.1.md)) so that each part can be reviewed, tested and revised on its own. Phase 3A comes before any keyring work, because the backend traits are guesses until two backends implement them; 3B and 3C need not finish before Phase 4A's design starts. Each sub-phase ends with its own demo.

### Stability promises for embedding

So that other projects can depend on this crate early without it breaking under them. The rules that apply to every release from 0.1 on are below the table; the release checklist is in [docs/RELEASING.md](docs/RELEASING.md#compatibility-rules).

| From | Stable | May still change |
|---|---|---|
| 0.1 (MVP) | Semver: a patch release (0.1.x) never breaks a caller. The bytes of every released format (`PQE1`, `PQP1`, `PQS1`). We aim to keep the `seal`/`open`/`Sealer`/`Opener` signatures and the `Suite` names, but before Phase 4 they are a goal, not a promise | In a minor release (0.2, 0.3, …): any public API, listed under **Breaking** in the CHANGELOG; error details; which formats a build can open (a new format gets a new magic, `PQE2`) |
| Phase 4 (gate G4) | **Format readiness**, not a second freeze (the bytes have been fixed since 0.1). Before the keyring and storage APIs are committed, [G4](#phase-4-gate-g4-before-any-keyring-api-is-written) confirms that `PQE1`'s existing extension points carry the planned lifecycle operations, backend interoperability, algorithm migration and the signature reservation, and resolves or explicitly assesses any known structural incompatibility. After that, new algorithms, stanza types and extensions keep arriving without a version bump; only a change an existing reader would misread means `PQE2`, and old files stay recognized ([compatibility policy](docs/DESIGN.md#draft-tracking)) | Keyring API, set of registered algorithms |
| Phase 6 | Keyring API and the `KeyStore`, `RootWrap` and `Signer` traits | Adapter APIs; `Experimental` algorithms (may be removed before 1.0) |

**Rules from 0.1 on** (decided 2026-12-12, amending D2.5):

- **A released format never changes in place.** Once a release writes `PQE1` (or the key records `PQP1`/`PQS1`), those bytes mean the same thing forever. Any change an existing reader would misread, including one from the G1b expert review, gets a new magic (`PQE2`), as SPEC.md § 4 already requires. Files are never silently reinterpreted.
- **Reading old formats may end in a minor release.** A later 0.x may stop opening `PQE1`, but only after an earlier release could both open `PQE1` and write its successor, so every file can be moved by opening and sealing it again (re-seal automates this from Phase 4). The release that stops must still recognize the magic, refuse with `Unsupported` (not a generic failure), and say so under **Breaking** in the CHANGELOG. Released versions stay on crates.io, so `afterq-cli` 0.1 can always open 0.1 files.
- **Breaking API changes go in minor releases only,** each listed under **Breaking** with what to do instead. Patch releases may add API but never break it.
- **Wire IDs that appear in a release are never reused** ([compatibility policy](docs/DESIGN.md#draft-tracking)); G1b can add assignments or retire them, not reassign them.

Every wire-format version that ships keeps its golden vectors in `tests/vectors/pqe*/` permanently, and CI checks that they still decrypt. Vectors committed during Phases 1–2 were provisional: they pinned behaviour for development and were regenerated when a gate decision changed. **From 0.1 the `PQE1` vectors are frozen**: they record what 0.1 writes, and `cargo xtask vectors --check` fails if the code stops producing them. "Provisional" (D2.5) now means that `PQE1` may be superseded by `PQE2` after G1b, not that its bytes may change.

## Repository layout (target)

```
crates/
  afterq-core/             L0 traits, IDs, secret types, error (no_std)
  afterq-backend-rustcrypto/
  afterq-kat/              KAT harness driven by registry IDs (not published)
  afterq-backend-libcrux/  (Ph 3)
  afterq-backend-aws-lc-rs/ (Ph 3; a backend crate is named after its feature)
  afterq/                  public crate: L1 envelope (+ L2 behind the `keyring` feature)
  afterq-keyring/          L2 (Ph 4), if D4.8 makes it a crate rather than a feature
  afterq-stores/           Vault / KMS / PKCS#11 (Ph 5)
  afterq-cli/              binary `afterq` (Ph 2)
  afterq-py/               Python package (Ph 7A), a separate Cargo workspace
  afterq-ffi/  afterq-wasm/  (Ph 7B)
examples/                  one directory or file per use case (U1–U11); package `afterq-examples`
demos/                     shell demos (U1, U2, U3); their VHS .tape files and GIFs are in docs/demos/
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
| [x] | D0.3 | Crate name | Decided 2026-12-10: brand **AfterQ** ("post-quantum encryption for files and messages"); crate, CLI and package names `afterq` (`afterq-core`, `afterq-cli`, …). Availability on crates.io, PyPI and npm confirmed by a maintainer in Task 3. Refined 2026-12-12 for crates.io: `afterq` (library), `afterq-cli` (binary `afterq`), and the internal `afterq-core` and `afterq-backend-rustcrypto`, all published ([MVP › Release names](#mvp-afterq-01-after-phase-2-only-when-the-maintainer-asks)). Binding names and versions are D7.2 | Task 3 |
| [x] | D0.4 | Toolchain and MSRV | Decided 2026-12-10: toolchain pinned to 1.100.0; MSRV **1.88** (needed by `sha2` 0.11.1+), checked in CI. The MSRV-aware resolver keeps `aes` at 0.9.2 (0.9.3+ needs 1.89 and has no security fix) | Task 7 |
| [x] | D0.5 | X-Wing revision | Decided 2026-12-10: revision 11. The crate implements draft 06, whose construction and Appendix C vectors are identical to revision 11; all three revision-11 vectors pass. Decapsulation accepts an all-zero X25519 output, as revision 11 specifies; on the watch list in STANDARDS.md | Tasks 1, 1a |
| [x] | D0.6 | L0 trait shape | Decided 2026-12-10, after the [paper check](docs/backend-api-check.md): backend-owned RNG; typed traits with caller-provided output buffers sized from the registry, plus `dyn` traits for run-time choice; deterministic encapsulation only in `afterq_core::hazmat`, not reachable from `afterq`; `Kdf` with extract/expand and a one-stage `derive`; private keys tagged `Seed` or `Expanded` | Tasks 9a–11 |
| [x] | D0.7 | Registry scheme | Decided 2026-12-10: 16-bit IDs per kind; `0x0000` reserved; private use `0xFE00`–`0xFEFF` for drafts and algorithms without IANA codepoints; 16 GREASE values `0x?A?A`; separate HPKE ID; profiles and suites as data. Assignments were provisional until 0.1.0 shipped them; since then they are fixed ([table](docs/STANDARDS.md#registry-assignments)) | Task 10b |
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

G1 also needs these tests to exist and fail correctly: two complete objects swapped under one key (context), and the final-chunk byte examples from D1.5. Both exist (2026-12-11). **G1 status: G1a passed 2026-12-11; G1b open (non-blocking).** The AI review's findings and their disposition are in [docs/reviews/g1a.md](docs/reviews/g1a.md). `PQE1` stays provisional until G1b: since 0.1.0 that means its assurance, not its bytes ([#41](https://github.com/samkerrcode/afterq/issues/41)).

G1b, expert sign-off (non-blocking: R&D continues; `PQE1` stays provisional, in the sense below, until these are ticked):

- [ ] **non-blocking** D1.3 and D1.4: the transcript, the commitment claim and its assumptions, the context binding ([#3](https://github.com/samkerrcode/afterq/issues/3))
- [ ] **non-blocking** D1.5: the trailer framing ([#4](https://github.com/samkerrcode/afterq/issues/4))
- [ ] **non-blocking** The AES-256-GCM limit in the multi-key setting ([#5](https://github.com/samkerrcode/afterq/issues/5)), the error classes ([#6](https://github.com/samkerrcode/afterq/issues/6)), the threat model ([#7](https://github.com/samkerrcode/afterq/issues/7)), and a second implementation from the spec ([#8](https://github.com/samkerrcode/afterq/issues/8))

**G1 in two stages (decided 2026-12-11 by the maintainer).** A human expert reviewer may not be available for some time, so:

- **G1a, AI review:** an AI reviewer works through the review steps (SPEC.md § 6.8 and the PR checklist), and its findings and their resolution are written down. G1a is enough to close Phase 1 and to continue R&D in later phases.
- **G1b, expert sign-off:** a human expert (credentialed or with a published record in applied cryptography) reviews the same packet and signs off. Each area is a GitHub issue labelled `help wanted` and `expert-review`. Until G1b, `PQE1` stays **provisional** and no release calls the format stable. Before 0.1.0 that also meant the golden vectors and registry assignments could still change. **Since 0.1.0 shipped `PQE1`, its bytes, registry assignments and golden vectors are fixed** ([rules from 0.1 on](#stability-promises-for-embedding)); "provisional" now describes the assurance only:

| Property | Status since 0.1.0 |
|---|---|
| What `PQE1`, `PQP1` and `PQS1` bytes mean | Fixed |
| Registry assignments that appeared in a release | Fixed; never reassigned or reused; always recognized |
| Whether a build still opens a released ID | Subject to the migration rule, the compiled backend and the caller's policy |
| Committed `PQE1` golden vectors | Frozen |
| Cryptographic assurance of the transcript | Provisional until G1b |
| Which format later releases recommend and write | Subject to expert review (may become `PQE2`) |
| Whether later 0.x releases still open `PQE1` | Subject to the migration rule |

A G1b finding may supersede `PQE1`; it never redefines it. A finding that requires changing the interpretation of an existing `PQE1` transcript or of a released registry assignment requires a successor format: SPEC.md first (a new magic), then `cargo xtask vectors` for the new format's vectors, leaving `tests/vectors/pqe1/` as it is. A new construction may instead use distinct registry assignments or the extension mechanisms, in the order DESIGN.md › Extension points prefers, where the specification permits it and no existing reader can misinterpret it. That is not permission to fit a fundamentally different construction into `PQE1` to avoid a version bump. The principle: **freeze what has shipped, not what the format is allowed to become.**

### Phase 2: gate G2, before 0.1 is published

| | ID | Decision | Proposed answer | Recorded in |
|---|---|---|---|---|
| [x] | D2.1 | The `Experimental` default. `Default` uses X-Wing, which is still a draft | Decided 2026-12-11: keep X-Wing as `Default`. `seal` takes a `SealPolicy` (default: `Recommended`) and checks the profile, the DEK-wrap KDF and AEAD and every recipient's KEM against it, so sealing with any `Experimental` algorithm, which today is every suite, needs `SealPolicy::allow_experimental()` (CLI: `--allow-experimental`). `Deprecated` needs `with_minimum_status(Deprecated)`; `Forbidden` never seals. The README quick-start shows the opt-in. Not taken: an ML-KEM-768 default, because ML-KEM's HPKE binding is a draft too | DESIGN.md › Algorithm status |
| [x] | D2.2 | Key-file and armor formats. **First decide** how a fingerprint survives a draft-to-final codepoint change (G1a finding C) | Decided 2026-12-11. Fingerprint `SHA-256(u16(key family) ‖ public key)`, `key_id` its first 16 bytes. The key family is a registry field equal to the wire ID for every KEM registered now, so no byte changes; a final codepoint whose keys are byte-identical to a draft's inherits the draft's family, so fingerprints and `key_id`s survive the change ([#11](https://github.com/samkerrcode/afterq/issues/11) asks about using one key under both IDs). Key records `PQP1` (public) and `PQS1` (secret, with a key-encoding tag) in RFC 7468 strict armor with labels `AFTERQ PUBLIC KEY` and `AFTERQ SECRET KEY`; envelopes armor as `AFTERQ ENCRYPTED FILE`; one canonical encoding, no comments or headers. Key files carry no suite. Secret key files are not encrypted at rest (owner-only permissions, as age identity files) | SPEC.md § 5 |
| [x] | D2.3 | Streaming API: provisional versus verified output | Decided 2026-12-11: both exist. `Opener`, `io::OpenReader` and `io::open_stream` release chunk-authenticated plaintext, documented as provisional until `finish`; the verified paths are one-shot `open` (in memory) and `io::open_to_path` (a temporary file, renamed only after `finish`). The CLI writes files through the verified path, holds stdout output in memory (up to 64 MiB) until the object is authenticated, and streams provisional plaintext only with `--provisional` ([#10](https://github.com/samkerrcode/afterq/issues/10)) | DESIGN.md › Opening |
| [x] | D2.4 | README scope and non-goals | Decided 2026-12-11: README › What AfterQ is not, from DESIGN.md › Security scope: not a session protocol, no freshness, no recipient anonymity, length visible, no sender authentication yet, rewrap is not revocation, secret key files not encrypted at rest | README.md |
| [x] | D2.5 | Provisional vectors become normative | Decided 2026-12-11: G1b has not taken place, so the vectors stay provisional and 0.1, when it is published, ships with `PQE1` marked unstable (README, crate docs, CHANGELOG). Revisited when G1b closes. **Amended 2026-12-12:** once 0.1 is published, `PQE1`'s bytes never change in place; a G1b change gives a new magic (`PQE2`), and "unstable" means `PQE1` may be superseded and later 0.x releases may stop opening it ([rules from 0.1 on](#stability-promises-for-embedding)) | CHANGELOG.md |
| [x] | D2.6 | Does a suite constrain the recipient's KEM? Today `seal(Suite::Cnsa2, …)` to an X-Wing key succeeds, and `OpenPolicy` cannot require a KEM (G1a finding A) | Decided 2026-12-11 as proposed: a suite names the recipient KEMs it seals to (`Cnsa2`: ML-KEM-1024 only; `Default`, `DefaultXChaCha`, `Embedded`: any post-quantum or hybrid KEM) and `seal` refuses others with `Policy`. `OpenPolicy` gains `required_suite`: the profile must be the suite's (R18) and the candidate stanza's KEM, KDF and AEAD the suite's (R20), else `Policy`. A general set of acceptable algorithms can join the non-exhaustive policy later | DESIGN.md › Suites |

| [x] | D2.7 | Algorithm status is one linear order (`Recommended` < `Experimental` < `Deprecated` < `Forbidden`), so the default `OpenPolicy` (least acceptable `Deprecated`) accepts drafts, and no policy can accept `Deprecated` while refusing `Experimental` (Phase 2 PR review). Decide before 0.1 is published; Phase 3 does not depend on it | Decided 2026-12-12 as proposed: keep the linear minimum for 0.1, since opening drafts by default is what reading today's files needs (every suite is `Experimental`), and add a separate switch to both non-exhaustive policies (for example `refuse_experimental`) when a caller needs to refuse drafts while still reading `Deprecated` files; adding a field later breaks no caller | DESIGN.md › Algorithm status |

**G2 status: passed 2026-12-11** (no D2 decision is marked Review). D2.7 was added on 2026-12-12 from the PR review, gated only publishing 0.1, and was decided the same day as proposed. D2.5 leaves `PQE1` provisional until G1b. Two Phase 2 areas went to expert review as non-blocking issues: streaming release of unverified plaintext ([#10](https://github.com/samkerrcode/afterq/issues/10)) and key identity across a codepoint change ([#11](https://github.com/samkerrcode/afterq/issues/11)).

### Phase 3: backend and embedded decisions

D3.1–D3.3, and D3.5 for `libcrux`, before 3A merges; D3.4, and D3.5 for `aws-lc-rs`, before 3B merges; D3.6 before 3C starts. Wire-format interoperability (every build that serves the algorithms opens the same files) and private-key portability (a stored key moves between builds) are separate promises, and the matrix states each per backend pair.

| | ID | Decision | Proposed answer | Recorded in |
|---|---|---|---|---|
| [ ] | D3.1 | Stored-key encoding per backend (Q15) | Seeds where the backend imports them; a tagged expanded-key encoding where it doesn't | DESIGN.md |
| [ ] | D3.2 | How backends without deterministic encapsulation are checked (Q16) | Open-only on committed vectors, plus cross-backend round-trips | DESIGN.md |
| [ ] | D3.3 | Expected result for every conformance-matrix cell | Pass, "unsupported" or open-only, written down before the tests run. The matrix has separate columns for algorithm availability, key generation, key import and export, stored-key encodings, envelope interoperability (seal on one build, open on another), deterministic test support (which KAT method applies) and deployment targets | The matrix file in `tests/` |
| [ ] | D3.4 | The `Fips` suite name (Q26) | Drop it; use `Cnsa2` on `aws-lc-rs` plus `backend_info()` | DESIGN.md |
| [ ] | D3.5 | What is claimed for `libcrux` and `aws-lc-rs` | Per algorithm: the implementation, the property proved or the module validated, and its version. Recorded for each backend when it ships (3A, 3B) | STANDARDS.md |
| [ ] | D3.6 | What `no_std` and `Embedded` promise (Q31). `no_std`, allocation-free, fixed buffers and embedded-suitable are four different claims | `no_std` + `alloc`, measured (code size, peak heap and stack) on a representative constrained target under QEMU. An allocation-free L1 only if a concrete embedding needs it, never as a side effect of Phase 3 | DESIGN.md › Suites |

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
| [ ] | D4.8 | The L1/L2 integration contract and the keyring's crate boundary (Q28, [#39](https://github.com/samkerrcode/afterq/issues/39)) | L2 supplies versioned key identities and candidate keys to L1 through an interface that standalone keys also satisfy; lookup, policy and lifecycle stay in L2, and L1 stays storage-free; standalone-key callers are unaffected. Feature of `afterq` or separate crate is decided after a small unpublished integration spike | DESIGN.md › L2 |
| [ ] | D4.9 | Storage consistency, commit and recovery (Q29, [#40](https://github.com/samkerrcode/afterq/issues/40)) | For each operation, the writes, their order, the commit point and the state after a crash on either side of it; what a provider must offer (conditional write, atomic rename) and what happens without it; recovery reports before it repairs. The file provider demonstrates it before any Phase 5 provider | DESIGN.md › L2 |
| [ ] | D4.10 | `PQE1` format readiness for the lifecycle (from the review of [#47](https://github.com/samkerrcode/afterq/pull/47)) | A recorded check, not a new phase, answering: do the Phase 3 backends interoperate on the existing format; can every planned lifecycle operation (rotation, rewrap, re-seal, retirement, detached storage) be represented without redefining released bytes; are the extension points enough for the planned signature and provider needs, on architectural review; has every available expert-review finding been resolved or explicitly assessed; is there a written plan for a successor format if one becomes necessary; do the release and conformance checks tell historical compatibility (R4) apart from support under the current policy. A known, unresolved structural incompatibility blocks G4; open `expert-review` issues do not | DESIGN.md › Crypto agility; this table |

D4.8 and D4.9 can be designed while Phase 3 is under way; G4 needs them recorded. D4.10 is checked last, after Phase 3A, because it depends on a second backend reading the format.

G4 approves the design, not the implementation. It passes when D4.1–D4.10 are recorded, the reviews they require are complete, and the acceptance tests for the lifecycle and storage contracts are specified: rewrap of a header with an altered unrelated stanza or extension fails and publishes nothing; an old header restored after rotation is caught when the manifest is used; a log restored with its old checkpoint is caught when the expected checkpoint is supplied; every crash point D4.9 names recovers as specified. Each test must pass at the exit of the sub-phase that implements it: authenticated rewrap in 4B, freshness and crash recovery in 4C, audit checkpoint verification in 4D.

### Phases 5–8

| | ID | Phase | Decision | Proposed answer | Recorded in |
|---|---|---|---|---|---|
| [ ] | D5.1 | 5 | Which capability each provider supplies | Per provider: `KeyStore`, `RootWrap`, `Signer`, or none. A classical asymmetric root is refused | DESIGN.md |
| [ ] | D6.1 | 6 | Signature construction (Q13). **Review** | Trailer signature over the fixed header, a DEK commitment and a payload digest | SPEC.md |
| [ ] | D6.2 | 6 | Expected-signer policy | Supplied by the caller in the open policy; an unsigned file fails when a signer is required | DESIGN.md |
| [ ] | D6.3 | 6 | COSE recipients (Q10) | COSE stays a separate encoding of the same model | SPEC.md |
| [x] | D7.1-Py | 7A | The Python part of D7.1: what the package offers ([#58](https://github.com/samkerrcode/afterq/issues/58)) | Decided 2026-12-28: keys, one-shot `seal`/`open` with several recipients and a context, `seal_file`/`open_file`, exceptions, version information and type hints. Sealing with an `Experimental` suite needs an explicit opt-in on every call. File functions refuse to replace a file by default and never accept the same file as source and destination. Calls release Python's interpreter lock. Rust's error classes are kept. No primitives, deterministic operations, streaming objects, detached headers, armored envelopes, format inspection, COSE, async API or command-line tool in the first version | DESIGN.md › Python |
| [x] | D7.2-Py | 7A | The Python part of D7.2: name, version, build and dependencies ([#58](https://github.com/samkerrcode/afterq/issues/58)) | Decided 2026-12-28. **Name:** `afterq` on PyPI and `import afterq`; a maintainer checks by hand that it is free before work starts. **Version:** starts at 0.2.0 and follows the Rust minor; patches are independent. **Maintenance:** a wheel contains its Rust code, so users can't update that part themselves. A Rust release that fixes a security or correctness bug the package is exposed to is followed by a Python patch release; other Rust patches need none. Builds use the committed lockfile, which the source distribution includes. **Source:** `crates/afterq-py`, in its own Cargo workspace, not published to crates.io, with an `=` pin on the `afterq` published there. **Dependencies:** PyO3, pinned exactly, is the only new direct Rust dependency, and maturin the build tool; the wheel needs no other Python package. `cargo deny` gets a licence exception (`Apache-2.0 WITH LLVM-exception`) for `target-lexicon` alone, which PyO3 uses only at build time. **Wheels:** one `abi3` wheel per platform for CPython 3.11 and later with the interpreter lock, tested on the oldest and newest supported versions: Linux with glibc 2.28 or later (`manylinux_2_28`; x86_64, aarch64), macOS 11 or later (arm64, x86_64) and Windows (x86_64, MSVC). A source distribution is published too, but building elsewhere (musl, Windows on ARM, PyPy, free-threaded Python) is best effort | DESIGN.md › Python; RELEASING.md and STANDARDS.md when built |
| [ ] | D7.1 | 7B | Adapter surface (WASM, C) | Suites, context and policy only; no primitive-level or deterministic operations | DESIGN.md |
| [ ] | D7.2 | 7B | Binding package names, build tools and versions (WASM, C) | The rows marked D7.2 in [MVP › Release names](#mvp-afterq-01-after-phase-2-only-when-the-maintainer-asks) and the binding half of "Versions across registries" there | ROADMAP.md |
| [ ] | D8.1 | 8 | Draft wire IDs at 1.0 (Q25) | Recognized forever; opening moves behind a legacy feature after the migration tools have shipped | DESIGN.md |
| [ ] | D8.2 | 8 | External audit | Required for 1.0, if funded | README.md |

### Releases after 0.1: before the release that needs them

Decisions that come from maintaining a published release and belong to no phase. "R*n*" IDs.

| | ID | Release | Decision | Proposed answer | Recorded in |
|---|---|---|---|---|---|
| [x] | R1 | 0.1.1 | How the known-answer harness reaches HPKE intermediate values once the `test-support` feature has to go ([#19](https://github.com/samkerrcode/afterq/issues/19)) | Decided 2026-12-13 after an AI review that compared four options ([docs/reviews/issue-19.md](docs/reviews/issue-19.md)): `afterq-kat` compiles `afterq`'s HPKE key-schedule source privately (`#[path]`). The file has no build switches. Derivation is separated from context construction, so no context keeps a raw AEAD key. The harness also opens, through the public API, the HPKE vectors whose KEM AfterQ serves (2 today), and the `PQE1` vectors open through `afterq::open`. In 0.1.1 `test-support` stays declared but does nothing; it is removed in 0.2.0. Not chosen: a custom `--cfg`, which leaves a secret-exposing switch in the published source and changes `cargo test --workspace`; public outputs only, which loses the intermediate checks; and moving the KATs into `afterq` unit tests, which is still possible if testing the exact compiled crate becomes a requirement | DESIGN.md › Assurance requirements |
| [x] | R2 | 0.2.0 | Does `afterq::hpke` stay public? Its stated reason, the KAT harness, no longer applies after R1 ([#25](https://github.com/samkerrcode/afterq/issues/25)) | Decided 2026-12-28: no. It becomes crate-private in 0.2.0, because nobody has named a standalone-HPKE use. The harness's check of the compiled library ("published API"), with its wrong-value test, moves to an `afterq` `#[cfg(test)]` unit test that reads the same HPKE-PQ vector file; the `PQE1` vectors alone would cover only the suites the envelope uses. The moved test covers every vector the harness serves today and fails if it finds none, and `cargo xtask kat` runs it too, so that command still checks the compiled receiver. The `RemovedTestSupport` doctests go with the public module ([#24](https://github.com/samkerrcode/afterq/issues/24)). Making it public again later would be additive | DESIGN.md › Public API surface; RELEASING.md |
| [x] | R3 | 0.2.0 | Which items are the supported public API (Q32, [#46](https://github.com/samkerrcode/afterq/issues/46)) | Decided 2026-12-28: three categories, with the item list in [DESIGN.md](docs/DESIGN.md#public-api-surface). The application API and the inspection API are public under semver. Backend and composition items (`primitives`, `Backend`, `backend()`, `hpke`, `SharedSecret`, `ct_eq`) are no longer re-exported. From 0.2.0 the semver promise covers what `afterq` exports, not items reached only through `afterq-core` or a backend crate, which is what those crates' docs already say. Public types likely to grow become `#[non_exhaustive]` in the same release. The `Keys` trait stays sealed and becomes an argument type only: its `find` method can no longer be called from outside, so D4.8 stays open. Backends build their metadata through `afterq-core`, outside what `afterq` exports | DESIGN.md › Public API surface; RELEASING.md |
| [x] | R4 | 0.2.0 | How CI shows that released artifacts stay unchanged and that public API changes follow the release compatibility policy ([#45](https://github.com/samkerrcode/afterq/issues/45)) | Decided 2026-12-28. **Artifacts:** a std-only check, independent of `cargo xtask vectors`, of every released entry against the SHA-256 recorded for its release. The unit is the **entry** (each key, key-record reject and vector), not the file: all of them are in one `vectors.json`, so a file hash would also forbid adding a vector or correcting the file's `status_note`. Entries may be added, never changed or removed, and CI checks the recorded hashes against the release tags, so changing an entry and its hash together still fails. **API:** `cargo-semver-checks`, at a pinned version, as a CI-only tool like `cargo-deny`; it enters no crate's dependency tree. It compares `afterq` (default features, and with `std`) and `afterq-core` with the previous release, and fails on any finding that is not in a committed list: an accepted break, which is also a **Breaking** entry in the CHANGELOG, or an internal `afterq-core` change, with the reason. Not chosen: a std-only list of public items, because following re-exports needs rustdoc's JSON output, which is what the tool reads. The rules, and what a trial of the tool showed, are in RELEASING.md | RELEASING.md › Compatibility checks in CI; AGENTS.md › Commands when built |
| [x] | R5 | 0.2.0 | What may delete the hidden files an interrupted command leaves, and which of them ([#28](https://github.com/samkerrcode/afterq/issues/28)) | Decided 2026-12-29, amended the same day after a review of [#66](https://github.com/samkerrcode/afterq/pull/66): only `afterq leftovers --delete FILE`, only what can be classified as unfinished output, and never a file that shows signs of a secret key. In doubt the file is kept. `afterq leftovers FILE` shows the files first; the flag is the confirmation, so there is no prompt. A name is not enough to go by, because 0.1.0 kept the old secret key under a staged file's name. So a file is deleted only if it has that name for `FILE` or `FILE.pub`, byte for byte (also on case-insensitive file systems), is a regular file, and contains neither the secret key armor label nor the start of a key record. The whole file is read, whatever its size. A file that cannot be examined, or that changes meanwhile, is kept, and the command fails. `FILE` must name a file, not a directory. No option deletes a secret key: the user does that by hand. Two assumptions: nobody hostile can write to the directory, because `std` cannot examine and delete a file in one step; and no other `afterq` command is writing `FILE`, because its staged file cannot be told from an abandoned one. Not chosen: deleting from `seal`, `open` or `keygen`, where cleanup would be a side effect; an age limit, because a slow writer looks abandoned; locks between commands; an interrupt handler, which needs a dependency or `unsafe` and does not cover `SIGKILL` or a power loss; and one directory read for `FILE` and `FILE.pub`, which needs new public API to save about 0.1 s in a directory of 100,000 files | THREAT_MODEL.md › Residual risk 8; README.md |

## Standards

The state of every standard, draft, codepoint and crate version the project depends on is kept in [docs/STANDARDS.md](docs/STANDARDS.md), the only copy. It replaced the snapshot that was here (Phase 0 task 1a).

## Algorithm track: adding or changing an algorithm

Use this checklist for every new KEM, KDF, AEAD, signature or combiner, and for every draft-to-final codepoint change: the common steps, then the steps for the kind of change. If an addition needs anything beyond these steps, that is a sign the agility design has a gap. Fix the design first.

Common to every change:

- [ ] The standard (or draft version) is recorded in `docs/STANDARDS.md` with the date it was checked.
- [ ] A registry entry: ID (official, or private-use if a draft), sizes, PQ/hybrid/classical flag, status, source.
- [ ] Implemented in at least one backend. Other backends return "unsupported" until they catch up.
- [ ] Upstream KATs added to `tests/vectors/` with provenance; the conformance matrix updated.
- [ ] Golden vectors generated for every suite and stanza that use it; no released vector changes.
- [ ] No change to the wire-format parser, and the algorithm fits the extension points' limits: the HPKE stanza's `u16` lengths for the KEM ciphertext and wrapped DEK, and the 1 MiB header (SPEC.md § 3.3, § 9). If it doesn't fit, stop and write a design note first (a new stanza type, or a new format).
- [ ] CHANGELOG entry.

By kind of change:

- [ ] **Recipient algorithms** (a KEM, or the HPKE KDF or AEAD that wraps the DEK). Where the suite and recipient policies allow mixed recipient algorithms (a new KEM a suite seals to alongside the old one), an object sealed to recipients on both still opens, through the old stanza, in the previous release. The HPKE KDF and AEAD are chosen per suite, not per recipient (SPEC.md § 7), so for a change to them show instead that existing objects still open, and document the migration path and what older readers do with the new objects. From Phase 4B, the U10 run passes at library level: rotate a demo tenant onto the new algorithm and rewrap, header only; from 4E, through the CLI.
- [ ] **Payload algorithms** (a payload profile's KDF, AEAD or MAC, as a new profile). Migration is a re-seal (new DEK, full rewrite), never a rewrap: show one object moved by opening and sealing it again (automated by re-seal from Phase 4B). The previous release refuses the new profile with `UnknownAlgorithm` (R5), and a build without it with `Unsupported` (R18).
- [ ] **Signatures** (from Phase 6). Old signatures still verify after the signer's key or algorithm changes; the change is recorded in the signed key chain (Phase 4D).
- [ ] **Draft-to-final transitions.** The new ID is added and the old ID is set to decrypt-only; the old golden vectors still open; the final entry's `key_family` follows SPEC.md § 5.2 (expert review [#11](https://github.com/samkerrcode/afterq/issues/11) first), so fingerprints survive only when the encodings are byte-identical.

**Triggers to watch** (checked against `docs/STANDARDS.md` at least quarterly): final RFCs for X-Wing and HPKE-PQ; the HPKE revision that replaces RFC 9180; errata or revisions to FIPS 203/204; security advisories for any backend crate; the HQC FIPS; the FN-DSA FIPS; LAMPS composite signatures; the COSE PQ drafts; any cryptanalysis result that changes the status of an algorithm we ship.

## Assurance track (ongoing)

Phase 8 stays the final hardening and audit milestone, but assurance work runs alongside the phases from Phase 3 on ([DESIGN.md › Assurance requirements](docs/DESIGN.md#assurance-requirements)). Each release's plan says where each item stands, so that "non-blocking" does not become "postponed indefinitely".

- **Historical compatibility.** Released artifacts are checked against the last release in CI, and public API changes against the compatibility policy (R4, [#45](https://github.com/samkerrcode/afterq/issues/45), 0.2.0).
- **Longer fuzzing.** The std-only fuzzer runs 120 s per CI run. During Phase 3, decide whether a longer scheduled run, or coverage-guided fuzzing (a new tool under the dependency policy), should start before Phase 8.
- **Per-backend assurance.** Each Phase 3 backend comes with what it implements, what is proved or validated, and at which version (D3.5).
- **Standards and dependencies.** The algorithm-track triggers are checked at least quarterly, with the date in STANDARDS.md.
- **Independent review.** The `expert-review` issues stay non-blocking, but are pursued in this order:
  1. Now: the transcript and commitment claim ([#3](https://github.com/samkerrcode/afterq/issues/3)) and an independent implementation of `PQE1` from the spec ([#8](https://github.com/samkerrcode/afterq/issues/8)). A second implementation shows whether the spec is enough to reproduce the format, which a second backend cannot; it does not wait for Phase 6's COSE interoperability.
  2. During Phase 3: trailer framing ([#4](https://github.com/samkerrcode/afterq/issues/4)), AEAD limits in the multi-key setting ([#5](https://github.com/samkerrcode/afterq/issues/5)), error classes ([#6](https://github.com/samkerrcode/afterq/issues/6)), the threat model ([#7](https://github.com/samkerrcode/afterq/issues/7)).
  3. Before any stronger deployment claim: streaming release of unverified plaintext ([#10](https://github.com/samkerrcode/afterq/issues/10)), file publication and secret handling ([#17](https://github.com/samkerrcode/afterq/issues/17)).
  4. Before the first draft-to-final codepoint change: key identity across it ([#11](https://github.com/samkerrcode/afterq/issues/11)).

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
5. **Sealing with `Experimental` suites** needs an explicit opt-in since Phase 2 (D2.1, `SealPolicy::allow_experimental`).
6. **Registry assignments** for stanza, extension and suite IDs become fixed when G1b passes (G1a did not fix them).
7. **G1b. AES-256-GCM limit**: ([#5](https://github.com/samkerrcode/afterq/issues/5)) 2^38 bytes per object from the single-key bound (SPEC.md § 9); confirm against the multi-key analysis.
8. **Fuzzing depth**: mutation-based only; findings so far: none. Coverage-guided fuzzing and a committed corpus are Phase 8.
9. **G1b. Threat model v0** ([#7](https://github.com/samkerrcode/afterq/issues/7)) (THREAT_MODEL.md): are the claims and non-goals right for an envelope format?
10. **G1b. A second implementation** ([#8](https://github.com/samkerrcode/afterq/issues/8)) of SPEC.md, written from the spec alone in another language, that opens and refuses the golden vectors as declared. This tests the spec, not only the code.

## Phase 2 tasks

**Exit criterion:** [gate G2](#phase-2-gate-g2-before-01-is-published) passed; several recipients, the post-quantum recipient rule, `Cnsa2` and `DefaultXChaCha` work through one-shot and streaming APIs; the streaming reader keeps its memory bound; tamper and object-swap tests fail as expected; a 4 GiB file decrypts with flat RSS (checked in CI with a smaller file); the CLI (`keygen`, `seal`, `open`, `inspect`) runs the U1, U2, U3 and U11 demos.

The `PQE1` format did not change in this phase: every golden vector from Phase 1 is byte-identical, and the new vectors are additions.

### A. G1a follow-ups and decisions (gate G2)

- [x] **1. Benchmark baseline** for one-shot `seal`/`open` before the multi-recipient work changed the header path. Done 2026-12-11: the Phase 1 numbers (`Default`, 256 bytes: seal 148.2 µs, open 186.3 µs) against Phase 2 (148.6 µs, 189.9 µs): no regression.
- [x] **2. Bounded non-seeking reader** (G1a finding 2). Done 2026-12-11: `stream::Framer` reserves `F + T + 1` bytes once (`F` a full chunk on the wire, `T` the trailer) and hands out chunks through a callback; the wire framing is unchanged. Tests feed the same input byte by byte, in irregular pieces and as one slice, and check the outputs, the peak retained storage and that the buffer never grows.
- [x] **3. D2.6, suites and recipients.** Done 2026-12-11: `SuiteSpec.recipient_kems` (registry data); `seal` refuses a recipient the suite does not allow; `OpenPolicy::with_required_suite` is checked at R18 and R20. Golden vectors `r18-required-suite` and `r20-required-suite`.
- [x] **4. Key identity across a codepoint change** before D2.2 (G1a finding C). Done 2026-12-11: the registry's `key_family` field goes into the fingerprint; expert review requested in [#11](https://github.com/samkerrcode/afterq/issues/11).
- [x] **5. D2.1–D2.5 recorded**, gate G2 passed (see the table above). Streaming output (D2.3) sent to expert review in [#10](https://github.com/samkerrcode/afterq/issues/10).

### B. Envelope

- [x] **6. Several recipients.** Done 2026-12-11: 1–256 recipients (`MAX_RECIPIENTS`), identical keys deduplicated, the post-quantum recipient rule, one fresh encapsulation per stanza. Golden vector `four-recipients-mixed` (X-Wing, ML-KEM-768, ML-KEM-1024, X-Wing).
- [x] **7. Algorithm-status policy** (D2.1). Done 2026-12-11: `SealPolicy` checks the profile, the DEK-wrap KDF and AEAD and every recipient KEM; `afterq inspect` prints the status of every algorithm in a file or key.
- [x] **8. Work budgets and key lookup.** Done 2026-12-11: `KeySet` indexes keys by (KEM, `key_id`); `open` takes one key or a key set (`&dyn Keys`), and the unwrap budget counts candidates over all of them. Limits per `key_id` wait for the keyring (Phase 4), where several keys can legitimately share one.
- [x] **9. Streaming `Sealer` and `Opener`**, attached and detached. Done 2026-12-11: byte-identical to one-shot `seal` for the same randomness (checked in the golden generator); the `Opener` refuses everything one-shot `open` refuses, with the same error, and releases nothing before `header_mac` verifies. Its output is documented as provisional until `finish` (D2.3).
- [x] **10. Verified output** and the `std` feature (`afterq::io`). Done 2026-12-11: `SealWriter`, `seal_stream`, `OpenReader` and `open_stream` (provisional), `open_to_vec` (verified, with a size limit) and `open_to_path` (verified: a new owner-only temporary file, synced, then renamed, or hard-linked to refuse an existing file; removed on failure); `ArmorWriter` and `ArmorReader`.

### C. Keys and armor (D2.2)

- [x] **11. Fingerprints, key records and armor** in SPEC.md § 5 (rules K1–K4 and A1–A4). Done 2026-12-11: `PQP1`/`PQS1` records with a key-encoding tag; RFC 7468 strict armor, std-free, with a strict decoder. The golden vectors gain each key's fingerprint and armor and 20 key-record and armor rejects, all checked by the KAT harness.
- [x] **12. Fuzz targets** for the new parsers. Done 2026-12-11: the streaming `Opener` in irregular pieces, checked against one-shot `open` (same outcome; provisional output a prefix of the real plaintext); public and secret key records and the three armor labels, checked for canonical re-encoding. A 60-second run (seed 7) found nothing.

### D. CLI

- [x] **13. `afterq` CLI** (crate `afterq-cli`): `keygen`, `seal`, `open`, `inspect`, thin over the library and std-only (hand-written argument parsing, no new dependencies). Done 2026-12-11: secret key files owner-only and never overwritten without `--force`; `seal` refuses an `Experimental` suite without `--allow-experimental` and binary output to a terminal; `open -o` goes through `open_to_path`; standard output is held until verified, up to 64 MiB, unless `--provisional`; armor in and out; `--require-suite`; exit status 0, 1 or 2. Integration tests in `crates/afterq-cli/tests/cli.rs`.

### E. Demos, benchmarks and docs

- [x] **14. U1** `examples/archive_stream.rs` and `demos/archive.sh`. Done 2026-12-11: a 4 GiB stream sealed and opened with a peak resident set of 1.9 MB (`/usr/bin/time -l`); CI runs 256 MiB and fails if memory grows by 48 MiB or more.
- [x] **15. U2** `demos/multi-recipient.sh` and **U3** `demos/tamper.sh`, run by `cargo xtask examples` and CI. Done 2026-12-11: every tamper case and the object swap fail and leave no output file.
- [x] **16. U11** `examples/queue_message.rs`, with application fields length-prefixed inside the context (G1a item 6). Done 2026-12-11.
- [x] **17. Small-message benchmark** (envelope bytes and latency for 256 bytes at 1 and 4 recipients, every suite) and bulk streaming throughput, in [docs/benchmarks.md](docs/benchmarks.md#envelopes). Done 2026-12-11.
- [x] **18. VHS recordings.** Done 2026-12-11: GIFs of the CLI tour, U1, U2 and U3 rendered from the `.tape` files in [docs/demos/](docs/demos/phase-2.md) and shown on the Phase 2 demo page.
- [x] **19. Docs.** Done 2026-12-11: SPEC.md § 5 and the streaming paragraphs; DESIGN.md (D2.1, D2.3, D2.6); THREAT_MODEL.md; STANDARDS.md (RFC 7468, RFC 4648, CNSA 2.0); README quick-start for Phase 2 and "What AfterQ is not" (D2.4); a demo page per phase in [docs/demos/](docs/demos/phase-2.md); CHANGELOG; the commands in AGENTS.md.

### F. PR review follow-ups

Two reviews of the Phase 2 PR (2026-12-12, static reads of `8435d7c`) found defects at the file and streaming I/O boundaries; the core envelope, parser, key schedule and framer were judged sound. Each fix has a regression test.

- [x] **20. `seal --force` could seal a file onto itself.** Done 2026-12-12: `seal -o` stages its output (`io::StagedFile`) and publishes it only when complete; an output that is the input file (any name, hard links, or standard input on Unix) is refused; a failed seal leaves an existing output as it was.
- [x] **21. `keygen --force` deleted the old secret key first.** Done 2026-12-12: both files are written and synced before either is published; with `--force` the old secret key is moved aside and put back if publishing fails; without it neither file replaces an existing one.
- [x] **22. `Overwrite::Never` without hard links was check-then-rename.** Done 2026-12-12: the name is reserved by exclusive creation; cleanup after publishing is best effort and not an error; the directory is synced after the rename.
- [x] **23. Writer failures.** Done 2026-12-12: an error in `SealWriter` or `ArmorWriter` is final; a single large `write` is taken 64 KiB at a time; `Sealer` stays failed like `Opener`.
- [x] **24. `ArmorReader` after an error.** Done 2026-12-12: the error repeats, nothing from a rejected line is returned, and a line cut by an inner read error resumes.
- [x] **25. Secrets in adapters and armor.** Done 2026-12-12: `armor::Encoder` has a redacted `Debug` and wipes its scratch; `armor::decode` wipes on failure; the `io` adapters wipe plaintext and key text and grow without leaving copies; the CLI reads key files without reallocating.
- [x] **26. Adapter fuzzing.** Done 2026-12-12: `OpenReader` (also through `ArmorReader`) over a reader with short reads and transient errors, against one-shot `open`; `ArmorReader` against `armor::decode`; `SealWriter` over a failing sink. A 60-second run (seed 7) found nothing.
- [x] **27. Smaller items.** Done 2026-12-12: `OpenReader`'s end of stream is a 0 from a non-empty buffer; the `--require-suite` help says it checks the payload and the caller's stanza; `inspect`/`open` read a full 64-byte prefix before choosing armor; a repeated `-k` key is reported; `open_to_vec`'s limit error is told apart (`io::is_limit_exceeded`); examples and tests use exclusively created temporary directories; the killed-process limit of verified output is in THREAT_MODEL.md.
- [x] **28. Streaming throughput.** Done 2026-12-12: full chunks are sealed straight from the input, chunks are opened in the caller's output (no copy-out and wipe), and the held-back chunk is wiped with one vectorized fill instead of `Vec::zeroize`'s byte-by-byte loop. The bulk benchmark drains its output per piece; see [docs/benchmarks.md](docs/benchmarks.md#envelopes).

### Review and validation list (Phase 2)

Open items, as of 2026-12-12.

1. **Expert review: streaming output** ([#10](https://github.com/samkerrcode/afterq/issues/10), non-blocking). Is releasing chunk-authenticated plaintext before `finish` acceptable with the naming and documentation chosen in D2.3, and are the verified paths enough?
2. **Expert review: key identity** ([#11](https://github.com/samkerrcode/afterq/issues/11), non-blocking). The `key_family` design, and whether one key may be used under a draft and a final codepoint.
3. **G1b is still open**, so `PQE1` stays provisional (D2.5) and 0.1 ships marked unstable: its bytes and vectors are frozen, but G1b may lead to a successor format (`PQE2`).
4. **Owner-only files on Windows.** Key files and verified outputs get mode `0600` on Unix; on Windows they inherit the directory's ACL. Revisit with the keyring.
5. **CLI memory on standard output.** Verified output to stdout is capped at 64 MiB; larger files need `-o` or `--provisional`. A maintainer decision if that limit proves awkward.
6. ~~**D2.7, status ordering in policies,** before 0.1 is published.~~ Decided 2026-12-12 as proposed (table above).

### MVP: `afterq` 0.1 (after Phase 2; only when the maintainer asks)

- [x] Version 0.1.0 for `afterq-core`, `afterq-backend-rustcrypto`, `afterq` and `afterq-cli`; remove `publish = false` from those four; crate metadata and READMEs; "experimental, unaudited" and "`PQE1` unstable" in each. Done 2026-12-12: `repository` set; each crate carries copies of the license files so they ship in the package (copies, not symlinks, which a checkout without symlink support would turn into one-line path files; RELEASING.md checks they match the root); `afterq-core` and `afterq-backend-rustcrypto` have READMEs that call them internal; `test-support` is `#[doc(hidden)]` and outside semver; D2.7 decided. `cargo package` of the four crates builds each from its packaged sources.
- [x] Publish, and tag. Done 2026-12-12: 0.1.0 of the four crates is on crates.io, tagged `v0.1.0`. Nothing is pushed or published without an explicit request. Steps: [docs/RELEASING.md](docs/RELEASING.md).
- [ ] With the release, a maintainer creates the free npm organization `afterq`, which holds the `@afterq` scope and keeps the npm name for Phase 7B (D7.2). PyPI cannot be reserved without a real package, so the PyPI name stays unclaimed until the Python binding is published; if it is taken by then, D7.2-Py picks another.

**Release names** (D0.3, refined 2026-12-12, for crates.io; the PyPI row is decided in D7.2-Py; the npm and C rows are proposals, decided in Phase 7B as D7.2). One name, `afterq`, on every registry:

| Registry | Name | Published from |
|---|---|---|
| crates.io | `afterq` (the library; the only crate applications depend on) | `crates/afterq` |
| crates.io | `afterq-cli` (installs the binary `afterq`) | `crates/afterq-cli` |
| crates.io | `afterq-core`, `afterq-backend-rustcrypto` (internal, published because `afterq` depends on them) | their crates |
| crates.io, later | `afterq-backend-libcrux`, `afterq-backend-aws-lc-rs` (Ph 3), `afterq-keyring`, `afterq-stores` (only if split out), `afterq-ffi` (Ph 7B) | their crates |
| PyPI (Ph 7A, decided in D7.2-Py) | `afterq` (`import afterq`) | `crates/afterq-py` with maturin; the crate itself is not published |
| npm (Ph 7B, proposed in D7.2) | `afterq`; a free npm organization `afterq` holds the `@afterq` scope for later packages | `crates/afterq-wasm` with wasm-pack |
| C (Ph 7B, proposed in D7.2) | `libafterq` and `afterq.h`, as GitHub release artifacts with a pkg-config file | `crates/afterq-ffi` |

crates.io and PyPI treat a release with no working code as name squatting, so a name is claimed by publishing something real, never a placeholder.

**Versions across registries.** The four crates move together at one version (exact internal pins). For the bindings (decided for Python in D7.2-Py, proposed for the others in D7.2): each binding has its own version but follows the Rust minor while the project is `0.x`: Python `afterq` 0.2.x wraps Rust `afterq` 0.2.x, so the Python package starts at 0.2.0. (This replaces a proposal to start at 0.1.0 whenever it was first published, which contradicted following the minor.) Patch versions are independent. Each binding reports the Rust crate version it wraps and the wire-format versions it reads and writes (`PQE1`); interoperability depends on the format version, not on matching package versions.

### Release automation (after the MVP)

**Decided 2026-12-13.** Releases after 0.1.0 go through a GitHub Actions workflow started by a pushed `vX.Y.Z` tag ([docs/RELEASING.md › How a release runs](docs/RELEASING.md#how-a-release-runs)):

- **Checks first.** The workflow runs every CI check on the tagged commit, and checks that the tag matches the crates' version, is on `main` or a `hotfix/` branch, and has a CHANGELOG section, and that the four crates pass `cargo publish --dry-run`.
- **Draft GitHub release.** It creates a draft with an outline of the notes and the CHANGELOG section; the maintainer rewrites the notes and publishes it by hand.
- **Publishing needs approval and stores no token.** The publish job runs in a protected `release` environment that waits for a maintainer's approval, and gets a short-lived token through crates.io Trusted Publishing (OIDC). No crates.io API token is kept in the repository. A re-run skips crates already published. Publishing by hand with a scoped, short-lived token stays documented as the fallback.
- **No binaries on the GitHub release.** The CLI is installed from crates.io (`cargo install afterq-cli`), which builds it from the published sources. Prebuilt binaries would add per-platform builds, checksums and provenance to maintain, and would make an unaudited tool easier to adopt by accident. Python is the exception, decided 2026-12-28 (D7.2-Py): a Python package without wheels would need a Rust toolchain to install. The risk of accidental adoption is accepted there, and answered by the opt-in on every sealing call, an alpha classifier and a warning at the top of the package page. The wheels are on PyPI only. The C library is revisited in Phase 7B (D7.2).

- [x] The workflow, [`.github/workflows/release.yml`](.github/workflows/release.yml), with `ci.yml` callable from it; RELEASING.md updated.
- [x] One-time setup by a maintainer, in the order in [RELEASING.md › One-time setup](docs/RELEASING.md#one-time-setup): the `release` environment with required reviewers, a tag ruleset for `v*`, and a Trusted Publisher on crates.io for each of the four crates. Done 2026-12-17 ([#43](https://github.com/samkerrcode/afterq/issues/43)): the environment allows only `v*` tags; its required reviewer was added on 2026-12-17, when a check before 0.1.1 found that the environment had only the tag policy, so the publish job would not have waited for approval. The `release tags` ruleset restricts creating, updating and deleting `v*` tags, with a bypass for repository admins. The maintainer configured the four Trusted Publishers. The workflow's `publish` job now waits for `draft`, as RELEASING.md describes.
- [x] The next release goes through the workflow. Done 2026-12-17: 0.1.1, tag `v0.1.1`. The run passed CI and the preflight on the tag, created the draft, waited for the maintainer's approval of the `release` environment, and published the four crates through Trusted Publishing; the maintainer then published the GitHub release.
- [x] Revoke the crates.io API token used for 0.1.0, by hand ([RELEASING.md › One-time setup](docs/RELEASING.md#one-time-setup), step 5). Done 2026-12-17 by the maintainer, after 0.1.1 was published through the workflow. Publishing by hand now needs a new scoped, short-lived token ([RELEASING.md › Publishing by hand](docs/RELEASING.md#publishing-by-hand)).

### Releases after 0.1

Patch releases carry fixes that break no caller. Breaking cleanups wait for the next minor release ([Stability promises](#stability-promises-for-embedding)). Each release has a GitHub milestone.

**Release plan** (decided 2026-12-17, [#44](https://github.com/samkerrcode/afterq/issues/44)): 0.1.1, a maintenance release; 0.2.0, API consolidation and compatibility; 0.3.0, Phase 3A (the second backend). Between the last two comes the first Python package, Python `afterq` 0.2.0 (Phase 7A, decided 2026-12-28); it has its own version and release, so it changes no Rust release number. Re-evaluated 2026-12-28, before building 0.2.0: the plan stands, and no Phase 3A or later work joins 0.2.0 (below). Later phases get release numbers as they start.

**0.1.1 (patch).**

- [x] **Replace `test-support` (R1, [#19](https://github.com/samkerrcode/afterq/issues/19)).** Done 2026-12-13. The HPKE key schedule and contexts moved to `crates/afterq/src/hpke/rfc9180.rs`, which `afterq-kat` compiles privately. The raw `key_schedule` and the key, base-nonce and exporter-secret getters are removed from every build, and the second AEAD key copy is gone. `test-support` is an inert declaration. The HPKE, `PQE1` and golden-vector checks are unchanged: every per-file KAT count is the same, plus 2 new published-API checks. New tests: the shared file has no build switches, a wrong expected intermediate value is caught, and `compile_fail` doctests (also run with the feature on, `cargo xtask features`) keep the removed API unavailable. The developer commands are unchanged.
- [x] Warn about hidden staged files left by a killed process ([#13](https://github.com/samkerrcode/afterq/issues/13), [#29](https://github.com/samkerrcode/afterq/pull/29)). Done 2026-12-15. `open -o`, `seal -o` and `keygen` report candidates by name only and never delete them; `keygen --force` keeps the old key as `.FILE.afterq-old-…`. Cleanup and reporting without writing are follow-up [#28](https://github.com/samkerrcode/afterq/issues/28).
- [x] CI reports one required check, `CI result` ([#31](https://github.com/samkerrcode/afterq/issues/31)). Done 2026-12-15. The workflow always starts; a first job runs every check unless the change is shown to be Markdown-only (other than `docs/SPEC.md`), so a docs-only PR no longer waits forever on checks that never report. `CI result` fails closed: any failure, cancellation or unexpected skip fails it. Every job has a timeout, each push to `main` keeps its own run, and the MSRV job (and `cargo xtask ci`) runs the tests and builds every target. **Decided: fuzz is required.** The 120 s fuzz job checks cryptographic and streaming invariants, not only crashes, so a finding blocks merging; no retries, and the budgets stay 120 s in CI and 20 s locally. Coverage-guided and longer fuzzing stay in Phase 8.
- [x] Maintainer: in one update, replace the 8 required checks of the main-branch ruleset with `CI result` (GitHub Actions), after it passes on #31's PR and before that PR merges; then confirm a Markdown-only PR merges without the bypass ([#31](https://github.com/samkerrcode/afterq/issues/31), Ruleset migration). Done 2026-12-15: the ruleset requires only `CI result`; [#32](https://github.com/samkerrcode/afterq/pull/32) merged with it, and the first push to `main` ran every check. The Markdown-only check is the PR that ticked this item: its build jobs are skipped and `CI result` passes. The ruleset's one approving review is a separate rule: a maintainer's own PR still needs another reviewer or the bypass.
- [x] Stretch: the Windows same-file check for hard links ([#14](https://github.com/samkerrcode/afterq/issues/14), [#36](https://github.com/samkerrcode/afterq/pull/36)). Done 2026-12-15, passing Windows CI. `file_index` is still unstable on 1.100, so the check opens the output with `share_mode(0)` while the input is held open for reading, after an exact match of size, creation and last-write times and attributes; any failure of that open refuses. No `unsafe`, no new dependency.

Release readiness, from the pre-0.1.1 review ([record](docs/reviews/pre-0.1.1.md)):

- [x] SPEC.md, STANDARDS.md and the registry docs say that `PQE1`'s bytes, registry assignments and golden vectors are fixed since 0.1.0; "provisional" refers to the assurance ([#41](https://github.com/samkerrcode/afterq/issues/41)). Done 2026-12-17 ([#47](https://github.com/samkerrcode/afterq/pull/47)).
- [x] CLI and docs qualify owner-only files (Unix only), verified output (the destination, not the disk) and object size (the suite's per-object limit), and the replaced-key warning no longer says to delete it ([#42](https://github.com/samkerrcode/afterq/issues/42)). Done 2026-12-17 ([#48](https://github.com/samkerrcode/afterq/pull/48)).
- [x] The release workflow publishes only after the draft exists; the one-time setup is recorded ([#43](https://github.com/samkerrcode/afterq/issues/43)). Done 2026-12-17 ([#49](https://github.com/samkerrcode/afterq/pull/49)).
- [x] This roadmap update ([#44](https://github.com/samkerrcode/afterq/issues/44)). Done 2026-12-17.
- [x] Release preparation and preflight ([#51](https://github.com/samkerrcode/afterq/issues/51)). Done 2026-12-17. `cargo --locked xtask release prepare X.Y.Z [--dry-run]` writes only the release metadata (version and `=` pins, the workspace entries of `Cargo.lock`, the CHANGELOG section and links, the README's demo download) and refuses a version that is not the next one, a patch with a declared `**Breaking:**` change, and any file layout it doesn't expect. `cargo --locked xtask release check X.Y.Z` checks the same read-only, then runs a locked publish dry run and compares the packaged README and license files; CI runs it on `release/X.Y.Z` PRs (required through `CI result`) and the release workflow on the tag. The workflow's registry lookup now tells a failed lookup (retried, then the job stops) from an unpublished version, the release jobs have timeouts, and each job writes a run summary. Version choice, the compatibility review, the tag, the approval and the GitHub release stay manual.
- [x] README and crate READMEs revised from a README review before the release. Done 2026-12-17. The README leads with a runnable quick start (the Rust example is a complete program), what is available today, and one section for security limits and compatibility; the `PQE1` status uses the #41 wording throughout; rotation by rewrap, with its zero-payload-read claim limited to detached headers, is marked planned; the roadmap names 0.2.0. The full architecture diagram moved to DESIGN.md; the release PR updates the README's release table (RELEASING.md step 2).
- [x] The release PR (`release/0.1.1`), following [RELEASING.md › Steps](docs/RELEASING.md#steps): `cargo --locked xtask release prepare 0.1.1`, the README status text, `cargo xtask ci --strict` and `cargo --locked xtask release check 0.1.1`. Then the tag and the first run through the release workflow ([Release automation](#release-automation-after-the-mvp)). Done 2026-12-17 ([#55](https://github.com/samkerrcode/afterq/pull/55)): `ci --strict` and `release check 0.1.1` passed locally and on the PR; 0.1.1 of the four crates is on crates.io, docs.rs built `afterq` 0.1.1, `cargo install --locked afterq-cli@0.1.1` installs a working `afterq`, and a new project with `cargo add afterq@0.1.1` builds and runs the README example.

**0.2.0 (minor): API consolidation and compatibility.** In this order, so that the compatibility checks exist before the breaking changes they check ([review of these decisions](docs/reviews/pr-57.md)):

- [x] Before building 0.2.0: re-evaluate whether any Phase 3A or later work joins it. Done 2026-12-28: none does. Phase 3A stays in 0.3.0: its decisions D3.1–D3.3 are open, no second backend exists yet, and 0.2.0 is useful without one. R3 also takes the backend traits out of the public API first, so 3A can revise them without breaking callers of `afterq`. The keyring contracts ([#39](https://github.com/samkerrcode/afterq/issues/39), [#40](https://github.com/samkerrcode/afterq/issues/40)) stay with gate G4. [#15](https://github.com/samkerrcode/afterq/issues/15) needs FFI or a dependency, [#16](https://github.com/samkerrcode/afterq/issues/16) has no named user, and [#37](https://github.com/samkerrcode/afterq/issues/37) waits for Rust to stabilize the API.
- [x] Check released artifacts and the public API against the last release in CI (R4, decided; [#45](https://github.com/samkerrcode/afterq/issues/45)). The artifact check comes first. Done 2026-12-28: `cargo xtask artifacts --tags` and `cargo xtask api`, in CI's `compat` job.
- [x] Make `afterq::hpke` crate-private (R2, decided; [#25](https://github.com/samkerrcode/afterq/issues/25)), the first part of #46. Done 2026-12-28: the check of the compiled receiver is now two `afterq` unit tests on the same 2 HPKE-PQ vectors (`crates/afterq/src/hpke/vectors.rs`), which `cargo xtask kat` runs after the harness. The sender functions that only outside callers could use (`setup_base_sender`, `seal_base`) are removed.
- [x] Remove the inert `test-support` feature ([#24](https://github.com/samkerrcode/afterq/issues/24)). Done 2026-12-28: a manifest that asks for `test-support` can no longer resolve to `afterq` 0.2.0.
- [x] Carry out the rest of R3, the supported public API surface, including the new `VERSION` constant that Python 0.2.0 needs (decided; [#46](https://github.com/samkerrcode/afterq/issues/46)). Done 2026-12-28: `afterq` exports only the two public categories in [DESIGN.md](docs/DESIGN.md#public-api-surface). `Keys::find` needs a token that only `afterq` can construct, and 4 `compile_fail` doctests cover both ways of calling it. Backends build their metadata with `afterq_core::backend::{backend_info, component, validated_module}`. Beyond the R3 list, `Suite::ALL` and `armor::Label::ALL` became slices, so that adding a suite or label doesn't change their type.
- [x] Leftover hidden files ([#28](https://github.com/samkerrcode/afterq/issues/28)). Done 2026-12-29. Reporting came first (2026-12-28): `afterq leftovers FILE`, and a key-pair check in `inspect` and `keygen`. Then cleanup (R5, decided): `afterq leftovers --delete FILE` deletes unfinished output and keeps every file that shows signs of a secret key. The warnings of `open -o`, `seal -o` and `keygen` are bounded: every possible earlier secret key, the first 3 other files, and a count of the rest.
- [x] Publishing: two rare failure paths leave an extra name ([#30](https://github.com/samkerrcode/afterq/issues/30)). Done 2026-12-28: the CLI warns when a published file keeps its hidden name, and says that an empty file it refuses to replace may be a placeholder. Messages only; nothing is deleted.
- [x] `seal -o` refuses when two existing files cannot be compared ([#38](https://github.com/samkerrcode/afterq/issues/38)). Done 2026-12-28. It compares through the open input itself, not by reopening its path. On Windows, standard input whose file record cannot be read still counts as a stream: `std` cannot tell it from a pipe or a console.
- [x] `--force` could replace a secret key or the command's own input ([#67](https://github.com/samkerrcode/afterq/issues/67)), a release blocker found in the pre-0.2.0 review. Done 2026-12-29: `seal` and `open` share one check of the destination before anything is staged. It refuses the input and every `-r` or `-k` file under any name, a file that starts as a secret key file does, and a file that cannot be compared or read. `keygen` refuses if `FILE.pub` holds a secret key. The limits are in THREAT_MODEL.md › Residual risk 10.

**Expert review in 0.2.0.** There is no human expert reviewer yet, so 0.2.0 goes ahead on these decisions without one. All nine `expert-review` issues stay open and non-blocking, outside the milestone, in the order of the [assurance track](#assurance-track-ongoing): [#3](https://github.com/samkerrcode/afterq/issues/3) and [#8](https://github.com/samkerrcode/afterq/issues/8) are the ones to seek first. Nothing in 0.2.0 changes the `PQE1` format or its cryptography, and its assurance stays provisional.

**Python 0.2.0 (Phase 7A): the first Python package.** Starts when Rust 0.2.0 is on crates.io and comes before Phase 3A. The work is tracked in [#58](https://github.com/samkerrcode/afterq/issues/58), in its own milestone.

Phase 7 waited behind the keyring, the stores and COSE, but a binding for `seal` and `open` needs none of them. It follows 0.2.0 because it should wrap the consolidated API (R3), and stays out of the 0.2.0 milestone so that wheel building cannot delay that release. The aim is to reach Python users, and possible reviewers, earlier. The cost is a second release process and a Python release for every breaking Rust minor. If packaging stalls, Phase 3A starts anyway: the two share no code beyond the published crate. The decisions were reviewed on 2026-12-28 ([record](docs/reviews/pr-59.md)).

- [ ] A maintainer checks by hand that `afterq` is still free on PyPI.
- [ ] Build, test and publish Python `afterq` 0.2.0 ([#58](https://github.com/samkerrcode/afterq/issues/58)).

## Phase notes (beyond Phase 2)

Expand each of these into a task list when its phase starts.

- **Phase 1.** Expanded into [Phase 1 tasks](#phase-1-tasks).
- **Phase 2.** Expanded into [Phase 2 tasks](#phase-2-tasks).
- **Phase 3.** Split into 3A (second backend and the capability matrix), 3B (remaining backend coverage) and 3C (`Embedded`). D3.6 keeps 3C from turning into an allocation-free rewrite of L1. The conformance matrix is the deliverable. Each cell (backend × capability × algorithm × vector) has an expected result written down first: pass, "unsupported", or open-only. Any other difference between backends is a bug in one of them or in the traits. The `aws-lc-rs` FIPS build needs CMake, Go and Clang, so run it in a CI container image. Backends that can't do deterministic encapsulation are checked by opening the committed golden vectors and by cross-backend round-trips (seal on one, open on another), not by byte-identical sealing. Decisions D3.1–D3.6 are made here, each by its sub-phase ([Phase 3 decisions](#phase-3-backend-and-embedded-decisions)). **Start with stored-key encoding (D3.1–D3.3; from the Phase 2 PR review):** `SecretKey::generate` always records `Seed`, and the golden-vector runner builds every key from a seed, but `aws-lc-rs` neither imports nor exports seeds ([backend-api-check.md](docs/backend-api-check.md)). An "open-only" run on such a backend would fail at key import, before it reaches the envelope. So the first integration test is generate → export → import → open in the encoding the backend supports, with expanded-key fixtures for the committed envelopes where they apply; seed import stays an explicit `Unsupported`, never a silent expansion through another library.
- **Phase 4.** Split into 4A foundations, 4B rotation, 4C consistency, 4D authority and audit, and 4E integration (Phases table). Pass gate G4 before writing keyring code; D4.8 (the L1/L2 contract, checked with a small integration spike) and D4.9 (storage consistency) come first, and the file provider demonstrates D4.9's guarantees before any Phase 5 provider starts ([#15](https://github.com/samkerrcode/afterq/issues/15), an atomic no-replace rename, is an input). Implement the [rewrap procedure](docs/DESIGN.md#l2-keyring-and-lifecycle) exactly: verify the complete old header, enforce policy on the whole resulting recipient set, verify the new header, publish conditionally. The rotation tests include two concurrent rotations, a writer still sealing to the old public key, and a restart after a write conflict. The rotation benchmark reports objects per second, header bytes, payload bytes read, root-provider calls, retries and peak memory. Stored keys carry algorithm IDs; rotation may change algorithm; `rewrap` (header only) and `re-seal` (new DEK, full rewrite) are separate commands. The U4 demo stores headers detached from payloads and should print something like `rewrapped 10,000 objects: header bytes rewritten 18 MB, payload bytes read 0`. That number is the headline result of the project, and it is only true for detached headers; the demo should also show the attached case honestly. Also in this phase: the `Compromised` state, which routes to re-seal; atomic per-object rewrap with a crash-injection test; deletion of old headers after a rewrap commits; the hash-chained audit log; and a check that refuses a classical asymmetric root key.
- **Phase 5.** Use `docker-compose.yml` with `vault server -dev`, LocalStack (KMS) and SoftHSM2. Integration tests are behind an `integration` feature and run in a separate CI job. Each provider implements only the capabilities it really has (`KeyStore`, `RootWrap`, `Signer`), and the tests are written per capability.
- **Phase 6.** Sender authentication (D6.1, D6.2) and COSE interoperability (D6.3) are independent and can ship separately. One constraint on D6.1 is already fixed: the frozen golden vector `r17-trailer` declares a well-formed trailer of type `0x0001` and expects `UnknownAlgorithm`, because v0 registers no trailer type. Either the first real trailer type is not `0x0001`, or the conformance expectations become version-aware so that vector stays a valid regression fixture; decide which with D6.1, without editing the vector. COSE's timing may follow the maturity of the external drafts rather than hold up the native format. Signatures record the signature algorithm ID and go in a trailer after the last chunk, covering the fixed header and the payload but not the stanzas, so that they survive rewrap and a recipient can't swap the payload ([DESIGN.md](docs/DESIGN.md#native-wire-format), open question 13). Get this construction reviewed before implementing it; it is the part of the project closest to new cryptography. Whether a signature is required, and from whom, comes from the caller's open policy; test that an unsigned but otherwise valid file fails when a signer is required. Ship ML-DSA plus SLH-DSA to prove that a second signature algorithm needs no format change. Independent PQ COSE implementations are scarce. If none can be used, write a small, separate decoder in Python in `interop/` that uses its own crypto libraries and only the spec, and test against that.
- **Phase 7.** Split into 7A (Python, brought forward: [Python 0.2.0](#releases-after-01)) and 7B (WASM, C). The WASM page in `web/` builds with `wasm-pack` and deploys to GitHub Pages. It is the most shareable demo. Python bindings ship with `examples/python/demo.ipynb`.
- **Phase 8.** Constant-time checks use `dudect-bencher` or valgrind/ctgrind-style taint checks on the secret-dependent paths in our own code. Backends are trusted only to the extent their upstream projects claim.
