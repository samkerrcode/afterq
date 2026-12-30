# Design

This document holds the architecture and the design rules: **what** the system is and **why**. The build order and status are in [ROADMAP.md](../ROADMAP.md). Byte-level detail lives in `docs/SPEC.md` once Phase 1 writes it, and from then on SPEC.md is authoritative for the wire format. This file then keeps only the rationale.

## Goals

A Rust library for post-quantum envelope encryption with key lifecycle management. The public crate is `afterq`.

1. **Follow standards rather than invent.** Use HPKE (RFC 9180) and its PQ KEMs, X-Wing, COSE, NIST SP 800-57 lifecycle states and Tink-compatible keysets. Where no standard exists yet, copy the closest well-reviewed design (age, Tink, TLS) and say so in the spec.
2. **Keep the layers strictly separate.**
3. **Be crypto-agile by construction.** New algorithms, combiners and draft revisions are added as data and backends, never as a redesign. See [Crypto agility](#crypto-agility).

## Layered architecture

```
L3  Adapters: CLI · C FFI · WASM · Python · KMS/HSM backends
L2  Keyring & lifecycle: KeySet, KeyVersion, RotationPolicy, rewrap engine, signed audit log, KeyStore / RootWrap / Signer traits
L1  Envelope: seal/open (one-shot), Sealer/Opener (streaming), native + COSE_Encrypt wire formats
L0  Primitive backends behind traits Kem, Aead, Kdf, Mac, Hash, Sig, Rng, plus the algorithm registry
```

The target architecture, with what each layer connects to. Most of L2 and L3 is still planned; [ROADMAP.md](../ROADMAP.md) has the status.

```mermaid
flowchart TB
    subgraph APPS["Your applications"]
        direction LR
        A1[Backup / archive tools]
        A2[SaaS services]
        A3[Browser apps]
        A4[Devices]
    end

    subgraph L3["L3 · Adapters"]
        direction LR
        CLI["afterq CLI"]
        FFI[C FFI]
        WASM[WASM]
        PY[Python]
    end

    subgraph L2["L2 · Keyring & lifecycle"]
        direction LR
        KS[Key versions &<br/>lifecycle states]
        ROT[Rotation &<br/>header-only rewrap]
        AUD[Signed key chain &<br/>audit log]
    end

    subgraph L1["L1 · Envelope"]
        direction LR
        SEAL["seal / open<br/>(one-shot & streaming)"]
        FMT[Native & COSE<br/>wire formats]
    end

    subgraph L0["L0 · Primitives"]
        direction LR
        REG[Algorithm registry]
        BE["One backend per build:<br/>RustCrypto · libcrux · aws-lc-rs"]
    end

    subgraph ROOT["Root of trust"]
        direction LR
        VAULT[HashiCorp Vault]
        KMS[AWS KMS]
        HSM[PKCS#11 HSM]
    end

    STORE[("Object store / disk<br/>headers + payloads")]

    APPS --> L3
    APPS -. embed the library .-> L2
    L3 --> L2
    L2 --> L1
    L1 --> L0
    L2 -- wrap tenant keys --> ROOT
    L1 -- read / write --> STORE
```

L0 has to cover **every** primitive the upper layers use, or the layering rule can't hold. `header_mac` needs HMAC (`Mac`), key fingerprints and signature digests need a hash (`Hash`), and sealing needs randomness (`Rng`). HPKE itself (the RFC 9180 key schedule) is implemented once in L1 over the L0 traits and tested against published HPKE vectors; it is a composition, not a primitive.

**Dependency rules:**
- Upper layers use only the L0 traits and registry. They never import a crypto library directly.
- L1 must work without L2. Nothing in the envelope layer may depend on the keyring.
- The backend is chosen by a **build-time feature flag**. Exactly one of these is enabled, and any other combination fails the build with `compile_error!`:
  - `rustcrypto`: pure Rust, `no_std`, embedded and WASM
  - `libcrux`: implementations with machine-checked proofs. `docs/STANDARDS.md` names, per algorithm, which implementation is used and which property the proof covers; the project claims nothing broader.
  - `aws-lc-rs`: can be built against a FIPS 140-3 validated module. That is a statement about the module, not about any deployment.
- A backend implements whatever subset of the registry it can. Asking for an algorithm the compiled backend lacks gives a clean "unsupported" error, never a fallback to another library.
- **Known cost of mutually exclusive features:** Cargo unifies features across a dependency graph, so two crates in one build that ask for different backends fail to compile. That is the intended behaviour (loud failure, no silent fallback), but it means: CI never uses `--all-features` and tests each backend separately; docs.rs builds with one named backend; and the library exposes a `backend_info()` call so an embedder can assert at run time which backend it actually got. It reports facts (library name and version, module name, version and build configuration, the algorithms served), not a bare `fips: true`, because a validated module being present doesn't mean an operation was an approved one.
- **Backends are tested by capability, not by label.** For every backend and algorithm the conformance matrix states the expected result: must pass, must report "unsupported", or open-only (the backend can't seal deterministically, so it is checked by opening committed vectors). CI fails on any unexpected change, including an algorithm that silently starts working.
- **Randomness belongs to the backend.** By default a backend uses its own RNG (the OS RNG, or the validated module's DRBG for `aws-lc-rs`). Some backends give no way to inject randomness into encapsulation, and in a FIPS build injecting it would leave approved mode. Deterministic (`derand`) operations are therefore an optional backend capability used for KATs and golden vectors, not part of the required trait surface. On `no_std` the caller supplies the RNG and owns its entropy quality.

### Public API surface

Decision R3 (2026-12-28, with R2 for HPKE), carried out in 0.2.0. `afterq` is a library for envelope encryption, so that is what it promises. Every item is in one of three categories:

| Category | Items | Promise |
|---|---|---|
| **Application API** | `seal`, `open`, `seal_detached`, `open_detached`, `Detached`, `Sealer`, `Opener`; `SealPolicy`, `OpenPolicy`; `PublicKey`, `SecretKey`, `KeySet`, `Keys`, `Fingerprint`, `FINGERPRINT_LEN`; `Suite`, `Status`, `KemId`; `Error`, `Result`; `SecretVec`; `MAX_CONTEXT_LEN`, `MAX_RECIPIENTS`; the `armor` and `io` modules | Semver |
| **Inspection and advanced integration** | `format`; `registry`, `KeyEncoding`, `Class` and the other identifier types (`AeadId`, `KdfId`, `MacId`, `HashId`, `SigId`, `ProfileId`, `StanzaType`, `ExtensionType`); `VERSION` (the crate's version, which a binding can't otherwise read from the crate it wraps); `backend_info()`, `BackendInfo`, and its field types `Component` and `ValidatedModule` | Semver. The module docs name the use (`afterq inspect`, checking which backend a build got) and say that these items follow the format and the registry, so they grow more often |
| **Backend and composition** | the `primitives` module (the `Dyn*` traits and `Rng`), `Backend`, `backend()`, `hpke`, the `secret` module (`SharedSecret`, `ct_eq`) | Not exported by `afterq`. The L0 items stay in `afterq-core`, documented as internal; `hpke` is crate-private |

- **The promise follows `afterq`'s exports.** An `afterq-core` item is covered when `afterq` exports it, together with its public methods and fields and the types they name. An item reached only through `afterq-core` or a backend crate has no stability promise, as those crates' docs already say. `afterq` pins the internal crates with `=`, so it always builds against the ones from its own release.
- **`Keys` is an argument type, not an extension point.** It is sealed, and its lookup method, `find`, is closed to callers outside the crate. Its signature (synchronous, a borrowed key, at most one match, no error) would otherwise be promised before decision D4.8 settles how a keyring supplies keys to L1. Having `find` in a private supertrait is not enough: outside code could still call it through a `K: Keys` bound or `&dyn Keys`. It also takes an argument of a type that only `afterq` can construct. `compile_fail` doctests check both routes.
- **Streams can move between threads.** `Sealer`, `Opener` and `io::OpenReader` (over a `Send` reader) are `Send`, and `SecretKey` and `KeySet` are `Send + Sync` ([#69](https://github.com/samkerrcode/afterq/issues/69)). `Opener` borrows its keys, so `Keys` requires `Sync`, and no more than that. `crates/afterq/tests/public_api.rs` checks all of this.
- **Publishing a file reports what it left behind.** `io::StagedFile::publish` and `io::open_to_path` succeed once the destination holds the complete file. If the hidden name could not be removed, the result says so (`PublishOutcome::leftover`, [#68](https://github.com/samkerrcode/afterq/issues/68)). Both result types are `#[must_use]`, so a caller who ignores one gets a compiler warning. It promises nothing about durability: a failure to sync the directory is not reported. Not chosen: separate `*_with_report` functions, which would leave two ways to do the same thing.
- **A caller can check the destination at the last moment.** `io::StagedFile::publish_checked` runs the caller's check after the file is synced and before it is put in place, so that the sync does not widen the race between the two ([#73](https://github.com/samkerrcode/afterq/issues/73)). The library supplies the moment, not the check: what makes a file safe to replace is the application's decision.
- **Types likely to grow are `#[non_exhaustive]`:** `Status`, `Class`, `KdfShape`, `Source`, `BackendInfo`, `Component` and `ValidatedModule`, and in `io` `PublishOutcome` and `OpenFileOutcome`. Another crate can't build a non-exhaustive struct with a literal, so `afterq-core` gives backend crates a way to build `BackendInfo`, `Component` and `ValidatedModule`. It works in a `static`, where backends declare their metadata, and it is made of free `const` functions in `afterq_core::backend`, a module that `afterq` doesn't export: a public method on the type itself would become part of `afterq`'s API through the re-export. `BackendInfo` is built from `BackendFacts`, an exhaustive struct with the same fields, so a new field fails to compile in every backend until that backend states a value. `Detached` (a header and a payload) and `io::Overwrite` (yes or no) stay exhaustive, because neither is expected to grow. `Suite::ALL` and `armor::Label::ALL` are slices, not arrays, so that a new suite or label doesn't change their type.
- **Code in this repository that used the third category** (the `kem_roundtrip` example, the `primitives` benchmark, the known-answer harness) reaches the internal crates directly. An application should not.

## L1: Envelope

### Suites

Callers pick a **suite**, never individual primitives. A suite is two things, and they have different lifetimes:

- A **payload profile**: the KDF, the payload AEAD and the header MAC. Its ID is in the fixed header. It is fixed for the life of the object, because every chunk is bound to it; only a re-seal changes it.
- **Writer defaults**: the recipient KEM and the HPKE KDF and AEAD used to wrap the DEK. These are not in the fixed header. Each stanza records its own IDs, and a rewrap may change them without touching the profile.

So a reader needs no hidden table: the profile ID names the payload processing, and each stanza names its own wrapping.

| Payload profile | KDF | Payload AEAD | Header MAC |
|---|---|---|---|
| `aes256gcm-sha256` | HKDF-SHA256 | AES-256-GCM | HMAC-SHA256 |
| `xchacha20-sha256` | HKDF-SHA256 | XChaCha20-Poly1305 | HMAC-SHA256 |
| `aes256gcm-sha384` | HKDF-SHA384 | AES-256-GCM | HMAC-SHA384 |
| `chacha20-sha256` | HKDF-SHA256 | ChaCha20-Poly1305 | HMAC-SHA256 |

| Suite | Payload profile | Recipient KEM (default) | DEK wrap (HPKE KDF, AEAD) | Notes |
|---|---|---|---|---|
| `Default` | `aes256gcm-sha256` | X-Wing (X25519 + ML-KEM-768) | HKDF-SHA256, AES-256-GCM | |
| `DefaultXChaCha` | `xchacha20-sha256` | X-Wing | HKDF-SHA256, ChaCha20-Poly1305 | No AES hardware; WASM |
| `Cnsa2` | `aes256gcm-sha384` | ML-KEM-1024 | HKDF-SHA384, AES-256-GCM | |
| `Fips` | as `Cnsa2` | | | Only with `aws-lc-rs` built against its validated module. The name is under review (open question 26); not in the Phase 0 registry until D3.4 decides it |
| `Embedded` | `chacha20-sha256` | ML-KEM-768 | HKDF-SHA256, ChaCha20-Poly1305 | For `no_std` targets. What that promises (allocation, memory, targets) is decision D3.6; proposed: `no_std` + `alloc`, measured on a constrained target |

- The header MAC is named in the profile, not derived from the KDF. "HMAC with the KDF's hash" would have no meaning for a future SHAKE-based KDF.
- HPKE has no XChaCha20 AEAD, so the DEK-wrap AEAD is listed separately from the payload AEAD.
- `Fips` means "every primitive call goes to a FIPS-validated module". Whether a deployment as a whole runs in an approved mode is the embedder's compliance question, and the docs must say so.
- The pure-Rust `Default` suite relies on the backend's constant-time software AES where there is no AES hardware; prefer `DefaultXChaCha` on such targets.
- **A suite names the recipient KEMs it seals to (decision D2.6).** `Cnsa2` seals only to ML-KEM-1024, because CNSA 2.0 names ML-KEM-1024 for key establishment; sealing an object with the CNSA 2.0 profile to an X-Wing key would give a file that looks compliant and is not. `Default`, `DefaultXChaCha` and `Embedded` seal to any registered post-quantum or hybrid KEM, so mixed teams work. `seal` refuses any other recipient with `Policy`. On the reading side, an open policy may require a suite: the object's profile must be the suite's, and the stanza that is opened must use a KEM the suite allows and the suite's HPKE KDF and AEAD. Opening stays permissive by default, since the profile and every stanza name their own algorithms; requiring a suite is for callers with a compliance boundary.

Algorithm IDs reuse the HPKE / IANA codepoints wherever those exist and are final. Algorithms that are still drafts get private-use wire IDs until their specifications are final (see [Draft tracking](#draft-tracking)).

### Sealing

1. Generate a random 256-bit DEK and a random payload nonce. A DEK is used for exactly one object and is never reused, cached or derived from anything else.
2. Derive subkeys from the DEK with the profile's KDF: HKDF-Extract with the payload nonce as salt, then HKDF-Expand with distinct labels for the payload key, the STREAM nonce prefix and the header MAC key. Every label includes the fixed-header bytes and the caller's **context** (see [Caller context](#caller-context)), so keys derived under one profile, version, chunk size or context can never be valid under another.
3. Encrypt the data with STREAM-chunked AEAD (64 KiB chunks by default, set by `chunk_log2`). Each chunk nonce is `prefix ‖ counter (u32, big-endian) ‖ last_flag (1 byte)`, the layout Tink's streaming AEAD uses, with the prefix filling the rest of the profile's nonce length. Reordering and truncation are detected and decryption runs in constant memory. The chunk AAD is the **fixed header** only. The last chunk may be empty only when the whole payload is empty (as in age), so every plaintext has exactly one encoding.
   - **Size limits are two separate things.** The counter gives a structural ceiling of 2^32 chunks (256 TiB at 64 KiB). SPEC.md also sets, per profile, a maximum number of bytes and chunks under one key, taken from the AEAD's published usage limits; it may be lower than the structural ceiling and is the one that is enforced. The sealer fails before either limit is passed, and the opener rejects a stream that passes them. The boundary is tested by injecting the counter state, not with a giant file.
4. Wrap the DEK for each recipient with HPKE base mode, using a PQ or hybrid KEM. Each recipient stanza records its own HPKE (KEM, KDF, AEAD) IDs. Mixed algorithms are allowed, but **if any recipient is post-quantum, classical-only recipients are rejected** (the same rule as age). The registry knows which KEMs count as PQ. The rule is checked on seal *and* on rewrap, so a rewrap can never weaken a file. Public keys are validated when they are parsed (for ML-KEM, the FIPS 203 encapsulation-key check), not when they are first used.
5. Compute `header_mac` with the header MAC key over every header byte before it: the fixed header, `header_len`, the stanzas and the extensions.

**Why chunks bind only the fixed header:** rewrap replaces recipient stanzas. If chunks authenticated the stanzas, every rewrap would mean re-encrypting all the data, which breaks the L2 promise. The stanzas are covered by `header_mac` instead. Whoever rewraps holds the DEK, so they can recompute it.

**The key-commitment claim, stated for review.** Written out with the exact transcript in [SPEC.md § 6.7](SPEC.md#67-the-key-commitment-claim); AI-reviewed at gate G1a (2026-12-11), which made it computational and scoped it to readers who pass the MAC; **awaiting expert review** (G1b, decision D1.3). This envelope is our own composition of standard parts. HPKE's and Tink's proofs don't cover it, and vectors we generate ourselves only show that the code keeps doing what it does. So the claim is written down precisely and reviewed independently in Phase 1 (open question 20):

- *Adversary:* a malicious sender who chooses every byte of the file, including the profile ID, the stanzas and a different DEK per recipient.
- *Claim (computational):* under the assumptions below, it is infeasible to construct one file for which two different (DEK, context) pairs both pass `header_mac`. Any two readers who get past the MAC therefore derive the same payload key and see the same plaintext or the same failure ("invisible salamanders" on non-committing AEADs such as GCM are ruled out). It says nothing about readers who fail: a malicious sender can always make one recipient fail to open.
- *What is committed:* the DEK and context (through the MAC key), and every header byte (through the MAC input). The profile ID is in the fixed header, so one file has one MAC algorithm and one label set; the claim has to hold across profiles and across draft and final algorithm IDs, not just within one.
- *What it rests on:* collision resistance, for adversarially chosen inputs, of the profile's HMAC in its key on a fixed message, and of the KDF from (DEK, nonce, fixed header, context) to the MAC key. These are assumptions beyond the PRF security that confidentiality needs; the injective `info` encoding only rules out ambiguous serialization.
- *What it needs from the reader:* `header_mac` is checked **before** any plaintext is released.

The exact labels, the MAC input and the HPKE `info` and `aad` are frozen in SPEC.md before any vector is called normative. Any later change must keep the claim.

### Caller context

`seal` and `open` take an optional **context**: bytes the application supplies on both sides, such as tenant, object ID and purpose. It is not stored in the file. It is mixed into the key schedule with a length prefix, so opening with a different context fails at the header MAC, before any plaintext, with the usual opaque error.

- **Why it exists:** `header_mac` and the chunk AAD bind a header to its payload. They do not tell an application that this valid header-and-payload pair is the object it asked for. Without a context, a storage adversary can swap two complete objects sealed to the same tenant key and both open cleanly. This is the same role associated data plays in Tink's streaming AEAD.
- **What goes in it:** stable identity only. It must survive rotation, so it never contains a key version or a generation number.
- **Rewrap needs it.** The rewrap engine supplies the context for the object it believes it is rewrapping, so a rewrap also checks identity.
- **What it does not give:** freshness. An old but once-valid header for the same object still opens (see [Object identity and freshness](#object-identity-and-freshness)). It is also not a replay defence: an application that must detect duplicate delivery puts a message ID in the context or the payload and tracks it itself.
- The empty context is the default and is a distinct value, not "skip the binding". It is encoded with a `u16` length prefix and is at most 4096 bytes ([SPEC.md § 6.2](SPEC.md#62-key-schedule), decision D1.4).

### Opening

The order of checks is part of the design, because a reader handles hostile input. The caller supplies its keys, the expected context and an open policy; none of these come from the file.

1. Parse the fixed header and `header_len`. Reject an unknown magic (the only version indicator), any reserved flag bit that is set, a `chunk_log2` outside the range SPEC.md allows, and a `header_len` above the maximum. All of this happens before anything is allocated from attacker-controlled lengths.
2. Parse stanzas and extensions strictly inside `header_len`. Reject unknown critical extensions; skip unknown stanza types and unknown non-critical extensions.
3. Try stanzas the caller holds a key for. `key_id` is an unauthenticated hint that narrows the search; it is never trusted. A stanza that fails to open is skipped, not reported.
4. Derive the subkeys and verify `header_mac` in constant time.
5. Only then decrypt chunks.

Every failure from the first unwrap on returns the same opaque error. Before that, the reader decides only on public data (the header, the public half of the caller's key, the policy) and says which check failed; SPEC.md › [Opening and must-reject rules](SPEC.md#8-opening-and-must-reject-rules) numbers every rule and gives its error. Phase 1 refines the earlier "opaque after step 2": "no stanza names this key" is its own public error, because `key_id` is visible in clear anyway.

**Work is budgeted, not just memory.** `header_len` bounds allocation, but a hostile header can still demand work: many stanzas, many candidates per `key_id`, or a remote unwrap per candidate. SPEC.md sets a maximum recipient count, and the opener enforces a maximum number of candidate keys per hint and a maximum number of unwrap attempts per file, with a lower default when unwrapping calls a remote key service. Keys are found by an indexed lookup on `key_id`, never by scanning a keyring.

**Three questions a reader answers separately,** each with its own non-secret error: is the format recognized (the IDs are in the registry), is the backend able (this build implements them), and does policy permit it (algorithm status and the caller's minimum). They are checked on public header bytes, before any secret operation.

**The shape of `open` (decision D1.8).** `open(keys, context, &policy, envelope)` and `open_detached(keys, context, &policy, header, payload)`, where `keys` is one `SecretKey` or a `KeySet` (Phase 2), found by an indexed lookup on (KEM, `key_id`). The policy is a non-exhaustive struct with a `Default`, so fields can be added without breaking callers: it holds the least acceptable algorithm status (default `Deprecated`, so only `Forbidden` is refused), the unwrap budget (default 16, counted over all the caller's keys) and, from Phase 2, an optional required suite (D2.6); an expected signer, per-hint candidate limits and legacy access join it later. `seal(suite, recipients, context, &seal_policy, plaintext)` takes a matching `SealPolicy` (D2.1, [Algorithm status](#algorithm-status)). The errors map onto the three questions: `UnknownAlgorithm` (format unknown, including another magic or an unknown critical extension), `Unsupported` (backend unable), `Policy` (policy refuses). Two more public errors are needed: `Malformed` (bytes the format does not allow) and `NoRecipient` (no stanza names the caller's key). `Crypto` is the single opaque error for everything after the first unwrap. A context over the limit is the caller's error, `InvalidLength`.

**What "opened" means.** There are three levels and the API keeps them apart:

- *Chunk authenticated:* this chunk is what the sealer wrote at this position. The streaming `Opener` yields plaintext at this level, and truncation is only detected at the final chunk.
- *Object authenticated:* every chunk and the final-chunk marker verified. One-shot `open` returns only at this level. For streams there is a verified-output path that withholds or stages output until `finish` succeeds; the CLI uses it (temporary file, rename on success).

**Streaming output (decision D2.3).** Both levels are offered, under names that say which is which. The streaming `Opener` (and `io::OpenReader`, `io::open_stream` over it) hands out each chunk's plaintext as soon as that chunk authenticates, and its documentation says the output is **provisional until `finish` returns `Ok`**: a truncated object yields a correct prefix and then an error. It never releases anything before `header_mac` has verified, and it reports exactly the errors one-shot `open` reports. The verified paths are one-shot `open` (in memory) and `io::open_to_path`, which writes to a new temporary file in the destination directory (owner-only on Unix; elsewhere the directory's default permissions), syncs it, and renames it into place (or hard-links it, to refuse an existing file; where there are no hard links, it reserves the name by exclusive creation and renames over the reservation) only after `finish`; on failure it tries to remove the temporary file, best effort (a failed removal or a killed process leaves it behind). The CLI stages sealed files and key files the same way (`io::StagedFile`). The `std` writers (`io::SealWriter`, `io::ArmorWriter`) treat any error, theirs or the inner writer's, as final, because the sealer has already consumed the plaintext; the readers repeat a format or authentication error on every later read. The CLI writes files through the verified path, holds standard-output plaintext in memory up to 64 MiB until the object is authenticated, and streams provisional plaintext only with `--provisional`. The release of unverified plaintext is the decision most worth an outside look, and is tracked for expert review (issue #10).
- *Sender authenticated:* a signature from a signer the caller expects verified. Who is expected, and whether a signature is required, is part of the open policy supplied by the caller. A flag inside the file can't be that policy: a recipient holds the DEK and can always produce a fresh, validly sealed, unsigned file.

### Header placement

The header and the payload are separable byte strings: nothing in the payload depends on the stanzas. That matters because **header-only rewrap is only real if the header can be replaced without moving the payload.** A rewrap usually changes the header's length (an ML-KEM-1024 stanza is larger than an X-Wing one), and object stores cannot overwrite the front of an object in place. Two placements are therefore supported from Phase 1:

- **Attached** (default for the CLI and one-shot use): `header ‖ payload` in one stream. Rewrapping an attached file in place rewrites the file unless the new header fits the old length, which a non-critical padding extension can arrange.
- **Detached** (what the keyring uses for object stores): the header is stored as its own small object or as object metadata, and the payload object is immutable. Rewrap reads and writes headers only. This is the mode the "zero payload bytes read" claim refers to.

Both carry identical bytes; attached is the concatenation of detached.

### Small messages, and what the envelope is not

One-shot `seal` and `open` treat the payload as bytes, so a queue event, an email body or an HTTP request body is one authenticated chunk. That makes the envelope a good fit for **store-and-forward messages**: a self-contained body sealed to known recipient keys, which may sit in a queue, a database or a proxy, and which recipients open later, possibly offline.

It is not a session protocol and must not be described as one:

- There is no ratchet and no forward secrecy. Compromise of a long-lived recipient key exposes every recorded message sealed to it.
- There is no ordering or replay detection *between* envelopes. Chunk counters cover one payload only.
- It does not authenticate a connection or bind a message to a transport, an HTTP method or a route unless the application puts those in the context. It complements TLS and SSH (the object stays sealed after delivery); it replaces neither.
- A sender signature, when used, proves origin. It does not prove freshness or prevent duplicate delivery.

The cost for small messages is the header, not chunking. A short message pays one 16-byte tag, but also one KEM encapsulation and one wrapped DEK **per recipient**, plus the fixed header and MAC: roughly 1.3 KB for a single X-Wing recipient and about 1.2 KB more for each additional one (SPEC.md gives exact sizes). That is reasonable for a message that is stored or forwarded on its own, and a poor default for every packet on an established connection.

### Native wire format

[SPEC.md](SPEC.md) is authoritative for bytes from Phase 1. In outline:

```
fixed header:   magic "PQE1" | profile u16 | chunk_log2 u8 | flags u8 | payload_nonce (24B)      32 bytes
header_len:     u32, the length of the whole header, fixed header to header_mac
stanzas:        count u16 (1..=256) | stanza*        stanza: type u16 | len u32 | body
  type HPKE:    kem_id u16 | kdf_id u16 | aead_id u16 | key_id (16B) | enc_len u16 | enc | wrapped_len u16 | wrapped_dek
extensions:     count u16 (0..=64) | ext*            ext: type u16 (top bit = critical) | len u32 | body; types strictly increasing
header_mac:     length set by the profile (32B for HMAC-SHA256, 48B for HMAC-SHA384)
payload:        chunk_0 … chunk_n (last)
trailer:        only if the TRAILER flag is set; its type and exact length are declared in a critical extension
```

What Phase 1 changed from the draft that stood here, and why:

- **One version indicator.** The `ver` byte is gone; the magic changes (`PQE2`) on a structural change (open question 12).
- **Fixed-width lengths** instead of varints, so every value has one encoding (open question 11).
- **`header_len` counts the whole header**, so `header ‖ payload` splits at `header_len` without parsing.
- **The end of the payload is specified** (open question 19). A trailer, when one exists, declares its exact length in a MAC-covered critical extension; a reader that cannot seek holds back one full chunk plus the trailer length plus one byte. SPEC.md § 4.2 has the byte examples. Phase 1 registers no trailer type, so a v0 reader refuses any object that declares one.
- **HPKE `aad`** is the 22-byte stanza metadata (algorithm IDs and `key_id`), not `key_id` alone (open question 14), and `info` is a label plus the fixed header. Both are in the review packet.

The points below still hold:

- `header_len` lets a reader bound its allocation, find the payload and split off a detached header without parsing stanzas. It sits outside the fixed header because a rewrap changes it.
- `flags` bits that are not defined must be zero, and a reader rejects any it doesn't know. Bit 0 means "a trailer follows the last chunk" (see sender authentication below), so adding a trailer later is not a structural change.
- `key_id` is 16 opaque bytes to L1. The keyring fills it with the key version ID. Standalone use fills it with the first 16 bytes of the SHA-256 of `algorithm ID ‖ public key`. It is a lookup hint only. It is visible in clear, so files sealed to the same key are linkable: **recipient anonymity is a non-goal** (age makes the opposite choice).
- Input smaller than one chunk uses the same format. The only streaming overhead is one 16-byte tag per chunk.
- Data is treated as bytes. Armored (base64) output is optional, and the decoder is strict: one canonical encoding, no trailing data ([SPEC.md § 5.5](SPEC.md#55-armor): RFC 7468 strict form, for key records and envelopes alike).
- A COSE_Encrypt mode, following the COSE PQ-KEM / HPKE drafts, exists for cross-language interoperability.
- Optional sender authentication uses a registered signature algorithm (ML-DSA first). HPKE base mode alone does not authenticate the sender. **A signature over the header alone is not enough:** every recipient, and the rewrap engine, holds the DEK and could replace the payload while keeping such a signature valid, and a signature that covered the stanzas would be broken by every rewrap. The signature therefore has to cover the fixed header and the payload and exclude the stanzas. A streaming sealer only knows a payload digest at the end, so the signature goes in a trailer after the last chunk, and its length must be known when the header is written (the declared-length framing). The exact construction is open question 13 and is settled, with review, before Phase 6. Whether a signature is *required*, and from whom, is decided by the caller's open policy, never by the file (see [Opening](#opening)).

## L2: Keyring and lifecycle

- **Store seeds, not expanded keys:** for example a 64-byte ML-KEM seed (`d ‖ z`) and a 32-byte X-Wing seed. Seed sizes are registry data. Every stored key records its **algorithm ID, parameter set and key encoding** next to the key bytes. Keys expand on use and are zeroized afterwards. The store makes no assumption about key size, because some future KEMs have public keys in the megabytes. The encoding tag exists because not every backend can import a seed: if the FIPS backend only accepts expanded decapsulation keys, a `Fips` keyring stores that encoding under its own tag rather than leaving the validated module to expand seeds (open question 15).
- **Hierarchy:** root key (in an HSM/KMS, never exported) → per-tenant/domain KEK (a PQ KEM keypair) → per-object DEK.
  - **The root must not be the weak link.** The root wrap uses a 256-bit symmetric key (AES-256 key wrap or AEAD in the KMS/HSM), or a PQ KEM where the device offers one. A classical asymmetric root (RSA or ECC wrapping) is rejected, because it would make the whole hierarchy harvestable.
  - The connection to a remote KMS is outside this library. The threat model records that a classical-only TLS channel to the KMS exposes wrap and unwrap traffic to harvest-now-decrypt-later.
- **Lifecycle states (NIST SP 800-57):** `Pending → Active → DecryptOnly → Retired → Destroyed`, plus `Compromised`, which can be entered from any state before `Destroyed`.
  - Only `Active` keys encrypt.
  - `DecryptOnly` keys still decrypt.
  - `Retired` forces a rewrap.
  - `Compromised` keys never encrypt and decrypt only for recovery, with an explicit flag. Objects under a compromised key need a **re-seal**, not a rewrap (see below).
  - `Destroyed` wipes the key material and records the destruction in the audit log.
- **Rotation:**
  1. Create a `Pending` version and distribute its public key.
  2. Promote it to `Active` and demote the old version to `DecryptOnly`.
  3. Rewrap each object's header (procedure below). Only the header is rewritten; **bulk ciphertext is never read or rewritten.**
  4. Once no *live* object references the old version, move it to `Retired`, then `Destroyed`.
- **Rewrap procedure.** A rewriter is held to a stricter standard than a reader, because what it publishes becomes the authentic header:
  1. Unwrap the DEK and **verify the complete old header** (`header_mac`, with the object's context) exactly as `open` does. Being able to unwrap the DEK says nothing about whether the other stanzas or the extensions are authentic.
  2. Apply one authorized change to the recipient set.
  3. Enforce policy over the **complete resulting recipient set**, not just the new stanza: the PQ-recipient rule and the minimum algorithm status. A reader may skip a stanza type or non-critical extension it doesn't know; a rewriter must not carry one forward silently, because it can't classify the protection it offers. It fails unless the caller explicitly chooses to drop or keep it.
  4. Build the new header, recompute `header_mac`, and verify that the new header opens to the same DEK.
  5. Publish it only if the stored header is still the one read in step 1 (rename, or a conditional put). On a conflict, start again from step 1 with the new stored header.

  A crash or failure at any step leaves the old header in place and publishes nothing. Test: altering an unrelated stanza or extension, while leaving the operator's own wrap intact, makes rewrap fail.
- **Rotation is safe under concurrency.** Two rotations running at once, a writer still sealing to the old public key, and a restart after a write conflict all end with every object openable and none left on a retired version.
- **Retirement needs evidence.** The keyring knows that no live object references a version either from an index it maintains or from a full scan that completed after the version stopped being `Active`. Copies in backups and versioned storage are a different matter: they keep referring to the old version, and the docs say that destroying a key makes those copies unreadable.
- **A new version may use a different algorithm from the old one.** Rotation is the mechanism for migrating between algorithms (see below).
- **Rewrap and re-seal are different operations:**
  - Rewrap changes how the DEK is wrapped (recipient KEM, key version). It is cheap and touches only the header.
  - Re-seal generates a new DEK and rewrites everything. It is needed when a payload primitive (AEAD, KDF) is deprecated, **and whenever the old wrapping can no longer be trusted.**
- **Rewrap is not revocation.** A rewrap keeps the DEK. Anyone who holds the old KEK, or who later breaks the old KEM, and who has a copy of the *old* header can still recover the DEK and read the payload. So:
  - Routine rotation and planned algorithm migration: rewrap is enough, and it stops the exposure from growing.
  - Key compromise, or migration away from a KEM that is believed broken, where old headers may have been copied: re-seal. The API and CLI say this in their docs, and `Compromised` keys route to re-seal by default.
  - Old headers are deleted, not archived, once a rewrap commits.
- **Signed key chain and its signing authority.** A tenant KEK is a KEM keypair and the root is a symmetric wrapping key; neither can produce a publicly verifiable signature. Key-version records are therefore signed by a separate **keyring authority**:
  - The authority is a signature keypair (ML-DSA or SLH-DSA), held in the HSM/KMS where one can sign, otherwise in the keyring under the root. Its public key is the **trust anchor**, which verifiers get out of band.
  - It signs each key-version record: keyset (tenant) ID, version number, purpose, algorithm ID, public key, and the hash of the previous record. Every signature records its algorithm ID, so the chain can move to another signature algorithm.
  - Only the authority can introduce a new version. A verifier accepts a recipient public key only with a valid chain to its anchor.
  - Recovery when the authority is compromised needs a second, offline **recovery key** (SLH-DSA is a good fit) named in the trust anchor, which can sign a replacement authority. Without one, recovery means redistributing the anchor by hand.
  - Who may hold the authority, and the exact record, are open question 24.
- **`RotationPolicy`:** crypto-period per key version, maximum number of objects encrypted per KEK version, minimum algorithm status (see [Algorithm status](#algorithm-status)), and scheduling hooks.
- **Three capabilities, three traits.** Storing records, wrapping under the root and signing are different capabilities that different providers offer, so they are not one interface:
  - `KeyStore`: persistent key-version records: `get`, `put`, `list_versions`, and `set_state` as a compare-and-swap.
  - `RootWrap`: `wrap` and `unwrap` under the root key.
  - `Signer`: `sign` and `public_key` for the keyring authority.

  A deployment combines providers: for example records in a local file or database, `RootWrap` in a KMS, `Signer` in an HSM. No provider has to pretend to be all three, and a local emulator tests each contract on its own. Backends: an encrypted local file, HashiCorp Vault, AWS KMS and PKCS#11. GCP and Azure may be added later.
- **Audit log:** append-only and hash-chained (each entry includes the hash of the previous one), with checkpoints signed by the keyring authority, so removing or reordering entries is detectable, not just editing them. Entries never contain key material or plaintext. A checkpoint stored next to the log can be rolled back together with it, so detecting truncation needs the latest checkpoint to be kept somewhere the storage adversary can't rewrite. `audit verify` takes an expected checkpoint for that reason and says plainly when it was run without one.

### Object identity and freshness

These are two different properties and the design treats them separately.

- **Identity:** "this is the object I asked for". L1 provides it through the [caller context](#caller-context). The keyring always sets a context of tenant, object ID and purpose. Test: swapping two complete objects under one tenant key makes both fail to open.
- **Freshness:** "this is the *current* header for that object". Cryptography inside the file can't provide it: an old header was valid once and still verifies. A conditional write prevents a lost update but doesn't detect a restored old header. Detecting rollback needs the expected generation (or header digest) to come from state the storage adversary can't roll back, such as the application's own database.
- **Position (open question 23):** L1 does not provide rollback protection, and the README says so. L2 offers it as an option: a small manifest trait through which the embedder stores and supplies the expected header digest per object. Without it, the documented consequence is that an adversary who controls storage can restore an old header, which matters most after a recipient has been removed. Tests when the manifest is used: restoring an old header after rotation fails; restoring a log together with its old checkpoint is detected when the expected checkpoint is supplied.

## L3: Adapters

### Python

Decisions D7.1-Py and D7.2-Py (2026-12-28), built in Phase 7A ([#58](https://github.com/samkerrcode/afterq/issues/58)). The package's stubs (`python/afterq/_native.pyi`) have the exact signatures.

| Python | Wraps |
|---|---|
| `SecretKey`, `PublicKey`, `Fingerprint`: `SecretKey.generate(suite=Suite.DEFAULT)`, armor in and out, fingerprint. Immutable | The same types in `afterq` |
| `seal(data, recipients, *, context=b"", suite=Suite.DEFAULT, allow_experimental=False)` | `afterq::seal` |
| `open(data, keys, *, context=b"")` | `afterq::open` with the default `OpenPolicy` |
| `seal_file(source, destination, recipients, *, context=b"", suite=Suite.DEFAULT, allow_experimental=False, overwrite=False)` | `io::seal_stream` into an `io::StagedFile` |
| `open_file(source, destination, keys, *, context=b"", overwrite=False)` | `io::open_to_path` |
| `Suite`; `AfterQError` with one subclass per Rust `Error` variant | `Suite`, `Error` |
| `__version__`, `rust_version`, `supported_formats` | The package's own version; `afterq::VERSION`; `format::MAGIC` |

- **It is an adapter.** It uses only `afterq`'s public API ([Public API surface](#public-api-surface)), adds no cryptography, and has no primitives or deterministic operations. A file sealed from Python is an ordinary `PQE1` file.
- **The opt-in stays visible.** Every suite is `Experimental` today, so `seal` and `seal_file` fail unless the caller passes `allow_experimental=True`. Only a real `bool` is accepted, so the string `"false"` is a `TypeError`, not consent. There is no global switch.
- **Errors keep Rust's classes and stay opaque.** Each `Error` variant has its own exception under `AfterQError`, and a variant the package doesn't know yet raises `AfterQError` itself. An exception says what the Rust error says and nothing more about why decryption failed. Everything else uses Python's own exceptions: `TypeError` and `ValueError` for arguments, and `FileExistsError`, `FileNotFoundError` or `PermissionError` for files. The file functions return an AfterQ error inside an `io::Error`, so the binding takes it out first (`io::afterq_error`); otherwise a tampered file would look like an I/O problem.
- **Files.** Paths are `str` or `os.PathLike`. The data stays in Rust, in constant memory, and never passes through a Python object. An existing destination is refused unless `overwrite=True`, and the destination is untouched when a call fails. For `open_file` that means *verified before it gets its name*, not *never on disk before it is verified*: the staged file, its cleanup and its permissions have the limits described in [Opening](#opening) and in the `io::open_to_path` docs.
- **A leftover hidden name is a warning.** If the file was published but its hidden name could not be removed (`PublishOutcome::leftover`, [#68](https://github.com/samkerrcode/afterq/issues/68)), `open_file` and `seal_file` still succeed, and issue a Python warning that gives the hidden name. An exception would say that the call failed, and it did not. The category is `RuntimeWarning`, which Python shows by default. Where the caller has made warnings errors (`-W error`), the warning goes to `sys.unraisablehook` instead: an exception from these functions always means that the destination is as it was. `KeyboardInterrupt` and the like still pass through.
- **Source and destination must be different files,** even with `overwrite=True`. Otherwise sealing a file onto itself replaces the only plaintext with its ciphertext. The CLI has this check but the library does not, so the package makes its own with `os.path.samefile`, before anything is written, and raises `ValueError`.
- **Concurrency.** Calls release Python's global interpreter lock while Rust works, and while the source is being opened, which on a pipe waits for its writer. Other threads keep running, and `asyncio.to_thread` serves async code. The package adds no async API, callbacks or threads of its own. The file functions look for pending signals every 8 MiB of input, so Ctrl-C stops a long call, and the destination is left as it was.
- **Memory.** `data` and `context` are `bytes`. They are immutable, so Rust can borrow them without a copy, safely and without `unsafe`, while the lock is released. `bytearray` and `memoryview` are refused for now. The result of a one-shot call is copied once into a Python object; large data belongs in the file functions.
- **Armor is `bytes`.** `to_armor()` returns `bytes`, not `str`: writing a `str` in text mode on Windows turns LF into CRLF, which the strict armor parser rejects. `from_armor` takes both.
- **One key or several.** `recipients` and `keys` take one key or an iterable of them. At most one recipient more than `MAX_RECIPIENTS` is taken from an iterable, so an endless one can't fill the memory, and the library then refuses the call. Secret keys have no such limit, as in a `KeySet`. A single secret key is borrowed. Several are copied into a `KeySet` for each call, and wiped after it, because `KeySet` owns its keys; that costs time per key ([benchmarks](benchmarks-python.md)).
- **Secrets in Python.** `SecretKey` keeps the key in Rust memory, has a redacted `repr` and can't be pickled. Exported keys and opened plaintext become Python objects, which can't be reliably wiped; the package docs say so.
- **`unsafe` stays forbidden** in our code. PyO3 contains `unsafe`, as any binding to the Python C API must, and becomes part of what a Python user trusts.
- **A separate Cargo workspace.** `crates/afterq-py` is excluded from the root workspace. PyO3 then never enters the lockfile of the published crates, and building those needs no Python: PyO3 refuses to build an `abi3` wheel for 3.11 when the interpreter it finds is older. The package depends on `afterq` from crates.io, so a wheel wraps a released version and unreleased changes on `main` can't reach it.
- **A wheel is a binary distribution of its dependencies.** The BSD-3-Clause crates in it require their notices to come along, so the package ships `LICENSE-THIRD-PARTY.txt`, generated from the lockfile and checked in CI. CI also checks what is inside every file before a release can publish it: exactly the expected files, the same as in the repository, and metadata that matches `pyproject.toml`.
- **Not in the first version:** streaming objects, armored envelopes, format inspection, detached headers, open policies other than the default, binary key records, COSE (U9, Phase 6), an async API, an `afterq` command, and wheels for free-threaded Python. Each can be added later without breaking a caller.
- **What the golden vectors check here.** The package runs every committed entry its public API can express. On 2026-12-28 that is 58 of the 71 vectors and 11 of the 20 key-record rejects. The rest need a detached header (7), another open policy (6) or a binary key record (9). A test accounts for every entry, by result or by a listed reason, so a new vector can't be skipped unnoticed. The Rust harness stays the authority for the full set, and the package gets no test-only API to widen its share.

## Crypto agility

The PQ landscape will keep moving. Expected changes include:
- final RFC codepoints for HPKE-PQ and X-Wing
- HQC, a backup KEM based on different maths from ML-KEM
- FN-DSA (Falcon)
- composite and hybrid signatures from IETF LAMPS
- possibly conservative options such as Classic McEliece or FrodoKEM
- new KEM combiners
- deprecation of classical components once quantum attacks become practical

The design treats all of these as **additions**, not redesigns.

### What is known now vs. what can change

| Settled now (design commits to it) | Expected to change (design leaves room) |
|---|---|
| Envelope pattern: random DEK, chunked AEAD, per-recipient KEM wrap | Which KEMs, KDFs, AEADs and signatures exist and their codepoints |
| HPKE as the wrapping framework | Draft revisions of X-Wing, HPKE-PQ and the COSE PQ drafts |
| STREAM chunking and key commitment via `header_mac` | Hybrid vs. pure-PQ preference; combiner constructions |
| Lifecycle states and header-only rewrap | Key and ciphertext sizes (from tens of bytes to megabytes) |
| Seeds stored with algorithm IDs | Which suites are recommended or deprecated |

### Extension points

1. **The algorithm registry** in `afterq-core` is the single table of every KEM, KDF, AEAD and signature ID. For each one it records the codepoint, sizes, whether it is PQ/hybrid/classical, its status and its source standard (document and version). Everything else looks algorithms up there. Adding an algorithm means adding an entry, implementing it in a backend, and adding KATs plus golden vectors. **No wire-format change is needed.**
2. **Payload profiles and suites are registry data, not code paths.** A new profile or suite is a new named bundle of existing IDs.
3. **Typed, length-prefixed recipient stanzas.** Each stanza type defines its own body. The HPKE stanza gives the KEM ciphertext and the wrapped DEK fixed-width `u16` lengths (SPEC.md § 3.3; varints were dropped in D1.1), so any KEM whose ciphertext is at most 65,535 bytes fits, within the 1 MiB header limit (SPEC.md § 9). Every KEM registered or on the watch list fits; one that did not would need a new stanza type, not a new format. Readers skip stanza types they don't know and use any stanza they can open, so files sealed with a newer stanza type still open in older readers as long as one stanza is familiar. Possible future stanza types:
   - passphrase (Argon2id)
   - KMS-direct wrapping
   - threshold / secret-sharing
   - authenticated-mode HPKE if PQ auth KEMs appear
4. **Header extensions** use TLV with a critical bit. A reader must reject a file with an unknown critical extension and must skip an unknown non-critical one. Content metadata, padding and future features go here. Extensions are covered by `header_mac`, so anyone with the DEK can change them; anything that must bind a third party (a sender signature) goes in the signed trailer instead.
5. **Three ways to evolve, in order of preference:**
   - a new registry ID or suite: for algorithm changes
   - a new stanza type or extension: for optional features
   - a `ver` bump (`PQE2`): only for structural changes the first two can't express

   Every format that has shipped stays **recognized**, with golden vectors kept forever. Whether a given build can open a given file is a separate matter of backend and policy (see [Draft tracking](#draft-tracking)).
6. **Combiners are just KEMs.** X-Wing, any future generic hybrid (for example ML-KEM + P-256) or a triple hybrid (ML-KEM + HQC + X25519) gets a KEM ID and implements `Kem`. L1 never knows something is a hybrid, except through the registry's PQ flag.
7. **Traits support runtime dispatch.** The reader picks algorithms from header bytes at run time. The L0 traits therefore come in two forms: typed, with compile-time sizes, for fast paths and `no_std`; and object-safe (`dyn`-friendly), with runtime sizes, built from the registry. Associated constants alone would make the traits unusable for this.
   - The `Kdf` trait models both shapes HPKE now has: two-stage (HKDF extract and expand) and one-stage (the SHAKE-based KDFs that the HPKE revision and the HPKE-PQ draft add). An HKDF-only trait would need a redesign for the first SHA-3 suite.
   - Each backend owns its random number generator; no trait method takes one, because `aws-lc-rs` cannot accept injected randomness ([backend API check](backend-api-check.md)). Deterministic encapsulation, needed for KATs and golden vectors, is a separate capability in `afterq_core::hazmat` that the public `afterq` crate does not expose.
   - Private keys cross the trait boundary with a `KeyEncoding` tag (`Seed` or `Expanded`), and a backend may refuse an encoding with "unsupported". The registry records both sizes. This is the hook for open question 15.
8. **Moving keys between algorithms is a normal rotation.** Rotate a KEK to a version that uses a new algorithm, then rewrap. Payload ciphertext is untouched (see the algorithm-migration demo in the roadmap).

### Algorithm status

Every registry entry and every suite has a status:

| Status | Seal | Open | Meaning |
|---|---|---|---|
| `Experimental` | Only with an explicit opt-in | yes | Draft codepoint or draft algorithm; may be removed before 1.0 |
| `Recommended` | yes | yes | Default choices |
| `Deprecated` | No (warning, with opt-in) | yes | Migrate away; rewrap tools target these |
| `Forbidden` | no | No (unless the caller asks for explicit legacy access) | Broken |

Callers and `RotationPolicy` can set a minimum status. This mirrors the key lifecycle: algorithms age the same way keys do.

The statuses form one linear order (`Recommended` < `Experimental` < `Deprecated` < `Forbidden`) and a policy sets the least acceptable one, so the default `OpenPolicy` (least acceptable `Deprecated`) opens drafts, which reading today's files needs, and no policy can accept `Deprecated` while refusing `Experimental` (decision D2.7). When a caller needs that, a separate switch (for example `refuse_experimental`) joins `SealPolicy` and `OpenPolicy`; both are non-exhaustive, so adding it breaks no caller.

A suite's status is the worst status of the algorithms it uses. Every KEM is `Experimental` (X-Wing is a draft, and ML-KEM's HPKE binding is the HPKE-PQ draft), so every suite is too. XChaCha20-Poly1305 is `Experimental` only because its specification is an expired draft. Current statuses are in [STANDARDS.md](STANDARDS.md).

**Sealing checks status (decision D2.1).** `seal` takes a `SealPolicy` whose least acceptable status defaults to `Recommended`, and checks the profile, the DEK-wrap KDF and AEAD and every recipient's KEM against it. So today every seal needs `SealPolicy::allow_experimental()` (CLI: `--allow-experimental`): the opt-in is the honest signal that the post-quantum parts are not final. `Deprecated` needs a policy that names it, and `Forbidden` never seals. `Default` keeps X-Wing: an ML-KEM-768 default would not avoid the opt-in, because ML-KEM's HPKE binding is a draft too, and it would give up the classical half of the hybrid. `afterq inspect` shows the status of every algorithm in a file or key.

### Draft tracking

- `docs/STANDARDS.md` lists every external document the project depends on: the version or draft number used, the codepoints taken from it, its status, and the date it was last checked.
- Draft algorithms use **private-use codepoints** and `Experimental` status. When the standard is final, the algorithm gets its official codepoint as a new registry ID and the draft ID becomes decrypt-only. Files are never silently reinterpreted.
- **A released format never changes in place.** Once a release writes a format (`PQE1`, or the key records `PQP1`/`PQS1`), its bytes keep their meaning. A change an existing reader would misread gets a new magic (`PQE2`), even while the format is marked provisional: "provisional" means it may be superseded, not rewritten. A later 0.x release may stop opening an old format only after an earlier release could both open it and write its successor, so every file can be moved by opening it and sealing it again (re-seal, Phase 4, automates this); the release that stops still recognizes the magic and refuses with `Unsupported`. This is the format-level counterpart of the compatibility policy below, which governs wire IDs inside a format that is still opened. The release rules are in [ROADMAP.md › Stability promises](../ROADMAP.md#stability-promises-for-embedding).
- **Compatibility policy.** A wire ID that has appeared in a release is never reused and stays in the registry, so a file that carries it is always *recognized* and `inspect` can always say what it is. What may change is whether a build can *open* it: at 1.0, support for draft IDs may move behind an opt-in legacy feature and their status to `Forbidden`. That happens only after a release in which the migration tools (rewrap for KEM IDs, re-seal for payload profiles) can move files off them. This is how "old files stay readable" and "draft IDs go away" are both true; the exact 1.0 rule is open question 25.
- **A registry entry has two IDs: the wire ID and the HPKE ID.** HPKE feeds its KEM, KDF and AEAD codepoints into the key schedule, and the draft test vectors only pass with the IANA values. IANA has already registered codepoints for the ML-KEM and X-Wing HPKE KEMs from drafts. So the HPKE computation always uses the IANA codepoint the pinned draft specifies, while the *wire* ID for a draft algorithm comes from our private-use range. If a draft changes behaviour under an unchanged IANA codepoint, the two behaviours still have different wire IDs and old files keep their meaning.
- The registry records the **exact draft revision** an implementation follows, and a backend whose upstream crate implements a different revision reports "unsupported" unless the KATs for the pinned revision pass.
- **GREASE:** tests insert unknown stanza types, non-critical extensions and profile IDs from a reserved range, so parsers keep handling the unknown correctly and the format doesn't ossify.
- **Identifier spaces** (decision D0.7, implemented in `afterq_core::registry`): each kind (KEM, AEAD, KDF, MAC, hash, signature, payload profile) has its own 16-bit space. `0x0000` is never assigned, so zeroed memory never reads as an algorithm. `0xFE00`–`0xFEFF` is private use, for drafts and for algorithms with no IANA codepoint (XChaCha20-Poly1305). The 16 values `0x?A?A` (the RFC 8701 pattern) are GREASE and never assigned. Where IANA has a final HPKE codepoint, the wire ID equals it. IDs are newtypes over `u16`, not enums, so a reader can hold and skip an identifier it does not know. The current assignments are in [STANDARDS.md](STANDARDS.md#registry-assignments); every one shipped in 0.1.0 and is fixed, while the assurance behind the format stays provisional until gate G1b (expert review).

### Candidates on the watch list

These are not commitments; each is added when its standard is stable enough, through the extension points above.

| Candidate | Kind | How it enters |
|---|---|---|
| Final X-Wing / HPKE-PQ specifications | KEM IDs | New registry IDs; drafts become decrypt-only |
| P-256 / P-384 + ML-KEM hybrids (HPKE-PQ draft) | KEM IDs | Registry + backend; a NIST-curve hybrid for FIPS-leaning users |
| HQC | KEM (different maths from ML-KEM) | Registry entry + backend; possibly a `Conservative` suite or a triple hybrid |
| Classic McEliece, FrodoKEM | Conservative KEMs | Registry + backend; large-key handling already allowed |
| SLH-DSA (FIPS 205) | Hash-based signature | Signature ID; a good fit for the root/key-chain signatures |
| FN-DSA (Falcon) | Signature | Signature ID, once its FIPS is final |
| Composite ML-DSA + classical (LAMPS) | Signature | Signature ID |
| LMS / XMSS | Stateful hash-based signature | Root-in-HSM key chain only, if the HSM supports it |
| AEGIS-256, AES-GCM-SIV, Ascon | AEAD | New payload profiles (Ascon for `Embedded`) |
| SHA-3 / KMAC-based KDF | KDF | Registry entry |

## Open questions

Each question has a proposed answer in the text above or in the list below.

**Phase 2 status.** Decisions D2.1–D2.6 are recorded in the [decision register](../ROADMAP.md#decisions-by-phase): the seal-side status opt-in (D2.1, above), fingerprints, key records and armor (D2.2, [SPEC.md § 5](SPEC.md#5-recipient-keys)), provisional versus verified streaming output (D2.3, [Opening](#opening)), suites that constrain recipients (D2.6, [Suites](#suites)). Question 15 is answered for the format: a secret key record carries an encoding tag, seed or expanded (SPEC.md § 5.3); which backends need the expanded form is D3.1.

**Phase 1 status.** SPEC.md v0 records answers to 1, 2, 4, 5 and 6 (confirmed, D1.10), 8, 9, 11 and 12 (D1.1: fixed-width lengths, at most 256 stanzas, a 1 MiB header limit, the magic as the only version), 17 for the format (D1.7), 18 (D1.4), 19 (D1.5), 20 and 14 (D1.3), 21 (D1.2) and 22 (D1.6); 27 is answered here under [Opening](#opening) (D1.8). Answers 3, 14, 18, 19 and 20 form the transcript; they passed an AI review (gate G1a, 2026-12-11) and are **awaiting expert review** (G1b). Question 16 is answered for Phase 1: the `rustcrypto` backend offers deterministic encapsulation for golden vectors; other backends are Phase 3. **When** each one must be decided is in the [decision register in ROADMAP.md](../ROADMAP.md#decisions-by-phase); answers that affect bytes are recorded in SPEC.md, the rest here.

Questions 1–10 came out of the original design review.

1. Header-as-AAD vs. header-only rewrap → chunks bind only the fixed header ([Sealing](#sealing)).
2. Missing payload nonce → a 24-byte `payload_nonce` in the fixed header.
3. `header_mac` key → HKDF from the DEK with its own label; the MAC algorithm and length are named by the payload profile.
4. Mixed-KEM stanzas → each stanza carries HPKE (KEM, KDF, AEAD) IDs and length prefixes.
5. `key_id` coupling L1 to L2 → opaque to L1; a public-key fingerprint when standalone.
6. `Default` naming two AEADs → split into `Default` and `DefaultXChaCha`.
7. "Max encryptions per DEK" → restated as "max objects per KEK version".
8. Recipient count limit → varint, with a documented maximum chosen in SPEC.md.
9. Varint encoding choice (LEB128 or QUIC-style) and the maximum header size a reader accepts, so a hostile header can't exhaust memory.
10. Whether the stanza type for HPKE should also cover COSE recipients, or whether COSE stays a separate encoding of the same model.

Questions 11–17 came out of the December 2026 review. They have proposed answers above, but none has been tested against an implementation.

11. Fixed-width lengths instead of varints → proposed: `u16`/`u32` big-endian lengths everywhere, which are canonical by construction. If varints stay, non-minimal encodings are rejected. Also fix: stanza and extension ordering, whether duplicate extension types are allowed, and the allowed `chunk_log2` range.
12. One version indicator → `magic "PQE1"` and `ver` both encode a version. Decide which one changes on a structural bump and make the other constant.
13. Signature construction → what exactly is signed (proposed: fixed header, a commitment to the DEK, and a digest over the payload), whether the digest is over ciphertext or plaintext, and the trailer encoding. Must survive rewrap and must not let a DEK holder substitute the payload.
14. HPKE `info` and `aad` for the DEK wrap → proposed: `info` is a fixed domain-separation label plus the fixed header; `aad` is the stanza's `key_id`.
15. Stored-key encoding per backend → whether every backend can import seeds. If the FIPS backend can't, define the expanded-key encoding tag and how a keyring moves between backends.
16. Deterministic operations → which backends can offer `derand` encapsulation for golden vectors, and how vectors are generated and checked on backends that can't.
17. Detached-header conventions → the sidecar naming or metadata key the keyring uses, the size limit for headers kept in object metadata, and the padding extension for in-place attached rewrap.

Questions 18–27 came out of the two outside reviews that followed.

18. Caller context → proposed: bound into every subkey label with a length prefix, so a mismatch fails at `header_mac`, and rewrap must supply it. Alternative: bind it only into the payload key, so rewrap needs no context but a mismatch is found at the first chunk. Also: maximum length, and whether the keyring's context has a fixed structure.
19. Final-chunk framing with a trailer → declared trailer length in the header versus explicit per-chunk framing ([wire format](#native-wire-format)). Needs byte examples for a reader that cannot seek.
20. The key-commitment claim and the frozen transcript → the claim in [Sealing](#sealing), the exact KDF labels, the MAC input including `header_len`, and the HPKE `info` and `aad`. Needs independent review before vectors are normative.
21. Work and size limits → maximum header size, recipients, candidates per `key_id`, unwrap attempts per file, the `chunk_log2` range, and bytes and chunks per key for each profile.
22. Rewriter handling of unknown stanzas and extensions → proposed: fail unless the caller says drop or keep. Decide whether "keep" should exist at all.
23. Freshness → proposed: out of scope for L1; an optional manifest trait in L2 ([Object identity and freshness](#object-identity-and-freshness)).
24. Signing authority → who holds it, the record it signs, the trust-anchor format and the recovery key ([L2](#l2-keyring-and-lifecycle)).
25. Compatibility at 1.0 → what happens to draft wire IDs: legacy feature, `Forbidden`, or kept openable.
26. The `Fips` suite name → proposed: drop it as a separate suite. `Cnsa2` on the `aws-lc-rs` backend plus `backend_info()` says the same thing without implying a compliance result.
27. Open-policy shape → the caller-supplied policy struct (minimum status, required signer, work budgets, legacy access). Its shape is fixed before the `open` signature is promised stable, even though signatures arrive later.

Questions 28–32 came out of the pre-0.1.1 architecture review ([record](reviews/pre-0.1.1.md)). Each has a decision in the [decision register](../ROADMAP.md#decisions-by-phase).

28. L1/L2 integration → how the keyring supplies versioned key identities to L1 (SPEC.md § 5.2 expects `key_id` to become a key version ID), where lookup and lifecycle live, and whether L2 is a feature or a crate. L1 never depends on L2, and today's `Keys` trait is sealed. Decision D4.8, checked with a small integration spike before G4.
29. Keyring storage consistency → what makes each keyring operation committed, the order of its writes, the state a crash leaves and how recovery finds it, and what a storage provider must offer. Decision D4.9, before the first provider.
30. Backend capabilities → algorithm support does not imply key generation, key import and export, or every stored encoding. Wire-format interoperability and private-key portability are separate promises (D3.3, building on 15 and 16).
31. What `no_std` and `Embedded` promise → `no_std`, allocation-free, fixed buffers and embedded-suitable are different claims. Decision D3.6.
32. The supported public API → decided 2026-12-28 (R3, with R2 for `afterq::hpke`): see [Public API surface](#public-api-surface).

## Security scope

A first threat model is written with SPEC.md in Phase 1, because it decides format questions; `docs/THREAT_MODEL.md` is completed in Phase 8. The scope it starts from:

- **In scope:** confidentiality of payloads against an adversary who records ciphertext now and has a quantum computer later; integrity of payload and header against anyone without the DEK; hostile input to every parser; a malicious sender in a multi-recipient file (key commitment); misuse resistance of the public API.
- **In scope when the caller uses it:** object identity, through the caller context; sender authentication, through the signature and an expected-signer policy.
- **Out of scope, and stated in the README:** recipient anonymity (`key_id` is visible); hiding payload length (chunk count and size are visible); anything a recipient does with the DEK (a recipient can re-encrypt or forge for other recipients unless the file is signed); freshness and rollback of stored headers, unless the L2 manifest is used; forward secrecy, replay detection and ordering between envelopes (this is not a session protocol); side channels inside a backend beyond what its upstream claims; compromise of the machine doing the sealing or opening.
- **Not yet provided, also stated in the README (Phase 2):** sender authentication (no signatures before Phase 6, so anyone with a recipient's public key can seal a file to them); protection of secret key files at rest (they are owner-only on Unix, with the directory's default permissions elsewhere, and not passphrase-encrypted, until the keyring).

## Performance

Performance rules that the format already allows and that must not be lost in implementation:

- AEAD is in place and chunks are processed in a reused buffer: one chunk-sized allocation per stream, none per chunk.
- Chunks are independent given the key and counter, so sealing and opening can be parallelised later without a format change. The first implementation is sequential.
- Rewrap touches only headers and is batchable. KEK expansion from the seed is done once per batch, not once per object.
- One-shot `seal` and `open` of a payload smaller than a chunk make one output allocation of a size known in advance, and don't go through the streaming machinery.
- Benchmarks (`cargo bench`) run in CI so regressions are visible. They cover three workloads, because none predicts the others:
  - *Bulk:* seal and open throughput per suite, and header parse.
  - *Small messages:* total envelope bytes and one-shot seal and open latency for a 256-byte payload at one and at several recipients.
  - *Rotation:* objects per second, header bytes written, payload bytes read (expected zero), root-provider calls, retries and peak memory.
- Measure before optimising. The rotation numbers show whether storage latency, root-provider calls, key expansion or cryptography is the bottleneck; parallel chunk processing is added only if the bulk numbers call for it.

## Assurance requirements

These are built in from the start, not added later:
- KATs and ACVP vectors run in CI for every backend, and every vector file records where it came from.
- Our own golden vectors for every wire-format version and every suite are kept forever.
- Constant-time testing of secret-dependent code.
- Fuzzing of the header parser and of `open`.
- **Independent review of the envelope transcript** (key schedule, MAC input, HPKE `info` and `aad`, context binding, the commitment claim) happens in Phase 1, before vectors are normative. It is a few pages, and it is the part no upstream proof or vector covers. It does not wait for the optional release audit.
- HPKE is tested against published vectors (the HPKE-PQ draft's, and RFC 9180's where a test-only classical KEM makes them usable), not only against itself.
- **Test access to secrets lives in the test infrastructure, never in a published crate** (decision R1, [#19](https://github.com/samkerrcode/afterq/issues/19)). A published crate has no Cargo feature, custom `--cfg` or public item that exposes intermediate cryptographic secrets or keeps them longer than the operation needs. Cargo unifies features across a dependency graph, so any such switch can be turned on for a whole application by one dependency, and a `--cfg` is a build setting, not an access boundary. Known-answer tests that need intermediate values run in `#[cfg(test)]` code or in unpublished crates. For HPKE, `afterq-kat` (unpublished) compiles `afterq`'s key-schedule source file, `crates/afterq/src/hpke/rfc9180.rs`, a second time as a private module, so it can compare the AEAD key, base nonce and exporter secret with the vectors. The file has no build switches, so both builds are one implementation; a harness test scans for these, which is a heuristic, not a proof. The derivation step stays crate-private, and no context keeps a raw copy of the AEAD key. The harness's copy is compiled separately, so the compiled library is checked directly as well. The HPKE vectors whose KEM AfterQ serves are opened with `afterq`'s compiled HPKE receiver, which is crate-private, in `afterq` unit tests that `cargo xtask kat` also runs (decision R2, [#25](https://github.com/samkerrcode/afterq/issues/25)); the RFC 9180 classical-KEM vectors cannot be. The `PQE1` golden vectors open through `afterq::open`, which runs the same receiver path. Phase 3 backends follow the same rule.
- Negative vectors are first-class: every "must reject" rule in SPEC.md has a committed vector that a reader has to refuse.
- Supply chain: `Cargo.lock` is committed, `cargo-deny` checks advisories, licences and sources, and CI actions are pinned by commit hash.
- A security policy and threat model. A funded external audit is required before 1.0.
