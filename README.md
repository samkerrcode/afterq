<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/afterq-logo-dark.svg">
    <img alt="AfterQ" src="docs/brand/afterq-logo-light.svg" width="300">
  </picture>
</h1>

**Post-quantum encryption for files and messages.**

[![CI](https://github.com/samkerrcode/afterq/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/samkerrcode/afterq/actions/workflows/ci.yml)
[![Status: pre-alpha](https://img.shields.io/badge/status-pre--alpha-red)](ROADMAP.md)
[![Phase 2 of 8](https://img.shields.io/badge/roadmap-phase%202%20of%208-orange)](#roadmap)
[![crates.io](https://img.shields.io/crates/v/afterq)](https://crates.io/crates/afterq)
[![docs.rs](https://img.shields.io/docsrs/afterq)](https://docs.rs/afterq)
[![Security: unaudited](https://img.shields.io/badge/security-unaudited-critical)](SECURITY.md)
[![MSRV 1.88](https://img.shields.io/badge/MSRV-1.88-blue?logo=rust)](rust-toolchain.toml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

AfterQ is an experimental Rust project working toward post-quantum encryption for files and messages. Today the `afterq` command-line tool and the library seal and open files and messages for one or more recipients, streaming large files in constant memory (up to a per-file limit set by the suite: 256 GiB of plaintext for the AES-256-GCM suites, [SPEC.md § 9](docs/SPEC.md#9-limits)); key rotation, more backends and bindings are planned.

> [!WARNING]
> **Experimental, unaudited.** AfterQ is an R&D project in early development. The two lowest layers and a minimal CLI exist so far (primitives, algorithm registry and one backend; the envelope with streaming and several recipients; `keygen`, `seal`, `open`, `inspect`), and nothing here has had a security review. The wire format (`PQE1`) is a released format whose cryptographic assurance is still provisional: its bytes have been fixed since 0.1.0, but its key schedule awaits independent review. A fix would come as a new format version (`PQE2`), and a later 0.x release may not open files written by 0.1 (0.1 itself always will). The API may also change between 0.x minor releases. Don't use it to protect real data. Releases will stay `0.x` until an external audit.

The goal: encrypt files, objects and messages so that data recorded today stays confidential after large quantum computers arrive, and manage the keys too, so you can rotate keys, move to new algorithms and retire old ones without re-encrypting your data.

The Rust crate and the command-line tool are both called **`afterq`**.

## Why AfterQ

What the design aims for. See the [roadmap](#roadmap) for what exists today.

- **Designed to resist "harvest now, decrypt later".** Every file's data key is wrapped with a post-quantum or hybrid key exchange (ML-KEM, X-Wing), so that ciphertext copied today stays out of reach of a future quantum computer.
- **Routine rotation that doesn't touch your data.** Each object has its own data key, and rotating an uncompromised recipient key rewrites only the small header that wraps it. Rotating the keys for 10,000 objects rewrites a few megabytes of headers and reads zero payload bytes. This keeps the data key, so it is not a response to a compromised key: that needs a [re-seal](#what-afterq-is-not).
- **Ready for the next algorithm.** The PQ standards are still settling. Algorithms are registry entries, not code paths, so new KEMs, signatures or final codepoints arrive without a format redesign.
- **Standards, not invented crypto.** Designed around HPKE (RFC 9180), X-Wing, STREAM chunked AEAD, HKDF, COSE and the NIST SP 800-57 key lifecycle.
- **Runs anywhere.** A pure-Rust default backend, with `no_std`, WASM and bindings for C and Python planned.

## Try it (Phase 2)

Phase 2 adds the `afterq` command-line tool, streaming in constant memory and several recipients per file. With Rust 1.88 or later installed:

```sh
cargo install --locked afterq-cli             # installs `afterq` into ~/.cargo/bin

afterq keygen -o alice.key                    # alice.key (secret; owner-only on Unix) and alice.key.pub
echo "the quarterly numbers" > report.txt
afterq seal -r alice.key.pub -c reports/q4 --allow-experimental -o report.pqe report.txt
afterq inspect report.pqe                     # recipients, algorithms and their status; decrypts nothing
afterq open -k alice.key -c reports/q4 -o report.txt.out report.pqe
```

`--allow-experimental` is required on purpose: every post-quantum KEM AfterQ uses is still a draft or newly standardized, so every suite is `Experimental` and sealing asks you to opt in (decision D2.1). `-c` is the context: it names the object, isn't stored in the file, and must match to open. `open -o` puts plaintext at the output path only after the whole file has been authenticated, so a truncated or tampered file never leaves plaintext there. Until then it is in a hidden file next to the output. AfterQ tries to remove that file on any error, but it can stay behind if the removal fails or the command is interrupted (below).

If a command is interrupted (killed, or by a power loss), a hidden `.NAME.afterq-…` file can be left next to its output. It may hold unverified plaintext, incomplete output or a previous secret key. From 0.1.1, the next `open -o`, `seal -o` or `keygen` for that output warns about such files, but never opens or deletes them: make sure no command is still using one, and check a secret key's fingerprint with `afterq inspect` before you restore or discard it. Details: [THREAT_MODEL.md › Residual risks](docs/THREAT_MODEL.md#residual-risks-to-review).

![The afterq CLI: keygen, seal, inspect, open](docs/demos/phase-2-cli.gif)

In Rust (`cargo add afterq`):

```rust
use afterq::{OpenPolicy, SealPolicy, SecretKey, Suite};

let recipient = SecretKey::generate_for(Suite::Default)?;           // X-Wing
let sealed = afterq::seal(
    Suite::Default,
    &[recipient.public_key()],                                       // up to 256 recipients
    b"tenant-7/invoice-42",                                          // the context
    &SealPolicy::allow_experimental(),
    b"hello",
)?;
let opened = afterq::open(&recipient, b"tenant-7/invoice-42", &OpenPolicy::default(), &sealed)?;
assert_eq!(opened, b"hello");
// Another context (another object's identity) fails before any plaintext is released.
assert!(afterq::open(&recipient, b"tenant-7/invoice-43", &OpenPolicy::default(), &sealed).is_err());
```

`Sealer` and `Opener` do the same in pieces, for large data in constant memory, up to the suite's per-object limit ([SPEC.md § 9](docs/SPEC.md#9-limits)); the `std` feature adds `afterq::io` adapters for readers, writers and files. A one-recipient X-Wing header is 1,272 bytes; the payload adds 16 bytes per 64 KiB chunk. Benchmarks: [docs/benchmarks.md](docs/benchmarks.md). How to run every phase's demo, with captured output: [Phase 0](docs/demos/phase-0.md), [Phase 1](docs/demos/phase-1.md), [Phase 2](docs/demos/phase-2.md).

## How it works

> [!NOTE]
> This section, the reference architecture and the use cases describe the **target design**. Most of it is not built yet.

AfterQ uses **envelope encryption**. Every object gets a fresh random data key (DEK) that encrypts the payload. The DEK is then wrapped for each recipient with a post-quantum key exchange and stored in a small header next to the payload.

```mermaid
flowchart LR
    P[Your data] -->|"encrypt in 64 KiB chunks<br/>(AES-256-GCM / ChaCha20)"| C[Encrypted payload]
    DEK((Random DEK<br/>one per object)) --> C
    DEK -->|"wrap with HPKE +<br/>ML-KEM / X-Wing"| H[Header<br/>one stanza per recipient]
    H --- C
```

Because the payload depends only on the DEK and not on who the recipients are, adding a recipient, rotating a key or moving to a new algorithm only replaces the header.

## Reference architecture

AfterQ is built in four layers. Each layer depends only on the one below it, and only the bottom layer talks to a cryptography library.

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

| Layer | What it does |
|---|---|
| **L0 Primitives** | The KEMs, ciphers, KDFs, MACs and signatures, behind common traits. You choose one backend at build time; an algorithm it lacks gives a clear "unsupported" error, never a silent fallback. |
| **L1 Envelope** | Seals and opens data. Works on its own, without the keyring, for simple "encrypt to this public key" use. |
| **L2 Keyring** | Owns the key hierarchy (root → per-tenant key → per-object DEK), rotation, lifecycle states and a tamper-evident audit log. |
| **L3 Adapters** | The CLI, language bindings and connectors to Vault, KMS and HSMs. |

The root key never leaves the KMS or HSM. Tenant keys are post-quantum key pairs wrapped under it, so the hierarchy has no classical weak link.

More detail: [docs/DESIGN.md › Layered architecture](docs/DESIGN.md#layered-architecture).

## Use cases

The use cases the design targets, each with the demo that shows it or the roadmap phase that will add one.

The demo scripts aren't part of the crates.io package, so take them from the source of the matching release tag and run them against the `afterq` you installed from crates.io:

```sh
curl -fsSL https://github.com/samkerrcode/afterq/archive/refs/tags/v0.1.0.tar.gz | tar xz
cd afterq-0.1.0
export AFTERQ="$(command -v afterq)"           # the crates.io CLI; unset, the scripts build it from the source

demos/multi-recipient.sh                       # U2: one file, three people, three KEMs
demos/tamper.sh                                # U3: every kind of tampering is detected
demos/archive.sh                               # U1: a 256 MiB file in constant memory (SIZE_MIB=4096 for 4 GiB)
cargo run --release --example queue_message    # U11: small events through a directory queue (a library example, built from the source)
```

| | Use case | What it looks like | Demo |
|---|---|---|---|
| **U1** | Quantum-safe backups and archives | `afterq seal` a multi-GB tarball to a PQ key, in constant memory | [`demos/archive.sh`](docs/demos/phase-2.md#u1-archives-and-backups) |
| **U2** | Team file sharing | One file sealed to several people at once | [`demos/multi-recipient.sh`](docs/demos/phase-2.md#u2-team-file-sharing) |
| **U3** | Tamper evidence | Flipped bytes, truncation and reordered chunks are all detected | [`demos/tamper.sh`](docs/demos/phase-2.md#u3-tamper-evidence) |
| **U4** | Multi-tenant SaaS data at rest | A key per tenant, a DEK per object, rotation without touching payloads | Planned, [Phase 4](#roadmap) |
| **U5** | Root key in a KMS or HSM | The same keyring backed by Vault, AWS KMS or a PKCS#11 token | Planned, [Phase 5](#roadmap) |
| **U6** | Secrets in git | Per-environment config files you can rotate without re-sharing | Planned, [Phase 4](#roadmap) |
| **U7** | Browser end-to-end encryption | Encrypt in the browser, decrypt with the CLI, and back | Planned, [Phase 7](#roadmap) |
| **U8** | Constrained devices | A `no_std` device seals telemetry to a server key | Planned, [Phase 3](#roadmap) |
| **U9** | Cross-language interop | COSE messages made in Rust and opened in Python | Planned, [Phase 6](#roadmap) |
| **U10** | Algorithm migration | Move a tenant from X-Wing to ML-KEM-1024 (or HQC later) by rotating, without rewriting payloads | Planned, [Phase 4](#roadmap) |
| **U11** | Store-and-forward messages | Seal a small event, pass it through a queue, open it only for the right tenant | [`queue_message` example](docs/demos/phase-2.md#u11-store-and-forward-messages) |

Full list with requirements: [ROADMAP.md › Use cases](ROADMAP.md#use-cases).

## Roadmap

**Current status: Phase 2 and the MVP release (0.1) done; the `PQE1` format is provisional.** The transcript passed an AI review (gate G1a, [record](docs/reviews/g1a.md)); expert review (G1b) is open and wanted, so a successor format (`PQE2`) may still replace it, although `PQE1`'s bytes never change. [`afterq`](https://crates.io/crates/afterq) and [`afterq-cli`](https://crates.io/crates/afterq-cli) 0.1 are on crates.io, still marked unstable. Next is Phase 3. The plan and task checklists are in [ROADMAP.md](ROADMAP.md).

Every phase ends with a demo that runs from a clean clone, with no cloud accounts or secrets. External services run as local Docker emulators.

| Phase | Status | What gets built | Demo |
|---|---|---|---|
| **0** | ✅ Done | Workspace, primitive traits, algorithm registry, RustCrypto backend, known-answer tests | [KEM round-trip example and first benchmarks](docs/demos/phase-0.md) |
| **1** | ✅ Done (format provisional) | Wire-format spec, threat model, one-shot `seal` / `open` | [`hello_seal` example and golden test vectors](docs/demos/phase-1.md) |
| **2** | ✅ Done (format provisional) | Streaming, multiple recipients, minimal CLI | [Archive encryption (U1), team sharing (U2), tamper detection (U3), queue messages (U11)](docs/demos/phase-2.md) |
| **MVP** | ✅ Done (0.1.0) | **`afterq` 0.1 on crates.io: library + CLI** | [README quick start](#try-it-phase-2) |
| **3** | Planned | 3A: a second backend (libcrux) and the backend capability matrix; 3B: aws-lc-rs; 3C: `no_std` (`Embedded`) | Backend conformance matrix; embedded device under QEMU (U8) |
| **4** | Planned | Keyring in five steps: foundations, rotation and header-only rewrap, consistency and crash recovery, signed key history and audit log, CLI integration | SaaS tenants (U4), secrets in git (U6), algorithm migration (U10) |
| **5** | Planned | Vault, AWS KMS and PKCS#11 key stores | `just demo-vault`, `demo-kms`, `demo-hsm` via Docker (U5) |
| **6** | Planned | Post-quantum sender signatures (ML-DSA, SLH-DSA) and, separately, COSE mode | Rust ↔ Python interop (U9) |
| **7** | Planned | WASM, Python and C bindings | Browser demo page (U7), Python notebook |
| **8** | Planned | Hardening: constant-time tests, fuzzing, full threat model | Fuzzing coverage report; 1.0 only after an external audit |
| **A** | Ongoing | Ongoing algorithm track: add algorithms as standards finalize | Migration demo with each new algorithm |

Current status and task checklists: [ROADMAP.md](ROADMAP.md).

## What AfterQ is not

So that nobody relies on it for the wrong thing:

- **Not a session or chat protocol.** There is no forward secrecy, ratchet or replay detection between messages. It complements TLS and SSH; it doesn't replace them.
- **No sender authentication yet.** Anyone with your public key can seal a file to you, and a recipient of a shared file can make a different file for the other recipients. Signatures arrive in Phase 6.
- **No recipient anonymity.** Files show a key ID in the clear, so files sealed to the same key can be linked, and the number of recipients and their algorithms are visible.
- **Payload length is visible.**
- **No rollback protection on its own.** An old but once-valid file or header still opens, unless you use the keyring's optional manifest (Phase 4).
- **Rewrap is not revocation.** Rotation stops new exposure. After a key compromise you need a **re-seal**, which generates a new data key.
- **Secret key files are not encrypted at rest.** `afterq keygen` writes them owner-only on Unix (mode `0600`); on other systems they get the directory's default permissions, so check them. Protect them like SSH private keys. Passphrase and hardware protection come with the keyring.
- **Streaming output can be provisional.** `afterq open --provisional` and the library's `Opener` release plaintext before the whole file is verified; only act on it once they finish without error.

The full scope is in [docs/DESIGN.md › Security scope](docs/DESIGN.md#security-scope).

## Documentation

| Document | What's in it |
|---|---|
| [ROADMAP.md](ROADMAP.md) | Phases, tasks, use cases, demos and the decision register |
| [docs/DESIGN.md](docs/DESIGN.md) | Architecture, suites, key lifecycle, crypto agility and open questions |
| [docs/SPEC.md](docs/SPEC.md) | The exact wire format, the must-reject rules and the transcript under review (provisional) |
| [docs/STANDARDS.md](docs/STANDARDS.md) | The standards and drafts used, with versions, codepoints and crate versions |
| [docs/backend-api-check.md](docs/backend-api-check.md) | How the three planned backends' APIs shaped the primitive traits |
| [tests/vectors/README.md](tests/vectors/README.md) | Where every test vector comes from |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) *(v0; completed in Phase 8)* | Assets, adversaries and non-goals |
| [docs/demos/](docs/demos/phase-2.md) | How to run each phase's demos, with captured output and VHS tapes |
| [docs/benchmarks.md](docs/benchmarks.md) | Primitive and envelope timings on one machine |
| [docs/RELEASING.md](docs/RELEASING.md) | How the crates are published, and the names used on each registry |

## AI Development

AfterQ is human-designed and AI-led. The maintainer and contributors shape its architecture and features. The design follows current open standards for post-quantum cryptography and tracks emerging drafts and research. Almost all code is written and reviewed by frontier AI models, which is recommended for contributors.

## Contributing and security

AfterQ is open source and contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Please report suspected vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
