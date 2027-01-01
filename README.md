<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/afterq-logo-dark.svg">
    <img alt="AfterQ" src="docs/brand/afterq-logo-light.svg" width="300">
  </picture>
</h1>

**Post-quantum encryption for files and messages.**

[![CI](https://github.com/samkerrcode/afterq/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/samkerrcode/afterq/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/afterq)](https://crates.io/crates/afterq)
[![PyPI](https://img.shields.io/pypi/v/afterq?label=PyPI)](https://pypi.org/project/afterq/)
[![docs.rs](https://img.shields.io/docsrs/afterq)](https://docs.rs/afterq)
[![Security: unaudited](https://img.shields.io/badge/security-unaudited-critical)](SECURITY.md)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/samkerrcode/afterq/badge)](https://scorecard.dev/viewer/?uri=github.com/samkerrcode/afterq)
[![MSRV 1.88](https://img.shields.io/badge/MSRV-1.88-blue?logo=rust)](Cargo.toml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

AfterQ is an experimental Rust library, with a Python package and a command-line tool, that encrypts files and messages for one or more recipients with post-quantum (ML-KEM) or hybrid (X-Wing) key encapsulation. It is designed so that ciphertext recorded today resists decryption by a future quantum computer ("harvest now, decrypt later").

- **Streams large files in constant memory,** up to the suite's per-object limit (256 GiB of plaintext with AES-256-GCM).
- **Encrypts once for up to 256 recipients,** who may use different KEMs.
- **Binds each ciphertext to a context** that your application defines, such as the object's name, so that one object can't be passed off as another.
- **Pure Rust, `no_std` + `alloc`,** with optional standard-library file I/O.

> [!WARNING]
> **Experimental and unaudited. Don't use AfterQ to protect real data.** It has not undergone an independent expert security review or audit. The `PQE1` wire format has been fixed since 0.1.0, but its cryptographic assurance awaits independent expert review. Details: [Security and limitations](#security-and-limitations).

**[Packages](#packages) · [Quick start](#quick-start) · [Available today](#available-today) · [How it works](#how-it-works) · [Security](#security-and-limitations) · [Roadmap](#roadmap) · [API docs](https://docs.rs/afterq)**

## Packages

| Use it from | Install | Requires | Documentation |
|---|---|---|---|
| **Rust** | `cargo add afterq` | Rust 1.88 or later | [docs.rs](https://docs.rs/afterq) |
| **Command line** | `cargo install --locked afterq-cli` | Rust 1.88 or later | [Quick start](#command-line) |
| **Python** | `python -m pip install afterq` | CPython 3.11 or later; wheels for Linux, macOS and Windows | [Python README](crates/afterq-py/README.md) |

All three share one file format and the same keys. Planned: JavaScript/WebAssembly, then C ([roadmap](#roadmap)).

## Quick start

### Command line

With Rust 1.88 or later, install the `afterq` command (package `afterq-cli`), make a key pair, and seal a file to it:

```sh
cargo install --locked afterq-cli

afterq keygen -o alice.key
echo "the quarterly numbers" > report.txt
afterq seal -r alice.key.pub -c reports/q4 --allow-experimental \
  -o report.pqe report.txt
afterq inspect report.pqe
afterq open -k alice.key -c reports/q4 -o report.txt.out report.pqe
```

- `alice.key` is the secret key; give senders only `alice.key.pub`. On Unix the secret key file is owner-only (mode `0600`); elsewhere it gets the directory's default permissions, so check them.
- `--allow-experimental` is required because every suite is `Experimental` today: the post-quantum KEMs are drafts or newly standardized (decision D2.1).
- `-c` binds the file to a context, here the report's name. The context isn't stored in the file, and opening needs the same one.
- `inspect` lists the recipients, the algorithms and their status, and decrypts nothing. `open -o` writes plaintext to `report.txt.out` only after the whole file has been authenticated ([details](#verified-and-provisional-output)).

![The afterq CLI: keygen, seal, inspect, open](docs/demos/phase-2-cli.gif)

### Rust library

`cargo add afterq`, then:

```rust
use afterq::{OpenPolicy, SealPolicy, SecretKey, Suite};

fn main() -> Result<(), afterq::Error> {
    let recipient = SecretKey::generate_for(Suite::Default)?; // X-Wing
    let context = b"tenant-7/invoice-42";

    let sealed = afterq::seal(
        Suite::Default,
        &[recipient.public_key()], // up to 256 recipients
        context,
        &SealPolicy::allow_experimental(),
        b"hello",
    )?;

    let opened = afterq::open(&recipient, context, &OpenPolicy::default(), &sealed)?;
    assert_eq!(opened, b"hello");
    Ok(())
}
```

The context names the object. Opening with any other context, such as `b"tenant-7/invoice-43"`, fails before any plaintext is released.

### Python

`python -m pip install afterq`, then:

```python
import afterq

recipient = afterq.SecretKey.generate()
context = b"tenant-7/invoice-42"

sealed = afterq.seal(
    b"hello",
    recipient.public_key,  # or a list of up to 256
    context=context,
    allow_experimental=True,
)

opened = afterq.open(sealed, recipient, context=context)
assert opened == b"hello"
```

`seal_file` and `open_file` do the same for files, in bounded memory. Files, several recipients, key storage and errors: [Python README](crates/afterq-py/README.md).

### Streaming and file I/O in Rust

`Sealer` and `Opener` do the same in pieces, for large data in constant memory. The `std` feature (`cargo add afterq --features std`) adds `afterq::io`: adapters over readers and writers, armored or not, and `io::open_to_path`, which puts plaintext at its destination only once the whole object is authenticated. Output from `Opener` is provisional until `finish` returns `Ok`. See the [API documentation](https://docs.rs/afterq) and the [examples](#examples).

## Available today

| Capability | Details |
|---|---|
| Recipient KEMs | X-Wing (X25519 + ML-KEM-768, the default), ML-KEM-768 and ML-KEM-1024, each wrapping the data key with HPKE (RFC 9180) |
| Payload encryption | AES-256-GCM, ChaCha20-Poly1305 or XChaCha20-Poly1305, in authenticated 64 KiB chunks |
| Suites | `Default`, `DefaultXChaCha`, `Cnsa2` and `Embedded` ([algorithms of each](docs/DESIGN.md#suites)); every suite is `Experimental` today |
| Recipients | 1–256 per object |
| Object size | Constant memory, up to the suite's per-object limit: 256 GiB of plaintext with AES-256-GCM, 256 TiB with (X)ChaCha20-Poly1305 ([limits](docs/SPEC.md#9-limits)) |
| Overhead | A 1,272-byte header for one X-Wing recipient, about 1.2 KB for each additional one, and 16 bytes per chunk ([benchmarks](docs/benchmarks.md)) |
| Opening | Verified output (one-shot, or to a file only once authenticated), or streaming that is explicitly provisional |
| Wire format | `PQE1`, with the header attached to the payload or detached from it; binary or ASCII armor |
| Keys | Key files with fingerprints, binary or ASCII armor |
| Backend | RustCrypto (pure Rust); exactly one backend per build |
| Rust | 1.88 or later. `no_std` + `alloc`, optional `std`. Cross-compiled in CI for bare-metal ARM and WebAssembly, where the application supplies the entropy source |
| Python | CPython 3.11 or later: one-shot and file encryption, several recipients and key import/export, over the Rust library ([details](crates/afterq-py/README.md)) |

Planned: key rotation and managed keyrings, more backends, KMS and HSM key stores, sender signatures, COSE interoperability, embedded integration, and C and browser bindings ([roadmap](#roadmap)).

## How it works

AfterQ uses **envelope encryption**. Each object gets a fresh random data encryption key (DEK). AfterQ derives a payload key from the DEK, bound to the object's fixed header and the caller's context, and encrypts the data in authenticated chunks. The DEK itself is wrapped separately for each recipient, with HPKE and a post-quantum or hybrid KEM, in a header that is stored in front of the payload or apart from it.

```mermaid
flowchart LR
    P[Your data] -->|"encrypt in 64 KiB chunks<br/>(AES-256-GCM or (X)ChaCha20-Poly1305)"| C[Encrypted payload]
    DEK((Random DEK<br/>one per object)) -->|"payload key, bound to the<br/>fixed header and context"| C
    DEK -->|"wrap with HPKE +<br/>X-Wing / ML-KEM"| H[Header<br/>one stanza per recipient]
    H --- C
```

Because the payload's encryption doesn't depend on the recipient list, a planned **rewrap** operation (Phase 4) will change recipients, rotate an uncompromised key, or move recipients to another supported KEM by replacing only the header, without re-encrypting the payload. With the header stored apart from the payload, it won't read any payload bytes at all. Changing the payload algorithm, recovering from a compromised key or moving away from a broken KEM needs a full **re-seal**: a new DEK and a new payload.

- **Standards, not invented cryptography.** HPKE (RFC 9180), ML-KEM (FIPS 203), X-Wing, STREAM chunked AEAD and HKDF; COSE and the NIST SP 800-57 key lifecycle are planned. Versions and codepoints: [docs/STANDARDS.md](docs/STANDARDS.md).
- **Ready for the next algorithm.** Algorithms are registry entries, not code paths, so new KEMs, signatures or final codepoints arrive without a format redesign.

## Examples

Four runnable demos show what works today. Each is described, with captured output, in [docs/demos/phase-2.md](docs/demos/phase-2.md).

| Demo | What it shows |
|---|---|
| [`demos/archive.sh`](docs/demos/phase-2.md#u1-archives-and-backups) | **Archives and backups:** a 256 MiB file sealed and opened in constant memory (`SIZE_MIB=4096` for 4 GiB) |
| [`demos/multi-recipient.sh`](docs/demos/phase-2.md#u2-team-file-sharing) | **Team sharing:** one file sealed for three people who use three different KEMs |
| [`demos/tamper.sh`](docs/demos/phase-2.md#u3-tamper-evidence) | **Tamper detection:** modified, truncated and reordered ciphertext, and swapped files, are rejected and leave no output |
| [`queue_message`](docs/demos/phase-2.md#u11-store-and-forward-messages) | **Message queues:** small events pass through a directory queue, and each opens only under its own tenant, queue and message ID |

The scripts aren't in the crates.io package, so take them from the source of the matching release and run them against the `afterq` you installed:

```sh
curl -fsSL https://github.com/samkerrcode/afterq/archive/refs/tags/v0.2.1.tar.gz | tar xz
cd afterq-0.2.1
export AFTERQ="$(command -v afterq)"   # unset, the scripts build afterq from the source

demos/archive.sh
demos/multi-recipient.sh
demos/tamper.sh
cargo run --release --example queue_message   # a library example, built from the source
```

From Python: a [notebook](examples/python/demo.ipynb) with keys, several recipients, files, and files exchanged with the `afterq` command ([how to run it](docs/demos/phase-7a.md)).

Earlier phases' demos: [Phase 0](docs/demos/phase-0.md) (KEM round trip, first benchmarks) and [Phase 1](docs/demos/phase-1.md) (`hello_seal`, golden test vectors).

## Security and limitations

AfterQ has not undergone an independent expert security review or audit, and its releases stay `0.x` until an external audit. Its key schedule (the transcript in [SPEC.md § 6](docs/SPEC.md#6-transcript-the-review-packet)) passed an AI review (gate G1a, [record](docs/reviews/g1a.md)); an independent expert review (G1b) is open and wanted. Report suspected vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

**Wire format and API compatibility.** `PQE1` is a released wire format: its bytes, registry assignments and golden vectors have been fixed since 0.1.0 and will never be redefined. Its cryptographic assurance stays provisional until G1b. If that review finds a problem, the fix will be a new format (`PQE2`), and a later 0.x release may stop opening `PQE1`, but only after a release that can both open it and write its successor; 0.1 itself always opens it. The supported public API may change between 0.x minor releases (0.2, 0.3, …); patch releases preserve compatibility for that API ([stability promises](ROADMAP.md#stability-promises-for-embedding)).

### What AfterQ is not

So that nobody relies on it for the wrong thing:

- **Not a session or chat protocol.** There is no forward secrecy, ratchet or replay detection between messages. It complements TLS and SSH; it doesn't replace them.
- **No sender authentication yet.** Anyone with your public key can seal a file to you, and a recipient of a shared file can make a different file for the other recipients. Signatures are planned for Phase 6.
- **No recipient anonymity.** Files show a key ID in the clear, so files sealed to the same key can be linked, and the number of recipients and their algorithms are visible.
- **Payload length is visible.**
- **No rollback protection on its own.** An old but once-valid file or header still opens, unless you use the planned keyring's optional manifest (Phase 4).
- **Rewrap is not revocation.** The planned rotation by rewrap stops new exposure but keeps the data key. After a key compromise you need a **re-seal**, which generates a new data key.
- **Secret key files are not encrypted at rest.** `afterq keygen` makes them owner-only on Unix (mode `0600`); elsewhere they get the directory's default permissions, so check them. Protect them like SSH private keys. Passphrase and hardware protection come with the keyring.
- **No protection against a compromised machine** that seals or opens files. Side channels inside the backend are covered only as far as its upstream library claims.

The full scope: [docs/DESIGN.md › Security scope](docs/DESIGN.md#security-scope) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

### Verified and provisional output

`afterq open -o` and the library's `io::open_to_path` put plaintext at the destination only after the whole file has been authenticated, so a truncated or tampered file never leaves plaintext there. Until then it is in a hidden staged file next to the destination (owner-only on Unix), which AfterQ tries to remove on any error. On standard output, `afterq open` holds up to 64 MiB in memory until the file is authenticated. `afterq open --provisional` and the library's `Opener` release plaintext before the whole file is verified: act on it only once they finish without error.

### Interrupted operations

A command that is interrupted (killed, or cut off by a power loss) can leave hidden files next to its output:

- `.NAME.afterq-…`: staged output. It may hold incomplete output, plaintext that was never authenticated, or a secret key; 0.1.0 also kept an earlier secret key under this name during `keygen --force`.
- `.NAME.afterq-old-…`: an earlier secret key that `keygen --force` kept aside.

Since 0.1.1, `open -o`, `seal -o` and `keygen` warn about files with these names next to their output, but never open or delete them. From 0.2.0, `afterq leftovers FILE` lists them without writing anything, `afterq leftovers --delete FILE` deletes unfinished output but keeps every file that shows signs of a secret key, and `afterq inspect` and `keygen` say if `FILE` and `FILE.pub` are not a pair, which a killed `keygen --force` can cause. An earlier secret key may be the only key that opens existing files: check its fingerprint with `afterq inspect`, and keep it until you know that no file you need is sealed to it. Details: [THREAT_MODEL.md › Residual risks](docs/THREAT_MODEL.md#residual-risks-to-review).

## Architecture

AfterQ is built in four layers. Each depends only on the one below it, and only the bottom layer uses a cryptography library.

| Layer | What it does | Status |
|---|---|---|
| **L0 Primitives** | The algorithm registry, and the KEMs, AEADs, KDFs, MACs and hashes behind common traits. One backend per build: an algorithm it lacks gives an "unsupported" error, never a fallback to another library | RustCrypto available; libcrux and aws-lc-rs planned |
| **L1 Envelope** | Seals and opens data, one-shot or streaming, for one or more recipients. Works without the keyring | Available |
| **L2 Keyring** | Key versions and lifecycle states, rotation, re-seal, and a signed key history and audit log. The root key stays in a KMS or HSM; a classical asymmetric root (RSA, ECC) is refused | Planned |
| **L3 Adapters** | The CLI; C, Python and WASM bindings; Vault, KMS and HSM key stores | CLI and Python available; others planned |

The target architecture, with a diagram: [docs/DESIGN.md › Layered architecture](docs/DESIGN.md#layered-architecture).

## Roadmap

**Status:** Phases 0–2 are done. The current release, 0.2.1, is a maintenance release of 0.2, which consolidated the public API. The [Python package](crates/afterq-py/README.md) 0.2.1 wraps the Rust library 0.2.1. Next is the second cryptographic backend, in 0.3.0.

| Release | What it brings | Status |
|---|---|---|
| 0.1.0 | Envelope encryption, streaming, several recipients and the CLI (Phases 0–2) | Released |
| 0.1.1 | Maintenance: warnings about leftover files, safety fixes, release automation | Released |
| 0.2.0 | Public API consolidation, a safer `--force`, cleanup of leftover files, and compatibility checks against the last release in CI | Released |
| 0.2.1 | Maintenance: exact file names in the CLI's messages, tests on a 32-bit target, and stricter release checks | Current release |
| Python 0.2.0 | A first Python package, `afterq` on PyPI, wrapping Rust 0.2 (Phase 7A, [`crates/afterq-py`](crates/afterq-py/README.md)) | Released |
| Python 0.2.1 | Maintenance: a clearer README and project page on PyPI, over Rust 0.2.1 | Released |
| 0.3.0 | A second cryptographic backend, libcrux (Phase 3A) | Planned |
| Later | aws-lc-rs and embedded targets (Phases 3B–3C), key lifecycle and rotation (4), KMS and HSM key stores (5), sender signatures and COSE (6), C and WASM bindings (7B), hardening (8) | Planned |

Every phase ends with a demo that runs from a clean clone, with no cloud accounts or secrets. Phases, task checklists, use cases and decisions: [ROADMAP.md](ROADMAP.md).

## Documentation

| Document | What's in it |
|---|---|
| [ROADMAP.md](ROADMAP.md) | Phases, tasks, use cases, demos and the decision register |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |
| [crates/afterq-py/README.md](crates/afterq-py/README.md) | How to use the Python package |
| [docs/DESIGN.md](docs/DESIGN.md) | Architecture, suites, key lifecycle, crypto agility and open questions |
| [docs/SPEC.md](docs/SPEC.md) | The exact wire format, the must-reject rules and the transcript under review |
| [docs/STANDARDS.md](docs/STANDARDS.md) | The standards and drafts used, with versions, codepoints and crate versions |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) *(v0; completed in Phase 8)* | Assets, adversaries, non-goals and residual risks |
| [docs/backend-api-check.md](docs/backend-api-check.md) | How the three planned backends' APIs shaped the primitive traits |
| [tests/vectors/README.md](tests/vectors/README.md) | Where every test vector comes from |
| [docs/demos/](docs/demos/phase-2.md) | How to run each phase's demos, with captured output and VHS tapes |
| [docs/benchmarks.md](docs/benchmarks.md) | Primitive and envelope timings on one machine |
| [docs/benchmarks-python.md](docs/benchmarks-python.md) | Python package timings on one machine |
| [docs/RELEASING.md](docs/RELEASING.md) | How the crates and the Python package are published, and the names used on each registry |

## Development process

AfterQ is human-designed and AI-led. The maintainer and contributors set its architecture, standards choices and priorities; the design follows current open standards for post-quantum cryptography and tracks emerging drafts and research. Most of the code is written and reviewed with frontier AI models. Automated and AI reviews don't replace an independent cryptographic review or a security audit, and AfterQ claims neither.

## Contributing and security

AfterQ is open source and contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Please report suspected vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
