<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/samkerrcode/afterq/main/docs/brand/afterq-logo-dark.svg">
    <img alt="AfterQ for Python" src="https://raw.githubusercontent.com/samkerrcode/afterq/main/docs/brand/afterq-logo-light.svg" width="300">
  </picture>
</h1>

**Post-quantum encryption for files and messages in Python.**

[![PyPI](https://img.shields.io/pypi/v/afterq?label=PyPI)](https://pypi.org/project/afterq/)
[![Python versions](https://img.shields.io/pypi/pyversions/afterq)](https://pypi.org/project/afterq/)
[![CI](https://github.com/samkerrcode/afterq/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/samkerrcode/afterq/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](https://github.com/samkerrcode/afterq#license)
[![Security: unaudited](https://img.shields.io/badge/security-unaudited-critical)](https://github.com/samkerrcode/afterq/blob/main/SECURITY.md)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/samkerrcode/afterq/badge)](https://scorecard.dev/viewer/?uri=github.com/samkerrcode/afterq)

> **Experimental and unaudited. Don't use AfterQ to protect real data.** It has not had an
> independent expert security review or audit, and the assurance of its file format is provisional.

AfterQ is a Python library for experimenting with post-quantum encryption of files and messages.
Encrypt data once for one or more recipients, and each of them can decrypt it with their own secret
key. AfterQ is designed so that encrypted data recorded today resists decryption by a future quantum
computer ("harvest now, decrypt later").

It uses ML-KEM and hybrid X-Wing keys through AfterQ's Rust library. Python, Rust and the `afterq`
command share one file format and the same keys.

**What you can try**

- Encrypt a message before you put it on a queue.
- Encrypt a large archive without loading it into memory.
- Share one encrypted file with several people.
- Exchange encrypted files between Python and the `afterq` command.

**What you get**

- **A choice of keys:** X-Wing, which combines ML-KEM-768 with X25519, or
  [ML-KEM alone](#choose-the-key-algorithm). One envelope can mix them, for up to 256 recipients.
- **Files of up to 256 GiB** with the default suite, in bounded memory.
- **Protection against mix-ups:** an encrypted object can't be passed off as another if each has its
  own [context](#bind-data-to-a-context), such as `b"tenant-7/invoices/42"`.
- **A good fit for Python:** type hints, no other Python package to install, and other threads keep
  running while Rust works.

**Find your way:**
[Quick start](#quick-start) ·
[Several recipients](#encrypt-for-several-recipients) ·
[Algorithms](#choose-the-key-algorithm) ·
[Files](#encrypt-and-decrypt-files) ·
[Keys](#export-and-import-keys) ·
[API](#api-overview) ·
[Security](#security-considerations-and-limits) ·
[Notebook](https://github.com/samkerrcode/afterq/blob/main/examples/python/demo.ipynb)

## Installation

```sh
python -m pip install afterq
```

This needs CPython 3.11 or later. There are wheels for Linux, macOS and Windows, which don't need
Rust ([supported platforms](#supported-platforms)). The `afterq` command is
[installed separately](https://github.com/samkerrcode/afterq#command-line).

## Quick start

```python
import afterq

# The recipient makes a key pair and gives only the public key to the sender.
recipient = afterq.SecretKey.generate()
public_key = recipient.public_key

# The sender encrypts a message.
encrypted = afterq.seal(
    b"Your report is ready",
    public_key,
    context=b"reports/2026/q4",
    allow_experimental=True,
)

# The recipient decrypts it with the secret key.
message = afterq.open(encrypted, recipient, context=b"reports/2026/q4")
print(message.decode())  # Your report is ready
```

- `seal` encrypts bytes and returns an encrypted envelope, also bytes.
- `open` verifies the whole envelope and returns the decrypted bytes.
- `context` says what the data is. [More below](#bind-data-to-a-context).
- `allow_experimental=True` is needed on every call that encrypts, because every algorithm suite is
  experimental today. Without it, the call raises `PolicyError`.

Use `import afterq`. `from afterq import open` would hide Python's own `open`.

## Encrypt for several recipients

```python
import afterq

alice = afterq.SecretKey.generate()
bob = afterq.SecretKey.generate()

encrypted = afterq.seal(
    b"Quarterly report",
    [alice.public_key, bob.public_key],
    context=b"reports/2026/q4",
    allow_experimental=True,
)

for recipient in (alice, bob):
    report = afterq.open(encrypted, recipient, context=b"reports/2026/q4")
    assert report == b"Quarterly report"
```

Alice and Bob receive the same envelope, and each can decrypt it alone. They don't share a secret
key. An envelope can have up to 256 recipients.

## Choose the key algorithm

Keys are X-Wing unless you pass a suite to `generate`. Recipients of one envelope can have keys of
different kinds:

```python
import afterq

alice = afterq.SecretKey.generate()  # X-Wing: ML-KEM-768 combined with X25519
bob = afterq.SecretKey.generate(afterq.Suite.EMBEDDED)  # ML-KEM-768
carol = afterq.SecretKey.generate(afterq.Suite.CNSA2)  # ML-KEM-1024

encrypted = afterq.seal(
    b"Quarterly report",
    [alice.public_key, bob.public_key, carol.public_key],
    context=b"reports/2026/q4",
    allow_experimental=True,
)
for recipient in (alice, bob, carol):
    report = afterq.open(encrypted, recipient, context=b"reports/2026/q4")
    assert report == b"Quarterly report"

# With suite=, `seal` also encrypts the data itself with that suite's algorithms.
for_carol = afterq.seal(
    b"Quarterly report",
    carol.public_key,
    suite=afterq.Suite.CNSA2,
    context=b"reports/2026/q4",
    allow_experimental=True,
)
assert afterq.open(for_carol, carol, context=b"reports/2026/q4") == b"Quarterly report"
```

| Suite | `generate` makes | `seal` encrypts the data with |
|---|---|---|
| `DEFAULT` | X-Wing keys | AES-256-GCM |
| `DEFAULT_XCHACHA` | X-Wing keys | XChaCha20-Poly1305, for machines without AES instructions |
| `CNSA2` | ML-KEM-1024 keys | AES-256-GCM with SHA-384, and only to ML-KEM-1024 keys |
| `EMBEDDED` | ML-KEM-768 keys | ChaCha20-Poly1305 |

Each recipient's key protects the same data, so the weakest one decides how well it is protected.
Decrypting needs no suite: the envelope says which algorithms it uses.

## Encrypt and decrypt files

```python
from pathlib import Path
from tempfile import TemporaryDirectory

import afterq

key = afterq.SecretKey.generate()

with TemporaryDirectory() as directory:
    original = Path(directory, "report.txt")
    encrypted = Path(directory, "report.pqe")
    restored = Path(directory, "restored.txt")
    original.write_bytes(b"Quarterly report")

    afterq.seal_file(
        original,
        encrypted,
        key.public_key,
        context=b"reports/2026/q4",
        allow_experimental=True,
    )
    afterq.open_file(encrypted, restored, key, context=b"reports/2026/q4")

    assert restored.read_bytes() == original.read_bytes()
```

- Files are processed in bounded memory, up to the limit of the suite: 256 GiB per file for the
  default one.
- An existing destination raises `FileExistsError` unless you pass `overwrite=True`. If a call
  fails, the destination is left as it was. Source and destination must be different files.
- `open_file` gives the decrypted file its name only after all of it has been verified. Until then
  it is a hidden file in the same directory ([limits](#security-considerations-and-limits)).

## Bind data to a context

A context is an identifier that your application chooses, such as `b"tenant-7/invoices/42"`. It is
not stored in the envelope, and decrypting needs exactly the same bytes. One encrypted object then
can't be passed off as another:

```python
import afterq

key = afterq.SecretKey.generate()
invoice = afterq.seal(
    b"Total: 100",
    key.public_key,
    context=b"tenant-7/invoices/42",
    allow_experimental=True,
)

try:
    afterq.open(invoice, key, context=b"tenant-7/invoices/43")
except afterq.CryptoError:
    print("This is not invoice 43.")
```

Use a different context for each object, and take the one you expect from your application, not from
whoever delivered the envelope. A context is not a secret, doesn't say who the sender is, and
doesn't stop someone from delivering an older envelope with the same context again.

## Export and import keys

An exported secret key is **not encrypted**: whoever can read it can decrypt everything that was
encrypted to it. Never commit one to source control.

- **On Unix**, create the file for its owner only (mode `0600`), as below.
- **On Windows**, that mode protects nothing: a new file gets the permissions of its directory.
  Write the key to a directory that only you can access.

```python
import os

import afterq


def owner_only(path, flags):
    return os.open(path, flags, mode=0o600)  # Unix only


key = afterq.SecretKey.generate()

with open("my.key", "xb", opener=owner_only) as file:  # "x" never replaces a key
    file.write(key.to_armor())
with open("my.key.pub", "xb") as file:
    file.write(key.public_key.to_armor())

with open("my.key", "rb") as file:
    key = afterq.SecretKey.from_armor(file.read())
with open("my.key.pub", "rb") as file:
    public_key = afterq.PublicKey.from_armor(file.read())
print(public_key.fingerprint)
```

Before you encrypt to a public key that someone sent you, compare all of its fingerprint with them
through another channel.

`to_armor` returns `bytes`, in the form that `afterq keygen` writes. Write them as bytes: text mode
changes the line endings on Windows, and the key can then not be read.

## API overview

| Call | What it does |
|---|---|
| `SecretKey.generate()` | Makes a key pair |
| `key.public_key` | The public key, which senders need |
| `key.fingerprint` | Identifies a key pair; the same for both keys |
| `key.to_armor()` | Exports a secret or public key |
| `SecretKey.from_armor()`, `PublicKey.from_armor()` | Import one |
| `seal()`, `open()` | Encrypt and decrypt bytes |
| `seal_file()`, `open_file()` | Encrypt and decrypt a file |

`generate`, `seal` and `seal_file` take a [suite](#choose-the-key-algorithm) as `suite=`.

## Handle errors

```python
import afterq


def read(encrypted, key, context):
    try:
        return afterq.open(encrypted, key, context=context)
    except afterq.NoRecipientError:
        print("This message is not addressed to this key.")
    except afterq.CryptoError:
        print("This message could not be verified.")
    except afterq.AfterQError as error:
        print("AfterQ could not open this message:", error)


read(b"not an envelope", afterq.SecretKey.generate(), b"")
```

That is for an application that talks to its own user. A service that decrypts for others should
answer every failure in the same way: the difference can tell a stranger which key it uses.

| Exception | Meaning |
|---|---|
| `AfterQError` | The base class of all the others here |
| `CryptoError` | A wrong key or context, or data that was changed or truncated. Which one is deliberately not said |
| `NoRecipientError` | The envelope is not addressed to any of the keys |
| `PolicyError` | Encrypting without the opt-in, or to a key that the suite doesn't allow |
| `MalformedError` | Not a well-formed envelope or key |
| `UnknownAlgorithmError`, `UnsupportedError` | A newer format or algorithm, or one this build lacks |
| `InvalidLengthError` | A context over 4096 bytes, no recipients, or more than 256 |
| `InvalidPublicKeyError`, `RngError` | A public key that fails validation; no system randomness |

Wrong argument types raise `TypeError`: `data` and `context` must be `bytes`, not `bytearray` or
`str`. Problems with files raise Python's own exceptions, such as `FileNotFoundError`.

If a file is complete but may also have kept its hidden name, the call succeeds with a
`RuntimeWarning` that gives that name. Where warnings are errors, it is reported through
`sys.unraisablehook` instead, because the call did succeed.

## Security considerations and limits

- **Sender.** Decrypting successfully doesn't tell you who encrypted the data: anyone who has the
  public key can.
- **Freshness.** AfterQ doesn't detect that an old envelope was delivered again, or that an old file
  was put back.
- **Memory.** Python can't wipe `bytes`. Decrypted data and exported keys stay in memory until
  Python reuses it. A `SecretKey` keeps its key in Rust memory, which is wiped when the object is
  freed, doesn't show it, and can't be pickled or copied.
- **Disk.** While `open_file` runs, decrypted data that is not verified yet is on disk, in a hidden
  file next to the destination (`.NAME.afterq-…`). It is removed if the call fails, but stays behind
  if the process is killed. On Unix only the owner can read it and the finished file. On Windows
  both have the permissions of the directory.

The [threat model](https://github.com/samkerrcode/afterq/blob/main/docs/THREAT_MODEL.md) has the
rest.

## Supported platforms

There are wheels for CPython 3.11 and later on Linux (x86-64 and ARM64, glibc 2.28 or later),
macOS 11 or later (Apple silicon and Intel) and Windows (x86-64). They need neither Rust nor any
other Python package. Elsewhere pip builds the package from source, which needs Rust 1.88 or later
and may not work. There are no wheels for free-threaded Python.

## Compatibility and performance

- What matters between Python, Rust and the command is the file format, not matching versions.
  `afterq.supported_formats` lists the formats this package reads, `afterq.__version__` is its own
  version, and `afterq.rust_version` that of the Rust library in it.
- In async code, use `asyncio.to_thread`: other threads keep running while Rust works.
- Decrypting with several secret keys copies all of them on every call. If you know which key an
  envelope is for, pass only that one.
- [Benchmarks](https://github.com/samkerrcode/afterq/blob/main/docs/benchmarks-python.md), on one
  machine.

## Documentation

[Notebook](https://github.com/samkerrcode/afterq/blob/main/examples/python/demo.ipynb) ·
[Changelog](https://github.com/samkerrcode/afterq/blob/main/crates/afterq-py/CHANGELOG.md) ·
[File format](https://github.com/samkerrcode/afterq/blob/main/docs/SPEC.md) ·
[Report a vulnerability](https://github.com/samkerrcode/afterq/blob/main/SECURITY.md)

Licensed under MIT or Apache-2.0, at your option. The wheels contain other Rust crates, listed in
`LICENSE-THIRD-PARTY.txt`.
