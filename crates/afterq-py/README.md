# AfterQ for Python

> **Experimental and unaudited. Don't use AfterQ to protect real data.** It has not had an
> independent expert security review or audit. The assurance of its file format, `PQE1`, is
> provisional.

AfterQ encrypts files and messages for one or more recipients with post-quantum (ML-KEM) or
hybrid (X-Wing) keys, so that what is recorded today resists a future quantum computer. This
package is a small binding over the Rust library
[`afterq`](https://crates.io/crates/afterq): the same format, the same keys, and files that the
[`afterq` command](https://github.com/samkerrcode/afterq#readme) can open and the other way round.

```sh
pip install afterq
```

There are wheels for CPython 3.11 and later on Linux (x86-64 and ARM64, glibc 2.28 or later),
macOS 11 or later (Apple silicon and Intel) and Windows (x86-64). They need no other package.
Anywhere else, pip builds the package from source, which needs Rust 1.88 or later and may not
work.

## Messages

```python
import afterq

# The recipient makes a key pair and gives the public key to senders.
key = afterq.SecretKey.generate()

envelope = afterq.seal(
    b"the quarterly numbers",
    key.public_key,
    context=b"reports/q4",
    allow_experimental=True,
)

assert afterq.open(envelope, key, context=b"reports/q4") == b"the quarterly numbers"
```

- **`allow_experimental=True`** is needed on every call that seals, because every suite is
  experimental today. Without it, sealing raises `PolicyError`.
- **`context`** says what the data is. It is not stored in the envelope, and opening needs the
  same bytes, so one sealed object can't be passed off as another.
- Use `import afterq`. `from afterq import open` would hide Python's own `open`.

`seal` takes one public key or several, and any of the matching secret keys opens the envelope.
`open` also takes one key or several.

```python
alice, bob = afterq.SecretKey.generate(), afterq.SecretKey.generate()
envelope = afterq.seal(b"hello", [alice.public_key, bob.public_key], allow_experimental=True)
assert afterq.open(envelope, bob) == b"hello"
```

## Files

`seal_file` and `open_file` work in constant memory, whatever the size of the file.

```python
from pathlib import Path

Path("report.txt").write_bytes(b"the quarterly numbers")

afterq.seal_file("report.txt", "report.pqe", key.public_key, allow_experimental=True)
afterq.open_file("report.pqe", "opened.txt", key)

assert Path("opened.txt").read_bytes() == b"the quarterly numbers"
```

- An existing destination raises `FileExistsError` unless you pass `overwrite=True`. If a call
  fails, the destination is left as it was. Source and destination must be different files.
- `open_file` puts the decrypted file at its destination only after all of it has been verified.
  Until then the data is in a hidden file next to it (`.NAME.afterq-…`), which stays behind if the
  process is killed.
- If a finished file may have kept its hidden name as well, the call succeeds with a
  `RuntimeWarning` that gives the name.

## Keys

Keys are stored as text, in the form that `afterq keygen` writes. A secret key is **not
encrypted**, so create its file for its owner only:

```python
import os

def owner_only(path, flags):
    return os.open(path, flags, 0o600)

with open("my.key", "xb", opener=owner_only) as file:
    file.write(key.to_armor())
Path("my.key.pub").write_bytes(key.public_key.to_armor())

key = afterq.SecretKey.from_armor(Path("my.key").read_bytes())
public_key = afterq.PublicKey.from_armor(Path("my.key.pub").read_bytes())
print(public_key.fingerprint)  # compare all of it through another channel
```

`to_armor` returns `bytes`. Write them as bytes: text mode changes the line endings on Windows,
and the key can then not be read.

## Errors

Everything that AfterQ itself reports is an `AfterQError`:

| Exception | Meaning |
|---|---|
| `CryptoError` | A wrong key or context, or data that was changed or truncated. Which one is deliberately not said |
| `NoRecipientError` | The envelope is not addressed to any of the keys |
| `PolicyError` | Sealing without the opt-in, or to a key that the suite doesn't seal to |
| `MalformedError` | Not a well-formed envelope or key |
| `UnknownAlgorithmError`, `UnsupportedError` | A newer format or algorithm, or one this build lacks |
| `InvalidLengthError` | A context over 4096 bytes, no recipients, or more than 256 |
| `InvalidPublicKeyError`, `RngError` | A public key that fails validation; no system randomness |

Wrong argument types raise `TypeError`: `data` and `context` must be `bytes`, not `bytearray` or
`str`. Problems with files raise Python's own exceptions, such as `FileNotFoundError`.

## Limits

- **Python can't wipe `bytes`.** Decrypted data and exported keys stay in memory until Python
  reuses it. A `SecretKey` object keeps its key in Rust memory, which is wiped when the object is
  freed, does not show it, and can't be pickled or copied.
- Nothing here says who sealed an envelope: anyone who has a public key can seal to it.
- Every call releases Python's global interpreter lock, so other threads keep running. In async
  code, use `asyncio.to_thread`.
- With several secret keys, each call copies all of them inside Rust first. For the fastest `open`,
  pass only the key you need.

`afterq.__version__` is the version of this package and `afterq.rust_version` that of the Rust
library in it. `afterq.supported_formats` lists the formats it reads.

[Changelog](https://github.com/samkerrcode/afterq/blob/main/crates/afterq-py/CHANGELOG.md) ·
[Notebook demo](https://github.com/samkerrcode/afterq/blob/main/examples/python/demo.ipynb) ·
[Format specification](https://github.com/samkerrcode/afterq/blob/main/docs/SPEC.md) ·
[Threat model](https://github.com/samkerrcode/afterq/blob/main/docs/THREAT_MODEL.md) ·
[Report a vulnerability](https://github.com/samkerrcode/afterq/blob/main/SECURITY.md)

Licensed under MIT or Apache-2.0, at your option. The wheels contain other Rust crates, listed in
`LICENSE-THIRD-PARTY.txt`.
