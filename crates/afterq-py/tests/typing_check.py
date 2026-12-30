"""Type-checked with `mypy --strict`, never run: what the stubs must accept and refuse.

An `ignore` that no longer hides an error fails the check (`warn_unused_ignores`).
"""

from pathlib import Path
from typing import assert_type

import afterq

key = afterq.SecretKey.generate()
assert_type(key, afterq.SecretKey)
assert_type(afterq.SecretKey.generate(afterq.Suite.CNSA2), afterq.SecretKey)
assert_type(afterq.SecretKey.from_armor("text"), afterq.SecretKey)
assert_type(key.public_key, afterq.PublicKey)
assert_type(key.public_key.to_armor(), bytes)
assert_type(str(key.fingerprint), str)
assert_type(afterq.supported_formats, tuple[str, ...])

envelope = afterq.seal(b"data", key.public_key, context=b"name", allow_experimental=True)
assert_type(envelope, bytes)
afterq.seal(b"data", (k.public_key for k in [key]), suite=afterq.Suite.EMBEDDED)
assert_type(afterq.open(envelope, {key}), bytes)
afterq.seal_file("a", Path("b"), [key.public_key], overwrite=True)
afterq.open_file(Path("b"), "c", key)

try:
    afterq.open(b"", key)
except afterq.CryptoError as error:
    assert_type(error, afterq.CryptoError)
    base: afterq.AfterQError = error

afterq.seal("text", key.public_key)  # type: ignore[arg-type]
afterq.seal(b"data", key)  # type: ignore[arg-type]
afterq.seal(b"data", key.public_key, b"name")  # type: ignore[call-arg]
afterq.seal(b"data", key.public_key, allow_experimental="yes")  # type: ignore[arg-type]
afterq.seal(b"data", key.public_key, context=None)  # type: ignore[arg-type]
afterq.open(b"data", key.public_key)  # type: ignore[arg-type]
afterq.open_file(b"path", "c", key)  # type: ignore[arg-type]
key.public_key = key.public_key  # type: ignore[misc]
