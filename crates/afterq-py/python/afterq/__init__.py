"""Post-quantum envelope encryption for files and messages.

EXPERIMENTAL AND UNAUDITED: don't use it to protect real data.

    import afterq

    key = afterq.SecretKey.generate()
    envelope = afterq.seal(b"data", key.public_key, context=b"backups/1", allow_experimental=True)
    assert afterq.open(envelope, key, context=b"backups/1") == b"data"

Use ``import afterq``: ``from afterq import open`` would hide Python's own ``open``.
"""

from ._native import (
    AfterQError,
    CryptoError,
    Fingerprint,
    InvalidLengthError,
    InvalidPublicKeyError,
    MalformedError,
    NoRecipientError,
    PolicyError,
    PublicKey,
    RngError,
    SecretKey,
    Suite,
    UnknownAlgorithmError,
    UnsupportedError,
    __version__,
    open,
    open_file,
    rust_version,
    seal,
    seal_file,
    supported_formats,
)

__all__ = [
    "AfterQError",
    "CryptoError",
    "Fingerprint",
    "InvalidLengthError",
    "InvalidPublicKeyError",
    "MalformedError",
    "NoRecipientError",
    "PolicyError",
    "PublicKey",
    "RngError",
    "SecretKey",
    "Suite",
    "UnknownAlgorithmError",
    "UnsupportedError",
    "__version__",
    "open",
    "open_file",
    "rust_version",
    "seal",
    "seal_file",
    "supported_formats",
]
