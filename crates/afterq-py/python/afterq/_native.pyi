# The types of the compiled module (src/). `python -m mypy.stubtest afterq` compares this file
# with it.
from collections.abc import Iterable
from os import PathLike
from typing import Final, final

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

__version__: Final[str]
rust_version: Final[str]
supported_formats: Final[tuple[str, ...]]

class AfterQError(Exception): ...
class CryptoError(AfterQError): ...
class InvalidLengthError(AfterQError): ...
class InvalidPublicKeyError(AfterQError): ...
class MalformedError(AfterQError): ...
class NoRecipientError(AfterQError): ...
class PolicyError(AfterQError): ...
class RngError(AfterQError): ...
class UnknownAlgorithmError(AfterQError): ...
class UnsupportedError(AfterQError): ...

@final
class Suite:
    DEFAULT: Final[Suite]
    DEFAULT_XCHACHA: Final[Suite]
    CNSA2: Final[Suite]
    EMBEDDED: Final[Suite]
    def __eq__(self, other: object, /) -> bool: ...
    def __ne__(self, other: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class Fingerprint:
    def __bytes__(self) -> bytes: ...
    def __eq__(self, other: object, /) -> bool: ...
    def __ne__(self, other: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class PublicKey:
    @staticmethod
    def from_armor(text: bytes | str) -> PublicKey: ...
    def to_armor(self) -> bytes: ...
    @property
    def fingerprint(self) -> Fingerprint: ...
    def __eq__(self, other: object, /) -> bool: ...
    def __ne__(self, other: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class SecretKey:
    @staticmethod
    def generate(suite: Suite = ...) -> SecretKey: ...
    @staticmethod
    def from_armor(text: bytes | str) -> SecretKey: ...
    def to_armor(self) -> bytes: ...
    @property
    def public_key(self) -> PublicKey: ...
    @property
    def fingerprint(self) -> Fingerprint: ...

def seal(
    data: bytes,
    recipients: PublicKey | Iterable[PublicKey],
    *,
    context: bytes = b"",
    suite: Suite = ...,
    allow_experimental: bool = False,
) -> bytes: ...
def open(
    data: bytes,
    keys: SecretKey | Iterable[SecretKey],
    *,
    context: bytes = b"",
) -> bytes: ...
def seal_file(
    source: str | PathLike[str],
    destination: str | PathLike[str],
    recipients: PublicKey | Iterable[PublicKey],
    *,
    context: bytes = b"",
    suite: Suite = ...,
    allow_experimental: bool = False,
    overwrite: bool = False,
) -> None: ...
def open_file(
    source: str | PathLike[str],
    destination: str | PathLike[str],
    keys: SecretKey | Iterable[SecretKey],
    *,
    context: bytes = b"",
    overwrite: bool = False,
) -> None: ...
