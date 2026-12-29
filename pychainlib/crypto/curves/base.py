"""Curve interfaces. TweakableCurve and DigestSigner are optional."""

from abc import ABC, abstractmethod
from typing import Protocol, runtime_checkable


class Curve(ABC):
    """The minimal curve interface for key generation."""

    #: A human-readable curve name, for example "secp256k1".
    name: str

    @property
    @abstractmethod
    def order(self) -> int:
        """Group order n. Private keys are in 1..n-1."""

    @property
    def private_key_size(self) -> int:
        """Private key size in bytes."""
        return 32

    def is_valid_private_key(self, secret: bytes) -> bool:
        """True if secret is a valid private key on this curve."""
        return len(secret) == self.private_key_size and 0 < int.from_bytes(secret, "big") < self.order

    @abstractmethod
    def private_to_public(self, secret: bytes) -> bytes:
        """Private key to public key in canonical encoding."""


@runtime_checkable
class TweakableCurve(Protocol):
    """Curve with public_add_tweak and decompress."""

    name: str

    @property
    def order(self) -> int: ...

    def private_to_public(self, secret: bytes) -> bytes: ...

    def public_add_tweak(self, public_key: bytes, tweak: bytes) -> bytes:
        """Point + tweak × G, canonical encoding."""
        ...

    def decompress(self, public_key: bytes) -> bytes:
        """Compressed 33 bytes to uncompressed 65 bytes."""
        ...


@runtime_checkable
class DigestSigner(Protocol):
    """ECDSA over a 32-byte digest."""

    def sign_digest(self, secret: bytes, digest: bytes): ...

    def verify_digest(self, public_key: bytes, digest: bytes, signature) -> bool: ...

    def recover_public_key(self, digest: bytes, signature) -> bytes: ...
