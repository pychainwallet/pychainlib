"""ed25519 via PyNaCl. Any 32 bytes are a valid private key. Not TweakableCurve."""

from nacl.signing import SigningKey

from ...exceptions import InvalidKeyError
from .base import Curve


class Ed25519(Curve):
    """ed25519. Curve only; no tweak."""

    name = "ed25519"

    #: Subgroup order l = 2²⁵² + 27742317777372353535851937790883648493.
    ORDER = 2**252 + 27742317777372353535851937790883648493

    @property
    def order(self) -> int:
        return self.ORDER

    def is_valid_private_key(self, secret: bytes) -> bool:
        """Any 32 bytes are valid; they are hashed and clamped before use."""
        return len(secret) == self.private_key_size

    def private_to_public(self, secret: bytes) -> bytes:
        """32-byte public key."""
        if not self.is_valid_private_key(secret):
            raise InvalidKeyError("an ed25519 private key must be 32 bytes")
        return SigningKey(secret).verify_key.encode()


ED25519 = Ed25519()
