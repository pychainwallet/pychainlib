"""Monero ed25519: raw little-endian scalar, no clamp. Not RFC 8032 seed handling."""

from nacl import bindings

from ...exceptions import InvalidKeyError
from .base import Curve

#: Order of the ed25519 subgroup: l = 2^252 + 27742317777372353535851937790883648493.
L = 2**252 + 27742317777372353535851937790883648493


def sc_reduce32(data: bytes) -> bytes:
    """Reduce 32 little-endian bytes modulo l."""
    if len(data) != 32:
        raise InvalidKeyError(f"sc_reduce32 needs 32 bytes, got {len(data)}")
    return (int.from_bytes(data, "little") % L).to_bytes(32, "little")


def sc_add(left: bytes, right: bytes) -> bytes:
    """Add scalars modulo l."""
    return bindings.crypto_core_ed25519_scalar_add(left, right)


def sc_mul(left: bytes, right: bytes) -> bytes:
    """Multiply scalars modulo l."""
    return bindings.crypto_core_ed25519_scalar_mul(left, right)


def sc_sub(left: bytes, right: bytes) -> bytes:
    """Subtract scalars modulo l."""
    return bindings.crypto_core_ed25519_scalar_sub(left, right)


def secret_to_public(secret: bytes) -> bytes:
    """secret × G, no clamp."""
    if not MONERO_CURVE.is_valid_private_key(secret):
        raise InvalidKeyError("a Monero private key must be a nonzero scalar smaller than l")
    return bindings.crypto_scalarmult_ed25519_base_noclamp(secret)


def point_add(left: bytes, right: bytes) -> bytes:
    """Add two curve points."""
    return bindings.crypto_core_ed25519_add(left, right)


def point_sub(left: bytes, right: bytes) -> bytes:
    """left − right."""
    return bindings.crypto_core_ed25519_sub(left, right)


def scalarmult(secret: bytes, point: bytes) -> bytes:
    """secret × point, no clamp."""
    if not MONERO_CURVE.is_valid_private_key(secret):
        raise InvalidKeyError("Monero scalar is outside 1..l-1")
    if not is_valid_point(point):
        raise InvalidKeyError("Monero point is not on the curve")
    return bindings.crypto_scalarmult_ed25519_noclamp(secret, point)


def is_valid_point(point: bytes) -> bool:
    """True if the 32-byte point is on the curve."""
    return len(point) == 32 and bindings.crypto_core_ed25519_is_valid_point(point)


class MoneroCurve(Curve):
    """ed25519 as Monero uses it: a raw little-endian scalar."""

    name = "monero-ed25519"

    @property
    def order(self) -> int:
        return L

    def is_valid_private_key(self, secret: bytes) -> bool:
        """Little-endian scalar in 1..l-1."""
        if len(secret) != self.private_key_size:
            return False
        value = int.from_bytes(secret, "little")
        return 0 < value < self.order

    def private_to_public(self, secret: bytes) -> bytes:
        return secret_to_public(secret)


MONERO_CURVE = MoneroCurve()
