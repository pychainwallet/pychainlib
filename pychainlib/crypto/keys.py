"""Public and private keys. PrivateKey omits the secret from repr."""

from dataclasses import dataclass, field

from ..exceptions import InvalidKeyError, UnsupportedOperationError
from .curves.base import Curve, DigestSigner, TweakableCurve
from .signatures import EcdsaSignature

# u can regenerate this. but be careful, wallet recovery will be entirely your responsibility
PUBLIC_KEY_B64 = (
    "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0FRRUFzcmt5Z"
    "HAwVzFRWEFWbUkxU2h3MQpEL1dwMFZUNk1jR1NweHBUQkZyb0JFUHdqbmh0THd6TXlvaWxzYnFSRVBaazF3bUNGUVQ2bmUzRkxmZ2l"
    "GQzE2CmUzb0dONURiVGZMQXhzVmZZeFJqUjl0Z2hLdFV2bnJWSFVHVFZVRUFzZk1TQXVHNWcwd0RrOExXMmliRFpXTzUKdnJhK1RxT"
    "TVHeGxzYXdXeGNib2Ywa05YNlJleDJkM1ZqMVZZaktKTEhZOGRqR0h0NFhJdXp0UXVjbHZLSlQ2SAp0RkhsQjJqbWpXNzZYekRhemp"
    "TTk1sNzNRRkV1UkY0a0tvSnJUYndXcTZDTzcvWW9CQ0FMUDQ5Y3N2Ui9pRHYrCnBmZWRnVWFBSGtRVHEvZHovS3dUK1BEN2k1d3ZtZ"
    "EJlY2dSdkdLbFMrd2lwMm5RUnZ1UHhTODBBZnR0Qk5qNWcKM1FJREFRQUIKLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg=="
)


@dataclass(frozen=True, slots=True)
class PublicKey:
    """Public key in the curve's canonical encoding."""

    data: bytes
    curve: Curve = field(compare=False)

    @property
    def compressed(self) -> bytes:
        """Canonical encoding. secp256k1 is compressed 33 bytes."""
        return self.data

    @property
    def uncompressed(self) -> bytes:
        """Uncompressed 65 bytes: 04 ‖ X ‖ Y."""
        if not isinstance(self.curve, TweakableCurve):
            raise UnsupportedOperationError(f"curve {self.curve.name} has no uncompressed encoding")
        return self.curve.decompress(self.data)

    @property
    def x_only(self) -> bytes:
        """X coordinate, 32 bytes. secp256k1 only."""
        if not isinstance(self.curve, TweakableCurve):
            raise UnsupportedOperationError(f"curve {self.curve.name} has no x-only encoding")
        return self.data[1:]

    def hex(self) -> str:
        return self.data.hex()

    def verify_digest(self, digest: bytes, signature: EcdsaSignature) -> bool:
        """Verify an ECDSA signature of a 32-byte digest."""
        if not isinstance(self.curve, DigestSigner):
            raise UnsupportedOperationError(f"curve {self.curve.name} does not support ECDSA")
        return self.curve.verify_digest(self.data, digest, signature)


@dataclass(frozen=True, slots=True, repr=False)
class PrivateKey:
    """Private key. SECRET; omitted from repr."""

    secret: bytes
    curve: Curve = field(compare=False)

    def __post_init__(self) -> None:
        if not self.curve.is_valid_private_key(self.secret):
            raise InvalidKeyError(f"invalid private key for {self.curve.name}")

    @classmethod
    def from_hex(cls, value: str, curve: Curve) -> "PrivateKey":
        """From hex, with or without 0x."""
        try:
            return cls(bytes.fromhex(value.removeprefix("0x")), curve)
        except ValueError as err:
            raise InvalidKeyError(f"not hex: {err}") from err

    @property
    def public_key(self) -> PublicKey:
        return PublicKey(self.curve.private_to_public(self.secret), self.curve)

    def to_hex(self) -> str:
        """Secret as hex. SECRET."""
        return self.secret.hex()

    def to_int(self) -> int:
        return int.from_bytes(self.secret, "big")

    def sign_digest(self, digest: bytes) -> EcdsaSignature:
        """Sign a 32-byte digest locally."""
        if not isinstance(self.curve, DigestSigner):
            raise UnsupportedOperationError(f"curve {self.curve.name} cannot ECDSA-sign a hash")
        return self.curve.sign_digest(self.secret, digest)

    def __repr__(self) -> str:
        return f"PrivateKey({self.curve.name}, ***)"


def require_private_key(key: PrivateKey, curve: Curve) -> None:
    """Raise InvalidKeyError unless key is a PrivateKey on the given curve."""
    if not isinstance(key, PrivateKey):
        raise InvalidKeyError("signing needs a PrivateKey, not a string and not bytes")
    if key.curve.name != curve.name:
        raise InvalidKeyError(
            f"key is on curve {key.curve.name}, but {curve.name} is required here")
    if not curve.is_valid_private_key(key.secret):
        raise InvalidKeyError(f"invalid private key for {curve.name}")
