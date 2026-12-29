"""secp256k1 via coincurve / libsecp256k1."""

import coincurve

from ...exceptions import InvalidKeyError, InvalidSignatureError
from ..signatures import EcdsaSignature
from .base import Curve


class Secp256k1(Curve):
    """secp256k1. Implements Curve, TweakableCurve, and DigestSigner."""

    name = "secp256k1"

    #: Group order n (from the SEC 2 standard).
    ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

    @property
    def order(self) -> int:
        return self.ORDER

    def private_to_public(self, secret: bytes) -> bytes:
        """Compressed public key, 33 bytes."""
        if not self.is_valid_private_key(secret):
            raise InvalidKeyError("private key is outside the range 1..n-1")
        return coincurve.PrivateKey(secret).public_key.format(compressed=True)

    def decompress(self, public_key: bytes) -> bytes:
        """33 bytes to uncompressed 65 bytes."""
        try:
            return coincurve.PublicKey(public_key).format(compressed=False)
        except ValueError as err:
            raise InvalidKeyError(f"not a secp256k1 point: {err}") from err

    def public_add_tweak(self, public_key: bytes, tweak: bytes) -> bytes:
        """P + tweak × G."""
        if not 0 < int.from_bytes(tweak, "big") < self.ORDER:
            raise InvalidKeyError("tweak is outside the range 1..n-1")
        return coincurve.PublicKey(public_key).add(tweak).format(compressed=True)

    # ------------------------------------------------------------------ signing (DigestSigner)

    @staticmethod
    def _check_digest(digest: bytes) -> None:
        if len(digest) != 32:
            raise InvalidSignatureError(f"what is signed is a hash of exactly 32 bytes, not {len(digest)}")

    def sign_digest(self, secret: bytes, digest: bytes) -> EcdsaSignature:
        """ECDSA of a 32-byte digest. hasher=None; RFC 6979 nonce; low-s."""
        self._check_digest(digest)
        raw = coincurve.PrivateKey(secret).sign_recoverable(digest, hasher=None)
        return EcdsaSignature.from_recoverable(raw)

    def recover_public_key(self, digest: bytes, signature: EcdsaSignature) -> bytes:
        """Recover the public key from digest and signature."""
        self._check_digest(digest)
        try:
            key = coincurve.PublicKey.from_signature_and_message(signature.to_recoverable(), digest, hasher=None)
        except ValueError as err:
            raise InvalidSignatureError(f"the key cannot be recovered: {err}") from err
        return key.format(compressed=True)

    def verify_digest(self, public_key: bytes, digest: bytes, signature: EcdsaSignature) -> bool:
        """Verify a signature."""
        self._check_digest(digest)
        try:
            return coincurve.PublicKey(public_key).verify(signature.to_der(), digest, hasher=None)
        except ValueError:
            return False


SECP256K1 = Secp256k1()
