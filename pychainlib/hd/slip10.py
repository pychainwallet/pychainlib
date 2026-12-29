"""SLIP-10 ed25519. Hardened derivation only; no xpub."""

from dataclasses import dataclass, field

from ..crypto.curves.base import Curve
from ..crypto.curves.ed25519 import ED25519
from ..crypto.hashes import hmac_sha512
from ..crypto.keys import PrivateKey, PublicKey
from ..exceptions import InvalidKeyError, UnsupportedOperationError
from .base import HDKey, KeyDeriver
from .path import DerivationPath, is_hardened


@dataclass(frozen=True, slots=True, repr=False)
class Slip10Ed25519Key(HDKey):
    """SLIP-10 ed25519 node. SECRET; omitted from repr."""

    key: bytes                      # ed25519 private key, 32 bytes
    chain_code: bytes
    curve: Curve = field(default=ED25519, compare=False)
    depth: int = 0
    child_number: int = 0

    @property
    def private_key(self) -> PrivateKey:
        return PrivateKey(self.key, self.curve)

    @property
    def public_key(self) -> PublicKey:
        return self.private_key.public_key

    def child(self, index: int) -> "Slip10Ed25519Key":
        if not is_hardened(index):
            raise UnsupportedOperationError(
                "SLIP-10 ed25519 supports only hardened derivation: every path element needs an apostrophe")
        i = hmac_sha512(self.chain_code, b"\x00" + self.key + index.to_bytes(4, "big"))
        return Slip10Ed25519Key(i[:32], i[32:], self.curve, self.depth + 1, index)

    def derive(self, path: DerivationPath | str) -> "Slip10Ed25519Key":
        node = self
        for index in (DerivationPath.parse(path) if isinstance(path, str) else path).indices:
            node = node.child(index)
        return node

    def __repr__(self) -> str:
        return f"Slip10Ed25519Key(depth={self.depth}, ***)"


class Slip10Ed25519Deriver(KeyDeriver):
    """The SLIP-10 strategy for ed25519."""

    SEED_KEY = b"ed25519 seed"

    def __init__(self) -> None:
        self.curve = ED25519

    def master_from_seed(self, seed: bytes) -> Slip10Ed25519Key:
        if not 16 <= len(seed) <= 64:
            raise InvalidKeyError(f"seed is {len(seed)} bytes; 16..64 is allowed")
        i = hmac_sha512(self.SEED_KEY, seed)
        return Slip10Ed25519Key(i[:32], i[32:], self.curve)


SLIP10_ED25519 = Slip10Ed25519Deriver()
