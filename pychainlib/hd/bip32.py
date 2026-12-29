"""BIP-32 on secp256k1. Non-hardened children can be derived from an xpub."""

from dataclasses import dataclass, field

from ..crypto.curves.base import TweakableCurve
from ..crypto.curves.secp256k1 import SECP256K1
from ..crypto.hashes import hash160, hmac_sha512
from ..crypto.keys import PrivateKey, PublicKey
from ..encoding.base58 import b58check_decode, b58check_encode
from ..exceptions import InvalidKeyError, UnsupportedOperationError
from .base import HDKey, KeyDeriver
from .path import DerivationPath, is_hardened

#: Standard BIP-32 versions for mainnet.
XPRV_VERSION = 0x0488ADE4
XPUB_VERSION = 0x0488B21E


def _as_path(path: DerivationPath | str) -> DerivationPath:
    return DerivationPath.parse(path) if isinstance(path, str) else path


def _serialize(version: int, depth: int, parent_fp: bytes, child_number: int,
               chain_code: bytes, key_data: bytes) -> str:
    payload = (version.to_bytes(4, "big") + bytes([depth]) + parent_fp
               + child_number.to_bytes(4, "big") + chain_code + key_data)
    return b58check_encode(payload)


def _deserialize(text: str) -> tuple[int, int, bytes, int, bytes, bytes]:
    payload = b58check_decode(text)
    if len(payload) != 78:
        raise InvalidKeyError(f"an extended key must be 78 bytes, not {len(payload)}")
    return (int.from_bytes(payload[0:4], "big"), payload[4], payload[5:9],
            int.from_bytes(payload[9:13], "big"), payload[13:45], payload[45:78])


@dataclass(frozen=True, slots=True, repr=False)
class ExtendedPublicKey:
    """Public HD node. Derives only non-hardened children."""

    key: bytes                      # compressed public key, 33 bytes
    chain_code: bytes
    curve: TweakableCurve = field(default=SECP256K1, compare=False)
    depth: int = 0
    parent_fingerprint: bytes = b"\x00" * 4
    child_number: int = 0

    @property
    def public_key(self) -> PublicKey:
        return PublicKey(self.key, self.curve)

    @property
    def fingerprint(self) -> bytes:
        """First 4 bytes of HASH160(public key)."""
        return hash160(self.key)[:4]

    def child(self, index: int) -> "ExtendedPublicKey":
        if is_hardened(index):
            raise UnsupportedOperationError("a hardened child cannot be derived from an xpub — a private key is required")
        i = hmac_sha512(self.chain_code, self.key + index.to_bytes(4, "big"))
        il, ir = i[:32], i[32:]
        if int.from_bytes(il, "big") >= self.curve.order:
            raise InvalidKeyError("IL ≥ n: BIP-32 says to take the next index (probability ~2⁻¹²⁷)")
        return ExtendedPublicKey(self.curve.public_add_tweak(self.key, il), ir, self.curve,
                                 self.depth + 1, self.fingerprint, index)

    def derive(self, path: DerivationPath | str) -> "ExtendedPublicKey":
        node = self
        for index in _as_path(path).indices:
            node = node.child(index)
        return node

    def serialize(self, version: int = XPUB_VERSION) -> str:
        return _serialize(version, self.depth, self.parent_fingerprint, self.child_number,
                          self.chain_code, self.key)

    @property
    def xpub(self) -> str:
        return self.serialize()

    @classmethod
    def from_string(cls, text: str, curve: TweakableCurve = SECP256K1) -> "ExtendedPublicKey":
        """Parse xpub/ypub/zpub. Version bytes are not checked."""
        _, depth, parent_fp, child_number, chain_code, key = _deserialize(text)
        if key[0] not in (2, 3):
            raise InvalidKeyError("this is not a public extended key")
        curve.decompress(key)
        return cls(key, chain_code, curve, depth, parent_fp, child_number)

    def __repr__(self) -> str:
        return f"ExtendedPublicKey(depth={self.depth}, {self.xpub[:16]}…)"


@dataclass(frozen=True, slots=True, repr=False)
class ExtendedPrivateKey(HDKey):
    """Private HD node. SECRET; omitted from repr."""

    key: bytes                      # private key, 32 bytes
    chain_code: bytes
    curve: TweakableCurve = field(default=SECP256K1, compare=False)
    depth: int = 0
    parent_fingerprint: bytes = b"\x00" * 4
    child_number: int = 0

    def __post_init__(self) -> None:
        if not self.curve.is_valid_private_key(self.key):
            raise InvalidKeyError("the node's private key is outside the range 1..n-1")

    @property
    def private_key(self) -> PrivateKey:
        return PrivateKey(self.key, self.curve)

    @property
    def public_key(self) -> PublicKey:
        return self.private_key.public_key

    @property
    def fingerprint(self) -> bytes:
        return hash160(self.public_key.compressed)[:4]

    def child(self, index: int) -> "ExtendedPrivateKey":
        if is_hardened(index):
            data = b"\x00" + self.key
        else:
            data = self.public_key.compressed
        i = hmac_sha512(self.chain_code, data + index.to_bytes(4, "big"))
        il, ir = int.from_bytes(i[:32], "big"), i[32:]
        child_key = (il + int.from_bytes(self.key, "big")) % self.curve.order
        if il >= self.curve.order or child_key == 0:
            raise InvalidKeyError("invalid child: BIP-32 says to take the next index")
        return ExtendedPrivateKey(child_key.to_bytes(32, "big"), ir, self.curve,
                                  self.depth + 1, self.fingerprint, index)

    def derive(self, path: DerivationPath | str) -> "ExtendedPrivateKey":
        node = self
        for index in _as_path(path).indices:
            node = node.child(index)
        return node

    def neuter(self) -> ExtendedPublicKey:
        """xprv to xpub of the same node."""
        return ExtendedPublicKey(self.public_key.compressed, self.chain_code, self.curve,
                                 self.depth, self.parent_fingerprint, self.child_number)

    def serialize(self, version: int = XPRV_VERSION) -> str:
        return _serialize(version, self.depth, self.parent_fingerprint, self.child_number,
                          self.chain_code, b"\x00" + self.key)

    @property
    def xprv(self) -> str:
        return self.serialize()

    @property
    def xpub(self) -> str:
        return self.neuter().xpub

    @classmethod
    def from_string(cls, text: str, curve: TweakableCurve = SECP256K1) -> "ExtendedPrivateKey":
        _, depth, parent_fp, child_number, chain_code, key = _deserialize(text)
        if key[0] != 0:
            raise InvalidKeyError("this is not a private extended key")
        return cls(key[1:], chain_code, curve, depth, parent_fp, child_number)

    def __repr__(self) -> str:
        return f"ExtendedPrivateKey(depth={self.depth}, ***)"


class Bip32Deriver(KeyDeriver):
    """BIP-32 deriver for secp256k1 networks."""

    SEED_KEY = b"Bitcoin seed"

    def __init__(self, curve: TweakableCurve = SECP256K1) -> None:
        self.curve = curve

    def master_from_seed(self, seed: bytes) -> ExtendedPrivateKey:
        if not 16 <= len(seed) <= 64:
            raise InvalidKeyError(f"seed is {len(seed)} bytes; BIP-32 allows 16..64")
        i = hmac_sha512(self.SEED_KEY, seed)
        return ExtendedPrivateKey(i[:32], i[32:], self.curve)


BIP32 = Bip32Deriver()
