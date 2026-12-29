"""Hash helpers. keccak256 is not hashlib.sha3_256."""

import hashlib
import hmac

from Crypto.Hash import RIPEMD160 as _RIPEMD160   # OpenSSL 3 may disable ripemd160
from Crypto.Hash import keccak as _keccak


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def double_sha256(data: bytes) -> bytes:
    """SHA-256 of SHA-256."""
    return sha256(sha256(data))


def ripemd160(data: bytes) -> bytes:
    """RIPEMD-160. Falls back to pycryptodome if OpenSSL 3 has disabled it."""
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:
        return _RIPEMD160.new(data).digest()


def hash160(data: bytes) -> bytes:
    """RIPEMD-160(SHA-256(x)), 20 bytes."""
    return ripemd160(sha256(data))


def keccak256(data: bytes) -> bytes:
    """Keccak-256. Padding differs from SHA3-256."""
    return _keccak.new(digest_bits=256, data=data).digest()


def hmac_sha512(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA512."""
    return hmac.new(key, data, hashlib.sha512).digest()


def tagged_hash(tag: str, data: bytes) -> bytes:
    """BIP-340 tagged hash: SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ data)."""
    tag_digest = sha256(tag.encode())
    return sha256(tag_digest + tag_digest + data)
