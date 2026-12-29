"""Solana address: Base58 of the 32-byte ed25519 public key. No checksum."""

from ..crypto.keys import PublicKey
from ..encoding.base58 import b58decode, b58encode
from ..exceptions import EncodingError, UnsupportedOperationError
from .base import AddressEncoder


class SolanaAddressEncoder(AddressEncoder):
    """Base58 of a 32-byte ed25519 public key."""

    name = "solana"

    def encode(self, public_key: PublicKey) -> str:
        if public_key.curve.name != "ed25519" or len(public_key.data) != 32:
            raise UnsupportedOperationError("a Solana address is built only from an ed25519 key (32 bytes)")
        return b58encode(public_key.data)

    def is_valid(self, address: str) -> bool:
        """Base58 and exactly 32 bytes. PDAs are off-curve and still valid."""
        try:
            return len(b58decode(address)) == 32
        except EncodingError:
            return False
