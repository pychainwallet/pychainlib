"""EVM address: last 20 bytes of keccak256(X ‖ Y), EIP-55 checksum."""

import re

from ..crypto.hashes import keccak256
from ..crypto.keys import PublicKey
from .base import AddressEncoder

_HEX_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")


def evm_account_id(public_key: PublicKey) -> bytes:
    """Last 20 bytes of keccak256(X ‖ Y). Shared by Ethereum and TRON."""
    return keccak256(public_key.uncompressed[1:])[-20:]


def to_checksum_address(address: str) -> str:
    """EIP-55 checksummed address."""
    lower = address.lower().removeprefix("0x")
    digest = keccak256(lower.encode("ascii")).hex()
    return "0x" + "".join(c.upper() if int(digest[i], 16) >= 8 else c for i, c in enumerate(lower))


class EthereumAddressEncoder(AddressEncoder):
    """0x + 40 hex characters in mixed case (EIP-55)."""

    name = "evm"

    def encode(self, public_key: PublicKey) -> str:
        return to_checksum_address(evm_account_id(public_key).hex())

    def is_valid(self, address: str) -> bool:
        """All-lower or all-upper is accepted. Mixed case must match EIP-55."""
        if not _HEX_ADDRESS.match(address):
            return False
        body = address[2:]
        if body == body.lower() or body == body.upper():
            return True
        return to_checksum_address(address) == address
