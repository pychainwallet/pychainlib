"""TRON address: 0x41 plus the 20-byte EVM id, Base58Check."""

from ..crypto.keys import PublicKey
from ..encoding.base58 import b58check_decode, b58check_encode
from ..exceptions import EncodingError
from .base import AddressEncoder
from .ethereum import evm_account_id


class TronAddressEncoder(AddressEncoder):
    """0x41 ‖ 20 bytes to Base58Check. Prefix 0x41 yields a leading T."""

    name = "tron"

    def __init__(self, prefix: int = 0x41) -> None:
        self.prefix = prefix

    def encode(self, public_key: PublicKey) -> str:
        return b58check_encode(bytes([self.prefix]) + evm_account_id(public_key))

    def is_valid(self, address: str) -> bool:
        try:
            payload = b58check_decode(address)
        except EncodingError:
            return False
        return len(payload) == 21 and payload[0] == self.prefix
