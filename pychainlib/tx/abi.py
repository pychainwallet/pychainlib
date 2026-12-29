"""Minimal ABI encoding for ERC-20: selector, address, uint256, string."""

from ..crypto.hashes import keccak256
from ..exceptions import EncodingError


def selector(signature: str) -> bytes:
    """First 4 bytes of keccak256(signature). No spaces or argument names."""
    return keccak256(signature.encode("ascii"))[:4]


def encode_address(address: str) -> bytes:
    """20-byte address left-padded to 32 bytes."""
    raw = bytes.fromhex(address.removeprefix("0x"))
    if len(raw) != 20:
        raise EncodingError(f"an EVM address is 20 bytes, not {len(raw)}")
    return raw.rjust(32, b"\x00")


def encode_uint256(value: int) -> bytes:
    if not 0 <= value < 2**256:
        raise EncodingError("uint256 is out of range")
    return value.to_bytes(32, "big")


def encode_call(signature: str, *encoded_args: bytes) -> bytes:
    return selector(signature) + b"".join(encoded_args)


def decode_uint256(data: bytes) -> int:
    """First 32 bytes as an integer."""
    if len(data) < 32:
        raise EncodingError("response is shorter than 32 bytes — does this address have no such contract?")
    return int.from_bytes(data[:32], "big")


def decode_address(word: bytes) -> str:
    """Last 20 bytes of a 32-byte word as 0x address."""
    return "0x" + word[-20:].hex()


def decode_string(data: bytes) -> str:
    """Decode ABI string. A 32-byte bytes32 response is stripped of trailing zeros."""
    if len(data) == 32:
        return data.rstrip(b"\x00").decode("utf-8", errors="replace")
    offset = int.from_bytes(data[0:32], "big")
    length = int.from_bytes(data[offset:offset + 32], "big")
    return data[offset + 32:offset + 32 + length].decode("utf-8", errors="replace")


# ------------------------------------------------------------------ ERC-20 / BEP-20

#: topic0 of the Transfer(address indexed from, address indexed to, uint256 value) event
TRANSFER_TOPIC = keccak256(b"Transfer(address,address,uint256)")


def erc20_transfer(to: str, amount: int) -> bytes:
    """Calldata for transfer(address,uint256)."""
    return encode_call("transfer(address,uint256)", encode_address(to), encode_uint256(amount))


def erc20_balance_of(owner: str) -> bytes:
    return encode_call("balanceOf(address)", encode_address(owner))


ERC20_DECIMALS = encode_call("decimals()")
ERC20_SYMBOL = encode_call("symbol()")
