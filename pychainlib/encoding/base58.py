"""Base58 and Base58Check. Monero uses a separate block encoding."""

from ..crypto.hashes import double_sha256
from ..exceptions import EncodingError

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {char: i for i, char in enumerate(ALPHABET)}


def b58encode(data: bytes) -> str:
    """Bytes to Base58. Leading zero bytes become '1'."""
    number = int.from_bytes(data, "big")
    out = []
    while number:
        number, rem = divmod(number, 58)
        out.append(ALPHABET[rem])
    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading_zeros + "".join(reversed(out))


def b58decode(text: str) -> bytes:
    """Base58 to bytes."""
    number = 0
    for char in text:
        if char not in _INDEX:
            raise EncodingError(f"character {char!r} is not in the Base58 alphabet")
        number = number * 58 + _INDEX[char]
    body = number.to_bytes((number.bit_length() + 7) // 8, "big")
    leading_ones = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading_ones + body


def b58check_encode(payload: bytes) -> str:
    """Payload plus 4 checksum bytes to Base58."""
    return b58encode(payload + double_sha256(payload)[:4])


def b58check_decode(text: str) -> bytes:
    """Base58 to payload. Checksum is verified."""
    raw = b58decode(text)
    if len(raw) < 5:
        raise EncodingError("Base58Check string is too short")
    payload, checksum = raw[:-4], raw[-4:]
    if double_sha256(payload)[:4] != checksum:
        raise EncodingError("Base58Check checksum is wrong")
    return payload
