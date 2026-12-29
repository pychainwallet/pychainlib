"""Monero Base58: 8-byte blocks, 11 characters each. Not the same as Bitcoin Base58."""

from ..exceptions import EncodingError

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {char: i for i, char in enumerate(ALPHABET)}

_FULL_BLOCK = 8
_FULL_ENCODED = 11
#: How many characters a tail of 0..8 bytes produces.
_ENCODED_SIZES = (0, 2, 3, 5, 6, 7, 9, 10, 11)


def _encode_block(block: bytes, size: int) -> str:
    """Block as big-endian to exactly size Base58 characters, left-padded with '1'."""
    number = int.from_bytes(block, "big")
    chars = []
    for _ in range(size):
        number, rem = divmod(number, 58)
        chars.append(ALPHABET[rem])
    if number:
        raise EncodingError("Monero Base58 block did not fit in the allotted length")
    return "".join(reversed(chars))


def _decode_block(text: str, size: int) -> bytes:
    """size characters to a block of size bytes."""
    number = 0
    for char in text:
        if char not in _INDEX:
            raise EncodingError(f"character {char!r} is not in the Base58 alphabet")
        number = number * 58 + _INDEX[char]
    if number >= 1 << (8 * size):
        raise EncodingError("Monero Base58 block is larger than the allowed number")
    return number.to_bytes(size, "big")


def monero_b58encode(data: bytes) -> str:
    """Bytes to Monero Base58."""
    out = []
    offset = 0
    while offset + _FULL_BLOCK <= len(data):
        out.append(_encode_block(data[offset:offset + _FULL_BLOCK], _FULL_ENCODED))
        offset += _FULL_BLOCK
    tail = data[offset:]
    if tail:
        out.append(_encode_block(tail, _ENCODED_SIZES[len(tail)]))
    return "".join(out)


def monero_b58decode(text: str) -> bytes:
    """Monero Base58 to bytes. Length must match the block split."""
    if not text:
        raise EncodingError("empty Monero Base58 string")
    full, rest = divmod(len(text), _FULL_ENCODED)
    if rest not in _ENCODED_SIZES:
        raise EncodingError(f"length {len(text)} never occurs in Monero Base58")
    out = bytearray()
    for i in range(full):
        chunk = text[i * _FULL_ENCODED:(i + 1) * _FULL_ENCODED]
        out.extend(_decode_block(chunk, _FULL_BLOCK))
    if rest:
        tail_size = _ENCODED_SIZES.index(rest)
        out.extend(_decode_block(text[full * _FULL_ENCODED:], tail_size))
    return bytes(out)
