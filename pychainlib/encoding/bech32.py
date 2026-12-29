"""Bech32 (BIP-173) and Bech32m (BIP-350). v0 uses bech32; v1+ uses bech32m."""

from enum import IntEnum

from ..exceptions import EncodingError

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


class Encoding(IntEnum):
    """Checksum variant. Value is the polymod constant."""

    BECH32 = 1
    BECH32M = 0x2BC830A3


def _polymod(values: list[int]) -> int:
    """BCH polymod over 5-bit symbols."""
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            if (top >> i) & 1:
                checksum ^= _GENERATOR[i]
    return checksum


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def convert_bits(data, from_bits: int, to_bits: int, pad: bool = True) -> list[int]:
    """Repack bit groups, e.g. 8 to 5 or 5 to 8."""
    acc = bits = 0
    out = []
    max_value = (1 << to_bits) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            raise EncodingError("value does not fit in from_bits")
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            out.append((acc >> bits) & max_value)
    if pad:
        if bits:
            out.append((acc << (to_bits - bits)) & max_value)
    elif bits >= from_bits or (acc << (to_bits - bits)) & max_value:
        raise EncodingError("nonzero leftover bits at the end of the data")
    return out


def bech32_encode(hrp: str, data: list[int], encoding: Encoding) -> str:
    """hrp plus 5-bit data to a checksummed string."""
    polymod = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ encoding
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


def bech32_decode(text: str) -> tuple[str, list[int], Encoding]:
    """Returns (hrp, 5-bit data without checksum, encoding)."""
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        raise EncodingError("invalid characters")
    if text.lower() != text and text.upper() != text:
        raise EncodingError("lowercase and uppercase letters are mixed")
    text = text.lower()
    pos = text.rfind("1")
    if pos < 1 or pos + 7 > len(text) or len(text) > 90:
        raise EncodingError("bad separator position or length")
    hrp = text[:pos]
    try:
        data = [CHARSET.index(c) for c in text[pos + 1:]]
    except ValueError as err:
        raise EncodingError("character is not in the bech32 alphabet") from err
    const = _polymod(_hrp_expand(hrp) + data)
    if const not in (Encoding.BECH32, Encoding.BECH32M):
        raise EncodingError("checksum is wrong — a typo in the address?")
    return hrp, data[:-6], Encoding(const)


def encode_segwit_address(hrp: str, witness_version: int, program: bytes) -> str:
    """Witness version and program to address. v0 is bech32; v1+ is bech32m."""
    encoding = Encoding.BECH32 if witness_version == 0 else Encoding.BECH32M
    address = bech32_encode(hrp, [witness_version] + convert_bits(program, 8, 5), encoding)
    decode_segwit_address(hrp, address)
    return address


def decode_segwit_address(hrp: str, address: str) -> tuple[int, bytes]:
    """Address to (witness version, program). BIP-173/BIP-350 rules are checked."""
    got_hrp, data, encoding = bech32_decode(address)
    if got_hrp != hrp:
        raise EncodingError(f"prefix {got_hrp!r}, expected {hrp!r}")
    if not data:
        raise EncodingError("empty data")
    version, program = data[0], bytes(convert_bits(data[1:], 5, 8, pad=False))
    if version > 16:
        raise EncodingError("witness version is greater than 16")
    if not 2 <= len(program) <= 40:
        raise EncodingError("program length is outside 2..40 bytes")
    if version == 0 and len(program) not in (20, 32):
        raise EncodingError("a version 0 program must be 20 or 32 bytes")
    expected = Encoding.BECH32 if version == 0 else Encoding.BECH32M
    if encoding != expected:
        raise EncodingError(f"version {version} requires {expected.name}")
    return version, program
