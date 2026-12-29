"""Ethereum RLP encoding."""


def int_to_bytes(value: int) -> bytes:
    """Integer to shortest big-endian bytes. 0 becomes b''."""
    if value < 0:
        raise ValueError("RLP does not encode negative numbers")
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def _length_prefix(length: int, offset: int) -> bytes:
    if length <= 55:
        return bytes([offset + length])
    length_bytes = int_to_bytes(length)
    return bytes([offset + 55 + len(length_bytes)]) + length_bytes


def rlp_encode(item: bytes | int | list | tuple) -> bytes:
    """Encode bytes, int, or nested lists."""
    if isinstance(item, int):
        item = int_to_bytes(item)
    if isinstance(item, bytes):
        if len(item) == 1 and item[0] < 0x80:
            return item
        return _length_prefix(len(item), 0x80) + item
    if isinstance(item, (list, tuple)):
        payload = b"".join(rlp_encode(x) for x in item)
        return _length_prefix(len(payload), 0xC0) + payload
    raise TypeError(f"RLP cannot encode {type(item).__name__}")
