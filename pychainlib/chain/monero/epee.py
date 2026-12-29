"""Monero epee portable storage. /get_blocks.bin is epee, not JSON."""

from __future__ import annotations

from ...exceptions import ChainError

#: Signature at the start of every message: "Bender's nightmare".
_SIGNATURE = bytes.fromhex("0111010101010201")
_VERSION = 1

_TYPE_INT64 = 1
_TYPE_INT32 = 2
_TYPE_INT16 = 3
_TYPE_INT8 = 4
_TYPE_UINT64 = 5
_TYPE_UINT32 = 6
_TYPE_UINT16 = 7
_TYPE_UINT8 = 8
_TYPE_DOUBLE = 9
_TYPE_STRING = 10
_TYPE_BOOL = 11
_TYPE_OBJECT = 12
_FLAG_ARRAY = 0x80

_INT_TYPES = {
    _TYPE_INT64, _TYPE_INT32, _TYPE_INT16, _TYPE_INT8,
    _TYPE_UINT64, _TYPE_UINT32, _TYPE_UINT16, _TYPE_UINT8,
}


def dumps(obj: dict) -> bytes:
    """Dict to epee bytes."""
    out = bytearray(_SIGNATURE)
    out.append(_VERSION)
    _write_section(out, obj)
    return bytes(out)


def loads(data: bytes) -> dict:
    """epee bytes to dict. Strings stay bytes."""
    if len(data) < 9 or data[:8] != _SIGNATURE or data[8] != _VERSION:
        raise ChainError("Monero node response does not look like epee portable storage")
    reader = _Reader(data, 9)
    value = reader.section()
    return value


def _write_varint(out: bytearray, value: int) -> None:
    """epee service varint: the two low bits are the field size, the rest is the number."""
    if value < 0:
        raise ChainError("epee varint is never negative")
    for marker in range(4):
        size = 1 << marker
        if value > (1 << (size * 8 - 2)) - 1:
            continue
        packed = (value << 2) | marker
        out.extend(packed.to_bytes(size, "little"))
        return
    raise ChainError("number is too large for an epee varint")


def _write_key(out: bytearray, key: str) -> None:
    raw = key.encode("ascii")
    if not raw or len(raw) > 255:
        raise ChainError(f"bad epee field name: {key!r}")
    out.append(len(raw))
    out.extend(raw)


def _write_section(out: bytearray, obj: dict) -> None:
    _write_varint(out, len(obj))
    for key, value in obj.items():
        _write_key(out, key)
        _write_value(out, value)


def _write_value(out: bytearray, value) -> None:
    if isinstance(value, bool):
        out.append(_TYPE_BOOL)
        out.append(1 if value else 0)
        return
    if isinstance(value, int):
        if 0 <= value <= 0xFF:
            out.append(_TYPE_UINT8)
            out.append(value)
        elif 0 <= value <= 0xFFFF:
            out.append(_TYPE_UINT16)
            out.extend(value.to_bytes(2, "little"))
        elif 0 <= value <= 0xFFFFFFFF:
            out.append(_TYPE_UINT32)
            out.extend(value.to_bytes(4, "little"))
        elif 0 <= value <= 0xFFFFFFFFFFFFFFFF:
            out.append(_TYPE_UINT64)
            out.extend(value.to_bytes(8, "little"))
        else:
            raise ChainError("number does not fit in an epee field")
        return
    if isinstance(value, (bytes, bytearray)):
        out.append(_TYPE_STRING)
        _write_varint(out, len(value))
        out.extend(value)
        return
    if isinstance(value, str):
        raw = value.encode("utf-8")
        out.append(_TYPE_STRING)
        _write_varint(out, len(raw))
        out.extend(raw)
        return
    if isinstance(value, dict):
        out.append(_TYPE_OBJECT)
        _write_section(out, value)
        return
    if isinstance(value, (list, tuple)):
        _write_array(out, list(value))
        return
    raise ChainError(f"type {type(value).__name__} cannot be put in epee")


def _write_array(out: bytearray, items: list) -> None:
    if not items:
        out.append(_FLAG_ARRAY | _TYPE_UINT8)
        _write_varint(out, 0)
        return
    first = items[0]
    if isinstance(first, bool):
        base = _TYPE_BOOL
    elif isinstance(first, int):
        base = _TYPE_UINT64
    elif isinstance(first, (bytes, bytearray, str)):
        base = _TYPE_STRING
    elif isinstance(first, dict):
        base = _TYPE_OBJECT
    else:
        raise ChainError("epee array of this type cannot be built")
    out.append(_FLAG_ARRAY | base)
    _write_varint(out, len(items))
    for item in items:
        _write_array_item(out, item, base)


def _write_array_item(out: bytearray, value, base: int) -> None:
    if base == _TYPE_BOOL:
        out.append(1 if value else 0)
        return
    if base == _TYPE_UINT64:
        out.extend(int(value).to_bytes(8, "little"))
        return
    if base == _TYPE_STRING:
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        _write_varint(out, len(raw))
        out.extend(raw)
        return
    if base == _TYPE_OBJECT:
        _write_section(out, value)
        return
    raise ChainError("epee array element did not match the array type")


class _Reader:
    def __init__(self, data: bytes, offset: int = 0) -> None:
        self.data = data
        self.offset = offset

    def need(self, size: int) -> bytes:
        end = self.offset + size
        if end > len(self.data):
            raise ChainError("truncated epee response from a Monero node")
        chunk = self.data[self.offset:end]
        self.offset = end
        return chunk

    def u8(self) -> int:
        return self.need(1)[0]

    def varint(self) -> int:
        first = self.u8()
        size = 1 << (first & 0x03)
        raw = bytes([first]) + (self.need(size - 1) if size > 1 else b"")
        return int.from_bytes(raw, "little") >> 2

    def integer(self, type_tag: int) -> int:
        signed = type_tag <= _TYPE_INT8
        width_tag = type_tag - 4 if type_tag > _TYPE_INT8 else type_tag
        size = 1 << (_TYPE_INT8 - width_tag)
        value = int.from_bytes(self.need(size), "little")
        if signed:
            sign = 1 << (size * 8 - 1)
            if value & sign:
                value -= 1 << (size * 8)
        return value

    def section(self) -> dict:
        count = self.varint()
        obj = {}
        for _ in range(count):
            key_len = self.u8()
            key = self.need(key_len).decode("ascii")
            obj[key] = self.value()
        return obj

    def value(self):
        tag = self.u8()
        is_array = bool(tag & _FLAG_ARRAY)
        base = tag & ~_FLAG_ARRAY
        if is_array:
            length = self.varint()
            return [self.of_type(base) for _ in range(length)]
        return self.of_type(base)

    def of_type(self, type_tag: int):
        if type_tag in _INT_TYPES:
            return self.integer(type_tag)
        if type_tag == _TYPE_STRING:
            return self.need(self.varint())
        if type_tag == _TYPE_BOOL:
            return self.u8() != 0
        if type_tag == _TYPE_OBJECT:
            return self.section()
        if type_tag == _TYPE_DOUBLE:
            raise ChainError("fractional epee fields are not needed by the Monero scanner")
        raise ChainError(f"unknown epee type: {type_tag}")
