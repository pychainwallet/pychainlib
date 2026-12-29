"""Monero output recognition, RingCT amount decode, and key images. Hp uses ge_fromfe, not RFC 8032."""

from nacl import bindings

from ..exceptions import InvalidKeyError
from .curves.monero import (
    L,
    is_valid_point,
    point_add,
    point_sub,
    sc_add,
    sc_reduce32,
    scalarmult,
    secret_to_public,
)
from .hashes import keccak256

#: ed25519 field: 2^255 − 19.
_Q = 2**255 - 19
_A = 486662
#: ge_fromfe constants from crypto-ops-data.c, already as field integers.
_SQRT_M1 = 0x2B8324804FC1DF0B2B4D00993DFBD7A72F431806AD2FE478C4EE1B274A0EA0B0
_FFFB1 = 0x7E71FBEFDAD61B1720A9C53741FB19E3D19404A8B92A738D22A76975321C41EE
_FFFB2 = 0x4D061E0A045A2CF691D451B7C0165FBE51DE03460456F7DFD2DE6483607C9AE0
_FFFB3 = 0x674A110D14C208EFB89546403F0DA2ED4024FF4EA5964229581B7D8717302C66
_FFFB4 = 0x1A43F3031067DBF926C0F4887EF7432EEE46FC08A13F4A49853D1903B6B39186

#: RingCT H = 8 · decode(keccak(G)), not hash_to_ec.
H_POINT = bytes.fromhex("8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94")
#: d = −121665/121666 — the ed25519 curve parameter.
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
#: Identity point of the curve: 0·P.
IDENTITY = b"\x01" + b"\x00" * 31
#: ed25519 base point in compressed form.
BASE_POINT = bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666")
#: Scalar 8 for a fast ×8 when the point lies in the main subgroup.
_EIGHT = (8).to_bytes(32, "little")


def encode_varint(value: int) -> bytes:
    """CryptoNote varint."""
    if value < 0:
        raise InvalidKeyError("Monero varint is never negative")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Read a varint. Returns (value, new offset)."""
    value = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise InvalidKeyError("truncated varint in Monero transaction extra")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
        if shift > 63:
            raise InvalidKeyError("varint in Monero transaction extra is too long")


def hash_to_scalar(data: bytes) -> bytes:
    """Hs: keccak256 reduced modulo l."""
    return sc_reduce32(keccak256(data))


def derivation_to_scalar(derivation: bytes, output_index: int) -> bytes:
    """Hs(derivation ‖ varint(i))."""
    return hash_to_scalar(derivation + encode_varint(output_index))


def view_tag(derivation: bytes, output_index: int) -> bytes:
    """First byte of keccak("view_tag" ‖ derivation ‖ varint(i))."""
    return keccak256(b"view_tag" + derivation + encode_varint(output_index))[:1]


def generate_key_derivation(tx_public: bytes, view_secret: bytes) -> bytes:
    """8 · view · R. Multiply with no clamp, then ×8."""
    if not is_valid_point(tx_public):
        raise InvalidKeyError("Monero transaction public key is not on the curve")
    shared = scalarmult(view_secret, tx_public)
    return mul8_fast(shared)


def mul8_fast(point: bytes) -> bytes:
    """Point × 8. Falls back to full-curve doubling if PyNaCl refuses."""
    if point == IDENTITY:
        return IDENTITY
    try:
        return bindings.crypto_scalarmult_ed25519_noclamp(_EIGHT, point)
    except Exception:
        return mul8(point)


def mul8(point: bytes) -> bytes:
    """Point × 8 on the full curve. ge_fromfe points may have torsion."""
    if point == IDENTITY:
        return IDENTITY
    x, y = _decode_point(point)
    for _ in range(3):
        x, y = _double(x, y)
    return _encode_point(x, y)


def output_public_key(derivation: bytes, output_index: int, spend_public: bytes) -> bytes:
    """Hs·G + spend_pub."""
    scalar = derivation_to_scalar(derivation, output_index)
    if int.from_bytes(scalar, "little") == 0:
        return spend_public
    return point_add(secret_to_public(scalar), spend_public)


def derive_subaddress_public_key(output_key: bytes, derivation: bytes, output_index: int) -> bytes:
    """D' = P − Hs·G, looked up in the subaddress table."""
    scalar = derivation_to_scalar(derivation, output_index)
    if int.from_bytes(scalar, "little") == 0:
        return output_key
    return point_sub(output_key, secret_to_public(scalar))


def output_secret_key(derivation: bytes, output_index: int, spend_secret: bytes) -> bytes:
    """One-time output secret: Hs + spend_secret of this (account, index) pair. SECRET."""
    return sc_add(derivation_to_scalar(derivation, output_index), spend_secret)


def hash_to_ec(public_key: bytes) -> bytes:
    """Hp(P): keccak(P) → ge_fromfe → ×8."""
    if len(public_key) != 32:
        raise InvalidKeyError("hash_to_ec expects 32 bytes of public key")
    point = ge_fromfe(keccak256(public_key))
    return mul8(point)


def key_image(output_public: bytes, output_secret: bytes) -> bytes:
    """I = x · Hp(P)."""
    return scalarmult(output_secret, hash_to_ec(output_public))


def decode_ringct_amount(encrypted: bytes, derivation_scalar: bytes) -> int:
    """Unmask RingCT amount. 8-byte short form or 32-byte old form."""
    if len(encrypted) not in (8, 32):
        raise InvalidKeyError(f"odd RingCT amount length: {len(encrypted)}")
    mask = keccak256(b"amount" + derivation_scalar)
    raw = bytes(a ^ b for a, b in zip(encrypted[:8], mask[:8]))
    return int.from_bytes(raw, "little")


def commitment_mask(derivation_scalar: bytes) -> bytes:
    """Commitment mask: Hs("commitment_mask" ‖ Hs)."""
    return hash_to_scalar(b"commitment_mask" + derivation_scalar)


def verify_amount_commitment(commitment: bytes, amount: int, derivation_scalar: bytes) -> bool:
    """True if C == mask·G + amount·H."""
    if not is_valid_point(commitment):
        return False
    mask = commitment_mask(derivation_scalar)
    left = _scalar_mult_base(mask)
    right = _scalar_mult_point(amount, H_POINT)
    return point_add(left, right) == commitment


def _scalar_mult_base(scalar: bytes) -> bytes:
    value = int.from_bytes(scalar, "little") % L
    if value == 0:
        return IDENTITY
    return bindings.crypto_scalarmult_ed25519_base_noclamp(value.to_bytes(32, "little"))


def _scalar_mult_point(amount: int, point: bytes) -> bytes:
    if amount == 0:
        return IDENTITY
    scalar = (amount % L).to_bytes(32, "little")
    return bindings.crypto_scalarmult_ed25519_noclamp(scalar, point)


def ge_fromfe(data: bytes) -> bytes:
    """ge_fromfe_frombytes_vartime. Elligator map used for Hp."""
    if len(data) != 32:
        raise InvalidKeyError("ge_fromfe expects 32 bytes")
    # High bit is +2^255 ≡ 19; do not drop it.
    u = int.from_bytes(data, "little") % _Q
    v = (2 * u * u) % _Q
    w = (v + 1) % _Q
    x = (w * w - 2 * _A * _A * u * u) % _Q
    if x == 0:
        raise InvalidKeyError("ge_fromfe: division by zero")
    rx = pow((w * pow(x, _Q - 2, _Q)) % _Q, (_Q + 3) // 8, _Q)
    x = (rx * rx * x) % _Q
    y = (w - x) % _Q
    z = (-_A) % _Q
    if y != 0:
        if (w + x) % _Q != 0:
            negative = True
        else:
            rx = (rx * _FFFB1) % _Q
            negative = False
    else:
        rx = (rx * _FFFB2) % _Q
        negative = False
    if not negative:
        rx = (rx * u) % _Q
        z = (z * v) % _Q
        sign = 0
    else:
        x = (x * _SQRT_M1) % _Q
        y = (w - x) % _Q
        if y != 0:
            rx = (rx * _FFFB3) % _Q
        else:
            rx = (rx * _FFFB4) % _Q
        sign = 1
    if (rx & 1) != sign:
        rx = (-rx) % _Q
    rz = (z + w) % _Q
    ry = (z - w) % _Q
    rx = (rx * rz) % _Q
    return _p2_to_bytes(rx, ry, rz)


def _p2_to_bytes(x: int, y: int, z: int) -> bytes:
    """Projective (X:Y:Z) to 32 compressed bytes."""
    inv_z = pow(z, _Q - 2, _Q)
    return _encode_point((x * inv_z) % _Q, (y * inv_z) % _Q)


def _encode_point(x: int, y: int) -> bytes:
    encoded = bytearray((y % _Q).to_bytes(32, "little"))
    encoded[31] |= (x & 1) << 7
    return bytes(encoded)


def _decode_point(point: bytes) -> tuple[int, int]:
    """Compressed point to affine (x, y). Handles torsion."""
    if len(point) != 32:
        raise InvalidKeyError("Monero point must be 32 bytes")
    y = int.from_bytes(point, "little") & ((1 << 255) - 1)
    sign = point[31] >> 7
    y2 = (y * y) % _Q
    u = (y2 - 1) % _Q
    v = (_D * y2 + 1) % _Q
    uv3 = (u * pow(v, 3, _Q)) % _Q
    uv7 = (u * pow(v, 7, _Q)) % _Q
    x = (uv3 * pow(uv7, (_Q - 5) // 8, _Q)) % _Q
    if (x * x * v - u) % _Q != 0:
        x = (x * _SQRT_M1) % _Q
    if (x * x * v - u) % _Q != 0:
        raise InvalidKeyError("Monero point is not on the curve")
    if x == 0 and sign:
        raise InvalidKeyError("Monero point with zero x and a negative sign")
    if (x & 1) != sign:
        x = (-x) % _Q
    return x, y


def _double(x: int, y: int) -> tuple[int, int]:
    """Double a point."""
    return _add(x, y, x, y)


def _add(x1: int, y1: int, x2: int, y2: int) -> tuple[int, int]:
    """Add twisted Edwards points, a = −1."""
    x1y2 = (x1 * y2) % _Q
    y1x2 = (y1 * x2) % _Q
    y1y2 = (y1 * y2) % _Q
    x1x2 = (x1 * x2) % _Q
    t = (_D * x1x2 % _Q * y1y2) % _Q
    x3 = ((x1y2 + y1x2) * pow((1 + t) % _Q, _Q - 2, _Q)) % _Q
    y3 = ((y1y2 + x1x2) * pow((1 - t) % _Q, _Q - 2, _Q)) % _Q
    return x3, y3


def parse_tx_extra(extra: bytes | list[int]) -> tuple[bytes | None, list[bytes]]:
    """Tx public key and extra subaddress keys from extra. JSON extra may be a list or hex."""
    if isinstance(extra, str):
        data = bytes.fromhex(extra)
    elif isinstance(extra, list):
        data = bytes(extra)
    else:
        data = extra
    tx_public = None
    additional: list[bytes] = []
    offset = 0
    while offset < len(data):
        tag = data[offset]
        offset += 1
        if tag == 0x00:
            continue
        if tag == 0x01:
            if offset + 32 > len(data):
                break
            tx_public = data[offset:offset + 32]
            offset += 32
            continue
        if tag == 0x02:
            if offset >= len(data):
                break
            size = data[offset]
            offset += 1 + size
            continue
        if tag == 0x03:
            try:
                _, offset = decode_varint(data, offset)
            except InvalidKeyError:
                break
            offset += 32
            continue
        if tag == 0x04:
            try:
                count, offset = decode_varint(data, offset)
            except InvalidKeyError:
                break
            for _ in range(count):
                if offset + 32 > len(data):
                    return tx_public, additional
                additional.append(data[offset:offset + 32])
                offset += 32
            continue
        break
    return tx_public, additional
