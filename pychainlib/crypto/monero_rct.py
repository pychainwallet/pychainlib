"""Monero RingCT: CLSAG and Bulletproofs+."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from nacl import bindings

from ..exceptions import InvalidKeyError, InvalidSignatureError
from .curves.monero import (
    L,
    is_valid_point,
    point_add,
    point_sub,
    sc_add,
    sc_mul,
    sc_sub,
    scalarmult,
    secret_to_public,
)
from .hashes import keccak256
from .monero_scan import (
    H_POINT,
    encode_varint,
    hash_to_ec,
    hash_to_scalar,
)

IDENTITY = b"\x01" + b"\x00" * 31
BASE_POINT = bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666")
INV_EIGHT = bytes.fromhex("792fdce229e50661d0da1c7db39dd30700000000000000000000000000000006")
ZERO = b"\x00" * 32
ONE = b"\x01" + b"\x00" * 31
TWO = b"\x02" + b"\x00" * 31
MINUS_ONE = bytes.fromhex("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
MINUS_INV_EIGHT = bytes.fromhex("74a4197af07d0bf705c2da252b5c0b0d0000000000000000000000000000000a")

_CLSAG_AGG_0 = b"CLSAG_agg_0".ljust(32, b"\x00")
_CLSAG_AGG_1 = b"CLSAG_agg_1".ljust(32, b"\x00")
_CLSAG_ROUND = b"CLSAG_round".ljust(32, b"\x00")

_BP_MAX_M = 16
_BP_N = 64
_GI: list[bytes] | None = None
_HI: list[bytes] | None = None
_BP_TRANSCRIPT: bytes | None = None


def random_scalar() -> bytes:
    """Random nonzero scalar."""
    while True:
        raw = secrets.token_bytes(64)
        value = int.from_bytes(raw, "little") % L
        if value:
            return value.to_bytes(32, "little")


def scalar_from_int(value: int) -> bytes:
    return (value % L).to_bytes(32, "little")


def is_zero_scalar(value: bytes) -> bool:
    return int.from_bytes(value, "little") % L == 0


def sc_muladd(left: bytes, right: bytes, addend: bytes) -> bytes:
    """left·right + addend modulo l."""
    return sc_add(sc_mul(left, right), addend)


def sc_mulsub(left: bytes, right: bytes, minuend: bytes) -> bytes:
    """minuend − left·right modulo l."""
    return sc_sub(minuend, sc_mul(left, right))


def sc_invert(value: bytes) -> bytes:
    if is_zero_scalar(value):
        raise InvalidKeyError("cannot invert a zero Monero scalar")
    return bindings.crypto_core_ed25519_scalar_invert(value)


def hash_keys(keys: list[bytes]) -> bytes:
    """keccak of concatenated 32-byte keys."""
    return keccak256(b"".join(keys))


def hash_keys_to_scalar(keys: list[bytes]) -> bytes:
    """keccak of concatenated keys, reduced modulo l."""
    return hash_to_scalar(b"".join(keys))


def hash_bytes_to_scalar(data: bytes) -> bytes:
    """keccak of data, reduced modulo l."""
    return hash_to_scalar(data)


def point_mul_base(scalar: bytes) -> bytes:
    if is_zero_scalar(scalar):
        return IDENTITY
    return secret_to_public(scalar)


def point_mul(scalar: bytes, point: bytes) -> bytes:
    if is_zero_scalar(scalar) or point == IDENTITY:
        return IDENTITY
    if not is_valid_point(point):
        raise InvalidKeyError("Monero point is not on the curve")
    return scalarmult(scalar, point)


def point_mul8(point: bytes) -> bytes:
    return point_mul(b"\x08" + b"\x00" * 31, point)


def add_points(left: bytes, right: bytes) -> bytes:
    if left == IDENTITY:
        return right
    if right == IDENTITY:
        return left
    return point_add(left, right)


def sub_points(left: bytes, right: bytes) -> bytes:
    if right == IDENTITY:
        return left
    if left == IDENTITY:
        return point_mul(MINUS_ONE, right)
    return point_sub(left, right)


def add_keys2(a: bytes, b: bytes, point: bytes) -> bytes:
    """a·G + b·Point."""
    return add_points(point_mul_base(a), point_mul(b, point))


def commit(mask: bytes, amount: int) -> bytes:
    """Pedersen: mask·G + amount·H."""
    return add_keys2(mask, scalar_from_int(amount), H_POINT)


def encode_amount(amount: int, shared: bytes) -> bytes:
    """XOR amount with keccak("amount" ‖ Hs)[:8]."""
    mask = keccak256(b"amount" + shared)
    raw = amount.to_bytes(8, "little")
    return bytes(a ^ b for a, b in zip(raw, mask[:8]))


# --------------------------------------------------------------------------- CLSAG


@dataclass(frozen=True, slots=True)
class Clsag:
    s: tuple[bytes, ...]
    c1: bytes
    key_image: bytes
    d: bytes


def prove_clsag(message: bytes, ring: list[tuple[bytes, bytes]], secret: bytes,
                mask: bytes, pseudo_mask: bytes, pseudo_out: bytes, index: int) -> Clsag:
    """CLSAG of one input. ring is (P, C) pairs."""
    n = len(ring)
    if not 0 <= index < n:
        raise InvalidSignatureError("CLSAG index is outside the ring")
    pubs = [item[0] for item in ring]
    commits = [item[1] for item in ring]
    zero_commits = [sub_points(item, pseudo_out) for item in commits]
    z = sc_sub(mask, pseudo_mask)

    hashed = hash_to_ec(pubs[index])
    a = random_scalar()
    a_g = point_mul_base(a)
    a_h = point_mul(a, hashed)
    key_image = point_mul(secret, hashed)
    d_full = point_mul(z, hashed)
    d = point_mul(INV_EIGHT, d_full)

    mu_p = hash_keys_to_scalar([_CLSAG_AGG_0, *pubs, *commits, key_image, d, pseudo_out])
    mu_c = hash_keys_to_scalar([_CLSAG_AGG_1, *pubs, *commits, key_image, d, pseudo_out])

    responses = [ZERO] * n
    challenge = hash_keys_to_scalar([
        _CLSAG_ROUND, *pubs, *commits, pseudo_out, message, a_g, a_h,
    ])
    c1 = ZERO
    cursor = (index + 1) % n
    if cursor == 0:
        c1 = challenge
    while cursor != index:
        responses[cursor] = random_scalar()
        c_p = sc_mul(mu_p, challenge)
        c_c = sc_mul(mu_c, challenge)
        left = add_points(
            add_points(point_mul_base(responses[cursor]), point_mul(c_p, pubs[cursor])),
            point_mul(c_c, zero_commits[cursor]),
        )
        right = add_points(
            add_points(point_mul(responses[cursor], hash_to_ec(pubs[cursor])),
                       point_mul(c_p, key_image)),
            point_mul(c_c, d_full),
        )
        challenge = hash_keys_to_scalar([
            _CLSAG_ROUND, *pubs, *commits, pseudo_out, message, left, right,
        ])
        cursor = (cursor + 1) % n
        if cursor == 0:
            c1 = challenge

    mix = sc_muladd(mu_c, z, sc_mul(mu_p, secret))
    responses[index] = sc_mulsub(challenge, mix, a)
    return Clsag(tuple(responses), c1, key_image, d)


def verify_clsag(message: bytes, ring: list[tuple[bytes, bytes]], sig: Clsag,
                 pseudo_out: bytes) -> bool:
    """Verify CLSAG."""
    n = len(ring)
    if len(sig.s) != n or sig.key_image == IDENTITY:
        return False
    pubs = [item[0] for item in ring]
    commits = [item[1] for item in ring]
    d_full = point_mul8(sig.d)
    if d_full == IDENTITY:
        return False
    mu_p = hash_keys_to_scalar([_CLSAG_AGG_0, *pubs, *commits, sig.key_image, sig.d, pseudo_out])
    mu_c = hash_keys_to_scalar([_CLSAG_AGG_1, *pubs, *commits, sig.key_image, sig.d, pseudo_out])
    challenge = sig.c1
    for i in range(n):
        c_p = sc_mul(mu_p, challenge)
        c_c = sc_mul(mu_c, challenge)
        zero_commit = sub_points(commits[i], pseudo_out)
        left = add_points(
            add_points(point_mul_base(sig.s[i]), point_mul(c_p, pubs[i])),
            point_mul(c_c, zero_commit),
        )
        right = add_points(
            add_points(point_mul(sig.s[i], hash_to_ec(pubs[i])), point_mul(c_p, sig.key_image)),
            point_mul(c_c, d_full),
        )
        challenge = hash_keys_to_scalar([
            _CLSAG_ROUND, *pubs, *commits, pseudo_out, message, left, right,
        ])
        if is_zero_scalar(challenge):
            return False
    return challenge == sig.c1


# --------------------------------------------------------------------------- Bulletproofs+


@dataclass(frozen=True, slots=True)
class BulletproofPlus:
    v: tuple[bytes, ...]
    a: bytes
    a1: bytes
    b: bytes
    r1: bytes
    s1: bytes
    d1: bytes
    l: tuple[bytes, ...]
    r: tuple[bytes, ...]


def prove_range(amounts: list[int], masks: list[bytes]) -> BulletproofPlus:
    """Aggregated Bulletproofs+ for all outputs."""
    if not amounts or len(amounts) != len(masks):
        raise InvalidKeyError("Bulletproofs+ expects amounts and masks of the same length")
    if len(amounts) > _BP_MAX_M:
        raise InvalidKeyError("a Monero transaction has at most 16 outputs")
    _ensure_bp_generators()
    assert _GI is not None and _HI is not None and _BP_TRANSCRIPT is not None

    log_m = 0
    while (1 << log_m) < len(amounts):
        log_m += 1
    m = 1 << log_m
    mn = m * _BP_N
    log_mn = log_m + 6

    commitments = []
    for amount, mask in zip(amounts, masks):
        commitments.append(add_keys2(
            sc_mul(mask, INV_EIGHT),
            sc_mul(scalar_from_int(amount), INV_EIGHT),
            H_POINT,
        ))

    a_l = [ZERO] * mn
    a_r = [ZERO] * mn
    a_l8 = [ZERO] * mn
    a_r8 = [ZERO] * mn
    for j in range(m):
        for i in range(_BP_N - 1, -1, -1):
            slot = j * _BP_N + i
            bit = j < len(amounts) and ((amounts[j] >> i) & 1)
            if bit:
                a_l[slot] = ONE
                a_l8[slot] = INV_EIGHT
            else:
                a_r[slot] = MINUS_ONE
                a_r8[slot] = MINUS_INV_EIGHT

    for _attempt in range(8):
        transcript = _BP_TRANSCRIPT
        transcript = _transcript(transcript, hash_keys_to_scalar(commitments))
        alpha = random_scalar()
        pre_a = _vector_exponent(a_l8, a_r8)
        a_point = add_points(pre_a, point_mul_base(sc_mul(alpha, INV_EIGHT)))
        y = _transcript(transcript, a_point)
        if is_zero_scalar(y):
            continue
        z = hash_bytes_to_scalar(y)
        transcript = z
        if is_zero_scalar(z):
            continue
        z_squared = sc_mul(z, z)

        d = [ZERO] * mn
        d[0] = z_squared
        for i in range(1, _BP_N):
            d[i] = sc_mul(d[i - 1], TWO)
        for j in range(1, m):
            for i in range(_BP_N):
                d[j * _BP_N + i] = sc_mul(d[(j - 1) * _BP_N + i], z_squared)

        y_powers = _scalar_powers(y, mn + 2)
        a_l1 = [sc_sub(item, z) for item in a_l]
        a_r1 = [sc_add(item, z) for item in a_r]
        for i in range(mn):
            a_r1[i] = sc_add(a_r1[i], sc_mul(d[i], y_powers[mn - i]))

        alpha1 = alpha
        power = ONE
        for j in range(len(amounts)):
            power = sc_mul(power, z_squared)
            alpha1 = sc_muladd(sc_mul(y_powers[mn + 1], power), masks[j], alpha1)

        y_inv = sc_invert(y)
        y_inv_pow = [ONE] * mn
        g_prime = list(_GI[:mn])
        h_prime = list(_HI[:mn])
        a_prime = list(a_l1)
        b_prime = list(a_r1)
        for i in range(1, mn):
            y_inv_pow[i] = sc_mul(y_inv_pow[i - 1], y_inv)

        lefts: list[bytes] = []
        rights: list[bytes] = []
        n_prime = mn
        failed = False
        while n_prime > 1:
            n_prime //= 2
            c_l = _weighted_inner(a_prime[:n_prime], b_prime[n_prime:], y)
            c_r = _weighted_inner(
                [sc_mul(item, y_powers[n_prime]) for item in a_prime[n_prime:]],
                b_prime[:n_prime],
                y,
            )
            d_l = random_scalar()
            d_r = random_scalar()
            lefts.append(_compute_lr(
                n_prime, y_inv_pow[n_prime], g_prime, n_prime, h_prime, 0,
                a_prime, 0, b_prime, n_prime, c_l, d_l,
            ))
            rights.append(_compute_lr(
                n_prime, y_powers[n_prime], g_prime, 0, h_prime, n_prime,
                a_prime, n_prime, b_prime, 0, c_r, d_r,
            ))
            challenge = _transcript2(transcript, lefts[-1], rights[-1])
            transcript = challenge
            if is_zero_scalar(challenge):
                failed = True
                break
            challenge_inv = sc_invert(challenge)
            g_prime = _hadamard(g_prime, challenge_inv, sc_mul(y_inv_pow[n_prime], challenge))
            h_prime = _hadamard(h_prime, challenge, challenge_inv)
            a_prime = [
                sc_add(sc_mul(a_prime[i], challenge),
                       sc_mul(a_prime[n_prime + i], sc_mul(challenge_inv, y_powers[n_prime])))
                for i in range(n_prime)
            ]
            b_prime = [
                sc_add(sc_mul(b_prime[i], challenge_inv), sc_mul(b_prime[n_prime + i], challenge))
                for i in range(n_prime)
            ]
            challenge_sq = sc_mul(challenge, challenge)
            challenge_sq_inv = sc_mul(challenge_inv, challenge_inv)
            alpha1 = sc_muladd(d_l, challenge_sq, alpha1)
            alpha1 = sc_muladd(d_r, challenge_sq_inv, alpha1)
        if failed:
            continue

        r = random_scalar()
        s = random_scalar()
        delta = random_scalar()
        eta = random_scalar()
        a1 = _multiexp([
            (sc_mul(r, INV_EIGHT), g_prime[0]),
            (sc_mul(s, INV_EIGHT), h_prime[0]),
            (sc_mul(delta, INV_EIGHT), BASE_POINT),
            (sc_mul(sc_add(sc_mul(sc_mul(r, y), b_prime[0]), sc_mul(sc_mul(s, y), a_prime[0])),
                    INV_EIGHT), H_POINT),
        ])
        b_point = add_keys2(
            sc_mul(eta, INV_EIGHT),
            sc_mul(sc_mul(sc_mul(r, y), s), INV_EIGHT),
            H_POINT,
        )
        e = _transcript2(transcript, a1, b_point)
        if is_zero_scalar(e):
            continue
        e_squared = sc_mul(e, e)
        r1 = sc_muladd(a_prime[0], e, r)
        s1 = sc_muladd(b_prime[0], e, s)
        d1 = sc_muladd(delta, e, eta)
        d1 = sc_muladd(alpha1, e_squared, d1)
        proof = BulletproofPlus(
            tuple(commitments), a_point, a1, b_point, r1, s1, d1,
            tuple(lefts), tuple(rights),
        )
        if verify_range(proof):
            return proof
    raise InvalidSignatureError("could not build Bulletproofs+")


def verify_range(proof: BulletproofPlus) -> bool:
    """Verify one Bulletproofs+."""
    try:
        _ensure_bp_generators()
        assert _GI is not None and _HI is not None and _BP_TRANSCRIPT is not None
        if not proof.v or len(proof.v) > _BP_MAX_M or len(proof.l) != len(proof.r) or not proof.l:
            return False
        log_m = 0
        while (1 << log_m) < len(proof.v):
            log_m += 1
        if len(proof.l) != 6 + log_m:
            return False
        m = 1 << log_m
        mn = m * _BP_N
        rounds = log_m + 6

        transcript = _BP_TRANSCRIPT
        transcript = _transcript(transcript, hash_keys_to_scalar(list(proof.v)))
        y = _transcript(transcript, proof.a)
        if is_zero_scalar(y):
            return False
        z = hash_bytes_to_scalar(y)
        transcript = z
        if is_zero_scalar(z):
            return False
        challenges = []
        for j in range(rounds):
            challenge = _transcript2(transcript, proof.l[j], proof.r[j])
            transcript = challenge
            if is_zero_scalar(challenge):
                return False
            challenges.append(challenge)
        e = _transcript2(transcript, proof.a1, proof.b)
        if is_zero_scalar(e):
            return False

        y_mn = y
        temp_mn = mn
        while temp_mn > 1:
            y_mn = sc_mul(y_mn, y_mn)
            temp_mn //= 2
        y_mn_1 = sc_mul(y_mn, y)
        e_squared = sc_mul(e, e)
        z_squared = sc_mul(z, z)

        terms: list[tuple[bytes, bytes]] = []
        v_scalar = sc_mul(sc_mul(sc_sub(ZERO, e_squared), y_mn_1), ONE)
        for item in proof.v:
            v_scalar = sc_mul(v_scalar, z_squared)
            terms.append((v_scalar, point_mul8(item)))
        terms.append((MINUS_ONE, point_mul8(proof.b)))
        terms.append((sc_mul(MINUS_ONE, e), point_mul8(proof.a1)))
        minus_e_squared = sc_mul(MINUS_ONE, e_squared)
        terms.append((minus_e_squared, point_mul8(proof.a)))

        d = [ZERO] * mn
        d[0] = z_squared
        for i in range(1, _BP_N):
            d[i] = sc_add(d[i - 1], d[i - 1])
        for j in range(1, m):
            for i in range(_BP_N):
                d[j * _BP_N + i] = sc_mul(d[(j - 1) * _BP_N + i], z_squared)

        two64_m1 = scalar_from_int((1 << 64) - 1)
        sum_d = sc_mul(two64_m1, _sum_even_powers(z, 2 * m))
        sum_y = _sum_scalar_powers(y, mn)
        h_part = sc_mul(sc_sub(z_squared, z), sum_y)
        h_part = sc_add(h_part, sc_mul(sc_mul(y_mn_1, z), sum_d))
        h_part = sc_mul(h_part, e_squared)
        h_part = sc_add(h_part, sc_mul(sc_mul(proof.r1, y), proof.s1))

        y_inv = sc_invert(y)
        cache = [ZERO] * (1 << rounds)
        invs = [sc_invert(item) for item in challenges]
        cache[0] = invs[0]
        cache[1] = challenges[0]
        for j in range(1, rounds):
            slots = 1 << (j + 1)
            for s in range(slots - 1, 0, -2):
                cache[s] = sc_mul(cache[s // 2], challenges[j])
                cache[s - 1] = sc_mul(cache[s // 2], invs[j])

        e_r1_y = sc_mul(e, proof.r1)
        e_s1 = sc_mul(e, proof.s1)
        e2_z = sc_mul(e_squared, z)
        minus_e2_z = sc_sub(ZERO, e2_z)
        minus_e2_y = sc_mul(sc_sub(ZERO, e_squared), y_mn)
        for i in range(mn):
            g_scalar = sc_muladd(e_r1_y, cache[i], e2_z)
            h_scalar = sc_muladd(e_s1, cache[(~i) & (mn - 1)], minus_e2_z)
            h_scalar = sc_muladd(minus_e2_y, d[i], h_scalar)
            terms.append((g_scalar, _GI[i]))
            terms.append((h_scalar, _HI[i]))
            e_r1_y = sc_mul(e_r1_y, y_inv)
            minus_e2_y = sc_mul(minus_e2_y, y_inv)

        for j in range(rounds):
            terms.append((sc_mul(sc_mul(challenges[j], challenges[j]), minus_e_squared),
                          point_mul8(proof.l[j])))
            terms.append((sc_mul(sc_mul(invs[j], invs[j]), minus_e_squared),
                          point_mul8(proof.r[j])))
        terms.append((proof.d1, BASE_POINT))
        terms.append((h_part, H_POINT))
        return _multiexp(terms) == IDENTITY
    except (InvalidKeyError, InvalidSignatureError, ValueError):
        return False


def _ensure_bp_generators() -> None:
    global _GI, _HI, _BP_TRANSCRIPT
    if _GI is not None:
        return
    gi = []
    hi = []
    for i in range(_BP_N * _BP_MAX_M):
        hi.append(_bp_generator(i * 2))
        gi.append(_bp_generator(i * 2 + 1))
    _HI = hi
    _GI = gi
    _BP_TRANSCRIPT = hash_to_ec(keccak256(b"bulletproof_plus_transcript"))


def _bp_generator(index: int) -> bytes:
    hashed = keccak256(H_POINT + b"bulletproof_plus" + encode_varint(index))
    return hash_to_ec(hashed)


def _transcript(transcript: bytes, update: bytes) -> bytes:
    return hash_bytes_to_scalar(transcript + update)


def _transcript2(transcript: bytes, left: bytes, right: bytes) -> bytes:
    return hash_bytes_to_scalar(transcript + left + right)


def _scalar_powers(value: bytes, count: int) -> list[bytes]:
    out = [ONE]
    if count == 1:
        return out
    out.append(value)
    for _ in range(2, count):
        out.append(sc_mul(out[-1], value))
    return out


def _weighted_inner(left: list[bytes], right: list[bytes], y: bytes) -> bytes:
    result = ZERO
    power = ONE
    for a, b in zip(left, right):
        power = sc_mul(power, y)
        result = sc_muladd(sc_mul(a, b), power, result)
    return result


def _vector_exponent(left: list[bytes], right: list[bytes]) -> bytes:
    assert _GI is not None and _HI is not None
    terms = []
    for i, (a, b) in enumerate(zip(left, right)):
        terms.append((a, _GI[i]))
        terms.append((b, _HI[i]))
    return _multiexp(terms)


def _compute_lr(size: int, y: bytes, g: list[bytes], g0: int, h: list[bytes], h0: int,
                a: list[bytes], a0: int, b: list[bytes], b0: int, c: bytes, d: bytes) -> bytes:
    terms = []
    for i in range(size):
        terms.append((sc_mul(sc_mul(a[a0 + i], y), INV_EIGHT), g[g0 + i]))
        terms.append((sc_mul(b[b0 + i], INV_EIGHT), h[h0 + i]))
    terms.append((sc_mul(c, INV_EIGHT), H_POINT))
    terms.append((sc_mul(d, INV_EIGHT), BASE_POINT))
    return _multiexp(terms)


def _hadamard(points: list[bytes], left: bytes, right: bytes) -> list[bytes]:
    half = len(points) // 2
    return [
        add_points(point_mul(left, points[i]), point_mul(right, points[half + i]))
        for i in range(half)
    ]


def _multiexp(terms: list[tuple[bytes, bytes]]) -> bytes:
    acc = IDENTITY
    for scalar, point in terms:
        acc = add_points(acc, point_mul(scalar, point))
    return acc


def _sum_even_powers(value: bytes, n: int) -> bytes:
    current = sc_mul(value, value)
    result = current
    while n > 2:
        result = sc_muladd(current, result, result)
        current = sc_mul(current, current)
        n //= 2
    return result


def _sum_scalar_powers(value: bytes, n: int) -> bytes:
    result = ONE
    if n == 1:
        return value
    n += 1
    current = value
    if n & (n - 1) == 0:
        result = sc_add(result, current)
        while n > 2:
            current = sc_mul(current, current)
            result = sc_muladd(current, result, result)
            n //= 2
    else:
        prev = current
        for i in range(1, n):
            if i > 1:
                prev = sc_mul(prev, current)
            result = sc_add(result, prev)
    return sc_sub(result, ONE)
