"""Monero rings. /get_outs indices are sorted. Rings are cached so a second decoy set cannot leak the real output."""

from __future__ import annotations

import math
import random

from ...exceptions import ChainError
from ...tx.monero import RING_SIZE, RingMember, SpendSource
from .daemon import MoneroDaemon
from .scan import MoneroOutput

#: wallet2 gamma for decoy age.
_GAMMA_SHAPE = 19.28
_GAMMA_SCALE = 1 / 1.61
_TARGET_SECONDS = 120
_SPENDABLE_AGE = 10
_COINBASE_UNLOCK = 60
_UNLOCK_SECONDS = _SPENDABLE_AGE * _TARGET_SECONDS
_RECENT_SPEND = 15 * _TARGET_SECONDS
#: Extra indices: coinbase stays locked longer, and locked decoys are skipped.
_DECOY_BATCH = int(RING_SIZE * 1.5 + 1) + (_COINBASE_UNLOCK - _SPENDABLE_AGE)
#: SystemRandom: predictable decoys can reveal the other ring members.
_RANDOM = random.SystemRandom()


async def build_sources(daemon: MoneroDaemon, outputs: list[MoneroOutput],
                        ready: dict[tuple[str, int], SpendSource] | None = None) -> list[SpendSource]:
    """SpendSource with rings. ready caches rings; new ones are written back."""
    if not outputs:
        raise ChainError("no outputs to build a ring for")
    ready = {} if ready is None else ready
    if all(_ring_key(item) in ready for item in outputs):
        return [ready[_ring_key(item)] for item in outputs]
    dist = await daemon.output_distribution()
    offsets = _cumulative(dist)
    spendable = offsets[-_SPENDABLE_AGE] if len(offsets) >= _SPENDABLE_AGE else 0
    if spendable <= RING_SIZE:
        raise ChainError("the chain has too few unlocked RingCT outputs for a ring")

    used = {item.global_index for item in outputs if item.global_index is not None}
    sources = []
    for item in outputs:
        if item.global_index is None:
            raise ChainError("Monero output has no global index")
        source = ready.get(_ring_key(item))
        if source is None:
            ring = await _ring_for(daemon, offsets, spendable, used, item)
            source = SpendSource(
                amount=item.amount,
                public_key=bytes.fromhex(item.public_key),
                one_time_secret=item.one_time_secret,
                account=item.account,
                subaddress=item.subaddress,
                real_index=item.global_index,
                ring=ring,
            )
            ready[_ring_key(item)] = source
        sources.append(source)
        used.update(member.index for member in source.ring)
    return sources


def _ring_key(item: MoneroOutput) -> tuple[str, int]:
    """Cache key. Reorg can change the global index."""
    return item.key_image, -1 if item.global_index is None else item.global_index


async def _ring_for(daemon: MoneroDaemon, offsets: list[int], spendable: int,
                    used: set[int], item: MoneroOutput) -> tuple[RingMember, ...]:
    """Ring of our output plus unlocked decoys. Locked decoys are skipped."""
    real_index = item.global_index
    if real_index is None:
        raise ChainError("Monero output has no global index")
    seen = {real_index, *used}
    members: dict[int, RingMember] = {}
    for _ in range(8):
        wanted = [] if real_index in members else [real_index]
        guard = 0
        while len(wanted) < _DECOY_BATCH:
            guard += 1
            if guard > _DECOY_BATCH * 20:
                raise ChainError("could not gather decoys for the Monero ring")
            index = _pick_index(offsets, spendable)
            if index in seen or index in wanted:
                continue
            wanted.append(index)
        # Sorted indices: selection order would put our output first.
        asked = sorted(wanted)
        fetched = await daemon.get_outs(asked)
        by_index = {index: _member(index, raw) for index, raw in zip(asked, fetched)}
        if real_index not in members:
            real = by_index[real_index]
            if real["key"] != bytes.fromhex(item.public_key):
                raise ChainError("the node returned a different key for our output")
            members[real_index] = RingMember(real_index, real["key"], real["mask"])
        # Selection order, not index order.
        for index in wanted:
            if index == real_index or index in members:
                continue
            seen.add(index)
            member = by_index[index]
            if not member["unlocked"]:
                continue
            members[index] = RingMember(index, member["key"], member["mask"])
            if len(members) == RING_SIZE:
                break
        if len(members) == RING_SIZE:
            return tuple(members[index] for index in sorted(members))
    raise ChainError("could not gather unlocked decoys for the Monero ring")


def _cumulative(dist: dict) -> list[int]:
    values = list(dist["distribution"])
    if not values:
        raise ChainError("empty Monero output distribution")
    # cumulative=true is running totals; otherwise sum increments.
    if any(values[i] < values[i - 1] for i in range(1, len(values))):
        total = int(dist.get("base") or 0)
        grown = []
        for item in values:
            total += item
            grown.append(total)
        return grown
    return values


def _pick_index(offsets: list[int], spendable: int) -> int:
    years_blocks = min(len(offsets), 86400 * 365 // _TARGET_SECONDS)
    considered = offsets[-1] - (offsets[-years_blocks - 1] if years_blocks < len(offsets) else 0)
    if considered <= 0:
        considered = spendable
    average = _TARGET_SECONDS * years_blocks / considered
    age = _RANDOM.gammavariate(_GAMMA_SHAPE, _GAMMA_SCALE)
    age = math.exp(age)
    if age > _UNLOCK_SECONDS:
        age -= _UNLOCK_SECONDS
    else:
        age = _RANDOM.randrange(_RECENT_SPEND)
    output_index = int(age / average) if average else 0
    if output_index >= spendable:
        output_index = spendable - 1
    target = spendable - 1 - output_index
    height = _height_of(offsets, target)
    first = 0 if height == 0 else offsets[height - 1]
    count = offsets[height] - first
    if count <= 0:
        return min(target, spendable - 1)
    return first + _RANDOM.randrange(count)


def _height_of(offsets: list[int], output_index: int) -> int:
    low, high = 0, len(offsets) - 1
    while low < high:
        mid = (low + high) // 2
        if offsets[mid] <= output_index:
            low = mid + 1
        else:
            high = mid
    return low


def _member(index: int, raw: dict) -> dict:
    key = raw.get("key")
    mask = raw.get("mask")
    if not isinstance(key, str) or not isinstance(mask, str):
        raise ChainError(f"get_outs: output {index} has no key or commitment")
    return {
        "key": bytes.fromhex(key),
        "mask": bytes.fromhex(mask),
        "unlocked": bool(raw.get("unlocked", True)),
    }
