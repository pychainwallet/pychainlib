"""Offline Monero RingCT transfer. Change goes to the paying account's primary address."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from ..addresses.monero import MoneroAddressEncoder
from ..crypto.curves.monero import sc_add, sc_sub, secret_to_public
from ..crypto.hashes import keccak256
from ..crypto.monero_rct import (
    INV_EIGHT,
    Clsag,
    commit,
    encode_amount,
    hash_keys,
    point_mul,
    point_mul8,
    prove_clsag,
    prove_range,
    random_scalar,
    verify_clsag,
    verify_range,
)
from ..crypto.monero_scan import (
    commitment_mask,
    derivation_to_scalar,
    encode_varint,
    generate_key_derivation,
    key_image as make_key_image,
    output_public_key,
    view_tag,
)
from ..exceptions import InsufficientFundsError, InvalidKeyError, RecipientError
from ..monero import MoneroCore

RING_SIZE = 16
RCT_BULLETPROOF_PLUS = 6
_ENCODER = MoneroAddressEncoder()


@dataclass(frozen=True, slots=True)
class RingMember:
    """One ring member: global index, stealth key, and commitment."""

    index: int
    public_key: bytes
    commitment: bytes


@dataclass(frozen=True, slots=True)
class SpendSource:
    """Our output being spent, plus an already built ring of 16 members."""

    amount: int
    public_key: bytes
    one_time_secret: bytes
    account: int
    subaddress: int
    real_index: int
    ring: tuple[RingMember, ...]


@dataclass(frozen=True, slots=True)
class SignedMoneroTransaction:
    """Signed transfer bytes."""

    blob: bytes
    tx_hash: str
    fee: int
    change: int

    def hex(self) -> str:
        return self.blob.hex()


def decode_address(address: str) -> dict:
    """Decode a Monero address."""
    return _ENCODER.decode(address)


def select_outputs(outputs: list, amount: int, fee: int, *, account: int = 0) -> list:
    """Unlocked unspent outputs of the account, largest first."""
    need = amount + fee
    chosen = []
    total = 0
    candidates = [
        item for item in outputs
        if item.account == account and not item.spent and item.unlocked and item.global_index is not None
    ]
    candidates.sort(key=lambda item: item.amount, reverse=True)
    for item in candidates:
        chosen.append(item)
        total += item.amount
        if total >= need:
            return chosen
    raise InsufficientFundsError(
        f"account {account} does not have enough unlocked outputs: have {total}, need {need}")


def estimate_weight(inputs: int, outputs: int) -> int:
    """Weight estimate: ring of 16, Bulletproofs+."""
    padded = 1
    while padded < outputs:
        padded *= 2
    log_lr = 6
    while (1 << (log_lr - 6)) < padded:
        log_lr += 1
    bp = 32 * (6 + 2 * log_lr)
    prefix = 80 + inputs * (1 + 1 + 1 + RING_SIZE * 3 + 32) + outputs * 35 + 60
    clsag = inputs * (RING_SIZE * 32 + 64)
    return prefix + bp + clsag + inputs * 32


def fee_from_weight(weight: int, fee_per_byte: int, mask: int) -> int:
    mask = max(1, mask)
    fee = weight * fee_per_byte
    return (fee + mask - 1) // mask * mask


def build_transfer(core: MoneroCore, sources: list[SpendSource], to: str, amount: int, *,
                   fee: int, account: int = 0) -> SignedMoneroTransaction:
    """Build and sign. sources already contain rings. fee must cover the final weight."""
    if amount <= 0:
        raise RecipientError("Monero transfer amount must be greater than zero")
    if fee < 0:
        raise InvalidKeyError("Monero fee cannot be negative")
    if not sources:
        raise InsufficientFundsError("no inputs for the Monero transfer")
    dest = decode_address(to)
    change_account = core.subaddress(account, 0)
    total_in = sum(item.amount for item in sources)
    if total_in < amount + fee:
        raise InsufficientFundsError(
            f"inputs give {total_in}, need {amount + fee} including the fee")
    change = total_in - amount - fee

    destinations = [{
        "address": to,
        "amount": amount,
        "spend": dest["spend_public"],
        "view": dest["view_public"],
        "subaddress": dest["kind"] == "subaddress",
        "payment_id": dest.get("payment_id") or b"",
        "change": False,
    }]
    if change > 0:
        destinations.append({
            "address": change_account.address,
            "amount": change,
            "spend": change_account.spend_public.data,
            "view": change_account.view_public.data,
            "subaddress": account != 0,
            "payment_id": b"",
            "change": True,
        })
    elif len(destinations) == 1:
        dummy = MoneroCore.from_entropy(secrets.token_bytes(32))
        destinations.append({
            "address": dummy.account(0).address,
            "amount": 0,
            "spend": dummy.account(0).spend_public.data,
            "view": dummy.account(0).view_public.data,
            "subaddress": False,
            "payment_id": b"",
            "change": False,
        })

    secrets.SystemRandom().shuffle(destinations)

    tx_secret = random_scalar()
    # Single subaddress destination: R = r·D. Otherwise R = r·G.
    real_dests = [item for item in destinations if item["amount"] > 0]
    only_one_sub = (
        len([item for item in real_dests if item["subaddress"]]) == 1
        and len([item for item in real_dests if not item["subaddress"]]) == 0
    )
    if only_one_sub:
        only = next(item for item in real_dests if item["subaddress"])
        tx_public = point_mul(tx_secret, only["spend"])
    else:
        tx_public = secret_to_public(tx_secret)

    need_additional = (
        any(item["subaddress"] for item in real_dests)
        and (
            any(not item["subaddress"] for item in real_dests)
            or len([item for item in real_dests if item["subaddress"]]) > 1
        )
    )
    additional_secrets = [random_scalar() for _ in destinations] if need_additional else []
    additional_publics: list[bytes] = []

    outputs = []
    amount_keys = []
    for index, item in enumerate(destinations):
        secret = additional_secrets[index] if need_additional and item["subaddress"] else tx_secret
        if need_additional:
            if item["subaddress"]:
                additional_publics.append(point_mul(additional_secrets[index], item["spend"]))
            else:
                additional_publics.append(secret_to_public(additional_secrets[index]))
        derivation = generate_key_derivation(item["view"], secret)
        shared = derivation_to_scalar(derivation, index)
        out_key = output_public_key(derivation, index, item["spend"])
        outputs.append({
            "key": out_key,
            "view_tag": view_tag(derivation, index),
            "amount": item["amount"],
            "shared": shared,
        })
        amount_keys.append(shared)

    extra = bytearray()
    extra += b"\x01" + tx_public
    if need_additional:
        extra += b"\x04" + encode_varint(len(additional_publics)) + b"".join(additional_publics)
    pay_view = _payment_view(destinations, change_account.view_public.data)
    payment_id = next((item["payment_id"] for item in destinations if item.get("payment_id")), b"")
    if payment_id and pay_view is not None:
        derivation = generate_key_derivation(pay_view, tx_secret)
        encrypted = bytes(a ^ b for a, b in zip(payment_id, keccak256(derivation + b"\x8d")[:8]))
        extra += b"\x02\x09\x01" + encrypted
    elif pay_view is not None and len(destinations) <= 2:
        derivation = generate_key_derivation(pay_view, tx_secret)
        encrypted = keccak256(derivation + b"\x8d")[:8]
        extra += b"\x02\x09\x01" + encrypted

    prepared = []
    for source in sources:
        spend = core.subaddress(source.account, source.subaddress).spend_secret.secret
        if sc_sub(source.one_time_secret, spend) == source.one_time_secret:
            raise InvalidKeyError("Monero output one-time secret matched the spend key")
        mask = commitment_mask(sc_sub(source.one_time_secret, spend))
        image = make_key_image(source.public_key, source.one_time_secret)
        ring = sorted(source.ring, key=lambda item: item.index)
        if len(ring) != RING_SIZE:
            raise InvalidKeyError(f"Monero ring must have {RING_SIZE} outputs")
        real = next((i for i, item in enumerate(ring) if item.index == source.real_index), None)
        if real is None:
            raise InvalidKeyError("the real output did not land in the ring")
        if ring[real].public_key != source.public_key:
            raise InvalidKeyError("the real output key did not match the ring")
        prepared.append({
            "source": source,
            "mask": mask,
            "image": image,
            "ring": ring,
            "real": real,
        })
    prepared.sort(key=lambda item: item["image"], reverse=True)

    prefix = _serialize_prefix(prepared, outputs, bytes(extra))
    prefix_hash = keccak256(prefix)

    masks = [commitment_mask(item) for item in amount_keys]
    proof = prove_range([item["amount"] for item in outputs], masks)
    out_commits = [point_mul8(item) for item in proof.v]
    ecdh = [encode_amount(item["amount"], item["shared"]) for item in outputs]

    sum_out_masks = masks[0]
    for item in masks[1:]:
        sum_out_masks = sc_add(sum_out_masks, item)
    pseudo_masks = [random_scalar() for _ in prepared[:-1]]
    last = sum_out_masks
    for item in pseudo_masks:
        last = sc_sub(last, item)
    pseudo_masks.append(last)
    pseudo_outs = [commit(mask, prepared[i]["source"].amount) for i, mask in enumerate(pseudo_masks)]

    base = _serialize_rct_base(fee, ecdh, out_commits)
    mlsag = keccak256(prefix_hash + keccak256(base) + hash_keys(_bp_hash_keys(proof)))

    signatures = []
    for i, item in enumerate(prepared):
        ring = [(member.public_key, member.commitment) for member in item["ring"]]
        signatures.append(prove_clsag(
            mlsag, ring, item["source"].one_time_secret, item["mask"],
            pseudo_masks[i], pseudo_outs[i], item["real"],
        ))

    blob = prefix + base + _serialize_rct_prunable(proof, signatures, pseudo_outs)
    tx_hash = _tx_hash(blob, len(prefix), len(prefix) + len(base)).hex()
    _check_signed(blob, prepared, outputs, fee, signatures, pseudo_outs, proof, out_commits, mlsag)
    return SignedMoneroTransaction(blob, tx_hash, fee, change)


def _payment_view(destinations: list[dict], change_view: bytes) -> bytes | None:
    views = []
    for item in destinations:
        if item["amount"] == 0 or item["change"]:
            continue
        if item["view"] not in views:
            views.append(item["view"])
    if len(views) == 1:
        return views[0]
    if not views:
        return change_view
    return None


def _serialize_prefix(prepared: list[dict], outputs: list[dict], extra: bytes) -> bytes:
    blob = bytearray()
    blob += encode_varint(2)
    blob += encode_varint(0)
    blob += encode_varint(len(prepared))
    for item in prepared:
        blob += b"\x02"
        blob += encode_varint(0)
        offsets = _relative([member.index for member in item["ring"]])
        blob += encode_varint(len(offsets))
        for offset in offsets:
            blob += encode_varint(offset)
        blob += item["image"]
    blob += encode_varint(len(outputs))
    for item in outputs:
        blob += encode_varint(0)
        blob += b"\x03" + item["key"] + item["view_tag"]
    blob += encode_varint(len(extra))
    blob += extra
    return bytes(blob)


def _relative(indices: list[int]) -> list[int]:
    out = [indices[0]]
    for i in range(1, len(indices)):
        out.append(indices[i] - indices[i - 1])
    return out


def _serialize_rct_base(fee: int, ecdh: list[bytes], commits: list[bytes]) -> bytes:
    blob = bytearray([RCT_BULLETPROOF_PLUS])
    blob += encode_varint(fee)
    for item in ecdh:
        blob += item
    for item in commits:
        blob += item
    return bytes(blob)


def _bp_hash_keys(proof) -> list[bytes]:
    return [proof.a, proof.a1, proof.b, proof.r1, proof.s1, proof.d1, *proof.l, *proof.r]


def _serialize_rct_prunable(proof, signatures: list[Clsag], pseudo_outs: list[bytes]) -> bytes:
    blob = bytearray()
    blob += encode_varint(1)
    blob += proof.a + proof.a1 + proof.b + proof.r1 + proof.s1 + proof.d1
    blob += encode_varint(len(proof.l))
    blob += b"".join(proof.l)
    blob += encode_varint(len(proof.r))
    blob += b"".join(proof.r)
    for sig in signatures:
        blob += b"".join(sig.s)
        blob += sig.c1
        blob += sig.d
    blob += b"".join(pseudo_outs)
    return bytes(blob)


def _tx_hash(blob: bytes, prefix_size: int, unprunable_size: int) -> bytes:
    prefix = keccak256(blob[:prefix_size])
    base = keccak256(blob[prefix_size:unprunable_size])
    tail = keccak256(blob[unprunable_size:])
    return keccak256(prefix + base + tail)


def _check_signed(blob, prepared, outputs, fee, signatures, pseudo_outs, proof, out_commits, message) -> None:
    if not verify_range(type(proof)(
        tuple(point_mul(INV_EIGHT, item) for item in out_commits),
        proof.a, proof.a1, proof.b, proof.r1, proof.s1, proof.d1, proof.l, proof.r,
    )):
        raise InvalidKeyError("built Bulletproofs+ failed verification")
    for i, item in enumerate(prepared):
        ring = [(member.public_key, member.commitment) for member in item["ring"]]
        if not verify_clsag(message, ring, signatures[i], pseudo_outs[i]):
            raise InvalidKeyError("built CLSAG failed verification")
    if sum(item["source"].amount for item in prepared) != sum(item["amount"] for item in outputs) + fee:
        raise InvalidKeyError("Monero input sum did not match outputs and fee")
    if not blob:
        raise InvalidKeyError("empty Monero transaction")
