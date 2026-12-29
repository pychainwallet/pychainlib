"""Parse Monero block and transaction blobs from /get_blocks.bin."""

from __future__ import annotations

from ...crypto.hashes import keccak256
from ...crypto.monero_scan import decode_varint, encode_varint
from ...exceptions import ChainError

#: Zero Monero hash: marks a missing prunable part on coinbase.
NULL_HASH = b"\x00" * 32
#: RingCT types where the amount in ecdhInfo is 8 bytes, not 32+32.
_SHORT_AMOUNT_TYPES = {4, 5, 6}


class _Blob:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def need(self, size: int) -> bytes:
        end = self.offset + size
        if end > len(self.data):
            raise ChainError("truncated Monero block or transaction blob")
        chunk = self.data[self.offset:end]
        self.offset = end
        return chunk

    def u8(self) -> int:
        return self.need(1)[0]

    def varint(self) -> int:
        try:
            value, self.offset = decode_varint(self.data, self.offset)
        except Exception as err:
            raise ChainError("broken varint in a Monero blob") from err
        return value


def parse_block(blob: bytes) -> dict:
    """Header, miner tx, and the hash list of the other transactions."""
    reader = _Blob(blob)
    major = reader.varint()
    minor = reader.varint()
    timestamp = reader.varint()
    prev_id = reader.need(32)
    nonce = reader.need(4)
    miner_start = reader.offset
    miner = parse_transaction(blob[miner_start:])
    reader.offset = miner_start + miner["blob_size"]
    tx_count = reader.varint()
    tx_hashes = [reader.need(32) for _ in range(tx_count)]
    header = {
        "major": major,
        "minor": minor,
        "timestamp": timestamp,
        "prev_id": prev_id,
        "nonce": nonce,
    }
    miner_hash = miner["hash"]
    block_hash = block_id(header, miner_hash, tx_hashes)
    return {
        "header": header,
        "timestamp": timestamp,
        "miner": miner,
        "miner_tx_hash": miner_hash.hex(),
        "tx_hashes": [item.hex() for item in tx_hashes],
        "hash": block_hash.hex(),
    }


def parse_transaction(blob: bytes, *, prunable_hash: bytes | None = None) -> dict:
    """Prefix, extra, and the open RingCT part. The hash is computed by Monero rules."""
    reader = _Blob(blob)
    version = reader.varint()
    unlock_time = reader.varint()
    vin_count = reader.varint()
    vin = [_read_vin(reader) for _ in range(vin_count)]
    vout_count = reader.varint()
    vout = [_read_vout(reader) for _ in range(vout_count)]
    extra_len = reader.varint()
    extra = reader.need(extra_len)
    prefix_size = reader.offset
    rct: dict = {"type": 0, "ecdhInfo": [], "outPk": []}
    if version >= 2:
        rct_type = reader.u8()
        rct["type"] = rct_type
        if rct_type != 0:
            rct["txnFee"] = reader.varint()
            if rct_type == 2:
                reader.need(32 * vin_count)
            short = rct_type in _SHORT_AMOUNT_TYPES
            ecdh = []
            for _ in range(vout_count):
                ecdh.append(reader.need(8 if short else 64).hex())
            rct["ecdhInfo"] = ecdh
            rct["outPk"] = [reader.need(32).hex() for _ in range(vout_count)]
    unprunable_size = reader.offset
    parsed = {
        "version": version,
        "unlock_time": unlock_time,
        "vin": vin,
        "vout": vout,
        "extra": extra,
        "rct_signatures": rct,
        "prefix_size": prefix_size,
        "unprunable_size": unprunable_size,
        "blob_size": _tx_blob_size(blob, version, rct["type"], unprunable_size, prunable_hash),
    }
    parsed["hash"] = transaction_hash(blob, parsed, prunable_hash=prunable_hash)
    return parsed


def _tx_blob_size(blob: bytes, version: int, rct_type: int, unprunable_size: int,
                 prunable_hash: bytes | None) -> int:
    """Transaction byte length. Miner tx is embedded in the block."""
    if prunable_hash is not None or version == 1 or rct_type == 0:
        return unprunable_size
    return len(blob)


def transaction_hash(blob: bytes, parsed: dict, *, prunable_hash: bytes | None = None) -> bytes:
    """v1 hashes the whole blob; v2 hashes three keccak parts."""
    if parsed["version"] == 1:
        return keccak256(blob[: parsed["blob_size"]])
    prefix = keccak256(blob[: parsed["prefix_size"]])
    base = keccak256(blob[parsed["prefix_size"]: parsed["unprunable_size"]])
    rct_type = parsed["rct_signatures"]["type"]
    if rct_type == 0:
        tail = NULL_HASH
    elif prunable_hash is not None:
        tail = prunable_hash
    else:
        tail = keccak256(blob[parsed["unprunable_size"]:])
    return keccak256(prefix + base + tail)


def block_id(header: dict, miner_hash: bytes, tx_hashes: list[bytes]) -> bytes:
    """Block id: keccak of the header, the transaction tree root, and their count."""
    hashing = bytearray()
    hashing.extend(encode_varint(header["major"]))
    hashing.extend(encode_varint(header["minor"]))
    hashing.extend(encode_varint(header["timestamp"]))
    hashing.extend(header["prev_id"])
    hashing.extend(header["nonce"])
    hashing.extend(tree_hash([miner_hash, *tx_hashes]))
    hashing.extend(encode_varint(len(tx_hashes) + 1))
    wrapped = encode_varint(len(hashing)) + bytes(hashing)
    return keccak256(wrapped)


def tree_hash(hashes: list[bytes]) -> bytes:
    """CryptoNote tree_hash."""
    count = len(hashes)
    if count == 0:
        raise ChainError("Monero block has not even a miner tx")
    if count == 1:
        return hashes[0]
    if count == 2:
        return keccak256(hashes[0] + hashes[1])
    cnt = 1
    while cnt < count:
        cnt <<= 1
    cnt >>= 1
    ints = [NULL_HASH] * cnt
    copied = 2 * cnt - count
    ints[:copied] = hashes[:copied]
    index = copied
    slot = copied
    while slot < cnt:
        ints[slot] = keccak256(hashes[index] + hashes[index + 1])
        index += 2
        slot += 1
    while cnt > 2:
        cnt >>= 1
        for slot in range(cnt):
            ints[slot] = keccak256(ints[slot * 2] + ints[slot * 2 + 1])
    return keccak256(ints[0] + ints[1])


def tx_as_scan_dict(parsed: dict, *, tx_hash: str, output_indices: list[int] | None) -> dict:
    """Scan dict matching get_transactions JSON."""
    extra = parsed["extra"]
    return {
        "tx_hash": tx_hash,
        "as_json": {
            "version": parsed["version"],
            "unlock_time": parsed["unlock_time"],
            "vin": parsed["vin"],
            "vout": parsed["vout"],
            "extra": extra,
            "rct_signatures": parsed["rct_signatures"],
        },
        "output_indices": list(output_indices or []),
        "in_pool": False,
    }


def _read_vin(reader: _Blob) -> dict:
    tag = reader.u8()
    if tag == 0xFF:
        return {"gen": {"height": reader.varint()}}
    if tag == 0x02:
        amount = reader.varint()
        offsets = [reader.varint() for _ in range(reader.varint())]
        key_image = reader.need(32)
        return {"key": {"amount": amount, "key_offsets": offsets, "k_image": key_image.hex()}}
    raise ChainError(f"unknown Monero transaction input type: {tag}")


def _read_vout(reader: _Blob) -> dict:
    amount = reader.varint()
    tag = reader.u8()
    if tag == 0x02:
        return {"amount": amount, "target": {"key": reader.need(32).hex()}}
    if tag == 0x03:
        return {"amount": amount, "target": {"tagged_key": {
            "key": reader.need(32).hex(),
            "view_tag": reader.need(1).hex(),
        }}}
    raise ChainError(f"unknown Monero transaction output type: {tag}")
