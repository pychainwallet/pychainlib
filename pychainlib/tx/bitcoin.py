"""Bitcoin P2WPKH build and BIP-143 signing. Fee is inputs minus outputs."""

import math
from collections.abc import Sequence
from dataclasses import dataclass

from ..crypto import SECP256K1
from ..crypto.hashes import double_sha256, hash160
from ..crypto.keys import PrivateKey, require_private_key
from ..crypto.signatures import EcdsaSignature
from ..encoding.base58 import b58check_decode
from ..encoding.bech32 import decode_segwit_address
from ..exceptions import EncodingError, InsufficientFundsError, UnsupportedOperationError
from ..networks.bitcoin import Bitcoin
from .units import AmountError

#: RBF, BIP-125.
SEQUENCE_RBF = 0xFFFFFFFD
SIGHASH_ALL = 1

# Sizes used to estimate vsize (a P2WPKH input):
_INPUT_BASE_SIZE = 41          # outpoint 36 + scriptSig length 1 (empty) + sequence 4
_INPUT_WITNESS_SIZE = 108      # item count 1 + (1 + 72-byte signature at most) + (1 + 33-byte key)


def le32(value: int) -> bytes:
    return value.to_bytes(4, "little")


def le64(value: int) -> bytes:
    return value.to_bytes(8, "little")


def varint(n: int) -> bytes:
    """Bitcoin CompactSize."""
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def push(data: bytes) -> bytes:
    return varint(len(data)) + data


def address_to_script(address: str, network: type[Bitcoin] | Bitcoin = Bitcoin) -> bytes:
    """Address to scriptPubKey. Checksum is verified."""
    if address.lower().startswith(network.HRP + "1"):
        version, program = decode_segwit_address(network.HRP, address)
        opcode = 0x00 if version == 0 else 0x50 + version
        return bytes([opcode, len(program)]) + program
    payload = b58check_decode(address)
    if len(payload) != 21:
        raise EncodingError("invalid Base58 address length")
    if payload[0] == network.P2PKH_VERSION:
        return b"\x76\xa9\x14" + payload[1:] + b"\x88\xac"
    if payload[0] == network.P2SH_VERSION:
        return b"\xa9\x14" + payload[1:] + b"\x87"
    raise EncodingError(f"address is not from the {network.name} network")


def p2wpkh_script(public_key_hash: bytes) -> bytes:
    return b"\x00\x14" + public_key_hash


def dust_threshold(script: bytes) -> int:
    """Bitcoin Core dust threshold: spend cost of this output at 3 sat/vB."""
    output_size = 8 + len(push(script))
    is_witness = script[0] in (0x00, *range(0x51, 0x61)) and len(script) == script[1] + 2
    return (output_size + (67 if is_witness else 148)) * 3


@dataclass(frozen=True, slots=True)
class Utxo:
    """UTXO. value is satoshis."""

    txid: str
    vout: int
    value: int


@dataclass(frozen=True, slots=True)
class TxOutput:
    value: int
    script: bytes
    address: str = ""


def estimate_vsize(input_count: int, output_scripts: list[bytes]) -> int:
    """vsize estimate before signing. Signature is assumed 72 bytes."""
    base = (4 + len(varint(input_count)) + _INPUT_BASE_SIZE * input_count
            + len(varint(len(output_scripts))) + sum(8 + len(push(s)) for s in output_scripts) + 4)
    witness = 2 + _INPUT_WITNESS_SIZE * input_count          # marker + flag
    return math.ceil((base * 4 + witness) / 4)


@dataclass(frozen=True, slots=True)
class UnsignedBitcoinTransaction:
    """Unsigned P2WPKH transaction."""

    inputs: tuple[Utxo, ...]
    outputs: tuple[TxOutput, ...]
    version: int = 2
    locktime: int = 0
    sequence: int | tuple[int, ...] = SEQUENCE_RBF     # one value, or one per input

    def _sequence(self, index: int) -> int:
        return self.sequence[index] if isinstance(self.sequence, tuple) else self.sequence

    @property
    def total_in(self) -> int:
        return sum(u.value for u in self.inputs)

    @property
    def total_out(self) -> int:
        return sum(o.value for o in self.outputs)

    @property
    def fee(self) -> int:
        """inputs − outputs, satoshis."""
        return self.total_in - self.total_out

    def _outpoint(self, utxo: Utxo) -> bytes:
        # Display txid is reversed relative to the on-wire bytes.
        return bytes.fromhex(utxo.txid)[::-1] + le32(utxo.vout)

    def _serialize_outputs(self) -> bytes:
        return b"".join(le64(o.value) + push(o.script) for o in self.outputs)

    def serialize(self, witnesses: tuple[tuple[bytes, ...], ...] | None = None) -> bytes:
        """Serialize. Without witnesses this is the txid preimage."""
        parts = [le32(self.version)]
        if witnesses is not None:
            parts.append(b"\x00\x01")
        parts.append(varint(len(self.inputs)))
        parts += [self._outpoint(u) + push(b"") + le32(self._sequence(i)) for i, u in enumerate(self.inputs)]
        parts.append(varint(len(self.outputs)))
        parts.append(self._serialize_outputs())
        if witnesses is not None:
            parts += [varint(len(w)) + b"".join(push(item) for item in w) for w in witnesses]
        parts.append(le32(self.locktime))
        return b"".join(parts)

    def sighash(self, index: int, public_key_hash: bytes) -> bytes:
        """BIP-143 sighash for input index. Includes the UTXO amount."""
        utxo = self.inputs[index]
        hash_prevouts = double_sha256(b"".join(self._outpoint(u) for u in self.inputs))
        hash_sequence = double_sha256(b"".join(le32(self._sequence(i)) for i in range(len(self.inputs))))
        hash_outputs = double_sha256(self._serialize_outputs())
        script_code = b"\x76\xa9\x14" + public_key_hash + b"\x88\xac"   # P2PKH scriptCode
        preimage = (le32(self.version) + hash_prevouts + hash_sequence + self._outpoint(utxo)
                    + push(script_code) + le64(utxo.value) + le32(self._sequence(index))
                    + hash_outputs + le32(self.locktime) + le32(SIGHASH_ALL))
        return double_sha256(preimage)

    def sign(self, private_key: PrivateKey) -> "SignedBitcoinTransaction":
        """Sign every input with one key."""
        return self.sign_inputs([private_key] * len(self.inputs))

    def sign_inputs(self, keys: Sequence[PrivateKey]) -> "SignedBitcoinTransaction":
        """keys[i] signs inputs[i]. Witness is [DER ‖ 01, pubkey]."""
        if len(keys) != len(self.inputs):
            raise UnsupportedOperationError(
                f"{len(keys)} keys but {len(self.inputs)} inputs: each input needs its own key")
        witnesses = []
        for index, key in enumerate(keys):
            require_private_key(key, SECP256K1)
            public_key = key.public_key.compressed
            digest = self.sighash(index, hash160(public_key))
            witnesses.append((key.sign_digest(digest).to_der() + bytes([SIGHASH_ALL]), public_key))
        return SignedBitcoinTransaction(self, tuple(witnesses))


@dataclass(frozen=True, slots=True)
class SignedBitcoinTransaction:
    unsigned: UnsignedBitcoinTransaction
    witnesses: tuple[tuple[bytes, ...], ...]

    @property
    def raw(self) -> bytes:
        return self.unsigned.serialize(self.witnesses)

    @property
    def raw_hex(self) -> str:
        return self.raw.hex()

    @property
    def txid(self) -> str:
        """double SHA-256 of the non-witness serialization, byte-reversed."""
        return double_sha256(self.unsigned.serialize())[::-1].hex()

    @property
    def weight(self) -> int:
        return len(self.unsigned.serialize()) * 3 + len(self.raw)

    @property
    def vsize(self) -> int:
        return math.ceil(self.weight / 4)

    @property
    def fee(self) -> int:
        return self.unsigned.fee

    def verify(self) -> bool:
        """Verify each input against its BIP-143 hash."""
        from ..crypto.curves.secp256k1 import SECP256K1
        for index, (sig_with_type, public_key) in enumerate(self.witnesses):
            digest = self.unsigned.sighash(index, hash160(public_key))
            if not SECP256K1.verify_digest(public_key, digest, EcdsaSignature.from_der(sig_with_type[:-1])):
                return False
        return True


def build_transfer(utxos: list[Utxo], recipient: str, amount: int, fee_rate: float,
                   change_address: str, network: type[Bitcoin] | Bitcoin = Bitcoin) -> UnsignedBitcoinTransaction:
    """Build a transfer of amount satoshis. fee_rate is sat/vB. Change must be P2WPKH. Largest UTXOs first."""
    recipient_script = address_to_script(recipient, network)
    change_script = address_to_script(change_address, network)
    if change_script[:2] != b"\x00\x14":
        raise UnsupportedOperationError("change is supported only to a P2WPKH address (bc1q…)")
    if amount < dust_threshold(recipient_script):
        raise AmountError(f"amount {amount} sat is below the dust threshold of {dust_threshold(recipient_script)} sat")
    if fee_rate <= 0:
        raise AmountError("the fee rate must be greater than zero")

    selected: list[Utxo] = []
    for utxo in sorted(utxos, key=lambda u: u.value, reverse=True):
        selected.append(utxo)
        total = sum(u.value for u in selected)

        fee_with_change = math.ceil(estimate_vsize(len(selected), [recipient_script, change_script]) * fee_rate)
        change = total - amount - fee_with_change
        if change >= dust_threshold(change_script):
            outputs = (TxOutput(amount, recipient_script, recipient), TxOutput(change, change_script, change_address))
            return UnsignedBitcoinTransaction(tuple(selected), outputs)

        fee_without_change = math.ceil(estimate_vsize(len(selected), [recipient_script]) * fee_rate)
        if total - amount >= fee_without_change:
            return UnsignedBitcoinTransaction(tuple(selected), (TxOutput(amount, recipient_script, recipient),))

    total = sum(u.value for u in utxos)
    raise InsufficientFundsError(f"not enough: the UTXOs hold {total} sat, need {amount} + fee")


def max_transfer_amount(utxos: Sequence[Utxo], recipient: str, fee_rate: float,
                        network: type[Bitcoin] | Bitcoin = Bitcoin) -> int:
    """Max sendable by spending every UTXO with no change."""
    script = address_to_script(recipient, network)
    total = sum(item.value for item in utxos)
    fee = math.ceil(estimate_vsize(len(utxos), [script]) * fee_rate)
    amount = total - fee
    if amount < dust_threshold(script):
        raise InsufficientFundsError(
            f"after a fee of {fee} sat, {max(amount, 0)} sat is left — below the dust threshold")
    return amount
