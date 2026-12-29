"""Offline TRON protobuf transfer. txID = SHA-256(raw_data). Default expiration is block time + 10 hours."""

from dataclasses import dataclass, field

from ..addresses.tron import TronAddressEncoder
from ..crypto.curves.secp256k1 import SECP256K1
from ..crypto.hashes import sha256
from ..crypto.keys import PrivateKey, PublicKey, require_private_key
from ..crypto.signatures import EcdsaSignature
from ..encoding.base58 import b58check_decode, b58check_encode
from ..exceptions import EncodingError, InvalidSignatureError

_ADDRESSES = TronAddressEncoder()

#: type_url of a protobuf Any. The node expects this string in TransferContract.
TRANSFER_TYPE_URL = "type.googleapis.com/protocol.TransferContract"
#: A contract call. A TRC-20 transfer is this, not a TRX transfer.
TRIGGER_TYPE_URL = "type.googleapis.com/protocol.TriggerSmartContract"
#: ContractType.TriggerSmartContract in protocol.proto.
TRIGGER_CONTRACT_TYPE = 31

#: Trust Wallet Core: the default expiration when the caller did not set one.
EXPIRATION_MS = 10 * 60 * 60 * 1000

#: java-tron adds this to the size of the signed transaction when it counts Bandwidth.
MAX_RESULT_SIZE_IN_TX = 64


def address_bytes(address: str) -> bytes:
    """T… or hex 41… (21 bytes), or 20 bytes with no prefix → 21 bytes with 0x41."""
    if _ADDRESSES.is_valid(address):
        return b58check_decode(address)
    try:
        raw = bytes.fromhex(address.removeprefix("0x"))
    except ValueError as err:
        raise EncodingError(f"invalid TRON address: {address!r}") from err
    if len(raw) == 20:
        raw = bytes([0x41]) + raw
    if len(raw) == 21 and raw[0] == 0x41:
        return raw
    raise EncodingError(f"invalid TRON address: {address!r}")


def address_base58(address: str) -> str:
    return b58check_encode(address_bytes(address))


def block_reference(block_id: str) -> tuple[bytes, bytes]:
    """TAPOS from blockID: last 2 bytes of the number, then 8 bytes of the hash."""
    try:
        raw = bytes.fromhex(block_id.removeprefix("0x"))
    except ValueError as err:
        raise EncodingError(f"blockID is not hex: {err}") from err
    if len(raw) < 16:
        raise EncodingError("blockID is shorter than 16 bytes")
    return raw[6:8], raw[8:16]


def _varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("a transaction protobuf field is never negative")
    out = bytearray()
    while True:
        piece = value & 0x7F
        value >>= 7
        if value:
            out.append(piece | 0x80)
        else:
            out.append(piece)
            return bytes(out)


def _tag(field_number: int, wire: int) -> bytes:
    return _varint((field_number << 3) | wire)


def _length_delimited(field_number: int, data: bytes) -> bytes:
    return _tag(field_number, 2) + _varint(len(data)) + data


def _varint_field(field_number: int, value: int) -> bytes:
    return _tag(field_number, 0) + _varint(value)


def _trigger_parameter(owner: bytes, contract: bytes, call_value: int, data: bytes) -> bytes:
    """protobuf TriggerSmartContract. data is ABI."""
    body = _length_delimited(1, owner) + _length_delimited(2, contract)
    if call_value:
        body += _varint_field(3, call_value)
    body += _length_delimited(4, data)
    packed = _length_delimited(1, TRIGGER_TYPE_URL.encode()) + _length_delimited(2, body)
    return _varint_field(1, TRIGGER_CONTRACT_TYPE) + _length_delimited(2, packed)


def _transfer_parameter(owner: bytes, recipient: bytes, amount: int) -> bytes:
    """protobuf TransferContract."""
    body = _length_delimited(1, owner) + _length_delimited(2, recipient) + _varint_field(3, amount)
    packed = _length_delimited(1, TRANSFER_TYPE_URL.encode()) + _length_delimited(2, body)
    return _varint_field(1, 1) + _length_delimited(2, packed)


def signed_transaction_bytes(raw_data: bytes, signature: bytes) -> bytes:
    """Transaction bytes: raw_data and one signature."""
    return _length_delimited(1, raw_data) + _length_delimited(2, signature)


def bandwidth_points(raw_data: bytes) -> int:
    """Bandwidth points: signed size with a 65-byte signature plus MAX_RESULT_SIZE_IN_TX."""
    return len(signed_transaction_bytes(raw_data, b"\x00" * 65)) + MAX_RESULT_SIZE_IN_TX


@dataclass(frozen=True, slots=True)
class TronTransaction:
    """Unsigned TRX transfer or contract call. Amounts are sun. fee_sun is not in the signed bytes."""

    owner: str
    to: str
    amount: int
    ref_block_bytes: bytes
    ref_block_hash: bytes
    expiration: int
    timestamp: int
    fee_sun: int = 0
    bandwidth: int = 0
    activation_fee_sun: int = 0
    data: bytes = b""
    fee_limit: int = 0

    def __post_init__(self) -> None:
        if not _ADDRESSES.is_valid(self.owner):
            raise EncodingError(f"invalid sender address: {self.owner!r}")
        if not _ADDRESSES.is_valid(self.to):
            raise EncodingError(f"invalid recipient address: {self.to!r}")
        if self.data:
            if self.amount < 0:
                raise ValueError("call_value cannot be negative")
            if self.fee_limit <= 0:
                raise ValueError("a contract call must have a fee cap")
        elif self.amount <= 0:
            raise ValueError("the transfer amount must be greater than zero")
        if len(self.ref_block_bytes) != 2 or len(self.ref_block_hash) != 8:
            raise ValueError("block reference: 2 bytes of the number and 8 bytes of the hash")
        if self.timestamp <= 0 or self.expiration <= self.timestamp:
            raise ValueError("the transaction expiration must be later than its timestamp")
        for name in ("fee_sun", "bandwidth", "activation_fee_sun", "fee_limit"):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} cannot be negative")

    def raw_data(self) -> bytes:
        """raw_data bytes. txID and the signature cover these."""
        owner = address_bytes(self.owner)
        target = address_bytes(self.to)
        if self.data:
            contract = _trigger_parameter(owner, target, self.amount, self.data)
        else:
            contract = _transfer_parameter(owner, target, self.amount)
        raw = (
            _length_delimited(1, self.ref_block_bytes)
            + _length_delimited(4, self.ref_block_hash)
            + _varint_field(8, self.expiration)
            + _length_delimited(11, contract)
            + _varint_field(14, self.timestamp)
        )
        if self.fee_limit:
            raw += _varint_field(18, self.fee_limit)
        return raw

    @property
    def txid(self) -> str:
        return sha256(self.raw_data()).hex()

    def sign(self, private_key: PrivateKey) -> "SignedTronTransaction":
        """Sign locally. Key must match owner."""
        require_private_key(private_key, SECP256K1)
        if _ADDRESSES.encode(private_key.public_key) != self.owner:
            raise InvalidSignatureError("the key does not belong to the sender address")
        digest = sha256(self.raw_data())
        signature = private_key.sign_digest(digest)
        return SignedTronTransaction(transaction=self, signature=signature, txid=digest.hex())


@dataclass(frozen=True, slots=True)
class SignedTronTransaction:
    """Signed transfer. payload() is the /wallet/broadcasttransaction body."""

    transaction: TronTransaction
    signature: EcdsaSignature = field(repr=False)
    txid: str

    @property
    def raw_data_hex(self) -> str:
        return self.transaction.raw_data().hex()

    def payload(self) -> dict:
        raw = self.transaction
        body = {
            "expiration": raw.expiration,
            "ref_block_bytes": raw.ref_block_bytes.hex(),
            "ref_block_hash": raw.ref_block_hash.hex(),
            "timestamp": raw.timestamp,
        }
        if raw.data:
            value = {
                "data": raw.data.hex(),
                "owner_address": address_bytes(raw.owner).hex(),
                "contract_address": address_bytes(raw.to).hex(),
            }
            if raw.amount:
                value["call_value"] = raw.amount
            contract = {
                "parameter": {"type_url": TRIGGER_TYPE_URL, "value": value},
                "type": "TriggerSmartContract",
            }
            body["fee_limit"] = raw.fee_limit
        else:
            contract = {
                "parameter": {
                    "type_url": TRANSFER_TYPE_URL,
                    "value": {
                        "amount": raw.amount,
                        "owner_address": address_bytes(raw.owner).hex(),
                        "to_address": address_bytes(raw.to).hex(),
                    },
                },
                "type": "TransferContract",
            }
        body["contract"] = [contract]
        return {
            "txID": self.txid,
            "raw_data": body,
            "raw_data_hex": self.raw_data_hex,
            "signature": [self.signature.to_recoverable().hex()],
        }

    def verify(self) -> bool:
        """True if the signature recovers owner."""
        digest = sha256(self.transaction.raw_data())
        if digest.hex() != self.txid:
            return False
        try:
            public = SECP256K1.recover_public_key(digest, self.signature)
        except InvalidSignatureError:
            return False
        return _ADDRESSES.encode(PublicKey(public, SECP256K1)) == self.transaction.owner
