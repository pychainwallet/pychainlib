"""EIP-1559 type-2 transaction. Signing hash is keccak256(0x02 ‖ RLP(fields))."""

from dataclasses import dataclass, field

from ..addresses.ethereum import EthereumAddressEncoder
from ..crypto.curves.secp256k1 import SECP256K1
from ..crypto.hashes import keccak256
from ..crypto.keys import PrivateKey, PublicKey, require_private_key
from ..crypto.signatures import EcdsaSignature
from ..exceptions import EncodingError
from .rlp import rlp_encode

_EVM_ADDRESSES = EthereumAddressEncoder()

#: Gas for a simple coin transfer is fixed by the protocol.
NATIVE_TRANSFER_GAS = 21_000


@dataclass(frozen=True, slots=True)
class EvmTransaction:
    """Unsigned EIP-1559 transaction. Amounts are wei."""

    chain_id: int
    nonce: int
    max_priority_fee_per_gas: int
    max_fee_per_gas: int
    gas_limit: int
    to: str
    value: int = 0
    data: bytes = b""

    def __post_init__(self) -> None:
        if not _EVM_ADDRESSES.is_valid(self.to):
            raise EncodingError(f"invalid recipient address: {self.to!r}")
        for name in ("chain_id", "nonce", "max_priority_fee_per_gas", "max_fee_per_gas", "gas_limit", "value"):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} cannot be negative")
        if self.max_priority_fee_per_gas > self.max_fee_per_gas:
            raise ValueError("the tip cannot be higher than the maxFeePerGas cap")

    @property
    def max_fee(self) -> int:
        """gasLimit × maxFeePerGas."""
        return self.gas_limit * self.max_fee_per_gas

    @property
    def max_total_cost(self) -> int:
        """value + max_fee."""
        return self.value + self.max_fee

    def rlp_fields(self) -> list:
        return [
            self.chain_id,
            self.nonce,
            self.max_priority_fee_per_gas,
            self.max_fee_per_gas,
            self.gas_limit,
            bytes.fromhex(self.to.removeprefix("0x")),
            self.value,
            self.data,
            [],                                           # accessList unused
        ]

    def signing_hash(self) -> bytes:
        """keccak256(0x02 ‖ RLP(fields))."""
        return keccak256(b"\x02" + rlp_encode(self.rlp_fields()))

    def sign(self, private_key: PrivateKey) -> "SignedEvmTransaction":
        """Sign locally. Result is ready for eth_sendRawTransaction."""
        require_private_key(private_key, SECP256K1)
        signature = private_key.sign_digest(self.signing_hash())
        raw = b"\x02" + rlp_encode(self.rlp_fields() + [signature.recovery_id, signature.r, signature.s])
        return SignedEvmTransaction(
            transaction=self,
            raw=raw,
            hash=keccak256(raw),
            signature=signature,
            sender=_EVM_ADDRESSES.encode(private_key.public_key),
        )


@dataclass(frozen=True, slots=True)
class SignedEvmTransaction:
    """A signed transaction: the bytes, the hash, the sender."""

    transaction: EvmTransaction
    raw: bytes
    hash: bytes
    signature: EcdsaSignature = field(repr=False)
    sender: str

    @property
    def raw_hex(self) -> str:
        return "0x" + self.raw.hex()

    @property
    def hash_hex(self) -> str:
        return "0x" + self.hash.hex()

    def recover_sender(self) -> str:
        """Recover sender from the signature. Must match .sender."""
        public = SECP256K1.recover_public_key(self.transaction.signing_hash(), self.signature)
        return _EVM_ADDRESSES.encode(PublicKey(public, SECP256K1))
