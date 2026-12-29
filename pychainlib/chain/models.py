"""Network answers as plain objects (every amount is an integer in the smallest units)."""

from dataclasses import dataclass, field


# ------------------------------------------------------------------ shared by every chain

@dataclass(frozen=True, slots=True)
class Transfer:
    """Address-history row. delta is smallest units; Bitcoin includes the fee, ETH and TRON do not.

    counterparty is None for Bitcoin. timestamp is Unix seconds. block_number is None until mined.
    """

    tx_hash: str
    delta: int
    counterparty: str | None
    timestamp: int | None
    block_number: int | None
    success: bool
    source: str


@dataclass(frozen=True, slots=True)
class BtcConfirmation:
    """Bitcoin confirmation. Once in a block, the transfer succeeded."""

    tx_hash: str
    block_number: int
    fee: int = 0
    success: bool = True


# ------------------------------------------------------------------ EVM

@dataclass(frozen=True, slots=True)
class FeeSuggestion:
    """EIP-1559 gas prices, wei per gas."""

    base_fee: int
    max_priority_fee_per_gas: int
    max_fee_per_gas: int              # 2 × baseFee + tip


@dataclass(frozen=True, slots=True)
class TokenInfo:
    address: str
    symbol: str
    decimals: int


@dataclass(frozen=True, slots=True)
class EvmReceipt:
    """Mined receipt. success=False means reverted; gas was still charged."""

    tx_hash: str
    success: bool
    block_number: int
    gas_used: int
    effective_gas_price: int
    sender: str
    logs: list = field(default_factory=list, repr=False)

    @property
    def fee(self) -> int:
        """gasUsed × effectiveGasPrice."""
        return self.gas_used * self.effective_gas_price


@dataclass(frozen=True, slots=True)
class EthTransaction:
    """Native ETH transfer from an indexer. value_wei is wei. Not a token or internal transfer."""

    tx_hash: str
    sender: str
    recipient: str | None
    value_wei: int
    timestamp: int | None
    success: bool
    block_number: int | None
    source: str


@dataclass(frozen=True, slots=True)
class TokenTransfer:
    """One token Transfer event."""

    block_number: int
    tx_hash: str
    sender: str
    recipient: str
    amount: int


# ------------------------------------------------------------------ Bitcoin

@dataclass(frozen=True, slots=True)
class BtcBalance:
    confirmed: int
    unconfirmed: int                  # mempool; can be negative
    tx_count: int


@dataclass(frozen=True, slots=True)
class BtcTxMove:
    """Input or output. address is None for coinbase."""

    address: str | None
    value_sats: int


@dataclass(frozen=True, slots=True)
class BtcTransaction:
    """Esplora transaction. fee_sats is the whole tx fee. Mempool rows have empty height and time."""

    txid: str
    confirmed: bool
    block_height: int | None
    block_time: int | None
    fee_sats: int
    source: str
    inputs: tuple[BtcTxMove, ...] = ()
    outputs: tuple[BtcTxMove, ...] = ()


@dataclass(frozen=True, slots=True)
class BtcHistoryItem:
    txid: str
    block_height: int | None          # None while in mempool
    delta: int
    fee: int


@dataclass(frozen=True, slots=True)
class BtcTxStatus:
    confirmed: bool
    block_height: int | None


# ------------------------------------------------------------------ TRON

@dataclass(frozen=True, slots=True)
class TronTransfer:
    """Direct TRX transfer. value_sun is sun. Internal contract transfers are omitted."""

    tx_hash: str
    sender: str
    recipient: str
    value_sun: int
    timestamp: int | None
    success: bool
    block_number: int | None
    source: str


@dataclass(frozen=True, slots=True)
class TronTokenTransfer:
    """TRC-20 transfer. amount is token units. contract is Base58."""

    tx_hash: str
    sender: str
    recipient: str
    amount: int
    contract: str
    timestamp: int | None
    success: bool
    block_number: int | None
    source: str


@dataclass(frozen=True, slots=True)
class TronReceipt:
    """Mined TRON receipt. fee_sun is the amount actually burned."""

    tx_hash: str
    success: bool
    block_number: int
    fee_sun: int
    bandwidth: int

    @property
    def fee(self) -> int:
        """Same as fee_sun."""
        return self.fee_sun
