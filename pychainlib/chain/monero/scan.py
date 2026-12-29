"""Monero scan snapshot. to_bytes includes one-time secrets. SECRET."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace


SCAN_FORMAT = 1


@dataclass(frozen=True, slots=True)
class MoneroOutput:
    """Found output. amount is atomic units (1 XMR = 10^12). one_time_secret is SECRET."""

    tx_hash: str
    height: int | None
    output_index: int
    global_index: int | None
    amount: int
    account: int
    subaddress: int
    address: str
    public_key: str
    key_image: str
    spent: bool
    unlocked: bool
    confirmed: bool
    coinbase: bool
    timestamp: int | None
    one_time_secret: bytes = field(repr=False)
    spent_tx_hash: str = ""
    spent_height: int | None = None
    spent_timestamp: int | None = None
    spent_fee: int = 0
    unlock_time: int = 0

    def to_dict(self, include_secrets: bool = False) -> dict:
        data = {
            "tx_hash": self.tx_hash,
            "height": self.height,
            "output_index": self.output_index,
            "global_index": self.global_index,
            "amount": self.amount,
            "account": self.account,
            "subaddress": self.subaddress,
            "address": self.address,
            "public_key": self.public_key,
            "key_image": self.key_image,
            "spent": self.spent,
            "unlocked": self.unlocked,
            "confirmed": self.confirmed,
            "coinbase": self.coinbase,
            "timestamp": self.timestamp,
            "spent_tx_hash": self.spent_tx_hash,
            "spent_height": self.spent_height,
            "spent_timestamp": self.spent_timestamp,
            "spent_fee": self.spent_fee,
            "unlock_time": self.unlock_time,
        }
        if include_secrets:
            data["one_time_secret"] = self.one_time_secret.hex()
        return data


@dataclass(frozen=True, slots=True)
class MoneroTransfer:
    """One transfer: received and spent in this tx."""

    tx_hash: str
    height: int | None
    received: int
    spent: int
    timestamp: int | None
    confirmed: bool
    fee: int = 0

    @property
    def delta(self) -> int:
        return self.received - self.spent


@dataclass(frozen=True, slots=True)
class MoneroConfirmation:
    """Mined Monero tx. Once in a block, it succeeded."""

    tx_hash: str
    block_number: int
    fee: int = 0
    success: bool = True


@dataclass(frozen=True, slots=True)
class MoneroScan:
    """refresh result. Pass back into the next refresh. outputs includes spent ones."""

    primary_address: str
    restore_height: int
    height: int
    block_hash: str
    lookahead_accounts: int
    lookahead_subaddresses: int
    outputs: tuple[MoneroOutput, ...] = ()

    @property
    def balance(self) -> int:
        """Unspent outputs, including locked ones."""
        return sum(item.amount for item in self.outputs if not item.spent)

    @property
    def unlocked_balance(self) -> int:
        """Unlocked unspent outputs."""
        return sum(item.amount for item in self.outputs if not item.spent and item.unlocked)

    def transfers(self) -> list[MoneroTransfer]:
        """Incoming on the creating tx, outgoing on the spending tx."""
        incoming: dict[str, dict] = {}
        outgoing: dict[str, dict] = {}
        for item in self.outputs:
            row = incoming.setdefault(item.tx_hash, {
                "height": item.height,
                "received": 0,
                "timestamp": item.timestamp,
                "confirmed": item.confirmed,
            })
            row["received"] += item.amount
            if not item.spent_tx_hash:
                continue
            spent = outgoing.setdefault(item.spent_tx_hash, {
                "height": item.spent_height,
                "spent": 0,
                "timestamp": item.spent_timestamp,
                "confirmed": item.spent_height is not None,
                "fee": item.spent_fee,
            })
            spent["spent"] += item.amount
        result = [
            MoneroTransfer(
                tx_hash=tx_hash,
                height=row["height"],
                received=row["received"],
                spent=0,
                timestamp=row["timestamp"],
                confirmed=row["confirmed"],
            )
            for tx_hash, row in incoming.items()
        ]
        result.extend(
            MoneroTransfer(
                tx_hash=tx_hash,
                height=row["height"],
                received=0,
                spent=row["spent"],
                timestamp=row["timestamp"],
                confirmed=row["confirmed"],
                fee=row["fee"],
            )
            for tx_hash, row in outgoing.items()
        )
        result.sort(key=lambda item: (item.height is None, item.height or 0, item.tx_hash, item.spent))
        return result

    def to_bytes(self) -> bytes:
        """Snapshot bytes. Includes output secrets. SECRET."""
        payload = {
            "format": SCAN_FORMAT,
            "primary_address": self.primary_address,
            "restore_height": self.restore_height,
            "height": self.height,
            "block_hash": self.block_hash,
            "lookahead_accounts": self.lookahead_accounts,
            "lookahead_subaddresses": self.lookahead_subaddresses,
            "outputs": [item.to_dict(include_secrets=True) for item in self.outputs],
        }
        return json.dumps(payload, separators=(",", ":")).encode()

    @classmethod
    def from_bytes(cls, data: bytes) -> "MoneroScan":
        raw = json.loads(data.decode())
        if raw.get("format") != SCAN_FORMAT:
            raise ValueError("unknown Monero snapshot format")
        outputs = tuple(
            MoneroOutput(
                tx_hash=item["tx_hash"],
                height=item["height"],
                output_index=item["output_index"],
                global_index=item["global_index"],
                amount=item["amount"],
                account=item["account"],
                subaddress=item["subaddress"],
                address=item["address"],
                public_key=item["public_key"],
                key_image=item["key_image"],
                spent=item["spent"],
                unlocked=item["unlocked"],
                confirmed=item["confirmed"],
                coinbase=item["coinbase"],
                timestamp=item["timestamp"],
                one_time_secret=bytes.fromhex(item["one_time_secret"]),
                spent_tx_hash=str(item.get("spent_tx_hash") or ""),
                spent_height=item.get("spent_height"),
                spent_timestamp=item.get("spent_timestamp"),
                spent_fee=int(item.get("spent_fee") or 0),
                unlock_time=int(item.get("unlock_time") or 0),
            )
            for item in raw["outputs"]
        )
        return cls(
            primary_address=raw["primary_address"],
            restore_height=raw["restore_height"],
            height=raw["height"],
            block_hash=raw["block_hash"],
            lookahead_accounts=raw["lookahead_accounts"],
            lookahead_subaddresses=raw["lookahead_subaddresses"],
            outputs=outputs,
        )

    def without_unconfirmed(self) -> "MoneroScan":
        return replace(self, outputs=tuple(item for item in self.outputs if item.confirmed))

    def __repr__(self) -> str:
        return (f"MoneroScan(height={self.height}, outputs={len(self.outputs)}, "
                f"unlocked={self.unlocked_balance})")
