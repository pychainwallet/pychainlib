"""ChainClient protocol. Balances are integers in the smallest units. Transfer building is not part of the protocol."""

from __future__ import annotations

import functools
import inspect
from decimal import InvalidOperation
from typing import Any, Protocol, runtime_checkable

from ..exceptions import ChainError, CryptoLibError
from .models import Transfer


@runtime_checkable
class Confirmation(Protocol):
    """A transfer in a block: EvmReceipt, TronReceipt, BtcConfirmation."""

    tx_hash: str
    success: bool
    block_number: int

    @property
    def fee(self) -> int: ...


@runtime_checkable
class ChainClient(Protocol):
    chain: Any

    async def get_balance(self, address: str) -> int: ...

    async def get_transfers(self, address: str) -> list[Transfer]: ...

    async def broadcast(self, signed: Any) -> str: ...

    async def wait_for_confirmation(self, tx_id: str) -> Confirmation: ...

    async def is_known(self, tx_id: str) -> bool: ...

    async def transfer_seen(self, tx_id: str) -> bool | None: ...

    async def aclose(self) -> None: ...


def delta_for(address: str, sender: str | None, recipient: str | None, amount: int,
              *, case_insensitive: bool) -> int:
    """Balance delta for address: incoming +, outgoing −, self-transfer 0."""
    def same(other: str | None) -> bool:
        if other is None:
            return False
        return other.lower() == address.lower() if case_insensitive else other == address

    return (amount if same(recipient) else 0) - (amount if same(sender) else 0)


#: Malformed server payload, not a local bug.
_MALFORMED = (TypeError, KeyError, AttributeError, IndexError, ValueError, InvalidOperation)


def answers_as_chain_errors(cls):
    """Wrap public async methods: malformed responses become ChainError. CryptoLibError is left as-is."""
    for name, method in list(vars(cls).items()):
        if name.startswith("_") or not inspect.iscoroutinefunction(method):
            continue
        setattr(cls, name, _wrapped(cls.__name__, name, method))
    return cls


def _wrapped(owner: str, name: str, method):
    @functools.wraps(method)
    async def call(*args, **kwargs):
        try:
            return await method(*args, **kwargs)
        except CryptoLibError:
            raise
        except _MALFORMED as err:
            raise ChainError(f"{owner}.{name}: server response is not in the expected format ({type(err).__name__}: {err})") from err

    return call
