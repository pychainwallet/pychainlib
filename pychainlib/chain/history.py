"""Walk chain.history indexers in order. Newest transfers first."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass

from ..exceptions import ChainError
from .config import EvmChain, Token, TronChain
from .indexers.base import SOURCE_ERRORS, first_found
from .models import EthTransaction, TronTokenTransfer, TronTransfer


async def eth_transactions(transport, chain: EvmChain, address: str) -> list[EthTransaction]:
    """Native ETH transfers, newest first."""
    return await first_found(
        chain.history, lambda source: source.transactions(transport, address), "ETH history")


async def token_transactions(transport, chain: EvmChain, token: Token,
                             address: str) -> list[EthTransaction]:
    """ERC-20 transfers. value_wei is token units."""
    return await first_found(
        chain.history, lambda source: source.token_transactions(transport, address, token),
        f"history of {token.symbol}")


@dataclass(frozen=True, slots=True)
class TokenHistoryBatch:
    """Lists keyed by contract, and the contracts the indexer never managed to answer for."""

    items: dict[str, list[EthTransaction]]
    failed: frozenset[str]


async def address_token_transactions(transport, chain: EvmChain, address: str,
                                     tokens: Sequence[Token] | None = None) -> TokenHistoryBatch:
    """ERC-20 history keyed by lowercase contract. Empty batch is not success; try the next source."""
    if not chain.history:
        raise ChainError(f"token history: the {chain.name} network has no transaction indexer")
    failures: list[str] = []
    last = len(chain.history) - 1
    for number, source in enumerate(chain.history):
        if tokens and not source.batch_tokens:
            return await _per_contract(transport, source, address, tokens, failures)
        try:
            found = await source.address_token_transactions(transport, address)
        except SOURCE_ERRORS as err:
            failures.append(f"{source.name}: {type(err).__name__}")
            continue
        if found or number == last:
            return TokenHistoryBatch(found, frozenset())
    raise ChainError("token history: " + "; ".join(failures))


async def _per_contract(transport, source, address: str, tokens: Sequence[Token],
                        failures: list[str]) -> TokenHistoryBatch:
    async def one(token: Token):
        try:
            return token.address.lower(), await source.token_transactions(transport, address, token), None
        except SOURCE_ERRORS as err:
            return token.address.lower(), [], type(err).__name__

    items: dict[str, list[EthTransaction]] = {}
    failed: set[str] = set()
    for contract, txs, err in await asyncio.gather(*(one(token) for token in tokens)):
        if err is None:
            items[contract] = txs
        else:
            failed.add(contract)
            failures.append(f"{source.name} {contract}: {err}")
    if failed and not items:
        raise ChainError("token history: " + "; ".join(failures))
    return TokenHistoryBatch(items, frozenset(failed))


async def tron_transfers(transport, chain: TronChain, address: str) -> list[TronTransfer]:
    """Direct TRX transfers."""
    return await first_found(
        chain.history, lambda source: source.transfers(transport, address), "TRX history")


async def tron_token_transfers(transport, chain: TronChain, address: str) -> list[TronTokenTransfer]:
    """Every TRC-20 of the address as one list."""
    return await first_found(
        chain.history, lambda source: source.token_transfers(transport, address), "TRC-20 history")
