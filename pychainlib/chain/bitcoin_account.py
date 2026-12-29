"""Bitcoin account scan and transfer across receive and change branches. Keys are derived only at sign."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from ..core import CryptoCore
from ..exceptions import ChainError, InsufficientFundsError, InvalidSignatureError
from ..tx.bitcoin import (
    SignedBitcoinTransaction,
    UnsignedBitcoinTransaction,
    Utxo,
    build_transfer,
    max_transfer_amount,
)
from .bitcoin import EsploraClient

#: Empty addresses in a row after which a branch is treated as finished (BIP-44).
DEFAULT_GAP = 20
#: Stop walking past this index. Hitting it sets scan.truncated.
DEFAULT_MAX_INDEX = 200
#: Parallel Esplora GETs. Unbounded gap=20 would send ~40 at once and hit 429.
SCAN_CONCURRENCY = 8
ADDRESS_ATTEMPTS = 3


@dataclass(frozen=True, slots=True)
class BtcAddressInfo:
    """One branch address. sats includes mempool."""

    index: int
    change: bool
    address: str
    sats: int
    tx_count: int

    @property
    def used(self) -> bool:
        return self.tx_count > 0

    def path(self, account: int) -> str:
        return f"m/84'/0'/{account}'/{1 if self.change else 0}/{self.index}"


@dataclass(frozen=True, slots=True)
class BtcAccountScan:
    """Account walk result. receive_address is the first unused receive address."""

    account_index: int
    receive: tuple[BtcAddressInfo, ...]
    change: tuple[BtcAddressInfo, ...]
    receive_address: str
    total_sats: int
    #: Walk hit max_index; later addresses may be missing from the sum.
    truncated: bool = False

    def history_addresses(self) -> list[str]:
        """Used addresses, or the one receive address if the account is empty."""
        used = [spot.address for spot in (*self.receive, *self.change) if spot.used]
        return used or [self.receive_address]

    def funded(self) -> list[BtcAddressInfo]:
        return [spot for spot in (*self.receive, *self.change) if spot.sats > 0]


async def scan_account(client: EsploraClient, core: CryptoCore, account: int = 0, *,
                       gap: int = DEFAULT_GAP, max_index: int = DEFAULT_MAX_INDEX) -> BtcAccountScan:
    """Walk both branches. Stops after `gap` unused addresses. Hitting max_index sets truncated."""
    limit = max_index
    gate = asyncio.Semaphore(SCAN_CONCURRENCY)
    receive, change = await asyncio.gather(
        _walk(client, core, account, False, gap, limit, gate),
        _walk(client, core, account, True, gap, limit, gate),
    )
    free = next((spot for spot in receive if not spot.used), None)
    shown_receive = _visible(receive)
    if free is not None:
        receive_address = free.address
    elif shown_receive:
        receive_address = shown_receive[-1].address
    else:
        receive_address = core.account("btc", account, index=0).address
    total = sum(spot.sats for spot in (*receive, *change))
    truncated = any(_hit_limit(branch, gap, limit) for branch in (receive, change))
    return BtcAccountScan(account, shown_receive, _visible(change), receive_address, total, truncated)


def _hit_limit(spots: tuple[BtcAddressInfo, ...], gap: int, limit: int) -> bool:
    """True if the branch stopped at the limit rather than at `gap` unused addresses."""
    if len(spots) < limit:
        return False
    tail = spots[-gap:]
    return not (len(tail) == gap and all(not spot.used for spot in tail))


async def _details(client: EsploraClient, address: str, gate: asyncio.Semaphore):
    """Balance of one address, with retries and a concurrency slot."""
    for attempt in range(1, ADDRESS_ATTEMPTS + 1):
        try:
            async with gate:
                return await client.get_balance_details(address)
        except ChainError:
            if attempt == ADDRESS_ATTEMPTS:
                raise
            await asyncio.sleep(0.3 * attempt)


async def _walk(client: EsploraClient, core: CryptoCore, account: int, change: bool,
                gap: int, limit: int, gate: asyncio.Semaphore) -> tuple[BtcAddressInfo, ...]:
    spots: list[BtcAddressInfo] = []
    index = 0
    unused_run = 0
    while unused_run < gap and index < limit:
        count = min(gap - unused_run, limit - index)
        indexes = range(index, index + count)
        derived = [core.account("btc", account, index=i, change=change).address for i in indexes]
        details = await asyncio.gather(*(_details(client, address, gate) for address in derived))
        for i, address, balance in zip(indexes, derived, details):
            spot = BtcAddressInfo(i, change, address, balance.confirmed + balance.unconfirmed,
                                  balance.tx_count)
            spots.append(spot)
            unused_run = 0 if spot.used else unused_run + 1
            if unused_run >= gap:
                break
        index += count
    return tuple(spots)


def _visible(spots: tuple[BtcAddressInfo, ...]) -> tuple[BtcAddressInfo, ...]:
    """Used addresses plus the first unused one."""
    used = [spot for spot in spots if spot.used]
    free = next((spot for spot in spots if not spot.used), None)
    if free is None:
        return tuple(used)
    return tuple(sorted([*used, free], key=lambda spot: spot.index))


@dataclass(frozen=True, slots=True)
class AccountTransfer:
    """Unsigned account transfer. inputs_paths[i] is (change, index) for input i."""

    unsigned: UnsignedBitcoinTransaction
    inputs_paths: tuple[tuple[bool, int], ...]
    change_address: str
    fee_rate: int
    scan: BtcAccountScan


async def build_account_transfer(client: EsploraClient, core: CryptoCore, account: int,
                                 to: str, amount: int | None, *, scan: BtcAccountScan | None = None,
                                 gap: int = DEFAULT_GAP, target_blocks: int = 3) -> AccountTransfer:
    """Spend confirmed UTXOs of the account. amount=None sends all. Change goes to …/1/i."""
    if scan is None:
        scan = await scan_account(client, core, account, gap=gap)
    funded = scan.funded()
    lists = await asyncio.gather(*(client.get_utxos(spot.address) for spot in funded))
    utxos: list[Utxo] = []
    owners: dict[tuple[str, int], tuple[bool, int]] = {}
    for spot, found in zip(funded, lists):
        for utxo in found:
            utxos.append(utxo)
            owners[(utxo.txid, utxo.vout)] = (spot.change, spot.index)
    if not utxos:
        if funded:
            raise InsufficientFundsError("there are no confirmed UTXOs, only unconfirmed ones")
        raise InsufficientFundsError("the account has no bitcoin to transfer")
    free = next((spot for spot in scan.change if not spot.used), None)
    if free is not None:
        change_address = free.address
    else:
        next_index = max((spot.index for spot in scan.change), default=-1) + 1
        change_address = core.account("btc", account, index=next_index, change=True).address
    rate = await client.get_fee_rate(target_blocks)
    network = client.chain.network
    if amount is None:
        amount = max_transfer_amount(utxos, to, rate, network)
    unsigned = build_transfer(utxos, to, amount, rate, change_address, network)
    paths = tuple(owners[(item.txid, item.vout)] for item in unsigned.inputs)
    return AccountTransfer(unsigned, paths, change_address, rate, scan)


def sign_account_transfer(core: CryptoCore, account: int,
                          draft: AccountTransfer) -> SignedBitcoinTransaction:
    """Sign each input with its address key and verify."""
    keys = [
        core.account("btc", account, index=index, change=change).private_key
        for change, index in draft.inputs_paths
    ]
    signed = draft.unsigned.sign_inputs(keys)
    if not signed.verify():
        raise InvalidSignatureError("the signature failed the self-check")
    return signed
