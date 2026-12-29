"""Async Bitcoin client over Esplora. Nodes have no address→UTXO index."""

import asyncio
import math
import re
import time

from ..exceptions import BroadcastUncertainError, ChainError, NoAnswerError, UnsupportedOperationError
from ..models import Account
from ..tx.bitcoin import SignedBitcoinTransaction, UnsignedBitcoinTransaction, Utxo, build_transfer
from .base import answers_as_chain_errors
from .config import BITCOIN, BitcoinChain
from .models import (
    BtcBalance,
    BtcConfirmation,
    BtcHistoryItem,
    BtcTransaction,
    BtcTxMove,
    BtcTxStatus,
    Transfer,
)
from .transport import SEND_TIMEOUT, RestTransport

#: Same bytes already accepted.
_SAME_BYTES = re.compile(r"already in block chain|txn-already-in-mempool|txn-already-known", re.IGNORECASE)
#: UTXOs already spent, possibly by our own tx on another server.
_MAYBE_OURS = re.compile(r"txn-mempool-conflict|missingorspent|missing inputs", re.IGNORECASE)

#: The lowest rate that almost every node will relay.
MIN_FEE_RATE = 1

#: Esplora confirmed history is 25 per page. Cap at 10 pages.
_TX_PAGE = 25
_TX_PAGES = 10


@answers_as_chain_errors
class EsploraClient:
    def __init__(self, chain: BitcoinChain = BITCOIN, transport: RestTransport | None = None) -> None:
        self.chain = chain
        self._transport = transport or RestTransport(chain.api_urls)

    async def __aenter__(self) -> "EsploraClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._transport.aclose()

    # ================================================================== reading

    async def tip_height(self) -> int:
        return int(await self._transport.get("/blocks/tip/height"))

    async def get_balance(self, address: str) -> int:
        """Satoshis including mempool."""
        details = await self.get_balance_details(address)
        return details.confirmed + details.unconfirmed

    async def get_balance_details(self, address: str) -> BtcBalance:
        """Indexer balance: received minus spent, chain and mempool."""
        info = await self._transport.get(f"/address/{address}")
        chain, mempool = info["chain_stats"], info["mempool_stats"]
        return BtcBalance(
            confirmed=chain["funded_txo_sum"] - chain["spent_txo_sum"],
            unconfirmed=mempool["funded_txo_sum"] - mempool["spent_txo_sum"],
            tx_count=chain["tx_count"] + mempool["tx_count"],
        )

    async def get_utxos(self, address: str, *, confirmed_only: bool = True,
                        timeout: float | None = None) -> list[Utxo]:
        """UTXOs. Confirmed only by default: unconfirmed UTXOs can be replaced (RBF)."""
        items = await self._transport.get(f"/address/{address}/utxo", timeout=timeout)
        return [Utxo(u["txid"], u["vout"], u["value"]) for u in items
                if u["status"]["confirmed"] or not confirmed_only]

    async def get_fee_rate(self, target_blocks: int = 3, *, timeout: float | None = None) -> int:
        """sat/vB to confirm within target_blocks. Rounded up, at least MIN_FEE_RATE."""
        estimates = await self._transport.get("/fee-estimates", timeout=timeout)
        candidates = sorted((int(k), v) for k, v in estimates.items() if int(k) >= target_blocks)
        rate = candidates[0][1] if candidates else max((int(k), v) for k, v in estimates.items())[1]
        return max(math.ceil(rate), MIN_FEE_RATE)

    async def get_transactions(self, address: str) -> list[BtcTransaction]:
        """Address transactions, newest first. First page includes mempool."""
        page = await self._transport.get(f"/address/{address}/txs")
        if not isinstance(page, list):
            raise ChainError("Bitcoin history: the response is not a list")
        found: list[BtcTransaction] = []
        seen: set[str] = set()

        def take(batch: list) -> None:
            source = self._transport.current_url
            for tx in batch:
                item = _btc_transaction(tx, source)
                if item.txid in seen:
                    continue
                seen.add(item.txid)
                found.append(item)

        take(page)
        for _ in range(_TX_PAGES - 1):
            confirmed = [tx for tx in page if (tx.get("status") or {}).get("confirmed")]
            if len(confirmed) < _TX_PAGE or not confirmed[-1].get("txid"):
                break
            last = confirmed[-1]["txid"]
            page = await self._transport.get(f"/address/{address}/txs/chain/{last}")
            if not isinstance(page, list) or not page:
                break
            take(page)
            if len(page) < _TX_PAGE:
                break
        return found

    async def get_transfers(self, address: str) -> list[Transfer]:
        """History as Transfer. delta = outputs to address − inputs from address."""
        found = []
        for tx in await self.get_transactions(address):
            received = sum(move.value_sats for move in tx.outputs if move.address == address)
            spent = sum(move.value_sats for move in tx.inputs if move.address == address)
            found.append(Transfer(
                tx_hash=tx.txid,
                delta=received - spent,
                counterparty=None,
                timestamp=tx.block_time,
                block_number=tx.block_height,
                success=True,
                source=tx.source,
            ))
        return found

    async def get_history(self, address: str) -> list[BtcHistoryItem]:
        """Latest transactions. delta = our outputs − our inputs."""
        result = []
        for tx in await self._transport.get(f"/address/{address}/txs"):
            spent = sum(v["prevout"]["value"] for v in tx["vin"]
                        if (v.get("prevout") or {}).get("scriptpubkey_address") == address)
            received = sum(o["value"] for o in tx["vout"] if o.get("scriptpubkey_address") == address)
            result.append(BtcHistoryItem(tx["txid"], tx["status"].get("block_height"), received - spent, tx["fee"]))
        return result

    async def get_tx_status(self, txid: str) -> BtcTxStatus | None:
        """Block status. Esplora returns 200 and confirmed=false for unknown txids; use transfer_seen."""
        status = await self._transport.get(f"/tx/{txid}/status", not_found_ok=True)
        if status is None:
            return None
        return BtcTxStatus(status["confirmed"], status.get("block_height"))

    # ================================================================== building, sending

    async def build_transfer(self, account: Account, to: str, amount: int, *,
                             fee_rate: float | None = None, change_address: str | None = None,
                             target_blocks: int = 3) -> UnsignedBitcoinTransaction:
        """Fetch UTXOs and fee rate, then build. Change defaults to the sender address."""
        if account.address_type != "p2wpkh":
            raise UnsupportedOperationError("only UTXOs of a p2wpkh address (bc1q…) can be spent")
        if fee_rate is None:
            utxos, fee_rate = await asyncio.gather(
                self.get_utxos(account.address, timeout=SEND_TIMEOUT),
                self.get_fee_rate(target_blocks, timeout=SEND_TIMEOUT),
            )
        else:
            utxos = await self.get_utxos(account.address, timeout=SEND_TIMEOUT)
        return build_transfer(utxos, to, amount, fee_rate, change_address or account.address, self.chain.network)

    async def broadcast(self, signed: SignedBitcoinTransaction) -> str:
        """POST /tx. Server txid must match local. Unclear outcome is BroadcastUncertainError; do not rebuild."""
        if not signed.verify():
            raise ChainError("the signature failed the self-check — not sending")
        try:
            txid = (await self._transport.post("/tx", signed.raw_hex, timeout=SEND_TIMEOUT)).strip()
        except NoAnswerError as err:
            return await self._settle(signed.txid, err)
        except ChainError as err:
            if _SAME_BYTES.search(str(err)):
                return signed.txid
            if not _MAYBE_OURS.search(str(err)):
                raise
            return await self._settle(signed.txid, err)
        if txid != signed.txid:
            raise ChainError(f"the server returned txid {txid}, locally it is {signed.txid}")
        return txid

    async def _settle(self, txid: str, err: Exception) -> str:
        if await self.is_known(txid):
            return txid
        raise BroadcastUncertainError(txid, self.chain.tx_url(txid), str(err)) from err

    async def is_known(self, txid: str) -> bool:
        """True if the server knows this txid."""
        return await self.transfer_seen(txid) is True

    async def transfer_seen(self, txid: str) -> bool | None:
        """True if seen, False if 404, None if nobody answered. Uses /tx/{txid}, not /status."""
        try:
            return await self._transport.get(f"/tx/{txid}", not_found_ok=True) is not None
        except ChainError:
            return None

    async def wait_for_confirmation(self, txid: str, timeout: float = 3600,
                                    poll_interval: float = 30) -> BtcConfirmation:
        """Wait until mined. Fee from GET /tx/{txid}; missing fee is 0."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                status = await self.get_tx_status(txid)
            except ChainError:
                status = None
            if status and status.confirmed:
                try:
                    fee = int((await self._transport.get(f"/tx/{txid}")).get("fee") or 0)
                except (ChainError, AttributeError, ValueError):
                    fee = 0
                return BtcConfirmation(txid, int(status.block_height or 0), fee)
            await asyncio.sleep(poll_interval)
        raise ChainError(f"not confirmed in {timeout} s: {self.chain.tx_url(txid)}")

    async def send(self, account: Account, to: str, amount: int, *, fee_rate: float | None = None,
                   wait: bool = False) -> tuple[SignedBitcoinTransaction, BtcConfirmation | None]:
        """Build, sign, send, optionally wait."""
        signed = (await self.build_transfer(account, to, amount, fee_rate=fee_rate)).sign(account.private_key)
        txid = await self.broadcast(signed)
        return signed, (await self.wait_for_confirmation(txid) if wait else None)


def _btc_transaction(tx: dict, source: str) -> BtcTransaction:
    status = tx.get("status") or {}
    height = status.get("block_height")
    moment = status.get("block_time")
    return BtcTransaction(
        txid=tx.get("txid") or "",
        confirmed=bool(status.get("confirmed")),
        block_height=height if isinstance(height, int) else None,
        block_time=moment if isinstance(moment, int) else None,
        fee_sats=int(tx.get("fee") or 0),
        source=source,
        inputs=tuple(_btc_input(item) for item in tx.get("vin") or []),
        outputs=tuple(_btc_output(item) for item in tx.get("vout") or []),
    )


def _btc_input(item: dict) -> BtcTxMove:
    """Input. Coinbase has no previous output."""
    if item.get("is_coinbase"):
        return BtcTxMove(None, 0)
    prev = item.get("prevout") or {}
    return BtcTxMove(prev.get("scriptpubkey_address"), int(prev.get("value") or 0))


def _btc_output(item: dict) -> BtcTxMove:
    return BtcTxMove(item.get("scriptpubkey_address"), int(item.get("value") or 0))
