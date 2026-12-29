"""Monero client. Balance comes from a block scan snapshot, not from the node."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import replace

import httpx

from ...exceptions import BroadcastUncertainError, ChainError, NoAnswerError
from ...monero import MoneroCore
from ..config import MONERO, MoneroChain
from ...tx.monero import (
    SignedMoneroTransaction,
    build_transfer,
    estimate_weight,
    fee_from_weight,
    select_outputs,
)
from .daemon import MoneroDaemon, Trace
from .rings import build_sources
from .scan import MoneroConfirmation, MoneroOutput, MoneroScan, MoneroTransfer
from .scanner import (
    DEFAULT_LOOKAHEAD_ACCOUNTS,
    DEFAULT_LOOKAHEAD_SUBADDRESSES,
    MoneroScanner,
    Checkpoint,
    Progress,
)


class MoneroClient:
    """Monero wallet client. One client — one MoneroCore."""

    def __init__(self, core: MoneroCore, chain: MoneroChain = MONERO, *,
                 scan: MoneroScan | None = None, timeout: float = 45.0,
                 client: httpx.AsyncClient | None = None,
                 trace: Trace | None = None) -> None:
        self.core = core
        self.chain = chain
        self._trace = trace
        self._daemon = MoneroDaemon(
            chain.daemon_urls, timeout=timeout, client=client, trace=trace)
        self._scanner = MoneroScanner(self._daemon, trace=trace)
        self._scan = scan
        # Cached rings. Rebuilding with new decoys would reveal the real output.
        self._rings: dict = {}
        if scan is not None and scan.primary_address != core.account(0).address:
            raise ChainError("Monero snapshot belongs to another wallet")
        self._say(f"client: created, nodes={len(chain.daemon_urls)}")

    def _say(self, text: str) -> None:
        if self._trace is not None:
            self._trace(text)

    @property
    def scan(self) -> MoneroScan | None:
        return self._scan

    @property
    def current_url(self) -> str:
        """The node that answered last."""
        return self._daemon.current_url

    async def check_chain(self) -> dict:
        """Require a synced mainnet node."""
        self._say("client.check_chain: get_info")
        info = await self._daemon.get_info()
        self._say(
            f"client.check_chain: ok height={info.get('height')} "
            f"restricted={info.get('restricted')} node={self.current_url}")
        return info

    async def refresh(self, *, restore_height: int | None = None,
                      scan: MoneroScan | None = None,
                      lookahead_accounts: int = DEFAULT_LOOKAHEAD_ACCOUNTS,
                      lookahead_subaddresses: int = DEFAULT_LOOKAHEAD_SUBADDRESSES,
                      on_progress: Progress | None = None,
                      on_checkpoint: Checkpoint | None = None,
                      block_batch: int = 1000) -> MoneroScan:
        """Scan new blocks into the snapshot. First scan needs restore_height."""
        previous = scan if scan is not None else self._scan
        self._say(
            f"client.refresh: restore_height={restore_height} "
            f"has_snapshot={previous is not None}")

        def checkpoint(partial: MoneroScan) -> None:
            self._scan = partial
            if on_checkpoint is not None:
                on_checkpoint(partial)

        self._scan = await self._scanner.refresh(
            self.core,
            restore_height=restore_height,
            scan=previous,
            lookahead_accounts=lookahead_accounts,
            lookahead_subaddresses=lookahead_subaddresses,
            on_progress=on_progress,
            on_checkpoint=checkpoint,
            block_batch=block_batch,
        )
        self._say(
            f"client.refresh: snapshot height={self._scan.height} "
            f"outputs={len(self._scan.outputs)}")
        return self._scan

    async def get_balance(self, address: str | None = None) -> int:
        """Unlocked unspent amount. Requires refresh."""
        scan = self._require_scan()
        outputs = scan.outputs
        if address is not None:
            outputs = tuple(item for item in outputs if item.address == address)
        return sum(item.amount for item in outputs if not item.spent and item.unlocked)

    async def get_balance_details(self) -> dict:
        scan = self._require_scan()
        return {
            "balance": scan.balance,
            "unlocked": scan.unlocked_balance,
            "outputs": len(scan.outputs),
            "height": scan.height,
        }

    async def get_transfers(self, address: str | None = None) -> list[MoneroTransfer]:
        scan = self._require_scan()
        if address is None:
            return scan.transfers()
        filtered = MoneroScan(
            primary_address=scan.primary_address,
            restore_height=scan.restore_height,
            height=scan.height,
            block_hash=scan.block_hash,
            lookahead_accounts=scan.lookahead_accounts,
            lookahead_subaddresses=scan.lookahead_subaddresses,
            outputs=tuple(item for item in scan.outputs if item.address == address),
        )
        return filtered.transfers()

    async def get_fee_estimate(self) -> dict:
        """Fee per byte and quantization mask."""
        return await self._daemon.fee_estimate()

    async def sources_for(self, outputs: list) -> list:
        """Rings for chosen outputs. Cached: a second decoy set would reveal the real output."""
        return await build_sources(self._daemon, outputs, self._rings)

    async def build_transfer(self, to: str, amount: int, *, account: int = 0,
                             restore_height: int | None = None) -> SignedMoneroTransaction:
        """Refresh, gather rings, and sign. Does not broadcast."""
        if self._scan is None and restore_height is None:
            raise ChainError("a Monero transfer needs a snapshot or restore_height")
        await self.refresh(restore_height=restore_height)
        scan = self._require_scan()
        fees = await self.get_fee_estimate()
        fee_per_byte = int(fees.get("fee") or fees.get("fee_per_byte") or 0)
        mask = int(fees.get("quantization_mask") or 10000)
        if fee_per_byte <= 0:
            raise ChainError("the node did not return a Monero fee")

        fee = fee_from_weight(estimate_weight(1, 2), fee_per_byte, mask)
        signed = None
        for _ in range(8):
            chosen = select_outputs(list(scan.outputs), amount, fee, account=account)
            sources = await self.sources_for(chosen)
            signed = build_transfer(
                self.core, sources, to, amount, fee=fee, account=account)
            weight = _tx_weight(signed.blob)
            needed = fee_from_weight(weight, fee_per_byte, mask)
            if needed == fee:
                return signed
            fee = needed
        if signed is None:
            raise ChainError("could not pick a fee for the Monero transfer")
        return signed

    async def send(self, to: str, amount: int, *, account: int = 0,
                   restore_height: int | None = None, wait: bool = False
                   ) -> tuple[SignedMoneroTransaction, MoneroConfirmation | None]:
        """Build the transfer, send it, and optionally wait for a block."""
        signed = await self.build_transfer(
            to, amount, account=account, restore_height=restore_height)
        txid = await self.broadcast(signed.blob)
        if not txid:
            txid = signed.tx_hash
        self._mark_spent(signed)
        confirmation = await self.wait_for_confirmation(txid) if wait else None
        return signed, confirmation

    async def broadcast(self, signed: str | bytes | SignedMoneroTransaction) -> str:
        """Send already signed transaction bytes."""
        tx_hash = signed.tx_hash if isinstance(signed, SignedMoneroTransaction) else ""
        if isinstance(signed, SignedMoneroTransaction):
            signed = signed.blob
        tx_hex = signed.hex() if isinstance(signed, bytes) else signed.removeprefix("0x")
        try:
            answer = await self._daemon.send_raw_transaction(tx_hex)
        except NoAnswerError:
            if tx_hash and await self._daemon.transaction_known(tx_hash):
                return tx_hash
            if tx_hash:
                raise BroadcastUncertainError(
                    tx_hash, MONERO.tx_url(tx_hash), "node did not say whether the Monero transfer went out",
                ) from None
            raise ChainError("the node did not say whether the Monero transfer went out") from None
        if answer.get("status") == "OK":
            return answer.get("tx_hash") or tx_hash
        if tx_hash and await self._daemon.transaction_known(tx_hash):
            return tx_hash
        self._rings.clear()
        raise ChainError(f"the node rejected the Monero transaction: {answer.get('reason') or answer.get('status')}")

    async def wait_for_confirmation(self, tx_id: str, *, timeout: float = 600.0,
                                    poll: float = 5.0) -> MoneroConfirmation:
        deadline = time.monotonic() + timeout
        while True:
            txs = await self._daemon.get_transactions([tx_id])
            if txs:
                tx = txs[0]
                if not tx.get("in_pool") and tx.get("block_height") is not None:
                    fee = 0
                    raw = tx.get("as_json")
                    if isinstance(raw, str):
                        body = json.loads(raw)
                        fee = int((body.get("rct_signatures") or {}).get("txnFee") or 0)
                    return MoneroConfirmation(tx_hash=tx_id, block_number=int(tx["block_height"]), fee=fee)
            if time.monotonic() >= deadline:
                raise ChainError(f"Monero transaction {tx_id} did not land in a block within {timeout:.0f} s")
            await asyncio.sleep(poll)

    async def is_known(self, tx_id: str) -> bool:
        return await self._daemon.transaction_known(tx_id)

    async def transfer_seen(self, tx_id: str) -> bool | None:
        """True if seen, False if none, None if no answer."""
        return await self._daemon.transaction_seen(tx_id)

    async def inputs_spent(self, signed: SignedMoneroTransaction) -> bool | None:
        """True if any input is spent. None if the node did not answer."""
        from .blobs import parse_transaction
        parsed = parse_transaction(signed.blob)
        images = [item["key"]["k_image"] for item in parsed["vin"] if "key" in item]
        if not images:
            return False
        try:
            flags = await self._daemon.key_images_spent(images)
        except (ChainError, NoAnswerError):
            return None
        return any(flag != 0 for flag in flags)

    def _require_scan(self) -> MoneroScan:
        if self._scan is None:
            raise ChainError("call refresh first: Monero balance comes from a block scan")
        return self._scan

    def _mark_spent(self, signed: SignedMoneroTransaction) -> None:
        """Mark this tx's inputs spent in the snapshot."""
        if self._scan is None:
            return
        from .blobs import parse_transaction
        parsed = parse_transaction(signed.blob)
        images = {item["key"]["k_image"] for item in parsed["vin"] if "key" in item}
        updated = tuple(
            replace(item, spent=True) if item.key_image in images else item
            for item in self._scan.outputs
        )
        self._scan = replace(self._scan, outputs=updated)

    async def apply_sent(self, signed: SignedMoneroTransaction) -> None:
        """Mark inputs spent and add our outputs of this tx, including change."""
        self._mark_spent(signed)
        if self._scan is None:
            return
        from .blobs import parse_transaction
        from .scanner import _scan_tx
        parsed = parse_transaction(signed.blob)
        watch = await self._scanner._watch_for(
            self.core, self._scan.lookahead_accounts, self._scan.lookahead_subaddresses)
        tx = dict(parsed)
        tx["tx_hash"] = signed.tx_hash
        found = _scan_tx(tx, watch, height=None, timestamp=None, tip=self._scan.height, confirmed=False)
        known = {(item.tx_hash, item.output_index) for item in self._scan.outputs}
        extra = tuple(item for item in found if (item.tx_hash, item.output_index) not in known)
        if extra:
            self._scan = replace(self._scan, outputs=self._scan.outputs + extra)

    async def aclose(self) -> None:
        self._scanner.close()
        await self._daemon.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()


def monero_tx_weight(blob: bytes) -> int:
    """Weight of a finished Monero transaction."""
    return _tx_weight(blob)


def _tx_weight(blob: bytes) -> int:
    """Blob size plus Bulletproofs+ clawback when there are more than two outputs."""
    from .blobs import parse_transaction
    parsed = parse_transaction(blob)
    outputs = len(parsed["vout"])
    padded = 1
    while padded < outputs:
        padded *= 2
    if padded <= 2:
        return len(blob)
    log_lr = 6
    while (1 << (log_lr - 6)) < padded:
        log_lr += 1
    bp_base = (32 * (6 + 14)) // 2
    bp_size = 32 * (6 + 2 * log_lr)
    clawback = (bp_base * padded - bp_size) * 4 // 5
    return len(blob) + clawback
