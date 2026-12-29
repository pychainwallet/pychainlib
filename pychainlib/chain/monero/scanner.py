"""Monero block scanner. refresh needs restore_height or a previous snapshot. Scan matches wallet2."""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
import time
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace

from ...crypto.monero_scan import (
    decode_ringct_amount,
    derivation_to_scalar,
    derive_subaddress_public_key,
    generate_key_derivation,
    key_image,
    output_secret_key,
    parse_tx_extra,
    verify_amount_commitment,
    view_tag,
)
from ...exceptions import ChainError
from ...monero import MoneroCore
from .daemon import BLOCKS_AND_POOL, MAINNET_GENESIS, MoneroDaemon, Trace
from .scan import MoneroOutput, MoneroScan

DEFAULT_LOOKAHEAD_ACCOUNTS = 2
DEFAULT_LOOKAHEAD_SUBADDRESSES = 20
#: Ordinary outputs unlock after 10 blocks.
SPENDABLE_AGE = 10
#: Coinbase unlocks after 60 blocks.
COINBASE_UNLOCK = 60
REORG_DEPTH = 50
#: unlock_time below this is a block height; otherwise Unix time.
UNLOCK_TIME_HEIGHT = 500_000_000
TX_BATCH = 80
#: Restricted nodes return at most 1000 blocks per /get_blocks.bin.
BLOCK_BATCH = 1000
PARALLEL_MIN_TXS = 400
MAX_SCAN_WORKERS = 3

Progress = Callable[[int, int], None]
Checkpoint = Callable[[MoneroScan], None]


@dataclass(frozen=True, slots=True)
class _Secret:
    """Spend secret bytes. SECRET."""

    secret: bytes


@dataclass(frozen=True, slots=True)
class _Row:
    """Subaddress table row."""

    account: int
    index: int
    address: str
    spend_secret: _Secret


@dataclass(frozen=True, slots=True)
class _Watch:
    """Subaddress table. One view key for all accounts."""

    view_secret: bytes
    by_spend: dict[bytes, _Row]


class MoneroScanner:
    """Scan blocks into a MoneroScan."""

    def __init__(self, daemon: MoneroDaemon, *, trace: Trace | None = None) -> None:
        self._daemon = daemon
        self._trace = trace
        self._cached_watch: tuple[bytes, int, int, _Watch] | None = None
        self._pool = _ScanPool()

    def close(self) -> None:
        """Shut down scan processes."""
        self._pool.close()

    def _say(self, text: str) -> None:
        if self._trace is not None:
            self._trace(text)

    async def refresh(self, core: MoneroCore, *,
                      restore_height: int | None = None,
                      scan: MoneroScan | None = None,
                      lookahead_accounts: int = DEFAULT_LOOKAHEAD_ACCOUNTS,
                      lookahead_subaddresses: int = DEFAULT_LOOKAHEAD_SUBADDRESSES,
                      on_progress: Progress | None = None,
                      on_checkpoint: Checkpoint | None = None,
                      block_batch: int = BLOCK_BATCH) -> MoneroScan:
        if scan is not None and scan.primary_address != core.account(0).address:
            raise ChainError("Monero snapshot belongs to another wallet")
        if scan is None and restore_height is None:
            raise ChainError(
                "the first Monero refresh needs restore_height: scanning the chain from zero is too slow")
        if lookahead_accounts < 1 or lookahead_subaddresses < 1:
            raise ChainError("Monero lookahead must be at least 1 account and 1 subaddress")
        if block_batch < 1:
            raise ChainError("Monero block batch must be at least 1")

        self._say(
            f"scanner.refresh: start restore_height={restore_height} "
            f"snapshot_height={None if scan is None else scan.height} "
            f"lookahead={lookahead_accounts}x{lookahead_subaddresses} batch={block_batch}")
        self._say("scanner.refresh: get_info")
        min_height = None if scan is None else scan.height + 1
        info = await self._daemon.get_info(min_height=min_height)
        if info.get("nettype") not in (None, "mainnet"):
            raise ChainError(f"expected mainnet, the node answered {info.get('nettype')}")
        tip = int(info["height"]) - 1
        if tip < 0:
            raise ChainError("Monero node has no blocks yet")
        if scan is not None and tip < scan.height:
            raise ChainError(
                f"Monero node is lagging: height {tip}, snapshot is already at {scan.height}")
        self._say(f"scanner.refresh: tip={tip} node_height={info.get('height')}")
        already = scan.height if scan is not None else max((restore_height or 1) - 1, 0)
        if on_progress is not None:
            on_progress(already, tip)

        watch = await self._watch_for(core, lookahead_accounts, lookahead_subaddresses)
        start = restore_height if scan is None else scan.height + 1
        kept = () if scan is None else scan.without_unconfirmed().outputs
        origin = restore_height if scan is None else scan.restore_height

        if scan is not None:
            self._say(f"scanner.refresh: check reorg at height {scan.height}")
            start, kept = await self._rewind_if_reorg(scan, kept, start)
            kept = _clear_rewound_spends(kept, start)
            kept = tuple(
                item for item in kept
                if item.height is not None and item.height < start
            )
            kept = tuple(_unique_outputs(kept))
            self._say(f"scanner.refresh: continue from {start}, kept outputs={len(kept)}")

        if start < 0:
            start = 0
        found: list[MoneroOutput] = list(kept)
        last_hash = scan.block_hash if scan is not None and start > scan.height else ""
        history = _short_chain_history(last_hash)

        height = start
        pending: asyncio.Task | None = None
        first = True
        pool_from_blocks: list[dict] = []
        try:
            while height <= tip:
                if pending is None:
                    self._say(f"scanner.refresh: pull blocks from {height}")
                    batch = await self._pull(height, tip, block_batch, history, first)
                else:
                    self._say(f"scanner.refresh: wait prefetched batch from {height}")
                    batch = await pending
                    pending = None
                first = False
                blocks = batch["blocks"]
                if not blocks:
                    raise ChainError(f"the node did not return blocks from height {height}")
                if batch["start_height"] != height:
                    raise ChainError(
                        f"the node started the batch at {batch['start_height']}, expected {height}")
                if batch.get("pool"):
                    pool_from_blocks = list(batch["pool"])
                    self._say(f"scanner.refresh: pool in get_blocks.bin: {len(pool_from_blocks)} txs")

                next_height = height + len(blocks)
                if next_height <= tip:
                    next_history = _short_chain_history(
                        blocks[-1].get("hash") or last_hash, history)
                    self._say(f"scanner.refresh: prefetch next batch from {next_height}")
                    pending = asyncio.create_task(
                        self._pull(next_height, tip, block_batch, next_history, False))

                tx_count = sum(len(block.get("txs") or []) for block in blocks)
                self._say(
                    f"scanner.refresh: scan batch heights {height}..{height + len(blocks) - 1} "
                    f"blocks={len(blocks)} txs={tx_count}")
                scanned, spends, last_hash = await self._scan_batch(
                    blocks, watch, height, tip,
                    lookahead_accounts, lookahead_subaddresses)
                self._say(
                    f"scanner.refresh: scan done, found {len(scanned)} outputs, last_hash={last_hash}")
                found.extend(scanned)
                found = _apply_spends(found, spends)
                history = _short_chain_history(last_hash, history)
                height = next_height
                scanned_to = min(height - 1, tip)
                if on_progress is not None:
                    on_progress(scanned_to, tip)
                # Checkpoint: next refresh continues from this snapshot.
                if on_checkpoint is not None and last_hash:
                    on_checkpoint(MoneroScan(
                        primary_address=core.account(0).address,
                        restore_height=int(origin if origin is not None else start),
                        height=scanned_to,
                        block_hash=last_hash,
                        lookahead_accounts=lookahead_accounts,
                        lookahead_subaddresses=lookahead_subaddresses,
                        outputs=tuple(_with_unlock(item, tip) for item in found),
                    ))
                    self._say(
                        f"scanner.refresh: checkpoint height={scanned_to} outputs={len(found)}")
        except asyncio.CancelledError:
            if pending is not None:
                pending.cancel()
            self._pool.close(wait=False)
            raise
        except Exception:
            if pending is not None:
                pending.cancel()
            raise
        finally:
            self._pool.close()

        self._say("scanner.refresh: scan pool")
        pool_found, pool_spends = await self._scan_pool(
            watch, tip=tip, pooled=pool_from_blocks)
        self._say(f"scanner.refresh: pool outputs={len(pool_found)}")
        found.extend(pool_found)
        found = _apply_spends(found, pool_spends)

        self._say(f"scanner.refresh: check {len(found)} key images")
        found = _unique_outputs(found)
        found = await self._mark_spent(found)
        spent = sum(1 for item in found if item.spent)
        self._say(f"scanner.refresh: spent outputs={spent}")
        found = [_with_unlock(item, tip) for item in found]
        unlocked = sum(1 for item in found if item.unlocked and not item.spent)
        self._say(f"scanner.refresh: unlocked unspent outputs={unlocked}")
        self._say(f"scanner.refresh: done height={tip} outputs={len(found)}")
        return MoneroScan(
            primary_address=core.account(0).address,
            restore_height=int(origin if origin is not None else start),
            height=tip,
            block_hash=last_hash,
            lookahead_accounts=lookahead_accounts,
            lookahead_subaddresses=lookahead_subaddresses,
            outputs=tuple(found),
        )

    async def _watch_for(self, core: MoneroCore, accounts: int, subaddresses: int) -> _Watch:
        """Cached subaddress table."""
        cached = self._cached_watch
        secret = core.view_secret
        if (
            cached is not None
            and cached[0] == secret
            and cached[1] == accounts
            and cached[2] == subaddresses
        ):
            watch = cached[3]
            self._say(f"scanner.refresh: watch table cached {len(watch.by_spend)} spend keys")
            return watch
        watch = await asyncio.to_thread(_watch_table, core, accounts, subaddresses)
        self._cached_watch = (secret, accounts, subaddresses, watch)
        self._say(f"scanner.refresh: watch table {len(watch.by_spend)} spend keys")
        return watch

    async def _scan_batch(self, blocks: list[dict], watch: _Watch, height: int, tip: int,
                          accounts: int, subaddresses: int) -> tuple[list[MoneroOutput], list[_SpendMark], str]:
        """Scan a batch. Large batches use processes."""
        tx_count = sum(len(block.get("txs") or []) for block in blocks)
        workers = _worker_count()
        if tx_count < PARALLEL_MIN_TXS or workers < 2:
            return await asyncio.to_thread(_scan_blocks, blocks, watch, height, tip)
        self._say(f"scanner.refresh: parallel workers={workers} txs={tx_count}")
        try:
            return await self._pool.scan(
                blocks, watch, height, tip, accounts, subaddresses, workers)
        except asyncio.CancelledError:
            raise
        except Exception as err:
            self._say(f"scanner.refresh: parallel scan failed {type(err).__name__}, one thread")
            self._pool.close(wait=False)
            return await asyncio.to_thread(_scan_blocks, blocks, watch, height, tip)

    async def _pull(self, height: int, tip: int, block_batch: int,
                    history: list[bytes], first: bool) -> dict:
        return await self._daemon.get_blocks_bin(
            height,
            max_block_count=min(block_batch, tip - height + 1),
            block_ids=history,
            requested_info=BLOCKS_AND_POOL if first else 0,
        )

    async def _rewind_if_reorg(self, scan: MoneroScan, kept: tuple[MoneroOutput, ...],
                               start: int) -> tuple[int, tuple[MoneroOutput, ...]]:
        """Rewind if the last known block hash changed."""
        if not scan.block_hash or scan.height < 0:
            return start, kept
        batch = await self._daemon.get_blocks_bin(scan.height, max_block_count=1)
        blocks = batch.get("blocks") or []
        if not blocks:
            raise ChainError(f"the node did not return block {scan.height}")
        block = blocks[0]
        current = block.get("hash") or block.get("block_header", {}).get("hash")
        if not current:
            raise ChainError(f"the node did not return the hash of block {scan.height}")
        if current == scan.block_hash:
            self._say("scanner.reorg: last hash matches, no rewind")
            return start, kept
        rewind = max(scan.restore_height, scan.height - REORG_DEPTH + 1)
        self._say(f"scanner.reorg: hash changed, rewind to {rewind}")
        kept = tuple(item for item in kept if item.height is None or item.height < rewind)
        return rewind, kept

    async def _scan_pool(self, watch: _Watch, *, tip: int,
                         pooled: list[dict]) -> tuple[list[MoneroOutput], list[_SpendMark]]:
        if pooled:
            self._say(f"scanner.pool: scan {len(pooled)} txs from get_blocks.bin")
            return _scan_pool_txs(pooled, watch, tip)
        self._say("scanner.pool: get_transaction_pool_hashes")
        pool = await self._daemon.get_pool_hashes()
        self._say(f"scanner.pool: {len(pool)} hashes")
        if not pool:
            return [], []
        return await self._scan_hashes(
            pool, watch, height=None, timestamp=None, tip=tip, confirmed=False)

    async def _scan_hashes(self, hashes: list[str], watch: _Watch, *,
                           height: int | None, timestamp: int | None, tip: int,
                           confirmed: bool) -> tuple[list[MoneroOutput], list[_SpendMark]]:
        jobs = [(tx_hash, height, timestamp) for tx_hash in hashes]
        return await self._scan_jobs(jobs, watch, tip=tip, confirmed=confirmed)

    async def _scan_jobs(self, jobs: list[tuple[str, int | None, int | None]],
                         watch: _Watch, *, tip: int,
                         confirmed: bool) -> tuple[list[MoneroOutput], list[_SpendMark]]:
        found: list[MoneroOutput] = []
        spends: list[_SpendMark] = []
        by_hash = {tx_hash: (height, timestamp) for tx_hash, height, timestamp in jobs}
        hashes = [tx_hash for tx_hash, _, _ in jobs]
        for offset in range(0, len(hashes), TX_BATCH):
            chunk = hashes[offset:offset + TX_BATCH]
            for tx in await self._daemon.get_transactions(chunk):
                tx_hash = tx.get("tx_hash") or ""
                height, timestamp = by_hash.get(tx_hash, (None, None))
                found.extend(_scan_tx(tx, watch, height=height, timestamp=timestamp,
                                      tip=tip, confirmed=confirmed))
                mark = _spend_mark(tx, height=height, timestamp=timestamp, confirmed=confirmed)
                if mark is not None:
                    spends.append(mark)
        return found, spends

    async def _mark_spent(self, outputs: list[MoneroOutput]) -> list[MoneroOutput]:
        images = [item.key_image for item in outputs]
        spent_flags: list[int] = []
        for offset in range(0, len(images), 100):
            spent_flags.extend(await self._daemon.key_images_spent(images[offset:offset + 100]))
        updated = []
        for item, flag in zip(outputs, spent_flags):
            if flag == 0:
                # Lagging node may report unspent; only a rewind clears a seen spend.
                updated.append(item)
            else:
                updated.append(replace(item, spent=True))
        return updated


def _watch_table(core: MoneroCore, accounts: int, subaddresses: int) -> _Watch:
    table: dict[bytes, _Row] = {}
    for account in range(accounts):
        for index in range(subaddresses):
            item = core.subaddress(account, index)
            table[item.spend_public.data] = _Row(
                item.account, item.index, item.address, _Secret(item.spend_secret.secret),
            )
    return _Watch(view_secret=core.view_secret, by_spend=table)


def _worker_count() -> int:
    """At most MAX_SCAN_WORKERS, leaving one core free."""
    count = os.cpu_count() or 1
    return max(1, min(MAX_SCAN_WORKERS, count - 1))


def _usable_blocks(blocks: list[dict], height: int, tip: int) -> list[dict]:
    usable = []
    for offset, block in enumerate(blocks):
        if height + offset > tip:
            break
        usable.append(block)
    return usable


def _block_slices(blocks: list[dict], height: int, tip: int,
                  parts: int) -> list[tuple[list[dict], int]]:
    """Split the batch into contiguous slices."""
    usable = _usable_blocks(blocks, height, tip)
    if not usable:
        return []
    parts = max(1, min(parts, len(usable)))
    size = (len(usable) + parts - 1) // parts
    slices = []
    for start in range(0, len(usable), size):
        slices.append((usable[start:start + size], height + start))
    return slices


def _cutoff_hash(blocks: list[dict], height: int, tip: int) -> str:
    last_hash = ""
    for offset, block in enumerate(blocks):
        if height + offset > tip:
            break
        last_hash = block.get("hash") or ""
    return last_hash


class _ScanPool:
    """Process pool. Subaddress table is passed once."""

    def __init__(self) -> None:
        self._executor: ProcessPoolExecutor | None = None
        self._key: tuple[bytes, int, int] | None = None

    def close(self, *, wait: bool = True) -> None:
        executor = self._executor
        self._executor = None
        self._key = None
        if executor is not None:
            executor.shutdown(wait=wait, cancel_futures=True)

    def _executor_for(self, watch: _Watch, accounts: int, subaddresses: int,
                      workers: int) -> ProcessPoolExecutor:
        key = (watch.view_secret, accounts, subaddresses)
        if self._executor is not None and self._key == key:
            return self._executor
        self.close()
        rows = tuple(
            (spend, row.account, row.index, row.address, row.spend_secret.secret)
            for spend, row in watch.by_spend.items()
        )
        # forkserver: the UI process already has threads; fork would break them.
        context = multiprocessing.get_context("forkserver" if os.name == "posix" else "spawn")
        self._executor = ProcessPoolExecutor(
            max_workers=workers,
            mp_context=context,
            initializer=_init_worker,
            initargs=(watch.view_secret, rows),
        )
        self._key = key
        return self._executor

    async def scan(self, blocks: list[dict], watch: _Watch, height: int, tip: int,
                   accounts: int, subaddresses: int,
                   workers: int) -> tuple[list[MoneroOutput], list[_SpendMark], str]:
        slices = _block_slices(blocks, height, tip, workers)
        if len(slices) < 2:
            found, spends, last_hash = await asyncio.to_thread(_scan_blocks, blocks, watch, height, tip)
            return found, spends, last_hash
        executor = self._executor_for(watch, accounts, subaddresses, workers)
        futures = [
            executor.submit(_scan_chunk, chunk, start, tip)
            for chunk, start in slices
        ]
        wrapped = [asyncio.wrap_future(item) for item in futures]
        try:
            parts = await asyncio.gather(*wrapped)
        except asyncio.CancelledError:
            for item in futures:
                item.cancel()
            raise
        found: list[MoneroOutput] = []
        spends: list[_SpendMark] = []
        for part_found, part_spends in parts:
            found.extend(part_found)
            spends.extend(part_spends)
        return found, spends, _cutoff_hash(blocks, height, tip)


_WORKER: _Watch | None = None


def _init_worker(view_secret: bytes, rows: tuple) -> None:
    """Load the subaddress table in the worker. SECRET."""
    table: dict[bytes, _Row] = {}
    for spend, account, index, address, spend_secret in rows:
        table[spend] = _Row(account, index, address, _Secret(spend_secret))
    global _WORKER
    _WORKER = _Watch(view_secret, table)


def _scan_chunk(blocks: list[dict], height: int, tip: int) -> tuple[list[MoneroOutput], list[_SpendMark]]:
    if _WORKER is None:
        raise RuntimeError("Monero check process started without a subaddress table")
    found, spends, _last_hash = _scan_blocks(blocks, _WORKER, height, tip)
    return found, spends


def _short_chain_history(last_hash: str, previous: list[bytes] | None = None) -> list[bytes]:
    """block_ids: last known hash and genesis, as wallet2 short history."""
    ids: list[bytes] = []
    if last_hash:
        ids.append(bytes.fromhex(last_hash))
    if previous:
        for item in previous:
            if item not in ids:
                ids.append(item)
            if len(ids) >= 11:
                break
    if MAINNET_GENESIS not in ids:
        ids.append(MAINNET_GENESIS)
    return ids


@dataclass(frozen=True, slots=True)
class _SpendMark:
    """Key images of one tx's inputs."""

    tx_hash: str
    height: int | None
    timestamp: int | None
    fee: int
    confirmed: bool
    images: tuple[str, ...]


def _scan_blocks(blocks: list[dict], watch: _Watch, height: int,
                 tip: int) -> tuple[list[MoneroOutput], list[_SpendMark], str]:
    found: list[MoneroOutput] = []
    spends: list[_SpendMark] = []
    last_hash = ""
    for offset, block in enumerate(blocks):
        block_height = height + offset
        if block_height > tip:
            break
        last_hash = block.get("hash") or ""
        timestamp = block.get("timestamp")
        for tx in block.get("txs") or []:
            found.extend(_scan_tx(
                tx, watch, height=block_height, timestamp=timestamp,
                tip=tip, confirmed=True))
            mark = _spend_mark(tx, height=block_height, timestamp=timestamp, confirmed=True)
            if mark is not None:
                spends.append(mark)
    return found, spends, last_hash


def _scan_pool_txs(txs: list[dict], watch: _Watch, tip: int) -> tuple[list[MoneroOutput], list[_SpendMark]]:
    found: list[MoneroOutput] = []
    spends: list[_SpendMark] = []
    for tx in txs:
        found.extend(_scan_tx(
            tx, watch, height=None, timestamp=None, tip=tip, confirmed=False))
        mark = _spend_mark(tx, height=None, timestamp=None, confirmed=False)
        if mark is not None:
            spends.append(mark)
    return found, spends


def _spend_mark(tx: dict, *, height: int | None, timestamp: int | None,
                confirmed: bool) -> _SpendMark | None:
    """Spend mark from input key images."""
    body = _tx_body(tx)
    if body is None:
        return None
    images = []
    for vin in body.get("vin") or []:
        image = (vin.get("key") or {}).get("k_image")
        if image:
            images.append(str(image))
    if not images:
        return None
    fee = int((body.get("rct_signatures") or {}).get("txnFee") or 0)
    return _SpendMark(
        tx_hash=str(tx.get("tx_hash") or ""),
        height=height,
        timestamp=timestamp,
        fee=fee,
        confirmed=confirmed and not tx.get("in_pool", False),
        images=tuple(images),
    )


def _tx_body(tx: dict) -> dict | None:
    raw = tx.get("as_json")
    body = json.loads(raw) if isinstance(raw, str) else raw
    if isinstance(body, dict) and ("vin" in body or "vout" in body or "extra" in body):
        return body
    if isinstance(tx.get("vin"), list) or isinstance(tx.get("vout"), list):
        return tx
    return None


def unique_monero_outputs(outputs: list[MoneroOutput] | tuple[MoneroOutput, ...]) -> list[MoneroOutput]:
    """Deduplicate by key image."""
    return _unique_outputs(outputs)


def _unique_outputs(outputs: list[MoneroOutput] | tuple[MoneroOutput, ...]) -> list[MoneroOutput]:
    """Deduplicate by key image after a rewind."""
    chosen: dict[str, MoneroOutput] = {}
    order: list[str] = []
    for item in outputs:
        key = item.key_image or f"{item.tx_hash}:{item.output_index}"
        previous = chosen.get(key)
        if previous is None:
            chosen[key] = item
            order.append(key)
            continue
        if item.spent_tx_hash and not previous.spent_tx_hash:
            chosen[key] = item
        elif item.spent and not previous.spent:
            chosen[key] = item
    return [chosen[key] for key in order]


def _apply_spends(outputs: list[MoneroOutput], spends: list[_SpendMark]) -> list[MoneroOutput]:
    """Mark outputs whose key image appeared in a scanned input."""
    by_image: dict[str, _SpendMark] = {}
    for spend in spends:
        for image in spend.images:
            by_image.setdefault(image, spend)
    if not by_image:
        return outputs
    updated = []
    for item in outputs:
        mark = by_image.get(item.key_image)
        if mark is None or item.spent_tx_hash:
            updated.append(item)
            continue
        updated.append(replace(
            item,
            spent=True,
            spent_tx_hash=mark.tx_hash,
            spent_height=mark.height,
            spent_timestamp=mark.timestamp,
            spent_fee=mark.fee,
        ))
    return updated


def _clear_rewound_spends(outputs: tuple[MoneroOutput, ...], rewind: int) -> tuple[MoneroOutput, ...]:
    """Clear spends from discarded blocks after a rewind."""
    cleared = []
    for item in outputs:
        if item.spent_tx_hash and (item.spent_height is None or item.spent_height >= rewind):
            cleared.append(replace(
                item, spent=False, spent_tx_hash="", spent_height=None,
                spent_timestamp=None, spent_fee=0,
            ))
        else:
            cleared.append(item)
    return tuple(cleared)


def _scan_tx(tx: dict, watch: _Watch, *, height: int | None,
             timestamp: int | None, tip: int, confirmed: bool) -> list[MoneroOutput]:
    body = _tx_body(tx)
    if body is None:
        return []
    extra = body.get("extra") or []
    tx_public, additional = parse_tx_extra(extra)
    if tx_public is None:
        return []
    try:
        derivation = generate_key_derivation(tx_public, watch.view_secret)
    except Exception:
        return []
    additional_derivations: list[bytes | None] = []
    for key in additional:
        try:
            additional_derivations.append(generate_key_derivation(key, watch.view_secret))
        except Exception:
            additional_derivations.append(None)
    vin = body.get("vin") or []
    coinbase = bool(vin and "gen" in vin[0])
    rct = body.get("rct_signatures") or {}
    indices = tx.get("output_indices") or []
    tx_hash = tx.get("tx_hash") or ""
    found = []
    for index, vout in enumerate(body.get("vout") or []):
        public_key, tag = _output_key(vout)
        if public_key is None:
            continue
        matched = _match_output(
            public_key, tag, index, derivation, additional_derivations, watch)
        if matched is None:
            continue
        account, used = matched
        amount = _output_amount(vout, rct, index, used, coinbase or body.get("version") == 1)
        if amount is None:
            continue
        secret = output_secret_key(used, index, account.spend_secret.secret)
        image = key_image(public_key, secret)
        found.append(MoneroOutput(
            tx_hash=tx_hash,
            height=height if height is not None else tx.get("block_height"),
            output_index=index,
            global_index=indices[index] if index < len(indices) else None,
            amount=amount,
            account=account.account,
            subaddress=account.index,
            address=account.address,
            public_key=public_key.hex(),
            key_image=image.hex(),
            spent=False,
            unlocked=False,
            confirmed=confirmed and not tx.get("in_pool", False),
            coinbase=coinbase,
            timestamp=timestamp,
            one_time_secret=secret,
            unlock_time=int(body.get("unlock_time") or 0),
        ))
    return found


def _output_key(vout: dict) -> tuple[bytes | None, bytes | None]:
    target = vout.get("target") or {}
    tagged = target.get("tagged_key")
    if tagged:
        return bytes.fromhex(tagged["key"]), bytes.fromhex(tagged["view_tag"])
    if "key" in target:
        return bytes.fromhex(target["key"]), None
    return None, None


def _match_output(public_key: bytes, tag: bytes | None, index: int,
                  derivation: bytes, additional: list[bytes | None],
                  watch: _Watch) -> tuple[_Row, bytes] | None:
    """Match against tx public key, then extra subaddress keys."""
    candidates = [derivation]
    if additional:
        if index < len(additional) and additional[index] is not None:
            candidates.append(additional[index])
    for used in candidates:
        if tag is not None and view_tag(used, index) != tag:
            continue
        recovered = derive_subaddress_public_key(public_key, used, index)
        account = watch.by_spend.get(recovered)
        if account is not None:
            return account, used
    return None


def _output_amount(vout: dict, rct: dict, index: int, derivation: bytes,
                   plaintext: bool) -> int | None:
    if plaintext:
        return int(vout.get("amount") or 0)
    ecdh = rct.get("ecdhInfo") or []
    if index >= len(ecdh):
        return None
    item = ecdh[index]
    encrypted = bytes.fromhex(item["amount"] if isinstance(item, dict) else item)
    scalar = derivation_to_scalar(derivation, index)
    amount = decode_ringct_amount(encrypted, scalar)
    out_pk = rct.get("outPk") or []
    if index < len(out_pk):
        commitment = bytes.fromhex(out_pk[index])
        if not verify_amount_commitment(commitment, amount, scalar):
            return None
    return amount


def _with_unlock(item: MoneroOutput, tip: int) -> MoneroOutput:
    if item.height is None:
        return replace(item, unlocked=False)
    age = COINBASE_UNLOCK if item.coinbase else SPENDABLE_AGE
    if tip < item.height + age:
        return replace(item, unlocked=False)
    unlock_time = item.unlock_time
    if unlock_time <= 0:
        return replace(item, unlocked=True)
    if unlock_time < UNLOCK_TIME_HEIGHT:
        return replace(item, unlocked=tip >= unlock_time)
    return replace(item, unlocked=time.time() >= unlock_time)
